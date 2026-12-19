//! Milestone R4 — Worker 3: the two reads that take no credential, the retiring list of an inbox's app passwords, the
//! two polls when they answer at once, and the sender score.
//! - `GET /v1/public/stats` (`getPublicStats`)
//! - `GET /unsubscribe/{token}` (`unsubscribeByLink`)
//! - `GET /v1/inboxes/{id}/app-passwords` (`listInboxAppPasswords`)
//! - `GET /v1/inbound/events` (`listInboundEvents`, without `wait`)
//! - `GET /v1/rules/version` (`getRuleVersion`, without a wait)
//! - `GET /v1/sender-score` (`getSenderScore`)
//!
//! The two public reads run one statement with no key: nothing is charged and no workspace is named in their answer.
//! `unsubscribeByLink` never changes consent (`api/src/audience/unsubscribe.ts`: only its POST does), and its token is
//! read as its digest alone.
//!
//! Member order is TypeScript's. Stored jsonb that TypeScript answers with as it is (the public figures, an event's
//! `data`, a standing's `factors` and `reasons`, a published display score) leaves Postgres as text and is rewritten
//! token by token (`js_json`), never through `serde_json::Value`, whose map would sort the names again.

use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, HeaderName, HeaderValue, LINK, REFERRER_POLICY,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth;
use crate::clock;
use crate::config::{Owned, origin_hostname};
use crate::db::{Database, Statement, column};
use crate::emails::{Outcome, Read};
use crate::reads::audience_campaigns::{Object, js_json};
use crate::reads::client_label::client_label;
use crate::reads::{
    InboundEventsQuery, RuleVersionQuery, SharedState, iso_any, iso_any_opt, not_found, row_key_id,
    run, run_with_headers,
};
use crate::respond::{CONFIGURATION_READ, CONFIGURATION_READ_WORKSPACE, Failure};

/// `api/src/mailbox/events.ts visibleEvents` for an event `e` under the statement's scope `s`: the addresses asked
/// for or reached (`oneOf`), else every address's events and, for an unrestricted key that asked for them, the
/// workspace's own `message.stored`; a key limited to sender domains sees only the events of mail addressed to them.
macro_rules! visible_event {
    () => {
        concat!(
            "e.workspace_id = credential.workspace_id
        AND CASE WHEN s.boxes IS NOT NULL THEN e.mailbox_id = ANY(s.boxes) WHEN s.is_admin AND $8::bool THEN true ELSE e.mailbox_id IS NOT NULL END
        AND (s.is_admin OR (e.message_id IS NOT NULL AND ",
            addressed_to_domains!("e.message_id"),
            "))"
        )
    };
}

/// `api/src/rituals/version.ts changedBy`'s row for the author `w` of a change: its kind and ID with the name the
/// dashboard shows for it (a member's, a key's in this workspace, an approval's client and profile).
macro_rules! author_json {
    ($who:literal) => {
        concat!(
            "(SELECT jsonb_build_object('kind', w.kind, 'id', w.id,
      'name', CASE w.kind WHEN 'member' THEN (SELECT u.name FROM nightmail_users u WHERE u.id = w.id)
        WHEN 'api_key' THEN (SELECT k.name FROM api_keys k WHERE k.id = w.id AND k.workspace_id = credential.workspace_id)
        WHEN 'mcp' THEN (SELECT g.client_id FROM nightmail_resource_grants g WHERE g.id = w.id) END,
      'profile', CASE WHEN w.kind = 'mcp' THEN (SELECT g.profile FROM nightmail_resource_grants g WHERE g.id = w.id) END)
    FROM ",
            $who,
            " w)"
        )
    };
}

const NO_PARAMS: &[Type] = auth_params!();
const TEXT_PARAM: &[Type] = auth_params!(Type::TEXT);
const UNSUBSCRIBE_PARAMS: &[Type] = &[Type::TEXT, Type::BOOL, Type::TEXT];
const EVENTS_PARAMS: &[Type] = auth_params!(
    Type::INT8,
    Type::INT8,
    Type::TEXT_ARRAY,
    Type::TEXT_ARRAY,
    Type::BOOL
);
const RULE_VERSION_PARAMS: &[Type] = auth_params!(Type::INT4, Type::BOOL, Type::BOOL);

/// getPublicStats (`api/src/analytics/public-stats.ts`): the one row the minute job writes. No key, no parameter.
static GET_PUBLIC_STATS: Statement = Statement::read(
    "read_get_public_stats",
    &[],
    "SELECT stats::text AS stats FROM public_stats WHERE singleton LIMIT 1",
);

/// unsubscribeByLink: the token's record, whether its link may answer on this host (`api/src/domains/link-domains.ts
/// servesWorkspace`) and, only then, what the preference page shows (`api/src/audience/consent.ts linkPreferences`):
/// the address's consent (none for no contact, or a deleted one) and every topic that isn't archived, with the link's
/// own whether archived or not (`api/src/audience/topics.ts topicStates`). No row for an unknown token.
/// Parameters: the token's digest, whether the host is the installation's own (or links are off), the host.
static UNSUBSCRIBE_BY_LINK: Statement = Statement::read(
    "read_unsubscribe_by_link",
    UNSUBSCRIBE_PARAMS,
    "WITH tok AS MATERIALIZED (
  SELECT t.workspace_id, t.email, t.page_url, t.topic_id
  FROM operation_unsubscribe_tokens t WHERE t.token_hash = $1::text LIMIT 1
), served AS MATERIALIZED (
  SELECT ($2::bool
    OR EXISTS (SELECT 1 FROM link_hosts h WHERE h.workspace_id = tok.workspace_id AND h.hostname = $3::text
      AND (h.status = 'active' OR (h.status = 'pending' AND h.custom_hostname_id IS NOT NULL)
        OR (h.status = 'retired' AND h.retired_at > now() - make_interval(days => 30))))
    OR EXISTS (SELECT 1 FROM link_fallback_days f WHERE f.workspace_id = tok.workspace_id AND f.host = $3::text)) AS ok
  FROM tok
), contact AS MATERIALIZED (
  SELECT CASE WHEN c.deleted_at IS NULL THEN c.id END AS id,
    CASE WHEN c.deleted_at IS NULL THEN c.marketing_consent END AS consent
  FROM tok JOIN served ON served.ok
  JOIN audience_contacts c ON c.workspace_id = tok.workspace_id AND c.email = lower(btrim(tok.email))
  LIMIT 1
)
SELECT tok.page_url, tok.topic_id, served.ok AS served, (SELECT contact.consent FROM contact) AS consent,
  CASE WHEN served.ok THEN coalesce((
    SELECT jsonb_agg(jsonb_build_object('id', t.id, 'name', t.name, 'description', t.description,
      'subscribed', coalesce(ct.subscribed, t.subscribed_by_default), 'chosen', ct.topic_id IS NOT NULL,
      'archived', t.archived_at IS NOT NULL) ORDER BY t.id)
    FROM audience_topics t
    LEFT JOIN audience_contact_topics ct ON ct.workspace_id = t.workspace_id AND ct.topic_id = t.id
      AND ct.contact_id = (SELECT contact.id FROM contact)
    WHERE t.workspace_id = tok.workspace_id AND (t.archived_at IS NULL OR t.id = tok.topic_id)
  ), '[]'::jsonb) ELSE '[]'::jsonb END AS topics
FROM tok JOIN served ON true",
);

/// listInboxAppPasswords (`api/src/mailbox/inboxes/passwords.ts`): the inbox's passwords that aren't revoked, oldest
/// first, never their hash. An inbox of another workspace, or none, has none. Parameter: the inbox's ID.
static LIST_INBOX_APP_PASSWORDS: Statement = read_statement_with_deprecation!(
    "read_list_inbox_app_passwords",
    TEXT_PARAM,
    "listInboxAppPasswords",
    "SELECT coalesce((SELECT jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'protocols', to_jsonb(p.protocols),
      'createdAt', p.created_at::text) ORDER BY p.created_at)
    FROM inbox_app_passwords p JOIN inbox_state s ON s.inbox_id = p.inbox_id
    WHERE s.workspace_id = credential.workspace_id AND p.inbox_id = $4::text AND p.revoked_at IS NULL), '[]'::jsonb) AS items
WHERE ",
    mailbox_admin_ok!()
);

/// listInboundEvents without a wait (`api/src/mailbox/routes.ts poll`, `api/src/mailbox/events.ts`).
///
/// `scope` is `mailboxAuth`'s access: an unrestricted full-access key reaches every address, so its `boxes` are the
/// ones asked for (NULL for none asked); a key limited to sender domains reaches the live addresses there, so its
/// `boxes` are those, or the ones asked for among them.
///
/// Without a cursor the answer is the end of the log as the key sees it (`latestCursor`, whatever the types) and no
/// event: TypeScript reads the events after that in a second statement, which this one's snapshot has none of.
/// Parameters: the limit, the cursor, the types, the addresses asked for, whether `message.stored` is one of the types.
static LIST_INBOUND_EVENTS: Statement = read_statement!(
    "read_list_inbound_events",
    EVENTS_PARAMS,
    "WITH scope AS MATERIALIZED (
  SELECT a.is_admin,
    CASE WHEN a.is_admin THEN $7::text[]
      WHEN $7::text[] IS NULL THEN own.boxes
      ELSE ARRAY(SELECT asked.id FROM unnest($7::text[]) asked(id) WHERE asked.id = ANY(own.boxes)) END AS boxes
  FROM (SELECT jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage' AS is_admin) a
  CROSS JOIN LATERAL (
    SELECT CASE WHEN a.is_admin THEN NULL::text[] ELSE ARRAY(
      SELECT b.id FROM mailboxes b
      WHERE b.workspace_id = credential.workspace_id AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp())
        AND ",
    host_in_domains!("b.address"),
    "
      ORDER BY b.id) END AS boxes
  ) own
  WHERE ",
    domain_mail_ok!(),
    "
)
SELECT s.is_admin,
  CASE WHEN $5::bigint IS NULL THEN coalesce((
      SELECT max(e.seq) FROM mailbox_events e
      WHERE ",
    visible_event!(),
    "), 0)::bigint
    ELSE $5::bigint END AS after_seq,
  CASE WHEN $5::bigint IS NULL THEN '[]'::jsonb ELSE coalesce((
    SELECT jsonb_agg(jsonb_build_object('seq', v.seq, 'type', v.type, 'createdAt', v.created_at, 'addressId', v.mailbox_id,
      'threadId', v.thread_id, 'messageId', v.message_id, 'data', v.data, 'fromName', v.from_name,
      'fromAddress', v.from_address, 'subject', v.subject, 'receivedAt', v.received_at) ORDER BY v.seq)
    FROM (
      SELECT e.seq, e.type, e.created_at::text AS created_at, e.mailbox_id, e.thread_id, e.message_id, e.data::text AS data,
        m.from_name, m.from_address, m.subject, m.received_at::text AS received_at
      FROM mailbox_events e
      LEFT JOIN mail_messages m ON e.type IN ('message.received', 'message.junk') AND m.id = e.message_id
        AND m.workspace_id = e.workspace_id
      WHERE ",
    visible_event!(),
    "
        AND e.seq > $5::bigint
        AND e.type = ANY(coalesce($6::text[], ARRAY['message.received', 'message.junk', 'message.stored', 'message.queued', 'message.sent', 'message.delivered', 'message.delayed', 'message.bounced', 'message.complained', 'message.failed', 'thread.updated', 'address.created', 'address.deleted', 'inbox.created', 'inbox.deleted', 'message.held', 'inbox.quota_exceeded']::text[]))
      ORDER BY e.seq LIMIT $4::bigint
    ) v), '[]'::jsonb) END AS items
FROM scope s"
);

/// getRuleVersion without a wait (`api/src/rituals/version.ts poll`): the routing version, the newest endpoint
/// change in the audit trail's last two minutes (not read when only the version is watched) and who made each:
/// `fromVersion` for the save behind a version that is asked for or moved, `fromAudit` for the endpoint change when
/// endpoints are watched. `rule_version` answers with the one TypeScript would have looked up.
/// Parameters: the version the caller has, whether it passed an endpoints mark, whether it passed either.
static GET_RULE_VERSION: Statement = read_statement_rule_version!(
    "read_get_rule_version",
    RULE_VERSION_PARAMS,
    "WITH cur AS MATERIALIZED (
  SELECT coalesce((SELECT st.version FROM mail_routing_state st WHERE st.workspace_id = credential.workspace_id), 0) AS version,
    CASE WHEN NOT $6::bool OR $5::bool THEN (
      SELECT max(a.id)::text FROM audit_events a
      WHERE a.workspace_id = credential.workspace_id AND a.at > now() - interval '2 minutes' AND a.target_type = 'endpoint') END AS endpoint
  WHERE ",
    mailbox_admin_ok!(),
    "
), saved AS (
  SELECT CASE v.actor_type WHEN 'dashboard' THEN 'member' WHEN 'apiKey' THEN 'api_key' WHEN 'mcp' THEN 'mcp' WHEN 'agentToken' THEN 'mcp' END AS kind,
    CASE WHEN v.actor_type = 'dashboard' THEN substr(v.actor_id, 6) ELSE v.actor_id END AS id
  FROM cur JOIN mail_routing_versions v ON v.workspace_id = credential.workspace_id AND v.version = cur.version
  WHERE cur.version <> 0 AND (NOT $6::bool OR ($4::int4 IS NOT NULL AND cur.version <> $4::int4))
  LIMIT 1
), edited AS (
  SELECT CASE e.actor_type WHEN 'member' THEN 'member' WHEN 'api_key' THEN 'api_key' WHEN 'mcp_grant' THEN 'mcp' WHEN 'agent_token' THEN 'mcp' END AS kind,
    CASE WHEN e.actor_type = 'agent_token' THEN (SELECT t.grant_id FROM agent_tokens t WHERE t.id = e.actor_id AND t.workspace_id = credential.workspace_id)
      ELSE e.actor_id END AS id
  FROM cur JOIN audit_events e ON e.workspace_id = credential.workspace_id AND e.id = cur.endpoint::bigint
  WHERE $5::bool AND e.actor_type IN ('member', 'api_key', 'mcp_grant', 'agent_token')
  LIMIT 1
)
SELECT cur.version, cur.endpoint,
  ",
    author_json!("saved"),
    " AS saved_by,
  ",
    author_json!("edited"),
    " AS edited_by
FROM cur"
);

/// getSenderScore (`api/src/standing/sender-score.ts loadStanding(runtime, wid, true)`): the stored standing with
/// what `scoreView` reads beside it, or the display score the background job published for a workspace without one.
/// The standing's timestamps are Postgres's text and its `factors` and `reasons` the text of what is stored.
static GET_SENDER_SCORE: Statement = read_statement!(
    "read_get_sender_score",
    NO_PARAMS,
    "WITH s AS MATERIALIZED (
  SELECT st.* FROM sender_standing st WHERE st.workspace_id = credential.workspace_id AND ",
    inbound_webhook_read_ok!(),
    "
), pc AS MATERIALIZED (
  SELECT c.restore_until, c.restore_cap FROM provider_connections c
  WHERE c.workspace_id = credential.workspace_id AND c.kind = 'shared' AND ",
    inbound_webhook_read_ok!(),
    "
)
SELECT (SELECT jsonb_build_object('phase', s.phase, 'firstRecipients', s.first_recipients, 'calibratedAt', s.calibrated_at::text,
      'score', s.score, 'target', s.target, 'quality', s.quality, 'bandLimit', s.band_limit, 'dailyLimit', s.daily_limit,
      'step', s.step, 'since', s.since::text, 'pauseKind', s.pause_kind, 'marketingHold', s.marketing_hold,
      'releaseUntil', s.release_until::text, 'releasePercent', s.release_percent, 'lastReleaseAt', s.last_release_at::text,
      'lastSelfResumeAt', s.last_self_resume_at::text,
      'strikes', CASE WHEN jsonb_typeof(s.strikes) = 'array' THEN jsonb_array_length(s.strikes) END,
      'strikeUntil', s.strike_until::text, 'version', s.version, 'sequence', s.sequence, 'computedAt', s.computed_at::text)
    FROM s) AS standing,
  (SELECT s.factors::text FROM s) AS factors,
  (SELECT s.reasons::text FROM s) AS reasons,
  coalesce((SELECT jsonb_agg(jsonb_build_object('date', to_char(d.day, 'YYYY-MM-DD'), 'score', round(d.score, 1)) ORDER BY d.day)
    FROM sender_score_daily d
    WHERE d.workspace_id = credential.workspace_id AND d.score IS NOT NULL AND d.day > (now() AT TIME ZONE 'UTC')::date - 14
      AND EXISTS (SELECT FROM s)), '[]'::jsonb) AS history,
  coalesce((SELECT sum(d.accepted) FROM sender_score_daily d
    WHERE d.workspace_id = credential.workspace_id AND d.day > (now() AT TIME ZONE 'UTC')::date - 30
      AND EXISTS (SELECT FROM s)), 0)::int AS last30,
  (SELECT w.send_cap_override FROM workspaces w WHERE w.id = credential.workspace_id) AS override,
  (SELECT w.send_cap_override_expires_at::text FROM workspaces w WHERE w.id = credential.workspace_id) AS override_expires_at,
  coalesce((SELECT w.exempt_hosted_quotas FROM workspaces w WHERE w.id = credential.workspace_id), false) AS exempt,
  (SELECT hosted_minute_cap(credential.workspace_id) FROM s) AS minute_cap,
  (SELECT hosted_pool_pace(credential.workspace_id) FROM s) AS pool_pace,
  (SELECT jsonb_build_object('cap', g.cap, 'used', g.used, 'until', (SELECT s.growth_until::text FROM s))
    FROM hosted_growth(credential.workspace_id) g) AS growth,
  nullif(coalesce((SELECT CASE WHEN s2.phase <> 'graded' THEN 'evaluation' WHEN s2.growth_until > now() THEN 'growth'
      WHEN s2.daily_limit IS NOT NULL OR s2.step NOT IN ('ok', 'notice') THEN 'standing' ELSE '' END
    FROM sender_standing s2 WHERE s2.workspace_id = credential.workspace_id), 'evaluation'), '') AS probation,
  (SELECT pc.restore_until::text FROM pc) AS restore_until,
  (SELECT pc.restore_cap FROM pc) AS restore_cap,
  CASE WHEN NOT EXISTS (SELECT FROM s) THEN (
    SELECT (j.payload -> 'view')::text FROM jobs j
    WHERE j.id = 'sender-display:' || credential.workspace_id AND j.workspace_id = credential.workspace_id
      AND j.type = 'maintenance.senderDisplayScore' AND j.status IN ('pending', 'running', 'failed')
      AND j.payload ->> 'version' = '1') END AS display
WHERE ",
    inbound_webhook_read_ok!()
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GET_PUBLIC_STATS,
        &UNSUBSCRIBE_BY_LINK,
        &LIST_INBOX_APP_PASSWORDS,
        &LIST_INBOUND_EVENTS,
        &GET_RULE_VERSION,
        &GET_SENDER_SCORE,
    ]
}

pub(crate) async fn get_public_stats(
    db: &Database,
    _settings: &Owned,
    shared: &SharedState,
) -> Read {
    // `cachedDashboardRead`: one entry for the installation, kept a minute. A hit reads nothing.
    if let Some(body) = shared.cached_public_stats() {
        return public_answer(Duration::ZERO, vec![stats_cache("hit")], Ok(body));
    }
    let started = Instant::now();
    let rows = db.query(&GET_PUBLIC_STATS, &[]).await;
    let timing = started.elapsed();
    match rows.and_then(|rows| public_stats(rows.first())) {
        Ok(body) => {
            shared.store_public_stats(body.clone());
            public_answer(timing, vec![stats_cache("miss")], Ok(body))
        }
        // Thrown before the header is set, and never kept.
        Err(failure) => public_answer(timing, Vec::new(), Err(failure)),
    }
}

pub(crate) async fn unsubscribe_by_link(
    db: &Database,
    settings: &Owned,
    token: &str,
    host: &str,
    wants_html: bool,
) -> Read {
    let token_hash = auth::digest(token);
    // `servesWorkspace`: with links off, or on the installation's own origins, every link answers.
    let links_off = settings.link_host.is_none() && settings.link_hosts.is_none();
    let own_origin = links_off
        || settings
            .public_url
            .as_deref()
            .and_then(origin_hostname)
            .is_some_and(|own| own == host)
        || settings
            .previous_public_hosts
            .iter()
            .any(|previous| previous == host);
    let started = Instant::now();
    let rows = db
        .query(&UNSUBSCRIBE_BY_LINK, &[&token_hash, &own_origin, &host])
        .await;
    let timing = started.elapsed();
    let link = match rows.and_then(|rows| match rows.as_slice() {
        [] => Ok(None),
        [row] => link_row(row).map(Some),
        _ => Err(Failure::internal()),
    }) {
        Ok(link) => link,
        Err(failure) => return public_answer(timing, Vec::new(), Err(failure)),
    };
    // The campaign's own page, which the confirmation form may continue to. One that isn't a plain https host is
    // TypeScript's to read (`new URL(token.pageUrl)`): nothing was charged or changed here.
    let page = match link.as_ref().and_then(|link| link.page_url.as_deref()) {
        Some(url) => match page_target(url) {
            Some(page) => Some(page),
            None => return Read::Unowned,
        },
        None => None,
    };
    let form_action = page
        .as_ref()
        .map_or_else(String::new, |page| format!(" {}", page.origin));
    let policy = format!(
        "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; form-action 'self'{form_action}; frame-ancestors 'none'; base-uri 'none'"
    );
    let Ok(policy) = HeaderValue::from_str(&policy) else {
        return Read::Unowned;
    };
    let Some(link) = link.filter(|link| link.served) else {
        // `invalidLink` sets its own policy for the page it writes; the JSON error keeps the handler's.
        return if wants_html {
            page_answer(
                timing,
                link_headers(HeaderValue::from_static(INVALID_LINK_POLICY)),
                Some((StatusCode::NOT_FOUND, "NOT_FOUND")),
                unsubscribe_page(
                    "This unsubscribe link isn’t valid",
                    "<p>It may be incomplete or out of date. To stop these emails, use the unsubscribe link in a more recent email from the sender, or ask the sender to remove you.</p>",
                ),
            )
        } else {
            public_answer(
                timing,
                link_headers(policy),
                Err(not_found("Unsubscribe link")),
            )
        };
    };
    let destination = page.as_ref().map_or_else(String::new, |page| {
        format!(
            " After unsubscribing, you’ll continue to {}.",
            escape_text(&page.host)
        )
    });
    page_answer(
        timing,
        link_headers(policy),
        None,
        link_page(&link, &destination),
    )
}

pub(crate) async fn list_inbox_app_passwords(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    run_with_headers(
        db,
        settings,
        key_hash,
        &LIST_INBOX_APP_PASSWORDS,
        &[&id],
        retiring_headers(),
        |key, row| {
            let key_id = row_key_id(row)?;
            auth::require_mailbox_admin(
                key,
                &key_id,
                "Mail client passwords need",
                &CONFIGURATION_READ,
                &CONFIGURATION_READ_WORKSPACE,
            )?;
            app_passwords(present(row, "items")?)
        },
    )
    .await
}

pub(crate) async fn list_inbound_events(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &InboundEventsQuery,
) -> Read {
    // `input.types?.length ? input.types : [...inboundEventTypes]`.
    let types = query.types.as_deref().filter(|types| !types.is_empty());
    // `includeStored` once the statement knows the key is an unrestricted one.
    let with_stored = types.is_some_and(|types| types.iter().any(|kind| kind == "message.stored"));
    run(
        db,
        settings,
        key_hash,
        &LIST_INBOUND_EVENTS,
        &[
            &query.limit,
            &query.after,
            &types,
            &query.address_ids,
            &with_stored,
        ],
        |key, row| {
            let key_id = row_key_id(row)?;
            let origin = settings
                .public_url
                .as_deref()
                .ok_or_else(Failure::internal)?;
            auth::require_domain_mail_read(key, &key_id, origin)?;
            events_page(present(row, "items")?, present(row, "after_seq")?)
        },
    )
    .await
}

pub(crate) async fn get_rule_version(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &RuleVersionQuery,
) -> Read {
    let marked = query.endpoints.is_some();
    let watching = query.after.is_some() || marked;
    run(
        db,
        settings,
        key_hash,
        &GET_RULE_VERSION,
        &[&query.after, &marked, &watching],
        |key, row| {
            auth::require_receiving_admin(key)?;
            let key_id = row_key_id(row)?;
            let endpoint: Option<String> = column(row, "endpoint")?;
            rule_version(
                query,
                &key_id,
                present(row, "version")?,
                endpoint.as_deref(),
                author(row, "saved_by")?,
                author(row, "edited_by")?,
            )
        },
    )
    .await
}

pub(crate) async fn get_sender_score(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    run(
        db,
        settings,
        key_hash,
        &GET_SENDER_SCORE,
        &[],
        |key, row| {
            auth::require_sender_score_read(key)?;
            score_view(&score_row(row)?, clock::unix_ms())
        },
    )
    .await
}

/// A payload column that is never NULL once the key passed the handler's check (the statement's gate is the same test).
fn present<'a, T: tokio_postgres::types::FromSql<'a>>(
    row: &'a Row,
    name: &str,
) -> Result<T, Failure> {
    column::<Option<T>>(row, name)?.ok_or_else(Failure::internal)
}

/// What a statement built, as the type that reads it.
fn stored<T: DeserializeOwned>(value: Value) -> Result<T, Failure> {
    serde_json::from_value(value).map_err(|_| Failure::internal())
}

fn written<T: Serialize + ?Sized>(value: &T) -> Result<String, Failure> {
    serde_json::to_string(value).map_err(|_| Failure::internal())
}

/// Stored JSON as JavaScript writes it back (`js_json`).
fn rewritten(text: &str) -> Result<String, Failure> {
    js_json(text).ok_or_else(Failure::internal)
}

fn put<T: Serialize + ?Sized>(object: &mut Object, name: &str, value: &T) -> Result<(), Failure> {
    object.member(name, value).ok_or_else(Failure::internal)
}

/// A member that is an object written already, or null.
fn put_object(object: &mut Object, name: &str, value: Option<Object>) {
    match value {
        Some(value) => object.raw(name, &value.close()),
        None => object.raw(name, "null"),
    }
}

/// An answer to a request that carries no key: no workspace, so no timing of its own.
fn public_answer(
    timing: Duration,
    headers: Vec<(HeaderName, HeaderValue)>,
    result: Result<String, Failure>,
) -> Read {
    Read::Answered(Box::new(Outcome {
        workspace: None,
        timing,
        etag: None,
        status: None,
        content_type: None,
        headers,
        lease: None,
        result,
    }))
}

/// A recipient page: 200, or the status and the failure code its request line carries.
fn page_answer(
    timing: Duration,
    headers: Vec<(HeaderName, HeaderValue)>,
    status: Option<(StatusCode, &'static str)>,
    page: String,
) -> Read {
    Read::Answered(Box::new(Outcome {
        workspace: None,
        timing,
        etag: None,
        status: status.map(|(code, reason)| (code, Some(reason))),
        content_type: Some("text/html; charset=UTF-8"),
        headers,
        lease: None,
        result: Ok(page),
    }))
}

// ---------- getPublicStats ----------

fn stats_cache(state: &'static str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("x-nightmail-stats-cache"),
        HeaderValue::from_static(state),
    )
}

/// The stored figures as they are, or 503 until the minute job has written them once (retryable, with no Retry-After).
fn public_stats(row: Option<&Row>) -> Result<String, Failure> {
    let Some(row) = row else {
        let mut pending = Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "PUBLIC_STATS_PENDING",
            "Public figures are computed every minute. Try again shortly.",
        );
        pending.retryable = true;
        return Err(pending);
    };
    let stats: String = column(row, "stats")?;
    rewritten(&stats)
}

// ---------- unsubscribeByLink ----------

/// `invalidLink`'s Content-Security-Policy: the page it writes has no form.
const INVALID_LINK_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'";

/// `api/src/recipient-page.ts BASE`.
const PAGE_BASE: &str = "*{box-sizing:border-box}\nbody{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Roboto,Helvetica,Arial,sans-serif;font-size:16px;line-height:24px;color:#171717;background:#f4f4f3;-webkit-font-smoothing:antialiased;-webkit-text-size-adjust:100%}\nmain{max-width:480px;margin:0 auto;padding:12vh 20px 48px}\n.mark{display:block;width:129px;height:12px;margin:0 auto 28px;fill:#171717}\n.card{background:#fff;border:1px solid #e4e4e2;border-radius:12px;padding:32px}\nh1{font-size:22px;line-height:28px;font-weight:600;letter-spacing:-0.01em;margin:0 0 12px;text-wrap:balance}\np{margin:0 0 16px;color:#3d3d3d}p:last-child{margin-bottom:0}\nstrong{font-weight:600;color:#171717;overflow-wrap:anywhere}\na{color:#171717;text-decoration:underline;text-underline-offset:3px;overflow-wrap:anywhere}\n.muted{font-size:14px;line-height:20px;color:#5d5d5d}\nbutton{font:inherit;font-size:15px;line-height:20px;font-weight:600;min-height:44px;padding:11px 20px;border-radius:8px;border:1px solid #111;background:#111;color:#fff;cursor:pointer}\nbutton.secondary{background:transparent;color:#171717;border-color:#d4d4d2}\nbutton:focus-visible,a:focus-visible{outline:2px solid #171717;outline-offset:2px}\n@media (max-width:480px){main{padding-top:40px}.card{padding:24px 20px}button{width:100%}}\n@media (prefers-color-scheme:dark){body{background:#0e0e0e;color:#ededed}.mark{fill:#ededed}.card{background:#181818;border-color:#2a2a2a}p{color:#c7c7c7}strong,h1,a{color:#ededed}.muted{color:#a3a3a3}button{background:#f2f2f2;border-color:#f2f2f2;color:#111}button.secondary{background:transparent;color:#ededed;border-color:#3d3d3d}button:focus-visible,a:focus-visible{outline-color:#ededed}}";

/// `api/src/audience/unsubscribe.ts PAGE_STYLE`.
const PAGE_STYLE: &str = ".card>*+form,.card>*+.topics{margin-top:24px}.card>form+form,.card>.topics+form,.card>form+.topics{padding-top:24px;border-top:1px solid #e4e4e2}\nfieldset{border:0;padding:0;margin:0 0 16px;min-width:0}legend{padding:0;font-weight:600;color:#171717}.hint{margin:4px 0 0}\n.topic{display:flex;gap:12px;align-items:flex-start;min-height:44px;padding:10px 0;cursor:pointer}.topic.off{cursor:default}.topic .name{display:block;font-weight:500;color:#171717;overflow-wrap:anywhere}.topic .muted{display:block}\ninput[type=checkbox]{width:20px;height:20px;margin:2px 0 0;flex:none;accent-color:#111}\n@media (prefers-color-scheme:dark){.card>form+form,.card>.topics+form,.card>form+.topics{border-top-color:#2a2a2a}legend,.topic .name{color:#ededed}input[type=checkbox]{accent-color:#ededed}}";

/// What UNSUBSCRIBE_BY_LINK read of a known token.
struct Link {
    page_url: Option<String>,
    topic_id: Option<String>,
    served: bool,
    consent: Option<String>,
    topics: Vec<Topic>,
}

/// A topic with the address's state of it (`topicStates`).
#[derive(Deserialize)]
struct Topic {
    id: String,
    name: String,
    description: String,
    subscribed: bool,
    chosen: bool,
    archived: bool,
}

fn link_row(row: &Row) -> Result<Link, Failure> {
    Ok(Link {
        page_url: column(row, "page_url")?,
        topic_id: column(row, "topic_id")?,
        served: column(row, "served")?,
        consent: column(row, "consent")?,
        topics: stored(column(row, "topics")?)?,
    })
}

/// The headers the handler sets on every answer about a link, with the policy for this one.
pub(crate) fn link_headers(policy: HeaderValue) -> Vec<(HeaderName, HeaderValue)> {
    vec![
        (
            CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        ),
        (REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
        (
            HeaderName::from_static("x-robots-tag"),
            HeaderValue::from_static("noindex, nofollow"),
        ),
        (CONTENT_SECURITY_POLICY, policy),
    ]
}

/// `new URL(pageUrl)`'s `origin` and `host`.
pub(crate) struct PageTarget {
    pub(crate) origin: String,
    pub(crate) host: String,
}

/// A stored unsubscribe page (`api/src/sending/outbound-content.ts unsubscribePageAllowed`: https, no credentials,
/// no whitespace) as `new URL` reads its origin and host, for the addresses that takes no more than lowercasing and
/// dropping the default port: letters, digits, hyphens and dots, no empty label, none Punycode (`xn--`), a last label
/// that can't be a number (an IPv4 address is rewritten), and a port up to 65535. None for any other.
pub(crate) fn page_target(url: &str) -> Option<PageTarget> {
    let scheme = url.get(..8)?;
    if !scheme.eq_ignore_ascii_case("https://") {
        return None;
    }
    let rest = url.get(8..)?;
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let authority = rest.get(..end)?;
    let (name, port) = match authority.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (authority, None),
    };
    let name = name.to_ascii_lowercase();
    let plain = |label: &str| {
        !label.is_empty()
            && !label.starts_with("xn--")
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    if !name.split('.').all(plain) {
        return None;
    }
    let last = name.rsplit('.').next()?;
    if last.starts_with(|first: char| first.is_ascii_digit()) {
        return None;
    }
    let port = match port {
        None | Some("") => None,
        Some(digits) if digits.len() <= 5 && digits.bytes().all(|byte| byte.is_ascii_digit()) => {
            let port: u32 = digits.parse().ok()?;
            if port > 65_535 {
                return None;
            }
            (port != 443).then_some(port)
        }
        Some(_) => return None,
    };
    let host = match port {
        Some(port) => format!("{name}:{port}"),
        None => name,
    };
    Some(PageTarget {
        origin: format!("https://{host}"),
        host,
    })
}

/// `escapeText` and `escapeTitle`: `&`, `<`, `>`, `"` and `'` as their decimal references.
pub(crate) fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&#38;"),
            '<' => out.push_str("&#60;"),
            '>' => out.push_str("&#62;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// `recipientPage(title, body, { wordmark: false, style: PAGE_STYLE })`: `body` is markup already.
pub(crate) fn unsubscribe_page(title: &str, body: &str) -> String {
    let heading = escape_text(title);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light dark\"><title>{heading}</title><style>{PAGE_BASE}{PAGE_STYLE}</style></head><body><main><div class=\"card\"><h1>{heading}</h1>{body}</div></main></body></html>"
    )
}

fn button(label: &str, secondary: bool) -> String {
    let class = if secondary {
        " class=\"secondary\""
    } else {
        ""
    };
    format!("<button type=\"submit\"{class}>{label}</button>")
}

/// The page a GET answers with for a link that is served: the plain confirmation for a workspace without topics on a
/// link without one, else the preference page. `destination` is the sentence about the campaign's own page, or empty.
fn link_page(link: &Link, destination: &str) -> String {
    let (title, body) = link_view(link, destination);
    unsubscribe_page(title, &body)
}

/// `link_page`'s title and body.
fn link_view(link: &Link, destination: &str) -> (&'static str, String) {
    // `linkPreferences`: the link's own topic, archived or not, and the topics that aren't archived.
    let linked = link
        .topic_id
        .as_deref()
        .and_then(|id| link.topics.iter().find(|topic| topic.id == id));
    let topics: Vec<&Topic> = link.topics.iter().filter(|topic| !topic.archived).collect();
    if linked.is_none() && topics.is_empty() {
        let body = format!(
            "<p>You will no longer receive marketing emails from this sender.{destination}</p><form method=\"post\"><input type=\"hidden\" name=\"confirm\" value=\"footer\">{}</form>",
            button("Unsubscribe", false)
        );
        return ("Unsubscribe from marketing emails?", body);
    }
    (
        "Email preferences",
        preferences_body(link.consent.as_deref(), &topics, linked, destination),
    )
}

/// `preferencesBody`: the link's own topic first, then the topics the address still gets or left, then everything.
fn preferences_body(
    consent: Option<&str>,
    topics: &[&Topic],
    linked: Option<&Topic>,
    destination: &str,
) -> String {
    if consent == Some("unsubscribed") {
        return "<p>You’re unsubscribed from all marketing emails from this sender, so you don’t get any of these. To get them again, ask the sender.</p>".to_owned();
    }
    let listed: Vec<&Topic> = if consent == Some("subscribed") {
        topics
            .iter()
            .copied()
            .filter(|topic| topic.subscribed || topic.chosen)
            .collect()
    } else {
        Vec::new()
    };
    let current = listed.iter().any(|topic| topic.subscribed);
    let mut out = String::new();
    if let Some(linked) = linked {
        let name = escape_text(&linked.name);
        if linked.subscribed {
            out.push_str(&format!(
                "<form method=\"post\"><input type=\"hidden\" name=\"confirm\" value=\"footer\"><p>Stop receiving {name} emails from this sender. Their other emails don’t change.{destination}</p>{}</form>",
                button(&format!("Unsubscribe from {name}"), false)
            ));
        } else if !listed.iter().any(|topic| topic.id == linked.id) {
            out.push_str(&format!(
                "<p>You’ve unsubscribed from {name} emails. To get them again, ask the sender.</p>"
            ));
        }
    }
    let choices = !listed.is_empty();
    if choices {
        out.push_str(if current {
            "<form method=\"post\"><input type=\"hidden\" name=\"preferences\" value=\"save\">"
        } else {
            "<div class=\"topics\">"
        });
        out.push_str("\n    <fieldset><legend>Your topics</legend>");
        if current {
            out.push_str("<p class=\"muted hint\">Clear any you no longer want, then save.</p>");
        }
        for topic in &listed {
            if topic.subscribed {
                let id = escape_text(&topic.id);
                out.push_str(&format!(
                    "<input type=\"hidden\" name=\"shown\" value=\"{id}\"><label class=\"topic\"><input type=\"checkbox\" name=\"topic\" value=\"{id}\" checked>{}</label>",
                    topic_text(topic, None)
                ));
            } else {
                out.push_str(&format!(
                    "<div class=\"topic off\"><input type=\"checkbox\" disabled aria-label=\"{}: unsubscribed\">{}</div>",
                    escape_text(&topic.name),
                    topic_text(
                        topic,
                        Some("You’ve unsubscribed from this. To get it again, ask the sender.")
                    )
                ));
            }
        }
        out.push_str("\n    </fieldset>");
        if current {
            out.push_str(&button("Save", false));
            out.push_str("</form>");
        } else {
            out.push_str("</div>");
        }
    }
    if linked.is_some() {
        out.push_str(&format!(
            "<form method=\"post\"><input type=\"hidden\" name=\"preferences\" value=\"all\"><p class=\"muted\">Or stop all marketing emails from this sender.</p>{}</form>",
            button("Unsubscribe from all", true)
        ));
    } else {
        out.push_str(&format!(
            "<form method=\"post\"><input type=\"hidden\" name=\"confirm\" value=\"footer\"><p class=\"muted\">Or stop all marketing emails from this sender.{destination}</p>{}</form>",
            button("Unsubscribe from all", choices)
        ));
    }
    out
}

fn topic_text(topic: &Topic, note: Option<&str>) -> String {
    let mut out = format!(
        "<span><span class=\"name\">{}</span>",
        escape_text(&topic.name)
    );
    if !topic.description.is_empty() {
        out.push_str(&format!(
            "<span class=\"muted\">{}</span>",
            escape_text(&topic.description)
        ));
    }
    if let Some(note) = note {
        out.push_str(&format!("<span class=\"muted\">{note}</span>"));
    }
    out.push_str("</span>");
    out
}

// ---------- listInboxAppPasswords ----------

/// `api/src/docs/deprecation.ts noticeResponse` for listInboxAppPasswords, on every answer: deprecated from
/// 2026-11-27T00:00:00Z, removed after 2027-02-25T23:59:59Z, replaced by listAppPasswords.
pub(crate) fn retiring_headers_for(link_value: &'static str) -> Vec<(HeaderName, HeaderValue)> {
    vec![
        (
            HeaderName::from_static("deprecation"),
            HeaderValue::from_static("@1795737600"),
        ),
        (
            HeaderName::from_static("sunset"),
            HeaderValue::from_static("Thu, 25 Feb 2027 23:59:59 GMT"),
        ),
        (LINK, HeaderValue::from_static(link_value)),
    ]
}

fn retiring_headers() -> Vec<(HeaderName, HeaderValue)> {
    retiring_headers_for("</docs/operations/listAppPasswords.md>; rel=\"successor-version\"")
}

/// An app password as the route selects it: `createdAt` is Postgres's text.
#[derive(Deserialize, Serialize)]
struct AppPassword {
    id: String,
    name: String,
    protocols: Vec<String>,
    #[serde(rename = "createdAt")]
    created_at: String,
}

fn app_passwords(items: Value) -> Result<String, Failure> {
    let passwords: Vec<AppPassword> = stored(items)?;
    Ok(format!("{{\"data\":{}}}", written(&passwords)?))
}

// ---------- listInboundEvents ----------

/// An event as LIST_INBOUND_EVENTS reads it, with its message's sender, subject and arrival for received mail.
/// `data` is the text of the stored value; the times are Postgres's text.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEvent {
    seq: i64,
    #[serde(rename = "type")]
    kind: String,
    created_at: String,
    address_id: Option<String>,
    thread_id: Option<String>,
    message_id: Option<String>,
    data: String,
    from_name: Option<String>,
    from_address: Option<String>,
    subject: Option<String>,
    received_at: Option<String>,
}

/// `eventView`.
fn event_json(event: &RawEvent) -> Result<String, Failure> {
    let mut object = Object::open();
    put(&mut object, "id", &format!("mev_{}", event.seq))?;
    put(&mut object, "cursor", &event.seq.to_string())?;
    put(&mut object, "type", &event.kind)?;
    put(&mut object, "createdAt", &iso_any(&event.created_at)?)?;
    put(&mut object, "addressId", &event.address_id)?;
    put(&mut object, "threadId", &event.thread_id)?;
    put(&mut object, "messageId", &event.message_id)?;
    object.raw("data", &rewritten(&event.data)?);
    let message = match (&event.subject, &event.received_at) {
        (Some(subject), Some(received_at)) => {
            let mut from = Object::open();
            put(&mut from, "name", &event.from_name)?;
            put(
                &mut from,
                "address",
                event.from_address.as_deref().unwrap_or(""),
            )?;
            let mut message = Object::open();
            message.raw("from", &from.close());
            put(&mut message, "subject", subject)?;
            put(&mut message, "receivedAt", &iso_any(received_at)?)?;
            Some(message)
        }
        _ => None,
    };
    put_object(&mut object, "message", message);
    Ok(object.close())
}

/// `{ data, cursor }`: the cursor is the last event's, or where the read started when there is none.
fn events_page(items: Value, after: i64) -> Result<String, Failure> {
    let events: Vec<RawEvent> = stored(items)?;
    let cursor = events.last().map_or(after, |last| last.seq);
    let mut out = String::from(r#"{"data":["#);
    for (position, event) in events.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&event_json(event)?);
    }
    out.push_str(r#"],"cursor":""#);
    out.push_str(&cursor.to_string());
    out.push_str("\"}");
    Ok(out)
}

// ---------- getRuleVersion ----------

/// `changedBy`'s row: who a change came from, with the name the dashboard shows.
#[derive(Deserialize)]
struct Author {
    kind: Option<String>,
    id: Option<String>,
    name: Option<String>,
    profile: Option<String>,
}

fn author(row: &Row, name: &str) -> Result<Option<Author>, Failure> {
    column::<Option<Value>>(row, name)?.map(stored).transpose()
}

/// ECMAScript's WhiteSpace and LineTerminator, which `String.prototype.trim` removes.
fn js_space(ch: char) -> bool {
    matches!(
        ch,
        '\u{9}'..='\u{d}'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

/// `changedBy`: nobody for a change whose author has no kind TypeScript names. An MCP client is shown as Settings
/// shows it (`clientLabel`), anyone else by their trimmed name, with the approval's profile label after it; `self`
/// is this key's own change.
fn actor_json(author: Option<Author>, key_id: &str) -> Result<String, Failure> {
    let Some(author) = author else {
        return Ok("null".to_owned());
    };
    let Some(kind) = author.kind else {
        return Ok("null".to_owned());
    };
    let name = match author.name.as_deref() {
        Some(name) if kind == "mcp" => Some(client_label(Some(name))),
        Some(name) => Some(name.trim_matches(js_space).to_owned()),
        None => None,
    }
    .filter(|name| !name.is_empty());
    let shown = match (name, author.profile) {
        (Some(name), Some(profile)) if !profile.is_empty() => Some(format!("{name} · {profile}")),
        (name, _) => name,
    };
    let own = kind == "api_key" && author.id.as_deref() == Some(key_id);
    let mut object = Object::open();
    put(&mut object, "type", &kind)?;
    put(&mut object, "name", &shown)?;
    put(&mut object, "self", &own)?;
    Ok(object.close())
}

/// `poll`'s answer on its first read. `saved` made the current version and `edited` the newest endpoint change:
/// the first read names who saved the version, a moved version its save, else a moved endpoints mark its change.
fn rule_version(
    query: &RuleVersionQuery,
    key_id: &str,
    version: i32,
    endpoint: Option<&str>,
    saved: Option<Author>,
    edited: Option<Author>,
) -> Result<String, Failure> {
    let watching = query.after.is_some() || query.endpoints.is_some();
    let mark = query.endpoints.unwrap_or(0);
    let latest = match endpoint {
        Some(id) => id.parse::<u64>().map_err(|_| Failure::internal())?,
        None => 0,
    };
    let version_moved = query.after.is_some_and(|after| after != version);
    let endpoint_moved = query.endpoints.is_some() && latest > mark;
    let author = if !watching || version_moved {
        saved.filter(|_| version != 0)
    } else if endpoint_moved {
        edited
    } else {
        None
    };
    let mut object = Object::open();
    put(&mut object, "version", &version)?;
    put(&mut object, "endpoints", &latest.max(mark).to_string())?;
    put(&mut object, "changed", &(version_moved || endpoint_moved))?;
    object.raw("actor", &actor_json(author, key_id)?);
    Ok(object.close())
}

// ---------- getSenderScore ----------

/// `EVALUATION.recipients` (`api/src/standing-model.ts`).
const EVALUATION_RECIPIENTS: i64 = 500;
/// `EVALUATION.waitMinutes + JOB_MINUTES`: the latest the first grade comes after the evaluation's last recipient.
const GRADED_BY_MS: i64 = (60 + 10) * 60_000;
const DAY_MS: i64 = 86_400_000;
/// `GRADE_BANDS`.
const GRADE_BANDS: [(&str, i64); 6] = [
    ("A+", 95),
    ("A", 90),
    ("B", 80),
    ("C", 70),
    ("D", 60),
    ("F", 0),
];
/// `PACE.uncappedFloor`, which is `burstFor(null)`.
const UNCAPPED_PACE: i64 = 500;

/// `EMPTY_DISPLAY` up to its `computedAt`: the score of a workspace with no standing and no published display
/// score, `displayScoreView([], [], …)` (nothing measured, so the prior of 60 and every factor neutral).
const EMPTY_DISPLAY: &str = r#"{"state":"warmup","emails":{"firstEmails":0,"last30Days":0},"needed":500,"calibratedAt":null,"gradedBy":null,"score":null,"grade":null,"target":60,"raw":60,"band":null,"next":null,"factors":[{"key":"complaints","label":"Complaints","weight":30,"value":null,"score":null,"points":null,"source":"neutral","basis":"Spam complaints ÷ delivered emails. 0.3% is the line mailbox providers enforce."},{"key":"content","label":"Spam screen","weight":20,"value":null,"score":null,"points":null,"source":"neutral","basis":"Emails the content screen rejected as spam ÷ emails it screened. Neutral when the workspace is not screened."},{"key":"bounces","label":"Bounces","weight":15,"value":null,"score":null,"points":null,"source":"neutral","basis":"Hard bounces to known recipients ÷ accepted emails to them. Mail sent through the API counts as known."},{"key":"hygiene","label":"List quality","weight":15,"value":null,"score":null,"points":null,"source":"neutral","basis":"Campaign mail only: hard bounces of first sends plus campaign emails to suppressed addresses ÷ those emails. First sends are expected to bounce more. Neutral without campaign mail."},{"key":"auth","label":"Authentication","weight":10,"value":null,"score":null,"points":null,"source":"neutral","basis":"By sending volume: DKIM signing 40%, a verified custom MAIL FROM (aligned SPF) 30%, DMARC enforcing 30% (p=none 15%). Neutral without verified domains."},{"key":"engagement","label":"Engagement","weight":10,"value":null,"score":null,"points":null,"source":"neutral","basis":"Marketing unsubscribes ÷ delivered marketing email, lifted up to 10 points by tracked clicks. Opens are ignored. Neutral without marketing mail."}],"history":[],"limit":null,"standing":null,"computedAt":"#;

/// `sender_standing` as GET_SENDER_SCORE reads it (`Stored`): `strikes` is how many there are.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Standing {
    phase: String,
    first_recipients: i64,
    calibrated_at: Option<String>,
    score: Option<f64>,
    target: f64,
    quality: f64,
    band_limit: Option<i64>,
    daily_limit: Option<i64>,
    step: String,
    since: String,
    pause_kind: Option<String>,
    marketing_hold: bool,
    release_until: Option<String>,
    release_percent: Option<i64>,
    last_release_at: Option<String>,
    last_self_resume_at: Option<String>,
    strikes: Option<i64>,
    strike_until: Option<String>,
    version: i64,
    sequence: i64,
    computed_at: Option<String>,
}

/// A day of the published score.
#[derive(Deserialize)]
struct ScoreDay {
    date: String,
    score: f64,
}

/// `hosted_growth` with the standing's `growth_until`.
#[derive(Deserialize)]
struct Growth {
    cap: i64,
    used: i64,
    until: Option<String>,
}

/// `loadStanding`'s row, as far as `scoreView` reads it.
struct ScoreRow {
    standing: Option<Standing>,
    factors: Option<String>,
    reasons: Option<String>,
    history: Vec<ScoreDay>,
    last30: i64,
    override_cap: Option<i64>,
    override_expires_at: Option<String>,
    exempt: bool,
    minute_cap: Option<i64>,
    pool_pace: Option<i64>,
    growth: Option<Growth>,
    probation: Option<String>,
    restore_until: Option<String>,
    restore_cap: Option<i64>,
    display: Option<String>,
}

fn score_row(row: &Row) -> Result<ScoreRow, Failure> {
    let whole = |name: &str| -> Result<Option<i64>, Failure> {
        Ok(column::<Option<i32>>(row, name)?.map(i64::from))
    };
    Ok(ScoreRow {
        standing: column::<Option<Value>>(row, "standing")?
            .map(stored)
            .transpose()?,
        factors: column(row, "factors")?,
        reasons: column(row, "reasons")?,
        history: stored(present(row, "history")?)?,
        last30: whole("last30")?.ok_or_else(Failure::internal)?,
        override_cap: whole("override")?,
        override_expires_at: column(row, "override_expires_at")?,
        exempt: present(row, "exempt")?,
        minute_cap: whole("minute_cap")?,
        pool_pace: whole("pool_pace")?,
        growth: column::<Option<Value>>(row, "growth")?
            .map(stored)
            .transpose()?,
        probation: column(row, "probation")?,
        restore_until: column(row, "restore_until")?,
        restore_cap: whole("restore_cap")?,
        display: column(row, "display")?,
    })
}

/// `Date.parse` of a stored time.
fn time_ms(text: &str) -> Result<i64, Failure> {
    clock::ms_from_iso(text).ok_or_else(Failure::internal)
}

/// `new Date(ms).toISOString()`.
fn iso_ms(ms: i64) -> Result<String, Failure> {
    clock::iso(ms).ok_or_else(Failure::internal)
}

/// Whether a stored time, if there is one, is still ahead.
fn ahead(text: Option<&str>, now_ms: i64) -> Result<bool, Failure> {
    match text {
        Some(text) => Ok(time_ms(text)? > now_ms),
        None => Ok(false),
    }
}

/// `Math.round`: the nearest integer, a half toward positive infinity.
fn js_round(value: f64) -> f64 {
    let floor = value.floor();
    if value - floor >= 0.5 {
        floor + 1.0
    } else {
        floor
    }
}

/// `round(v)`: one decimal.
fn round1(value: f64) -> f64 {
    js_round(value * 10.0) / 10.0
}

/// A score as JavaScript writes it: 60, not 60.0.
fn number(value: f64) -> Result<String, Failure> {
    if !value.is_finite() {
        return Err(Failure::internal());
    }
    if value == 0.0 {
        return Ok("0".to_owned());
    }
    if value.fract() == 0.0 && value.abs() < 1e15 {
        return Ok(format!("{value:.0}"));
    }
    written(&value)
}

/// `burstFor`: recipients a minute for a daily limit, or the uncapped floor without one.
fn burst_for(limit: Option<i64>) -> i64 {
    limit.map_or(UNCAPPED_PACE, |limit| limit.div_euclid(20).clamp(50, 500))
}

/// `nextBand`: the floor and daily limit (none in good standing) of the next band up, or none above the last.
fn next_band(score: f64) -> Option<(i64, Option<i64>)> {
    if score < 65.0 {
        Some((65, Some(200)))
    } else if score < 70.0 {
        Some((70, Some(500)))
    } else if score < 75.0 {
        Some((75, None))
    } else {
        None
    }
}

/// `Math.ceil(limit * 0.1)`, in JavaScript's own arithmetic.
fn tenth(limit: i64) -> i64 {
    ((limit as f64) * 0.1).ceil() as i64
}

/// `selfService`: what an owner may release now.
fn self_service(standing: &Standing, strikes: i64, now_ms: i64) -> Result<String, Failure> {
    let later = |from: Option<&str>, days: i64| -> Result<Option<String>, Failure> {
        let Some(from) = from else {
            return Ok(None);
        };
        let at = time_ms(from)? + days * DAY_MS;
        if at > now_ms {
            iso_ms(at).map(Some)
        } else {
            Ok(None)
        }
    };
    let (available, action, reason, available_at): (
        bool,
        Option<&str>,
        Option<&str>,
        Option<String>,
    ) = match standing.step.as_str() {
        "restrict" => {
            let released = standing.release_percent.is_some_and(|percent| percent != 0)
                && ahead(standing.release_until.as_deref(), now_ms)?;
            if released {
                (
                    false,
                    None,
                    Some("Marketing is already released at a reduced allowance."),
                    None,
                )
            } else {
                let started = later(Some(standing.since.as_str()), 1)?;
                let early = started.is_some();
                let wait = match started {
                    Some(at) => Some(at),
                    None => later(standing.last_release_at.as_deref(), 14)?,
                };
                match wait {
                    Some(at) => (
                        false,
                        Some("release_marketing"),
                        Some(if early {
                            "A restrict can be released 24 hours after it started."
                        } else {
                            "A restrict can be released once every 14 days; a second one needs a review."
                        }),
                        Some(at),
                    ),
                    None => (true, Some("release_marketing"), None, None),
                }
            }
        }
        "pause" => {
            if standing.pause_kind.as_deref() != Some("bounce") {
                (
                    false,
                    None,
                    Some("This pause needs a review: ask for one from the dashboard."),
                    None,
                )
            } else if strikes >= 3 {
                (
                    false,
                    None,
                    Some("A third pause in 90 days needs a review."),
                    None,
                )
            } else {
                match later(standing.last_self_resume_at.as_deref(), 30)? {
                    Some(at) => (
                        false,
                        Some("resume_sending"),
                        Some(
                            "Sending can be resumed by an owner once every 30 days; this one needs a review.",
                        ),
                        Some(at),
                    ),
                    None => (true, Some("resume_sending"), None, None),
                }
            }
        }
        _ => (false, None, None, None),
    };
    let mut object = Object::open();
    put(&mut object, "available", &available)?;
    put(&mut object, "action", &action)?;
    put(&mut object, "reason", &reason)?;
    put(&mut object, "availableAt", &available_at)?;
    Ok(object.close())
}

/// `scoreView`: the stored standing as the API answers with it, or for a workspace without one the display score
/// the background job published, or the empty one computed now.
fn score_view(row: &ScoreRow, now_ms: i64) -> Result<String, Failure> {
    let Some(standing) = &row.standing else {
        return match row.display.as_deref() {
            // A stored JSON null is no display score (`row.display ?? …`).
            Some(view) if view != "null" => rewritten(view),
            _ => Ok(format!("{EMPTY_DISPLAY}{}}}", written(&iso_ms(now_ms)?)?)),
        };
    };
    let factors = rewritten(row.factors.as_deref().ok_or_else(Failure::internal)?)?;
    let reasons = rewritten(row.reasons.as_deref().ok_or_else(Failure::internal)?)?;
    // `s.strikes.length` of anything but an array is no number.
    let strikes = standing.strikes.ok_or_else(Failure::internal)?;

    let score = match standing.score {
        Some(score) if standing.phase == "graded" => Some(round1(score)),
        _ => None,
    };
    let override_active = match (row.override_cap, row.override_expires_at.as_deref()) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(_), Some(expires)) => time_ms(expires)? > now_ms,
    };
    // As admission computes it: the override or the score's limit (none in good standing, or exempt); a resume
    // caps it, with or without one, unless the workspace is exempt.
    let base = if override_active {
        row.override_cap
    } else if row.exempt {
        None
    } else {
        standing.daily_limit
    };
    let restoring = (base.is_some() || !row.exempt)
        && ahead(row.restore_until.as_deref(), now_ms)?
        && row
            .restore_cap
            .is_some_and(|cap| cap != 0 && base.is_none_or(|base| cap < base));
    let restore = match (row.restore_cap, row.restore_until.as_deref()) {
        (Some(cap), Some(until)) if restoring => Some((cap, iso_any(until)?)),
        _ => None,
    };
    let daily = restore.as_ref().map(|(cap, _)| *cap).or(base);
    let per_minute = row.minute_cap.unwrap_or_else(|| burst_for(daily));
    let up = if override_active || row.exempt {
        None
    } else {
        score.and_then(next_band)
    };
    let growth = row
        .growth
        .as_ref()
        .filter(|growth| growth.cap < per_minute * 60);
    let releasing = ahead(standing.release_until.as_deref(), now_ms)?
        && standing.release_percent.is_some_and(|percent| percent != 0);
    let release = match (standing.release_percent, standing.release_until.as_deref()) {
        (Some(percent), Some(until)) if releasing => Some((percent, iso_any(until)?)),
        _ => None,
    };

    let mut limit = Object::open();
    put(&mut limit, "daily", &daily)?;
    put(&mut limit, "unlimited", &daily.is_none())?;
    let source = if override_active {
        "override"
    } else if row.exempt {
        "exempt"
    } else if score.is_none() {
        "calibrating"
    } else {
        "score"
    };
    put(&mut limit, "source", source)?;
    put(
        &mut limit,
        "band",
        &standing.band_limit.unwrap_or(per_minute * 1440),
    )?;
    let next = match up {
        Some((floor, cap)) => {
            let mut next = Object::open();
            let pace = row.pool_pace.unwrap_or(UNCAPPED_PACE);
            put(&mut next, "limit", &cap.unwrap_or(pace * 1440))?;
            put(&mut next, "atScore", &floor)?;
            put(&mut next, "unlimited", &cap.is_none())?;
            Some(next)
        }
        None => None,
    };
    put_object(&mut limit, "next", next);
    let overridden = match row.override_cap {
        Some(cap) if override_active => {
            let mut overridden = Object::open();
            put(&mut overridden, "daily", &cap)?;
            put(
                &mut overridden,
                "expiresAt",
                &iso_any_opt(row.override_expires_at.as_deref())?,
            )?;
            Some(overridden)
        }
        _ => None,
    };
    put_object(&mut limit, "override", overridden);
    let restored = match &restore {
        Some((cap, until)) => {
            let mut restored = Object::open();
            put(&mut restored, "daily", cap)?;
            put(&mut restored, "until", until)?;
            Some(restored)
        }
        None => None,
    };
    put_object(&mut limit, "restore", restored);
    let strike_cap_until = if ahead(standing.strike_until.as_deref(), now_ms)? {
        iso_any_opt(standing.strike_until.as_deref())?
    } else {
        None
    };
    put(&mut limit, "strikeCapUntil", &strike_cap_until)?;
    let growing = match growth {
        Some(growth) => {
            let mut growing = Object::open();
            put(&mut growing, "hourly", &growth.cap)?;
            put(&mut growing, "used", &growth.used.min(growth.cap))?;
            put(
                &mut growing,
                "until",
                &iso_any_opt(growth.until.as_deref())?,
            )?;
            Some(growing)
        }
        None => None,
    };
    put_object(&mut limit, "growth", growing);
    put(&mut limit, "perMinute", &per_minute)?;
    let marketing_per_hour = daily.map_or(per_minute * 60, |daily| daily.div_euclid(4).max(25));
    put(&mut limit, "marketingPerHour", &marketing_per_hour)?;
    let reserve = match daily {
        None => 0,
        Some(daily) if override_active => tenth(daily),
        // `reserveFor(daily, evaluating)`.
        Some(_) if standing.phase != "graded" => 0,
        Some(daily) => daily.min(100).max(tenth(daily)),
    };
    put(&mut limit, "transactionalReserve", &reserve)?;

    let mut state = Object::open();
    put(&mut state, "step", &standing.step)?;
    state.raw("reasons", &reasons);
    put(&mut state, "since", &iso_any(&standing.since)?)?;
    let pause_kind = standing
        .pause_kind
        .as_deref()
        .filter(|_| standing.step == "pause");
    put(&mut state, "pauseKind", &pause_kind)?;
    // `stepRank(step) >= stepRank('restrict')`.
    let held = matches!(standing.step.as_str(), "restrict" | "pause");
    put(
        &mut state,
        "marketingHeld",
        &((held && release.is_none()) || standing.marketing_hold),
    )?;
    let released = match &release {
        Some((percent, until)) => {
            let mut released = Object::open();
            put(&mut released, "percent", percent)?;
            put(&mut released, "until", until)?;
            Some(released)
        }
        None => None,
    };
    put_object(&mut state, "marketingRelease", released);
    put(&mut state, "strikes", &strikes)?;
    state.raw("selfService", &self_service(standing, strikes, now_ms)?);
    put(&mut state, "version", &standing.version)?;
    put(&mut state, "sequence", &standing.sequence)?;
    put(&mut state, "probation", &row.probation)?;

    let mut view = Object::open();
    put(
        &mut view,
        "state",
        if score.is_none() { "warmup" } else { "graded" },
    )?;
    let mut emails = Object::open();
    put(
        &mut emails,
        "firstEmails",
        &standing.first_recipients.min(EVALUATION_RECIPIENTS),
    )?;
    put(&mut emails, "last30Days", &row.last30)?;
    view.raw("emails", &emails.close());
    put(&mut view, "needed", &EVALUATION_RECIPIENTS)?;
    put(
        &mut view,
        "calibratedAt",
        &iso_any_opt(standing.calibrated_at.as_deref())?,
    )?;
    let graded_by = match standing.calibrated_at.as_deref() {
        Some(at) if standing.phase == "calibrating" => Some(iso_ms(time_ms(at)? + GRADED_BY_MS)?),
        _ => None,
    };
    put(&mut view, "gradedBy", &graded_by)?;
    // `grades(score)`: the score's band, and the one above it.
    let band = match score {
        Some(score) => {
            let index = GRADE_BANDS
                .iter()
                .position(|(_, floor)| score >= *floor as f64)
                .ok_or_else(Failure::internal)?;
            let above = index
                .checked_sub(1)
                .and_then(|above| GRADE_BANDS.get(above));
            let (grade, floor) = GRADE_BANDS.get(index).ok_or_else(Failure::internal)?;
            Some((number(score)?, *grade, *floor, above))
        }
        None => None,
    };
    match &band {
        Some((score, grade, _, _)) => {
            view.raw("score", score);
            put(&mut view, "grade", grade)?;
        }
        None => {
            view.raw("score", "null");
            view.raw("grade", "null");
        }
    }
    view.raw("target", &number(round1(standing.target))?);
    view.raw("raw", &number(round1(standing.quality))?);
    match band {
        Some((_, _, floor, above)) => {
            let mut range = Object::open();
            put(&mut range, "min", &floor)?;
            put(&mut range, "max", &above.map_or(100, |(_, floor)| *floor))?;
            view.raw("band", &range.close());
            let next = match above {
                Some((grade, floor)) => {
                    let mut next = Object::open();
                    put(&mut next, "grade", grade)?;
                    put(&mut next, "at", floor)?;
                    Some(next)
                }
                None => None,
            };
            put_object(&mut view, "next", next);
        }
        None => {
            view.raw("band", "null");
            view.raw("next", "null");
        }
    }
    view.raw("factors", &factors);
    let mut history = String::from("[");
    for (position, day) in row.history.iter().enumerate() {
        if position > 0 {
            history.push(',');
        }
        let mut entry = Object::open();
        put(&mut entry, "date", &day.date)?;
        entry.raw("score", &number(day.score)?);
        history.push_str(&entry.close());
    }
    history.push(']');
    view.raw("history", &history);
    view.raw("limit", &limit.close());
    view.raw("standing", &state.close());
    let computed_at = match iso_any_opt(standing.computed_at.as_deref())? {
        Some(at) => at,
        None => iso_ms(now_ms)?,
    };
    put(&mut view, "computedAt", &computed_at)?;
    Ok(view.close())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn every_statement_is_named_for_its_read() {
        let names: Vec<&str> = statements()
            .iter()
            .map(|statement| statement.name)
            .collect();
        assert_eq!(
            names,
            [
                "read_get_public_stats",
                "read_unsubscribe_by_link",
                "read_list_inbox_app_passwords",
                "read_list_inbound_events",
                "read_get_rule_version",
                "read_get_sender_score",
            ]
        );
        // The two public reads take no key: nothing of the key statement is in them.
        for statement in [&GET_PUBLIC_STATS, &UNSUBSCRIBE_BY_LINK] {
            assert!(!statement.sql.contains("api_keys"), "{}", statement.name);
            assert!(
                !statement.sql.contains("api_request_budgets"),
                "{}",
                statement.name
            );
        }
        // An app password's hash is never read.
        assert!(!LIST_INBOX_APP_PASSWORDS.sql.contains("p.hash"));
    }

    #[test]
    fn public_figures_wait_for_the_first_minute() {
        let pending = public_stats(None).unwrap_err();
        assert_eq!(pending.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(pending.code, "PUBLIC_STATS_PENDING");
        assert_eq!(
            pending.message,
            "Public figures are computed every minute. Try again shortly."
        );
        assert!(pending.retryable);
        assert_eq!(pending.retry_after, None);
        assert!(pending.known);
    }

    #[test]
    fn a_page_url_is_read_as_new_url_reads_it() {
        // `[url, new URL(url).origin, new URL(url).host]`, from Node.
        for (url, origin, host) in [
            (
                "https://Example.COM/unsub?x=1",
                "https://example.com",
                "example.com",
            ),
            (
                "https://example.com:443/a",
                "https://example.com",
                "example.com",
            ),
            (
                "https://example.com:8443",
                "https://example.com:8443",
                "example.com:8443",
            ),
            (
                "https://example.com:0443/",
                "https://example.com",
                "example.com",
            ),
            (
                "https://a-b.example.co.uk#frag",
                "https://a-b.example.co.uk",
                "a-b.example.co.uk",
            ),
            (
                "https://example.com\\path",
                "https://example.com",
                "example.com",
            ),
            (
                "https://example.com:/x",
                "https://example.com",
                "example.com",
            ),
            (
                "https://example.com:65535",
                "https://example.com:65535",
                "example.com:65535",
            ),
            ("HTTPS://EXAMPLE.com", "https://example.com", "example.com"),
            (
                "https://example.com:00080/",
                "https://example.com:80",
                "example.com:80",
            ),
        ] {
            let page = page_target(url).unwrap();
            assert_eq!(
                (page.origin.as_str(), page.host.as_str()),
                (origin, host),
                "{url}"
            );
        }
    }

    #[test]
    fn any_other_page_url_is_left_to_typescript() {
        for url in [
            "",
            "http://example.com/",
            "https:/example.com",
            "https://user@example.com/",
            "https://xn--bcher-kva.example/",
            "https://bücher.example/",
            "https://192.168.0.1/",
            "https://example.com./",
            "https://exa mple.com/",
            "https://example.com:99999/",
            "https://example.com:8a/",
            "https://[::1]/",
        ] {
            assert!(page_target(url).is_none(), "{url}");
        }
    }

    #[test]
    fn text_is_escaped_as_decimal_references() {
        assert_eq!(
            escape_text("a&b<c>d\"e'f’"),
            "a&#38;b&#60;c&#62;d&#34;e&#39;f’"
        );
    }

    fn link(consent: Option<&str>, topics: &str, topic_id: Option<&str>) -> Link {
        Link {
            page_url: None,
            topic_id: topic_id.map(str::to_owned),
            served: true,
            consent: consent.map(str::to_owned),
            topics: stored(value(topics)).unwrap(),
        }
    }

    #[test]
    fn a_link_without_topics_asks_to_confirm() {
        let (title, body) = link_view(
            &link(Some("subscribed"), "[]", None),
            " After unsubscribing, you’ll continue to example.com.",
        );
        assert_eq!(title, "Unsubscribe from marketing emails?");
        assert_eq!(
            body,
            r##"<p>You will no longer receive marketing emails from this sender. After unsubscribing, you’ll continue to example.com.</p><form method="post"><input type="hidden" name="confirm" value="footer"><button type="submit">Unsubscribe</button></form>"##
        );
        let page = unsubscribe_page(title, &body);
        assert!(page.starts_with(
            r##"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>Unsubscribe from marketing emails?</title><style>*{box-sizing:border-box}"##
        ));
        assert!(page.ends_with(&format!(
            "</style></head><body><main><div class=\"card\"><h1>Unsubscribe from marketing emails?</h1>{body}</div></main></body></html>"
        )));
        // `BASE` and `PAGE_STYLE` as TypeScript has them.
        assert_eq!((PAGE_BASE.len(), PAGE_STYLE.len()), (1689, 783));
        // A title is text.
        assert!(unsubscribe_page("a<b", "").contains("<title>a&#60;b</title>"));
    }

    type PreferenceCase = (
        &'static str,
        Option<&'static str>,
        &'static str,
        Option<&'static str>,
        &'static str,
        &'static str,
    );

    /// `[name, consent, topics as the statement reads them, the link's topic, destination, preferencesBody's HTML]`,
    /// from `api/src/audience/unsubscribe.ts`.
    const PREFERENCES: [PreferenceCase; 7] = [
        (
            "unsubscribed_from_everything",
            Some("unsubscribed"),
            r##"[{"id":"top_1","name":"News & <Updates>","description":"Monthly \"digest\"","subscribed":true,"chosen":false,"archived":false},{"id":"top_2","name":"Offers","description":"","subscribed":false,"chosen":true,"archived":false}]"##,
            Some("top_1"),
            " After unsubscribing, you’ll continue to example.com.",
            r##"<p>You’re unsubscribed from all marketing emails from this sender, so you don’t get any of these. To get them again, ask the sender.</p>"##,
        ),
        (
            "subscriber_with_choices",
            Some("subscribed"),
            r##"[{"id":"top_1","name":"News & <Updates>","description":"Monthly \"digest\"","subscribed":true,"chosen":false,"archived":false},{"id":"top_2","name":"Offers","description":"","subscribed":false,"chosen":true,"archived":false},{"id":"top_3","name":"Tips","description":"Opt-in","subscribed":false,"chosen":false,"archived":false}]"##,
            None,
            " After unsubscribing, you’ll continue to example.com.",
            r##"<form method="post"><input type="hidden" name="preferences" value="save">
    <fieldset><legend>Your topics</legend><p class="muted hint">Clear any you no longer want, then save.</p><input type="hidden" name="shown" value="top_1"><label class="topic"><input type="checkbox" name="topic" value="top_1" checked><span><span class="name">News &#38; &#60;Updates&#62;</span><span class="muted">Monthly &#34;digest&#34;</span></span></label><div class="topic off"><input type="checkbox" disabled aria-label="Offers: unsubscribed"><span><span class="name">Offers</span><span class="muted">You’ve unsubscribed from this. To get it again, ask the sender.</span></span></div>
    </fieldset><button type="submit">Save</button></form><form method="post"><input type="hidden" name="confirm" value="footer"><p class="muted">Or stop all marketing emails from this sender. After unsubscribing, you’ll continue to example.com.</p><button type="submit" class="secondary">Unsubscribe from all</button></form>"##,
        ),
        (
            "linked_topic_still_received",
            Some("subscribed"),
            r##"[{"id":"top_1","name":"News & <Updates>","description":"Monthly \"digest\"","subscribed":true,"chosen":false,"archived":false},{"id":"top_2","name":"Offers","description":"","subscribed":false,"chosen":true,"archived":false},{"id":"top_3","name":"Tips","description":"Opt-in","subscribed":false,"chosen":false,"archived":false}]"##,
            Some("top_1"),
            " After unsubscribing, you’ll continue to example.com.",
            r##"<form method="post"><input type="hidden" name="confirm" value="footer"><p>Stop receiving News &#38; &#60;Updates&#62; emails from this sender. Their other emails don’t change. After unsubscribing, you’ll continue to example.com.</p><button type="submit">Unsubscribe from News &#38; &#60;Updates&#62;</button></form><form method="post"><input type="hidden" name="preferences" value="save">
    <fieldset><legend>Your topics</legend><p class="muted hint">Clear any you no longer want, then save.</p><input type="hidden" name="shown" value="top_1"><label class="topic"><input type="checkbox" name="topic" value="top_1" checked><span><span class="name">News &#38; &#60;Updates&#62;</span><span class="muted">Monthly &#34;digest&#34;</span></span></label><div class="topic off"><input type="checkbox" disabled aria-label="Offers: unsubscribed"><span><span class="name">Offers</span><span class="muted">You’ve unsubscribed from this. To get it again, ask the sender.</span></span></div>
    </fieldset><button type="submit">Save</button></form><form method="post"><input type="hidden" name="preferences" value="all"><p class="muted">Or stop all marketing emails from this sender.</p><button type="submit" class="secondary">Unsubscribe from all</button></form>"##,
        ),
        (
            "linked_topic_left_and_listed",
            Some("subscribed"),
            r##"[{"id":"top_1","name":"News & <Updates>","description":"Monthly \"digest\"","subscribed":true,"chosen":false,"archived":false},{"id":"top_2","name":"Offers","description":"","subscribed":false,"chosen":true,"archived":false}]"##,
            Some("top_2"),
            "",
            r##"<form method="post"><input type="hidden" name="preferences" value="save">
    <fieldset><legend>Your topics</legend><p class="muted hint">Clear any you no longer want, then save.</p><input type="hidden" name="shown" value="top_1"><label class="topic"><input type="checkbox" name="topic" value="top_1" checked><span><span class="name">News &#38; &#60;Updates&#62;</span><span class="muted">Monthly &#34;digest&#34;</span></span></label><div class="topic off"><input type="checkbox" disabled aria-label="Offers: unsubscribed"><span><span class="name">Offers</span><span class="muted">You’ve unsubscribed from this. To get it again, ask the sender.</span></span></div>
    </fieldset><button type="submit">Save</button></form><form method="post"><input type="hidden" name="preferences" value="all"><p class="muted">Or stop all marketing emails from this sender.</p><button type="submit" class="secondary">Unsubscribe from all</button></form>"##,
        ),
        (
            "linked_archived_topic_left",
            Some("subscribed"),
            r##"[{"id":"top_0","name":"Old","description":"","subscribed":false,"chosen":true,"archived":true},{"id":"top_2","name":"Offers","description":"","subscribed":false,"chosen":true,"archived":false}]"##,
            Some("top_0"),
            "",
            r##"<p>You’ve unsubscribed from Old emails. To get them again, ask the sender.</p><div class="topics">
    <fieldset><legend>Your topics</legend><div class="topic off"><input type="checkbox" disabled aria-label="Offers: unsubscribed"><span><span class="name">Offers</span><span class="muted">You’ve unsubscribed from this. To get it again, ask the sender.</span></span></div>
    </fieldset></div><form method="post"><input type="hidden" name="preferences" value="all"><p class="muted">Or stop all marketing emails from this sender.</p><button type="submit" class="secondary">Unsubscribe from all</button></form>"##,
        ),
        (
            "no_contact",
            None,
            r##"[{"id":"top_1","name":"News & <Updates>","description":"Monthly \"digest\"","subscribed":true,"chosen":false,"archived":false},{"id":"top_2","name":"Offers","description":"","subscribed":false,"chosen":true,"archived":false}]"##,
            None,
            "",
            r##"<form method="post"><input type="hidden" name="confirm" value="footer"><p class="muted">Or stop all marketing emails from this sender.</p><button type="submit">Unsubscribe from all</button></form>"##,
        ),
        (
            "nothing_left_to_clear",
            Some("subscribed"),
            r##"[{"id":"top_2","name":"Offers","description":"","subscribed":false,"chosen":true,"archived":false}]"##,
            None,
            " After unsubscribing, you’ll continue to example.com.",
            r##"<div class="topics">
    <fieldset><legend>Your topics</legend><div class="topic off"><input type="checkbox" disabled aria-label="Offers: unsubscribed"><span><span class="name">Offers</span><span class="muted">You’ve unsubscribed from this. To get it again, ask the sender.</span></span></div>
    </fieldset></div><form method="post"><input type="hidden" name="confirm" value="footer"><p class="muted">Or stop all marketing emails from this sender. After unsubscribing, you’ll continue to example.com.</p><button type="submit" class="secondary">Unsubscribe from all</button></form>"##,
        ),
    ];

    #[test]
    fn the_preference_page_is_typescripts() {
        for (name, consent, topics, topic_id, destination, expected) in PREFERENCES {
            let (title, body) = link_view(&link(consent, topics, topic_id), destination);
            assert_eq!(title, "Email preferences", "{name}");
            assert_eq!(body, expected, "{name}");
        }
    }

    #[test]
    fn app_passwords_keep_postgres_time() {
        let items = value(
            r#"[{"id":"iap_1","name":"Phone","protocols":["imap","smtp"],"createdAt":"2026-12-18 09:15:02.123456+00"}]"#,
        );
        assert_eq!(
            app_passwords(items).ok().as_deref(),
            Some(
                r#"{"data":[{"id":"iap_1","name":"Phone","protocols":["imap","smtp"],"createdAt":"2026-12-18 09:15:02.123456+00"}]}"#
            )
        );
        assert_eq!(
            app_passwords(value("[]")).ok().as_deref(),
            Some(r#"{"data":[]}"#)
        );
        let headers = retiring_headers();
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key.as_str() == name)
                .and_then(|(_, value)| value.to_str().ok())
        };
        assert_eq!(header("deprecation"), Some("@1795737600"));
        assert_eq!(header("sunset"), Some("Thu, 25 Feb 2027 23:59:59 GMT"));
        assert_eq!(
            header("link"),
            Some("</docs/operations/listAppPasswords.md>; rel=\"successor-version\"")
        );
    }

    #[test]
    fn events_are_written_as_event_view_writes_them() {
        // Rows as LIST_INBOUND_EVENTS reads them, and `{ data: rows.map(eventView), cursor }` from Node.
        let items = value(
            r##"[{"seq":41,"type":"message.received","createdAt":"2026-12-18 09:15:02.123456+00","addressId":"box_1","threadId":"thr_1","messageId":"msg_1","data":"{\"spam\":false,\"size\":1024}","fromName":null,"fromAddress":"ada@example.com","subject":"Hello \"there\"","receivedAt":"2026-12-18 09:15:01+00"},{"seq":42,"type":"address.created","createdAt":"2026-12-18 09:16:00+00","addressId":"box_2","threadId":null,"messageId":null,"data":"{}","fromName":null,"fromAddress":null,"subject":null,"receivedAt":null}]"##,
        );
        assert_eq!(
            events_page(items, 40).ok().as_deref(),
            Some(
                r##"{"data":[{"id":"mev_41","cursor":"41","type":"message.received","createdAt":"2026-12-18T09:15:02.123Z","addressId":"box_1","threadId":"thr_1","messageId":"msg_1","data":{"spam":false,"size":1024},"message":{"from":{"name":null,"address":"ada@example.com"},"subject":"Hello \"there\"","receivedAt":"2026-12-18T09:15:01.000Z"}},{"id":"mev_42","cursor":"42","type":"address.created","createdAt":"2026-12-18T09:16:00.000Z","addressId":"box_2","threadId":null,"messageId":null,"data":{},"message":null}],"cursor":"42"}"##
            )
        );
        // Nothing new: the cursor is where the read started.
        assert_eq!(
            events_page(value("[]"), 40).ok().as_deref(),
            Some(r#"{"data":[],"cursor":"40"}"#)
        );
    }

    fn who(kind: Option<&str>, id: &str, name: Option<&str>, profile: Option<&str>) -> Author {
        Author {
            kind: kind.map(str::to_owned),
            id: Some(id.to_owned()),
            name: name.map(str::to_owned),
            profile: profile.map(str::to_owned),
        }
    }

    fn version(
        after: Option<i32>,
        endpoints: Option<u64>,
        version: i32,
        endpoint: Option<&str>,
        saved: Option<Author>,
        edited: Option<Author>,
    ) -> Option<String> {
        let query = RuleVersionQuery { after, endpoints };
        rule_version(&query, "key_1", version, endpoint, saved, edited).ok()
    }

    #[test]
    fn the_first_read_names_who_saved_the_version() {
        assert_eq!(
            version(
                None,
                None,
                5,
                Some("12"),
                Some(who(Some("member"), "usr_1", Some(" Ada\u{feff} "), None)),
                None
            )
            .as_deref(),
            Some(
                r#"{"version":5,"endpoints":"12","changed":false,"actor":{"type":"member","name":"Ada","self":false}}"#
            )
        );
        // Nothing was ever saved: nobody to name.
        assert_eq!(
            version(None, None, 0, None, None, None).as_deref(),
            Some(r#"{"version":0,"endpoints":"0","changed":false,"actor":null}"#)
        );
    }

    #[test]
    fn a_wait_names_the_change_it_saw() {
        // The version moved: its save, whatever the endpoints did.
        assert_eq!(
            version(
                Some(4),
                Some(10),
                5,
                Some("12"),
                Some(who(Some("mcp"), "grant_1", Some("Claude"), Some("Work"))),
                Some(who(Some("api_key"), "key_1", Some("CI"), None)),
            )
            .as_deref(),
            Some(
                r#"{"version":5,"endpoints":"12","changed":true,"actor":{"type":"mcp","name":"Claude · Work","self":false}}"#
            )
        );
        // Only an endpoint changed, by this key, whose name is blank.
        assert_eq!(
            version(
                Some(5),
                Some(10),
                5,
                Some("12"),
                None,
                Some(who(Some("api_key"), "key_1", Some("  "), None)),
            )
            .as_deref(),
            Some(
                r#"{"version":5,"endpoints":"12","changed":true,"actor":{"type":"api_key","name":null,"self":true}}"#
            )
        );
        // Nothing moved: the mark stays where the caller had it.
        assert_eq!(
            version(
                Some(5),
                Some(20),
                5,
                Some("12"),
                None,
                Some(who(Some("member"), "usr_1", Some("Ada"), None)),
            )
            .as_deref(),
            Some(r#"{"version":5,"endpoints":"20","changed":false,"actor":null}"#)
        );
        // Only the version is watched: the endpoints are not read.
        assert_eq!(
            version(Some(5), None, 5, None, None, None).as_deref(),
            Some(r#"{"version":5,"endpoints":"0","changed":false,"actor":null}"#)
        );
        // An author of a kind TypeScript doesn't name is nobody.
        assert_eq!(
            version(
                Some(4),
                None,
                5,
                None,
                Some(who(None, "sys", None, None)),
                None
            )
            .as_deref(),
            Some(r#"{"version":5,"endpoints":"0","changed":true,"actor":null}"#)
        );
    }

    #[test]
    fn numbers_are_javascripts() {
        assert_eq!(js_round(619.5), 620.0);
        assert_eq!(js_round(-0.5), 0.0);
        assert_eq!(round1(61.95), 62.0);
        assert_eq!(round1(58.25), 58.3);
        assert_eq!(number(60.0).ok().as_deref(), Some("60"));
        assert_eq!(number(87.5).ok().as_deref(), Some("87.5"));
        assert_eq!(number(0.0).ok().as_deref(), Some("0"));
        assert!(number(f64::NAN).is_err());
        assert_eq!(burst_for(None), 500);
        assert_eq!(
            (
                burst_for(Some(100)),
                burst_for(Some(1234)),
                burst_for(Some(50_000))
            ),
            (50, 61, 500)
        );
        assert_eq!((tenth(1234), tenth(50), tenth(1000)), (124, 5, 100));
    }

    /// 2026-12-18T12:00:00.000Z.
    const NOW_MS: i64 = 1_797_595_200_000;

    /// A row as GET_SENDER_SCORE answers with it.
    fn score_case(case: &str) -> ScoreRow {
        let case = value(case);
        let text = |name: &str| case[name].as_str().map(str::to_owned);
        let whole = |name: &str| case[name].as_i64();
        ScoreRow {
            standing: (!case["standing"].is_null())
                .then(|| stored(case["standing"].clone()).unwrap()),
            factors: text("factors"),
            reasons: text("reasons"),
            history: stored(case["history"].clone()).unwrap(),
            last30: whole("last30").unwrap(),
            override_cap: whole("override"),
            override_expires_at: text("override_expires_at"),
            exempt: case["exempt"].as_bool().unwrap(),
            minute_cap: whole("minute_cap"),
            pool_pace: whole("pool_pace"),
            growth: (!case["growth"].is_null()).then(|| stored(case["growth"].clone()).unwrap()),
            probation: text("probation"),
            restore_until: text("restore_until"),
            restore_cap: whole("restore_cap"),
            display: text("display"),
        }
    }

    /// `[name, the row, scoreView(row, now)]`, from `api/src/standing/sender-score.ts` in Node.
    const SCORES: [(&str, &str, &str); 11] = [
        (
            "good_standing_in_growth",
            r##"{"standing":{"phase":"graded","firstRecipients":900,"calibratedAt":"2026-10-20 08:00:00+00","score":87.46,"target":88.2,"quality":90,"bandLimit":null,"dailyLimit":null,"step":"ok","since":"2026-11-01 00:00:00+00","pauseKind":null,"marketingHold":false,"releaseUntil":null,"releasePercent":null,"lastReleaseAt":null,"lastSelfResumeAt":null,"strikes":0,"strikeUntil":null,"version":3,"sequence":41,"computedAt":"2026-12-18 11:50:00.123+00"},"factors":"[{\"key\":\"complaints\",\"weight\":30,\"value\":0.001,\"score\":97.5}]","reasons":"[]","history":[{"date":"2026-12-17","score":87},{"date":"2026-12-18","score":87.5}],"last30":1234,"override":null,"override_expires_at":null,"exempt":false,"minute_cap":null,"pool_pace":840,"growth":{"cap":6000,"used":7000,"until":"2026-12-20 00:00:00+00"},"probation":"growth","restore_until":null,"restore_cap":null,"display":null}"##,
            r##"{"state":"graded","emails":{"firstEmails":500,"last30Days":1234},"needed":500,"calibratedAt":"2026-10-20T08:00:00.000Z","gradedBy":null,"score":87.5,"grade":"B","target":88.2,"raw":90,"band":{"min":80,"max":90},"next":{"grade":"A","at":90},"factors":[{"key":"complaints","weight":30,"value":0.001,"score":97.5}],"history":[{"date":"2026-12-17","score":87},{"date":"2026-12-18","score":87.5}],"limit":{"daily":null,"unlimited":true,"source":"score","band":720000,"next":null,"override":null,"restore":null,"strikeCapUntil":null,"growth":{"hourly":6000,"used":6000,"until":"2026-12-20T00:00:00.000Z"},"perMinute":500,"marketingPerHour":30000,"transactionalReserve":0},"standing":{"step":"ok","reasons":[],"since":"2026-11-01T00:00:00.000Z","pauseKind":null,"marketingHeld":false,"marketingRelease":null,"strikes":0,"selfService":{"available":false,"action":null,"reason":null,"availableAt":null},"version":3,"sequence":41,"probation":"growth"},"computedAt":"2026-12-18T11:50:00.123Z"}"##,
        ),
        (
            "restricted_released_and_restored",
            r##"{"standing":{"phase":"graded","firstRecipients":900,"calibratedAt":"2026-10-20 08:00:00+00","score":62.04,"target":61.95,"quality":58.25,"bandLimit":100,"dailyLimit":100,"step":"restrict","since":"2026-12-18 00:00:00+00","pauseKind":null,"marketingHold":false,"releaseUntil":"2026-12-19 06:00:00+00","releasePercent":25,"lastReleaseAt":"2026-12-18 06:00:00+00","lastSelfResumeAt":null,"strikes":2,"strikeUntil":"2027-01-10 00:00:00+00","version":3,"sequence":41,"computedAt":"2026-12-18 11:50:00.123+00"},"factors":"[{\"key\":\"complaints\",\"weight\":30,\"value\":0.001,\"score\":97.5}]","reasons":"[{\"metric\":\"complaints\",\"step\":\"restrict\",\"value\":0.004}]","history":[],"last30":77,"override":1000,"override_expires_at":"2026-12-01 00:00:00+00","exempt":false,"minute_cap":60,"pool_pace":700,"growth":null,"probation":"standing","restore_until":"2026-12-25 00:00:00+00","restore_cap":50,"display":null}"##,
            r##"{"state":"graded","emails":{"firstEmails":500,"last30Days":77},"needed":500,"calibratedAt":"2026-10-20T08:00:00.000Z","gradedBy":null,"score":62,"grade":"D","target":62,"raw":58.3,"band":{"min":60,"max":70},"next":{"grade":"C","at":70},"factors":[{"key":"complaints","weight":30,"value":0.001,"score":97.5}],"history":[],"limit":{"daily":50,"unlimited":false,"source":"score","band":100,"next":{"limit":200,"atScore":65,"unlimited":false},"override":null,"restore":{"daily":50,"until":"2026-12-25T00:00:00.000Z"},"strikeCapUntil":"2027-01-10T00:00:00.000Z","growth":null,"perMinute":60,"marketingPerHour":25,"transactionalReserve":50},"standing":{"step":"restrict","reasons":[{"metric":"complaints","step":"restrict","value":0.004}],"since":"2026-12-18T00:00:00.000Z","pauseKind":null,"marketingHeld":false,"marketingRelease":{"percent":25,"until":"2026-12-19T06:00:00.000Z"},"strikes":2,"selfService":{"available":false,"action":null,"reason":"Marketing is already released at a reduced allowance.","availableAt":null},"version":3,"sequence":41,"probation":"standing"},"computedAt":"2026-12-18T11:50:00.123Z"}"##,
        ),
        (
            "restrict_waiting_a_day",
            r##"{"standing":{"phase":"graded","firstRecipients":900,"calibratedAt":"2026-10-20 08:00:00+00","score":68,"target":88.2,"quality":90,"bandLimit":200,"dailyLimit":200,"step":"restrict","since":"2026-12-18 03:00:00+00","pauseKind":null,"marketingHold":false,"releaseUntil":"2026-12-19 06:00:00+00","releasePercent":0,"lastReleaseAt":null,"lastSelfResumeAt":null,"strikes":0,"strikeUntil":null,"version":3,"sequence":41,"computedAt":"2026-12-18 11:50:00.123+00"},"factors":"[{\"key\":\"complaints\",\"weight\":30,\"value\":0.001,\"score\":97.5}]","reasons":"[]","history":[],"last30":0,"override":null,"override_expires_at":null,"exempt":false,"minute_cap":null,"pool_pace":null,"growth":null,"probation":"standing","restore_until":null,"restore_cap":null,"display":null}"##,
            r##"{"state":"graded","emails":{"firstEmails":500,"last30Days":0},"needed":500,"calibratedAt":"2026-10-20T08:00:00.000Z","gradedBy":null,"score":68,"grade":"D","target":88.2,"raw":90,"band":{"min":60,"max":70},"next":{"grade":"C","at":70},"factors":[{"key":"complaints","weight":30,"value":0.001,"score":97.5}],"history":[],"limit":{"daily":200,"unlimited":false,"source":"score","band":200,"next":{"limit":500,"atScore":70,"unlimited":false},"override":null,"restore":null,"strikeCapUntil":null,"growth":null,"perMinute":50,"marketingPerHour":50,"transactionalReserve":100},"standing":{"step":"restrict","reasons":[],"since":"2026-12-18T03:00:00.000Z","pauseKind":null,"marketingHeld":true,"marketingRelease":null,"strikes":0,"selfService":{"available":false,"action":"release_marketing","reason":"A restrict can be released 24 hours after it started.","availableAt":"2026-12-19T03:00:00.000Z"},"version":3,"sequence":41,"probation":"standing"},"computedAt":"2026-12-18T11:50:00.123Z"}"##,
        ),
        (
            "restrict_released_before",
            r##"{"standing":{"phase":"graded","firstRecipients":900,"calibratedAt":"2026-10-20 08:00:00+00","score":71.25,"target":88.2,"quality":90,"bandLimit":null,"dailyLimit":500,"step":"restrict","since":"2026-12-10 00:00:00+00","pauseKind":null,"marketingHold":true,"releaseUntil":null,"releasePercent":null,"lastReleaseAt":"2026-12-11 00:00:00+00","lastSelfResumeAt":null,"strikes":0,"strikeUntil":null,"version":3,"sequence":41,"computedAt":"2026-12-18 11:50:00.123+00"},"factors":"[{\"key\":\"complaints\",\"weight\":30,\"value\":0.001,\"score\":97.5}]","reasons":"[]","history":[],"last30":0,"override":null,"override_expires_at":null,"exempt":false,"minute_cap":null,"pool_pace":null,"growth":null,"probation":"standing","restore_until":null,"restore_cap":null,"display":null}"##,
            r##"{"state":"graded","emails":{"firstEmails":500,"last30Days":0},"needed":500,"calibratedAt":"2026-10-20T08:00:00.000Z","gradedBy":null,"score":71.3,"grade":"C","target":88.2,"raw":90,"band":{"min":70,"max":80},"next":{"grade":"B","at":80},"factors":[{"key":"complaints","weight":30,"value":0.001,"score":97.5}],"history":[],"limit":{"daily":500,"unlimited":false,"source":"score","band":72000,"next":{"limit":720000,"atScore":75,"unlimited":true},"override":null,"restore":null,"strikeCapUntil":null,"growth":null,"perMinute":50,"marketingPerHour":125,"transactionalReserve":100},"standing":{"step":"restrict","reasons":[],"since":"2026-12-10T00:00:00.000Z","pauseKind":null,"marketingHeld":true,"marketingRelease":null,"strikes":0,"selfService":{"available":false,"action":"release_marketing","reason":"A restrict can be released once every 14 days; a second one needs a review.","availableAt":"2026-12-25T00:00:00.000Z"},"version":3,"sequence":41,"probation":"standing"},"computedAt":"2026-12-18T11:50:00.123Z"}"##,
        ),
        (
            "restrict_free_to_release",
            r##"{"standing":{"phase":"graded","firstRecipients":900,"calibratedAt":"2026-10-20 08:00:00+00","score":95,"target":95,"quality":100,"bandLimit":null,"dailyLimit":2000,"step":"restrict","since":"2026-12-10 00:00:00+00","pauseKind":null,"marketingHold":false,"releaseUntil":null,"releasePercent":null,"lastReleaseAt":null,"lastSelfResumeAt":null,"strikes":0,"strikeUntil":null,"version":3,"sequence":41,"computedAt":"2026-12-18 11:50:00.123+00"},"factors":"[{\"key\":\"complaints\",\"weight\":30,\"value\":0.001,\"score\":97.5}]","reasons":"[]","history":[],"last30":0,"override":null,"override_expires_at":null,"exempt":false,"minute_cap":null,"pool_pace":null,"growth":null,"probation":"standing","restore_until":null,"restore_cap":null,"display":null}"##,
            r##"{"state":"graded","emails":{"firstEmails":500,"last30Days":0},"needed":500,"calibratedAt":"2026-10-20T08:00:00.000Z","gradedBy":null,"score":95,"grade":"A+","target":95,"raw":100,"band":{"min":95,"max":100},"next":null,"factors":[{"key":"complaints","weight":30,"value":0.001,"score":97.5}],"history":[],"limit":{"daily":2000,"unlimited":false,"source":"score","band":144000,"next":null,"override":null,"restore":null,"strikeCapUntil":null,"growth":null,"perMinute":100,"marketingPerHour":500,"transactionalReserve":200},"standing":{"step":"restrict","reasons":[],"since":"2026-12-10T00:00:00.000Z","pauseKind":null,"marketingHeld":true,"marketingRelease":null,"strikes":0,"selfService":{"available":true,"action":"release_marketing","reason":null,"availableAt":null},"version":3,"sequence":41,"probation":"standing"},"computedAt":"2026-12-18T11:50:00.123Z"}"##,
        ),
        (
            "bounce_pause_overridden_while_calibrating",
            r##"{"standing":{"phase":"calibrating","firstRecipients":320,"calibratedAt":"2026-12-18 11:30:00+00","score":null,"target":88.2,"quality":90,"bandLimit":null,"dailyLimit":500,"step":"pause","since":"2026-11-01 00:00:00+00","pauseKind":"bounce","marketingHold":false,"releaseUntil":null,"releasePercent":null,"lastReleaseAt":null,"lastSelfResumeAt":"2026-12-08 00:00:00+00","strikes":1,"strikeUntil":null,"version":3,"sequence":41,"computedAt":null},"factors":"[{\"key\":\"complaints\",\"weight\":30,\"value\":0.001,\"score\":97.5}]","reasons":"[]","history":[],"last30":0,"override":5000,"override_expires_at":null,"exempt":true,"minute_cap":null,"pool_pace":null,"growth":null,"probation":"evaluation","restore_until":null,"restore_cap":null,"display":null}"##,
            r##"{"state":"warmup","emails":{"firstEmails":320,"last30Days":0},"needed":500,"calibratedAt":"2026-12-18T11:30:00.000Z","gradedBy":"2026-12-18T12:40:00.000Z","score":null,"grade":null,"target":88.2,"raw":90,"band":null,"next":null,"factors":[{"key":"complaints","weight":30,"value":0.001,"score":97.5}],"history":[],"limit":{"daily":5000,"unlimited":false,"source":"override","band":360000,"next":null,"override":{"daily":5000,"expiresAt":null},"restore":null,"strikeCapUntil":null,"growth":null,"perMinute":250,"marketingPerHour":1250,"transactionalReserve":500},"standing":{"step":"pause","reasons":[],"since":"2026-11-01T00:00:00.000Z","pauseKind":"bounce","marketingHeld":true,"marketingRelease":null,"strikes":1,"selfService":{"available":false,"action":"resume_sending","reason":"Sending can be resumed by an owner once every 30 days; this one needs a review.","availableAt":"2027-01-07T00:00:00.000Z"},"version":3,"sequence":41,"probation":"evaluation"},"computedAt":"2026-12-18T12:00:00.000Z"}"##,
        ),
        (
            "full_pause_exempt",
            r##"{"standing":{"phase":"graded","firstRecipients":900,"calibratedAt":"2026-10-20 08:00:00+00","score":40,"target":88.2,"quality":90,"bandLimit":null,"dailyLimit":100,"step":"pause","since":"2026-11-01 00:00:00+00","pauseKind":"full","marketingHold":false,"releaseUntil":null,"releasePercent":null,"lastReleaseAt":null,"lastSelfResumeAt":null,"strikes":0,"strikeUntil":null,"version":3,"sequence":41,"computedAt":"2026-12-18 11:50:00.123+00"},"factors":"[{\"key\":\"complaints\",\"weight\":30,\"value\":0.001,\"score\":97.5}]","reasons":"[]","history":[],"last30":0,"override":null,"override_expires_at":null,"exempt":true,"minute_cap":null,"pool_pace":null,"growth":null,"probation":"standing","restore_until":"2026-12-25 00:00:00+00","restore_cap":50,"display":null}"##,
            r##"{"state":"graded","emails":{"firstEmails":500,"last30Days":0},"needed":500,"calibratedAt":"2026-10-20T08:00:00.000Z","gradedBy":null,"score":40,"grade":"F","target":88.2,"raw":90,"band":{"min":0,"max":60},"next":{"grade":"D","at":60},"factors":[{"key":"complaints","weight":30,"value":0.001,"score":97.5}],"history":[],"limit":{"daily":null,"unlimited":true,"source":"exempt","band":720000,"next":null,"override":null,"restore":null,"strikeCapUntil":null,"growth":null,"perMinute":500,"marketingPerHour":30000,"transactionalReserve":0},"standing":{"step":"pause","reasons":[],"since":"2026-11-01T00:00:00.000Z","pauseKind":"full","marketingHeld":true,"marketingRelease":null,"strikes":0,"selfService":{"available":false,"action":null,"reason":"This pause needs a review: ask for one from the dashboard.","availableAt":null},"version":3,"sequence":41,"probation":"standing"},"computedAt":"2026-12-18T11:50:00.123Z"}"##,
        ),
        (
            "third_bounce_pause",
            r##"{"standing":{"phase":"graded","firstRecipients":900,"calibratedAt":"2026-10-20 08:00:00+00","score":59.95,"target":88.2,"quality":90,"bandLimit":null,"dailyLimit":1234,"step":"pause","since":"2026-11-01 00:00:00+00","pauseKind":"bounce","marketingHold":false,"releaseUntil":null,"releasePercent":null,"lastReleaseAt":null,"lastSelfResumeAt":null,"strikes":3,"strikeUntil":null,"version":3,"sequence":41,"computedAt":"2026-12-18 11:50:00.123+00"},"factors":"[{\"key\":\"complaints\",\"weight\":30,\"value\":0.001,\"score\":97.5}]","reasons":"[]","history":[],"last30":0,"override":null,"override_expires_at":null,"exempt":false,"minute_cap":null,"pool_pace":null,"growth":null,"probation":"standing","restore_until":null,"restore_cap":null,"display":null}"##,
            r##"{"state":"graded","emails":{"firstEmails":500,"last30Days":0},"needed":500,"calibratedAt":"2026-10-20T08:00:00.000Z","gradedBy":null,"score":60,"grade":"D","target":88.2,"raw":90,"band":{"min":60,"max":70},"next":{"grade":"C","at":70},"factors":[{"key":"complaints","weight":30,"value":0.001,"score":97.5}],"history":[],"limit":{"daily":1234,"unlimited":false,"source":"score","band":87840,"next":{"limit":200,"atScore":65,"unlimited":false},"override":null,"restore":null,"strikeCapUntil":null,"growth":null,"perMinute":61,"marketingPerHour":308,"transactionalReserve":124},"standing":{"step":"pause","reasons":[],"since":"2026-11-01T00:00:00.000Z","pauseKind":"bounce","marketingHeld":true,"marketingRelease":null,"strikes":3,"selfService":{"available":false,"action":null,"reason":"A third pause in 90 days needs a review.","availableAt":null},"version":3,"sequence":41,"probation":"standing"},"computedAt":"2026-12-18T11:50:00.123Z"}"##,
        ),
        (
            "evaluating_with_a_limit",
            r##"{"standing":{"phase":"evaluating","firstRecipients":120,"calibratedAt":null,"score":80,"target":88.2,"quality":90,"bandLimit":500,"dailyLimit":500,"step":"ok","since":"2026-11-01 00:00:00+00","pauseKind":null,"marketingHold":false,"releaseUntil":null,"releasePercent":null,"lastReleaseAt":null,"lastSelfResumeAt":null,"strikes":0,"strikeUntil":null,"version":3,"sequence":41,"computedAt":"2026-12-18 11:50:00.123+00"},"factors":"[{\"key\":\"complaints\",\"weight\":30,\"value\":0.001,\"score\":97.5}]","reasons":"[]","history":[],"last30":0,"override":null,"override_expires_at":null,"exempt":false,"minute_cap":null,"pool_pace":null,"growth":null,"probation":"evaluation","restore_until":null,"restore_cap":null,"display":null}"##,
            r##"{"state":"warmup","emails":{"firstEmails":120,"last30Days":0},"needed":500,"calibratedAt":null,"gradedBy":null,"score":null,"grade":null,"target":88.2,"raw":90,"band":null,"next":null,"factors":[{"key":"complaints","weight":30,"value":0.001,"score":97.5}],"history":[],"limit":{"daily":500,"unlimited":false,"source":"calibrating","band":500,"next":null,"override":null,"restore":null,"strikeCapUntil":null,"growth":null,"perMinute":50,"marketingPerHour":125,"transactionalReserve":0},"standing":{"step":"ok","reasons":[],"since":"2026-11-01T00:00:00.000Z","pauseKind":null,"marketingHeld":false,"marketingRelease":null,"strikes":0,"selfService":{"available":false,"action":null,"reason":null,"availableAt":null},"version":3,"sequence":41,"probation":"evaluation"},"computedAt":"2026-12-18T11:50:00.123Z"}"##,
        ),
        (
            "no_standing",
            r##"{"standing":null,"factors":null,"reasons":null,"history":[],"last30":0,"override":null,"override_expires_at":null,"exempt":false,"minute_cap":null,"pool_pace":null,"growth":null,"probation":null,"restore_until":null,"restore_cap":null,"display":null}"##,
            r##"{"state":"warmup","emails":{"firstEmails":0,"last30Days":0},"needed":500,"calibratedAt":null,"gradedBy":null,"score":null,"grade":null,"target":60,"raw":60,"band":null,"next":null,"factors":[{"key":"complaints","label":"Complaints","weight":30,"value":null,"score":null,"points":null,"source":"neutral","basis":"Spam complaints ÷ delivered emails. 0.3% is the line mailbox providers enforce."},{"key":"content","label":"Spam screen","weight":20,"value":null,"score":null,"points":null,"source":"neutral","basis":"Emails the content screen rejected as spam ÷ emails it screened. Neutral when the workspace is not screened."},{"key":"bounces","label":"Bounces","weight":15,"value":null,"score":null,"points":null,"source":"neutral","basis":"Hard bounces to known recipients ÷ accepted emails to them. Mail sent through the API counts as known."},{"key":"hygiene","label":"List quality","weight":15,"value":null,"score":null,"points":null,"source":"neutral","basis":"Campaign mail only: hard bounces of first sends plus campaign emails to suppressed addresses ÷ those emails. First sends are expected to bounce more. Neutral without campaign mail."},{"key":"auth","label":"Authentication","weight":10,"value":null,"score":null,"points":null,"source":"neutral","basis":"By sending volume: DKIM signing 40%, a verified custom MAIL FROM (aligned SPF) 30%, DMARC enforcing 30% (p=none 15%). Neutral without verified domains."},{"key":"engagement","label":"Engagement","weight":10,"value":null,"score":null,"points":null,"source":"neutral","basis":"Marketing unsubscribes ÷ delivered marketing email, lifted up to 10 points by tracked clicks. Opens are ignored. Neutral without marketing mail."}],"history":[],"limit":null,"standing":null,"computedAt":"2026-12-18T12:00:00.000Z"}"##,
        ),
        (
            "published_display",
            r##"{"standing":null,"factors":null,"reasons":null,"history":[],"last30":0,"override":null,"override_expires_at":null,"exempt":false,"minute_cap":null,"pool_pace":null,"growth":null,"probation":null,"restore_until":null,"restore_cap":null,"display":"{\"state\": \"warmup\", \"needed\": 500, \"raw\": 60.0}"}"##,
            r##"{"state":"warmup","needed":500,"raw":60}"##,
        ),
    ];

    #[test]
    fn the_sender_score_is_typescripts() {
        for (name, case, expected) in SCORES {
            assert_eq!(
                score_view(&score_case(case), NOW_MS).ok().as_deref(),
                Some(expected),
                "{name}"
            );
        }
    }

    #[test]
    fn a_published_null_is_no_display_score() {
        let mut row = score_case(SCORES[SCORES.len() - 2].1);
        row.display = Some("null".to_owned());
        assert_eq!(
            score_view(&row, NOW_MS).ok().as_deref(),
            Some(SCORES[SCORES.len() - 2].2)
        );
    }
}
