//! R5c remaining pure-Postgres read handlers (w1, 8 public OpenAPI GET operations).
//! All 8 routes have `reads_slot_eligible() == false` so #1396's `NIGHTMAIL_ORIGIN_MODE=reads`
//! surface stays untouched.
//!
//! - `GET /v1/campaigns/{id}` (`getCampaign`, api/src/campaigns/routes.ts)
//! - `GET /v1/newsletters/{id}` (`getNewsletter`, api/src/campaigns/newsletters.ts)
//! - `GET /v1/webhooks/{id}/secret` (`revealWebhookSecret`, api/src/webhooks/deliveries.ts)
//! - `GET /v1/campaigns/{id}/audience` (`previewCampaignAudience`, api/src/campaigns/views.ts savedCampaignAudience)
//! - `GET /v1/inbound/endpoints` (`listInboundEndpoints`, api/src/mailbox/inbound/overview.ts)
//! - `GET /v1/emails/{id}/detail` (`getEmailDetail`, api/src/sending/routes.ts)
//! - `GET /v1/inboxes/{id}/messages` (`listInboxMessages`, api/src/mailbox/inboxes/routes.ts)
//! - `GET /v1/inbound/threads/{threadId}` (`getInboundThread`, api/src/mailbox/inbound/threads.ts)
//!
//! `GET /v1/inbound/overview` (`getInboundOverview`) was deferred to TypeScript.
//!
//! What a request needs that this server cannot do as TypeScript does (HTML bodies read through parse5, a rule that
//! has to be compiled, a campaign email rebuilt from its review, a segment's audience) is decided inside the key's own
//! statement, before its budget is charged (`read_statement_gated!`): such a request is handed back `Read::Unowned`,
//! uncharged and untouched, and TypeScript answers it.

use std::borrow::Cow;
use tokio::time::Instant;

use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::{ToSql, Type};

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, DbError, Statement, WriteTx, column};
use crate::emails::{MailRow, Outcome, Read, view};
use crate::reads::audience_campaigns::{Object, js_json};
use crate::reads::display_text::display_text;
use crate::reads::domains_campaigns::load_campaign_detail;
use crate::reads::webhook_crypto::webhook_url_hint;
use crate::reads::webhooks_endpoints::{RawEndpoint, endpoint_view};
use crate::reads::{
    CampaignAudienceQuery, InboundEndpointsQuery, InboundThreadQuery, InboxMessagesQuery,
    PAGE_MAX_BYTES, base64url_decode_strict, base64url_encode, encode_bound_cursor,
    encode_template_cursor, encode_uri_component, fit_page_by_bytes, iso_any, iso_req, not_found,
    page_json, redact_data, row_key_id, run_gated, valid_event_data, with_read_limit,
    without_verdict,
};
use crate::respond::{
    AUDIENCE_READ, AUDIENCE_READ_WORKSPACE, CONFIGURATION_READ_WORKSPACE, CONFIGURATION_WRITE,
    Failure, RECEIVING_RULES_READ, RECEIVING_RULES_READ_WORKSPACE, SENT_MAIL_READ,
};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, WriteOk, authenticate, authenticate_gated, begin_tx,
    charge_budget, finish_write, js_len, map_db_error, new_id, record_audit,
};

/// api/src/core/errors.ts RESTRICTED_AREAS, for `/v1/inbound/*` and `/v1/inboxes/*`.
pub(super) const MAILBOX_AREA: &str = "Received mail and inboxes need";
/// api/src/sending/schemas.ts READ_LIMIT.campaign.
const CAMPAIGN_READ_SECONDS: u32 = 3;
/// api/src/campaigns/newsletters.ts READ_SECONDS.
const NEWSLETTER_READ_SECONDS: u32 = 3;
/// api/src/audience/newsletters constants NEWSLETTER_READERS: `days` and `refreshMs` (`exactUpTo` is in the SQL).
const NEWSLETTER_DAYS: usize = 182;
const NEWSLETTER_REFRESH_MS: i64 = 3_600_000;
/// api/src/webhooks/deliveries.ts REVEALS_PER_MINUTE.
const REVEALS_PER_MINUTE: i32 = 10;
/// api/src/mailbox/inboxes/routes.ts INBOX_MESSAGES_READ (filtered lists only).
const INBOX_MESSAGES_READ_SECONDS: u32 = 5;
/// api/src/mailbox/inbound/threads.ts INBOUND_READ.
pub(super) const INBOUND_READ_SECONDS: u32 = 3;
/// api/src/audience/hygiene/lists.ts RISKS, in `noRisks()` order.
const RISKS: [&str; 6] = [
    "invalid",
    "disposable",
    "typo_domain",
    "role",
    "dead",
    "no_mail_domain",
];

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GET_CAMPAIGN_GATE,
        &NEWSLETTER_BUDGET,
        &NEWSLETTER_ROW,
        &NEWSLETTER_WALK,
        &NEWSLETTER_PROBE,
        &NEWSLETTER_PAGE,
        &NEWSLETTER_RESTORE,
        &NEWSLETTER_QUEUE,
        &WEBHOOK_SECRET_ROW,
        &WEBHOOK_SECRET_AUDIT,
        &CAMPAIGN_AUDIENCE,
        &AUDIENCE_TOPIC,
        &AUDIENCE_NESTLOOP_OFF,
        &AUDIENCE_COUNTS_NOTICE,
        &AUDIENCE_COUNTS_PLAIN,
        &AUDIENCE_COUNTS_TOPIC,
        &AUDIENCE_TOPIC_BUDGET,
        &AUDIENCE_TOPIC_OUT,
        &AUDIENCE_FALLBACK_BUDGET,
        &AUDIENCE_TOPIC_CHOSE,
        &AUDIENCE_ESTIMATE,
        &LIST_INBOUND_ENDPOINTS,
        &GET_EMAIL_DETAIL,
        &LIST_INBOX_MESSAGES,
        &LIST_INBOX_FOLDER_MESSAGES,
        &GET_INBOUND_THREAD,
    ]
}

// ---------- shared pieces ----------

/// A refusal before or instead of an answer, with the workspace once the key was accepted.
pub(super) fn refused(workspace: Option<String>, started: Instant, failure: Failure) -> Read {
    finish_write(workspace, started, Err((failure, Vec::new())))
}

/// An accepted key's answer.
pub(super) fn answered(workspace: &str, started: Instant, ran: Result<String, Failure>) -> Read {
    finish_write(
        Some(workspace.to_owned()),
        started,
        ran.map(WriteOk::json)
            .map_err(|failure| (failure, Vec::new())),
    )
}

/// api/src/core/http.ts readLimit(seconds).refusal().
fn read_too_large(seconds: u32) -> Failure {
    let mut failure = Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "READ_TOO_LARGE",
        format!(
            "This request is too broad to answer within {seconds} seconds. Narrow the dates or filters."
        ),
    );
    failure.database_code = Some("57014".to_owned());
    failure
}

/// api/src/core/http.ts budgetedRead's catch: a statement its budget ended (SQLSTATE 57014) is the budget's refusal.
pub(super) fn budgeted(err: DbError, seconds: u32) -> Failure {
    if err.code() == Some("57014") {
        read_too_large(seconds)
    } else {
        err.into_failure()
    }
}

/// Runs a `read_statement_gated!` whose row seeds a read that goes on after it: the key, its charge and what `seed`
/// takes from the row come from one statement, so what the gate judged is what the handler reads. `Err` is the
/// request's answer already: `Read::Unowned` (nothing charged), or the key's or `seed`'s refusal.
pub(super) async fn gated<T, F>(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    statement: &Statement,
    extra: &[&(dyn ToSql + Sync)],
    seed: F,
) -> Result<(Box<Outcome>, T), Read>
where
    F: FnOnce(&KeyRow, &Row) -> Result<T, Failure>,
{
    let mut slot = None;
    let read = run_gated(db, settings, key_hash, statement, extra, |key, row| {
        slot = Some(seed(key, row)?);
        Ok(String::new())
    })
    .await;
    match (read, slot) {
        (Read::Answered(outcome), Some(seed)) if outcome.result.is_ok() => Ok((outcome, seed)),
        (read, _) => Err(read),
    }
}

/// The answer of a read `gated` began.
pub(super) fn finish(
    mut outcome: Box<Outcome>,
    started: Instant,
    result: Result<String, Failure>,
) -> Read {
    outcome.timing = started.elapsed();
    outcome.result = result;
    Read::Answered(outcome)
}

/// Ends a read-only transaction: nothing was written, so it is rolled back either way, and the connection goes back
/// to the pool only when that finished.
macro_rules! released {
    ($conn:ident, $tx:ident, $ran:expr) => {{
        let ran = $ran;
        if $tx.rollback().await {
            $conn.recycle();
        }
        ran
    }};
}

/// JavaScript's `Boolean(value)` of a JSON value (`undefined` for a member left out).
fn js_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0 && !n.is_nan()),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

/// JavaScript's `\s` (and what `String.prototype.trim` removes): WhiteSpace and LineTerminator.
fn js_space(ch: char) -> bool {
    matches!(
        ch,
        '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r' | ' ' | '\u{00A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

/// `text.trim()`.
pub(super) fn js_trimmed(text: &str) -> &str {
    text.trim_matches(js_space)
}

/// `JSON.stringify(text.slice(0, units))`: the first `units` UTF-16 code units. A pair cut in half leaves its high
/// surrogate, which JSON.stringify writes escaped.
pub(super) fn json_js_slice(text: &str, units: usize) -> Result<String, Failure> {
    let mut used = 0usize;
    let mut end = text.len();
    let mut lone = None;
    for (at, ch) in text.char_indices() {
        let len = ch.len_utf16();
        if used + len > units {
            end = at;
            if used < units {
                let mut pair = [0u16; 2];
                lone = ch.encode_utf16(&mut pair).first().copied();
            }
            break;
        }
        used += len;
    }
    let kept = text.get(..end).ok_or_else(Failure::internal)?;
    let mut json = serde_json::to_string(kept).map_err(|_| Failure::internal())?;
    if let Some(high) = lone {
        json.pop();
        json.push_str(&format!("\\u{high:04x}\""));
    }
    Ok(json)
}

/// `JSON.stringify` of a value serde writes as JavaScript does (strings, integers, booleans, null and arrays of them).
pub(super) fn json_of<T: Serialize + ?Sized>(value: &T) -> Result<String, Failure> {
    serde_json::to_string(value).map_err(|_| Failure::internal())
}

/// One member of an `Object`, or the failure of a value that cannot be written.
pub(super) fn put<T: Serialize + ?Sized>(
    object: &mut Object,
    name: &str,
    value: &T,
) -> Result<(), Failure> {
    object.member(name, value).ok_or_else(Failure::internal)
}

// ---------- GET /v1/campaigns/{id} ----------

/// `$4` the campaign, `$5` config.multiTenant.
const GET_CAMPAIGN_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::BOOL);

/// getCampaign's key. A campaign whose draft is past LARGE_READ_RESERVE_THRESHOLD twice over (withBoundedRead), a hosted
/// draft that can still be edited (its read records the agent's visit in a Durable Object) and a large campaign in
/// flight without the tally triggers are TypeScript's to answer; no campaign of that ID passes, and answers 404.
static GET_CAMPAIGN_GATE: Statement = read_statement_gated!(
    "read_r5c_get_campaign_gate",
    GET_CAMPAIGN_PARAMS,
    r#"NOT EXISTS (
    SELECT 1 FROM sending_campaigns c
    WHERE c.workspace_id = credential.workspace_id AND c.id = $4::text
      AND (
        coalesce(octet_length(c.draft::text), 0) > 131072
        OR ($5::bool AND c.archived_at IS NULL AND (c.state = 'draft' OR (c.state = 'failed' AND c.expanded = 0)))
        OR (c.state IN ('preparing','scheduled','sending','paused') AND c.total >= 10000
            AND NOT (SELECT count(*) = 3 FROM pg_trigger WHERE tgrelid = 'sending_emails'::regclass
                     AND tgname = ANY(ARRAY['sending_tally_insert','sending_tally_update','sending_tally_delete']::text[])
                     AND tgenabled <> 'D'))
      )
  )"#,
    "SELECT true AS r5c_ready"
);

pub(crate) async fn get_campaign(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    let started = Instant::now();
    let extra: [&(dyn ToSql + Sync); 2] = [&id, &settings.multi_tenant];
    let key = match authenticate_gated(db, settings, key_hash, &GET_CAMPAIGN_GATE, &extra).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => return refused(None, started, failure),
    };
    let ran = async {
        auth::require_read(&key.row, &AUDIENCE_READ)?;
        load_campaign_detail(db, settings, &key.row, id)
            .await?
            .ok_or_else(|| not_found("Campaign"))
    }
    .await;
    with_read_limit(
        answered(&key.row.workspace_id, started, ran),
        CAMPAIGN_READ_SECONDS,
    )
}

// ---------- GET /v1/newsletters/{id} ----------

/// budgetedRead's `SET LOCAL statement_timeout = '3s'`.
static NEWSLETTER_BUDGET: Statement = Statement::read(
    "read_r5c_newsletter_budget",
    &[],
    "SELECT set_config('statement_timeout', '3000', true)",
);

/// `$1` the workspace, `$2` the list: a list that is a newsletter.
static NEWSLETTER_ROW: Statement = Statement::read(
    "read_r5c_newsletter_row",
    &[Type::TEXT, Type::TEXT],
    "SELECT id, name, newsletter_from, newsletter_from_name, created_at::text AS created_at, newsletter_readers \
     FROM audience_lists WHERE workspace_id = $1 AND id = $2 AND newsletter_from IS NOT NULL LIMIT 1",
);

/// newsletters.ts walkingTheKey, before its work.
static NEWSLETTER_WALK: Statement = Statement::read(
    "read_r5c_newsletter_walk",
    &[],
    "SELECT set_config('enable_bitmapscan', 'off', true), set_config('enable_seqscan', 'off', true), \
     set_config('enable_hashjoin', 'off', true), set_config('enable_mergejoin', 'off', true)",
);

/// `$1` the workspace, `$2` the list: a row when the list has more than NEWSLETTER_READERS.exactUpTo members.
static NEWSLETTER_PROBE: Statement = Statement::read(
    "read_r5c_newsletter_probe",
    &[Type::TEXT, Type::TEXT],
    "SELECT 1 FROM audience_list_members WHERE workspace_id = $1 AND list_id = $2 ORDER BY contact_id OFFSET 10000 LIMIT 1",
);

/// newsletters.ts readersPage from the list's first member, for exactUpTo + 1 members: `$1` the workspace, `$2` the
/// list, `$3` the UTC day the window starts on.
static NEWSLETTER_PAGE: Statement = Statement::read(
    "read_r5c_newsletter_page",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "WITH page AS MATERIALIZED (
      SELECT m.contact_id, m.created_at FROM audience_list_members m
      WHERE m.workspace_id = $1 AND m.list_id = $2 AND m.contact_id > '' ORDER BY m.contact_id LIMIT 10001)
    SELECT coalesce((SELECT jsonb_agg(jsonb_build_array(day, n)) FROM (
        SELECT least(181::int, greatest(-1, (p.created_at AT TIME ZONE 'UTC')::date - $3::date)) AS day, count(*)::int AS n
        FROM page p CROSS JOIN LATERAL (SELECT c.workspace_id, c.deleted_at, c.suppressed, c.marketing_consent FROM audience_contacts c WHERE c.id = p.contact_id LIMIT 1) c
        WHERE c.workspace_id = $1 AND c.deleted_at IS NULL AND NOT c.suppressed AND c.marketing_consent = 'subscribed' GROUP BY 1) d), '[]'::jsonb) AS days",
);

/// newsletters.ts walkingTheKey, after its work.
static NEWSLETTER_RESTORE: Statement = Statement::read(
    "read_r5c_newsletter_restore",
    &[],
    "SELECT set_config(name, reset_val, true) FROM pg_settings \
     WHERE name IN ('enable_bitmapscan', 'enable_seqscan', 'enable_hashjoin', 'enable_mergejoin')",
);

/// newsletters.ts queueReaders: `$1` the workspace, `$2` the list. One job row per list; the job is durable, and the
/// worker's poll (or the minute's cron) runs it without a wake from here.
static NEWSLETTER_QUEUE: Statement = Statement::write(
    "read_r5c_newsletter_queue",
    &[Type::TEXT, Type::TEXT],
    "INSERT INTO jobs(id,type,workspace_id,payload,available_at)
    VALUES ('newsletter-readers:' || $2::text,'audience.newsletterReaders',$1,jsonb_build_object('listId', $2::text),now())
    ON CONFLICT(id) DO UPDATE SET status='pending',attempts=0,payload=excluded.payload,available_at=excluded.available_at,lease_until=NULL,last_error=NULL
    WHERE jobs.status IN ('completed','failed')",
);

/// What getNewsletter's transaction read.
struct NewsletterFound {
    id: String,
    name: String,
    from: String,
    from_name: Option<String>,
    created_at: String,
    /// `readersView`, written; nothing for a large list never counted.
    readers: Option<String>,
    due: bool,
}

pub(crate) async fn get_newsletter(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    let started = Instant::now();
    let key = match authenticate(db, settings, key_hash).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => return refused(None, started, failure),
    };
    let ran = newsletter(db, settings, &key.row, id).await;
    answered(&key.row.workspace_id, started, ran)
}

async fn newsletter(
    db: &Database,
    settings: &Owned,
    key: &KeyRow,
    id: &str,
) -> Result<String, Failure> {
    auth::require_unrestricted(key, "Newsletters need", &AUDIENCE_READ_WORKSPACE)?;
    auth::require_read(key, &AUDIENCE_READ)?;
    let public_url = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let workspace = key.workspace_id.as_str();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction_read_only(deadline, false).await?;
    let found = released!(conn, tx, newsletter_read(&mut tx, workspace, id).await)?;
    // Outside the read: a large list's count is refreshed in the background, and this read answers from the last one.
    if found.due {
        db.query(&NEWSLETTER_QUEUE, &[&workspace, &id]).await?;
    }
    // `new URL('/newsletters/' + encodeURIComponent(id), publicUrl).href`: the URL parser resolves an ID that is one or
    // two dots as a path segment (writes/keys_settings.rs newsletter_url).
    let url = match found.id.as_str() {
        "." => format!("{public_url}/newsletters/"),
        ".." => format!("{public_url}/"),
        id => format!("{public_url}/newsletters/{}", encode_uri_component(id)),
    };
    let mut out = Object::open();
    put(&mut out, "id", &found.id)?;
    put(&mut out, "name", &found.name)?;
    put(&mut out, "from", &found.from)?;
    put(&mut out, "fromName", &found.from_name)?;
    put(&mut out, "url", &url)?;
    put(&mut out, "createdAt", &iso_req(&found.created_at)?)?;
    out.raw("readers", found.readers.as_deref().unwrap_or("null"));
    Ok(out.close())
}

fn newsletter_budget(err: DbError) -> Failure {
    budgeted(err, NEWSLETTER_READ_SECONDS)
}

async fn newsletter_read(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
) -> Result<NewsletterFound, Failure> {
    tx.query(&NEWSLETTER_BUDGET, &[])
        .await
        .map_err(newsletter_budget)?;
    let rows = tx
        .query(&NEWSLETTER_ROW, &[&workspace, &id])
        .await
        .map_err(newsletter_budget)?;
    let row = rows.first().ok_or_else(|| not_found("Newsletter"))?;
    let stored: Option<Value> = column(row, "newsletter_readers")?;
    tx.query(&NEWSLETTER_WALK, &[])
        .await
        .map_err(newsletter_budget)?;
    let large = !tx
        .query(&NEWSLETTER_PROBE, &[&workspace, &id])
        .await
        .map_err(newsletter_budget)?
        .is_empty();
    let (readers, due) = if large {
        stored_readers(stored.as_ref())?
    } else {
        let now = clock::unix_ms();
        let window = i64::try_from(NEWSLETTER_DAYS - 1).map_err(|_| Failure::internal())?;
        let since = clock::iso(now - window * 86_400_000).ok_or_else(Failure::internal)?;
        let since = since.get(..10).ok_or_else(Failure::internal)?;
        let counted_at = clock::iso(now).ok_or_else(Failure::internal)?;
        let page = tx
            .query(&NEWSLETTER_PAGE, &[&workspace, &id, &since])
            .await
            .map_err(newsletter_budget)?;
        let days: Value = column(page.first().ok_or_else(Failure::internal)?, "days")?;
        (Some(counted_readers(&days, since, &counted_at)?), false)
    };
    tx.query(&NEWSLETTER_RESTORE, &[])
        .await
        .map_err(newsletter_budget)?;
    Ok(NewsletterFound {
        id: column(row, "id")?,
        name: column(row, "name")?,
        from: column(row, "newsletter_from")?,
        from_name: column(row, "newsletter_from_name")?,
        created_at: column(row, "created_at")?,
        readers,
        due,
    })
}

/// A large list's readers as its last background count left them (`readersView` of the stored pass), and
/// `readersDue`: never counted, or counted an hour ago or more.
fn stored_readers(stored: Option<&Value>) -> Result<(Option<String>, bool), Failure> {
    let Some(stored) = stored.filter(|stored| js_truthy(Some(*stored))) else {
        return Ok((None, true));
    };
    let counted = stored
        .get("countedAt")
        .and_then(Value::as_str)
        .and_then(clock::ms_from_iso);
    let due = counted.is_some_and(|at| clock::unix_ms() - at >= NEWSLETTER_REFRESH_MS);
    let mut view = Object::open();
    for name in ["count", "daily", "since", "countedAt"] {
        if let Some(member) = stored.get(name) {
            put(&mut view, name, member)?;
        }
    }
    Ok((Some(view.close()), due))
}

/// newsletters.ts addPage over one page from an empty pass, then `readersView`.
fn counted_readers(days: &Value, since: &str, counted_at: &str) -> Result<String, Failure> {
    let mut daily = [0i64; NEWSLETTER_DAYS];
    let mut count = 0i64;
    for pair in days.as_array().ok_or_else(Failure::internal)? {
        let day = pair
            .get(0)
            .and_then(Value::as_i64)
            .ok_or_else(Failure::internal)?;
        let joined = pair
            .get(1)
            .and_then(Value::as_i64)
            .ok_or_else(Failure::internal)?;
        count += joined;
        if let Some(slot) = usize::try_from(day).ok().and_then(|day| daily.get_mut(day)) {
            *slot += joined;
        }
    }
    let mut view = Object::open();
    put(&mut view, "count", &count)?;
    put(&mut view, "daily", daily.as_slice())?;
    put(&mut view, "since", since)?;
    put(&mut view, "countedAt", counted_at)?;
    Ok(view.close())
}

// ---------- GET /v1/webhooks/{id}/secret ----------

/// `$1` the workspace, `$2` the webhook (deliveries.ts getWebhook).
static WEBHOOK_SECRET_ROW: Statement = Statement::read(
    "read_r5c_webhook_secret_row",
    &[Type::TEXT, Type::TEXT],
    "SELECT url, encrypted_secret FROM operation_webhooks WHERE workspace_id = $1 AND id = $2 LIMIT 1",
);

/// deliveries.ts recordSecret(…, 'revealed') for an API key: `$1` the workspace, `$2` the row's ID, `$3` the
/// webhook, `$4` the key.
static WEBHOOK_SECRET_AUDIT: Statement = Statement::write(
    "read_r5c_webhook_secret_audit",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO webhook_secret_audit (workspace_id, id, webhook_id, action, actor_key_id, credential, actor_email) \
     VALUES ($1, $2, $3, 'revealed', $4, 'apiKey', NULL)",
);

pub(crate) async fn reveal_webhook_secret(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let key = match authenticate(db, settings, key_hash).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => return refused(None, started, failure),
    };
    let mut headers = Vec::new();
    let ran = match reveal(db, settings, &key, id, audit, &mut headers).await {
        Ok(body) => Ok(WriteOk::json(body).with_headers(headers)),
        Err(failure) => Err((failure, headers)),
    };
    finish_write(Some(key.row.workspace_id.clone()), started, ran)
}

/// The handler after its key: webhookManager, the webhook, the workspace's reveals this minute, then the secret, handed
/// out only once the hand-out log and the audit trail have both committed. `headers` holds `Cache-Control: no-store`
/// from the moment the webhook was found, as TypeScript sets it, for the answer and for a refusal.
async fn reveal(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    audit: &AuditMeta,
    headers: &mut Vec<(HeaderName, HeaderValue)>,
) -> Result<String, Failure> {
    auth::require_unrestricted(&key.row, "Webhooks need", &CONFIGURATION_READ_WORKSPACE)?;
    auth::require_manage(&key.row, &CONFIGURATION_WRITE)?;
    let keys = settings
        .webhook_keys
        .as_ref()
        .ok_or_else(Failure::internal)?;
    let workspace = key.row.workspace_id.as_str();
    let rows = db.query(&WEBHOOK_SECRET_ROW, &[&workspace, &id]).await?;
    let row = rows.first().ok_or_else(|| not_found("Webhook"))?;
    let url: String = column(row, "url")?;
    let sealed: String = column(row, "encrypted_secret")?;
    headers.push((CACHE_CONTROL, HeaderValue::from_static("no-store")));
    if !charge_budget(db, workspace, "webhook-secret:reveal", REVEALS_PER_MINUTE).await? {
        return Err(Failure::new(
            StatusCode::TOO_MANY_REQUESTS,
            "REVEAL_RATE_LIMITED",
            format!(
                "This workspace read signing secrets back {REVEALS_PER_MINUTE} times in the last minute. Retry after the window resets."
            ),
        )
        .retry_seconds(60));
    }
    let secret = keys.decrypt(&sealed, &format!("{workspace}:live:{id}"))?;
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let recorded: Result<(), Failure> = async {
        let handed_out = new_id("wsa");
        tx.query(
            &WEBHOOK_SECRET_AUDIT,
            &[&workspace, &handed_out, &id, &key.id],
        )
        .await
        .map_err(map_db_error)?;
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "webhook.secret_reveal",
            Some("webhook"),
            Some(id),
            &json!({ "url": webhook_url_hint(&url) }),
        )
        .await
        .map_err(map_db_error)?;
        Ok(())
    }
    .await;
    match recorded {
        Ok(()) => {
            tx.commit().await?;
            conn.recycle();
        }
        Err(failure) => {
            if tx.rollback().await {
                conn.recycle();
            }
            return Err(failure);
        }
    }
    json_of(&json!({ "secret": secret }))
}

// ---------- GET /v1/campaigns/{id}/audience ----------

/// `$4` the campaign.
const CAMPAIGN_AUDIENCE_PARAMS: &[Type] = auth_params!(Type::TEXT);

/// previewCampaignAudience's key and its campaign (findCampaign for a key on no sender domain). An audience that names
/// anything but a list (a segment, exclusions, a send order) is counted by TypeScript; an audience that is no object,
/// or names no list, passes and answers 422, and no campaign of that ID answers 404.
static CAMPAIGN_AUDIENCE: Statement = read_statement_gated!(
    "read_r5c_campaign_audience",
    CAMPAIGN_AUDIENCE_PARAMS,
    r#"NOT EXISTS (
    SELECT 1 FROM sending_campaigns c
    WHERE c.workspace_id = credential.workspace_id AND c.id = $4::text
      AND jsonb_typeof(c.draft->'audience') = 'object' AND (c.draft->'audience') - 'listId' <> '{}'::jsonb
  )"#,
    "SELECT true AS found, c.draft->'audience' AS audience, c.draft->'requiredNotice' AS required_notice,
  c.draft->'topicId' AS topic, c.audience_estimate::int8 AS audience_estimate
FROM sending_campaigns c
WHERE ",
    auth_ok!(),
    " AND jsonb_array_length(credential.domains) = 0 AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')
  AND c.workspace_id = credential.workspace_id AND c.id = $4::text
LIMIT 1"
);

/// audience/topics.ts topicRule(…, active = false): `$1` the workspace, `$2` the topic, archived or not.
static AUDIENCE_TOPIC: Statement = Statement::read(
    "read_r5c_audience_topic",
    &[Type::TEXT, Type::TEXT],
    "SELECT subscribed_by_default FROM audience_topics WHERE workspace_id = $1 AND id = $2 LIMIT 1",
);

/// audience/counts.ts riskyByHash's `SET LOCAL enable_nestloop = off`.
static AUDIENCE_NESTLOOP_OFF: Statement = Statement::read(
    "read_r5c_audience_nestloop_off",
    &[],
    "SELECT set_config('enable_nestloop', 'off', true)",
);

/// audience/counts.ts countCampaignAudienceForDisplay's statement with listRisky: `$1` the workspace, `$2` the list.
/// `$join` is topicChoiceJoin and `$reach` the consent and topic the risky members are counted under.
macro_rules! audience_counts {
    ($join:literal, $reach:literal) => {
        concat!(
            "SELECT coalesce(sum(c.subscribed), 0)::int AS subscribed, coalesce(sum(c.unsubscribed), 0)::int AS unsubscribed,
      coalesce(sum(c.unknown), 0)::int AS unknown, coalesce(sum(c.suppressed), 0)::int AS suppressed, (SELECT coalesce(jsonb_object_agg(risk, n), '{}'::jsonb) FROM (
    SELECT c.risk, count(*)::int AS n FROM audience_contacts c ",
            $join,
            "
    WHERE c.workspace_id = $1 AND c.risk IS NOT NULL AND NOT c.risk_allowed AND c.deleted_at IS NULL AND NOT c.suppressed
      ",
            $reach,
            "
      AND EXISTS (SELECT 1 FROM audience_list_members m WHERE m.workspace_id = c.workspace_id AND m.list_id = $2 AND m.contact_id = c.id)
    GROUP BY c.risk) r) AS risky
    FROM audience_lists l LEFT JOIN audience_list_counts c ON c.workspace_id = l.workspace_id AND c.list_id = l.id
    WHERE l.workspace_id = $1 AND l.id = $2
    GROUP BY l.id"
        )
    };
}

/// A required notice: every member not suppressed, whatever its consent, and no topic.
static AUDIENCE_COUNTS_NOTICE: Statement = Statement::read(
    "read_r5c_audience_counts_notice",
    &[Type::TEXT, Type::TEXT],
    audience_counts!("", ""),
);

/// A marketing send without a topic.
static AUDIENCE_COUNTS_PLAIN: Statement = Statement::read(
    "read_r5c_audience_counts_plain",
    &[Type::TEXT, Type::TEXT],
    audience_counts!("", "AND c.marketing_consent = 'subscribed'"),
);

/// A marketing send on a topic: `$3` the topic, `$4` whether contacts get it without choosing.
static AUDIENCE_COUNTS_TOPIC: Statement = Statement::read(
    "read_r5c_audience_counts_topic",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    audience_counts!(
        "LEFT JOIN audience_contact_topics topic_choice ON topic_choice.workspace_id = c.workspace_id AND topic_choice.topic_id = $3 AND topic_choice.contact_id = c.id",
        "AND c.marketing_consent = 'subscribed' AND coalesce(topic_choice.subscribed, $4)"
    ),
);

/// audience/counts.ts TOPIC_COUNT_MS.
static AUDIENCE_TOPIC_BUDGET: Statement = Statement::read(
    "read_r5c_audience_topic_budget",
    &[],
    "SELECT set_config('statement_timeout', '1500', true)",
);

/// audience/counts.ts listTopicOut: `$1` the workspace, `$2` the topic, `$3` the choice that leaves a contact out,
/// `$4` the list.
static AUDIENCE_TOPIC_OUT: Statement = Statement::read(
    "read_r5c_audience_topic_out",
    &[Type::TEXT, Type::TEXT, Type::BOOL, Type::TEXT],
    "SELECT count(*)::int AS n FROM audience_contact_topics ct
    JOIN audience_contacts c ON c.id = ct.contact_id AND c.workspace_id = ct.workspace_id
    WHERE ct.workspace_id = $1 AND ct.topic_id = $2 AND ct.subscribed = $3
      AND c.deleted_at IS NULL AND NOT c.suppressed AND c.marketing_consent = 'subscribed'
      AND EXISTS (SELECT 1 FROM audience_list_members m WHERE m.workspace_id = ct.workspace_id AND m.list_id = $4 AND m.contact_id = ct.contact_id)",
);

/// audience/counts.ts TOPIC_FALLBACK_MS.
static AUDIENCE_FALLBACK_BUDGET: Statement = Statement::read(
    "read_r5c_audience_fallback_budget",
    &[],
    "SELECT set_config('statement_timeout', '500', true)",
);

/// boundedTopicOut's fallback: the topic's own choices in the workspace. `$1` the workspace, `$2` the topic, `$3` the
/// choice counted.
static AUDIENCE_TOPIC_CHOSE: Statement = Statement::read(
    "read_r5c_audience_topic_chose",
    &[Type::TEXT, Type::TEXT, Type::BOOL],
    "SELECT count(*)::int AS n FROM audience_contact_topics
    WHERE workspace_id = $1 AND topic_id = $2 AND subscribed = $3",
);

/// savedCampaignAudience's estimate: `$1` the workspace, `$2` the campaign, `$3` the eligible count.
static AUDIENCE_ESTIMATE: Statement = Statement::write(
    "read_r5c_audience_estimate",
    &[Type::TEXT, Type::TEXT, Type::INT8],
    "UPDATE sending_campaigns SET audience_estimate = $3::int WHERE workspace_id = $1 AND id = $2",
);

/// The campaign as previewCampaignAudience reads it.
struct AudienceSeed {
    audience: Option<Value>,
    required_notice: Option<Value>,
    topic: Option<Value>,
    estimate: Option<i64>,
}

/// audience/topics.ts TopicRule.
struct TopicRule {
    id: String,
    subscribed_by_default: bool,
}

pub(crate) async fn preview_campaign_audience(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    _query: &CampaignAudienceQuery,
) -> Read {
    let started = Instant::now();
    let seeded = gated(
        db,
        settings,
        key_hash,
        &CAMPAIGN_AUDIENCE,
        &[&id],
        |key, row| {
            auth::require_unrestricted(
                key,
                "A campaign’s audience and delivery need",
                &AUDIENCE_READ_WORKSPACE,
            )?;
            auth::require_read(key, &AUDIENCE_READ)?;
            if column::<Option<bool>>(row, "found")? != Some(true) {
                return Err(not_found("Campaign"));
            }
            Ok(AudienceSeed {
                audience: column(row, "audience")?,
                required_notice: column(row, "required_notice")?,
                topic: column(row, "topic")?,
                estimate: column(row, "audience_estimate")?,
            })
        },
    )
    .await;
    let (outcome, seed) = match seeded {
        Ok(seeded) => seeded,
        Err(read) => return read,
    };
    let ran = match outcome.workspace.as_deref() {
        Some(workspace) => campaign_audience(db, workspace, id, &seed).await,
        None => Err(Failure::internal()),
    };
    finish(outcome, started, ran)
}

/// views.ts savedCampaignAudience (without readiness) over displayAudience and countCampaignAudienceForDisplay.
async fn campaign_audience(
    db: &Database,
    workspace: &str,
    campaign: &str,
    seed: &AudienceSeed,
) -> Result<String, Failure> {
    // AudienceSpec.safeParse: the statement let through only an audience that names nothing but its list.
    let list = seed
        .audience
        .as_ref()
        .and_then(Value::as_object)
        .filter(|audience| audience.keys().all(|name| name == "listId"))
        .and_then(|audience| audience.get("listId"))
        .and_then(Value::as_str)
        .filter(|list| (1..=120).contains(&js_len(list)));
    let Some(list) = list else {
        let mut failure = Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "CAMPAIGN_INCOMPLETE",
            "Choose an audience list before counting recipients.",
        );
        failure.field = Some("audience.listId");
        return Err(failure);
    };
    // front-door.ts campaignTopic(…, false): a draft's topic, archived or not, unless it is a required notice.
    let notice = seed.required_notice.as_ref();
    let named = seed
        .topic
        .as_ref()
        .and_then(Value::as_str)
        .filter(|topic| !topic.is_empty());
    let topic = match named {
        Some(topic) if !js_truthy(notice) => {
            let rows = db.query(&AUDIENCE_TOPIC, &[&workspace, &topic]).await?;
            let Some(row) = rows.first() else {
                let mut failure = Failure::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "TOPIC_NOT_FOUND",
                    format!("Topic {topic} was not found."),
                );
                failure.field = Some("topicId");
                return Err(failure);
            };
            Some(TopicRule {
                id: topic.to_owned(),
                subscribed_by_default: column(row, "subscribed_by_default")?,
            })
        }
        _ => None,
    };
    let required_notice = notice == Some(&Value::Bool(true));
    let topic = if required_notice { None } else { topic };

    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction_read_only(deadline, false).await?;
    let counted = released!(
        conn,
        tx,
        list_counts(&mut tx, workspace, list, required_notice, topic.as_ref()).await
    )?;
    let Some(counted) = counted else {
        return Err(not_found("List"));
    };
    let (out, approximate) = match &topic {
        Some(topic) => bounded_topic_out(db, workspace, list, topic, counted.subscribed).await?,
        None => (0, false),
    };
    let not_subscribed = counted.unsubscribed + counted.unknown;
    let reached = if required_notice {
        counted.subscribed + not_subscribed
    } else {
        counted.subscribed - out
    };
    let eligible = (reached - counted.risky).max(0);
    let mut body = Object::open();
    put(
        &mut body,
        "matched",
        &(counted.subscribed + not_subscribed + counted.suppressed),
    )?;
    put(&mut body, "eligible", &eligible)?;
    put(&mut body, "suppressed", &counted.suppressed)?;
    let unsubscribed = if required_notice {
        0
    } else {
        not_subscribed + out
    };
    put(&mut body, "unsubscribed", &unsubscribed)?;
    put(&mut body, "risky", &counted.risky)?;
    let mut reasons = Object::open();
    for (risk, count) in RISKS.iter().zip(counted.by_reason) {
        put(&mut reasons, risk, &count)?;
    }
    body.raw("riskyByReason", &reasons.close());
    if topic.is_some() {
        put(&mut body, "topicExcluded", &out)?;
    }
    if approximate {
        body.raw("approximate", "true");
    }
    // The estimate is kept for the campaign list; a write that fails changes nothing about the answer.
    if seed.estimate != Some(eligible) {
        drop(
            db.query(&AUDIENCE_ESTIMATE, &[&workspace, &campaign, &eligible])
                .await,
        );
    }
    Ok(body.close())
}

/// A list's counts by consent state and its risky members by reason (riskyFrom).
struct ListCounts {
    subscribed: i64,
    unsubscribed: i64,
    unknown: i64,
    suppressed: i64,
    risky: i64,
    by_reason: [i64; 6],
}

/// countCampaignAudienceForDisplay's statement, nested loops off for the transaction. Nothing for a list the
/// workspace does not have.
async fn list_counts(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    list: &str,
    required_notice: bool,
    topic: Option<&TopicRule>,
) -> Result<Option<ListCounts>, Failure> {
    tx.query(&AUDIENCE_NESTLOOP_OFF, &[])
        .await
        .map_err(DbError::into_failure)?;
    let rows = match topic {
        Some(topic) => {
            tx.query(
                &AUDIENCE_COUNTS_TOPIC,
                &[&workspace, &list, &topic.id, &topic.subscribed_by_default],
            )
            .await
        }
        None if required_notice => {
            tx.query(&AUDIENCE_COUNTS_NOTICE, &[&workspace, &list])
                .await
        }
        None => tx.query(&AUDIENCE_COUNTS_PLAIN, &[&workspace, &list]).await,
    }
    .map_err(DbError::into_failure)?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let risky: Option<Value> = column(row, "risky")?;
    let mut by_reason = [0i64; 6];
    let mut total = 0i64;
    if let Some(Value::Object(counts)) = &risky {
        for (slot, risk) in by_reason.iter_mut().zip(RISKS) {
            if let Some(count) = counts.get(risk) {
                let count = count.as_i64().ok_or_else(Failure::internal)?;
                *slot += count;
                total += count;
            }
        }
    }
    Ok(Some(ListCounts {
        subscribed: i64::from(column::<i32>(row, "subscribed")?),
        unsubscribed: i64::from(column::<i32>(row, "unsubscribed")?),
        unknown: i64::from(column::<i32>(row, "unknown")?),
        suppressed: i64::from(column::<i32>(row, "suppressed")?),
        risky: total,
        by_reason,
    }))
}

/// audience/counts.ts boundedTopicOut: how many of the list's subscribers the topic leaves out, and whether that is
/// approximate. The exact count gets TOPIC_COUNT_MS; past it the topic's own choices in the workspace get
/// TOPIC_FALLBACK_MS; past that, none left out.
async fn bounded_topic_out(
    db: &Database,
    workspace: &str,
    list: &str,
    topic: &TopicRule,
    subscribed: i64,
) -> Result<(i64, bool), Failure> {
    let choice = !topic.subscribed_by_default;
    let exact = within(
        db,
        &AUDIENCE_TOPIC_BUDGET,
        &AUDIENCE_TOPIC_OUT,
        &[&workspace, &topic.id, &choice, &list],
    )
    .await?;
    if let Some(chose) = exact {
        let out = if topic.subscribed_by_default {
            chose
        } else {
            (subscribed - chose).max(0)
        };
        return Ok((out, false));
    }
    let chose = within(
        db,
        &AUDIENCE_FALLBACK_BUDGET,
        &AUDIENCE_TOPIC_CHOSE,
        &[&workspace, &topic.id, &choice],
    )
    .await?;
    Ok(match chose {
        None => (0, true),
        Some(chose) if topic.subscribed_by_default => (chose.min(subscribed), true),
        Some(chose) => ((subscribed - chose).max(0), true),
    })
}

/// boundedTopicOut's `within`: one count (`n`) in a transaction of its own under `budget`'s statement timeout, which
/// ends with it. Nothing when the count ran out of time.
async fn within(
    db: &Database,
    budget: &Statement,
    count: &Statement,
    values: &[&(dyn ToSql + Sync)],
) -> Result<Option<i64>, Failure> {
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction_read_only(deadline, false).await?;
    let ran: Result<Option<i64>, Failure> = async {
        tx.query(budget, &[]).await.map_err(DbError::into_failure)?;
        match tx.query(count, values).await {
            Ok(rows) => {
                let counted = rows
                    .first()
                    .map(|row| column::<i32>(row, "n"))
                    .transpose()?;
                Ok(Some(i64::from(counted.unwrap_or(0))))
            }
            Err(err) if err.code() == Some("57014") => Ok(None),
            Err(err) => Err(err.into_failure()),
        }
    }
    .await;
    released!(conn, tx, ran)
}
// ---------- GET /v1/inbound/endpoints ----------

/// Whether every rule of the workspace has its compiled form in the plan (rituals/plan.ts Programs). overview.ts
/// ritualCalls compiles the ones that have none, which this server cannot: such a workspace is TypeScript's to answer,
/// as is one whose configuration lists its rules as anything but an array.
macro_rules! rituals_compiled {
    () => {
        "NOT EXISTS (
    SELECT 1 FROM mail_ritual_configs c
    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(c.config->'rituals') = 'array' THEN c.config->'rituals' ELSE '[]'::jsonb END) AS r(item)
    WHERE c.workspace_id = credential.workspace_id
      AND coalesce(jsonb_typeof(c.programs->'rituals'->(r.item->>'key')), '') <> 'object'
  ) AND NOT EXISTS (
    SELECT 1 FROM mail_ritual_configs c
    WHERE c.workspace_id = credential.workspace_id
      AND coalesce(jsonb_typeof(c.config->'rituals'), 'null') NOT IN ('array', 'null')
  )"
    };
}
pub(super) use rituals_compiled;

/// `$4` the limit and one to spare, `$5` addressId, `$6` whether the page is the first, `$7` to `$9` the cursor
/// (overview.ts decodeEndpoint: unnamed, key, id).
const INBOUND_ENDPOINTS_PARAMS: &[Type] = auth_params!(
    Type::INT8,
    Type::TEXT,
    Type::BOOL,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT
);

/// listInboundEndpoints' statement: the page of endpoints (named ones by name, then webhooks without a name), how many
/// routes name each, and the rules' configuration and plan. Each row is what `RawEndpoint` reads plus what
/// endpointEntry reads of an unnamed webhook.
static LIST_INBOUND_ENDPOINTS: Statement = read_statement_gated!(
    "read_r5c_list_inbound_endpoints",
    INBOUND_ENDPOINTS_PARAMS,
    rituals_compiled!(),
    "SELECT cfg.config, cfg.programs, listed.items
FROM (SELECT 1) one
LEFT JOIN mail_ritual_configs cfg ON cfg.workspace_id = credential.workspace_id AND ",
    mailbox_admin_ok!(),
    "
CROSS JOIN LATERAL (
  WITH page AS (SELECT h.id, h.key, h.type, h.url, h.name, h.description, h.event_types, h.mailbox_ids, h.verified, h.expires_at, h.declined_at,
      h.created_at, h.paused, h.reconfirm, h.encrypted_target, h.per_minute, h.retry_on_timeout, h.idempotent, h.request_from
    FROM mailbox_webhooks h WHERE ",
    mailbox_admin_ok!(),
    " AND h.workspace_id = credential.workspace_id
      AND ($5::text IS NULL OR (h.type = 'webhook' AND h.event_types ? 'message.received' AND (h.mailbox_ids IS NULL OR h.mailbox_ids ? $5::text)))
      AND ($6::boolean OR (h.key IS NULL, coalesce(h.key, ''), h.id) > ($7::boolean, $8::text, $9::text))
    ORDER BY h.key IS NULL, coalesce(h.key, ''), h.id LIMIT $4::bigint),
  usage AS (SELECT d AS id, count(*)::int AS n FROM mail_routes r CROSS JOIN LATERAL jsonb_array_elements_text(r.destinations) d
    WHERE r.workspace_id = credential.workspace_id AND jsonb_typeof(r.destinations) = 'array' AND r.destinations ?| ARRAY(SELECT id FROM page) AND d IN (SELECT id FROM page) GROUP BY d)
  SELECT coalesce(jsonb_agg(jsonb_build_object('id', p.id, 'key', p.key, 'type', p.type, 'url', p.url, 'verified', p.verified,
      'expiresAt', p.expires_at::text, 'declinedAt', p.declined_at::text, 'createdAt', p.created_at::text,
      'paused', p.paused, 'reconfirm', p.reconfirm, 'encryptedTarget', p.encrypted_target, 'perMinute', p.per_minute,
      'retryOnTimeout', p.retry_on_timeout, 'idempotent', p.idempotent, 'requestFrom', p.request_from, 'lastError', NULL::text,
      'name', p.name, 'description', p.description, 'eventTypes', p.event_types,
      'routes', coalesce((SELECT n FROM usage WHERE usage.id = p.id), 0))
    ORDER BY p.key IS NULL, coalesce(p.key, ''), p.id), '[]'::jsonb) AS items
  FROM page p
) listed"
);

/// overview.ts decodeEndpoint's value.
struct EndpointCursor {
    unnamed: bool,
    key: String,
    id: String,
}

/// overview.ts encodeEndpoint.
fn encode_endpoint_cursor(unnamed: bool, key: &str, id: &str) -> Result<String, Failure> {
    Ok(base64url_encode(json_of(&(unnamed, key, id))?.as_bytes()))
}

/// A cursor exactly as encodeEndpoint writes one. Node's decoder also takes other spellings of the same bytes, and
/// other JSON for the same tuple: what this does not read back byte for byte is left to TypeScript.
fn endpoint_cursor(raw: &str) -> Option<EndpointCursor> {
    let bytes = base64url_decode_strict(raw)?;
    let (unnamed, key, id): (bool, String, String) = serde_json::from_slice(&bytes).ok()?;
    let written = encode_endpoint_cursor(unnamed, &key, &id).ok()?;
    (written == raw && !key.contains('\0') && !id.contains('\0')).then_some(EndpointCursor {
        unnamed,
        key,
        id,
    })
}

/// What endpointEntry reads of a row beside `RawEndpoint`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListedEndpoint {
    pub(super) id: String,
    pub(super) key: Option<String>,
    pub(super) url: Option<String>,
    pub(super) name: Option<String>,
    pub(super) description: Option<String>,
    pub(super) paused: bool,
    pub(super) event_types: Value,
    pub(super) routes: i64,
}

pub(crate) async fn list_inbound_endpoints(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &InboundEndpointsQuery,
) -> Read {
    // routes.rs hands this over only with the encryption keys set. Nothing was charged or read yet.
    let Some(keys) = settings.webhook_keys.as_ref() else {
        return Read::Unowned;
    };
    let after = match query.cursor.as_deref() {
        None | Some("") => None,
        Some(raw) => match endpoint_cursor(raw) {
            Some(cursor) => Some(cursor),
            None => return Read::Unowned,
        },
    };
    let take = query.limit + 1;
    let address = query.address_id.as_deref();
    let first = after.is_none();
    let unnamed = after.as_ref().is_some_and(|cursor| cursor.unnamed);
    let after_key = after.as_ref().map_or("", |cursor| cursor.key.as_str());
    let after_id = after.as_ref().map_or("", |cursor| cursor.id.as_str());
    let extra: [&(dyn ToSql + Sync); 6] =
        [&take, &address, &first, &unnamed, &after_key, &after_id];
    let statement = &LIST_INBOUND_ENDPOINTS;
    run_gated(db, settings, key_hash, statement, &extra, |key, row| {
        let key_id = row_key_id(row)?;
        auth::require_mailbox_admin(
            key,
            &key_id,
            MAILBOX_AREA,
            &RECEIVING_RULES_READ,
            &RECEIVING_RULES_READ_WORKSPACE,
        )?;
        let config: Option<Value> = column(row, "config")?;
        let programs: Option<Value> = column(row, "programs")?;
        let items: Option<Value> = column(row, "items")?;
        let Some(Value::Array(items)) = items else {
            return Err(Failure::internal());
        };
        let calls = ritual_calls(config.as_ref(), programs.as_ref());
        let limit = usize::try_from(query.limit).unwrap_or(0);
        let more = items.len() > limit;
        let now_ms = clock::unix_ms();
        let mut body = String::from(r#"{"data":["#);
        let mut last = None;
        for (position, item) in items.into_iter().take(limit).enumerate() {
            let listed: ListedEndpoint =
                serde_json::from_value(item.clone()).map_err(|_| Failure::internal())?;
            if position > 0 {
                body.push(',');
            }
            body.push_str(&endpoint_entry(
                keys,
                &key.workspace_id,
                &listed,
                item,
                &calls,
                now_ms,
            )?);
            last = Some(listed);
        }
        body.push_str(r#"],"nextCursor":"#);
        let next = match last {
            Some(last) if more => Some(encode_endpoint_cursor(
                last.key.is_none(),
                last.key.as_deref().unwrap_or(""),
                &last.id,
            )?),
            _ => None,
        };
        body.push_str(&json_of(&next)?);
        body.push('}');
        Ok(body)
    })
    .await
}

/// overview.ts ritualCalls, for what listInboundEndpoints reads of it: each rule's key with the endpoints its
/// compiled form calls, in the configuration's order.
pub(super) fn ritual_calls(
    config: Option<&Value>,
    programs: Option<&Value>,
) -> Vec<(String, Vec<String>)> {
    let rituals = config
        .and_then(|config| config.get("rituals"))
        .and_then(Value::as_array);
    let compiled = programs.and_then(|programs| programs.get("rituals"));
    let mut calls = Vec::new();
    for ritual in rituals.into_iter().flatten() {
        let Some(key) = ritual.get("key").and_then(Value::as_str) else {
            continue;
        };
        let refs = compiled
            .and_then(|compiled| compiled.get(key))
            .and_then(|ir| ir.get("refs"))
            .and_then(Value::as_array);
        let endpoints = refs
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|reference| reference.strip_prefix("endpoint:"))
            .map(str::to_owned)
            .collect();
        calls.push((key.to_owned(), endpoints));
    }
    calls
}

/// overview.ts endpointEntry: a named endpoint of any type as endpointView shows it, or a webhook without a name.
pub(super) fn endpoint_entry(
    keys: &crate::reads::webhook_crypto::WebhookKeys,
    workspace: &str,
    listed: &ListedEndpoint,
    item: Value,
    calls: &[(String, Vec<String>)],
    now_ms: i64,
) -> Result<String, Failure> {
    let mut entry = Object::open();
    put(&mut entry, "id", &listed.id)?;
    if listed.key.is_some() {
        let raw: RawEndpoint = serde_json::from_value(item).map_err(|_| Failure::internal())?;
        let shown: Value = serde_json::from_str(&endpoint_view(keys, workspace, &raw, now_ms)?)
            .map_err(|_| Failure::internal())?;
        let member = |name: &str| shown.get(name).ok_or_else(Failure::internal);
        let name = member("name")?.as_str().ok_or_else(Failure::internal)?;
        let rules: Vec<&str> = calls
            .iter()
            .filter(|(_, endpoints)| endpoints.iter().any(|called| called == name))
            .map(|(rule, _)| rule.as_str())
            .collect();
        put(&mut entry, "source", "endpoint")?;
        put(&mut entry, "name", name)?;
        put(&mut entry, "type", member("type")?)?;
        put(&mut entry, "status", member("status")?)?;
        put(&mut entry, "target", member("target")?)?;
        put(&mut entry, "call", member("call")?)?;
        put(&mut entry, "eventTypes", &listed.event_types)?;
        put(&mut entry, "routes", &listed.routes)?;
        put(&mut entry, "rules", &rules)?;
        put(&mut entry, "rituals", &rules)?;
    } else {
        let hint = webhook_url_hint(listed.url.as_deref().ok_or_else(Failure::internal)?);
        let name = [listed.description.as_deref(), listed.name.as_deref()]
            .into_iter()
            .flatten()
            .find(|text| !text.is_empty())
            .unwrap_or(&hint);
        put(&mut entry, "source", "inbound_webhook")?;
        put(&mut entry, "name", name)?;
        put(&mut entry, "type", "webhook")?;
        put(
            &mut entry,
            "status",
            if listed.paused { "paused" } else { "ready" },
        )?;
        put(&mut entry, "target", &hint)?;
        entry.raw("call", "null");
        put(&mut entry, "eventTypes", &listed.event_types)?;
        put(&mut entry, "routes", &listed.routes)?;
        entry.raw("rules", "[]");
        entry.raw("rituals", "[]");
    }
    Ok(entry.close())
}

// ---------- GET /v1/emails/{id}/detail ----------

/// `$4` the email.
const EMAIL_DETAIL_PARAMS: &[Type] = auth_params!(Type::TEXT);

/// getEmailDetail in one statement: the email (mailWhere over emailColumns), its stored content, the contact of a
/// single To address, its first 101 events and its conversation (thread-view.ts threadBlock with sentThreadId) for a
/// key that reads received mail.
///
/// TypeScript's to answer, uncharged: a snapshot past LARGE_READ_RESERVE_THRESHOLD (withBoundedRead), a sealed notice
/// (sealCapabilities), a campaign email (its content is rebuilt from its review), a snapshot EmailContent.parse would
/// refuse, and a conversation holding a reply sent as HTML only (snippetOf reads it through htmlToPlain). No email of
/// that ID for this key passes, and answers 404.
static GET_EMAIL_DETAIL: Statement = read_statement_gated!(
    "read_r5c_get_email_detail",
    EMAIL_DETAIL_PARAMS,
    concat!(
        r#"NOT EXISTS (
    SELECT 1 FROM sending_emails e
    WHERE e.id = $4::text AND "#,
        mail_where!("e"),
        r#"
      AND (
        coalesce(octet_length(e.snapshot::text), 0) > 65536
        OR coalesce(e.snapshot->'sealed', 'false'::jsonb) NOT IN ('false'::jsonb, 'null'::jsonb)
        OR coalesce(e.snapshot->'deferredCampaign', 'false'::jsonb) NOT IN ('false'::jsonb, 'null'::jsonb)
        OR coalesce(jsonb_typeof(e.snapshot->'subject'), '') <> 'string'
        OR coalesce(jsonb_typeof(e.snapshot->'html'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'text'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'raw'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'mime'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'attachments'), '') <> 'array'
        OR EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.snapshot->'attachments') = 'array' THEN e.snapshot->'attachments' ELSE '[]'::jsonb END) AS a(item)
          WHERE jsonb_typeof(a.item) <> 'string')
        OR (jsonb_typeof(e.snapshot->'template') = 'object' AND (
          (coalesce(jsonb_typeof(e.snapshot->'template'->'render'), 'null') <> 'null' AND coalesce(e.snapshot->'template'->'render' IN ('"direct"'::jsonb, '"ses"'::jsonb, '"simulated"'::jsonb), false) IS NOT TRUE)
          OR coalesce(jsonb_typeof(e.snapshot->'template'->'name'), 'null') NOT IN ('string', 'null')))
        OR (jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage' AND EXISTS (
          SELECT 1 FROM sending_emails s
          WHERE s.workspace_id = e.workspace_id AND s.snapshot ? 'threadId'
            AND s.snapshot->>'threadId' = coalesce(
              (SELECT m.thread_id FROM mail_messages m WHERE m.workspace_id = e.workspace_id AND m.sending_email_id = e.id),
              e.snapshot->>'threadId')
            AND NOT s.snapshot @> '{"mailbox":true}'::jsonb
            AND NOT EXISTS (SELECT FROM mail_messages mm WHERE mm.workspace_id = s.workspace_id AND mm.sending_email_id = s.id)
            AND s.snapshot->>'text' IS NULL AND coalesce(s.snapshot->>'html', '') <> ''))
      )
  )"#
    ),
    r#"SELECT e.campaign_id IS NULL AND e.snapshot->'untrustedContent' IS DISTINCT FROM 'false'::jsonb AS untrusted_content,
  e.id AS email_id, e.region, e.campaign_id, e.from_address,
  coalesce(e.snapshot->>'fromName', CASE WHEN e.review_id IS NOT NULL THEN
    (SELECT cr.draft->>'fromName' FROM sending_campaign_reviews cr WHERE cr.id = e.review_id AND cr.workspace_id = e.workspace_id) END) AS from_name,
  e.snapshot->>'kind' AS kind, e.to_addresses, e.cc_addresses, e.bcc_addresses, e.subject, e.status, e.provider_id, e.simulated,
  e.attempt_started_at::text AS attempt_started_at, e.error_code, e.suppression_reason, e.scheduled_at::text AS scheduled_at,
  e.created_at::text AS created_at, e.updated_at::text AS updated_at, e.sender_id AS email_sender_id,
  e.snapshot->>'html' AS content_html, e.snapshot->>'text' AS content_text, (e.snapshot->'attachments')::text AS content_attachments,
  (CASE WHEN jsonb_array_length(credential.domains) = 0 THEN
    (SELECT jsonb_build_object('id',c.id,'suppressed',c.suppressed,'suppressedAt',CASE WHEN c.suppressed THEN c.suppressed_at END) FROM audience_contacts c
      WHERE c.workspace_id=e.workspace_id AND c.deleted_at IS NULL AND jsonb_array_length(e.to_addresses)=1 AND c.email=lower(e.to_addresses->>0)) END)::text AS contact,
  (SELECT coalesce(jsonb_agg(t ORDER BY t."createdAt"::timestamptz,t.id),'[]') FROM (
    SELECT id,email_id AS "emailId",type,provider_id AS "providerId",simulated,created_at::text AS "createdAt",data FROM sending_email_events
    WHERE workspace_id=e.workspace_id AND email_id=e.id ORDER BY created_at,id LIMIT 101) t) AS timeline,
  CASE WHEN jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage' THEN
    (SELECT CASE WHEN max(w.stored) > 0 THEN jsonb_build_object('id', max(w.thread_id), 'count', max(w.total),
        'messages', coalesce(jsonb_agg(w.m ORDER BY w.n) FILTER (WHERE w.n > w.start AND w.n <= w.start + 50), '[]'::jsonb)) END
      FROM (SELECT f.*, greatest(0, least(coalesce(f.here, f.total) - 25, f.total - 50)) AS start
        FROM (SELECT o.*, max(CASE WHEN o.focused THEN o.n END) OVER () AS here
          FROM (SELECT ctx.thread_id, v.m, v.id = ctx.focus OR v.email_id = ctx.focus AS focused, row_number() OVER (ORDER BY v.at, v.id) AS n,
              count(*) OVER () AS total, count(*) FILTER (WHERE v.stored) OVER () AS stored
            FROM (SELECT coalesce(
                (SELECT m.thread_id FROM mail_messages m WHERE m.workspace_id=e.workspace_id AND m.sending_email_id=e.id),
                e.snapshot->>'threadId') AS thread_id, e.id AS focus) ctx
            CROSS JOIN LATERAL (
              SELECT mail_messages.id, mail_messages.sending_email_id AS email_id, true AS stored, mail_messages.received_at AS at, jsonb_build_object('id', mail_messages.id, 'emailId', mail_messages.sending_email_id,
                  'direction', mail_messages.direction, 'fromName', mail_messages.from_name, 'fromAddress', mail_messages.from_address, 'snippet', mail_messages.snippet, 'at', mail_messages.received_at::text,
                  'status', mail_messages.status, 'attachmentCount', mail_messages.attachment_count) AS m
                FROM mail_messages WHERE mail_messages.thread_id=ctx.thread_id AND mail_messages.workspace_id=e.workspace_id
                  AND (mail_messages.lifecycle='default' OR EXISTS(SELECT FROM mailbox_messages l JOIN mailboxes b ON b.id=l.mailbox_id WHERE l.message_id=mail_messages.id
                    AND (b.delete_after IS NULL OR b.delete_after>statement_timestamp())))
              UNION ALL
              SELECT sending_emails.id, sending_emails.id AS email_id, false AS stored, sending_emails.created_at AS at, jsonb_build_object('id', sending_emails.id, 'emailId', sending_emails.id,
                  'direction', 'outbound', 'fromName', sending_emails.snapshot->>'fromName', 'fromAddress', sending_emails.from_address, 'at', sending_emails.created_at::text, 'status', sending_emails.status,
                  'attachmentCount', coalesce(jsonb_array_length(sending_emails.snapshot->'attachments'), 0), 'reply', true, 'sealed', coalesce((sending_emails.snapshot->>'sealed')::boolean, false),
                  'text', left(sending_emails.snapshot->>'text', 4096), 'html', CASE WHEN sending_emails.snapshot->>'text' IS NULL THEN left(sending_emails.snapshot->>'html', 16384) END) AS m
                FROM sending_emails WHERE sending_emails.workspace_id=e.workspace_id AND sending_emails.snapshot ? 'threadId' AND sending_emails.snapshot->>'threadId'=ctx.thread_id
                  AND NOT sending_emails.snapshot @> '{"mailbox":true}'::jsonb AND NOT EXISTS (SELECT FROM mail_messages m WHERE m.workspace_id=sending_emails.workspace_id AND m.sending_email_id=sending_emails.id)
            ) v) o) f) w)
  END AS thread
FROM sending_emails e
WHERE "#,
    auth_ok!(),
    "\n  AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')\n  AND ",
    mail_where!("e"),
    " AND e.id = $4::text\nLIMIT 1"
);

/// api/src/sending/schemas.ts Event, read from the statement and written in the schema's order.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct DetailEvent {
    id: String,
    email_id: String,
    #[serde(rename = "type")]
    kind: String,
    provider_id: Option<String>,
    simulated: bool,
    created_at: String,
    data: Value,
}

/// thread-view.ts RawThread.
#[derive(Deserialize)]
struct RawThread {
    id: String,
    count: i64,
    messages: Vec<RawThreadMessage>,
}

/// thread-view.ts RawMessage; `at` is the time as Postgres writes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawThreadMessage {
    id: String,
    email_id: Option<String>,
    direction: String,
    from_name: Option<String>,
    from_address: String,
    #[serde(default)]
    snippet: Option<String>,
    at: String,
    status: String,
    attachment_count: Value,
    #[serde(default)]
    reply: bool,
    #[serde(default)]
    sealed: bool,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    html: Option<String>,
}

pub(crate) async fn get_email_detail(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    let statement = &GET_EMAIL_DETAIL;
    run_gated(db, settings, key_hash, statement, &[&id], |key, row| {
        auth::require_read(key, &SENT_MAIL_READ)?;
        let Some(mail) = detail_mail(row)? else {
            return Err(not_found("Email"));
        };
        let manages = key.manages();
        // materialize.ts visibleParts for a snapshot that is not sealed: capabilities redacted for a reader without manage.
        let visible = |part: Option<String>| {
            part.map(|part| {
                if manages {
                    part
                } else {
                    crate::emails::redact(&part)
                }
            })
        };
        let html = visible(column(row, "content_html")?);
        let text = visible(column(row, "content_text")?);
        let attachments = column::<Option<String>>(row, "content_attachments")?
            .and_then(|stored| js_json(&stored))
            .ok_or_else(Failure::internal)?;
        let contact = match column::<Option<String>>(row, "contact")? {
            Some(stored) => js_json(&stored).ok_or_else(Failure::internal)?,
            None => "null".to_owned(),
        };
        let timeline = column::<Option<Value>>(row, "timeline")?.ok_or_else(Failure::internal)?;
        let events: Vec<DetailEvent> =
            serde_json::from_value(timeline).map_err(|_| Failure::internal())?;
        let thread = match column::<Option<Value>>(row, "thread")? {
            Some(Value::Null) | None => "null".to_owned(),
            Some(raw) => {
                thread_view(serde_json::from_value(raw).map_err(|_| Failure::internal())?)?
            }
        };

        let mut content = Object::open();
        put(&mut content, "html", &html)?;
        put(&mut content, "text", &text)?;
        content.raw("attachments", &attachments);
        let mut body = Object::open();
        body.raw(
            "email",
            &view(&mail, manages, settings.senders).ok_or_else(Failure::internal)?,
        );
        body.raw("content", &content.close());
        body.raw("contact", &contact);
        body.raw("thread", &thread);
        body.raw("events", &detail_events(manages, &mail.id, events)?);
        Ok(body.close())
    })
    .await
}

/// db.rs mail_row over this statement's columns: nothing when the key sees no such email.
fn detail_mail(row: &Row) -> Result<Option<MailRow>, Failure> {
    let Some(id) = column::<Option<String>>(row, "email_id")? else {
        return Ok(None);
    };
    Ok(Some(MailRow {
        untrusted_content: column(row, "untrusted_content")?,
        id,
        region: column(row, "region")?,
        campaign_id: column(row, "campaign_id")?,
        from: column(row, "from_address")?,
        from_name: column(row, "from_name")?,
        kind: column(row, "kind")?,
        to: column(row, "to_addresses")?,
        cc: column(row, "cc_addresses")?,
        bcc: column(row, "bcc_addresses")?,
        subject: column(row, "subject")?,
        status: column(row, "status")?,
        provider_id: column(row, "provider_id")?,
        simulated: column(row, "simulated")?,
        attempt_started_at: column(row, "attempt_started_at")?,
        error_code: column(row, "error_code")?,
        suppression_reason: column(row, "suppression_reason")?,
        scheduled_at: column(row, "scheduled_at")?,
        created_at: column(row, "created_at")?,
        updated_at: column(row, "updated_at")?,
        sender_id: column(row, "email_sender_id")?,
    }))
}

/// getEmailDetail's `events`: visibleEmailEvent for the first 100, and the cursor listEmailEvents continues from when
/// a 101st was read.
fn detail_events(
    manages: bool,
    email_id: &str,
    mut events: Vec<DetailEvent>,
) -> Result<String, Failure> {
    const SHOWN: usize = 100;
    let next = match events.get(SHOWN - 1) {
        Some(last) if events.len() > SHOWN => {
            let binding = format!("email-events:{email_id}");
            let cursor = encode_bound_cursor(&last.created_at, &last.id, &binding);
            Some(cursor.ok_or_else(Failure::internal)?)
        }
        _ => None,
    };
    events.truncate(SHOWN);
    for event in &mut events {
        if !manages {
            event.data = redact_data(&event.data);
        }
        without_verdict(&mut event.data);
        if !valid_event_data(&event.data) {
            return Err(Failure::internal());
        }
    }
    page_json(&events, next.as_deref()).ok_or_else(Failure::internal)
}

/// thread-view.ts threadView for a reader with manage (the only one a thread is read for): nothing is redacted.
fn thread_view(raw: RawThread) -> Result<String, Failure> {
    let mut messages = String::from("[");
    for (position, message) in raw.messages.iter().enumerate() {
        if position > 0 {
            messages.push(',');
        }
        // `m.reply ? m.sealed ? '' : snippetOf(m.text, m.html) : m.snippet ?? ''`.
        let snippet = if !message.reply {
            json_of(message.snippet.as_deref().unwrap_or(""))?
        } else if message.sealed {
            json_of("")?
        } else {
            snippet_of(message.text.as_deref(), message.html.as_deref())?
        };
        let mut from = Object::open();
        put(&mut from, "name", &message.from_name)?;
        put(&mut from, "address", &message.from_address)?;
        let mut shown = Object::open();
        put(&mut shown, "id", &message.id)?;
        put(&mut shown, "emailId", &message.email_id)?;
        put(&mut shown, "direction", &message.direction)?;
        shown.raw("from", &from.close());
        shown.raw("snippet", &snippet);
        put(&mut shown, "at", &iso_req(&message.at)?)?;
        put(&mut shown, "status", &message.status)?;
        put(&mut shown, "attachmentCount", &message.attachment_count)?;
        messages.push_str(&shown.close());
    }
    messages.push(']');
    let mut thread = Object::open();
    put(&mut thread, "id", &raw.id)?;
    put(&mut thread, "count", &raw.count)?;
    thread.raw("messages", &messages);
    Ok(thread.close())
}

/// mailbox/store.ts snippetOf, written as JSON, for a part that needs no HTML read: the statement lets through no reply
/// whose text is missing while its HTML is not.
fn snippet_of(text: Option<&str>, html: Option<&str>) -> Result<String, Failure> {
    let text = match text {
        Some(text) if !text.is_empty() => text,
        _ if html.is_some_and(|html| !html.is_empty()) => return Err(Failure::internal()),
        _ => "",
    };
    json_js_slice(&collapse_space(&reply_text(text)), 200)
}

/// `text.replace(/\s+/g, ' ').trim()`.
fn collapse_space(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut spaced = false;
    for ch in text.chars() {
        if js_space(ch) {
            if !spaced {
                out.push(' ');
            }
            spaced = true;
        } else {
            out.push(ch);
            spaced = false;
        }
    }
    js_trimmed(&out).to_owned()
}

// ---------- mailbox/store.ts replyText ----------

/// What `.` leaves out of a line that holds no `\n`.
fn line_end(ch: char) -> bool {
    matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// `text` after `word` at its start, letters compared as `/i` compares ASCII ones.
fn after_word<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let head = text.get(..word.len())?;
    if head.eq_ignore_ascii_case(word) {
        text.get(word.len()..)
    } else {
        None
    }
}

/// `/^\s*On\s/i`: what follows the space after "On".
fn after_on(line: &str) -> Option<&str> {
    let rest = after_word(line.trim_start_matches(js_space), "on")?;
    let mut chars = rest.chars();
    chars.next().filter(|ch| js_space(*ch))?;
    Some(chars.as_str())
}

/// `/\swrote:\s*$/i`: what precedes the space before "wrote:".
fn before_wrote(line: &str) -> Option<&str> {
    let body = line.trim_end_matches(js_space);
    let cut = body.len().checked_sub("wrote:".len())?;
    if !body.get(cut..)?.eq_ignore_ascii_case("wrote:") {
        return None;
    }
    let mut chars = body.get(..cut)?.chars();
    chars.next_back().filter(|ch| js_space(*ch))?;
    Some(chars.as_str())
}

/// `/^\s*On\s.{0,300}\swrote:\s*$/i`: an attribution on one line.
fn attribution(line: &str) -> bool {
    let (Some(rest), Some(head)) = (after_on(line), before_wrote(line)) else {
        return false;
    };
    // Where `.{0,300}` starts and where it must end, both counted from the line's start.
    let start = line.len() - rest.len();
    let Some(between) = line.get(start..head.len()) else {
        return false;
    };
    !between.chars().any(line_end) && between.encode_utf16().count() <= 300
}

/// `/^-{2,}\s*(?:Original Message|Forwarded message)\s*-{2,}/i`.
fn forwarded(line: &str) -> bool {
    let rest = line.trim_start_matches('-');
    if line.len() - rest.len() < 2 {
        return false;
    }
    let rest = rest.trim_start_matches(js_space);
    let Some(rest) =
        after_word(rest, "original message").or_else(|| after_word(rest, "forwarded message"))
    else {
        return false;
    };
    rest.trim_start_matches(js_space).starts_with("--")
}

/// `/^_{10,}\s*$/`.
fn ruled(line: &str) -> bool {
    let rest = line.trim_start_matches('_');
    line.len() - rest.len() >= 10 && rest.chars().all(js_space)
}

/// `/^From:\s.+/`.
fn from_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("From:") else {
        return false;
    };
    let mut chars = rest.chars();
    chars.next().is_some_and(js_space) && chars.next().is_some_and(|ch| !line_end(ch))
}

/// `/^(?:Sent|Date):\s/`.
fn sent_header(line: &str) -> bool {
    line.strip_prefix("Sent:")
        .or_else(|| line.strip_prefix("Date:"))
        .is_some_and(|rest| rest.chars().next().is_some_and(js_space))
}

/// mailbox/store.ts replyText: plain text without quoted history. It drops "> " lines and everything from a reply
/// attribution line (also one wrapped onto a second line), an "Original Message" or "Forwarded message" rule, a row of
/// underscores, or a From: header followed by Sent: or Date:.
pub(super) fn reply_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let unix = text.replace("\r\n", "\n");
    let lines: Vec<&str> = unix.split('\n').collect();
    let mut kept: Vec<&str> = Vec::with_capacity(lines.len());
    for (at, line) in lines.iter().copied().enumerate() {
        let next = lines.get(at + 1).copied().unwrap_or("");
        if attribution(line) || (after_on(line).is_some() && before_wrote(next).is_some()) {
            break;
        }
        if forwarded(line) || ruled(line) || (from_header(line) && sent_header(next)) {
            break;
        }
        if line.trim_start_matches(js_space).starts_with('>') {
            continue;
        }
        kept.push(line);
    }
    // `.replace(/\n{3,}/g, '\n\n')`: an empty line is kept, a second one in a row is not.
    let mut out = String::with_capacity(unix.len());
    let mut run = 0usize;
    for (at, line) in kept.iter().enumerate() {
        if at > 0 {
            run += 1;
            if run <= 2 {
                out.push('\n');
            }
        }
        if !line.is_empty() {
            run = 0;
            out.push_str(line);
        }
    }
    js_trimmed(&out).to_owned()
}
// ---------- received mail, as the inbox and conversation reads show it ----------

/// api/src/mailbox/inboxes/folders.ts inboxVisible for a key on every address, over `mailboxes b`.
macro_rules! inbox_visible {
    () => {
        "b.workspace_id = credential.workspace_id AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp())"
    };
}
pub(super) use inbox_visible;

/// A stored `MailAddress` (api/src/mailbox/ingest/pipeline.ts flatten): exactly a name, or null, and an address.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recipient {
    pub(super) name: Option<String>,
    pub(super) address: String,
}

/// `displayText(text)`, noting in `hidden` that it removed something.
pub(super) fn clean<'a>(text: &'a str, hidden: &mut bool) -> Cow<'a, str> {
    let shown = display_text(text);
    if shown != text {
        *hidden = true;
    }
    shown
}

/// `{ name, address }` with the name cleaned, as both reads write a sender or a recipient.
fn party(name: Option<&str>, address: &str, hidden: &mut bool) -> Result<String, Failure> {
    let name = name.map(|name| clean(name, hidden));
    let mut out = Object::open();
    put(&mut out, "name", &name)?;
    put(&mut out, "address", address)?;
    Ok(out.close())
}

/// A list of recipients, each as `party` writes one.
fn parties(listed: &[Recipient], hidden: &mut bool) -> Result<String, Failure> {
    let mut out = String::from("[");
    for (position, recipient) in listed.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&party(
            recipient.name.as_deref(),
            &recipient.address,
            hidden,
        )?);
    }
    out.push(']');
    Ok(out)
}

/// `Math.max(listed.length, counted ?? 0)`.
fn listed_count(listed: usize, counted: Option<i64>) -> i64 {
    i64::try_from(listed)
        .unwrap_or(i64::MAX)
        .max(counted.unwrap_or(0))
}

/// A JSON array of what was written already.
pub(super) fn array_of(written: &[String]) -> String {
    let mut out = String::from("[");
    for (position, item) in written.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(item);
    }
    out.push(']');
    out
}

// ---------- GET /v1/inboxes/{id}/messages ----------

/// The messages a list reads, from `FROM` on (routes.ts listInboxMessages without wait, from or subjectContains).
/// `$seq` orders and pages them, `$join` is a folder's entries, `$kept` what a list outside a folder leaves out.
/// `$5` after, `$6` the limit and one to spare, `$7` flagged, `$8` the read state wanted.
macro_rules! inbox_candidates {
    ($seq:literal, $join:literal, $kept:literal) => {
        concat!(
            "FROM mailbox_messages l ",
            $join,
            "
          JOIN mail_messages m ON m.id=l.message_id AND m.workspace_id=b.workspace_id
          WHERE l.mailbox_id=b.id AND ",
            $seq,
            ">$5::bigint AND ($7::boolean IS NULL OR ((l.flags&1)<>0)=$7::boolean) ",
            $kept,
            " AND ($8::boolean IS NULL OR l.read=$8::boolean)
          ORDER BY ",
            $seq,
            " LIMIT $6::bigint"
        )
    };
}

/// Whether listInboxMessages is answered here: a key on every address (one limited to sender domains is refused in
/// receivedMailRefusal's words for it, which TypeScript writes), and no message of the page stored with HTML
/// (visibleMail reads that through parse5). An inbox the key does not see passes, and answers 404.
macro_rules! inbox_messages_gate {
    ($seq:literal, $join:literal, $kept:literal) => {
        concat!(
            "jsonb_array_length(credential.domains) = 0 AND (NOT credential.permissions ? 'manage' OR NOT EXISTS (
    SELECT 1 FROM mailboxes b JOIN inbox_state s ON s.inbox_id=b.id CROSS JOIN LATERAL (
          SELECT m.html ",
            inbox_candidates!($seq, $join, $kept),
            "
    ) candidate
    WHERE ",
            inbox_visible!(),
            " AND b.id=$4::text AND candidate.html IS NOT NULL))"
        )
    };
}

/// listInboxMessages' statement, its rows gathered into one: the page cut where its bodies pass PAGE_MAX_BYTES, how
/// many candidates were read, and when. Each folder list is text, so its objects keep the member order Postgres gives
/// them, which is the order TypeScript's driver reads.
macro_rules! inbox_messages_page {
    ($seq:literal, $join:literal, $kept:literal, $uid:literal, $uid_validity:literal) => {
        concat!(
            r#"SELECT true AS found, to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS read_at, page.candidate_count, page.items
FROM mailboxes b JOIN inbox_state s ON s.inbox_id=b.id CROSS JOIN LATERAL(
        WITH candidate AS (
          SELECT m.id, m.thread_id, m.from_name, m.from_address,
            "#,
            slice_jsonb_array!(r#"m."to""#, "20"),
            r#" AS "to", "#,
            message_field_count!(r#"m."to""#, "m.verdicts", "toCount"),
            r#" AS to_count,
            m.subject, m.received_at,
            coalesce((SELECT r.committed_at FROM mail_receipts r WHERE r.workspace_id=m.workspace_id AND r.ses_message_id=m.ses_message_id AND m.direction='inbound'), m.created_at) AS stored_at,
            (SELECT round(extract(epoch FROM coalesce(r.committed_at, r.processed_at) - r.created_at) * 1000)::int FROM mail_receipts r WHERE r.workspace_id=m.workspace_id AND r.ses_message_id=m.ses_message_id AND m.direction='inbound') AS processing_ms,
            ((m.spam AND NOT 'guard-allowed'=ANY(l.labels)) OR 'spam'=ANY(l.labels)) AS spam, m.attachment_count,
            jsonb_strip_nulls(jsonb_build_object('spf', m.verdicts->'spf', 'dkim', m.verdicts->'dkim', 'dmarc', m.verdicts->'dmarc', 'simulated', m.verdicts->'simulated')) AS verdicts,
            left(m.text, 32768) AS text, left(m.html, 32768) AS html,
            "#,
            $seq,
            " AS sort_seq, ",
            $seq,
            r#"::text AS inbox_seq, l.read, l.held_reason, l.modseq::text AS modseq, l.flags, l.labels,
            coalesce((SELECT jsonb_agg(jsonb_build_object('folder',e.role,'uid',e.uid,'uidValidity',f.uid_validity,'modseq',e.modseq::text,'deleted',e.deleted) ORDER BY e.role,e.uid)
              FILTER (WHERE e.role IN ('inbox','sent','junk','archive','trash')) FROM inbox_entries e JOIN inbox_folders f USING(inbox_id,role) WHERE e.inbox_id=l.mailbox_id AND e.message_id=l.message_id),'[]'::jsonb) AS folders,
            coalesce((SELECT jsonb_agg(jsonb_build_object('folder',e.role,'uid',e.uid,'uidValidity',f.uid_validity,'modseq',e.modseq::text,'deleted',e.deleted) ORDER BY e.role,e.uid)
              FILTER (WHERE e.role NOT IN ('inbox','sent','junk','archive','trash')) FROM inbox_entries e JOIN inbox_folders f USING(inbox_id,role) WHERE e.inbox_id=l.mailbox_id AND e.message_id=l.message_id),'[]'::jsonb) AS additional_folders,
            "#,
            $uid,
            " AS uid, ",
            $uid_validity,
            " AS uid_validity
          ",
            inbox_candidates!($seq, $join, $kept),
            r#"
        ), sized AS (
          SELECT *,
            row_number() OVER (ORDER BY sort_seq) AS rn,
            sum(coalesce(octet_length(text), 0) + coalesce(octet_length(html), 0) + octet_length("to"::text) + octet_length(subject) + 512)
              OVER (ORDER BY sort_seq ROWS UNBOUNDED PRECEDING) AS cum_bytes
          FROM candidate
        )
        SELECT (SELECT count(*)::int FROM candidate) AS candidate_count,
          coalesce((SELECT jsonb_agg(jsonb_build_object('id', z.id, 'threadId', z.thread_id, 'fromName', z.from_name, 'fromAddress', z.from_address,
              'to', z."to", 'toCount', z.to_count, 'subject', z.subject, 'receivedAt', z.received_at::text, 'storedAt', z.stored_at::text,
              'processingMs', z.processing_ms, 'spam', z.spam, 'attachmentCount', z.attachment_count, 'verdicts', z.verdicts, 'text', z.text,
              'html', z.html IS NOT NULL, 'inboxSeq', z.inbox_seq, 'read', z.read, 'heldReason', z.held_reason, 'modseq', z.modseq, 'flags', z.flags,
              'labels', to_jsonb(z.labels), 'folders', z.folders::text, 'additionalFolders', z.additional_folders::text,
              'uid', z.uid, 'uidValidity', z.uid_validity) ORDER BY z.rn)
            FROM sized z WHERE z.rn = 1 OR z.cum_bytes <= 524288), '[]'::jsonb) AS items
      ) page
WHERE "#,
            mailbox_admin_ok!(),
            " AND ",
            inbox_visible!(),
            " AND b.id=$4::text"
        )
    };
}

/// `$4` the inbox, `$5` after, `$6` the limit and one to spare, `$7` flagged, `$8` the read state wanted, `$9`
/// include=held.
const INBOX_MESSAGES_PARAMS: &[Type] = auth_params!(
    Type::TEXT,
    Type::INT8,
    Type::INT8,
    Type::BOOL,
    Type::BOOL,
    Type::BOOL
);

/// As above, but `$9` is the folder.
const INBOX_FOLDER_MESSAGES_PARAMS: &[Type] = auth_params!(
    Type::TEXT,
    Type::INT8,
    Type::INT8,
    Type::BOOL,
    Type::BOOL,
    Type::TEXT
);

/// Received mail in commit order (`inbox_seq`): without include=held, never junk, unverified or held mail.
static LIST_INBOX_MESSAGES: Statement = read_statement_gated!(
    "read_r5c_list_inbox_messages",
    INBOX_MESSAGES_PARAMS,
    inbox_messages_gate!(
        "l.inbox_seq",
        "",
        "AND l.direction='inbound' AND ($9::boolean OR (l.held_reason IS NULL AND NOT ('spam'=ANY(l.labels)) AND (NOT m.spam OR 'guard-allowed'=ANY(l.labels)) AND NOT ('unverified'=ANY(l.labels))))"
    ),
    inbox_messages_page!(
        "l.inbox_seq",
        "",
        "AND l.direction='inbound' AND ($9::boolean OR (l.held_reason IS NULL AND NOT ('spam'=ANY(l.labels)) AND (NOT m.spam OR 'guard-allowed'=ANY(l.labels)) AND NOT ('unverified'=ANY(l.labels))))",
        "NULL::int8",
        "NULL::int8"
    )
);

/// One folder's messages by UID, whatever their direction or hold.
static LIST_INBOX_FOLDER_MESSAGES: Statement = read_statement_gated!(
    "read_r5c_list_inbox_folder_messages",
    INBOX_FOLDER_MESSAGES_PARAMS,
    inbox_messages_gate!(
        "e.uid",
        "JOIN inbox_entries e ON e.inbox_id=l.mailbox_id AND e.message_id=l.message_id AND e.role=$9::text JOIN inbox_folders f USING(inbox_id,role)",
        ""
    ),
    inbox_messages_page!(
        "e.uid",
        "JOIN inbox_entries e ON e.inbox_id=l.mailbox_id AND e.message_id=l.message_id AND e.role=$9::text JOIN inbox_folders f USING(inbox_id,role)",
        "",
        "e.uid::int8",
        "f.uid_validity::int8"
    )
);

/// routes.ts `Row`, for what `project` reads of it. What is only handed on is kept as the statement wrote it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct InboxRow {
    pub(super) id: String,
    pub(super) thread_id: String,
    pub(super) from_name: Option<String>,
    pub(super) from_address: String,
    pub(super) to: Vec<Recipient>,
    pub(super) to_count: Option<i64>,
    pub(super) subject: String,
    pub(super) received_at: String,
    pub(super) stored_at: String,
    pub(super) processing_ms: Value,
    pub(super) spam: Value,
    pub(super) attachment_count: Value,
    pub(super) verdicts: Value,
    pub(super) text: Option<String>,
    pub(super) html: bool,
    pub(super) inbox_seq: Option<String>,
    pub(super) read: Value,
    pub(super) held_reason: Value,
    pub(super) modseq: Value,
    pub(super) flags: i64,
    pub(super) labels: Value,
    pub(super) folders: String,
    pub(super) additional_folders: String,
    pub(super) uid: Value,
    pub(super) uid_validity: Value,
}

/// api/src/mailbox/inboxes/folders.ts flagNames, bit by bit.
const FLAG_NAMES: [&str; 7] = [
    "flagged",
    "answered",
    "draft",
    "forwarded",
    "junk",
    "notJunk",
    "mdnSent",
];

pub(crate) async fn list_inbox_messages(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    query: &InboxMessagesQuery,
) -> Read {
    // receivedMailRefusal links the docs on this origin. Nothing was charged or read yet.
    let Some(origin) = settings.public_url.as_deref() else {
        return Read::Unowned;
    };
    let take = query.limit + 1;
    // routes.ts: `l.read = (q.unread === 'false')`.
    let read = query.unread.map(|unread| !unread);
    let render = |key: &KeyRow, row: &Row| {
        let key_id = row_key_id(row)?;
        if !auth::require_domain_mail_read(key, &key_id, origin)? {
            // The statement hands a key limited to sender domains back before it is charged.
            return Err(Failure::internal());
        }
        if column::<Option<bool>>(row, "found")? != Some(true) {
            return Err(Failure::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "No such inbox or message for this credential.",
            ));
        }
        let candidates = column::<Option<i32>>(row, "candidate_count")?.unwrap_or(0);
        let items = column::<Option<Value>>(row, "items")?.ok_or_else(Failure::internal)?;
        let served: Option<String> = column(row, "read_at")?;
        inbox_messages_page(items, candidates, query, served)
    };
    let ran = match query.folder.as_deref() {
        Some(folder) => {
            let extra: [&(dyn ToSql + Sync); 6] =
                [&id, &query.after, &take, &query.flagged, &read, &folder];
            run_gated(
                db,
                settings,
                key_hash,
                &LIST_INBOX_FOLDER_MESSAGES,
                &extra,
                render,
            )
            .await
        }
        None => {
            let extra: [&(dyn ToSql + Sync); 6] = [
                &id,
                &query.after,
                &take,
                &query.flagged,
                &read,
                &query.include_held,
            ];
            run_gated(db, settings, key_hash, &LIST_INBOX_MESSAGES, &extra, render).await
        }
    };
    // routes.ts: only a filtered list runs under budgetedRead.
    if query.flagged.is_some() || query.unread.is_some() {
        with_read_limit(ran, INBOX_MESSAGES_READ_SECONDS)
    } else {
        ran
    }
}

/// listInboxMessages after its statement: the first `limit` rows projected, cut where the page's bytes run out
/// (fitPageByBytes), the cursor of the last one shown (the request's own when none is), and when the page was read.
fn inbox_messages_page(
    items: Value,
    candidates: i32,
    query: &InboxMessagesQuery,
    served: Option<String>,
) -> Result<String, Failure> {
    let rows: Vec<InboxRow> = serde_json::from_value(items).map_err(|_| Failure::internal())?;
    let limit = usize::try_from(query.limit).unwrap_or(0);
    let mut written = Vec::with_capacity(rows.len().min(limit));
    let mut sizes = Vec::with_capacity(written.capacity());
    for row in rows.iter().take(limit) {
        let message = inbox_message(row)?;
        sizes.push(message.len());
        written.push(message);
    }
    let more = usize::try_from(candidates.max(0)).unwrap_or(0) > written.len();
    let (kept, has_more) = fit_page_by_bytes(&sizes, more, PAGE_MAX_BYTES, 256);
    let cursor = match kept.checked_sub(1).and_then(|last| rows.get(last)) {
        Some(last) => last.inbox_seq.as_deref().unwrap_or("0"),
        None => query.after_text.as_str(),
    };
    // `present[0]?.read_at ?? new Date().toISOString()`: a page with no message has no row to read the clock from.
    let served = match served {
        Some(served) if !rows.is_empty() => served,
        _ => clock::now_iso(),
    };
    written.truncate(kept);
    let mut body = Object::open();
    body.raw("data", &array_of(&written));
    put(&mut body, "cursor", cursor)?;
    put(&mut body, "hasMore", &has_more)?;
    put(&mut body, "servedAt", &served)?;
    Ok(body.close())
}

/// routes.ts project(row).message for a message stored without HTML: content.ts visibleMail reads its text part alone.
pub(super) fn inbox_message(row: &InboxRow) -> Result<String, Failure> {
    if row.html {
        // The statement hands a page that holds one back before the key is charged.
        return Err(Failure::internal());
    }
    let mut hidden = false;
    let visible = clean(row.text.as_deref().unwrap_or(""), &mut hidden);
    let snippet = json_js_slice(js_trimmed(&visible), 240)?;
    let from = party(row.from_name.as_deref(), &row.from_address, &mut hidden)?;
    let subject = clean(&row.subject, &mut hidden);
    let to = parties(&row.to, &mut hidden)?;
    let flags: Vec<&str> = FLAG_NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| row.flags & (1i64 << bit) != 0)
        .map(|(_, name)| *name)
        .collect();
    let mut auth = Object::open();
    for name in ["spf", "dkim", "dmarc"] {
        if let Some(verdict) = row.verdicts.get(name) {
            put(&mut auth, name, verdict)?;
        }
    }
    let simulated = row.verdicts.get("simulated") == Some(&Value::Bool(true));

    let mut message = Object::open();
    put(&mut message, "id", &row.id)?;
    put(&mut message, "threadId", &row.thread_id)?;
    put(
        &mut message,
        "cursor",
        row.inbox_seq.as_deref().unwrap_or("0"),
    )?;
    message.raw("from", &from);
    message.raw("to", &to);
    put(
        &mut message,
        "toCount",
        &listed_count(row.to.len(), row.to_count),
    )?;
    put(&mut message, "uid", &row.uid)?;
    put(&mut message, "uidValidity", &row.uid_validity)?;
    message.raw(
        "folders",
        &js_json(&row.folders).ok_or_else(Failure::internal)?,
    );
    message.raw(
        "additionalFolders",
        &js_json(&row.additional_folders).ok_or_else(Failure::internal)?,
    );
    put(&mut message, "modseq", &row.modseq)?;
    put(&mut message, "flags", &flags)?;
    put(&mut message, "labels", &row.labels)?;
    put(&mut message, "subject", &subject)?;
    message.raw("snippet", &snippet);
    put(&mut message, "receivedAt", &iso_req(&row.received_at)?)?;
    put(&mut message, "storedAt", &iso_req(&row.stored_at)?)?;
    put(&mut message, "processingMs", &row.processing_ms)?;
    put(&mut message, "read", &row.read)?;
    put(&mut message, "junk", &row.spam)?;
    put(&mut message, "held", &row.held_reason)?;
    put(&mut message, "attachmentCount", &row.attachment_count)?;
    message.raw("auth", &auth.close());
    put(&mut message, "simulated", &simulated)?;
    put(&mut message, "hiddenContent", &hidden)?;
    message.raw("extract", r#"{"codes":[],"links":[]}"#);
    Ok(message.close())
}

// ---------- GET /v1/inbound/threads/{threadId} ----------

/// thread-view.ts visibleLinks for a key on every address, over `mailbox_messages l`: `$4` the thread, `$5` addressId.
macro_rules! thread_links {
    () => {
        concat!(
            live_box!("l.mailbox_id"),
            " AND l.held_reason IS NULL AND l.workspace_id = credential.workspace_id AND ($5::text IS NULL OR l.mailbox_id = $5::text) AND l.thread_id = $4::text"
        )
    };
}

/// threads.ts messagePage's `visible`: the thread's messages before the cursor (`$6`, `$7`), newest first, `$8` of
/// them. Overlapping delivery links are one message.
macro_rules! thread_window {
    () => {
        concat!(
            "SELECT l.message_id AS id, l.received_at AS sort_at, bool_and(l.read) AS is_read,
        array_agg(l.mailbox_id ORDER BY l.mailbox_id) AS address_ids
      FROM mailbox_messages l
      WHERE ",
            thread_links!(),
            " AND ($6::text IS NULL OR (l.received_at, l.message_id) < ($6::timestamptz, $7::text))
      GROUP BY l.received_at, l.message_id
      ORDER BY l.received_at DESC, l.message_id DESC
      LIMIT $8::bigint"
        )
    };
}

/// `$4` the thread, `$5` addressId, `$6` and `$7` the cursor's time and message, `$8` the limit and one to spare.
const INBOUND_THREAD_PARAMS: &[Type] =
    auth_params!(Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8);

/// getInboundThread in one statement, so its three reads share a snapshot as TypeScript's repeatable-read transaction
/// gives them one: the thread (threadPage's single-thread statement, limit 1), each visible address's state, and the
/// page of messages (messagePage), cut where its bodies pass PAGE_MAX_BYTES.
///
/// TypeScript's to answer, uncharged: a key limited to sender domains (it reads the thread through the messages
/// addressed to its domains), and a page holding a message stored as HTML only (safeMailText reads it through
/// htmlToPlain and parse5). No such thread passes, and answers 404.
static GET_INBOUND_THREAD: Statement = read_statement_gated!(
    "read_r5c_get_inbound_thread",
    INBOUND_THREAD_PARAMS,
    concat!(
        "jsonb_array_length(credential.domains) = 0 AND (NOT credential.permissions ? 'manage' OR NOT EXISTS (
    SELECT 1 FROM (",
        thread_window!(),
        ") w JOIN mail_messages m ON m.id = w.id
    WHERE m.text IS NULL AND m.html IS NOT NULL))"
    ),
    "SELECT summary.thread, states.address_states, listed.candidate_count, listed.items
FROM (SELECT 1) one
LEFT JOIN LATERAL (
  WITH threads AS MATERIALIZED (
    SELECT t.thread_id AS id, max(t.last_message_at) AS last_at, array_agg(t.mailbox_id ORDER BY t.mailbox_id) AS address_ids, max(t.message_count) AS single_count
    FROM mailbox_threads t WHERE ",
    mailbox_admin_ok!(),
    " AND ",
    live_box!("t.mailbox_id"),
    r#" AND t.workspace_id = credential.workspace_id AND t.thread_id = $4::text AND ($5::text IS NULL OR t.mailbox_id = $5::text)
    GROUP BY t.thread_id HAVING true
    ORDER BY last_at DESC, id DESC LIMIT 2
  ) SELECT jsonb_build_object('id', threads.id, 'subject', m.subject, 'snippet', m.snippet, 'fromName', m.from_name, 'fromAddress', m.from_address,
      'at', to_char(threads.last_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), 'addressIds', to_jsonb(threads.address_ids),
      'messageCount', CASE WHEN cardinality(threads.address_ids)=1 THEN threads.single_count
        ELSE (SELECT count(DISTINCT mm.message_id)::int FROM mailbox_messages mm
              WHERE mm.workspace_id=credential.workspace_id AND mm.held_reason IS NULL AND mm.thread_id=threads.id AND mm.mailbox_id=ANY(threads.address_ids)) END) AS thread
    FROM threads CROSS JOIN LATERAL (
      SELECT mm.message_id AS latest_id FROM mailbox_messages mm
      WHERE mm.workspace_id=credential.workspace_id AND mm.held_reason IS NULL AND mm.thread_id=threads.id AND mm.mailbox_id=ANY(threads.address_ids)
      ORDER BY mm.received_at DESC, mm.message_id DESC LIMIT 1
    ) detail
    JOIN mail_messages m ON m.id=detail.latest_id ORDER BY threads.last_at DESC, threads.id DESC LIMIT 1
) summary ON true
LEFT JOIN LATERAL (
  SELECT coalesce(jsonb_agg(jsonb_build_object('addressId', t.mailbox_id, 'unreadCount', t.unread_count, 'archived', t.archived, 'starred', t.starred,
      'trashed', t.trashed_at IS NOT NULL, 'spam', t.spam, 'labels', t.labels) ORDER BY t.mailbox_id ASC), '[]'::jsonb) AS address_states
  FROM mailbox_threads t WHERE summary.thread IS NOT NULL AND "#,
    live_box!("t.mailbox_id"),
    r#" AND t.thread_id = $4::text AND t.workspace_id = credential.workspace_id AND ($5::text IS NULL OR t.mailbox_id = $5::text)
) states ON true
LEFT JOIN LATERAL (
  WITH visible AS (
      "#,
    thread_window!(),
    r#"
    ), candidate AS (
      SELECT coalesce((m.verdicts->>'simulated')::boolean, false) AS simulated,
        m.id, m.thread_id, m.direction, m.status, m.suppression_reason, m.error_code, m.from_name, m.from_address,
        "#,
    slice_jsonb_array!(r#"m."to""#, "20"),
    r#" AS "to", "#,
    message_field_count!(r#"m."to""#, "m.verdicts", "toCount"),
    " AS to_count,
        ",
    slice_jsonb_array!("m.cc", "20"),
    " AS cc, ",
    message_field_count!("m.cc", "m.verdicts", "ccCount"),
    " AS cc_count,
        ",
    slice_jsonb_array!("m.reply_to", "20"),
    " AS reply_to, ",
    message_field_count!("m.reply_to", "m.verdicts", "replyToCount"),
    r#" AS reply_to_count,
        "#,
    slice_jsonb_array!(r#"m."references""#, "20"),
    r#" AS "references", "#,
    message_field_count!(r#"m."references""#, "m.verdicts", "referencesCount"),
    r#" AS references_count,
        m.subject, m.snippet,
        left(m.text, 8192) AS text,
        CASE WHEN m.text IS NULL THEN left(m.html, 8192) END AS html,
        (m.body_truncated OR coalesce(length(coalesce(m.text, m.html)) > 8192, false)) AS body_truncated,
        m.received_at::text AS received_at, m.attachment_count, m.sending_email_id, m.message_id, m.in_reply_to,
        w.address_ids, w.is_read, w.sort_at, to_char(w.sort_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS at
      FROM visible w JOIN mail_messages m ON m.id = w.id
      WHERE summary.thread IS NOT NULL AND "#,
    mailbox_admin_ok!(),
    r#"
    ), sized AS (
      SELECT *,
        row_number() OVER (ORDER BY sort_at DESC, id DESC) AS rn,
        sum(
          coalesce(octet_length(text), 0) + coalesce(octet_length(html), 0) + octet_length("to"::text) + octet_length(cc::text) +
          octet_length(reply_to::text) + octet_length("references"::text) + octet_length(subject) + octet_length(snippet) + 512
        ) OVER (ORDER BY sort_at DESC, id DESC ROWS UNBOUNDED PRECEDING) AS cum_bytes
      FROM candidate
    )
    SELECT (SELECT count(*)::int FROM candidate) AS candidate_count,
      coalesce((SELECT jsonb_agg(jsonb_build_object('simulated', z.simulated, 'id', z.id, 'threadId', z.thread_id, 'direction', z.direction, 'status', z.status,
          'suppressionReason', z.suppression_reason, 'errorCode', z.error_code, 'fromName', z.from_name, 'fromAddress', z.from_address,
          'to', z."to", 'toCount', z.to_count, 'cc', z.cc, 'ccCount', z.cc_count, 'replyTo', z.reply_to, 'replyToCount', z.reply_to_count,
          'references', z."references", 'referencesCount', z.references_count, 'subject', z.subject, 'snippet', z.snippet, 'text', z.text,
          'html', z.html, 'bodyTruncated', z.body_truncated, 'receivedAt', z.received_at, 'attachmentCount', z.attachment_count,
          'sendingEmailId', z.sending_email_id, 'messageId', z.message_id, 'inReplyTo', z.in_reply_to, 'addressIds', to_jsonb(z.address_ids),
          'isRead', z.is_read, 'at', z.at) ORDER BY z.rn)
        FROM sized z WHERE z.rn = 1 OR z.cum_bytes <= 524288), '[]'::jsonb) AS items
) listed ON true"#
);

/// threads.ts threadPage's `PageRow`, as the statement writes the one thread.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThreadSummary {
    id: String,
    subject: String,
    snippet: String,
    from_name: Option<String>,
    from_address: String,
    at: String,
    address_ids: Value,
    message_count: Value,
}

/// threads.ts messagePage's `PageMsgRow`. What is only handed on is kept as the statement wrote it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ThreadMessage {
    pub(super) simulated: bool,
    pub(super) id: String,
    pub(super) thread_id: String,
    pub(super) direction: Value,
    pub(super) status: Value,
    pub(super) suppression_reason: Value,
    pub(super) error_code: Value,
    pub(super) from_name: Option<String>,
    pub(super) from_address: String,
    pub(super) to: Vec<Recipient>,
    pub(super) to_count: Option<i64>,
    pub(super) cc: Vec<Recipient>,
    pub(super) cc_count: Option<i64>,
    pub(super) reply_to: Vec<Recipient>,
    pub(super) reply_to_count: Option<i64>,
    pub(super) references: Vec<String>,
    pub(super) references_count: Option<i64>,
    pub(super) subject: String,
    pub(super) snippet: String,
    pub(super) text: Option<String>,
    pub(super) html: Option<String>,
    pub(super) body_truncated: Value,
    pub(super) received_at: String,
    pub(super) attachment_count: Value,
    pub(super) sending_email_id: Value,
    pub(super) message_id: Value,
    pub(super) in_reply_to: Value,
    pub(super) address_ids: Value,
    pub(super) is_read: Value,
    pub(super) at: String,
}

pub(crate) async fn get_inbound_thread(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    thread_id: &str,
    query: &InboundThreadQuery,
) -> Read {
    // receivedMailRefusal links the docs on this origin. Nothing was charged or read yet.
    let Some(origin) = settings.public_url.as_deref() else {
        return Read::Unowned;
    };
    let address = query.address_id.as_deref();
    let cursor_at = query.cursor.as_ref().map(|cursor| cursor.at.as_str());
    let cursor_id = query.cursor.as_ref().map(|cursor| cursor.id.as_str());
    let take = query.limit + 1;
    let extra: [&(dyn ToSql + Sync); 5] = [&thread_id, &address, &cursor_at, &cursor_id, &take];
    let statement = &GET_INBOUND_THREAD;
    let read = run_gated(db, settings, key_hash, statement, &extra, |key, row| {
        let key_id = row_key_id(row)?;
        if !auth::require_domain_mail_read(key, &key_id, origin)? {
            // The statement hands a key limited to sender domains back before it is charged.
            return Err(Failure::internal());
        }
        let Some(thread) =
            column::<Option<Value>>(row, "thread")?.filter(|thread| !thread.is_null())
        else {
            return Err(not_found("Thread"));
        };
        let thread: ThreadSummary =
            serde_json::from_value(thread).map_err(|_| Failure::internal())?;
        let states =
            column::<Option<Value>>(row, "address_states")?.ok_or_else(Failure::internal)?;
        let candidates = column::<Option<i32>>(row, "candidate_count")?.unwrap_or(0);
        let items = column::<Option<Value>>(row, "items")?.ok_or_else(Failure::internal)?;
        inbound_thread(&thread, &states, items, candidates, query.limit)
    })
    .await;
    with_read_limit(read, INBOUND_READ_SECONDS)
}

/// getInboundThread's answer: the thread as threadPage shows it, messagePage's messages (oldest first within the page)
/// and cursor, then each address's state.
fn inbound_thread(
    thread: &ThreadSummary,
    states: &Value,
    items: Value,
    candidates: i32,
    limit: i64,
) -> Result<String, Failure> {
    let rows: Vec<ThreadMessage> =
        serde_json::from_value(items).map_err(|_| Failure::internal())?;
    let limit = usize::try_from(limit).unwrap_or(0);
    let mut written = Vec::with_capacity(rows.len().min(limit));
    let mut sizes = Vec::with_capacity(written.capacity());
    for row in rows.iter().take(limit) {
        let view = thread_message(row)?;
        // `{"at":…,"id":…,"view":…}`, what fitPageByBytes measures.
        sizes.push(
            view.len()
                .saturating_add(json_of(&row.at)?.len())
                .saturating_add(json_of(&row.id)?.len())
                .saturating_add(21),
        );
        written.push(view);
    }
    let more = usize::try_from(candidates.max(0)).unwrap_or(0) > written.len();
    let (kept, has_more) = fit_page_by_bytes(&sizes, more, PAGE_MAX_BYTES, 1024);
    let next = match kept.checked_sub(1).and_then(|last| rows.get(last)) {
        Some(last) if has_more => {
            Some(encode_template_cursor(&last.at, &last.id).ok_or_else(Failure::internal)?)
        }
        _ => None,
    };
    written.truncate(kept);
    written.reverse();

    let mut hidden = false;
    let mut body = Object::open();
    put(&mut body, "id", &thread.id)?;
    put(&mut body, "subject", &display_text(&thread.subject))?;
    put(&mut body, "snippet", &display_text(&thread.snippet))?;
    // threadPage cleans the name without reporting it: a thread has no hiddenContent.
    body.raw(
        "from",
        &party(
            thread.from_name.as_deref(),
            &thread.from_address,
            &mut hidden,
        )?,
    );
    put(&mut body, "lastMessageAt", &iso_any(&thread.at)?)?;
    put(&mut body, "addressIds", &thread.address_ids)?;
    put(&mut body, "messageCount", &thread.message_count)?;
    body.raw("messages", &array_of(&written));
    put(&mut body, "nextCursor", &next)?;
    let mut shown = Vec::new();
    for state in states.as_array().ok_or_else(Failure::internal)? {
        let mut out = Object::open();
        for name in [
            "addressId",
            "unreadCount",
            "archived",
            "starred",
            "trashed",
            "spam",
            "labels",
        ] {
            put(&mut out, name, state.get(name).unwrap_or(&Value::Null))?;
        }
        shown.push(out.close());
    }
    body.raw("addressStates", &array_of(&shown));
    Ok(body.close())
}

/// threads.ts messageView for a message stored with a text part, or with no body at all: safeMailText returns the
/// text as written and only reports what displayText would remove.
pub(super) fn thread_message(row: &ThreadMessage) -> Result<String, Failure> {
    let text = match (row.text.as_deref(), row.html.as_deref()) {
        (Some(text), _) => text,
        // The statement hands a page that holds an HTML-only message back before the key is charged.
        (None, Some(_)) => return Err(Failure::internal()),
        (None, None) => "",
    };
    let mut hidden = row.text.is_some() && display_text(text) != text;
    let from = party(row.from_name.as_deref(), &row.from_address, &mut hidden)?;
    let to = parties(&row.to, &mut hidden)?;
    let cc = parties(&row.cc, &mut hidden)?;
    let reply_to = parties(&row.reply_to, &mut hidden)?;
    let subject = clean(&row.subject, &mut hidden);
    let snippet = clean(&row.snippet, &mut hidden);

    let mut view = Object::open();
    put(&mut view, "simulated", &row.simulated)?;
    put(&mut view, "id", &row.id)?;
    put(&mut view, "threadId", &row.thread_id)?;
    put(&mut view, "addressIds", &row.address_ids)?;
    put(&mut view, "direction", &row.direction)?;
    put(&mut view, "status", &row.status)?;
    put(&mut view, "read", &row.is_read)?;
    put(&mut view, "errorCode", &row.error_code)?;
    put(&mut view, "suppressionReason", &row.suppression_reason)?;
    view.raw("from", &from);
    view.raw("to", &to);
    put(
        &mut view,
        "toCount",
        &listed_count(row.to.len(), row.to_count),
    )?;
    view.raw("cc", &cc);
    put(
        &mut view,
        "ccCount",
        &listed_count(row.cc.len(), row.cc_count),
    )?;
    view.raw("replyTo", &reply_to);
    put(
        &mut view,
        "replyToCount",
        &listed_count(row.reply_to.len(), row.reply_to_count),
    )?;
    put(&mut view, "subject", &subject)?;
    put(&mut view, "snippet", &snippet)?;
    put(&mut view, "text", text)?;
    put(&mut view, "replyText", &reply_text(text))?;
    put(&mut view, "receivedAt", &iso_req(&row.received_at)?)?;
    put(&mut view, "bodyTruncated", &row.body_truncated)?;
    put(&mut view, "hiddenContent", &hidden)?;
    put(&mut view, "attachmentCount", &row.attachment_count)?;
    put(&mut view, "emailId", &row.sending_email_id)?;
    put(&mut view, "messageId", &row.message_id)?;
    put(&mut view, "inReplyTo", &row.in_reply_to)?;
    put(&mut view, "references", &row.references)?;
    put(
        &mut view,
        "referencesCount",
        &listed_count(row.references.len(), row.references_count),
    )?;
    Ok(view.close())
}
