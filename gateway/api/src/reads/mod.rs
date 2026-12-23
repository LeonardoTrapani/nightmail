//! Expanded single-round-trip read routes (R1 + R2 + R3 + R4), sharing the same API-key credential,
//! budget-charge and `last_used_at` CTE semantics as `db.rs` / `api/src/auth/keys.ts` (plus 2
//! unauthenticated public routes: `getPublicStats` and `unsubscribeByLink`).
//!
//! All 85 routes (18 R1 + 21 R2 + 27 R3 + 19 R4) run in reverse-proxy mode (`!proxy.reads_only()`).
//! In dedicated read-slot mode (`NIGHTMAIL_ORIGIN_MODE=reads`), only the 69 routes whose every column
//! `api/scripts/grant-origin-reads.ts` grants to the restricted reader role are enabled
//! (`Target::reads_slot_eligible`, `PublicTarget::reads_slot_eligible`); the 16 it defers (approval or
//! identity tables, ungranted attachment links, encrypted webhook headers and targets, `token_hash`,
//! or statements that write) stay gated to reverse-proxy mode.
//!
//! Sender-bound keys (`sender_id IS NOT NULL`) and MCP-approval-backed keys (`grant_id IS NOT NULL`)
//! are left uncharged, untouched and unread in SQL, and returned as `Read::Unowned` so the caller
//! falls back cleanly to TypeScript (matching `SEND_KEY`/`SEND_NOKEY` and `getEmail` in `reads` mode).

/// Parameters `$1..=$3` shared by every `read_statement!`: rate limit, key hash, ISO-8601 clock.
macro_rules! auth_params {
    () => {
        &[
            tokio_postgres::types::Type::INT4,
            tokio_postgres::types::Type::TEXT,
            tokio_postgres::types::Type::TEXT,
        ]
    };
    ($($extra:expr),+ $(,)?) => {
        &[
            tokio_postgres::types::Type::INT4,
            tokio_postgres::types::Type::TEXT,
            tokio_postgres::types::Type::TEXT,
            $($extra),+
        ]
    };
}

pub(crate) use auth_params;

/// Predicate satisfied only for an active, within-budget, non-sender, non-grant API key.
/// Use inside the `LATERAL` payload subquery so refused/unowned keys skip scanning data tables.
macro_rules! auth_ok {
    () => {
        "NOT credential.ended AND budget.used <= credential.max_requests AND credential.grant_id IS NULL AND credential.sender_id IS NULL"
    };
}

/// Predicate satisfied only for an active, within-budget, non-sender, non-grant, unrestricted `manage` API key
/// (used by admin-only `mailboxAuth` and `receivingAdmin` statements so refused callers skip data scans).
macro_rules! mailbox_admin_ok {
    () => {
        concat!(
            auth_ok!(),
            " AND jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage'"
        )
    };
}

/// Predicate satisfied for `mailboxAuth` with `domainMailAccess` (`GET /v1/inbound/threads`, `GET /v1/inbound/messages`):
/// unrestricted `manage`, OR domain-restricted with `read` or `manage`.
macro_rules! domain_mail_ok {
    () => {
        concat!(
            auth_ok!(),
            " AND ((jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage') OR (jsonb_array_length(credential.domains) > 0 AND (credential.permissions ? 'read' OR credential.permissions ? 'manage')))"
        )
    };
}

/// `api/src/domains/mail.ts hostInDomains` for an address SQL expression against `credential.domains`.
macro_rules! host_in_domains {
    ($addr:expr) => {
        concat!(
            "(position('@' in ",
            $addr,
            ") > 0 AND EXISTS (SELECT FROM jsonb_array_elements_text(credential.domains) limit_domain(name) WHERE lower(regexp_replace(",
            $addr,
            ", '^.*@', '')) = limit_domain.name OR right(lower(regexp_replace(",
            $addr,
            ", '^.*@', '')), length(limit_domain.name) + 1) = '.' || limit_domain.name))"
        )
    };
}

/// `api/src/domains/mail.ts addressedToDomains` for a message-ID SQL expression against `credential.domains`.
macro_rules! addressed_to_domains {
    ($msg_id:expr) => {
        concat!(
            "EXISTS (SELECT FROM mail_messages addressed WHERE addressed.id = ",
            $msg_id,
            " AND CASE WHEN addressed.direction = 'outbound' THEN ",
            host_in_domains!("addressed.from_address"),
            " ELSE EXISTS (SELECT FROM jsonb_array_elements_text(addressed.envelope_to) envelope(recipient) WHERE ",
            host_in_domains!("envelope.recipient"),
            ") END)"
        )
    };
}

/// `api/src/mailbox/inbound/thread-view.ts liveBox` for a mailbox-ID SQL expression.
macro_rules! live_box {
    ($bid:expr) => {
        concat!(
            "NOT EXISTS (SELECT FROM mailboxes ended WHERE ended.id = ",
            $bid,
            " AND ended.delete_after <= statement_timestamp())"
        )
    };
}

/// `api/src/db/mailbox.ts retainedMail('perMessage')` for a `mail_messages` alias.
macro_rules! retained_mail_per_message {
    ($alias:literal) => {
        concat!(
            "(",
            $alias,
            ".lifecycle = 'default' OR COALESCE((SELECT true FROM mailbox_messages l JOIN mailboxes b ON b.id = l.mailbox_id WHERE l.message_id = ",
            $alias,
            ".id AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp()) LIMIT 1), false))"
        )
    };
}

/// `api/src/mailbox/inbound/bounds.ts sliceJsonbArray`.
macro_rules! slice_jsonb_array {
    ($col:expr, $limit:literal) => {
        concat!(
            "CASE WHEN jsonb_array_length(",
            $col,
            ") <= ",
            $limit,
            " THEN ",
            $col,
            " ELSE coalesce((SELECT jsonb_agg(e ORDER BY ord) FROM (SELECT e, ord FROM jsonb_array_elements(",
            $col,
            ") WITH ORDINALITY t(e, ord) LIMIT ",
            $limit,
            ") s), '[]'::jsonb) END"
        )
    };
}

/// `api/src/mailbox/inbound/bounds.ts messageFieldCount`.
macro_rules! message_field_count {
    ($col:expr, $verdicts:expr, $key:literal) => {
        concat!(
            "greatest(jsonb_array_length(",
            $col,
            "), coalesce((",
            $verdicts,
            "->>'",
            $key,
            "')::int, 0))::int"
        )
    };
}

/// `api/src/core/states.ts receivingSetup` for a `domain_claims` alias.
macro_rules! receiving_setup_sql {
    ($dc:literal) => {
        concat!(
            "(SELECT CASE WHEN j.status IN ('pending','running') THEN jsonb_build_object('status','provisioning') WHEN j.status = 'failed' THEN jsonb_build_object('status','failed','error',j.last_error) END FROM jobs j WHERE ",
            $dc,
            ".identity->>'receivingRequested' IS NOT NULL AND j.id = (CASE WHEN ",
            $dc,
            ".mx_host IS NULL THEN 'domain.verify:' ELSE 'domain.mx:' END) || ",
            $dc,
            ".token::text)"
        )
    };
}

/// Reverse-domain C-collation prefix check matching `api/src/sending/schemas.ts senderDomainWhere`.
macro_rules! sender_domain_where {
    ($col:expr, $domains:expr) => {
        concat!(
            "EXISTS (SELECT FROM jsonb_array_elements_text(",
            $domains,
            ") sd(name) WHERE (reverse(lower(split_part(",
            $col,
            ", '@', 2))) || '.') COLLATE \"C\" >= reverse(lower(sd.name)) || '.' AND (reverse(lower(split_part(",
            $col,
            ", '@', 2))) || '.') COLLATE \"C\" < reverse(lower(sd.name)) || '/')"
        )
    };
}

/// `api/src/mailbox/inbound/thread-view.ts mailboxMail` for a `sending_emails` alias.
macro_rules! mailbox_mail {
    ($alias:literal) => {
        concat!(
            "(",
            $alias,
            ".snapshot @> '{\"mailbox\":true}'::jsonb OR EXISTS (SELECT FROM mail_messages mm WHERE mm.workspace_id = ",
            $alias,
            ".workspace_id AND mm.sending_email_id = ",
            $alias,
            ".id))"
        )
    };
}

/// `api/src/sending/schemas.ts mailWhere` for a `sending_emails` alias against `credential`.
macro_rules! mail_where {
    ($alias:literal) => {
        concat!(
            "(",
            $alias,
            ".workspace_id = credential.workspace_id AND (jsonb_array_length(credential.domains) = 0 OR (",
            sender_domain_where!(concat!($alias, ".from_address"), "credential.domains"),
            " AND ",
            $alias,
            ".campaign_id IS NULL AND ",
            $alias,
            ".snapshot->'testCampaignId' = 'null'::jsonb)) AND ((jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage') OR NOT ",
            mailbox_mail!($alias),
            "))"
        )
    };
}

/// `api/src/sending/schemas.ts campaignWhere` for a `sending_campaigns` alias against `credential`.
macro_rules! campaign_where {
    ($alias:literal) => {
        concat!(
            "(",
            $alias,
            ".workspace_id = credential.workspace_id AND (jsonb_array_length(credential.domains) = 0 OR (",
            sender_domain_where!(concat!($alias, ".draft->>'from'"), "credential.domains"),
            " AND ",
            $alias,
            ".state = 'draft' AND ",
            $alias,
            ".review_id IS NULL AND ",
            $alias,
            ".draft->'audience' = '{}'::jsonb)))"
        )
    };
}

/// `api/src/sending/schemas.ts scopedAttachment` (`conversation = false`) for `sending_attachments` alias `a`.
macro_rules! scoped_attachment {
    ($alias:literal) => {
        concat!(
            "(CASE WHEN jsonb_array_length(credential.domains) > 0 THEN (",
            $alias,
            ".uploaded_by = credential.id OR EXISTS (SELECT FROM sending_attachment_links al JOIN sending_emails se ON se.workspace_id = al.workspace_id AND se.id = al.owner_id WHERE al.workspace_id = ",
            $alias,
            ".workspace_id AND al.attachment_id = ",
            $alias,
            ".id AND al.owner_type = 'email' AND se.campaign_id IS NULL AND se.snapshot->'testCampaignId' = 'null'::jsonb AND NOT ",
            mailbox_mail!("se"),
            " AND ",
            sender_domain_where!("se.from_address", "credential.domains"),
            ")) WHEN credential.permissions ? 'manage' THEN true ELSE (",
            $alias,
            ".uploaded_by = credential.id OR NOT EXISTS (SELECT FROM sending_attachment_links al WHERE al.workspace_id = ",
            $alias,
            ".workspace_id AND al.attachment_id = ",
            $alias,
            ".id AND (al.owner_type = 'mailbox' OR (al.owner_type = 'email' AND EXISTS (SELECT FROM sending_emails se WHERE se.workspace_id = al.workspace_id AND se.id = al.owner_id AND ",
            mailbox_mail!("se"),
            ")))) OR EXISTS (SELECT FROM sending_attachment_links al WHERE al.workspace_id = ",
            $alias,
            ".workspace_id AND al.attachment_id = ",
            $alias,
            ".id AND (al.owner_type IN ('campaign', 'review') OR (al.owner_type = 'email' AND EXISTS (SELECT FROM sending_emails se WHERE se.workspace_id = al.workspace_id AND se.id = al.owner_id AND NOT ",
            mailbox_mail!("se"),
            "))))) END)"
        )
    };
}

/// Builds a single-round-trip read `Statement` that runs the credential + budget + `touched` CTE
/// (matching `db.rs KEY_GET_EMAIL`, leaving sender-bound and grant-backed keys uncharged) and
/// joins a `LATERAL` subquery producing at most one row aliased `payload`.
///
/// The final query must never name `touched`. Parameters start at `$4` after the three auth params.
macro_rules! read_statement {
    ($name:literal, $params:expr, $($lateral:expr),+ $(,)?) => {
        crate::db::Statement::read(
            $name,
            $params,
            concat!(
                r#"WITH deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout),
credential AS MATERIALIZED (
  SELECT k.id, k.workspace_id, k.id AS key_id, k.permissions, k.domains, g.grant_id, k.agent_setup_id IS NOT NULL AS agent_setup,
    k.sender_id, k.expires_at::text AS expires_at, k.revoked_at::text AS revoked_at, CASE WHEN k.revoked_at IS NOT NULL THEN (SELECT a.via FROM audit_events a WHERE a.workspace_id = k.workspace_id AND a.target_type = 'api_key'
  AND a.target_id = k.id AND a.action = 'api_key.revoke' ORDER BY a.at DESC, a.id DESC LIMIT 1) END AS revoked_via,
      (k.revoked_at IS NOT NULL OR coalesce(k.expires_at <= now(), false)) AS ended, $1::int AS max_requests
  FROM deadline, api_keys k LEFT JOIN mail_grant_objects g ON g.workspace_id=k.workspace_id AND g.kind='api_key' AND g.resource=k.id
  WHERE k.hash = $2 ), chargeable AS MATERIALIZED (
      SELECT workspace_id, key_id, max_requests FROM credential WHERE NOT credential.ended AND credential.sender_id IS NULL AND credential.grant_id IS NULL
    ), budget_charge AS (
      INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used)
      SELECT c.workspace_id, c.key_id, date_trunc('minute', now()), 1 FROM chargeable c
      WHERE NOT EXISTS (
        SELECT 1 FROM api_request_budgets e
        WHERE e.workspace_id = c.workspace_id AND e.key_id = c.key_id
          AND e.window_start = date_trunc('minute', now()) AND e.used > c.max_requests
      )
      ON CONFLICT (workspace_id, key_id) DO UPDATE SET
        used = CASE WHEN b.window_start = excluded.window_start THEN least(b.used + 1, (SELECT max_requests + 1 FROM credential)) ELSE 1 END,
        window_start = excluded.window_start
      WHERE b.window_start <> excluded.window_start OR b.used <= (SELECT max_requests FROM credential)
      RETURNING used
    ), budget AS (
      SELECT used FROM budget_charge
      UNION ALL
      SELECT c.max_requests + 1 AS used FROM chargeable c WHERE NOT EXISTS (SELECT 1 FROM budget_charge)
    ), touched AS (
      UPDATE "api_keys" k SET last_used_at = $3::timestamptz FROM credential, budget WHERE k.id = credential.id
        AND (k.last_used_at IS NULL OR k.last_used_at < now() - interval '1 minute')
    )
SELECT credential.id AS key_id, credential.workspace_id, credential.permissions, credential.domains, credential.grant_id, credential.sender_id, credential.agent_setup,
  credential.expires_at, credential.revoked_at, credential.revoked_via, credential.ended, credential.max_requests, budget.used, payload.*
FROM credential LEFT JOIN budget ON true
LEFT JOIN LATERAL (
"#,
                $($lateral),+,
                "\n) payload ON true"
            ),
        )
    };
}

/// Like `read_statement!`, plus a boolean `$owned` predicate evaluated for ordinary non-ended,
/// non-sender, non-grant keys **before** charging `api_request_budgets` or updating `last_used_at`.
/// When `$owned` is false (or NULL), `budget.used` stays NULL and `_r5c_owned` is false so callers
/// (`run_gated` / `writes::authenticate_gated`) can return `Read::Unowned` completely uncharged.
macro_rules! read_statement_gated {
    ($name:literal, $params:expr, $owned:expr, $($lateral:expr),+ $(,)?) => {
        crate::db::Statement::read(
            $name,
            $params,
            concat!(
                r#"WITH deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout),
credential AS MATERIALIZED (
  SELECT k.id, k.workspace_id, k.id AS key_id, k.permissions, k.domains, g.grant_id, k.agent_setup_id IS NOT NULL AS agent_setup,
    k.sender_id, k.expires_at::text AS expires_at, k.revoked_at::text AS revoked_at, CASE WHEN k.revoked_at IS NOT NULL THEN (SELECT a.via FROM audit_events a WHERE a.workspace_id = k.workspace_id AND a.target_type = 'api_key'
  AND a.target_id = k.id AND a.action = 'api_key.revoke' ORDER BY a.at DESC, a.id DESC LIMIT 1) END AS revoked_via,
      (k.revoked_at IS NOT NULL OR coalesce(k.expires_at <= now(), false)) AS ended, $1::int AS max_requests
  FROM deadline, api_keys k LEFT JOIN mail_grant_objects g ON g.workspace_id=k.workspace_id AND g.kind='api_key' AND g.resource=k.id
  WHERE k.hash = $2 ),
gate AS MATERIALIZED (
  SELECT CASE WHEN NOT credential.ended AND credential.sender_id IS NULL AND credential.grant_id IS NULL THEN coalesce(( "#,
                $owned,
                r#" ), false) ELSE false END AS ok FROM credential
),
chargeable AS MATERIALIZED (
      SELECT credential.workspace_id, credential.key_id, credential.max_requests FROM credential, gate WHERE NOT credential.ended AND credential.sender_id IS NULL AND credential.grant_id IS NULL AND gate.ok
    ), budget_charge AS (
      INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used)
      SELECT c.workspace_id, c.key_id, date_trunc('minute', now()), 1 FROM chargeable c
      WHERE NOT EXISTS (
        SELECT 1 FROM api_request_budgets e
        WHERE e.workspace_id = c.workspace_id AND e.key_id = c.key_id
          AND e.window_start = date_trunc('minute', now()) AND e.used > c.max_requests
      )
      ON CONFLICT (workspace_id, key_id) DO UPDATE SET
        used = CASE WHEN b.window_start = excluded.window_start THEN least(b.used + 1, (SELECT max_requests + 1 FROM credential)) ELSE 1 END,
        window_start = excluded.window_start
      WHERE b.window_start <> excluded.window_start OR b.used <= (SELECT max_requests FROM credential)
      RETURNING used
    ), budget AS (
      SELECT used FROM budget_charge
      UNION ALL
      SELECT c.max_requests + 1 AS used FROM chargeable c WHERE NOT EXISTS (SELECT 1 FROM budget_charge)
    ), touched AS (
      UPDATE "api_keys" k SET last_used_at = $3::timestamptz FROM credential, budget WHERE k.id = credential.id
        AND (k.last_used_at IS NULL OR k.last_used_at < now() - interval '1 minute')
    )
SELECT credential.id AS key_id, credential.workspace_id, credential.permissions, credential.domains, credential.grant_id, credential.sender_id, credential.agent_setup,
  credential.expires_at, credential.revoked_at, credential.revoked_via, credential.ended, credential.max_requests, budget.used, coalesce(gate.ok, false) AS _r5c_owned, payload.*
FROM credential LEFT JOIN gate ON true LEFT JOIN budget ON true
LEFT JOIN LATERAL (
"#,
                $($lateral),+,
                "\n) payload ON true"
            ),
        )
    };
}
pub(crate) use read_statement_gated;

/// A contact `c` as `audience_campaigns::RawContact` reads it, with at most `$lists` of its lists' IDs
/// (`api/src/audience/consent.ts readContacts`). `properties` is kept as Postgres text for `js_json`.
macro_rules! contact_json {
    ($lists:literal) => {
        concat!(
            "jsonb_build_object('id', c.id, 'workspaceId', c.workspace_id, 'email', c.email, 'name', c.name,
    'properties', c.properties::text, 'marketingConsent', c.marketing_consent, 'suppressed', c.suppressed,
    'suppressionReason', c.suppression_reason, 'risk', c.risk, 'riskAllowed', c.risk_allowed,
    'lastOpenAt', c.last_open_at::text, 'lastClickAt', c.last_click_at::text, 'observedSince', c.observed_since::text,
    'openObservedSince', c.open_observed_since::text, 'clickObservedSince', c.click_observed_since::text,
    'deletedAt', c.deleted_at::text, 'createdAt', c.created_at::text, 'updatedAt', c.updated_at::text,
    'listIds', to_jsonb(ARRAY(SELECT m.list_id FROM audience_list_members m
      JOIN audience_lists l ON l.workspace_id = m.workspace_id AND l.id = m.list_id
      WHERE m.workspace_id = c.workspace_id AND m.contact_id = c.id ORDER BY m.list_id ASC LIMIT ",
            $lists,
            ")))"
        )
    };
}

/// Predicate satisfied for `GET /v1/inbound/webhooks` and `GET /v1/inbound/webhooks/{id}`
/// (`api/src/core/access.ts workspaceMailAccess`): unrestricted `manage` OR unrestricted `read`.
macro_rules! inbound_webhook_read_ok {
    () => {
        concat!(
            auth_ok!(),
            " AND jsonb_array_length(credential.domains) = 0 AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')"
        )
    };
}

/// `api/src/mcp/approval-ties.ts approvalTies` correlated scalar subquery for one resource row.
macro_rules! approval_tie_sql {
    ($kind:literal, $resource:expr, $policy_param:literal) => {
        concat!(
            "(SELECT jsonb_build_object('active', mail_key_grant_allows(o.workspace_id, o.resource, o.kind, ",
            $policy_param,
            "::text::jsonb), 'endsAt', to_jsonb(min(nightmail_approval_ends(g))) #>> '{}', 'owners', jsonb_agg(jsonb_build_object('id', g.id, 'endsAt', nightmail_approval_ends(g), 'active', mail_management_grant(o.workspace_id, o.grant_id, ",
            $policy_param,
            "::text::jsonb, false)) ORDER BY g.id)) FROM mail_grant_objects o JOIN nightmail_resource_grants g ON g.grant_key = o.grant_id WHERE o.workspace_id = credential.workspace_id AND o.kind = '",
            $kind,
            "' AND o.resource = ",
            $resource,
            " GROUP BY o.workspace_id, o.kind, o.resource LIMIT 1)"
        )
    };
}

/// Like `read_statement!`, plus a write CTE recording one call in `deprecated_call_days`
/// (`api/src/docs/deprecation.ts`) whenever the key is NOT delegated/sender-bound (unowned keys
/// pass through to TypeScript untouched so TS records them once). Never name `touched` or `deprecated`.
macro_rules! read_statement_with_deprecation {
    ($name:literal, $params:expr, $operation:literal, $($lateral:expr),+ $(,)?) => {
        crate::db::Statement::read(
            $name,
            $params,
            concat!(
                r#"WITH deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout),
credential AS MATERIALIZED (
  SELECT k.id, k.workspace_id, k.id AS key_id, k.permissions, k.domains, g.grant_id, k.agent_setup_id IS NOT NULL AS agent_setup,
    k.sender_id, k.expires_at::text AS expires_at, k.revoked_at::text AS revoked_at, CASE WHEN k.revoked_at IS NOT NULL THEN (SELECT a.via FROM audit_events a WHERE a.workspace_id = k.workspace_id AND a.target_type = 'api_key'
  AND a.target_id = k.id AND a.action = 'api_key.revoke' ORDER BY a.at DESC, a.id DESC LIMIT 1) END AS revoked_via,
      (k.revoked_at IS NOT NULL OR coalesce(k.expires_at <= now(), false)) AS ended, $1::int AS max_requests
  FROM deadline, api_keys k LEFT JOIN mail_grant_objects g ON g.workspace_id=k.workspace_id AND g.kind='api_key' AND g.resource=k.id
  WHERE k.hash = $2 ), chargeable AS MATERIALIZED (
      SELECT workspace_id, key_id, max_requests FROM credential WHERE NOT credential.ended AND credential.sender_id IS NULL AND credential.grant_id IS NULL
    ), budget_charge AS (
      INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used)
      SELECT c.workspace_id, c.key_id, date_trunc('minute', now()), 1 FROM chargeable c
      WHERE NOT EXISTS (
        SELECT 1 FROM api_request_budgets e
        WHERE e.workspace_id = c.workspace_id AND e.key_id = c.key_id
          AND e.window_start = date_trunc('minute', now()) AND e.used > c.max_requests
      )
      ON CONFLICT (workspace_id, key_id) DO UPDATE SET
        used = CASE WHEN b.window_start = excluded.window_start THEN least(b.used + 1, (SELECT max_requests + 1 FROM credential)) ELSE 1 END,
        window_start = excluded.window_start
      WHERE b.window_start <> excluded.window_start OR b.used <= (SELECT max_requests FROM credential)
      RETURNING used
    ), budget AS (
      SELECT used FROM budget_charge
      UNION ALL
      SELECT c.max_requests + 1 AS used FROM chargeable c WHERE NOT EXISTS (SELECT 1 FROM budget_charge)
    ), touched AS (
      UPDATE "api_keys" k SET last_used_at = $3::timestamptz FROM credential, budget WHERE k.id = credential.id
        AND (k.last_used_at IS NULL OR k.last_used_at < now() - interval '1 minute')
    ), deprecated AS (
      INSERT INTO deprecated_call_days (day, operation, workspace_id, calls)
      SELECT (now() AT TIME ZONE 'UTC')::date, '"#,
                $operation,
                r#"', coalesce((SELECT workspace_id FROM credential WHERE sender_id IS NULL AND grant_id IS NULL LIMIT 1), ''), 1
      WHERE NOT EXISTS (SELECT 1 FROM credential WHERE sender_id IS NOT NULL OR grant_id IS NOT NULL)
      ON CONFLICT (day, operation, workspace_id) DO UPDATE SET calls = deprecated_call_days.calls + 1
    )
SELECT credential.id AS key_id, credential.workspace_id, credential.permissions, credential.domains, credential.grant_id, credential.sender_id, credential.agent_setup,
  credential.expires_at, credential.revoked_at, credential.revoked_via, credential.ended, credential.max_requests, budget.used, payload.*
FROM credential LEFT JOIN budget ON true
LEFT JOIN LATERAL (
"#,
                $($lateral),+,
                "\n) payload ON true"
            ),
        )
    };
}

/// Like `read_statement!`, but atomically charges `2` against `api_request_budgets` for an
/// unrestricted `manage` key (matching `authenticate` + `reservePolls(c, w, keyId, 1)` in
/// `api/src/rituals/version.ts` when `wait == 0`) and `1` otherwise (so refused keys do not pay
/// the poll charge). Never name `touched`.
macro_rules! read_statement_rule_version {
    ($name:literal, $params:expr, $($lateral:expr),+ $(,)?) => {
        crate::db::Statement::read(
            $name,
            $params,
            concat!(
                r#"WITH deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout),
credential AS MATERIALIZED (
  SELECT k.id, k.workspace_id, k.id AS key_id, k.permissions, k.domains, g.grant_id, k.agent_setup_id IS NOT NULL AS agent_setup,
    k.sender_id, k.expires_at::text AS expires_at, k.revoked_at::text AS revoked_at, CASE WHEN k.revoked_at IS NOT NULL THEN (SELECT a.via FROM audit_events a WHERE a.workspace_id = k.workspace_id AND a.target_type = 'api_key'
  AND a.target_id = k.id AND a.action = 'api_key.revoke' ORDER BY a.at DESC, a.id DESC LIMIT 1) END AS revoked_via,
      (k.revoked_at IS NOT NULL OR coalesce(k.expires_at <= now(), false)) AS ended, $1::int AS max_requests
  FROM deadline, api_keys k LEFT JOIN mail_grant_objects g ON g.workspace_id=k.workspace_id AND g.kind='api_key' AND g.resource=k.id
  WHERE k.hash = $2 ), chargeable AS MATERIALIZED (
      SELECT workspace_id, key_id, max_requests,
        CASE WHEN jsonb_array_length(domains) = 0 AND permissions ? 'manage' THEN 2 ELSE 1 END AS cost
      FROM credential WHERE NOT credential.ended AND credential.sender_id IS NULL AND credential.grant_id IS NULL
    ), budget_charge AS (
      INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used)
      SELECT c.workspace_id, c.key_id, date_trunc('minute', now()), c.cost FROM chargeable c
      WHERE NOT EXISTS (
        SELECT 1 FROM api_request_budgets e
        WHERE e.workspace_id = c.workspace_id AND e.key_id = c.key_id
          AND e.window_start = date_trunc('minute', now()) AND e.used > c.max_requests
      )
      ON CONFLICT (workspace_id, key_id) DO UPDATE SET
        used = CASE WHEN b.window_start = excluded.window_start THEN least(b.used + excluded.used, (SELECT max_requests + 1 FROM credential)) ELSE excluded.used END,
        window_start = excluded.window_start
      WHERE b.window_start <> excluded.window_start OR b.used <= (SELECT max_requests FROM credential)
      RETURNING used
    ), budget AS (
      SELECT used FROM budget_charge
      UNION ALL
      SELECT c.max_requests + 1 AS used FROM chargeable c WHERE NOT EXISTS (SELECT 1 FROM budget_charge)
    ), touched AS (
      UPDATE "api_keys" k SET last_used_at = $3::timestamptz FROM credential, budget WHERE k.id = credential.id
        AND (k.last_used_at IS NULL OR k.last_used_at < now() - interval '1 minute')
    )
SELECT credential.id AS key_id, credential.workspace_id, credential.permissions, credential.domains, credential.grant_id, credential.sender_id, credential.agent_setup,
  credential.expires_at, credential.revoked_at, credential.revoked_via, credential.ended, credential.max_requests, budget.used, payload.*
FROM credential LEFT JOIN budget ON true
LEFT JOIN LATERAL (
"#,
                $($lateral),+,
                "\n) payload ON true"
            ),
        )
    };
}

/// Like `read_statement!`, plus top-level `stats_target` and `queued_stats` data-modifying CTEs
/// (PostgreSQL requires data-modifying CTEs at the top level, never inside `LATERAL`) matching
/// `api/src/campaigns/stats.ts` `statsDue` + `queueCampaignStats` for `GET /v1/campaigns/{id}/stats`.
/// `$4` is `campaign_id` (`TEXT`). The `LATERAL` body may read `stats_target` and must never name
/// `touched` or `queued_stats`.
macro_rules! read_statement_campaign_stats {
    ($name:literal, $params:expr, $($lateral:expr),+ $(,)?) => {
        crate::db::Statement::read(
            $name,
            $params,
            concat!(
                r#"WITH deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout),
credential AS MATERIALIZED (
  SELECT k.id, k.workspace_id, k.id AS key_id, k.permissions, k.domains, g.grant_id, k.agent_setup_id IS NOT NULL AS agent_setup,
    k.sender_id, k.expires_at::text AS expires_at, k.revoked_at::text AS revoked_at, CASE WHEN k.revoked_at IS NOT NULL THEN (SELECT a.via FROM audit_events a WHERE a.workspace_id = k.workspace_id AND a.target_type = 'api_key'
  AND a.target_id = k.id AND a.action = 'api_key.revoke' ORDER BY a.at DESC, a.id DESC LIMIT 1) END AS revoked_via,
      (k.revoked_at IS NOT NULL OR coalesce(k.expires_at <= now(), false)) AS ended, $1::int AS max_requests
  FROM deadline, api_keys k LEFT JOIN mail_grant_objects g ON g.workspace_id=k.workspace_id AND g.kind='api_key' AND g.resource=k.id
  WHERE k.hash = $2 ), chargeable AS MATERIALIZED (
      SELECT workspace_id, key_id, max_requests FROM credential WHERE NOT credential.ended AND credential.sender_id IS NULL AND credential.grant_id IS NULL
    ), budget_charge AS (
      INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used)
      SELECT c.workspace_id, c.key_id, date_trunc('minute', now()), 1 FROM chargeable c
      WHERE NOT EXISTS (
        SELECT 1 FROM api_request_budgets e
        WHERE e.workspace_id = c.workspace_id AND e.key_id = c.key_id
          AND e.window_start = date_trunc('minute', now()) AND e.used > c.max_requests
      )
      ON CONFLICT (workspace_id, key_id) DO UPDATE SET
        used = CASE WHEN b.window_start = excluded.window_start THEN least(b.used + 1, (SELECT max_requests + 1 FROM credential)) ELSE 1 END,
        window_start = excluded.window_start
      WHERE b.window_start <> excluded.window_start OR b.used <= (SELECT max_requests FROM credential)
      RETURNING used
    ), budget AS (
      SELECT used FROM budget_charge
      UNION ALL
      SELECT c.max_requests + 1 AS used FROM chargeable c WHERE NOT EXISTS (SELECT 1 FROM budget_charge)
    ), touched AS (
      UPDATE "api_keys" k SET last_used_at = $3::timestamptz FROM credential, budget WHERE k.id = credential.id
        AND (k.last_used_at IS NULL OR k.last_used_at < now() - interval '1 minute')
    ), stats_target AS MATERIALIZED (
      SELECT c.* FROM credential, budget, sending_campaigns c
      WHERE "#,
                inbound_webhook_read_ok!(),
                r#" AND c.workspace_id = credential.workspace_id AND c.id = $4::text
      LIMIT 1
    ), queued_stats AS (
      INSERT INTO jobs (id, type, workspace_id, payload, available_at)
      SELECT 'campaign-stats:' || t.id, 'sending.campaignStats', t.workspace_id,
        jsonb_build_object('campaignId', t.id), now()
      FROM stats_target t
      WHERE t.review_id IS NOT NULL AND (
        t.stats IS NULL OR t.stats->>'reviewId' IS DISTINCT FROM t.review_id
        OR (NOT coalesce((t.stats->>'frozen')::boolean, false)
            AND t.state NOT IN ('preparing','scheduled','sending','paused')
            AND (t.stats->>'computedAt')::timestamptz <= now() - interval '600 seconds')
      )
      ON CONFLICT (id) DO UPDATE SET status='pending', attempts=0, payload=excluded.payload,
        available_at=excluded.available_at, lease_until=NULL, last_error=NULL
      WHERE jobs.status IN ('completed','failed')
    )
SELECT credential.id AS key_id, credential.workspace_id, credential.permissions, credential.domains, credential.grant_id, credential.sender_id, credential.agent_setup,
  credential.expires_at, credential.revoked_at, credential.revoked_via, credential.ended, credential.max_requests, budget.used, payload.*
FROM credential LEFT JOIN budget ON true
LEFT JOIN LATERAL (
"#,
                $($lateral),+,
                "\n) payload ON true"
            ),
        )
    };
}

pub(crate) mod audience_campaigns;
pub(crate) mod billing_usage;
pub(crate) mod client_label;
pub(crate) mod content_analytics;
pub(crate) mod display_text;
pub(crate) mod domains_campaigns;
pub(crate) mod domains_infra;
pub(crate) mod emails;
pub(crate) mod inbound_domains;
pub(crate) mod inboxes_messages;
pub(crate) mod preview_images_r7;
pub(crate) mod previews_r6b;
pub(crate) mod public_polling;
pub(crate) mod remaining_pg;
pub(crate) mod remaining_r5d;
pub(crate) mod routing_rules;
pub(crate) mod storage_r6a;
pub(crate) mod webhook_crypto;
pub(crate) mod webhooks_endpoints;
pub(crate) mod workspace_identity;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::{HeaderName, HeaderValue};
use serde::Serialize;
use serde_json::{Map, Value};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep};
use tokio_postgres::Row;
use tokio_postgres::types::ToSql;

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, key_columns};
use crate::emails::{Outcome, Read, redact};
use crate::respond::Failure;
use crate::routes::{Answering, Route};

/// `api/src/core/read-bounds.ts PAGE_MAX_BYTES`.
pub(crate) const PAGE_MAX_BYTES: usize = 512 * 1024;

const PUBLIC_STATS_TTL: Duration = Duration::from_secs(60);
const HYGIENE_LISTS_TTL: Duration = Duration::from_secs(600);

/// `api/src/audience/hygiene/sources.ts ALLOWED` (incl. `NEVER_LISTED`): never flagged disposable.
pub(crate) const HYGIENE_ALLOWED: [&str; 66] = [
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "icloud.com",
    "me.com",
    "aol.com",
    "protonmail.com",
    "proton.me",
    "duck.com",
    "mozmail.com",
    "relay.firefox.com",
    "privaterelay.appleid.com",
    "simplelogin.com",
    "simplelogin.co",
    "simplelogin.fr",
    "slmail.me",
    "slmails.com",
    "aleeas.com",
    "8shield.net",
    "8alias.com",
    "dralias.com",
    "silomails.com",
    "anonaddy.com",
    "anonaddy.me",
    "addy.io",
    "passmail.com",
    "passmail.net",
    "passinbox.com",
    "passfwd.com",
    "33mail.com",
    "burnermail.io",
    "spamgourmet.com",
    "spamgourmet.net",
    "spamgourmet.org",
    "erine.email",
    "maskmy.id",
    "forwardemail.net",
    "sneakemail.com",
    "snkmail.com",
    "snkml.com",
    "keemail.me",
    "tutanota.com",
    "tutanota.de",
    "tuta.com",
    "tuta.io",
    "tutamail.com",
    "hush.com",
    "hush.ai",
    "mac.hush.com",
    "lavabit.com",
    "nus.edu.sg",
    "tom.com",
    "21cn.com",
    "test.de",
    "vfemail.net",
    "safe-mail.net",
    "sibmail.com",
    "mail2world.com",
    "e-mail.net",
    "airmail.cc",
    "firemail.cc",
    "cock.li",
];

/// Cached `hygiene_lists` `'built'` snapshot (`api/src/audience/hygiene/lists.ts makeLists`).
pub(crate) struct HygieneLists {
    pub(crate) version: String,
    disposable: String,
    offsets: Vec<u32>,
    pub(crate) providers: HashSet<String>,
}

impl HygieneLists {
    pub(crate) fn new(version: String, disposable: String, providers: HashSet<String>) -> Self {
        let mut offsets = Vec::new();
        if !disposable.is_empty() {
            offsets.push(0);
            for (i, b) in disposable.bytes().enumerate() {
                if b == b'\n'
                    && let Ok(next) = u32::try_from(i + 1)
                {
                    offsets.push(next);
                }
            }
        }
        Self {
            version,
            disposable,
            offsets,
            providers,
        }
    }

    fn line(&self, idx: usize) -> &str {
        let start = self.offsets[idx] as usize;
        let end = if idx + 1 < self.offsets.len() {
            (self.offsets[idx + 1] as usize).saturating_sub(1)
        } else {
            self.disposable.len()
        };
        self.disposable.get(start..end).unwrap_or("")
    }

    fn has_disposable(&self, name: &str) -> bool {
        let mut lo = 0usize;
        let mut hi = self.offsets.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.line(mid).cmp(name) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        false
    }

    /// `api/src/audience/hygiene/lists.ts isDisposable`: matches `domain` or any dotted parent,
    /// stopping false at the first `ALLOWED` domain.
    pub(crate) fn is_disposable(&self, domain: &str) -> bool {
        let lower = domain.to_ascii_lowercase();
        let mut name = lower.as_str();
        while let Some(dot) = name.find('.') {
            if HYGIENE_ALLOWED.contains(&name) {
                return false;
            }
            if self.has_disposable(name) {
                return true;
            }
            name = &name[dot + 1..];
        }
        false
    }
}

struct CachedHygiene {
    lists: Arc<HygieneLists>,
    checked_at: Instant,
}
/// `api/src/audience/schemas.ts IMPORT_GET_RESERVATION_BYTES`.
const IMPORT_GET_RESERVATION_BYTES: usize = 24 * 1024 * 1024;
/// `api/src/audience/imports.ts getContactImport` (`maxWorkspaceBytes`).
const IMPORT_MAX_WORKSPACE_BYTES: usize = 32 * 1024 * 1024;
/// `api/src/sending/limits.ts SEND_LIMITS.isolateWorkingBytes` (`api/src/core/isolate-memory.ts`).
const IMPORT_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// `api/src/core/isolate-memory.ts MEMORY_LIMITS`.
const IMPORT_MAX_WAITING_PER_WORKSPACE: usize = 8;
const IMPORT_MAX_WAITING_TOTAL: usize = 32;
const IMPORT_MAX_WAIT: Duration = Duration::from_secs(30);
/// `api/src/audience/imports.ts importStreamBytes` (256 KiB .. 12 MiB).
const IMPORT_STREAM_MIN_BYTES: usize = 256 * 1024;
const IMPORT_STREAM_MAX_BYTES: usize = 12 * 1024 * 1024;

/// `api/src/audience/imports.ts importStreamBytes`: shrunk reservation kept while streaming the body.
pub(crate) fn import_stream_bytes(payload_bytes: usize) -> usize {
    payload_bytes.clamp(IMPORT_STREAM_MIN_BYTES, IMPORT_STREAM_MAX_BYTES)
}

/// Why waiting for an import-read memory lease failed.
#[derive(Debug)]
pub(crate) enum ImportWaitError {
    /// A wait queue was full (429/503) or the wait deadline elapsed (503).
    Busy(Failure),
    /// The caller disconnected before a lease was granted.
    Aborted,
}

fn import_busy_503() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "IMPORT_CONCURRENCY_LIMIT",
        "The server is busy; retry in a moment.",
    )
    .retry("1")
}

fn dec_count(map: &mut HashMap<String, usize>, key: &str, amount: usize) {
    if let Some(entry) = map.get_mut(key) {
        *entry = entry.saturating_sub(amount);
        if *entry == 0 {
            map.remove(key);
        }
    }
}

struct ImportWaiter {
    id: u64,
    workspace: String,
    bytes: usize,
    wake: oneshot::Sender<ImportGuard>,
}

struct ImportBudget {
    total: usize,
    by_workspace: HashMap<String, usize>,
    waiting_by_workspace: HashMap<String, usize>,
    waiting: VecDeque<ImportWaiter>,
    next_id: u64,
    max_wait: Duration,
}

impl Default for ImportBudget {
    fn default() -> Self {
        Self {
            total: 0,
            by_workspace: HashMap::new(),
            waiting_by_workspace: HashMap::new(),
            waiting: VecDeque::new(),
            next_id: 0,
            max_wait: IMPORT_MAX_WAIT,
        }
    }
}

impl ImportBudget {
    fn can_fit(&self, bytes: usize, workspace: &str) -> bool {
        self.total.saturating_add(bytes) <= IMPORT_MAX_TOTAL_BYTES
            && self
                .by_workspace
                .get(workspace)
                .copied()
                .unwrap_or(0)
                .saturating_add(bytes)
                <= IMPORT_MAX_WORKSPACE_BYTES
    }

    fn grant_now(
        &mut self,
        imports: &Arc<Mutex<Self>>,
        workspace: &str,
        bytes: usize,
    ) -> ImportGuard {
        self.total += bytes;
        *self.by_workspace.entry(workspace.to_owned()).or_insert(0) += bytes;
        ImportGuard {
            imports: imports.clone(),
            workspace: workspace.to_owned(),
            bytes,
        }
    }

    fn release_inner(&mut self, workspace: &str, bytes: usize) {
        self.total = self.total.saturating_sub(bytes);
        dec_count(&mut self.by_workspace, workspace, bytes);
    }

    fn prune_closed(&mut self) {
        let mut i = 0;
        while i < self.waiting.len() {
            if self.waiting.get(i).is_some_and(|w| w.wake.is_closed()) {
                if let Some(dead) = self.waiting.remove(i) {
                    dec_count(&mut self.waiting_by_workspace, &dead.workspace, 1);
                }
            } else {
                i += 1;
            }
        }
    }

    /// Mirrors `api/src/core/isolate-memory.ts admit`: preserve FIFO order globally, bypassing a
    /// head waiter only when blocked by its own workspace's share cap.
    fn admit(&mut self, imports: &Arc<Mutex<Self>>) {
        loop {
            self.prune_closed();
            let Some(head) = self.waiting.front() else {
                return;
            };
            if self.can_fit(head.bytes, &head.workspace) {
                let Some(waiter) = self.waiting.pop_front() else {
                    return;
                };
                dec_count(&mut self.waiting_by_workspace, &waiter.workspace, 1);
                self.grant_waiter(imports, waiter);
                continue;
            }
            let head_blocked_by_own_ws = self
                .by_workspace
                .get(&head.workspace)
                .copied()
                .unwrap_or(0)
                .saturating_add(head.bytes)
                > IMPORT_MAX_WORKSPACE_BYTES;
            if !head_blocked_by_own_ws {
                return;
            }
            let Some(idx) = self
                .waiting
                .iter()
                .enumerate()
                .skip(1)
                .find_map(|(i, w)| self.can_fit(w.bytes, &w.workspace).then_some(i))
            else {
                return;
            };
            let Some(other) = self.waiting.remove(idx) else {
                return;
            };
            dec_count(&mut self.waiting_by_workspace, &other.workspace, 1);
            self.grant_waiter(imports, other);
        }
    }

    fn grant_waiter(&mut self, imports: &Arc<Mutex<Self>>, waiter: ImportWaiter) {
        let guard = self.grant_now(imports, &waiter.workspace, waiter.bytes);
        if let Err(mut returned) = waiter.wake.send(guard) {
            // Receiver dropped concurrently: undo while holding the lock so Drop will not re-lock.
            self.release_inner(&returned.workspace, returned.bytes);
            returned.bytes = 0;
        }
    }
}

/// Removes a waiter from the queue if its future is cancelled or times out before being granted.
struct WaiterTicket {
    imports: Arc<Mutex<ImportBudget>>,
    id: u64,
    active: bool,
}

impl Drop for WaiterTicket {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut budget = self.imports.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = budget.waiting.iter().position(|w| w.id == self.id) {
            if let Some(removed) = budget.waiting.remove(pos) {
                dec_count(&mut budget.waiting_by_workspace, &removed.workspace, 1);
            }
            budget.admit(&self.imports);
        }
    }
}

/// Process-local shared state for R4 read routes: `getPublicStats` 60 s cache and
/// `getContactImport` concurrency budget (never held across `.await`).
#[derive(Default)]
pub(crate) struct SharedState {
    public_stats: Mutex<Option<(Instant, String)>>,
    imports: Arc<Mutex<ImportBudget>>,
    hygiene: Mutex<Option<CachedHygiene>>,
    pub(crate) overrides: Arc<crate::sends::overrides::OverridesCache>,
    pub(crate) jevf: Arc<crate::sends::jevf::JevfState>,
    cdp: crate::cdp::Renderer,
}

impl SharedState {
    pub(crate) fn cdp(&self) -> &crate::cdp::Renderer {
        &self.cdp
    }
}

/// Releases one `getContactImport` reservation on drop (including on cancellation or panic).
pub(crate) struct ImportGuard {
    imports: Arc<Mutex<ImportBudget>>,
    workspace: String,
    bytes: usize,
}

impl std::fmt::Debug for ImportGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportGuard")
            .field("workspace", &self.workspace)
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl ImportGuard {
    /// Shrinks the held reservation (e.g. from fetch peak to unread stream bytes) and wakes waiters.
    pub(crate) fn shrink(&mut self, new_bytes: usize) {
        if self.bytes <= 1 {
            return;
        }
        let next = new_bytes.clamp(1, self.bytes);
        if next == self.bytes {
            return;
        }
        let delta = self.bytes - next;
        self.bytes = next;
        let mut budget = self.imports.lock().unwrap_or_else(PoisonError::into_inner);
        budget.release_inner(&self.workspace, delta);
        budget.admit(&self.imports);
    }
}

impl Drop for ImportGuard {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let mut budget = self.imports.lock().unwrap_or_else(PoisonError::into_inner);
        budget.release_inner(&self.workspace, self.bytes);
        budget.admit(&self.imports);
    }
}

impl SharedState {
    #[cfg(test)]
    pub(crate) fn with_import_wait(max_wait: Duration) -> Self {
        Self {
            public_stats: Mutex::new(None),
            imports: Arc::new(Mutex::new(ImportBudget {
                max_wait,
                ..ImportBudget::default()
            })),
            hygiene: Mutex::new(None),
            overrides: Arc::default(),
            jevf: Arc::default(),
            cdp: crate::cdp::Renderer::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn import_usage(&self, workspace: &str) -> (usize, usize, usize) {
        let budget = self.imports.lock().unwrap_or_else(PoisonError::into_inner);
        (
            budget.total,
            budget.by_workspace.get(workspace).copied().unwrap_or(0),
            budget.waiting.len(),
        )
    }

    /// Returns the cached `GET /v1/public/stats` JSON if written within the last 60 seconds.
    pub(crate) fn cached_public_stats(&self) -> Option<String> {
        let guard = self
            .public_stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (at, body) = guard.as_ref()?;
        (at.elapsed() < PUBLIC_STATS_TTL).then(|| body.clone())
    }

    /// Stores a fresh `GET /v1/public/stats` JSON payload (never call on 503 or DB errors).
    pub(crate) fn store_public_stats(&self, body: String) {
        let mut guard = self
            .public_stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = Some((Instant::now(), body));
    }

    /// Returns cached `hygiene_lists` `'built'` if checked within the last 10 minutes.
    pub(crate) fn cached_hygiene(&self) -> Option<Arc<HygieneLists>> {
        let guard = self.hygiene.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.as_ref()?;
        (entry.checked_at.elapsed() < HYGIENE_LISTS_TTL).then(|| Arc::clone(&entry.lists))
    }

    /// Returns cached `hygiene_lists` without checking freshness (`peekHygieneLists`).
    pub(crate) fn peek_hygiene(&self) -> Option<Arc<HygieneLists>> {
        let guard = self.hygiene.lock().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map(|entry| Arc::clone(&entry.lists))
    }

    /// Refreshes the check timestamp if the cached `hygiene_lists` matches `version`.
    pub(crate) fn touch_hygiene(&self, version: &str) -> Option<Arc<HygieneLists>> {
        let mut guard = self.hygiene.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.as_mut()?;
        if entry.lists.version == version {
            entry.checked_at = Instant::now();
            return Some(Arc::clone(&entry.lists));
        }
        None
    }

    /// Replaces the cached `hygiene_lists` `'built'` snapshot.
    pub(crate) fn store_hygiene(&self, lists: HygieneLists) -> Arc<HygieneLists> {
        let arc = Arc::new(lists);
        let mut guard = self.hygiene.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Some(CachedHygiene {
            lists: Arc::clone(&arc),
            checked_at: Instant::now(),
        });
        arc
    }

    /// Acquires a 24 MiB reservation for `workspace` on `GET /v1/contact-imports/{id}`, mirroring
    /// `api/src/audience/imports.ts` and `api/src/core/isolate-memory.ts reserveMemory`: queues up
    /// to 8 waiters per workspace / 32 total for up to 30 s, bypassing a head waiter only when it
    /// is blocked by its own workspace share (32 MiB), and cancels immediately when `cancelled`
    /// fires. Must be called only after the caller is authenticated and authorized.
    pub(crate) async fn acquire_import_read(
        &self,
        workspace: &str,
        mut cancelled: oneshot::Receiver<()>,
    ) -> Result<ImportGuard, ImportWaitError> {
        if matches!(
            cancelled.try_recv(),
            Ok(()) | Err(oneshot::error::TryRecvError::Closed)
        ) {
            return Err(ImportWaitError::Aborted);
        }
        let (id, mut rx, max_wait) = {
            let mut budget = self.imports.lock().unwrap_or_else(PoisonError::into_inner);
            budget.prune_closed();
            if budget.waiting.is_empty() && budget.can_fit(IMPORT_GET_RESERVATION_BYTES, workspace)
            {
                return Ok(budget.grant_now(
                    &self.imports,
                    workspace,
                    IMPORT_GET_RESERVATION_BYTES,
                ));
            }
            if budget
                .waiting_by_workspace
                .get(workspace)
                .copied()
                .unwrap_or(0)
                >= IMPORT_MAX_WAITING_PER_WORKSPACE
            {
                return Err(ImportWaitError::Busy(
                    Failure::known(
                        StatusCode::TOO_MANY_REQUESTS,
                        "IMPORT_CONCURRENCY_LIMIT",
                        "Too many concurrent large requests in this workspace; retry shortly.",
                    )
                    .retry("1"),
                ));
            }
            if budget.waiting.len() >= IMPORT_MAX_WAITING_TOTAL {
                return Err(ImportWaitError::Busy(import_busy_503()));
            }
            let id = budget.next_id;
            budget.next_id = budget.next_id.wrapping_add(1);
            let (tx, mut rx) = oneshot::channel();
            *budget
                .waiting_by_workspace
                .entry(workspace.to_owned())
                .or_insert(0) += 1;
            budget.waiting.push_back(ImportWaiter {
                id,
                workspace: workspace.to_owned(),
                bytes: IMPORT_GET_RESERVATION_BYTES,
                wake: tx,
            });
            budget.admit(&self.imports);
            if let Ok(guard) = rx.try_recv() {
                return Ok(guard);
            }
            (id, rx, budget.max_wait)
        };
        let mut ticket = WaiterTicket {
            imports: self.imports.clone(),
            id,
            active: true,
        };
        let deadline = sleep(max_wait);
        tokio::pin!(deadline);
        tokio::select! {
            biased;
            _ = &mut cancelled => Err(ImportWaitError::Aborted),
            res = &mut rx => {
                ticket.active = false;
                res.map_err(|_| ImportWaitError::Busy(import_busy_503()))
            }
            () = &mut deadline => Err(ImportWaitError::Busy(import_busy_503())),
        }
    }
}

/// Every statement registered by the 12 read submodules (R1 + R2 + R3 + R4), appended to `db::statements()`.
pub(crate) fn statements() -> Vec<&'static Statement> {
    let mut all = Vec::new();
    all.extend(emails::statements());
    all.extend(domains_infra::statements());
    all.extend(audience_campaigns::statements());
    all.extend(billing_usage::statements());
    all.extend(workspace_identity::statements());
    all.extend(content_analytics::statements());
    all.extend(inbound_domains::statements());
    all.extend(inboxes_messages::statements());
    all.extend(routing_rules::statements());
    all.extend(webhooks_endpoints::statements());
    all.extend(domains_campaigns::statements());
    all.extend(public_polling::statements());
    all.extend(remaining_pg::statements());
    all.extend(remaining_r5d::statements());
    all.extend(storage_r6a::statements());
    all.extend(previews_r6b::statements());
    all.extend(preview_images_r7::statements());
    all
}

/// Parity-ledger entries for all 93 R1 (18) + R2 (21) + R3 (27) + R4 (19) + R5c (8) read routes (none may contain `|`).
pub(crate) const ROUTES: [Route; 109] = [
    Route {
        operation_id: "listEmails",
        method: "GET",
        path: "/v1/emails",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed; those pass through uncharged), optional canonical cursor/limit/campaignId/status/kind query params (no region, search, from, to, since, until, duplicate, empty or percent-encoded params), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listEmailEvents",
        method: "GET",
        path: "/v1/emails/{id}/events",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional valid bound cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getAttachment",
        method: "GET",
        path: "/v1/attachments/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getWorkspaceSettings",
        method: "GET",
        path: "/v1/settings/workspace",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listAgentTokens",
        method: "GET",
        path: "/v1/agent-tokens",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100 and includeInactive, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listApiKeyChanges",
        method: "GET",
        path: "/v1/api-keys/{id}/changes",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional valid audit cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listWebhookDeliveries",
        method: "GET",
        path: "/v1/webhooks/{id}/deliveries",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional valid bound cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getWebhookDelivery",
        method: "GET",
        path: "/v1/webhooks/{id}/deliveries/{deliveryId}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listContacts",
        method: "GET",
        path: "/v1/contacts",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100, consent, suppressed and risky=true (no search, email or listId), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getContact",
        method: "GET",
        path: "/v1/contacts/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listContactConsentEvents",
        method: "GET",
        path: "/v1/contacts/{id}/consent",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional canonical cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listContactLists",
        method: "GET",
        path: "/v1/lists",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100 and counts (no search), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getContactList",
        method: "GET",
        path: "/v1/lists/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listTopics",
        method: "GET",
        path: "/v1/topics",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100, archived and counts=false (counts=true passes through), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listSegments",
        method: "GET",
        path: "/v1/segments",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor and limit 1..=100 (no search), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getSegment",
        method: "GET",
        path: "/v1/segments/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getTemplateAsset",
        method: "GET",
        path: "/v1/template-assets/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getCampaignState",
        method: "GET",
        path: "/v1/campaigns/{id}/state",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    // --- R2 (21 routes; read-slot eligibility per `Target::reads_slot_eligible`) ---
    Route {
        operation_id: "getBilling",
        method: "GET",
        path: "/v1/billing",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set when hosted, ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getBillingUsage",
        method: "GET",
        path: "/v1/billing/usage",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical from/to YYYY-MM-DD (1970..=9999), granularity (hour, day, month) and meter, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listBillingLedger",
        method: "GET",
        path: "/v1/billing/ledger",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional unsigned 64-bit integer cursor (1..=19 digits) and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listBillingPayments",
        method: "GET",
        path: "/v1/billing/payments",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical base64url at-and-id cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getBillingPayment",
        method: "GET",
        path: "/v1/billing/payments/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 100 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getUsage",
        method: "GET",
        path: "/v1/usage",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), canonical ENABLE_LIVE_SES/AWS/DISPATCH_DAILY_HEADROOM_PERCENT settings when hosted, ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listActivity",
        method: "GET",
        path: "/v1/activity",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query (returns 404 self-hosted or 403 DASHBOARD_AUTH_REQUIRED hosted), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listWorkspaceInvitations",
        method: "GET",
        path: "/v1/workspaces/current/invitations",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query (returns 404 self-hosted or 403 DASHBOARD_AUTH_REQUIRED hosted), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listWorkspaceMembers",
        method: "GET",
        path: "/v1/workspaces/current/members",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query (returns 404 self-hosted or 403 DASHBOARD_AUTH_REQUIRED hosted), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listApiKeys",
        method: "GET",
        path: "/v1/api-keys",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100 and includeRevoked, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listAppPasswords",
        method: "GET",
        path: "/v1/app-passwords",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query (inboxId passes through to mailboxAuth), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listRegions",
        method: "GET",
        path: "/v1/regions",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), PUBLIC_URL set and static AWS credentials or none (no AWS_RUNTIME_CREDENTIALS), ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getCurrentIdentity",
        method: "GET",
        path: "/v1/me",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), PUBLIC_URL set without MAILGW_API_TOKEN or hosted built-in domain, ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getCampaignContentGuide",
        method: "GET",
        path: "/v1/campaign-content-guide",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listCampaignTemplates",
        method: "GET",
        path: "/v1/templates",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), optional canonical base64url template cursor, limit 1..=100, archived and publishedOnly (no search), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getCampaignTemplate",
        method: "GET",
        path: "/v1/templates/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listNewsletters",
        method: "GET",
        path: "/v1/newsletters",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), optional canonical bound cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listContactImports",
        method: "GET",
        path: "/v1/contact-imports",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listListMembers",
        method: "GET",
        path: "/v1/lists/{id}/members",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional canonical cursor, limit 1..=100, consent, suppressed and risky=true (no search or email), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getMetrics",
        method: "GET",
        path: "/v1/metrics",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical UTC ISO from/to (1970..=9999), stream, granularity (day, hour, 10m) and include (previous, streams) without region, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listLogs",
        method: "GET",
        path: "/v1/logs",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100, direction, status, kind, campaignId, UTC ISO from/to (from < to, 1970..=9999) and counts=false (no region, search or counts=true), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    // R3 (27)
    Route {
        operation_id: "getInboundScanPolicy",
        method: "GET",
        path: "/v1/inbound/policy",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboundWebhookDeliveries",
        method: "GET",
        path: "/v1/inbound/webhooks/{id}/deliveries",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional valid bound cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboundDomains",
        method: "GET",
        path: "/v1/inbound/domains",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), canonical NIGHTMAIL_REGIONAL_SENDING and no hosted NIGHTMAIL_MX_INBOUND_REGION, ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboundDomain",
        method: "GET",
        path: "/v1/inbound/domains/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), canonical NIGHTMAIL_REGIONAL_SENDING and no hosted NIGHTMAIL_MX_INBOUND_REGION, ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listReceivingHosts",
        method: "GET",
        path: "/v1/inbound/domains/{id}/hosts",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboundSubdomains",
        method: "GET",
        path: "/v1/inbound/domains/{id}/subdomains",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional status (active, disabled, all), canonical host cursor (1 to 200 chars) and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboundSubdomain",
        method: "GET",
        path: "/v1/inbound/domains/{id}/subdomains/{subdomainId}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboundAddresses",
        method: "GET",
        path: "/v1/inbound/addresses",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), optional canonical domain, origin, kind, permanent=true, cursor and limit 1..=100 (no q), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboundAddress",
        method: "GET",
        path: "/v1/inbound/addresses/{addressId}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboxes",
        method: "GET",
        path: "/v1/inboxes",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), optional canonical type, status, cursor and limit 1..=100 (no q), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInbox",
        method: "GET",
        path: "/v1/inboxes/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboxFolders",
        method: "GET",
        path: "/v1/inboxes/{id}/folders",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboxChanges",
        method: "GET",
        path: "/v1/inboxes/{id}/changes",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, required canonical non-negative integer since (0 to 999999999999999999), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboundThreads",
        method: "GET",
        path: "/v1/inbound/threads",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), PUBLIC_URL set, ordinary bearer API key (including sender-domain-limited read/manage keys via domainMailAccess; not nm_mbx_ inbox key, sender-bound or approval-backed), optional canonical addressId, view, base64url cursor and limit 1..=100 (no q), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboundMessages",
        method: "GET",
        path: "/v1/inbound/messages",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), PUBLIC_URL set, ordinary bearer API key (including sender-domain-limited read/manage keys via domainMailAccess; not nm_mbx_ inbox key, sender-bound or approval-backed), optional canonical addressId, includeDelivery, region, threadId, direction, base64url cursor and limit 1..=100 (no q), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getRouting",
        method: "GET",
        path: "/v1/routing",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query or format=config, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listRoutes",
        method: "GET",
        path: "/v1/routing/routes",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical match cursor (1 to 254 chars) and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getRoute",
        method: "GET",
        path: "/v1/routing/routes/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID or key of 1 to 128 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getRoutingAudit",
        method: "GET",
        path: "/v1/routing/audit",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical resource, actor, UTC ISO since (1970..=9999), version:resourceId cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listRoutingVersions",
        method: "GET",
        path: "/v1/routing/versions",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional canonical numeric cursor (0 to 999999999) and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getRoutingVersion",
        method: "GET",
        path: "/v1/routing/versions/{v}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), non-negative integer v (0 to 999999999), optional canonical offset cursor (0 to 99999) and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getRules",
        method: "GET",
        path: "/v1/rules",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional positive 32-bit integer version, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getRule",
        method: "GET",
        path: "/v1/rules/scripts/{key}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), rule key of 1 to 63 lowercase letters, digits or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listRuleVersions",
        method: "GET",
        path: "/v1/rules/history",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), optional positive 32-bit integer cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listRuleRecipes",
        method: "GET",
        path: "/v1/rules/recipes",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listRuleTemplates",
        method: "GET",
        path: "/v1/rules/templates",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getRuleTypings",
        method: "GET",
        path: "/v1/rules/typings",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    // R4 Worker 1: webhooks & endpoints (7, AES-256-GCM via ring)
    Route {
        operation_id: "listWebhooks",
        method: "GET",
        path: "/v1/webhooks",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL and valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getWebhook",
        method: "GET",
        path: "/v1/webhooks/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL and valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboundWebhooks",
        method: "GET",
        path: "/v1/inbound/webhooks",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL and valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), optional canonical cursor, limit 1..=100, addressId and valid eventType, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboundWebhook",
        method: "GET",
        path: "/v1/inbound/webhooks/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL and valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listEndpoints",
        method: "GET",
        path: "/v1/endpoints",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not sender-bound or approval-backed), optional canonical type, cursor and limit 1..=200, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getEndpoint",
        method: "GET",
        path: "/v1/endpoints/{name}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not sender-bound or approval-backed), endpoint name matching [a-z0-9][a-z0-9-]{0,62}, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getEndpointReplyForwarding",
        method: "GET",
        path: "/v1/endpoints/{name}/reply-forwarding",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not sender-bound or approval-backed), endpoint name matching [a-z0-9][a-z0-9-]{0,62}, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    // R4 Worker 2: hosted domains, overview setup, campaigns & contact import (6)
    Route {
        operation_id: "listDomains",
        method: "GET",
        path: "/v1/domains",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), hosted (MULTI_TENANT=true) with PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=10 and refresh (no region; self-hosted passes through for AWS SES/DNS), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getDomain",
        method: "GET",
        path: "/v1/domains/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), hosted (MULTI_TENANT=true) with PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query (self-hosted passes through for AWS SES/DNS), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getOverviewSetup",
        method: "GET",
        path: "/v1/overview/setup",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), hosted (MULTI_TENANT=true) with PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), no query (self-hosted passes through), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listCampaigns",
        method: "GET",
        path: "/v1/campaigns",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100, archived, state and newsletter (no region, search or listId), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getCampaignStats",
        method: "GET",
        path: "/v1/campaigns/{id}/stats",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getContactImport",
        method: "GET",
        path: "/v1/contact-imports/{id}",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, bounded concurrency lease (IMPORT_CONCURRENCY_LIMIT), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    // R4 Worker 3: public reads, retiring app passwords, immediate polling & sender score (6)
    Route {
        operation_id: "getPublicStats",
        method: "GET",
        path: "/v1/public/stats",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), PUBLIC_URL set, unauthenticated (security: []), no query, 60 s in-process cache emitting x-nightmail-stats-cache hit/miss, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "unsubscribeByLink",
        method: "GET",
        path: "/unsubscribe/{token}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set with canonical link/built-in settings, unauthenticated (security: []), canonical token u_ followed by 64 lowercase hex digits, no query, at most one valid UTF-8 Accept header, plain https stored pageUrl when present (non-plain pageUrl passes through), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboxAppPasswords",
        method: "GET",
        path: "/v1/inboxes/{id}/app-passwords",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, emits Deprecation/Sunset/Link headers and increments deprecated_call_days, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboundEvents",
        method: "GET",
        path: "/v1/inbound/events",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), PUBLIC_URL set, ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), wait omitted or 0 (wait 1..=30 passes through for long-poll), optional canonical after (0..=9007199254740991), limit 1..=100, types and either addressId or addressIds, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getRuleVersion",
        method: "GET",
        path: "/v1/rules/version",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), immediate poll only (both after and endpoints omitted with optional wait 0..=25, or wait=0 with optional canonical after 0..=2147483647 and endpoints 1..=19 digits; waiting calls pass through), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getSenderScore",
        method: "GET",
        path: "/v1/sender-score",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    // R5c remaining pure-Postgres reads (8; all reads_slot_eligible = false; getInboundOverview deferred)
    Route {
        operation_id: "getCampaign",
        method: "GET",
        path: "/v1/campaigns/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, draft <= 131,072 bytes (hosted skips editable non-archived drafts uncharged so Cloudflare DO agentVisit runs on TS; large in-flight campaigns without tally triggers also pass through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getNewsletter",
        method: "GET",
        path: "/v1/newsletters/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboundEndpoints",
        method: "GET",
        path: "/v1/inbound/endpoints",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL and valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), optional canonical base64url cursor, limit 1..=100 and addressId (passes through uncharged if any rule is missing from compiled programs), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listInboxMessages",
        method: "GET",
        path: "/v1/inboxes/{id}/messages",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, unrestricted ordinary bearer API key (not sender-domain-limited, nm_mbx_ inbox key, sender-bound or approval-backed), ID 1..=120, wait omitted or 0, extract omitted, optional after/cursor (1..=18 digits), limit 1..=100, folder, flagged, unread and include=held (no from or subjectContains; passes through uncharged when any candidate message has non-null HTML), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboundThread",
        method: "GET",
        path: "/v1/inbound/threads/{threadId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, unrestricted ordinary bearer API key (not sender-domain-limited, nm_mbx_ inbox key, sender-bound or approval-backed), threadId 1..=120, optional addressId, base64url cursor and limit 1..=100 (passes through uncharged when any visible message in the page is HTML-only), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getEmailDetail",
        method: "GET",
        path: "/v1/emails/{id}/detail",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, non-campaign/non-sealed snapshot <= 65,536 bytes without HTML-only thread reply snippet (others pass through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "revealWebhookSecret",
        method: "GET",
        path: "/v1/webhooks/{id}/secret",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "previewCampaignAudience",
        method: "GET",
        path: "/v1/campaigns/{id}/audience",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, readiness omitted or false, whole-list audience without segmentId/excludeListIds/excludeSegmentIds (segmented or readiness=true passes through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboundOverview",
        method: "GET",
        path: "/v1/inbound/overview",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL, valid NIGHTMAIL_ROOT_SECRET, unambiguous link/region config and DEFAULT_SES_REGION set, ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), optional canonical kind/origin/domain/cursor/limit query params (no q, duplicate or percent-encoded params), all stored workspace rules compiled in mail_ritual_configs.programs (uncompiled rules pass through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getEmailContent",
        method: "GET",
        path: "/v1/emails/{id}/content",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, non-campaign non-sealed snapshot of at most 65,536 bytes matching EmailContent JSON types (larger, sealed or deferred-campaign snapshots pass through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboundMessage",
        method: "GET",
        path: "/v1/inbound/messages/{messageId}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary unrestricted bearer API key (not nm_mbx_ inbox key, domain-restricted, sender-bound or approval-backed), ID 1..=120, optional addressId and includeDelivery=false/includeHtml=false/includeThread=false/includeAuthentication query params (includeDelivery=true, includeHtml=true or includeThread=true pass through), message has non-null text or null html and text of at most 262,144 bytes (HTML-only or oversized text passes through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboxMessage",
        method: "GET",
        path: "/v1/inboxes/{id}/messages/{messageId}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary unrestricted bearer API key (not nm_mbx_ inbox key, domain-restricted, sender-bound or approval-backed), inbox and message IDs 1..=120, optional includeHtml=false query param (includeHtml=true or extract pass through), message has html NULL, zero attachments and text of at most 262,144 bytes (HTML, attachments or oversized text pass through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    // R6a external-I/O reads (6; all reads_slot_eligible() == false, gated by config credentials).
    Route {
        operation_id: "getSesSettings",
        method: "GET",
        path: "/v1/settings/ses",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ENABLE_LIVE_SES=true, static AWS credentials (no AWS_RUNTIME_CREDENTIALS) and DEFAULT_SES_REGION set, ordinary unrestricted bearer API key (not sender-bound or approval-backed), optional canonical AWS region query param, self-hosted SESv2 GetAccount or hosted shared-pool 403 SHARED_ACCOUNT_PRIVATE (hosted BYO connections pass through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getAttachmentContent",
        method: "GET",
        path: "/v1/attachments/{id}/content",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), S3_BUCKET/S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, private attachment up to 25 MiB decoded returned as canonical base64 JSON after SHA-256 verification, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getTemplateAssetContent",
        method: "GET",
        path: "/v1/template-assets/{id}/content",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), S3_BUCKET/S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, private template asset up to 8 MiB decoded returned as canonical base64 JSON after SHA-256 verification, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboundAttachment",
        method: "GET",
        path: "/v1/inbound/messages/{messageId}/attachments/{attachmentId}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, static AWS credentials (for S3 buckets) or hosted NIGHTMAIL_MAIL_BUCKET with NIGHTMAIL_ROOT_SECRET (for r2: mail-object links), ordinary unrestricted bearer API key (not nm_mbx_ inbox key, domain-restricted, sender-bound or approval-backed), message and attachment IDs 1..=120, optional canonical addressId query param, source_attachment_id NULL and canonical workspaces/<wid>/att/ S3 key (legacy copy-on-read, pending archive, local: sandbox, and hosted BYO buckets pass through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "downloadInboundAttachment",
        method: "GET",
        path: "/v1/inbound/messages/{messageId}/parts/{attachmentId}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, static AWS credentials (for S3 buckets) or hosted NIGHTMAIL_MAIL_BUCKET with NIGHTMAIL_ROOT_SECRET (for r2: mail-object links), ordinary unrestricted bearer API key (not nm_mbx_ inbox key, domain-restricted, sender-bound or approval-backed), message and attachment IDs 1..=120, optional canonical addressId query param, 307 redirect with Location header and JSON url/expiresAt, source_attachment_id NULL and canonical workspaces/<wid>/att/ S3 key (legacy copy-on-read, pending archive, local: sandbox, and hosted BYO buckets pass through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getInboxAttachment",
        method: "GET",
        path: "/v1/inboxes/{id}/messages/{messageId}/attachments/{attachmentId}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, static AWS credentials (for S3 buckets) or hosted NIGHTMAIL_MAIL_BUCKET with NIGHTMAIL_ROOT_SECRET (for r2: mail-object links without inline preview), ordinary unrestricted bearer API key (not nm_mbx_ inbox key, domain-restricted, sender-bound or approval-backed), inbox/message/attachment IDs 1..=120, no query, source_attachment_id NULL and canonical S3 key (r2: inline text/image previews, legacy keys, local: sandbox, and hosted BYO buckets pass through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    // R6b reads (4; all reads_slot_eligible() == false, gated by config credentials).
    Route {
        operation_id: "previewCampaignTemplate",
        method: "GET",
        path: "/v1/templates/{id}/preview",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, optional published=true or false query param, canonical block HTML (<= 256 KiB, no comments/doctypes/control chars/non-core HTML entities/rawtext or foreign tags; other HTML passes through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "previewCampaign",
        method: "GET",
        path: "/v1/campaigns/{id}/preview",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set with canonical link/built-in settings, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, canonical block HTML (<= 256 KiB, no comments/doctypes/control chars/non-core HTML entities/rawtext or foreign tags; campaigns requiring live linkChoice lookup or non-plain unsubscribePageUrl pass through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "completeDomainDnsSetup",
        method: "GET",
        path: "/v1/domains/{id}/dns-setup/return/{token}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), hosted only (MULTI_TENANT=true), PUBLIC_URL and NIGHTMAIL_ROOT_SECRET set with canonical link/built-in settings, dashboard session cookie verification against nightmail_sessions (or 303 redirect back on invalid/expired token, missing session, or Authorization header), ID 1..=120, token 1..=1600 ASCII [A-Za-z0-9._-], optional plain state (<= 1600) and error (<= 128) query params, valid UTF-8 Cookie headers, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "discoverRegion",
        method: "GET",
        path: "/v1/regions/{region}/discovery",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL, valid SES_FEEDBACK_URL (if set), ENABLE_LIVE_SES=true and static AWS credentials (no AWS_RUNTIME_CREDENTIALS, no FIPS/dual-stack endpoint variant) set, ordinary unrestricted bearer API key (not sender-bound or approval-backed), canonical AWS region, optional refresh=true or false query param, self-hosted 15-minute cache or live STS/SESv2/SNS/CloudWatch discovery (hosted shared-pool returns 409 CONNECTION_MANAGED_REGION; hosted BYO passes through uncharged), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    // R7 visual preview-image renders (2; both reads_slot_eligible() == false, gated on NIGHTMAIL_BROWSER_CDP_URL + S3 + NIGHTMAIL_ROOT_SECRET + PUBLIC_URL).
    Route {
        operation_id: "renderCampaignPreviewImage",
        method: "GET",
        path: "/v1/campaigns/{id}/preview-image",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), loopback NIGHTMAIL_BROWSER_CDP_URL (127.0.0.1 or ::1), S3_BUCKET/S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY, NIGHTMAIL_ROOT_SECRET and PUBLIC_URL set with canonical link/built-in settings, ordinary bearer API key with send or manage permission (not sender-bound or approval-backed), ID 1..=120, no query, canonical block HTML (<= 256 KiB) with no external resource URLs (only cid:, data:, or #) and attachments array of valid unique accessible IDs (non-array attachments, duplicate/missing/duplicate-CID attachments, > 25 MiB totals, non-canonical footer/HTML, and drafts referencing external resource URLs pass through uncharged; reserves one of 2 render slots after the 8 MiB page-size check and before reading S3 through the S3 PUT, offline CDP render blocking non-data/about URLs and waiting for Page.loadEventFired, 720x900 body > table PNG <= 8 MiB, stored in S3 and returned as 303 See Other with signed 5-minute Location and JSON url/expiresAt/mimeType), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "renderCampaignTemplatePreviewImage",
        method: "GET",
        path: "/v1/templates/{id}/preview-image",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), loopback NIGHTMAIL_BROWSER_CDP_URL (127.0.0.1 or ::1), S3_BUCKET/S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY, NIGHTMAIL_ROOT_SECRET and PUBLIC_URL set, ordinary bearer API key with send or manage permission (not sender-bound or approval-backed), ID 1..=120, optional published=true or false query param, canonical block HTML (<= 256 KiB) with no external resource URLs (only cid:, data:, or #) and attachments array of strings (non-array attachments, non-canonical HTML, and drafts referencing external resource URLs pass through uncharged; reserves one of 2 render slots after the 8 MiB page-size check and before reading S3 through the S3 PUT, offline CDP render blocking non-data/about URLs and waiting for Page.loadEventFired, 720x900 body > table PNG <= 8 MiB, stored in S3 and returned as 303 See Other with signed 5-minute Location and JSON url/expiresAt/mimeType), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
];

const fn get_answers(route: &'static str, health: &'static str) -> Answering {
    Answering {
        route,
        method: "GET",
        health,
        success: StatusCode::OK,
        timing: "budget-db",
    }
}

const ANS_LIST_EMAILS: Answering = get_answers("/v1/emails", "GET /v1/emails");
const ANS_LIST_EMAIL_EVENTS: Answering =
    get_answers("/v1/emails/:id/events", "GET /v1/emails/:id/events");
const ANS_GET_ATTACHMENT: Answering = get_answers("/v1/attachments/:id", "GET /v1/attachments/:id");
const ANS_GET_WORKSPACE_SETTINGS: Answering =
    get_answers("/v1/settings/workspace", "GET /v1/settings/workspace");
const ANS_LIST_AGENT_TOKENS: Answering = get_answers("/v1/agent-tokens", "GET /v1/agent-tokens");
const ANS_LIST_API_KEY_CHANGES: Answering =
    get_answers("/v1/api-keys/:id/changes", "GET /v1/api-keys/:id/changes");
const ANS_LIST_WEBHOOK_DELIVERIES: Answering = get_answers(
    "/v1/webhooks/:id/deliveries",
    "GET /v1/webhooks/:id/deliveries",
);
const ANS_GET_WEBHOOK_DELIVERY: Answering = get_answers(
    "/v1/webhooks/:id/deliveries/:deliveryId",
    "GET /v1/webhooks/:id/deliveries/:deliveryId",
);
const ANS_LIST_CONTACTS: Answering = get_answers("/v1/contacts", "GET /v1/contacts");
const ANS_GET_CONTACT: Answering = get_answers("/v1/contacts/:id", "GET /v1/contacts/:id");
const ANS_LIST_CONTACT_CONSENT: Answering =
    get_answers("/v1/contacts/:id/consent", "GET /v1/contacts/:id/consent");
const ANS_LIST_LISTS: Answering = get_answers("/v1/lists", "GET /v1/lists");
const ANS_GET_LIST: Answering = get_answers("/v1/lists/:id", "GET /v1/lists/:id");
const ANS_LIST_TOPICS: Answering = get_answers("/v1/topics", "GET /v1/topics");
const ANS_LIST_SEGMENTS: Answering = get_answers("/v1/segments", "GET /v1/segments");
const ANS_GET_SEGMENT: Answering = get_answers("/v1/segments/:id", "GET /v1/segments/:id");
const ANS_GET_TEMPLATE_ASSET: Answering =
    get_answers("/v1/template-assets/:id", "GET /v1/template-assets/:id");
const ANS_GET_CAMPAIGN_STATE: Answering =
    get_answers("/v1/campaigns/:id/state", "GET /v1/campaigns/:id/state");
const ANS_GET_BILLING: Answering = get_answers("/v1/billing", "GET /v1/billing");
const ANS_GET_BILLING_USAGE: Answering = get_answers("/v1/billing/usage", "GET /v1/billing/usage");
const ANS_LIST_BILLING_LEDGER: Answering =
    get_answers("/v1/billing/ledger", "GET /v1/billing/ledger");
const ANS_LIST_BILLING_PAYMENTS: Answering =
    get_answers("/v1/billing/payments", "GET /v1/billing/payments");
const ANS_GET_BILLING_PAYMENT: Answering =
    get_answers("/v1/billing/payments/:id", "GET /v1/billing/payments/:id");
const ANS_GET_USAGE: Answering = get_answers("/v1/usage", "GET /v1/usage");
const ANS_LIST_ACTIVITY: Answering = get_answers("/v1/activity", "GET /v1/activity");
const ANS_LIST_WORKSPACE_INVITATIONS: Answering = get_answers(
    "/v1/workspaces/current/invitations",
    "GET /v1/workspaces/current/invitations",
);
const ANS_LIST_WORKSPACE_MEMBERS: Answering = get_answers(
    "/v1/workspaces/current/members",
    "GET /v1/workspaces/current/members",
);
const ANS_LIST_API_KEYS: Answering = get_answers("/v1/api-keys", "GET /v1/api-keys");
const ANS_LIST_APP_PASSWORDS: Answering = get_answers("/v1/app-passwords", "GET /v1/app-passwords");
const ANS_LIST_REGIONS: Answering = get_answers("/v1/regions", "GET /v1/regions");
const ANS_GET_CURRENT_IDENTITY: Answering = get_answers("/v1/me", "GET /v1/me");
const ANS_GET_CAMPAIGN_CONTENT_GUIDE: Answering = get_answers(
    "/v1/campaign-content-guide",
    "GET /v1/campaign-content-guide",
);
const ANS_LIST_CAMPAIGN_TEMPLATES: Answering = get_answers("/v1/templates", "GET /v1/templates");
const ANS_GET_CAMPAIGN_TEMPLATE: Answering =
    get_answers("/v1/templates/:id", "GET /v1/templates/:id");
const ANS_LIST_NEWSLETTERS: Answering = get_answers("/v1/newsletters", "GET /v1/newsletters");
const ANS_LIST_CONTACT_IMPORTS: Answering =
    get_answers("/v1/contact-imports", "GET /v1/contact-imports");
const ANS_LIST_LIST_MEMBERS: Answering =
    get_answers("/v1/lists/:id/members", "GET /v1/lists/:id/members");
const ANS_GET_METRICS: Answering = get_answers("/v1/metrics", "GET /v1/metrics");
const ANS_LIST_LOGS: Answering = get_answers("/v1/logs", "GET /v1/logs");
const ANS_GET_INBOUND_SCAN_POLICY: Answering =
    get_answers("/v1/inbound/policy", "GET /v1/inbound/policy");
const ANS_LIST_INBOUND_WEBHOOK_DELIVERIES: Answering = get_answers(
    "/v1/inbound/webhooks/:id/deliveries",
    "GET /v1/inbound/webhooks/:id/deliveries",
);
const ANS_LIST_INBOUND_DOMAINS: Answering =
    get_answers("/v1/inbound/domains", "GET /v1/inbound/domains");
const ANS_GET_INBOUND_DOMAIN: Answering =
    get_answers("/v1/inbound/domains/:id", "GET /v1/inbound/domains/:id");
const ANS_LIST_RECEIVING_HOSTS: Answering = get_answers(
    "/v1/inbound/domains/:id/hosts",
    "GET /v1/inbound/domains/:id/hosts",
);
const ANS_LIST_INBOUND_SUBDOMAINS: Answering = get_answers(
    "/v1/inbound/domains/:id/subdomains",
    "GET /v1/inbound/domains/:id/subdomains",
);
const ANS_GET_INBOUND_SUBDOMAIN: Answering = get_answers(
    "/v1/inbound/domains/:id/subdomains/:subdomainId",
    "GET /v1/inbound/domains/:id/subdomains/:subdomainId",
);
const ANS_LIST_INBOUND_ADDRESSES: Answering =
    get_answers("/v1/inbound/addresses", "GET /v1/inbound/addresses");
const ANS_GET_INBOUND_ADDRESS: Answering = get_answers(
    "/v1/inbound/addresses/:addressId",
    "GET /v1/inbound/addresses/:addressId",
);
const ANS_LIST_INBOXES: Answering = get_answers("/v1/inboxes", "GET /v1/inboxes");
const ANS_GET_INBOX: Answering = get_answers("/v1/inboxes/:id", "GET /v1/inboxes/:id");
const ANS_LIST_INBOX_FOLDERS: Answering =
    get_answers("/v1/inboxes/:id/folders", "GET /v1/inboxes/:id/folders");
const ANS_GET_INBOX_CHANGES: Answering =
    get_answers("/v1/inboxes/:id/changes", "GET /v1/inboxes/:id/changes");
const ANS_LIST_INBOUND_THREADS: Answering =
    get_answers("/v1/inbound/threads", "GET /v1/inbound/threads");
const ANS_LIST_INBOUND_MESSAGES: Answering =
    get_answers("/v1/inbound/messages", "GET /v1/inbound/messages");
const ANS_GET_ROUTING: Answering = get_answers("/v1/routing", "GET /v1/routing");
const ANS_LIST_ROUTES: Answering = get_answers("/v1/routing/routes", "GET /v1/routing/routes");
const ANS_GET_ROUTE: Answering =
    get_answers("/v1/routing/routes/:id", "GET /v1/routing/routes/:id");
const ANS_GET_ROUTING_AUDIT: Answering = get_answers("/v1/routing/audit", "GET /v1/routing/audit");
const ANS_LIST_ROUTING_VERSIONS: Answering =
    get_answers("/v1/routing/versions", "GET /v1/routing/versions");
const ANS_GET_ROUTING_VERSION: Answering =
    get_answers("/v1/routing/versions/:v", "GET /v1/routing/versions/:v");
const ANS_GET_RULES: Answering = get_answers("/v1/rules", "GET /v1/rules");
const ANS_GET_RULE: Answering = get_answers("/v1/rules/scripts/:key", "GET /v1/rules/scripts/:key");
const ANS_LIST_RULE_VERSIONS: Answering = get_answers("/v1/rules/history", "GET /v1/rules/history");
const ANS_LIST_RULE_RECIPES: Answering = get_answers("/v1/rules/recipes", "GET /v1/rules/recipes");
const ANS_LIST_RULE_TEMPLATES: Answering =
    get_answers("/v1/rules/templates", "GET /v1/rules/templates");
const ANS_GET_RULE_TYPINGS: Answering = get_answers("/v1/rules/typings", "GET /v1/rules/typings");
const ANS_LIST_WEBHOOKS: Answering = get_answers("/v1/webhooks", "GET /v1/webhooks");
const ANS_GET_WEBHOOK: Answering = get_answers("/v1/webhooks/:id", "GET /v1/webhooks/:id");
const ANS_LIST_INBOUND_WEBHOOKS: Answering =
    get_answers("/v1/inbound/webhooks", "GET /v1/inbound/webhooks");
const ANS_GET_INBOUND_WEBHOOK: Answering =
    get_answers("/v1/inbound/webhooks/:id", "GET /v1/inbound/webhooks/:id");
const ANS_LIST_ENDPOINTS: Answering = get_answers("/v1/endpoints", "GET /v1/endpoints");
const ANS_GET_ENDPOINT: Answering = get_answers("/v1/endpoints/:name", "GET /v1/endpoints/:name");
const ANS_GET_ENDPOINT_REPLY_FORWARDING: Answering = get_answers(
    "/v1/endpoints/:name/reply-forwarding",
    "GET /v1/endpoints/:name/reply-forwarding",
);
const ANS_LIST_DOMAINS: Answering = get_answers("/v1/domains", "GET /v1/domains");
const ANS_GET_DOMAIN: Answering = get_answers("/v1/domains/:id", "GET /v1/domains/:id");
const ANS_GET_OVERVIEW_SETUP: Answering =
    get_answers("/v1/overview/setup", "GET /v1/overview/setup");
const ANS_LIST_CAMPAIGNS: Answering = get_answers("/v1/campaigns", "GET /v1/campaigns");
const ANS_GET_CAMPAIGN_STATS: Answering =
    get_answers("/v1/campaigns/:id/stats", "GET /v1/campaigns/:id/stats");
const ANS_GET_CONTACT_IMPORT: Answering =
    get_answers("/v1/contact-imports/:id", "GET /v1/contact-imports/:id");
const ANS_GET_PUBLIC_STATS: Answering = get_answers("/v1/public/stats", "GET /v1/public/stats");
const ANS_UNSUBSCRIBE_BY_LINK: Answering =
    get_answers("/unsubscribe/:token", "GET /unsubscribe/:token");
const ANS_LIST_INBOX_APP_PASSWORDS: Answering = get_answers(
    "/v1/inboxes/:id/app-passwords",
    "GET /v1/inboxes/:id/app-passwords",
);
const ANS_LIST_INBOUND_EVENTS: Answering =
    get_answers("/v1/inbound/events", "GET /v1/inbound/events");
const ANS_GET_RULE_VERSION: Answering = get_answers("/v1/rules/version", "GET /v1/rules/version");
const ANS_GET_SENDER_SCORE: Answering = get_answers("/v1/sender-score", "GET /v1/sender-score");
const ANS_GET_CAMPAIGN: Answering = get_answers("/v1/campaigns/:id", "GET /v1/campaigns/:id");
const ANS_GET_NEWSLETTER: Answering = get_answers("/v1/newsletters/:id", "GET /v1/newsletters/:id");
const ANS_LIST_INBOUND_ENDPOINTS: Answering =
    get_answers("/v1/inbound/endpoints", "GET /v1/inbound/endpoints");
const ANS_LIST_INBOX_MESSAGES: Answering =
    get_answers("/v1/inboxes/:id/messages", "GET /v1/inboxes/:id/messages");
const ANS_GET_INBOUND_THREAD: Answering = get_answers(
    "/v1/inbound/threads/:threadId",
    "GET /v1/inbound/threads/:threadId",
);
const ANS_GET_EMAIL_DETAIL: Answering =
    get_answers("/v1/emails/:id/detail", "GET /v1/emails/:id/detail");
const ANS_REVEAL_WEBHOOK_SECRET: Answering =
    get_answers("/v1/webhooks/:id/secret", "GET /v1/webhooks/:id/secret");
const ANS_PREVIEW_CAMPAIGN_AUDIENCE: Answering = get_answers(
    "/v1/campaigns/:id/audience",
    "GET /v1/campaigns/:id/audience",
);
const ANS_GET_INBOUND_OVERVIEW: Answering =
    get_answers("/v1/inbound/overview", "GET /v1/inbound/overview");
const ANS_GET_EMAIL_CONTENT: Answering =
    get_answers("/v1/emails/:id/content", "GET /v1/emails/:id/content");
const ANS_GET_INBOUND_MESSAGE: Answering = get_answers(
    "/v1/inbound/messages/:messageId",
    "GET /v1/inbound/messages/:messageId",
);
const ANS_GET_INBOX_MESSAGE: Answering = get_answers(
    "/v1/inboxes/:id/messages/:messageId",
    "GET /v1/inboxes/:id/messages/:messageId",
);
const ANS_GET_SES_SETTINGS: Answering = get_answers("/v1/settings/ses", "GET /v1/settings/ses");
const ANS_GET_ATTACHMENT_CONTENT: Answering = get_answers(
    "/v1/attachments/:id/content",
    "GET /v1/attachments/:id/content",
);
const ANS_GET_TEMPLATE_ASSET_CONTENT: Answering = get_answers(
    "/v1/template-assets/:id/content",
    "GET /v1/template-assets/:id/content",
);
const ANS_GET_INBOUND_ATTACHMENT: Answering = get_answers(
    "/v1/inbound/messages/:messageId/attachments/:attachmentId",
    "GET /v1/inbound/messages/:messageId/attachments/:attachmentId",
);
const ANS_DOWNLOAD_INBOUND_ATTACHMENT: Answering = get_answers(
    "/v1/inbound/messages/:messageId/parts/:attachmentId",
    "GET /v1/inbound/messages/:messageId/parts/:attachmentId",
);
const ANS_GET_INBOX_ATTACHMENT: Answering = get_answers(
    "/v1/inboxes/:id/messages/:messageId/attachments/:attachmentId",
    "GET /v1/inboxes/:id/messages/:messageId/attachments/:attachmentId",
);
const ANS_PREVIEW_CAMPAIGN_TEMPLATE: Answering =
    get_answers("/v1/templates/:id/preview", "GET /v1/templates/:id/preview");
const ANS_PREVIEW_CAMPAIGN: Answering =
    get_answers("/v1/campaigns/:id/preview", "GET /v1/campaigns/:id/preview");
const ANS_COMPLETE_DOMAIN_DNS_SETUP: Answering = get_answers(
    "/v1/domains/:id/dns-setup/return/:token",
    "GET /v1/domains/:id/dns-setup/return/:token",
);
const ANS_DISCOVER_REGION: Answering = get_answers(
    "/v1/regions/:region/discovery",
    "GET /v1/regions/:region/discovery",
);
const ANS_RENDER_CAMPAIGN_PREVIEW_IMAGE: Answering = get_answers(
    "/v1/campaigns/:id/preview-image",
    "GET /v1/campaigns/:id/preview-image",
);
const ANS_RENDER_CAMPAIGN_TEMPLATE_PREVIEW_IMAGE: Answering = get_answers(
    "/v1/templates/:id/preview-image",
    "GET /v1/templates/:id/preview-image",
);

/// Decoded `(created_at, id, binding)` cursor (`api/src/core/http.ts readCursor`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BoundCursor {
    pub at: String,
    pub id: String,
    pub binding: String,
}

/// Decoded `at|uid` audit cursor (`api/src/auth/audit.ts parseCursor`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuditCursor {
    pub at: String,
    pub uid: String,
}

/// Parsed canonical query for `GET /v1/emails`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmailListQuery {
    pub cursor: Option<BoundCursor>,
    pub limit: i64,
    pub campaign_id: Option<String>,
    pub status: Option<String>,
    pub kind: Option<String>,
}

/// Parsed canonical query for `GET /v1/emails/{id}/events` and `GET /v1/webhooks/{id}/deliveries`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BoundPageQuery {
    pub cursor: Option<BoundCursor>,
    pub limit: i64,
}

/// Parsed canonical query for `GET /v1/agent-tokens`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentTokensQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub include_inactive: bool,
}

/// Parsed canonical query for `GET /v1/api-keys/{id}/changes` (default limit 50).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApiKeyChangesQuery {
    pub cursor: Option<AuditCursor>,
    pub limit: i64,
}

/// Parsed canonical query for ID-ordered list endpoints (`listContactConsentEvents`, `listSegments`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdPageQuery {
    pub cursor: Option<String>,
    pub limit: i64,
}

/// Parsed canonical query for `GET /v1/contacts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContactsQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub consent: Option<String>,
    pub suppressed: Option<bool>,
    pub risky: bool,
}

/// Parsed canonical query for `GET /v1/lists`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ListsQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub counts: bool,
}

/// Parsed canonical query for `GET /v1/topics` (`counts=true` passes through to TS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TopicsQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub archived: bool,
}

/// Decoded `[updatedAt, id]` template cursor (`api/src/sending/templates.ts readTemplateCursor`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TemplateCursor {
    pub at: String,
    pub id: String,
}

/// Decoded `at|id` pipe cursor (`api/src/billing/stripe/client.ts listPayments`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PipeCursor {
    pub at: String,
    pub id: String,
}

/// Decoded `[at, direction, id, binding]` log cursor (`api/src/logs/routes.ts readCursor`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LogCursor {
    pub at: String,
    pub direction: String,
    pub id: String,
    pub binding: String,
}

/// Parsed canonical query for `GET /v1/billing/usage`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BillingUsageQuery {
    pub from: Option<String>,
    pub to: Option<String>,
    pub granularity: String,
    pub meter: Option<String>,
}

/// Parsed canonical query for `GET /v1/billing/ledger` (default limit 50).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BillingLedgerQuery {
    pub cursor: Option<i64>,
    pub limit: i64,
}

/// Parsed canonical query for `GET /v1/billing/payments` (default limit 50).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BillingPaymentsQuery {
    pub cursor: Option<PipeCursor>,
    pub limit: i64,
}

/// Parsed canonical query for `GET /v1/api-keys` (default limit 25, includeRevoked true).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApiKeysQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub include_revoked: bool,
}

/// Parsed canonical query for `GET /v1/templates` (no `search`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TemplatesQuery {
    pub cursor: Option<TemplateCursor>,
    pub limit: i64,
    pub archived: bool,
    pub published_only: bool,
}

/// Parsed canonical query for `GET /v1/newsletters`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NewslettersQuery {
    pub cursor: Option<BoundCursor>,
    pub limit: i64,
}

/// Parsed canonical query for `GET /v1/metrics` (no `region`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetricsQuery {
    pub from: Option<String>,
    pub from_ms: Option<i64>,
    pub to: Option<String>,
    pub to_ms: Option<i64>,
    pub stream: Option<String>,
    pub granularity: String,
    pub include_previous: bool,
    pub include_streams: bool,
}

/// Parsed canonical query for `GET /v1/logs` (no `region`, `search`, or `counts=true`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LogsQuery {
    pub cursor: Option<LogCursor>,
    pub limit: i64,
    pub direction: String,
    pub status: Option<String>,
    pub kind: Option<String>,
    pub campaign_id: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundSubdomainsQuery {
    pub status: String,
    pub cursor: Option<String>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundAddressesQuery {
    pub domain: Option<String>,
    pub origin: Option<String>,
    pub kind: Option<String>,
    pub permanent: bool,
    pub cursor: Option<String>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboxesQuery {
    pub kind_type: Option<String>,
    pub status: Option<String>,
    pub cursor: Option<String>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundThreadsQuery {
    pub address_id: Option<String>,
    pub view: String,
    pub cursor: Option<TemplateCursor>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundMessagesQuery {
    pub address_id: Option<String>,
    pub include_delivery: bool,
    pub region: Option<String>,
    pub thread_id: Option<String>,
    pub direction: String,
    pub cursor: Option<TemplateCursor>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoutingAuditQuery {
    pub resource: Option<String>,
    pub actor: Option<String>,
    pub since: Option<String>,
    pub cursor: Option<(i32, String)>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoutingVersionQuery {
    pub cursor: i32,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IntCursorPageQuery {
    pub cursor: Option<i32>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundWebhooksQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub address_id: Option<String>,
    pub event_type: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EndpointsQuery {
    pub kind: Option<String>,
    pub cursor: Option<String>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DomainsQuery {
    pub cursor: Option<String>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CampaignsQuery {
    pub cursor: Option<BoundCursor>,
    pub limit: i64,
    pub archived: bool,
    pub state: Option<String>,
    pub newsletter: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundEventsQuery {
    pub after: Option<i64>,
    pub types: Option<Vec<String>>,
    pub limit: i64,
    pub address_ids: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuleVersionQuery {
    pub after: Option<i32>,
    pub endpoints: Option<u64>,
}

/// A matched canonical R1, R2, R3 or R4 authenticated read request ready to dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundEndpointsQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub address_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboxMessagesQuery {
    pub after: i64,
    pub after_text: String,
    pub limit: i64,
    pub folder: Option<String>,
    pub flagged: Option<bool>,
    pub unread: Option<bool>,
    pub include_held: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundThreadQuery {
    pub address_id: Option<String>,
    pub cursor: Option<TemplateCursor>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CampaignAudienceQuery {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundOverviewQuery {
    pub kinds: Option<Vec<String>>,
    pub origin: Option<String>,
    pub domain: Option<String>,
    pub cursor: Option<String>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboundMessageQuery {
    pub address_id: Option<String>,
    pub include_authentication: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboxMessageQuery {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    // R1 (18)
    ListEmails(EmailListQuery),
    ListEmailEvents {
        id: String,
        query: BoundPageQuery,
    },
    GetAttachment(String),
    GetWorkspaceSettings,
    ListAgentTokens(AgentTokensQuery),
    ListApiKeyChanges {
        id: String,
        query: ApiKeyChangesQuery,
    },
    ListWebhookDeliveries {
        id: String,
        query: BoundPageQuery,
    },
    GetWebhookDelivery {
        id: String,
        delivery_id: String,
    },
    ListContacts(ContactsQuery),
    GetContact(String),
    ListContactConsentEvents {
        id: String,
        query: IdPageQuery,
    },
    ListContactLists(ListsQuery),
    GetContactList(String),
    ListTopics(TopicsQuery),
    ListSegments(IdPageQuery),
    GetSegment(String),
    GetTemplateAsset(String),
    GetCampaignState(String),
    // R2 (21)
    GetBilling,
    GetBillingUsage(BillingUsageQuery),
    ListBillingLedger(BillingLedgerQuery),
    ListBillingPayments(BillingPaymentsQuery),
    GetBillingPayment(String),
    GetUsage,
    ListActivity,
    ListWorkspaceInvitations,
    ListWorkspaceMembers,
    ListApiKeys(ApiKeysQuery),
    ListAppPasswords,
    ListRegions,
    GetCurrentIdentity,
    GetCampaignContentGuide,
    ListCampaignTemplates(TemplatesQuery),
    GetCampaignTemplate(String),
    ListNewsletters(NewslettersQuery),
    ListContactImports(IdPageQuery),
    ListListMembers {
        id: String,
        query: ContactsQuery,
    },
    GetMetrics(MetricsQuery),
    ListLogs(LogsQuery),
    // R3 (27)
    GetInboundScanPolicy,
    ListInboundWebhookDeliveries {
        id: String,
        query: BoundPageQuery,
    },
    ListInboundDomains,
    GetInboundDomain(String),
    ListReceivingHosts(String),
    ListInboundSubdomains {
        id: String,
        query: InboundSubdomainsQuery,
    },
    GetInboundSubdomain {
        id: String,
        subdomain_id: String,
    },
    ListInboundAddresses(InboundAddressesQuery),
    GetInboundAddress(String),
    ListInboxes(InboxesQuery),
    GetInbox(String),
    ListInboxFolders(String),
    GetInboxChanges {
        id: String,
        since: i64,
    },
    ListInboundThreads(InboundThreadsQuery),
    ListInboundMessages(InboundMessagesQuery),
    GetRouting {
        config_format: bool,
    },
    ListRoutes(IdPageQuery),
    GetRoute(String),
    GetRoutingAudit(RoutingAuditQuery),
    ListRoutingVersions(IntCursorPageQuery),
    GetRoutingVersion {
        version: i32,
        query: RoutingVersionQuery,
    },
    GetRules {
        version: Option<i32>,
    },
    GetRule(String),
    ListRuleVersions(IntCursorPageQuery),
    ListRuleRecipes,
    ListRuleTemplates,
    GetRuleTypings,
    // R4 authenticated (17)
    ListWebhooks(IdPageQuery),
    GetWebhook(String),
    ListInboundWebhooks(InboundWebhooksQuery),
    GetInboundWebhook(String),
    ListEndpoints(EndpointsQuery),
    GetEndpoint(String),
    GetEndpointReplyForwarding(String),
    ListDomains(DomainsQuery),
    GetDomain(String),
    GetOverviewSetup,
    ListCampaigns(CampaignsQuery),
    GetCampaignStats(String),
    GetContactImport(String),
    ListInboxAppPasswords(String),
    ListInboundEvents(InboundEventsQuery),
    GetRuleVersion(RuleVersionQuery),
    GetSenderScore,
    // R5c remaining pure-Postgres reads (8; getInboundOverview deferred)
    GetCampaign(String),
    GetNewsletter(String),
    ListInboundEndpoints(InboundEndpointsQuery),
    ListInboxMessages {
        id: String,
        query: InboxMessagesQuery,
    },
    GetInboundThread {
        thread_id: String,
        query: InboundThreadQuery,
    },
    GetEmailDetail(String),
    RevealWebhookSecret(String),
    PreviewCampaignAudience {
        id: String,
        query: CampaignAudienceQuery,
    },
    // R5d remaining pure-Postgres reads (4; all reads_slot_eligible() == false)
    GetInboundOverview(InboundOverviewQuery),
    GetEmailContent(String),
    GetInboundMessage {
        message_id: String,
        query: InboundMessageQuery,
    },
    GetInboxMessage {
        id: String,
        message_id: String,
        query: InboxMessageQuery,
    },
    // R6a external-I/O reads (6; all reads_slot_eligible() == false)
    GetSesSettings {
        region: Option<String>,
    },
    GetAttachmentContent(String),
    GetTemplateAssetContent(String),
    GetInboundAttachment {
        message_id: String,
        attachment_id: String,
        address_id: Option<String>,
    },
    DownloadInboundAttachment {
        message_id: String,
        attachment_id: String,
        address_id: Option<String>,
    },
    GetInboxAttachment {
        id: String,
        message_id: String,
        attachment_id: String,
    },
    // R6b reads (all reads_slot_eligible() == false)
    PreviewCampaignTemplate {
        id: String,
        published: bool,
    },
    PreviewCampaign(String),
    DiscoverRegion {
        region: String,
        refresh: bool,
    },
    // R7 visual preview-image renders (2; both reads_slot_eligible() == false)
    RenderCampaignPreviewImage(String),
    RenderCampaignTemplatePreviewImage {
        id: String,
        published: bool,
    },
}

/// A matched unauthenticated (`security: []`) canonical R4 read request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PublicTarget {
    GetPublicStats,
    UnsubscribeByLink {
        token: String,
        host: String,
        wants_html: bool,
    },
    CompleteDomainDnsSetup {
        id: String,
        token: String,
        state: Option<String>,
        error: Option<String>,
        cookie: Option<String>,
        has_authorization: bool,
    },
}

impl PublicTarget {
    /// `getPublicStats` reads only the granted `public_stats` columns; `unsubscribeByLink` and
    /// `completeDomainDnsSetup` read private session/token rows and mutate state, so they stay
    /// off `NIGHTMAIL_ORIGIN_MODE=reads`.
    pub(crate) fn reads_slot_eligible(&self) -> bool {
        match self {
            Self::GetPublicStats => true,
            Self::UnsubscribeByLink { .. } | Self::CompleteDomainDnsSetup { .. } => false,
        }
    }

    pub(crate) fn supported_by(&self, settings: &Owned) -> bool {
        match self {
            Self::GetPublicStats => settings.public_url.is_some(),
            Self::UnsubscribeByLink { .. } => {
                settings.public_url.is_some() && !settings.r4_config_ambiguous
            }
            Self::CompleteDomainDnsSetup { .. } => {
                settings.multi_tenant
                    && settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
                    && !settings.r6_config_ambiguous
                    && settings
                        .webhook_keys
                        .as_ref()
                        .is_some_and(webhook_crypto::WebhookKeys::has_domain_connect_return)
            }
        }
    }

    pub(crate) fn answering(&self) -> &'static Answering {
        match self {
            Self::GetPublicStats => &ANS_GET_PUBLIC_STATS,
            Self::UnsubscribeByLink { .. } => &ANS_UNSUBSCRIBE_BY_LINK,
            Self::CompleteDomainDnsSetup { .. } => &ANS_COMPLETE_DOMAIN_DNS_SETUP,
        }
    }
}

/// Whether a request URI is eligible for `NIGHTMAIL_ORIGIN_MODE=reads` under today's
/// `api/scripts/grant-origin-reads.ts` column grants (used by `origin::Origin::authorize`).
/// The public routes' host and Accept header never change which route matches.
pub(crate) fn is_reads_slot_target(path: &str, query: Option<&str>) -> bool {
    match_route(path, query).is_some_and(|target| target.reads_slot_eligible())
        || match_public_route(path, query, "", None)
            .is_some_and(|target| target.reads_slot_eligible())
}

/// The routes deferred from the read slot because `api/scripts/grant-origin-reads.ts` does not grant
/// every column they read (all but `getAttachment` are named in its comment).
#[cfg(test)]
pub(crate) const READS_SLOT_DEFERRED: [&str; 40] = [
    "listApiKeys",
    "listApiKeyChanges",
    "getRuleVersion",
    "getOverviewSetup",
    "getBilling",
    "getAttachment",
    "listWebhooks",
    "getWebhook",
    "listInboundWebhooks",
    "getInboundWebhook",
    "listEndpoints",
    "getEndpoint",
    "getEndpointReplyForwarding",
    "unsubscribeByLink",
    "getCampaignStats",
    "listInboxAppPasswords",
    // R5c reads (added after #1396; stay off the restricted read slot).
    "getCampaign",
    "getNewsletter",
    "listInboundEndpoints",
    "listInboxMessages",
    "getInboundThread",
    "getEmailDetail",
    "revealWebhookSecret",
    "previewCampaignAudience",
    // R5d reads (stay off NIGHTMAIL_ORIGIN_MODE=reads; #1396 surface untouched).
    "getInboundOverview",
    "getEmailContent",
    "getInboundMessage",
    "getInboxMessage",
    // R6a external-I/O reads (stay off NIGHTMAIL_ORIGIN_MODE=reads; #1396 surface untouched).
    "getSesSettings",
    "getAttachmentContent",
    "getTemplateAssetContent",
    "getInboundAttachment",
    "downloadInboundAttachment",
    "getInboxAttachment",
    // R6b reads (stay off NIGHTMAIL_ORIGIN_MODE=reads; #1396 surface untouched).
    "previewCampaignTemplate",
    "previewCampaign",
    "completeDomainDnsSetup",
    "discoverRegion",
    // R7 reads (stay off NIGHTMAIL_ORIGIN_MODE=reads; #1396 surface untouched).
    "renderCampaignPreviewImage",
    "renderCampaignTemplatePreviewImage",
];

/// One canonical request per `ROUTES` entry, in the same order.
#[cfg(test)]
pub(crate) const READ_SAMPLES: [(&str, &str, Option<&str>); 109] = [
    ("listEmails", "/v1/emails", None),
    ("listEmailEvents", "/v1/emails/em_1/events", None),
    ("getAttachment", "/v1/attachments/att_1", None),
    ("getWorkspaceSettings", "/v1/settings/workspace", None),
    ("listAgentTokens", "/v1/agent-tokens", None),
    ("listApiKeyChanges", "/v1/api-keys/key_1/changes", None),
    (
        "listWebhookDeliveries",
        "/v1/webhooks/wh_1/deliveries",
        None,
    ),
    (
        "getWebhookDelivery",
        "/v1/webhooks/wh_1/deliveries/whd_1",
        None,
    ),
    ("listContacts", "/v1/contacts", None),
    ("getContact", "/v1/contacts/con_1", None),
    (
        "listContactConsentEvents",
        "/v1/contacts/con_1/consent",
        None,
    ),
    ("listContactLists", "/v1/lists", None),
    ("getContactList", "/v1/lists/lst_1", None),
    ("listTopics", "/v1/topics", None),
    ("listSegments", "/v1/segments", None),
    ("getSegment", "/v1/segments/seg_1", None),
    ("getTemplateAsset", "/v1/template-assets/tasset_1", None),
    ("getCampaignState", "/v1/campaigns/cmp_1/state", None),
    ("getBilling", "/v1/billing", None),
    ("getBillingUsage", "/v1/billing/usage", None),
    ("listBillingLedger", "/v1/billing/ledger", None),
    ("listBillingPayments", "/v1/billing/payments", None),
    ("getBillingPayment", "/v1/billing/payments/bpa_1", None),
    ("getUsage", "/v1/usage", None),
    ("listActivity", "/v1/activity", None),
    (
        "listWorkspaceInvitations",
        "/v1/workspaces/current/invitations",
        None,
    ),
    (
        "listWorkspaceMembers",
        "/v1/workspaces/current/members",
        None,
    ),
    ("listApiKeys", "/v1/api-keys", None),
    ("listAppPasswords", "/v1/app-passwords", None),
    ("listRegions", "/v1/regions", None),
    ("getCurrentIdentity", "/v1/me", None),
    (
        "getCampaignContentGuide",
        "/v1/campaign-content-guide",
        None,
    ),
    ("listCampaignTemplates", "/v1/templates", None),
    ("getCampaignTemplate", "/v1/templates/tpl_1", None),
    ("listNewsletters", "/v1/newsletters", None),
    ("listContactImports", "/v1/contact-imports", None),
    ("listListMembers", "/v1/lists/lst_1/members", None),
    ("getMetrics", "/v1/metrics", None),
    ("listLogs", "/v1/logs", None),
    ("getInboundScanPolicy", "/v1/inbound/policy", None),
    (
        "listInboundWebhookDeliveries",
        "/v1/inbound/webhooks/mwh_1/deliveries",
        None,
    ),
    ("listInboundDomains", "/v1/inbound/domains", None),
    ("getInboundDomain", "/v1/inbound/domains/dom_1", None),
    (
        "listReceivingHosts",
        "/v1/inbound/domains/dom_1/hosts",
        None,
    ),
    (
        "listInboundSubdomains",
        "/v1/inbound/domains/dom_1/subdomains",
        None,
    ),
    (
        "getInboundSubdomain",
        "/v1/inbound/domains/dom_1/subdomains/mdom_1",
        None,
    ),
    ("listInboundAddresses", "/v1/inbound/addresses", None),
    ("getInboundAddress", "/v1/inbound/addresses/mbx_1", None),
    ("listInboxes", "/v1/inboxes", None),
    ("getInbox", "/v1/inboxes/mbx_1", None),
    ("listInboxFolders", "/v1/inboxes/mbx_1/folders", None),
    (
        "getInboxChanges",
        "/v1/inboxes/mbx_1/changes",
        Some("since=0"),
    ),
    ("listInboundThreads", "/v1/inbound/threads", None),
    ("listInboundMessages", "/v1/inbound/messages", None),
    ("getRouting", "/v1/routing", None),
    ("listRoutes", "/v1/routing/routes", None),
    ("getRoute", "/v1/routing/routes/rte_1", None),
    ("getRoutingAudit", "/v1/routing/audit", None),
    ("listRoutingVersions", "/v1/routing/versions", None),
    ("getRoutingVersion", "/v1/routing/versions/0", None),
    ("getRules", "/v1/rules", None),
    ("getRule", "/v1/rules/scripts/my-rule", None),
    ("listRuleVersions", "/v1/rules/history", None),
    ("listRuleRecipes", "/v1/rules/recipes", None),
    ("listRuleTemplates", "/v1/rules/templates", None),
    ("getRuleTypings", "/v1/rules/typings", None),
    ("listWebhooks", "/v1/webhooks", None),
    ("getWebhook", "/v1/webhooks/wh_1", None),
    ("listInboundWebhooks", "/v1/inbound/webhooks", None),
    ("getInboundWebhook", "/v1/inbound/webhooks/mwh_1", None),
    ("listEndpoints", "/v1/endpoints", None),
    ("getEndpoint", "/v1/endpoints/ops", None),
    (
        "getEndpointReplyForwarding",
        "/v1/endpoints/ops/reply-forwarding",
        None,
    ),
    ("listDomains", "/v1/domains", None),
    ("getDomain", "/v1/domains/dom_1", None),
    ("getOverviewSetup", "/v1/overview/setup", None),
    ("listCampaigns", "/v1/campaigns", None),
    ("getCampaignStats", "/v1/campaigns/cmp_1/stats", None),
    ("getContactImport", "/v1/contact-imports/imp_1", None),
    ("getPublicStats", "/v1/public/stats", None),
    (
        "unsubscribeByLink",
        "/unsubscribe/u_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        None,
    ),
    (
        "listInboxAppPasswords",
        "/v1/inboxes/mbx_1/app-passwords",
        None,
    ),
    ("listInboundEvents", "/v1/inbound/events", None),
    ("getRuleVersion", "/v1/rules/version", None),
    ("getSenderScore", "/v1/sender-score", None),
    ("getCampaign", "/v1/campaigns/cmp_1", None),
    ("getNewsletter", "/v1/newsletters/lst_1", None),
    ("listInboundEndpoints", "/v1/inbound/endpoints", None),
    ("listInboxMessages", "/v1/inboxes/mbx_1/messages", None),
    ("getInboundThread", "/v1/inbound/threads/thr_1", None),
    ("getEmailDetail", "/v1/emails/em_1/detail", None),
    ("revealWebhookSecret", "/v1/webhooks/wh_1/secret", None),
    (
        "previewCampaignAudience",
        "/v1/campaigns/cmp_1/audience",
        None,
    ),
    ("getInboundOverview", "/v1/inbound/overview", None),
    ("getEmailContent", "/v1/emails/em_1/content", None),
    ("getInboundMessage", "/v1/inbound/messages/msg_1", None),
    ("getInboxMessage", "/v1/inboxes/mbx_1/messages/msg_1", None),
    ("getSesSettings", "/v1/settings/ses", None),
    (
        "getAttachmentContent",
        "/v1/attachments/attachment_1/content",
        None,
    ),
    (
        "getTemplateAssetContent",
        "/v1/template-assets/tasset_1/content",
        None,
    ),
    (
        "getInboundAttachment",
        "/v1/inbound/messages/msg_1/attachments/matt_1",
        None,
    ),
    (
        "downloadInboundAttachment",
        "/v1/inbound/messages/msg_1/parts/matt_1",
        None,
    ),
    (
        "getInboxAttachment",
        "/v1/inboxes/mbx_1/messages/msg_1/attachments/matt_1",
        None,
    ),
    (
        "previewCampaignTemplate",
        "/v1/templates/tpl_1/preview",
        None,
    ),
    ("previewCampaign", "/v1/campaigns/cmp_1/preview", None),
    (
        "completeDomainDnsSetup",
        "/v1/domains/dom_1/dns-setup/return/abc.def",
        None,
    ),
    ("discoverRegion", "/v1/regions/us-east-1/discovery", None),
    (
        "renderCampaignPreviewImage",
        "/v1/campaigns/cmp_1/preview-image",
        None,
    ),
    (
        "renderCampaignTemplatePreviewImage",
        "/v1/templates/tpl_1/preview-image",
        None,
    ),
];

impl Target {
    /// Whether `api/scripts/grant-origin-reads.ts` grants the restricted read-slot role every column
    /// this route's statements (and the SQL functions they call) read. No wildcard: a new route stays
    /// out of the read slot until its grants are deployed and it is listed here.
    pub(crate) fn reads_slot_eligible(&self) -> bool {
        match self {
            Self::ListEmails(_)
            | Self::ListEmailEvents { .. }
            | Self::GetWorkspaceSettings
            | Self::ListAgentTokens(_)
            | Self::ListWebhookDeliveries { .. }
            | Self::GetWebhookDelivery { .. }
            | Self::ListContacts(_)
            | Self::GetContact(_)
            | Self::ListContactConsentEvents { .. }
            | Self::ListContactLists(_)
            | Self::GetContactList(_)
            | Self::ListTopics(_)
            | Self::ListSegments(_)
            | Self::GetSegment(_)
            | Self::GetTemplateAsset(_)
            | Self::GetCampaignState(_)
            | Self::GetBillingUsage(_)
            | Self::ListBillingLedger(_)
            | Self::ListBillingPayments(_)
            | Self::GetBillingPayment(_)
            | Self::GetUsage
            | Self::ListActivity
            | Self::ListWorkspaceInvitations
            | Self::ListWorkspaceMembers
            | Self::ListAppPasswords
            | Self::ListRegions
            | Self::GetCurrentIdentity
            | Self::GetCampaignContentGuide
            | Self::ListCampaignTemplates(_)
            | Self::GetCampaignTemplate(_)
            | Self::ListNewsletters(_)
            | Self::ListContactImports(_)
            | Self::ListListMembers { .. }
            | Self::GetMetrics(_)
            | Self::ListLogs(_)
            | Self::GetInboundScanPolicy
            | Self::ListInboundWebhookDeliveries { .. }
            | Self::ListInboundDomains
            | Self::GetInboundDomain(_)
            | Self::ListReceivingHosts(_)
            | Self::ListInboundSubdomains { .. }
            | Self::GetInboundSubdomain { .. }
            | Self::ListInboundAddresses(_)
            | Self::GetInboundAddress(_)
            | Self::ListInboxes(_)
            | Self::GetInbox(_)
            | Self::ListInboxFolders(_)
            | Self::GetInboxChanges { .. }
            | Self::ListInboundThreads(_)
            | Self::ListInboundMessages(_)
            | Self::GetRouting { .. }
            | Self::ListRoutes(_)
            | Self::GetRoute(_)
            | Self::GetRoutingAudit(_)
            | Self::ListRoutingVersions(_)
            | Self::GetRoutingVersion { .. }
            | Self::GetRules { .. }
            | Self::GetRule(_)
            | Self::ListRuleVersions(_)
            | Self::ListRuleRecipes
            | Self::ListRuleTemplates
            | Self::GetRuleTypings
            | Self::ListDomains(_)
            | Self::GetDomain(_)
            | Self::ListCampaigns(_)
            | Self::GetContactImport(_)
            | Self::ListInboundEvents(_)
            | Self::GetSenderScore => true,
            // Approval or identity tables.
            Self::ListApiKeys(_)
            | Self::ListApiKeyChanges { .. }
            | Self::GetRuleVersion(_)
            | Self::GetOverviewSetup
            | Self::GetBilling
            // Domain-scoped attachment checks read `sending_attachment_links`, which has no grant.
            | Self::GetAttachment(_)
            // Encrypted webhook headers and targets.
            | Self::ListWebhooks(_)
            | Self::GetWebhook(_)
            | Self::ListInboundWebhooks(_)
            | Self::GetInboundWebhook(_)
            | Self::ListEndpoints(_)
            | Self::GetEndpoint(_)
            | Self::GetEndpointReplyForwarding(_)
            // They write (jobs, deprecated_call_days).
            | Self::GetCampaignStats(_)
            | Self::ListInboxAppPasswords(_)
            // R5c reads stay off NIGHTMAIL_ORIGIN_MODE=reads (#1396 surface untouched).
            | Self::GetCampaign(_)
            | Self::GetNewsletter(_)
            | Self::ListInboundEndpoints(_)
            | Self::ListInboxMessages { .. }
            | Self::GetInboundThread { .. }
            | Self::GetEmailDetail(_)
            | Self::RevealWebhookSecret(_)
            | Self::PreviewCampaignAudience { .. }
            // R5d reads stay off NIGHTMAIL_ORIGIN_MODE=reads (#1396 surface untouched).
            | Self::GetInboundOverview(_)
            | Self::GetEmailContent(_)
            | Self::GetInboundMessage { .. }
            | Self::GetInboxMessage { .. }
            // R6a external-I/O reads stay off NIGHTMAIL_ORIGIN_MODE=reads (#1396 surface untouched).
            | Self::GetSesSettings { .. }
            | Self::GetAttachmentContent(_)
            | Self::GetTemplateAssetContent(_)
            | Self::GetInboundAttachment { .. }
            | Self::DownloadInboundAttachment { .. }
            | Self::GetInboxAttachment { .. }
            // R6b reads stay off NIGHTMAIL_ORIGIN_MODE=reads (#1396 surface untouched).
            | Self::PreviewCampaignTemplate { .. }
            | Self::PreviewCampaign(_)
            | Self::DiscoverRegion { .. }
            // R7 reads stay off NIGHTMAIL_ORIGIN_MODE=reads (#1396 surface untouched).
            | Self::RenderCampaignPreviewImage(_)
            | Self::RenderCampaignTemplatePreviewImage { .. } => false,
        }
    }

    /// Whether the process configuration carries every setting required to answer this route
    /// without guessing (checked before charging budget or touching Postgres; `false` passes through).
    pub(crate) fn supported_by(&self, settings: &Owned) -> bool {
        match self {
            Self::GetBilling => !settings.multi_tenant || settings.public_url.is_some(),
            Self::GetUsage => {
                !settings.multi_tenant
                    || (settings.live_enabled.is_some()
                        && settings.aws_fingerprint.is_some()
                        && settings.daily_headroom_percent.is_some())
            }
            Self::ListApiKeys(_)
            | Self::ListCampaignTemplates(_)
            | Self::GetCampaignTemplate(_)
            | Self::ListNewsletters(_) => settings.public_url.is_some(),
            Self::ListRegions => {
                settings.public_url.is_some()
                    && !settings.ses_feedback_url_invalid
                    && settings.aws_fingerprint.is_some()
            }
            Self::GetCurrentIdentity => {
                settings.public_url.is_some()
                    && settings.live_enabled.is_some()
                    && settings.aws_fingerprint.is_some()
                    && settings.oauth_scope_prefix.is_some()
                    && !settings.mailgw_enabled
                    && (!settings.multi_tenant
                        || (!settings.has_builtin_domain
                            && settings.daily_headroom_percent.is_some()))
            }
            Self::ListInboundDomains | Self::GetInboundDomain(_) => {
                settings.regional_sending.is_some()
                    && !(settings.multi_tenant && settings.has_mx_inbound_region)
            }
            Self::ListInboundThreads(_)
            | Self::ListInboundMessages(_)
            | Self::ListInboundEvents(_) => settings.public_url.is_some(),
            Self::ListWebhooks(_)
            | Self::GetWebhook(_)
            | Self::ListInboundWebhooks(_)
            | Self::GetInboundWebhook(_) => {
                settings.webhook_keys.is_some() && settings.public_url.is_some()
            }
            Self::ListEndpoints(_) | Self::GetEndpoint(_) | Self::GetEndpointReplyForwarding(_) => {
                settings.webhook_keys.is_some()
            }
            Self::ListDomains(_) | Self::GetDomain(_) | Self::GetOverviewSetup => {
                settings.multi_tenant
                    && settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
            }
            Self::ListCampaigns(_) => {
                settings.public_url.is_some() && !settings.r4_config_ambiguous
            }
            Self::GetCampaignStats(_) => !settings.r4_config_ambiguous,
            Self::GetCampaign(_) => {
                settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
                    && settings.live_enabled.is_some()
            }
            Self::GetNewsletter(_) => settings.public_url.is_some(),
            Self::ListInboundEndpoints(_) => {
                settings.public_url.is_some()
                    && settings.webhook_keys.is_some()
                    && !settings.r4_config_ambiguous
            }
            Self::RevealWebhookSecret(_) => settings.webhook_keys.is_some(),
            Self::GetInboundOverview(_) => {
                settings.public_url.is_some()
                    && settings.webhook_keys.is_some()
                    && !settings.r4_config_ambiguous
                    && settings.regional_sending.is_some()
                    && settings.default_ses_region.is_some()
            }
            Self::GetInboundMessage { .. } | Self::GetInboxMessage { .. } => {
                settings.public_url.is_some()
            }
            Self::GetSesSettings { .. } => {
                settings.live_enabled == Some(true)
                    && settings.aws_credentials.is_some()
                    && settings.default_ses_region.is_some()
                    && !settings.r6_config_ambiguous
            }
            Self::GetAttachmentContent(_) | Self::GetTemplateAssetContent(_) => {
                settings.s3.is_some() && !settings.r6_config_ambiguous
            }
            Self::GetInboundAttachment { .. }
            | Self::DownloadInboundAttachment { .. }
            | Self::GetInboxAttachment { .. } => {
                !settings.r6_config_ambiguous
                    && settings.public_url.is_some()
                    && (settings.aws_credentials.is_some()
                        || (settings.multi_tenant
                            && settings.mail_bucket.is_some()
                            && settings
                                .webhook_keys
                                .as_ref()
                                .is_some_and(webhook_crypto::WebhookKeys::has_mail_object)))
            }
            // R6b reads
            Self::PreviewCampaignTemplate { .. } => {
                settings.public_url.is_some() && !settings.r6_config_ambiguous
            }
            Self::PreviewCampaign(_) => {
                settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
                    && !settings.r6_config_ambiguous
            }
            Self::DiscoverRegion { .. } => {
                settings.public_url.is_some()
                    && !settings.ses_feedback_url_invalid
                    && !settings.r4_config_ambiguous
                    && !settings.r6_config_ambiguous
                    && settings.live_enabled == Some(true)
                    && settings.aws_credentials.is_some()
                    && settings.aws_fingerprint.is_some()
                    && !crate::writes::aws_ses_domains::endpoints().variant
            }
            // R7 visual preview-image renders (offline CDP + S3 + preview-image HMAC key + PUBLIC_URL).
            Self::RenderCampaignPreviewImage(_) => {
                settings.browser_cdp_url.is_some()
                    && settings.s3.is_some()
                    && settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
                    && !settings.r6_config_ambiguous
                    && !settings.r7_config_ambiguous
                    && settings
                        .webhook_keys
                        .as_ref()
                        .is_some_and(webhook_crypto::WebhookKeys::has_preview_image)
            }
            Self::RenderCampaignTemplatePreviewImage { .. } => {
                settings.browser_cdp_url.is_some()
                    && settings.s3.is_some()
                    && settings.public_url.is_some()
                    && !settings.r6_config_ambiguous
                    && !settings.r7_config_ambiguous
                    && settings
                        .webhook_keys
                        .as_ref()
                        .is_some_and(webhook_crypto::WebhookKeys::has_preview_image)
            }
            _ => true,
        }
    }

    pub(crate) fn answering(&self) -> &'static Answering {
        match self {
            Self::ListEmails(_) => &ANS_LIST_EMAILS,
            Self::ListEmailEvents { .. } => &ANS_LIST_EMAIL_EVENTS,
            Self::GetAttachment(_) => &ANS_GET_ATTACHMENT,
            Self::GetWorkspaceSettings => &ANS_GET_WORKSPACE_SETTINGS,
            Self::ListAgentTokens(_) => &ANS_LIST_AGENT_TOKENS,
            Self::ListApiKeyChanges { .. } => &ANS_LIST_API_KEY_CHANGES,
            Self::ListWebhookDeliveries { .. } => &ANS_LIST_WEBHOOK_DELIVERIES,
            Self::GetWebhookDelivery { .. } => &ANS_GET_WEBHOOK_DELIVERY,
            Self::ListContacts(_) => &ANS_LIST_CONTACTS,
            Self::GetContact(_) => &ANS_GET_CONTACT,
            Self::ListContactConsentEvents { .. } => &ANS_LIST_CONTACT_CONSENT,
            Self::ListContactLists(_) => &ANS_LIST_LISTS,
            Self::GetContactList(_) => &ANS_GET_LIST,
            Self::ListTopics(_) => &ANS_LIST_TOPICS,
            Self::ListSegments(_) => &ANS_LIST_SEGMENTS,
            Self::GetSegment(_) => &ANS_GET_SEGMENT,
            Self::GetTemplateAsset(_) => &ANS_GET_TEMPLATE_ASSET,
            Self::GetCampaignState(_) => &ANS_GET_CAMPAIGN_STATE,
            Self::GetBilling => &ANS_GET_BILLING,
            Self::GetBillingUsage(_) => &ANS_GET_BILLING_USAGE,
            Self::ListBillingLedger(_) => &ANS_LIST_BILLING_LEDGER,
            Self::ListBillingPayments(_) => &ANS_LIST_BILLING_PAYMENTS,
            Self::GetBillingPayment(_) => &ANS_GET_BILLING_PAYMENT,
            Self::GetUsage => &ANS_GET_USAGE,
            Self::ListActivity => &ANS_LIST_ACTIVITY,
            Self::ListWorkspaceInvitations => &ANS_LIST_WORKSPACE_INVITATIONS,
            Self::ListWorkspaceMembers => &ANS_LIST_WORKSPACE_MEMBERS,
            Self::ListApiKeys(_) => &ANS_LIST_API_KEYS,
            Self::ListAppPasswords => &ANS_LIST_APP_PASSWORDS,
            Self::ListRegions => &ANS_LIST_REGIONS,
            Self::GetCurrentIdentity => &ANS_GET_CURRENT_IDENTITY,
            Self::GetCampaignContentGuide => &ANS_GET_CAMPAIGN_CONTENT_GUIDE,
            Self::ListCampaignTemplates(_) => &ANS_LIST_CAMPAIGN_TEMPLATES,
            Self::GetCampaignTemplate(_) => &ANS_GET_CAMPAIGN_TEMPLATE,
            Self::ListNewsletters(_) => &ANS_LIST_NEWSLETTERS,
            Self::ListContactImports(_) => &ANS_LIST_CONTACT_IMPORTS,
            Self::ListListMembers { .. } => &ANS_LIST_LIST_MEMBERS,
            Self::GetMetrics(_) => &ANS_GET_METRICS,
            Self::ListLogs(_) => &ANS_LIST_LOGS,
            Self::GetInboundScanPolicy => &ANS_GET_INBOUND_SCAN_POLICY,
            Self::ListInboundWebhookDeliveries { .. } => &ANS_LIST_INBOUND_WEBHOOK_DELIVERIES,
            Self::ListInboundDomains => &ANS_LIST_INBOUND_DOMAINS,
            Self::GetInboundDomain(_) => &ANS_GET_INBOUND_DOMAIN,
            Self::ListReceivingHosts(_) => &ANS_LIST_RECEIVING_HOSTS,
            Self::ListInboundSubdomains { .. } => &ANS_LIST_INBOUND_SUBDOMAINS,
            Self::GetInboundSubdomain { .. } => &ANS_GET_INBOUND_SUBDOMAIN,
            Self::ListInboundAddresses(_) => &ANS_LIST_INBOUND_ADDRESSES,
            Self::GetInboundAddress(_) => &ANS_GET_INBOUND_ADDRESS,
            Self::ListInboxes(_) => &ANS_LIST_INBOXES,
            Self::GetInbox(_) => &ANS_GET_INBOX,
            Self::ListInboxFolders(_) => &ANS_LIST_INBOX_FOLDERS,
            Self::GetInboxChanges { .. } => &ANS_GET_INBOX_CHANGES,
            Self::ListInboundThreads(_) => &ANS_LIST_INBOUND_THREADS,
            Self::ListInboundMessages(_) => &ANS_LIST_INBOUND_MESSAGES,
            Self::GetRouting { .. } => &ANS_GET_ROUTING,
            Self::ListRoutes(_) => &ANS_LIST_ROUTES,
            Self::GetRoute(_) => &ANS_GET_ROUTE,
            Self::GetRoutingAudit(_) => &ANS_GET_ROUTING_AUDIT,
            Self::ListRoutingVersions(_) => &ANS_LIST_ROUTING_VERSIONS,
            Self::GetRoutingVersion { .. } => &ANS_GET_ROUTING_VERSION,
            Self::GetRules { .. } => &ANS_GET_RULES,
            Self::GetRule(_) => &ANS_GET_RULE,
            Self::ListRuleVersions(_) => &ANS_LIST_RULE_VERSIONS,
            Self::ListRuleRecipes => &ANS_LIST_RULE_RECIPES,
            Self::ListRuleTemplates => &ANS_LIST_RULE_TEMPLATES,
            Self::GetRuleTypings => &ANS_GET_RULE_TYPINGS,
            Self::ListWebhooks(_) => &ANS_LIST_WEBHOOKS,
            Self::GetWebhook(_) => &ANS_GET_WEBHOOK,
            Self::ListInboundWebhooks(_) => &ANS_LIST_INBOUND_WEBHOOKS,
            Self::GetInboundWebhook(_) => &ANS_GET_INBOUND_WEBHOOK,
            Self::ListEndpoints(_) => &ANS_LIST_ENDPOINTS,
            Self::GetEndpoint(_) => &ANS_GET_ENDPOINT,
            Self::GetEndpointReplyForwarding(_) => &ANS_GET_ENDPOINT_REPLY_FORWARDING,
            Self::ListDomains(_) => &ANS_LIST_DOMAINS,
            Self::GetDomain(_) => &ANS_GET_DOMAIN,
            Self::GetOverviewSetup => &ANS_GET_OVERVIEW_SETUP,
            Self::ListCampaigns(_) => &ANS_LIST_CAMPAIGNS,
            Self::GetCampaignStats(_) => &ANS_GET_CAMPAIGN_STATS,
            Self::GetContactImport(_) => &ANS_GET_CONTACT_IMPORT,
            Self::ListInboxAppPasswords(_) => &ANS_LIST_INBOX_APP_PASSWORDS,
            Self::ListInboundEvents(_) => &ANS_LIST_INBOUND_EVENTS,
            Self::GetRuleVersion(_) => &ANS_GET_RULE_VERSION,
            Self::GetSenderScore => &ANS_GET_SENDER_SCORE,
            Self::GetCampaign(_) => &ANS_GET_CAMPAIGN,
            Self::GetNewsletter(_) => &ANS_GET_NEWSLETTER,
            Self::ListInboundEndpoints(_) => &ANS_LIST_INBOUND_ENDPOINTS,
            Self::ListInboxMessages { .. } => &ANS_LIST_INBOX_MESSAGES,
            Self::GetInboundThread { .. } => &ANS_GET_INBOUND_THREAD,
            Self::GetEmailDetail(_) => &ANS_GET_EMAIL_DETAIL,
            Self::RevealWebhookSecret(_) => &ANS_REVEAL_WEBHOOK_SECRET,
            Self::PreviewCampaignAudience { .. } => &ANS_PREVIEW_CAMPAIGN_AUDIENCE,
            Self::GetInboundOverview(_) => &ANS_GET_INBOUND_OVERVIEW,
            Self::GetEmailContent(_) => &ANS_GET_EMAIL_CONTENT,
            Self::GetInboundMessage { .. } => &ANS_GET_INBOUND_MESSAGE,
            Self::GetInboxMessage { .. } => &ANS_GET_INBOX_MESSAGE,
            Self::GetSesSettings { .. } => &ANS_GET_SES_SETTINGS,
            Self::GetAttachmentContent(_) => &ANS_GET_ATTACHMENT_CONTENT,
            Self::GetTemplateAssetContent(_) => &ANS_GET_TEMPLATE_ASSET_CONTENT,
            Self::GetInboundAttachment { .. } => &ANS_GET_INBOUND_ATTACHMENT,
            Self::DownloadInboundAttachment { .. } => &ANS_DOWNLOAD_INBOUND_ATTACHMENT,
            Self::GetInboxAttachment { .. } => &ANS_GET_INBOX_ATTACHMENT,
            Self::PreviewCampaignTemplate { .. } => &ANS_PREVIEW_CAMPAIGN_TEMPLATE,
            Self::PreviewCampaign(_) => &ANS_PREVIEW_CAMPAIGN,
            Self::DiscoverRegion { .. } => &ANS_DISCOVER_REGION,
            Self::RenderCampaignPreviewImage(_) => &ANS_RENDER_CAMPAIGN_PREVIEW_IMAGE,
            Self::RenderCampaignTemplatePreviewImage { .. } => {
                &ANS_RENDER_CAMPAIGN_TEMPLATE_PREVIEW_IMAGE
            }
        }
    }
}

/// Positive grammar matching the 66 canonical R1/R2/R3 read routes; anything else returns `None` and
/// passes through to TypeScript untouched.
pub(crate) fn match_route(path: &str, query: Option<&str>) -> Option<Target> {
    let segments: Vec<&str> = path.split('/').collect();
    match segments.as_slice() {
        ["", "v1", "emails"] => {
            let mut params = parse_query(query)?;
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => {
                    let parsed = decode_bound_cursor(raw)?;
                    if parsed.binding.len() != 24
                        || !parsed
                            .binding
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    {
                        return None;
                    }
                    Some(parsed)
                }
                None => None,
            };
            let campaign_id = match take_param(&mut params, "campaignId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let status = match take_param(&mut params, "status") {
                Some(raw) if is_valid_email_status(raw) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let kind = match take_param(&mut params, "kind") {
                Some(raw) if matches!(raw, "transactional" | "marketing") => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            params
                .is_empty()
                .then_some(Target::ListEmails(EmailListQuery {
                    cursor,
                    limit,
                    campaign_id,
                    status,
                    kind,
                }))
        }
        ["", "v1", "emails", id, "events"] if plain_id(id, 120) => {
            let expected = format!("email-events:{id}");
            let query = parse_bound_page(query, &expected)?;
            Some(Target::ListEmailEvents {
                id: (*id).to_owned(),
                query,
            })
        }
        ["", "v1", "attachments", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetAttachment((*id).to_owned()))
        }
        ["", "v1", "settings", "workspace"] if query.is_none() => {
            Some(Target::GetWorkspaceSettings)
        }
        ["", "v1", "agent-tokens"] => {
            let mut params = parse_query(query)?;
            let cursor = take_param(&mut params, "cursor").map(str::to_owned);
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let include_inactive = match take_param(&mut params, "includeInactive") {
                Some(raw) => parse_bool_str(raw)?,
                None => false,
            };
            params
                .is_empty()
                .then_some(Target::ListAgentTokens(AgentTokensQuery {
                    cursor,
                    limit,
                    include_inactive,
                }))
        }
        ["", "v1", "api-keys", id, "changes"] if plain_id(id, 120) => {
            let mut params = parse_query(query)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(decode_audit_cursor(raw)?),
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 50,
            };
            params.is_empty().then_some(Target::ListApiKeyChanges {
                id: (*id).to_owned(),
                query: ApiKeyChangesQuery { cursor, limit },
            })
        }
        ["", "v1", "webhooks", id, "deliveries"] if plain_id(id, 120) => {
            let expected = format!("webhook-deliveries:{id}");
            let query = parse_bound_page(query, &expected)?;
            Some(Target::ListWebhookDeliveries {
                id: (*id).to_owned(),
                query,
            })
        }
        ["", "v1", "webhooks", id, "deliveries", delivery_id]
            if plain_id(id, 120) && plain_id(delivery_id, 120) && query.is_none() =>
        {
            Some(Target::GetWebhookDelivery {
                id: (*id).to_owned(),
                delivery_id: (*delivery_id).to_owned(),
            })
        }
        ["", "v1", "contacts"] => {
            let mut params = parse_query(query)?;
            let cursor = take_param(&mut params, "cursor").map(str::to_owned);
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let consent = match take_param(&mut params, "consent") {
                Some(raw) if matches!(raw, "unknown" | "subscribed" | "unsubscribed") => {
                    Some(raw.to_owned())
                }
                Some(_) => return None,
                None => None,
            };
            let suppressed = match take_param(&mut params, "suppressed") {
                Some(raw) => Some(parse_bool_str(raw)?),
                None => None,
            };
            let risky = match take_param(&mut params, "risky") {
                Some("true") => true,
                Some(_) => return None,
                None => false,
            };
            params
                .is_empty()
                .then_some(Target::ListContacts(ContactsQuery {
                    cursor,
                    limit,
                    consent,
                    suppressed,
                    risky,
                }))
        }
        ["", "v1", "contacts", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetContact((*id).to_owned()))
        }
        ["", "v1", "contacts", id, "consent"] if plain_id(id, 120) => {
            Some(Target::ListContactConsentEvents {
                id: (*id).to_owned(),
                query: parse_id_page(query)?,
            })
        }
        ["", "v1", "lists"] => {
            let mut params = parse_query(query)?;
            let cursor = take_param(&mut params, "cursor").map(str::to_owned);
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let counts = match take_param(&mut params, "counts") {
                Some(raw) => parse_bool_str(raw)?,
                None => true,
            };
            params
                .is_empty()
                .then_some(Target::ListContactLists(ListsQuery {
                    cursor,
                    limit,
                    counts,
                }))
        }
        ["", "v1", "lists", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetContactList((*id).to_owned()))
        }
        ["", "v1", "topics"] => {
            let mut params = parse_query(query)?;
            let cursor = take_param(&mut params, "cursor").map(str::to_owned);
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let archived = match take_param(&mut params, "archived") {
                Some(raw) => parse_bool_str(raw)?,
                None => false,
            };
            if let Some(raw) = take_param(&mut params, "counts")
                && raw != "false"
            {
                return None;
            }
            params.is_empty().then_some(Target::ListTopics(TopicsQuery {
                cursor,
                limit,
                archived,
            }))
        }
        ["", "v1", "segments"] => Some(Target::ListSegments(parse_id_page(query)?)),
        ["", "v1", "segments", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetSegment((*id).to_owned()))
        }
        ["", "v1", "template-assets", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetTemplateAsset((*id).to_owned()))
        }
        ["", "v1", "campaigns", id, "state"] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetCampaignState((*id).to_owned()))
        }
        ["", "v1", "billing"] if query.is_none() => Some(Target::GetBilling),
        ["", "v1", "billing", "usage"] => {
            let mut params = parse_query(query)?;
            let from = match take_param(&mut params, "from") {
                Some(raw) => Some(parse_calendar_date(raw)?),
                None => None,
            };
            let to = match take_param(&mut params, "to") {
                Some(raw) => Some(parse_calendar_date(raw)?),
                None => None,
            };
            let granularity = match take_param(&mut params, "granularity") {
                Some(raw) if matches!(raw, "hour" | "day" | "month") => raw.to_owned(),
                Some(_) => return None,
                None => "day".to_owned(),
            };
            let meter = match take_param(&mut params, "meter") {
                Some(raw)
                    if matches!(
                        raw,
                        "send"
                            | "receive"
                            | "omen"
                            | "decision"
                            | "storage"
                            | "byo_send"
                            | "byo_receive"
                    ) =>
                {
                    Some(raw.to_owned())
                }
                Some(_) => return None,
                None => None,
            };
            params
                .is_empty()
                .then_some(Target::GetBillingUsage(BillingUsageQuery {
                    from,
                    to,
                    granularity,
                    meter,
                }))
        }
        ["", "v1", "billing", "ledger"] => {
            let mut params = parse_query(query)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => {
                    if !(1..=19).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    Some(raw.parse::<i64>().ok()?)
                }
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 50,
            };
            params
                .is_empty()
                .then_some(Target::ListBillingLedger(BillingLedgerQuery {
                    cursor,
                    limit,
                }))
        }
        ["", "v1", "billing", "payments"] => {
            let mut params = parse_query(query)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(decode_pipe_cursor(raw)?),
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 50,
            };
            params
                .is_empty()
                .then_some(Target::ListBillingPayments(BillingPaymentsQuery {
                    cursor,
                    limit,
                }))
        }
        ["", "v1", "billing", "payments", id] if plain_id(id, 100) && query.is_none() => {
            Some(Target::GetBillingPayment((*id).to_owned()))
        }
        ["", "v1", "usage"] if query.is_none() => Some(Target::GetUsage),
        ["", "v1", "activity"] if query.is_none() => Some(Target::ListActivity),
        ["", "v1", "workspaces", "current", "invitations"] if query.is_none() => {
            Some(Target::ListWorkspaceInvitations)
        }
        ["", "v1", "workspaces", "current", "members"] if query.is_none() => {
            Some(Target::ListWorkspaceMembers)
        }
        ["", "v1", "api-keys"] => {
            let mut params = parse_query(query)?;
            let cursor = take_param(&mut params, "cursor").map(str::to_owned);
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let include_revoked = match take_param(&mut params, "includeRevoked") {
                Some(raw) => parse_bool_str(raw)?,
                None => true,
            };
            params
                .is_empty()
                .then_some(Target::ListApiKeys(ApiKeysQuery {
                    cursor,
                    limit,
                    include_revoked,
                }))
        }
        ["", "v1", "app-passwords"] if query.is_none() => Some(Target::ListAppPasswords),
        ["", "v1", "regions"] if query.is_none() => Some(Target::ListRegions),
        ["", "v1", "me"] if query.is_none() => Some(Target::GetCurrentIdentity),
        ["", "v1", "campaign-content-guide"] if query.is_none() => {
            Some(Target::GetCampaignContentGuide)
        }
        ["", "v1", "templates"] => {
            let mut params = parse_query(query)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(decode_template_cursor(raw)?),
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let archived = match take_param(&mut params, "archived") {
                Some(raw) => parse_bool_str(raw)?,
                None => false,
            };
            let published_only = match take_param(&mut params, "publishedOnly") {
                Some(raw) => parse_bool_str(raw)?,
                None => false,
            };
            params
                .is_empty()
                .then_some(Target::ListCampaignTemplates(TemplatesQuery {
                    cursor,
                    limit,
                    archived,
                    published_only,
                }))
        }
        ["", "v1", "templates", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetCampaignTemplate((*id).to_owned()))
        }
        ["", "v1", "newsletters"] => {
            let mut params = parse_query(query)?;
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => {
                    let parsed = decode_bound_cursor(raw)?;
                    if !is_hex24(&parsed.binding) {
                        return None;
                    }
                    Some(parsed)
                }
                None => None,
            };
            params
                .is_empty()
                .then_some(Target::ListNewsletters(NewslettersQuery { cursor, limit }))
        }
        ["", "v1", "contact-imports"] => Some(Target::ListContactImports(parse_id_page(query)?)),
        ["", "v1", "lists", id, "members"] if plain_id(id, 120) => Some(Target::ListListMembers {
            id: (*id).to_owned(),
            query: parse_contacts_query(query)?,
        }),
        ["", "v1", "metrics"] => {
            let mut params = parse_raw_query(query)?;
            let (from, from_ms) = match take_param(&mut params, "from") {
                Some(raw) => {
                    let (text, ms) = decode_uri_iso_utc(raw)?;
                    (Some(text), Some(ms))
                }
                None => (None, None),
            };
            let (to, to_ms) = match take_param(&mut params, "to") {
                Some(raw) => {
                    let (text, ms) = decode_uri_iso_utc(raw)?;
                    (Some(text), Some(ms))
                }
                None => (None, None),
            };
            let stream = match take_param(&mut params, "stream") {
                Some(raw) if matches!(raw, "transactional" | "marketing") => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let granularity = match take_param(&mut params, "granularity") {
                Some(raw) if matches!(raw, "day" | "hour" | "10m") => raw.to_owned(),
                Some(_) => return None,
                None => "day".to_owned(),
            };
            let (mut include_previous, mut include_streams) = (false, false);
            if let Some(raw) = take_param(&mut params, "include") {
                let decoded = decode_uri_commas(raw)?;
                if decoded.is_empty() {
                    return None;
                }
                for part in decoded.split(',') {
                    match part {
                        "previous" => include_previous = true,
                        "streams" => include_streams = true,
                        _ => return None,
                    }
                }
            }
            params
                .is_empty()
                .then_some(Target::GetMetrics(MetricsQuery {
                    from,
                    from_ms,
                    to,
                    to_ms,
                    stream,
                    granularity,
                    include_previous,
                    include_streams,
                }))
        }
        ["", "v1", "logs"] => {
            let mut params = parse_raw_query(query)?;
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(decode_log_cursor(raw)?),
                None => None,
            };
            let direction = match take_param(&mut params, "direction") {
                Some(raw) if matches!(raw, "all" | "sent" | "received") => raw.to_owned(),
                Some(_) => return None,
                None => "all".to_owned(),
            };
            let status = match take_param(&mut params, "status") {
                Some(raw) if is_valid_log_status(raw) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let kind = match take_param(&mut params, "kind") {
                Some(raw) if matches!(raw, "transactional" | "marketing") => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let campaign_id = match take_param(&mut params, "campaignId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let (from, from_ms) = match take_param(&mut params, "from") {
                Some(raw) => {
                    let (text, ms) = decode_uri_iso_utc(raw)?;
                    (Some(text), Some(ms))
                }
                None => (None, None),
            };
            let (to, to_ms) = match take_param(&mut params, "to") {
                Some(raw) => {
                    let (text, ms) = decode_uri_iso_utc(raw)?;
                    (Some(text), Some(ms))
                }
                None => (None, None),
            };
            if let Some(raw) = take_param(&mut params, "counts")
                && raw != "false"
            {
                return None;
            }
            if !params.is_empty() {
                return None;
            }
            // Mirror LogQuery Zod refinements (invalid combinations pass through to TS for exact 422).
            if let (Some(f), Some(t)) = (from_ms, to_ms)
                && f >= t
            {
                return None;
            }
            let only_received = matches!(status.as_deref(), Some("received" | "spam"));
            if direction == "received"
                && ((status.is_some() && !only_received) || kind.is_some() || campaign_id.is_some())
            {
                return None;
            }
            if only_received && (direction == "sent" || kind.is_some() || campaign_id.is_some()) {
                return None;
            }
            Some(Target::ListLogs(LogsQuery {
                cursor,
                limit,
                direction,
                status,
                kind,
                campaign_id,
                from,
                to,
            }))
        }
        // R3 (27)
        ["", "v1", "inbound", "policy"] if query.is_none() => Some(Target::GetInboundScanPolicy),
        ["", "v1", "inbound", "webhooks", id, "deliveries"] if plain_id(id, 120) => {
            let expected = format!("inbound-webhook-deliveries:{id}");
            let query = parse_bound_page(query, &expected)?;
            Some(Target::ListInboundWebhookDeliveries {
                id: (*id).to_owned(),
                query,
            })
        }
        ["", "v1", "inbound", "domains"] if query.is_none() => Some(Target::ListInboundDomains),
        ["", "v1", "inbound", "domains", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetInboundDomain((*id).to_owned()))
        }
        ["", "v1", "inbound", "domains", id, "hosts"] if plain_id(id, 120) && query.is_none() => {
            Some(Target::ListReceivingHosts((*id).to_owned()))
        }
        ["", "v1", "inbound", "domains", id, "subdomains"] if plain_id(id, 120) => {
            let mut params = parse_raw_query_max(query, 200)?;
            let status = match take_param(&mut params, "status") {
                Some(raw) if matches!(raw, "active" | "disabled" | "all") => raw.to_owned(),
                Some(_) => return None,
                None => "active".to_owned(),
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) if is_host_cursor(raw, 200) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            params.is_empty().then_some(Target::ListInboundSubdomains {
                id: (*id).to_owned(),
                query: InboundSubdomainsQuery {
                    status,
                    cursor,
                    limit,
                },
            })
        }
        [
            "",
            "v1",
            "inbound",
            "domains",
            id,
            "subdomains",
            subdomain_id,
        ] if plain_id(id, 120) && plain_id(subdomain_id, 120) && query.is_none() => {
            Some(Target::GetInboundSubdomain {
                id: (*id).to_owned(),
                subdomain_id: (*subdomain_id).to_owned(),
            })
        }
        ["", "v1", "inbound", "addresses"] => {
            let mut params = parse_raw_query_max(query, 253)?;
            let domain = match take_param(&mut params, "domain") {
                Some(raw)
                    if (1..=253).contains(&raw.len())
                        && raw
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') =>
                {
                    Some(raw.to_ascii_lowercase())
                }
                Some(_) => return None,
                None => None,
            };
            let origin = match take_param(&mut params, "origin") {
                Some(raw) if matches!(raw, "api" | "auto") => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let kind = match take_param(&mut params, "kind") {
                Some(raw) if matches!(raw, "address" | "inbox") => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let permanent = match take_param(&mut params, "permanent") {
                Some("true") => true,
                Some(_) => return None,
                None => false,
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) if plain_id(raw, 200) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            params
                .is_empty()
                .then_some(Target::ListInboundAddresses(InboundAddressesQuery {
                    domain,
                    origin,
                    kind,
                    permanent,
                    cursor,
                    limit,
                }))
        }
        ["", "v1", "inbound", "addresses", address_id]
            if plain_id(address_id, 120) && query.is_none() =>
        {
            Some(Target::GetInboundAddress((*address_id).to_owned()))
        }
        ["", "v1", "inboxes"] => {
            let mut params = parse_query(query)?;
            let kind_type = match take_param(&mut params, "type") {
                Some(raw) if matches!(raw, "ephemeral" | "sandbox" | "persistent") => {
                    Some(raw.to_owned())
                }
                Some(_) => return None,
                None => None,
            };
            let status = match take_param(&mut params, "status") {
                Some(raw) if matches!(raw, "active" | "expired" | "deleting") => {
                    Some(raw.to_owned())
                }
                Some(_) => return None,
                None => None,
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            params
                .is_empty()
                .then_some(Target::ListInboxes(InboxesQuery {
                    kind_type,
                    status,
                    cursor,
                    limit,
                }))
        }
        ["", "v1", "inboxes", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetInbox((*id).to_owned()))
        }
        ["", "v1", "inboxes", id, "folders"] if plain_id(id, 120) && query.is_none() => {
            Some(Target::ListInboxFolders((*id).to_owned()))
        }
        ["", "v1", "inboxes", id, "changes"] if plain_id(id, 120) => {
            let mut params = parse_query(query)?;
            let since_raw = take_param(&mut params, "since")?;
            let since = parse_canonical_u64(since_raw, 18)?;
            let since = i64::try_from(since).ok()?;
            params.is_empty().then_some(Target::GetInboxChanges {
                id: (*id).to_owned(),
                since,
            })
        }
        ["", "v1", "inbound", "threads"] => {
            let mut params = parse_raw_query_max(query, 300)?;
            let address_id = match take_param(&mut params, "addressId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let view = match take_param(&mut params, "view") {
                Some(raw)
                    if matches!(
                        raw,
                        "all" | "inbox" | "archive" | "starred" | "trash" | "spam"
                    ) =>
                {
                    raw.to_owned()
                }
                Some(_) => return None,
                None => "all".to_owned(),
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(decode_inbound_cursor(raw)?),
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            params
                .is_empty()
                .then_some(Target::ListInboundThreads(InboundThreadsQuery {
                    address_id,
                    view,
                    cursor,
                    limit,
                }))
        }
        ["", "v1", "inbound", "messages"] => {
            let mut params = parse_raw_query_max(query, 300)?;
            let address_id = match take_param(&mut params, "addressId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let include_delivery = match take_param(&mut params, "includeDelivery") {
                Some(raw) => parse_bool_str(raw)?,
                None => false,
            };
            let region = match take_param(&mut params, "region") {
                Some(raw) if plain_id(raw, 40) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let thread_id = match take_param(&mut params, "threadId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let direction = match take_param(&mut params, "direction") {
                Some(raw) if matches!(raw, "inbound" | "outbound") => raw.to_owned(),
                Some(_) => return None,
                None => "inbound".to_owned(),
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(decode_inbound_cursor(raw)?),
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            params
                .is_empty()
                .then_some(Target::ListInboundMessages(InboundMessagesQuery {
                    address_id,
                    include_delivery,
                    region,
                    thread_id,
                    direction,
                    cursor,
                    limit,
                }))
        }
        ["", "v1", "routing"] => match query {
            None => Some(Target::GetRouting {
                config_format: false,
            }),
            Some("format=config") => Some(Target::GetRouting {
                config_format: true,
            }),
            Some(_) => None,
        },
        ["", "v1", "routing", "routes"] => {
            let mut params = parse_raw_query_max(query, 320)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(decode_route_match_cursor(raw)?),
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 100,
            };
            params
                .is_empty()
                .then_some(Target::ListRoutes(IdPageQuery { cursor, limit }))
        }
        ["", "v1", "routing", "routes", id] if plain_id(id, 128) && query.is_none() => {
            Some(Target::GetRoute((*id).to_owned()))
        }
        ["", "v1", "routing", "audit"] => {
            let mut params = parse_raw_query_max(query, 240)?;
            let resource = match take_param(&mut params, "resource") {
                Some(raw) if plain_id(raw, 128) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let actor = match take_param(&mut params, "actor") {
                Some(raw) => Some(decode_colon_token(raw, 200, true)?),
                None => None,
            };
            let since = match take_param(&mut params, "since") {
                Some(raw) => Some(decode_uri_iso_utc(raw)?.0),
                None => None,
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => {
                    let decoded = decode_colon_token(raw, 200, false)?;
                    let (ver_str, res_id) = decoded.split_once(':')?;
                    if !(1..=9).contains(&ver_str.len())
                        || !ver_str.bytes().all(|b| b.is_ascii_digit())
                        || res_id.is_empty()
                        || !res_id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    {
                        return None;
                    }
                    let ver: i32 = ver_str.parse().ok()?;
                    Some((ver, res_id.to_owned()))
                }
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 50,
            };
            params
                .is_empty()
                .then_some(Target::GetRoutingAudit(RoutingAuditQuery {
                    resource,
                    actor,
                    since,
                    cursor,
                    limit,
                }))
        }
        ["", "v1", "routing", "versions"] => {
            let mut params = parse_query(query)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(i32::try_from(parse_canonical_u64(raw, 9)?).ok()?),
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 50,
            };
            params
                .is_empty()
                .then_some(Target::ListRoutingVersions(IntCursorPageQuery {
                    cursor,
                    limit,
                }))
        }
        ["", "v1", "routing", "versions", v] => {
            let version = i32::try_from(parse_canonical_u64(v, 9)?).ok()?;
            let mut params = parse_query(query)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => i32::try_from(parse_canonical_u64(raw, 5)?).ok()?,
                None => 0,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 50,
            };
            params.is_empty().then_some(Target::GetRoutingVersion {
                version,
                query: RoutingVersionQuery { cursor, limit },
            })
        }
        ["", "v1", "rules"] => {
            let mut params = parse_query(query)?;
            let version = match take_param(&mut params, "version") {
                Some(raw) => Some(parse_positive_i32(raw)?),
                None => None,
            };
            params.is_empty().then_some(Target::GetRules { version })
        }
        ["", "v1", "rules", "scripts", key] if is_rule_key(key) && query.is_none() => {
            Some(Target::GetRule((*key).to_owned()))
        }
        ["", "v1", "rules", "history"] => {
            let mut params = parse_query(query)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(parse_positive_i32(raw)?),
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            params
                .is_empty()
                .then_some(Target::ListRuleVersions(IntCursorPageQuery {
                    cursor,
                    limit,
                }))
        }
        ["", "v1", "rules", "recipes"] if query.is_none() => Some(Target::ListRuleRecipes),
        ["", "v1", "rules", "templates"] if query.is_none() => Some(Target::ListRuleTemplates),
        ["", "v1", "rules", "typings"] if query.is_none() => Some(Target::GetRuleTypings),
        // R4 authenticated (17)
        ["", "v1", "webhooks"] => Some(Target::ListWebhooks(parse_id_page(query)?)),
        ["", "v1", "webhooks", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetWebhook((*id).to_owned()))
        }
        ["", "v1", "inbound", "webhooks"] => {
            let mut params = parse_raw_query(query)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) if plain_id(raw, 200) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 100,
            };
            let address_id = match take_param(&mut params, "addressId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let event_type = match take_param(&mut params, "eventType") {
                Some(raw) if is_inbound_event_type(raw) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            params
                .is_empty()
                .then_some(Target::ListInboundWebhooks(InboundWebhooksQuery {
                    cursor,
                    limit,
                    address_id,
                    event_type,
                }))
        }
        ["", "v1", "inbound", "webhooks", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetInboundWebhook((*id).to_owned()))
        }
        ["", "v1", "endpoints"] => {
            let mut params = parse_query(query)?;
            let kind = match take_param(&mut params, "type") {
                Some(raw) if matches!(raw, "slack" | "discord" | "webhook" | "forward") => {
                    Some(raw.to_owned())
                }
                Some(_) => return None,
                None => None,
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) if plain_id(raw, 64) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit_range(raw, 1, 200)?,
                None => 100,
            };
            params
                .is_empty()
                .then_some(Target::ListEndpoints(EndpointsQuery {
                    kind,
                    cursor,
                    limit,
                }))
        }
        ["", "v1", "endpoints", name] if is_rule_key(name) && query.is_none() => {
            Some(Target::GetEndpoint((*name).to_owned()))
        }
        ["", "v1", "endpoints", name, "reply-forwarding"]
            if is_rule_key(name) && query.is_none() =>
        {
            Some(Target::GetEndpointReplyForwarding((*name).to_owned()))
        }
        ["", "v1", "domains"] => {
            let mut params = parse_query(query)?;
            let cursor = take_param(&mut params, "cursor").map(str::to_owned);
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit_range(raw, 1, 10)?,
                None => 5,
            };
            if let Some(raw) = take_param(&mut params, "refresh") {
                parse_bool_str(raw)?;
            }
            params
                .is_empty()
                .then_some(Target::ListDomains(DomainsQuery { cursor, limit }))
        }
        ["", "v1", "domains", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetDomain((*id).to_owned()))
        }
        ["", "v1", "overview", "setup"] if query.is_none() => Some(Target::GetOverviewSetup),
        ["", "v1", "campaigns"] => {
            let mut params = parse_query(query)?;
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => {
                    let parsed = decode_bound_cursor(raw)?;
                    if !is_hex24(&parsed.binding) {
                        return None;
                    }
                    Some(parsed)
                }
                None => None,
            };
            let archived = match take_param(&mut params, "archived") {
                Some(raw) => parse_bool_str(raw)?,
                None => false,
            };
            let state = match take_param(&mut params, "state") {
                Some(raw) if is_campaign_state(raw) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let newsletter = match take_param(&mut params, "newsletter") {
                Some(raw) => Some(parse_bool_str(raw)?),
                None => None,
            };
            params
                .is_empty()
                .then_some(Target::ListCampaigns(CampaignsQuery {
                    cursor,
                    limit,
                    archived,
                    state,
                    newsletter,
                }))
        }
        ["", "v1", "campaigns", id, "stats"] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetCampaignStats((*id).to_owned()))
        }
        ["", "v1", "contact-imports", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetContactImport((*id).to_owned()))
        }
        ["", "v1", "inboxes", id, "app-passwords"] if plain_id(id, 120) && query.is_none() => {
            Some(Target::ListInboxAppPasswords((*id).to_owned()))
        }
        ["", "v1", "inbound", "events"] => {
            let mut params = parse_raw_query_max(query, 4000)?;
            if let Some(raw) = take_param(&mut params, "wait")
                && raw != "0"
            {
                return None;
            }
            let after = match take_param(&mut params, "after") {
                Some(raw) => {
                    let parsed = parse_canonical_u64(raw, 19)?;
                    if parsed > 9_007_199_254_740_991 {
                        return None;
                    }
                    Some(parsed as i64)
                }
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let types = match take_param(&mut params, "types") {
                Some(raw) => {
                    let decoded = decode_comma_tokens(raw, 400, |b| {
                        b.is_ascii_lowercase() || b == b'.' || b == b'_'
                    })?;
                    let mut list = Vec::new();
                    for tok in decoded.split(',') {
                        if !is_inbound_event_type(tok) {
                            return None;
                        }
                        list.push(tok.to_owned());
                    }
                    Some(list)
                }
                None => None,
            };
            let single_id = take_param(&mut params, "addressId");
            let multi_ids = take_param(&mut params, "addressIds");
            let address_ids = match (single_id, multi_ids) {
                (Some(_), Some(_)) => return None,
                (Some(raw), None) if plain_id(raw, 120) => Some(vec![raw.to_owned()]),
                (Some(_), None) => return None,
                (None, Some(raw)) => {
                    let decoded = decode_comma_tokens(raw, 4000, |b| {
                        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                    })?;
                    let mut list = Vec::new();
                    for tok in decoded.split(',') {
                        if !plain_id(tok, 120) {
                            return None;
                        }
                        list.push(tok.to_owned());
                    }
                    Some(list)
                }
                (None, None) => None,
            };
            params
                .is_empty()
                .then_some(Target::ListInboundEvents(InboundEventsQuery {
                    after,
                    types,
                    limit,
                    address_ids,
                }))
        }
        ["", "v1", "rules", "version"] => {
            let mut params = parse_query(query)?;
            let after = match take_param(&mut params, "after") {
                Some(raw) => {
                    let parsed = parse_canonical_u64(raw, 10)?;
                    let v = i32::try_from(parsed).ok()?;
                    Some(v)
                }
                None => None,
            };
            let endpoints = match take_param(&mut params, "endpoints") {
                Some(raw) => Some(parse_canonical_u64(raw, 19)?),
                None => None,
            };
            let wait = match take_param(&mut params, "wait") {
                Some(raw) => {
                    let parsed = parse_canonical_u64(raw, 2)?;
                    if parsed > 25 {
                        return None;
                    }
                    parsed
                }
                None => 25,
            };
            if (after.is_some() || endpoints.is_some()) && wait != 0 {
                return None;
            }
            params
                .is_empty()
                .then_some(Target::GetRuleVersion(RuleVersionQuery {
                    after,
                    endpoints,
                }))
        }
        ["", "v1", "sender-score"] if query.is_none() => Some(Target::GetSenderScore),
        ["", "v1", "campaigns", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetCampaign((*id).to_owned()))
        }
        ["", "v1", "campaigns", id, "audience"] if plain_id(id, 120) => {
            let mut params = parse_query(query)?;
            if let Some(raw) = take_param(&mut params, "readiness")
                && raw != "false"
            {
                return None;
            }
            params
                .is_empty()
                .then_some(Target::PreviewCampaignAudience {
                    id: (*id).to_owned(),
                    query: CampaignAudienceQuery {},
                })
        }
        ["", "v1", "newsletters", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetNewsletter((*id).to_owned()))
        }
        ["", "v1", "emails", id, "detail"] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetEmailDetail((*id).to_owned()))
        }
        ["", "v1", "webhooks", id, "secret"] if plain_id(id, 120) && query.is_none() => {
            Some(Target::RevealWebhookSecret((*id).to_owned()))
        }
        ["", "v1", "inbound", "endpoints"] => {
            let mut params = parse_query(query)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) if !raw.is_empty() && raw.len() <= 400 => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 50,
            };
            let address_id = match take_param(&mut params, "addressId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            params
                .is_empty()
                .then_some(Target::ListInboundEndpoints(InboundEndpointsQuery {
                    cursor,
                    limit,
                    address_id,
                }))
        }
        ["", "v1", "inboxes", id, "messages"] if plain_id(id, 120) => {
            let mut params = parse_query(query)?;
            let after_raw = take_param(&mut params, "after");
            let cursor_raw = take_param(&mut params, "cursor");
            let check_seq =
                |s: &str| (1..=18).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
            if let Some(a) = after_raw
                && !check_seq(a)
            {
                return None;
            }
            if let Some(c) = cursor_raw
                && !check_seq(c)
            {
                return None;
            }
            if let (Some(a), Some(c)) = (after_raw, cursor_raw)
                && a != c
            {
                return None;
            }
            let chosen = after_raw.or(cursor_raw).unwrap_or("0");
            let after: i64 = chosen.parse().ok()?;
            if let Some(wait_raw) = take_param(&mut params, "wait") {
                let w = parse_canonical_u64(wait_raw, 2)?;
                if w != 0 {
                    return None;
                }
            }
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let folder = match take_param(&mut params, "folder") {
                Some(raw) if crate::writes::is_folder_role(raw) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let flagged = match take_param(&mut params, "flagged") {
                Some(raw) => Some(parse_bool_str(raw)?),
                None => None,
            };
            let unread = match take_param(&mut params, "unread") {
                Some(raw) => Some(parse_bool_str(raw)?),
                None => None,
            };
            let include_held = match take_param(&mut params, "include") {
                Some("held") => true,
                Some(_) => return None,
                None => false,
            };
            params.is_empty().then_some(Target::ListInboxMessages {
                id: (*id).to_owned(),
                query: InboxMessagesQuery {
                    after,
                    after_text: chosen.to_owned(),
                    limit,
                    folder,
                    flagged,
                    unread,
                    include_held,
                },
            })
        }
        ["", "v1", "inbound", "threads", thread_id] if plain_id(thread_id, 120) => {
            let mut params = parse_query(query)?;
            let address_id = match take_param(&mut params, "addressId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(decode_inbound_cursor(raw)?),
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            params.is_empty().then_some(Target::GetInboundThread {
                thread_id: (*thread_id).to_owned(),
                query: InboundThreadQuery {
                    address_id,
                    cursor,
                    limit,
                },
            })
        }
        ["", "v1", "inbound", "overview"] => {
            Some(Target::GetInboundOverview(parse_overview_query(query)?))
        }
        ["", "v1", "emails", id, "content"] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetEmailContent((*id).to_owned()))
        }
        ["", "v1", "inbound", "messages", message_id] if plain_id(message_id, 120) => {
            let mut params = parse_query(query)?;
            let address_id = match take_param(&mut params, "addressId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            if let Some(raw) = take_param(&mut params, "includeDelivery")
                && raw != "false"
            {
                return None;
            }
            if let Some(raw) = take_param(&mut params, "includeHtml")
                && raw != "false"
            {
                return None;
            }
            if let Some(raw) = take_param(&mut params, "includeThread")
                && raw != "false"
            {
                return None;
            }
            let include_authentication = match take_param(&mut params, "includeAuthentication") {
                Some(raw) => parse_bool_str(raw)?,
                None => false,
            };
            params.is_empty().then_some(Target::GetInboundMessage {
                message_id: (*message_id).to_owned(),
                query: InboundMessageQuery {
                    address_id,
                    include_authentication,
                },
            })
        }
        ["", "v1", "inboxes", id, "messages", message_id]
            if plain_id(id, 120) && plain_id(message_id, 120) =>
        {
            let mut params = parse_query(query)?;
            if let Some(raw) = take_param(&mut params, "includeHtml")
                && raw != "false"
            {
                return None;
            }
            params.is_empty().then_some(Target::GetInboxMessage {
                id: (*id).to_owned(),
                message_id: (*message_id).to_owned(),
                query: InboxMessageQuery {},
            })
        }
        ["", "v1", "settings", "ses"] => {
            let mut params = parse_query(query)?;
            let region = match take_param(&mut params, "region") {
                Some(raw) if crate::writes::is_region_name(raw) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            params
                .is_empty()
                .then_some(Target::GetSesSettings { region })
        }
        ["", "v1", "attachments", id, "content"] if query.is_none() && plain_id(id, 120) => {
            Some(Target::GetAttachmentContent((*id).to_owned()))
        }
        ["", "v1", "template-assets", id, "content"] if query.is_none() && plain_id(id, 120) => {
            Some(Target::GetTemplateAssetContent((*id).to_owned()))
        }
        [
            "",
            "v1",
            "inbound",
            "messages",
            message_id,
            "attachments",
            attachment_id,
        ] if plain_id(message_id, 120) && plain_id(attachment_id, 120) => {
            let mut params = parse_query(query)?;
            let address_id = match take_param(&mut params, "addressId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            params.is_empty().then_some(Target::GetInboundAttachment {
                message_id: (*message_id).to_owned(),
                attachment_id: (*attachment_id).to_owned(),
                address_id,
            })
        }
        [
            "",
            "v1",
            "inbound",
            "messages",
            message_id,
            "parts",
            attachment_id,
        ] if plain_id(message_id, 120) && plain_id(attachment_id, 120) => {
            let mut params = parse_query(query)?;
            let address_id = match take_param(&mut params, "addressId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            params
                .is_empty()
                .then_some(Target::DownloadInboundAttachment {
                    message_id: (*message_id).to_owned(),
                    attachment_id: (*attachment_id).to_owned(),
                    address_id,
                })
        }
        [
            "",
            "v1",
            "inboxes",
            id,
            "messages",
            message_id,
            "attachments",
            attachment_id,
        ] if query.is_none()
            && plain_id(id, 120)
            && plain_id(message_id, 120)
            && plain_id(attachment_id, 120) =>
        {
            Some(Target::GetInboxAttachment {
                id: (*id).to_owned(),
                message_id: (*message_id).to_owned(),
                attachment_id: (*attachment_id).to_owned(),
            })
        }
        ["", "v1", "templates", id, "preview"] if plain_id(id, 120) => {
            let mut params = parse_query(query)?;
            let published = match take_param(&mut params, "published") {
                None | Some("false") => false,
                Some("true") => true,
                Some(_) => return None,
            };
            params
                .is_empty()
                .then_some(Target::PreviewCampaignTemplate {
                    id: (*id).to_owned(),
                    published,
                })
        }
        ["", "v1", "campaigns", id, "preview"] if query.is_none() && plain_id(id, 120) => {
            Some(Target::PreviewCampaign((*id).to_owned()))
        }
        ["", "v1", "campaigns", id, "preview-image"] if query.is_none() && plain_id(id, 120) => {
            Some(Target::RenderCampaignPreviewImage((*id).to_owned()))
        }
        ["", "v1", "templates", id, "preview-image"] if plain_id(id, 120) => {
            let mut params = parse_query(query)?;
            let published = match take_param(&mut params, "published") {
                None | Some("false") => false,
                Some("true") => true,
                Some(_) => return None,
            };
            params
                .is_empty()
                .then_some(Target::RenderCampaignTemplatePreviewImage {
                    id: (*id).to_owned(),
                    published,
                })
        }
        ["", "v1", "regions", region, "discovery"] if crate::writes::is_region_name(region) => {
            let mut params = parse_query(query)?;
            let refresh = match take_param(&mut params, "refresh") {
                None | Some("false") => false,
                Some("true") => true,
                Some(_) => return None,
            };
            params.is_empty().then_some(Target::DiscoverRegion {
                region: (*region).to_owned(),
                refresh,
            })
        }
        _ => None,
    }
}

fn plain_return_token(value: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn plain_return_error(value: &str) -> bool {
    value.len() <= 128
        && value
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'%' | b'+' | b'&' | b'='))
}

fn parse_return_query(query: Option<&str>) -> Option<(Option<String>, Option<String>)> {
    let Some(raw) = query else {
        return Some((None, None));
    };
    if raw.is_empty() {
        return None;
    }
    let mut state: Option<String> = None;
    let mut error: Option<String> = None;
    for part in raw.split('&') {
        let (key, value) = part.split_once('=')?;
        match key {
            "state" if state.is_none() && (value.is_empty() || plain_return_token(value, 1600)) => {
                state = Some(value.to_owned());
            }
            "error" if error.is_none() && plain_return_error(value) => {
                error = Some(value.to_owned());
            }
            _ => return None,
        }
    }
    Some((state, error))
}

/// Positive grammar for unauthenticated / cookie-authenticated canonical GET read routes.
pub(crate) fn match_public_route(
    path: &str,
    query: Option<&str>,
    host: &str,
    accept: Option<&str>,
) -> Option<PublicTarget> {
    let segments: Vec<&str> = path.split('/').collect();
    match segments.as_slice() {
        ["", "v1", "public", "stats"] if query.is_none() => Some(PublicTarget::GetPublicStats),
        ["", "unsubscribe", token] if query.is_none() => {
            let hex = token.strip_prefix("u_")?;
            if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return None;
            }
            let hostname = host.split_once(':').map_or(host, |(h, _)| h);
            let hostname = hostname.trim_end_matches('.').to_ascii_lowercase();
            Some(PublicTarget::UnsubscribeByLink {
                token: (*token).to_owned(),
                host: hostname,
                wants_html: accept.is_some_and(accepts_html),
            })
        }
        ["", "v1", "domains", id, "dns-setup", "return", token]
            if plain_id(id, 120) && plain_return_token(token, 1600) =>
        {
            let (state, error) = parse_return_query(query)?;
            Some(PublicTarget::CompleteDomainDnsSetup {
                id: (*id).to_owned(),
                token: (*token).to_owned(),
                state,
                error,
                cookie: None,
                has_authorization: false,
            })
        }
        _ => None,
    }
}

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    target: Target,
    cancelled: oneshot::Receiver<()>,
    audit: &crate::writes::AuditMeta,
) -> Read {
    match target {
        Target::ListEmails(query) => emails::list_emails(db, settings, key_hash, &query).await,
        Target::ListEmailEvents { id, query } => {
            emails::list_email_events(db, settings, key_hash, &id, &query).await
        }
        Target::GetAttachment(id) => emails::get_attachment(db, settings, key_hash, &id).await,
        Target::GetWorkspaceSettings => {
            domains_infra::get_workspace_settings(db, settings, key_hash).await
        }
        Target::ListAgentTokens(query) => {
            domains_infra::list_agent_tokens(db, settings, key_hash, &query).await
        }
        Target::ListApiKeyChanges { id, query } => {
            domains_infra::list_api_key_changes(db, settings, key_hash, &id, &query).await
        }
        Target::ListWebhookDeliveries { id, query } => {
            domains_infra::list_webhook_deliveries(db, settings, key_hash, &id, &query).await
        }
        Target::GetWebhookDelivery { id, delivery_id } => {
            domains_infra::get_webhook_delivery(db, settings, key_hash, &id, &delivery_id).await
        }
        Target::ListContacts(query) => {
            audience_campaigns::list_contacts(db, settings, key_hash, &query).await
        }
        Target::GetContact(id) => {
            audience_campaigns::get_contact(db, settings, key_hash, &id).await
        }
        Target::ListContactConsentEvents { id, query } => {
            audience_campaigns::list_contact_consent_events(db, settings, key_hash, &id, &query)
                .await
        }
        Target::ListContactLists(query) => {
            audience_campaigns::list_contact_lists(db, settings, key_hash, &query).await
        }
        Target::GetContactList(id) => {
            audience_campaigns::get_contact_list(db, settings, key_hash, &id).await
        }
        Target::ListTopics(query) => {
            audience_campaigns::list_topics(db, settings, key_hash, &query).await
        }
        Target::ListSegments(query) => {
            audience_campaigns::list_segments(db, settings, key_hash, &query).await
        }
        Target::GetSegment(id) => {
            audience_campaigns::get_segment(db, settings, key_hash, &id).await
        }
        Target::GetTemplateAsset(id) => {
            audience_campaigns::get_template_asset(db, settings, key_hash, &id).await
        }
        Target::GetCampaignState(id) => {
            audience_campaigns::get_campaign_state(db, settings, key_hash, &id).await
        }
        Target::GetBilling => billing_usage::get_billing(db, settings, key_hash).await,
        Target::GetBillingUsage(query) => {
            billing_usage::get_billing_usage(db, settings, key_hash, &query).await
        }
        Target::ListBillingLedger(query) => {
            billing_usage::list_billing_ledger(db, settings, key_hash, &query).await
        }
        Target::ListBillingPayments(query) => {
            billing_usage::list_billing_payments(db, settings, key_hash, &query).await
        }
        Target::GetBillingPayment(id) => {
            billing_usage::get_billing_payment(db, settings, key_hash, &id).await
        }
        Target::GetUsage => billing_usage::get_usage(db, settings, key_hash).await,
        Target::ListActivity => workspace_identity::list_activity(db, settings, key_hash).await,
        Target::ListWorkspaceInvitations => {
            workspace_identity::list_workspace_invitations(db, settings, key_hash).await
        }
        Target::ListWorkspaceMembers => {
            workspace_identity::list_workspace_members(db, settings, key_hash).await
        }
        Target::ListApiKeys(query) => {
            workspace_identity::list_api_keys(db, settings, key_hash, &query).await
        }
        Target::ListAppPasswords => {
            workspace_identity::list_app_passwords(db, settings, key_hash).await
        }
        Target::ListRegions => workspace_identity::list_regions(db, settings, key_hash).await,
        Target::GetCurrentIdentity => {
            workspace_identity::get_current_identity(db, settings, key_hash).await
        }
        Target::GetCampaignContentGuide => {
            content_analytics::get_campaign_content_guide(db, settings, key_hash).await
        }
        Target::ListCampaignTemplates(query) => {
            content_analytics::list_campaign_templates(db, settings, key_hash, &query).await
        }
        Target::GetCampaignTemplate(id) => {
            content_analytics::get_campaign_template(db, settings, key_hash, &id).await
        }
        Target::ListNewsletters(query) => {
            content_analytics::list_newsletters(db, settings, key_hash, &query).await
        }
        Target::ListContactImports(query) => {
            content_analytics::list_contact_imports(db, settings, key_hash, &query).await
        }
        Target::ListListMembers { id, query } => {
            content_analytics::list_list_members(db, settings, key_hash, &id, &query).await
        }
        Target::GetMetrics(query) => {
            content_analytics::get_metrics(db, settings, key_hash, &query).await
        }
        Target::ListLogs(query) => {
            content_analytics::list_logs(db, settings, key_hash, &query).await
        }
        Target::GetInboundScanPolicy => {
            inbound_domains::get_inbound_scan_policy(db, settings, key_hash).await
        }
        Target::ListInboundWebhookDeliveries { id, query } => {
            inbound_domains::list_inbound_webhook_deliveries(db, settings, key_hash, &id, &query)
                .await
        }
        Target::ListInboundDomains => {
            inbound_domains::list_inbound_domains(db, settings, key_hash).await
        }
        Target::GetInboundDomain(id) => {
            inbound_domains::get_inbound_domain(db, settings, key_hash, &id).await
        }
        Target::ListReceivingHosts(id) => {
            inbound_domains::list_receiving_hosts(db, settings, key_hash, &id).await
        }
        Target::ListInboundSubdomains { id, query } => {
            inbound_domains::list_inbound_subdomains(db, settings, key_hash, &id, &query).await
        }
        Target::GetInboundSubdomain { id, subdomain_id } => {
            inbound_domains::get_inbound_subdomain(db, settings, key_hash, &id, &subdomain_id).await
        }
        Target::ListInboundAddresses(query) => {
            inbound_domains::list_inbound_addresses(db, settings, key_hash, &query).await
        }
        Target::GetInboundAddress(address_id) => {
            inbound_domains::get_inbound_address(db, settings, key_hash, &address_id).await
        }
        Target::ListInboxes(query) => {
            inboxes_messages::list_inboxes(db, settings, key_hash, &query).await
        }
        Target::GetInbox(id) => inboxes_messages::get_inbox(db, settings, key_hash, &id).await,
        Target::ListInboxFolders(id) => {
            inboxes_messages::list_inbox_folders(db, settings, key_hash, &id).await
        }
        Target::GetInboxChanges { id, since } => {
            inboxes_messages::get_inbox_changes(db, settings, key_hash, &id, since).await
        }
        Target::ListInboundThreads(query) => {
            inboxes_messages::list_inbound_threads(db, settings, key_hash, &query).await
        }
        Target::ListInboundMessages(query) => {
            inboxes_messages::list_inbound_messages(db, settings, key_hash, &query).await
        }
        Target::GetRouting { config_format } => {
            routing_rules::get_routing(db, settings, key_hash, config_format).await
        }
        Target::ListRoutes(query) => {
            routing_rules::list_routes(db, settings, key_hash, &query).await
        }
        Target::GetRoute(id) => routing_rules::get_route(db, settings, key_hash, &id).await,
        Target::GetRoutingAudit(query) => {
            routing_rules::get_routing_audit(db, settings, key_hash, &query).await
        }
        Target::ListRoutingVersions(query) => {
            routing_rules::list_routing_versions(db, settings, key_hash, &query).await
        }
        Target::GetRoutingVersion { version, query } => {
            routing_rules::get_routing_version(db, settings, key_hash, version, &query).await
        }
        Target::GetRules { version } => {
            routing_rules::get_rules(db, settings, key_hash, version).await
        }
        Target::GetRule(key) => routing_rules::get_rule(db, settings, key_hash, &key).await,
        Target::ListRuleVersions(query) => {
            routing_rules::list_rule_versions(db, settings, key_hash, &query).await
        }
        Target::ListRuleRecipes => routing_rules::list_rule_recipes(db, settings, key_hash).await,
        Target::ListRuleTemplates => {
            routing_rules::list_rule_templates(db, settings, key_hash).await
        }
        Target::GetRuleTypings => routing_rules::get_rule_typings(db, settings, key_hash).await,
        Target::ListWebhooks(query) => {
            webhooks_endpoints::list_webhooks(db, settings, key_hash, &query).await
        }
        Target::GetWebhook(id) => {
            webhooks_endpoints::get_webhook(db, settings, key_hash, &id).await
        }
        Target::ListInboundWebhooks(query) => {
            webhooks_endpoints::list_inbound_webhooks(db, settings, key_hash, &query).await
        }
        Target::GetInboundWebhook(id) => {
            webhooks_endpoints::get_inbound_webhook(db, settings, key_hash, &id).await
        }
        Target::ListEndpoints(query) => {
            webhooks_endpoints::list_endpoints(db, settings, key_hash, &query).await
        }
        Target::GetEndpoint(name) => {
            webhooks_endpoints::get_endpoint(db, settings, key_hash, &name).await
        }
        Target::GetEndpointReplyForwarding(name) => {
            webhooks_endpoints::get_endpoint_reply_forwarding(db, settings, key_hash, &name).await
        }
        Target::ListDomains(query) => {
            domains_campaigns::list_domains(db, settings, key_hash, &query).await
        }
        Target::GetDomain(id) => domains_campaigns::get_domain(db, settings, key_hash, &id).await,
        Target::GetOverviewSetup => {
            domains_campaigns::get_overview_setup(db, settings, key_hash).await
        }
        Target::ListCampaigns(query) => {
            domains_campaigns::list_campaigns(db, settings, key_hash, &query).await
        }
        Target::GetCampaignStats(id) => {
            domains_campaigns::get_campaign_stats(db, settings, key_hash, &id).await
        }
        Target::GetContactImport(id) => {
            domains_campaigns::get_contact_import(db, settings, shared, key_hash, &id, cancelled)
                .await
        }
        Target::ListInboxAppPasswords(id) => {
            public_polling::list_inbox_app_passwords(db, settings, key_hash, &id).await
        }
        Target::ListInboundEvents(query) => {
            public_polling::list_inbound_events(db, settings, key_hash, &query).await
        }
        Target::GetRuleVersion(query) => {
            public_polling::get_rule_version(db, settings, key_hash, &query).await
        }
        Target::GetSenderScore => public_polling::get_sender_score(db, settings, key_hash).await,
        Target::GetCampaign(id) => remaining_pg::get_campaign(db, settings, key_hash, &id).await,
        Target::GetNewsletter(id) => {
            remaining_pg::get_newsletter(db, settings, key_hash, &id).await
        }
        Target::ListInboundEndpoints(query) => {
            remaining_pg::list_inbound_endpoints(db, settings, key_hash, &query).await
        }
        Target::ListInboxMessages { id, query } => {
            remaining_pg::list_inbox_messages(db, settings, key_hash, &id, &query).await
        }
        Target::GetInboundThread { thread_id, query } => {
            remaining_pg::get_inbound_thread(db, settings, key_hash, &thread_id, &query).await
        }
        Target::GetEmailDetail(id) => {
            remaining_pg::get_email_detail(db, settings, key_hash, &id).await
        }
        Target::RevealWebhookSecret(id) => {
            remaining_pg::reveal_webhook_secret(db, settings, key_hash, &id, audit).await
        }
        Target::PreviewCampaignAudience { id, query } => {
            remaining_pg::preview_campaign_audience(db, settings, key_hash, &id, &query).await
        }
        Target::GetInboundOverview(query) => {
            remaining_r5d::get_inbound_overview(db, settings, key_hash, &query).await
        }
        Target::GetEmailContent(id) => {
            remaining_r5d::get_email_content(db, settings, key_hash, &id).await
        }
        Target::GetInboundMessage { message_id, query } => {
            remaining_r5d::get_inbound_message(db, settings, key_hash, &message_id, &query).await
        }
        Target::GetInboxMessage {
            id,
            message_id,
            query,
        } => {
            remaining_r5d::get_inbox_message(db, settings, key_hash, &id, &message_id, &query).await
        }
        Target::GetSesSettings { region } => {
            crate::writes::aws_ses_domains::get_ses_settings(
                db,
                settings,
                key_hash,
                region.as_deref(),
            )
            .await
        }
        Target::GetAttachmentContent(id) => {
            storage_r6a::get_attachment_content(db, settings, key_hash, &id).await
        }
        Target::GetTemplateAssetContent(id) => {
            storage_r6a::get_template_asset_content(db, settings, key_hash, &id).await
        }
        Target::GetInboundAttachment {
            message_id,
            attachment_id,
            address_id,
        } => {
            storage_r6a::get_inbound_attachment(
                db,
                settings,
                key_hash,
                &message_id,
                &attachment_id,
                address_id.as_deref(),
            )
            .await
        }
        Target::DownloadInboundAttachment {
            message_id,
            attachment_id,
            address_id,
        } => {
            storage_r6a::download_inbound_attachment(
                db,
                settings,
                key_hash,
                &message_id,
                &attachment_id,
                address_id.as_deref(),
            )
            .await
        }
        Target::GetInboxAttachment {
            id,
            message_id,
            attachment_id,
        } => {
            storage_r6a::get_inbox_attachment(
                db,
                settings,
                key_hash,
                &id,
                &message_id,
                &attachment_id,
            )
            .await
        }
        Target::PreviewCampaignTemplate { id, published } => {
            previews_r6b::preview_campaign_template(db, settings, key_hash, &id, published).await
        }
        Target::PreviewCampaign(id) => {
            previews_r6b::preview_campaign(db, settings, key_hash, &id).await
        }
        Target::DiscoverRegion { region, refresh } => {
            crate::writes::sns_aws_r6b::discover_region(db, settings, key_hash, &region, refresh)
                .await
        }
        Target::RenderCampaignPreviewImage(id) => {
            preview_images_r7::render_campaign_preview_image(db, settings, shared, key_hash, &id)
                .await
        }
        Target::RenderCampaignTemplatePreviewImage { id, published } => {
            preview_images_r7::render_campaign_template_preview_image(
                db, settings, shared, key_hash, &id, published,
            )
            .await
        }
    }
}

pub(crate) async fn execute_public(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    target: PublicTarget,
) -> Read {
    match target {
        PublicTarget::GetPublicStats => {
            public_polling::get_public_stats(db, settings, shared).await
        }
        PublicTarget::UnsubscribeByLink {
            token,
            host,
            wants_html,
        } => public_polling::unsubscribe_by_link(db, settings, &token, &host, wants_html).await,
        PublicTarget::CompleteDomainDnsSetup {
            id,
            token,
            state,
            error,
            cookie,
            has_authorization,
        } => {
            crate::writes::sns_aws_r6b::complete_domain_dns_setup(
                db,
                settings,
                &id,
                &token,
                state.as_deref(),
                error.as_deref(),
                cookie.as_deref(),
                has_authorization,
            )
            .await
        }
    }
}

/// Runs a `read_statement!`, verifies the API key and budget charge, fails closed on sender/grant
/// mismatch, and invokes `render` once the key is accepted and charged.
pub(crate) async fn run<F>(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    statement: &Statement,
    extra: &[&(dyn ToSql + Sync)],
    render: F,
) -> Read
where
    F: FnOnce(&KeyRow, &Row) -> Result<String, Failure>,
{
    run_with_etag(db, settings, key_hash, statement, extra, |key, row| {
        render(key, row).map(|body| (body, None))
    })
    .await
}

/// Runs a `read_statement_gated!`: returns `Read::Unowned` **uncharged** when `_r5c_owned` is
/// false (or when the key is sender-bound/grant-backed), while still refusing invalid, expired,
/// revoked, or over-budget keys.
pub(crate) async fn run_gated<F>(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    statement: &Statement,
    extra: &[&(dyn ToSql + Sync)],
    render: F,
) -> Read
where
    F: FnOnce(&KeyRow, &Row) -> Result<String, Failure>,
{
    let clock_iso = clock::now_iso();
    let mut values: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(3 + extra.len());
    values.push(&settings.rate_limit);
    values.push(&key_hash);
    values.push(&clock_iso);
    values.extend_from_slice(extra);
    let started = Instant::now();
    let rows = db.query(statement, &values).await;
    let timing = started.elapsed();
    let outcome = |workspace, result| {
        Box::new(Outcome {
            workspace,
            timing,
            etag: None,
            status: None,
            content_type: None,
            headers: Vec::new(),
            lease: None,
            result,
        })
    };
    let rows = match rows {
        Ok(rows) => rows,
        Err(failure) => return Read::Answered(outcome(None, Err(failure))),
    };
    if rows.len() > 1 {
        return Read::Answered(outcome(None, Err(Failure::internal())));
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => Read::Answered(outcome(None, Err(Failure::internal()))),
            Err(failure) => Read::Answered(outcome(None, Err(failure))),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return Read::Answered(outcome(None, Err(failure))),
    };
    let gated_ok = match crate::db::column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => return Read::Answered(outcome(None, Err(failure))),
    };
    let unowned = key.sender_id.is_some() || key.grant_id.is_some() || !gated_ok;
    match (unowned, key.used) {
        (true, None) => return Read::Unowned,
        (false, Some(_)) => {}
        _ => return Read::Answered(outcome(None, Err(Failure::internal()))),
    }
    match render(&key, row) {
        Ok(body) => Read::Answered(outcome(Some(key.workspace_id), Ok(body))),
        Err(failure) => Read::Answered(outcome(Some(key.workspace_id), Err(failure))),
    }
}

/// Like `run`, but also applies `base_headers` on BOTH `Ok` and `Err` responses (e.g.
/// `Deprecation`, `Sunset`, and `Link` on `listInboxAppPasswords`).
pub(crate) async fn run_with_headers<F>(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    statement: &Statement,
    extra: &[&(dyn ToSql + Sync)],
    base_headers: Vec<(HeaderName, HeaderValue)>,
    render: F,
) -> Read
where
    F: FnOnce(&KeyRow, &Row) -> Result<String, Failure>,
{
    match run(db, settings, key_hash, statement, extra, render).await {
        Read::Unowned => Read::Unowned,
        Read::Answered(mut outcome) => {
            outcome.headers.extend(base_headers);
            Read::Answered(outcome)
        }
    }
}

/// Like `run`, but also emits an optional `ETag` header on `Ok` (e.g. `getRouting`, `getRules`).
pub(crate) async fn run_with_etag<F>(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    statement: &Statement,
    extra: &[&(dyn ToSql + Sync)],
    render: F,
) -> Read
where
    F: FnOnce(&KeyRow, &Row) -> Result<(String, Option<String>), Failure>,
{
    let clock_iso = clock::now_iso();
    let mut values: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(3 + extra.len());
    values.push(&settings.rate_limit);
    values.push(&key_hash);
    values.push(&clock_iso);
    values.extend_from_slice(extra);

    let started = Instant::now();
    let rows = db.query(statement, &values).await;
    let timing = started.elapsed();
    let outcome = |workspace, etag, result| {
        Box::new(Outcome {
            workspace,
            timing,
            etag,
            status: None,
            content_type: None,
            headers: Vec::new(),
            lease: None,
            result,
        })
    };
    let rows = match rows {
        Ok(rows) => rows,
        Err(failure) => return Read::Answered(outcome(None, None, Err(failure))),
    };
    if rows.len() > 1 {
        return Read::Answered(outcome(None, None, Err(Failure::internal())));
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => Read::Answered(outcome(None, None, Err(Failure::internal()))),
            Err(failure) => Read::Answered(outcome(None, None, Err(failure))),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return Read::Answered(outcome(None, None, Err(failure))),
    };
    let unowned = key.sender_id.is_some() || key.grant_id.is_some();
    match (unowned, key.used) {
        (true, None) => return Read::Unowned,
        (false, Some(_)) => {}
        _ => return Read::Answered(outcome(None, None, Err(Failure::internal()))),
    }
    match render(&key, row) {
        Ok((body, etag)) => Read::Answered(outcome(Some(key.workspace_id), etag, Ok(body))),
        Err(failure) => Read::Answered(outcome(Some(key.workspace_id), None, Err(failure))),
    }
}

/// Reads `credential.id AS key_id` from a `read_statement!` row.
pub(crate) fn row_key_id(row: &Row) -> Result<String, Failure> {
    row.try_get("key_id").map_err(|_| Failure::internal())
}

/// Mirrors `api/src/mailbox/inbound/bounds.ts fitPageByBytes`.
/// Returns `(kept_count, has_more)` given each item's UTF-8 JSON byte length (always keeping at least 1 if non-empty).
pub(crate) fn fit_page_by_bytes(
    sizes: &[usize],
    has_more_from_query: bool,
    max_bytes: usize,
    overhead: usize,
) -> (usize, bool) {
    if sizes.is_empty() {
        return (0, has_more_from_query);
    }
    let mut bytes = overhead;
    let mut count = 0;
    for (i, &item_bytes) in sizes.iter().enumerate() {
        let size = item_bytes.saturating_add(usize::from(i > 0));
        if i > 0 && bytes.saturating_add(size) > max_bytes {
            return (count, true);
        }
        bytes = bytes.saturating_add(size);
        count += 1;
    }
    (count, has_more_from_query)
}

/// Sorts JSON object keys to match JavaScript `Object.keys(JSON.parse(pg_jsonb::text))`:
/// canonical array-index keys (`0..=2^32-2`) ascending numerically first, then Postgres `jsonb`
/// order (shorter UTF-8 byte length first, then bytewise).
pub(crate) fn sort_js_jsonb_keys(keys: &mut [String]) {
    let array_index = |s: &str| -> Option<u32> {
        if s == "0" {
            return Some(0);
        }
        if s.starts_with('0')
            || s.is_empty()
            || s.len() > 10
            || !s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let n: u64 = s.parse().ok()?;
        (n < u64::from(u32::MAX)).then_some(n as u32)
    };
    keys.sort_by(|a, b| match (array_index(a), array_index(b)) {
        (Some(ai), Some(bi)) => ai.cmp(&bi),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a
            .len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes())),
    });
}

/// Maps SQLSTATE `57014` (`statement_timeout`) to `422 READ_TOO_LARGE` (`api/src/core/http.ts readLimit`).
pub(crate) fn with_read_limit(read: Read, seconds: u32) -> Read {
    match read {
        Read::Answered(mut outcome) => {
            if let Err(ref mut failure) = outcome.result
                && failure.database_code.as_deref() == Some("57014")
            {
                let mut mapped = Failure::known(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "READ_TOO_LARGE",
                    format!(
                        "This request is too broad to answer within {seconds} seconds. Narrow the dates or filters."
                    ),
                );
                mapped.database_code = Some("57014".to_owned());
                *failure = mapped;
            }
            Read::Answered(outcome)
        }
        Read::Unowned => Read::Unowned,
    }
}

/// `api/src/core/errors.ts notFound`.
pub(crate) fn not_found(entity: &str) -> Failure {
    Failure::new(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        format!("{entity} was not found."),
    )
}

/// `422 INVALID_CURSOR` with `field: "cursor"`.
pub(crate) fn invalid_cursor(message: &str) -> Failure {
    let mut failure = Failure::new(StatusCode::UNPROCESSABLE_ENTITY, "INVALID_CURSOR", message);
    failure.field = Some("cursor");
    failure
}

/// `api/src/core/errors.ts redactCapabilityData`.
pub(crate) fn redact_data(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact(text)),
        Value::Array(items) => Value::Array(items.iter().map(redact_data).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (key, child) in map {
                out.insert(redact(key), redact_data(child));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// `api/src/core/types.ts withoutVerdict`.
pub(crate) fn without_verdict(value: &mut Value) {
    if let Value::Object(map) = value {
        map.remove("screen");
    }
}

/// `api/src/senders/paths.ts withoutSenderId`.
pub(crate) fn without_sender_id(value: &mut Value) {
    if let Value::Object(map) = value {
        map.remove("senderId");
    }
}

/// Validates `api/src/core/types.ts EmailEventData`: an object whose known string fields, if present, are strings.
pub(crate) fn valid_event_data(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    for key in [
        "suppressionReason",
        "bounceType",
        "bounceSubType",
        "diagnosticCode",
        "delayType",
        "expirationTime",
    ] {
        if let Some(field) = map.get(key)
            && !field.is_string()
        {
            return false;
        }
    }
    true
}

/// `api/src/auth/audit.ts auditSummary`.
pub(crate) fn audit_summary(stored: Option<Value>, senders: bool) -> Value {
    let mut summary = stored.unwrap_or_else(|| Value::Object(Map::new()));
    if senders {
        return summary;
    }
    if let Value::Object(ref mut map) = summary {
        if let Some(before) = map.get_mut("before") {
            without_sender_id(before);
        }
        if let Some(after) = map.get_mut("after") {
            without_sender_id(after);
        }
    }
    summary
}

/// `api/src/audience/schemas.ts ContactRisk` + `api/src/audience/hygiene/lists.ts contactRisk`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ContactRisk {
    pub reason: &'static str,
    pub suggestion: Option<String>,
    pub allowed: bool,
}

const RISKS: [&str; 6] = [
    "invalid",
    "disposable",
    "typo_domain",
    "role",
    "dead",
    "no_mail_domain",
];

pub(crate) fn contact_risk(email: &str, risk: Option<&str>, allowed: bool) -> Option<ContactRisk> {
    let reason = risk.and_then(|value| RISKS.iter().copied().find(|known| *known == value))?;
    let suggestion = if reason == "typo_domain" && valid_address(email) {
        crate::send::hygiene::classify(email).and_then(|(_, fix)| fix)
    } else {
        None
    };
    Some(ContactRisk {
        reason,
        suggestion,
        allowed,
    })
}

/// `api/src/audience/hygiene/lists.ts validAddress`.
fn valid_address(email: &str) -> bool {
    let bytes = email.as_bytes();
    if bytes.is_empty() || bytes.len() > 254 || !bytes.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let lb = local.as_bytes();
    if lb.first() == Some(&b'.') || lb.last() == Some(&b'.') || local.contains("..") {
        return false;
    }
    if !lb
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\'' | b'+' | b'.' | b'-'))
    {
        return false;
    }
    if !lb
        .last()
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty() || l.len() > 63) {
        return false;
    }
    let (tld, init) = match labels.split_last() {
        Some(pair) => pair,
        None => return false,
    };
    let ok_label = |label: &str| {
        let b = label.as_bytes();
        b.first().is_some_and(u8::is_ascii_alphanumeric)
            && b.last().is_some_and(u8::is_ascii_alphanumeric)
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    };
    if !init.iter().all(|l| ok_label(l)) {
        return false;
    }
    let tld_lower = tld.to_ascii_lowercase();
    if tld_lower.len() >= 2 && tld_lower.bytes().all(|b| b.is_ascii_lowercase()) {
        return true;
    }
    tld_lower.strip_prefix("xn--").is_some_and(|rest| {
        let b = rest.as_bytes();
        b.len() >= 2
            && b.first().is_some_and(u8::is_ascii_alphanumeric)
            && b.last().is_some_and(u8::is_ascii_alphanumeric)
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    })
}

pub(crate) fn iso_req(pg_text: &str) -> Result<String, Failure> {
    clock::iso_from_postgres(pg_text).ok_or_else(Failure::internal)
}

pub(crate) fn iso_opt(pg_text: Option<&str>) -> Result<Option<String>, Failure> {
    pg_text.map(iso_req).transpose()
}

/// Serializes `{"data":[...],"nextCursor":...}`.
pub(crate) fn page_json<T: Serialize>(data: &[T], next_cursor: Option<&str>) -> Option<String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Page<'a, T: Serialize> {
        data: &'a [T],
        next_cursor: Option<&'a str>,
    }
    serde_json::to_string(&Page { data, next_cursor }).ok()
}

/// Mirrors `api/src/core/read-bounds.ts buildBoundedPageJson` with an optional cursor formatter.
/// Each entry in `items` is `(id, compact_json)`.
pub(crate) fn build_bounded_page_json(
    items: &[(String, String)],
    has_more_from_query: bool,
    max_bytes: usize,
    format_cursor: impl FnOnce(&str) -> Option<String>,
) -> Option<String> {
    let mut parts: Vec<&str> = Vec::with_capacity(items.len());
    let mut bytes: usize = 32; // {"data":[],"nextCursor":null}
    let mut trimmed = false;
    for (i, (_, serialized)) in items.iter().enumerate() {
        let size = serialized.len() + usize::from(i > 0);
        if i > 0 && bytes.saturating_add(size).saturating_add(64) > max_bytes {
            trimmed = true;
            break;
        }
        parts.push(serialized.as_str());
        bytes = bytes.saturating_add(size);
    }
    let has_more = has_more_from_query || trimmed;
    let next = if has_more && !parts.is_empty() {
        let last_id = &items[parts.len() - 1].0;
        Some(format_cursor(last_id)?)
    } else {
        None
    };
    let next_json = serde_json::to_string(&next).ok()?;
    let mut out = String::with_capacity(bytes + next_json.len() + 24);
    out.push_str(r#"{"data":["#);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(part);
    }
    out.push_str(r#"],"nextCursor":"#);
    out.push_str(&next_json);
    out.push('}');
    Some(out)
}

/// `api/src/core/http.ts isoTime` over either Postgres (` `) or ISO-8601 (`T`, `Z` / `±HH[:MM]`) text.
pub(crate) fn iso_any(text: &str) -> Result<String, Failure> {
    clock::ms_from_iso(text)
        .and_then(clock::iso)
        .ok_or_else(Failure::internal)
}

pub(crate) fn iso_any_opt(text: Option<&str>) -> Result<Option<String>, Failure> {
    text.map(iso_any).transpose()
}

/// ECMAScript `encodeURIComponent` (leaves `A-Za-z0-9-_.!~*'()` unescaped; UTF-8 bytes `%XX`).
pub(crate) fn encode_uri_component(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            )
        {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Prefix of `canonical({ environment: 'live', filters, resource, workspaceId })`
/// up to (not including) the JSON-encoded `workspaceId` and closing `}`.
pub(crate) fn resource_page_binding_prefix(
    resource: &str,
    filters: &BTreeMap<&str, &str>,
) -> String {
    let filters_json = serde_json::to_string(filters).unwrap_or_else(|_| "{}".to_owned());
    let resource_json = serde_json::to_string(resource).unwrap_or_else(|_| "\"\"".to_owned());
    format!(
        r#"{{"environment":"live","filters":{filters_json},"resource":{resource_json},"workspaceId":"#
    )
}

/// Prefix of `canonical({ environment: 'live', filters, resource: 'emails', workspaceId })`
/// up to (not including) the JSON-encoded `workspaceId` and closing `}`.
pub(crate) fn email_page_binding_prefix(
    campaign_id: Option<&str>,
    kind: Option<&str>,
    status: Option<&str>,
) -> String {
    let mut filters: BTreeMap<&str, &str> = BTreeMap::new();
    if let Some(v) = campaign_id {
        filters.insert("campaignId", v);
    }
    if let Some(v) = kind {
        filters.insert("kind", v);
    }
    if let Some(v) = status {
        filters.insert("status", v);
    }
    resource_page_binding_prefix("emails", &filters)
}

/// `api/src/sending/templates.ts templateCursor`.
pub(crate) fn encode_template_cursor(updated_at: &str, id: &str) -> Option<String> {
    let json = serde_json::to_string(&(updated_at, id)).ok()?;
    Some(base64url_encode(json.as_bytes()))
}

/// Strict canonical subset of `api/src/sending/templates.ts readTemplateCursor`.
pub(crate) fn decode_template_cursor(raw: &str) -> Option<TemplateCursor> {
    if raw.is_empty() || raw.len() > 200 {
        return None;
    }
    let bytes = base64url_decode_strict(raw)?;
    let (at, id): (String, String) = serde_json::from_slice(&bytes).ok()?;
    let id_len = id.encode_utf16().count();
    if id_len == 0 || id_len > 120 || id.contains('\0') || !is_valid_timestamp(&at, true) {
        return None;
    }
    Some(TemplateCursor { at, id })
}

/// Strict canonical subset of `api/src/mailbox/inbound/threads.ts decodeCursor`:
/// base64url of `["YYYY-MM-DDTHH:MM:SS(.f{1,6})?Z", "id"]` (Zod `z.iso.datetime()` requires trailing `Z`).
pub(crate) fn decode_inbound_cursor(raw: &str) -> Option<TemplateCursor> {
    if raw.is_empty() || raw.len() > 300 {
        return None;
    }
    let bytes = base64url_decode_strict(raw)?;
    let (at, id): (String, String) = serde_json::from_slice(&bytes).ok()?;
    let id_len = id.encode_utf16().count();
    if id_len == 0
        || id_len > 120
        || id.contains('\0')
        || !at.ends_with('Z')
        || !is_valid_timestamp(&at, false)
        || clock::ms_from_iso(&at).is_none()
    {
        return None;
    }
    Some(TemplateCursor { at, id })
}

/// `api/src/billing/stripe/client.ts listPayments` cursor (`base64url(at_text + "|" + id)`).
pub(crate) fn encode_pipe_cursor(at_text: &str, id: &str) -> String {
    encode_audit_cursor(at_text, id)
}

/// Strict canonical subset of `api/src/billing/stripe/client.ts listPayments` cursor decode.
pub(crate) fn decode_pipe_cursor(raw: &str) -> Option<PipeCursor> {
    if raw.is_empty() || raw.len() > 200 {
        return None;
    }
    let bytes = base64url_decode_strict(raw)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let (at, id) = text.split_once('|')?;
    if id.contains('|') || !plain_id(id, 100) || !is_valid_timestamp(at, true) {
        return None;
    }
    Some(PipeCursor {
        at: at.to_owned(),
        id: id.to_owned(),
    })
}

/// `api/src/logs/routes.ts` cursor (`base64url(JSON.stringify([at, direction, id, binding]))`).
pub(crate) fn encode_log_cursor(
    at: &str,
    direction: &str,
    id: &str,
    binding: &str,
) -> Option<String> {
    let json = serde_json::to_string(&(at, direction, id, binding)).ok()?;
    Some(base64url_encode(json.as_bytes()))
}

/// Strict canonical subset of `api/src/logs/routes.ts readCursor`.
pub(crate) fn decode_log_cursor(raw: &str) -> Option<LogCursor> {
    if raw.is_empty() || raw.len() > 200 {
        return None;
    }
    let bytes = base64url_decode_strict(raw)?;
    let (at, direction, id, binding): (String, String, String, String) =
        serde_json::from_slice(&bytes).ok()?;
    if !matches!(direction.as_str(), "sent" | "received") {
        return None;
    }
    if id.is_empty()
        || id.encode_utf16().count() > 120
        || id.contains('\0')
        || !at.ends_with('Z')
        || !is_valid_timestamp(&at, false)
        || !is_hex24(&binding)
    {
        return None;
    }
    Some(LogCursor {
        at,
        direction,
        id,
        binding,
    })
}

/// `api/src/sending/schemas.ts pageBinding(a, 'emails', filters)` (24 lowercase hex chars).
pub(crate) fn email_page_binding(prefix: &str, workspace_id: &str) -> Option<String> {
    let ws_json = serde_json::to_string(workspace_id).ok()?;
    let full = format!("{prefix}{ws_json}}}");
    auth::digest(&full).get(..24).map(str::to_owned)
}

/// `api/src/core/http.ts encodeCursor` timestamp transform.
pub(crate) fn format_cursor_timestamp(pg_text: &str) -> String {
    let mut out = pg_text.replacen(' ', "T", 1);
    let b = out.as_bytes();
    if b.len() >= 3
        && matches!(b[b.len() - 3], b'+' | b'-')
        && b[b.len() - 2].is_ascii_digit()
        && b[b.len() - 1].is_ascii_digit()
    {
        out.push_str(":00");
    }
    out
}

/// `api/src/core/http.ts encodeCursor`.
pub(crate) fn encode_bound_cursor(pg_created_at: &str, id: &str, binding: &str) -> Option<String> {
    let ts = format_cursor_timestamp(pg_created_at);
    let json = serde_json::to_string(&(&ts, id, binding)).ok()?;
    Some(base64url_encode(json.as_bytes()))
}

/// Strict canonical subset of `api/src/core/http.ts readCursor`. Returns `None` on anything odd so
/// `match_route` passes the request through to TypeScript for exact 422 formatting.
pub(crate) fn decode_bound_cursor(raw: &str) -> Option<BoundCursor> {
    if raw.is_empty() || raw.len() > 200 {
        return None;
    }
    let bytes = base64url_decode_strict(raw)?;
    let (at, id, binding): (String, String, String) = serde_json::from_slice(&bytes).ok()?;
    if id.is_empty() || id.len() > 120 || id.contains('\0') {
        return None;
    }
    if !is_valid_timestamp(&at, false) {
        return None;
    }
    Some(BoundCursor { at, id, binding })
}

/// `api/src/auth/audit.ts cursorOf`.
pub(crate) fn encode_audit_cursor(at_text: &str, uid: &str) -> String {
    base64url_encode(format!("{at_text}|{uid}").as_bytes())
}

/// Strict canonical subset of `api/src/auth/audit.ts parseCursor`.
pub(crate) fn decode_audit_cursor(raw: &str) -> Option<AuditCursor> {
    if raw.is_empty() || raw.len() > 200 {
        return None;
    }
    let bytes = base64url_decode_strict(raw)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let (at, uid) = text.split_once('|')?;
    if uid.contains('|') || !is_valid_audit_uid(uid) || !is_valid_timestamp(at, true) {
        return None;
    }
    Some(AuditCursor {
        at: at.to_owned(),
        uid: uid.to_owned(),
    })
}

fn is_valid_audit_uid(uid: &str) -> bool {
    let Some((prefix, rest)) = uid.split_once('_') else {
        return false;
    };
    (3..=4).contains(&prefix.len())
        && prefix.bytes().all(|b| b.is_ascii_lowercase())
        && plain_id(rest, 120)
}

/// Validates a timestamp with year 0001..=9999, valid calendar day, 0..=6 fractional digits, and
/// offset `Z` or `±(00..=15):(00..=59)` (plus space separator and `±HH` when `allow_pg` is true).
fn is_valid_timestamp(text: &str, allow_pg: bool) -> bool {
    let b = text.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let num = |at: usize, len: usize| -> Option<u32> {
        let slice = b.get(at..at + len)?;
        slice.iter().all(u8::is_ascii_digit).then(|| {
            slice
                .iter()
                .fold(0u32, |acc, byte| acc * 10 + u32::from(byte - b'0'))
        })
    };
    let sep_ok = b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && (b.get(10) == Some(&b'T') || (allow_pg && b.get(10) == Some(&b' ')))
        && b.get(13) == Some(&b':')
        && b.get(16) == Some(&b':');
    if !sep_ok {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        num(0, 4),
        num(5, 2),
        num(8, 2),
        num(11, 2),
        num(14, 2),
        num(17, 2),
    ) else {
        return false;
    };
    if year == 0
        || !is_valid_calendar_day(year, month, day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return false;
    }
    let mut at = 19;
    if b.get(at) == Some(&b'.') {
        let digits = b[at + 1..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if !(1..=6).contains(&digits) {
            return false;
        }
        at += 1 + digits;
    }
    match b.get(at..) {
        Some(b"Z") => true,
        Some([sign, h1, h2, b':', m1, m2])
            if matches!(sign, b'+' | b'-')
                && [h1, h2, m1, m2].iter().all(|c| c.is_ascii_digit()) =>
        {
            let oh = u32::from(h1 - b'0') * 10 + u32::from(h2 - b'0');
            let om = u32::from(m1 - b'0') * 10 + u32::from(m2 - b'0');
            oh <= 15 && om <= 59
        }
        Some([sign, h1, h2])
            if allow_pg
                && matches!(sign, b'+' | b'-')
                && h1.is_ascii_digit()
                && h2.is_ascii_digit() =>
        {
            let oh = u32::from(h1 - b'0') * 10 + u32::from(h2 - b'0');
            oh <= 15
        }
        _ => false,
    }
}

fn is_valid_calendar_day(year: u32, month: u32, day: u32) -> bool {
    if day == 0 {
        return false;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let max = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 §5 base64url encoder without padding (`Buffer.from(...).toString('base64url')`).
pub(crate) fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(B64URL[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(B64URL[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(B64URL[((triple >> 6) & 0x3f) as usize]));
        }
        if chunk.len() > 2 {
            out.push(char::from(B64URL[(triple & 0x3f) as usize]));
        }
    }
    out
}

/// Strict RFC 4648 §5 unpadded base64url decoder (rejects padding, invalid lengths, non-zero tail bits).
pub(crate) fn base64url_decode_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let val = |byte: u8| -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 2);
    for chunk in bytes.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        match chunk.len() {
            2 => {
                if (b & 0x0f) != 0 {
                    return None;
                }
                out.push(((a << 2) | (b >> 4)) as u8);
            }
            3 => {
                let c = val(chunk[2])?;
                if (c & 0x03) != 0 {
                    return None;
                }
                out.push(((a << 2) | (b >> 4)) as u8);
                out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            }
            4 => {
                let c = val(chunk[2])?;
                let d = val(chunk[3])?;
                out.push(((a << 2) | (b >> 4)) as u8);
                out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
                out.push((((c & 0x03) << 6) | d) as u8);
            }
            _ => return None,
        }
    }
    Some(out)
}

pub(crate) fn plain_id(value: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn parse_limit(value: &str) -> Option<i64> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed: i64 = value.parse().ok()?;
    (1..=100).contains(&parsed).then_some(parsed)
}

fn parse_bool_str(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn is_valid_email_status(value: &str) -> bool {
    matches!(
        value,
        "queued"
            | "attempting"
            | "accepted"
            | "sent"
            | "delivered"
            | "bounced"
            | "complained"
            | "rejected"
            | "rendering_failed"
            | "delayed"
            | "suppressed"
            | "canceled"
            | "acceptance_unknown"
            | "simulated"
            | "scheduled"
    )
}

fn parse_query(query: Option<&str>) -> Option<Vec<(&str, &str)>> {
    let Some(raw) = query else {
        return Some(Vec::new());
    };
    if raw.is_empty() {
        return None;
    }
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for part in raw.split('&') {
        let (key, value) = part.split_once('=')?;
        if !plain_id(key, 40) || !plain_id(value, 200) {
            return None;
        }
        if pairs.iter().any(|(existing, _)| *existing == key) {
            return None;
        }
        pairs.push((key, value));
    }
    Some(pairs)
}

fn take_param<'a>(params: &mut Vec<(&'a str, &'a str)>, name: &str) -> Option<&'a str> {
    let pos = params.iter().position(|(key, _)| *key == name)?;
    Some(params.swap_remove(pos).1)
}

/// Parses `GET /v1/inbound/overview` query parameters (`kind`, `origin`, `domain`, `cursor`, `limit`).
/// Rejects `q`, percent-encoding, duplicates, empty query strings, or unknown parameters so they
/// pass through to TypeScript untouched.
fn parse_overview_query(query: Option<&str>) -> Option<InboundOverviewQuery> {
    const KINDS: [&str; 5] = ["address", "inbox", "route", "pattern", "catch_all"];
    let mut kinds: Option<Vec<String>> = None;
    let mut origin: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut cursor: Option<String> = None;
    let mut limit: Option<i64> = None;
    if let Some(raw) = query {
        if raw.is_empty() || raw.contains('%') || raw.contains('+') {
            return None;
        }
        let mut seen: Vec<&str> = Vec::new();
        for part in raw.split('&') {
            let (key, value) = part.split_once('=')?;
            if seen.contains(&key) || value.is_empty() {
                return None;
            }
            seen.push(key);
            match key {
                "kind" if value.len() <= 64 => {
                    let mut list = Vec::new();
                    for item in value.split(',') {
                        if !KINDS.contains(&item) {
                            return None;
                        }
                        list.push(item.to_owned());
                    }
                    kinds = Some(list);
                }
                "origin" if matches!(value, "api" | "auto") => origin = Some(value.to_owned()),
                "domain"
                    if value.len() <= 253
                        && value.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-')
                        }) =>
                {
                    domain = Some(value.to_owned());
                }
                "cursor"
                    if value.len() <= 400
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) =>
                {
                    cursor = Some(value.to_owned());
                }
                "limit" => limit = Some(parse_limit(value)?),
                _ => return None,
            }
        }
    }
    Some(InboundOverviewQuery {
        kinds,
        origin,
        domain,
        cursor,
        limit: limit.unwrap_or(50),
    })
}

fn is_hex24(value: &str) -> bool {
    value.len() == 24
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_log_status(value: &str) -> bool {
    is_valid_email_status(value) || matches!(value, "received" | "spam")
}

/// Splits a non-empty query string into unique `(key, raw_value)` pairs without percent-decoding values.
fn parse_raw_query(query: Option<&str>) -> Option<Vec<(&str, &str)>> {
    parse_raw_query_max(query, 240)
}

fn parse_raw_query_max(query: Option<&str>, max_val_len: usize) -> Option<Vec<(&str, &str)>> {
    let Some(raw) = query else {
        return Some(Vec::new());
    };
    if raw.is_empty() {
        return None;
    }
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for part in raw.split('&') {
        let (key, value) = part.split_once('=')?;
        if !plain_id(key, 40) || value.is_empty() || value.len() > max_val_len {
            return None;
        }
        if pairs.iter().any(|(existing, _)| *existing == key) {
            return None;
        }
        pairs.push((key, value));
    }
    Some(pairs)
}

fn is_host_cursor(value: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_rule_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        && bytes[1..]
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn parse_canonical_u64(raw: &str, max_digits: usize) -> Option<u64> {
    if raw.is_empty() || raw.len() > max_digits || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return None;
    }
    raw.parse().ok()
}

fn parse_positive_i32(raw: &str) -> Option<i32> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed: i32 = raw.parse().ok()?;
    (parsed >= 1).then_some(parsed)
}

fn decode_route_match_cursor(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let h1 = *bytes.get(i + 1)?;
            let h2 = *bytes.get(i + 2)?;
            let ch = match (h1, h2.to_ascii_uppercase()) {
                (b'4', b'0') => '@',
                (b'2', b'A') => '*',
                (b'2', b'B') => '+',
                _ => return None,
            };
            out.push(ch);
            i += 3;
            continue;
        }
        let b = bytes[i];
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'*' | b'-')) {
            return None;
        }
        out.push(char::from(b));
        i += 1;
    }
    (1..=254).contains(&out.len()).then_some(out)
}

fn decode_colon_token(raw: &str, max_len: usize, allow_dot: bool) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let h1 = *bytes.get(i + 1)?;
            let h2 = *bytes.get(i + 2)?;
            if h1 == b'3' && matches!(h2, b'A' | b'a') {
                out.push(':');
                i += 3;
                continue;
            }
            return None;
        }
        let b = bytes[i];
        let ok = b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'-' | b':')
            || (allow_dot && b == b'.');
        if !ok {
            return None;
        }
        out.push(char::from(b));
        i += 1;
    }
    (1..=max_len).contains(&out.len()).then_some(out)
}

/// Parses a `YYYY-MM-DD` date in `1970..=9999` with strict calendar-day validation.
fn parse_calendar_date(raw: &str) -> Option<String> {
    let days = clock::days_from_date(raw)?;
    (days >= 0).then(|| raw.to_owned())
}

/// Parses a canonical UTC ISO-8601 datetime (`YYYY-MM-DDTHH:MM:SS(.f{1,6})?Z`, year `1970..=9999`),
/// allowing raw `:` or `%3A`/`%3a` and rejecting any other percent-escape, space, or offset.
fn decode_uri_iso_utc(raw: &str) -> Option<(String, i64)> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let h1 = *bytes.get(i + 1)?;
            let h2 = *bytes.get(i + 2)?;
            if h1 == b'3' && matches!(h2, b'A' | b'a') {
                out.push(':');
                i += 3;
                continue;
            }
            return None;
        }
        let b = bytes[i];
        if !(b.is_ascii_digit() || matches!(b, b'-' | b'T' | b':' | b'.' | b'Z')) {
            return None;
        }
        out.push(char::from(b));
        i += 1;
    }
    if out.len() > 40 || !out.ends_with('Z') || !is_valid_timestamp(&out, false) {
        return None;
    }
    let ms = clock::ms_from_iso(&out)?;
    (ms >= 0).then_some((out, ms))
}

/// Decodes an ASCII comma-separated token list allowing raw `,` or `%2C`/`%2c`.
fn decode_uri_commas(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if bytes.len() > 120 {
        return None;
    }
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let h1 = *bytes.get(i + 1)?;
            let h2 = *bytes.get(i + 2)?;
            if h1 == b'2' && matches!(h2, b'C' | b'c') {
                out.push(',');
                i += 3;
                continue;
            }
            return None;
        }
        let b = bytes[i];
        if !(b.is_ascii_lowercase() || b == b',') {
            return None;
        }
        out.push(char::from(b));
        i += 1;
    }
    Some(out)
}

fn parse_contacts_query(query: Option<&str>) -> Option<ContactsQuery> {
    let mut params = parse_query(query)?;
    let cursor = take_param(&mut params, "cursor").map(str::to_owned);
    let limit = match take_param(&mut params, "limit") {
        Some(raw) => parse_limit(raw)?,
        None => 25,
    };
    let consent = match take_param(&mut params, "consent") {
        Some(raw) if matches!(raw, "unknown" | "subscribed" | "unsubscribed") => {
            Some(raw.to_owned())
        }
        Some(_) => return None,
        None => None,
    };
    let suppressed = match take_param(&mut params, "suppressed") {
        Some(raw) => Some(parse_bool_str(raw)?),
        None => None,
    };
    let risky = match take_param(&mut params, "risky") {
        Some("true") => true,
        Some(_) => return None,
        None => false,
    };
    params.is_empty().then_some(ContactsQuery {
        cursor,
        limit,
        consent,
        suppressed,
        risky,
    })
}

fn parse_id_page(query: Option<&str>) -> Option<IdPageQuery> {
    let mut params = parse_query(query)?;
    let cursor = take_param(&mut params, "cursor").map(str::to_owned);
    let limit = match take_param(&mut params, "limit") {
        Some(raw) => parse_limit(raw)?,
        None => 25,
    };
    params.is_empty().then_some(IdPageQuery { cursor, limit })
}

fn parse_bound_page(query: Option<&str>, expected_binding: &str) -> Option<BoundPageQuery> {
    let mut params = parse_query(query)?;
    let limit = match take_param(&mut params, "limit") {
        Some(raw) => parse_limit(raw)?,
        None => 25,
    };
    let cursor = match take_param(&mut params, "cursor") {
        Some(raw) => {
            let parsed = decode_bound_cursor(raw)?;
            if parsed.binding != expected_binding {
                return None;
            }
            Some(parsed)
        }
        None => None,
    };
    params
        .is_empty()
        .then_some(BoundPageQuery { cursor, limit })
}

fn parse_limit_range(value: &str, min: i64, max: i64) -> Option<i64> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed: i64 = value.parse().ok()?;
    (min..=max).contains(&parsed).then_some(parsed)
}

fn is_inbound_event_type(value: &str) -> bool {
    matches!(
        value,
        "message.received"
            | "message.junk"
            | "message.stored"
            | "message.queued"
            | "message.sent"
            | "message.delivered"
            | "message.delayed"
            | "message.bounced"
            | "message.complained"
            | "message.failed"
            | "thread.updated"
            | "address.created"
            | "address.deleted"
            | "inbox.created"
            | "inbox.deleted"
            | "message.held"
            | "inbox.quota_exceeded"
    )
}

fn is_campaign_state(value: &str) -> bool {
    matches!(
        value,
        "draft" | "preparing" | "scheduled" | "sending" | "paused" | "done" | "failed" | "canceled"
    )
}

fn decode_comma_tokens(raw: &str, max_decoded: usize, allow: fn(u8) -> bool) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len().min(max_decoded));
    let mut i = 0;
    while i < bytes.len() {
        let ch = if bytes[i] == b'%' {
            let h1 = *bytes.get(i + 1)?;
            let h2 = *bytes.get(i + 2)?;
            if h1 == b'2' && matches!(h2, b'C' | b'c') {
                i += 3;
                b','
            } else {
                return None;
            }
        } else {
            let b = bytes[i];
            i += 1;
            b
        };
        if ch != b',' && !allow(ch) {
            return None;
        }
        if out.len() >= max_decoded {
            return None;
        }
        out.push(char::from(ch));
    }
    Some(out)
}

/// Mirrors `/\btext\/html\b/i` in `api/src/audience/unsubscribe.ts`.
fn accepts_html(accept: &str) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let bytes = accept.as_bytes();
    let needle = b"text/html";
    if bytes.len() < needle.len() {
        return false;
    }
    for start in 0..=bytes.len() - needle.len() {
        if bytes[start..start + needle.len()].eq_ignore_ascii_case(needle) {
            let left_ok = start == 0 || !is_word(bytes[start - 1]);
            let right_ok =
                start + needle.len() == bytes.len() || !is_word(bytes[start + needle.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::key;
    use crate::respond::{AUDIENCE_READ, AUDIENCE_READ_WORKSPACE};
    use serde_json::json;

    #[test]
    fn base64url_round_trips_and_rejects_non_canonical() {
        for sample in [&b""[..], b"a", b"ab", b"abc", b"hello-world\xff\xfe"] {
            let encoded = base64url_encode(sample);
            assert!(!encoded.contains('='));
            assert_eq!(base64url_decode_strict(&encoded).as_deref(), Some(sample));
        }
        assert_eq!(base64url_decode_strict("a"), None);
        assert_eq!(base64url_decode_strict("ab=="), None);
        // "YQ" is "a" (0x61); "YR" has a stray low bit set.
        assert_eq!(base64url_decode_strict("YQ").as_deref(), Some(&b"a"[..]));
        assert_eq!(base64url_decode_strict("YR"), None);
        assert_eq!(base64url_decode_strict("ab+c"), None);
    }

    #[test]
    fn bound_and_audit_cursors_match_typescript() {
        assert_eq!(
            format_cursor_timestamp("2026-12-18 14:30:00.123456+00"),
            "2026-12-18T14:30:00.123456+00:00"
        );
        assert_eq!(
            format_cursor_timestamp("2026-12-18 14:30:00+05:30"),
            "2026-12-18T14:30:00+05:30"
        );
        let encoded = encode_bound_cursor(
            "2026-12-18 14:30:00.123456+00",
            "evt_1",
            "email-events:em_1",
        )
        .unwrap();
        let decoded = decode_bound_cursor(&encoded).unwrap();
        assert_eq!(decoded.at, "2026-12-18T14:30:00.123456+00:00");
        assert_eq!(decoded.id, "evt_1");
        assert_eq!(decoded.binding, "email-events:em_1");

        // Reject invalid calendar date and offset past ±15:59.
        let bad_date = base64url_encode(br#"["2026-02-29T00:00:00Z","evt_1","b"]"#);
        assert_eq!(decode_bound_cursor(&bad_date), None);
        let bad_off = base64url_encode(br#"["2026-03-01T00:00:00+16:00","evt_1","b"]"#);
        assert_eq!(decode_bound_cursor(&bad_off), None);
        let leap_ok = base64url_encode(br#"["2024-02-29T23:59:59.5Z","evt_1","b"]"#);
        assert!(decode_bound_cursor(&leap_ok).is_some());

        let audit = encode_audit_cursor("2026-12-18 12:00:00.5+00", "aud_42");
        assert_eq!(
            decode_audit_cursor(&audit),
            Some(AuditCursor {
                at: "2026-12-18 12:00:00.5+00".into(),
                uid: "aud_42".into(),
            })
        );
        assert_eq!(
            decode_audit_cursor(&base64url_encode(b"2026-12-18T12:00:00Z|bad")),
            None
        );
    }

    #[test]
    fn email_page_binding_sorts_keys_canonically() {
        let prefix = email_page_binding_prefix(Some("cmp_1"), Some("marketing"), Some("sent"));
        assert_eq!(
            prefix,
            r#"{"environment":"live","filters":{"campaignId":"cmp_1","kind":"marketing","status":"sent"},"resource":"emails","workspaceId":"#
        );
        let expected = auth::digest(
            r#"{"environment":"live","filters":{"campaignId":"cmp_1","kind":"marketing","status":"sent"},"resource":"emails","workspaceId":"ws_1"}"#,
        );
        assert_eq!(email_page_binding(&prefix, "ws_1").unwrap(), expected[..24]);
    }

    #[test]
    fn route_matching_accepts_canonical_and_passes_through_others() {
        assert_eq!(
            match_route(
                "/v1/emails",
                Some("limit=10&status=queued&kind=transactional")
            ),
            Some(Target::ListEmails(EmailListQuery {
                cursor: None,
                limit: 10,
                campaign_id: None,
                status: Some("queued".into()),
                kind: Some("transactional".into()),
            }))
        );
        // Unsupported/invalid params pass through.
        assert_eq!(match_route("/v1/emails", Some("region=us-east-1")), None);
        assert_eq!(match_route("/v1/emails", Some("search=hello")), None);
        assert_eq!(match_route("/v1/emails", Some("limit=0")), None);
        assert_eq!(match_route("/v1/emails", Some("limit=101")), None);
        assert_eq!(match_route("/v1/emails", Some("limit=01")), None);
        assert_eq!(match_route("/v1/emails", Some("limit=5&limit=5")), None);
        assert_eq!(match_route("/v1/emails", Some("")), None);
        assert_eq!(match_route("/v1/emails/em_1", None), None);
        assert_eq!(
            match_route("/v1/api-keys/key_1/changes", None),
            Some(Target::ListApiKeyChanges {
                id: "key_1".into(),
                query: ApiKeyChangesQuery {
                    cursor: None,
                    limit: 50,
                },
            })
        );
        assert_eq!(match_route("/v1/topics", Some("counts=true")), None);
        assert!(match_route("/v1/topics", Some("counts=false&archived=true")).is_some());
        assert_eq!(match_route("/v1/contacts", Some("search=alice")), None);
        assert_eq!(match_route("/v1/contacts", Some("listId=lst_1")), None);
        assert_eq!(match_route("/v1/contacts/con_1", Some("x=1")), None);
        assert!(match_route("/v1/contacts/con_1", None).is_some());
        assert!(match_route("/v1/campaigns/cmp_1/state", None).is_some());
        assert!(match_route("/v1/template-assets/tasset_1", None).is_some());
        assert!(match_route("/v1/attachments/att_1", None).is_some());
        assert!(match_route("/v1/settings/workspace", None).is_some());
        assert!(match_route("/v1/webhooks/wh_1/deliveries/whd_1", None).is_some());
    }

    #[test]
    fn bounded_page_json_keeps_at_least_one_and_trims() {
        let items = vec![
            ("id_1".to_owned(), r#"{"id":"id_1","v":"aaaa"}"#.to_owned()),
            ("id_2".to_owned(), r#"{"id":"id_2","v":"bbbb"}"#.to_owned()),
        ];
        // Tiny budget forces trimming after first item.
        let body =
            build_bounded_page_json(&items, false, 10, |id| Some(format!("cur:{id}"))).unwrap();
        assert_eq!(
            body,
            r#"{"data":[{"id":"id_1","v":"aaaa"}],"nextCursor":"cur:id_1"}"#
        );
        let full = build_bounded_page_json(&items, false, 10_000, |_| Some("x".into())).unwrap();
        assert_eq!(
            full,
            r#"{"data":[{"id":"id_1","v":"aaaa"},{"id":"id_2","v":"bbbb"}],"nextCursor":null}"#
        );
    }

    #[test]
    fn helpers_redact_and_strip_and_check_risk() {
        let token = format!("u_{}", "a".repeat(64));
        let mut data = redact_data(
            &json!({ token.clone(): format!("x {token}"), "screen": { "spam": 0.9 }, "senderId": "snd_1" }),
        );
        without_verdict(&mut data);
        without_sender_id(&mut data);
        assert_eq!(data, json!({ "[redacted]": "x [redacted]" }));
        assert!(valid_event_data(&data));
        assert!(!valid_event_data(&json!({ "bounceType": 123 })));

        let sum = audit_summary(
            Some(
                json!({ "before": { "senderId": "snd_1", "name": "a" }, "after": { "senderId": "snd_2" } }),
            ),
            false,
        );
        assert_eq!(sum, json!({ "before": { "name": "a" }, "after": {} }));

        let risk = contact_risk("user@gmial.com", Some("typo_domain"), false).unwrap();
        assert_eq!(risk.reason, "typo_domain");
        assert_eq!(risk.suggestion.as_deref(), Some("user@gmail.com"));
        assert!(!risk.allowed);
        assert_eq!(contact_risk("user@example.com", None, false), None);

        let scoped = key(&["send"], &["example.com"]);
        let err = auth::require_unrestricted(
            &scoped,
            "The workspace audience needs",
            &AUDIENCE_READ_WORKSPACE,
        )
        .unwrap_err();
        assert_eq!(err.code, "UNRESTRICTED_KEY_REQUIRED");
        assert_eq!(
            err.required.unwrap().header,
            r#"audience=read; scope="workspace""#
        );

        let send_only = key(&["send"], &[]);
        let err = auth::require_read(&send_only, &AUDIENCE_READ).unwrap_err();
        assert_eq!(err.code, "PERMISSION_DENIED");
        assert!(err.message.ends_with("Needs Audience & content: read."));

        let mut agent = key(&["read", "send", "manage"], &[]);
        agent.agent_setup = true;
        let err = auth::require_key_admin(&agent).unwrap_err();
        assert_eq!(err.required.unwrap().person, Some("admin"));
        assert_eq!(
            err.required.unwrap().header,
            "configuration=write; person=admin"
        );
    }

    #[test]
    fn reads_slot_eligibility_is_limited_to_granted_tables() {
        let mut eligible = 0;
        for (route, (operation_id, path, query)) in ROUTES.iter().zip(READ_SAMPLES) {
            assert_eq!(route.operation_id, operation_id);
            assert!(
                match_route(path, query).is_some()
                    || match_public_route(path, query, "api.example", None).is_some(),
                "{operation_id}"
            );
            let granted = !READS_SLOT_DEFERRED.contains(&operation_id);
            assert_eq!(is_reads_slot_target(path, query), granted, "{operation_id}");
            assert_eq!(
                route
                    .shape
                    .starts_with("reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads"),
                granted,
                "{operation_id}"
            );
            eligible += usize::from(granted);
        }
        assert_eq!(eligible, 69);
        for deferred in READS_SLOT_DEFERRED {
            assert!(
                ROUTES.iter().any(|route| route.operation_id == deferred),
                "{deferred}"
            );
        }
        assert!(is_reads_slot_target(
            "/v1/emails",
            Some("limit=10&status=sent")
        ));
        assert!(!is_reads_slot_target(
            "/v1/emails",
            Some("region=us-east-1")
        ));
        assert!(!is_reads_slot_target("/v1/emails", Some("limit=0")));
        assert!(!is_reads_slot_target("/v1/public/stats", Some("x=1")));
        assert!(!is_reads_slot_target("/v1/inboxes/mbx_1/changes", None));
    }

    #[test]
    fn route_shapes_have_no_pipes() {
        assert_eq!(ROUTES.len(), 109);
        assert!(
            match_route(
                "/v1/inbound/overview",
                Some("kind=address,inbox&origin=api&domain=reply.acme.com&limit=25")
            )
            .is_some()
        );
        assert!(match_route("/v1/inbound/overview", Some("q=foo")).is_none());
        assert!(match_route("/v1/inbound/overview", Some("kind=unknown")).is_none());
        assert!(match_route("/v1/emails/em_1/content", None).is_some());
        assert!(match_route("/v1/emails/em_1/content", Some("x=1")).is_none());
        assert!(
            match_route(
                "/v1/inbound/messages/msg_1",
                Some("includeAuthentication=true&includeHtml=false&includeDelivery=false")
            )
            .is_some()
        );
        assert!(match_route("/v1/inbound/messages/msg_1", Some("includeDelivery=true")).is_none());
        assert!(match_route("/v1/inbound/messages/msg_1", Some("includeHtml=true")).is_none());
        assert!(match_route("/v1/inbound/messages/msg_1", Some("includeThread=true")).is_none());
        assert!(
            match_route(
                "/v1/inboxes/mbx_1/messages/msg_1",
                Some("includeHtml=false")
            )
            .is_some()
        );
        assert!(
            match_route("/v1/inboxes/mbx_1/messages/msg_1", Some("includeHtml=true")).is_none()
        );
        for route in ROUTES {
            assert!(!route.shape.contains('|'), "{}", route.operation_id);
        }
    }

    #[test]
    fn r5c_gated_macro_and_hygiene_lists_work() {
        let gated = read_statement_gated!(
            "test_r5c_gated",
            auth_params!(tokio_postgres::types::Type::TEXT),
            "EXISTS (SELECT 1 FROM sending_campaigns c WHERE c.workspace_id = credential.workspace_id AND c.id = $4)",
            "SELECT true AS ok"
        );
        assert!(gated.sql.contains("_r5c_owned"));
        assert!(gated.sql.contains("AND gate.ok"));
        let lists = HygieneLists::new(
            "v1".to_owned(),
            "a.temp\nduck.com\nmailinator.com\nz.temp".to_owned(),
            HashSet::from(["gmail.com".to_owned()]),
        );
        assert!(lists.is_disposable("mailinator.com"));
        assert!(lists.is_disposable("sub.mailinator.com"));
        assert!(lists.is_disposable("A.TEMP"));
        assert!(!lists.is_disposable("duck.com"));
        assert!(!lists.is_disposable("sub.duck.com"));
        assert!(!lists.is_disposable("example.com"));
    }

    #[test]
    fn sql_macros_expand_cleanly() {
        let params: &[tokio_postgres::types::Type] =
            auth_params!(tokio_postgres::types::Type::TEXT);
        assert_eq!(params.len(), 4);
        let stmt = read_statement!(
            "test_read",
            auth_params!(),
            "SELECT 1 AS ok WHERE ",
            auth_ok!(),
            " AND ",
            mail_where!("e"),
            " AND ",
            campaign_where!("c"),
            " AND ",
            scoped_attachment!("a")
        );
        assert!(
            stmt.sql
                .contains("credential.sender_id IS NULL AND credential.grant_id IS NULL")
        );
        assert!(stmt.sql.contains("LEFT JOIN LATERAL"));
        assert!(stmt.sql.contains(") payload ON true"));

        let dep = read_statement_with_deprecation!(
            "test_dep",
            auth_params!(),
            "listInboxAppPasswords",
            "SELECT 1 AS ok WHERE ",
            mailbox_admin_ok!()
        );
        assert!(dep.sql.contains("deprecated_call_days"));
        assert!(dep.sql.contains("listInboxAppPasswords"));

        let rv = read_statement_rule_version!(
            "test_rv",
            auth_params!(),
            "SELECT 1 AS ok WHERE ",
            inbound_webhook_read_ok!(),
            " AND (",
            approval_tie_sql!("webhook", "w.id", "$4"),
            ") IS NULL"
        );
        assert!(rv.sql.contains("THEN 2 ELSE 1 END AS cost"));
        assert!(rv.sql.contains("mail_key_grant_allows"));

        let cs = read_statement_campaign_stats!(
            "test_cs",
            auth_params!(tokio_postgres::types::Type::TEXT),
            "SELECT id FROM stats_target"
        );
        assert!(cs.sql.contains("queued_stats AS ("));
        assert!(cs.sql.contains("sending.campaignStats"));
    }

    #[tokio::test]
    async fn shared_state_caches_stats_and_queues_import_reads() {
        let state = Arc::new(SharedState::with_import_wait(Duration::from_secs(5)));
        assert_eq!(state.cached_public_stats(), None);
        state.store_public_stats(r#"{"available":true}"#.into());
        assert_eq!(
            state.cached_public_stats().as_deref(),
            Some(r#"{"available":true}"#)
        );
        assert_eq!(import_stream_bytes(0), 256 * 1024);
        assert_eq!(import_stream_bytes(1024 * 1024), 1024 * 1024);
        assert_eq!(import_stream_bytes(50 * 1024 * 1024), 12 * 1024 * 1024);

        let open = || oneshot::channel::<()>();
        let (_c1, r1) = open();
        let mut g1 = state.acquire_import_read("ws_1", r1).await.unwrap();
        assert_eq!(state.import_usage("ws_1"), (24 << 20, 24 << 20, 0));

        // Second request for the same workspace queues rather than failing with 429 immediately.
        let (c2, r2) = open();
        let s2 = state.clone();
        let w2 = tokio::spawn(async move { s2.acquire_import_read("ws_1", r2).await });
        while state.import_usage("ws_1").2 < 1 {
            tokio::task::yield_now().await;
        }
        assert!(!w2.is_finished());

        // Another workspace bypasses ws_1's head waiter while global 64 MiB capacity remains (24+24 <= 64).
        let (_c3, r3) = open();
        let g3 = state.acquire_import_read("ws_2", r3).await.unwrap();
        assert_eq!(state.import_usage("ws_2"), (48 << 20, 24 << 20, 1));

        // Shrinking g1 from 24 MiB to 8 MiB frees enough of ws_1's 32 MiB cap and total 64 MiB (8+24+24=56) to admit w2.
        g1.shrink(8 << 20);
        let g2 = tokio::time::timeout(Duration::from_secs(1), w2)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(c2);
        assert_eq!(state.import_usage("ws_1"), (56 << 20, 32 << 20, 0));
        drop((g1, g2, g3));
        assert_eq!(state.import_usage("ws_1"), (0, 0, 0));

        // Cancelled waiter leaves the queue immediately, and an already-cancelled call never reserves.
        let (dead_tx, dead_rx) = open();
        drop(dead_tx);
        assert!(matches!(
            state.acquire_import_read("ws_1", dead_rx).await,
            Err(ImportWaitError::Aborted)
        ));
        assert_eq!(state.import_usage("ws_1"), (0, 0, 0));

        let (_ca, ra) = open();
        let ga = state.acquire_import_read("ws_1", ra).await.unwrap();
        let (cb, rb) = open();
        let sb = state.clone();
        let wb = tokio::spawn(async move { sb.acquire_import_read("ws_1", rb).await });
        while state.import_usage("ws_1").2 < 1 {
            tokio::task::yield_now().await;
        }
        drop(cb);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), wb)
                .await
                .unwrap()
                .unwrap(),
            Err(ImportWaitError::Aborted)
        ));
        assert_eq!(state.import_usage("ws_1").2, 0);

        // Fill 64 MiB total (ws_1 + ws_2), queue 8 waiters each across 4 workspaces (32 total).
        let (_cc, rc) = open();
        let gc = state.acquire_import_read("ws_2", rc).await.unwrap();
        let mut cancels = Vec::new();
        let mut tasks = Vec::new();
        for ws in ["ws_1", "ws_2", "ws_3", "ws_4"] {
            for _ in 0..8 {
                let (tx, rx) = open();
                cancels.push(tx);
                let s = state.clone();
                tasks.push(tokio::spawn(
                    async move { s.acquire_import_read(ws, rx).await },
                ));
            }
        }
        while state.import_usage("ws_1").2 < 32 {
            tokio::task::yield_now().await;
        }
        // 9th waiter in ws_1 -> 429 IMPORT_CONCURRENCY_LIMIT; 33rd total in ws_5 -> 503.
        let (_c_dup, r_dup) = open();
        let dup = match state.acquire_import_read("ws_1", r_dup).await {
            Err(ImportWaitError::Busy(f)) => f,
            other => panic!("expected 429, got {other:?}"),
        };
        assert_eq!(dup.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(dup.code, "IMPORT_CONCURRENCY_LIMIT");
        assert_eq!(dup.retry_after, Some("1"));

        let (_c_full, r_full) = open();
        let full = match state.acquire_import_read("ws_5", r_full).await {
            Err(ImportWaitError::Busy(f)) => f,
            other => panic!("expected 503, got {other:?}"),
        };
        assert_eq!(full.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(full.code, "IMPORT_CONCURRENCY_LIMIT");
        assert_eq!(full.retry_after, Some("1"));

        drop(cancels);
        for task in tasks {
            assert!(matches!(task.await.unwrap(), Err(ImportWaitError::Aborted)));
        }
        drop((ga, gc));
        assert_eq!(state.import_usage("ws_1"), (0, 0, 0));

        // Wait deadline returns 503 IMPORT_CONCURRENCY_LIMIT.
        let short = SharedState::with_import_wait(Duration::from_millis(20));
        let (_cs1, rs1) = open();
        let _gs1 = short.acquire_import_read("ws_1", rs1).await.unwrap();
        let (_cs2, rs2) = open();
        let timed_out = match short.acquire_import_read("ws_1", rs2).await {
            Err(ImportWaitError::Busy(f)) => f,
            other => panic!("expected 503 timeout, got {other:?}"),
        };
        assert_eq!(timed_out.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(timed_out.code, "IMPORT_CONCURRENCY_LIMIT");
        assert_eq!(timed_out.retry_after, Some("1"));
        assert_eq!(short.import_usage("ws_1").2, 0);
    }

    #[test]
    fn r2_cursors_queries_and_content_guide_sync() {
        let tpl = encode_template_cursor("2026-12-18 14:30:00.5+00", "tpl_1").unwrap();
        assert_eq!(
            decode_template_cursor(&tpl),
            Some(TemplateCursor {
                at: "2026-12-18 14:30:00.5+00".into(),
                id: "tpl_1".into(),
            })
        );
        let pipe = encode_pipe_cursor("2026-12-18 14:30:00+00", "bpa_1");
        assert_eq!(
            decode_pipe_cursor(&pipe),
            Some(PipeCursor {
                at: "2026-12-18 14:30:00+00".into(),
                id: "bpa_1".into(),
            })
        );
        let bind = "0123456789abcdef01234567";
        let logc = encode_log_cursor("2026-12-18T14:30:00.123456Z", "sent", "em_1", bind).unwrap();
        assert_eq!(
            decode_log_cursor(&logc),
            Some(LogCursor {
                at: "2026-12-18T14:30:00.123456Z".into(),
                direction: "sent".into(),
                id: "em_1".into(),
                binding: bind.into(),
            })
        );
        assert_eq!(
            encode_uri_component("a/b c_1-2.~!'()*"),
            "a%2Fb%20c_1-2.~!'()*"
        );
        assert!(match_route("/v1/billing/ledger", Some("cursor=9223372036854775807")).is_some());
        assert!(match_route("/v1/billing/ledger", Some("cursor=9223372036854775808")).is_none());
        assert!(match_route("/v1/billing/payments/bpa_1", None).is_some());
        assert!(match_route(&format!("/v1/billing/payments/{}", "a".repeat(101)), None).is_none());
        assert!(match_route("/v1/app-passwords", Some("inboxId=mbx_1")).is_none());
        assert!(match_route("/v1/app-passwords", None).is_some());
        assert!(match_route(
            "/v1/metrics",
            Some("from=2026-12-01T00%3A00%3A00Z&to=2026-12-18T00:00:00.000Z&include=previous%2Cstreams")
        ).is_some());
        assert!(match_route("/v1/metrics", Some("region=us-east-1")).is_none());
        assert!(match_route("/v1/logs", Some("counts=true")).is_none());
        assert!(match_route("/v1/logs", Some("counts=false&direction=sent")).is_some());
        assert!(match_route("/v1/logs", Some("direction=sent&status=received")).is_none());
        assert!(
            match_route(
                "/v1/logs",
                Some("from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z")
            )
            .is_none()
        );
        assert!(
            match_route(
                "/v1/lists/lst_1/members",
                Some("consent=subscribed&risky=true")
            )
            .is_some()
        );
        assert!(match_route("/v1/lists/lst_1/members", Some("search=ada")).is_none());

        // Verify embedded campaign_content_guide.md stays aligned with api/src/campaigns/blocks.ts.
        let embedded = include_str!("campaign_content_guide.md");
        let blocks = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../api/src/campaigns/blocks.ts"
        ))
        .unwrap();
        let marker = "export const CAMPAIGN_CONTENT_GUIDE = `";
        let start = blocks.find(marker).unwrap() + marker.len();
        let bytes = blocks.as_bytes();
        let mut i = start;
        let mut raw = String::new();
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 1;
                match bytes[i] {
                    b'n' => raw.push('\n'),
                    b't' => raw.push('\t'),
                    b'`' => raw.push('`'),
                    b'\\' => raw.push('\\'),
                    b'$' => raw.push('$'),
                    other => raw.push(char::from(other)),
                }
                i += 1;
            } else if bytes[i] == b'`' {
                break;
            } else {
                let ch = blocks[i..].chars().next().unwrap();
                raw.push(ch);
                i += ch.len_utf8();
            }
        }
        let expected = raw
            .replace("${productName}", "Nightmail")
            .replace(
                "${SEND_LIMITS.screen.campaignBytes.toLocaleString('en-US')}",
                "131,072",
            )
            .replace("${linkDomain}", "links.nightmailedge.com");
        assert_eq!(
            embedded, expected,
            "campaign_content_guide.md is out of sync with api/src/campaigns/blocks.ts"
        );
    }

    #[test]
    fn r3_routes_cursors_display_text_and_fixtures() {
        assert!(match_route("/v1/inbound/policy", None).is_some());
        assert!(match_route("/v1/inbound/policy", Some("a=1")).is_none());
        assert!(match_route("/v1/inbound/domains", None).is_some());
        assert!(
            match_route(
                "/v1/inbound/domains/dom_1/subdomains",
                Some("status=all&cursor=a.example.com&limit=10")
            )
            .is_some()
        );
        assert!(
            match_route(
                "/v1/inbound/addresses",
                Some("domain=EXAMPLE.COM&permanent=true")
            )
            .is_some()
        );
        assert!(match_route("/v1/inbound/addresses", Some("q=support")).is_none());
        assert!(match_route("/v1/inboxes", Some("type=ephemeral&status=active")).is_some());
        assert!(match_route("/v1/inboxes", Some("q=foo")).is_none());
        assert!(match_route("/v1/inboxes/mbx_1/changes", None).is_none());
        assert!(match_route("/v1/inboxes/mbx_1/changes", Some("since=0")).is_some());
        assert!(match_route("/v1/inboxes/mbx_1/changes", Some("since=01")).is_none());
        assert!(
            match_route(
                "/v1/inboxes/mbx_1/changes",
                Some("since=999999999999999999")
            )
            .is_some()
        );
        assert!(
            match_route(
                "/v1/inboxes/mbx_1/changes",
                Some("since=1000000000000000000")
            )
            .is_none()
        );
        assert!(match_route("/v1/inbound/threads", Some("view=inbox&limit=20")).is_some());
        assert!(match_route("/v1/inbound/threads", Some("q=hello")).is_none());
        assert!(
            match_route(
                "/v1/inbound/messages",
                Some("includeDelivery=true&direction=outbound")
            )
            .is_some()
        );
        assert!(match_route("/v1/routing", Some("format=config")).is_some());
        assert!(match_route("/v1/routing", Some("format=other")).is_none());
        assert!(match_route("/v1/routing/routes", Some("cursor=*%40acme.com&limit=50")).is_some());
        assert!(
            match_route(
                "/v1/routing/audit",
                Some("cursor=12%3Arte_1&since=2026-12-01T00%3A00%3A00Z")
            )
            .is_some()
        );
        assert!(match_route("/v1/routing/versions", Some("cursor=0")).is_some());
        assert!(match_route("/v1/routing/versions/0", Some("cursor=0")).is_some());
        assert!(match_route("/v1/routing/versions/01", None).is_none());
        assert!(match_route("/v1/rules", Some("version=42")).is_some());
        assert!(match_route("/v1/rules", Some("version=0")).is_none());
        assert!(match_route("/v1/rules", Some("version=2147483648")).is_none());
        assert!(match_route("/v1/rules/scripts/my-rule-1", None).is_some());
        assert!(match_route("/v1/rules/scripts/Bad", None).is_none());
        assert!(match_route("/v1/rules/history", Some("cursor=5&limit=10")).is_some());
        assert!(match_route("/v1/rules/recipes", None).is_some());
        assert!(match_route("/v1/rules/templates", None).is_some());
        assert!(match_route("/v1/rules/typings", None).is_some());
        // R5c/R5d-owned reads (were deferred in R3/R4); S3/R2/parse5/search variants stay unowned.
        assert!(match_route("/v1/inbound/overview", None).is_some());
        assert!(match_route("/v1/inbound/overview", Some("q=hi")).is_none());
        assert!(match_route("/v1/inbound/endpoints", None).is_some());
        assert!(match_route("/v1/inbound/messages/msg_1", None).is_some());
        assert!(match_route("/v1/inbound/threads/thr_1", None).is_some());
        assert!(match_route("/v1/inboxes/mbx_1/messages", None).is_some());
        assert!(match_route("/v1/inboxes/mbx_1/messages", Some("wait=5")).is_none());
        assert!(match_route("/v1/inboxes/mbx_1/messages", Some("extract=codes")).is_none());
        assert!(match_route("/v1/inboxes/mbx_1/messages/msg_1", None).is_some());

        // R4 route grammar.
        assert!(match_route("/v1/webhooks", None).is_some());
        assert!(match_route("/v1/webhooks/wh_1", None).is_some());
        assert!(match_route("/v1/webhooks/wh_1/secret", None).is_some());
        assert!(match_route("/v1/inbound/webhooks", Some("eventType=message.received")).is_some());
        assert!(match_route("/v1/inbound/webhooks", Some("eventType=bogus")).is_none());
        assert!(match_route("/v1/inbound/webhooks/mwh_1", None).is_some());
        assert!(match_route("/v1/endpoints", Some("type=forward&limit=200")).is_some());
        assert!(match_route("/v1/endpoints", Some("limit=201")).is_none());
        assert!(match_route("/v1/endpoints/ops-alert", None).is_some());
        assert!(match_route("/v1/endpoints/Bad", None).is_none());
        assert!(match_route("/v1/endpoints/ops-alert/reply-forwarding", None).is_some());
        assert!(match_route("/v1/domains", Some("limit=10&refresh=false")).is_some());
        assert!(match_route("/v1/domains", Some("limit=11")).is_none());
        assert!(match_route("/v1/domains", Some("region=us-east-2")).is_none());
        assert!(match_route("/v1/domains/dom_1", None).is_some());
        assert!(match_route("/v1/overview/setup", None).is_some());
        assert!(
            match_route(
                "/v1/campaigns",
                Some("archived=true&state=done&newsletter=false")
            )
            .is_some()
        );
        assert!(match_route("/v1/campaigns", Some("listId=lst_1")).is_none());
        assert!(match_route("/v1/campaigns/cmp_1", None).is_some());
        assert!(match_route("/v1/campaigns/cmp_1/audience", None).is_some());
        assert!(match_route("/v1/campaigns/cmp_1/audience", Some("readiness=true")).is_none());
        assert!(match_route("/v1/newsletters/lst_1", None).is_some());
        assert!(match_route("/v1/emails/em_1/detail", None).is_some());
        assert!(match_route("/v1/campaigns/cmp_1/stats", None).is_some());
        assert!(match_route("/v1/contact-imports/imp_1", None).is_some());
        assert!(match_route("/v1/inboxes/mbx_1/app-passwords", None).is_some());
        assert!(match_route("/v1/inbound/events", None).is_some());
        assert!(
            match_route(
                "/v1/inbound/events",
                Some("wait=0&after=0&types=message.received%2Cmessage.junk")
            )
            .is_some()
        );
        assert!(match_route("/v1/inbound/events", Some("wait=5")).is_none());
        assert!(match_route("/v1/inbound/events", Some("addressId=a&addressIds=b")).is_none());
        assert!(match_route("/v1/rules/version", None).is_some());
        assert!(match_route("/v1/rules/version", Some("wait=25")).is_some());
        assert!(match_route("/v1/rules/version", Some("after=3&wait=0")).is_some());
        assert!(match_route("/v1/rules/version", Some("after=3")).is_none());
        assert!(match_route("/v1/rules/version", Some("endpoints=10&wait=1")).is_none());
        assert!(match_route("/v1/sender-score", None).is_some());

        // R4 public routes.
        assert!(match_public_route("/v1/public/stats", None, "mail.example", None).is_some());
        assert!(
            match_public_route("/v1/public/stats", Some("a=1"), "mail.example", None).is_none()
        );
        let tok = format!("u_{}", "a".repeat(64));
        assert_eq!(
            match_public_route(
                &format!("/unsubscribe/{tok}"),
                None,
                "Mail.Example.:443",
                Some("text/html, */*")
            ),
            Some(PublicTarget::UnsubscribeByLink {
                token: tok,
                host: "mail.example".into(),
                wants_html: true,
            })
        );
        assert!(match_public_route("/unsubscribe/u_short", None, "mail.example", None).is_none());
        assert!(!accepts_html("application/json"));
        assert!(!accepts_html("mytext/html"));
        assert!(accepts_html("TEXT/HTML;q=0.9"));

        // Inbound cursor requires trailing Z (Zod z.iso.datetime()).
        let ok_cur = base64url_encode(br#"["2026-12-18T14:30:00.123456Z","thr_1"]"#);
        assert_eq!(
            decode_inbound_cursor(&ok_cur),
            Some(TemplateCursor {
                at: "2026-12-18T14:30:00.123456Z".into(),
                id: "thr_1".into(),
            })
        );
        let bad_off = base64url_encode(br#"["2026-12-18T14:30:00+00:00","thr_1"]"#);
        assert_eq!(decode_inbound_cursor(&bad_off), None);

        // display_text edge cases matching api/src/mailbox/inboxes/content.ts.
        use display_text::display_text;
        assert_eq!(display_text("Hello world"), "Hello world");
        assert_eq!(display_text("a\u{200B}b\u{FEFF}c\u{202E}d"), "abcd");
        assert_eq!(display_text("a\u{200D}b"), "ab");
        assert_eq!(display_text("م\u{200C}ا"), "م\u{200C}ا");
        assert_eq!(
            display_text("👨\u{200D}👩\u{200D}👧"),
            "👨\u{200D}👩\u{200D}👧"
        );
        assert_eq!(display_text("1\u{FE0F}\u{20E3}"), "1\u{FE0F}\u{20E3}");
        assert_eq!(display_text("1\u{FE0F}"), "1");
        assert_eq!(display_text("❤\u{FE0F}\u{200D}🔥"), "❤\u{FE0F}\u{200D}🔥");
        assert_eq!(display_text("a\u{E0001}b"), "ab");

        // fit_page_by_bytes keeps at least one item even when oversized.
        assert_eq!(fit_page_by_bytes(&[], false, 100, 10), (0, false));
        assert_eq!(fit_page_by_bytes(&[500], false, 100, 10), (1, false));
        assert_eq!(fit_page_by_bytes(&[40, 40, 40], false, 100, 10), (2, true));

        // sort_js_jsonb_keys puts array indices first numerically, then jsonb (len, bytewise).
        let mut ks: Vec<String> = ["zeta", "ab", "10", "2", "0", "aa", "01"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        sort_js_jsonb_keys(&mut ks);
        assert_eq!(ks, ["0", "2", "10", "01", "aa", "ab", "zeta"]);

        // Embedded ritual fixtures parse cleanly.
        let recipes: Value = serde_json::from_str(include_str!("rule_recipes.json")).unwrap();
        assert_eq!(recipes["decisionPricePerThousand"], "0.00");
        assert_eq!(recipes["data"].as_array().unwrap().len(), 10);
        let typings: Value = serde_json::from_str(include_str!("rule_typings_base.json")).unwrap();
        assert!(
            typings["prefix"]
                .as_str()
                .unwrap()
                .contains("declare const endpoints:")
        );
        assert!(!typings["baseCompletions"].as_array().unwrap().is_empty());
    }

    #[test]
    fn r6a_reads_require_explicit_external_config_and_stay_off_reads_slot() {
        use std::ffi::OsString;
        let load = |vars: &[(&str, &str)]| {
            crate::config::Config::load(|name| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| OsString::from(v))
            })
            .unwrap()
            .owned
            .unwrap()
        };
        let base = [
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
        ];
        let unconfigured = load(&base);
        // Hosted-like config without R6a credentials/opt-in flags.
        let root = "0123456789abcdef0123456789abcdef0123456789abcdef";
        let hosted_minimal = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("MULTI_TENANT", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("NIGHTMAIL_ROOT_SECRET", root),
            ("ENABLE_LIVE_SES", "true"),
        ]);
        let r6a_paths = [
            ("/v1/settings/ses", None),
            ("/v1/settings/ses", Some("region=us-east-2")),
            ("/v1/attachments/attachment_1/content", None),
            ("/v1/template-assets/tasset_1/content", None),
            ("/v1/inbound/messages/msg_1/attachments/matt_1", None),
            (
                "/v1/inbound/messages/msg_1/parts/matt_1",
                Some("addressId=mbx_1"),
            ),
            ("/v1/inboxes/mbx_1/messages/msg_1/attachments/matt_1", None),
        ];
        for (path, query) in r6a_paths {
            let target = match_route(path, query).expect(path);
            assert!(!target.reads_slot_eligible(), "{path}");
            assert!(!target.supported_by(&unconfigured), "unconfigured {path}");
            assert!(
                !target.supported_by(&hosted_minimal),
                "hosted_minimal {path}"
            );
        }
        let aws_no_public = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            (
                "AWS_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
        ]);
        for path in [
            "/v1/inbound/messages/msg_1/attachments/matt_1",
            "/v1/inbound/messages/msg_1/parts/matt_1",
            "/v1/inboxes/mbx_1/messages/msg_1/attachments/matt_1",
        ] {
            assert!(
                !match_route(path, None)
                    .unwrap()
                    .supported_by(&aws_no_public),
                "missing PUBLIC_URL {path}"
            );
        }
        assert!(match_route("/v1/settings/ses", Some("region=BAD")).is_none());
    }

    #[test]
    fn r6b_reads_require_explicit_config_and_stay_off_reads_slot() {
        use std::ffi::OsString;
        let load = |vars: &[(&str, &str)]| {
            crate::config::Config::load(|name| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| OsString::from(v))
            })
            .unwrap()
            .owned
            .unwrap()
        };
        let unconfigured = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
        ]);
        let hosted_minimal = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("MULTI_TENANT", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            (
                "NIGHTMAIL_ROOT_SECRET",
                "0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ("ENABLE_LIVE_SES", "true"),
        ]);
        for (path, query) in [
            ("/v1/templates/tpl_1/preview", None),
            ("/v1/templates/tpl_1/preview", Some("published=true")),
            ("/v1/campaigns/cmp_1/preview", None),
            ("/v1/regions/us-east-1/discovery", None),
            ("/v1/regions/us-east-1/discovery", Some("refresh=true")),
        ] {
            let target = match_route(path, query).expect(path);
            assert!(!target.reads_slot_eligible(), "{path}");
            assert!(!target.supported_by(&unconfigured), "unconfigured {path}");
        }
        assert!(
            !match_route("/v1/regions/us-east-1/discovery", None)
                .unwrap()
                .supported_by(&hosted_minimal)
        );
        assert!(match_route("/v1/templates/tpl_1/preview", Some("published=1")).is_none());
        assert!(match_route("/v1/regions/BAD/discovery", None).is_none());
        assert!(match_route("/v1/regions/us-east-1/discovery", Some("refresh=1")).is_none());
        let dc = match_public_route(
            "/v1/domains/dom_1/dns-setup/return/abc.def",
            Some("state=abc.def"),
            "nightmail.dev",
            None,
        )
        .expect("completeDomainDnsSetup");
        assert!(!dc.reads_slot_eligible());
        assert!(!dc.supported_by(&unconfigured));
        assert!(dc.supported_by(&hosted_minimal));
        assert!(
            match_public_route(
                "/v1/domains/dom_1/dns-setup/return/bad%20tok",
                None,
                "nightmail.dev",
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn r7_reads_require_explicit_config_and_stay_off_reads_slot() {
        use std::ffi::OsString;
        let load = |vars: &[(&str, &str)]| {
            crate::config::Config::load(|name| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| OsString::from(v))
            })
            .unwrap()
            .owned
            .unwrap()
        };
        let unconfigured = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
        ]);
        let no_cdp = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            (
                "NIGHTMAIL_ROOT_SECRET",
                "0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ("S3_BUCKET", "b"),
            ("S3_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            (
                "S3_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
        ]);
        let with_cdp = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            (
                "NIGHTMAIL_ROOT_SECRET",
                "0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ("S3_BUCKET", "b"),
            ("S3_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            (
                "S3_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
            ("NIGHTMAIL_BROWSER_CDP_URL", "http://127.0.0.1:9222"),
        ]);
        for (path, query) in [
            ("/v1/campaigns/cmp_1/preview-image", None),
            ("/v1/templates/tpl_1/preview-image", None),
            ("/v1/templates/tpl_1/preview-image", Some("published=true")),
        ] {
            let target = match_route(path, query).expect(path);
            assert!(!target.reads_slot_eligible(), "{path}");
            assert!(!target.supported_by(&unconfigured), "unconfigured {path}");
            assert!(!target.supported_by(&no_cdp), "no_cdp {path}");
            assert!(target.supported_by(&with_cdp), "with_cdp {path}");
        }
        assert!(match_route("/v1/templates/tpl_1/preview-image", Some("published=1")).is_none());
        assert!(match_route("/v1/campaigns/cmp_1/preview-image", Some("x=1")).is_none());
    }
}
