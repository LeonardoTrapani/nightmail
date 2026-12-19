//! R5d `w2`: AudienceQL, segment preview, and contact import writes (5 operations).
//!
//! - `previewSegment` (`POST /v1/segments/{id}/preview`, `api/src/audience/routes.ts:301`)
//! - `queryAudience` (`POST /v1/audience-query/query`, `api/src/audience/query.ts:360`)
//! - `planAudienceMutation` (`POST /v1/audience-query/plan`, `api/src/audience/query.ts:367`)
//! - `previewContactImport` (`POST /v1/contact-imports`, `api/src/audience/imports.ts:187`)
//! - `commitContactImport` (`POST /v1/contact-imports/{id}/commit`, `api/src/audience/imports.ts:264`)
//!
//! All five are under `unrestrictedRoute` (`api/src/app.ts:465-469`), so a key limited to sender domains is refused
//! first (`UNRESTRICTED_KEY_REQUIRED`), then the handler's permission: read for the two reads, manage for the rest.
//! An `Idempotency-Key` on `planAudienceMutation` and `previewContactImport` is claimed between the two
//! (`authenticatedCreates`), in the transaction that writes the plan or the preview, so a refusal releases it.
//!
//! `prepare` owns only bodies TypeScript's Zod schemas accept. An AudienceQL statement is parsed whole there
//! (`api/src/audience/query.ts`), its refusal kept to answer after the key's own refusals as TypeScript throws it.
//! A statement Rust can't be sure to read as JavaScript's regular expressions do is TypeScript's: one with U+0000,
//! U+0085 or white space outside ASCII, a refusal that would quote half a surrogate pair, a field named after an
//! `Object.prototype` member, a number no double holds, and a timestamp offset Postgres refuses.
//!
//! A CSV is parsed in `prepare` too (`forEachCsvRow`, `previewImport`): its structural refusal is kept for after
//! the preview's charge, and a row TypeScript would hand to Zod for its issues (an address or a value the fast path
//! refuses) leaves the whole request to TypeScript. What depends on the database is part of the statement that
//! authenticates the key (`reads::read_statement_gated!`), so such a request is handed back uncharged:
//! - a preview without the synced hygiene lists, or (with the DNS checks on) with a domain whose verdict isn't
//!   cached and fresh, which TypeScript would look up;
//! - a commit of an import whose stored rows and errors pass 2 MiB, or whose rows would take a contact past 50
//!   properties (TypeScript names the row in `error.field`, which `respond::Failure` can't).
//!
//! A request that only becomes TypeScript's after the key was charged is rolled back and answered
//! `503 DATABASE_CONFLICT`. TypeScript's isolate memory leases (`IMPORT_CONCURRENCY_LIMIT`, `withBoundedRead`)
//! have no counterpart here.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Map, Value};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{Json, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{CompiledSql, Database, DbError, SqlParam, Statement, WriteTx, column};
use crate::emails::Read;
use crate::reads::audience_campaigns::{Object, js_json, js_number};
use crate::reads::content_analytics::StoredImport;
use crate::reads::{HYGIENE_ALLOWED, HygieneLists, PAGE_MAX_BYTES, SharedState, not_found};
use crate::respond::{AUDIENCE_READ, AUDIENCE_WRITE, AUDIENCE_WRITE_WORKSPACE, Failure};
use crate::send::hygiene;

use super::contacts_audience::{
    PUBLIC_MAILBOXES, classify_address, domain_of, email_text, load_hygiene,
};
use super::{
    AudienceQueryTarget, AuditMeta, AuthResult, AuthenticatedKey, ClaimOutcome, IdempotencyScope,
    WriteOk, authenticate, authenticate_gated, begin_tx, begin_tx_with_timeout, canonical_json,
    carries_secret, charge_budget, claim_idempotency, complete_create_idempotency,
    create_middleware_hash, finish_write, js_len, js_trim, map_db_error, new_id, read_too_large,
    unwrap_create_replay, value_has_nul,
};

/// The content type TypeScript's own `Response`s carry on these routes.
const JSON_UTF8: &str = "application/json; charset=UTF-8";
/// `api/src/audience/schemas.ts AUDIENCE_READ_SECONDS`: the budget of an AudienceQL read.
const QUERY_SECONDS: u32 = 5;
/// `api/src/audience/segments.ts PREVIEW_READ_SECONDS`.
const PREVIEW_SECONDS: u32 = 15;
/// `api/src/audience/segments.ts PREVIEW_SMALL_LIST` and `PREVIEW_VERY_LARGE_LIST`.
const PREVIEW_SMALL_LIST: i64 = 5_000;
const PREVIEW_VERY_LARGE_LIST: i64 = 100_000;
/// `api/src/audience/query.ts AUDIENCEQL_MAX_TARGETS`.
const MAX_TARGETS: i64 = 10_000;
/// `api/src/audience/schemas.ts CONTACT_PROPERTIES_MAX_KEYS` and `CONTACT_PROPERTIES_MAX_BYTES`.
const PROPERTIES_MAX_KEYS: usize = 50;
const PROPERTIES_MAX_BYTES: usize = 16 * 1024;
/// `api/src/audience/schemas.ts IMPORT_PREVIEW_RATE_PER_MINUTE` and the budget it is counted under.
const PREVIEW_RATE: i32 = 40;
const PREVIEW_BUDGET: &str = "imports:preview";
/// The stored rows and errors past which a commit is TypeScript's (it streams them under a memory lease).
const COMMIT_PAYLOAD_MAX: i64 = 2_097_152;
/// `api/src/audience/hygiene/lists.ts RISKS`, the order `noRisks` lists them in.
const RISKS: [&str; 6] = [
    "invalid",
    "disposable",
    "typo_domain",
    "role",
    "dead",
    "no_mail_domain",
];
/// `api/src/audience/segments.ts NUMBER_TEXT`, `ISO_TEXT` and `ZONE`.
const NUMBER_TEXT: &str = "^[+-]?(?:[0-9]+(?:[.][0-9]*)?|[.][0-9]+)(?:[eE][+-]?[0-9]+)?$";
const ISO_TEXT: &str = "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])(?:[Tt](?:(?:[01][0-9]|2[0-3]):[0-5][0-9](?::[0-5][0-9](?:[.][0-9]+)?)?|24:00(?::00(?:[.]0+)?)?)(?:[Zz]|[+-](?:[01][0-9]|2[0-3])(?::?[0-5][0-9])?)?)?$";
const ZONE: &str = "([+-])([0-9]{2})(?::?([0-9]{2}))?$";
/// The columns an AudienceQL SELECT names its fields by, bare and as ` AS` clauses.
const ALIASES: [&str; 10] = [
    "f_0", "f_1", "f_2", "f_3", "f_4", "f_5", "f_6", "f_7", "f_8", "f_9",
];
const ALIASED: [&str; 10] = [
    " AS f_0", " AS f_1", " AS f_2", " AS f_3", " AS f_4", " AS f_5", " AS f_6", " AS f_7",
    " AS f_8", " AS f_9",
];

// ---------- statements ----------

/// previewContactImport's key, charged only where TypeScript would read nothing this server can't: the synced
/// hygiene lists, and with the DNS checks on (`$4`) a fresh cached verdict for every domain of `$5` that is no
/// listed provider (`api/src/audience/hygiene/lists.ts domainRisks` looks the others up).
static PREVIEW_GATE: Statement = crate::reads::read_statement_gated!(
    "write_w2d_preview_gate",
    crate::reads::auth_params!(Type::BOOL, Type::TEXT_ARRAY),
    "EXISTS (SELECT 1 FROM hygiene_lists WHERE name = 'built')
     AND (NOT $4::bool OR NOT EXISTS (
       SELECT 1 FROM unnest($5::text[]) AS d(domain)
       WHERE NOT EXISTS (SELECT 1 FROM hygiene_lists hl WHERE hl.name = 'built' AND hl.meta->'providers' ? d.domain)
         AND NOT EXISTS (SELECT 1 FROM hygiene_mail_domains m WHERE m.domain = d.domain AND m.checked_at > now() - interval '24 hours')))",
    "SELECT true AS ok"
);

/// commitContactImport's key (`$4` the import), charged unless the import's stored rows and errors pass 2 MiB or
/// a row of a preview would take a contact it updates past 50 properties.
static COMMIT_GATE: Statement = crate::reads::read_statement_gated!(
    "write_w2d_commit_gate",
    crate::reads::auth_params!(Type::TEXT),
    "NOT EXISTS (
       SELECT 1 FROM audience_imports i
       WHERE i.workspace_id = credential.workspace_id AND i.id = $4::text
         AND (octet_length(i.rows::text) + octet_length(i.errors::text) > 2097152
           OR (i.status = 'preview' AND EXISTS (
             SELECT 1 FROM jsonb_array_elements(i.rows) r
               JOIN audience_contacts c ON c.workspace_id = i.workspace_id AND c.email = r->>'email'
             WHERE (SELECT count(*) FROM jsonb_object_keys(c.properties || coalesce(r->'properties', '{}'::jsonb))) > 50))))",
    "SELECT true AS ok"
);

/// budgetedRead's `SET LOCAL statement_timeout` for an AudienceQL read (5 s).
static TIMEOUT_QUERY: Statement = Statement::write(
    "write_w2d_timeout_query",
    &[],
    "SELECT set_config('statement_timeout', '5000', true)",
);

/// The same for a segment preview, and what a commit's statements may take (15 s).
static TIMEOUT_LONG: Statement = Statement::write(
    "write_w2d_timeout_long",
    &[],
    "SELECT set_config('statement_timeout', '15000', true)",
);

/// `api/src/audience/schemas.ts findSegment`. Parameters: workspace, segment.
static SEGMENT_RULE: Statement = Statement::write(
    "write_w2d_segment_rule",
    &[Type::TEXT, Type::TEXT],
    "SELECT rule::text AS rule FROM audience_segments WHERE workspace_id = $1 AND id = $2 LIMIT 1",
);

/// `api/src/audience/schemas.ts findList`. Parameters: workspace, list.
static LIST_EXISTS: Statement = Statement::write(
    "write_w2d_list_exists",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM audience_lists WHERE workspace_id = $1 AND id = $2 LIMIT 1",
);

/// `api/src/audience/segments.ts previewSegmentCounts`: whether a list has more members than `$3`.
static LIST_PROBE: Statement = Statement::write(
    "write_w2d_list_probe",
    &[Type::TEXT, Type::TEXT, Type::INT8],
    "SELECT 1 AS found FROM audience_list_members WHERE workspace_id = $1 AND list_id = $2 ORDER BY contact_id OFFSET $3 LIMIT 1",
);

/// `api/src/audience/query.ts reference` for a list: at most two with the ID or the name. Parameters: workspace, value.
static LIST_REFERENCE: Statement = Statement::write(
    "write_w2d_list_reference",
    &[Type::TEXT, Type::TEXT],
    "SELECT id, NULL::text AS rule FROM audience_lists WHERE workspace_id = $1 AND (id = $2 OR name = $2) LIMIT 2",
);

/// The same for a segment, with its rule.
static SEGMENT_REFERENCE: Statement = Statement::write(
    "write_w2d_segment_reference",
    &[Type::TEXT, Type::TEXT],
    "SELECT id, rule::text AS rule FROM audience_segments WHERE workspace_id = $1 AND (id = $2 OR name = $2) LIMIT 2",
);

/// `api/src/audience/query.ts assertMergedPropertiesWithinLimit`: the planned contacts whose properties the
/// plan's would take past 50 keys or the size the table allows. Parameters: workspace, contact IDs, the patch.
static PLAN_PROPERTIES: Statement = Statement::write(
    "write_w2d_plan_properties",
    &[Type::TEXT, Type::TEXT_ARRAY, Type::TEXT],
    "SELECT (properties || $3::jsonb)::text AS merged, \
     (SELECT count(*)::int FROM jsonb_object_keys(properties || $3::jsonb)) AS key_count \
     FROM audience_contacts WHERE workspace_id = $1 AND id = ANY($2::text[]) AND deleted_at IS NULL \
     AND (octet_length((properties || $3::jsonb)::text) > 16640 \
     OR (SELECT count(*) FROM jsonb_object_keys(properties || $3::jsonb)) > 50) LIMIT 50",
);

/// planAudienceMutation's lock: one plan stored at a time per workspace, so the cap below holds.
static PLAN_LOCK: Statement = Statement::write(
    "write_w2d_plan_lock",
    &[Type::TEXT],
    "SELECT pg_advisory_xact_lock(275819, hashtext($1))",
);

/// Parameters: plan, workspace, the acting key, the statement, the operation's JSON, matched, expiry.
static PLAN_INSERT: Statement = Statement::write(
    "write_w2d_plan_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::TEXT,
    ],
    "INSERT INTO audience_operation_plans (id, workspace_id, actor_key_id, statement, operation, matched, expires_at, created_at) \
     VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7::timestamptz, clock_timestamp())",
);

/// `AUDIENCEQL_OPEN_PLAN_CAP`: the newest 25 unapplied plans stay. Parameters: workspace, the new plan.
static PLAN_EVICT: Statement = Statement::write(
    "write_w2d_plan_evict",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM audience_operation_plans WHERE workspace_id = $1 AND applied_at IS NULL AND id <> $2 \
     AND id IN (SELECT id FROM audience_operation_plans WHERE workspace_id = $1 AND applied_at IS NULL AND id <> $2 \
     ORDER BY created_at DESC, id DESC OFFSET 24)",
);

/// `api/src/core/http.ts budgetExhausted`. Parameters: workspace, budget, limit.
static BUDGET_EXHAUSTED: Statement = Statement::write(
    "write_w2d_budget_exhausted",
    &[Type::TEXT, Type::TEXT, Type::INT4],
    "SELECT (window_start >= date_trunc('minute', now()) AND used >= $3) AS exhausted \
     FROM api_request_budgets WHERE workspace_id = $1 AND key_id = $2",
);

/// `api/src/core/http.ts chargeBudget`, in the preview's own transaction. Parameters: workspace, budget, limit.
static PREVIEW_CHARGE: Statement = Statement::write(
    "write_w2d_preview_charge",
    &[Type::TEXT, Type::TEXT, Type::INT4],
    "INSERT INTO api_request_budgets(workspace_id, key_id, window_start, used) \
     VALUES ($1, $2, date_trunc('minute', now()), 1) \
     ON CONFLICT (workspace_id, key_id) DO UPDATE SET \
       used = CASE WHEN excluded.window_start > api_request_budgets.window_start THEN 1 ELSE least(api_request_budgets.used + 1, $3 + 1) END, \
       window_start = greatest(api_request_budgets.window_start, excluded.window_start) \
     RETURNING used",
);

/// `api/src/audience/hygiene/lists.ts domainRisks`: what is cached of these domains, and whether it is fresh.
static DOMAINS_FRESH: Statement = Statement::write(
    "write_w2d_domains_fresh",
    &[Type::TEXT_ARRAY],
    "SELECT domain, verdict, coalesce(checked_at > now() - make_interval(hours => 24), false) AS fresh \
     FROM hygiene_mail_domains WHERE domain = ANY($1::text[])",
);

/// previewContactImport's lock: one preview stored at a time per workspace, so the cap below holds.
static PREVIEW_LOCK: Statement = Statement::write(
    "write_w2d_preview_lock",
    &[Type::TEXT],
    "SELECT pg_advisory_xact_lock(275818, hashtext($1))",
);

/// Parameters: import, workspace, list or null, the risk summary, rows and errors as JSON.
static PREVIEW_INSERT: Statement = Statement::write(
    "write_w2d_preview_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO audience_imports (id, workspace_id, list_id, risk_summary, rows, errors, created_at, updated_at) \
     VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6::jsonb, clock_timestamp(), clock_timestamp()) \
     RETURNING created_at::text AS created_at, updated_at::text AS updated_at",
);

/// `IMPORT_OPEN_PREVIEW_CAP`: the newest 50 uncommitted previews stay. Parameters: workspace, the new import.
static PREVIEW_EVICT: Statement = Statement::write(
    "write_w2d_preview_evict",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM audience_imports WHERE workspace_id = $1 AND status = 'preview' AND id <> $2 \
     AND id IN (SELECT id FROM audience_imports WHERE workspace_id = $1 AND status = 'preview' AND id <> $2 \
     ORDER BY created_at DESC, id DESC OFFSET 49)",
);

/// commitContactImport: one commit at a time per workspace, without waiting for the other.
static COMMIT_TRY_LOCK: Statement = Statement::write(
    "write_w2d_commit_try_lock",
    &[Type::TEXT],
    "SELECT 1 AS held WHERE pg_try_advisory_xact_lock(275817, hashtext($1))",
);

/// `api/src/audience/schemas.ts importMetaColumns` as `reads::content_analytics::StoredImport` reads them.
macro_rules! import_meta {
    () => {
        "jsonb_build_object('id', i.id, 'workspaceId', i.workspace_id, 'listId', i.list_id, 'status', i.status, \
         'imported', i.imported, 'createdAt', i.created_at::text, 'updatedAt', i.updated_at::text, \
         'rowsRetained', i.rows_scrubbed_at IS NULL, 'errorsRetained', i.errors_scrubbed_at IS NULL, \
         'riskSummary', i.risk_summary) AS meta"
    };
}

/// The import held FOR UPDATE (`api/src/audience/imports.ts:281`). Parameters: workspace, import.
static IMPORT_LOCK: Statement = Statement::write(
    "write_w2d_import_lock",
    &[Type::TEXT, Type::TEXT],
    concat!(
        "SELECT ",
        import_meta!(),
        ", i.list_id, i.status, jsonb_array_length(i.rows)::int AS row_count, \
         (octet_length(i.rows::text) + octet_length(i.errors::text))::bigint AS payload_bytes \
         FROM audience_imports i WHERE i.workspace_id = $1 AND i.id = $2 LIMIT 1 FOR UPDATE"
    ),
);

/// A committed import's rows and errors, as Postgres writes them. Parameters: workspace, import.
static IMPORT_TEXT: Statement = Statement::write(
    "write_w2d_import_text",
    &[Type::TEXT, Type::TEXT],
    "SELECT rows::text AS rows_text, errors::text AS errors_text FROM audience_imports WHERE workspace_id = $1 AND id = $2 LIMIT 1",
);

/// The import's list, held FOR SHARE through the commit. Parameters: workspace, list.
static LIST_SHARE: Statement = Statement::write(
    "write_w2d_list_share",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM audience_lists WHERE workspace_id = $1 AND id = $2 LIMIT 1 FOR SHARE",
);

/// A commit's first statement up to its answer (`api/src/audience/imports.ts:307-333`): the import's rows upserted
/// as contacts in email order, and the first row whose contact ends past the property limits. `$1` workspace,
/// `$2` import, `$3` the UUIDv7 time prefix, `$4` whether domain verdicts count, `$5` now.
macro_rules! commit_upsert {
    ($consent:literal) => {
        concat!(
            "WITH incoming AS (
               SELECT (r->>'row')::int AS row_num, r->>'email' AS email, nullif(r->>'name', '') AS name, coalesce(r->'properties', '{}'::jsonb) AS properties, r->>'risk' AS risk,
                 m.verdict AS domain_verdict
               FROM audience_imports i CROSS JOIN LATERAL jsonb_array_elements(i.rows) r
                 LEFT JOIN hygiene_mail_domains m ON m.domain = split_part(r->>'email', '@', 2)
               WHERE i.workspace_id = $1 AND i.id = $2
             ), upserted AS (
               INSERT INTO audience_contacts AS c (id, workspace_id, email, name, properties, marketing_consent, risk)
               SELECT 'con_' || $3::text || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14), $1, email, name, properties, '",
            $consent,
            "',
                 CASE WHEN risk IS NOT NULL AND risk <> 'role' THEN risk WHEN $4 AND domain_verdict = 'no_mail' THEN 'no_mail_domain'
                   WHEN risk = 'role' THEN risk
                   WHEN EXISTS (SELECT 1 FROM audience_contacts b WHERE b.email = incoming.email AND b.suppressed
                     AND b.suppression_reason = 'hard_bounce' AND b.workspace_id <> $1::text AND b.suppressed_at > now() - interval '365 days') THEN 'dead' END
               FROM incoming ORDER BY email
               ON CONFLICT ON CONSTRAINT audience_contacts_email_scope DO UPDATE SET name = coalesce(excluded.name, c.name), properties = c.properties || excluded.properties, deleted_at = NULL, updated_at = $5::timestamptz,
                 risk = CASE WHEN c.deleted_at IS NULL THEN c.risk ELSE excluded.risk END, risk_allowed = c.risk_allowed AND c.deleted_at IS NULL
               RETURNING c.id, c.email, c.properties, (xmax = 0) AS inserted, c.marketing_consent, c.risk, c.risk_allowed
             ), bad AS (
               SELECT inc.row_num FROM upserted u JOIN incoming inc ON inc.email = u.email
               WHERE (NOT u.inserted AND (SELECT count(*) FROM jsonb_object_keys(u.properties)) > 50)
                 OR octet_length(u.properties::text) > 16640
               ORDER BY inc.row_num LIMIT 1
             )"
        )
    };
}

/// The consent records of the contacts `$from` yields, and their `operation.publishBatch` jobs a hundred events
/// each (`api/src/audience/imports.ts:334-351` and `:371-388`). The arguments are the statement's parameters.
macro_rules! commit_consent {
    ($from:literal, $workspace:literal, $import:literal, $stamp:literal, $now:literal, $policy:literal, $evidence:literal, $key:literal) => {
        concat!(
            ", audited AS (
               INSERT INTO audience_consent_audit (id, workspace_id, contact_id, email, status, source, policy_version, evidence, actor_key_id, import_id, occurred_at)
               SELECT 'cns_' || ", $stamp, "::text || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14), ", $workspace, ", id, email, 'subscribed', 'import', ",
            $policy, ", ", $evidence, ", ", $key, ", ", $import, ", ", $now, "::timestamptz
               FROM ", $from, "
               RETURNING id, contact_id
             ), numbered AS (
               SELECT id, contact_id, ((row_number() OVER () - 1) / 100) AS grp FROM audited
             ), batched AS (
               SELECT grp,
                 jsonb_build_object('events', jsonb_agg(jsonb_build_object(
                   'id', id, 'type', 'contact.subscription_changed', 'createdAt', ", $now, "::text, 'workspaceId', ", $workspace, "::text, 'region', NULL,
                   'data', jsonb_build_object('contactId', contact_id, 'status', 'subscribed', 'source', 'import')
                 ))) AS payload
               FROM (SELECT grp, id, contact_id FROM numbered ORDER BY grp) s GROUP BY grp
             ), enqueued AS (
               INSERT INTO jobs (id, workspace_id, type, payload)
               SELECT 'job_' || ", $stamp, "::text || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14), ", $workspace, ", 'operation.publishBatch', payload FROM batched
               RETURNING 1
             )"
        )
    };
}

/// What a commit's first statement answers but its consent columns. `$6`: whether the import has a list.
macro_rules! commit_answer {
    () => {
        "CASE WHEN $6 THEN ARRAY(SELECT id FROM upserted) END AS contact_ids,
           ARRAY(SELECT id FROM upserted ORDER BY hashtextextended(id, 0) LIMIT 2000) AS sample_ids,
           (SELECT jsonb_object_agg(risk, n) FROM (SELECT risk, count(*)::int AS n FROM upserted WHERE risk IS NOT NULL AND NOT risk_allowed GROUP BY risk) r) AS risky"
    };
}

/// A commit without consent: new contacts have no decision. Parameters as `commit_upsert!` and `commit_answer!`.
static COMMIT_ROWS: Statement = Statement::write(
    "write_w2d_commit_rows",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::BOOL,
    ],
    concat!(
        commit_upsert!("unknown"),
        " SELECT (SELECT row_num FROM bad) AS bad_row, 0 AS inserted_subscribed, NULL::text[] AS existing_unknown_ids, ",
        commit_answer!()
    ),
);

/// A commit that attests consent: new contacts are subscribed, with their consent records and events. Parameters
/// as `COMMIT_ROWS`, then `$7` the policy version or null, `$8` the evidence, `$9` the acting key.
static COMMIT_ROWS_CONSENT: Statement = Statement::write(
    "write_w2d_commit_rows_consent",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        commit_upsert!("subscribed"),
        commit_consent!(
            "upserted WHERE inserted",
            "$1",
            "$2",
            "$3",
            "$5",
            "$7",
            "$8",
            "$9"
        ),
        " SELECT (SELECT row_num FROM bad) AS bad_row, (SELECT count(*)::int FROM audited) AS inserted_subscribed, \
         ARRAY(SELECT id FROM upserted WHERE NOT inserted AND marketing_consent = 'unknown' ORDER BY id) AS existing_unknown_ids, ",
        commit_answer!()
    ),
);

/// A commit's second statement (`api/src/audience/imports.ts:365-389`): the import's existing contacts without a
/// decision are subscribed. Parameters: workspace, their IDs, now, the UUIDv7 time prefix, the policy version or
/// null, the evidence, the acting key, the import.
static COMMIT_SUBSCRIBE: Statement = Statement::write(
    "write_w2d_commit_subscribe",
    &[
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        "WITH changed AS (
           UPDATE audience_contacts c SET marketing_consent = 'subscribed', updated_at = $3::timestamptz
           WHERE c.workspace_id = $1 AND c.id = ANY($2::text[]) AND c.marketing_consent = 'unknown'
           RETURNING c.id, c.email
         )",
        commit_consent!("changed", "$1", "$8", "$4", "$3", "$5", "$6", "$7"),
        " SELECT (SELECT count(*)::int FROM audited) AS subscribed, (SELECT count(*)::int FROM enqueued) AS jobs_enqueued"
    ),
);

/// A commit's third statement (`api/src/audience/imports.ts:394-398`). Parameters: workspace, list, contact IDs.
static COMMIT_MEMBERS: Statement = Statement::write(
    "write_w2d_commit_members",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY],
    "INSERT INTO audience_list_members (workspace_id, list_id, contact_id) \
     SELECT $1, $2::text, cid FROM unnest($3::text[]) AS cid ON CONFLICT DO NOTHING",
);

/// The import marked committed. Parameters: workspace, import, rows imported, a sample of its contacts, the risk
/// summary, now.
static IMPORT_COMMIT: Statement = Statement::write(
    "write_w2d_import_commit",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        "UPDATE audience_imports i SET status = 'committed', imported = $3, sample_contact_ids = $4, risk_summary = $5::jsonb, \
         consent_linked_at = $6::timestamptz, updated_at = $6::timestamptz WHERE i.workspace_id = $1 AND i.id = $2 RETURNING ",
        import_meta!(),
        ", i.rows::text AS rows_text, i.errors::text AS errors_text"
    ),
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &PREVIEW_GATE,
        &COMMIT_GATE,
        &TIMEOUT_QUERY,
        &TIMEOUT_LONG,
        &SEGMENT_RULE,
        &LIST_EXISTS,
        &LIST_PROBE,
        &LIST_REFERENCE,
        &SEGMENT_REFERENCE,
        &PLAN_PROPERTIES,
        &PLAN_LOCK,
        &PLAN_INSERT,
        &PLAN_EVICT,
        &BUDGET_EXHAUSTED,
        &PREVIEW_CHARGE,
        &DOMAINS_FRESH,
        &PREVIEW_LOCK,
        &PREVIEW_INSERT,
        &PREVIEW_EVICT,
        &COMMIT_TRY_LOCK,
        &IMPORT_LOCK,
        &IMPORT_TEXT,
        &LIST_SHARE,
        &COMMIT_ROWS,
        &COMMIT_ROWS_CONSENT,
        &COMMIT_SUBSCRIBE,
        &COMMIT_MEMBERS,
        &IMPORT_COMMIT,
    ]
}
// ---------- commands ----------

/// A create's `Idempotency-Key` and the body as `JSON.parse` reads it, which the claim's hash covers
/// (`api/src/core/idempotency.ts idempotentCreates`).
#[derive(Debug)]
pub(crate) struct Idem {
    key: String,
    raw: Value,
}

/// `api/src/audience/schemas.ts ImportCommit`'s consent, validated.
#[derive(Debug)]
pub(crate) struct Consent {
    evidence: String,
    policy_version: Option<String>,
}

#[derive(Debug)]
pub(crate) enum Command {
    PreviewSegment {
        segment_id: String,
        list_id: Option<String>,
    },
    /// The SELECT, or the refusal its text earns once the key may read.
    QueryAudience(Box<Result<Select, Failure>>),
    PlanAudienceMutation {
        statement: String,
        /// The mutation, or the refusal its text earns once the key may manage.
        parsed: Box<Result<Mutation, Failure>>,
        idem: Option<Idem>,
    },
    PreviewContactImport(Box<ImportPreview>),
    CommitContactImport {
        import_id: String,
        consent: Option<Consent>,
    },
}

/// The body as a JSON object. Text with U+0000 is TypeScript's to refuse (Postgres stores none).
fn parsed(body: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(body).ok()?;
    (value.is_object() && !value_has_nul(&value)).then_some(value)
}

/// A strict object's members: none but `names`.
fn known(fields: &Map<String, Value>, names: &[&str]) -> Option<()> {
    fields
        .keys()
        .all(|name| names.contains(&name.as_str()))
        .then_some(())
}

/// An optional member: nothing when absent, `read`'s value when it is valid, and no command otherwise (null too).
fn optional<'a, T>(
    value: Option<&'a Value>,
    read: impl FnOnce(&'a Value) -> Option<T>,
) -> Option<Option<T>> {
    match value {
        None => Some(None),
        Some(value) => read(value).map(Some),
    }
}

/// `z.string().trim().min(min).max(max)`: the trimmed text, in UTF-16 units.
fn trimmed(value: &Value, min: usize, max: usize) -> Option<String> {
    let text = value.as_str()?;
    // Rust counts U+0085 as white space and String.prototype.trim keeps it: TypeScript's to read.
    if text.contains('\u{85}') {
        return None;
    }
    let text = js_trim(text);
    (min..=max).contains(&js_len(text)).then(|| text.to_owned())
}

/// `z.string().min(min).max(max)`: the text as it is.
fn plain(value: &Value, min: usize, max: usize) -> Option<&str> {
    let text = value.as_str()?;
    (min..=max).contains(&js_len(text)).then_some(text)
}

/// The create middleware's part of a request: its key and the parsed body, when the body hashes as TypeScript
/// hashes it.
fn keyed(raw: &Value, idempotency_key: Option<&str>) -> Option<Option<Idem>> {
    let Some(key) = idempotency_key else {
        return Some(None);
    };
    canonical_json(raw)?;
    Some(Some(Idem {
        key: key.to_owned(),
        raw: raw.clone(),
    }))
}

/// `{ statement }` of queryAudience and planAudienceMutation: the statement as Zod trims it, when every
/// character of it is one this server reads as JavaScript does.
fn statement_of(raw: &Value) -> Option<String> {
    let fields = raw.as_object()?;
    known(fields, &["statement"])?;
    let statement = trimmed(fields.get("statement")?, 1, 4000)?;
    (!statement.chars().any(foreign)).then_some(statement)
}

/// A parse's outcome as a command keeps it: the refusal is the request's answer, later.
fn kept<T>(outcome: Result<T, Stop>) -> Option<Result<T, Failure>> {
    match outcome {
        Ok(value) => Some(Ok(value)),
        Err(Stop::Refused(failure)) => Some(Err(*failure)),
        Err(Stop::Unowned) => None,
    }
}

pub(crate) fn prepare(
    target: AudienceQueryTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    _settings: &Owned,
) -> Option<Command> {
    match target {
        AudienceQueryTarget::PreviewSegment(segment_id) => {
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["listId"])?;
            let list_id = optional(fields.get("listId"), |value| {
                plain(value, 1, 120).map(str::to_owned)
            })?;
            Some(Command::PreviewSegment {
                segment_id,
                list_id,
            })
        }
        AudienceQueryTarget::QueryAudience => {
            let statement = statement_of(&parsed(body)?)?;
            Some(Command::QueryAudience(Box::new(kept(select(&statement))?)))
        }
        AudienceQueryTarget::PlanAudienceMutation => {
            let raw = parsed(body)?;
            let statement = statement_of(&raw)?;
            let idem = keyed(&raw, idempotency_key)?;
            let parsed = Box::new(kept(mutation(&statement))?);
            Some(Command::PlanAudienceMutation {
                statement,
                parsed,
                idem,
            })
        }
        AudienceQueryTarget::PreviewContactImport => {
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["csv", "listId", "mapping"])?;
            let csv = plain(fields.get("csv")?, 1, 5 * 1024 * 1024)?;
            let list_id = optional(fields.get("listId"), |value| {
                plain(value, 1, 120).map(str::to_owned)
            })?;
            let mapping = fields.get("mapping")?.as_object()?;
            let mut columns: [Option<&str>; 5] = [None; 5];
            known(mapping, &MAPPED)?;
            for (slot, name) in columns.iter_mut().zip(MAPPED) {
                *slot = optional(mapping.get(name), |value| plain(value, 1, 200))?;
            }
            // `mapping.email` is required.
            columns.first().copied().flatten()?;
            let idem = keyed(&raw, idempotency_key)?;
            // A keyed preview's answer is stored whole for its replay: a large one, or one TypeScript might
            // withhold, is TypeScript's to store.
            if idem.is_some() && (body.len() > 32_768 || carries_secret(&raw, 0)) {
                return None;
            }
            let sheet = kept(sheet(csv, &columns))?;
            Some(Command::PreviewContactImport(Box::new(ImportPreview {
                list_id,
                sheet,
                idem,
            })))
        }
        AudienceQueryTarget::CommitContactImport(import_id) => {
            // The body is optional (`required: false`): none is `{}`.
            if body.is_empty() {
                return Some(Command::CommitContactImport {
                    import_id,
                    consent: None,
                });
            }
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["consent"])?;
            let consent = optional(fields.get("consent"), |value| {
                let consent = value.as_object()?;
                known(consent, &["status", "evidence", "policyVersion"])?;
                (consent.get("status")?.as_str()? == "subscribed").then_some(())?;
                Some(Consent {
                    evidence: trimmed(consent.get("evidence")?, 1, 2000)?,
                    policy_version: optional(consent.get("policyVersion"), |value| {
                        trimmed(value, 1, 120)
                    })?,
                })
            })?;
            Some(Command::CommitContactImport { import_id, consent })
        }
    }
}

// ---------- AudienceQL (`api/src/audience/query.ts`) ----------

/// What ends a statement's parse: TypeScript's refusal, or a shape only TypeScript reads as it does.
#[derive(Debug)]
enum Stop {
    Refused(Box<Failure>),
    Unowned,
}

/// A 422 about the statement.
fn statement_failure(code: &'static str, message: impl Into<String>) -> Failure {
    let mut failure = Failure::new(StatusCode::UNPROCESSABLE_ENTITY, code, message);
    failure.field = Some("statement");
    failure
}

fn refused(message: impl Into<String>) -> Stop {
    Stop::Refused(Box::new(statement_failure("AUDIENCEQL_INVALID", message)))
}

fn unterminated() -> Stop {
    refused("AudienceQL contains an unterminated string.")
}

/// JavaScript's `\s` among the characters a statement may hold.
fn is_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r' | ' ')
}

/// A character whose handling differs between this server and JavaScript: U+0000 (Postgres stores none), U+0085
/// (white space to Rust's trim only) and the white space `\s` and `trim` know outside ASCII.
fn foreign(c: char) -> bool {
    const SPACES: [char; 8] = [
        '\u{a0}', '\u{1680}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}', '\u{3000}',
        '\u{feff}',
    ];
    c == '\0' || c == '\u{85}' || SPACES.contains(&c) || ('\u{2000}'..='\u{200a}').contains(&c)
}

/// `String.prototype.trim` of text that holds no `foreign` character.
fn trim_spaces(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// `text.slice(0, units)`. Nothing when that would end inside a surrogate pair.
fn js_slice(text: &str, units: usize) -> Option<&str> {
    let mut used = 0;
    for (at, c) in text.char_indices() {
        if used == units {
            return text.get(..at);
        }
        used += c.len_utf16();
        if used > units {
            return None;
        }
    }
    Some(text)
}

/// `JSON.stringify` of a string.
fn json_text(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

/// `clean`: no semicolons, comments or long runs of white space. (Zod already trimmed and bounded the statement.)
fn clean(statement: &str) -> Result<(), Stop> {
    if statement.contains(';') || statement.contains("--") || statement.contains("/*") {
        return Err(refused(
            "AudienceQL does not allow semicolons, comments, or multiple statements.",
        ));
    }
    let mut run = 0;
    for c in statement.chars() {
        run = if is_space(c) { run + 1 } else { 0 };
        if run >= 32 {
            return Err(refused(
                "AudienceQL does not allow long runs of whitespace.",
            ));
        }
    }
    Ok(())
}

/// One step of a statement's pattern, as JavaScript's backtracking matcher takes it.
#[derive(Clone, Copy)]
enum Node {
    /// Literal text, ASCII case-insensitive.
    Word(&'static str),
    /// `\s+`, longest first.
    Space,
    /// `([\s\S]+?)` into a capture, shortest first.
    Lazy(usize),
    /// `(\d+)` into a capture, longest first.
    Digits(usize),
    /// `(?:...)?` over the next so many nodes: with them first, then without.
    Maybe(usize),
    /// `$`.
    End,
}

use Node::{Digits, End, Lazy, Maybe, Space, Word};

/// `/^SELECT\s+(.+?)\s+FROM\s+contacts(?:\s+WHERE\s+(.+?))?(?:\s+LIMIT\s+(\d+))?$/is`.
const SELECT: &[Node] = &[
    Word("SELECT"),
    Space,
    Lazy(0),
    Space,
    Word("FROM"),
    Space,
    Word("contacts"),
    Maybe(4),
    Space,
    Word("WHERE"),
    Space,
    Lazy(1),
    Maybe(4),
    Space,
    Word("LIMIT"),
    Space,
    Digits(2),
    End,
];

/// `/^([\s\S]+?)\s+LIMIT\s+(\d+)$/i`.
const LIMITED: &[Node] = &[Lazy(0), Space, Word("LIMIT"), Space, Digits(1), End];

/// A backtracking match of `nodes` from the start of `chars`, trying alternatives in JavaScript's order so the
/// captures are the ones its first match has. A node that failed at a position fails there again (the patterns
/// have no backreferences), which keeps the search linear in the positions tried.
struct Matcher<'a> {
    chars: &'a [char],
    nodes: &'a [Node],
    failed: Vec<bool>,
    captures: [Option<(usize, usize)>; 3],
}

impl Matcher<'_> {
    fn run(&mut self, at: usize, pos: usize) -> bool {
        let Some(node) = self.nodes.get(at).copied() else {
            return true;
        };
        let slot = at * (self.chars.len() + 1) + pos;
        if self.failed.get(slot).copied().unwrap_or(false) {
            return false;
        }
        let matched = match node {
            Word(word) => self
                .word(pos, word)
                .is_some_and(|end| self.run(at + 1, end)),
            Space => {
                let most = self.count(pos, is_space);
                (1..=most).rev().any(|len| self.run(at + 1, pos + len))
            }
            Lazy(capture) => {
                let found = (pos + 1..=self.chars.len()).find(|end| self.run(at + 1, *end));
                self.capture(capture, found.map(|end| (pos, end)));
                found.is_some()
            }
            Digits(capture) => {
                let most = self.count(pos, |c| c.is_ascii_digit());
                let found = (1..=most).rev().find(|len| self.run(at + 1, pos + len));
                self.capture(capture, found.map(|len| (pos, pos + len)));
                found.is_some()
            }
            Maybe(len) => self.run(at + 1, pos) || self.run(at + 1 + len, pos),
            End => pos == self.chars.len(),
        };
        if !matched && let Some(flag) = self.failed.get_mut(slot) {
            *flag = true;
        }
        matched
    }

    fn word(&self, pos: usize, word: &str) -> Option<usize> {
        let end = pos + word.len();
        let found = self.chars.get(pos..end)?;
        found
            .iter()
            .zip(word.chars())
            .all(|(have, want)| have.eq_ignore_ascii_case(&want))
            .then_some(end)
    }

    fn count(&self, pos: usize, wanted: impl Fn(char) -> bool) -> usize {
        self.chars
            .get(pos..)
            .unwrap_or_default()
            .iter()
            .take_while(|c| wanted(**c))
            .count()
    }

    fn capture(&mut self, index: usize, span: Option<(usize, usize)>) {
        if let Some(held) = self.captures.get_mut(index) {
            *held = span;
        }
    }
}

/// The captures of `nodes` matched against all of `text`, or nothing when it does not match.
fn captures(text: &str, nodes: &[Node]) -> Option<[Option<String>; 3]> {
    let chars: Vec<char> = text.chars().collect();
    let mut matcher = Matcher {
        chars: &chars,
        nodes,
        failed: vec![false; nodes.len() * (chars.len() + 1)],
        captures: [None; 3],
    };
    if !matcher.run(0, 0) {
        return None;
    }
    Some(matcher.captures.map(|span| {
        span.and_then(|(from, to)| chars.get(from..to))
            .map(|found| found.iter().collect())
    }))
}

/// `^\s+WORD\s+` at the start of `text`: how many bytes it takes.
fn keyword_at(text: &str, word: &str) -> Option<usize> {
    let rest = text.trim_start_matches(is_space);
    let before = text.len() - rest.len();
    if before == 0 || !rest.get(..word.len())?.eq_ignore_ascii_case(word) {
        return None;
    }
    let tail = rest.get(word.len()..)?;
    let after = tail.len() - tail.trim_start_matches(is_space).len();
    (after > 0).then_some(before + word.len() + after)
}

/// `splitOutside`: the trimmed, nonempty parts of `value` between commas, or between `AND`s, outside quotes.
fn split_outside(value: &str, and: bool) -> Result<Vec<&str>, Stop> {
    let mut parts = Vec::new();
    let (mut start, mut resume, mut quoted) = (0, 0, false);
    let mut chars = value.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if at < resume {
            continue;
        }
        if c == '\'' {
            if quoted && chars.peek().is_some_and(|(_, next)| *next == '\'') {
                chars.next();
            } else {
                quoted = !quoted;
            }
            continue;
        }
        if quoted {
            continue;
        }
        if and {
            if let Some(len) = keyword_at(value.get(at..).unwrap_or_default(), "AND") {
                parts.push(trim_spaces(value.get(start..at).unwrap_or_default()));
                start = at + len;
                resume = start;
            }
        } else if c == ',' {
            parts.push(trim_spaces(value.get(start..at).unwrap_or_default()));
            start = at + 1;
        }
    }
    if quoted {
        return Err(unterminated());
    }
    parts.push(trim_spaces(value.get(start..).unwrap_or_default()));
    parts.retain(|part| !part.is_empty());
    Ok(parts)
}

/// `unquoted`: `value` without what its strings hold (their quotes stay).
fn unquoted(value: &str) -> Result<String, Stop> {
    let mut out = String::with_capacity(value.len());
    let mut quoted = false;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' {
            if quoted && chars.peek() == Some(&'\'') {
                chars.next();
            } else {
                quoted = !quoted;
                out.push('\'');
            }
        } else if !quoted {
            out.push(c);
        }
    }
    if quoted {
        return Err(unterminated());
    }
    Ok(out)
}

/// `splitFirstOutside(value, /^\s+WHERE\s+/i)`: what stands before and after the first WHERE outside quotes,
/// trimmed, or nothing when there is none.
fn split_where(value: &str) -> Result<Option<(&str, &str)>, Stop> {
    let mut quoted = false;
    let mut chars = value.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if c == '\'' {
            if quoted && chars.peek().is_some_and(|(_, next)| *next == '\'') {
                chars.next();
            } else {
                quoted = !quoted;
            }
            continue;
        }
        if quoted {
            continue;
        }
        if let Some(len) = keyword_at(value.get(at..).unwrap_or_default(), "WHERE") {
            let head = value.get(..at).unwrap_or_default();
            let tail = value.get(at + len..).unwrap_or_default();
            return Ok(Some((trim_spaces(head), trim_spaces(tail))));
        }
    }
    if quoted {
        return Err(unterminated());
    }
    Ok(None)
}

/// `^WORD\s+WORD\s+...\s+([\s\S]+)$` (case-insensitive): what follows the words.
fn after_words<'a>(text: &'a str, words: &[&str]) -> Option<&'a str> {
    let mut rest = text;
    for word in words {
        if !rest.get(..word.len())?.eq_ignore_ascii_case(word) {
            return None;
        }
        let tail = rest.get(word.len()..)?;
        rest = tail.trim_start_matches(is_space);
        if rest.len() == tail.len() {
            return None;
        }
    }
    (!rest.is_empty()).then_some(rest)
}

/// `literal`'s values.
#[derive(Debug, Clone, PartialEq)]
enum Literal {
    Null,
    Flag(bool),
    /// The double, and `String(value)` of it.
    Number(f64, String),
    Text(String),
}

/// `literal`: NULL, TRUE, FALSE, a plain decimal number or a quoted string.
fn literal(raw: &str) -> Result<Literal, Stop> {
    let value = trim_spaces(raw);
    if value.eq_ignore_ascii_case("NULL") {
        return Ok(Literal::Null);
    }
    if value.eq_ignore_ascii_case("TRUE") {
        return Ok(Literal::Flag(true));
    }
    if value.eq_ignore_ascii_case("FALSE") {
        return Ok(Literal::Flag(false));
    }
    if is_decimal(value) {
        // `Number(value)`: Rust rounds a decimal to the nearest double as JavaScript does.
        let number = value
            .parse::<f64>()
            .ok()
            .filter(|number| number.is_finite());
        let number = number.ok_or(Stop::Unowned)?;
        let text = js_number(number).ok_or(Stop::Unowned)?;
        return Ok(Literal::Number(number, text));
    }
    if let Some(inner) = quoted_text(value) {
        return Ok(Literal::Text(inner.replace("''", "'")));
    }
    let shown = js_slice(value, 40).ok_or(Stop::Unowned)?;
    Err(refused(format!(
        "Use a quoted string, finite number, boolean, or NULL instead of {shown}."
    )))
}

/// `/^-?\d+(?:\.\d+)?$/`.
fn is_decimal(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    let (whole, fraction) = match digits.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (digits, None),
    };
    let all_digits =
        |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    all_digits(whole) && fraction.is_none_or(all_digits)
}

/// `/^'(?:[^']|'')*'$/`: what the quotes hold, its doubled quotes still doubled.
fn quoted_text(value: &str) -> Option<&str> {
    let inner = value.strip_prefix('\'')?.strip_suffix('\'')?;
    // Every quote inside is one of a pair.
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\'' && chars.next() != Some('\'') {
            return None;
        }
    }
    Some(inner)
}

/// `/^properties\.[A-Za-z][A-Za-z0-9_]{0,79}$/`: the property's key.
fn property_key(name: &str) -> Option<&str> {
    let key = name.strip_prefix("properties.")?;
    let mut bytes = key.bytes();
    let valid = key.len() <= 80
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    valid.then_some(key)
}

/// A contact's column an AudienceQL condition may name.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Column {
    Id,
    Email,
    Name,
    Consent,
    Suppressed,
    LastOpenAt,
    LastClickAt,
}

impl Column {
    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "id" => Self::Id,
            "email" => Self::Email,
            "name" => Self::Name,
            "consent" => Self::Consent,
            "suppressed" => Self::Suppressed,
            "lastOpenAt" => Self::LastOpenAt,
            "lastClickAt" => Self::LastClickAt,
            _ => return None,
        })
    }

    fn sql(self) -> &'static str {
        match self {
            Self::Id => "audience_contacts.id",
            Self::Email => "audience_contacts.email",
            Self::Name => "audience_contacts.name",
            Self::Consent => "audience_contacts.marketing_consent",
            Self::Suppressed => "audience_contacts.suppressed",
            Self::LastOpenAt => "audience_contacts.last_open_at",
            Self::LastClickAt => "audience_contacts.last_click_at",
        }
    }

    fn timed(self) -> bool {
        matches!(self, Self::LastOpenAt | Self::LastClickAt)
    }
}

/// What a condition compares: a property's text or a column.
#[derive(Debug, PartialEq)]
pub(crate) enum Subject {
    Property(String),
    Column(Column),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Operator {
    IsNotNull,
    IsNull,
    Contains,
    NotEqual,
    AtLeast,
    AtMost,
    Equal,
    Above,
    Below,
}

/// The operators as `whereSql`'s pattern tries them, with the text TypeScript's refusals name them by.
const OPERATORS: [(&str, Operator); 9] = [
    ("IS NOT NULL", Operator::IsNotNull),
    ("IS NULL", Operator::IsNull),
    ("CONTAINS", Operator::Contains),
    ("!=", Operator::NotEqual),
    (">=", Operator::AtLeast),
    ("<=", Operator::AtMost),
    ("=", Operator::Equal),
    (">", Operator::Above),
    ("<", Operator::Below),
];

impl Operator {
    fn null_check(self) -> bool {
        matches!(self, Self::IsNull | Self::IsNotNull)
    }

    /// The operators a property, `suppressed`, `list` and `segment` take besides the comparisons.
    fn equality(self) -> bool {
        matches!(self, Self::Equal | Self::NotEqual)
    }

    /// A comparison as SQL writes it.
    fn sign(self) -> Option<&'static str> {
        Some(match self {
            Self::Equal => " = ",
            Self::NotEqual => " <> ",
            Self::Above => " > ",
            Self::AtLeast => " >= ",
            Self::Below => " < ",
            Self::AtMost => " <= ",
            Self::IsNull | Self::IsNotNull | Self::Contains => return None,
        })
    }
}

/// What a condition compares its subject with.
#[derive(Debug, PartialEq)]
pub(crate) enum Operand {
    None,
    Text(String),
    Flag(bool),
}

/// One condition of a WHERE.
#[derive(Debug, PartialEq)]
pub(crate) enum Clause {
    Compare {
        subject: Subject,
        operator: Operator,
        operand: Operand,
    },
    /// `list` or `segment` named by ID or name, looked up when the statement runs.
    Reference {
        segment: bool,
        value: String,
        negated: bool,
    },
}

/// A WHERE as `whereSql` reads it: its conditions in order, then the refusal the text after them earns, which
/// TypeScript throws only once the references before it resolved.
#[derive(Debug)]
pub(crate) struct Filter {
    clauses: Vec<Clause>,
    refusal: Option<Failure>,
}

/// `whereSql` without its lookups. Nothing for a condition that is TypeScript's to read.
fn filter(source: Option<&str>) -> Option<Filter> {
    let mut filter = Filter {
        clauses: Vec::new(),
        refusal: None,
    };
    let Some(source) = source.filter(|source| !source.is_empty()) else {
        return Some(filter);
    };
    match conditions(source, &mut filter.clauses) {
        Ok(()) => {}
        Err(Stop::Refused(failure)) => filter.refusal = Some(*failure),
        Err(Stop::Unowned) => return None,
    }
    Some(filter)
}

fn conditions(source: &str, clauses: &mut Vec<Clause>) -> Result<(), Stop> {
    let bare = unquoted(source)?;
    if has_or(&bare) || bare.contains(['(', ')']) {
        return Err(refused(
            "AudienceQL v1 supports AND conditions without parentheses.",
        ));
    }
    for clause in split_outside(source, true)? {
        clauses.push(condition(clause)?);
    }
    Ok(())
}

/// `/\s+OR\s+/i`.
fn has_or(bare: &str) -> bool {
    let chars: Vec<char> = bare.chars().collect();
    chars.windows(4).any(|window| {
        matches!(window, [before, o, r, after]
            if is_space(*before) && o.eq_ignore_ascii_case(&'o') && r.eq_ignore_ascii_case(&'r') && is_space(*after))
    })
}

/// `/^([A-Za-z][A-Za-z0-9_.]*)\s+(IS NOT NULL|IS NULL|CONTAINS|!=|>=|<=|=|>|<)(?:\s+(.+))?$/i`: the name, the
/// operator and the value, if any.
fn condition_parts(clause: &str) -> Option<(&str, &'static str, Operator, Option<&str>)> {
    let name_len = clause
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
        .count();
    let name = clause.get(..name_len)?;
    if !name.bytes().next()?.is_ascii_alphabetic() {
        return None;
    }
    let tail = clause.get(name_len..)?;
    let rest = tail.trim_start_matches(is_space);
    if rest.len() == tail.len() {
        return None;
    }
    for (text, operator) in OPERATORS {
        let Some(after) = rest
            .get(..text.len())
            .filter(|found| found.eq_ignore_ascii_case(text))
            .and_then(|_| rest.get(text.len()..))
        else {
            continue;
        };
        if after.is_empty() {
            return Some((name, text, operator, None));
        }
        // `\s+(.+)$`: white space, then at least one character and no line break to the end.
        let value = after.trim_start_matches(is_space);
        if value.len() < after.len() && !value.is_empty() && !value.contains(['\n', '\r']) {
            return Some((name, text, operator, Some(value)));
        }
    }
    None
}

/// One condition of `whereSql`'s loop, with its refusals in TypeScript's order.
fn condition(clause: &str) -> Result<Clause, Stop> {
    let Some((name, shown, operator, value)) = condition_parts(clause) else {
        let shown = js_slice(clause, 80).ok_or(Stop::Unowned)?;
        return Err(refused(format!("Invalid WHERE condition: {shown}.")));
    };
    let null_check = operator.null_check();
    if null_check && value.is_some() {
        return Err(refused(format!("{shown} does not take a value.")));
    }
    let value = if null_check {
        Literal::Null
    } else {
        literal(value.unwrap_or_default())?
    };
    let null_refusal = || refused("Use IS NULL or IS NOT NULL for NULL.");
    if let Some(key) = property_key(name) {
        if !(null_check || operator.equality() || operator == Operator::Contains) {
            return Err(refused(
                "Property filters support =, !=, CONTAINS and NULL checks.",
            ));
        }
        // `String(value)` of what is no null.
        let operand = match value {
            Literal::Null if null_check => Operand::None,
            Literal::Null => return Err(null_refusal()),
            Literal::Flag(flag) => Operand::Text(flag.to_string()),
            Literal::Number(_, text) | Literal::Text(text) => Operand::Text(text),
        };
        return Ok(Clause::Compare {
            subject: Subject::Property(key.to_owned()),
            operator,
            operand,
        });
    }
    if name == "list" || name == "segment" {
        let Literal::Text(value) = value else {
            return Err(refused(format!(
                "{name} supports = or != with a quoted name or ID."
            )));
        };
        if !operator.equality() {
            return Err(refused(format!(
                "{name} supports = or != with a quoted name or ID."
            )));
        }
        return Ok(Clause::Reference {
            segment: name == "segment",
            value,
            negated: operator == Operator::NotEqual,
        });
    }
    let Some(column) = Column::named(name) else {
        // `fields[name]` finds what every object inherits: TypeScript's to answer.
        if PROTOTYPE.contains(&name) {
            return Err(Stop::Unowned);
        }
        return Err(refused(format!("Unknown AudienceQL field {name}.")));
    };
    let operand = match value {
        Literal::Null if null_check => Operand::None,
        Literal::Null => return Err(null_refusal()),
        Literal::Flag(flag) => Operand::Flag(flag),
        // Only a string or a flag passes the checks below.
        Literal::Number(..) => Operand::None,
        Literal::Text(text) => Operand::Text(text),
    };
    if column == Column::Suppressed {
        if !(null_check || operator.equality()) {
            return Err(refused("suppressed supports =, != and NULL checks."));
        }
        if !null_check && !matches!(operand, Operand::Flag(_)) {
            return Err(refused("suppressed requires TRUE or FALSE."));
        }
    } else if column.timed() {
        if operator == Operator::Contains {
            return Err(refused(format!("{name} does not support CONTAINS.")));
        }
        if !null_check {
            let valid = match &operand {
                Operand::Text(text) => timestamp(text).ok_or(Stop::Unowned)?,
                _ => false,
            };
            if !valid {
                return Err(refused(format!("{name} requires an ISO date string.")));
            }
        }
    } else if !null_check && !matches!(operand, Operand::Text(_)) {
        return Err(refused(format!("{name} requires a quoted string.")));
    }
    Ok(Clause::Compare {
        subject: Subject::Column(column),
        operator,
        operand,
    })
}

/// The names `fields[name]` finds on `Object.prototype` that a condition's name pattern can spell.
const PROTOTYPE: [&str; 7] = [
    "constructor",
    "hasOwnProperty",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toLocaleString",
    "toString",
    "valueOf",
];

/// `len` ASCII digits of `bytes` from `at`, as a number.
fn digits(bytes: &[u8], at: usize, len: usize) -> Option<i64> {
    let found = bytes.get(at..at + len)?;
    found.iter().all(u8::is_ascii_digit).then(|| {
        found
            .iter()
            .fold(0, |n, digit| n * 10 + i64::from(digit - b'0'))
    })
}

/// `validTimestamp`'s pattern: the date, time and offset it reads, zero where the text has none.
fn stamp(value: &str) -> Option<[i64; 8]> {
    let bytes = value.as_bytes();
    let (year, month, day) = (
        digits(bytes, 0, 4)?,
        digits(bytes, 5, 2)?,
        digits(bytes, 8, 2)?,
    );
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let mut read = [year, month, day, 0, 0, 0, 0, 0];
    if bytes.len() == 10 {
        return Some(read);
    }
    if !matches!(bytes.get(10), Some(b'T' | b't' | b' ')) || bytes.get(13) != Some(&b':') {
        return None;
    }
    read[3] = digits(bytes, 11, 2)?;
    read[4] = digits(bytes, 14, 2)?;
    let mut at = 16;
    if bytes.get(at) == Some(&b':') {
        read[5] = digits(bytes, at + 1, 2)?;
        at += 3;
        if bytes.get(at) == Some(&b'.') {
            let fraction = bytes
                .get(at + 1..)
                .unwrap_or_default()
                .iter()
                .take(9)
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            if fraction == 0 {
                return None;
            }
            at += 1 + fraction;
        }
    }
    match bytes.get(at) {
        None => return Some(read),
        Some(b'Z' | b'z') => at += 1,
        Some(b'+' | b'-') => {
            read[6] = digits(bytes, at + 1, 2)?;
            at += 3;
            let colon = usize::from(bytes.get(at) == Some(&b':'));
            if let Some(minutes) = digits(bytes, at + colon, 2) {
                read[7] = minutes;
                at += colon + 2;
            }
        }
        Some(_) => return None,
    }
    (at == bytes.len()).then_some(read)
}

/// `validTimestamp`. Nothing for a valid one whose offset Postgres refuses (past 15 hours).
fn timestamp(value: &str) -> Option<bool> {
    let Some(
        [
            year,
            month,
            day,
            hour,
            minute,
            second,
            zone_hour,
            zone_minute,
        ],
    ) = stamp(value)
    else {
        return Some(false);
    };
    // `Date.UTC` reads a year below 100 as one of the 1900s, so none round-trips.
    let valid = year >= 100
        && (1..=12).contains(&month)
        && day >= 1
        && clock::civil_from_days(clock::days_from_civil(year, month, day)) == (year, month, day)
        && hour <= 23
        && minute <= 59
        && second <= 59
        && zone_hour <= 23
        && zone_minute <= 59;
    if valid && zone_hour > 15 {
        return None;
    }
    Some(valid)
}

/// A field an AudienceQL SELECT may name.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Field {
    Column(Column),
    Properties,
    Property(String),
}

impl Field {
    fn named(name: &str) -> Option<Self> {
        if name == "properties" {
            return Some(Self::Properties);
        }
        match property_key(name) {
            Some(key) => Some(Self::Property(key.to_owned())),
            None => Column::named(name).map(Self::Column),
        }
    }
}

/// A parsed `SELECT fields|count(*) FROM contacts [WHERE ...] [LIMIT n]`.
#[derive(Debug)]
pub(crate) struct Select {
    count: bool,
    /// The fields as named, repeats included: the answer's `columns`.
    columns: Vec<String>,
    /// Each distinct field, in the order first named: a row's members.
    fields: Vec<(String, Field)>,
    limit: i64,
    filter: Filter,
}

/// A run of digits as a whole number from 1 to `most`, as `Number` reads it.
fn bounded(digits: &str, most: i64) -> Option<i64> {
    let digits = digits.trim_start_matches('0');
    if digits.len() > 9 {
        return None;
    }
    digits
        .parse::<i64>()
        .ok()
        .filter(|number| (1..=most).contains(number))
}

/// `queryAudienceJson` up to its read.
fn select(statement: &str) -> Result<Select, Stop> {
    clean(statement)?;
    let Some([named, condition, limit]) = captures(statement, SELECT) else {
        return Err(refused(
            "Expected SELECT fields FROM contacts [WHERE ...] [LIMIT n].",
        ));
    };
    let named = named.unwrap_or_default();
    let named = trim_spaces(&named);
    let count = named.eq_ignore_ascii_case("count(*)");
    let mut columns = Vec::new();
    let mut fields: Vec<(String, Field)> = Vec::new();
    if !count {
        let names = split_outside(named, false)?;
        if names.is_empty() || names.len() > 10 {
            return Err(refused("Select between one and ten fields."));
        }
        for name in names {
            let Some(field) = Field::named(name) else {
                return Err(refused("SELECT contains an unsupported field."));
            };
            columns.push(name.to_owned());
            if !fields.iter().any(|(held, _)| held == name) {
                fields.push((name.to_owned(), field));
            }
        }
    }
    let limit = match limit {
        Some(digits) => bounded(&digits, 1000),
        None => Some(100),
    };
    let limit = match limit {
        Some(limit) => limit,
        None if count => 100,
        None => return Err(refused("SELECT LIMIT must be between 1 and 1000.")),
    };
    let condition = condition.as_deref().map(trim_spaces);
    let filter = filter(condition).ok_or(Stop::Unowned)?;
    Ok(Select {
        count,
        columns,
        fields,
        limit,
        filter,
    })
}

/// A parsed bulk mutation (`parseMutation`).
#[derive(Debug)]
pub(crate) enum Mutation {
    Update {
        /// `set` as the plan's operation stores it.
        set: String,
        /// `set.properties` as JSON, when the statement sets any.
        patch: Option<String>,
        /// Whether the statement sets consent to subscribed.
        subscribes: bool,
        filter: Filter,
        limit: Option<i64>,
    },
    Membership {
        add: bool,
        /// The list's ID or name.
        list: String,
        filter: Filter,
    },
}

/// `/^([A-Za-z][A-Za-z0-9_.]*)\s*=\s*(.+)$/s`: the name and what it is set to.
fn assignment_parts(assignment: &str) -> Option<(&str, &str)> {
    let name_len = assignment
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
        .count();
    let name = assignment.get(..name_len)?;
    if !name.bytes().next()?.is_ascii_alphabetic() {
        return None;
    }
    let value = assignment
        .get(name_len..)?
        .trim_start_matches(is_space)
        .strip_prefix('=')?
        .trim_start_matches(is_space);
    (!value.is_empty()).then_some((name, value))
}

/// `JSON.stringify(set.properties)`. Nothing for a number `propertiesByteLength` counts more for than its text
/// (twenty digits or more either side of the point): TypeScript's to measure.
fn properties_json(properties: &[(String, Literal)]) -> Option<String> {
    let mut object = Object::open();
    for (key, value) in properties {
        let json = match value {
            Literal::Null => "null".to_owned(),
            Literal::Flag(flag) => flag.to_string(),
            Literal::Number(number, text) => {
                let size = number.abs();
                if *number != 0.0 && !(1e-18..1e19).contains(&size) {
                    return None;
                }
                text.clone()
            }
            Literal::Text(text) => json_text(text),
        };
        object.raw(key, &json);
    }
    Some(object.close())
}

/// `parseMutation`'s UPDATE: the assignments, then the WHERE with its LIMIT, if any.
fn update(assignments: &str, condition: &str) -> Result<Mutation, Stop> {
    let mut name: Option<Option<String>> = None;
    let mut consent: Option<&'static str> = None;
    let mut properties: Option<Vec<(String, Literal)>> = None;
    for assignment in split_outside(assignments, false)? {
        let Some((field, value)) = assignment_parts(assignment) else {
            return Err(refused(format!("Invalid SET assignment: {assignment}.")));
        };
        match (field, literal(value)?) {
            ("name", Literal::Text(text)) => {
                if js_len(&text) > 200 {
                    return Err(refused("Contact name may contain at most 200 characters."));
                }
                name = Some(Some(text));
            }
            ("name", Literal::Null) => name = Some(None),
            ("consent", Literal::Text(text)) if text == "subscribed" => {
                consent = Some("subscribed");
            }
            ("consent", Literal::Text(text)) if text == "unsubscribed" => {
                consent = Some("unsubscribed");
            }
            (field, value) => {
                let Some(key) = property_key(field) else {
                    return Err(refused(format!("Cannot update AudienceQL field {field}.")));
                };
                if let Literal::Text(text) = &value
                    && js_len(text) > 2000
                {
                    return Err(refused(
                        "Property string values may contain at most 2000 characters.",
                    ));
                }
                let held = properties.get_or_insert_with(Vec::new);
                match held.iter_mut().find(|(name, _)| name == key) {
                    Some(slot) => slot.1 = value,
                    None => held.push((key.to_owned(), value)),
                }
            }
        }
    }
    if name.is_none() && consent.is_none() && properties.is_none() {
        return Err(refused(
            "UPDATE requires at least one supported assignment.",
        ));
    }
    let patch = match &properties {
        Some(held) => {
            let json = properties_json(held).ok_or(Stop::Unowned)?;
            if held.len() > PROPERTIES_MAX_KEYS || json.len() > PROPERTIES_MAX_BYTES {
                return Err(Stop::Refused(Box::new(statement_failure(
                    "AUDIENCEQL_PROPERTIES_INVALID",
                    "Contact properties must total at most 50 keys and 16 KiB of JSON.",
                ))));
            }
            Some(json)
        }
        None => None,
    };
    let (condition, limit) = match captures(condition, LIMITED) {
        Some([head, digits, _]) => {
            let limit = bounded(&digits.unwrap_or_default(), MAX_TARGETS)
                .ok_or_else(|| refused("UPDATE LIMIT must be between 1 and 10000."))?;
            (head.unwrap_or_default(), Some(limit))
        }
        None => (condition.to_owned(), None),
    };
    let filter = filter(Some(trim_spaces(&condition))).ok_or(Stop::Unowned)?;
    let mut set = Object::open();
    if let Some(name) = &name {
        let json = name.as_deref().map_or_else(|| "null".to_owned(), json_text);
        set.raw("name", &json);
    }
    if let Some(consent) = consent {
        set.raw("consent", &json_text(consent));
    }
    if let Some(patch) = &patch {
        set.raw("properties", patch);
    }
    Ok(Mutation::Update {
        set: set.close(),
        patch,
        subscribes: consent == Some("subscribed"),
        filter,
        limit,
    })
}

/// `parseMutation`.
fn mutation(statement: &str) -> Result<Mutation, Stop> {
    clean(statement)?;
    if let Some(rest) = after_words(statement, &["UPDATE", "contacts", "SET"])
        && let Some((assignments, condition)) = split_where(rest)?
        && !assignments.is_empty()
        && !condition.is_empty()
    {
        return update(assignments, condition);
    }
    let membership = after_words(statement, &["ADD", "contacts", "TO", "LIST"])
        .map(|rest| (true, rest))
        .or_else(|| {
            after_words(statement, &["REMOVE", "contacts", "FROM", "LIST"])
                .map(|rest| (false, rest))
        });
    if let Some((add, rest)) = membership
        && let Some((list, condition)) = split_where(rest)?
        && !list.is_empty()
        && !condition.is_empty()
    {
        let Literal::Text(list) = literal(list)? else {
            return Err(refused("LIST requires a quoted name or ID."));
        };
        let filter = filter(Some(condition)).ok_or(Stop::Unowned)?;
        return Ok(Mutation::Membership { add, list, filter });
    }
    Err(refused(
        "Expected UPDATE contacts, ADD contacts TO LIST, or REMOVE contacts FROM LIST.",
    ))
}

// ---------- contact imports: the CSV (`api/src/audience/imports.ts`) ----------

/// `ImportInput.mapping`'s members, in the order Zod lists them (`Object.entries(input.mapping)`).
const MAPPED: [&str; 5] = ["email", "name", "firstName", "plan", "country"];
/// The `error.field` of a mapped column the header lacks.
const MAPPED_FIELDS: [&str; 5] = [
    "mapping.email",
    "mapping.name",
    "mapping.firstName",
    "mapping.plan",
    "mapping.country",
];

/// previewContactImport, validated.
#[derive(Debug)]
pub(crate) struct ImportPreview {
    list_id: Option<String>,
    /// The CSV's rows, or the refusal its structure earns once the preview is charged.
    sheet: Result<Sheet, Failure>,
    idem: Option<Idem>,
}

/// A CSV as `previewImport` reads it, but for what the hygiene lists say of each address.
#[derive(Debug)]
struct Sheet {
    rows: Vec<SheetRow>,
    /// The per-row errors, as the JSON array TypeScript stores and answers with.
    errors: String,
}

/// One valid row: its normalized address, and its JSON without a risk.
#[derive(Debug)]
struct SheetRow {
    email: String,
    json: String,
}

fn csv_failure(status: StatusCode, code: &'static str, message: impl Into<String>) -> Stop {
    Stop::Refused(Box::new(Failure::new(status, code, message)))
}

fn invalid_csv(message: &'static str) -> Stop {
    csv_failure(StatusCode::UNPROCESSABLE_ENTITY, "INVALID_CSV", message)
}

/// `forEachCsvRow`: every row with a nonblank cell, numbered from 1, handed to `on_row` as it ends. A body this
/// server reads (64 KiB) holds neither 5 MiB nor 50,000 rows, so `IMPORT_TOO_LARGE` is never its answer.
fn each_csv_row(
    text: &str,
    mut on_row: impl FnMut(&[String], usize) -> Result<(), Stop>,
) -> Result<(), Stop> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut at = if text.starts_with('\u{feff}') { 3 } else { 0 };
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let (mut has_cell, mut ended_quote, mut yielded) = (false, false, 0);
    let mut flush = |row: &mut Vec<String>, cell: &mut String| -> Result<(), Stop> {
        row.push(std::mem::take(cell));
        if row.iter().any(|value| !js_trim(value).is_empty()) {
            yielded += 1;
            on_row(row, yielded)?;
        }
        row.clear();
        Ok(())
    };
    while at < len {
        let start = at;
        while bytes
            .get(at)
            .is_some_and(|byte| !matches!(byte, b',' | b'"' | b'\n' | b'\r'))
        {
            at += 1;
        }
        if at > start {
            let plain = text.get(start..at).unwrap_or_default();
            if ended_quote {
                if plain.bytes().any(|byte| byte != b' ' && byte != b'\t') {
                    return Err(invalid_csv("Unexpected text after a quoted field."));
                }
            } else {
                cell.push_str(plain);
                has_cell = true;
            }
        }
        let Some(byte) = bytes.get(at).copied() else {
            break;
        };
        if byte == b'"' {
            if has_cell || ended_quote {
                return Err(invalid_csv(
                    "Unexpected quote: quote the whole field and double embedded quotes.",
                ));
            }
            let mut from = at + 1;
            loop {
                let Some(quote) = text
                    .get(from..)
                    .and_then(|rest| rest.find('"'))
                    .map(|found| from + found)
                else {
                    return Err(invalid_csv("A quoted field has no closing quote."));
                };
                cell.push_str(text.get(from..quote).unwrap_or_default());
                has_cell = true;
                if bytes.get(quote + 1) != Some(&b'"') {
                    from = quote + 1;
                    break;
                }
                cell.push('"');
                from = quote + 2;
            }
            ended_quote = true;
            at = from;
        } else if byte == b',' {
            row.push(std::mem::take(&mut cell));
            (has_cell, ended_quote) = (false, false);
            if row.len() > 100 {
                return Err(invalid_csv("At most 100 CSV columns are supported."));
            }
            at += 1;
        } else {
            at += if byte == b'\r' && bytes.get(at + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            flush(&mut row, &mut cell)?;
            (has_cell, ended_quote) = (false, false);
        }
    }
    flush(&mut row, &mut cell)?;
    if yielded < 2 {
        return Err(invalid_csv(
            "Include a header and at least one contact row.",
        ));
    }
    Ok(())
}

/// `previewImport` without the hygiene lists: the valid rows and the per-row errors of `csv`, with `columns` the
/// headers `MAPPED`'s members are read from. A row whose issues Zod would list is TypeScript's (`Stop::Unowned`).
fn sheet(csv: &str, columns: &[Option<&str>; 5]) -> Result<Sheet, Stop> {
    let mut header_len = 0;
    let mut indexes: [Option<usize>; 5] = [None; 5];
    let mut rows: Vec<SheetRow> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let on_row = |values: &[String], number: usize| -> Result<(), Stop> {
        if number == 1 {
            let headers: Vec<&str> = values.iter().map(|header| js_trim(header)).collect();
            let distinct: HashSet<&str> = headers.iter().copied().collect();
            if distinct.len() != headers.len() || headers.iter().any(|header| header.is_empty()) {
                return Err(csv_failure(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "INVALID_CSV_HEADERS",
                    "CSV headers must be nonempty and unique.",
                ));
            }
            for (slot, ((column, field), path)) in indexes
                .iter_mut()
                .zip(columns.iter().zip(MAPPED).zip(MAPPED_FIELDS))
            {
                let Some(column) = column else {
                    continue;
                };
                let Some(index) = headers.iter().position(|header| header == column) else {
                    let mut failure = Failure::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "INVALID_IMPORT_MAPPING",
                        format!("The mapped column for {field} was not found."),
                    );
                    failure.field = Some(path);
                    return Err(Stop::Refused(Box::new(failure)));
                };
                *slot = Some(index);
            }
            header_len = headers.len();
            return Ok(());
        }
        if values.len() != header_len {
            errors.push(format!(
                "{{\"row\":{number},\"field\":\"row\",\"message\":\"The row has a different number of columns than the header.\"}}"
            ));
            return Ok(());
        }
        let cell = |slot: usize| -> Option<&str> {
            let index = indexes.get(slot).copied().flatten()?;
            values.get(index).map(|value| js_trim(value))
        };
        // The fast path of `previewImport`: an address `validAddress` accepts, a name and values within their bounds.
        let email = cell(0).and_then(email_text).ok_or(Stop::Unowned)?;
        let name = cell(1).filter(|name| !name.is_empty());
        if name.is_some_and(|name| js_len(name) > 200) {
            return Err(Stop::Unowned);
        }
        let mut properties = Object::open();
        for (slot, key) in MAPPED.iter().enumerate().skip(2) {
            let Some(value) = cell(slot).filter(|value| !value.is_empty()) else {
                continue;
            };
            if js_len(value) > 2000 {
                return Err(Stop::Unowned);
            }
            properties.raw(key, &json_text(value));
        }
        if !seen.insert(email.clone()) {
            errors.push(format!(
                "{{\"row\":{number},\"field\":\"email\",\"message\":\"Duplicate normalized email within this import.\"}}"
            ));
            return Ok(());
        }
        let mut json = Object::open();
        json.raw("row", &number.to_string());
        json.raw("email", &json_text(&email));
        if let Some(name) = name {
            json.raw("name", &json_text(name));
        }
        json.raw("properties", &properties.close());
        rows.push(SheetRow {
            email,
            json: json.close(),
        });
        Ok(())
    };
    each_csv_row(csv, on_row)?;
    Ok(Sheet {
        rows,
        errors: format!("[{}]", errors.join(",")),
    })
}
// ---------- segment rules (`api/src/audience/segments.ts`) ----------

/// JSON as JavaScript writes it (`js_json`'s), read with every number kept as the text `String(number)` gives:
/// a string that starts with U+0000, which no stored string can.
fn marked(json: &str) -> Option<Value> {
    let mut out = String::with_capacity(json.len() + 16);
    let (mut quoted, mut escaped, mut number) = (false, false, false);
    for c in json.chars() {
        if quoted {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
        } else {
            let part = if number {
                matches!(c, '0'..='9' | '+' | '-' | '.' | 'e' | 'E')
            } else {
                c == '-' || c.is_ascii_digit()
            };
            if part && !number {
                out.push_str("\"\\u0000");
            }
            if !part && number {
                out.push('"');
            }
            number = part;
            quoted = c == '"';
        }
        out.push(c);
    }
    if number {
        out.push('"');
    }
    serde_json::from_str(&out).ok()
}

/// A stored JSON document (`jsonb::text`) as node-postgres hands it to TypeScript, numbers as `marked` keeps them.
fn js_value(stored: &str) -> Option<Value> {
    marked(&js_json(stored)?)
}

/// `String(value)` of a number `marked` read.
fn number_text(value: &Value) -> Option<&str> {
    value.as_str()?.strip_prefix('\0')
}

/// A string `marked` read.
fn string_text(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| !text.starts_with('\0'))
}

fn bind_text(sql: &mut CompiledSql, text: &str) {
    sql.bind(SqlParam::Text(text.to_owned()));
}

/// `(properties ->> key)`: a property as text.
fn property_text(sql: &mut CompiledSql, key: &str) {
    sql.push("(audience_contacts.properties ->> ");
    bind_text(sql, key);
    sql.push(")");
}

/// `(properties -> key)`: a property as JSON.
fn property_value(sql: &mut CompiledSql, key: &str) {
    sql.push("(audience_contacts.properties -> ");
    bind_text(sql, key);
    sql.push(")");
}

/// `stringProperty`.
fn string_property(sql: &mut CompiledSql, key: &str) {
    sql.push("jsonb_typeof(audience_contacts.properties -> ");
    bind_text(sql, key);
    sql.push(") = 'string'");
}

/// `propertyNumber`: a property that is a number, or a string that reads as one.
fn property_number(sql: &mut CompiledSql, key: &str) {
    sql.push("(CASE jsonb_typeof(");
    property_value(sql, key);
    sql.push(") WHEN 'number' THEN ");
    property_value(sql, key);
    sql.push("::numeric WHEN 'string' THEN CASE WHEN ");
    property_text(sql, key);
    sql.push(" ~ ");
    bind_text(sql, NUMBER_TEXT);
    sql.push(" AND pg_input_is_valid(");
    property_text(sql, key);
    sql.push(", 'numeric') THEN ");
    property_text(sql, key);
    sql.push("::numeric END END)");
}

/// `adjacentDay`: the day `delta` days from `day` (`YYYY-MM-DD`), or a sentinel that sorts outside every
/// four-digit year.
fn adjacent_day(day: &str, delta: i64) -> Option<String> {
    let bytes = day.as_bytes();
    if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let (year, month, date) = (
        digits(bytes, 0, 4)?,
        digits(bytes, 5, 2)?,
        digits(bytes, 8, 2)?,
    );
    let (year, month, date) =
        clock::civil_from_days(clock::days_from_civil(year, month, date) + delta);
    Some(if year < 0 {
        String::new()
    } else if year > 9999 {
        ":".to_owned()
    } else {
        format!("{year:04}-{month:02}-{date:02}")
    })
}

/// `propertyDay`: a property that reads as an ISO date or timestamp whose UTC day is before, after or on `target`.
fn property_day(sql: &mut CompiledSql, key: &str, operator: &str, target: &str) -> Option<()> {
    let before = adjacent_day(target, -1)?;
    let after = adjacent_day(target, 1)?;
    let lexical = |sql: &mut CompiledSql| {
        sql.push("(");
        property_text(sql, key);
        sql.push(" COLLATE \"C\")");
    };
    let zone = |sql: &mut CompiledSql| {
        sql.push("(regexp_match(substr(");
        property_text(sql, key);
        sql.push(",12), ");
        bind_text(sql, ZONE);
        sql.push("))");
    };
    let minutes = |sql: &mut CompiledSql| {
        sql.push("(substr(");
        property_text(sql, key);
        sql.push(",12,2)::int * 60 + substr(");
        property_text(sql, key);
        sql.push(",15,2)::int - (CASE ");
        zone(sql);
        sql.push("[1] WHEN '-' THEN -1 ELSE 1 END) * (coalesce(");
        zone(sql);
        sql.push("[2]::int,0)*60 + coalesce(");
        zone(sql);
        sql.push("[3]::int,0)))");
    };
    sql.push("(");
    lexical(sql);
    match operator {
        "before" => {
            sql.push(" < ");
            bind_text(sql, &after);
        }
        "after" => {
            sql.push(" >= ");
            bind_text(sql, target);
        }
        _ => {
            sql.push(" >= ");
            bind_text(sql, &before);
            sql.push(" AND ");
            lexical(sql);
            sql.push(" < ");
            bind_text(sql, &adjacent_day(target, 2)?);
        }
    }
    sql.push(" AND CASE WHEN ");
    property_text(sql, key);
    sql.push(" ~ ");
    bind_text(sql, ISO_TEXT);
    sql.push(" AND (substr(");
    property_text(sql, key);
    sql.push(",9,2) COLLATE \"C\" <= '28' OR pg_input_is_valid((CASE WHEN left(");
    property_text(sql, key);
    sql.push(",4) = '0000' THEN '0001' || substr(");
    property_text(sql, key);
    sql.push(",5,6) || ' BC' ELSE left(");
    property_text(sql, key);
    sql.push(",10) END), 'date')) THEN (left(");
    property_text(sql, key);
    sql.push(match operator {
        "before" => ",10) COLLATE \"C\") < (CASE WHEN length(",
        "after" => ",10) COLLATE \"C\") > (CASE WHEN length(",
        _ => ",10) COLLATE \"C\") = (CASE WHEN length(",
    });
    property_text(sql, key);
    sql.push(") = 10 OR (right(");
    property_text(sql, key);
    sql.push(",1) IN ('Z','z') AND substr(");
    property_text(sql, key);
    sql.push(",12,2) <> '24') THEN ");
    bind_text(sql, target);
    sql.push(" WHEN ");
    minutes(sql);
    sql.push(" < 0 THEN ");
    bind_text(sql, &after);
    sql.push(" WHEN ");
    minutes(sql);
    sql.push(" >= 1440 THEN ");
    bind_text(sql, &before);
    sql.push(" ELSE ");
    bind_text(sql, target);
    sql.push(" END) ELSE false END)");
    Some(())
}

/// `compilePropertyRule`.
fn property_rule(sql: &mut CompiledSql, fields: &Map<String, Value>, operator: &str) -> Option<()> {
    let key = fields.get("key")?.as_str()?;
    let Some(value) = fields.get("value") else {
        property_text(sql, key);
        sql.push(if operator == "set" {
            " IS NOT NULL"
        } else {
            " IS NULL"
        });
        return Some(());
    };
    match fields.get("type")?.as_str()? {
        "string" => {
            let value = string_text(value)?;
            sql.push("(");
            string_property(sql, key);
            match operator {
                "eq" | "neq" => {
                    sql.push(" AND ");
                    property_text(sql, key);
                    sql.push(if operator == "eq" { " = " } else { " <> " });
                    bind_text(sql, value);
                    sql.push(")");
                }
                _ => {
                    sql.push(" AND strpos(lower(");
                    property_text(sql, key);
                    sql.push("), lower(");
                    bind_text(sql, value);
                    sql.push(")) > 0)");
                }
            }
        }
        "number" => {
            let value = number_text(value)?;
            property_number(sql, key);
            sql.push(match operator {
                "lt" => " < ",
                "gt" => " > ",
                _ => " = ",
            });
            bind_text(sql, value);
            sql.push("::numeric");
        }
        _ => property_day(sql, key, operator, string_text(value)?)?,
    }
    Some(())
}

/// What an `or` group's text equalities compare (`textEquality`'s target).
#[derive(PartialEq)]
enum Target<'a> {
    Email,
    /// A legacy field: the property of that name, as text.
    Field(&'a str),
    /// A typed string property.
    Property(&'a str),
}

/// `textEquality`: the target and value of an `eq` leaf over text.
fn text_equality(rule: &Value) -> Option<(Target<'_>, String)> {
    let fields = rule.as_object()?;
    if fields.contains_key("rules")
        || fields.contains_key("days")
        || fields.get("operator")?.as_str()? != "eq"
    {
        return None;
    }
    let value = string_text(fields.get("value")?)?;
    match fields.get("field")?.as_str()? {
        "property" => (fields.get("type")?.as_str()? == "string").then_some((
            Target::Property(fields.get("key")?.as_str()?),
            value.to_owned(),
        )),
        "email" => Some((Target::Email, js_trim(value).to_lowercase())),
        field => Some((Target::Field(field), value.to_owned())),
    }
}

/// The key and value of an `eq` leaf over a number property.
fn number_equality(rule: &Value) -> Option<(&str, &str)> {
    let fields = rule.as_object()?;
    let is = |name: &str, wanted: &str| fields.get(name).and_then(Value::as_str) == Some(wanted);
    if fields.contains_key("rules")
        || !is("field", "property")
        || !is("type", "number")
        || !is("operator", "eq")
    {
        return None;
    }
    Some((
        fields.get("key")?.as_str()?,
        number_text(fields.get("value")?)?,
    ))
}

/// `values` without repeats, in the order first seen (`[...new Set(values)]`).
fn distinct<'a>(values: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen = HashSet::new();
    values.filter(|value| seen.insert(*value)).collect()
}

/// An `or` group: its text equalities on one target folded into one test, its number equalities on one property
/// into another, after the conditions that are neither.
fn any_rule(sql: &mut CompiledSql, rules: &[Value], now: i64) -> Option<()> {
    let mut texts: Vec<(Target<'_>, Vec<String>)> = Vec::new();
    let mut numbers: Vec<(&str, Vec<&str>)> = Vec::new();
    let mut others: Vec<&Value> = Vec::new();
    for child in rules {
        if let Some((target, value)) = text_equality(child) {
            match texts.iter_mut().find(|(held, _)| *held == target) {
                Some((_, values)) => values.push(value),
                None => texts.push((target, vec![value])),
            }
        } else if let Some((key, value)) = number_equality(child) {
            match numbers.iter_mut().find(|(held, _)| *held == key) {
                Some((_, values)) => values.push(value),
                None => numbers.push((key, vec![value])),
            }
        } else {
            others.push(child);
        }
    }
    let mut parts = 0;
    let mut part = |sql: &mut CompiledSql| {
        sql.push(if parts == 0 { "(" } else { " OR " });
        parts += 1;
    };
    for other in others {
        part(sql);
        rule_sql(sql, other, now)?;
    }
    for (target, values) in &texts {
        part(sql);
        if let Target::Property(key) = target {
            sql.push("(");
            string_property(sql, key);
            sql.push(" AND ");
        }
        sql.push("coalesce(");
        match target {
            Target::Email => {
                sql.push("audience_contacts.email");
            }
            Target::Field(key) | Target::Property(key) => property_text(sql, key),
        }
        match values.as_slice() {
            [value] => {
                sql.push(" = ");
                bind_text(sql, value);
                sql.push(", false)");
            }
            values => {
                let values = distinct(values.iter().map(String::as_str));
                sql.push(" = ANY(ARRAY(SELECT jsonb_array_elements_text(");
                bind_text(sql, &serde_json::to_string(&values).ok()?);
                sql.push("::jsonb))), false)");
            }
        }
        if matches!(target, Target::Property(_)) {
            sql.push(")");
        }
    }
    for (key, values) in &numbers {
        part(sql);
        property_number(sql, key);
        match values.as_slice() {
            [value] => {
                sql.push(" = ");
                bind_text(sql, value);
                sql.push("::numeric");
            }
            values => {
                let values = distinct(values.iter().copied());
                sql.push(" = ANY(ARRAY(SELECT jsonb_array_elements_text(");
                bind_text(sql, &format!("[{}]", values.join(",")));
                sql.push("::jsonb)::numeric))");
            }
        }
    }
    if parts == 0 {
        return None;
    }
    sql.push(")");
    Some(())
}

/// `compileRule`: a segment's rule (as `js_value` reads it) as a condition over `audience_contacts`, appended
/// to `sql`. Nothing for a stored rule of a shape `SegmentRule` does not have.
fn rule_sql(sql: &mut CompiledSql, rule: &Value, now: i64) -> Option<()> {
    sql.push("coalesce((");
    rule_condition(sql, rule, now)?;
    sql.push("), false)");
    Some(())
}

/// `compileRuleCondition`.
fn rule_condition(sql: &mut CompiledSql, rule: &Value, now: i64) -> Option<()> {
    let fields = rule.as_object()?;
    let operator = fields.get("operator")?.as_str()?;
    if let Some(rules) = fields.get("rules") {
        let rules = rules.as_array()?;
        if operator == "or" {
            return any_rule(sql, rules, now);
        }
        for (index, child) in rules.iter().enumerate() {
            sql.push(if index == 0 { "(" } else { " AND " });
            rule_sql(sql, child, now)?;
        }
        if rules.is_empty() {
            return None;
        }
        sql.push(")");
        return Some(());
    }
    let field = fields.get("field")?.as_str()?;
    if let Some(days) = fields.get("days") {
        let days = number_text(days)?.parse::<i64>().ok()?;
        let cutoff = clock::iso(now.checked_sub(days.checked_mul(86_400_000)?)?)?;
        let (stamp, coverage) = if field == "lastOpenAt" {
            (
                "audience_contacts.last_open_at",
                "(audience_contacts.open_observed_since <= ",
            )
        } else {
            (
                "audience_contacts.last_click_at",
                "(audience_contacts.click_observed_since <= ",
            )
        };
        if operator == "within" {
            sql.push(stamp);
            sql.push(" >= ");
            bind_text(sql, &cutoff);
            sql.push("::timestamptz");
        } else {
            sql.push(coverage);
            bind_text(sql, &cutoff);
            sql.push("::timestamptz AND (");
            sql.push(stamp);
            sql.push(" IS NULL OR ");
            sql.push(stamp);
            sql.push(" < ");
            bind_text(sql, &cutoff);
            sql.push("::timestamptz))");
        }
        return Some(());
    }
    if field == "property" {
        return property_rule(sql, fields, operator);
    }
    let value = string_text(fields.get("value")?)?;
    let subject = |sql: &mut CompiledSql| {
        if field == "email" {
            sql.push("audience_contacts.email");
        } else {
            property_text(sql, field);
        }
    };
    // An address is compared as createContact stores one; `contains` takes the text as given.
    let normal = if field == "email" {
        js_trim(value).to_lowercase()
    } else {
        value.to_owned()
    };
    match operator {
        "eq" => {
            subject(sql);
            sql.push(" = ");
            bind_text(sql, &normal);
        }
        "neq" => {
            sql.push("(");
            subject(sql);
            sql.push(" IS NOT NULL AND ");
            subject(sql);
            sql.push(" <> ");
            bind_text(sql, &normal);
            sql.push(")");
        }
        _ => {
            sql.push("strpos(lower(");
            subject(sql);
            sql.push("), lower(");
            bind_text(sql, value);
            sql.push(")) > 0");
        }
    }
    Some(())
}

// ---------- AudienceQL: a WHERE as SQL ----------

/// One condition of a WHERE, its reference looked up.
enum Resolved<'a> {
    Compare(&'a Subject, Operator, &'a Operand),
    Member { list_id: String, negated: bool },
    Rule { rule: Value, negated: bool },
}

/// A database error of a read with so many seconds: its statement timeout is `readLimit(seconds).refusal()`.
fn within(seconds: u32) -> impl Fn(DbError) -> Failure {
    move |error| {
        if error.code() == Some("57014") {
            read_too_large(seconds)
        } else {
            map_db_error(error)
        }
    }
}

/// `reference`: the one list or segment with this ID or name, a segment with its rule.
async fn reference(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    segment: bool,
    value: &str,
) -> Result<(String, Option<String>), Failure> {
    let statement = if segment {
        &SEGMENT_REFERENCE
    } else {
        &LIST_REFERENCE
    };
    let rows = tx
        .query(statement, &[&workspace, &value])
        .await
        .map_err(within(QUERY_SECONDS))?;
    match rows.as_slice() {
        [] => Err(statement_failure(
            "AUDIENCEQL_REFERENCE_NOT_FOUND",
            format!(
                "{} {value} was not found.",
                if segment { "Segment" } else { "List" }
            ),
        )),
        [row] => Ok((column(row, "id")?, column(row, "rule")?)),
        _ => Err(statement_failure(
            "AUDIENCEQL_REFERENCE_AMBIGUOUS",
            format!(
                "Use the {} ID because its name is not unique.",
                if segment { "segment" } else { "list" }
            ),
        )),
    }
}

/// `whereSql`'s lookups, in the order of the conditions, then the refusal the text after them earned.
async fn resolve<'a>(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    filter: &'a Filter,
) -> Result<Vec<Resolved<'a>>, Failure> {
    let mut resolved = Vec::with_capacity(filter.clauses.len());
    for clause in &filter.clauses {
        resolved.push(match clause {
            Clause::Compare {
                subject,
                operator,
                operand,
            } => Resolved::Compare(subject, *operator, operand),
            Clause::Reference {
                segment,
                value,
                negated,
            } => {
                let (id, rule) = reference(tx, workspace, *segment, value).await?;
                if *segment {
                    let rule = rule
                        .as_deref()
                        .and_then(js_value)
                        .ok_or_else(Failure::internal)?;
                    Resolved::Rule {
                        rule,
                        negated: *negated,
                    }
                } else {
                    Resolved::Member {
                        list_id: id,
                        negated: *negated,
                    }
                }
            }
        });
    }
    match &filter.refusal {
        Some(refusal) => Err(refusal.clone()),
        None => Ok(resolved),
    }
}

/// `compare`.
fn compare_sql(
    sql: &mut CompiledSql,
    subject: &Subject,
    operator: Operator,
    operand: &Operand,
) -> Option<()> {
    let field = |sql: &mut CompiledSql| match subject {
        Subject::Property(key) => property_text(sql, key),
        Subject::Column(column) => {
            sql.push(column.sql());
        }
    };
    match (operator, operand) {
        (Operator::IsNull, _) => {
            field(sql);
            sql.push(" IS NULL");
        }
        (Operator::IsNotNull, _) => {
            field(sql);
            sql.push(" IS NOT NULL");
        }
        (Operator::Contains, Operand::Text(text)) => {
            sql.push("strpos(lower(");
            field(sql);
            sql.push("), lower(");
            bind_text(sql, text);
            sql.push(")) > 0");
        }
        (_, Operand::Text(text)) => {
            field(sql);
            sql.push(operator.sign()?);
            bind_text(sql, text);
            // A timestamp column reads the text as Postgres reads a timestamp.
            if matches!(subject, Subject::Column(column) if column.timed()) {
                sql.push("::timestamptz");
            }
        }
        (_, Operand::Flag(flag)) => {
            field(sql);
            sql.push(operator.sign()?);
            sql.bind(SqlParam::Bool(*flag));
        }
        (_, Operand::None) => return None,
    }
    Some(())
}

/// A contact's membership of a list: `EXISTS (SELECT 1 FROM audience_list_members m ...)`.
fn member_sql(sql: &mut CompiledSql, workspace: &str, list_id: &str) {
    sql.push("EXISTS (SELECT 1 FROM audience_list_members m WHERE m.workspace_id = ");
    bind_text(sql, workspace);
    sql.push(" AND m.list_id = ");
    bind_text(sql, list_id);
    sql.push(" AND m.contact_id = audience_contacts.id)");
}

/// The workspace's contacts that are not deleted and meet every condition: what follows `WHERE`.
fn where_sql(
    sql: &mut CompiledSql,
    workspace: &str,
    resolved: &[Resolved<'_>],
    now: i64,
) -> Option<()> {
    sql.push("audience_contacts.workspace_id = ");
    bind_text(sql, workspace);
    sql.push(" AND audience_contacts.deleted_at IS NULL");
    for condition in resolved {
        sql.push(" AND ");
        match condition {
            Resolved::Compare(subject, operator, operand) => {
                compare_sql(sql, subject, *operator, operand)?;
            }
            Resolved::Member { list_id, negated } => {
                if *negated {
                    sql.push("NOT (");
                }
                member_sql(sql, workspace, list_id);
                if *negated {
                    sql.push(")");
                }
            }
            Resolved::Rule { rule, negated } => {
                if *negated {
                    sql.push("NOT (");
                }
                rule_sql(sql, rule, now)?;
                if *negated {
                    sql.push(")");
                }
            }
        }
    }
    Some(())
}

// ---------- execute ----------

/// What a transaction of 15-second statements (`TIMEOUT_LONG`) may take: Postgres ends one before this does.
const LONG_DEADLINE: Duration = Duration::from_secs(16);
/// The same for an AudienceQL SELECT's five seconds.
const QUERY_DEADLINE: Duration = Duration::from_secs(6);

/// Ends a transaction with what its work came to: committed, or rolled back, and the connection kept only when
/// that went cleanly.
macro_rules! settled {
    ($conn:ident, $tx:ident, $ran:expr) => {
        match $ran {
            Ok(answer) => {
                $tx.commit().await?;
                $conn.recycle();
                Ok(answer)
            }
            Err(failure) => {
                if $tx.rollback().await {
                    $conn.recycle();
                }
                Err(failure)
            }
        }
    };
}

/// A request that only became TypeScript's once the key was charged: nothing is kept of it.
fn conflict() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
    .retry("1")
}

/// A 200 or 201 as TypeScript's own `Response` carries it.
fn answer(body: String) -> WriteOk {
    WriteOk::json(body).with_content_type(JSON_UTF8)
}

/// A string as JSON, or null.
fn json_or_null(text: Option<&str>) -> String {
    text.map_or_else(|| "null".to_owned(), json_text)
}

fn scope<'a>(key: &'a AuthenticatedKey, path: &'a str, idem: &'a Idem) -> IdempotencyScope<'a> {
    IdempotencyScope {
        workspace_id: &key.row.workspace_id,
        actor_key_id: &key.id,
        path,
        key: &idem.key,
    }
}

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    path: &str,
    cmd: Command,
    _audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let authenticated = match &cmd {
        Command::PreviewContactImport(preview) => {
            let dns_on = settings.hygiene_dns_enabled == Some(true);
            let domains = preview.gate_domains(shared);
            authenticate_gated(db, settings, key_hash, &PREVIEW_GATE, &[&dns_on, &domains]).await
        }
        Command::CommitContactImport { import_id, .. } => {
            authenticate_gated(db, settings, key_hash, &COMMIT_GATE, &[import_id]).await
        }
        _ => authenticate(db, settings, key_hash).await,
    };
    let key = match authenticated {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    // The key is charged from here on: every refusal is this server's to answer.
    let workspace = key.row.workspace_id.clone();
    let ran = owned(db, settings, shared, &key, path, cmd).await;
    finish_write(
        Some(workspace),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}

/// A charged key's request: `unrestrictedRoute`'s refusal, then each operation's own order.
async fn owned(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
) -> Result<WriteOk, Failure> {
    auth::require_unrestricted(
        &key.row,
        "The workspace audience needs",
        &AUDIENCE_WRITE_WORKSPACE,
    )?;
    let workspace = key.row.workspace_id.as_str();
    match cmd {
        Command::PreviewSegment {
            segment_id,
            list_id,
        } => {
            auth::require_read(&key.row, &AUDIENCE_READ)?;
            let (mut conn, deadline) = begin_tx_with_timeout(db, LONG_DEADLINE).await?;
            let mut tx = conn.transaction_read_only(deadline, false).await?;
            let ran = segment_counts(&mut tx, workspace, &segment_id, list_id.as_deref()).await;
            settled!(conn, tx, ran)
        }
        Command::QueryAudience(parsed) => {
            auth::require_read(&key.row, &AUDIENCE_READ)?;
            let select = (*parsed)?;
            let (mut conn, deadline) = begin_tx_with_timeout(db, QUERY_DEADLINE).await?;
            let mut tx = conn.transaction_read_only(deadline, false).await?;
            let ran = query_rows(&mut tx, workspace, &select).await;
            settled!(conn, tx, ran)
        }
        Command::PlanAudienceMutation {
            statement,
            parsed,
            idem,
        } => plan_mutation(db, key, path, &statement, *parsed, idem.as_ref()).await,
        Command::PreviewContactImport(preview) => {
            preview_import(db, settings, shared, key, path, &preview).await
        }
        Command::CommitContactImport { import_id, consent } => {
            auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
            let (mut conn, deadline) = begin_tx_with_timeout(db, LONG_DEADLINE).await?;
            let mut tx = conn.transaction(deadline).await?;
            let ran = commit_import(&mut tx, settings, key, &import_id, consent.as_ref()).await;
            settled!(conn, tx, ran)
        }
    }
}

// ---------- previewSegment (`api/src/audience/segments.ts previewSegmentCounts`) ----------

/// Whether a list has more than `count` members.
async fn more_members(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    list_id: &str,
    count: i64,
) -> Result<bool, Failure> {
    let rows = tx
        .query(&LIST_PROBE, &[&workspace, &list_id, &count])
        .await
        .map_err(within(PREVIEW_SECONDS))?;
    Ok(!rows.is_empty())
}

async fn segment_counts(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    segment_id: &str,
    list_id: Option<&str>,
) -> Result<WriteOk, Failure> {
    let failed = within(PREVIEW_SECONDS);
    tx.query(&TIMEOUT_LONG, &[]).await.map_err(&failed)?;
    let rows = tx
        .query(&SEGMENT_RULE, &[&workspace, &segment_id])
        .await
        .map_err(&failed)?;
    let segment = rows.first().ok_or_else(|| not_found("Segment"))?;
    if let Some(list_id) = list_id {
        let rows = tx
            .query(&LIST_EXISTS, &[&workspace, &list_id])
            .await
            .map_err(&failed)?;
        if rows.is_empty() {
            return Err(not_found("List"));
        }
    }
    let rule: String = column(segment, "rule")?;
    let rule = js_value(&rule).ok_or_else(Failure::internal)?;
    // A small list is joined from its members; a larger one filters the contacts the rule matches, a very large
    // one behind a fence so Postgres applies the rule first.
    let (mut joined, mut fenced) = (false, false);
    if let Some(list_id) = list_id {
        if more_members(tx, workspace, list_id, PREVIEW_SMALL_LIST).await? {
            fenced = more_members(tx, workspace, list_id, PREVIEW_VERY_LARGE_LIST).await?;
        } else {
            joined = true;
        }
    }
    let mut sql = CompiledSql::new();
    sql.push(
        "SELECT count(*)::int AS matched, \
         count(*) FILTER (WHERE NOT suppressed AND marketing_consent = 'subscribed' AND NOT risky)::int AS eligible, \
         count(*) FILTER (WHERE suppressed)::int AS suppressed, \
         count(*) FILTER (WHERE NOT suppressed AND marketing_consent <> 'subscribed')::int AS unsubscribed, \
         count(*) FILTER (WHERE NOT suppressed AND marketing_consent = 'subscribed' AND risky)::int AS risky \
         FROM (SELECT audience_contacts.suppressed AS suppressed, audience_contacts.marketing_consent AS marketing_consent, \
         (audience_contacts.risk IS NOT NULL AND NOT audience_contacts.risk_allowed) AS risky FROM ",
    );
    match list_id {
        Some(list_id) if joined => {
            sql.push(
                "audience_list_members JOIN audience_contacts \
                 ON audience_contacts.workspace_id = audience_list_members.workspace_id \
                 AND audience_contacts.id = audience_list_members.contact_id \
                 WHERE audience_list_members.workspace_id = ",
            );
            bind_text(&mut sql, workspace);
            sql.push(" AND audience_list_members.list_id = ");
            bind_text(&mut sql, list_id);
        }
        _ => {
            sql.push("audience_contacts WHERE audience_contacts.workspace_id = ");
            bind_text(&mut sql, workspace);
        }
    }
    sql.push(" AND audience_contacts.deleted_at IS NULL AND ");
    rule_sql(&mut sql, &rule, clock::unix_ms()).ok_or_else(Failure::internal)?;
    if let Some(list_id) = list_id.filter(|_| !joined) {
        sql.push(
            " AND EXISTS (SELECT 1 FROM audience_list_members WHERE audience_list_members.workspace_id = ",
        );
        bind_text(&mut sql, workspace);
        sql.push(" AND audience_list_members.list_id = ");
        bind_text(&mut sql, list_id);
        sql.push(if fenced {
            " AND audience_list_members.contact_id = audience_contacts.id OFFSET 0)"
        } else {
            " AND audience_list_members.contact_id = audience_contacts.id)"
        });
    }
    sql.push(" LIMIT 1001) bounded");
    let rows = tx
        .query_compiled("write_w2d_segment_counts", &sql)
        .await
        .map_err(&failed)?;
    let counts = rows.first().ok_or_else(Failure::internal)?;
    let mut body = Object::open();
    for name in ["matched", "eligible", "suppressed", "unsubscribed", "risky"] {
        let count: i32 = column(counts, name)?;
        if name == "matched" && count > 1000 {
            return Err(Failure::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "AUDIENCE_LIMIT_EXCEEDED",
                "This preview supports at most 1000 matching contacts. Narrow the audience; no contacts were silently truncated.",
            ));
        }
        body.raw(name, &count.to_string());
    }
    Ok(answer(body.close()))
}

// ---------- queryAudience (`api/src/audience/query.ts queryAudienceJson`) ----------

async fn query_rows(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    select: &Select,
) -> Result<WriteOk, Failure> {
    let failed = within(QUERY_SECONDS);
    tx.query(&TIMEOUT_QUERY, &[]).await.map_err(&failed)?;
    let resolved = resolve(tx, workspace, &select.filter).await?;
    let now = clock::unix_ms();
    let mut sql = CompiledSql::new();
    if select.count {
        sql.push("SELECT count(*)::int AS count FROM audience_contacts WHERE ");
        where_sql(&mut sql, workspace, &resolved, now).ok_or_else(Failure::internal)?;
        let rows = tx
            .query_compiled("write_w2d_query_count", &sql)
            .await
            .map_err(&failed)?;
        let count: i32 = column(rows.first().ok_or_else(Failure::internal)?, "count")?;
        return Ok(answer(format!(
            "{{\"columns\":[\"count\"],\"rows\":[{{\"count\":{count}}}],\"matched\":{count},\"truncated\":false}}"
        )));
    }
    // One pass fetches a row past the limit and caps the rows by their size, as TypeScript's statement does.
    sql.push("WITH candidate AS (SELECT audience_contacts.id AS _sort_id");
    for ((_, field), alias) in select.fields.iter().zip(ALIASED) {
        match field {
            Field::Column(column) if column.timed() => {
                sql.push(", ");
                sql.push(column.sql());
                sql.push("::text");
            }
            Field::Column(column) => {
                sql.push(", ");
                sql.push(column.sql());
            }
            Field::Properties => {
                sql.push(", audience_contacts.properties::text");
            }
            Field::Property(key) => {
                sql.push(", (audience_contacts.properties -> ");
                bind_text(&mut sql, key);
                sql.push(")::text");
            }
        }
        sql.push(alias);
    }
    for (index, (name, field)) in select.fields.iter().enumerate() {
        sql.push(if index == 0 { ", (" } else { " + " });
        match field {
            Field::Column(Column::Id) => {
                sql.push("octet_length(audience_contacts.id) + 12");
            }
            Field::Column(Column::Email) => {
                sql.push("octet_length(audience_contacts.email) + 16");
            }
            Field::Column(Column::Name) => {
                sql.push("coalesce(octet_length(audience_contacts.name), 4) + 14");
            }
            Field::Column(Column::Consent) => {
                sql.push("28");
            }
            Field::Column(Column::Suppressed) => {
                sql.push("24");
            }
            Field::Column(Column::LastOpenAt | Column::LastClickAt) => {
                sql.push("48");
            }
            Field::Properties => {
                sql.push("octet_length(audience_contacts.properties::text) + 18");
            }
            Field::Property(key) => {
                sql.push("coalesce(octet_length((audience_contacts.properties -> ");
                bind_text(&mut sql, key);
                sql.push(")::text), 4) + ");
                sql.bind(SqlParam::Int4(
                    i32::try_from(name.len() + 8).map_err(|_| Failure::internal())?,
                ));
            }
        }
    }
    sql.push(" + 16) AS row_bytes FROM audience_contacts WHERE ");
    where_sql(&mut sql, workspace, &resolved, now).ok_or_else(Failure::internal)?;
    sql.push(" ORDER BY audience_contacts.id ASC LIMIT ");
    sql.bind(SqlParam::Int8(select.limit + 1));
    sql.push(
        "), sized AS (SELECT *, row_number() OVER (ORDER BY _sort_id) AS rn, \
         sum(row_bytes) OVER (ORDER BY _sort_id ROWS UNBOUNDED PRECEDING) AS cum_bytes FROM candidate) SELECT ",
    );
    for alias in ALIASES.iter().take(select.fields.len()) {
        sql.push(alias);
        sql.push(", ");
    }
    sql.push("(SELECT count(*)::int FROM candidate) AS _cand_count FROM sized WHERE rn <= ");
    sql.bind(SqlParam::Int8(select.limit));
    sql.push(" AND (rn = 1 OR cum_bytes <= ");
    sql.bind(SqlParam::Int8(
        i64::try_from(PAGE_MAX_BYTES).map_err(|_| Failure::internal())?,
    ));
    sql.push(") ORDER BY rn");
    let rows = tx
        .query_compiled("write_w2d_query_rows", &sql)
        .await
        .map_err(&failed)?;
    let candidates: i32 = match rows.first() {
        Some(row) => column(row, "_cand_count")?,
        None => 0,
    };
    let columns = serde_json::to_string(&select.columns).map_err(|_| Failure::internal())?;
    let mut bytes = columns.len() + 64;
    let mut lines: Vec<String> = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut line = Object::open();
        for ((name, field), alias) in select.fields.iter().zip(ALIASES) {
            let json = match field {
                Field::Column(Column::Suppressed) => column::<bool>(row, alias)?.to_string(),
                Field::Column(_) => json_or_null(column::<Option<&str>>(row, alias)?),
                Field::Properties => {
                    js_json(column::<&str>(row, alias)?).ok_or_else(Failure::internal)?
                }
                Field::Property(_) => match column::<Option<&str>>(row, alias)? {
                    Some(stored) => js_json(stored).ok_or_else(Failure::internal)?,
                    None => "null".to_owned(),
                },
            };
            line.raw(name, &json);
        }
        let line = line.close();
        let size = line.len() + usize::from(!lines.is_empty());
        if !lines.is_empty() && bytes + size > PAGE_MAX_BYTES {
            break;
        }
        bytes += size;
        lines.push(line);
    }
    let truncated = usize::try_from(candidates).unwrap_or(0) > lines.len();
    Ok(answer(format!(
        "{{\"columns\":{columns},\"rows\":[{}],\"matched\":{},\"truncated\":{truncated}}}",
        lines.join(","),
        lines.len()
    )))
}

// ---------- planAudienceMutation (`api/src/audience/query.ts planAudience`) ----------

/// What a plan's reads may take in all: each statement has its own five seconds from Postgres.
const PLAN_DEADLINE: Duration = Duration::from_secs(16);

/// A contact a plan targets (`targetColumns`).
struct TargetRow {
    id: String,
    email: String,
    name: Option<String>,
    /// As Postgres writes it: applyAudiencePlan compares it with the contact's.
    updated_at: String,
    consent: String,
    suppressed: bool,
}

/// What a plan read: the contacts it targets and the operation over them.
struct Planned {
    kind: &'static str,
    /// `AudienceOperation`, as JSON.
    operation: String,
    rows: Vec<TargetRow>,
    requires_confirmation: bool,
}

fn target_row(row: &Row) -> Result<TargetRow, Failure> {
    Ok(TargetRow {
        id: column(row, "id")?,
        email: column(row, "email")?,
        name: column(row, "name")?,
        updated_at: column(row, "updated_at")?,
        consent: column(row, "marketing_consent")?,
        suppressed: column(row, "suppressed")?,
    })
}

/// `targetRows`: the contacts a WHERE matches, in ID order. `membership` is the list an ADD leaves out the
/// members of (`true`) or a REMOVE keeps to (`false`).
async fn target_rows(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    filter: &Filter,
    membership: Option<(&str, bool)>,
    limit: Option<i64>,
) -> Result<Vec<TargetRow>, Failure> {
    let resolved = resolve(tx, workspace, filter).await?;
    let mut sql = CompiledSql::new();
    sql.push(
        "SELECT audience_contacts.id, audience_contacts.email, audience_contacts.name, \
         audience_contacts.updated_at::text AS updated_at, audience_contacts.marketing_consent, \
         audience_contacts.suppressed FROM audience_contacts WHERE ",
    );
    where_sql(&mut sql, workspace, &resolved, clock::unix_ms()).ok_or_else(Failure::internal)?;
    if let Some((list_id, add)) = membership {
        sql.push(if add { " AND NOT " } else { " AND " });
        member_sql(&mut sql, workspace, list_id);
    }
    sql.push(" ORDER BY audience_contacts.id ASC LIMIT ");
    sql.bind(SqlParam::Int8(limit.unwrap_or(MAX_TARGETS + 1)));
    let rows = tx
        .query_compiled("write_w2d_plan_targets", &sql)
        .await
        .map_err(within(QUERY_SECONDS))?;
    if limit.is_none() && i64::try_from(rows.len()).unwrap_or(i64::MAX) > MAX_TARGETS {
        return Err(statement_failure(
            "AUDIENCEQL_LIMIT_EXCEEDED",
            "A mutation plan may target at most 10,000 contacts. Narrow the WHERE clause or add LIMIT 10000 to update in batches.",
        ));
    }
    rows.iter().map(target_row).collect()
}

/// `PropertiesInput.safeParse` of a contact's properties as Postgres writes them.
fn properties_valid(stored: &str) -> bool {
    let Some(json) = js_json(stored) else {
        return false;
    };
    let Some(Value::Object(members)) = marked(&json) else {
        return false;
    };
    // `propertiesByteLength`: the JSON, and what Postgres writes of a number JavaScript abbreviates.
    let mut bytes = json.len();
    for (key, value) in &members {
        if !(1..=80).contains(&js_len(key)) {
            return false;
        }
        match value {
            Value::Null | Value::Bool(_) => {}
            Value::String(text) => match text.strip_prefix('\0') {
                Some(number) => {
                    let Some(number) = number.parse::<f64>().ok().filter(|n| n.is_finite()) else {
                        return false;
                    };
                    let exponent = number.abs().log10().floor().abs();
                    if number != 0.0 && exponent >= 20.0 {
                        bytes += exponent as usize + 4;
                    }
                }
                None if js_len(text) > 2000 => return false,
                None => {}
            },
            _ => return false,
        }
    }
    members.len() <= PROPERTIES_MAX_KEYS && bytes <= PROPERTIES_MAX_BYTES
}

/// `assertMergedPropertiesWithinLimit`: no planned contact may end past the property limits.
async fn merged_within_limit(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    rows: &[TargetRow],
    patch: &str,
) -> Result<(), Failure> {
    let ids: Vec<&str> = rows.iter().map(|row| row.id.as_str()).collect();
    for batch in ids.chunks(2500) {
        let found = tx
            .query(&PLAN_PROPERTIES, &[&workspace, &batch, &patch])
            .await
            .map_err(within(QUERY_SECONDS))?;
        for row in &found {
            let key_count: i32 = column(row, "key_count")?;
            let within_limit = usize::try_from(key_count).is_ok_and(|n| n <= PROPERTIES_MAX_KEYS)
                && properties_valid(column(row, "merged")?);
            if !within_limit {
                return Err(statement_failure(
                    "AUDIENCEQL_PROPERTIES_INVALID",
                    "Merged contact properties exceed the 50-property or 16 KiB JSON limit.",
                ));
            }
        }
    }
    Ok(())
}

/// A plan's reads (`budgetedRead` of five seconds a statement).
async fn plan_reads(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    mutation: &Mutation,
) -> Result<Planned, Failure> {
    tx.query(&TIMEOUT_QUERY, &[])
        .await
        .map_err(within(QUERY_SECONDS))?;
    match mutation {
        Mutation::Update {
            set,
            patch,
            subscribes,
            filter,
            limit,
        } => {
            let rows = target_rows(tx, workspace, filter, None, *limit).await?;
            if let Some(patch) = patch {
                merged_within_limit(tx, workspace, &rows, patch).await?;
            }
            let targets: Vec<String> = rows
                .iter()
                .map(|row| {
                    let mut target = Object::open();
                    target.raw("id", &json_text(&row.id));
                    target.raw("email", &json_text(&row.email));
                    target.raw("updatedAt", &json_text(&row.updated_at));
                    target.raw("consent", &json_text(&row.consent));
                    target.close()
                })
                .collect();
            let operation = format!(
                "{{\"kind\":\"update_contacts\",\"targets\":[{}],\"set\":{set}}}",
                targets.join(",")
            );
            let requires_confirmation =
                *subscribes && rows.iter().any(|row| row.consent == "unsubscribed");
            Ok(Planned {
                kind: "update_contacts",
                operation,
                rows,
                requires_confirmation,
            })
        }
        Mutation::Membership { add, list, filter } => {
            let (list_id, _) = reference(tx, workspace, false, list).await?;
            let rows =
                target_rows(tx, workspace, filter, Some((list_id.as_str(), *add)), None).await?;
            let kind = if *add {
                "add_to_list"
            } else {
                "remove_from_list"
            };
            let ids: Vec<String> = rows.iter().map(|row| json_text(&row.id)).collect();
            let operation = format!(
                "{{\"kind\":\"{kind}\",\"targetIds\":[{}],\"listId\":{}}}",
                ids.join(","),
                json_text(&list_id)
            );
            Ok(Planned {
                kind,
                operation,
                rows,
                requires_confirmation: false,
            })
        }
    }
}

/// A plan's write: stored under the workspace's lock, the oldest unapplied plans past the cap dropped. Answers
/// `PlanResult`.
async fn plan_store(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    statement: &str,
    planned: &Planned,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let plan_id = new_id("aqp");
    let expires_at = clock::iso(clock::unix_ms() + 15 * 60_000).ok_or_else(Failure::internal)?;
    let matched = i32::try_from(planned.rows.len()).map_err(|_| Failure::internal())?;
    tx.query(&PLAN_LOCK, &[&workspace])
        .await
        .map_err(map_db_error)?;
    tx.query(
        &PLAN_INSERT,
        &[
            &plan_id,
            &workspace,
            &key.id,
            &statement,
            &planned.operation,
            &matched,
            &expires_at,
        ],
    )
    .await
    .map_err(map_db_error)?;
    tx.query(&PLAN_EVICT, &[&workspace, &plan_id])
        .await
        .map_err(map_db_error)?;
    let sample: Vec<String> = planned
        .rows
        .iter()
        .take(10)
        .map(|row| {
            let mut contact = Object::open();
            contact.raw("id", &json_text(&row.id));
            contact.raw("email", &json_text(&row.email));
            contact.raw("name", &json_or_null(row.name.as_deref()));
            contact.raw("consent", &json_text(&row.consent));
            contact.raw("suppressed", &row.suppressed.to_string());
            contact.close()
        })
        .collect();
    let mut warnings: Vec<String> = Vec::new();
    let suppressed = planned.rows.iter().filter(|row| row.suppressed).count();
    if suppressed > 0 {
        warnings.push(format!(
            "{suppressed} suppressed contact(s) remain suppressed."
        ));
    }
    if planned.requires_confirmation {
        warnings.push(
            "The plan includes prior opt-outs and requires explicit resubscribe confirmation."
                .to_owned(),
        );
    }
    let mut body = Object::open();
    body.raw("id", &json_text(&plan_id));
    body.raw("operation", &json_text(planned.kind));
    body.raw("matched", &matched.to_string());
    body.raw("sample", &format!("[{}]", sample.join(",")));
    body.member("warnings", &warnings)
        .ok_or_else(Failure::internal)?;
    body.raw(
        "requiresResubscribeConfirmation",
        &planned.requires_confirmation.to_string(),
    );
    body.raw("expiresAt", &json_text(&expires_at));
    Ok(body.close())
}

/// planAudienceMutation. Without an `Idempotency-Key` the reads have a read-only transaction of their own, as
/// `budgetedRead` gives them, and the plan another. With one, the claim, the reads, the plan and its stored
/// answer are one transaction, so a refusal releases the claim as TypeScript does.
async fn plan_mutation(
    db: &Database,
    key: &AuthenticatedKey,
    path: &str,
    statement: &str,
    parsed: Result<Mutation, Failure>,
    idem: Option<&Idem>,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let Some(idem) = idem else {
        auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
        let mutation = parsed?;
        let (mut conn, deadline) = begin_tx_with_timeout(db, PLAN_DEADLINE).await?;
        let mut tx = conn.transaction_read_only(deadline, false).await?;
        let read = plan_reads(&mut tx, workspace, &mutation).await;
        let planned = settled!(conn, tx, read)?;
        let (mut conn, deadline) = begin_tx(db).await?;
        let mut tx = conn.transaction(deadline).await?;
        let stored = plan_store(&mut tx, key, statement, &planned).await;
        return settled!(conn, tx, stored).map(answer);
    };
    let (mut conn, deadline) = begin_tx_with_timeout(db, PLAN_DEADLINE).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran = plan_keyed(&mut tx, key, path, statement, parsed, idem).await;
    settled!(conn, tx, ran)
}

async fn plan_keyed(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    path: &str,
    statement: &str,
    parsed: Result<Mutation, Failure>,
    idem: &Idem,
) -> Result<WriteOk, Failure> {
    let scope = scope(key, path, idem);
    let hash = create_middleware_hash(&idem.raw, &key.row).ok_or_else(Failure::internal)?;
    if let ClaimOutcome::Replayed(stored) = claim_idempotency(tx, &scope, &hash).await? {
        return unwrap_create_replay(stored, path, StatusCode::CREATED);
    }
    auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
    let mutation = parsed?;
    let planned = plan_reads(tx, &key.row.workspace_id, &mutation).await?;
    let body = plan_store(tx, key, statement, &planned).await?;
    complete_create_idempotency(tx, &scope, StatusCode::CREATED, &body).await?;
    Ok(answer(body))
}

// ---------- previewContactImport (`api/src/audience/imports.ts:187-239`) ----------

/// `checkable` but for the providers the synced lists name: a domain whose DNS verdict counts.
fn checkable(domain: &str) -> bool {
    !HYGIENE_ALLOWED.contains(&domain) && !PUBLIC_MAILBOXES.contains(&domain)
}

impl ImportPreview {
    /// The domains whose verdicts `domainRisks` would want of this CSV, for the key's statement to find cached.
    /// With the synced lists in hand they are exactly TypeScript's; without, the addresses the floor rules flag
    /// are counted too, so the request may be handed to TypeScript where it need not be.
    fn gate_domains(&self, shared: &SharedState) -> Vec<String> {
        let Ok(sheet) = &self.sheet else {
            return Vec::new();
        };
        let lists = shared.cached_hygiene();
        let lists = lists.as_deref();
        let mut seen = HashSet::new();
        let mut domains = Vec::new();
        for row in &sheet.rows {
            let risk = match lists {
                Some(lists) => classify_address(&row.email, Some(lists)),
                None => hygiene::classify(&row.email)
                    .map(|(risk, _)| risk)
                    .filter(|risk| *risk == "typo_domain"),
            };
            let domain = domain_of(&row.email);
            let decided = risk.is_some_and(|risk| risk != "role")
                || lists.is_some_and(|lists| lists.providers.contains(domain));
            if !decided && checkable(domain) && seen.insert(domain) {
                domains.push(domain.to_owned());
            }
        }
        domains
    }
}

fn rate_limited() -> Failure {
    Failure::new(
        StatusCode::TOO_MANY_REQUESTS,
        "IMPORT_PREVIEW_RATE_LIMITED",
        "This workspace allows 40 contact import previews per minute. Retry after the window resets.",
    )
    .retry("60")
}

/// `RiskSummary`: the total and every reason's count, in `noRisks`' order.
fn risk_summary(total: i64, counts: &[i64; 6]) -> String {
    let mut by_reason = Object::open();
    for (reason, count) in RISKS.iter().zip(counts) {
        by_reason.raw(reason, &count.to_string());
    }
    format!("{{\"total\":{total},\"byReason\":{}}}", by_reason.close())
}

/// A reason's count.
fn count_of<'a>(counts: &'a mut [i64; 6], risk: &str) -> Option<&'a mut i64> {
    let at = RISKS.iter().position(|known| *known == risk)?;
    counts.get_mut(at)
}

/// How a preview's transaction ended.
enum Previewed {
    /// The preview is stored (or an earlier one's answer replayed).
    Stored(WriteOk),
    /// The CSV's own refusal, due once the preview is charged: nothing was written.
    Refused(Failure),
}

async fn preview_import(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key: &AuthenticatedKey,
    path: &str,
    preview: &ImportPreview,
) -> Result<WriteOk, Failure> {
    // `api/src/app.ts:432-438`, before the body is read: the permission, then a workspace already at its limit.
    auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
    let workspace = key.row.workspace_id.as_str();
    let rows = db
        .query(
            &BUDGET_EXHAUSTED,
            &[&workspace, &PREVIEW_BUDGET, &PREVIEW_RATE],
        )
        .await?;
    if let Some(row) = rows.first()
        && column::<bool>(row, "exhausted")?
    {
        return Err(rate_limited());
    }
    // The lists are read before the transaction opens: both would need a connection otherwise.
    let lists = match &preview.sheet {
        Ok(_) => Some(load_hygiene(db, shared).await?),
        Err(_) => None,
    };
    // The connection is given back before a refused CSV is charged on another.
    let previewed = {
        let (mut conn, deadline) = begin_tx(db).await?;
        let mut tx = conn.transaction(deadline).await?;
        match preview_stored(&mut tx, settings, key, path, preview, lists.as_deref()).await {
            Ok(Previewed::Stored(answer)) => {
                tx.commit().await?;
                conn.recycle();
                return Ok(answer);
            }
            // The claim, if any, is released with the transaction.
            refused => {
                if tx.rollback().await {
                    conn.recycle();
                }
                refused?
            }
        }
    };
    match previewed {
        Previewed::Stored(answer) => Ok(answer),
        // The preview is charged as TypeScript charges one before it reads the CSV.
        Previewed::Refused(failure) => {
            if !charge_budget(db, workspace, PREVIEW_BUDGET, PREVIEW_RATE).await? {
                return Err(rate_limited());
            }
            Err(failure)
        }
    }
}

/// The preview's transaction: the create middleware's claim, the handler's list and charge, then the rows with
/// what the hygiene lists and the cached DNS verdicts say of them, stored under the workspace's lock.
async fn preview_stored(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    preview: &ImportPreview,
    lists: Option<&HygieneLists>,
) -> Result<Previewed, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let scope = preview.idem.as_ref().map(|idem| scope(key, path, idem));
    if let (Some(scope), Some(idem)) = (&scope, &preview.idem) {
        let hash = create_middleware_hash(&idem.raw, &key.row).ok_or_else(Failure::internal)?;
        if let ClaimOutcome::Replayed(stored) = claim_idempotency(tx, scope, &hash).await? {
            return unwrap_create_replay(stored, path, StatusCode::CREATED).map(Previewed::Stored);
        }
    }
    if let Some(list_id) = &preview.list_id {
        let rows = tx
            .query(&LIST_EXISTS, &[&workspace, list_id])
            .await
            .map_err(map_db_error)?;
        if rows.is_empty() {
            return Err(not_found("List"));
        }
    }
    let sheet = match &preview.sheet {
        Ok(sheet) => sheet,
        Err(failure) => return Ok(Previewed::Refused(failure.clone())),
    };
    let lists = lists.ok_or_else(Failure::internal)?;
    let charged = tx
        .query(
            &PREVIEW_CHARGE,
            &[&workspace, &PREVIEW_BUDGET, &PREVIEW_RATE],
        )
        .await
        .map_err(map_db_error)?;
    let used: i32 = column(charged.first().ok_or_else(Failure::internal)?, "used")?;
    if used > PREVIEW_RATE {
        return Err(rate_limited());
    }
    // `previewImport`: each row keeps what its address says; the rows the DNS check decides are counted by domain.
    let mut counts = [0i64; 6];
    let mut total = 0i64;
    let mut domains: HashMap<&str, (i64, i64)> = HashMap::new();
    let mut rows = String::from("[");
    for (index, row) in sheet.rows.iter().enumerate() {
        if index > 0 {
            rows.push(',');
        }
        let risk = classify_address(&row.email, Some(lists));
        match risk {
            Some(risk) => {
                *count_of(&mut counts, risk).ok_or_else(Failure::internal)? += 1;
                total += 1;
                rows.push_str(row.json.strip_suffix('}').unwrap_or(&row.json));
                rows.push_str(",\"risk\":\"");
                rows.push_str(risk);
                rows.push_str("\"}");
            }
            None => rows.push_str(&row.json),
        }
        if risk.is_none_or(|risk| risk == "role") {
            let (plain, role) = domains.entry(domain_of(&row.email)).or_default();
            *(if risk.is_some() { role } else { plain }) += 1;
        }
    }
    rows.push(']');
    // `domainRisks`: the key's statement found every verdict cached and fresh. One that isn't any more is
    // TypeScript's to look up.
    let wanted: Vec<&str> = domains
        .keys()
        .copied()
        .filter(|domain| checkable(domain) && !lists.providers.contains(*domain))
        .collect();
    if settings.hygiene_dns_enabled == Some(true) && !wanted.is_empty() {
        let found = tx
            .query(&DOMAINS_FRESH, &[&wanted])
            .await
            .map_err(map_db_error)?;
        let mut fresh = 0;
        for row in &found {
            if !column::<bool>(row, "fresh")? {
                continue;
            }
            fresh += 1;
            let domain: &str = column(row, "domain")?;
            if column::<Option<&str>>(row, "verdict")? == Some("no_mail")
                && let Some((plain, role)) = domains.get(domain)
            {
                *count_of(&mut counts, "no_mail_domain").ok_or_else(Failure::internal)? +=
                    plain + role;
                *count_of(&mut counts, "role").ok_or_else(Failure::internal)? -= role;
                total += plain;
            }
        }
        if fresh != wanted.len() {
            return Err(conflict());
        }
    }
    let import_id = new_id("imp");
    let summary = risk_summary(total, &counts);
    tx.query(&PREVIEW_LOCK, &[&workspace])
        .await
        .map_err(map_db_error)?;
    let inserted = tx
        .query(
            &PREVIEW_INSERT,
            &[
                &import_id,
                &workspace,
                &preview.list_id,
                &summary,
                &rows,
                &sheet.errors,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let stored = inserted.first().ok_or_else(Failure::internal)?;
    tx.query(&PREVIEW_EVICT, &[&workspace, &import_id])
        .await
        .map_err(map_db_error)?;
    // `streamImportResponse`.
    let mut body = Object::open();
    body.raw("id", &json_text(&import_id));
    body.raw("workspaceId", &json_text(workspace));
    body.raw("listId", &json_or_null(preview.list_id.as_deref()));
    body.raw("status", "\"preview\"");
    body.raw("rows", &rows);
    body.raw("errors", &sheet.errors);
    body.raw("imported", "0");
    body.raw("rowsRetained", "true");
    body.raw("errorsRetained", "true");
    body.raw("risky", &summary);
    body.raw("createdAt", &json_text(column(stored, "created_at")?));
    body.raw("updatedAt", &json_text(column(stored, "updated_at")?));
    let body = body.close();
    if let Some(scope) = &scope {
        complete_create_idempotency(tx, scope, StatusCode::CREATED, &body).await?;
    }
    Ok(Previewed::Stored(answer(body)))
}

// ---------- commitContactImport (`api/src/audience/imports.ts:264-418`) ----------

/// A commit's database error as TypeScript's handler answers it: a statement out of time, a contact past the
/// size the table allows, or what any write answers.
fn commit_error(error: DbError) -> Failure {
    if error.code() == Some("57014") {
        let mut failure = Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "IMPORT_COMMIT_TIMEOUT",
            "The contact import commit ran out of time and nothing was imported. Retry the commit.",
        );
        failure.retryable = true;
        return failure;
    }
    if error.is_check("audience_contacts_properties_size")
        || error.is_check("audience_contacts_name_length")
    {
        let mut failure = Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "IMPORT_PROPERTIES_INVALID",
            "Merged contact properties exceed the 50-property or 16 KiB JSON limit. No rows were imported.",
        );
        failure.field = Some("rows");
        return failure;
    }
    map_db_error(error)
}

/// `streamImportResponse` of a commit: the import, then how many contacts it subscribed.
fn committed(
    meta: &StoredImport,
    rows: &str,
    errors: &str,
    subscribed: i32,
) -> Result<WriteOk, Failure> {
    let detail = meta
        .detail_json(rows, errors)
        .ok_or_else(Failure::internal)?;
    let open = detail.strip_suffix('}').ok_or_else(Failure::internal)?;
    Ok(answer(format!("{open},\"subscribed\":{subscribed}}}")))
}

async fn commit_import(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    import_id: &str,
    consent: Option<&Consent>,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    tx.query(&TIMEOUT_LONG, &[]).await.map_err(commit_error)?;
    let held = tx
        .query(&COMMIT_TRY_LOCK, &[&workspace])
        .await
        .map_err(commit_error)?;
    if held.is_empty() {
        let mut failure = Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "IMPORT_COMMIT_BUSY",
            "Another contact import is committing in this workspace; retry when it finishes.",
        );
        failure.retryable = true;
        return Err(failure);
    }
    let found = tx
        .query(&IMPORT_LOCK, &[&workspace, &import_id])
        .await
        .map_err(commit_error)?;
    let Some(job) = found.first() else {
        return Err(Failure::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Import was not found. A preview that was never committed is removed once the workspace has 50 newer ones (or after 7 days). Preview the file again.",
        ));
    };
    // The key's statement found the import small enough; one that grew since is TypeScript's to stream.
    if column::<i64>(job, "payload_bytes")? > COMMIT_PAYLOAD_MAX {
        return Err(conflict());
    }
    let list_id: Option<&str> = column(job, "list_id")?;
    let row_count: i32 = column(job, "row_count")?;
    if column::<&str>(job, "status")? == "committed" {
        let Json(meta): Json<StoredImport> = column(job, "meta")?;
        let stored = tx
            .query(&IMPORT_TEXT, &[&workspace, &import_id])
            .await
            .map_err(commit_error)?;
        let full = stored.first().ok_or_else(Failure::internal)?;
        return committed(
            &meta,
            column(full, "rows_text")?,
            column(full, "errors_text")?,
            0,
        );
    }
    if let Some(list_id) = list_id {
        let lists = tx
            .query(&LIST_SHARE, &[&workspace, &list_id])
            .await
            .map_err(commit_error)?;
        if lists.is_empty() {
            return Err(not_found("List"));
        }
    }
    let now = clock::now_iso();
    let mut subscribed = 0i32;
    let mut sample_ids: Vec<String> = Vec::new();
    let mut counts = [0i64; 6];
    let mut total = 0i64;
    if row_count > 0 {
        let dns_on = settings.hygiene_dns_enabled == Some(true);
        let stamp = format!("{:012x}", clock::unix_ms().max(0));
        let listed = list_id.is_some();
        let upserted = match consent {
            Some(consent) => {
                tx.query(
                    &COMMIT_ROWS_CONSENT,
                    &[
                        &workspace,
                        &import_id,
                        &stamp,
                        &dns_on,
                        &now,
                        &listed,
                        &consent.policy_version,
                        &consent.evidence,
                        &key.id,
                    ],
                )
                .await
            }
            None => {
                tx.query(
                    &COMMIT_ROWS,
                    &[&workspace, &import_id, &stamp, &dns_on, &now, &listed],
                )
                .await
            }
        }
        .map_err(commit_error)?;
        let step = upserted.first().ok_or_else(Failure::internal)?;
        // The key's statement found no row that takes a contact past 50 properties; one that does by now is
        // TypeScript's to name.
        if column::<Option<i32>>(step, "bad_row")?.is_some() {
            return Err(conflict());
        }
        sample_ids = column::<Option<Vec<String>>>(step, "sample_ids")?.unwrap_or_default();
        // `riskyFrom`: the reasons this server knows, counted.
        if let Some(Value::Object(risky)) = column::<Option<Value>>(step, "risky")? {
            for (risk, count) in &risky {
                if let (Some(held), Some(count)) = (count_of(&mut counts, risk), count.as_i64()) {
                    *held += count;
                    total += count;
                }
            }
        }
        subscribed += column::<i32>(step, "inserted_subscribed")?;
        let unknown: Option<Vec<String>> = column(step, "existing_unknown_ids")?;
        if let (Some(consent), Some(unknown)) = (consent, unknown.filter(|ids| !ids.is_empty())) {
            let changed = tx
                .query(
                    &COMMIT_SUBSCRIBE,
                    &[
                        &workspace,
                        &unknown,
                        &now,
                        &stamp,
                        &consent.policy_version,
                        &consent.evidence,
                        &key.id,
                        &import_id,
                    ],
                )
                .await
                .map_err(commit_error)?;
            if let Some(row) = changed.first() {
                subscribed += column::<i32>(row, "subscribed")?;
            }
        }
        let contact_ids: Option<Vec<String>> = column(step, "contact_ids")?;
        if let (Some(list_id), Some(contact_ids)) =
            (list_id, contact_ids.filter(|ids| !ids.is_empty()))
        {
            tx.query(&COMMIT_MEMBERS, &[&workspace, &list_id, &contact_ids])
                .await
                .map_err(commit_error)?;
        }
    }
    let summary = risk_summary(total, &counts);
    let updated = tx
        .query(
            &IMPORT_COMMIT,
            &[
                &workspace,
                &import_id,
                &row_count,
                &sample_ids,
                &summary,
                &now,
            ],
        )
        .await
        .map_err(commit_error)?;
    let done = updated.first().ok_or_else(Failure::internal)?;
    let Json(meta): Json<StoredImport> = column(done, "meta")?;
    committed(
        &meta,
        column(done, "rows_text")?,
        column(done, "errors_text")?,
        subscribed,
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    fn refusal<T: std::fmt::Debug>(outcome: Result<T, Stop>) -> String {
        match outcome {
            Err(Stop::Refused(failure)) => failure.message,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn unowned<T>(outcome: &Result<T, Stop>) -> bool {
        matches!(outcome, Err(Stop::Unowned))
    }

    /// The refusal a statement's WHERE keeps for after its lookups.
    fn kept_refusal(statement: &str) -> String {
        let parsed = select(statement).unwrap();
        parsed
            .filter
            .refusal
            .map(|failure| failure.message)
            .unwrap()
    }

    fn clauses(statement: &str) -> Vec<Clause> {
        let parsed = select(statement).unwrap();
        assert_eq!(parsed.filter.refusal, None);
        parsed.filter.clauses
    }

    fn compare(subject: Subject, operator: Operator, operand: Operand) -> Clause {
        Clause::Compare {
            subject,
            operator,
            operand,
        }
    }

    #[test]
    fn statements_are_w2ds_distinct_and_name_every_parameter() {
        let all = statements();
        let names: HashSet<&str> = all.iter().map(|statement| statement.name).collect();
        assert_eq!(all.len(), 28);
        assert_eq!(names.len(), all.len());
        assert!(names.iter().all(|name| name.starts_with("write_w2d_")));
        for statement in all {
            let last = statement.params.len();
            for n in 1..=last {
                let named = statement
                    .sql
                    .match_indices(&format!("${n}"))
                    .any(|(at, found)| {
                        let next = statement.sql.as_bytes().get(at + found.len());
                        !next.is_some_and(u8::is_ascii_digit)
                    });
                assert!(named, "{} ${n}", statement.name);
            }
            assert!(
                !statement.sql.contains(&format!("${}", last + 1)),
                "{}",
                statement.name
            );
        }
    }

    #[test]
    fn commit_statements_spell_what_typescript_runs() {
        for statement in [&COMMIT_ROWS, &COMMIT_ROWS_CONSENT] {
            assert!(statement.sql.contains("INSERT INTO audience_contacts AS c"));
            assert!(
                statement
                    .sql
                    .contains("ON CONFLICT ON CONSTRAINT audience_contacts_email_scope DO UPDATE")
            );
        }
        assert!(COMMIT_ROWS.sql.contains(", '{}'::jsonb) AS properties"));
        assert!(
            COMMIT_ROWS
                .sql
                .contains("email, name, properties, 'unknown',")
        );
        assert!(!COMMIT_ROWS.sql.contains("audience_consent_audit"));
        assert!(
            COMMIT_ROWS_CONSENT
                .sql
                .contains("email, name, properties, 'subscribed',")
        );
        assert!(
            COMMIT_ROWS_CONSENT
                .sql
                .contains("FROM upserted WHERE inserted")
        );
        assert!(
            COMMIT_ROWS_CONSENT
                .sql
                .contains("$7, $8, $9, $2, $5::timestamptz")
        );
        assert!(
            COMMIT_SUBSCRIBE
                .sql
                .contains("$5, $6, $7, $8, $3::timestamptz")
        );
        assert!(
            COMMIT_SUBSCRIBE
                .sql
                .contains("'operation.publishBatch', payload FROM batched")
        );
        assert!(PREVIEW_GATE.sql.contains("hygiene_mail_domains"));
        assert!(COMMIT_GATE.sql.contains("credential.workspace_id"));
    }

    #[test]
    fn a_select_names_its_fields_condition_and_limit() {
        let parsed = select(
            "select id, properties.plan ,id FROM contacts\n where email CONTAINS 'a' AND suppressed = false LIMIT 5",
        )
        .unwrap();
        assert!(!parsed.count);
        assert_eq!(parsed.columns, ["id", "properties.plan", "id"]);
        assert_eq!(
            parsed.fields,
            [
                ("id".to_owned(), Field::Column(Column::Id)),
                (
                    "properties.plan".to_owned(),
                    Field::Property("plan".to_owned())
                ),
            ]
        );
        assert_eq!(parsed.limit, 5);
        assert_eq!(parsed.filter.refusal, None);
        assert_eq!(
            parsed.filter.clauses,
            [
                compare(
                    Subject::Column(Column::Email),
                    Operator::Contains,
                    Operand::Text("a".to_owned())
                ),
                compare(
                    Subject::Column(Column::Suppressed),
                    Operator::Equal,
                    Operand::Flag(false)
                ),
            ]
        );
        let plain = select("SELECT email FROM contacts").unwrap();
        assert_eq!(plain.limit, 100);
        assert!(plain.filter.clauses.is_empty());
        // A string may hold the words the pattern looks for.
        let quoted = select("SELECT id FROM contacts WHERE name = ' LIMIT 5' LIMIT 7").unwrap();
        assert_eq!(quoted.limit, 7);
        assert_eq!(
            quoted.filter.clauses,
            [compare(
                Subject::Column(Column::Name),
                Operator::Equal,
                Operand::Text(" LIMIT 5".to_owned())
            )]
        );
    }

    #[test]
    fn a_count_ignores_its_limit() {
        let parsed = select("SELECT COUNT(*) FROM contacts LIMIT 0").unwrap();
        assert!(parsed.count);
        assert!(parsed.fields.is_empty());
    }

    #[test]
    fn a_select_is_refused_as_typescript_refuses_it() {
        assert_eq!(
            refusal(select("SELECT id FROM contacts -- all")),
            "AudienceQL does not allow semicolons, comments, or multiple statements."
        );
        assert_eq!(
            refusal(select(&format!("SELECT id{}FROM contacts", " ".repeat(32)))),
            "AudienceQL does not allow long runs of whitespace."
        );
        assert_eq!(
            refusal(select("DELETE FROM contacts")),
            "Expected SELECT fields FROM contacts [WHERE ...] [LIMIT n]."
        );
        assert_eq!(
            refusal(select("SELECT id FROM contacts LIMIT 0")),
            "SELECT LIMIT must be between 1 and 1000."
        );
        assert_eq!(
            refusal(select("SELECT id FROM contacts LIMIT 1001")),
            "SELECT LIMIT must be between 1 and 1000."
        );
        assert_eq!(
            refusal(select("SELECT id, nope FROM contacts")),
            "SELECT contains an unsupported field."
        );
        assert_eq!(
            refusal(select(
                "SELECT id,id,id,id,id,id,id,id,id,id,id FROM contacts"
            )),
            "Select between one and ten fields."
        );
        assert_eq!(
            refusal(select("SELECT 'a FROM contacts")),
            "AudienceQL contains an unterminated string."
        );
    }

    #[test]
    fn a_where_keeps_its_refusal_for_after_the_lookups() {
        let parsed = select("SELECT id FROM contacts WHERE list = 'VIPs' AND bogus").unwrap();
        assert_eq!(
            parsed.filter.clauses,
            [Clause::Reference {
                segment: false,
                value: "VIPs".to_owned(),
                negated: false
            }]
        );
        assert_eq!(
            parsed.filter.refusal.map(|failure| failure.message),
            Some("Invalid WHERE condition: bogus.".to_owned())
        );
        let refused = [
            (
                "id = 'a' OR id = 'b'",
                "AudienceQL v1 supports AND conditions without parentheses.",
            ),
            (
                "(id = 'a')",
                "AudienceQL v1 supports AND conditions without parentheses.",
            ),
            ("id = 'a", "AudienceQL contains an unterminated string."),
            ("id ='a'", "Invalid WHERE condition: id ='a'."),
            ("name IS NULL x", "IS NULL does not take a value."),
            ("name is not null 5", "IS NOT NULL does not take a value."),
            ("name = NULL", "Use IS NULL or IS NOT NULL for NULL."),
            (
                "properties.plan = null",
                "Use IS NULL or IS NOT NULL for NULL.",
            ),
            (
                "name = abc",
                "Use a quoted string, finite number, boolean, or NULL instead of abc.",
            ),
            (
                "name =",
                "Use a quoted string, finite number, boolean, or NULL instead of .",
            ),
            (
                "properties.plan > 'a'",
                "Property filters support =, !=, CONTAINS and NULL checks.",
            ),
            (
                "list CONTAINS 'a'",
                "list supports = or != with a quoted name or ID.",
            ),
            (
                "segment = 5",
                "segment supports = or != with a quoted name or ID.",
            ),
            ("plan = 'a'", "Unknown AudienceQL field plan."),
            (
                "suppressed > TRUE",
                "suppressed supports =, != and NULL checks.",
            ),
            ("suppressed = 'yes'", "suppressed requires TRUE or FALSE."),
            (
                "lastOpenAt CONTAINS '2024'",
                "lastOpenAt does not support CONTAINS.",
            ),
            (
                "lastClickAt > '2024-02-30'",
                "lastClickAt requires an ISO date string.",
            ),
            ("lastOpenAt > 5", "lastOpenAt requires an ISO date string."),
            ("email >= 5", "email requires a quoted string."),
            ("consent = TRUE", "consent requires a quoted string."),
        ];
        for (condition, message) in refused {
            let statement = format!("SELECT id FROM contacts WHERE {condition}");
            assert_eq!(kept_refusal(&statement), message, "{condition}");
        }
    }

    #[test]
    fn a_condition_reads_its_operator_and_value_as_the_pattern_does() {
        let found = clauses(
            "SELECT id FROM contacts WHERE id >= 'a' AND email != 'b' AND name IS NOT NULL \
             AND lastOpenAt < '2024-05-01T10:00:00Z' AND properties.n = 1.50 AND properties.ok != TRUE \
             AND segment != 'it''s' AND properties.note contains ' AND '",
        );
        assert_eq!(
            found,
            [
                compare(
                    Subject::Column(Column::Id),
                    Operator::AtLeast,
                    Operand::Text("a".to_owned())
                ),
                compare(
                    Subject::Column(Column::Email),
                    Operator::NotEqual,
                    Operand::Text("b".to_owned())
                ),
                compare(
                    Subject::Column(Column::Name),
                    Operator::IsNotNull,
                    Operand::None
                ),
                compare(
                    Subject::Column(Column::LastOpenAt),
                    Operator::Below,
                    Operand::Text("2024-05-01T10:00:00Z".to_owned())
                ),
                compare(
                    Subject::Property("n".to_owned()),
                    Operator::Equal,
                    Operand::Text("1.5".to_owned())
                ),
                compare(
                    Subject::Property("ok".to_owned()),
                    Operator::NotEqual,
                    Operand::Text("true".to_owned())
                ),
                Clause::Reference {
                    segment: true,
                    value: "it's".to_owned(),
                    negated: true
                },
                compare(
                    Subject::Property("note".to_owned()),
                    Operator::Contains,
                    Operand::Text(" AND ".to_owned())
                ),
            ]
        );
    }

    #[test]
    fn what_only_javascript_reads_is_left_to_typescript() {
        let left = [
            "SELECT id FROM contacts WHERE constructor = 'a'",
            "SELECT id FROM contacts WHERE toString IS NULL",
            "SELECT id FROM contacts WHERE lastOpenAt > '2024-01-01T00:00:00+16:00'",
            // The refusal would quote half of a surrogate pair.
            "SELECT id FROM contacts WHERE name = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\u{1f600}",
        ];
        for statement in left {
            assert!(unowned(&select(statement)), "{statement}");
        }
        assert!(unowned(&mutation(
            "UPDATE contacts SET properties.n = 100000000000000000000 WHERE id = 'a'"
        )));
        assert_eq!(
            statement_of(&serde_json::json!({ "statement": "SELECT\u{a0}id FROM contacts" })),
            None
        );
        assert_eq!(
            statement_of(&serde_json::json!({ "statement": " ", })),
            None
        );
        assert_eq!(
            statement_of(&serde_json::json!({ "statement": " SELECT id FROM contacts\n" })),
            Some("SELECT id FROM contacts".to_owned())
        );
    }

    #[test]
    fn a_timestamp_is_one_javascript_and_postgres_both_read() {
        let valid = [
            "2024-02-29",
            "2024-05-01T10:00",
            "2024-05-01 10:00:59",
            "2024-05-01t10:00:59.123456789z",
            "2024-05-01T10:00:59+05",
            "2024-05-01T10:00:59-0530",
            "2024-05-01T10:00:59+15:59",
            "0100-01-01",
        ];
        for value in valid {
            assert_eq!(timestamp(value), Some(true), "{value}");
        }
        let invalid = [
            "2023-02-29",
            "2024-13-01",
            "2024-00-10",
            "2024-05-00",
            "0099-01-01",
            "2024-05-01T24:00",
            "2024-05-01T10:60",
            "2024-05-01T10:00:60",
            "2024-05-01T10:00:59.",
            "2024-05-01T10:00:59.1234567890",
            "2024-05-01T10:00.5",
            "2024-05-01T10",
            "2024-05-01T10:00:59+05:",
            "2024-05-01T10:00:59+5",
            "2024-05-01T10:00:59+24:00",
            "2024-05-01T10:00:59+05:60",
            "2024-5-1",
            "yesterday",
            "",
        ];
        for value in invalid {
            assert_eq!(timestamp(value), Some(false), "{value}");
        }
        assert_eq!(timestamp("2024-05-01T10:00:59+16:00"), None);
        assert_eq!(timestamp("2024-05-01T10:00:59-23"), None);
    }

    #[test]
    fn an_update_is_parsed_into_its_set_condition_and_limit() {
        let parsed = mutation(
            "update contacts set name = 'A, B', properties.plan = 'pro', consent = 'subscribed', \
             properties.seats = 12, properties.plan = NULL WHERE email CONTAINS '@x.com' limit 10",
        )
        .unwrap();
        let Mutation::Update {
            set,
            patch,
            subscribes,
            filter,
            limit,
        } = parsed
        else {
            panic!("expected an update");
        };
        assert_eq!(
            set,
            r#"{"name":"A, B","consent":"subscribed","properties":{"plan":null,"seats":12}}"#
        );
        assert_eq!(patch.as_deref(), Some(r#"{"plan":null,"seats":12}"#));
        assert!(subscribes);
        assert_eq!(limit, Some(10));
        assert_eq!(filter.refusal, None);
        assert_eq!(
            filter.clauses,
            [compare(
                Subject::Column(Column::Email),
                Operator::Contains,
                Operand::Text("@x.com".to_owned())
            )]
        );
        let Mutation::Update { set, patch, .. } =
            mutation("UPDATE contacts SET name = NULL WHERE name = ' WHERE '").unwrap()
        else {
            panic!("expected an update");
        };
        assert_eq!(set, r#"{"name":null}"#);
        assert_eq!(patch, None);
    }

    #[test]
    fn a_membership_change_names_its_list() {
        let Mutation::Membership { add, list, filter } =
            mutation("ADD contacts TO LIST 'VIPs' WHERE suppressed = FALSE").unwrap()
        else {
            panic!("expected a membership change");
        };
        assert!(add);
        assert_eq!(list, "VIPs");
        assert_eq!(filter.clauses.len(), 1);
        let Mutation::Membership { add, list, .. } =
            mutation("remove  contacts\nfrom list 'a''b' where id = 'x'").unwrap()
        else {
            panic!("expected a membership change");
        };
        assert!(!add);
        assert_eq!(list, "a'b");
    }

    #[test]
    fn a_mutation_is_refused_as_typescript_refuses_it() {
        let expected =
            "Expected UPDATE contacts, ADD contacts TO LIST, or REMOVE contacts FROM LIST.";
        let refused = [
            ("UPDATE contacts SET name = 'x'", expected),
            ("SELECT id FROM contacts", expected),
            ("ADD contacts TO LIST 'a'", expected),
            (
                "UPDATE contacts SET id = 'x' WHERE id = 'y'",
                "Cannot update AudienceQL field id.",
            ),
            (
                "UPDATE contacts SET name = 5 WHERE id = 'y'",
                "Cannot update AudienceQL field name.",
            ),
            (
                "UPDATE contacts SET consent = 'unknown' WHERE id = 'y'",
                "Cannot update AudienceQL field consent.",
            ),
            (
                "UPDATE contacts SET name WHERE id = 'y'",
                "Invalid SET assignment: name.",
            ),
            (
                "UPDATE contacts SET , WHERE id = 'y'",
                "UPDATE requires at least one supported assignment.",
            ),
            (
                "UPDATE contacts SET name = 'x' WHERE id = 'y' LIMIT 10001",
                "UPDATE LIMIT must be between 1 and 10000.",
            ),
            (
                "UPDATE contacts SET name = 'x' WHERE id = 'y' LIMIT 0",
                "UPDATE LIMIT must be between 1 and 10000.",
            ),
            (
                "REMOVE contacts FROM LIST vip WHERE id = 'a'",
                "Use a quoted string, finite number, boolean, or NULL instead of vip.",
            ),
            (
                "ADD contacts TO LIST 5 WHERE id = 'a'",
                "LIST requires a quoted name or ID.",
            ),
            (
                "UPDATE contacts SET name = 'x' WHERE id = 'y' -- z",
                "AudienceQL does not allow semicolons, comments, or multiple statements.",
            ),
        ];
        for (statement, message) in refused {
            assert_eq!(refusal(mutation(statement)), message, "{statement}");
        }
        let long = format!(
            "UPDATE contacts SET name = '{}' WHERE id = 'y'",
            "n".repeat(201)
        );
        assert_eq!(
            refusal(mutation(&long)),
            "Contact name may contain at most 200 characters."
        );
        let many: Vec<String> = (0..51).map(|n| format!("properties.k{n} = {n}")).collect();
        let Err(Stop::Refused(failure)) = mutation(&format!(
            "UPDATE contacts SET {} WHERE id = 'y'",
            many.join(", ")
        )) else {
            panic!("expected a refusal");
        };
        assert_eq!(failure.code, "AUDIENCEQL_PROPERTIES_INVALID");
        assert_eq!(failure.field, Some("statement"));
    }

    #[test]
    fn a_slice_never_splits_a_surrogate_pair() {
        assert_eq!(js_slice("ab", 5), Some("ab"));
        assert_eq!(js_slice("abc", 2), Some("ab"));
        assert_eq!(js_slice("a\u{1f600}b", 3), Some("a\u{1f600}"));
        assert_eq!(js_slice("a\u{1f600}b", 2), None);
        assert_eq!(js_slice("a\u{1f600}", 3), Some("a\u{1f600}"));
    }

    fn csv_rows(text: &str) -> Result<Vec<Vec<String>>, Stop> {
        let mut rows = Vec::new();
        each_csv_row(text, |values, number| {
            assert_eq!(number, rows.len() + 1);
            rows.push(values.to_vec());
            Ok(())
        })?;
        Ok(rows)
    }

    #[test]
    fn a_csv_is_read_row_by_row() {
        let rows = csv_rows("\u{feff}a,b\r\n1,\"x, \"\"y\"\"\" \n\n , \n3,\"l1\nl2\"\r4,").unwrap();
        assert_eq!(
            rows,
            [
                vec!["a", "b"],
                vec!["1", "x, \"y\""],
                vec!["3", "l1\nl2"],
                vec!["4", ""],
            ]
        );
        let refused = [
            ("a\n\"x\" y", "Unexpected text after a quoted field."),
            (
                "a\nx\"y\"",
                "Unexpected quote: quote the whole field and double embedded quotes.",
            ),
            (
                "a\n\"x\" \"y\"",
                "Unexpected quote: quote the whole field and double embedded quotes.",
            ),
            ("a\n\"x", "A quoted field has no closing quote."),
            ("a\n\n", "Include a header and at least one contact row."),
        ];
        for (text, message) in refused {
            assert_eq!(refusal(csv_rows(text)), message, "{text}");
        }
        let wide = format!("{}\nx", ",".repeat(101));
        assert_eq!(
            refusal(csv_rows(&wide)),
            "At most 100 CSV columns are supported."
        );
        assert_eq!(
            csv_rows(&format!("{}x\ny", ",".repeat(99))).unwrap().len(),
            2
        );
    }

    #[test]
    fn a_sheet_keeps_its_rows_and_row_errors_as_typescript_writes_them() {
        let columns = [Some("Email"), Some("Name"), None, Some("Plan"), None];
        let read = sheet(
            " Email ,Name,Plan\nA@Example.com, Ann ,pro\na@example.com,Bob,\nshort,row\nb@example.com,,\"say \"\"hi\"\"\"\n",
            &columns,
        )
        .unwrap();
        let rows: Vec<(&str, &str)> = read
            .rows
            .iter()
            .map(|row| (row.email.as_str(), row.json.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                (
                    "a@example.com",
                    r#"{"row":2,"email":"a@example.com","name":"Ann","properties":{"plan":"pro"}}"#
                ),
                (
                    "b@example.com",
                    r#"{"row":5,"email":"b@example.com","properties":{"plan":"say \"hi\""}}"#
                ),
            ]
        );
        assert_eq!(
            read.errors,
            r#"[{"row":3,"field":"email","message":"Duplicate normalized email within this import."},{"row":4,"field":"row","message":"The row has a different number of columns than the header."}]"#
        );
    }

    #[test]
    fn a_sheet_refuses_its_header_and_leaves_zod_issues_to_typescript() {
        let email = [Some("email"), None, None, None, None];
        let Err(Stop::Refused(failure)) = sheet("a,a\nx@example.com,y", &email) else {
            panic!("expected a refusal");
        };
        assert_eq!(failure.code, "INVALID_CSV_HEADERS");
        let Err(Stop::Refused(failure)) = sheet("a,,b\nx@example.com,y,z", &email) else {
            panic!("expected a refusal");
        };
        assert_eq!(failure.message, "CSV headers must be nonempty and unique.");
        let plan = [Some("email"), None, None, Some("tier"), None];
        let Err(Stop::Refused(failure)) = sheet("email,plan\nx@example.com,pro", &plan) else {
            panic!("expected a refusal");
        };
        assert_eq!(failure.code, "INVALID_IMPORT_MAPPING");
        assert_eq!(failure.message, "The mapped column for plan was not found.");
        assert_eq!(failure.field, Some("mapping.plan"));
        assert!(unowned(&sheet("email\nnot an address", &email)));
        let name = [Some("email"), Some("name"), None, None, None];
        let long = format!("email,name\nx@example.com,{}", "n".repeat(201));
        assert!(unowned(&sheet(&long, &name)));
    }

    #[test]
    fn numbers_keep_the_text_javascript_gives_them() {
        let value =
            marked(r#"{"a":1.5,"b":"x-1, \"2\"","c":[true,null,-2e+30,0],"d":{"e":7}}"#).unwrap();
        assert_eq!(number_text(&value["a"]), Some("1.5"));
        assert_eq!(string_text(&value["a"]), None);
        assert_eq!(string_text(&value["b"]), Some("x-1, \"2\""));
        assert_eq!(number_text(&value["b"]), None);
        assert_eq!(value["c"][0], Value::Bool(true));
        assert_eq!(value["c"][1], Value::Null);
        assert_eq!(number_text(&value["c"][2]), Some("-2e+30"));
        assert_eq!(number_text(&value["c"][3]), Some("0"));
        assert_eq!(number_text(&value["d"]["e"]), Some("7"));
    }

    #[test]
    fn a_day_next_to_the_four_digit_years_is_a_sentinel() {
        assert_eq!(adjacent_day("2024-02-28", 2).as_deref(), Some("2024-03-01"));
        assert_eq!(adjacent_day("2023-12-31", 1).as_deref(), Some("2024-01-01"));
        assert_eq!(adjacent_day("0000-01-01", -1).as_deref(), Some(""));
        assert_eq!(adjacent_day("0000-01-01", 1).as_deref(), Some("0000-01-02"));
        assert_eq!(adjacent_day("9999-12-31", 1).as_deref(), Some(":"));
        assert_eq!(adjacent_day("9999-12-30", 2).as_deref(), Some(":"));
        assert_eq!(adjacent_day("2024-1-01", 1), None);
    }

    fn compiled(rule: &str) -> CompiledSql {
        let mut sql = CompiledSql::new();
        rule_sql(&mut sql, &marked(rule).unwrap(), 1_700_000_000_000).unwrap();
        // Every placeholder is numbered once, in order.
        let named = sql.sql().matches('$').count();
        assert_eq!(named, sql.param_count());
        sql
    }

    #[test]
    fn a_rule_compiles_as_segments_ts_compiles_it() {
        assert_eq!(
            compiled(r#"{"field":"email","operator":"neq","value":" A@x.com "}"#).sql(),
            "coalesce(((audience_contacts.email IS NOT NULL AND audience_contacts.email <> $1)), false)"
        );
        assert_eq!(
            compiled(r#"{"field":"lastClickAt","operator":"inactive","days":30}"#).sql(),
            "coalesce(((audience_contacts.click_observed_since <= $1::timestamptz AND \
             (audience_contacts.last_click_at IS NULL OR audience_contacts.last_click_at < $2::timestamptz))), false)"
        );
        assert_eq!(
            compiled(
                r#"{"operator":"or","rules":[{"field":"plan","operator":"eq","value":"a"},{"field":"lastOpenAt","operator":"within","days":7},{"field":"plan","operator":"eq","value":"b"},{"field":"property","key":"seats","type":"number","operator":"eq","value":3},{"field":"property","key":"tier","type":"string","operator":"eq","value":"gold"}]}"#
            )
            .sql(),
            "coalesce(((coalesce((audience_contacts.last_open_at >= $1::timestamptz), false) \
             OR coalesce((audience_contacts.properties ->> $2) = ANY(ARRAY(SELECT jsonb_array_elements_text($3::jsonb))), false) \
             OR (jsonb_typeof(audience_contacts.properties -> $4) = 'string' AND coalesce((audience_contacts.properties ->> $5) = $6, false)) \
             OR (CASE jsonb_typeof((audience_contacts.properties -> $7)) WHEN 'number' THEN (audience_contacts.properties -> $8)::numeric \
             WHEN 'string' THEN CASE WHEN (audience_contacts.properties ->> $9) ~ $10 AND pg_input_is_valid((audience_contacts.properties ->> $11), 'numeric') \
             THEN (audience_contacts.properties ->> $12)::numeric END END) = $13::numeric)), false)"
        );
        assert_eq!(
            compiled(
                r#"{"operator":"and","rules":[{"field":"property","key":"k","type":"string","operator":"contains","value":"x"},{"field":"property","key":"k","type":"date","operator":"notSet"}]}"#
            )
            .sql(),
            "coalesce(((coalesce(((jsonb_typeof(audience_contacts.properties -> $1) = 'string' \
             AND strpos(lower((audience_contacts.properties ->> $2)), lower($3)) > 0)), false) \
             AND coalesce(((audience_contacts.properties ->> $4) IS NULL), false))), false)"
        );
        for operator in ["before", "after", "on"] {
            let rule = format!(
                r#"{{"field":"property","key":"renews","type":"date","operator":"{operator}","value":"2024-03-01"}}"#
            );
            let sql = compiled(&rule);
            assert!(sql.sql().starts_with("coalesce((("));
            assert!(sql.sql().ends_with("END) ELSE false END)), false)"));
        }
        let mut sql = CompiledSql::new();
        for rule in [
            r#"{"operator":"or","rules":[]}"#,
            r#"{"field":"plan","operator":"eq","value":5}"#,
            r#"{"field":"property","key":"k","type":"date","operator":"on","value":"soon"}"#,
            r#"[]"#,
        ] {
            assert_eq!(
                rule_sql(&mut sql, &marked(rule).unwrap(), 0),
                None,
                "{rule}"
            );
        }
    }

    #[test]
    fn a_where_compiles_as_query_ts_compiles_it() {
        let filter = select(
            "SELECT id FROM contacts WHERE properties.plan != 'pro' AND lastOpenAt >= '2024-01-01' \
             AND suppressed = TRUE AND name CONTAINS 'an' AND email IS NULL",
        )
        .unwrap()
        .filter;
        let mut resolved: Vec<Resolved<'_>> = filter
            .clauses
            .iter()
            .map(|clause| match clause {
                Clause::Compare {
                    subject,
                    operator,
                    operand,
                } => Resolved::Compare(subject, *operator, operand),
                Clause::Reference { .. } => panic!("no reference here"),
            })
            .collect();
        resolved.push(Resolved::Member {
            list_id: "lst_1".to_owned(),
            negated: true,
        });
        let mut sql = CompiledSql::new();
        where_sql(&mut sql, "ws_1", &resolved, 0).unwrap();
        assert_eq!(
            sql.sql(),
            "audience_contacts.workspace_id = $1 AND audience_contacts.deleted_at IS NULL \
             AND (audience_contacts.properties ->> $2) <> $3 \
             AND audience_contacts.last_open_at >= $4::timestamptz \
             AND audience_contacts.suppressed = $5 \
             AND strpos(lower(audience_contacts.name), lower($6)) > 0 \
             AND audience_contacts.email IS NULL \
             AND NOT (EXISTS (SELECT 1 FROM audience_list_members m WHERE m.workspace_id = $7 AND m.list_id = $8 AND m.contact_id = audience_contacts.id))"
        );
        assert_eq!(sql.param_count(), 8);
    }

    #[test]
    fn stored_properties_are_checked_as_properties_input_checks_them() {
        assert!(properties_valid(
            r#"{"a": "x", "n": 1.5, "ok": true, "none": null}"#
        ));
        assert!(!properties_valid(r#"{"a": {"b": 1}}"#));
        assert!(!properties_valid(r#"{"a": [1]}"#));
        assert!(!properties_valid(r#"{"": 1}"#));
        assert!(!properties_valid("[]"));
        let long = format!(r#"{{"a": "{}"}}"#, "x".repeat(2001));
        assert!(!properties_valid(&long));
        let many: Vec<String> = (0..51).map(|n| format!(r#""k{n}": {n}"#)).collect();
        assert!(!properties_valid(&format!("{{{}}}", many.join(", "))));
        let fits: Vec<String> = (0..8)
            .map(|n| format!(r#""k{n}": "{}""#, "x".repeat(2000)))
            .collect();
        assert!(properties_valid(&format!("{{{}}}", fits.join(", "))));
        let heavy: Vec<String> = (0..9)
            .map(|n| format!(r#""k{n}": "{}""#, "x".repeat(2000)))
            .collect();
        assert!(!properties_valid(&format!("{{{}}}", heavy.join(", "))));
    }

    #[test]
    fn a_risk_summary_lists_every_reason() {
        let mut counts = [0i64; 6];
        *count_of(&mut counts, "role").unwrap() += 2;
        *count_of(&mut counts, "no_mail_domain").unwrap() += 1;
        assert!(count_of(&mut counts, "other").is_none());
        assert_eq!(
            risk_summary(3, &counts),
            r#"{"total":3,"byReason":{"invalid":0,"disposable":0,"typo_domain":0,"role":2,"dead":0,"no_mail_domain":1}}"#
        );
    }
}
