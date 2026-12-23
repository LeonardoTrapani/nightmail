//! Pure-Postgres write routes (R5a foundation, 35 public OpenAPI operations across 4 disjoint
//! submodules).
//!
//! Every route here runs ONLY when `!proxy.reads_only()` (never in `NIGHTMAIL_ORIGIN_MODE=reads`,
//! where `origin.rs` also refuses all non-GET requests with 403) and leaves `NIGHTMAIL_RS_SENDS`
//! untouched.
//!
//! Lifecycle (matching `routes.rs send_email`):
//! 1. `match_route` + `Target::supported_by` check method, path, query and static config before
//!    reading any body or touching Postgres.
//! 2. `prepare` validates the JSON body (when `BodyMode::Json`, up to `MAX_BODY`) and any
//!    `Idempotency-Key` before admission-failure verdict or DB access; anything outside the stated
//!    canonical shape returns `None` and passes through to TypeScript with the buffered body.
//! 3. `execute` authenticates the ordinary bearer API key via `READ_AUTH_ONLY` (charging its minute
//!    budget and touching `last_used_at` in its own committed statement, matching `authenticate()`
//!    so a later 4xx/rollback never refunds the budget charge). Sender-bound (`sender_id IS NOT
//!    NULL`) and MCP-approval-backed (`grant_id IS NOT NULL`) keys are left uncharged/untouched and
//!    return `Read::Unowned` to pass through to TypeScript.
//! 4. Accepted keys dispatch into the owning submodule, which performs permission checks, optional
//!    `sending_idempotency` claim/replay/complete, Postgres mutations, and `audit_events` writes
//!    inside `WriteTx` (with transaction-local `lock_timeout = '5000'`).

pub(crate) mod audience;
pub(crate) mod audience_query;
pub(crate) mod aws_ses_domains;
pub(crate) mod campaigns_lifecycle;
pub(crate) mod campaigns_sends_r6b;
pub(crate) mod contacts_audience;
pub(crate) mod dns_hosts;
pub(crate) mod domains_org;
pub(crate) mod email_check_r7b;
pub(crate) mod email_preview_r7;
pub(crate) mod endpoints_hooks;
pub(crate) mod inbound_admin;
pub(crate) mod inbound_extra;
pub(crate) mod keys_settings;
pub(crate) mod mailbox_campaigns;
pub(crate) mod mailbox_extra;
pub(crate) mod outbound_http;
pub(crate) mod routing;
pub(crate) mod rules;
pub(crate) mod rules_domain_r6b;
pub(crate) mod rules_r7;
pub(crate) mod sns_aws_r6b;
pub(crate) mod webhooks_endpoints;

use std::net::IpAddr;
use std::time::Duration;

use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::types::{Json, ToSql, Type};
use uuid::Uuid;

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{
    Database, DbError, READ_STATEMENT_DEADLINE, Statement, WriteConn, WriteTx, column, key_columns,
};
use crate::emails::{Outcome, Read};
use crate::reads::audience_campaigns::{js_json, js_number};
use crate::reads::webhook_crypto::{WebhookKeys, webhook_url_hint};
use crate::reads::workspace_identity::READ_AUTH_ONLY;
use crate::reads::{plain_id, row_key_id};
use crate::respond::{Details, Failure, RequestId};
use crate::routes::{Answering, Route};

/// Maximum JSON request body accepted natively by R5a write routes (64 KiB, matching `send.rs`).
/// Larger bodies pass through to TypeScript (which enforces `BODY_LIMITS` / 12 MiB).
pub(crate) const MAX_BODY: usize = 65_536;
/// `api/src/core/request-body.ts boundRequestBody` default (12 MiB) for base64 JSON attachment/asset uploads.
pub(crate) const MAX_ATTACHMENT_JSON_BODY: usize = 12 * 1024 * 1024;
/// `api/src/ses/sns-ingress.ts:212` / SNS JSON envelope cap.
pub(crate) const MAX_SNS_BODY: usize = 512 * 1024;
/// `POST /v1/inboxes/{id}/simulate` JSON body cap (text + html <= 65,536 chars each plus JSON escaping).
pub(crate) const MAX_SIMULATE_BODY: usize = 512 * 1024;
/// `POST /v1/rules/check` and `PUT /v1/rules/scripts/{key}` JSON body cap (source <= 64 KiB plus escaping/lists).
pub(crate) const MAX_RULE_SOURCE_BODY: usize = 512 * 1024;
/// `POST /v1/rules/test` JSON body cap (MIME <= 256 KiB + config <= 256 KiB plus JSON escaping).
pub(crate) const MAX_RULE_TEST_BODY: usize = 1024 * 1024;
/// `POST /v1/emails/preview` JSON body cap (HTML up to 256 KiB UTF-8 plus escaping, and oversized bodies for 413).
pub(crate) const MAX_EMAIL_PREVIEW_BODY: usize = 2 * 1024 * 1024;

/// Maximum UTF-8 serialized byte length stored in `sending_idempotency.result`
/// (`api/src/core/idempotency.ts MAX_IDEMPOTENT_RESULT_BYTES`).
pub(crate) const MAX_IDEMPOTENT_RESULT_BYTES: usize = 256 * 1024;

/// Pending `sending_idempotency` claims at least this old are treated as crashed/unknown
/// (`api/src/core/idempotency.ts CRASHED_SECONDS`).
const IDEMPOTENCY_CRASHED_MS: i64 = 600_000;

/// Maximum safe IEEE-754 integer whose JSON formatting is guaranteed identical to ECMAScript
/// `JSON.stringify` (`Number.MAX_SAFE_INTEGER`).
const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;
const MAX_CANONICAL_DEPTH: usize = 64;

const IDEMPOTENT_REPLAYED: HeaderName = HeaderName::from_static("idempotent-replayed");

/// Shared `api/src/core/idempotency.ts` claim call (`migration 317`).
static WRITE_IDEMPOTENCY_CLAIM: Statement = Statement::write(
    "write_idempotency_claim",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT idempotency_claim($1, $2, $3, $4, $5, NULL::jsonb) AS state",
);

/// Shared `api/src/core/idempotency.ts` completion call (`UPDATE sending_idempotency`).
static WRITE_IDEMPOTENCY_COMPLETE: Statement = Statement::write(
    "write_idempotency_complete",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::JSONB],
    "UPDATE sending_idempotency SET result = $5::jsonb WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 AND request_key = $4",
);

/// Shared `api/src/auth/audit.ts auditInsert` for ordinary non-grant API keys (`standard` 1-year
/// retention, `internal = false`, `actor_type = 'api_key'`, `via = 'api'`, `user_id = NULL`,
/// `actor_label = NULL`). Returns `at::text AS at_text`.
static WRITE_AUDIT_INSERT: Statement = Statement::write(
    "write_audit_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO audit_events(workspace_id, user_id, actor_type, actor_id, actor_label, via, action, target_type, target_id, summary, reason, ticket_ref, request_id, ip_network, user_agent, internal, retain_until) \
     SELECT left($1::text, 200), NULL, 'api_key', left($2::text, 200), NULL, 'api', $3::text, left($4::text, 40), left($5::text, 200), \
       (SELECT CASE WHEN octet_length(s::text) > 8000 THEN jsonb_build_object('truncated', true, 'keys', (SELECT jsonb_agg(k) FROM jsonb_object_keys(s) k)) ELSE s END \
        FROM jsonb_strip_nulls($6::jsonb) s), \
       NULL, NULL, left($7::text, 64), $8::text, $9::text, false, now() + '1 year'::interval \
     RETURNING at::text AS at_text",
);

/// Shared `api/src/mailbox/store.ts lockMailboxLane` advisory-table row lock (`address` or `ingest`).
static WRITE_MAILBOX_LANE: Statement = Statement::write(
    "write_mailbox_lane",
    &[Type::TEXT, Type::TEXT],
    "INSERT INTO mailbox_write_lanes(workspace_id, lane) VALUES ($1, $2) \
     ON CONFLICT (workspace_id, lane) DO UPDATE SET lane = excluded.lane WHERE false",
);

/// Serializes mailbox configuration writes on `lane` (`"address"` or `"ingest"`) inside `tx`.
pub(crate) async fn lock_mailbox_lane(
    tx: &mut WriteTx<'_>,
    workspace_id: &str,
    lane: &str,
) -> Result<(), DbError> {
    tx.query(&WRITE_MAILBOX_LANE, &[&workspace_id, &lane])
        .await
        .map(|_| ())
}

/// Shared `api/src/core/http.ts chargeBudget` atomic per-workspace per-minute counter.
static WRITE_CHARGE_BUDGET: Statement = Statement::write(
    "write_charge_budget",
    &[Type::TEXT, Type::TEXT, Type::INT4],
    "INSERT INTO api_request_budgets(workspace_id, key_id, window_start, used) \
     VALUES ($1, $2, date_trunc('minute', now()), 1) \
     ON CONFLICT (workspace_id, key_id) DO UPDATE SET \
       used = CASE WHEN excluded.window_start > api_request_budgets.window_start THEN 1 ELSE least(api_request_budgets.used + 1, $3 + 1) END, \
       window_start = greatest(api_request_budgets.window_start, excluded.window_start) \
     RETURNING used",
);

/// `api/src/core/http.ts chargeBudget`: returns `Ok(true)` when within `limit`, `Ok(false)` when exceeded.
pub(crate) async fn charge_budget(
    db: &Database,
    workspace_id: &str,
    key: &str,
    limit: i32,
) -> Result<bool, Failure> {
    let rows = db
        .query(&WRITE_CHARGE_BUDGET, &[&workspace_id, &key, &limit])
        .await?;
    let used: i32 = rows
        .first()
        .map(|row| column(row, "used"))
        .transpose()?
        .ok_or_else(Failure::internal)?;
    Ok(used <= limit)
}

/// Every statement owned by `writes/` for `nightmail-api --check-statements`.
pub(crate) fn statements() -> Vec<&'static Statement> {
    let mut all = vec![
        &WRITE_IDEMPOTENCY_CLAIM,
        &WRITE_IDEMPOTENCY_COMPLETE,
        &WRITE_AUDIT_INSERT,
        &WRITE_MAILBOX_LANE,
        &WRITE_CHARGE_BUDGET,
    ];
    all.extend(audience::statements());
    all.extend(keys_settings::statements());
    all.extend(webhooks_endpoints::statements());
    all.extend(mailbox_campaigns::statements());
    all.extend(mailbox_extra::statements());
    all.extend(routing::statements());
    all.extend(endpoints_hooks::statements());
    all.extend(domains_org::statements());
    all.extend(contacts_audience::statements());
    all.extend(campaigns_lifecycle::statements());
    all.extend(inbound_extra::statements());
    all.extend(rules::statements());
    all.extend(audience_query::statements());
    all.extend(inbound_admin::statements());
    all.extend(dns_hosts::statements());
    all.extend(outbound_http::statements());
    all.extend(aws_ses_domains::statements());
    all.extend(sns_aws_r6b::statements());
    all.extend(rules_domain_r6b::statements());
    all.extend(campaigns_sends_r6b::statements());
    all.extend(rules_r7::statements());
    all.extend(email_preview_r7::statements());
    all.extend(email_check_r7b::statements());
    // Note: crate::reads::storage_r6a::statements() (including its 3 writes) is registered once via reads::statements().
    all
}

/// Request framing expected by a matched write route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BodyMode {
    None,
    Json,
    /// Accepts either no body (no `Content-Type`, zero/absent `Content-Length`) or a JSON body.
    OptionalJson,
    /// Accepts either no body or `application/x-www-form-urlencoded` (used by `unsubscribeOneClick`).
    OptionalForm,
    /// Accepts `application/json` or `text/plain` (with optional `; charset=utf-8`), up to `max_body()`
    /// (used by AWS SNS ingress, matching `api/src/ses/sns-ingress.ts:195-204`).
    SnsJson,
}

/// Per-request metadata carried into `audit_events` (`api/src/auth/audit.ts auditContext`).
#[derive(Clone)]
pub(crate) struct AuditMeta {
    pub(crate) request_id: RequestId,
    pub(crate) ip_network: Option<String>,
    pub(crate) user_agent: Option<String>,
    /// Canonical peer key (`admission_peer`: IPv4 or IPv6 /64, matching `x-nightmail-client-ip`).
    pub(crate) peer_key: String,
}

/// Authenticated, within-budget, non-sender, non-grant bearer API key.
#[derive(Debug)]
pub(crate) struct AuthenticatedKey {
    pub(crate) id: String,
    pub(crate) row: KeyRow,
}

/// Outcome of `authenticate` before dispatching to a write handler.
pub(crate) enum AuthResult {
    Ok(Box<AuthenticatedKey>),
    /// Sender-bound or MCP-approval-backed key: uncharged, untouched; pass through to TypeScript.
    Unowned,
    Refused(Failure),
}

/// Successful write response body plus optional status/ETag overrides and extra headers.
pub(crate) struct WriteOk {
    pub(crate) body: String,
    pub(crate) status: Option<StatusCode>,
    pub(crate) content_type: Option<&'static str>,
    pub(crate) etag: Option<String>,
    pub(crate) headers: Vec<(HeaderName, HeaderValue)>,
}

impl WriteOk {
    pub(crate) fn json(body: String) -> Self {
        Self {
            body,
            status: None,
            content_type: None,
            etag: None,
            headers: Vec::new(),
        }
    }

    pub(crate) fn replayed(body: String) -> Self {
        Self {
            body,
            status: None,
            content_type: None,
            etag: None,
            headers: vec![(IDEMPOTENT_REPLAYED, HeaderValue::from_static("true"))],
        }
    }

    pub(crate) fn with_status(mut self, status: StatusCode) -> Self {
        self.status = Some(status);
        self
    }

    pub(crate) fn with_content_type(mut self, content_type: &'static str) -> Self {
        self.content_type = Some(content_type);
        self
    }

    pub(crate) fn with_etag(mut self, etag: String) -> Self {
        self.etag = Some(etag);
        self
    }

    pub(crate) fn with_headers(mut self, headers: Vec<(HeaderName, HeaderValue)>) -> Self {
        self.headers.extend(headers);
        self
    }
}

/// Failure paired with response headers (e.g. deprecation headers on 4xx or unsubscribe CSP on 404).
pub(crate) type WriteRefusal = (Failure, Vec<(HeaderName, HeaderValue)>);

/// Converts a write result (allowing headers on both `Ok` and `Err`) into a `Read::Answered`.
pub(crate) fn finish_write(
    workspace: Option<String>,
    started: Instant,
    ran: Result<WriteOk, WriteRefusal>,
) -> Read {
    let timing = started.elapsed();
    let (etag, status, content_type, headers, result) = match ran {
        Ok(ok) => (
            ok.etag,
            ok.status.map(|code| (code, None)),
            ok.content_type,
            ok.headers,
            Ok(ok.body),
        ),
        Err((failure, headers)) => (None, None, None, headers, Err(failure)),
    };
    Read::Answered(Box::new(Outcome {
        workspace,
        timing,
        etag,
        status,
        content_type,
        headers,
        lease: None,
        result,
    }))
}

/// Authenticates an ordinary bearer API key and charges its minute budget in one committed
/// statement (`READ_AUTH_ONLY`). Sender-bound and approval-backed keys are left uncharged.
pub(crate) async fn authenticate(db: &Database, settings: &Owned, key_hash: &str) -> AuthResult {
    let clock_iso = clock::now_iso();
    let values: [&(dyn ToSql + Sync); 3] = [&settings.rate_limit, &key_hash, &clock_iso];
    let rows = match db.query(&READ_AUTH_ONLY, &values).await {
        Ok(rows) => rows,
        Err(failure) => return AuthResult::Refused(failure),
    };
    if rows.len() > 1 {
        return AuthResult::Refused(Failure::internal());
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => AuthResult::Refused(Failure::internal()),
            Err(failure) => AuthResult::Refused(failure),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return AuthResult::Refused(failure),
    };
    let unowned = key.sender_id.is_some() || key.grant_id.is_some();
    match (unowned, key.used) {
        (true, None) => return AuthResult::Unowned,
        (false, Some(_)) => {}
        _ => return AuthResult::Refused(Failure::internal()),
    }
    match row_key_id(row) {
        Ok(id) => AuthResult::Ok(Box::new(AuthenticatedKey { id, row: key })),
        Err(failure) => AuthResult::Refused(failure),
    }
}

/// Like `authenticate`, running a `reads::read_statement_gated!` statement so an unowned DB
/// condition (`_r5c_owned = false`) returns `AuthResult::Unowned` without charging the key's
/// minute budget or touching `last_used_at`. Invalid, expired, revoked, and over-budget keys are
/// still refused.
pub(crate) async fn authenticate_gated(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    statement: &Statement,
    extra: &[&(dyn ToSql + Sync)],
) -> AuthResult {
    let clock_iso = clock::now_iso();
    let mut values: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(3 + extra.len());
    values.push(&settings.rate_limit);
    values.push(&key_hash);
    values.push(&clock_iso);
    values.extend_from_slice(extra);
    let rows = match db.query(statement, &values).await {
        Ok(rows) => rows,
        Err(failure) => return AuthResult::Refused(failure),
    };
    if rows.len() > 1 {
        return AuthResult::Refused(Failure::internal());
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => AuthResult::Refused(Failure::internal()),
            Err(failure) => AuthResult::Refused(failure),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return AuthResult::Refused(failure),
    };
    let gated_ok = match column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => return AuthResult::Refused(failure),
    };
    let unowned = key.sender_id.is_some() || key.grant_id.is_some() || !gated_ok;
    match (unowned, key.used) {
        (true, None) => return AuthResult::Unowned,
        (false, Some(_)) => {}
        _ => return AuthResult::Refused(Failure::internal()),
    }
    match row_key_id(row) {
        Ok(id) => AuthResult::Ok(Box::new(AuthenticatedKey { id, row: key })),
        Err(failure) => AuthResult::Refused(failure),
    }
}

/// Opens a write transaction bounded by `READ_STATEMENT_DEADLINE` (5 s) with `lock_timeout = 5000`.
pub(crate) async fn begin_tx(db: &Database) -> Result<(WriteConn, Instant), Failure> {
    let deadline = Instant::now() + READ_STATEMENT_DEADLINE;
    let conn = db.connect_write().await?;
    Ok((conn, deadline))
}

/// Opens a write/read connection bounded by `timeout` (use `Duration::from_secs(16)` for
/// `previewSegment`'s 15 s `SET LOCAL statement_timeout` so Postgres SQLSTATE `57014` fires before
/// the client-side deadline).
pub(crate) async fn begin_tx_with_timeout(
    db: &Database,
    timeout: Duration,
) -> Result<(WriteConn, Instant), Failure> {
    let deadline = Instant::now() + timeout;
    let conn = db.connect_write().await?;
    Ok((conn, deadline))
}

/// `api/src/core/http.ts readLimit(seconds).refusal()`: 422 `READ_TOO_LARGE` for SQLSTATE `57014`.
pub(crate) fn read_too_large(seconds: u32) -> Failure {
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

/// `api/src/agent/feedback.ts token(n)`: `len` lowercase RFC 4648 base32 chars (`a-z`, `2-7`)
/// drawn from `ring::rand::SystemRandom`.
pub(crate) fn random_base32_lower(len: usize) -> Result<String, Failure> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut raw = vec![0u8; len];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw)
        .map_err(|_| Failure::internal())?;
    let mut out = String::with_capacity(len);
    for byte in raw {
        out.push(ALPHABET[usize::from(byte & 31)] as char);
    }
    Ok(out)
}

/// `api/src/core/errors.ts describeApiFailure` mapping for non-send write statements.
pub(crate) fn map_db_error(err: DbError) -> Failure {
    match err.code() {
        Some("22007" | "22008" | "22009") => Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
            "Request fields are invalid: a date is out of range. Use a year from 0001 to 9999 and an offset within ±15:59.",
        ),
        Some("23505") if err.constraint.as_deref() == Some("mailboxes_key") => {
            let mut failure = Failure::new(
                StatusCode::CONFLICT,
                "KEY_TAKEN",
                "Another address in this workspace already uses that key. Choose another.",
            );
            failure.field = Some("key");
            failure
        }
        Some("23505") if err.constraint.as_deref() == Some("mailbox_webhooks_key") => {
            let mut failure = Failure::new(
                StatusCode::CONFLICT,
                "KEY_TAKEN",
                "Another webhook in this workspace already uses that key. Choose another.",
            );
            failure.field = Some("key");
            failure
        }
        _ => err.into_failure(),
    }
}

/// `api/src/core/idempotency.ts validIdempotencyKey`: 1–200 visible ASCII characters, no spaces.
pub(crate) fn valid_idempotency_key(key: &str) -> bool {
    (1..=200).contains(&key.len()) && key.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// `api/src/core/idempotency.ts canonical`: deterministic JSON matching JS `Object.keys().sort()`
/// (UTF-16 code unit order) and `JSON.stringify`. Returns `None` if nesting exceeds
/// `MAX_CANONICAL_DEPTH` or an integer/float lies outside the exact ECMAScript safe-number subset,
/// so the request passes through to TypeScript rather than risking a hash mismatch.
pub(crate) fn canonical_json(value: &Value) -> Option<String> {
    let mut out = String::new();
    write_canonical(value, 0, &mut out)?;
    Some(out)
}

fn write_canonical(value: &Value, depth: usize, out: &mut String) -> Option<()> {
    if depth > MAX_CANONICAL_DEPTH {
        return None;
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                    return None;
                }
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_UINT {
                    return None;
                }
                out.push_str(&u.to_string());
            } else {
                let f = n.as_f64()?;
                if !f.is_finite() {
                    return None;
                }
                out.push_str(&js_number(f)?);
            }
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s).ok()?),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, &key) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).ok()?);
                out.push(':');
                let entry = map.get(key)?;
                write_canonical(entry, depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

/// `api/src/core/idempotency.ts requestHash`: SHA-256 hex of `canonical(value)`.
pub(crate) fn request_hash(value: &Value) -> Option<String> {
    Some(auth::digest(&canonical_json(value)?))
}

/// `api/src/core/idempotency.ts idempotentCreates` request hash for an ordinary API key
/// (`[parsed, principal.permissions, actor.domains, false]`).
pub(crate) fn create_middleware_hash(raw_body: &Value, key: &KeyRow) -> Option<String> {
    let envelope = json!([raw_body, key.permissions, key.domains, false]);
    request_hash(&envelope)
}

/// `api/src/core/idempotency.ts carriesSecret`: true when a create response contains any
/// credential field or secret prefix that must never be persisted for replay.
pub(crate) fn carries_secret(value: &Value, depth: usize) -> bool {
    if depth > 16 {
        return true;
    }
    match value {
        Value::String(s) => {
            s.starts_with("Bearer ")
                || s.starts_with("nm_")
                || s.starts_with("bane_")
                || s.starts_with("whsec_")
        }
        Value::Array(items) => items.iter().any(|item| carries_secret(item, depth + 1)),
        Value::Object(map) => map.iter().any(|(k, v)| {
            let secret_field = matches!(
                k.as_str(),
                "secret" | "token" | "verificationToken" | "password"
            );
            (secret_field && v.as_str().is_some_and(|s| !s.is_empty()))
                || carries_secret(v, depth + 1)
        }),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Primary key tuple of `sending_idempotency`.
pub(crate) struct IdempotencyScope<'a> {
    pub(crate) workspace_id: &'a str,
    pub(crate) actor_key_id: &'a str,
    pub(crate) path: &'a str,
    pub(crate) key: &'a str,
}

/// Result of `claim_idempotency`.
pub(crate) enum ClaimOutcome {
    /// This transaction now owns the key and must store the result with `complete_*_idempotency`
    /// before committing (or roll back on error/4xx).
    Owned,
    /// A finished request with matching hash already recorded this `result` JSON value.
    Replayed(Value),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaimState {
    previous: Option<Value>,
    hash: Option<String>,
    created_at: Option<String>,
    #[serde(default)]
    busy: bool,
}

fn idempotency_in_progress() -> Failure {
    Failure::new(
        StatusCode::CONFLICT,
        "IDEMPOTENCY_IN_PROGRESS",
        "Another request with this Idempotency-Key is still running. Retry with the same key after Retry-After; do not repeat the request with a new key.",
    )
    .retry("1")
}

fn oversized_result_error(id: Option<&str>) -> Failure {
    let suffix = match id {
        Some(id) => format!(" ({id})"),
        None => String::new(),
    };
    let mut failure = Failure::new(
        StatusCode::CONFLICT,
        "IDEMPOTENT_RESPONSE_TOO_LARGE",
        format!(
            "This Idempotency-Key already completed{suffix}, but its response exceeded the replay size limit. Fetch the resource instead of repeating the request."
        ),
    );
    if let Some(id) = id {
        failure.details = Some(Box::new(Details::Json(json!([{ "id": id }]))));
    }
    failure
}

/// Claims `scope` inside `tx` using `idempotency_claim(...)` and enforces `api/src/core/idempotency.ts
/// replay()` for every non-null returned state.
pub(crate) async fn claim_idempotency(
    tx: &mut WriteTx<'_>,
    scope: &IdempotencyScope<'_>,
    hash: &str,
) -> Result<ClaimOutcome, Failure> {
    let rows = tx
        .query(
            &WRITE_IDEMPOTENCY_CLAIM,
            &[
                &scope.workspace_id,
                &scope.actor_key_id,
                &scope.path,
                &scope.key,
                &hash,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(Failure::internal());
    };
    let state: Option<Json<ClaimState>> = column(row, "state")?;
    let Some(Json(state)) = state else {
        return Ok(ClaimOutcome::Owned);
    };
    if state.busy {
        return Err(idempotency_in_progress());
    }
    if state.hash.as_deref() != Some(hash) {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "IDEMPOTENCY_CONFLICT",
            "This Idempotency-Key was already used with a different request. Use a new key for a new request.",
        ));
    }
    let Some(stored) = state.previous else {
        let elapsed_ms = state
            .created_at
            .as_deref()
            .and_then(clock::ms_from_iso)
            .map(|created| clock::unix_ms().saturating_sub(created));
        if elapsed_ms.is_some_and(|ms| ms >= IDEMPOTENCY_CRASHED_MS) {
            return Err(Failure::new(
                StatusCode::CONFLICT,
                "IDEMPOTENCY_OUTCOME_UNKNOWN",
                "No result was recorded within ten minutes. Check whether the request took effect before starting another.",
            ));
        }
        return Err(idempotency_in_progress());
    };
    if stored.get("unknown").and_then(Value::as_bool) == Some(true) {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "IDEMPOTENCY_OUTCOME_UNKNOWN",
            "The original request failed after it may have committed. Check whether it took effect before starting another request.",
        ));
    }
    if stored.get("oversized").and_then(Value::as_bool) == Some(true) {
        let id = stored.get("id").and_then(Value::as_str);
        return Err(oversized_result_error(id));
    }
    Ok(ClaimOutcome::Replayed(stored))
}

/// Unwraps a replayed `idempotentCreates` receipt (`{ status, body | withheld | oversized, id }`),
/// verifying `status == expected_status`, applying legacy `/v1/webhooks` URL masking, and setting
/// `Idempotent-Replayed: true`.
pub(crate) fn unwrap_create_replay(
    stored: Value,
    path: &str,
    expected_status: StatusCode,
) -> Result<WriteOk, Failure> {
    unwrap_create_replay_any(stored, path, &[expected_status])
}

/// Like `unwrap_create_replay`, allowing any of `allowed` stored statuses (e.g. `createInbox`
/// may store either `201` or a `clientId` replay's `200`) and preserving the stored status.
pub(crate) fn unwrap_create_replay_any(
    mut stored: Value,
    path: &str,
    allowed: &[StatusCode],
) -> Result<WriteOk, Failure> {
    if stored.get("withheld").and_then(Value::as_bool) == Some(true) {
        let name = stored
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("the resource");
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "IDEMPOTENT_SECRET_WITHHELD",
            format!(
                "This Idempotency-Key already created {name}. Its secret was shown once and is not stored; revoke it and create another if it was lost."
            ),
        ));
    }
    if stored.get("oversized").and_then(Value::as_bool) == Some(true) {
        return Err(oversized_result_error(
            stored.get("id").and_then(Value::as_str),
        ));
    }
    let status = stored
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .and_then(|code| allowed.iter().copied().find(|s| s.as_u16() == code))
        .ok_or_else(Failure::internal)?;
    let mut body = stored
        .get_mut("body")
        .map(Value::take)
        .unwrap_or(Value::Null);
    if path == "/v1/webhooks"
        && let Some(obj) = body.as_object_mut()
        && let Some(url) = obj.get("url").and_then(Value::as_str).map(str::to_owned)
    {
        obj.insert("url".to_owned(), Value::String(webhook_url_hint(&url)));
    }
    let mut raw = String::new();
    write_jsonb_order(&body, &mut raw)?;
    let serialized = js_json(&raw).unwrap_or(raw);
    Ok(WriteOk::replayed(serialized).with_status(status))
}

fn write_jsonb_order(value: &Value, out: &mut String) -> Result<(), Failure> {
    match value {
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_jsonb_order(item, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            names.sort_by(|a, b| {
                a.len()
                    .cmp(&b.len())
                    .then_with(|| a.as_bytes().cmp(b.as_bytes()))
            });
            out.push('{');
            for (index, name) in names.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                let encoded = serde_json::to_string(name).map_err(|_| Failure::internal())?;
                out.push_str(&encoded);
                out.push(':');
                let child = members.get(name).ok_or_else(Failure::internal)?;
                write_jsonb_order(child, out)?;
            }
            out.push('}');
        }
        scalar => {
            let encoded = serde_json::to_string(scalar).map_err(|_| Failure::internal())?;
            out.push_str(&encoded);
        }
    }
    Ok(())
}

fn bounded_stored_receipt(receipt: &Value) -> Result<Value, Failure> {
    let serialized = serde_json::to_string(receipt).map_err(|_| Failure::internal())?;
    if serialized.len() <= MAX_IDEMPOTENT_RESULT_BYTES {
        return Ok(receipt.clone());
    }
    let id = receipt
        .get("id")
        .and_then(Value::as_str)
        .or_else(|| {
            receipt
                .get("body")
                .and_then(|b| b.get("id"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);
    let status = receipt.get("status").and_then(Value::as_u64);
    Ok(match status {
        Some(status) => json!({ "status": status, "oversized": true, "id": id }),
        None => json!({ "oversized": true, "id": id }),
    })
}

/// Persists the `idempotentCreates` receipt inside `tx`, withholding any response carrying a
/// secret (`carries_secret`) and capping stored receipts at `MAX_IDEMPOTENT_RESULT_BYTES`.
pub(crate) async fn complete_create_idempotency(
    tx: &mut WriteTx<'_>,
    scope: &IdempotencyScope<'_>,
    status: StatusCode,
    body_json: &str,
) -> Result<(), Failure> {
    let code = status.as_u16();
    let receipt = if body_json.len() > MAX_IDEMPOTENT_RESULT_BYTES {
        let head = &body_json[..body_json.floor_char_boundary(1024.min(body_json.len()))];
        let id = extract_leading_id(head);
        json!({ "status": code, "oversized": true, "id": id })
    } else {
        let parsed: Value = serde_json::from_str(body_json).map_err(|_| Failure::internal())?;
        let id = parsed.get("id").and_then(Value::as_str).map(str::to_owned);
        if carries_secret(&parsed, 0) {
            json!({ "status": code, "withheld": true, "id": id })
        } else {
            bounded_stored_receipt(&json!({ "status": code, "body": parsed }))?
        }
    };
    tx.query(
        &WRITE_IDEMPOTENCY_COMPLETE,
        &[
            &scope.workspace_id,
            &scope.actor_key_id,
            &scope.path,
            &scope.key,
            &Json(&receipt),
        ],
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// Persists a direct `idempotent()` result (used by `updateApiKey`, which stores `keyView` without
/// the `{ status, body }` wrapper).
pub(crate) async fn complete_direct_idempotency(
    tx: &mut WriteTx<'_>,
    scope: &IdempotencyScope<'_>,
    result: &Value,
) -> Result<(), Failure> {
    let stored = bounded_stored_receipt(result)?;
    tx.query(
        &WRITE_IDEMPOTENCY_COMPLETE,
        &[
            &scope.workspace_id,
            &scope.actor_key_id,
            &scope.path,
            &scope.key,
            &Json(&stored),
        ],
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

fn extract_leading_id(head: &str) -> Option<&str> {
    let after_key = head.split_once("\"id\"")?.1.trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    let rest = after_colon.strip_prefix('"')?;
    let end = rest.find('"')?;
    let id = &rest[..end];
    ((1..=120).contains(&id.len()) && !id.contains('\\')).then_some(id)
}

/// Writes one `audit_events` row inside `tx` (applying `redact_summary` and Postgres-side
/// `jsonb_strip_nulls` + 8000-byte truncation) and returns `at::text`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_audit(
    tx: &mut WriteTx<'_>,
    workspace_id: &str,
    actor_key_id: &str,
    meta: &AuditMeta,
    action: &str,
    target_type: Option<&str>,
    target_id: Option<&str>,
    summary: &Value,
) -> Result<String, DbError> {
    let redacted = redact_summary(summary, 0);
    let request_id = meta.request_id.to_string();
    let ip_net = meta.ip_network.as_deref();
    let ua = meta.user_agent.as_deref();
    let rows = tx
        .query(
            &WRITE_AUDIT_INSERT,
            &[
                &workspace_id,
                &actor_key_id,
                &action,
                &target_type,
                &target_id,
                &Json(&redacted),
                &request_id,
                &ip_net,
                &ua,
            ],
        )
        .await?;
    let Some(row) = rows.first() else {
        return Err(DbError::from_failure(Failure::internal()));
    };
    column(row, "at_text").map_err(DbError::from_failure)
}

/// `api/src/auth/audit.ts redactSummary`.
pub(crate) fn redact_summary(value: &Value, depth: usize) -> Value {
    match value {
        Value::Null => Value::Null,
        Value::Bool(b) => Value::Bool(*b),
        Value::Number(n) => Value::Number(n.clone()),
        Value::String(s) => Value::String(truncate_js_chars(s, 200)),
        Value::Array(items) => {
            if depth >= 4 {
                return Value::String("[nested]".to_owned());
            }
            let mut out: Vec<Value> = items
                .iter()
                .take(20)
                .map(|v| redact_summary(v, depth + 1))
                .collect();
            if items.len() > 20 {
                out.push(Value::String(format!("… {} more", items.len() - 20)));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            if depth >= 4 {
                return Value::String("[nested]".to_owned());
            }
            let mut out = Map::new();
            for (k, v) in map.iter().take(40) {
                let redacted = if is_secret_audit_key(k) {
                    if v.is_null() {
                        Value::Null
                    } else {
                        Value::String("[redacted]".to_owned())
                    }
                } else if is_content_audit_key(k) {
                    if v.is_null() {
                        Value::Null
                    } else {
                        Value::String("[content]".to_owned())
                    }
                } else if is_url_audit_key(k)
                    && let Some(s) = v.as_str()
                {
                    Value::String(webhook_url_hint(s))
                } else {
                    redact_summary(v, depth + 1)
                };
                out.insert(k.clone(), redacted);
            }
            Value::Object(out)
        }
    }
}

fn truncate_js_chars(s: &str, max_units: usize) -> String {
    if js_len(s) <= max_units {
        return s.to_owned();
    }
    let keep = max_units.saturating_sub(1);
    let mut units = 0usize;
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let len = ch.len_utf16();
        if units + len > keep {
            break;
        }
        units += len;
        end = idx + ch.len_utf8();
    }
    format!("{}…", &s[..end])
}

fn is_secret_audit_key(key: &str) -> bool {
    if matches!(
        key,
        "has" | "hasSecret" | "secretSet" | "tokenId" | "tokenPrefix" | "keyId" | "hashPrefix"
    ) {
        return false;
    }
    let lower = key.to_ascii_lowercase();
    lower.starts_with("dkim")
        || lower == "header"
        || lower == "headers"
        || [
            "secret",
            "password",
            "passwd",
            "token",
            "apikey",
            "api_key",
            "api-key",
            "private",
            "credential",
            "authorization",
            "cookie",
            "signature",
            "hash",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
}

fn is_content_audit_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "html"
            | "text"
            | "body"
            | "bodies"
            | "content"
            | "raw"
            | "mime"
            | "snippet"
            | "preview"
            | "source"
            | "attachment"
            | "attachments"
    )
}

fn is_url_audit_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    for suffix in ["url", "uri", "endpoint"] {
        if let Some(prefix) = lower.strip_suffix(suffix)
            && (prefix.is_empty() || prefix.as_bytes().last().is_some_and(u8::is_ascii_lowercase))
        {
            return true;
        }
    }
    false
}

/// `api/src/auth/audit.ts ipNetwork`: IPv4 `/24` or IPv6 `/48`, never the full client address.
pub(crate) fn ip_network(address: &str) -> Option<String> {
    if address.is_empty() || address == "unknown" {
        return None;
    }
    let stripped = address
        .strip_prefix("::ffff:")
        .or_else(|| address.strip_prefix("::FFFF:"))
        .unwrap_or(address);
    let ip: IpAddr = stripped.parse().or_else(|_| address.parse()).ok()?;
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let [a, b, c, _] = v4.octets();
                Some(format!("{a}.{b}.{c}.0/24"))
            } else {
                let [a, b, c, ..] = v6.segments();
                Some(format!("{a:x}:{b:x}:{c:x}::/48"))
            }
        }
    }
}

/// `api/src/auth/audit.ts userAgentFamily`: product family (e.g. `"Chrome 131 on macOS"`,
/// `"@nightmail/sdk 0.4"`, `"curl"`), truncated to 80 UTF-16 units.
pub(crate) fn user_agent_family(agent: &str) -> Option<String> {
    if agent.is_empty() {
        return None;
    }
    let os = if agent.contains("Windows") {
        Some("Windows")
    } else if agent.contains("iPhone") || agent.contains("iPad") {
        Some("iOS")
    } else if agent.contains("Android") {
        Some("Android")
    } else if agent.contains("Mac OS X") || agent.contains("Macintosh") {
        Some("macOS")
    } else if agent.contains("Linux") {
        Some("Linux")
    } else {
        None
    };
    let find_ver = |marker: &str| -> Option<&str> {
        let rest = agent.split_once(marker)?.1;
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        (digits > 0).then(|| &rest[..digits])
    };
    let browser = find_ver("Edg/")
        .map(|v| ("Edge", v))
        .or_else(|| find_ver("Firefox/").map(|v| ("Firefox", v)))
        .or_else(|| find_ver("Chrome/").map(|v| ("Chrome", v)))
        .or_else(|| {
            let after = agent.split_once("Version/")?.1;
            let digits = after.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return None;
            }
            let tail = after[digits..].trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
            (tail.starts_with(' ') && tail[1..].contains("Safari"))
                .then(|| ("Safari", &after[..digits]))
        });
    if let Some((name, ver)) = browser {
        return Some(match os {
            Some(os) => format!("{name} {ver} on {os}"),
            None => format!("{name} {ver}"),
        });
    }
    let trimmed = agent.trim();
    let bytes = trimmed.as_bytes();
    let first = *bytes.first()?;
    if !(first.is_ascii_alphabetic() || first == b'@') {
        return None;
    }
    let is_name_byte =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'.' | b'/' | b'-');
    // Greedily capture up to 49 bytes (first + 0..=48), backtracking on `/version` when matched.
    let max_name = bytes
        .iter()
        .take(49)
        .take_while(|&&b| is_name_byte(b))
        .count();
    fn parse_version(slice: &str) -> Option<&str> {
        let d1 = slice.bytes().take_while(u8::is_ascii_digit).count();
        if d1 == 0 {
            return None;
        }
        let rest = &slice[d1..];
        if let Some(after_dot) = rest.strip_prefix('.') {
            let d2 = after_dot.bytes().take_while(u8::is_ascii_digit).count();
            if d2 > 0 {
                return Some(&slice[..d1 + 1 + d2]);
            }
        }
        Some(&slice[..d1])
    }
    // JS `^([A-Za-z@][\w@./-]{0,48})(?:\/(\d+(?:\.\d+)?))?` consumes `/` greedily inside the
    // first group up to 49 bytes, so the optional `/version` group only fires at index 49.
    let name = &trimmed[..max_name];
    let formatted = if let Some(after_slash) = trimmed[max_name..].strip_prefix('/')
        && let Some(ver) = parse_version(after_slash)
    {
        format!("{name} {ver}")
    } else {
        name.to_owned()
    };
    Some(formatted.chars().take(80).collect())
}

/// `api/src/core/admission.ts id`: `<prefix>_` + 32 lowercase hex chars (UUIDv4).
pub(crate) fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

/// `api/src/core/http.ts rowId`: UUIDv7-shaped `<prefix>_<12-hex-ms>7<19-hex-random>`.
pub(crate) fn row_id(prefix: &str) -> String {
    let ms = u64::try_from(clock::unix_ms().max(0)).unwrap_or(0) & 0xffff_ffff_ffff;
    let rand = Uuid::new_v4().simple().to_string();
    format!("{prefix}_{ms:012x}7{}", &rand[13..])
}

/// JavaScript `String.prototype.length` (UTF-16 code units).
pub(crate) fn js_len(s: &str) -> usize {
    if s.is_ascii() {
        s.len()
    } else {
        s.encode_utf16().count()
    }
}

/// JavaScript `String.prototype.trim` (Unicode White_Space minus U+0085, plus `\u{FEFF}`).
pub(crate) fn js_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c.is_whitespace() && c != '\u{0085}') || c == '\u{feff}')
}

/// True when `s` matches Zod v4 `z.iso.datetime()` (UTC trailing `Z` only, 0..=6 fractional digits,
/// strict Gregorian calendar day in `0001..=9999`).
pub(crate) fn is_iso_datetime_z(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let Some(rest) = s.get(19..) else {
        return false;
    };
    let Some(frac) = rest.strip_suffix('Z') else {
        return false;
    };
    if !frac.is_empty() {
        let Some(digits) = frac.strip_prefix('.') else {
            return false;
        };
        if !(1..=6).contains(&digits.len()) || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    clock::ms_from_iso(s).is_some()
}

/// `api/src/sending/outbound-content.ts mailAddress`.
pub(crate) fn is_valid_mail_address(s: &str) -> bool {
    if !(1..=254).contains(&s.len()) || !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\'' | b'+' | b'.' | b'-'))
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for &label in &labels {
        let lb = label.as_bytes();
        if !(1..=63).contains(&lb.len())
            || !lb.first().is_some_and(u8::is_ascii_alphanumeric)
            || !lb.last().is_some_and(u8::is_ascii_alphanumeric)
            || !lb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    let Some(&tld) = labels.last() else {
        return false;
    };
    let alpha_tld = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic());
    let puny_tld = tld.len() >= 6
        && tld[..4].eq_ignore_ascii_case("xn--")
        && tld.as_bytes()[4].is_ascii_alphanumeric()
        && tld.as_bytes()[tld.len() - 1].is_ascii_alphanumeric();
    alpha_tld || puny_tld
}

/// Pure-ASCII fast-path subset of `api/src/sending/outbound-content.ts senderDisplayName`
/// (no RFC 2047 `=?`, no `@`, `<`, `>`, no ASCII control bytes, length `<= 200`). Non-ASCII or `=?`
/// display names pass through to TypeScript for NFD/NFKC confusable folding and RFC 2047 decoding.
pub(crate) fn is_ascii_sender_display_name(s: &str) -> bool {
    s.is_ascii()
        && s.len() <= 200
        && !s.contains("=?")
        && !s
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || matches!(b, b'@' | b'<' | b'>'))
}

/// `api/src/auth/keys.ts SenderDomains` item, after `trim().toLowerCase()`.
pub(crate) fn is_sender_domain(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for &label in &labels {
        let lb = label.as_bytes();
        if lb.is_empty()
            || !lb
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            || !lb
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            || !lb
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
    }
    labels
        .last()
        .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
}

/// `api/src/mailbox/routing.ts RoutingKey` / `endpoints.ts Name`: `^[a-z0-9][a-z0-9-]{0,62}$`.
pub(crate) fn is_routing_key(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=63).contains(&b.len())
        && b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `api/src/mailbox/inboxes/folders.ts Role`: built-in role or `^fld_[0-9a-f]{32}$`.
pub(crate) fn is_folder_role(s: &str) -> bool {
    if matches!(
        s,
        "inbox" | "sent" | "junk" | "archive" | "trash" | "drafts"
    ) {
        return true;
    }
    s.strip_prefix("fld_").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Canonical ASCII public HTTPS webhook URL subset whose WHATWG `new URL(s).toString()` is
/// guaranteed to equal the returned `(normalized_url, host)`. Any non-canonical spelling (uppercase
/// host, `:443`, `xn--`, IP literal, userinfo, fragment, dot segments, internal TLD, non-ASCII,
/// etc.) returns `None` and passes through to TypeScript (which either normalizes or returns
/// `422 INVALID_WEBHOOK_URL`).
pub(crate) fn canonical_webhook_url(s: &str) -> Option<(String, String)> {
    if s.len() > 2048 || !s.is_ascii() {
        return None;
    }
    let rest = s.strip_prefix("https://")?;
    let auth_end = rest
        .bytes()
        .position(|b| b == b'/' || b == b'?' || b == b'#')
        .unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let after_auth = &rest[auth_end..];
    if authority.is_empty() || authority.contains('@') || authority.contains('[') {
        return None;
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port {
        if p.is_empty() || p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let num: u16 = p.parse().ok()?;
        if num == 0 || num == 443 {
            return None;
        }
    }
    if !is_public_webhook_host(host) {
        return None;
    }
    if after_auth.contains('#') {
        return None;
    }
    let (path, query) = match after_auth.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (after_auth, None),
    };
    if !path.is_empty() {
        if !path.starts_with('/') || path.contains("//") {
            return None;
        }
        if !path.bytes().all(|b| {
            (0x21..=0x7e).contains(&b)
                && !matches!(
                    b,
                    b'"' | b'<' | b'>' | b'`' | b'{' | b'}' | b'\\' | b'#' | b'?' | b'^'
                )
        }) {
            return None;
        }
        for seg in path.split('/').skip(1) {
            if is_dot_segment(seg) {
                return None;
            }
        }
    }
    if let Some(q) = query
        && !q.bytes().all(|b| {
            (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'<' | b'>' | b'\\' | b'#' | b'\'')
        })
    {
        return None;
    }
    let normalized = if path.is_empty() {
        match query {
            Some(q) => format!("https://{authority}/?{q}"),
            None => format!("https://{authority}/"),
        }
    } else {
        s.to_owned()
    };
    Some((normalized, host.to_owned()))
}

fn is_dot_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "." | ".." | "%2e" | ".%2e" | "%2e." | "%2e%2e"
    )
}

fn is_public_webhook_host(host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for &label in &labels {
        let lb = label.as_bytes();
        if lb.is_empty()
            || label.starts_with("xn--")
            || !lb
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            || !lb
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            || !lb
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    let Some(&last) = labels.last() else {
        return false;
    };
    if last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x") {
        return false;
    }
    !matches!(
        last,
        "localhost" | "local" | "internal" | "invalid" | "test" | "home" | "lan" | "arpa"
    )
}

/// True when `host` (lowercase, no trailing dot) matches `PUBLIC_URL`, `PREVIOUS_PUBLIC_URLS`, or
/// `SES_FEEDBACK_URL` (`api/src/webhooks/crypto.ts webhookUrl`).
pub(crate) fn is_own_webhook_host(settings: &Owned, host: &str) -> bool {
    let url_host = |url: &str| -> Option<String> {
        let rest = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))?;
        let auth = rest.split(['/', '?', '#']).next()?;
        let h = auth.split_once(':').map_or(auth, |(h, _)| h);
        Some(h.trim_end_matches('.').to_ascii_lowercase())
    };
    if settings
        .public_url
        .as_deref()
        .and_then(url_host)
        .is_some_and(|own| own == host)
    {
        return true;
    }
    if settings
        .previous_public_hosts
        .iter()
        .any(|own| own.trim_end_matches('.') == host)
    {
        return true;
    }
    settings
        .ses_feedback_url
        .as_deref()
        .and_then(url_host)
        .is_some_and(|own| own == host)
}

/// True when any `Value::String` or object key anywhere in `value` contains U+0000.
pub(crate) fn value_has_nul(value: &Value) -> bool {
    match value {
        Value::String(s) => s.contains('\0'),
        Value::Array(items) => items.iter().any(value_has_nul),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains('\0') || value_has_nul(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Standard `422 INVALID_WEBHOOK_URL` self-target refusal (`api/src/webhooks/crypto.ts`).
pub(crate) fn webhook_self_url_refusal() -> Failure {
    let mut failure = Failure::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "INVALID_WEBHOOK_URL",
        "Webhook endpoints cannot point back at this installation.",
    );
    failure.field = Some("url");
    failure
}

/// Standard `api/src/webhooks/crypto.ts WebhookHeaders` validation (returns `Some(pairs)` when the
/// JSON array is strictly valid, `None` to pass through to TypeScript for exact Zod messages).
pub(crate) fn parse_webhook_headers(value: &Value) -> Option<Vec<(String, String)>> {
    let items = value.as_array()?;
    if items.len() > 10 {
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    let mut seen: Vec<String> = Vec::with_capacity(items.len());
    let mut total_bytes = 0usize;
    for item in items {
        let obj = item.as_object()?;
        if obj.len() != 2 {
            return None;
        }
        let name = obj.get("name")?.as_str()?;
        let val = obj.get("value")?.as_str()?;
        if !(1..=64).contains(&name.len()) || !name.bytes().all(is_http_token_byte) {
            return None;
        }
        let lower = name.to_ascii_lowercase();
        if is_reserved_webhook_header(&lower) || seen.contains(&lower) {
            return None;
        }
        if js_len(val) > 2048
            || !val.chars().all(|c| {
                c == '\t' || ('\x20'..='\x7e').contains(&c) || ('\u{80}'..='\u{ff}').contains(&c)
            })
        {
            return None;
        }
        total_bytes = total_bytes
            .checked_add(name.len())?
            .checked_add(val.len())?;
        if total_bytes > 8192 {
            return None;
        }
        seen.push(lower);
        out.push((name.to_owned(), val.to_owned()));
    }
    Some(out)
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_reserved_webhook_header(lower: &str) -> bool {
    lower.starts_with("proxy-")
        || matches!(
            lower,
            "host"
                | "content-length"
                | "content-type"
                | "content-encoding"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "te"
                | "trailer"
                | "upgrade"
                | "http2-settings"
                | "expect"
                | "cookie"
                | "user-agent"
                | "webhook-id"
                | "webhook-timestamp"
                | "webhook-signature"
                | "nightmail-test"
                | "bane-test"
                | "opensend-test"
        )
}

// ---------------------------------------------------------------------------
// Per-submodule target enums, prepared commands, answering tables & dispatch
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
pub(crate) enum AudienceTarget {
    CreateTopic,
    UpdateTopic(String),
    CreateContactList,
    UpdateContactList(String),
    DeleteContactList(String),
    AddListMembers(String),
    RemoveListMember { list_id: String, contact_id: String },
    CreateSegment,
    UpdateSegment(String),
    DeleteSegment(String),
    UpdateContact(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum KeysSettingsTarget {
    CreateApiKey,
    UpdateApiKey(String),
    RevokeApiKey(String),
    CreateAgentToken,
    RevokeAgentToken(String),
    CreateNewsletter,
    UpdateNewsletter(String),
    DeleteNewsletter(String),
    UpdateWorkspaceSettings,
}

#[derive(Debug, PartialEq)]
pub(crate) enum WebhooksEndpointsTarget {
    CreateWebhook,
    UpdateWebhook(String),
    DeleteWebhook(String),
    RotateWebhookSecret(String),
    DeleteInboundWebhook(String),
    RotateInboundWebhookSecret(String),
    DeleteEndpoint(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum MailboxCampaignsTarget {
    CreateCampaignTemplate,
    SetCampaignTemplateArchived(String),
    DeleteCampaignTemplate(String),
    UpdateInbox(String),
    DeleteInbox(String),
    CreateInboxFolder(String),
    UpdateInboxFolder { inbox_id: String, folder: String },
    DeleteInboxFolder { inbox_id: String, folder: String },
}

/// `api/src/ses/region-state.ts regionPattern`: `/^[a-z]{2}(?:-[a-z]+)+-\d$/`, max 32 bytes.
pub(crate) fn is_region_name(s: &str) -> bool {
    if s.len() > 32 || !s.is_ascii() {
        return false;
    }
    let mut parts = s.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.len() != 2 || !first.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    if rest.len() < 2 {
        return false;
    }
    let Some((last, mid)) = rest.split_last() else {
        return false;
    };
    last.len() == 1
        && last.as_bytes()[0].is_ascii_digit()
        && mid
            .iter()
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_lowercase()))
}

/// `api/src/mailbox/inboxes/folders.ts seq`: `/^(?:0|[1-9]\d{0,17})$/`.
pub(crate) fn is_seq_u64(s: &str) -> bool {
    if s == "0" {
        return true;
    }
    let b = s.as_bytes();
    (1..=18).contains(&b.len()) && (b'1'..=b'9').contains(&b[0]) && b.iter().all(u8::is_ascii_digit)
}

/// `api/src/brand.ts shownPrefix`: `secret.slice(0, secret.lastIndexOf('_') + 9)`.
pub(crate) fn shown_prefix(secret: &str) -> String {
    let end = match secret.rfind('_') {
        Some(idx) => (idx + 9).min(secret.len()),
        None => 8.min(secret.len()),
    };
    secret[..end].to_owned()
}

/// `api/src/mcp-clients.ts McpAuth` (key/bearer forms used by `createInboxConnection` and `issuedView`).
#[derive(Clone, Copy, Debug)]
pub(crate) enum McpAuth<'a> {
    Bearer(&'a str),
    KeyEnv { key: &'a str, env: &'a str },
}

/// Serializes `api/src/mcp-clients.ts mcpClientConfig(client, url, auth)` in exact JS key order.
pub(crate) fn mcp_client_config_json(
    client: &str,
    url: &str,
    auth: McpAuth<'_>,
) -> Result<String, Failure> {
    #[derive(Serialize)]
    struct Headers<'a> {
        #[serde(rename = "Authorization")]
        authorization: &'a str,
    }
    let header_val = match auth {
        McpAuth::Bearer(token) => format!("Bearer {token}"),
        McpAuth::KeyEnv { key, env } => match client {
            "claude" => format!("Bearer {key}"),
            "opencode" => format!("Bearer {{env:{env}}}"),
            "cursor" => format!("Bearer ${{env:{env}}}"),
            _ => format!("Bearer ${{{env}}}"),
        },
    };
    let headers = Headers {
        authorization: &header_val,
    };
    let encoded = match client {
        "opencode" => {
            #[derive(Serialize)]
            struct Entry<'a> {
                #[serde(rename = "type")]
                kind: &'static str,
                url: &'a str,
                oauth: bool,
                headers: Headers<'a>,
            }
            #[derive(Serialize)]
            struct Servers<'a> {
                nightmail: Entry<'a>,
            }
            #[derive(Serialize)]
            struct Mcp<'a> {
                servers: Servers<'a>,
            }
            #[derive(Serialize)]
            struct Root<'a> {
                #[serde(rename = "$schema")]
                schema: &'static str,
                mcp: Mcp<'a>,
            }
            serde_json::to_string(&Root {
                schema: "https://opencode.ai/config.json",
                mcp: Mcp {
                    servers: Servers {
                        nightmail: Entry {
                            kind: "remote",
                            url,
                            oauth: false,
                            headers,
                        },
                    },
                },
            })
        }
        "claude" => {
            #[derive(Serialize)]
            struct Entry<'a> {
                #[serde(rename = "type")]
                kind: &'static str,
                url: &'a str,
                headers: Headers<'a>,
            }
            #[derive(Serialize)]
            struct Servers<'a> {
                nightmail: Entry<'a>,
            }
            #[derive(Serialize)]
            struct Root<'a> {
                #[serde(rename = "mcpServers")]
                mcp_servers: Servers<'a>,
            }
            serde_json::to_string(&Root {
                mcp_servers: Servers {
                    nightmail: Entry {
                        kind: "http",
                        url,
                        headers,
                    },
                },
            })
        }
        "cursor" => {
            #[derive(Serialize)]
            struct Entry<'a> {
                url: &'a str,
                headers: Headers<'a>,
            }
            #[derive(Serialize)]
            struct Servers<'a> {
                nightmail: Entry<'a>,
            }
            #[derive(Serialize)]
            struct Root<'a> {
                #[serde(rename = "mcpServers")]
                mcp_servers: Servers<'a>,
            }
            serde_json::to_string(&Root {
                mcp_servers: Servers {
                    nightmail: Entry { url, headers },
                },
            })
        }
        _ => {
            #[derive(Serialize)]
            struct Root<'a> {
                url: &'a str,
                headers: Headers<'a>,
            }
            serde_json::to_string(&Root { url, headers })
        }
    };
    encoded.map_err(|_| Failure::internal())
}

fn value_depth_ok(value: &Value, depth: usize, max_depth: usize) -> bool {
    if depth > max_depth {
        return false;
    }
    match value {
        Value::Array(items) => items
            .iter()
            .all(|item| value_depth_ok(item, depth + 1, max_depth)),
        Value::Object(map) => map
            .values()
            .all(|item| value_depth_ok(item, depth + 1, max_depth)),
        _ => true,
    }
}

/// Validates a caller-supplied `metadata` JSON object (rejects non-objects, top-level `__proto__`,
/// NUL characters, nesting past 32, unsafe JS numbers, and UTF-16 length > `max_utf16_len`),
/// returning canonical JS JSON suitable for `::jsonb`.
pub(crate) fn parse_metadata_json(value: &Value, max_utf16_len: usize) -> Option<String> {
    let map = value.as_object()?;
    if map.contains_key("__proto__") || value_has_nul(value) || !value_depth_ok(value, 0, 32) {
        return None;
    }
    let encoded = canonical_json(value)?;
    (js_len(&encoded) <= max_utf16_len).then_some(encoded)
}

fn parse_strict_u32_range(s: &str, min: u32, max: u32) -> Option<u32> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let n: u32 = s.parse().ok()?;
    (min..=max).contains(&n).then_some(n)
}

fn parse_strict_i32_nonneg(s: &str) -> Option<i32> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let n: i32 = s.parse().ok()?;
    (n >= 0).then_some(n)
}

#[derive(Debug, PartialEq)]
pub(crate) enum MailboxExtraTarget {
    UpdateInboxMessage {
        inbox_id: String,
        message_id: String,
    },
    MoveInboxMessage {
        inbox_id: String,
        message_id: String,
    },
    CopyInboxMessage {
        inbox_id: String,
        message_id: String,
    },
    DeleteInboxMessage {
        inbox_id: String,
        message_id: String,
        source: Option<String>,
        uid: Option<u32>,
        permanent: bool,
        if_modseq: Option<String>,
    },
    ExpungeInboxFolder {
        inbox_id: String,
        folder: String,
    },
    CreateInbox,
    CreateInboxAppPassword(String),
    RevokeInboxAppPassword {
        inbox_id: String,
        password_id: String,
    },
    CreateInboxConnection,
    ReleaseRetiredAddress(String),
    UpdateInboundScanPolicy,
}

#[derive(Debug, PartialEq)]
pub(crate) enum RoutingTarget {
    ApplyRouting { dry_run: bool },
    CreateRoute,
    UpdateRoute(String),
    DeleteRoute(String),
    RestoreRoutingVersion(i32),
    TestRouting,
}

#[derive(Debug, PartialEq)]
pub(crate) enum EndpointsHooksTarget {
    CreateInboundWebhook,
    UpdateInboundWebhook(String),
    CreateEndpoint,
    UpdateEndpoint(String),
    SetEndpointReplyForwarding(String),
    DeleteContact(String),
    DeleteCampaign(String),
    RescheduleEmail(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum DomainsOrgTarget {
    ConfigureRegion(String),
    UpdateInboundDomain(String),
    UpdateReceivingHost {
        domain_id: String,
        host_id: String,
    },
    UpdateInboundSubdomain {
        domain_id: String,
        subdomain_id: String,
    },
    RemoveInboundSubdomain {
        domain_id: String,
        subdomain_id: String,
    },
    UpdateInboundAddress(String),
    CreateWorkspaceInvitation,
    RevokeWorkspaceInvitation(String),
    StartAgentDeviceAuthorization,
    PollAgentDeviceToken,
    ExchangeAgentSetupToken,
}

#[derive(Debug, PartialEq)]
pub(crate) enum ContactsAudienceTarget {
    CreateContact,
    UpsertContacts,
    UpdateContactConsent(String),
    ApplyAudiencePlan,
    UnsubscribeOneClick(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum CampaignsLifecycleTarget {
    CreateCampaign,
    UpdateCampaign(String),
    SetCampaignArchived(String),
    CancelCampaign(String),
    PauseCampaign(String),
    ResumeCampaign(String),
    SetCampaignPacing(String),
    UnscheduleCampaign(String),
    RescheduleCampaign(String),
    UpdateCampaignTemplate(String),
    PublishCampaignTemplate(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum InboundExtraTarget {
    CancelEmail(String),
    UpdateInboundThread(String),
    RedeliverInboundMessage(String),
    RetryWebhookDelivery { id: String, delivery_id: String },
    RetryInboundWebhookDelivery { id: String, delivery_id: String },
    TestWebhook(String),
    RemoveReceivingHost { domain_id: String, host_id: String },
    DisableInboundDomain(String),
    InviteWorkspaceMember,
    DeleteAttachment(String),
    DeleteTemplateAsset(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum RulesTarget {
    ApplyRules,
    AttachRules,
    SetDecisionOptIns,
    RestoreRuleVersion,
    DeleteRule(String),
    UpdateRule(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum AudienceQueryTarget {
    PreviewSegment(String),
    QueryAudience,
    PlanAudienceMutation,
    PreviewContactImport,
    CommitContactImport(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum InboundAdminTarget {
    CreateInboundAddress,
    DeleteInboundAddress { address_id: String, detach: bool },
    SetInboundAddressFlow(String),
    ProvisionRegion(String),
    SendFeedback,
}

#[derive(Debug, PartialEq)]
pub(crate) enum DnsHostsTarget {
    CheckInboundDomain(String),
    EnableInboundDomain(String),
    AddReceivingHost(String),
    ChooseReceivingHost(String),
    CreateInboundSubdomain(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum OutboundHttpTarget {
    CreateBillingTopUpLink,
    TestEndpoint(String),
    TestInboundWebhook(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum AwsSesDomainsTarget {
    ConfigureRegionAutoValidation(String),
    CreateDomain,
    DeleteDomain(String),
    ConfigureDomainMailFrom(String),
    RemoveDomainMailFrom(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum StorageWriteTarget {
    UploadAttachment,
    UploadTemplateAsset,
    ImportTemplateImage,
}

#[derive(Debug, PartialEq)]
pub(crate) enum SnsAwsR6bTarget {
    ReceiveCloudFormationSnsEvent,
    ReceiveSesSnsEvent,
}

#[derive(Debug, PartialEq)]
pub(crate) enum RulesDomainR6bTarget {
    VerifyDomain(String),
    CreateRuleFromRecipe,
    UpdateRuleFromRecipe(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum CampaignsSendsR6bTarget {
    SimulateInboxMessage(String),
}

#[derive(Debug, PartialEq)]
pub(crate) enum RulesR7Target {
    CheckRule,
    SaveRule(String),
    TestRules,
}

#[derive(Debug, PartialEq)]
pub(crate) enum EmailPreviewR7Target {
    PreviewEmail,
}

#[derive(Debug, PartialEq)]
pub(crate) enum EmailCheckR7bTarget {
    CheckEmail,
}

#[derive(Debug, PartialEq)]
pub(crate) enum Target {
    Audience(AudienceTarget),
    KeysSettings(KeysSettingsTarget),
    WebhooksEndpoints(WebhooksEndpointsTarget),
    MailboxCampaigns(MailboxCampaignsTarget),
    MailboxExtra(MailboxExtraTarget),
    Routing(RoutingTarget),
    EndpointsHooks(EndpointsHooksTarget),
    DomainsOrg(DomainsOrgTarget),
    ContactsAudience(ContactsAudienceTarget),
    CampaignsLifecycle(CampaignsLifecycleTarget),
    InboundExtra(InboundExtraTarget),
    Rules(RulesTarget),
    AudienceQuery(AudienceQueryTarget),
    InboundAdmin(InboundAdminTarget),
    DnsHosts(DnsHostsTarget),
    OutboundHttp(OutboundHttpTarget),
    AwsSesDomains(AwsSesDomainsTarget),
    StorageR6a(StorageWriteTarget),
    SnsAwsR6b(SnsAwsR6bTarget),
    RulesDomainR6b(RulesDomainR6bTarget),
    CampaignsSendsR6b(CampaignsSendsR6bTarget),
    RulesR7(RulesR7Target),
    EmailPreviewR7(EmailPreviewR7Target),
    EmailCheckR7b(EmailCheckR7bTarget),
}

pub(crate) enum Prepared {
    Audience(audience::Command),
    KeysSettings(keys_settings::Command),
    WebhooksEndpoints(webhooks_endpoints::Command),
    MailboxCampaigns(mailbox_campaigns::Command),
    MailboxExtra(mailbox_extra::Command),
    Routing(routing::Command),
    EndpointsHooks(endpoints_hooks::Command),
    DomainsOrg {
        public: bool,
        cmd: domains_org::Command,
    },
    ContactsAudience(contacts_audience::Command),
    CampaignsLifecycle(campaigns_lifecycle::Command),
    InboundExtra(inbound_extra::Command),
    Rules(rules::Command),
    AudienceQuery(audience_query::Command),
    InboundAdmin(inbound_admin::Command),
    DnsHosts(dns_hosts::Command),
    OutboundHttp(outbound_http::Command),
    AwsSesDomains(aws_ses_domains::Command),
    StorageR6a(crate::reads::storage_r6a::Command),
    SnsAwsR6b(sns_aws_r6b::Command),
    RulesDomainR6b(rules_domain_r6b::Command),
    CampaignsSendsR6b(campaigns_sends_r6b::Command),
    RulesR7(rules_r7::Command),
    EmailPreviewR7(email_preview_r7::Command),
    EmailCheckR7b(email_check_r7b::Command),
}

macro_rules! ans {
    ($name:ident, $route:literal, $method:literal, $health:literal, $status:expr) => {
        const $name: Answering = Answering {
            route: $route,
            method: $method,
            health: $health,
            success: $status,
            timing: "budget-db",
        };
    };
}

// w1: audience (11)
ans!(
    ANS_CREATE_TOPIC,
    "/v1/topics",
    "POST",
    "POST /v1/topics",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_TOPIC,
    "/v1/topics/:id",
    "PATCH",
    "PATCH /v1/topics/:id",
    StatusCode::OK
);
ans!(
    ANS_CREATE_LIST,
    "/v1/lists",
    "POST",
    "POST /v1/lists",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_LIST,
    "/v1/lists/:id",
    "PATCH",
    "PATCH /v1/lists/:id",
    StatusCode::OK
);
ans!(
    ANS_DELETE_LIST,
    "/v1/lists/:id",
    "DELETE",
    "DELETE /v1/lists/:id",
    StatusCode::OK
);
ans!(
    ANS_ADD_LIST_MEMBERS,
    "/v1/lists/:id/members",
    "POST",
    "POST /v1/lists/:id/members",
    StatusCode::OK
);
ans!(
    ANS_REMOVE_LIST_MEMBER,
    "/v1/lists/:id/members/:contactId",
    "DELETE",
    "DELETE /v1/lists/:id/members/:contactId",
    StatusCode::OK
);
ans!(
    ANS_CREATE_SEGMENT,
    "/v1/segments",
    "POST",
    "POST /v1/segments",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_SEGMENT,
    "/v1/segments/:id",
    "PATCH",
    "PATCH /v1/segments/:id",
    StatusCode::OK
);
ans!(
    ANS_DELETE_SEGMENT,
    "/v1/segments/:id",
    "DELETE",
    "DELETE /v1/segments/:id",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_CONTACT,
    "/v1/contacts/:id",
    "PATCH",
    "PATCH /v1/contacts/:id",
    StatusCode::OK
);

// w2: keys_settings (9)
ans!(
    ANS_CREATE_API_KEY,
    "/v1/api-keys",
    "POST",
    "POST /v1/api-keys",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_API_KEY,
    "/v1/api-keys/:id",
    "PATCH",
    "PATCH /v1/api-keys/:id",
    StatusCode::OK
);
ans!(
    ANS_REVOKE_API_KEY,
    "/v1/api-keys/:id/revoke",
    "POST",
    "POST /v1/api-keys/:id/revoke",
    StatusCode::OK
);
ans!(
    ANS_CREATE_AGENT_TOKEN,
    "/v1/agent-tokens",
    "POST",
    "POST /v1/agent-tokens",
    StatusCode::CREATED
);
ans!(
    ANS_REVOKE_AGENT_TOKEN,
    "/v1/agent-tokens/:id/revoke",
    "POST",
    "POST /v1/agent-tokens/:id/revoke",
    StatusCode::OK
);
ans!(
    ANS_CREATE_NEWSLETTER,
    "/v1/newsletters",
    "POST",
    "POST /v1/newsletters",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_NEWSLETTER,
    "/v1/newsletters/:id",
    "PATCH",
    "PATCH /v1/newsletters/:id",
    StatusCode::OK
);
ans!(
    ANS_DELETE_NEWSLETTER,
    "/v1/newsletters/:id",
    "DELETE",
    "DELETE /v1/newsletters/:id",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_WORKSPACE_SETTINGS,
    "/v1/settings/workspace",
    "PATCH",
    "PATCH /v1/settings/workspace",
    StatusCode::OK
);

// w3: webhooks_endpoints (7)
ans!(
    ANS_CREATE_WEBHOOK,
    "/v1/webhooks",
    "POST",
    "POST /v1/webhooks",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_WEBHOOK,
    "/v1/webhooks/:id",
    "PATCH",
    "PATCH /v1/webhooks/:id",
    StatusCode::OK
);
ans!(
    ANS_DELETE_WEBHOOK,
    "/v1/webhooks/:id",
    "DELETE",
    "DELETE /v1/webhooks/:id",
    StatusCode::OK
);
ans!(
    ANS_ROTATE_WEBHOOK_SECRET,
    "/v1/webhooks/:id/rotate-secret",
    "POST",
    "POST /v1/webhooks/:id/rotate-secret",
    StatusCode::OK
);
ans!(
    ANS_DELETE_INBOUND_WEBHOOK,
    "/v1/inbound/webhooks/:id",
    "DELETE",
    "DELETE /v1/inbound/webhooks/:id",
    StatusCode::OK
);
ans!(
    ANS_ROTATE_INBOUND_WEBHOOK_SECRET,
    "/v1/inbound/webhooks/:id/rotate-secret",
    "POST",
    "POST /v1/inbound/webhooks/:id/rotate-secret",
    StatusCode::OK
);
ans!(
    ANS_DELETE_ENDPOINT,
    "/v1/endpoints/:name",
    "DELETE",
    "DELETE /v1/endpoints/:name",
    StatusCode::OK
);

// w4: mailbox_campaigns (8)
ans!(
    ANS_CREATE_TEMPLATE,
    "/v1/templates",
    "POST",
    "POST /v1/templates",
    StatusCode::CREATED
);
ans!(
    ANS_ARCHIVE_TEMPLATE,
    "/v1/templates/:id/archive",
    "PATCH",
    "PATCH /v1/templates/:id/archive",
    StatusCode::OK
);
ans!(
    ANS_DELETE_TEMPLATE,
    "/v1/templates/:id",
    "DELETE",
    "DELETE /v1/templates/:id",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_INBOX,
    "/v1/inboxes/:id",
    "PATCH",
    "PATCH /v1/inboxes/:id",
    StatusCode::OK
);
ans!(
    ANS_DELETE_INBOX,
    "/v1/inboxes/:id",
    "DELETE",
    "DELETE /v1/inboxes/:id",
    StatusCode::ACCEPTED
);
ans!(
    ANS_CREATE_INBOX_FOLDER,
    "/v1/inboxes/:id/folders",
    "POST",
    "POST /v1/inboxes/:id/folders",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_INBOX_FOLDER,
    "/v1/inboxes/:id/folders/:folder",
    "PATCH",
    "PATCH /v1/inboxes/:id/folders/:folder",
    StatusCode::OK
);
ans!(
    ANS_DELETE_INBOX_FOLDER,
    "/v1/inboxes/:id/folders/:folder",
    "DELETE",
    "DELETE /v1/inboxes/:id/folders/:folder",
    StatusCode::OK
);

// R5b w1: mailbox_extra (11)
ans!(
    ANS_UPDATE_INBOX_MESSAGE,
    "/v1/inboxes/:id/messages/:messageId",
    "PATCH",
    "PATCH /v1/inboxes/:id/messages/:messageId",
    StatusCode::OK
);
ans!(
    ANS_MOVE_INBOX_MESSAGE,
    "/v1/inboxes/:id/messages/:messageId/move",
    "POST",
    "POST /v1/inboxes/:id/messages/:messageId/move",
    StatusCode::OK
);
ans!(
    ANS_COPY_INBOX_MESSAGE,
    "/v1/inboxes/:id/messages/:messageId/copy",
    "POST",
    "POST /v1/inboxes/:id/messages/:messageId/copy",
    StatusCode::OK
);
ans!(
    ANS_DELETE_INBOX_MESSAGE,
    "/v1/inboxes/:id/messages/:messageId",
    "DELETE",
    "DELETE /v1/inboxes/:id/messages/:messageId",
    StatusCode::OK
);
ans!(
    ANS_EXPUNGE_INBOX_FOLDER,
    "/v1/inboxes/:id/folders/:folder/expunge",
    "POST",
    "POST /v1/inboxes/:id/folders/:folder/expunge",
    StatusCode::OK
);
ans!(
    ANS_CREATE_INBOX,
    "/v1/inboxes",
    "POST",
    "POST /v1/inboxes",
    StatusCode::CREATED
);
ans!(
    ANS_CREATE_INBOX_APP_PASSWORD,
    "/v1/inboxes/:id/app-passwords",
    "POST",
    "POST /v1/inboxes/:id/app-passwords",
    StatusCode::CREATED
);
ans!(
    ANS_REVOKE_INBOX_APP_PASSWORD,
    "/v1/inboxes/:id/app-passwords/:passwordId",
    "DELETE",
    "DELETE /v1/inboxes/:id/app-passwords/:passwordId",
    StatusCode::OK
);
ans!(
    ANS_CREATE_INBOX_CONNECTION,
    "/v1/inbox-connections",
    "POST",
    "POST /v1/inbox-connections",
    StatusCode::CREATED
);
ans!(
    ANS_RELEASE_RETIRED_ADDRESS,
    "/v1/inbound/retired/:address",
    "DELETE",
    "DELETE /v1/inbound/retired/:address",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_INBOUND_SCAN_POLICY,
    "/v1/inbound/policy",
    "PATCH",
    "PATCH /v1/inbound/policy",
    StatusCode::OK
);

// R5b w2: routing (6)
ans!(
    ANS_APPLY_ROUTING,
    "/v1/routing",
    "PUT",
    "PUT /v1/routing",
    StatusCode::OK
);
ans!(
    ANS_CREATE_ROUTE,
    "/v1/routing/routes",
    "POST",
    "POST /v1/routing/routes",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_ROUTE,
    "/v1/routing/routes/:id",
    "PATCH",
    "PATCH /v1/routing/routes/:id",
    StatusCode::OK
);
ans!(
    ANS_DELETE_ROUTE,
    "/v1/routing/routes/:id",
    "DELETE",
    "DELETE /v1/routing/routes/:id",
    StatusCode::OK
);
ans!(
    ANS_RESTORE_ROUTING_VERSION,
    "/v1/routing/versions/:v/restore",
    "POST",
    "POST /v1/routing/versions/:v/restore",
    StatusCode::OK
);
ans!(
    ANS_TEST_ROUTING,
    "/v1/routing/test",
    "POST",
    "POST /v1/routing/test",
    StatusCode::OK
);

// R5b w3: endpoints_hooks (8)
ans!(
    ANS_CREATE_INBOUND_WEBHOOK,
    "/v1/inbound/webhooks",
    "POST",
    "POST /v1/inbound/webhooks",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_INBOUND_WEBHOOK,
    "/v1/inbound/webhooks/:id",
    "PATCH",
    "PATCH /v1/inbound/webhooks/:id",
    StatusCode::OK
);
ans!(
    ANS_CREATE_ENDPOINT,
    "/v1/endpoints",
    "POST",
    "POST /v1/endpoints",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_ENDPOINT,
    "/v1/endpoints/:name",
    "PATCH",
    "PATCH /v1/endpoints/:name",
    StatusCode::OK
);
ans!(
    ANS_SET_ENDPOINT_REPLY_FORWARDING,
    "/v1/endpoints/:name/reply-forwarding",
    "PUT",
    "PUT /v1/endpoints/:name/reply-forwarding",
    StatusCode::OK
);
ans!(
    ANS_DELETE_CONTACT,
    "/v1/contacts/:id",
    "DELETE",
    "DELETE /v1/contacts/:id",
    StatusCode::OK
);
ans!(
    ANS_DELETE_CAMPAIGN,
    "/v1/campaigns/:id",
    "DELETE",
    "DELETE /v1/campaigns/:id",
    StatusCode::OK
);
ans!(
    ANS_RESCHEDULE_EMAIL,
    "/v1/emails/:id/reschedule",
    "POST",
    "POST /v1/emails/:id/reschedule",
    StatusCode::OK
);

// R5b w4: domains_org (11)
ans!(
    ANS_CONFIGURE_REGION,
    "/v1/regions/:region",
    "PUT",
    "PUT /v1/regions/:region",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_INBOUND_DOMAIN,
    "/v1/inbound/domains/:id",
    "PATCH",
    "PATCH /v1/inbound/domains/:id",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_RECEIVING_HOST,
    "/v1/inbound/domains/:id/hosts/:hostId",
    "PATCH",
    "PATCH /v1/inbound/domains/:id/hosts/:hostId",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_INBOUND_SUBDOMAIN,
    "/v1/inbound/domains/:id/subdomains/:subdomainId",
    "PATCH",
    "PATCH /v1/inbound/domains/:id/subdomains/:subdomainId",
    StatusCode::OK
);
ans!(
    ANS_REMOVE_INBOUND_SUBDOMAIN,
    "/v1/inbound/domains/:id/subdomains/:subdomainId",
    "DELETE",
    "DELETE /v1/inbound/domains/:id/subdomains/:subdomainId",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_INBOUND_ADDRESS,
    "/v1/inbound/addresses/:addressId",
    "PATCH",
    "PATCH /v1/inbound/addresses/:addressId",
    StatusCode::OK
);
ans!(
    ANS_CREATE_WORKSPACE_INVITATION,
    "/v1/workspaces/current/invitations",
    "POST",
    "POST /v1/workspaces/current/invitations",
    StatusCode::CREATED
);
ans!(
    ANS_REVOKE_WORKSPACE_INVITATION,
    "/v1/workspaces/current/invitations",
    "DELETE",
    "DELETE /v1/workspaces/current/invitations",
    StatusCode::OK
);
ans!(
    ANS_START_AGENT_DEVICE,
    "/v1/agent/device",
    "POST",
    "POST /v1/agent/device",
    StatusCode::OK
);
ans!(
    ANS_POLL_AGENT_DEVICE,
    "/v1/agent/device/token",
    "POST",
    "POST /v1/agent/device/token",
    StatusCode::CREATED
);
ans!(
    ANS_EXCHANGE_AGENT_SETUP,
    "/v1/agent/setup",
    "POST",
    "POST /v1/agent/setup",
    StatusCode::CREATED
);

// R5c w2: contacts_audience (5)
ans!(
    ANS_CREATE_CONTACT,
    "/v1/contacts",
    "POST",
    "POST /v1/contacts",
    StatusCode::CREATED
);
ans!(
    ANS_UPSERT_CONTACTS,
    "/v1/contacts/batch",
    "POST",
    "POST /v1/contacts/batch",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_CONTACT_CONSENT,
    "/v1/contacts/:id/consent",
    "POST",
    "POST /v1/contacts/:id/consent",
    StatusCode::OK
);
ans!(
    ANS_APPLY_AUDIENCE_PLAN,
    "/v1/audience-query/apply",
    "POST",
    "POST /v1/audience-query/apply",
    StatusCode::OK
);
ans!(
    ANS_UNSUBSCRIBE_ONE_CLICK,
    "/unsubscribe/:token",
    "POST",
    "POST /unsubscribe/:token",
    StatusCode::OK
);

// R5c w3: campaigns_lifecycle (11)
ans!(
    ANS_CREATE_CAMPAIGN,
    "/v1/campaigns",
    "POST",
    "POST /v1/campaigns",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_CAMPAIGN,
    "/v1/campaigns/:id",
    "PATCH",
    "PATCH /v1/campaigns/:id",
    StatusCode::OK
);
ans!(
    ANS_SET_CAMPAIGN_ARCHIVED,
    "/v1/campaigns/:id/archive",
    "PATCH",
    "PATCH /v1/campaigns/:id/archive",
    StatusCode::OK
);
ans!(
    ANS_CANCEL_CAMPAIGN,
    "/v1/campaigns/:id/cancel",
    "POST",
    "POST /v1/campaigns/:id/cancel",
    StatusCode::OK
);
ans!(
    ANS_PAUSE_CAMPAIGN,
    "/v1/campaigns/:id/pause",
    "POST",
    "POST /v1/campaigns/:id/pause",
    StatusCode::OK
);
ans!(
    ANS_RESUME_CAMPAIGN,
    "/v1/campaigns/:id/resume",
    "POST",
    "POST /v1/campaigns/:id/resume",
    StatusCode::OK
);
ans!(
    ANS_SET_CAMPAIGN_PACING,
    "/v1/campaigns/:id/pacing",
    "POST",
    "POST /v1/campaigns/:id/pacing",
    StatusCode::OK
);
ans!(
    ANS_UNSCHEDULE_CAMPAIGN,
    "/v1/campaigns/:id/unschedule",
    "POST",
    "POST /v1/campaigns/:id/unschedule",
    StatusCode::OK
);
ans!(
    ANS_RESCHEDULE_CAMPAIGN,
    "/v1/campaigns/:id/reschedule",
    "POST",
    "POST /v1/campaigns/:id/reschedule",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_CAMPAIGN_TEMPLATE,
    "/v1/templates/:id",
    "PATCH",
    "PATCH /v1/templates/:id",
    StatusCode::OK
);
ans!(
    ANS_PUBLISH_CAMPAIGN_TEMPLATE,
    "/v1/templates/:id/publish",
    "POST",
    "POST /v1/templates/:id/publish",
    StatusCode::OK
);

// R5c w4: inbound_extra (11)
ans!(
    ANS_CANCEL_EMAIL,
    "/v1/emails/:id/cancel",
    "POST",
    "POST /v1/emails/:id/cancel",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_INBOUND_THREAD,
    "/v1/inbound/threads/:threadId",
    "PATCH",
    "PATCH /v1/inbound/threads/:threadId",
    StatusCode::OK
);
ans!(
    ANS_REDELIVER_INBOUND_MESSAGE,
    "/v1/inbound/messages/:messageId/redeliver",
    "POST",
    "POST /v1/inbound/messages/:messageId/redeliver",
    StatusCode::ACCEPTED
);
ans!(
    ANS_RETRY_WEBHOOK_DELIVERY,
    "/v1/webhooks/:id/deliveries/:deliveryId/retry",
    "POST",
    "POST /v1/webhooks/:id/deliveries/:deliveryId/retry",
    StatusCode::ACCEPTED
);
ans!(
    ANS_RETRY_INBOUND_WEBHOOK_DELIVERY,
    "/v1/inbound/webhooks/:id/deliveries/:deliveryId/retry",
    "POST",
    "POST /v1/inbound/webhooks/:id/deliveries/:deliveryId/retry",
    StatusCode::ACCEPTED
);
ans!(
    ANS_TEST_WEBHOOK,
    "/v1/webhooks/:id/test",
    "POST",
    "POST /v1/webhooks/:id/test",
    StatusCode::ACCEPTED
);
ans!(
    ANS_REMOVE_RECEIVING_HOST,
    "/v1/inbound/domains/:id/hosts/:hostId",
    "DELETE",
    "DELETE /v1/inbound/domains/:id/hosts/:hostId",
    StatusCode::OK
);
ans!(
    ANS_DISABLE_INBOUND_DOMAIN,
    "/v1/inbound/domains/:id/disable",
    "POST",
    "POST /v1/inbound/domains/:id/disable",
    StatusCode::ACCEPTED
);
ans!(
    ANS_INVITE_WORKSPACE_MEMBER,
    "/v1/workspaces/current/members",
    "POST",
    "POST /v1/workspaces/current/members",
    StatusCode::CREATED
);
ans!(
    ANS_DELETE_ATTACHMENT,
    "/v1/attachments/:id",
    "DELETE",
    "DELETE /v1/attachments/:id",
    StatusCode::OK
);
ans!(
    ANS_DELETE_TEMPLATE_ASSET,
    "/v1/template-assets/:id",
    "DELETE",
    "DELETE /v1/template-assets/:id",
    StatusCode::OK
);

ans!(
    ANS_APPLY_RULES,
    "/v1/rules",
    "PUT",
    "PUT /v1/rules",
    StatusCode::OK
);
ans!(
    ANS_ATTACH_RULES,
    "/v1/rules/attachments",
    "PUT",
    "PUT /v1/rules/attachments",
    StatusCode::OK
);
ans!(
    ANS_SET_DECISION_OPT_INS,
    "/v1/rules/decisions",
    "PUT",
    "PUT /v1/rules/decisions",
    StatusCode::OK
);
ans!(
    ANS_RESTORE_RULE_VERSION,
    "/v1/rules/restore",
    "POST",
    "POST /v1/rules/restore",
    StatusCode::OK
);
ans!(
    ANS_DELETE_RULE,
    "/v1/rules/scripts/:key",
    "DELETE",
    "DELETE /v1/rules/scripts/:key",
    StatusCode::OK
);
ans!(
    ANS_UPDATE_RULE,
    "/v1/rules/scripts/:key",
    "PATCH",
    "PATCH /v1/rules/scripts/:key",
    StatusCode::OK
);
ans!(
    ANS_PREVIEW_SEGMENT,
    "/v1/segments/:id/preview",
    "POST",
    "POST /v1/segments/:id/preview",
    StatusCode::OK
);
ans!(
    ANS_QUERY_AUDIENCE,
    "/v1/audience-query/query",
    "POST",
    "POST /v1/audience-query/query",
    StatusCode::OK
);
ans!(
    ANS_PLAN_AUDIENCE_MUTATION,
    "/v1/audience-query/plan",
    "POST",
    "POST /v1/audience-query/plan",
    StatusCode::CREATED
);
ans!(
    ANS_PREVIEW_CONTACT_IMPORT,
    "/v1/contact-imports",
    "POST",
    "POST /v1/contact-imports",
    StatusCode::CREATED
);
ans!(
    ANS_COMMIT_CONTACT_IMPORT,
    "/v1/contact-imports/:id/commit",
    "POST",
    "POST /v1/contact-imports/:id/commit",
    StatusCode::OK
);
ans!(
    ANS_CREATE_INBOUND_ADDRESS,
    "/v1/inbound/addresses",
    "POST",
    "POST /v1/inbound/addresses",
    StatusCode::CREATED
);
ans!(
    ANS_DELETE_INBOUND_ADDRESS,
    "/v1/inbound/addresses/:addressId",
    "DELETE",
    "DELETE /v1/inbound/addresses/:addressId",
    StatusCode::OK
);
ans!(
    ANS_SET_INBOUND_ADDRESS_FLOW,
    "/v1/inbound/addresses/:addressId/flow",
    "PATCH",
    "PATCH /v1/inbound/addresses/:addressId/flow",
    StatusCode::OK
);
ans!(
    ANS_PROVISION_REGION,
    "/v1/regions/:region/provision",
    "POST",
    "POST /v1/regions/:region/provision",
    StatusCode::ACCEPTED
);
ans!(
    ANS_SEND_FEEDBACK,
    "/v1/feedback",
    "POST",
    "POST /v1/feedback",
    StatusCode::CREATED
);
ans!(
    ANS_CHECK_INBOUND_DOMAIN,
    "/v1/inbound/domains/:id/check",
    "POST",
    "POST /v1/inbound/domains/:id/check",
    StatusCode::OK
);
ans!(
    ANS_ENABLE_INBOUND_DOMAIN,
    "/v1/inbound/domains/:id/enable",
    "POST",
    "POST /v1/inbound/domains/:id/enable",
    StatusCode::ACCEPTED
);
ans!(
    ANS_ADD_RECEIVING_HOST,
    "/v1/inbound/domains/:id/hosts",
    "POST",
    "POST /v1/inbound/domains/:id/hosts",
    StatusCode::CREATED
);
ans!(
    ANS_CHOOSE_RECEIVING_HOST,
    "/v1/domains/:id/receiving-host",
    "POST",
    "POST /v1/domains/:id/receiving-host",
    StatusCode::OK
);
ans!(
    ANS_CREATE_INBOUND_SUBDOMAIN,
    "/v1/inbound/domains/:id/subdomains",
    "POST",
    "POST /v1/inbound/domains/:id/subdomains",
    StatusCode::CREATED
);
ans!(
    ANS_CREATE_BILLING_TOP_UP_LINK,
    "/v1/billing/top-up-links",
    "POST",
    "POST /v1/billing/top-up-links",
    StatusCode::CREATED
);
ans!(
    ANS_TEST_ENDPOINT,
    "/v1/endpoints/:name/test",
    "POST",
    "POST /v1/endpoints/:name/test",
    StatusCode::OK
);
ans!(
    ANS_TEST_INBOUND_WEBHOOK,
    "/v1/inbound/webhooks/:id/test",
    "POST",
    "POST /v1/inbound/webhooks/:id/test",
    StatusCode::OK
);
ans!(
    ANS_CONFIGURE_REGION_AUTO_VALIDATION,
    "/v1/regions/:region/auto-validation",
    "PUT",
    "PUT /v1/regions/:region/auto-validation",
    StatusCode::OK
);
ans!(
    ANS_CREATE_DOMAIN,
    "/v1/domains",
    "POST",
    "POST /v1/domains",
    StatusCode::CREATED
);
ans!(
    ANS_DELETE_DOMAIN,
    "/v1/domains/:id",
    "DELETE",
    "DELETE /v1/domains/:id",
    StatusCode::OK
);
ans!(
    ANS_CONFIGURE_DOMAIN_MAIL_FROM,
    "/v1/domains/:id/mail-from",
    "POST",
    "POST /v1/domains/:id/mail-from",
    StatusCode::OK
);
ans!(
    ANS_REMOVE_DOMAIN_MAIL_FROM,
    "/v1/domains/:id/mail-from",
    "DELETE",
    "DELETE /v1/domains/:id/mail-from",
    StatusCode::OK
);
ans!(
    ANS_UPLOAD_ATTACHMENT,
    "/v1/attachments",
    "POST",
    "POST /v1/attachments",
    StatusCode::CREATED
);
ans!(
    ANS_UPLOAD_TEMPLATE_ASSET,
    "/v1/template-assets",
    "POST",
    "POST /v1/template-assets",
    StatusCode::CREATED
);
ans!(
    ANS_IMPORT_TEMPLATE_IMAGE,
    "/v1/template-assets/import",
    "POST",
    "POST /v1/template-assets/import",
    StatusCode::CREATED
);
ans!(
    ANS_RECEIVE_CLOUDFORMATION_SNS_EVENT,
    "/v1/events/cloudformation",
    "POST",
    "POST /v1/events/cloudformation",
    StatusCode::ACCEPTED
);
ans!(
    ANS_RECEIVE_SES_SNS_EVENT,
    "/v1/events/ses",
    "POST",
    "POST /v1/events/ses",
    StatusCode::ACCEPTED
);
ans!(
    ANS_VERIFY_DOMAIN,
    "/v1/domains/:id/verify",
    "POST",
    "POST /v1/domains/:id/verify",
    StatusCode::OK
);
ans!(
    ANS_CREATE_RULE_FROM_RECIPE,
    "/v1/rules/recipes",
    "POST",
    "POST /v1/rules/recipes",
    StatusCode::CREATED
);
ans!(
    ANS_UPDATE_RULE_FROM_RECIPE,
    "/v1/rules/scripts/:key/recipe",
    "PUT",
    "PUT /v1/rules/scripts/:key/recipe",
    StatusCode::OK
);
ans!(
    ANS_SIMULATE_INBOX_MESSAGE,
    "/v1/inboxes/:id/simulate",
    "POST",
    "POST /v1/inboxes/:id/simulate",
    StatusCode::ACCEPTED
);
ans!(
    ANS_CHECK_RULE,
    "/v1/rules/check",
    "POST",
    "POST /v1/rules/check",
    StatusCode::OK
);
ans!(
    ANS_SAVE_RULE,
    "/v1/rules/scripts/:key",
    "PUT",
    "PUT /v1/rules/scripts/:key",
    StatusCode::OK
);
ans!(
    ANS_TEST_RULES,
    "/v1/rules/test",
    "POST",
    "POST /v1/rules/test",
    StatusCode::OK
);
ans!(
    ANS_PREVIEW_EMAIL,
    "/v1/emails/preview",
    "POST",
    "POST /v1/emails/preview",
    StatusCode::OK
);
ans!(
    ANS_CHECK_EMAIL,
    "/v1/emails/check",
    "POST",
    "POST /v1/emails/check",
    StatusCode::OK
);

fn has_dns_hosts_config(settings: &Owned) -> bool {
    settings.doh_url.is_some()
        && settings.regional_sending.is_some()
        && !settings.r6_config_ambiguous
        && !settings.r6_mx_config_ambiguous
        && (!settings.multi_tenant
            || (settings.public_url.is_some() && !settings.r4_config_ambiguous))
}

fn enable_inbound_supported(settings: &Owned, endpoints: aws_ses_domains::Endpoints) -> bool {
    has_dns_hosts_config(settings)
        && (settings.multi_tenant
            || (settings.live_enabled == Some(true)
                && settings.aws_credentials.is_some()
                && !endpoints.configured
                && !endpoints.variant))
}

fn has_webhook_write_config(settings: &Owned) -> bool {
    settings.webhook_keys.is_some()
        && settings.public_url.is_some()
        && !settings.ses_feedback_url_invalid
        && !settings.r4_config_ambiguous
}

impl Target {
    pub(crate) fn supported_by(&self, settings: &Owned) -> bool {
        match self {
            Self::KeysSettings(
                KeysSettingsTarget::UpdateApiKey(_)
                | KeysSettingsTarget::CreateNewsletter
                | KeysSettingsTarget::UpdateNewsletter(_),
            )
            | Self::MailboxCampaigns(
                MailboxCampaignsTarget::CreateCampaignTemplate
                | MailboxCampaignsTarget::SetCampaignTemplateArchived(_),
            )
            | Self::MailboxExtra(MailboxExtraTarget::CreateInboxConnection)
            | Self::DomainsOrg(
                DomainsOrgTarget::StartAgentDeviceAuthorization
                | DomainsOrgTarget::PollAgentDeviceToken
                | DomainsOrgTarget::ExchangeAgentSetupToken,
            ) => settings.public_url.is_some(),
            Self::WebhooksEndpoints(
                WebhooksEndpointsTarget::CreateWebhook | WebhooksEndpointsTarget::UpdateWebhook(_),
            )
            | Self::EndpointsHooks(
                EndpointsHooksTarget::CreateInboundWebhook
                | EndpointsHooksTarget::UpdateInboundWebhook(_)
                | EndpointsHooksTarget::CreateEndpoint
                | EndpointsHooksTarget::UpdateEndpoint(_),
            ) => has_webhook_write_config(settings),
            Self::WebhooksEndpoints(
                WebhooksEndpointsTarget::RotateWebhookSecret(_)
                | WebhooksEndpointsTarget::RotateInboundWebhookSecret(_),
            )
            | Self::EndpointsHooks(EndpointsHooksTarget::SetEndpointReplyForwarding(_)) => {
                settings.webhook_keys.is_some()
            }
            Self::MailboxExtra(MailboxExtraTarget::CreateInbox)
            | Self::DomainsOrg(DomainsOrgTarget::RemoveInboundSubdomain { .. }) => {
                !settings.multi_tenant
            }
            Self::MailboxExtra(MailboxExtraTarget::CreateInboxAppPassword(_)) => {
                !settings.multi_tenant
                    && settings
                        .webhook_keys
                        .as_ref()
                        .is_some_and(WebhookKeys::has_protocol_password)
            }
            Self::Routing(RoutingTarget::TestRouting) => {
                settings.public_url.is_some()
                    && settings.webhook_keys.is_some()
                    && !settings.r4_config_ambiguous
            }
            Self::EndpointsHooks(EndpointsHooksTarget::DeleteCampaign(_)) => {
                settings.regional_sending.is_some()
            }
            Self::DomainsOrg(DomainsOrgTarget::ConfigureRegion(_)) => {
                settings.public_url.is_some()
                    && !settings.ses_feedback_url_invalid
                    && settings.aws_fingerprint.is_some()
            }
            Self::DomainsOrg(DomainsOrgTarget::UpdateInboundDomain(_))
            | Self::InboundExtra(
                InboundExtraTarget::RemoveReceivingHost { .. }
                | InboundExtraTarget::DisableInboundDomain(_),
            ) => {
                settings.regional_sending.is_some()
                    && !(settings.multi_tenant && settings.has_mx_inbound_region)
            }
            Self::ContactsAudience(
                ContactsAudienceTarget::CreateContact | ContactsAudienceTarget::UpsertContacts,
            ) => settings.hygiene_dns_enabled.is_some(),
            Self::ContactsAudience(ContactsAudienceTarget::UnsubscribeOneClick(_)) => {
                settings.public_url.is_some() && !settings.r4_config_ambiguous
            }
            Self::CampaignsLifecycle(CampaignsLifecycleTarget::CreateCampaign) => {
                settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
                    && settings.regional_sending.is_some()
                    && settings.default_ses_region.is_some()
                    && settings.live_enabled.is_some()
            }
            Self::CampaignsLifecycle(CampaignsLifecycleTarget::UpdateCampaign(_)) => {
                !settings.multi_tenant
                    && settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
                    && settings.regional_sending.is_some()
                    && settings.default_ses_region.is_some()
                    && settings.live_enabled.is_some()
            }
            Self::CampaignsLifecycle(
                CampaignsLifecycleTarget::SetCampaignArchived(_)
                | CampaignsLifecycleTarget::PauseCampaign(_)
                | CampaignsLifecycleTarget::ResumeCampaign(_)
                | CampaignsLifecycleTarget::SetCampaignPacing(_)
                | CampaignsLifecycleTarget::UnscheduleCampaign(_)
                | CampaignsLifecycleTarget::RescheduleCampaign(_),
            ) => {
                settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
                    && settings.regional_sending.is_some()
                    && settings.live_enabled.is_some()
            }
            Self::CampaignsLifecycle(CampaignsLifecycleTarget::CancelCampaign(_)) => {
                settings.regional_sending.is_some()
            }
            Self::CampaignsLifecycle(
                CampaignsLifecycleTarget::UpdateCampaignTemplate(_)
                | CampaignsLifecycleTarget::PublishCampaignTemplate(_),
            )
            | Self::InboundExtra(InboundExtraTarget::InviteWorkspaceMember) => {
                settings.public_url.is_some()
            }
            Self::InboundExtra(InboundExtraTarget::TestWebhook(_)) => {
                has_webhook_write_config(settings)
            }
            Self::AudienceQuery(
                AudienceQueryTarget::PreviewContactImport
                | AudienceQueryTarget::CommitContactImport(_),
            ) => settings.hygiene_dns_enabled.is_some(),
            Self::InboundAdmin(InboundAdminTarget::ProvisionRegion(_)) => {
                !settings.multi_tenant
                    && settings.public_url.is_some()
                    && !settings.ses_feedback_url_invalid
                    && settings.live_enabled.is_some()
                    && settings.aws_fingerprint.is_some()
            }
            // R6a w1: DoH / receiving-host writes (gated on explicit NIGHTMAIL_DOH_URL).
            Self::DnsHosts(
                DnsHostsTarget::CheckInboundDomain(_)
                | DnsHostsTarget::AddReceivingHost(_)
                | DnsHostsTarget::CreateInboundSubdomain(_),
            ) => has_dns_hosts_config(settings),
            Self::DnsHosts(DnsHostsTarget::EnableInboundDomain(_)) => {
                enable_inbound_supported(settings, aws_ses_domains::endpoints())
            }
            Self::DnsHosts(DnsHostsTarget::ChooseReceivingHost(_)) => {
                settings.multi_tenant && has_dns_hosts_config(settings)
            }
            // R6a w2: outbound HTTP writes.
            Self::OutboundHttp(OutboundHttpTarget::CreateBillingTopUpLink) => {
                settings.multi_tenant
                    && settings.stripe.is_some()
                    && settings.public_url.is_some()
                    && !settings.r6_config_ambiguous
            }
            Self::OutboundHttp(
                OutboundHttpTarget::TestEndpoint(_) | OutboundHttpTarget::TestInboundWebhook(_),
            ) => {
                settings.outbound_webhooks
                    && has_webhook_write_config(settings)
                    && !settings.r6_config_ambiguous
            }
            // R6a w3: AWS SESv2 & domain lifecycle writes.
            Self::AwsSesDomains(AwsSesDomainsTarget::ConfigureRegionAutoValidation(_)) => {
                !settings.multi_tenant
                    && settings.live_enabled == Some(true)
                    && settings.aws_credentials.is_some()
                    && settings.public_url.is_some()
                    && !settings.ses_feedback_url_invalid
                    && settings.aws_fingerprint.is_some()
                    && !settings.r6_config_ambiguous
            }
            Self::AwsSesDomains(AwsSesDomainsTarget::CreateDomain) => {
                !settings.multi_tenant
                    && settings.live_enabled == Some(true)
                    && settings.aws_credentials.is_some()
                    && settings.default_ses_region.is_some()
                    && settings.link_hosts.is_none()
                    && !settings.r6_config_ambiguous
            }
            Self::AwsSesDomains(AwsSesDomainsTarget::DeleteDomain(_)) => {
                settings.multi_tenant
                    && settings.live_enabled == Some(true)
                    && settings.aws_credentials.is_some()
                    && !settings.r6_config_ambiguous
            }
            Self::AwsSesDomains(
                AwsSesDomainsTarget::ConfigureDomainMailFrom(_)
                | AwsSesDomainsTarget::RemoveDomainMailFrom(_),
            ) => {
                settings.multi_tenant
                    && settings.live_enabled == Some(true)
                    && settings.aws_credentials.is_some()
                    && settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
                    && !settings.r6_config_ambiguous
            }
            // R6a w4: S3/R2 attachment & template-asset writes.
            Self::StorageR6a(
                StorageWriteTarget::UploadAttachment | StorageWriteTarget::UploadTemplateAsset,
            ) => settings.s3.is_some() && !settings.r6_config_ambiguous,
            Self::StorageR6a(StorageWriteTarget::ImportTemplateImage) => {
                settings.public_image_import
                    && settings.s3.is_some()
                    && settings.public_url.is_some()
                    && !settings.r6_config_ambiguous
            }
            // R6b w2: AWS-signed public SNS ingress (default-off NIGHTMAIL_RS_SNS=on).
            Self::SnsAwsR6b(SnsAwsR6bTarget::ReceiveCloudFormationSnsEvent) => {
                settings.sns_ingress
                    && settings.multi_tenant
                    && settings.platform_aws_account.is_some()
                    && settings.public_url.is_some()
                    && settings.byo_v2.is_some()
                    && !settings.r6_config_ambiguous
            }
            Self::SnsAwsR6b(SnsAwsR6bTarget::ReceiveSesSnsEvent) => {
                settings.sns_ingress
                    && !settings.multi_tenant
                    && settings.public_url.is_some()
                    && !settings.ses_feedback_url_invalid
                    && !settings.r6_config_ambiguous
            }
            // R6b w3: domain verification (hosted-only; self-hosted SES/DMARC stays on TypeScript)
            // and recipe-based rule writes.
            Self::RulesDomainR6b(RulesDomainR6bTarget::VerifyDomain(_)) => {
                settings.multi_tenant
                    && has_dns_hosts_config(settings)
                    && settings
                        .link_hosts
                        .as_ref()
                        .is_none_or(|hosts| hosts.workspaces.is_some())
            }
            Self::RulesDomainR6b(
                RulesDomainR6bTarget::CreateRuleFromRecipe
                | RulesDomainR6bTarget::UpdateRuleFromRecipe(_),
            ) => settings.public_url.is_some() && !settings.r6_config_ambiguous,
            // R6b w4: sandbox inbox simulation (self-hosted local: store backed by S3_BUCKET only).
            Self::CampaignsSendsR6b(CampaignsSendsR6bTarget::SimulateInboxMessage(_)) => {
                !settings.multi_tenant
                    && settings.s3.is_some()
                    && settings.mail_bucket.is_none()
                    && !settings.r6_config_ambiguous
            }
            // R7 w1: rules compiler and dry-run pipeline.
            Self::RulesR7(RulesR7Target::CheckRule | RulesR7Target::SaveRule(_)) => {
                settings.public_url.is_some() && !settings.r6_config_ambiguous
            }
            Self::RulesR7(RulesR7Target::TestRules) => {
                settings.public_url.is_some()
                    && settings.webhook_keys.is_some()
                    && !settings.r4_config_ambiguous
                    && !settings.r6_config_ambiguous
                    && !settings.r7_config_ambiguous
            }
            // R7 w2: offline email preview.
            Self::EmailPreviewR7(EmailPreviewR7Target::PreviewEmail) => {
                settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
                    && !settings.r6_config_ambiguous
            }
            // R7b: offline advisory sendability check.
            Self::EmailCheckR7b(EmailCheckR7bTarget::CheckEmail) => {
                settings.public_url.is_some()
                    && !settings.r4_config_ambiguous
                    && !settings.r6_config_ambiguous
                    && !settings.r7_config_ambiguous
                    && (!settings.multi_tenant || settings.daily_headroom_percent.is_some())
            }
            _ => true,
        }
    }

    pub(crate) fn max_body(&self) -> usize {
        match self {
            Self::StorageR6a(
                StorageWriteTarget::UploadAttachment | StorageWriteTarget::UploadTemplateAsset,
            ) => MAX_ATTACHMENT_JSON_BODY,
            Self::SnsAwsR6b(_) => MAX_SNS_BODY,
            Self::CampaignsSendsR6b(CampaignsSendsR6bTarget::SimulateInboxMessage(_)) => {
                MAX_SIMULATE_BODY
            }
            Self::RulesR7(RulesR7Target::CheckRule | RulesR7Target::SaveRule(_)) => {
                MAX_RULE_SOURCE_BODY
            }
            Self::RulesR7(RulesR7Target::TestRules) => MAX_RULE_TEST_BODY,
            Self::EmailPreviewR7(_) | Self::EmailCheckR7b(_) => MAX_EMAIL_PREVIEW_BODY,
            _ => MAX_BODY,
        }
    }

    pub(crate) fn body_mode(&self) -> BodyMode {
        match self {
            Self::Audience(
                AudienceTarget::DeleteContactList(_)
                | AudienceTarget::RemoveListMember { .. }
                | AudienceTarget::DeleteSegment(_),
            )
            | Self::KeysSettings(
                KeysSettingsTarget::RevokeApiKey(_)
                | KeysSettingsTarget::RevokeAgentToken(_)
                | KeysSettingsTarget::DeleteNewsletter(_),
            )
            | Self::WebhooksEndpoints(
                WebhooksEndpointsTarget::DeleteWebhook(_)
                | WebhooksEndpointsTarget::RotateWebhookSecret(_)
                | WebhooksEndpointsTarget::DeleteInboundWebhook(_)
                | WebhooksEndpointsTarget::RotateInboundWebhookSecret(_)
                | WebhooksEndpointsTarget::DeleteEndpoint(_),
            )
            | Self::MailboxCampaigns(
                MailboxCampaignsTarget::DeleteCampaignTemplate(_)
                | MailboxCampaignsTarget::DeleteInbox(_)
                | MailboxCampaignsTarget::DeleteInboxFolder { .. },
            )
            | Self::MailboxExtra(
                MailboxExtraTarget::DeleteInboxMessage { .. }
                | MailboxExtraTarget::RevokeInboxAppPassword { .. }
                | MailboxExtraTarget::ReleaseRetiredAddress(_),
            )
            | Self::Routing(
                RoutingTarget::DeleteRoute(_) | RoutingTarget::RestoreRoutingVersion(_),
            )
            | Self::EndpointsHooks(
                EndpointsHooksTarget::DeleteContact(_) | EndpointsHooksTarget::DeleteCampaign(_),
            )
            | Self::DomainsOrg(
                DomainsOrgTarget::RemoveInboundSubdomain { .. }
                | DomainsOrgTarget::RevokeWorkspaceInvitation(_),
            )
            | Self::CampaignsLifecycle(CampaignsLifecycleTarget::CancelCampaign(_))
            | Self::InboundExtra(
                InboundExtraTarget::CancelEmail(_)
                | InboundExtraTarget::RetryWebhookDelivery { .. }
                | InboundExtraTarget::RetryInboundWebhookDelivery { .. }
                | InboundExtraTarget::TestWebhook(_)
                | InboundExtraTarget::RemoveReceivingHost { .. }
                | InboundExtraTarget::DisableInboundDomain(_)
                | InboundExtraTarget::DeleteAttachment(_)
                | InboundExtraTarget::DeleteTemplateAsset(_),
            )
            | Self::Rules(RulesTarget::DeleteRule(_))
            | Self::InboundAdmin(InboundAdminTarget::DeleteInboundAddress { .. })
            | Self::DnsHosts(DnsHostsTarget::CheckInboundDomain(_))
            | Self::OutboundHttp(OutboundHttpTarget::TestEndpoint(_))
            | Self::AwsSesDomains(
                AwsSesDomainsTarget::DeleteDomain(_) | AwsSesDomainsTarget::RemoveDomainMailFrom(_),
            )
            | Self::RulesDomainR6b(RulesDomainR6bTarget::VerifyDomain(_)) => BodyMode::None,
            Self::DomainsOrg(DomainsOrgTarget::StartAgentDeviceAuthorization)
            | Self::AudienceQuery(AudienceQueryTarget::CommitContactImport(_)) => {
                BodyMode::OptionalJson
            }
            Self::ContactsAudience(ContactsAudienceTarget::UnsubscribeOneClick(_)) => {
                BodyMode::OptionalForm
            }
            Self::SnsAwsR6b(_) => BodyMode::SnsJson,
            _ => BodyMode::Json,
        }
    }

    pub(crate) fn supports_idempotency(&self) -> bool {
        matches!(
            self,
            Self::Audience(
                AudienceTarget::CreateTopic
                    | AudienceTarget::CreateContactList
                    | AudienceTarget::CreateSegment
            ) | Self::KeysSettings(
                KeysSettingsTarget::CreateApiKey
                    | KeysSettingsTarget::UpdateApiKey(_)
                    | KeysSettingsTarget::CreateAgentToken
                    | KeysSettingsTarget::CreateNewsletter
            ) | Self::WebhooksEndpoints(WebhooksEndpointsTarget::CreateWebhook)
                | Self::MailboxCampaigns(
                    MailboxCampaignsTarget::CreateCampaignTemplate
                        | MailboxCampaignsTarget::CreateInboxFolder(_)
                )
                | Self::MailboxExtra(
                    MailboxExtraTarget::CreateInbox
                        | MailboxExtraTarget::CreateInboxAppPassword(_)
                        | MailboxExtraTarget::CreateInboxConnection
                )
                | Self::Routing(RoutingTarget::CreateRoute)
                | Self::EndpointsHooks(
                    EndpointsHooksTarget::CreateInboundWebhook
                        | EndpointsHooksTarget::CreateEndpoint
                )
                | Self::DomainsOrg(DomainsOrgTarget::CreateWorkspaceInvitation)
                | Self::ContactsAudience(ContactsAudienceTarget::CreateContact)
                | Self::CampaignsLifecycle(
                    CampaignsLifecycleTarget::CreateCampaign
                        | CampaignsLifecycleTarget::CancelCampaign(_)
                )
                | Self::InboundExtra(InboundExtraTarget::InviteWorkspaceMember)
                | Self::AudienceQuery(
                    AudienceQueryTarget::PlanAudienceMutation
                        | AudienceQueryTarget::PreviewContactImport
                )
                | Self::InboundAdmin(
                    InboundAdminTarget::CreateInboundAddress | InboundAdminTarget::SendFeedback
                )
                | Self::DnsHosts(DnsHostsTarget::CreateInboundSubdomain(_))
                | Self::OutboundHttp(OutboundHttpTarget::CreateBillingTopUpLink)
                | Self::StorageR6a(
                    StorageWriteTarget::UploadAttachment
                        | StorageWriteTarget::UploadTemplateAsset
                        | StorageWriteTarget::ImportTemplateImage
                )
        )
    }

    pub(crate) fn is_public(&self) -> bool {
        matches!(
            self,
            Self::DomainsOrg(
                DomainsOrgTarget::StartAgentDeviceAuthorization
                    | DomainsOrgTarget::PollAgentDeviceToken
                    | DomainsOrgTarget::ExchangeAgentSetupToken
            ) | Self::ContactsAudience(ContactsAudienceTarget::UnsubscribeOneClick(_))
                | Self::SnsAwsR6b(_)
        )
    }

    pub(crate) fn accepts_if_match(&self) -> bool {
        matches!(
            self,
            Self::Routing(
                RoutingTarget::ApplyRouting { .. }
                    | RoutingTarget::CreateRoute
                    | RoutingTarget::UpdateRoute(_)
                    | RoutingTarget::DeleteRoute(_)
                    | RoutingTarget::RestoreRoutingVersion(_)
            ) | Self::Rules(
                RulesTarget::ApplyRules
                    | RulesTarget::AttachRules
                    | RulesTarget::SetDecisionOptIns
                    | RulesTarget::RestoreRuleVersion
                    | RulesTarget::DeleteRule(_)
                    | RulesTarget::UpdateRule(_)
            ) | Self::InboundAdmin(InboundAdminTarget::SetInboundAddressFlow(_))
                | Self::RulesDomainR6b(
                    RulesDomainR6bTarget::CreateRuleFromRecipe
                        | RulesDomainR6bTarget::UpdateRuleFromRecipe(_)
                )
                | Self::RulesR7(RulesR7Target::SaveRule(_))
        )
    }

    pub(crate) fn requires_if_match(&self) -> bool {
        matches!(self, Self::Routing(RoutingTarget::ApplyRouting { .. }))
    }

    pub(crate) fn answering(&self) -> &'static Answering {
        match self {
            Self::Audience(t) => match t {
                AudienceTarget::CreateTopic => &ANS_CREATE_TOPIC,
                AudienceTarget::UpdateTopic(_) => &ANS_UPDATE_TOPIC,
                AudienceTarget::CreateContactList => &ANS_CREATE_LIST,
                AudienceTarget::UpdateContactList(_) => &ANS_UPDATE_LIST,
                AudienceTarget::DeleteContactList(_) => &ANS_DELETE_LIST,
                AudienceTarget::AddListMembers(_) => &ANS_ADD_LIST_MEMBERS,
                AudienceTarget::RemoveListMember { .. } => &ANS_REMOVE_LIST_MEMBER,
                AudienceTarget::CreateSegment => &ANS_CREATE_SEGMENT,
                AudienceTarget::UpdateSegment(_) => &ANS_UPDATE_SEGMENT,
                AudienceTarget::DeleteSegment(_) => &ANS_DELETE_SEGMENT,
                AudienceTarget::UpdateContact(_) => &ANS_UPDATE_CONTACT,
            },
            Self::KeysSettings(t) => match t {
                KeysSettingsTarget::CreateApiKey => &ANS_CREATE_API_KEY,
                KeysSettingsTarget::UpdateApiKey(_) => &ANS_UPDATE_API_KEY,
                KeysSettingsTarget::RevokeApiKey(_) => &ANS_REVOKE_API_KEY,
                KeysSettingsTarget::CreateAgentToken => &ANS_CREATE_AGENT_TOKEN,
                KeysSettingsTarget::RevokeAgentToken(_) => &ANS_REVOKE_AGENT_TOKEN,
                KeysSettingsTarget::CreateNewsletter => &ANS_CREATE_NEWSLETTER,
                KeysSettingsTarget::UpdateNewsletter(_) => &ANS_UPDATE_NEWSLETTER,
                KeysSettingsTarget::DeleteNewsletter(_) => &ANS_DELETE_NEWSLETTER,
                KeysSettingsTarget::UpdateWorkspaceSettings => &ANS_UPDATE_WORKSPACE_SETTINGS,
            },
            Self::WebhooksEndpoints(t) => match t {
                WebhooksEndpointsTarget::CreateWebhook => &ANS_CREATE_WEBHOOK,
                WebhooksEndpointsTarget::UpdateWebhook(_) => &ANS_UPDATE_WEBHOOK,
                WebhooksEndpointsTarget::DeleteWebhook(_) => &ANS_DELETE_WEBHOOK,
                WebhooksEndpointsTarget::RotateWebhookSecret(_) => &ANS_ROTATE_WEBHOOK_SECRET,
                WebhooksEndpointsTarget::DeleteInboundWebhook(_) => &ANS_DELETE_INBOUND_WEBHOOK,
                WebhooksEndpointsTarget::RotateInboundWebhookSecret(_) => {
                    &ANS_ROTATE_INBOUND_WEBHOOK_SECRET
                }
                WebhooksEndpointsTarget::DeleteEndpoint(_) => &ANS_DELETE_ENDPOINT,
            },
            Self::MailboxCampaigns(t) => match t {
                MailboxCampaignsTarget::CreateCampaignTemplate => &ANS_CREATE_TEMPLATE,
                MailboxCampaignsTarget::SetCampaignTemplateArchived(_) => &ANS_ARCHIVE_TEMPLATE,
                MailboxCampaignsTarget::DeleteCampaignTemplate(_) => &ANS_DELETE_TEMPLATE,
                MailboxCampaignsTarget::UpdateInbox(_) => &ANS_UPDATE_INBOX,
                MailboxCampaignsTarget::DeleteInbox(_) => &ANS_DELETE_INBOX,
                MailboxCampaignsTarget::CreateInboxFolder(_) => &ANS_CREATE_INBOX_FOLDER,
                MailboxCampaignsTarget::UpdateInboxFolder { .. } => &ANS_UPDATE_INBOX_FOLDER,
                MailboxCampaignsTarget::DeleteInboxFolder { .. } => &ANS_DELETE_INBOX_FOLDER,
            },
            Self::MailboxExtra(t) => match t {
                MailboxExtraTarget::UpdateInboxMessage { .. } => &ANS_UPDATE_INBOX_MESSAGE,
                MailboxExtraTarget::MoveInboxMessage { .. } => &ANS_MOVE_INBOX_MESSAGE,
                MailboxExtraTarget::CopyInboxMessage { .. } => &ANS_COPY_INBOX_MESSAGE,
                MailboxExtraTarget::DeleteInboxMessage { .. } => &ANS_DELETE_INBOX_MESSAGE,
                MailboxExtraTarget::ExpungeInboxFolder { .. } => &ANS_EXPUNGE_INBOX_FOLDER,
                MailboxExtraTarget::CreateInbox => &ANS_CREATE_INBOX,
                MailboxExtraTarget::CreateInboxAppPassword(_) => &ANS_CREATE_INBOX_APP_PASSWORD,
                MailboxExtraTarget::RevokeInboxAppPassword { .. } => &ANS_REVOKE_INBOX_APP_PASSWORD,
                MailboxExtraTarget::CreateInboxConnection => &ANS_CREATE_INBOX_CONNECTION,
                MailboxExtraTarget::ReleaseRetiredAddress(_) => &ANS_RELEASE_RETIRED_ADDRESS,
                MailboxExtraTarget::UpdateInboundScanPolicy => &ANS_UPDATE_INBOUND_SCAN_POLICY,
            },
            Self::Routing(t) => match t {
                RoutingTarget::ApplyRouting { .. } => &ANS_APPLY_ROUTING,
                RoutingTarget::CreateRoute => &ANS_CREATE_ROUTE,
                RoutingTarget::UpdateRoute(_) => &ANS_UPDATE_ROUTE,
                RoutingTarget::DeleteRoute(_) => &ANS_DELETE_ROUTE,
                RoutingTarget::RestoreRoutingVersion(_) => &ANS_RESTORE_ROUTING_VERSION,
                RoutingTarget::TestRouting => &ANS_TEST_ROUTING,
            },
            Self::EndpointsHooks(t) => match t {
                EndpointsHooksTarget::CreateInboundWebhook => &ANS_CREATE_INBOUND_WEBHOOK,
                EndpointsHooksTarget::UpdateInboundWebhook(_) => &ANS_UPDATE_INBOUND_WEBHOOK,
                EndpointsHooksTarget::CreateEndpoint => &ANS_CREATE_ENDPOINT,
                EndpointsHooksTarget::UpdateEndpoint(_) => &ANS_UPDATE_ENDPOINT,
                EndpointsHooksTarget::SetEndpointReplyForwarding(_) => {
                    &ANS_SET_ENDPOINT_REPLY_FORWARDING
                }
                EndpointsHooksTarget::DeleteContact(_) => &ANS_DELETE_CONTACT,
                EndpointsHooksTarget::DeleteCampaign(_) => &ANS_DELETE_CAMPAIGN,
                EndpointsHooksTarget::RescheduleEmail(_) => &ANS_RESCHEDULE_EMAIL,
            },
            Self::DomainsOrg(t) => match t {
                DomainsOrgTarget::ConfigureRegion(_) => &ANS_CONFIGURE_REGION,
                DomainsOrgTarget::UpdateInboundDomain(_) => &ANS_UPDATE_INBOUND_DOMAIN,
                DomainsOrgTarget::UpdateReceivingHost { .. } => &ANS_UPDATE_RECEIVING_HOST,
                DomainsOrgTarget::UpdateInboundSubdomain { .. } => &ANS_UPDATE_INBOUND_SUBDOMAIN,
                DomainsOrgTarget::RemoveInboundSubdomain { .. } => &ANS_REMOVE_INBOUND_SUBDOMAIN,
                DomainsOrgTarget::UpdateInboundAddress(_) => &ANS_UPDATE_INBOUND_ADDRESS,
                DomainsOrgTarget::CreateWorkspaceInvitation => &ANS_CREATE_WORKSPACE_INVITATION,
                DomainsOrgTarget::RevokeWorkspaceInvitation(_) => &ANS_REVOKE_WORKSPACE_INVITATION,
                DomainsOrgTarget::StartAgentDeviceAuthorization => &ANS_START_AGENT_DEVICE,
                DomainsOrgTarget::PollAgentDeviceToken => &ANS_POLL_AGENT_DEVICE,
                DomainsOrgTarget::ExchangeAgentSetupToken => &ANS_EXCHANGE_AGENT_SETUP,
            },
            Self::ContactsAudience(t) => match t {
                ContactsAudienceTarget::CreateContact => &ANS_CREATE_CONTACT,
                ContactsAudienceTarget::UpsertContacts => &ANS_UPSERT_CONTACTS,
                ContactsAudienceTarget::UpdateContactConsent(_) => &ANS_UPDATE_CONTACT_CONSENT,
                ContactsAudienceTarget::ApplyAudiencePlan => &ANS_APPLY_AUDIENCE_PLAN,
                ContactsAudienceTarget::UnsubscribeOneClick(_) => &ANS_UNSUBSCRIBE_ONE_CLICK,
            },
            Self::CampaignsLifecycle(t) => match t {
                CampaignsLifecycleTarget::CreateCampaign => &ANS_CREATE_CAMPAIGN,
                CampaignsLifecycleTarget::UpdateCampaign(_) => &ANS_UPDATE_CAMPAIGN,
                CampaignsLifecycleTarget::SetCampaignArchived(_) => &ANS_SET_CAMPAIGN_ARCHIVED,
                CampaignsLifecycleTarget::CancelCampaign(_) => &ANS_CANCEL_CAMPAIGN,
                CampaignsLifecycleTarget::PauseCampaign(_) => &ANS_PAUSE_CAMPAIGN,
                CampaignsLifecycleTarget::ResumeCampaign(_) => &ANS_RESUME_CAMPAIGN,
                CampaignsLifecycleTarget::SetCampaignPacing(_) => &ANS_SET_CAMPAIGN_PACING,
                CampaignsLifecycleTarget::UnscheduleCampaign(_) => &ANS_UNSCHEDULE_CAMPAIGN,
                CampaignsLifecycleTarget::RescheduleCampaign(_) => &ANS_RESCHEDULE_CAMPAIGN,
                CampaignsLifecycleTarget::UpdateCampaignTemplate(_) => {
                    &ANS_UPDATE_CAMPAIGN_TEMPLATE
                }
                CampaignsLifecycleTarget::PublishCampaignTemplate(_) => {
                    &ANS_PUBLISH_CAMPAIGN_TEMPLATE
                }
            },
            Self::InboundExtra(t) => match t {
                InboundExtraTarget::CancelEmail(_) => &ANS_CANCEL_EMAIL,
                InboundExtraTarget::UpdateInboundThread(_) => &ANS_UPDATE_INBOUND_THREAD,
                InboundExtraTarget::RedeliverInboundMessage(_) => &ANS_REDELIVER_INBOUND_MESSAGE,
                InboundExtraTarget::RetryWebhookDelivery { .. } => &ANS_RETRY_WEBHOOK_DELIVERY,
                InboundExtraTarget::RetryInboundWebhookDelivery { .. } => {
                    &ANS_RETRY_INBOUND_WEBHOOK_DELIVERY
                }
                InboundExtraTarget::TestWebhook(_) => &ANS_TEST_WEBHOOK,
                InboundExtraTarget::RemoveReceivingHost { .. } => &ANS_REMOVE_RECEIVING_HOST,
                InboundExtraTarget::DisableInboundDomain(_) => &ANS_DISABLE_INBOUND_DOMAIN,
                InboundExtraTarget::InviteWorkspaceMember => &ANS_INVITE_WORKSPACE_MEMBER,
                InboundExtraTarget::DeleteAttachment(_) => &ANS_DELETE_ATTACHMENT,
                InboundExtraTarget::DeleteTemplateAsset(_) => &ANS_DELETE_TEMPLATE_ASSET,
            },
            Self::Rules(t) => match t {
                RulesTarget::ApplyRules => &ANS_APPLY_RULES,
                RulesTarget::AttachRules => &ANS_ATTACH_RULES,
                RulesTarget::SetDecisionOptIns => &ANS_SET_DECISION_OPT_INS,
                RulesTarget::RestoreRuleVersion => &ANS_RESTORE_RULE_VERSION,
                RulesTarget::DeleteRule(_) => &ANS_DELETE_RULE,
                RulesTarget::UpdateRule(_) => &ANS_UPDATE_RULE,
            },
            Self::AudienceQuery(t) => match t {
                AudienceQueryTarget::PreviewSegment(_) => &ANS_PREVIEW_SEGMENT,
                AudienceQueryTarget::QueryAudience => &ANS_QUERY_AUDIENCE,
                AudienceQueryTarget::PlanAudienceMutation => &ANS_PLAN_AUDIENCE_MUTATION,
                AudienceQueryTarget::PreviewContactImport => &ANS_PREVIEW_CONTACT_IMPORT,
                AudienceQueryTarget::CommitContactImport(_) => &ANS_COMMIT_CONTACT_IMPORT,
            },
            Self::InboundAdmin(t) => match t {
                InboundAdminTarget::CreateInboundAddress => &ANS_CREATE_INBOUND_ADDRESS,
                InboundAdminTarget::DeleteInboundAddress { .. } => &ANS_DELETE_INBOUND_ADDRESS,
                InboundAdminTarget::SetInboundAddressFlow(_) => &ANS_SET_INBOUND_ADDRESS_FLOW,
                InboundAdminTarget::ProvisionRegion(_) => &ANS_PROVISION_REGION,
                InboundAdminTarget::SendFeedback => &ANS_SEND_FEEDBACK,
            },
            Self::DnsHosts(t) => match t {
                DnsHostsTarget::CheckInboundDomain(_) => &ANS_CHECK_INBOUND_DOMAIN,
                DnsHostsTarget::EnableInboundDomain(_) => &ANS_ENABLE_INBOUND_DOMAIN,
                DnsHostsTarget::AddReceivingHost(_) => &ANS_ADD_RECEIVING_HOST,
                DnsHostsTarget::ChooseReceivingHost(_) => &ANS_CHOOSE_RECEIVING_HOST,
                DnsHostsTarget::CreateInboundSubdomain(_) => &ANS_CREATE_INBOUND_SUBDOMAIN,
            },
            Self::OutboundHttp(t) => match t {
                OutboundHttpTarget::CreateBillingTopUpLink => &ANS_CREATE_BILLING_TOP_UP_LINK,
                OutboundHttpTarget::TestEndpoint(_) => &ANS_TEST_ENDPOINT,
                OutboundHttpTarget::TestInboundWebhook(_) => &ANS_TEST_INBOUND_WEBHOOK,
            },
            Self::AwsSesDomains(t) => match t {
                AwsSesDomainsTarget::ConfigureRegionAutoValidation(_) => {
                    &ANS_CONFIGURE_REGION_AUTO_VALIDATION
                }
                AwsSesDomainsTarget::CreateDomain => &ANS_CREATE_DOMAIN,
                AwsSesDomainsTarget::DeleteDomain(_) => &ANS_DELETE_DOMAIN,
                AwsSesDomainsTarget::ConfigureDomainMailFrom(_) => &ANS_CONFIGURE_DOMAIN_MAIL_FROM,
                AwsSesDomainsTarget::RemoveDomainMailFrom(_) => &ANS_REMOVE_DOMAIN_MAIL_FROM,
            },
            Self::StorageR6a(t) => match t {
                StorageWriteTarget::UploadAttachment => &ANS_UPLOAD_ATTACHMENT,
                StorageWriteTarget::UploadTemplateAsset => &ANS_UPLOAD_TEMPLATE_ASSET,
                StorageWriteTarget::ImportTemplateImage => &ANS_IMPORT_TEMPLATE_IMAGE,
            },
            Self::SnsAwsR6b(t) => match t {
                SnsAwsR6bTarget::ReceiveCloudFormationSnsEvent => {
                    &ANS_RECEIVE_CLOUDFORMATION_SNS_EVENT
                }
                SnsAwsR6bTarget::ReceiveSesSnsEvent => &ANS_RECEIVE_SES_SNS_EVENT,
            },
            Self::RulesDomainR6b(t) => match t {
                RulesDomainR6bTarget::VerifyDomain(_) => &ANS_VERIFY_DOMAIN,
                RulesDomainR6bTarget::CreateRuleFromRecipe => &ANS_CREATE_RULE_FROM_RECIPE,
                RulesDomainR6bTarget::UpdateRuleFromRecipe(_) => &ANS_UPDATE_RULE_FROM_RECIPE,
            },
            Self::CampaignsSendsR6b(t) => match t {
                CampaignsSendsR6bTarget::SimulateInboxMessage(_) => &ANS_SIMULATE_INBOX_MESSAGE,
            },
            Self::RulesR7(t) => match t {
                RulesR7Target::CheckRule => &ANS_CHECK_RULE,
                RulesR7Target::SaveRule(_) => &ANS_SAVE_RULE,
                RulesR7Target::TestRules => &ANS_TEST_RULES,
            },
            Self::EmailPreviewR7(t) => match t {
                EmailPreviewR7Target::PreviewEmail => &ANS_PREVIEW_EMAIL,
            },
            Self::EmailCheckR7b(t) => match t {
                EmailCheckR7bTarget::CheckEmail => &ANS_CHECK_EMAIL,
            },
        }
    }
}

struct DeleteMessageQuery {
    source: Option<String>,
    uid: Option<u32>,
    permanent: bool,
    if_modseq: Option<String>,
}

fn parse_delete_inbox_message_query(query: &str) -> Option<DeleteMessageQuery> {
    if query.is_empty() || query.contains('%') || query.contains('+') {
        return None;
    }
    let mut source: Option<String> = None;
    let mut uid: Option<u32> = None;
    let mut permanent: Option<bool> = None;
    let mut if_modseq: Option<String> = None;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        match k {
            "source" if source.is_none() && is_folder_role(v) => source = Some(v.to_owned()),
            "uid" if uid.is_none() => uid = Some(parse_strict_u32_range(v, 1, u32::MAX)?),
            "permanent" if permanent.is_none() => {
                permanent = Some(match v {
                    "true" => true,
                    "false" => false,
                    _ => return None,
                });
            }
            "ifModseq" if if_modseq.is_none() && is_seq_u64(v) => if_modseq = Some(v.to_owned()),
            _ => return None,
        }
    }
    Some(DeleteMessageQuery {
        source,
        uid,
        permanent: permanent.unwrap_or(false),
        if_modseq,
    })
}

/// Matches a non-GET request's method, path and query against the 71 R5a+R5b routes.
pub(crate) fn match_route(method: &Method, path: &str, query: Option<&str>) -> Option<Target> {
    if query.is_none()
        && *method == Method::POST
        && let Some(token) = path.strip_prefix("/unsubscribe/")
        && !token.contains('/')
        && let Some(hex) = token.strip_prefix("u_")
        && hex.len() == 64
        && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Some(Target::ContactsAudience(
            ContactsAudienceTarget::UnsubscribeOneClick(token.to_owned()),
        ));
    }
    let rest = path.strip_prefix("/v1/")?;
    let segs: Vec<&str> = rest.split('/').collect();
    if let Some(q) = query {
        return match (method, segs.as_slice(), q) {
            (&Method::DELETE, ["inbound", "webhooks", id], "detach=false") if plain_id(id, 120) => {
                Some(Target::WebhooksEndpoints(
                    WebhooksEndpointsTarget::DeleteInboundWebhook((*id).to_owned()),
                ))
            }
            (&Method::DELETE, ["inbound", "addresses", id], "detach=true") if plain_id(id, 120) => {
                Some(Target::InboundAdmin(
                    InboundAdminTarget::DeleteInboundAddress {
                        address_id: (*id).to_owned(),
                        detach: true,
                    },
                ))
            }
            (&Method::DELETE, ["inbound", "addresses", id], "detach=false")
                if plain_id(id, 120) =>
            {
                Some(Target::InboundAdmin(
                    InboundAdminTarget::DeleteInboundAddress {
                        address_id: (*id).to_owned(),
                        detach: false,
                    },
                ))
            }
            (&Method::DELETE, ["inboxes", inbox_id, "messages", message_id], q)
                if plain_id(inbox_id, 120) && plain_id(message_id, 120) =>
            {
                let parsed = parse_delete_inbox_message_query(q)?;
                Some(Target::MailboxExtra(
                    MailboxExtraTarget::DeleteInboxMessage {
                        inbox_id: (*inbox_id).to_owned(),
                        message_id: (*message_id).to_owned(),
                        source: parsed.source,
                        uid: parsed.uid,
                        permanent: parsed.permanent,
                        if_modseq: parsed.if_modseq,
                    },
                ))
            }
            (&Method::PUT, ["routing"], "dryRun=true") => {
                Some(Target::Routing(RoutingTarget::ApplyRouting {
                    dry_run: true,
                }))
            }
            (&Method::PUT, ["routing"], "dryRun=false") => {
                Some(Target::Routing(RoutingTarget::ApplyRouting {
                    dry_run: false,
                }))
            }
            (&Method::DELETE, ["workspaces", "current", "invitations"], q) => {
                let id = q.strip_prefix("id=")?;
                if !plain_id(id, 120) || id.contains('&') {
                    return None;
                }
                Some(Target::DomainsOrg(
                    DomainsOrgTarget::RevokeWorkspaceInvitation(id.to_owned()),
                ))
            }
            _ => None,
        };
    }
    match (method, segs.as_slice()) {
        // w1: audience
        (&Method::POST, ["topics"]) => Some(Target::Audience(AudienceTarget::CreateTopic)),
        (&Method::PATCH, ["topics", id]) if plain_id(id, 120) => Some(Target::Audience(
            AudienceTarget::UpdateTopic((*id).to_owned()),
        )),
        (&Method::POST, ["lists"]) => Some(Target::Audience(AudienceTarget::CreateContactList)),
        (&Method::PATCH, ["lists", id]) if plain_id(id, 120) => Some(Target::Audience(
            AudienceTarget::UpdateContactList((*id).to_owned()),
        )),
        (&Method::DELETE, ["lists", id]) if plain_id(id, 120) => Some(Target::Audience(
            AudienceTarget::DeleteContactList((*id).to_owned()),
        )),
        (&Method::POST, ["lists", id, "members"]) if plain_id(id, 120) => Some(Target::Audience(
            AudienceTarget::AddListMembers((*id).to_owned()),
        )),
        (&Method::DELETE, ["lists", list_id, "members", contact_id])
            if plain_id(list_id, 120) && plain_id(contact_id, 120) =>
        {
            Some(Target::Audience(AudienceTarget::RemoveListMember {
                list_id: (*list_id).to_owned(),
                contact_id: (*contact_id).to_owned(),
            }))
        }
        (&Method::POST, ["segments"]) => Some(Target::Audience(AudienceTarget::CreateSegment)),
        (&Method::PATCH, ["segments", id]) if plain_id(id, 120) => Some(Target::Audience(
            AudienceTarget::UpdateSegment((*id).to_owned()),
        )),
        (&Method::DELETE, ["segments", id]) if plain_id(id, 120) => Some(Target::Audience(
            AudienceTarget::DeleteSegment((*id).to_owned()),
        )),
        (&Method::PATCH, ["contacts", id]) if plain_id(id, 120) && *id != "batch" => Some(
            Target::Audience(AudienceTarget::UpdateContact((*id).to_owned())),
        ),

        // w2: keys_settings
        (&Method::POST, ["api-keys"]) => {
            Some(Target::KeysSettings(KeysSettingsTarget::CreateApiKey))
        }
        (&Method::PATCH, ["api-keys", id]) if plain_id(id, 120) && !id.starts_with("mbk_") => Some(
            Target::KeysSettings(KeysSettingsTarget::UpdateApiKey((*id).to_owned())),
        ),
        (&Method::POST, ["api-keys", id, "revoke"]) if plain_id(id, 120) => Some(
            Target::KeysSettings(KeysSettingsTarget::RevokeApiKey((*id).to_owned())),
        ),
        (&Method::POST, ["agent-tokens"]) => {
            Some(Target::KeysSettings(KeysSettingsTarget::CreateAgentToken))
        }
        (&Method::POST, ["agent-tokens", id, "revoke"]) if plain_id(id, 120) => Some(
            Target::KeysSettings(KeysSettingsTarget::RevokeAgentToken((*id).to_owned())),
        ),
        (&Method::POST, ["newsletters"]) => {
            Some(Target::KeysSettings(KeysSettingsTarget::CreateNewsletter))
        }
        (&Method::PATCH, ["newsletters", id]) if plain_id(id, 120) => Some(Target::KeysSettings(
            KeysSettingsTarget::UpdateNewsletter((*id).to_owned()),
        )),
        (&Method::DELETE, ["newsletters", id]) if plain_id(id, 120) => Some(Target::KeysSettings(
            KeysSettingsTarget::DeleteNewsletter((*id).to_owned()),
        )),
        (&Method::PATCH, ["settings", "workspace"]) => Some(Target::KeysSettings(
            KeysSettingsTarget::UpdateWorkspaceSettings,
        )),

        // w3: webhooks_endpoints
        (&Method::POST, ["webhooks"]) => Some(Target::WebhooksEndpoints(
            WebhooksEndpointsTarget::CreateWebhook,
        )),
        (&Method::PATCH, ["webhooks", id]) if plain_id(id, 120) => Some(Target::WebhooksEndpoints(
            WebhooksEndpointsTarget::UpdateWebhook((*id).to_owned()),
        )),
        (&Method::DELETE, ["webhooks", id]) if plain_id(id, 120) => Some(
            Target::WebhooksEndpoints(WebhooksEndpointsTarget::DeleteWebhook((*id).to_owned())),
        ),
        (&Method::POST, ["webhooks", id, "rotate-secret"]) if plain_id(id, 120) => {
            Some(Target::WebhooksEndpoints(
                WebhooksEndpointsTarget::RotateWebhookSecret((*id).to_owned()),
            ))
        }
        (&Method::DELETE, ["inbound", "webhooks", id]) if plain_id(id, 120) => {
            Some(Target::WebhooksEndpoints(
                WebhooksEndpointsTarget::DeleteInboundWebhook((*id).to_owned()),
            ))
        }
        (&Method::POST, ["inbound", "webhooks", id, "rotate-secret"]) if plain_id(id, 120) => {
            Some(Target::WebhooksEndpoints(
                WebhooksEndpointsTarget::RotateInboundWebhookSecret((*id).to_owned()),
            ))
        }
        (&Method::DELETE, ["endpoints", name]) if is_routing_key(name) => Some(
            Target::WebhooksEndpoints(WebhooksEndpointsTarget::DeleteEndpoint((*name).to_owned())),
        ),

        // w4: mailbox_campaigns
        (&Method::POST, ["templates"]) => Some(Target::MailboxCampaigns(
            MailboxCampaignsTarget::CreateCampaignTemplate,
        )),
        (&Method::PATCH, ["templates", id, "archive"]) if plain_id(id, 120) => {
            Some(Target::MailboxCampaigns(
                MailboxCampaignsTarget::SetCampaignTemplateArchived((*id).to_owned()),
            ))
        }
        (&Method::DELETE, ["templates", id]) if plain_id(id, 120) => {
            Some(Target::MailboxCampaigns(
                MailboxCampaignsTarget::DeleteCampaignTemplate((*id).to_owned()),
            ))
        }
        (&Method::PATCH, ["inboxes", id]) if plain_id(id, 120) => Some(Target::MailboxCampaigns(
            MailboxCampaignsTarget::UpdateInbox((*id).to_owned()),
        )),
        (&Method::DELETE, ["inboxes", id]) if plain_id(id, 120) => Some(Target::MailboxCampaigns(
            MailboxCampaignsTarget::DeleteInbox((*id).to_owned()),
        )),
        (&Method::POST, ["inboxes", id, "folders"]) if plain_id(id, 120) => Some(
            Target::MailboxCampaigns(MailboxCampaignsTarget::CreateInboxFolder((*id).to_owned())),
        ),
        (&Method::PATCH, ["inboxes", inbox_id, "folders", folder])
            if plain_id(inbox_id, 120) && is_folder_role(folder) =>
        {
            Some(Target::MailboxCampaigns(
                MailboxCampaignsTarget::UpdateInboxFolder {
                    inbox_id: (*inbox_id).to_owned(),
                    folder: (*folder).to_owned(),
                },
            ))
        }
        (&Method::DELETE, ["inboxes", inbox_id, "folders", folder])
            if plain_id(inbox_id, 120) && is_folder_role(folder) =>
        {
            Some(Target::MailboxCampaigns(
                MailboxCampaignsTarget::DeleteInboxFolder {
                    inbox_id: (*inbox_id).to_owned(),
                    folder: (*folder).to_owned(),
                },
            ))
        }

        // R5b w1: mailbox_extra (11)
        (&Method::PATCH, ["inboxes", inbox_id, "messages", message_id])
            if plain_id(inbox_id, 120) && plain_id(message_id, 120) =>
        {
            Some(Target::MailboxExtra(
                MailboxExtraTarget::UpdateInboxMessage {
                    inbox_id: (*inbox_id).to_owned(),
                    message_id: (*message_id).to_owned(),
                },
            ))
        }
        (&Method::POST, ["inboxes", inbox_id, "messages", message_id, "move"])
            if plain_id(inbox_id, 120) && plain_id(message_id, 120) =>
        {
            Some(Target::MailboxExtra(MailboxExtraTarget::MoveInboxMessage {
                inbox_id: (*inbox_id).to_owned(),
                message_id: (*message_id).to_owned(),
            }))
        }
        (&Method::POST, ["inboxes", inbox_id, "messages", message_id, "copy"])
            if plain_id(inbox_id, 120) && plain_id(message_id, 120) =>
        {
            Some(Target::MailboxExtra(MailboxExtraTarget::CopyInboxMessage {
                inbox_id: (*inbox_id).to_owned(),
                message_id: (*message_id).to_owned(),
            }))
        }
        (&Method::DELETE, ["inboxes", inbox_id, "messages", message_id])
            if plain_id(inbox_id, 120) && plain_id(message_id, 120) =>
        {
            Some(Target::MailboxExtra(
                MailboxExtraTarget::DeleteInboxMessage {
                    inbox_id: (*inbox_id).to_owned(),
                    message_id: (*message_id).to_owned(),
                    source: None,
                    uid: None,
                    permanent: false,
                    if_modseq: None,
                },
            ))
        }
        (&Method::POST, ["inboxes", inbox_id, "folders", folder, "expunge"])
            if plain_id(inbox_id, 120) && is_folder_role(folder) =>
        {
            Some(Target::MailboxExtra(
                MailboxExtraTarget::ExpungeInboxFolder {
                    inbox_id: (*inbox_id).to_owned(),
                    folder: (*folder).to_owned(),
                },
            ))
        }
        (&Method::POST, ["inboxes"]) => Some(Target::MailboxExtra(MailboxExtraTarget::CreateInbox)),
        (&Method::POST, ["inboxes", id, "app-passwords"]) if plain_id(id, 120) => Some(
            Target::MailboxExtra(MailboxExtraTarget::CreateInboxAppPassword((*id).to_owned())),
        ),
        (&Method::DELETE, ["inboxes", inbox_id, "app-passwords", password_id])
            if plain_id(inbox_id, 120) && plain_id(password_id, 120) =>
        {
            Some(Target::MailboxExtra(
                MailboxExtraTarget::RevokeInboxAppPassword {
                    inbox_id: (*inbox_id).to_owned(),
                    password_id: (*password_id).to_owned(),
                },
            ))
        }
        (&Method::POST, ["inbox-connections"]) => Some(Target::MailboxExtra(
            MailboxExtraTarget::CreateInboxConnection,
        )),
        (&Method::DELETE, ["inbound", "retired", addr])
            if !addr.contains('%')
                && addr.is_ascii()
                && addr.len() <= 254
                && is_valid_mail_address(addr) =>
        {
            Some(Target::MailboxExtra(
                MailboxExtraTarget::ReleaseRetiredAddress(addr.to_ascii_lowercase()),
            ))
        }
        (&Method::PATCH, ["inbound", "policy"]) => Some(Target::MailboxExtra(
            MailboxExtraTarget::UpdateInboundScanPolicy,
        )),

        // R5b w2: routing (6)
        (&Method::PUT, ["routing"]) => Some(Target::Routing(RoutingTarget::ApplyRouting {
            dry_run: false,
        })),
        (&Method::POST, ["routing", "routes"]) => Some(Target::Routing(RoutingTarget::CreateRoute)),
        (&Method::PATCH, ["routing", "routes", id]) if plain_id(id, 128) => Some(Target::Routing(
            RoutingTarget::UpdateRoute((*id).to_owned()),
        )),
        (&Method::DELETE, ["routing", "routes", id]) if plain_id(id, 128) => Some(Target::Routing(
            RoutingTarget::DeleteRoute((*id).to_owned()),
        )),
        (&Method::POST, ["routing", "versions", v, "restore"]) => {
            let version = parse_strict_i32_nonneg(v)?;
            Some(Target::Routing(RoutingTarget::RestoreRoutingVersion(
                version,
            )))
        }
        (&Method::POST, ["routing", "test"]) => Some(Target::Routing(RoutingTarget::TestRouting)),

        // R5b w3: endpoints_hooks (8)
        (&Method::POST, ["inbound", "webhooks"]) => Some(Target::EndpointsHooks(
            EndpointsHooksTarget::CreateInboundWebhook,
        )),
        (&Method::PATCH, ["inbound", "webhooks", id]) if plain_id(id, 120) => Some(
            Target::EndpointsHooks(EndpointsHooksTarget::UpdateInboundWebhook((*id).to_owned())),
        ),
        (&Method::POST, ["endpoints"]) => {
            Some(Target::EndpointsHooks(EndpointsHooksTarget::CreateEndpoint))
        }
        (&Method::PATCH, ["endpoints", name]) if is_routing_key(name) => Some(
            Target::EndpointsHooks(EndpointsHooksTarget::UpdateEndpoint((*name).to_owned())),
        ),
        (&Method::PUT, ["endpoints", name, "reply-forwarding"]) if is_routing_key(name) => {
            Some(Target::EndpointsHooks(
                EndpointsHooksTarget::SetEndpointReplyForwarding((*name).to_owned()),
            ))
        }
        (&Method::DELETE, ["contacts", id]) if plain_id(id, 120) => Some(Target::EndpointsHooks(
            EndpointsHooksTarget::DeleteContact((*id).to_owned()),
        )),
        (&Method::DELETE, ["campaigns", id]) if plain_id(id, 120) => Some(Target::EndpointsHooks(
            EndpointsHooksTarget::DeleteCampaign((*id).to_owned()),
        )),
        (&Method::POST, ["emails", id, "reschedule"]) if plain_id(id, 120) => Some(
            Target::EndpointsHooks(EndpointsHooksTarget::RescheduleEmail((*id).to_owned())),
        ),

        // R5b w4: domains_org (11)
        (&Method::PUT, ["regions", region]) if is_region_name(region) => Some(Target::DomainsOrg(
            DomainsOrgTarget::ConfigureRegion((*region).to_owned()),
        )),
        (&Method::PATCH, ["inbound", "domains", id]) if plain_id(id, 120) => Some(
            Target::DomainsOrg(DomainsOrgTarget::UpdateInboundDomain((*id).to_owned())),
        ),
        (&Method::PATCH, ["inbound", "domains", domain_id, "hosts", host_id])
            if plain_id(domain_id, 120) && plain_id(host_id, 120) =>
        {
            Some(Target::DomainsOrg(DomainsOrgTarget::UpdateReceivingHost {
                domain_id: (*domain_id).to_owned(),
                host_id: (*host_id).to_owned(),
            }))
        }
        (&Method::PATCH, ["inbound", "domains", domain_id, "subdomains", subdomain_id])
            if plain_id(domain_id, 120) && plain_id(subdomain_id, 120) =>
        {
            Some(Target::DomainsOrg(
                DomainsOrgTarget::UpdateInboundSubdomain {
                    domain_id: (*domain_id).to_owned(),
                    subdomain_id: (*subdomain_id).to_owned(),
                },
            ))
        }
        (&Method::DELETE, ["inbound", "domains", domain_id, "subdomains", subdomain_id])
            if plain_id(domain_id, 120) && plain_id(subdomain_id, 120) =>
        {
            Some(Target::DomainsOrg(
                DomainsOrgTarget::RemoveInboundSubdomain {
                    domain_id: (*domain_id).to_owned(),
                    subdomain_id: (*subdomain_id).to_owned(),
                },
            ))
        }
        (&Method::PATCH, ["inbound", "addresses", id]) if plain_id(id, 120) => Some(
            Target::DomainsOrg(DomainsOrgTarget::UpdateInboundAddress((*id).to_owned())),
        ),
        (&Method::POST, ["workspaces", "current", "invitations"]) => Some(Target::DomainsOrg(
            DomainsOrgTarget::CreateWorkspaceInvitation,
        )),
        (&Method::POST, ["agent", "device"]) => Some(Target::DomainsOrg(
            DomainsOrgTarget::StartAgentDeviceAuthorization,
        )),
        (&Method::POST, ["agent", "device", "token"]) => {
            Some(Target::DomainsOrg(DomainsOrgTarget::PollAgentDeviceToken))
        }
        (&Method::POST, ["agent", "setup"]) => Some(Target::DomainsOrg(
            DomainsOrgTarget::ExchangeAgentSetupToken,
        )),
        // R5c w2: contacts_audience (4 /v1/ + 1 /unsubscribe/{token} above)
        (&Method::POST, ["contacts"]) => Some(Target::ContactsAudience(
            ContactsAudienceTarget::CreateContact,
        )),
        (&Method::POST, ["contacts", "batch"]) => Some(Target::ContactsAudience(
            ContactsAudienceTarget::UpsertContacts,
        )),
        (&Method::POST, ["contacts", id, "consent"]) if plain_id(id, 120) => {
            Some(Target::ContactsAudience(
                ContactsAudienceTarget::UpdateContactConsent((*id).to_owned()),
            ))
        }
        (&Method::POST, ["audience-query", "apply"]) => Some(Target::ContactsAudience(
            ContactsAudienceTarget::ApplyAudiencePlan,
        )),
        // R5c w3: campaigns_lifecycle (11)
        (&Method::POST, ["campaigns"]) => Some(Target::CampaignsLifecycle(
            CampaignsLifecycleTarget::CreateCampaign,
        )),
        (&Method::PATCH, ["campaigns", id]) if plain_id(id, 120) => Some(
            Target::CampaignsLifecycle(CampaignsLifecycleTarget::UpdateCampaign((*id).to_owned())),
        ),
        (&Method::PATCH, ["campaigns", id, "archive"]) if plain_id(id, 120) => {
            Some(Target::CampaignsLifecycle(
                CampaignsLifecycleTarget::SetCampaignArchived((*id).to_owned()),
            ))
        }
        (&Method::POST, ["campaigns", id, "cancel"]) if plain_id(id, 120) => Some(
            Target::CampaignsLifecycle(CampaignsLifecycleTarget::CancelCampaign((*id).to_owned())),
        ),
        (&Method::POST, ["campaigns", id, "pause"]) if plain_id(id, 120) => Some(
            Target::CampaignsLifecycle(CampaignsLifecycleTarget::PauseCampaign((*id).to_owned())),
        ),
        (&Method::POST, ["campaigns", id, "resume"]) if plain_id(id, 120) => Some(
            Target::CampaignsLifecycle(CampaignsLifecycleTarget::ResumeCampaign((*id).to_owned())),
        ),
        (&Method::POST, ["campaigns", id, "pacing"]) if plain_id(id, 120) => {
            Some(Target::CampaignsLifecycle(
                CampaignsLifecycleTarget::SetCampaignPacing((*id).to_owned()),
            ))
        }
        (&Method::POST, ["campaigns", id, "unschedule"]) if plain_id(id, 120) => {
            Some(Target::CampaignsLifecycle(
                CampaignsLifecycleTarget::UnscheduleCampaign((*id).to_owned()),
            ))
        }
        (&Method::POST, ["campaigns", id, "reschedule"]) if plain_id(id, 120) => {
            Some(Target::CampaignsLifecycle(
                CampaignsLifecycleTarget::RescheduleCampaign((*id).to_owned()),
            ))
        }
        (&Method::PATCH, ["templates", id]) if plain_id(id, 120) => {
            Some(Target::CampaignsLifecycle(
                CampaignsLifecycleTarget::UpdateCampaignTemplate((*id).to_owned()),
            ))
        }
        (&Method::POST, ["templates", id, "publish"]) if plain_id(id, 120) => {
            Some(Target::CampaignsLifecycle(
                CampaignsLifecycleTarget::PublishCampaignTemplate((*id).to_owned()),
            ))
        }
        // R5c w4: inbound_extra (11)
        (&Method::POST, ["emails", id, "cancel"]) if plain_id(id, 120) => Some(
            Target::InboundExtra(InboundExtraTarget::CancelEmail((*id).to_owned())),
        ),
        (&Method::PATCH, ["inbound", "threads", thread_id]) if plain_id(thread_id, 120) => {
            Some(Target::InboundExtra(
                InboundExtraTarget::UpdateInboundThread((*thread_id).to_owned()),
            ))
        }
        (&Method::POST, ["inbound", "messages", message_id, "redeliver"])
            if plain_id(message_id, 120) =>
        {
            Some(Target::InboundExtra(
                InboundExtraTarget::RedeliverInboundMessage((*message_id).to_owned()),
            ))
        }
        (&Method::POST, ["webhooks", id, "deliveries", delivery_id, "retry"])
            if plain_id(id, 120) && plain_id(delivery_id, 200) =>
        {
            Some(Target::InboundExtra(
                InboundExtraTarget::RetryWebhookDelivery {
                    id: (*id).to_owned(),
                    delivery_id: (*delivery_id).to_owned(),
                },
            ))
        }
        (
            &Method::POST,
            [
                "inbound",
                "webhooks",
                id,
                "deliveries",
                delivery_id,
                "retry",
            ],
        ) if plain_id(id, 120) && plain_id(delivery_id, 200) => Some(Target::InboundExtra(
            InboundExtraTarget::RetryInboundWebhookDelivery {
                id: (*id).to_owned(),
                delivery_id: (*delivery_id).to_owned(),
            },
        )),
        (&Method::POST, ["webhooks", id, "test"]) if plain_id(id, 120) => Some(
            Target::InboundExtra(InboundExtraTarget::TestWebhook((*id).to_owned())),
        ),
        (&Method::DELETE, ["inbound", "domains", domain_id, "hosts", host_id])
            if plain_id(domain_id, 120) && plain_id(host_id, 120) =>
        {
            Some(Target::InboundExtra(
                InboundExtraTarget::RemoveReceivingHost {
                    domain_id: (*domain_id).to_owned(),
                    host_id: (*host_id).to_owned(),
                },
            ))
        }
        (&Method::POST, ["inbound", "domains", id, "disable"]) if plain_id(id, 120) => Some(
            Target::InboundExtra(InboundExtraTarget::DisableInboundDomain((*id).to_owned())),
        ),
        (&Method::POST, ["workspaces", "current", "members"]) => Some(Target::InboundExtra(
            InboundExtraTarget::InviteWorkspaceMember,
        )),
        (&Method::DELETE, ["attachments", id]) if plain_id(id, 120) => Some(Target::InboundExtra(
            InboundExtraTarget::DeleteAttachment((*id).to_owned()),
        )),
        (&Method::DELETE, ["template-assets", id]) if plain_id(id, 120) => Some(
            Target::InboundExtra(InboundExtraTarget::DeleteTemplateAsset((*id).to_owned())),
        ),
        // R5d w1: rules
        (&Method::PUT, ["rules"]) => Some(Target::Rules(RulesTarget::ApplyRules)),
        (&Method::PUT, ["rules", "attachments"]) => Some(Target::Rules(RulesTarget::AttachRules)),
        (&Method::PUT, ["rules", "decisions"]) => {
            Some(Target::Rules(RulesTarget::SetDecisionOptIns))
        }
        (&Method::POST, ["rules", "restore"]) => {
            Some(Target::Rules(RulesTarget::RestoreRuleVersion))
        }
        (&Method::DELETE, ["rules", "scripts", key]) if is_routing_key(key) => {
            Some(Target::Rules(RulesTarget::DeleteRule((*key).to_owned())))
        }
        (&Method::PATCH, ["rules", "scripts", key]) if is_routing_key(key) => {
            Some(Target::Rules(RulesTarget::UpdateRule((*key).to_owned())))
        }
        // R5d w2: audience_query
        (&Method::POST, ["segments", id, "preview"]) if plain_id(id, 120) => Some(
            Target::AudienceQuery(AudienceQueryTarget::PreviewSegment((*id).to_owned())),
        ),
        (&Method::POST, ["audience-query", "query"]) => {
            Some(Target::AudienceQuery(AudienceQueryTarget::QueryAudience))
        }
        (&Method::POST, ["audience-query", "plan"]) => Some(Target::AudienceQuery(
            AudienceQueryTarget::PlanAudienceMutation,
        )),
        (&Method::POST, ["contact-imports"]) => Some(Target::AudienceQuery(
            AudienceQueryTarget::PreviewContactImport,
        )),
        (&Method::POST, ["contact-imports", id, "commit"]) if plain_id(id, 120) => Some(
            Target::AudienceQuery(AudienceQueryTarget::CommitContactImport((*id).to_owned())),
        ),
        // R5d w3: inbound_admin
        (&Method::POST, ["inbound", "addresses"]) => Some(Target::InboundAdmin(
            InboundAdminTarget::CreateInboundAddress,
        )),
        (&Method::DELETE, ["inbound", "addresses", id]) if plain_id(id, 120) => Some(
            Target::InboundAdmin(InboundAdminTarget::DeleteInboundAddress {
                address_id: (*id).to_owned(),
                detach: false,
            }),
        ),
        (&Method::PATCH, ["inbound", "addresses", id, "flow"]) if plain_id(id, 120) => Some(
            Target::InboundAdmin(InboundAdminTarget::SetInboundAddressFlow((*id).to_owned())),
        ),
        (&Method::POST, ["regions", region, "provision"]) if is_region_name(region) => Some(
            Target::InboundAdmin(InboundAdminTarget::ProvisionRegion((*region).to_owned())),
        ),
        (&Method::POST, ["feedback"]) => {
            Some(Target::InboundAdmin(InboundAdminTarget::SendFeedback))
        }
        // R6a w1: dns_hosts
        (&Method::POST, ["inbound", "domains", id, "check"]) if plain_id(id, 120) => Some(
            Target::DnsHosts(DnsHostsTarget::CheckInboundDomain((*id).to_owned())),
        ),
        (&Method::POST, ["inbound", "domains", id, "enable"]) if plain_id(id, 120) => Some(
            Target::DnsHosts(DnsHostsTarget::EnableInboundDomain((*id).to_owned())),
        ),
        (&Method::POST, ["inbound", "domains", id, "hosts"]) if plain_id(id, 120) => Some(
            Target::DnsHosts(DnsHostsTarget::AddReceivingHost((*id).to_owned())),
        ),
        (&Method::POST, ["domains", id, "receiving-host"]) if plain_id(id, 120) => Some(
            Target::DnsHosts(DnsHostsTarget::ChooseReceivingHost((*id).to_owned())),
        ),
        (&Method::POST, ["inbound", "domains", id, "subdomains"]) if plain_id(id, 120) => Some(
            Target::DnsHosts(DnsHostsTarget::CreateInboundSubdomain((*id).to_owned())),
        ),
        // R6a w2: outbound_http
        (&Method::POST, ["billing", "top-up-links"]) => Some(Target::OutboundHttp(
            OutboundHttpTarget::CreateBillingTopUpLink,
        )),
        (&Method::POST, ["endpoints", name, "test"]) if is_routing_key(name) => Some(
            Target::OutboundHttp(OutboundHttpTarget::TestEndpoint((*name).to_owned())),
        ),
        (&Method::POST, ["inbound", "webhooks", id, "test"]) if plain_id(id, 120) => Some(
            Target::OutboundHttp(OutboundHttpTarget::TestInboundWebhook((*id).to_owned())),
        ),
        // R6a w3: aws_ses_domains
        (&Method::PUT, ["regions", region, "auto-validation"]) if is_region_name(region) => {
            Some(Target::AwsSesDomains(
                AwsSesDomainsTarget::ConfigureRegionAutoValidation((*region).to_owned()),
            ))
        }
        (&Method::POST, ["domains"]) => {
            Some(Target::AwsSesDomains(AwsSesDomainsTarget::CreateDomain))
        }
        (&Method::DELETE, ["domains", id]) if plain_id(id, 120) => Some(Target::AwsSesDomains(
            AwsSesDomainsTarget::DeleteDomain((*id).to_owned()),
        )),
        (&Method::POST, ["domains", id, "mail-from"]) if plain_id(id, 120) => {
            Some(Target::AwsSesDomains(
                AwsSesDomainsTarget::ConfigureDomainMailFrom((*id).to_owned()),
            ))
        }
        (&Method::DELETE, ["domains", id, "mail-from"]) if plain_id(id, 120) => Some(
            Target::AwsSesDomains(AwsSesDomainsTarget::RemoveDomainMailFrom((*id).to_owned())),
        ),
        // R6a w4: storage_r6a writes
        (&Method::POST, ["attachments"]) => {
            Some(Target::StorageR6a(StorageWriteTarget::UploadAttachment))
        }
        (&Method::POST, ["template-assets"]) => {
            Some(Target::StorageR6a(StorageWriteTarget::UploadTemplateAsset))
        }
        (&Method::POST, ["template-assets", "import"]) => {
            Some(Target::StorageR6a(StorageWriteTarget::ImportTemplateImage))
        }
        // R6b w2: SNS ingress
        (&Method::POST, ["events", "cloudformation"]) => Some(Target::SnsAwsR6b(
            SnsAwsR6bTarget::ReceiveCloudFormationSnsEvent,
        )),
        (&Method::POST, ["events", "ses"]) => {
            Some(Target::SnsAwsR6b(SnsAwsR6bTarget::ReceiveSesSnsEvent))
        }
        // R6b w3: domain verification & recipe rules
        (&Method::POST, ["domains", id, "verify"]) if plain_id(id, 120) => Some(
            Target::RulesDomainR6b(RulesDomainR6bTarget::VerifyDomain((*id).to_owned())),
        ),
        (&Method::POST, ["rules", "recipes"]) => Some(Target::RulesDomainR6b(
            RulesDomainR6bTarget::CreateRuleFromRecipe,
        )),
        (&Method::PUT, ["rules", "scripts", key, "recipe"]) if is_routing_key(key) => {
            Some(Target::RulesDomainR6b(
                RulesDomainR6bTarget::UpdateRuleFromRecipe((*key).to_owned()),
            ))
        }
        // R6b w4: sandbox inbox simulation
        (&Method::POST, ["inboxes", id, "simulate"]) if plain_id(id, 120) => {
            Some(Target::CampaignsSendsR6b(
                CampaignsSendsR6bTarget::SimulateInboxMessage((*id).to_owned()),
            ))
        }
        // R7 w1: rules check, save, test
        (&Method::POST, ["rules", "check"]) => Some(Target::RulesR7(RulesR7Target::CheckRule)),
        (&Method::PUT, ["rules", "scripts", key]) if is_routing_key(key) => {
            Some(Target::RulesR7(RulesR7Target::SaveRule((*key).to_owned())))
        }
        (&Method::POST, ["rules", "test"]) => Some(Target::RulesR7(RulesR7Target::TestRules)),
        // R7 w2: offline email preview; R7b: offline sendability check.
        (&Method::POST, ["emails", "preview"]) => {
            Some(Target::EmailPreviewR7(EmailPreviewR7Target::PreviewEmail))
        }
        (&Method::POST, ["emails", "check"]) => {
            Some(Target::EmailCheckR7b(EmailCheckR7bTarget::CheckEmail))
        }
        _ => None,
    }
}

/// Validates and parses the request body (and optional `Idempotency-Key` / `If-Match`) before auth
/// or DB access. Returning `None` passes the request through to TypeScript with the buffered bytes untouched.
pub(crate) fn prepare(
    target: Target,
    body: &[u8],
    idempotency_key: Option<&str>,
    if_match: Option<&str>,
    host: &str,
    settings: &Owned,
) -> Option<Prepared> {
    let public = target.is_public();
    match target {
        Target::Audience(t) => audience::prepare(t, body, idempotency_key).map(Prepared::Audience),
        Target::KeysSettings(t) => {
            keys_settings::prepare(t, body, idempotency_key).map(Prepared::KeysSettings)
        }
        Target::WebhooksEndpoints(t) => {
            webhooks_endpoints::prepare(t, body, idempotency_key, settings)
                .map(Prepared::WebhooksEndpoints)
        }
        Target::MailboxCampaigns(t) => {
            mailbox_campaigns::prepare(t, body, idempotency_key).map(Prepared::MailboxCampaigns)
        }
        Target::MailboxExtra(t) => {
            mailbox_extra::prepare(t, body, idempotency_key).map(Prepared::MailboxExtra)
        }
        Target::Routing(t) => {
            routing::prepare(t, body, idempotency_key, if_match).map(Prepared::Routing)
        }
        Target::EndpointsHooks(t) => endpoints_hooks::prepare(t, body, idempotency_key, settings)
            .map(Prepared::EndpointsHooks),
        Target::DomainsOrg(t) => domains_org::prepare(t, body, idempotency_key, settings)
            .map(|cmd| Prepared::DomainsOrg { public, cmd }),
        Target::ContactsAudience(t) => {
            contacts_audience::prepare(t, body, idempotency_key, host, settings)
                .map(Prepared::ContactsAudience)
        }
        Target::CampaignsLifecycle(t) => {
            campaigns_lifecycle::prepare(t, body, idempotency_key, settings)
                .map(Prepared::CampaignsLifecycle)
        }
        Target::InboundExtra(t) => {
            inbound_extra::prepare(t, body, idempotency_key, settings).map(Prepared::InboundExtra)
        }
        Target::Rules(t) => rules::prepare(t, body, if_match, settings).map(Prepared::Rules),
        Target::AudienceQuery(t) => {
            audience_query::prepare(t, body, idempotency_key, settings).map(Prepared::AudienceQuery)
        }
        Target::InboundAdmin(t) => {
            inbound_admin::prepare(t, body, idempotency_key, if_match, settings)
                .map(Prepared::InboundAdmin)
        }
        Target::DnsHosts(t) => {
            dns_hosts::prepare(t, body, idempotency_key, settings).map(Prepared::DnsHosts)
        }
        Target::OutboundHttp(t) => {
            outbound_http::prepare(t, body, idempotency_key, settings).map(Prepared::OutboundHttp)
        }
        Target::AwsSesDomains(t) => {
            aws_ses_domains::prepare(t, body, settings).map(Prepared::AwsSesDomains)
        }
        Target::StorageR6a(t) => {
            crate::reads::storage_r6a::prepare(t, body, idempotency_key, settings)
                .map(Prepared::StorageR6a)
        }
        Target::SnsAwsR6b(t) => sns_aws_r6b::prepare(t, body, settings).map(Prepared::SnsAwsR6b),
        Target::RulesDomainR6b(t) => {
            rules_domain_r6b::prepare(t, body, if_match, settings).map(Prepared::RulesDomainR6b)
        }
        Target::CampaignsSendsR6b(t) => {
            campaigns_sends_r6b::prepare(t, body, settings).map(Prepared::CampaignsSendsR6b)
        }
        Target::RulesR7(t) => rules_r7::prepare(t, body, if_match, settings).map(Prepared::RulesR7),
        Target::EmailPreviewR7(t) => {
            email_preview_r7::prepare(t, body, settings).map(Prepared::EmailPreviewR7)
        }
        Target::EmailCheckR7b(t) => {
            email_check_r7b::prepare(t, body, settings).map(Prepared::EmailCheckR7b)
        }
    }
}

/// Authenticates the ordinary bearer API key when required (returning `Read::Unowned` uncharged for
/// sender-bound or MCP-approval-backed keys) and executes the prepared write command.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    shared: &crate::reads::SharedState,
    key_hash: Option<&str>,
    path: &str,
    prepared: Prepared,
    audit: AuditMeta,
) -> Read {
    match prepared {
        Prepared::ContactsAudience(cmd) => {
            return contacts_audience::execute(db, settings, shared, key_hash, path, cmd, &audit)
                .await;
        }
        Prepared::CampaignsLifecycle(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return campaigns_lifecycle::execute(db, settings, hash, path, cmd, &audit).await;
        }
        Prepared::InboundExtra(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return inbound_extra::execute(db, settings, hash, path, cmd, &audit).await;
        }
        Prepared::Rules(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return rules::execute(db, settings, hash, cmd, &audit).await;
        }
        Prepared::AudienceQuery(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return audience_query::execute(db, settings, shared, hash, path, cmd, &audit).await;
        }
        Prepared::InboundAdmin(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return inbound_admin::execute(db, settings, hash, path, cmd, &audit).await;
        }
        Prepared::DnsHosts(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return dns_hosts::execute(db, settings, hash, path, cmd, &audit).await;
        }
        Prepared::OutboundHttp(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return outbound_http::execute(db, settings, hash, path, cmd, &audit).await;
        }
        Prepared::AwsSesDomains(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return aws_ses_domains::execute(db, settings, hash, cmd, &audit).await;
        }
        Prepared::StorageR6a(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return crate::reads::storage_r6a::execute(db, settings, hash, path, cmd, &audit).await;
        }
        Prepared::SnsAwsR6b(cmd) => {
            return sns_aws_r6b::execute(db, settings, cmd, &audit).await;
        }
        Prepared::RulesDomainR6b(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return rules_domain_r6b::execute(db, settings, hash, cmd, &audit).await;
        }
        Prepared::CampaignsSendsR6b(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return campaigns_sends_r6b::execute(db, settings, hash, cmd, &audit).await;
        }
        Prepared::RulesR7(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return rules_r7::execute(db, settings, hash, path, cmd, &audit).await;
        }
        Prepared::EmailPreviewR7(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return email_preview_r7::execute(db, settings, hash, path, cmd, &audit).await;
        }
        Prepared::EmailCheckR7b(cmd) => {
            let Some(hash) = key_hash else {
                return Read::Unowned;
            };
            return email_check_r7b::execute(db, settings, hash, path, cmd, &audit).await;
        }
        _ => {}
    }
    let started = Instant::now();
    let (auth_key, workspace) = if let Prepared::DomainsOrg { public: true, .. } = &prepared {
        (None, None)
    } else {
        let Some(hash) = key_hash else {
            return Read::Unowned;
        };
        let key = match authenticate(db, settings, hash).await {
            AuthResult::Ok(key) => key,
            AuthResult::Unowned => return Read::Unowned,
            AuthResult::Refused(failure) => {
                return Read::Answered(Box::new(Outcome {
                    workspace: None,
                    timing: started.elapsed(),
                    etag: None,
                    status: None,
                    content_type: None,
                    headers: Vec::new(),
                    lease: None,
                    result: Err(failure),
                }));
            }
        };
        let ws = key.row.workspace_id.clone();
        (Some(key), Some(ws))
    };
    let ran = match (prepared, auth_key.as_deref()) {
        (Prepared::Audience(cmd), Some(key)) => {
            audience::execute(db, settings, key, path, cmd, &audit).await
        }
        (Prepared::KeysSettings(cmd), Some(key)) => {
            keys_settings::execute(db, settings, key, path, cmd, &audit).await
        }
        (Prepared::WebhooksEndpoints(cmd), Some(key)) => {
            webhooks_endpoints::execute(db, settings, key, path, cmd, &audit).await
        }
        (Prepared::MailboxCampaigns(cmd), Some(key)) => {
            mailbox_campaigns::execute(db, settings, key, path, cmd, &audit).await
        }
        (Prepared::MailboxExtra(cmd), Some(key)) => {
            mailbox_extra::execute(db, settings, key, path, cmd, &audit).await
        }
        (Prepared::Routing(cmd), Some(key)) => {
            routing::execute(db, settings, key, path, cmd, &audit).await
        }
        (Prepared::EndpointsHooks(cmd), Some(key)) => {
            endpoints_hooks::execute(db, settings, key, path, cmd, &audit).await
        }
        (Prepared::DomainsOrg { cmd, .. }, key) => {
            domains_org::execute(db, settings, key, path, cmd, &audit).await
        }
        _ => Err(Failure::internal()),
    };
    let timing = started.elapsed();
    let (etag, status, content_type, headers, result) = match ran {
        Ok(ok) => (
            ok.etag,
            ok.status.map(|code| (code, None)),
            ok.content_type,
            ok.headers,
            Ok(ok.body),
        ),
        Err(failure) => (None, None, None, Vec::new(), Err(failure)),
    };
    Read::Answered(Box::new(Outcome {
        workspace,
        timing,
        etag,
        status,
        content_type,
        headers,
        lease: None,
        result,
    }))
}

/// Parity ledger entries for the 71 R5a+R5b write routes (35 R5a + 36 R5b).
pub(crate) const ROUTES: [Route; 141] = [
    // w1: audience (11)
    Route {
        operation_id: "createTopic",
        method: "POST",
        path: "/v1/topics",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional valid Idempotency-Key (1..=200 visible ASCII, safe JSON numbers), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid TopicInput JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateTopic",
        method: "PATCH",
        path: "/v1/topics/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid TopicPatch JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createContactList",
        method: "POST",
        path: "/v1/lists",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional valid Idempotency-Key (1..=200 visible ASCII, safe JSON numbers), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid ListInput JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateContactList",
        method: "PATCH",
        path: "/v1/lists/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid partial ListInput JSON including description (bodies omitting description pass through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteContactList",
        method: "DELETE",
        path: "/v1/lists/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "addListMembers",
        method: "POST",
        path: "/v1/lists/{id}/members",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid contactIds (1..=100) JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "removeListMember",
        method: "DELETE",
        path: "/v1/lists/{id}/members/{contactId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createSegment",
        method: "POST",
        path: "/v1/segments",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional valid Idempotency-Key (1..=200 visible ASCII, safe JSON numbers), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid SegmentInput JSON (depth <= 3, <= 50 rules), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateSegment",
        method: "PATCH",
        path: "/v1/segments/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid partial SegmentInput JSON (depth <= 3, <= 50 rules), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteSegment",
        method: "DELETE",
        path: "/v1/segments/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateContact",
        method: "PATCH",
        path: "/v1/contacts/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or - (not batch), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid ContactPatch JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // w2: keys_settings (9)
    Route {
        operation_id: "createApiKey",
        method: "POST",
        path: "/v1/api-keys",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional valid Idempotency-Key (1..=200 visible ASCII, replay returns 409 IDEMPOTENT_SECRET_WITHHELD), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid workspace KeyInput JSON (access omitted or workspace, no senderId; limited/sender keys and invalid bodies pass through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateApiKey",
        method: "PATCH",
        path: "/v1/api-keys/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), workspace key ID of 1 to 120 letters, digits, _ or - (not mbk_*), no query, optional valid Idempotency-Key (1..=200 visible ASCII), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid workspace KeyUpdate JSON without access (mbk_* and invalid bodies pass through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "revokeApiKey",
        method: "POST",
        path: "/v1/api-keys/{id}/revoke",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or - (workspace or mbk_* limited key), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createAgentToken",
        method: "POST",
        path: "/v1/agent-tokens",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional valid Idempotency-Key (1..=200 visible ASCII), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid createAgentToken JSON (always 403 PERMISSION_DENIED or MCP_AUTHORIZATION_REQUIRED for API keys), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "revokeAgentToken",
        method: "POST",
        path: "/v1/agent-tokens/{id}/revoke",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createNewsletter",
        method: "POST",
        path: "/v1/newsletters",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), no query, optional valid Idempotency-Key (1..=200 visible ASCII), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CreateNewsletterInput JSON (ASCII fromName without =?), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateNewsletter",
        method: "PATCH",
        path: "/v1/newsletters/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateNewsletterInput JSON (ASCII fromName without =?), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteNewsletter",
        method: "DELETE",
        path: "/v1/newsletters/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateWorkspaceSettings",
        method: "PATCH",
        path: "/v1/settings/workspace",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateWorkspaceSettings JSON (known keys only), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // w3: webhooks_endpoints (7)
    Route {
        operation_id: "createWebhook",
        method: "POST",
        path: "/v1/webhooks",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL and valid NIGHTMAIL_ROOT_SECRET set (canonical SES_FEEDBACK_URL and link/builtin env), ordinary bearer API key (not sender-bound or approval-backed), no query, optional valid Idempotency-Key (1..=200 visible ASCII, replay returns 409 IDEMPOTENT_SECRET_WITHHELD), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CreateWebhook JSON (known keys only, canonical public ASCII HTTPS url, regions omitted or null), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateWebhook",
        method: "PATCH",
        path: "/v1/webhooks/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL and valid NIGHTMAIL_ROOT_SECRET set (canonical SES_FEEDBACK_URL and link/builtin env), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateWebhook JSON (known keys only, canonical public ASCII HTTPS url if supplied, regions omitted or null, paused not false), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteWebhook",
        method: "DELETE",
        path: "/v1/webhooks/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "rotateWebhookSecret",
        method: "POST",
        path: "/v1/webhooks/{id}/rotate-secret",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteInboundWebhook",
        method: "DELETE",
        path: "/v1/inbound/webhooks/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query or detach=false (detach=true passes through), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "rotateInboundWebhookSecret",
        method: "POST",
        path: "/v1/inbound/webhooks/{id}/rotate-secret",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteEndpoint",
        method: "DELETE",
        path: "/v1/endpoints/{name}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), canonical endpoint name (1..=63 lowercase letters, digits or -), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // w4: mailbox_campaigns (8)
    Route {
        operation_id: "createCampaignTemplate",
        method: "POST",
        path: "/v1/templates",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), no query, optional valid Idempotency-Key (1..=200 visible ASCII), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CreateCampaignTemplate JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "setCampaignTemplateArchived",
        method: "PATCH",
        path: "/v1/templates/{id}/archive",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid TemplateArchive JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteCampaignTemplate",
        method: "DELETE",
        path: "/v1/templates/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateInbox",
        method: "PATCH",
        path: "/v1/inboxes/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid updateInbox JSON (metadata <= 16 KiB, expiresAt UTC Z if set), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteInbox",
        method: "DELETE",
        path: "/v1/inboxes/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createInboxFolder",
        method: "POST",
        path: "/v1/inboxes/{id}/folders",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, optional valid Idempotency-Key (1..=200 visible ASCII), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid createInboxFolder JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateInboxFolder",
        method: "PATCH",
        path: "/v1/inboxes/{id}/folders/{folder}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, canonical folder role or fld_<32 hex>, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid updateInboxFolder JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteInboxFolder",
        method: "DELETE",
        path: "/v1/inboxes/{id}/folders/{folder}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, canonical folder role or fld_<32 hex>, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateInboxMessage",
        method: "PATCH",
        path: "/v1/inboxes/{id}/messages/{messageId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid updateInboxMessage JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "moveInboxMessage",
        method: "POST",
        path: "/v1/inboxes/{id}/messages/{messageId}/move",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid moveInboxMessage JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "copyInboxMessage",
        method: "POST",
        path: "/v1/inboxes/{id}/messages/{messageId}/copy",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid copyInboxMessage JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteInboxMessage",
        method: "DELETE",
        path: "/v1/inboxes/{id}/messages/{messageId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, optional canonical query (source, uid, permanent, ifModseq), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "expungeInboxFolder",
        method: "POST",
        path: "/v1/inboxes/{id}/folders/{folder}/expunge",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), inbox ID of 1 to 120 letters, digits, _ or -, canonical folder role or fld_<32 hex>, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid expungeInboxFolder JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createInbox",
        method: "POST",
        path: "/v1/inboxes",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), self-hosted (!MULTI_TENANT), no query, optional valid Idempotency-Key (1..=200 visible ASCII) (secret withheld when credential is requested), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid createInbox JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createInboxAppPassword",
        method: "POST",
        path: "/v1/inboxes/{id}/app-passwords",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), self-hosted (!MULTI_TENANT), NIGHTMAIL_ROOT_SECRET set, ID of 1 to 120 letters, digits, _ or -, no query, optional valid Idempotency-Key (1..=200 visible ASCII) (password withheld on replay), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid createInboxAppPassword JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "revokeInboxAppPassword",
        method: "DELETE",
        path: "/v1/inboxes/{id}/app-passwords/{passwordId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createInboxConnection",
        method: "POST",
        path: "/v1/inbox-connections",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), PUBLIC_URL set, no query, optional valid Idempotency-Key (1..=200 visible ASCII) (bearer key withheld on replay), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid createInboxConnection JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "releaseRetiredAddress",
        method: "DELETE",
        path: "/v1/inbound/retired/{address}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), plain ASCII email path segment (no percent-encoding, max 254 bytes), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateInboundScanPolicy",
        method: "PATCH",
        path: "/v1/inbound/policy",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid InboundScanPolicy JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "applyRouting",
        method: "PUT",
        path: "/v1/routing",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), required If-Match header (<= 32 ASCII bytes), no query or dryRun=true or dryRun=false, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid RoutingConfigFile JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createRoute",
        method: "POST",
        path: "/v1/routing/routes",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), optional If-Match header (<= 32 ASCII bytes), no query, optional valid Idempotency-Key (1..=200 visible ASCII), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CreateMailRoute JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateRoute",
        method: "PATCH",
        path: "/v1/routing/routes/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), route ID or key of 1 to 128 letters, digits, _ or -, optional If-Match header (<= 32 ASCII bytes), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateMailRoute JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteRoute",
        method: "DELETE",
        path: "/v1/routing/routes/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), route ID or key of 1 to 128 letters, digits, _ or -, optional If-Match header (<= 32 ASCII bytes), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "restoreRoutingVersion",
        method: "POST",
        path: "/v1/routing/versions/{v}/restore",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), non-negative 32-bit decimal version v, optional If-Match header (<= 32 ASCII bytes), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "testRouting",
        method: "POST",
        path: "/v1/routing/test",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), PUBLIC_URL and webhook encryption keys set and unambiguous link/builtin config, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid RoutingTest JSON omitting raw, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createInboundWebhook",
        method: "POST",
        path: "/v1/inbound/webhooks",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), PUBLIC_URL and webhook encryption keys set and unambiguous config, no query, optional valid Idempotency-Key (1..=200 visible ASCII) (secret withheld on replay), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CreateInboundWebhook JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateInboundWebhook",
        method: "PATCH",
        path: "/v1/inbound/webhooks/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), PUBLIC_URL and webhook encryption keys set and unambiguous config, ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateInboundWebhook JSON with paused omitted or true (paused: false passes through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createEndpoint",
        method: "POST",
        path: "/v1/endpoints",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), PUBLIC_URL and webhook encryption keys set and unambiguous config, no query, optional valid Idempotency-Key (1..=200 visible ASCII) (webhook secret withheld on replay), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CreateEndpoint JSON for type slack, discord or webhook (forward passes through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateEndpoint",
        method: "PATCH",
        path: "/v1/endpoints/{name}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), PUBLIC_URL and webhook encryption keys set and unambiguous config, routing key name, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateEndpoint JSON with paused omitted or true (paused: false passes through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "setEndpointReplyForwarding",
        method: "PUT",
        path: "/v1/endpoints/{name}/reply-forwarding",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), webhook encryption keys set, routing key name, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, exact {\"enabled\":false} JSON (enabled: true passes through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteContact",
        method: "DELETE",
        path: "/v1/contacts/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteCampaign",
        method: "DELETE",
        path: "/v1/campaigns/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), valid NIGHTMAIL_REGIONAL_SENDING config, ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "rescheduleEmail",
        method: "POST",
        path: "/v1/emails/{id}/reschedule",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid EmailRescheduleInput JSON with RFC 3339 scheduledAt at least 65 s and at most 30 d - 5 s ahead, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "configureRegion",
        method: "PUT",
        path: "/v1/regions/{region}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), PUBLIC_URL set, valid SES_FEEDBACK_URL and AWS fingerprint, valid SES region path segment, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid ConfigureRegion JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateInboundDomain",
        method: "PATCH",
        path: "/v1/inbound/domains/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), valid NIGHTMAIL_REGIONAL_SENDING config and no hosted NIGHTMAIL_MX_INBOUND_REGION, ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateInboundDomain JSON omitting acceptSubdomains when self-hosted, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateReceivingHost",
        method: "PATCH",
        path: "/v1/inbound/domains/{id}/hosts/{hostId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateReceivingHost JSON (metadata <= 4096 UTF-16 units), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateInboundSubdomain",
        method: "PATCH",
        path: "/v1/inbound/domains/{id}/subdomains/{subdomainId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateInboundSubdomain JSON (metadata <= 4096 UTF-16 units), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "removeInboundSubdomain",
        method: "DELETE",
        path: "/v1/inbound/domains/{id}/subdomains/{subdomainId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), self-hosted (!MULTI_TENANT), IDs of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateInboundAddress",
        method: "PATCH",
        path: "/v1/inbound/addresses/{addressId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateInboundAddress JSON omitting aliases and rules, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createWorkspaceInvitation",
        method: "POST",
        path: "/v1/workspaces/current/invitations",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional valid Idempotency-Key (1..=200 visible ASCII), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid InviteWorkspaceMember JSON (API-key 404/403 contract), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "revokeWorkspaceInvitation",
        method: "DELETE",
        path: "/v1/workspaces/current/invitations",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), exact query id=<1..=120 plain ID>, no body (API-key 404/403 contract), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "startAgentDeviceAuthorization",
        method: "POST",
        path: "/v1/agent/device",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, unauthenticated (no Authorization or Cookie header), no query, empty body or Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid optional startAgentDeviceAuthorization JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "pollAgentDeviceToken",
        method: "POST",
        path: "/v1/agent/device/token",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, unauthenticated (no Authorization or Cookie header), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid pollAgentDeviceToken JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "exchangeAgentSetupToken",
        method: "POST",
        path: "/v1/agent/setup",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, unauthenticated (no Authorization or Cookie header), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid exchangeAgentSetupToken JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R5c w2: contacts_audience (5)
    Route {
        operation_id: "createContact",
        method: "POST",
        path: "/v1/contacts",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), valid NIGHTMAIL_HYGIENE_DNS (or unset/off), ordinary bearer API key (not sender-bound or approval-backed), hygiene_lists 'built' row present (passes through uncharged otherwise), no query, optional Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid ContactInput JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "upsertContacts",
        method: "POST",
        path: "/v1/contacts/batch",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), valid NIGHTMAIL_HYGIENE_DNS (or unset/off), ordinary bearer API key (not sender-bound or approval-backed), hygiene_lists 'built' row present (passes through uncharged otherwise), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid ContactBatchInput JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateContactConsent",
        method: "POST",
        path: "/v1/contacts/{id}/consent",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid ConsentInput JSON (operation.publish job durable in Postgres; queue wake skipped), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "applyAudiencePlan",
        method: "POST",
        path: "/v1/audience-query/apply",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid ApplyAudiencePlan JSON (operation.publishBatch jobs durable in Postgres; queue wake skipped), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "unsubscribeOneClick",
        method: "POST",
        path: "/unsubscribe/{token}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, unauthenticated (no Authorization or Cookie header), token u_ plus 64 lowercase hex chars, no query, empty body or Content-Type application/x-www-form-urlencoded (or charset=utf-8) up to 65,536 bytes (multipart, confirm=footer without preferences on a token with page_url, and non-plain-https page_url pass through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R5c w3: campaigns_lifecycle (11)
    Route {
        operation_id: "createCampaign",
        method: "POST",
        path: "/v1/campaigns",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL and DEFAULT_SES_REGION set, ordinary bearer API key (not sender-bound or approval-backed; sender-domain-limited keys pass through uncharged), no query, optional Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CreateCampaignInput JSON with html/attachments omitted or empty and no unsubscribePageUrl (non-empty html, attachments, unsubscribePageUrl, and template asset cloning pass through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateCampaign",
        method: "PATCH",
        path: "/v1/campaigns/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), self-hosted only (!MULTI_TENANT so hosted Cloudflare DO agentVisit runs on TS), PUBLIC_URL and DEFAULT_SES_REGION set, ordinary bearer API key (not sender-bound or approval-backed; sender-domain-limited keys pass through uncharged), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CampaignUpdate JSON with draft.html/attachments omitted or empty and no unsubscribePageUrl, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "setCampaignArchived",
        method: "PATCH",
        path: "/v1/campaigns/{id}/archive",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CampaignArchive JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "cancelCampaign",
        method: "POST",
        path: "/v1/campaigns/{id}/cancel",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, optional Idempotency-Key, no body (webhook/continuation jobs durable in Postgres; queue wake skipped), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "pauseCampaign",
        method: "POST",
        path: "/v1/campaigns/{id}/pause",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), body {}, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "resumeCampaign",
        method: "POST",
        path: "/v1/campaigns/{id}/resume",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), body {} (BLOCKLISTED and JOB_LEASE_EXHAUSTED rows pass through uncharged; campaign.run/stats jobs durable in Postgres), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "setCampaignPacing",
        method: "POST",
        path: "/v1/campaigns/{id}/pacing",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CampaignPacingUpdate JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "unscheduleCampaign",
        method: "POST",
        path: "/v1/campaigns/{id}/unschedule",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), body {}, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "rescheduleCampaign",
        method: "POST",
        path: "/v1/campaigns/{id}/reschedule",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CampaignRescheduleInput JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateCampaignTemplate",
        method: "PATCH",
        path: "/v1/templates/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateCampaignTemplate JSON with draft.html omitted or empty, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "publishCampaignTemplate",
        method: "POST",
        path: "/v1/templates/{id}/publish",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid revision JSON (templates with non-empty stored draft.html pass through uncharged for parse5 validation), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R5c w4: inbound_extra (11)
    Route {
        operation_id: "cancelEmail",
        method: "POST",
        path: "/v1/emails/{id}/cancel",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, no body (webhook jobs durable in Postgres; queue wake skipped), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateInboundThread",
        method: "PATCH",
        path: "/v1/inbound/threads/{threadId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), threadId 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid UpdateInboundThread JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "redeliverInboundMessage",
        method: "POST",
        path: "/v1/inbound/messages/{messageId}/redeliver",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), messageId 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid RedeliverInboundMessage JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "retryWebhookDelivery",
        method: "POST",
        path: "/v1/webhooks/{id}/deliveries/{deliveryId}/retry",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), webhook ID 1..=120, deliveryId 1..=200, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "retryInboundWebhookDelivery",
        method: "POST",
        path: "/v1/inbound/webhooks/{id}/deliveries/{deliveryId}/retry",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), webhook ID 1..=120, deliveryId 1..=200, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "testWebhook",
        method: "POST",
        path: "/v1/webhooks/{id}/test",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL and valid NIGHTMAIL_ROOT_SECRET set, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, no body (queues synthetic operation.webhook job in Postgres without outbound HTTP), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "removeReceivingHost",
        method: "DELETE",
        path: "/v1/inbound/domains/{id}/hosts/{hostId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), self-hosted only (!MULTI_TENANT; hosted passes through for claim-projection rewrite), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), domain ID 1..=120, hostId 1..=120, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "disableInboundDomain",
        method: "POST",
        path: "/v1/inbound/domains/{id}/disable",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID 1..=120, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "inviteWorkspaceMember",
        method: "POST",
        path: "/v1/workspaces/current/members",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary bearer API key (not sender-bound or approval-backed), no query, optional Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid Invite JSON (emits Deprecation/Sunset/Link headers and increments deprecated_call_days), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteAttachment",
        method: "DELETE",
        path: "/v1/attachments/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteTemplateAsset",
        method: "DELETE",
        path: "/v1/template-assets/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R5d w1: rules (6)
    Route {
        operation_id: "applyRules",
        method: "PUT",
        path: "/v1/rules",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional If-Match (at most 32 bytes), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid RuleConfigInput JSON whose surviving rules are empty or match prior compiled IR in mail_ritual_configs.programs (new or modified rule sources and uncompiled stored configs pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "attachRules",
        method: "PUT",
        path: "/v1/rules/attachments",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional If-Match (at most 32 bytes), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid attachments JSON when stored rules are empty or all have compiled IR in mail_ritual_configs.programs (uncompiled stored configs pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "setDecisionOptIns",
        method: "PUT",
        path: "/v1/rules/decisions",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional If-Match (at most 32 bytes), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid evaluateDomains/evaluateRoutes JSON when stored rules are empty or all have compiled IR in mail_ritual_configs.programs (uncompiled stored configs pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "restoreRuleVersion",
        method: "POST",
        path: "/v1/rules/restore",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional If-Match (at most 32 bytes), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid positive integer version JSON when target version is missing or its rules are empty or match current compiled IR in mail_ritual_configs.programs (versions with different or uncompiled sources pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteRule",
        method: "DELETE",
        path: "/v1/rules/scripts/{key}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), rule key 1..=63 lowercase ASCII letters/digits/hyphens, no query, no body, optional If-Match (at most 32 bytes), surviving rules empty or all compiled in mail_ritual_configs.programs (uncompiled stored configs pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateRule",
        method: "PATCH",
        path: "/v1/rules/scripts/{key}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), rule key 1..=63 lowercase ASCII letters/digits/hyphens, no query, optional If-Match (at most 32 bytes), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid enabled-boolean JSON when stored rules are empty or all compiled in mail_ritual_configs.programs (uncompiled stored configs pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R5d w2: audience_query (5)
    Route {
        operation_id: "previewSegment",
        method: "POST",
        path: "/v1/segments/{id}/preview",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid strict JSON with optional listId (1..=120), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "queryAudience",
        method: "POST",
        path: "/v1/audience-query/query",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid strict JSON with AudienceQL SELECT statement (1..=4000 chars), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "planAudienceMutation",
        method: "POST",
        path: "/v1/audience-query/plan",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional Idempotency-Key (1..=200 visible ASCII, safe JSON numbers), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid strict JSON with AudienceQL UPDATE/ADD/REMOVE statement (1..=4000 chars), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "previewContactImport",
        method: "POST",
        path: "/v1/contact-imports",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), valid NIGHTMAIL_HYGIENE_DNS setting, ordinary bearer API key (not sender-bound or approval-backed), no query, optional Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536 (larger CSVs pass through), valid ImportInput JSON (no row Zod schema fallback), hygiene_lists built present, and when DNS checks are enabled every checkable domain already fresh in hygiene_mail_domains (stale/unknown domains pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "commitContactImport",
        method: "POST",
        path: "/v1/contact-imports/{id}/commit",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), valid NIGHTMAIL_HYGIENE_DNS setting, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, optional Content-Type application/json (or charset=utf-8) body 1..=65536 with optional consent, stored rows plus errors at most 2,097,152 bytes (larger imports pass through uncharged for streaming), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R5d w3: inbound_admin (5)
    Route {
        operation_id: "createInboundAddress",
        method: "POST",
        path: "/v1/inbound/addresses",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), no query, optional Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid CreateInboundAddress JSON without flow (publicAddress allowed only when multi-tenant without NIGHTMAIL_MX_INBOUND_REGION), and on multi-tenant the receiving host already exists in mailbox_domains (auto-enabling via DNS passes through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteInboundAddress",
        method: "DELETE",
        path: "/v1/inbound/addresses/{addressId}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID 1..=120, optional detach=true or detach=false query, no body, address has no attached rules in mail_ritual_configs (rule-attached addresses pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "setInboundAddressFlow",
        method: "PATCH",
        path: "/v1/inbound/addresses/{addressId}/flow",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID 1..=120, no query, optional If-Match (at most 32 bytes), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid strict SetInboundAddressFlow JSON with optional deliver only (endpoints, forward, rule and split omitted), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "provisionRegion",
        method: "POST",
        path: "/v1/regions/{region}/provision",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), self-hosted only (not MULTI_TENANT), valid PUBLIC_URL/ENABLE_LIVE_SES/AWS fingerprint (no AWS_RUNTIME_CREDENTIALS), ordinary bearer API key (not sender-bound or approval-backed), valid AWS region 1..=32, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict JSON confirm=true, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "sendFeedback",
        method: "POST",
        path: "/v1/feedback",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, optional Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, valid Feedback JSON object with ASCII message and optional ASCII context/requestId/operation (unknown fields ignored; non-ASCII payload or filer names pass through uncharged for NFC parity), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R6a w1: dns_hosts (5)
    Route {
        operation_id: "checkInboundDomain",
        method: "POST",
        path: "/v1/inbound/domains/{id}/check",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), NIGHTMAIL_DOH_URL set with unambiguous region/MX/link config (and PUBLIC_URL when hosted), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID 1..=120, no query, no body, DoH MX lookup preserving transition MX dual-accept including adopted claims and background domain.mx enqueue without mutating domain_claims.mx_host, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "enableInboundDomain",
        method: "POST",
        path: "/v1/inbound/domains/{id}/enable",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), NIGHTMAIL_DOH_URL set with unambiguous region/MX/link config (PUBLIC_URL when hosted; ENABLE_LIVE_SES=true, static AWS credentials and no AWS endpoint URL, FIPS or dual-stack override when self-hosted), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict EnableInboundDomain JSON (optional catchAll, optional force), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "addReceivingHost",
        method: "POST",
        path: "/v1/inbound/domains/{id}/hosts",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), NIGHTMAIL_DOH_URL set with unambiguous region/MX/link config (and PUBLIC_URL when hosted), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict AddReceivingHost JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "chooseReceivingHost",
        method: "POST",
        path: "/v1/domains/{id}/receiving-host",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), hosted only (MULTI_TENANT=true), NIGHTMAIL_DOH_URL and PUBLIC_URL set with unambiguous region/MX/link config, ordinary bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict ChooseReceivingHost JSON (host string or null, optional confirm), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createInboundSubdomain",
        method: "POST",
        path: "/v1/inbound/domains/{id}/subdomains",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), NIGHTMAIL_DOH_URL set with unambiguous region/MX/link config (and PUBLIC_URL when hosted), ordinary bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID 1..=120, no query, optional Idempotency-Key (1..=200 visible ASCII, safe JSON numbers), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict CreateInboundSubdomain JSON, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R6a w2: outbound_http (3)
    Route {
        operation_id: "createBillingTopUpLink",
        method: "POST",
        path: "/v1/billing/top-up-links",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), hosted only (MULTI_TENANT=true), STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET and PUBLIC_URL set (optional STRIPE_AUTOMATIC_TAX and STRIPE_API_BASE), ordinary unrestricted manage bearer API key (not agent-setup, sender-bound or approval-backed), no query, optional Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict JSON amountCents integer 2000..=1000000, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "testEndpoint",
        method: "POST",
        path: "/v1/endpoints/{name}/test",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), NIGHTMAIL_RS_WEBHOOKS=on, NIGHTMAIL_ROOT_SECRET and PUBLIC_URL set, ordinary unrestricted manage bearer API key (not sender-bound or approval-backed), routing-key name, no query, no body, SSRF-guarded HTTPS POST with no redirects and per-endpoint timeout breaker, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "testInboundWebhook",
        method: "POST",
        path: "/v1/inbound/webhooks/{id}/test",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), NIGHTMAIL_RS_WEBHOOKS=on, NIGHTMAIL_ROOT_SECRET and PUBLIC_URL set, ordinary unrestricted manage bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict TestInboundWebhook JSON (optional format, optional overrideUrl), SSRF-guarded HTTPS POST with no redirects, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R6a w3: aws_ses_domains (5)
    Route {
        operation_id: "configureRegionAutoValidation",
        method: "PUT",
        path: "/v1/regions/{region}/auto-validation",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), self-hosted only (not MULTI_TENANT), ENABLE_LIVE_SES=true, static AWS credentials and PUBLIC_URL set, ordinary unrestricted manage bearer API key (not sender-bound or approval-backed), valid AWS region 1..=32, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict ConfigureSesAutoValidation JSON (stream, mode, confirm=true), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createDomain",
        method: "POST",
        path: "/v1/domains",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), self-hosted only (not MULTI_TENANT; hosted PSL/regional claims pass through), ENABLE_LIVE_SES=true, static AWS credentials and DEFAULT_SES_REGION set, no link hosts configured, ordinary manage bearer API key (not sender-bound or approval-backed; domain-restricted keys whose domains omit the name pass through uncharged), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, CreateDomain JSON (name, optional region), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "deleteDomain",
        method: "DELETE",
        path: "/v1/domains/{id}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), hosted only (MULTI_TENANT=true), ENABLE_LIVE_SES=true and static AWS credentials set, ordinary manage bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, no body, detached/imported/shared-pool claims (BYO claims and pending Cloudflare SaaS link_hosts pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "configureDomainMailFrom",
        method: "POST",
        path: "/v1/domains/{id}/mail-from",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), hosted only (MULTI_TENANT=true; self-hosted passes through for PSL local DMARC), ENABLE_LIVE_SES=true, static AWS credentials and PUBLIC_URL set, ordinary manage bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict ConfigureDomainMailFrom JSON (hosted BYO passes through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "removeDomainMailFrom",
        method: "DELETE",
        path: "/v1/domains/{id}/mail-from",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), hosted only (MULTI_TENANT=true; self-hosted passes through for PSL local DMARC), ENABLE_LIVE_SES=true, static AWS credentials and PUBLIC_URL set, ordinary manage bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, no body (hosted BYO passes through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R6a w4: storage_r6a writes (3)
    Route {
        operation_id: "uploadAttachment",
        method: "POST",
        path: "/v1/attachments",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), S3_BUCKET/S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY set, ordinary send bearer API key (not sender-bound or approval-backed), no query, optional Idempotency-Key (1..=200 visible ASCII, safe JSON numbers), Content-Type application/json (or charset=utf-8), Content-Length 1..=12582912, strict AttachmentUpload JSON (base64 up to 8 MiB decoded), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "uploadTemplateAsset",
        method: "POST",
        path: "/v1/template-assets",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), S3_BUCKET/S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY set, ordinary unrestricted send/manage bearer API key (not sender-bound or approval-backed), no query, optional Idempotency-Key (1..=200 visible ASCII, safe JSON numbers), Content-Type application/json (or charset=utf-8), Content-Length 1..=12582912, strict TemplateAssetUpload JSON (base64 up to 8 MiB decoded), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "importTemplateImage",
        method: "POST",
        path: "/v1/template-assets/import",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), NIGHTMAIL_RS_PUBLIC_IMAGE_IMPORT=on, S3_BUCKET/S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY and PUBLIC_URL set, ordinary unrestricted send/manage bearer API key (not sender-bound or approval-backed), no query, optional Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict TemplateImageImport JSON (public HTTPS PNG/JPEG/GIF/WebP up to 8 MiB; own PUBLIC_URL /v1/objects links pass through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R6b w2: sns_aws_r6b writes (2)
    Route {
        operation_id: "receiveCloudFormationSnsEvent",
        method: "POST",
        path: "/v1/events/cloudformation",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), NIGHTMAIL_RS_SNS=on, hosted only (MULTI_TENANT=true), NIGHTMAIL_PLATFORM_AWS_ACCOUNT, PUBLIC_URL and valid NIGHTMAIL_BYO_V2 set, unauthenticated (no Authorization, Cookie or x-nightmail-key-hash header), no query, Content-Type application/json or text/plain (with optional charset=utf-8), Content-Length 1..=524288, valid JSON body (invalid/non-envelope JSON passes through), exact platform topic and strict AWS SNS X.509 RSA signature verification over SSRF-guarded HTTPS, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "receiveSesSnsEvent",
        method: "POST",
        path: "/v1/events/ses",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), NIGHTMAIL_RS_SNS=on, self-hosted only (MULTI_TENANT=false; hosted stays on TypeScript for Cloudflare FEEDBACK_QUEUE and edge limiters), PUBLIC_URL and valid SES_FEEDBACK_URL (if set) configured, unauthenticated (no Authorization, Cookie or x-nightmail-key-hash header), no query, Content-Type application/json or text/plain (with optional charset=utf-8), Content-Length 1..=524288, valid JSON body (invalid/non-envelope JSON passes through), strict AWS SNS X.509 RSA signature verification over SSRF-guarded HTTPS, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R6b w3: rules_domain_r6b writes (3)
    Route {
        operation_id: "verifyDomain",
        method: "POST",
        path: "/v1/domains/{id}/verify",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), hosted only (MULTI_TENANT=true; self-hosted passes through for SES GetEmailIdentity and DMARC), NIGHTMAIL_DOH_URL, canonical NIGHTMAIL_REGIONAL_SENDING and PUBLIC_URL set with canonical link/built-in settings and no installation-wide NIGHTMAIL_LINK_HOST (without NIGHTMAIL_LINK_HOST_WORKSPACES), ordinary manage bearer API key (not sender-bound or approval-backed), ID 1..=120, no query, no body, workspaces with their own Cloudflare-for-SaaS link hosts pass through uncharged, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "createRuleFromRecipe",
        method: "POST",
        path: "/v1/rules/recipes",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary unrestricted receiving-admin bearer API key (not sender-bound or approval-backed), no query, optional If-Match (<= 32 bytes), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict CreateRuleFromRecipe JSON (all 12 built-in recipes with deterministic RitualIR compilation; workspaces with uncompiled saved rules pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "updateRuleFromRecipe",
        method: "PUT",
        path: "/v1/rules/scripts/{key}/recipe",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary unrestricted receiving-admin bearer API key (not sender-bound or approval-backed), rule key 1..=63 [a-z0-9][a-z0-9-]*, no query, optional If-Match (<= 32 bytes), Content-Type application/json (or charset=utf-8), Content-Length 1..=65536, strict UpdateRuleFromRecipe JSON (all 12 built-in recipes with deterministic RitualIR compilation; workspaces with uncompiled other saved rules pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R6b w4: campaigns_sends_r6b writes (1)
    Route {
        operation_id: "simulateInboxMessage",
        method: "POST",
        path: "/v1/inboxes/{id}/simulate",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), self-hosted only (MULTI_TENANT=false), S3_BUCKET/S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY set and NIGHTMAIL_MAIL_BUCKET unset (R2-bound hosted sandboxes pass through), ordinary unrestricted mailbox-admin bearer API key (not nm_mbx_ inbox key, sender-bound or approval-backed), ID 1..=120, no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=524288, strict SimulateInboxMessage JSON (local: bucket backed by S3 plus mail_store_incoming and pg_notify nightmail_inbox; never sends external mail), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R7 w1: rules_r7 writes (3)
    Route {
        operation_id: "checkRule",
        method: "POST",
        path: "/v1/rules/check",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary unrestricted receiving-admin bearer API key (not sender-bound or approval-backed), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=524288, strict RuleCheck JSON with ASCII metadata (compiles source up to 64 KiB in the supported JS/RE2 subset against workspace endpoints/inboxes/senderLists without saving; acorn syntax errors, non-ASCII/escaped identifiers, unjudged regexes and U+0000 pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "saveRule",
        method: "PUT",
        path: "/v1/rules/scripts/{key}",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set, ordinary unrestricted receiving-admin bearer API key (not sender-bound or approval-backed), rule key 1..=63 [a-z0-9][a-z0-9-]*, no query, optional If-Match (<= 32 bytes), Content-Type application/json (or charset=utf-8), Content-Length 1..=524288, strict Rule JSON with ASCII metadata whose source compiles cleanly here (plus 422 INVALID_KEY on body/URL key mismatch; compiles exact RitualIR and saves with ETag and audit event; sources with compile diagnostics or outside the subset, non-ASCII saved recipes, configs with >= 50 other rules or > 4 MiB, and uncompilable saved rules pass through uncharged; concurrent incompatible changes return 503 DATABASE_CONFLICT), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "testRules",
        method: "POST",
        path: "/v1/rules/test",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL and NIGHTMAIL_ROOT_SECRET set with canonical link/built-in and R7 settings, ordinary unrestricted receiving-admin bearer API key (not sender-bound or approval-backed), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=1048576, strict RuleTest JSON with ASCII metadata and pasted plain single-part ASCII text/plain message up to 256 KiB (single-line headers, <= 200 header lines, optional scores and/or proposed config whose rules all compile here; plus 422 INVALID_TEST/INVALID_MIME; evaluateDecisions=true, messageId alone, non-plain MIME, and dry runs whose saved programs or proposed draft config contain a regex pass through uncharged; runs in a rolled-back transaction), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    // R7 w2: email_preview_r7 (1) and R7b: email_check_r7b (1).
    Route {
        operation_id: "previewEmail",
        method: "POST",
        path: "/v1/emails/preview",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set with canonical link/built-in settings, ordinary bearer API key with read or manage permission (not sender-bound or approval-backed), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=2097152, strict EmailPreviewInput JSON (html up to 256 KiB UTF-8 or retained non-sealed non-deferred outbound emailId with snapshot <= 1 MiB; offline html5ever + CSS + Can I Email 14-client emulation), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
    Route {
        operation_id: "checkEmail",
        method: "POST",
        path: "/v1/emails/check",
        shape: "reverse-proxy and owned modes (not NIGHTMAIL_ORIGIN_MODE=reads), PUBLIC_URL set with canonical link/built-in and R7 settings (plus canonical DISPATCH_DAILY_HEADROOM_PERCENT when hosted), ordinary bearer API key with read or manage permission (not sender-bound or approval-backed), no query, Content-Type application/json (or charset=utf-8), Content-Length 1..=2097152, strict EmailCheckInput JSON (draft with ASCII display names, no non-doctype HTML parse errors, strict ISO-8601/RFC 2822 Date header if present; non-sealed non-deferred non-campaign non-mailbox emailId with snapshot <= 1 MiB and HTML <= 256 KiB without non-doctype parse errors or Date header; or unreviewed campaignId with canonical block HTML, empty or single-listId audience without topics or risky contacts, and valid attachments; non-probation domains for HTML, and empty recent standing when not backed by a hosted shared pool; CSS expansion past 1 MiB per variant or 4 MiB total, selector need checks past 16,000,000, or matched/inline style declarations past 2,000,000 (or 16 MiB), returns 413 EMAIL_CHECK_LIMIT_EXCEEDED where TypeScript may return 200 or 500), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_matches_js_sort_and_numbers() {
        let v = json!({ "b": 1.0, "a": [true, null, "hi", -0.0], "": 2, "😀": 3 });
        assert_eq!(
            canonical_json(&v).as_deref(),
            Some("{\"a\":[true,null,\"hi\",0],\"b\":1,\"😀\":3,\"\u{e000}\":2}")
        );
        assert_eq!(
            canonical_json(&json!({ "10": 1, "2": 2 })).as_deref(),
            Some(r#"{"10":1,"2":2}"#)
        );
        assert!(canonical_json(&json!(9_007_199_254_740_992_u64)).is_none());
        assert_eq!(
            canonical_json(&json!(9_007_199_254_740_991_u64)).as_deref(),
            Some("9007199254740991")
        );
    }

    #[test]
    fn carries_secret_detects_fields_and_prefixes() {
        assert!(carries_secret(&json!({"secret": "abc"}), 0));
        assert!(carries_secret(&json!({"nested": {"token": "x"}}), 0));
        assert!(carries_secret(&json!({"value": "whsec_123"}), 0));
        assert!(carries_secret(&json!({"value": "nm_abc"}), 0));
        assert!(carries_secret(&json!({"value": "Bearer xyz"}), 0));
        assert!(!carries_secret(
            &json!({"key": "my-route", "secret": ""}),
            0
        ));
        assert!(!carries_secret(
            &json!({"id": "lst_1", "name": "Updates"}),
            0
        ));
    }

    #[test]
    fn audit_helpers_match_typescript() {
        assert_eq!(
            ip_network("203.0.113.42").as_deref(),
            Some("203.0.113.0/24")
        );
        assert_eq!(
            ip_network("::ffff:203.0.113.42").as_deref(),
            Some("203.0.113.0/24")
        );
        assert_eq!(
            ip_network("2001:0db8:0000:abcd::1").as_deref(),
            Some("2001:db8:0::/48")
        );
        assert_eq!(ip_network("unknown"), None);

        assert_eq!(
            user_agent_family(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0 Safari/537.36"
            )
            .as_deref(),
            Some("Chrome 131 on macOS")
        );
        assert_eq!(
            user_agent_family("Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Edg/131.0").as_deref(),
            Some("Edge 131 on Windows")
        );
        assert_eq!(
            user_agent_family("curl/8.7.1").as_deref(),
            Some("curl/8.7.1")
        );
        assert_eq!(user_agent_family("   "), None);

        let redacted = redact_summary(
            &json!({
                "name": "ok",
                "headerNames": ["X-Foo"],
                "headers": [{"name": "X", "value": "secret"}],
                "url": "https://example.com/hook",
                "hasSecret": true,
                "apiKey": "nm_123",
                "html": "<p>hi</p>"
            }),
            0,
        );
        assert_eq!(redacted["name"], "ok");
        assert_eq!(redacted["headerNames"], json!(["X-Foo"]));
        assert_eq!(redacted["headers"], "[redacted]");
        assert_eq!(redacted["url"], "••••hook");
        assert_eq!(redacted["hasSecret"], true);
        assert_eq!(redacted["apiKey"], "[redacted]");
        assert_eq!(redacted["html"], "[content]");
    }

    #[test]
    fn validators_match_typescript() {
        assert_eq!(js_trim("\u{0085}\t a \u{feff}\u{2028}"), "\u{0085}\t a");
        let replayed = unwrap_create_replay(
            json!({ "status": 201, "body": { "bb": 1, "a": 2, "10": 3, "2": 4 } }),
            "/v1/lists",
            StatusCode::CREATED,
        );
        assert_eq!(
            replayed.ok().map(|ok| ok.body).as_deref(),
            Some(r#"{"2":4,"10":3,"a":2,"bb":1}"#)
        );
        assert!(valid_idempotency_key("order-4821_receipt"));
        assert!(!valid_idempotency_key(""));
        assert!(!valid_idempotency_key("has space"));
        assert!(!valid_idempotency_key(&"a".repeat(201)));

        assert!(is_iso_datetime_z("2026-12-18T00:00:00Z"));
        assert!(is_iso_datetime_z("2026-12-18T00:00:00.123456Z"));
        assert!(!is_iso_datetime_z("2026-12-18T00:00:00+00:00"));
        assert!(!is_iso_datetime_z("2023-02-29T00:00:00Z"));

        assert!(is_valid_mail_address("Alice+tag@example.com"));
        assert!(is_valid_mail_address("a@sub.xn--p1ai"));
        assert!(!is_valid_mail_address(".a@example.com"));
        assert!(!is_valid_mail_address("a.@example.com"));
        assert!(!is_valid_mail_address("a..b@example.com"));
        assert!(!is_valid_mail_address("a@localhost"));

        assert!(is_ascii_sender_display_name("Acme Support"));
        assert!(!is_ascii_sender_display_name("Acme <a@b.com>"));
        assert!(!is_ascii_sender_display_name("a@b.com"));
        assert!(!is_ascii_sender_display_name("=?utf-8?Q?hi?="));
        assert!(!is_ascii_sender_display_name("Café"));

        assert_eq!(
            canonical_webhook_url("https://hooks.example.com"),
            Some((
                "https://hooks.example.com/".to_owned(),
                "hooks.example.com".to_owned()
            ))
        );
        assert_eq!(
            canonical_webhook_url("https://hooks.example.com/v1/cb?a=1"),
            Some((
                "https://hooks.example.com/v1/cb?a=1".to_owned(),
                "hooks.example.com".to_owned()
            ))
        );
        assert!(canonical_webhook_url("https://hooks.example.com:443/cb").is_none());
        assert!(canonical_webhook_url("https://HOOKS.example.com/cb").is_none());
        assert!(canonical_webhook_url("http://hooks.example.com/cb").is_none());
        assert!(canonical_webhook_url("https://1.2.3.4/cb").is_none());
        assert!(canonical_webhook_url("https://foo.internal/cb").is_none());
        assert!(canonical_webhook_url("https://hooks.example.com/a/../b").is_none());

        assert!(is_folder_role("inbox"));
        assert!(is_folder_role(&format!("fld_{}", "a".repeat(32))));
        assert!(!is_folder_role(&format!("fld_{}", "A".repeat(32))));
        assert!(!is_folder_role("custom"));
    }

    #[test]
    fn route_matching_covers_all_35_and_rejects_unowned() {
        assert_eq!(ROUTES.len(), 141);
        for route in ROUTES {
            assert!(!route.shape.contains('|'), "{}", route.operation_id);
        }
        // R5d route matching
        assert!(match_route(&Method::PUT, "/v1/rules", None).is_some());
        assert!(match_route(&Method::PUT, "/v1/rules/attachments", None).is_some());
        assert!(match_route(&Method::PUT, "/v1/rules/decisions", None).is_some());
        assert!(match_route(&Method::POST, "/v1/rules/restore", None).is_some());
        assert!(match_route(&Method::DELETE, "/v1/rules/scripts/my-rule", None).is_some());
        assert!(match_route(&Method::DELETE, "/v1/rules/scripts/Bad", None).is_none());
        assert!(match_route(&Method::PATCH, "/v1/rules/scripts/my-rule", None).is_some());
        assert!(match_route(&Method::POST, "/v1/segments/seg_1/preview", None).is_some());
        assert!(match_route(&Method::POST, "/v1/audience-query/query", None).is_some());
        assert!(match_route(&Method::POST, "/v1/audience-query/plan", None).is_some());
        assert!(match_route(&Method::POST, "/v1/contact-imports", None).is_some());
        assert!(match_route(&Method::POST, "/v1/contact-imports/imp_1/commit", None).is_some());
        assert!(match_route(&Method::POST, "/v1/inbound/addresses", None).is_some());
        assert!(match_route(&Method::DELETE, "/v1/inbound/addresses/mbx_1", None).is_some());
        assert!(
            match_route(
                &Method::DELETE,
                "/v1/inbound/addresses/mbx_1",
                Some("detach=true")
            )
            .is_some()
        );
        assert!(
            match_route(
                &Method::DELETE,
                "/v1/inbound/addresses/mbx_1",
                Some("detach=false")
            )
            .is_some()
        );
        assert!(
            match_route(
                &Method::DELETE,
                "/v1/inbound/addresses/mbx_1",
                Some("detach=1")
            )
            .is_none()
        );
        assert!(match_route(&Method::PATCH, "/v1/inbound/addresses/mbx_1/flow", None).is_some());
        assert!(match_route(&Method::POST, "/v1/regions/us-east-1/provision", None).is_some());
        assert!(match_route(&Method::POST, "/v1/regions/bad/provision", None).is_none());
        assert!(match_route(&Method::POST, "/v1/feedback", None).is_some());
        let tok32 = random_base32_lower(26).unwrap();
        assert_eq!(tok32.len(), 26);
        assert!(
            tok32
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        );
        let tok = format!("/unsubscribe/u_{}", "a".repeat(64));
        assert!(match_route(&Method::POST, &tok, None).is_some());
        assert!(match_route(&Method::POST, "/unsubscribe/bad", None).is_none());
        assert!(match_route(&Method::POST, "/v1/topics", None).is_some());
        assert!(match_route(&Method::PATCH, "/v1/api-keys/key_1", None).is_some());
        assert!(match_route(&Method::PATCH, "/v1/api-keys/mbk_1", None).is_none());
        assert!(match_route(&Method::POST, "/v1/api-keys/mbk_1/revoke", None).is_some());
        assert!(match_route(&Method::PATCH, "/v1/contacts/batch", None).is_none());
        assert!(match_route(&Method::DELETE, "/v1/inbound/webhooks/mwh_1", None).is_some());
        assert!(
            match_route(
                &Method::DELETE,
                "/v1/inbound/webhooks/mwh_1",
                Some("detach=false")
            )
            .is_some()
        );
        assert!(
            match_route(
                &Method::DELETE,
                "/v1/inbound/webhooks/mwh_1",
                Some("detach=true")
            )
            .is_none()
        );
        assert!(match_route(&Method::DELETE, "/v1/endpoints/my-hook", None).is_some());
        assert!(match_route(&Method::DELETE, "/v1/endpoints/MyHook", None).is_none());
        assert!(match_route(&Method::POST, "/v1/emails/send", None).is_none());

        // R5b route matching and shared helpers.
        assert!(match_route(&Method::PATCH, "/v1/inboxes/mbx_1/messages/msg_1", None).is_some());
        assert!(
            match_route(
                &Method::DELETE,
                "/v1/inboxes/mbx_1/messages/msg_1",
                Some("source=inbox&uid=42&permanent=true&ifModseq=9")
            )
            .is_some()
        );
        assert!(
            match_route(
                &Method::DELETE,
                "/v1/inboxes/mbx_1/messages/msg_1",
                Some("uid=0")
            )
            .is_none()
        );
        assert!(match_route(&Method::POST, "/v1/inboxes", None).is_some());
        assert!(match_route(&Method::POST, "/v1/inbox-connections", None).is_some());
        assert!(match_route(&Method::DELETE, "/v1/inbound/retired/a@example.com", None).is_some());
        assert!(
            match_route(&Method::DELETE, "/v1/inbound/retired/a%40example.com", None).is_none()
        );
        assert!(match_route(&Method::PUT, "/v1/routing", Some("dryRun=true")).is_some());
        assert!(match_route(&Method::PUT, "/v1/routing", Some("dryRun=yes")).is_none());
        assert!(match_route(&Method::POST, "/v1/routing/versions/0/restore", None).is_some());
        assert!(match_route(&Method::POST, "/v1/routing/versions/01/restore", None).is_none());
        assert!(match_route(&Method::PUT, "/v1/regions/us-east-1", None).is_some());
        assert!(match_route(&Method::PUT, "/v1/regions/US-EAST-1", None).is_none());
        assert!(match_route(&Method::DELETE, "/v1/workspaces/current/invitations", None).is_none());
        assert!(
            match_route(
                &Method::DELETE,
                "/v1/workspaces/current/invitations",
                Some("id=inv_1")
            )
            .is_some()
        );
        assert!(
            match_route(&Method::POST, "/v1/agent/device", None).is_some_and(|t| t.is_public())
        );
        assert_eq!(shown_prefix("nm_mbx_0123456789abcdef"), "nm_mbx_01234567");
        assert!(is_seq_u64("0"));
        assert!(is_seq_u64("123456789012345678"));
        assert!(!is_seq_u64("01"));
        assert!(!is_seq_u64("1234567890123456789"));
        assert_eq!(
            mcp_client_config_json(
                "generic",
                "https://nightmail.dev/mcp",
                McpAuth::KeyEnv {
                    key: "nm_x",
                    env: "NIGHTMAIL_API_KEY"
                }
            )
            .unwrap(),
            r#"{"url":"https://nightmail.dev/mcp","headers":{"Authorization":"Bearer ${NIGHTMAIL_API_KEY}"}}"#
        );
        assert_eq!(
            mcp_client_config_json(
                "cursor",
                "https://nightmail.dev/mcp",
                McpAuth::Bearer("nm_mbx_1")
            )
            .unwrap(),
            r#"{"mcpServers":{"nightmail":{"url":"https://nightmail.dev/mcp","headers":{"Authorization":"Bearer nm_mbx_1"}}}}"#
        );
        assert!(parse_metadata_json(&json!({"__proto__": 1}), 4096).is_none());
        assert_eq!(
            parse_metadata_json(&json!({"b": 1.0, "a": "ok"}), 4096).as_deref(),
            Some(r#"{"a":"ok","b":1}"#)
        );
    }

    #[test]
    fn r6a_writes_require_explicit_external_config_and_defer_unconfigured() {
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
        let root = "0123456789abcdef0123456789abcdef0123456789abcdef";
        let hosted_minimal = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("MULTI_TENANT", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("NIGHTMAIL_ROOT_SECRET", root),
            ("ENABLE_LIVE_SES", "true"),
        ]);
        let cases = [
            (Method::POST, "/v1/inbound/domains/dom_1/check"),
            (Method::POST, "/v1/inbound/domains/dom_1/enable"),
            (Method::POST, "/v1/inbound/domains/dom_1/hosts"),
            (Method::POST, "/v1/domains/dom_1/receiving-host"),
            (Method::POST, "/v1/inbound/domains/dom_1/subdomains"),
            (Method::POST, "/v1/billing/top-up-links"),
            (Method::POST, "/v1/endpoints/ops-alert/test"),
            (Method::POST, "/v1/inbound/webhooks/mwh_1/test"),
            (Method::PUT, "/v1/regions/us-east-2/auto-validation"),
            (Method::POST, "/v1/domains"),
            (Method::DELETE, "/v1/domains/dom_1"),
            (Method::POST, "/v1/domains/dom_1/mail-from"),
            (Method::DELETE, "/v1/domains/dom_1/mail-from"),
            (Method::POST, "/v1/attachments"),
            (Method::POST, "/v1/template-assets"),
            (Method::POST, "/v1/template-assets/import"),
        ];
        for (method, path) in cases {
            let target = match_route(&method, path, None).expect(path);
            assert!(
                !target.supported_by(&unconfigured),
                "unconfigured {method} {path}"
            );
            assert!(
                !target.supported_by(&hosted_minimal),
                "hosted_minimal {method} {path}"
            );
        }
        assert_eq!(
            match_route(&Method::POST, "/v1/attachments", None)
                .unwrap()
                .max_body(),
            MAX_ATTACHMENT_JSON_BODY
        );
        assert_eq!(
            match_route(&Method::POST, "/v1/template-assets", None)
                .unwrap()
                .max_body(),
            MAX_ATTACHMENT_JSON_BODY
        );
        assert_eq!(
            match_route(&Method::POST, "/v1/billing/top-up-links", None)
                .unwrap()
                .max_body(),
            MAX_BODY
        );
        let self_hosted_ses = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("PUBLIC_URL", "https://mail.example"),
            ("ENABLE_LIVE_SES", "true"),
            ("DEFAULT_SES_REGION", "us-east-1"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            (
                "AWS_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
            ("NIGHTMAIL_DOH_URL", "default"),
        ]);
        for (method, path) in [
            (Method::POST, "/v1/domains/dom_1/mail-from"),
            (Method::DELETE, "/v1/domains/dom_1/mail-from"),
        ] {
            assert!(
                !match_route(&method, path, None)
                    .unwrap()
                    .supported_by(&self_hosted_ses),
                "self-hosted mail-from deferred {method} {path}"
            );
        }
        let default_endpoints = aws_ses_domains::Endpoints {
            configured: false,
            variant: false,
        };
        let configured_endpoint = aws_ses_domains::Endpoints {
            configured: true,
            variant: false,
        };
        let variant_endpoint = aws_ses_domains::Endpoints {
            configured: false,
            variant: true,
        };
        assert!(enable_inbound_supported(
            &self_hosted_ses,
            default_endpoints
        ));
        assert!(!enable_inbound_supported(
            &self_hosted_ses,
            configured_endpoint
        ));
        assert!(!enable_inbound_supported(
            &self_hosted_ses,
            variant_endpoint
        ));
        let hosted_doh = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("MULTI_TENANT", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("NIGHTMAIL_DOH_URL", "default"),
        ]);
        assert!(enable_inbound_supported(
            &hosted_doh,
            aws_ses_domains::Endpoints {
                configured: true,
                variant: true,
            }
        ));
        assert!(match_route(&Method::POST, "/v1/endpoints/Bad/test", None).is_none());
        assert!(match_route(&Method::PUT, "/v1/regions/BAD/auto-validation", None).is_none());
    }

    #[test]
    fn r6b_writes_require_explicit_config_and_defer_unconfigured() {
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
        let all_cases = [
            (Method::POST, "/v1/events/cloudformation", true),
            (Method::POST, "/v1/events/ses", true),
            (Method::POST, "/v1/domains/dom_1/verify", true),
            (Method::POST, "/v1/rules/recipes", false),
            (Method::PUT, "/v1/rules/scripts/my-rule/recipe", false),
            (Method::POST, "/v1/inboxes/mbx_1/simulate", true),
        ];
        for (method, path, external_io) in all_cases {
            let target = match_route(&method, path, None).expect(path);
            assert!(
                !target.supported_by(&unconfigured),
                "unconfigured {method} {path}"
            );
            if external_io {
                assert!(
                    !target.supported_by(&hosted_minimal),
                    "hosted_minimal {method} {path}"
                );
            }
        }
        assert!(
            match_route(&Method::POST, "/v1/events/ses", None)
                .unwrap()
                .is_public()
        );
        assert_eq!(
            match_route(&Method::POST, "/v1/events/ses", None)
                .unwrap()
                .body_mode(),
            BodyMode::SnsJson
        );
        assert_eq!(
            match_route(&Method::POST, "/v1/events/cloudformation", None)
                .unwrap()
                .max_body(),
            MAX_SNS_BODY
        );
        assert_eq!(
            match_route(&Method::POST, "/v1/inboxes/mbx_1/simulate", None)
                .unwrap()
                .max_body(),
            MAX_SIMULATE_BODY
        );
        assert!(match_route(&Method::PUT, "/v1/rules/scripts/Bad/recipe", None).is_none());
        assert!(
            match_route(&Method::POST, "/v1/rules/recipes", None)
                .unwrap()
                .accepts_if_match()
        );
        assert!(
            match_route(&Method::PUT, "/v1/rules/scripts/r-1/recipe", None)
                .unwrap()
                .accepts_if_match()
        );
        let self_hosted_dns = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("PUBLIC_URL", "https://mail.example"),
            ("NIGHTMAIL_DOH_URL", "https://dns.example/dns-query"),
            ("NIGHTMAIL_REGIONAL_SENDING", "false"),
            ("ENABLE_LIVE_SES", "true"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            (
                "AWS_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
        ]);
        assert!(
            !match_route(&Method::POST, "/v1/domains/dom_1/verify", None)
                .unwrap()
                .supported_by(&self_hosted_dns)
        );
    }

    #[test]
    fn r7_writes_require_explicit_config_and_defer_unconfigured() {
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
        let minimal = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            (
                "NIGHTMAIL_ROOT_SECRET",
                "0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
        ]);
        for (method, path, cap) in [
            (Method::POST, "/v1/rules/check", MAX_RULE_SOURCE_BODY),
            (
                Method::PUT,
                "/v1/rules/scripts/my-rule",
                MAX_RULE_SOURCE_BODY,
            ),
            (Method::POST, "/v1/rules/test", MAX_RULE_TEST_BODY),
            (Method::POST, "/v1/emails/preview", MAX_EMAIL_PREVIEW_BODY),
        ] {
            let target = match_route(&method, path, None).expect(path);
            assert!(!target.supported_by(&unconfigured), "unconfigured {path}");
            assert!(target.supported_by(&minimal), "minimal {path}");
            assert_eq!(target.max_body(), cap, "{path}");
        }
        assert!(
            match_route(&Method::PUT, "/v1/rules/scripts/r-1", None)
                .unwrap()
                .accepts_if_match()
        );
        assert!(
            !match_route(&Method::POST, "/v1/rules/check", None)
                .unwrap()
                .accepts_if_match()
        );
        assert!(match_route(&Method::PUT, "/v1/rules/scripts/Bad", None).is_none());
        let check = match_route(&Method::POST, "/v1/emails/check", None).expect("checkEmail");
        assert!(
            !check.supported_by(&unconfigured),
            "unconfigured checkEmail"
        );
        assert!(check.supported_by(&minimal), "minimal checkEmail");
        assert_eq!(check.max_body(), MAX_EMAIL_PREVIEW_BODY);
        assert!(match_route(&Method::POST, "/v1/emails/check", Some("x=1")).is_none());
        let bad_r7 = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("JEV_MESSAGE_LIMIT_BYTES", "not-a-number"),
        ]);
        assert!(!check.supported_by(&bad_r7));
        let hosted_bad_headroom = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("MULTI_TENANT", "true"),
            ("DISPATCH_DAILY_HEADROOM_PERCENT", "bad"),
        ]);
        assert!(!check.supported_by(&hosted_bad_headroom));
        let no_root = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("PUBLIC_URL", "https://nightmail.dev"),
        ]);
        assert!(
            !match_route(&Method::POST, "/v1/rules/test", None)
                .unwrap()
                .supported_by(&no_root)
        );
    }
}
