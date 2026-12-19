//! R6a `w2`: outbound HTTP writes (`createBillingTopUpLink`, `testEndpoint`, `testInboundWebhook`).
//!
//! Each route talks to another server (Stripe, or a customer's webhook, Slack or Discord URL), so no transaction is
//! ever open while a request is on the wire: every database step is its own committed statement or short transaction,
//! as in `api/src/billing/stripe/client.ts`, `api/src/webhooks/endpoints.ts` and `api/src/mailbox/inbound/webhook.ts`.
//!
//! What is left to TypeScript, decided before the key is charged: a top-up whose `amountCents` is not an integer
//! literal in range, a test whose `overrideUrl` is not already in its normalized spelling, and a webhook whose stored
//! URL the gate statement cannot prove normalized.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{Json, ToSql, Type};
use uuid::Uuid;

use crate::auth;
use crate::clock;
use crate::config::{Owned, StripeConfig};
use crate::db::{Database, Statement, WriteTx, column};
use crate::emails::Read;
use crate::outbound::{self, HttpRequest, OutboundError, Trust};
use crate::reads::not_found;
use crate::reads::webhook_crypto::{hmac_sha256_b64, webhook_secret};
use crate::reads::webhooks_endpoints::missing_endpoint;
use crate::respond::{
    CONFIGURATION_WRITE, CONFIGURATION_WRITE_WORKSPACE, Failure, PERSON_ADMIN,
    PERSON_ADMIN_WORKSPACE,
};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, ClaimOutcome, IdempotencyScope, OutboundHttpTarget,
    WriteOk, authenticate, authenticate_gated, begin_tx, canonical_json, canonical_webhook_url,
    claim_idempotency, complete_create_idempotency, complete_direct_idempotency,
    create_middleware_hash, finish_write, is_own_webhook_host, js_trim, map_db_error, new_id,
    unwrap_create_replay, valid_idempotency_key, webhook_self_url_refusal,
};

/// api/src/billing/stripe/client.ts STRIPE_API_VERSION.
const STRIPE_API_VERSION: &str = "2026-10-28.endive";
const STRIPE_TIMEOUT: Duration = Duration::from_secs(20);
const STRIPE_MAX_RESPONSE_BYTES: usize = 256 * 1024;
const STRIPE_ATTEMPTS: u64 = 3;

/// api/src/billing/rates.ts CREDIT and BILLING_LIMITS, and api/src/billing/money.ts UC_PER_CENT.
const MIN_TOP_UP_CENTS: i64 = 2_000;
const MAX_TOP_UP_CENTS: i64 = 1_000_000;
const BANK_MIN_TOP_UP_CENTS: i64 = 10_000;
const FIRST_TOP_UP_MAX_CENTS: i64 = 50_000;
const UC_PER_CENT: i64 = 1_000_000;
const CHECKOUT_LIFETIME_SECONDS: i64 = 23 * 3600;

/// api/src/mailbox/inbound/webhook.ts POST_LIMIT.
const POST_LIMIT: usize = 512 * 1024;
/// api/src/webhooks/crypto.ts hookTimeouts and api/src/rituals/retry.ts ORIGIN_TLS_HOLD_MS.
const BREAKER_CAPACITY: usize = 1024;
const BREAKER_BASE_HOLD_MS: i64 = 30_000;
const ORIGIN_TLS_HOLD_MS: i64 = 900_000;
const RETRY_AFTER_MAX_MS: f64 = 604_800_000.0;
const CHAT_TIMEOUT_SECONDS: i32 = 5;
const CREDIT_PRODUCT_CACHE: usize = 16;

// ---------- statements ----------

/// Both tests' key. `$4` the endpoint's name (`$5` true) or the webhook's ID (`$5` false); `$6` whether the request
/// carries an override URL. A test of a webhook's stored URL is this server's only when that URL is provably already
/// in the spelling `new URL(url).toString()` returns: a strict subset of `writes::canonical_webhook_url`. Any other
/// stored URL is TypeScript's to normalize or refuse, before the key is charged.
static GATE_TEST: Statement = crate::reads::read_statement_gated!(
    "write_w2e_gate_test",
    crate::reads::auth_params!(Type::TEXT, Type::BOOL, Type::BOOL),
    r"$6::bool OR NOT EXISTS (
  SELECT 1 FROM mailbox_webhooks e
  WHERE e.workspace_id = credential.workspace_id AND e.type = 'webhook' AND e.url IS NOT NULL
    AND CASE WHEN $5::bool THEN e.key = $4::text ELSE e.id = $4::text END
    AND NOT (octet_length(e.url) <= 2048
      AND e.url ~ '^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?([.][a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[1-9][0-9]{0,3})?/[A-Za-z0-9._~%/!$&()*+,;=:@-]*([?][A-Za-z0-9._~%/!$&()*+,;=:@?-]*)?$'
      AND e.url !~ '^https://([a-z0-9.-]*[.])?xn--'
      AND e.url !~ '^https://[a-z0-9.-]*[.]([0-9]+|0x[a-z0-9-]*|localhost|local|internal|invalid|test|home|lan|arpa)(:[0-9]+)?/'
      AND e.url !~ '^https://[a-z0-9.-]+:443/'
      AND split_part(substr(e.url, 9), '?', 1) !~ '//'
      AND split_part(substr(e.url, 9), '?', 1) !~* '/([.]|%2e)([.]|%2e)?(/|$)'))",
    "SELECT true AS gated"
);

/// client.ts lockAccount, first: the account row, made on first use.
static ACCOUNT_ENSURE: Statement = Statement::write(
    "write_w2e_account_ensure",
    &[Type::TEXT],
    "INSERT INTO billing_accounts(workspace_id) VALUES ($1) ON CONFLICT DO NOTHING",
);

/// client.ts lockAccount, second: the money lock every attempt of the workspace waits on.
static ACCOUNT_LOCK: Statement = Statement::write(
    "write_w2e_account_lock",
    &[Type::TEXT],
    "SELECT 1 AS locked FROM billing_accounts WHERE workspace_id = $1 FOR UPDATE",
);

/// client.ts openAttempt: counted after the lock, in a statement of its own.
static ATTEMPT_COUNTS: Statement = Statement::write(
    "write_w2e_attempt_counts",
    &[Type::TEXT],
    "SELECT \
     (SELECT count(*) FROM billing_payment_attempts p WHERE p.workspace_id = a.workspace_id AND p.kind <> 'recharge' \
        AND p.created_at > now() - interval '1 hour')::int AS hour, \
     (SELECT count(*) FROM billing_payment_attempts p WHERE p.workspace_id = a.workspace_id AND p.kind <> 'recharge' \
        AND p.status = 'failed' AND p.created_at > now() - interval '1 day')::int AS failed, \
     EXISTS (SELECT FROM billing_payment_attempts p WHERE p.workspace_id = a.workspace_id AND p.status = 'succeeded' \
        AND p.amount_uc > 0) AS funded \
     FROM billing_accounts a WHERE a.workspace_id = $1",
);

/// client.ts insertAttempt for a checkout: no saved card and no product recorded. `$3` micro-cents, `$4` the
/// attempt's own idempotency key, `$5` who asked.
static ATTEMPT_INSERT: Statement = Statement::write(
    "write_w2e_attempt_insert",
    &[Type::TEXT, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT],
    "INSERT INTO billing_payment_attempts(id, workspace_id, kind, status, amount_uc, idempotency_key, created_by, \
     stripe_credit_product, card_brand, card_last4, card_fingerprint) \
     VALUES ($1, $2, 'checkout', 'created', $3, $4, $5, NULL, NULL, NULL, NULL)",
);

/// client.ts lockAttempt: the attempt, after its account (the money lock order).
static ATTEMPT_LOCK: Statement = Statement::write(
    "write_w2e_attempt_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT status FROM billing_payment_attempts WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
);

/// client.ts failAttempt(…, 'credit_product_unavailable', …, 'canceled', false): an open checkout closes without credit.
static ATTEMPT_CANCEL: Statement = Statement::write(
    "write_w2e_attempt_cancel",
    &[Type::TEXT, Type::TEXT],
    "UPDATE billing_payment_attempts SET status = 'canceled', failure_code = 'credit_product_unavailable', \
     failure_message = 'The credit product is unavailable.', settled_at = now(), updated_at = now() \
     WHERE id = $1 AND workspace_id = $2 AND status IN ('created', 'pending', 'requires_action')",
);

/// client.ts createRefused: a create Stripe refused fails the attempt. `$3` its reason, `$4` Stripe's message.
static ATTEMPT_REFUSE: Statement = Statement::write(
    "write_w2e_attempt_refuse",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE billing_payment_attempts SET status = 'failed', failure_code = $3, failure_message = $4, \
     settled_at = now(), updated_at = now() WHERE id = $1 AND workspace_id = $2 AND status = 'created'",
);

/// client.ts startCheckout: the session Stripe answered with. `$5` its expiry in epoch seconds.
static ATTEMPT_PENDING: Statement = Statement::write(
    "write_w2e_attempt_pending",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::FLOAT8],
    "UPDATE billing_payment_attempts SET status = 'pending', stripe_checkout_session = $3, checkout_url = $4, \
     expires_at = to_timestamp($5::float8), updated_at = now() WHERE id = $1 AND workspace_id = $2 AND status = 'created'",
);

/// client.ts ensureCustomer: the stored customer and the name a new one takes.
static CUSTOMER_READ: Statement = Statement::write(
    "write_w2e_customer_read",
    &[Type::TEXT],
    "SELECT (SELECT stripe_customer FROM billing_accounts WHERE workspace_id = $1) AS customer, \
     (SELECT name FROM workspaces WHERE id = $1) AS name",
);

/// client.ts ensureCustomer: only the first customer stored is ever used.
static CUSTOMER_STORE: Statement = Statement::write(
    "write_w2e_customer_store",
    &[Type::TEXT, Type::TEXT],
    "INSERT INTO billing_accounts(workspace_id, stripe_customer) VALUES ($1, $2) \
     ON CONFLICT (workspace_id) DO UPDATE SET stripe_customer = excluded.stripe_customer, updated_at = now() \
     WHERE billing_accounts.stripe_customer IS NULL RETURNING stripe_customer",
);

/// client.ts ensureCustomer: the customer another request stored first.
static CUSTOMER_CURRENT: Statement = Statement::write(
    "write_w2e_customer_current",
    &[Type::TEXT],
    "SELECT stripe_customer FROM billing_accounts WHERE workspace_id = $1",
);

/// api/src/core/idempotency.ts release: frees a claim that has no result.
static IDEMPOTENCY_RELEASE: Statement = Statement::write(
    "write_w2e_idempotency_release",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 \
     AND request_key = $4 AND result IS NULL",
);

/// What a test needs of an endpoint row. `$1` the workspace, `$2` what the filter names.
macro_rules! hook_select {
    ($filter:literal) => {
        concat!(
            "SELECT e.id, e.type AS kind, e.url, e.name, e.format, e.include, \
             e.timeout_seconds::int4 AS timeout_seconds, e.paused, e.reconfirm, e.encrypted_secret, \
             e.encrypted_headers, e.encrypted_target FROM mailbox_webhooks e WHERE e.workspace_id = $1 AND ",
            $filter
        )
    };
}

/// testEndpoint's row: the endpoint of any type by its name.
static ENDPOINT_BY_NAME: Statement = Statement::write(
    "write_w2e_endpoint_by_name",
    &[Type::TEXT, Type::TEXT],
    hook_select!("e.key = $2"),
);

/// endpoints.ts getWebhook: a webhook endpoint by its ID.
static WEBHOOK_BY_ID: Statement = Statement::write(
    "write_w2e_webhook_by_id",
    &[Type::TEXT, Type::TEXT],
    hook_select!("e.id = $2 AND e.type = 'webhook'"),
);

/// endpoints.ts debit(…, 'endpoint-test:<id>', 10, 'hour', …). No row when the hour is spent.
static ENDPOINT_TEST_DEBIT: Statement = Statement::write(
    "write_w2e_endpoint_test_debit",
    &[Type::TEXT, Type::TEXT],
    "INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used) \
     VALUES ($1, $2, date_trunc('hour', now()), 1) \
     ON CONFLICT (workspace_id, key_id) DO UPDATE SET \
     used = CASE WHEN b.window_start = excluded.window_start THEN b.used + 1 ELSE 1 END, \
     window_start = excluded.window_start \
     WHERE b.window_start <> excluded.window_start OR b.used < 10 RETURNING 1 AS charged",
);

/// api/src/core/jobs.ts chargeManualDelivery for one post. No row when it does not fit the hour.
static MANUAL_DELIVERY_CHARGE: Statement = Statement::write(
    "write_w2e_manual_delivery_charge",
    &[Type::TEXT],
    "INSERT INTO mailbox_manual_delivery_budget AS b VALUES ($1, date_trunc('hour', now()), 1) \
     ON CONFLICT (workspace_id) DO UPDATE SET hour = excluded.hour, \
     used = CASE WHEN b.hour = excluded.hour THEN b.used ELSE 0 END + excluded.used \
     WHERE (CASE WHEN b.hour = excluded.hour THEN b.used ELSE 0 END) + excluded.used <= 1000 \
     RETURNING used",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GATE_TEST,
        &ACCOUNT_ENSURE,
        &ACCOUNT_LOCK,
        &ATTEMPT_COUNTS,
        &ATTEMPT_INSERT,
        &ATTEMPT_LOCK,
        &ATTEMPT_CANCEL,
        &ATTEMPT_REFUSE,
        &ATTEMPT_PENDING,
        &CUSTOMER_READ,
        &CUSTOMER_STORE,
        &CUSTOMER_CURRENT,
        &IDEMPOTENCY_RELEASE,
        &ENDPOINT_BY_NAME,
        &WEBHOOK_BY_ID,
        &ENDPOINT_TEST_DEBIT,
        &MANUAL_DELIVERY_CHARGE,
    ]
}

// ---------- commands ----------

/// A value that never reaches a log line: an Idempotency-Key, or a URL a caller chose.
pub(crate) struct Redacted(String);

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// endpoints.ts storedFormat: `nightmail` and its earlier name `bane` are one format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Bane,
    Inbound,
}

/// A test's `overrideUrl`, already in its normalized spelling, and its host.
#[derive(Debug)]
pub(crate) struct OverrideUrl {
    url: Redacted,
    host: Redacted,
}

#[derive(Debug)]
pub(crate) enum Command {
    TopUp {
        amount_cents: i64,
        /// The parsed request body, for the Idempotency-Key's request hash.
        body: Value,
        idempotency_key: Option<Redacted>,
    },
    TestEndpoint {
        name: String,
    },
    TestInboundWebhook {
        id: String,
        format: Option<Format>,
        override_url: Option<OverrideUrl>,
    },
}

pub(crate) fn prepare(
    target: OutboundHttpTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    _settings: &Owned,
) -> Option<Command> {
    parse(target, body, idempotency_key)
}

/// The request as a command, or nothing when TypeScript answers it: a body the route's schema refuses or coerces,
/// and an override URL that `new URL` would respell.
fn parse(
    target: OutboundHttpTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
) -> Option<Command> {
    match target {
        OutboundHttpTarget::CreateBillingTopUpLink => {
            let value: Value = serde_json::from_slice(body).ok()?;
            let object = value.as_object()?;
            if object.len() != 1 {
                return None;
            }
            let amount_cents = object.get("amountCents")?.as_i64()?;
            if !(MIN_TOP_UP_CENTS..=MAX_TOP_UP_CENTS).contains(&amount_cents) {
                return None;
            }
            let idempotency_key = match idempotency_key {
                Some(key) => {
                    if !valid_idempotency_key(key) {
                        return None;
                    }
                    canonical_json(&value)?;
                    Some(Redacted(key.to_owned()))
                }
                None => None,
            };
            Some(Command::TopUp {
                amount_cents,
                body: value,
                idempotency_key,
            })
        }
        OutboundHttpTarget::TestEndpoint(name) => {
            body.is_empty().then_some(Command::TestEndpoint { name })
        }
        OutboundHttpTarget::TestInboundWebhook(id) => {
            let value: Value = serde_json::from_slice(body).ok()?;
            let object = value.as_object()?;
            let mut format = None;
            let mut override_url = None;
            for (name, item) in object {
                match name.as_str() {
                    "format" => {
                        format = Some(match item.as_str()? {
                            "nightmail" | "bane" => Format::Bane,
                            "inbound" => Format::Inbound,
                            _ => return None,
                        });
                    }
                    "overrideUrl" => {
                        let (url, host) = canonical_webhook_url(item.as_str()?)?;
                        override_url = Some(OverrideUrl {
                            url: Redacted(url),
                            host: Redacted(host),
                        });
                    }
                    _ => return None,
                }
            }
            Some(Command::TestInboundWebhook {
                id,
                format,
                override_url,
            })
        }
    }
}

// ---------- execution ----------

/// Runs `$work` in one write transaction: committed when it succeeds, rolled back when it refuses. The
/// connection returns to the pool only after a clean commit or rollback.
macro_rules! within_tx {
    ($db:expr, |$tx:ident| $work:expr) => {{
        let (mut conn, deadline) = begin_tx($db).await?;
        let mut $tx = conn.transaction(deadline).await?;
        let ran: Result<_, Failure> = $work.await;
        match ran {
            Ok(done) => {
                $tx.commit().await?;
                conn.recycle();
                Ok(done)
            }
            Err(failure) => {
                if $tx.rollback().await {
                    conn.recycle();
                }
                Err(failure)
            }
        }
    }};
}

/// Authenticates the key (a sender's or an approval's is TypeScript's, uncharged) and runs the command. A test of a
/// stored URL this server cannot prove normalized is TypeScript's too, decided with the key before it is charged.
/// None of the three routes writes an audit event.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    path: &str,
    cmd: Command,
    _audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let authenticated = match &cmd {
        Command::TopUp { .. } => authenticate(db, settings, key_hash).await,
        Command::TestEndpoint { name } => {
            let gate: [&(dyn ToSql + Sync); 3] = [name, &true, &false];
            authenticate_gated(db, settings, key_hash, &GATE_TEST, &gate).await
        }
        Command::TestInboundWebhook {
            id, override_url, ..
        } => {
            let has_override = override_url.is_some();
            let gate: [&(dyn ToSql + Sync); 3] = [id, &false, &has_override];
            authenticate_gated(db, settings, key_hash, &GATE_TEST, &gate).await
        }
    };
    let key = match authenticated {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    let ran = perform(db, settings, &key, path, &cmd).await;
    finish_write(
        Some(key.row.workspace_id.clone()),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}

async fn perform(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    cmd: &Command,
) -> Result<WriteOk, Failure> {
    match cmd {
        Command::TopUp {
            amount_cents,
            body,
            idempotency_key,
        } => {
            let request_key = idempotency_key.as_ref().map(|key| key.0.as_str());
            top_up(db, settings, key, path, *amount_cents, body, request_key).await
        }
        Command::TestEndpoint { name } => test_endpoint(db, settings, key, name).await,
        Command::TestInboundWebhook {
            id,
            format,
            override_url,
        } => test_inbound_webhook(db, settings, key, id, *format, override_url.as_ref()).await,
    }
}

/// An ApiError TypeScript throws on purpose. A 5xx one is known: no error line is written for it.
fn api_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Failure {
    if status.is_server_error() {
        Failure::known(status, code, message)
    } else {
        Failure::new(status, code, message)
    }
}

/// An ApiError marked retryable, with no Retry-After.
fn retryable(status: StatusCode, code: &'static str, message: impl Into<String>) -> Failure {
    let mut failure = api_error(status, code, message);
    failure.retryable = true;
    failure
}

/// What the gate statement held true before the key was charged no longer holds: the row changed in between.
fn stored_url_conflict() -> Failure {
    retryable(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
}

/// `JSON.stringify` of a string.
fn quoted(text: &str) -> String {
    Value::String(text.to_owned()).to_string()
}

/// `String.prototype.slice(0, max)` in UTF-16 units. A pair cut in half is a lone surrogate there, which no Rust
/// string holds: U+FFFD stands in for it, as it does once the text is encoded.
fn js_prefix(text: &str, max_units: usize) -> String {
    let mut out = String::new();
    let mut units = 0;
    for ch in text.chars() {
        let width = ch.len_utf16();
        if units + width > max_units {
            if units < max_units {
                out.push('\u{fffd}');
            }
            break;
        }
        units += width;
        out.push(ch);
    }
    out
}

/// JavaScript's `\s`.
fn js_space(ch: char) -> bool {
    (ch.is_whitespace() && ch != '\u{85}') || ch == '\u{feff}'
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------- POST /v1/billing/top-up-links ----------

/// The middleware order of api/src/app.ts: a domain-restricted key and an agent-setup key are refused before the
/// Idempotency-Key is claimed; the handler's own refusals (billingActor) come after and release the claim.
async fn top_up(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    amount_cents: i64,
    body: &Value,
    idempotency_key: Option<&str>,
) -> Result<WriteOk, Failure> {
    auth::require_unrestricted(&key.row, "Billing needs", &PERSON_ADMIN_WORKSPACE)?;
    auth::require_not_agent_setup_billing(&key.row)?;
    let Some(request_key) = idempotency_key else {
        billing_manager(settings, key)?;
        let mut wrote = false;
        return checkout(db, settings, key, amount_cents, &mut wrote)
            .await
            .map(created);
    };
    let scope = IdempotencyScope {
        workspace_id: &key.row.workspace_id,
        actor_key_id: &key.id,
        path,
        key: request_key,
    };
    let hash = create_middleware_hash(body, &key.row).ok_or_else(Failure::internal)?;
    let claimed: Result<ClaimOutcome, Failure> =
        within_tx!(db, |tx| claim_top_up(&mut tx, settings, key, &scope, &hash));
    if let ClaimOutcome::Replayed(stored) = claimed? {
        return unwrap_create_replay(stored, path, StatusCode::CREATED);
    }
    let mut wrote = false;
    match checkout(db, settings, key, amount_cents, &mut wrote).await {
        Ok(answer) => {
            let stored: Result<(), Failure> = within_tx!(db, |tx| complete_create_idempotency(
                &mut tx,
                &scope,
                StatusCode::CREATED,
                &answer
            ));
            stored?;
            Ok(created(answer))
        }
        Err(failure) => {
            settle(db, &scope, failure.status, wrote).await?;
            Err(failure)
        }
    }
}

fn created(body: String) -> WriteOk {
    WriteOk::json(body).with_status(StatusCode::CREATED)
}

/// api/src/billing/routes.ts billingActor(c, 'manage'), after the middleware's checks.
fn billing_manager(settings: &Owned, key: &AuthenticatedKey) -> Result<(), Failure> {
    if !settings.multi_tenant {
        return Err(not_found("Endpoint"));
    }
    auth::require_manage(&key.row, &PERSON_ADMIN)
}

/// Claims the key, then runs the handler's refusals. A refusal rolls the claim back with it, which is what
/// idempotentCreates' release does for a handler that refused before it wrote.
async fn claim_top_up(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    scope: &IdempotencyScope<'_>,
    hash: &str,
) -> Result<ClaimOutcome, Failure> {
    let outcome = claim_idempotency(tx, scope, hash).await?;
    if matches!(outcome, ClaimOutcome::Owned) {
        billing_manager(settings, key)?;
    }
    Ok(outcome)
}

/// api/src/core/idempotency.ts settle: a refusal, or a failure before any write, frees the key for a retry; a 5xx
/// after a write may follow a commit, so the key keeps an unknown outcome and a retry never pays twice.
async fn settle(
    db: &Database,
    scope: &IdempotencyScope<'_>,
    status: StatusCode,
    wrote: bool,
) -> Result<(), Failure> {
    if status.as_u16() < 500 || !wrote {
        db.query(
            &IDEMPOTENCY_RELEASE,
            &[
                &scope.workspace_id,
                &scope.actor_key_id,
                &scope.path,
                &scope.key,
            ],
        )
        .await?;
        return Ok(());
    }
    let unknown = json!({ "status": status.as_u16(), "unknown": true });
    within_tx!(db, |tx| complete_direct_idempotency(
        &mut tx, scope, &unknown
    ))
}

/// client.ts createCheckoutTopUp: the attempt, committed; then Stripe, with no transaction open; then the answer
/// recorded by guarded updates. The 201 body.
async fn checkout(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    amount_cents: i64,
    wrote: &mut bool,
) -> Result<String, Failure> {
    let cfg = settings.stripe.as_ref().ok_or_else(Failure::internal)?;
    let public_url = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let workspace = key.row.workspace_id.as_str();
    *wrote = true;
    let attempt_id = open_attempt(db, workspace, &key.id, amount_cents).await?;
    let Ok(product) = credit_product(cfg).await else {
        // No Checkout request was sent. A catalog outage is not a failed customer payment.
        cancel_attempt(db, workspace, &attempt_id).await?;
        return Err(retryable(
            StatusCode::BAD_GATEWAY,
            "BILLING_PROVIDER_ERROR",
            "The credit product is unavailable. Try again or contact support.",
        ));
    };
    let started = start_checkout(
        db,
        cfg,
        public_url,
        workspace,
        &attempt_id,
        amount_cents,
        product,
    )
    .await;
    match started {
        Ok(answer) => Ok(answer),
        Err(Refusal::Other(failure)) => Err(failure),
        Err(Refusal::Stripe(error)) => {
            // A create Stripe refused fails the attempt; an unanswered one stays created for reconciliation.
            if !error.uncertain() {
                let code = js_prefix(error.reason(), 100);
                db.query(
                    &ATTEMPT_REFUSE,
                    &[&attempt_id, &workspace, &code, &error.message],
                )
                .await?;
            }
            Err(provider_error(&error))
        }
    }
}

/// client.ts providerError.
fn provider_error(error: &StripeError) -> Failure {
    if error.uncertain() {
        retryable(
            StatusCode::SERVICE_UNAVAILABLE,
            "BILLING_PROVIDER_UNAVAILABLE",
            "Stripe did not answer. Try again in a minute.",
        )
    } else {
        api_error(
            StatusCode::BAD_GATEWAY,
            "BILLING_PROVIDER_ERROR",
            "Stripe refused the request. Try again or contact support.",
        )
    }
}

async fn open_attempt(
    db: &Database,
    workspace: &str,
    key_id: &str,
    amount_cents: i64,
) -> Result<String, Failure> {
    within_tx!(db, |tx| open_attempt_in(
        &mut tx,
        workspace,
        key_id,
        amount_cents
    ))
}

/// client.ts openAttempt: serialized per workspace by the account lock.
async fn open_attempt_in(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    key_id: &str,
    amount_cents: i64,
) -> Result<String, Failure> {
    tx.query(&ACCOUNT_ENSURE, &[&workspace])
        .await
        .map_err(map_db_error)?;
    tx.query(&ACCOUNT_LOCK, &[&workspace])
        .await
        .map_err(map_db_error)?;
    let rows = tx
        .query(&ATTEMPT_COUNTS, &[&workspace])
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let hour: i32 = column(row, "hour")?;
    let failed: i32 = column(row, "failed")?;
    let funded: bool = column(row, "funded")?;
    if hour >= 5 || failed >= 3 {
        return Err(retryable(
            StatusCode::TOO_MANY_REQUESTS,
            "TOP_UP_RATE_LIMITED",
            "Too many payment attempts for this workspace. Try again later.",
        ));
    }
    if !funded && amount_cents > FIRST_TOP_UP_MAX_CENTS {
        let mut failure = Failure::new(
            StatusCode::CONFLICT,
            "FIRST_TOP_UP_LIMIT",
            "The first top-up is limited to $500. Larger top-ups work after it succeeds.",
        );
        failure.field = Some("amountCents");
        return Err(failure);
    }
    let attempt_id = new_id("bpa");
    let amount_uc = amount_cents.saturating_mul(UC_PER_CENT);
    let attempt_key = format!("attempt:{attempt_id}");
    let created_by = format!("key:{key_id}");
    tx.query(
        &ATTEMPT_INSERT,
        &[
            &attempt_id,
            &workspace,
            &amount_uc,
            &attempt_key,
            &created_by,
        ],
    )
    .await
    .map_err(map_db_error)?;
    Ok(attempt_id)
}

async fn cancel_attempt(db: &Database, workspace: &str, attempt_id: &str) -> Result<(), Failure> {
    within_tx!(db, |tx| cancel_attempt_in(&mut tx, workspace, attempt_id))
}

/// client.ts failAttempt for a checkout: the account, then the attempt, then the guarded close.
async fn cancel_attempt_in(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    attempt_id: &str,
) -> Result<(), Failure> {
    tx.query(&ACCOUNT_ENSURE, &[&workspace])
        .await
        .map_err(map_db_error)?;
    tx.query(&ACCOUNT_LOCK, &[&workspace])
        .await
        .map_err(map_db_error)?;
    tx.query(&ATTEMPT_LOCK, &[&attempt_id, &workspace])
        .await
        .map_err(map_db_error)?;
    tx.query(&ATTEMPT_CANCEL, &[&attempt_id, &workspace])
        .await
        .map_err(map_db_error)?;
    Ok(())
}

/// What stops a checkout after its attempt is written: Stripe's answer, or a failure of this server's own.
enum Refusal {
    Stripe(StripeError),
    Other(Failure),
}

impl From<StripeError> for Refusal {
    fn from(error: StripeError) -> Self {
        Self::Stripe(error)
    }
}

impl From<Failure> for Refusal {
    fn from(failure: Failure) -> Self {
        Self::Other(failure)
    }
}

/// client.ts startCheckout, from the customer on.
async fn start_checkout(
    db: &Database,
    cfg: &StripeConfig,
    public_url: &str,
    workspace: &str,
    attempt_id: &str,
    amount_cents: i64,
    product: &str,
) -> Result<String, Refusal> {
    let customer = ensure_customer(db, cfg, workspace).await?;
    let expires_at = clock::unix_ms().div_euclid(1000) + CHECKOUT_LIFETIME_SECONDS;
    let params = checkout_params(&Checkout {
        live: cfg.is_live(),
        automatic_tax: cfg.automatic_tax,
        public_url,
        workspace,
        attempt_id,
        amount_cents,
        product,
        customer: &customer,
        expires_at,
    });
    let pairs: Vec<(&str, &str)> = params
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let session_key = format!("attempt:{attempt_id}:checkout");
    let session = stripe_request(
        cfg,
        Method::POST,
        "/v1/checkout/sessions",
        &pairs,
        Some(&session_key),
    )
    .await?;
    let expires = session
        .get("expires_at")
        .and_then(Value::as_f64)
        .unwrap_or(expires_at as f64);
    let session_id = session.get("id").and_then(Value::as_str);
    let url = session.get("url").and_then(Value::as_str);
    db.query(
        &ATTEMPT_PENDING,
        &[&attempt_id, &workspace, &session_id, &url, &expires],
    )
    .await?;
    let url = url.ok_or_else(Failure::internal)?;
    let expires_iso = iso_from_seconds(expires).ok_or_else(Failure::internal)?;
    Ok(top_up_body(attempt_id, url, &expires_iso))
}

/// `new Date(seconds * 1000).toISOString()`.
fn iso_from_seconds(seconds: f64) -> Option<String> {
    let ms = (seconds * 1000.0).trunc();
    if !ms.is_finite() || ms.abs() > 8.64e15 {
        return None;
    }
    clock::iso(ms as i64)
}

fn top_up_body(attempt_id: &str, url: &str, expires_at: &str) -> String {
    format!(
        "{{\"attemptId\":{},\"url\":{},\"expiresAt\":{}}}",
        quoted(attempt_id),
        quoted(url),
        quoted(expires_at)
    )
}

/// client.ts ensureCustomer for an API key (no billing email): the workspace's Stripe customer, created on first use.
async fn ensure_customer(
    db: &Database,
    cfg: &StripeConfig,
    workspace: &str,
) -> Result<String, Refusal> {
    let rows = db.query(&CUSTOMER_READ, &[&workspace]).await?;
    let (customer, name) = match rows.first() {
        Some(row) => (
            column::<Option<String>>(row, "customer")?,
            column::<Option<String>>(row, "name")?,
        ),
        None => (None, None),
    };
    if let Some(customer) = customer.filter(|customer| !customer.is_empty()) {
        return Ok(customer);
    }
    let name = one_line(
        name.as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(workspace),
        100,
    );
    let env = stripe_env(cfg.is_live());
    // Keyed by the workspace and the exact parameters (JSON.stringify of them), so a rename creates a customer
    // instead of failing on a reused key; only the first one stored is ever used.
    let hashed = format!(
        "{{\"name\":{},\"metadata\":{{\"bane_workspace\":{},\"bane_env\":{}}}}}",
        quoted(&name),
        quoted(workspace),
        quoted(env)
    );
    let digest = auth::digest(&hashed);
    let customer_key = format!(
        "customer:{workspace}:{}",
        digest.get(..16).unwrap_or(&digest)
    );
    let params = [
        ("name", name.as_str()),
        ("metadata[bane_workspace]", workspace),
        ("metadata[bane_env]", env),
    ];
    let made = stripe_request(
        cfg,
        Method::POST,
        "/v1/customers",
        &params,
        Some(&customer_key),
    )
    .await?;
    let made_id = made
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(Failure::internal)?;
    let stored = db.query(&CUSTOMER_STORE, &[&workspace, &made_id]).await?;
    if let Some(row) = stored.first() {
        return Ok(column::<String>(row, "stripe_customer")?);
    }
    let current = db.query(&CUSTOMER_CURRENT, &[&workspace]).await?;
    let row = current.first().ok_or_else(Failure::internal)?;
    Ok(column::<Option<String>>(row, "stripe_customer")?.ok_or_else(Failure::internal)?)
}

/// client.ts stripeEnv.
fn stripe_env(live: bool) -> &'static str {
    if live { "prod" } else { "dev" }
}

/// client.ts oneLine: control characters and runs of whitespace become one space, trimmed, cut at `max` UTF-16 units.
fn one_line(value: &str, max: usize) -> String {
    let mut out = String::with_capacity(value.len());
    let mut gap = false;
    for ch in value.chars() {
        let blank =
            matches!(ch, '\u{0}'..='\u{1f}' | '\u{7f}' | '\u{2028}' | '\u{2029}') || js_space(ch);
        if blank {
            gap = true;
            continue;
        }
        if gap && !out.is_empty() {
            out.push(' ');
        }
        gap = false;
        out.push(ch);
    }
    js_prefix(&out, max)
}

/// What a Checkout session for a top-up is made of.
struct Checkout<'a> {
    live: bool,
    automatic_tax: bool,
    public_url: &'a str,
    workspace: &'a str,
    attempt_id: &'a str,
    amount_cents: i64,
    product: &'a str,
    customer: &'a str,
    expires_at: i64,
}

fn put(out: &mut Vec<(String, String)>, name: &str, value: &str) {
    out.push((name.to_owned(), value.to_owned()));
}

/// client.ts metadata(cfg, workspaceId, { bane_attempt }) under `prefix`.
fn put_metadata(out: &mut Vec<(String, String)>, prefix: &str, checkout: &Checkout<'_>) {
    put(
        out,
        &format!("{prefix}[bane_workspace]"),
        checkout.workspace,
    );
    put(
        out,
        &format!("{prefix}[bane_env]"),
        stripe_env(checkout.live),
    );
    put(out, &format!("{prefix}[bane_attempt]"), checkout.attempt_id);
}

/// client.ts startCheckout's payment-mode parameters in the order `encode` appends them. Cards for top-ups under
/// the bank minimum; from there a US bank debit too, and then only the card is set up for later use.
fn checkout_params(checkout: &Checkout<'_>) -> Vec<(String, String)> {
    let bank = checkout.amount_cents >= BANK_MIN_TOP_UP_CENTS;
    let mut out = Vec::with_capacity(40);
    put(&mut out, "mode", "payment");
    put(&mut out, "customer", checkout.customer);
    put(&mut out, "client_reference_id", checkout.attempt_id);
    put(&mut out, "line_items[0][quantity]", "1");
    put(&mut out, "line_items[0][price_data][currency]", "usd");
    put(
        &mut out,
        "line_items[0][price_data][unit_amount]",
        &checkout.amount_cents.to_string(),
    );
    put(
        &mut out,
        "line_items[0][price_data][tax_behavior]",
        "exclusive",
    );
    put(
        &mut out,
        "line_items[0][price_data][product]",
        checkout.product,
    );
    put(&mut out, "allowed_payment_method_types[0]", "card");
    if bank {
        put(
            &mut out,
            "allowed_payment_method_types[1]",
            "us_bank_account",
        );
    }
    put_metadata(&mut out, "metadata", checkout);
    if bank {
        put_metadata(&mut out, "payment_intent_data[metadata]", checkout);
        put(
            &mut out,
            "payment_method_options[card][setup_future_usage]",
            "off_session",
        );
    } else {
        put(
            &mut out,
            "payment_intent_data[setup_future_usage]",
            "off_session",
        );
        put_metadata(&mut out, "payment_intent_data[metadata]", checkout);
    }
    put(&mut out, "invoice_creation[enabled]", "true");
    put_metadata(
        &mut out,
        "invoice_creation[invoice_data][metadata]",
        checkout,
    );
    put(
        &mut out,
        "custom_text[submit][message]",
        if bank {
            "A bank payment adds credit once it clears, usually in 1–4 business days. Nightmail saves a card, never a bank account, so auto-recharge can use it if you turn it on."
        } else {
            "Nightmail saves this card so auto-recharge can use it if you turn it on. Remove it any time in Settings → Billing."
        },
    );
    if checkout.automatic_tax {
        put(&mut out, "automatic_tax[enabled]", "true");
        put(&mut out, "customer_update[address]", "auto");
        put(&mut out, "customer_update[name]", "auto");
        put(&mut out, "tax_id_collection[enabled]", "true");
        put(&mut out, "billing_address_collection", "required");
    }
    put(
        &mut out,
        "success_url",
        &format!(
            "{}/settings?billing=success&attempt={}#billing",
            checkout.public_url, checkout.attempt_id
        ),
    );
    put(
        &mut out,
        "cancel_url",
        &format!("{}/settings?billing=canceled#billing", checkout.public_url),
    );
    put(&mut out, "expires_at", &checkout.expires_at.to_string());
    out
}

// ---------- Stripe ----------

/// client.ts StripeError: what Stripe answered, or that it did not.
#[derive(Clone, Debug, PartialEq)]
struct StripeError {
    status: u16,
    kind: String,
    code: Option<String>,
    decline_code: Option<String>,
    message: String,
}

impl StripeError {
    fn network() -> Self {
        Self {
            status: 0,
            kind: "network".to_owned(),
            code: None,
            decline_code: None,
            message: "Stripe did not answer.".to_owned(),
        }
    }

    /// No answer, or one Stripe asks us to retry: the request may or may not have taken effect.
    fn uncertain(&self) -> bool {
        self.status == 0 || self.status == 429 || self.status >= 500
    }

    fn missing(&self) -> bool {
        self.code.as_deref() == Some("resource_missing")
    }

    /// The code Nightmail records: the bank's decline reason when there is one.
    fn reason(&self) -> &str {
        self.decline_code
            .as_deref()
            .or(self.code.as_deref())
            .unwrap_or(&self.kind)
    }
}

/// client.ts stripeRequest's reading of one answer: a 2xx JSON object (or array) is the result; anything else is an
/// error classified by its status, a 2xx that is not JSON as 502.
fn classify(status: u16, body: &[u8]) -> Result<Value, StripeError> {
    let json: Option<Value> = serde_json::from_slice(body).ok();
    let ok = (200..300).contains(&status);
    if ok
        && let Some(value) = &json
        && (value.is_object() || value.is_array())
    {
        return Ok(value.clone());
    }
    let error = json.as_ref().and_then(|value| value.get("error"));
    let text = |name: &str| {
        error
            .and_then(|error| error.get(name))
            .and_then(Value::as_str)
    };
    Err(StripeError {
        status: if ok { 502 } else { status },
        kind: text("type").unwrap_or("api_error").to_owned(),
        code: text("code").map(str::to_owned),
        decline_code: text("decline_code").map(str::to_owned),
        message: text("message").map_or_else(
            || "Stripe refused the request.".to_owned(),
            |message| js_prefix(message, 500),
        ),
    })
}

/// The wait before retry `attempt` (1 or 2): `200 * attempt + Math.random() * 200` ms.
fn retry_pause(attempt: u64, jitter_ms: u64) -> Duration {
    Duration::from_millis(200 * attempt + jitter_ms)
}

fn jitter_ms() -> u64 {
    u64::try_from(Uuid::new_v4().as_u128() % 200).unwrap_or(0)
}

/// client.ts stripeRequest: one Stripe call. No answer, 429 and 5xx are retried twice with jitter and the same
/// idempotency key. The secret key travels only in the Authorization header and is never logged.
async fn stripe_request(
    cfg: &StripeConfig,
    method: Method,
    path: &str,
    params: &[(&str, &str)],
    idempotency_key: Option<&str>,
) -> Result<Value, StripeError> {
    let form = outbound::form_urlencode(params);
    let post = method == Method::POST;
    let mut url = format!("{}{path}", cfg.api_base.trim_end_matches('/'));
    if !post && !form.is_empty() {
        url.push('?');
        url.push_str(&form);
    }
    let mut last = StripeError::network();
    for attempt in 0..STRIPE_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(retry_pause(attempt, jitter_ms())).await;
        }
        let mut headers = vec![
            (
                "authorization".to_owned(),
                format!("Bearer {}", cfg.secret_key()),
            ),
            ("stripe-version".to_owned(), STRIPE_API_VERSION.to_owned()),
        ];
        if post {
            headers.push((
                "content-type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            ));
            if let Some(key) = idempotency_key {
                headers.push(("idempotency-key".to_owned(), key.to_owned()));
            }
        }
        let sent = outbound::send(HttpRequest {
            method: method.clone(),
            url: &url,
            headers,
            body: if post {
                form.clone().into_bytes()
            } else {
                Vec::new()
            },
            trust: Trust::Configured,
            connect_timeout: STRIPE_TIMEOUT,
            timeout: STRIPE_TIMEOUT,
            max_response_bytes: STRIPE_MAX_RESPONSE_BYTES,
        })
        .await;
        let Ok(response) = sent else {
            last = StripeError::network();
            continue;
        };
        match classify(response.status, &response.body) {
            Ok(value) => return Ok(value),
            Err(error) => {
                if !error.uncertain() {
                    return Err(error);
                }
                last = error;
            }
        }
    }
    Err(last)
}

/// The Stripe accounts (API base, key and product, hashed together) whose credit product is known to exist.
static CREDIT_PRODUCTS: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// client.ts creditProduct: one Product that all credit is sold as, read once per process and created under its
/// fixed ID when missing. A failure is not remembered.
async fn credit_product(cfg: &StripeConfig) -> Result<&'static str, StripeError> {
    let product = cfg.credit_product;
    let account = auth::digest(&format!(
        "{}\n{}\n{product}",
        cfg.api_base,
        cfg.secret_key()
    ));
    let known = lock(&CREDIT_PRODUCTS).contains(&account);
    if known {
        return Ok(product);
    }
    ensure_credit_product(cfg, product).await?;
    let mut products = lock(&CREDIT_PRODUCTS);
    if products.len() >= CREDIT_PRODUCT_CACHE {
        products.clear();
    }
    products.insert(account);
    Ok(product)
}

/// client.ts ensureCreditProduct. An existing product is never changed; an archived one sells nothing.
async fn ensure_credit_product(cfg: &StripeConfig, product: &str) -> Result<(), StripeError> {
    let path = format!("/v1/products/{}", outbound::aws_uri_encode(product, true));
    let found = match stripe_request(cfg, Method::GET, &path, &[], None).await {
        Ok(found) => found,
        Err(error) => {
            if error.uncertain() || !error.missing() {
                return Err(error);
            }
            // Only retries of this POST share a key. Across processes the fixed Product ID provides uniqueness.
            let create_key = format!("product:{product}:{}", Uuid::new_v4());
            let params = [
                ("id", product),
                ("name", "Nightmail credit"),
                ("tax_code", cfg.tax_code),
            ];
            match stripe_request(
                cfg,
                Method::POST,
                "/v1/products",
                &params,
                Some(&create_key),
            )
            .await
            {
                Ok(_) => return Ok(()),
                Err(refused) => {
                    if refused.code.as_deref() != Some("resource_already_exists") {
                        return Err(refused);
                    }
                }
            }
            stripe_request(cfg, Method::GET, &path, &[], None).await?
        }
    };
    if found.get("active") == Some(&Value::Bool(false)) {
        return Err(StripeError {
            status: 400,
            kind: "invalid_request_error".to_owned(),
            code: Some("credit_product_archived".to_owned()),
            decline_code: None,
            message: "The credit product is archived.".to_owned(),
        });
    }
    Ok(())
}

// ---------- endpoint rows ----------

/// The columns of `mailbox_webhooks` a test reads.
struct HookRow {
    id: String,
    kind: String,
    url: Option<String>,
    name: Option<String>,
    format: String,
    include: Value,
    timeout_seconds: i32,
    paused: bool,
    reconfirm: bool,
    encrypted_secret: Option<String>,
    encrypted_headers: Option<String>,
    encrypted_target: Option<String>,
}

fn hook_row(row: &Row) -> Result<HookRow, Failure> {
    let Json(include): Json<Value> = column(row, "include")?;
    Ok(HookRow {
        id: column(row, "id")?,
        kind: column(row, "kind")?,
        url: column(row, "url")?,
        name: column(row, "name")?,
        format: column(row, "format")?,
        include,
        timeout_seconds: column(row, "timeout_seconds")?,
        paused: column(row, "paused")?,
        reconfirm: column(row, "reconfirm")?,
        encrypted_secret: column(row, "encrypted_secret")?,
        encrypted_headers: column(row, "encrypted_headers")?,
        encrypted_target: column(row, "encrypted_target")?,
    })
}

/// api/src/rituals/routes.ts resumeNeedsUrl.
fn resume_needs_url() -> Failure {
    let mut failure = Failure::new(
        StatusCode::CONFLICT,
        "ENDPOINT_URL_REQUIRED",
        "Deliveries were held when the approval that created or changed this endpoint was removed, and its URL is write-only. Send the URL again to resume.",
    );
    failure.field = Some("url");
    failure
}

// ---------- POST /v1/endpoints/{name}/test ----------

/// endpoints.ts testEndpoint: one synchronous post of a fixed test message, counted against the endpoint's hour.
async fn test_endpoint(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    name: &str,
) -> Result<WriteOk, Failure> {
    auth::require_receiving_admin_write(&key.row)?;
    let workspace = key.row.workspace_id.as_str();
    let rows = db.query(&ENDPOINT_BY_NAME, &[&workspace, &name]).await?;
    let Some(row) = rows.first() else {
        return Err(missing_endpoint(name));
    };
    let hook = hook_row(row)?;
    if hook.kind == "forward" {
        return Err(Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "FORWARD_TEST_UNAVAILABLE",
            "Forwards send real mail. Dry-run the rule with testRules instead.",
        ));
    }
    // Nothing is posted to a held endpoint, a test included.
    if hook.paused && hook.reconfirm {
        return Err(resume_needs_url());
    }
    let budget = format!("endpoint-test:{}", hook.id);
    let charged = db
        .query(&ENDPOINT_TEST_DEBIT, &[&workspace, &budget])
        .await?;
    if charged.is_empty() {
        return Err(retryable(
            StatusCode::TOO_MANY_REQUESTS,
            "ENDPOINT_TEST_LIMIT",
            "At most 10 endpoint tests per hour.",
        ));
    }
    let posted = if hook.kind == "webhook" {
        send_test_webhook(settings, workspace, &hook, None, None).await
    } else {
        // A chat target that cannot be read or is not a pinned URL is the request's own failure, not a test result.
        let chat = chat_post(settings, workspace, &hook, name)?;
        post_webhook(
            settings,
            &chat.url,
            Vec::new(),
            chat.body,
            None,
            &chat.binding,
            CHAT_TIMEOUT_SECONDS,
        )
        .await
    };
    endpoint_test_answer(posted)
}

/// testEndpoint's 200: the receiver's status, or why nothing came back. A failure of this server's own (5xx) stays
/// a failure.
fn endpoint_test_answer(posted: Result<u16, PostError>) -> Result<WriteOk, Failure> {
    let body = match posted {
        Ok(status) => {
            let ok = (200..300).contains(&status);
            let error = (!ok).then(|| format!("HTTP {status}"));
            endpoint_test_body(ok, Some(status), error.as_deref())
        }
        Err(PostError::CoolingDown(_)) => {
            endpoint_test_body(false, None, Some("WEBHOOK_COOLING_DOWN"))
        }
        Err(PostError::Refused(failure)) => {
            if failure.status.as_u16() >= 500 {
                return Err(failure);
            }
            endpoint_test_body(false, None, Some(failure.code))
        }
        Err(PostError::Transport { .. }) => endpoint_test_body(false, None, Some("NETWORK_ERROR")),
    };
    Ok(WriteOk::json(body))
}

fn endpoint_test_body(ok: bool, status: Option<u16>, error: Option<&str>) -> String {
    format!(
        "{{\"ok\":{ok},\"status\":{},\"error\":{}}}",
        status.map_or_else(|| "null".to_owned(), |status| status.to_string()),
        error.map_or_else(|| "null".to_owned(), quoted)
    )
}

/// A Slack or Discord test post: where it goes, what it says and the breaker's binding.
struct ChatPost {
    url: String,
    body: String,
    binding: String,
}

fn chat_post(
    settings: &Owned,
    workspace: &str,
    hook: &HookRow,
    name: &str,
) -> Result<ChatPost, Failure> {
    let keys = settings
        .webhook_keys
        .as_ref()
        .ok_or_else(Failure::internal)?;
    let binding = format!("{workspace}:endpoint:{}", hook.id);
    let target = hook
        .encrypted_target
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let url = keys.decrypt(target, &binding)?;
    pinned_url(&hook.kind, &url)?;
    let text = format!("Test from Nightmail: {} is connected.", endpoint_call(name));
    Ok(ChatPost {
        url,
        body: chat_body(&hook.kind, &text),
        binding,
    })
}

/// api/src/ritual-schema.ts endpointCall: how a rule names the endpoint.
fn endpoint_call(name: &str) -> String {
    let mut chars = name.chars();
    let ident = chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$');
    if ident {
        format!("endpoints.{name}")
    } else {
        format!("endpoints[{}]", quoted(name))
    }
}

fn chat_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// endpoints.ts pinnedUrl: a chat endpoint posts only to the service's own incoming-webhook URL.
fn pinned_url(kind: &str, value: &str) -> Result<(), Failure> {
    let slack = kind == "slack";
    let pinned = if slack {
        value
            .strip_prefix("https://hooks.slack.com/services/")
            .is_some_and(|rest| {
                let mut tokens = rest.split('/');
                let three = tokens
                    .by_ref()
                    .take(3)
                    .filter(|token| chat_token(token))
                    .count()
                    == 3;
                three && tokens.next().is_none()
            })
    } else {
        value
            .strip_prefix("https://discord.com/api/webhooks/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(id, token)| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) && chat_token(token)
            })
    };
    if pinned {
        return Ok(());
    }
    let mut failure = Failure::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "INVALID_CONNECTOR",
        if slack {
            "Use the Slack incoming webhook URL: https://hooks.slack.com/services/…"
        } else {
            "Use the Discord webhook URL: https://discord.com/api/webhooks/…"
        },
    );
    failure.field = Some("url");
    Err(failure)
}

/// endpoints.ts renderChat as JSON: plain text, with no mentions, no markup and no link unfurls.
fn chat_body(kind: &str, text: &str) -> String {
    if kind == "slack" {
        let escaped = text
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        format!(
            "{{\"text\":{},\"mrkdwn\":false,\"unfurl_links\":false,\"unfurl_media\":false}}",
            quoted(&js_prefix(&escaped, 3000))
        )
    } else {
        format!(
            "{{\"content\":{},\"allowed_mentions\":{{\"parse\":[]}},\"flags\":4}}",
            quoted(&js_prefix(&discord_plain(text), 2000))
        )
    }
}

/// renderChat's Discord escaping: a backslash before each markup character, and before a dash that leads a line
/// (after any whitespace), so nothing renders as markup or a list.
fn discord_plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut leading = true;
    for ch in text.chars() {
        if matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}') {
            leading = true;
            out.push(ch);
            continue;
        }
        if js_space(ch) {
            out.push(ch);
            continue;
        }
        let markup = matches!(
            ch,
            '\\' | '*' | '_' | '~' | '`' | '|' | '>' | '[' | ']' | '(' | ')' | '#'
        );
        if markup || (ch == '-' && leading) {
            out.push('\\');
        }
        leading = false;
        out.push(ch);
    }
    out
}

// ---------- POST /v1/inbound/webhooks/{id}/test ----------

/// endpoints.ts testInboundWebhook: the checks and the one manual post's charge, then the post.
async fn test_inbound_webhook(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    format: Option<Format>,
    override_url: Option<&OverrideUrl>,
) -> Result<WriteOk, Failure> {
    auth::require_mailbox_admin(
        &key.row,
        &key.id,
        "Received mail and inboxes need",
        &CONFIGURATION_WRITE,
        &CONFIGURATION_WRITE_WORKSPACE,
    )?;
    let workspace = key.row.workspace_id.as_str();
    let rows = db.query(&WEBHOOK_BY_ID, &[&workspace, &id]).await?;
    let Some(row) = rows.first() else {
        return Err(not_found("Webhook"));
    };
    let hook = hook_row(row)?;
    // Nothing is posted to a held webhook's saved URL, a test included; a test to another URL is not affected.
    if hook.paused && hook.reconfirm && override_url.is_none() {
        return Err(resume_needs_url());
    }
    let charged = db.query(&MANUAL_DELIVERY_CHARGE, &[&workspace]).await?;
    if charged.is_empty() {
        return Err(retryable(
            StatusCode::TOO_MANY_REQUESTS,
            "WEBHOOK_REDELIVERY_LIMIT",
            "At most 1,000 manual webhook posts per workspace per hour.",
        ));
    }
    match send_test_webhook(settings, workspace, &hook, format, override_url).await {
        Ok(status) => Ok(WriteOk::json(format!("{{\"statusCode\":{status}}}"))),
        Err(PostError::CoolingDown(until)) => Err(retryable(
            StatusCode::SERVICE_UNAVAILABLE,
            "WEBHOOK_COOLING_DOWN",
            format!(
                "This endpoint timed out three times in a row; Nightmail tries it again after {}.",
                clock::iso(until).unwrap_or_default()
            ),
        )),
        Err(PostError::Refused(failure)) => Err(failure),
        Err(PostError::Transport { timeout }) => Err(retryable(
            StatusCode::SERVICE_UNAVAILABLE,
            "WEBHOOK_UNREACHABLE",
            if timeout {
                format!(
                    "The endpoint did not answer within {} seconds.",
                    hook.timeout_seconds
                )
            } else {
                "The endpoint could not be reached.".to_owned()
            },
        )),
    }
}

// ---------- the test delivery ----------

/// Why a post has no status.
enum PostError {
    /// The endpoint's breaker is open until this time (epoch milliseconds): nothing was sent.
    CoolingDown(i64),
    /// An ApiError: the request is refused, or this server failed before sending.
    Refused(Failure),
    /// Nothing came back.
    Transport { timeout: bool },
}

impl From<Failure> for PostError {
    fn from(failure: Failure) -> Self {
        Self::Refused(failure)
    }
}

fn not_a_webhook() -> Failure {
    Failure::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "NOT_A_WEBHOOK",
        "Only webhook endpoints take a test delivery.",
    )
}

fn includes(include: &Value, what: &str) -> bool {
    include
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(what)))
}

/// webhook.ts sendTestWebhook and send for the example message: a synthetic message.received, rendered in the
/// webhook's format or the one given, signed and posted. An override URL gets a throwaway secret and none of the
/// endpoint's custom headers.
async fn send_test_webhook(
    settings: &Owned,
    workspace: &str,
    hook: &HookRow,
    format: Option<Format>,
    override_url: Option<&OverrideUrl>,
) -> Result<u16, PostError> {
    let (Some(stored_url), Some(encrypted_secret)) =
        (hook.url.as_deref(), hook.encrypted_secret.as_deref())
    else {
        return Err(not_a_webhook().into());
    };
    if hook.kind != "webhook" {
        return Err(not_a_webhook().into());
    }
    let (url, host) = match override_url {
        Some(target) => (target.url.0.clone(), target.host.0.clone()),
        None => canonical_webhook_url(stored_url).ok_or_else(stored_url_conflict)?,
    };
    if is_own_webhook_host(settings, &host) {
        return Err(webhook_self_url_refusal().into());
    }
    let elsewhere = url != stored_url;
    let binding = format!("{workspace}:live:mailbox:{}", hook.id);
    let secret = if elsewhere {
        webhook_secret()?
    } else {
        let keys = settings
            .webhook_keys
            .as_ref()
            .ok_or_else(Failure::internal)?;
        keys.decrypt(encrypted_secret, &binding)?
    };
    let event_id = new_id("mev");
    let created_at = clock::now_iso();
    let format = format.unwrap_or(if hook.format == "inbound" {
        Format::Inbound
    } else {
        Format::Bane
    });
    let mut headers: Vec<(&'static str, String)> =
        vec![("User-Agent", "Nightmail-Webhooks/1.0".to_owned())];
    let body = match format {
        Format::Inbound => {
            let timestamp = clock::now_iso();
            let body = inbound_payload(
                &timestamp,
                &created_at,
                &hook.id,
                hook.name.as_deref().unwrap_or(&hook.id),
            );
            headers.push((
                "X-Webhook-Verification-Token",
                hmac_sha256_b64(&secret, "inbound-verification-token")?,
            ));
            headers.push(("X-Endpoint-ID", hook.id.clone()));
            headers.push(("X-Webhook-Event", "email.received".to_owned()));
            headers.push(("X-Webhook-Timestamp", timestamp));
            headers.push(("X-Email-ID", "msg_example".to_owned()));
            headers.push(("X-Message-ID", "<test@example.org>".to_owned()));
            body
        }
        Format::Bane => {
            let public_url = settings
                .public_url
                .as_deref()
                .ok_or_else(Failure::internal)?;
            let root = format!(
                "{}/v1/inbound/messages/msg_example",
                public_url.strip_suffix('/').unwrap_or(public_url)
            );
            bane_payload(
                &event_id,
                &created_at,
                &root,
                includes(&hook.include, "message"),
                includes(&hook.include, "raw"),
            )
        }
    };
    let timestamp = clock::unix_ms().div_euclid(1000).to_string();
    if body.len() > POST_LIMIT {
        return Err(Failure::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "WEBHOOK_BODY_TOO_LARGE",
            "Webhook metadata exceeds 512 KiB. Read the stored message instead.",
        )
        .into());
    }
    let signature = hmac_sha256_b64(&secret, &format!("{event_id}.{timestamp}.{body}"))?;
    headers.push(("Webhook-Id", event_id));
    headers.push(("Webhook-Timestamp", timestamp));
    headers.push(("Webhook-Signature", format!("v1,{signature}")));
    let stored_headers = if elsewhere {
        None
    } else {
        hook.encrypted_headers.as_deref()
    };
    post_webhook(
        settings,
        &url,
        headers,
        body,
        stored_headers,
        &binding,
        hook.timeout_seconds,
    )
    .await
}

/// webhook.ts EXAMPLE.raw, as JSON.
const RAW_JSON: &str = r#""From: Nightmail <sender@example.org>\r\nTo: recipient@example.org\r\nSubject: Test delivery\r\n\r\nTest delivery""#;
/// webhook.ts group() of the example's sender and of its recipient, as JSON.
const FROM_JSON: &str = r#"{"text":"Nightmail <sender@example.org>","addresses":[{"name":"Nightmail","address":"sender@example.org"}]}"#;
const TO_JSON: &str = r#"{"text":"recipient@example.org","addresses":[{"name":null,"address":"recipient@example.org"}]}"#;

/// The synthetic message.received in Nightmail's own format (webhook.ts banePayload for the example): the thin
/// event, plus the message and the raw MIME when the webhook includes them. Keys in JSON.stringify's order.
fn bane_payload(
    event_id: &str,
    created_at: &str,
    root: &str,
    with_message: bool,
    with_raw: bool,
) -> String {
    let created = quoted(created_at);
    let mut out = String::with_capacity(1024);
    out.push_str("{\"id\":");
    out.push_str(&quoted(event_id));
    out.push_str(r#","type":"message.received","cursor":"0","createdAt":"#);
    out.push_str(&created);
    out.push_str(
        r#","addressId":null,"threadId":"thr_example","messageId":"msg_example","data":{"test":true"#,
    );
    if with_message {
        out.push_str(
            r#","message":{"id":"msg_example","threadId":"thr_example","direction":"inbound","status":"received","subject":"Test delivery","from":{"name":"Nightmail","address":"sender@example.org"},"to":[{"name":null,"address":"recipient@example.org"}],"cc":[],"replyTo":[],"receivedAt":"#,
        );
        out.push_str(&created);
        out.push_str(
            r#","authentication":{"dmarc":null},"text":"Test delivery","html":"","bodyTruncated":false,"attachments":[]}"#,
        );
    }
    if with_raw {
        out.push_str(",\"raw\":");
        out.push_str(RAW_JSON);
        out.push_str(",\"rawUrl\":");
        out.push_str(&quoted(&format!("{root}/raw")));
    }
    out.push_str("}}");
    out
}

/// The synthetic email.received in inbound.new's format (webhook.ts inboundPayload for the example), field for
/// field. Keys in JSON.stringify's order; what is undefined there is absent here.
fn inbound_payload(
    timestamp: &str,
    created_at: &str,
    endpoint_id: &str,
    endpoint_name: &str,
) -> String {
    let created = quoted(created_at);
    let mut out = String::with_capacity(2048);
    out.push_str(r#"{"event":"email.received","timestamp":"#);
    out.push_str(&quoted(timestamp));
    out.push_str(r#","email":{"id":"msg_example","messageId":"<test@example.org>","from":"#);
    out.push_str(FROM_JSON);
    out.push_str(",\"to\":");
    out.push_str(TO_JSON);
    out.push_str(
        r#","recipient":"recipient@example.org","envelopeRecipients":["recipient@example.org"],"subject":"Test delivery","receivedAt":"#,
    );
    out.push_str(&created);
    out.push_str(
        r#","threadId":"thr_example","spam":{"isJunk":false,"reason":null},"parsedData":{"messageId":"<test@example.org>","date":"#,
    );
    out.push_str(&created);
    out.push_str(r#","subject":"Test delivery","from":"#);
    out.push_str(FROM_JSON);
    out.push_str(",\"to\":");
    out.push_str(TO_JSON);
    out.push_str(
        r#","cc":null,"bcc":null,"replyTo":null,"textBody":"Test delivery","htmlBody":null,"raw":"#,
    );
    out.push_str(RAW_JSON);
    out.push_str(
        r#","attachments":[],"headers":{"subject":"Test delivery"}},"cleanedContent":{"html":null,"text":"Test delivery","hasHtml":false,"hasText":true,"attachments":[],"headers":{"subject":"Test delivery"}}},"endpoint":{"id":"#,
    );
    out.push_str(&quoted(endpoint_id));
    out.push_str(",\"name\":");
    out.push_str(&quoted(endpoint_name));
    out.push_str(",\"type\":\"webhook\"}}");
    out
}

// ---------- the webhook transport ----------

#[derive(Clone, Copy)]
struct Hold {
    count: u32,
    until: i64,
}

/// api/src/webhooks/crypto.ts hookTimeouts: three consecutive 429, 5xx, timeout or network failures hold every
/// post to an endpoint. A Map there; here the keys' insertion order is kept beside them, for the same eviction.
#[derive(Default)]
struct Breaker {
    holds: HashMap<String, Hold>,
    order: VecDeque<String>,
}

impl Breaker {
    /// When the breaker closes again, if it is open at `now`.
    fn open_until(&self, key: &str, now: i64) -> Option<i64> {
        self.holds
            .get(key)
            .filter(|hold| hold.count >= 3 && hold.until > now)
            .map(|hold| hold.until)
    }

    /// One more failure. A later timeout or 5xx never shortens a window an endpoint's Retry-After or TLS hold
    /// already asked for.
    fn trip(&mut self, key: &str, hold_ms: i64, timeout_ms: i64, now: i64) {
        let last = self.holds.get(key).copied();
        let count = last
            .filter(|hold| hold.until > now)
            .map_or(0, |hold| hold.count)
            .saturating_add(1);
        if last.is_none() {
            if self.holds.len() >= BREAKER_CAPACITY
                && let Some(oldest) = self.order.pop_front()
            {
                self.holds.remove(&oldest);
            }
            self.order.push_back(key.to_owned());
        }
        let window = (BREAKER_BASE_HOLD_MS + timeout_ms).max(hold_ms.min(ORIGIN_TLS_HOLD_MS));
        let until = last
            .map_or(0, |hold| hold.until)
            .max(now.saturating_add(window));
        self.holds.insert(key.to_owned(), Hold { count, until });
    }

    fn clear(&mut self, key: &str) {
        if self.holds.remove(key).is_some() {
            self.order.retain(|held| held != key);
        }
    }
}

static BREAKER: LazyLock<Mutex<Breaker>> = LazyLock::new(|| Mutex::new(Breaker::default()));

/// crypto.ts reservedHeader: transport, Cookie and Nightmail's own delivery headers are never a custom header.
fn reserved_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("proxy-")
        || matches!(
            lower.as_str(),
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

/// `Headers.prototype.set`: names compare without case, the value loses its outer HTTP whitespace.
fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    let value = value
        .trim_matches(|ch: char| matches!(ch, '\t' | ' ' | '\r' | '\n'))
        .to_owned();
    if let Some(entry) = headers
        .iter_mut()
        .find(|(held, _)| held.eq_ignore_ascii_case(name))
    {
        entry.1 = value;
        return;
    }
    headers.push((name.to_owned(), value));
}

/// postWebhook's header list: the endpoint's custom headers (never a reserved name), then the delivery's own over
/// them, then the content type.
fn merge_headers(
    custom: Vec<(String, String)>,
    delivery: Vec<(&'static str, String)>,
) -> Vec<(String, String)> {
    let mut merged = Vec::with_capacity(custom.len() + delivery.len() + 1);
    for (name, value) in &custom {
        if !reserved_header(name) {
            set_header(&mut merged, name, value);
        }
    }
    for (name, value) in &delivery {
        set_header(&mut merged, name, value);
    }
    set_header(&mut merged, "Content-Type", "application/json");
    merged
}

/// crypto.ts readWebhookHeaders: the endpoint's custom headers, decrypted. Their values are never logged.
fn stored_headers(
    settings: &Owned,
    ciphertext: &str,
    binding: &str,
) -> Result<Vec<(String, String)>, Failure> {
    let keys = settings
        .webhook_keys
        .as_ref()
        .ok_or_else(Failure::internal)?;
    let plain = keys.decrypt(ciphertext, &format!("{binding}:headers"))?;
    let parsed: Value = serde_json::from_str(&plain).map_err(|_| Failure::internal())?;
    let list = parsed
        .get("headers")
        .and_then(Value::as_array)
        .ok_or_else(Failure::internal)?;
    list.iter()
        .map(|entry| {
            let name = entry.get("name").and_then(Value::as_str);
            let value = entry.get("value").and_then(Value::as_str);
            match (name, value) {
                (Some(name), Some(value)) => Ok((name.to_owned(), value.to_owned())),
                _ => Err(Failure::internal()),
            }
        })
        .collect()
}

fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

/// The hosts of this installation: a webhook never posts back to them.
fn own_hosts(settings: &Owned) -> Vec<String> {
    let mut hosts = Vec::new();
    hosts.extend(settings.public_url.as_deref().and_then(url_host));
    hosts.extend(
        settings
            .previous_public_hosts
            .iter()
            .map(|host| host.trim_end_matches('.').to_ascii_lowercase()),
    );
    hosts.extend(settings.ses_feedback_url.as_deref().and_then(url_host));
    hosts
}

fn two_digits(text: &str) -> Option<i64> {
    (text.len() == 2 && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse::<i64>().ok())
        .flatten()
}

/// An IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`, the form RFC 9110 has servers send) as epoch milliseconds.
fn http_date_ms(text: &str) -> Option<i64> {
    let mut parts = text.split_ascii_whitespace();
    if !parts.next()?.ends_with(',') {
        return None;
    }
    let day = two_digits(parts.next()?)?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year_text = parts.next()?;
    if year_text.len() != 4 || !year_text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = year_text.parse().ok()?;
    let mut time = parts.next()?.split(':');
    let hour = two_digits(time.next()?)?;
    let minute = two_digits(time.next()?)?;
    let second = two_digits(time.next()?)?;
    if time.next().is_some() || parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = clock::days_from_civil(year, month, day);
    Some(days * 86_400_000 + hour * 3_600_000 + minute * 60_000 + second * 1000)
}

/// api/src/rituals/retry.ts retryAfterMs: delay seconds, or an HTTP date, as milliseconds from `now`, at most a week.
fn retry_after_ms(value: Option<&str>, now: i64) -> i64 {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return 0;
    };
    let trimmed = js_trim(value);
    let decimal = {
        let (whole, fraction) = trimmed
            .split_once('.')
            .map_or((trimmed, None), |(whole, fraction)| (whole, Some(fraction)));
        let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        digits(whole) && fraction.is_none_or(digits)
    };
    let ms = if decimal {
        trimmed
            .parse::<f64>()
            .ok()
            .map(|seconds| (seconds * 1000.0).ceil())
    } else if trimmed.bytes().any(|b| b.is_ascii_alphabetic()) {
        http_date_ms(trimmed).map(|at| (at - now) as f64)
    } else {
        None
    };
    match ms {
        Some(ms) if ms.is_finite() => ms.clamp(0.0, RETRY_AFTER_MAX_MS) as i64,
        _ => 0,
    }
}

/// retry.ts statusRetryAfterMs: the endpoint's Retry-After, or 15 minutes for origin TLS failures (525/526).
fn status_retry_after_ms(status: u16, retry_after: Option<&str>, now: i64) -> i64 {
    let tls = if status == 525 || status == 526 {
        ORIGIN_TLS_HOLD_MS
    } else {
        0
    };
    retry_after_ms(retry_after, now).max(tls)
}

/// crypto.ts postWebhook: the one outbound transport for webhooks and chat posts. No redirects, the response body
/// discarded, public addresses only (the connection is pinned to the address that was checked), and nothing leaves
/// while the endpoint's breaker is open. The URL and the headers are never logged.
async fn post_webhook(
    settings: &Owned,
    url: &str,
    delivery: Vec<(&'static str, String)>,
    body: String,
    encrypted_headers: Option<&str>,
    binding: &str,
    timeout_seconds: i32,
) -> Result<u16, PostError> {
    let breaker_key = auth::digest(&format!("{binding}\n{url}"));
    let open = lock(&BREAKER).open_until(&breaker_key, clock::unix_ms());
    if let Some(until) = open {
        return Err(PostError::CoolingDown(until));
    }
    let custom = match encrypted_headers {
        Some(ciphertext) => stored_headers(settings, ciphertext, binding)?,
        None => Vec::new(),
    };
    let headers = merge_headers(custom, delivery);
    let seconds = u64::try_from(timeout_seconds.clamp(1, 30)).unwrap_or(5);
    let timeout = Duration::from_secs(seconds);
    let timeout_ms = i64::try_from(seconds * 1000).unwrap_or(5000);
    let own = own_hosts(settings);
    let own_refs: Vec<&str> = own.iter().map(String::as_str).collect();
    let sent = outbound::send(HttpRequest {
        method: Method::POST,
        url,
        headers,
        body: body.into_bytes(),
        trust: Trust::PublicHttps {
            allow_custom_port: true,
            extra_blocked_suffixes: &[],
            own_hosts: &own_refs,
        },
        connect_timeout: timeout,
        timeout,
        max_response_bytes: 0,
    })
    .await;
    let now = clock::unix_ms();
    match sent {
        Ok(response) => {
            let status = response.status;
            if status == 429 || status >= 500 {
                let retry_after = response
                    .headers
                    .get("retry-after")
                    .and_then(|value| value.to_str().ok());
                let hold_ms = status_retry_after_ms(status, retry_after, now);
                lock(&BREAKER).trip(&breaker_key, hold_ms, timeout_ms, now);
            } else {
                lock(&BREAKER).clear(&breaker_key);
            }
            Ok(status)
        }
        // nodeWebhookFetch's guarded lookup: an ApiError, so the breaker is not tripped.
        Err(OutboundError::AddressBlocked) => Err(PostError::Refused(Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "WEBHOOK_ADDRESS_BLOCKED",
            "The webhook host resolves only to private or reserved addresses.",
        ))),
        // A request that could not be built never left: no failure of the endpoint's to count.
        Err(OutboundError::InvalidUrl(_)) => Err(PostError::Transport { timeout: false }),
        Err(error) => {
            let hold_ms = if error.is_tls() {
                ORIGIN_TLS_HOLD_MS
            } else {
                0
            };
            lock(&BREAKER).trip(&breaker_key, hold_ms, timeout_ms, now);
            Err(PostError::Transport {
                timeout: error.is_timeout(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn top_up_command(body: &str, key: Option<&str>) -> Option<Command> {
        parse(
            OutboundHttpTarget::CreateBillingTopUpLink,
            body.as_bytes(),
            key,
        )
    }

    fn inbound_command(body: &str) -> Option<Command> {
        parse(
            OutboundHttpTarget::TestInboundWebhook("mwh_1".to_owned()),
            body.as_bytes(),
            None,
        )
    }

    fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
        params
            .iter()
            .find(|(held, _)| held == name)
            .map(|(_, value)| value.as_str())
    }

    fn checkout_for(amount_cents: i64, automatic_tax: bool) -> Vec<(String, String)> {
        checkout_params(&Checkout {
            live: false,
            automatic_tax,
            public_url: "https://app.example.com",
            workspace: "ws_1",
            attempt_id: "bpa_1",
            amount_cents,
            product: "nightmail_credit",
            customer: "cus_1",
            expires_at: 1_800_000_000,
        })
    }

    #[test]
    fn statements_are_this_modules_own_and_name_their_parameters() {
        let all = statements();
        assert_eq!(all.len(), 17);
        let mut names = BTreeSet::new();
        for statement in &all {
            assert!(
                statement.name.starts_with("write_w2e_"),
                "{}",
                statement.name
            );
            assert!(names.insert(statement.name), "{}", statement.name);
            for n in 1..=statement.params.len() {
                assert!(
                    statement.sql.contains(&format!("${n}")),
                    "{} ${n}",
                    statement.name
                );
            }
            let beyond = format!("${}", statement.params.len() + 1);
            assert!(!statement.sql.contains(&beyond), "{}", statement.name);
        }
    }

    #[test]
    fn a_top_up_takes_only_an_integer_amount_in_range() {
        assert!(matches!(
            top_up_command(r#"{"amountCents":2000}"#, None),
            Some(Command::TopUp {
                amount_cents: 2000,
                idempotency_key: None,
                ..
            })
        ));
        assert!(matches!(
            top_up_command(r#" {"amountCents": 1000000} "#, Some("order-1")),
            Some(Command::TopUp {
                amount_cents: 1_000_000,
                idempotency_key: Some(_),
                ..
            })
        ));
        for body in [
            "",
            "null",
            "[]",
            "{}",
            r#"{"amountCents":1999}"#,
            r#"{"amountCents":1000001}"#,
            r#"{"amountCents":2000.0}"#,
            r#"{"amountCents":2e3}"#,
            r#"{"amountCents":"2000"}"#,
            r#"{"amountCents":2000,"method":"checkout"}"#,
        ] {
            assert!(top_up_command(body, None).is_none(), "{body}");
        }
        assert!(top_up_command(r#"{"amountCents":2000}"#, Some("has space")).is_none());
    }

    #[test]
    fn an_endpoint_test_takes_no_body() {
        let target = || OutboundHttpTarget::TestEndpoint("alerts".to_owned());
        assert!(matches!(
            parse(target(), b"", None),
            Some(Command::TestEndpoint { name }) if name == "alerts"
        ));
        assert!(parse(target(), b"{}", None).is_none());
    }

    #[test]
    fn an_inbound_test_takes_a_format_and_a_normalized_override() {
        assert!(matches!(
            inbound_command("{}"),
            Some(Command::TestInboundWebhook {
                format: None,
                override_url: None,
                ..
            })
        ));
        for (body, expected) in [
            (r#"{"format":"nightmail"}"#, Format::Bane),
            (r#"{"format":"bane"}"#, Format::Bane),
            (r#"{"format":"inbound"}"#, Format::Inbound),
        ] {
            assert!(
                matches!(
                    inbound_command(body),
                    Some(Command::TestInboundWebhook { format: Some(format), .. }) if format == expected
                ),
                "{body}"
            );
        }
        let Some(Command::TestInboundWebhook {
            override_url: Some(target),
            ..
        }) = inbound_command(r#"{"overrideUrl":"https://hooks.example.com/in"}"#)
        else {
            panic!("an override in its normalized spelling is taken");
        };
        assert_eq!(target.url.0, "https://hooks.example.com/in");
        assert_eq!(target.host.0, "hooks.example.com");
        for body in [
            "",
            "null",
            "[]",
            r#"{"format":"json"}"#,
            r#"{"format":null}"#,
            r#"{"overrideUrl":"http://hooks.example.com/in"}"#,
            r#"{"overrideUrl":"https://HOOKS.example.com/in"}"#,
            r#"{"overrideUrl":""}"#,
            r#"{"overrideUrl":7}"#,
            r#"{"extra":1}"#,
        ] {
            assert!(inbound_command(body).is_none(), "{body}");
        }
    }

    #[test]
    fn a_command_never_prints_its_key_or_override() {
        let top_up = top_up_command(r#"{"amountCents":2000}"#, Some("order-4821"))
            .map(|cmd| format!("{cmd:?}"))
            .unwrap_or_default();
        assert!(top_up.contains("[redacted]"), "{top_up}");
        assert!(!top_up.contains("order-4821"), "{top_up}");
        let test = inbound_command(r#"{"overrideUrl":"https://hooks.example.com/in"}"#)
            .map(|cmd| format!("{cmd:?}"))
            .unwrap_or_default();
        assert!(test.contains("[redacted]"), "{test}");
        assert!(!test.contains("hooks.example.com"), "{test}");
    }

    #[test]
    fn a_card_checkout_sends_stripes_parameters_in_order() {
        let params = checkout_for(2000, false);
        let names: Vec<&str> = params.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "mode",
                "customer",
                "client_reference_id",
                "line_items[0][quantity]",
                "line_items[0][price_data][currency]",
                "line_items[0][price_data][unit_amount]",
                "line_items[0][price_data][tax_behavior]",
                "line_items[0][price_data][product]",
                "allowed_payment_method_types[0]",
                "metadata[bane_workspace]",
                "metadata[bane_env]",
                "metadata[bane_attempt]",
                "payment_intent_data[setup_future_usage]",
                "payment_intent_data[metadata][bane_workspace]",
                "payment_intent_data[metadata][bane_env]",
                "payment_intent_data[metadata][bane_attempt]",
                "invoice_creation[enabled]",
                "invoice_creation[invoice_data][metadata][bane_workspace]",
                "invoice_creation[invoice_data][metadata][bane_env]",
                "invoice_creation[invoice_data][metadata][bane_attempt]",
                "custom_text[submit][message]",
                "success_url",
                "cancel_url",
                "expires_at",
            ]
        );
        assert_eq!(param(&params, "mode"), Some("payment"));
        assert_eq!(param(&params, "customer"), Some("cus_1"));
        assert_eq!(
            param(&params, "line_items[0][price_data][unit_amount]"),
            Some("2000")
        );
        assert_eq!(
            param(&params, "line_items[0][price_data][product]"),
            Some("nightmail_credit")
        );
        assert_eq!(param(&params, "metadata[bane_env]"), Some("dev"));
        assert_eq!(param(&params, "metadata[bane_attempt]"), Some("bpa_1"));
        assert_eq!(
            param(&params, "success_url"),
            Some("https://app.example.com/settings?billing=success&attempt=bpa_1#billing")
        );
        assert_eq!(
            param(&params, "cancel_url"),
            Some("https://app.example.com/settings?billing=canceled#billing")
        );
        assert_eq!(param(&params, "expires_at"), Some("1800000000"));
        assert!(
            param(&params, "custom_text[submit][message]")
                .is_some_and(|message| message.starts_with("Nightmail saves this card"))
        );
    }

    #[test]
    fn a_bank_checkout_saves_only_the_card_and_collects_tax_when_asked() {
        let params = checkout_for(10_000, true);
        let position = |name: &str| params.iter().position(|(held, _)| held == name);
        assert_eq!(
            param(&params, "allowed_payment_method_types[1]"),
            Some("us_bank_account")
        );
        assert_eq!(
            param(&params, "payment_intent_data[setup_future_usage]"),
            None
        );
        assert_eq!(
            param(&params, "payment_method_options[card][setup_future_usage]"),
            Some("off_session")
        );
        assert!(
            position("payment_intent_data[metadata][bane_attempt]")
                < position("payment_method_options[card][setup_future_usage]")
        );
        assert!(
            param(&params, "custom_text[submit][message]")
                .is_some_and(|message| message.starts_with("A bank payment adds credit"))
        );
        let tax = [
            "automatic_tax[enabled]",
            "customer_update[address]",
            "customer_update[name]",
            "tax_id_collection[enabled]",
            "billing_address_collection",
            "success_url",
        ];
        let places: Vec<Option<usize>> = tax.iter().map(|name| position(name)).collect();
        assert!(places.iter().all(Option::is_some), "{places:?}");
        assert!(
            places.windows(2).all(|pair| pair[0] < pair[1]),
            "{places:?}"
        );
        assert!(position("custom_text[submit][message]") < position("automatic_tax[enabled]"));
        assert_eq!(
            param(&checkout_for(9_999, false), "automatic_tax[enabled]"),
            None
        );
    }

    #[test]
    fn names_collapse_to_one_line_and_cut_by_utf16_units() {
        assert_eq!(
            one_line("  Acme\t\n Corp\u{2028}Ltd\u{7f} ", 100),
            "Acme Corp Ltd"
        );
        assert_eq!(one_line("", 100), "");
        assert_eq!(one_line("abcdef", 3), "abc");
        assert_eq!(js_prefix("abc", 10), "abc");
        assert_eq!(js_prefix("ab\u{1f600}c", 4), "ab\u{1f600}");
        assert_eq!(js_prefix("ab\u{1f600}c", 3), "ab\u{fffd}");
        assert_eq!(quoted("a\"b\n"), "\"a\\\"b\\n\"");
        assert_eq!(
            top_up_body(
                "bpa_1",
                "https://checkout.example.com/c/1",
                "2026-12-20T00:00:00.000Z"
            ),
            r#"{"attemptId":"bpa_1","url":"https://checkout.example.com/c/1","expiresAt":"2026-12-20T00:00:00.000Z"}"#
        );
        assert_eq!(
            iso_from_seconds(1_800_000_000.0).as_deref(),
            Some("2027-01-15T08:00:00.000Z")
        );
    }

    #[test]
    fn stripe_answers_are_classified_by_status_and_error() {
        let found = classify(200, br#"{"id":"cus_1"}"#);
        assert_eq!(
            found
                .ok()
                .and_then(|value| value.get("id").and_then(Value::as_str).map(str::to_owned)),
            Some("cus_1".to_owned())
        );

        let page = classify(200, b"<html>").err();
        assert!(
            page.as_ref()
                .is_some_and(|error| error.status == 502 && error.uncertain())
        );

        let missing = classify(
            404,
            br#"{"error":{"type":"invalid_request_error","code":"resource_missing","message":"No such product"}}"#,
        )
        .err();
        assert!(missing.as_ref().is_some_and(|error| {
            !error.uncertain()
                && error.missing()
                && error.reason() == "resource_missing"
                && error.message == "No such product"
        }));

        let declined = classify(
            402,
            br#"{"error":{"type":"card_error","code":"card_declined","decline_code":"insufficient_funds"}}"#,
        )
        .err();
        assert!(declined.as_ref().is_some_and(|error| {
            error.reason() == "insufficient_funds" && error.message == "Stripe refused the request."
        }));

        let limited = classify(429, b"{}").err();
        assert!(limited.as_ref().is_some_and(|error| {
            error.uncertain() && error.kind == "api_error" && error.reason() == "api_error"
        }));
        assert!(
            classify(500, b"")
                .err()
                .is_some_and(|error| error.uncertain())
        );
        assert!(StripeError::network().uncertain());
        assert!(
            !classify(400, b"null")
                .err()
                .is_some_and(|error| error.uncertain())
        );
    }

    #[test]
    fn stripe_retries_wait_with_jitter() {
        assert_eq!(retry_pause(1, 0), Duration::from_millis(200));
        assert_eq!(retry_pause(2, 199), Duration::from_millis(599));
        for _ in 0..32 {
            assert!(jitter_ms() < 200);
        }
    }

    #[test]
    fn the_breaker_opens_on_the_third_failure_and_never_shortens_a_hold() {
        let mut breaker = Breaker::default();
        assert_eq!(breaker.open_until("k", 0), None);
        breaker.trip("k", 0, 5_000, 1_000);
        breaker.trip("k", 0, 5_000, 2_000);
        assert_eq!(breaker.open_until("k", 2_000), None);
        breaker.trip("k", 0, 5_000, 3_000);
        assert_eq!(breaker.open_until("k", 3_000), Some(38_000));
        assert_eq!(breaker.open_until("k", 38_000), None);
        breaker.trip("k", 0, 5_000, 40_000);
        assert_eq!(breaker.open_until("k", 40_000), None);

        breaker.trip("h", 3_600_000, 5_000, 0);
        breaker.trip("h", 0, 5_000, 10);
        breaker.trip("h", 0, 5_000, 20);
        assert_eq!(breaker.open_until("h", 20), Some(ORIGIN_TLS_HOLD_MS));

        breaker.clear("h");
        assert_eq!(breaker.open_until("h", 20), None);
        assert!(!breaker.order.iter().any(|held| held == "h"));
    }

    #[test]
    fn the_breaker_forgets_its_oldest_endpoint_when_full() {
        let mut breaker = Breaker::default();
        for n in 0..=BREAKER_CAPACITY {
            breaker.trip(&format!("c{n}"), 0, 5_000, 0);
        }
        assert_eq!(breaker.holds.len(), BREAKER_CAPACITY);
        assert_eq!(breaker.order.len(), BREAKER_CAPACITY);
        assert!(!breaker.holds.contains_key("c0"));
        assert!(breaker.holds.contains_key("c1"));
    }

    #[test]
    fn retry_after_is_seconds_or_an_http_date() {
        assert_eq!(retry_after_ms(None, 0), 0);
        assert_eq!(retry_after_ms(Some(""), 0), 0);
        assert_eq!(retry_after_ms(Some("120"), 0), 120_000);
        assert_eq!(retry_after_ms(Some(" 1.5 "), 0), 1_500);
        assert_eq!(retry_after_ms(Some("0.0001"), 0), 1);
        assert_eq!(retry_after_ms(Some("-5"), 0), 0);
        assert_eq!(retry_after_ms(Some("1."), 0), 0);
        assert_eq!(retry_after_ms(Some("soon"), 0), 0);
        assert_eq!(retry_after_ms(Some("9999999999"), 0), 604_800_000);
        let at = 784_111_777_000;
        assert_eq!(http_date_ms("Sun, 06 Nov 1994 08:49:37 GMT"), Some(at));
        assert_eq!(http_date_ms("Sun, 06 Nov 1994 08:49:37 UTC"), None);
        assert_eq!(
            retry_after_ms(Some("Sun, 06 Nov 1994 08:49:37 GMT"), at - 30_000),
            30_000
        );
        assert_eq!(
            retry_after_ms(Some("Sun, 06 Nov 1994 08:49:37 GMT"), at + 1),
            0
        );
        assert_eq!(status_retry_after_ms(526, None, 0), ORIGIN_TLS_HOLD_MS);
        assert_eq!(status_retry_after_ms(503, Some("2"), 0), 2_000);
        assert_eq!(status_retry_after_ms(500, None, 0), 0);
    }

    #[test]
    fn custom_headers_never_replace_reserved_or_delivery_headers() {
        let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let merged = merge_headers(
            vec![
                pair("Authorization", " Bearer x "),
                pair("Cookie", "a=b"),
                pair("Proxy-Authorization", "p"),
                pair("x-webhook-event", "custom"),
                pair("User-Agent", "mine"),
                pair("Webhook-Signature", "forged"),
            ],
            vec![
                ("User-Agent", "Nightmail-Webhooks/1.0".to_owned()),
                ("X-Webhook-Event", "email.received".to_owned()),
            ],
        );
        assert_eq!(
            merged,
            vec![
                pair("Authorization", "Bearer x"),
                pair("x-webhook-event", "email.received"),
                pair("User-Agent", "Nightmail-Webhooks/1.0"),
                pair("Content-Type", "application/json"),
            ]
        );
        assert!(reserved_header("PROXY-anything"));
        assert!(reserved_header("Content-Length"));
        assert!(!reserved_header("X-Api-Key"));
        assert_eq!(
            url_host("https://App.Example.com:8443/x").as_deref(),
            Some("app.example.com")
        );
    }

    #[test]
    fn chat_posts_go_only_to_pinned_urls() {
        assert!(pinned_url("slack", "https://hooks.slack.com/services/T0/B0/abc_-9").is_ok());
        assert!(pinned_url("discord", "https://discord.com/api/webhooks/123/tok-en_").is_ok());
        for (kind, url) in [
            ("slack", "https://hooks.slack.com/services/T0/B0"),
            ("slack", "https://hooks.slack.com/services/T0/B0/abc/extra"),
            ("slack", "https://hooks.slack.com/services/T0//abc"),
            ("slack", "https://hooks.slack.com/services/T0/B0/abc\n"),
            ("slack", "http://hooks.slack.com/services/T0/B0/abc"),
            ("slack", "https://discord.com/api/webhooks/123/token"),
            ("discord", "https://discord.com/api/webhooks/12a/token"),
            ("discord", "https://discord.com/api/webhooks/123/"),
            ("discord", "https://discord.com/api/webhooks/123/to/ken"),
        ] {
            let refused = pinned_url(kind, url).err();
            assert_eq!(
                refused.as_ref().map(|failure| failure.code),
                Some("INVALID_CONNECTOR"),
                "{url}"
            );
            assert_eq!(refused.and_then(|failure| failure.field), Some("url"));
        }
    }

    #[test]
    fn chat_text_is_plain() {
        assert_eq!(endpoint_call("alerts"), "endpoints.alerts");
        assert_eq!(endpoint_call("ops-alerts"), "endpoints[\"ops-alerts\"]");
        assert_eq!(endpoint_call("9lives"), "endpoints[\"9lives\"]");
        assert_eq!(
            chat_body("slack", "a <b> & c"),
            r#"{"text":"a &lt;b&gt; &amp; c","mrkdwn":false,"unfurl_links":false,"unfurl_media":false}"#
        );
        assert_eq!(
            discord_plain("Test: endpoints[\"ops-alerts\"] is _ok_\n - item - more"),
            "Test: endpoints\\[\"ops-alerts\"\\] is \\_ok\\_\n \\- item - more"
        );
        assert_eq!(discord_plain("-a"), "\\-a");
        let discord: Value = serde_json::from_str(&chat_body("discord", "a*b")).unwrap_or_default();
        assert_eq!(
            discord,
            json!({ "content": "a\\*b", "allowed_mentions": { "parse": [] }, "flags": 4 })
        );
    }

    #[test]
    fn an_endpoint_test_answers_with_the_status_or_the_reason() {
        let body =
            |posted: Result<u16, PostError>| endpoint_test_answer(posted).ok().map(|ok| ok.body);
        assert_eq!(
            body(Ok(204)).as_deref(),
            Some(r#"{"ok":true,"status":204,"error":null}"#)
        );
        assert_eq!(
            body(Ok(500)).as_deref(),
            Some(r#"{"ok":false,"status":500,"error":"HTTP 500"}"#)
        );
        assert_eq!(
            body(Err(PostError::CoolingDown(1))).as_deref(),
            Some(r#"{"ok":false,"status":null,"error":"WEBHOOK_COOLING_DOWN"}"#)
        );
        assert_eq!(
            body(Err(PostError::Refused(not_a_webhook()))).as_deref(),
            Some(r#"{"ok":false,"status":null,"error":"NOT_A_WEBHOOK"}"#)
        );
        assert_eq!(
            body(Err(PostError::Transport { timeout: true })).as_deref(),
            Some(r#"{"ok":false,"status":null,"error":"NETWORK_ERROR"}"#)
        );
        let failed = endpoint_test_answer(Err(PostError::Refused(stored_url_conflict()))).err();
        assert!(failed.is_some_and(|failure| {
            failure.status == StatusCode::SERVICE_UNAVAILABLE
                && failure.code == "DATABASE_CONFLICT"
                && failure.retryable
        }));
    }

    #[test]
    fn the_thin_event_is_nightmails_message_received() {
        let root = "https://app.example.com/v1/inbound/messages/msg_example";
        let at = "2026-12-19T00:00:00.000Z";
        assert_eq!(
            bane_payload("mev_1", at, root, false, false),
            r#"{"id":"mev_1","type":"message.received","cursor":"0","createdAt":"2026-12-19T00:00:00.000Z","addressId":null,"threadId":"thr_example","messageId":"msg_example","data":{"test":true}}"#
        );
        let full = bane_payload("mev_1", at, root, true, true);
        let parsed: Value = serde_json::from_str(&full).unwrap_or_default();
        assert_eq!(
            parsed["data"],
            json!({
                "test": true,
                "message": {
                    "id": "msg_example",
                    "threadId": "thr_example",
                    "direction": "inbound",
                    "status": "received",
                    "subject": "Test delivery",
                    "from": { "name": "Nightmail", "address": "sender@example.org" },
                    "to": [{ "name": null, "address": "recipient@example.org" }],
                    "cc": [],
                    "replyTo": [],
                    "receivedAt": at,
                    "authentication": { "dmarc": null },
                    "text": "Test delivery",
                    "html": "",
                    "bodyTruncated": false,
                    "attachments": [],
                },
                "raw": "From: Nightmail <sender@example.org>\r\nTo: recipient@example.org\r\nSubject: Test delivery\r\n\r\nTest delivery",
                "rawUrl": "https://app.example.com/v1/inbound/messages/msg_example/raw",
            })
        );
        let place = |needle: &str| full.find(needle);
        assert!(place("\"message\":{") < place("\"raw\":"));
        assert!(place("\"raw\":") < place("\"rawUrl\":"));
        let raw_only: Value =
            serde_json::from_str(&bane_payload("mev_1", at, root, false, true)).unwrap_or_default();
        assert!(raw_only["data"].get("message").is_none());
        assert!(raw_only["data"].get("rawUrl").is_some());
    }

    #[test]
    fn the_inbound_format_is_email_received_field_for_field() {
        let at = "2026-12-19T00:00:00.000Z";
        let body = inbound_payload("2026-12-19T00:00:00.001Z", at, "mwh_1", "Ops \"hook\"");
        let parsed: Value = serde_json::from_str(&body).unwrap_or_default();
        let from = json!({
            "text": "Nightmail <sender@example.org>",
            "addresses": [{ "name": "Nightmail", "address": "sender@example.org" }],
        });
        let to = json!({
            "text": "recipient@example.org",
            "addresses": [{ "name": null, "address": "recipient@example.org" }],
        });
        assert_eq!(
            parsed,
            json!({
                "event": "email.received",
                "timestamp": "2026-12-19T00:00:00.001Z",
                "email": {
                    "id": "msg_example",
                    "messageId": "<test@example.org>",
                    "from": from,
                    "to": to,
                    "recipient": "recipient@example.org",
                    "envelopeRecipients": ["recipient@example.org"],
                    "subject": "Test delivery",
                    "receivedAt": at,
                    "threadId": "thr_example",
                    "spam": { "isJunk": false, "reason": null },
                    "parsedData": {
                        "messageId": "<test@example.org>",
                        "date": at,
                        "subject": "Test delivery",
                        "from": from,
                        "to": to,
                        "cc": null,
                        "bcc": null,
                        "replyTo": null,
                        "textBody": "Test delivery",
                        "htmlBody": null,
                        "raw": "From: Nightmail <sender@example.org>\r\nTo: recipient@example.org\r\nSubject: Test delivery\r\n\r\nTest delivery",
                        "attachments": [],
                        "headers": { "subject": "Test delivery" },
                    },
                    "cleanedContent": {
                        "html": null,
                        "text": "Test delivery",
                        "hasHtml": false,
                        "hasText": true,
                        "attachments": [],
                        "headers": { "subject": "Test delivery" },
                    },
                },
                "endpoint": { "id": "mwh_1", "name": "Ops \"hook\"", "type": "webhook" },
            })
        );
        assert!(body.starts_with("{\"event\":\"email.received\",\"timestamp\":"));
        assert!(body.find("\"parsedData\":") < body.find("\"cleanedContent\":"));
        assert!(body.find("\"cleanedContent\":") < body.find("\"endpoint\":"));
    }
}
