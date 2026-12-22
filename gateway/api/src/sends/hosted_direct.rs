//! Live hosted screened HTTP accept path for `POST /v1/emails/send` and `POST /v1/emails/batch`
//! (`api/src/sending/{routes,front-door,admission,hosted-sending}.ts`, `api/src/core/idempotency.ts`).
//!
//! Never calls AWS SESv2 `SendEmail` synchronously on accept; commits durable rows to Postgres and
//! returns wake keys (`pg_notify`) plus `x-nightmail-dispatch-wake` for the Worker edge.
//!
//! The order is TypeScript's (`admitEmails` -> `claimedSend` -> `prepareFrontDoor` -> `admitSends`):
//! the key and its minute budget, the runtime overrides, the Idempotency-Key's claim, the precheck
//! (`send_admission` without the send locks), recipient eligibility, the classifier outside every
//! lock, then the one admission statement (in a transaction with the claim's completion when the
//! request has a key). Every decision is `send_admission`'s: nothing here re-implements a rule.
//!
//! Owned bodies are `crate::send`'s positive grammar (plain text, transactional, no attachments,
//! templates, replies, scheduling or `html`): anything else is `Unowned` before a statement runs.
//!
//! Stage 2 worker `w4` owns this file exclusively. SQL statement prefix: `send_r8a_dir_`.
//! Do not change the public (`pub(crate)`) types or function signatures below without updating
//! callers in Stage 3.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::{HeaderName, HeaderValue, RETRY_AFTER};
use bytes::BytesMut;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{IsNull, ToSql, Type};

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::{HostedSendConfig, HostedSendMode, Owned, ScreenMode};
use crate::db::{self, Database, Statement, WriteTx, column, key_columns, list};
use crate::emails::Outcome;
use crate::html_screen::{self, HtmlSupport, ReadHtmlError};
use crate::log;
use crate::origin::ShadowDigest;
use crate::reads::SharedState;
use crate::respond::{Details, Failure, Recipient, RequestId, Required, SEND_EMAIL_ON};
use crate::send::{self, Submission};
use crate::writes;

use super::jevf::{
    self, ScreenCallContext, ScreenError, ScreenMeasure, ScreenOptions, ScreenRefusal,
    ScreenRequest, ScreenResult, ScreenScope, ScreenSnapshot,
};
use super::overrides::{
    self, ClassifierMode, ContentRules, OverrideExec, PolicyConfig, PolicyInput,
    ScreenPolicyOverrides,
};
use super::screen_pool::{self, SendScreenBudget};

pub(crate) const BATCH_SCREEN_CONCURRENCY: usize = 4;
pub(crate) const BULK_RECIPIENTS: usize = 10;
pub(crate) const BULK_COPIES: usize = 10;

/// `api/src/core/idempotency.ts CRASHED_SECONDS`, in milliseconds.
const CRASHED_MS: i64 = 600_000;
/// `api/src/sending/hosted-sending.ts simulatorSuffix`.
const SIMULATOR_SUFFIX: &str = "@simulator.amazonses.com";
/// `api/src/brand.ts productName`.
const PRODUCT: &str = "Nightmail";
/// `api/src/domains/claims.ts platformLabel` and `fixtureLabel`, as `platformPolicy` sends their sources.
const PLATFORM_RESERVED: &str = "^(?:dev|e2e(?:-[a-z0-9-]+)?|in|domainconnect|imap|smtp|tracker)$";
const PLATFORM_FIXTURES: &str = "^e2e(?:-[a-z0-9-]+)?$";
/// The members of a send body this module reads (`crate::send::owned_hosted` owns nothing else).
const OWNED_FIELDS: [&str; 16] = [
    "attachments",
    "bcc",
    "cc",
    "from",
    "fromName",
    "headers",
    "html",
    "kind",
    "region",
    "replyTo",
    "screen",
    "subject",
    "text",
    "to",
    "tracking",
    "unsubscribe",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendKind {
    Single,
    Batch,
}

impl SendKind {
    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::Single => "/v1/emails/send",
            Self::Batch => "/v1/emails/batch",
        }
    }

    pub(crate) fn is_batch(self) -> bool {
        matches!(self, Self::Batch)
    }
}

/// The request as `crate::send` owns it: a single send or a batch.
#[derive(Debug)]
enum Mails {
    One(Box<send::Send>),
    Many(send::Batch),
}

impl Mails {
    fn submission(&self) -> &dyn Submission {
        match self {
            Self::One(mail) => mail.as_ref(),
            Self::Many(mails) => mails,
        }
    }

    fn canonical(&self) -> String {
        match self {
            Self::One(mail) => mail.canonical(),
            Self::Many(mails) => mails.canonical(),
        }
    }
}

/// One mail of the request, read back from its canonical form (`crate::send` keeps its fields private).
#[derive(Debug)]
struct Mail {
    from: String,
    from_name: Option<String>,
    to: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    subject: String,
    text: Option<String>,
    html: Option<String>,
    /// The request's own headers (not the unsubscribe pair the snapshot adds).
    headers: Vec<(String, String)>,
}

impl Mail {
    /// A mail of the owned grammar, or None: a member this module does not read (html above all)
    /// is never guessed at, even if `crate::send` came to own it.
    fn read(value: &Value) -> Option<Self> {
        let mail = value.as_object()?;
        if mail.keys().any(|key| !OWNED_FIELDS.contains(&key.as_str())) {
            return None;
        }
        let unsupported = mail.get("kind").is_some_and(|kind| kind != "transactional")
            || mail
                .get("screen")
                .is_some_and(|screen| !matches!(screen, Value::Bool(false)))
            || mail
                .get("attachments")
                .is_some_and(|files| files.as_array().is_none_or(|files| !files.is_empty()));
        if unsupported {
            return None;
        }
        let text = |name: &str| mail.get(name).and_then(Value::as_str).map(str::to_owned);
        let addresses = |name: &str| match mail.get(name) {
            None => Some(Vec::new()),
            Some(value) => strings(value),
        };
        let to = match mail.get("to")? {
            Value::String(one) => vec![one.clone()],
            many => strings(many)?,
        };
        let headers = match mail.get("headers") {
            None => Vec::new(),
            Some(Value::Array(headers)) => headers
                .iter()
                .map(|header| {
                    Some((
                        header.get("name")?.as_str()?.to_owned(),
                        header.get("value")?.as_str()?.to_owned(),
                    ))
                })
                .collect::<Option<_>>()?,
            Some(_) => return None,
        };
        let body_text = text("text");
        let body_html = text("html");
        if body_text.is_none() && body_html.is_none() {
            return None;
        }
        Some(Self {
            from: text("from")?,
            from_name: text("fromName"),
            to,
            cc: addresses("cc")?,
            bcc: addresses("bcc")?,
            subject: text("subject")?,
            text: body_text,
            html: body_html,
            headers,
        })
    }

    /// `from.split('@')[1]`.
    fn host(&self) -> &str {
        self.from.split('@').nth(1).unwrap_or("")
    }

    /// To, cc and bcc as sent, duplicates kept (`hostedCost` counts each).
    fn recipients(&self) -> impl Iterator<Item = &String> {
        self.to.iter().chain(&self.cc).chain(&self.bcc)
    }

    /// The same, lower-cased (`destinations`).
    fn destinations(&self) -> Vec<String> {
        self.recipients()
            .map(|address| address.to_ascii_lowercase())
            .collect()
    }
}

fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

/// Opaque validated hosted send request constructed by [`prepare`]. Stage 2 worker `w4` owns its
/// private fields without altering [`prepare`] or [`execute`].
#[derive(Debug)]
pub(crate) struct PreparedSend {
    kind: SendKind,
    mails: Mails,
    items: Vec<Mail>,
}

/// Outcome returned to `routes.rs::send_hosted`.
pub(crate) enum HostedSent {
    /// Request shape, key type (sender-bound / approval-backed), BYO connection, or disabled gate:
    /// nothing was charged, claimed, or written. Caller passes through (or returns 204 if shadow).
    Unowned,
    /// Authenticated shadow dry-run completed with strictly zero mutations; caller returns 204.
    ShadowDone,
    /// Request was answered natively (202 receipt or refusal).
    Answered {
        outcome: Box<Outcome>,
        /// `<accountId>:<region>` keys for best-effort `pg_notify('bane_priority', ...)`.
        wake_keys: Vec<String>,
        /// Optional `x-nightmail-dispatch-wake` header value emitted only to an authenticated edge
        /// (`<accountId>:<region>:<count>:<priority>`, comma-separated per partition).
        wake_header: Option<String>,
    },
}

/// Strips Unicode bidi embedding/override/isolate controls (`U+202A..=U+202E`, `U+2066..=U+2069`) from
/// plain-text fields of a probation copy (`api/src/screening/screened-html.ts:30 screenedText`).
pub(crate) fn screened_text(value: &str) -> String {
    jevf::probation_text(value)
}

/// Rendered `send_admission` refusal for reuse by extended hosted-send routes (byte-for-byte parity
/// with `gateway/api/fixtures/hosted/refusals.json`).
pub(crate) struct RenderedRefusal {
    pub(crate) outcome: Box<Outcome>,
    pub(crate) limit_reached: bool,
    pub(crate) status: u16,
    pub(crate) code: &'static str,
}

impl std::fmt::Debug for RenderedRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenderedRefusal")
            .field("status", &self.status)
            .field("code", &self.code)
            .field("limit_reached", &self.limit_reached)
            .finish()
    }
}

/// Installation-side `send_admission` policy object (`limits`, `simulated: false`, `multiTenant`,
/// `regional`, `trustedPool`, `requireDmarc`, `platform`, `platformWorkspace`, `caps`, `headroom`,
/// `emailUc`, `builtin`, `readiness: null`). Callers merge `stage`, `locks`, `mails`, and charges.
pub(crate) fn admission_policy_base(settings: &Owned) -> Option<Map<String, Value>> {
    let site = Site::of(settings)?;
    let empty = Charge {
        cost: 0,
        marketing: 0,
        billable: 0,
    };
    let Value::Object(mut map) =
        policy(&site.policy_inputs(), "none", &Value::Array(vec![]), &empty)?
    else {
        return None;
    };
    map.remove("stage");
    map.remove("locks");
    map.remove("mails");
    map.remove("cost");
    map.remove("marketing");
    map.remove("billable");
    Some(map)
}

/// Formats a `send_admission` refusal (`allowed: false`) using the shared 44-code mapper and logs
/// any unreproduced/unknown code.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_admission_refusal(
    settings: &Owned,
    decision: &Map<String, Value>,
    batch: bool,
    count: usize,
    oversize: &[Option<ScreenRefusal>],
    workspace: Option<String>,
    timing: Duration,
    request_id: &RequestId,
) -> RenderedRefusal {
    let reply = match Site::of(settings) {
        Some(site) => {
            let local = Local {
                batch,
                count,
                oversize,
            };
            let (reply, note) = refusal(decision, &site.refusal_site(), &local);
            if let Some((code, refusal_code)) = note {
                let mut fields = vec![
                    ("requestId", request_id.to_string().into()),
                    ("code", code.into()),
                ];
                if let Some(refusal_code) = refusal_code {
                    fields.push(("refusal", refusal_code.into()));
                }
                log::write("error", fields);
            }
            reply
        }
        None => Reply::internal(),
    };
    let limit_reached = reply.limit_reached();
    let (status, code) = reply.status_code();
    let rendered = reply.render(request_id);
    RenderedRefusal {
        outcome: Box::new(Outcome {
            workspace,
            timing,
            etag: None,
            status: rendered.status,
            content_type: None,
            headers: rendered.headers,
            lease: None,
            result: rendered.result,
        }),
        limit_reached,
        status,
        code,
    }
}

/// Formats `422 RECIPIENT_INELIGIBLE` from `eligibility.sql` rows.
pub(crate) fn render_ineligible_refusal(
    rows: &[Value],
    batch: bool,
    count: usize,
    workspace: Option<String>,
    timing: Duration,
    request_id: &RequestId,
) -> Box<Outcome> {
    let rendered = recipient_ineligible(rows, batch, count).render(request_id);
    Box::new(Outcome {
        workspace,
        timing,
        etag: None,
        status: rendered.status,
        content_type: None,
        headers: rendered.headers,
        lease: None,
        result: rendered.result,
    })
}

/// Builds `(wake_keys, wake_header)` for non-held admitted emails from a `send_admission` decision.
pub(crate) fn dispatch_wake(
    decision: &Map<String, Value>,
    held: &[bool],
) -> (Vec<String>, Option<String>) {
    wake(decision, held)
}

/// `api/src/sending/hosted-sending.ts:46-55` bulk check for a single transactional envelope.
pub(crate) fn is_bulk_envelope(recipients: &[&str], headers: &[(&str, &str)]) -> bool {
    let real = recipients
        .iter()
        .filter(|addr| is_real_destination(addr))
        .count();
    real >= BULK_RECIPIENTS
        || headers
            .iter()
            .any(|(name, value)| list_header(name) || bulk_precedence(name, value))
}

/// `api/src/sending/hosted-sending.ts` `realDestination` (excludes `@simulator.amazonses.com`).
pub(crate) fn is_real_destination(address: &str) -> bool {
    !address.to_ascii_lowercase().ends_with(SIMULATOR_SUFFIX)
}

/// Formats epoch milliseconds as an IMF-fixdate `Retry-After` HTTP-date.
pub(crate) fn format_http_date(ms: i64) -> Option<String> {
    http_date(ms)
}

/// Parses and validates a canonical hosted send body before any DB access or admission-guard check.
/// Never parses HTML: any `html` field is kept as a raw string and inspected only after API-key
/// authentication. Returns `None` (`Unowned`, zero charge/side effects) for unsupported shapes.
pub(crate) fn prepare(
    kind: SendKind,
    body: &[u8],
    idempotency_key: Option<&str>,
) -> Option<PreparedSend> {
    let mails = match kind {
        SendKind::Single => Mails::One(Box::new(send::owned_hosted(body, idempotency_key)?)),
        SendKind::Batch => Mails::Many(send::owned_batch_hosted(body, idempotency_key)?),
    };
    let canonical: Value = serde_json::from_str(&mails.canonical()).ok()?;
    let items = match kind {
        SendKind::Single => vec![Mail::read(&canonical)?],
        SendKind::Batch => canonical
            .get("emails")?
            .as_array()?
            .iter()
            .map(Mail::read)
            .collect::<Option<Vec<_>>>()?,
    };
    (items.len() == mails.submission().count()).then_some(PreparedSend { kind, mails, items })
}

/// Executes a validated hosted send in `on` or `shadow` mode.
/// Returns `HostedSent::Unowned` cleanly when `settings.hosted_sends` is `Off` or `hosted_send`
/// is `None`, or whenever a pre-charge gate excludes the request (sender-bound, approval-backed,
/// ready BYO connection, or unported `html`).
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    prepared: PreparedSend,
    request_id: RequestId,
    shadow: Option<ShadowDigest>,
) -> HostedSent {
    let Some(site) = Site::of(settings) else {
        if shadow.is_none() {
            tracing::info!(
                code = "HOSTED_SEND_UNOWNED",
                reason = "site",
                batch = prepared.kind.is_batch()
            );
        }
        return HostedSent::Unowned;
    };
    // A built-in domain's mail has pre-queries of its own (builtin-*.sql): TypeScript's until they are owned.
    let builtin = settings.builtin_domain.as_deref();
    if prepared
        .items
        .iter()
        .any(|mail| overrides::is_builtin_host(builtin, mail.host()))
    {
        if shadow.is_none() {
            tracing::info!(
                code = "HOSTED_SEND_UNOWNED",
                reason = "builtin",
                batch = prepared.kind.is_batch()
            );
        }
        return HostedSent::Unowned;
    }
    match shadow {
        Some(digest) => {
            let run = Shadow {
                db,
                site: &site,
                shared,
                prepared: &prepared,
                request_id,
            };
            run.compare(key_hash, &digest).await
        }
        None if settings.hosted_sends.is_on() => {
            live(db, &site, shared, key_hash, &prepared, request_id).await
        }
        // Shadow mode owns nothing but the edge's tagged copies.
        None => HostedSent::Unowned,
    }
}

/// Whether the installation is one this module answers for at all.
fn gate_open(
    mode: HostedSendMode,
    configured: bool,
    multi_tenant: bool,
    live: Option<bool>,
    aws: bool,
) -> bool {
    mode.is_enabled() && configured && multi_tenant && live == Some(true) && aws
}

/// What every request reads of the installation.
struct Site<'a> {
    settings: &'a Owned,
    hs: &'a HostedSendConfig,
    public_url: &'a str,
    /// DISPATCH_DAILY_HEADROOM_PERCENT as the policy's JSON number.
    headroom: Value,
    headroom_text: &'a str,
}

impl<'a> Site<'a> {
    fn of(settings: &'a Owned) -> Option<Self> {
        let open = gate_open(
            settings.hosted_sends,
            settings.hosted_send.is_some(),
            settings.multi_tenant,
            settings.live_enabled,
            settings.aws_credentials.is_some(),
        );
        if !open {
            return None;
        }
        let headroom_text = settings.daily_headroom_percent.as_deref()?;
        Some(Self {
            settings,
            hs: settings.hosted_send.as_ref()?,
            public_url: settings.public_url.as_deref()?,
            headroom: headroom_number(headroom_text)?,
            headroom_text,
        })
    }

    fn policy_inputs(&self) -> PolicyInputs<'_> {
        PolicyInputs {
            regional: self.settings.regional_sending == Some(true),
            trusted_pool: self.hs.trusted_pool,
            require_dmarc: self.hs.require_dmarc_for_bulk,
            public_url: self.public_url,
            platform_workspace: self.hs.platform_domain_workspace.as_deref(),
            headroom: &self.headroom,
            builtin_scope: self
                .settings
                .builtin_domain
                .as_ref()
                .map(|_| self.settings.builtin_scope),
        }
    }

    fn refusal_site(&self) -> RefusalSite<'_> {
        RefusalSite {
            public_url: self.public_url,
            builtin_scope: self.settings.builtin_scope,
        }
    }

    fn policy_config(&self) -> PolicyConfig<'_> {
        PolicyConfig {
            hosted_screen: self.hs.hosted_screen,
            trusted_pool: self.hs.trusted_pool,
            builtin_domain: self.settings.builtin_domain.as_deref(),
        }
    }
}

/// `z.coerce.number()` of the setting, as JSON.stringify writes it: 10 for "10" and "10.0".
fn headroom_number(text: &str) -> Option<Value> {
    let value: f64 = text.parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    if value.fract() == 0.0 && (0.0..=100.0).contains(&value) {
        let digits = text.split('.').next().unwrap_or("");
        let whole: u64 = if digits.is_empty() {
            0
        } else {
            digits.parse().ok()?
        };
        return Some(Value::from(whole));
    }
    serde_json::Number::from_f64(value).map(Value::Number)
}

// ---------- statements ----------

/// The gated key statement without an Idempotency-Key (`credential.sql`'s charge and touch behind
/// `read_statement_gated!`): a sender-bound or approval-backed key, and a workspace with a ready
/// connection of its own AWS account, are neither charged nor touched (`_r5c_owned` false, `used` NULL).
static CREDENTIAL: Statement = crate::reads::read_statement_gated!(
    "send_r8a_dir_credential",
    crate::reads::auth_params!(),
    "NOT EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = credential.workspace_id AND pc.state = 'ready' AND pc.kind <> 'shared')",
    "SELECT EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = credential.workspace_id AND pc.state = 'ready' AND pc.kind <> 'shared') AS byo"
);

/// The same with an Idempotency-Key (`credential-key.sql`): `$4` the path, `$5` the key. A duplicate
/// of a request still holding its key is not charged (`idempotency_admits`); the CASE asks the
/// key's try-lock only for a key that may send in a workspace on the shared connection.
static CREDENTIAL_KEY: Statement = crate::reads::read_statement_gated!(
    "send_r8a_dir_credential_key",
    crate::reads::auth_params!(Type::TEXT, Type::TEXT),
    "CASE WHEN EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = credential.workspace_id AND pc.state = 'ready' AND pc.kind <> 'shared') THEN false
  WHEN NOT (credential.permissions ?| ARRAY['manage','send']) THEN true
  ELSE idempotency_admits(credential.workspace_id, credential.id, $4, $5) END",
    "SELECT EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = credential.workspace_id AND pc.state = 'ready' AND pc.kind <> 'shared') AS byo"
);

/// Non-charging authentication and eligibility probe used before parsing an incoming `html` body.
/// `gate` is always `false` so `api_request_budgets` and `last_used_at` stay untouched; invalid,
/// revoked, or expired keys return 401 before any HTML parse, while sender-bound, approval-backed,
/// unauthorized, BYO, or rate-limited keys yield `allow_parse = false` and pass through uncharged.
static CREDENTIAL_HTML_PROBE: Statement = crate::reads::read_statement_gated!(
    "send_r8a_dir_credential_html_probe",
    crate::reads::auth_params!(),
    "false",
    "SELECT coalesce((NOT credential.ended AND credential.grant_id IS NULL AND credential.sender_id IS NULL      AND credential.permissions ?| ARRAY['manage','send']      AND NOT EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = credential.workspace_id AND pc.state = 'ready' AND pc.kind <> 'shared')      AND coalesce((SELECT b.used FROM api_request_budgets b WHERE b.workspace_id = credential.workspace_id AND b.key_id = credential.id AND b.window_start = date_trunc('minute', now())), 0) < credential.max_requests), false) AS allow_parse"
);

/// Shadow mode's key lookup: a plain read. No budget, no `last_used_at`.
static CREDENTIAL_SHADOW: Statement = Statement::read(
    "send_r8a_dir_credential_shadow",
    &[Type::TEXT],
    "SELECT k.id AS key_id, k.workspace_id, k.permissions, k.domains,
  (g.grant_id IS NOT NULL OR k.sender_id IS NOT NULL) AS delegated,
  (k.revoked_at IS NOT NULL OR coalesce(k.expires_at <= now(), false)) AS ended,
  EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = k.workspace_id AND pc.state = 'ready' AND pc.kind <> 'shared') AS byo
FROM api_keys k LEFT JOIN mail_grant_objects g ON g.workspace_id = k.workspace_id AND g.kind = 'api_key' AND g.resource = k.id
WHERE k.hash = $1",
);

const TEXT_4: &[Type] = &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT];
const TEXT_5: &[Type] = &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT];
const COMPLETE_PARAMS: &[Type] = &[Type::JSONB, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT];
const COMPLETE_FENCED_PARAMS: &[Type] = &[
    Type::JSONB,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
];
const PRECHECK_PARAMS: &[Type] = &[Type::TEXT, Type::JSONB, Type::JSONB, Type::TEXT];
const ELIGIBILITY_PARAMS: &[Type] = &[Type::JSONB, Type::TEXT];
const SCREEN_REJECTED_PARAMS: &[Type] = &[Type::TEXT, Type::JSONB];
/// `$1` key id, `$2` workspace, `$3` permissions, `$4` domains, `$5` rows, `$6` policy, `$7` simulated,
/// `$8` status, `$9` scheduled_at (text, cast in the statement).
const ADMISSION_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::JSONB,
    Type::JSONB,
    Type::JSONB,
    Type::JSONB,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
];
const LIMIT_NOTICE_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::JSONB,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
];
/// `hosted_allowance_read(wid text, incoming int, marketing int, first_week int, NULL, NULL, headroom numeric)`
/// takes `$5` to `$9`; the intervals are text the statement casts.
const LIMIT_CARD_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::INT4,
    Type::INT4,
    Type::INT4,
    Type::NUMERIC,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
];

static CLAIM: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8a_dir_claim",
        TEXT_5,
        db::hosted_fixture_sql(include_str!("../../fixtures/hosted/statements/claim.sql")),
    )
});
static CLAIM_COMPLETE: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8a_dir_claim_complete",
        COMPLETE_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/claim-complete.sql"
        )),
    )
});
/// `completeHeld`: the claim only while it is still this request's, pending and with its hash.
static CLAIM_COMPLETE_FENCED: Statement = Statement::write(
    "send_r8a_dir_claim_complete_fenced",
    COMPLETE_FENCED_PARAMS,
    "UPDATE sending_idempotency SET result = $1::jsonb WHERE workspace_id = $2 AND actor_key_id = $3 AND path = $4 AND request_key = $5 AND result IS NULL AND request_hash = $6 RETURNING 1",
);
/// `freeCrashedKey`: a pending claim of this request over ten minutes old by the database's clock.
static CLAIM_FREE_CRASHED: Statement = Statement::write(
    "send_r8a_dir_claim_free_crashed",
    TEXT_5,
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 AND request_key = $4 AND result IS NULL AND request_hash = $5 AND created_at < clock_timestamp() - make_interval(secs => 600) RETURNING 1",
);
static CLAIM_RELEASE: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8a_dir_claim_release",
        TEXT_4,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/claim-release.sql"
        )),
    )
});
/// `release(db, scope, held)`: only a claim that is still this request's, by its hash.
static CLAIM_RELEASE_FENCED: Statement = Statement::write(
    "send_r8a_dir_claim_release_fenced",
    TEXT_5,
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 AND request_key = $4 AND result IS NULL AND request_hash = $5",
);
static PRECHECK: LazyLock<Statement> = LazyLock::new(|| {
    Statement::read(
        "send_r8a_dir_precheck",
        PRECHECK_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/precheck.sql"
        )),
    )
});
static ELIGIBILITY: LazyLock<Statement> = LazyLock::new(|| {
    Statement::read(
        "send_r8a_dir_eligibility",
        ELIGIBILITY_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/eligibility.sql"
        )),
    )
});
static SCREEN_REJECTED: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8a_dir_screen_rejected",
        SCREEN_REJECTED_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/screen-rejected.sql"
        )),
    )
});
static ADMISSION: LazyLock<Statement> = LazyLock::new(|| {
    Statement::send_write(
        "send_r8a_dir_admission",
        ADMISSION_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/admission.sql"
        )),
    )
});
static ADMISSION_COUNTED: LazyLock<Statement> = LazyLock::new(|| {
    Statement::send_write(
        "send_r8a_dir_admission_counted",
        ADMISSION_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/admission-counted.sql"
        )),
    )
});
static LIMIT_NOTICE: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8a_dir_limit_notice",
        LIMIT_NOTICE_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/limit-notice.sql"
        )),
    )
});
static LIMIT_OPERATOR_CARD: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8a_dir_limit_operator_card",
        LIMIT_CARD_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/limit-operator-card.sql"
        )),
    )
});

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &CREDENTIAL,
        &CREDENTIAL_KEY,
        &CREDENTIAL_HTML_PROBE,
        &CREDENTIAL_SHADOW,
        LazyLock::force(&CLAIM),
        LazyLock::force(&CLAIM_COMPLETE),
        &CLAIM_COMPLETE_FENCED,
        &CLAIM_FREE_CRASHED,
        LazyLock::force(&CLAIM_RELEASE),
        &CLAIM_RELEASE_FENCED,
        LazyLock::force(&PRECHECK),
        LazyLock::force(&ELIGIBILITY),
        LazyLock::force(&SCREEN_REJECTED),
        LazyLock::force(&ADMISSION),
        LazyLock::force(&ADMISSION_COUNTED),
        LazyLock::force(&LIMIT_NOTICE),
        LazyLock::force(&LIMIT_OPERATOR_CARD),
    ]
}

/// A non-negative decimal below 10,000 as Postgres's binary `numeric` (the headroom the operator
/// card's `hosted_allowance_read` takes; the statement is generated and casts nothing).
#[derive(Debug, PartialEq)]
struct Numeric {
    /// Base-10,000 digits: the whole part, then the fraction in groups of four.
    digits: Vec<i16>,
    scale: i16,
}

impl Numeric {
    fn parse(text: &str) -> Option<Self> {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let plain = whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit());
        if !plain || whole.len() + fraction.len() == 0 || fraction.len() > 16 {
            return None;
        }
        let first: i16 = if whole.is_empty() {
            0
        } else {
            whole.parse().ok().filter(|n| (0..10_000).contains(n))?
        };
        let mut digits = vec![first];
        let mut padded = fraction.to_owned();
        while !padded.len().is_multiple_of(4) {
            padded.push('0');
        }
        for group in padded.as_bytes().chunks(4) {
            digits.push(std::str::from_utf8(group).ok()?.parse().ok()?);
        }
        Some(Self {
            digits,
            scale: i16::try_from(fraction.len()).ok()?,
        })
    }
}

impl ToSql for Numeric {
    fn to_sql(
        &self,
        _ty: &Type,
        out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        let count = i16::try_from(self.digits.len())?;
        out.extend_from_slice(&count.to_be_bytes());
        // Weight 0 (the first digit is the units group) and a positive sign.
        out.extend_from_slice(&0_i16.to_be_bytes());
        out.extend_from_slice(&0_i16.to_be_bytes());
        out.extend_from_slice(&self.scale.to_be_bytes());
        for digit in &self.digits {
            out.extend_from_slice(&digit.to_be_bytes());
        }
        Ok(IsNull::No)
    }

    fn accepts(ty: &Type) -> bool {
        *ty == Type::NUMERIC
    }

    tokio_postgres::types::to_sql_checked!();
}

// ---------- the policy send_admission is given ----------

/// `api/src/sending/admission.ts policy`: the generated policy's constants (`limits`, `caps`, `emailUc`).
static POLICY_BASE: LazyLock<Option<Map<String, Value>>> = LazyLock::new(|| {
    let file: Value =
        serde_json::from_str(include_str!("../../fixtures/hosted/policy-prod.json")).ok()?;
    file.get("policy")?.as_object().cloned()
});

/// The settings the policy reads.
struct PolicyInputs<'a> {
    regional: bool,
    trusted_pool: bool,
    require_dmarc: bool,
    public_url: &'a str,
    platform_workspace: Option<&'a str>,
    headroom: &'a Value,
    /// NIGHTMAIL_BUILTIN_SEND_SCOPE when the installation has a built-in domain.
    builtin_scope: Option<&'a str>,
}

/// `api/src/sending/admission.ts charges` for live mail without `kind: "marketing"`.
struct Charge {
    cost: usize,
    marketing: usize,
    billable: usize,
}

impl Charge {
    /// Every recipient is charged and billable; a bulk mail's count as marketing (never ramped).
    fn of(mails: &[Mail], bulk: &[bool]) -> Self {
        let mut charge = Self {
            cost: 0,
            marketing: 0,
            billable: 0,
        };
        for (mail, bulk) in mails.iter().zip(bulk) {
            let recipients = mail.recipients().count();
            charge.cost += recipients;
            charge.billable += recipients;
            if *bulk {
                charge.marketing += recipients;
            }
        }
        charge
    }
}

/// `platformHost`: PUBLIC_URL's host, lower-cased, without a trailing dot.
fn platform_host(public_url: &str) -> String {
    let rest = public_url
        .split_once("://")
        .map_or(public_url, |(_, rest)| rest);
    let host = match rest.strip_prefix('[') {
        Some(_) => rest.split_inclusive(']').next().unwrap_or(rest),
        None => rest.split([':', '/', '?', '#']).next().unwrap_or(rest),
    };
    host.to_ascii_lowercase().trim_end_matches('.').to_owned()
}

/// The policy parameter: the installation's side (`policy()`), then the request's (`stage`, `locks`,
/// `mails` and the charges). Nothing when the generated policy file is not what the generator writes.
fn policy(inputs: &PolicyInputs<'_>, locks: &str, mails: &Value, charge: &Charge) -> Option<Value> {
    let base = POLICY_BASE.as_ref()?;
    let limits = base.get("limits")?;
    let builtin = match inputs.builtin_scope {
        None => Value::Null,
        Some(scope) => {
            let caps = limits.get("builtin")?.get(scope)?;
            json!({ "scope": scope, "perDay": caps.get("perDay")?, "perMinute": caps.get("perMinute")? })
        }
    };
    let owner = inputs.platform_workspace.filter(|_| inputs.regional);
    Some(json!({
        "limits": limits,
        "simulated": false,
        "multiTenant": true,
        "regional": inputs.regional,
        "trustedPool": inputs.trusted_pool,
        "requireDmarc": inputs.require_dmarc,
        "platform": {
            "host": platform_host(inputs.public_url),
            "owner": owner,
            "reserved": PLATFORM_RESERVED,
            "fixtures": PLATFORM_FIXTURES,
        },
        "platformWorkspace": inputs.platform_workspace,
        "caps": base.get("caps")?,
        "headroom": inputs.headroom,
        "emailUc": base.get("emailUc")?,
        "builtin": builtin,
        "readiness": null,
        "stage": "send",
        "locks": locks,
        "mails": mails,
        "cost": charge.cost,
        "marketing": charge.marketing,
        "billable": charge.billable,
    }))
}

/// `admissionMails`: `crate::send`'s, with TypeScript's own finding (the screen's size refusal) marked
/// and `bodyBytes` updated when a probation copy replaced the submitted body.
fn policy_mails(
    mails: &dyn Submission,
    oversize: &[Option<ScreenRefusal>],
    marks: Option<&[Mark]>,
) -> Option<Value> {
    let mut list: Value = serde_json::from_str(&mails.mails()).ok()?;
    let items = list.as_array_mut()?;
    if items.len() != oversize.len() {
        return None;
    }
    for (index, (item, oversize)) in items.iter_mut().zip(oversize).enumerate() {
        let obj = item.as_object_mut()?;
        obj.insert("oversize".into(), oversize.is_some().into());
        if let Some(copy) = marks
            .and_then(|list| list.get(index))
            .and_then(|mark| mark.cleaned.as_ref())
        {
            let body_bytes = copy.html.as_deref().map_or(0, str::len)
                + copy.text.as_deref().map_or(0, str::len)
                + copy.subject.len();
            obj.insert("bodyBytes".into(), body_bytes.into());
        }
    }
    Some(list)
}

/// `api/src/sending/hosted-sending.ts bulkFlags` for transactional mail: at least 10 recipients outside
/// the SES mailbox simulator, a list or bulk-precedence header, or one of at least 10 mails of the
/// request with the same subject and text.
fn bulk_flags(mails: &[Mail]) -> Vec<bool> {
    let mut copies: HashMap<(&str, Option<&str>, Option<&str>), usize> = HashMap::new();
    for mail in mails {
        *copies
            .entry((
                mail.subject.as_str(),
                mail.html.as_deref(),
                mail.text.as_deref(),
            ))
            .or_insert(0) += 1;
    }
    mails
        .iter()
        .map(|mail| {
            let real = mail
                .recipients()
                .filter(|address| !address.to_ascii_lowercase().ends_with(SIMULATOR_SUFFIX))
                .count();
            real >= BULK_RECIPIENTS
                || mail
                    .headers
                    .iter()
                    .any(|(name, value)| list_header(name) || bulk_precedence(name, value))
                || copies
                    .get(&(
                        mail.subject.as_str(),
                        mail.html.as_deref(),
                        mail.text.as_deref(),
                    ))
                    .is_some_and(|count| *count >= BULK_COPIES)
        })
        .collect()
}

/// `LIST_HEADER`.
fn list_header(name: &str) -> bool {
    const LIST: [&str; 8] = [
        "id",
        "unsubscribe",
        "unsubscribe-post",
        "help",
        "subscribe",
        "post",
        "owner",
        "archive",
    ];
    let name = name.to_ascii_lowercase();
    name.strip_prefix("list-")
        .is_some_and(|rest| LIST.contains(&rest))
}

fn bulk_precedence(name: &str, value: &str) -> bool {
    let value = value.trim();
    name.eq_ignore_ascii_case("precedence")
        && ["bulk", "list", "junk"]
            .iter()
            .any(|word| value.eq_ignore_ascii_case(word))
}
// ---------- answers ----------

/// A line to write beside an answer: its code and the refusal code behind it.
type Note = (&'static str, Option<String>);

/// `error.details` of a refusal.
#[derive(Debug)]
enum RefusalDetails {
    /// One key, or keys already in serde_json's sorted order (`respond::Details::Json`).
    Json(Value),
    /// The exact JSON text, keys in TypeScript's order.
    Raw(String),
}

/// One refusal of `api/src/sending/admission.ts refusal` (or the screen's rejection), with the parts
/// `respond::Failure` cannot carry: `error.resetAt`, ordered details and a computed Retry-After.
#[derive(Debug)]
struct Refusal {
    status: StatusCode,
    code: &'static str,
    message: String,
    retryable: bool,
    field: Option<&'static str>,
    /// The batch item it names (`emails.<item>[.<field>]`).
    item: Option<u16>,
    /// `ApiError.resetAt` in epoch milliseconds: `error.resetAt`, and Retry-After as an HTTP date.
    reset_ms: Option<i64>,
    /// `ApiError.retryAfterSeconds`, already as the header writes it.
    retry_after: Option<String>,
    details: Option<RefusalDetails>,
    required: Option<&'static Required>,
    /// SEND_LIMIT_REACHED of the day window: the workspace and the operators are told (app.ts onError).
    limit_reached: bool,
}

impl Refusal {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retryable: false,
            field: None,
            item: None,
            reset_ms: None,
            retry_after: None,
            details: None,
            required: None,
            limit_reached: false,
        }
    }

    fn retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    fn field(mut self, field: &'static str) -> Self {
        self.field = Some(field);
        self
    }

    fn item(mut self, item: Option<u16>) -> Self {
        self.item = item;
        self
    }

    fn details(mut self, details: RefusalDetails) -> Self {
        self.details = Some(details);
        self
    }

    /// The answer: a `Failure` when it can say everything, else the exact body with its status.
    fn render(&self, request_id: &RequestId) -> Rendered {
        let mut headers = Vec::new();
        let retry = self
            .reset_ms
            .and_then(http_date)
            .or_else(|| self.retry_after.clone());
        if let Some(value) = retry.and_then(|value| HeaderValue::from_str(&value).ok()) {
            headers.push((RETRY_AFTER, value));
        }
        let exact = self.reset_ms.is_some() || matches!(self.details, Some(RefusalDetails::Raw(_)));
        if !exact {
            let mut failure = Failure::known(self.status, self.code, self.message.clone());
            failure.retryable = self.retryable;
            failure.field = self.field;
            failure.item = self.item;
            failure.required = self.required;
            if let Some(RefusalDetails::Json(details)) = &self.details {
                failure.details = Some(Box::new(Details::Json(details.clone())));
            }
            return Rendered {
                status: None,
                headers,
                result: Err(failure),
            };
        }
        // api/src/core/errors.ts apiFailureBody: code, message, requestId, retryable, field, resetAt, details.
        let mut body = String::from("{\"error\":{\"code\":");
        push_json(&mut body, self.code);
        body.push_str(",\"message\":");
        push_json(&mut body, &self.message);
        body.push_str(",\"requestId\":");
        push_json(&mut body, &request_id.to_string());
        body.push_str(if self.retryable {
            ",\"retryable\":true"
        } else {
            ",\"retryable\":false"
        });
        let field = match (self.item, self.field) {
            (Some(item), Some(field)) => Some(format!("emails.{item}.{field}")),
            (Some(item), None) => Some(format!("emails.{item}")),
            (None, field) => field.map(str::to_owned),
        };
        if let Some(field) = field {
            body.push_str(",\"field\":");
            push_json(&mut body, &field);
        }
        if let Some(reset) = self.reset_ms.and_then(clock::iso) {
            body.push_str(",\"resetAt\":");
            push_json(&mut body, &reset);
        }
        match &self.details {
            Some(RefusalDetails::Raw(details)) => {
                body.push_str(",\"details\":");
                body.push_str(details);
            }
            Some(RefusalDetails::Json(details)) => {
                body.push_str(",\"details\":");
                body.push_str(&details.to_string());
            }
            None => {}
        }
        body.push_str("}}");
        Rendered {
            status: Some((self.status, Some(self.code))),
            headers,
            result: Ok(body),
        }
    }
}

/// What `Outcome` is given for an answer.
struct Rendered {
    /// The status and logged code of an exact body (`Outcome::status`).
    status: Option<(StatusCode, Option<&'static str>)>,
    headers: Vec<(HeaderName, HeaderValue)>,
    result: Result<String, Failure>,
}

/// An answer that is not the 202.
#[derive(Debug)]
enum Reply {
    Failure(Box<Failure>),
    Refusal(Box<Refusal>),
}

impl Reply {
    fn failure(failure: Failure) -> Self {
        Self::Failure(Box::new(failure))
    }

    fn internal() -> Self {
        Self::failure(Failure::internal())
    }

    fn refusal(refusal: Refusal) -> Self {
        Self::Refusal(Box::new(refusal))
    }

    fn limit_reached(&self) -> bool {
        matches!(self, Self::Refusal(refusal) if refusal.limit_reached)
    }

    fn status_code(&self) -> (u16, &'static str) {
        match self {
            Self::Failure(failure) => (failure.status.as_u16(), failure.code),
            Self::Refusal(refusal) => (refusal.status.as_u16(), refusal.code),
        }
    }

    fn render(self, request_id: &RequestId) -> Rendered {
        match self {
            Self::Failure(failure) => Rendered {
                status: None,
                headers: Vec::new(),
                result: Err(*failure),
            },
            Self::Refusal(refusal) => refusal.render(request_id),
        }
    }
}

/// A string as JSON.stringify writes it (serde_json writes the same).
fn push_json(out: &mut String, text: &str) {
    out.push_str(&Value::from(text).to_string());
}

/// `Number.prototype.toLocaleString('en-US')` of a whole number.
fn grouped(number: i64) -> String {
    let digits = number.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if number < 0 {
        out.push('-');
    }
    group_into(&mut out, &digits);
    out
}

fn group_into(out: &mut String, digits: &str) {
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
}

/// `api/src/billing/rates.ts usd`: micro-cents as "$12.34" or "−$0.50", four decimals below a cent,
/// rounded half up.
fn usd(micro_cents: i128) -> String {
    let amount = micro_cents.unsigned_abs();
    let (decimals, width): (u32, usize) = if amount > 0 && amount < 1_000_000 {
        (4, 4)
    } else {
        (2, 2)
    };
    let scale = 10_u128.pow(8 - decimals);
    let units = (amount + scale / 2) / scale;
    let unit = 10_u128.pow(decimals);
    let mut out = String::from(if micro_cents < 0 { "\u{2212}$" } else { "$" });
    group_into(&mut out, &(units / unit).to_string());
    out.push_str(&format!(".{:0width$}", units % unit));
    out
}

/// `microCents`: an integer of at most 19 digits, as text.
fn micro_cents(value: Option<&Value>) -> Option<i128> {
    let text = value?.as_str()?;
    let digits = text.strip_prefix('-').unwrap_or(text);
    ((1..=19).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// `new Date(text).toISOString()` of a timestamptz as jsonb writes it, with its milliseconds.
fn instant(value: Option<&Value>) -> Option<(i64, String)> {
    let ms = clock::ms_from_json(value?.as_str()?)?;
    Some((ms, clock::iso(ms)?))
}

/// `new Date(ms).toUTCString()`: "Mon, 30 Nov 2026 10:00:00 GMT".
fn http_date(ms: i64) -> Option<String> {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = ms.div_euclid(86_400_000);
    let seconds = ms.rem_euclid(86_400_000) / 1000;
    let (year, month, day) = clock::civil_from_days(days);
    let weekday = DAYS.get(usize::try_from(days.rem_euclid(7)).ok()?)?;
    let month = MONTHS.get(usize::try_from(month - 1).ok()?)?;
    (0..=9999).contains(&year).then(|| {
        format!(
            "{weekday}, {day:02} {month} {year:04} {:02}:{:02}:{:02} GMT",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        )
    })
}

/// JavaScript's truthiness of a JSON value (absent is undefined).
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

fn whole(decision: &Map<String, Value>, name: &str) -> Option<i64> {
    decision.get(name)?.as_i64()
}

fn words<'a>(decision: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    decision.get(name)?.as_str()
}

/// A member as JSON.stringify writes it inside an object: nothing when it is absent (undefined).
fn member(out: &mut String, key: &str, value: Option<&Value>) {
    if let Some(value) = value {
        out.push_str(&format!(",\"{key}\":{value}"));
    }
}

/// A code fit for a log line: upper-case letters, digits and underscores, as every refusal code is.
fn plain_code(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// An index the database gave, when it names a mail of this request (0 to count - 1).
fn in_request(index: &Value, count: usize) -> Option<u16> {
    index
        .as_u64()
        .filter(|index| usize::try_from(*index).is_ok_and(|index| index < count))
        .and_then(|index| u16::try_from(index).ok())
}

// ---------- send_admission's refusals ----------

/// What a refusal's words read of the installation.
struct RefusalSite<'a> {
    public_url: &'a str,
    /// NIGHTMAIL_BUILTIN_SEND_SCOPE.
    builtin_scope: &'a str,
}

/// What the request knows that the decision does not.
struct Local<'a> {
    batch: bool,
    count: usize,
    /// The screen's size refusal of each mail, TypeScript's own finding (`local.oversize`).
    oversize: &'a [Option<ScreenRefusal>],
}

/// A refusal TypeScript knows whose decision this server cannot read as TypeScript does: answered as
/// an unexpected failure, and written down.
fn unreproduced(code: &str) -> (Reply, Option<Note>) {
    let note = (
        "ADMISSION_REFUSAL_UNREPRODUCED",
        Some(code.to_owned()).filter(|code| plain_code(code)),
    );
    (Reply::internal(), Some(note))
}

/// `api/src/sending/admission.ts refusal` for a decision that refused: all 44 codes. A batch names
/// the item that failed (`emails.3.from`); a request-wide limit names none.
fn refusal(
    decision: &Map<String, Value>,
    site: &RefusalSite<'_>,
    local: &Local<'_>,
) -> (Reply, Option<Note>) {
    let code = decision.get("code");
    let name = code.and_then(Value::as_str).unwrap_or_default();
    // d.item as admission.ts reads it. One that names no mail of this request is never echoed.
    let item = match decision.get("item") {
        Some(item) if local.batch => match in_request(item, local.count) {
            Some(item) => Some(item),
            None => return unreproduced(name),
        },
        _ => None,
    };
    if name == "CONTENT_TOO_LARGE_TO_SCREEN" {
        // The error TypeScript kept for that mail (local.oversize): the screen's own refusal.
        let found = decision
            .get("item")
            .and_then(Value::as_u64)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| local.oversize.get(index))
            .and_then(Option::as_ref);
        return match found {
            Some(found) => (Reply::failure(jevf::screen_refusal_to_failure(found)), None),
            None => unreproduced(name),
        };
    }
    match worded(name, decision, site) {
        Worded::Refusal(refusal, at_item) => {
            let refusal = *refusal;
            let refusal = if at_item { refusal.item(item) } else { refusal };
            (Reply::refusal(refusal), None)
        }
        Worded::Unreadable => unreproduced(name),
        Worded::Unknown => {
            // TypeScript's own answer for a code it does not know, its text as a template literal writes it.
            let text = match code {
                None => Some("undefined".to_owned()),
                Some(Value::Null) => Some("null".to_owned()),
                Some(Value::Bool(value)) => Some(value.to_string()),
                Some(Value::String(text)) => Some(text.clone()),
                Some(Value::Number(number)) => number.as_i64().map(|n| n.to_string()),
                Some(_) => None,
            };
            let note = Some((
                "ADMISSION_REFUSAL_UNKNOWN",
                text.clone().filter(|text| plain_code(text)),
            ));
            let Some(text) = text else {
                return (Reply::internal(), note);
            };
            let failure = Failure::known(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                format!("Unknown admission refusal {text}."),
            );
            (Reply::failure(failure), note)
        }
    }
}

enum Worded {
    /// The refusal, and whether a batch names its item (`item(...)` in admission.ts).
    Refusal(Box<Refusal>, bool),
    /// A code TypeScript words from members this decision does not have.
    Unreadable,
    /// No case of the switch.
    Unknown,
}

/// The switch of admission.ts refusal.
fn worded(code: &str, d: &Map<String, Value>, site: &RefusalSite<'_>) -> Worded {
    use StatusCode as S;
    let plain = |status, code, message: &str| Some(Refusal::new(status, code, message));
    let (made, at_item) = match code {
        "BALANCE_EXHAUSTED" => (balance(d, site), false),
        "HOSTED_SENDING_PAUSED" => {
            let message = match d.get("reason") {
                Some(Value::String(reason)) => reason.as_str(),
                _ => "Hosted sending is paused for this workspace.",
            };
            (plain(S::CONFLICT, "HOSTED_SENDING_PAUSED", message), true)
        }
        "MARKETING_HELD" => {
            let message = match words(d, "reason").filter(|reason| !reason.is_empty()) {
                Some(reason) => format!(
                    "{reason} Remove the addresses that bounced; {PRODUCT} reviews the hold."
                ),
                None => "Marketing from this workspace is held while its sending standing is restricted: bounces or complaints crossed a published line (see GET /v1/sender-score). Transactional mail still sends. Fix the list, then release it from the dashboard or ask for a review.".to_owned(),
            };
            (plain(S::CONFLICT, "MARKETING_HELD", &message), false)
        }
        "SEND_LIMIT_REACHED" => (send_limit(d), false),
        "RAMP_LIMIT_REACHED" => (ramp_limit(d), false),
        "RAMP_PAUSED" => (ramp_paused(d), false),
        "SENDER_NOT_FOUND" => (
            plain(S::NOT_FOUND, "NOT_FOUND", "Sender was not found.").map(|r| r.field("senderId")),
            false,
        ),
        "SENDER_PAUSED" => (
            words(d, "sender").map(|sender| {
                Refusal::new(
                    S::FORBIDDEN,
                    "SENDER_PAUSED",
                    format!(
                        "Sender {sender} is paused: its mail is refused until it is resumed (updateSender status active). Other senders are unaffected."
                    ),
                )
            }),
            false,
        ),
        "SENDER_DOMAIN_NOT_ASSIGNED" => (sender_domain(d), true),
        "SENDER_LIMIT_REACHED" => (sender_limit(d), false),
        "INVALID_SCHEDULE" => (
            plain(
                S::UNPROCESSABLE_ENTITY,
                "INVALID_SCHEDULE",
                "Schedule between now and 30 days from now.",
            )
            .map(|r| r.field("scheduledAt")),
            false,
        ),
        "SCHEDULED_EMAIL_LIMIT_EXCEEDED" => (
            whole(d, "cap").map(|cap| {
                Refusal::new(
                    S::TOO_MANY_REQUESTS,
                    "SCHEDULED_EMAIL_LIMIT_EXCEEDED",
                    format!(
                        "This workspace already has {} scheduled emails waiting. Cancel some or wait for them to send.",
                        grouped(cap)
                    ),
                )
                .field("scheduledAt")
                .retryable(true)
            }),
            false,
        ),
        "PENDING_EMAIL_LIMIT_EXCEEDED" => (
            whole(d, "cap").map(|cap| {
                Refusal::new(
                    S::TOO_MANY_REQUESTS,
                    "PENDING_EMAIL_LIMIT_EXCEEDED",
                    format!(
                        "This submission exceeds the outstanding email limit of {cap} for this workspace. Wait for queued mail to dispatch before retrying."
                    ),
                )
                .retryable(true)
            }),
            false,
        ),
        "REGION_SETTINGS_NOT_INITIALIZED" => (
            plain(
                S::SERVICE_UNAVAILABLE,
                "REGION_SETTINGS_NOT_INITIALIZED",
                "Run database migrations to initialize SES region settings.",
            ),
            false,
        ),
        "SENDER_DOMAIN_FORBIDDEN" => {
            let mut refusal = Refusal::new(
                S::FORBIDDEN,
                "SENDER_DOMAIN_FORBIDDEN",
                "This API key cannot send from this domain or its parent domain. Needs Send email.",
            )
            .field("from");
            refusal.required = Some(&SEND_EMAIL_ON);
            (Some(refusal), true)
        }
        "PLATFORM_SENDER_REFUSED" => (
            Some(
                Refusal::new(
                    S::FORBIDDEN,
                    "PLATFORM_SENDER_REFUSED",
                    format!(
                        "Only the workspace configured to own {PRODUCT}\u{2019}s own domain sends from it, and never from {PRODUCT}\u{2019}s platform hosts."
                    ),
                )
                .field("from"),
            ),
            true,
        ),
        "SENDER_DOMAIN_NOT_VERIFIED" => (
            plain(
                S::FORBIDDEN,
                "SENDER_DOMAIN_NOT_VERIFIED",
                "The from address must use a domain verified in this workspace and region, or a subdomain of one. Add the domain with POST /v1/domains, publish its DNS records, and send once GET /v1/domains/{id} reports sending: \"verified\".",
            )
            .map(|r| r.field("from")),
            true,
        ),
        "SENDER_REGION_MISMATCH" => (
            plain(
                S::UNPROCESSABLE_ENTITY,
                "SENDER_REGION_MISMATCH",
                "The requested region does not match this sender domain.",
            )
            .map(|r| r.field("region")),
            true,
        ),
        "CONNECTION_REQUIRED" => {
            let message = if truthy(d.get("regional")) {
                "The sending connection is not ready in the bound region."
            } else {
                "Set up a sending connection for this workspace and region."
            };
            (plain(S::CONFLICT, "CONNECTION_REQUIRED", message), true)
        }
        "TRUSTED_POOL_DISABLED" => (
            plain(
                S::CONFLICT,
                "TRUSTED_POOL_DISABLED",
                "New trusted-pool admissions are disabled.",
            ),
            true,
        ),
        "TENANT_NOT_READY" => {
            let message = if truthy(d.get("failed")) {
                "Hosted sending setup failed and is being retried. Check the connection status before sending again."
            } else {
                "Hosted sending is still being set up for this workspace. Retry shortly."
            };
            (
                plain(S::CONFLICT, "TENANT_NOT_READY", message).map(|r| r.retryable(true)),
                true,
            )
        }
        "BULK_DMARC_REQUIRED" => {
            let host = words(d, "host").unwrap_or("undefined");
            (
                Some(
                    Refusal::new(
                        S::CONFLICT,
                        "BULK_DMARC_REQUIRED",
                        format!(
                            "Hosted bulk sending requires a valid DMARC policy and aligned DKIM or SPF. Add or recheck the exact From domain {host}."
                        ),
                    )
                    .field("from"),
                ),
                true,
            )
        }
        "REGION_NOT_CONFIGURED" => (
            plain(
                S::UNPROCESSABLE_ENTITY,
                "REGION_NOT_CONFIGURED",
                "The requested SES region is not enabled.",
            )
            .map(|r| r.field("region")),
            true,
        ),
        "SES_SETUP_REQUIRED" => (
            plain(
                S::CONFLICT,
                "SES_SETUP_REQUIRED",
                "Run discovery and complete provisioning for this region before live sending.",
            )
            .map(|r| r.field("region")),
            true,
        ),
        "DUPLICATE_ATTACHMENT" => (
            plain(
                S::UNPROCESSABLE_ENTITY,
                "DUPLICATE_ATTACHMENT",
                "An attachment can appear only once per message.",
            ),
            true,
        ),
        "ATTACHMENT_NOT_FOUND" => (
            plain(
                S::NOT_FOUND,
                "ATTACHMENT_NOT_FOUND",
                "One or more attachments were not found in this workspace.",
            ),
            true,
        ),
        "ATTACHMENT_LIMIT_EXCEEDED" => (
            plain(
                S::PAYLOAD_TOO_LARGE,
                "ATTACHMENT_LIMIT_EXCEEDED",
                "Combined attachments may not exceed 25 MiB of decoded data.",
            ),
            true,
        ),
        "DUPLICATE_CONTENT_ID" => (
            plain(
                S::UNPROCESSABLE_ENTITY,
                "DUPLICATE_CONTENT_ID",
                "Inline content IDs must be unique.",
            ),
            true,
        ),
        "ATTACHMENT_METADATA_INVALID" => (
            plain(
                S::UNPROCESSABLE_ENTITY,
                "ATTACHMENT_METADATA_INVALID",
                "SES attachment content IDs and MIME types must fit in 78 printable ASCII characters.",
            )
            .map(|r| r.field("attachments")),
            true,
        ),
        "ENCODED_MESSAGE_TOO_LARGE" => (
            plain(
                S::PAYLOAD_TOO_LARGE,
                "ENCODED_MESSAGE_TOO_LARGE",
                "Estimated encoded MIME exceeds the 40 MB message limit, Amazon SES's maximum.",
            ),
            true,
        ),
        "HOSTED_AUTO_PAUSE_REQUIRED" => (
            plain(
                S::UNPROCESSABLE_ENTITY,
                "HOSTED_AUTO_PAUSE_REQUIRED",
                "Automatic bounce and complaint pauses cannot be disabled on Hosted shared sending.",
            )
            .map(|r| r.field("autoPause")),
            false,
        ),
        "CAMPAIGN_PENDING_LIMIT_EXCEEDED" => (
            plain(
                S::TOO_MANY_REQUESTS,
                "CAMPAIGN_PENDING_LIMIT_EXCEEDED",
                "Campaigns may reserve 2,000,000 outstanding recipients per sender key and 4,000,000 per workspace. Wait for dispatch or cancel an active campaign.",
            )
            .map(|r| r.retryable(true)),
            false,
        ),
        "SENDER_BINDING_CHANGED" => (
            plain(
                S::CONFLICT,
                "SENDER_BINDING_CHANGED",
                "The reviewed sending binding is no longer ready.",
            ),
            false,
        ),
        "NOT_FOUND" => (
            plain(S::NOT_FOUND, "NOT_FOUND", "Campaign was not found."),
            false,
        ),
        "CAMPAIGN_ARCHIVED" => (
            plain(
                S::CONFLICT,
                "CAMPAIGN_ARCHIVED",
                "Restore this campaign before sending a test.",
            ),
            false,
        ),
        "CAMPAIGN_LOCKED" => (
            plain(
                S::CONFLICT,
                "CAMPAIGN_LOCKED",
                "The campaign changed while it was being sent; fetch it and try again.",
            )
            .map(|r| r.retryable(true)),
            false,
        ),
        "BUILTIN_DOMAIN_RECIPIENT"
        | "BUILTIN_DOMAIN_LIMIT"
        | "BUILTIN_DOMAIN_UNSUPPORTED"
        | "BUILTIN_DOMAIN_UNAVAILABLE"
        | "BUILTIN_DOMAIN_REVOKED"
        | "OWN_DOMAIN_VERIFIED" => (builtin(code, d, site), true),
        // TypeScript's own finding for the mail (local.invalid): an owned body never has one
        // (crate::send passes more than 15 headers through), so there is nothing to answer with.
        "INVALID_CONTENT" => (None, false),
        _ => return Worded::Unknown,
    };
    match made {
        Some(refusal) => Worded::Refusal(Box::new(refusal), at_item),
        None => Worded::Unreadable,
    }
}

/// `api/src/billing/gate.ts balanceExhausted`.
fn balance(d: &Map<String, Value>, site: &RefusalSite<'_>) -> Option<Refusal> {
    let billing = d.get("billing")?.as_object()?;
    let required = usd(micro_cents(billing.get("requiredUc"))?);
    let available = usd(micro_cents(billing.get("availableUc"))?);
    let message = format!(
        "Sending is paused: this workspace's {PRODUCT} balance is empty. Add credit at {}/settings#billing. Required {required}, available {available}.",
        site.public_url
    );
    Some(Refusal::new(StatusCode::PAYMENT_REQUIRED, "BALANCE_EXHAUSTED", message).retryable(true))
}

fn send_limit(d: &Map<String, Value>) -> Option<Refusal> {
    const CODE: &str = "SEND_LIMIT_REACHED";
    let allowance = d.get("allowance")?.as_object()?;
    let marketing = whole(d, "marketing").unwrap_or(0);
    let incoming = whole(d, "incoming").unwrap_or(0);
    if words(d, "window") == Some("hour") {
        let cap = whole(allowance, "marketingHourCap")?;
        let used = whole(allowance, "marketingHourUsed").unwrap_or(0);
        let (reset_ms, reset) = instant(allowance.get("marketingHourResetAt"))?;
        let over = if marketing > cap {
            " This submission exceeds the hourly limit."
        } else {
            ""
        };
        let message = format!(
            "Hosted marketing is limited to {} recipients an hour; {} are used this hour. The next hour starts at {reset}.{over}",
            grouped(cap),
            grouped(used)
        );
        let mut refusal =
            Refusal::new(StatusCode::TOO_MANY_REQUESTS, CODE, message).retryable(marketing <= cap);
        refusal.reset_ms = Some(reset_ms);
        return Some(refusal);
    }
    let cap = whole(allowance, "cap")?;
    let marketing_cap = whole(allowance, "marketingCap")?;
    let used = whole(allowance, "used")?;
    let reset = match allowance.get("resetAt") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if text.is_empty() => None,
        at => Some(instant(at)?),
    };
    let retryable = incoming <= cap && marketing <= marketing_cap;
    let mut message = format!(
        "Hosted sending is limited to {cap} recipients per rolling 24 hours; {} are used.",
        grouped(used)
    );
    if truthy(d.get("reserved")) {
        message.push_str(&format!(
            " Marketing stops at {marketing_cap} to reserve transactional capacity."
        ));
    }
    if let Some((_, reset)) = &reset {
        message.push_str(&format!(" Rolling usage expires at {reset}."));
    }
    if !retryable {
        message.push_str(" This submission exceeds the available limit.");
    }
    let mut refusal =
        Refusal::new(StatusCode::TOO_MANY_REQUESTS, CODE, message).retryable(retryable);
    refusal.reset_ms = reset.map(|(ms, _)| ms);
    refusal.limit_reached = true;
    Some(refusal)
}

fn ramp_limit(d: &Map<String, Value>) -> Option<Refusal> {
    const CAMPAIGN: &str =
        "For a large list, send a campaign instead: campaigns are paced automatically.";
    let (_, opens) = instant(d.get("resetAt"))?;
    let fits = whole(d, "fits").unwrap_or(0);
    let asked = whole(d, "marketing").unwrap_or(0);
    let cap = whole(d, "cap")?;
    let ramping = format!(
        "still ramping up (step {} of {})",
        whole(d, "step")?,
        whole(d, "steps")?
    );
    let scheduled = truthy(d.get("scheduled"));
    let message = if !scheduled {
        let room = if fits == 0 {
            "no more fit".to_owned()
        } else {
            format!("{} more fit", grouped(fits))
        };
        let has = if asked > fits {
            format!("; this request has {}", grouped(asked))
        } else {
            String::new()
        };
        format!(
            "This workspace is {ramping}: it can send {} marketing recipients an hour right now, and {room} this hour{has}. More room opens at {} UTC. {CAMPAIGN}",
            grouped(cap),
            opens.get(11..16).unwrap_or_default()
        )
    } else if asked > cap {
        format!(
            "This workspace is {ramping}: it can send {} marketing recipients an hour, so a send of {} can't be scheduled while it ramps. {CAMPAIGN}",
            grouped(cap),
            grouped(asked)
        )
    } else {
        format!(
            "This workspace already has as much marketing scheduled as it can send in a day while it is {ramping}: {} recipients in 24 hours, and {} are scheduled within a day of this send. {CAMPAIGN}",
            grouped(whole(d, "budget")?),
            grouped(whole(d, "backlog")?)
        )
    };
    let mut details = String::from("[{");
    member(&mut details, "step", d.get("step"));
    member(&mut details, "steps", d.get("steps"));
    member(&mut details, "ceilingPerHour", d.get("cap"));
    member(&mut details, "usedThisHour", d.get("used"));
    details.push_str(&format!(",\"fitsNow\":{fits},\"requested\":{asked}"));
    member(&mut details, "stepOpensAt", Some(&Value::from(opens)));
    if scheduled {
        member(&mut details, "scheduledBacklog", d.get("backlog"));
        member(&mut details, "dailyBudget", d.get("budget"));
    }
    details.push_str("}]");
    // "[{," never survives: the first member written always leads with a comma.
    let details = details.replacen("[{,", "[{", 1);
    let mut refusal = Refusal::new(StatusCode::TOO_MANY_REQUESTS, "RAMP_LIMIT_REACHED", message)
        .retryable(true)
        .details(RefusalDetails::Raw(details));
    // Math.max(1, Math.ceil(retryAfterSeconds)); no header without one.
    refusal.retry_after = d
        .get("retryAfter")
        .and_then(Value::as_f64)
        .map(|seconds| format!("{:.0}", seconds.ceil().max(1.0)));
    Some(refusal)
}

fn ramp_paused(d: &Map<String, Value>) -> Option<Refusal> {
    let campaign = words(d, "campaignId")?;
    let pause = words(d, "pauseCode")?;
    let message = format!(
        "Marketing from this workspace is paused: campaign {campaign} was paused automatically ({pause}). Review that campaign and resume it first, or cancel it. Transactional mail still sends."
    );
    let details = json!([{ "campaignId": campaign, "pauseCode": pause }]);
    Some(
        Refusal::new(StatusCode::CONFLICT, "RAMP_PAUSED", message)
            .details(RefusalDetails::Json(details)),
    )
}

fn sender_domain(d: &Map<String, Value>) -> Option<Refusal> {
    // d.owner and d.sender as admission.ts reads them: one that is neither a string nor null is not guessed at.
    let named = |name: &str| match d.get(name) {
        Some(Value::String(text)) => Some(Some(text.as_str()).filter(|text| !text.is_empty())),
        None | Some(Value::Null) => Some(None),
        Some(_) => None,
    };
    let message = match (named("owner")?, named("sender")?) {
        (Some(owner), _) => format!(
            "This domain is assigned to sender {owner}: send as that sender (senderId, or a key made for it)."
        ),
        (None, Some(sender)) => format!(
            "This domain isn't assigned to sender {sender}: it sends only from its own domains (updateSender domains)."
        ),
        (None, None) => "This domain isn\u{2019}t assigned to a sender.".to_owned(),
    };
    Some(Refusal::new(StatusCode::FORBIDDEN, "SENDER_DOMAIN_NOT_ASSIGNED", message).field("from"))
}

fn sender_limit(d: &Map<String, Value>) -> Option<Refusal> {
    let (reset_ms, reset) = instant(d.get("resetAt"))?;
    let sender = words(d, "sender")?;
    let cap = whole(d, "cap")?;
    let incoming = whole(d, "incoming").unwrap_or(0);
    let over = if incoming > cap {
        " This submission exceeds its whole limit."
    } else {
        ""
    };
    let message = format!(
        "Sender {sender} sends to at most {} recipients in any 24 hours; {} are used. Rolling usage expires from {reset}.{over}",
        grouped(cap),
        grouped(whole(d, "used").unwrap_or(0))
    );
    let mut details = String::from("[{\"senderId\":");
    push_json(&mut details, sender);
    member(&mut details, "dailyLimit", d.get("cap"));
    member(&mut details, "used", d.get("used"));
    details.push_str(&format!(",\"requested\":{incoming},\"resetAt\":"));
    push_json(&mut details, &reset);
    details.push_str("}]");
    let mut refusal = Refusal::new(
        StatusCode::TOO_MANY_REQUESTS,
        "SENDER_LIMIT_REACHED",
        message,
    )
    .retryable(incoming <= cap)
    .details(RefusalDetails::Raw(details));
    refusal.reset_ms = Some(reset_ms);
    Some(refusal)
}

/// `api/src/domains/builtin-limits.ts BUILTIN_UNSUPPORTED` with each field's words.
const BUILTIN_UNSUPPORTED: [(&str, &str); 8] = [
    ("from", "a subdomain of it as From"),
    ("replyTo", "a Reply-To elsewhere"),
    ("headers", "custom headers"),
    ("attachments", "attachments"),
    ("template", "a stored template"),
    ("scheduledAt", "scheduling"),
    ("kind", "kind: marketing"),
    ("campaign", "a campaign"),
];

/// "a, b and c".
fn and(items: &[String]) -> String {
    match items.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => last.clone(),
        None => String::new(),
    }
}

/// `api/src/domains/builtin-domain.ts builtinRefusal`.
fn builtin(code: &str, d: &Map<String, Value>, site: &RefusalSite<'_>) -> Option<Refusal> {
    use StatusCode as S;
    let host = words(d, "host").unwrap_or("This workspace\u{2019}s built-in domain");
    // SEND_LIMITS.builtin[config.builtinScope].
    let anyone = site.builtin_scope != "members";
    let (per_minute, per_day) = if anyone { (10, 100) } else { (3, 10) };
    Some(match code {
        "BUILTIN_DOMAIN_RECIPIENT" => {
            let others: Vec<String> = match d.get("notMembers") {
                None | Some(Value::Null) => Vec::new(),
                Some(others) => strings(others)?,
            };
            let mut shown: Vec<String> = others.iter().take(3).cloned().collect();
            if others.len() > 3 {
                shown.push(format!("{} more", others.len() - 3));
            }
            let who = if others.is_empty() {
                String::new()
            } else {
                format!(", so it can\u{2019}t send to {}", and(&shown))
            };
            let message = format!(
                "{host} is a built-in domain: for now it sends only to members of this workspace, at their own sign-in addresses{who}. To send or reply to anyone else, add your own domain: POST /v1/domains with {{\"name\":\"yourdomain.com\"}} (or Domains \u{2192} Add domain in the dashboard), publish the DNS records it returns, then send from an address at it once it verifies. Trying again won\u{2019}t change this."
            );
            let mut details = String::from("[{");
            if !others.is_empty() {
                details.push_str(&format!("\"notMembers\":{},", json!(others)));
            }
            details.push_str("\"sendsTo\":\"workspaceMembers\",\"nextStep\":{\"operationId\":\"createDomain\",\"method\":\"POST\",\"path\":\"/v1/domains\"}}]");
            Refusal::new(S::UNPROCESSABLE_ENTITY, "BUILTIN_DOMAIN_RECIPIENT", message)
                .field("to")
                .details(RefusalDetails::Raw(details))
        }
        "BUILTIN_DOMAIN_LIMIT" => {
            let reset = match d.get("resetAt") {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) if text.is_empty() => None,
                at => Some(instant(at)?),
            };
            let window = if words(d, "window") == Some("minute") {
                "minute\u{2019}s"
            } else {
                "day\u{2019}s"
            };
            let after = reset
                .as_ref()
                .map(|(_, at)| format!(" Try again after {at}, or"))
                .unwrap_or_default();
            let message = format!(
                "{host} sends to at most {per_minute} recipients a minute and {per_day} in 24 hours; this {window} are used.{after} verify a domain of your own to send more."
            );
            let mut refusal =
                Refusal::new(S::TOO_MANY_REQUESTS, "BUILTIN_DOMAIN_LIMIT", message).retryable(true);
            refusal.reset_ms = reset.map(|(ms, _)| ms);
            refusal
        }
        "OWN_DOMAIN_VERIFIED" => {
            let own = words(d, "host");
            let message = format!(
                "Send from your own domain now: {} is verified, so {} no longer sends; it still receives. Use an address at {} as From.",
                own.unwrap_or("undefined"),
                words(d, "builtin").unwrap_or("the built-in domain"),
                own.unwrap_or("undefined")
            );
            let refusal = Refusal::new(S::CONFLICT, "OWN_DOMAIN_VERIFIED", message).field("from");
            match own.filter(|own| !own.is_empty()) {
                Some(own) => {
                    refusal.details(RefusalDetails::Json(json!([{ "verifiedDomains": [own] }])))
                }
                None => refusal,
            }
        }
        "BUILTIN_DOMAIN_UNSUPPORTED" => {
            // Every field the send used that the built-in domain can't send; send_admission names one.
            let named: Vec<&str> = match d.get("unsupported") {
                None | Some(Value::Null) => words(d, "field").into_iter().collect(),
                Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
                Some(_) => return None,
            };
            let unsupported: Vec<(&'static str, &'static str)> = BUILTIN_UNSUPPORTED
                .into_iter()
                .filter(|(field, _)| named.contains(field))
                .collect();
            let said: Vec<String> = unsupported
                .iter()
                .map(|(_, said)| (*said).to_owned())
                .collect();
            let list = if said.is_empty() {
                "something it can\u{2019}t send".to_owned()
            } else {
                and(&said)
            };
            let limits = if anyone {
                format!(
                    "Built-in domains send plain transactional mail: no Reply-To elsewhere, custom headers, attachments, stored templates, scheduling, marketing or campaigns, up to {per_day} recipients a day ({per_minute} a minute). Add your own domain to use them."
                )
            } else {
                format!(
                    "For now, built-in domains send only to your workspace members\u{2019} own sign-in addresses, up to {per_day} a day ({per_minute} a minute), and only plain transactional mail: no Reply-To elsewhere, custom headers, attachments, stored templates, scheduling, marketing or campaigns. Add your own domain to email anyone and to use them."
                )
            };
            let fields: Vec<&str> = unsupported.iter().map(|(field, _)| *field).collect();
            let mut refusal = Refusal::new(
                S::UNPROCESSABLE_ENTITY,
                "BUILTIN_DOMAIN_UNSUPPORTED",
                format!("{host} can\u{2019}t send this email: it uses {list}. {limits}"),
            )
            .details(RefusalDetails::Json(json!([{ "unsupported": fields }])));
            let first = unsupported.first().map(|(field, _)| *field);
            refusal.field = if first == Some("campaign") {
                Some("from")
            } else {
                first
            };
            refusal
        }
        "BUILTIN_DOMAIN_REVOKED" => Refusal::new(
            S::FORBIDDEN,
            "BUILTIN_DOMAIN_REVOKED",
            format!("{host} was turned off by {PRODUCT}. Verify a domain of your own to send."),
        )
        .field("from"),
        _ => Refusal::new(
            S::CONFLICT,
            "BUILTIN_DOMAIN_UNAVAILABLE",
            format!(
                "Sending from {host} is unavailable right now. Verify a domain of your own to send."
            ),
        )
        .field("from")
        .retryable(true),
    })
}

/// front-door.ts recipientIneligibleError: the first recipient named, every one in details in (item,
/// position) order. In a batch the field names the first one's item and each detail its index.
fn recipient_ineligible(rows: &[Value], batch: bool, count: usize) -> Reply {
    let mut details = Vec::with_capacity(rows.len());
    for row in rows {
        let (Some(email), Some(reason)) = (
            row.get("email").and_then(Value::as_str),
            row.get("reason").and_then(Value::as_str),
        ) else {
            return Reply::internal();
        };
        let index = match row.get("ord").and_then(|ord| in_request(ord, count)) {
            Some(ord) => Some(ord),
            None if batch => return Reply::internal(),
            None => None,
        };
        details.push(Recipient {
            index: index.filter(|_| batch),
            email: email.to_owned(),
            reason: reason.to_owned(),
        });
    }
    let Some(first) = details.first() else {
        return Reply::internal();
    };
    let message = format!(
        "Recipient {} is not eligible for delivery ({}).",
        first.email, first.reason
    );
    let mut failure = Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "RECIPIENT_INELIGIBLE",
        message,
    );
    failure.field = Some("to");
    failure.item = first.index;
    failure.details = Some(Box::new(Details::Recipients(details)));
    Reply::failure(failure)
}

/// An admitted send whose balance check would refuse once enforced: logged, never refused
/// (`api/src/sending/admission.ts shadowBilling`).
fn shadow_billing(decision: &Map<String, Value>, workspace: &str) {
    let Some(billing) = decision.get("billing").and_then(Value::as_object) else {
        return;
    };
    let would_deny = billing.contains_key("ok")
        && !truthy(billing.get("ok"))
        && !truthy(billing.get("enforced"))
        && words(billing, "mode") == Some("prepaid")
        && words(billing, "enforcement") == Some("shadow");
    if would_deny {
        let digits = |name: &str| micro_cents(billing.get(name)).map(|uc| uc.to_string());
        log::write(
            "info",
            vec![
                ("code", "BILLING_SHADOW_DENY".into()),
                ("workspaceId", workspace.into()),
                ("requiredUc", digits("requiredUc").into()),
                ("availableUc", digits("availableUc").into()),
            ],
        );
    }
}
// ---------- the key ----------

/// The caller, once its key was read and (unless a duplicate holds its Idempotency-Key) charged.
struct Caller {
    key_id: String,
    row: KeyRow,
}

enum Key {
    /// A sender-bound or approval-backed key, or a workspace with a connection of its own AWS
    /// account: nothing was charged or touched, and TypeScript answers the request.
    Unowned,
    Refused(Failure),
    Caller(Box<Caller>),
}

/// The gated key statement, run once. No row is an unknown key.
async fn authenticate(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    mails: &dyn Submission,
) -> Key {
    let clock_iso = clock::now_iso();
    let path = mails.path();
    let rows = match mails.key() {
        Some(key) => {
            let values: [&(dyn ToSql + Sync); 5] =
                [&settings.rate_limit, &key_hash, &clock_iso, &path, &key];
            db.query(&CREDENTIAL_KEY, &values).await
        }
        None => {
            let values: [&(dyn ToSql + Sync); 3] = [&settings.rate_limit, &key_hash, &clock_iso];
            db.query(&CREDENTIAL, &values).await
        }
    };
    let rows = match rows {
        Ok(rows) => rows,
        Err(failure) => return Key::Refused(failure),
    };
    if rows.len() > 1 {
        return Key::Refused(Failure::internal());
    }
    let Some(row) = rows.first() else {
        return Key::Refused(Failure::unauthorized(
            "The API key is invalid or has been revoked.",
        ));
    };
    read_key(row, mails.key().is_some()).unwrap_or_else(Key::Refused)
}

fn read_key(row: &Row, keyed: bool) -> Result<Key, Failure> {
    let key = auth::working_key(Some(key_columns(row, Ok(None))?))?;
    let charged: bool = column(row, "_r5c_owned")?;
    let byo: Option<bool> = column(row, "byo")?;
    let key_id: String = column(row, "key_id")?;
    let delegated = key.sender_id.is_some() || key.grant_id.is_some();
    let caller = |row| Key::Caller(Box::new(Caller { key_id, row }));
    match (charged, key.used) {
        (true, Some(_)) if !delegated => Ok(caller(key)),
        (false, None) if delegated || byo != Some(false) => Ok(Key::Unowned),
        // Only the Idempotency-Key's gate refused the charge: a duplicate of a request still
        // holding its key is not charged, and its claim answers it (api/src/auth/keys.ts:89).
        (false, None) if keyed => Ok(caller(key)),
        (false, None) => Ok(Key::Unowned),
        _ => Err(Failure::internal()),
    }
}

// ---------- the Idempotency-Key ----------

/// The claim's scope beyond the workspace and the key: the route's path, the header and the request's hash.
struct Claim<'a> {
    path: &'static str,
    key: &'a str,
    hash: String,
}

fn in_progress() -> Failure {
    Failure::known(
        StatusCode::CONFLICT,
        "IDEMPOTENCY_IN_PROGRESS",
        "Another request with this Idempotency-Key is still running. Retry with the same key after Retry-After; do not repeat the request with a new key.",
    )
    .retry("1")
}

/// `completeHeld`'s refusal: the claim was no longer this request's, so its rows were rolled back.
fn claim_lost() -> Failure {
    let mut failure = Failure::known(
        StatusCode::INTERNAL_SERVER_ERROR,
        "IDEMPOTENCY_CLAIM_LOST",
        "This request lost its Idempotency-Key before it finished, so it wrote nothing. Retry with the same key.",
    );
    failure.retryable = true;
    failure
}

/// A claim of this request (its hash) that holds no result and that no open transaction holds.
fn pending(state: &Map<String, Value>, hash: &str) -> bool {
    !truthy(state.get("busy"))
        && words(state, "hash") == Some(hash)
        && !truthy(state.get("previous"))
}

/// `crashed`: such a claim at least ten minutes old.
fn crashed(state: &Map<String, Value>, hash: &str, now_ms: i64) -> bool {
    pending(state, hash)
        && words(state, "createdAt")
            .and_then(clock::ms_from_json)
            .is_some_and(|created| now_ms - created >= CRASHED_MS)
}

/// core/idempotency.ts replay, then routes.ts's SingleReceipt or BatchReceipt of the stored receipt
/// with fresh warnings.
fn replay(
    state: &Map<String, Value>,
    hash: &str,
    mails: &dyn Submission,
    batch: bool,
    now_ms: i64,
) -> Result<String, Reply> {
    let conflict = |code, message: &str| {
        Err(Reply::failure(Failure::known(
            StatusCode::CONFLICT,
            code,
            message,
        )))
    };
    if truthy(state.get("busy")) {
        return Err(Reply::failure(in_progress()));
    }
    if words(state, "hash") != Some(hash) {
        return conflict(
            "IDEMPOTENCY_CONFLICT",
            "This Idempotency-Key was already used with a different request. Use a new key for a new request.",
        );
    }
    let stored = state.get("previous");
    let flag = |name: &str| stored.and_then(|stored| stored.get(name)) == Some(&Value::Bool(true));
    if flag("unknown") {
        return conflict(
            "IDEMPOTENCY_OUTCOME_UNKNOWN",
            "The original request failed after it may have committed. Check whether it took effect before starting another request.",
        );
    }
    if flag("oversized") {
        let id = stored
            .and_then(|stored| stored.get("id"))
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty());
        let message = format!(
            "This Idempotency-Key already completed{}, but its response exceeded the replay size limit. Fetch the resource instead of repeating the request.",
            id.map(|id| format!(" ({id})")).unwrap_or_default()
        );
        let mut failure = Failure::known(
            StatusCode::CONFLICT,
            "IDEMPOTENT_RESPONSE_TOO_LARGE",
            message,
        );
        failure.details = id.map(|id| Box::new(Details::Json(json!([{ "id": id }]))));
        return Err(Reply::failure(failure));
    }
    if !truthy(stored) {
        // Date.parse of the claim's created_at; one that does not parse is NaN, never ten minutes old.
        let created = words(state, "createdAt").and_then(clock::ms_from_json);
        if created.is_some_and(|created| now_ms - created >= CRASHED_MS) {
            return conflict(
                "IDEMPOTENCY_OUTCOME_UNKNOWN",
                "No result was recorded within ten minutes. Check whether the request took effect before starting another.",
            );
        }
        return Err(Reply::failure(in_progress()));
    }
    // A receipt as this route stores it, and nothing else: any other stored result is not guessed at.
    stored
        .and_then(|stored| replayed_body(mails, batch, stored))
        .ok_or_else(Reply::internal)
}

// ---------- receipts ----------

/// One mail's receipt (front-door.ts SendReceipt): `screen` only where the accept recorded an outcome.
struct Receipt {
    id: String,
    simulated: bool,
    screen: Option<&'static str>,
}

/// An id `crate::send` writes into JSON as it is.
fn plain_id(id: &str) -> bool {
    (1..=120).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn receipt_json(receipt: &Receipt) -> Value {
    let mut stored =
        json!({ "id": receipt.id, "status": "queued", "simulated": receipt.simulated });
    if let (Some(screen), Some(stored)) = (receipt.screen, stored.as_object_mut()) {
        stored.insert("screen".into(), json!({ "status": screen }));
    }
    stored
}

/// What the Idempotency-Key's claim holds: the receipt, or `{data: [receipts]}` for a batch.
fn stored_receipt(batch: bool, receipts: &[Receipt]) -> Value {
    let list: Vec<Value> = receipts.iter().map(receipt_json).collect();
    if batch {
        json!({ "data": list })
    } else {
        list.into_iter().next().unwrap_or(Value::Null)
    }
}

/// The 202 body: each receipt in the schema's key order (id, status, simulated, screen, warnings),
/// the recipient warnings as `crate::send` writes them now.
fn answer_body(mails: &dyn Submission, batch: bool, receipts: &[Receipt]) -> Option<String> {
    let plain: Vec<Value> = receipts
        .iter()
        .map(|receipt| json!({ "id": receipt.id, "status": "queued", "simulated": receipt.simulated }))
        .collect();
    let stored = if batch {
        json!({ "data": plain })
    } else {
        plain.into_iter().next()?
    };
    let mut body = mails.replayed(&stored)?;
    let mut from = 0;
    for receipt in receipts {
        if !plain_id(&receipt.id) {
            return None;
        }
        let head = format!(
            "{{\"id\":\"{}\",\"status\":\"queued\",\"simulated\":{}",
            receipt.id, receipt.simulated
        );
        let at = from + body.get(from..)?.find(&head)? + head.len();
        from = at;
        if let Some(screen) = receipt.screen {
            let piece = format!(",\"screen\":{{\"status\":\"{screen}\"}}");
            body.insert_str(at, &piece);
            from += piece.len();
        }
    }
    Some(body)
}

/// A stored result as this route claims it: `{id, status: "queued", simulated[, screen]}`, or a
/// batch's `{data: [one per mail]}`.
fn replayed_body(mails: &dyn Submission, batch: bool, stored: &Value) -> Option<String> {
    let read = |receipt: &Value| {
        let receipt = receipt.as_object()?;
        let known = receipt
            .keys()
            .all(|key| matches!(key.as_str(), "id" | "status" | "simulated" | "screen"));
        if !known || receipt.get("status")? != "queued" {
            return None;
        }
        let screen = match receipt.get("screen") {
            None => None,
            Some(screen) => match screen.get("status")?.as_str()? {
                "passed" => Some("passed"),
                "skipped" => Some("skipped"),
                _ => return None,
            },
        };
        Some(Receipt {
            id: receipt.get("id")?.as_str()?.to_owned(),
            simulated: receipt.get("simulated")?.as_bool()?,
            screen,
        })
    };
    let receipts: Vec<Receipt> = if batch {
        let stored = stored.as_object().filter(|stored| stored.len() == 1)?;
        stored
            .get("data")?
            .as_array()?
            .iter()
            .map(read)
            .collect::<Option<_>>()?
    } else {
        vec![read(stored)?]
    };
    answer_body(mails, batch, &receipts)
}

// ---------- the screen ----------

/// A mail's route as the decision gives it (`decided.mails[i]`).
struct Route {
    region: Option<String>,
    /// `connection?.kind === 'shared'`.
    shared: bool,
    pool_tier: Option<String>,
    legacy_names: Option<bool>,
}

fn routes(decision: &Map<String, Value>, count: usize) -> Option<Vec<Route>> {
    let mails = decision.get("mails")?.as_array()?;
    if mails.len() != count {
        return None;
    }
    let routes = mails.iter().map(|mail| {
        let connection = mail.get("connection").filter(|c| truthy(Some(*c)));
        let of = |name: &str| connection.and_then(|c| c.get(name));
        Route {
            region: mail
                .get("region")
                .and_then(Value::as_str)
                .map(str::to_owned),
            shared: of("kind").is_some_and(|kind| kind == "shared"),
            pool_tier: of("pool_tier").and_then(Value::as_str).map(str::to_owned),
            legacy_names: of("legacy_names").and_then(Value::as_bool),
        }
    });
    Some(routes.collect())
}

/// The probation copy (`screened-html.ts probationCopy`).
struct Cleaned {
    subject: String,
    text: Option<String>,
    html: Option<String>,
    from_name: Option<String>,
}

impl Cleaned {
    fn of(mail: &Mail, html: Option<String>) -> Self {
        Self {
            subject: screened_text(&mail.subject),
            text: mail.text.as_deref().map(screened_text),
            html,
            from_name: mail.from_name.as_deref().map(screened_text),
        }
    }
}

/// What the accept recorded for one mail.
#[derive(Default)]
struct Mark {
    /// `snapshot.screenVerdict`.
    verdict: Option<Value>,
    /// The receipt's `screen.status`.
    summary: Option<&'static str>,
    count_screened: bool,
    /// The classifier did not answer: queued unscreened for `screenHeldMail`, never woken for.
    held: bool,
    /// The copy the mail goes out as, when it is not the one submitted.
    cleaned: Option<Cleaned>,
}

/// One mail the classifier is asked about.
struct Task<'a> {
    index: usize,
    mail: &'a Mail,
    id: &'a str,
    region: Option<&'a str>,
    hosted: bool,
    required: bool,
    rules: Option<ContentRules>,
    cleaned: Option<Cleaned>,
}

impl Task<'_> {
    /// What the classifier reads and the verdict's key covers: the copy, when there is one.
    fn snapshot(&self) -> ScreenSnapshot<'_> {
        let (subject, text, html, from_name) = match &self.cleaned {
            Some(copy) => (
                copy.subject.as_str(),
                copy.text.as_deref(),
                copy.html.as_deref(),
                copy.from_name.as_deref(),
            ),
            None => (
                self.mail.subject.as_str(),
                self.mail.text.as_deref(),
                self.mail.html.as_deref(),
                self.mail.from_name.as_deref(),
            ),
        };
        ScreenSnapshot {
            from: &self.mail.from,
            from_name,
            kind: "transactional",
            subject,
            text,
            html,
            raw: None,
            recipients: self.mail.recipients().count(),
        }
    }
}

struct ScreenPlan<'a> {
    ovr: &'a ScreenPolicyOverrides,
    routes: &'a [Route],
    /// The workspace is still on probation (`pre.probation !== null`).
    probation: bool,
    ids: &'a [String],
}

/// front-door.ts screenOutgoingAtAccept's first pass: each mail's content policy from the one
/// overrides snapshot, the mails to ask the classifier about, and the audited bypass verdicts.
fn lay_out<'a>(
    cfg: &PolicyConfig<'_>,
    plan: &ScreenPlan<'a>,
    items: &'a [Mail],
    batch: bool,
) -> Result<(Vec<Mark>, Vec<Task<'a>>), Reply> {
    let mut marks = Vec::with_capacity(items.len());
    let mut tasks = Vec::new();
    let listed = items.iter().zip(plan.routes).zip(plan.ids);
    for (index, ((mail, route), id)) in listed.enumerate() {
        if !crate::html::check_budget_now() {
            return Err(Reply::failure(html_screen::timeout_failure()));
        }
        let input = PolicyInput {
            shared: route.shared,
            pool_tier: route.pool_tier.as_deref(),
            legacy_names: route.legacy_names,
            from: &mail.from,
            probation: plan.probation,
            simulated: false,
            kind: "transactional",
            screen: false,
        };
        let policy = overrides::resolve_hosted_content_policy(cfg, &input, plan.ovr);
        if let Some(mut failure) = overrides::shared_format_refusal(false, false, &policy) {
            if batch {
                failure.item = u16::try_from(index).ok();
            }
            return Err(Reply::failure(failure));
        }
        let item = batch.then(|| u16::try_from(index).ok()).flatten();
        let cleaned = match policy.rules {
            Some(rules) => {
                let probation = rules == ContentRules::Probation;
                let html = mail
                    .html
                    .as_deref()
                    .map(|raw| html_screen::hosted_copy_html(raw, None, probation))
                    .transpose()
                    .map_err(|err| Reply::failure(err.into_failure(item)))?
                    .flatten();
                probation.then(|| Cleaned::of(mail, html))
            }
            None => None,
        };
        let mut mark = Mark::default();
        if policy.screened {
            tasks.push(Task {
                index,
                mail,
                id,
                region: route.region.as_deref(),
                hosted: policy.hosted,
                required: policy.required,
                rules: policy.rules,
                cleaned,
            });
        } else if let Some(by) = &plan.ovr.classifier_override_id
            && overrides::resolve_hosted_content_policy(
                cfg,
                &input,
                &ScreenPolicyOverrides::default(),
            )
            .screened
        {
            // Unscreened only because an operator's override says so: the bypass is on the record.
            mark.verdict = Some(json!({
                "status": "skipped",
                "reason": format!("override:{by}"),
                "rules": policy.rules.map(ContentRules::as_str),
            }));
            mark.summary = Some("skipped");
            mark.cleaned = cleaned;
        }
        marks.push(mark);
    }
    Ok((marks, tasks))
}

type MeasuredItem = Result<ScreenMeasure, ReadHtmlError>;

fn is_screen_bypassed(ovr: &ScreenPolicyOverrides) -> bool {
    matches!(
        ovr.classifier_mode,
        Some(ClassifierMode::BypassHosted | ClassifierMode::BypassAll)
    )
}

fn refusal_from_measure(
    measured: &MeasuredItem,
    limit_bytes: usize,
    item: Option<usize>,
) -> Result<Option<ScreenRefusal>, Failure> {
    match measured {
        Ok(measure) => {
            Ok(jevf::assert_screenable(measure, limit_bytes, ScreenScope::Message, item).err())
        }
        Err(ReadHtmlError::OverLimit) => Ok(Some(ScreenRefusal::Unreadable { index: None })),
        Err(ReadHtmlError::TimedOut) => Err(html_screen::timeout_failure()),
    }
}

struct LaidOut<'a> {
    marks: Vec<Mark>,
    tasks: Vec<Task<'a>>,
    /// Measured rewritten probation HTML per item index (populated when `cleaned.html` is non-empty
    /// and needed by JevF or post-screen `oversize`).
    cleaned_measures: Vec<Option<MeasuredItem>>,
    /// Pre-measured snapshot aligned with `tasks`, avoiding inline HTML parsing inside JevF.
    task_measures: Vec<Option<MeasuredItem>>,
}

enum HtmlLayoutJob {
    Copy {
        index: usize,
        item: Option<u16>,
        raw: String,
        probation: bool,
        cleaned_text: Option<String>,
        raw_text: Option<String>,
        measure_cleaned: bool,
        measure_raw: bool,
    },
    MeasureRaw {
        index: usize,
        raw: String,
        text: Option<String>,
    },
}

#[derive(Default)]
struct HtmlLayoutOut {
    rewritten: Option<String>,
    cleaned_measure: Option<MeasuredItem>,
    raw_measure: Option<MeasuredItem>,
}

struct ResolvedItem {
    hosted: bool,
    required: bool,
    rules: Option<ContentRules>,
    screened: bool,
    override_skipped: bool,
}

async fn run_with_budget<T, F>(
    budget: Option<&SendScreenBudget>,
    workspace: &str,
    batch: bool,
    html_count: usize,
    work: F,
) -> Result<T, Failure>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, Failure> + Send + 'static,
{
    match budget {
        Some(budget) => budget.run(work).await,
        None => {
            SendScreenBudget::for_request(workspace, batch, html_count)
                .run(work)
                .await
        }
    }
}

/// Runs [`lay_out`]'s HTML copy/check work (plus any needed `measure_screen` calls for JevF and
/// post-screen `oversize`) in a single blocking-pool call under the shared request deadline.
/// Skips the blocking pool completely when no item needs HTML work.
#[allow(clippy::too_many_arguments)]
async fn lay_out_bounded<'a>(
    budget: Option<&SendScreenBudget>,
    workspace: &str,
    cfg: &PolicyConfig<'_>,
    plan: &ScreenPlan<'a>,
    items: &'a [Mail],
    batch: bool,
    measure_needed: bool,
    pre_measures: Option<&[MeasuredItem]>,
) -> Result<LaidOut<'a>, Reply> {
    let mut resolved = Vec::with_capacity(items.len());
    let mut jobs = Vec::new();
    let mut first_format_refusal: Option<Failure> = None;
    for (index, (mail, route)) in items.iter().zip(plan.routes).enumerate() {
        let input = PolicyInput {
            shared: route.shared,
            pool_tier: route.pool_tier.as_deref(),
            legacy_names: route.legacy_names,
            from: &mail.from,
            probation: plan.probation,
            simulated: false,
            kind: "transactional",
            screen: false,
        };
        let policy = overrides::resolve_hosted_content_policy(cfg, &input, plan.ovr);
        if let Some(mut failure) = overrides::shared_format_refusal(false, false, &policy) {
            if batch {
                failure.item = u16::try_from(index).ok();
            }
            first_format_refusal = Some(failure);
            break;
        }
        let override_skipped = !policy.screened
            && plan.ovr.classifier_override_id.is_some()
            && overrides::resolve_hosted_content_policy(
                cfg,
                &input,
                &ScreenPolicyOverrides::default(),
            )
            .screened;
        let item = batch.then(|| u16::try_from(index).ok()).flatten();
        if let Some(raw) = mail.html.as_deref().filter(|h| !h.is_empty()) {
            if let Some(rules) = policy.rules {
                let probation = rules == ContentRules::Probation;
                let measure_cleaned =
                    probation && (policy.screened || (override_skipped && measure_needed));
                let measure_raw = !probation && policy.screened && pre_measures.is_none();
                jobs.push(HtmlLayoutJob::Copy {
                    index,
                    item,
                    raw: raw.to_owned(),
                    probation,
                    cleaned_text: measure_cleaned
                        .then(|| mail.text.as_deref().map(screened_text))
                        .flatten(),
                    raw_text: measure_raw.then(|| mail.text.clone()).flatten(),
                    measure_cleaned,
                    measure_raw,
                });
            } else if policy.screened && pre_measures.is_none() {
                jobs.push(HtmlLayoutJob::MeasureRaw {
                    index,
                    raw: raw.to_owned(),
                    text: mail.text.clone(),
                });
            }
        }
        resolved.push(ResolvedItem {
            hosted: policy.hosted,
            required: policy.required,
            rules: policy.rules,
            screened: policy.screened,
            override_skipped,
        });
    }
    if jobs.is_empty() {
        let (marks, tasks) = lay_out(cfg, plan, items, batch)?;
        let task_measures = tasks
            .iter()
            .map(|task| {
                let has_html = task
                    .cleaned
                    .as_ref()
                    .map_or(task.mail.html.as_deref(), |c| c.html.as_deref())
                    .is_some_and(|h| !h.is_empty());
                if has_html && task.cleaned.is_none() {
                    pre_measures.and_then(|pm| pm.get(task.index).cloned())
                } else {
                    None
                }
            })
            .collect();
        return Ok(LaidOut {
            marks,
            tasks,
            cleaned_measures: vec![None; items.len()],
            task_measures,
        });
    }
    let item_count = items.len();
    let html_count = jobs.len();
    let outputs = run_with_budget(budget, workspace, batch, html_count, move || {
        let mut out: Vec<HtmlLayoutOut> =
            (0..item_count).map(|_| HtmlLayoutOut::default()).collect();
        for job in jobs {
            if !crate::html::check_budget_now() {
                return Err(html_screen::timeout_failure());
            }
            match job {
                HtmlLayoutJob::Copy {
                    index,
                    item,
                    raw,
                    probation,
                    cleaned_text,
                    raw_text,
                    measure_cleaned,
                    measure_raw,
                } => {
                    let rewritten = html_screen::hosted_copy_html(&raw, None, probation)
                        .map_err(|err| err.into_failure(item))?;
                    let cleaned_measure =
                        if measure_cleaned && rewritten.as_deref().is_some_and(|h| !h.is_empty()) {
                            if !crate::html::check_budget_now() {
                                return Err(html_screen::timeout_failure());
                            }
                            let m = jevf::measure_screen(
                                rewritten.as_deref(),
                                cleaned_text.as_deref(),
                                None,
                            );
                            if matches!(m, Err(ReadHtmlError::TimedOut)) {
                                return Err(html_screen::timeout_failure());
                            }
                            Some(m)
                        } else {
                            None
                        };
                    let raw_measure = if measure_raw {
                        if !crate::html::check_budget_now() {
                            return Err(html_screen::timeout_failure());
                        }
                        let m = jevf::measure_screen(Some(&raw), raw_text.as_deref(), None);
                        if matches!(m, Err(ReadHtmlError::TimedOut)) {
                            return Err(html_screen::timeout_failure());
                        }
                        Some(m)
                    } else {
                        None
                    };
                    if let Some(slot) = out.get_mut(index) {
                        slot.rewritten = rewritten;
                        slot.cleaned_measure = cleaned_measure;
                        slot.raw_measure = raw_measure;
                    }
                }
                HtmlLayoutJob::MeasureRaw { index, raw, text } => {
                    let m = jevf::measure_screen(Some(&raw), text.as_deref(), None);
                    if matches!(m, Err(ReadHtmlError::TimedOut)) {
                        return Err(html_screen::timeout_failure());
                    }
                    if let Some(slot) = out.get_mut(index) {
                        slot.raw_measure = Some(m);
                    }
                }
            }
        }
        Ok(out)
    })
    .await
    .map_err(Reply::failure)?;
    if let Some(failure) = first_format_refusal {
        return Err(Reply::failure(failure));
    }
    let mut marks = Vec::with_capacity(items.len());
    let mut tasks = Vec::new();
    let mut cleaned_measures = Vec::with_capacity(items.len());
    let mut task_measures = Vec::new();
    let listed = items
        .iter()
        .zip(plan.routes)
        .zip(plan.ids)
        .zip(resolved)
        .zip(outputs);
    for (index, ((((mail, route), id), policy), html_out)) in listed.enumerate() {
        let probation = policy.rules == Some(ContentRules::Probation);
        let cleaned = probation.then(|| Cleaned::of(mail, html_out.rewritten));
        let mut mark = Mark::default();
        if policy.screened {
            let task_measure = if cleaned.is_some() {
                html_out.cleaned_measure.clone()
            } else if mail.html.as_deref().is_some_and(|h| !h.is_empty()) {
                pre_measures
                    .and_then(|pm| pm.get(index).cloned())
                    .or(html_out.raw_measure)
            } else {
                None
            };
            tasks.push(Task {
                index,
                mail,
                id,
                region: route.region.as_deref(),
                hosted: policy.hosted,
                required: policy.required,
                rules: policy.rules,
                cleaned,
            });
            task_measures.push(task_measure);
        } else if policy.override_skipped
            && let Some(by) = &plan.ovr.classifier_override_id
        {
            mark.verdict = Some(json!({
                "status": "skipped",
                "reason": format!("override:{by}"),
                "rules": policy.rules.map(ContentRules::as_str),
            }));
            mark.summary = Some("skipped");
            mark.cleaned = cleaned;
        }
        cleaned_measures.push(html_out.cleaned_measure);
        marks.push(mark);
    }
    Ok(LaidOut {
        marks,
        tasks,
        cleaned_measures,
        task_measures,
    })
}

/// `spam >= threshold && !flagOnly && (required || mode === 'reject')`.
fn rejects(hs: &HostedSendConfig, result: &ScreenResult, flag_only: bool, required: bool) -> bool {
    result.spam >= result.threshold
        && !flag_only
        && (required || hs.screen.mode == ScreenMode::Reject)
}

enum Verdict {
    Judged {
        result: ScreenResult,
        rejected: bool,
    },
    /// No classifier answer: the mail is accepted and held.
    Unavailable(String),
    /// The screen's own refusal of the content.
    Refused(ScreenRefusal),
    /// Cooperative HTML/CSS wall-clock screening budget expired (retryable 503).
    TimedOut,
    /// Send screening blocking pool or per-workspace concurrency slot saturated (retryable 503).
    Busy,
}

/// What the batch's workers share: the next task, the unavailable answers since the last verdict,
/// and each task's verdict.
struct Bench<'a> {
    tasks: &'a [Task<'a>],
    measures: &'a [Option<MeasuredItem>],
    flag_only: bool,
    next: AtomicUsize,
    failing: AtomicUsize,
    verdicts: Mutex<Vec<Option<Verdict>>>,
}

// ---------- the request ----------

/// An answer that ends the request, and whether its Idempotency-Key is released: only where
/// nothing can have been written.
struct Stop {
    reply: Reply,
    release: bool,
}

impl Stop {
    fn release(reply: Reply) -> Self {
        Self {
            reply,
            release: true,
        }
    }

    fn keep(reply: Reply) -> Self {
        Self {
            reply,
            release: false,
        }
    }
}

struct Accepted {
    body: String,
    wake_keys: Vec<String>,
    wake_header: Option<String>,
}

struct Prechecked {
    decision: Map<String, Value>,
    probation: bool,
}

fn answer(workspace: Option<String>, timing: Duration, rendered: Rendered) -> HostedSent {
    HostedSent::Answered {
        outcome: Box::new(Outcome {
            workspace,
            timing,
            etag: None,
            status: rendered.status,
            content_type: None,
            headers: rendered.headers,
            lease: None,
            result: rendered.result,
        }),
        wake_keys: Vec::new(),
        wake_header: None,
    }
}

/// `checkRecipientsEligible`'s input: one entry per mail, transactional, outside any conversation.
fn eligibility_input(items: &[Mail]) -> Value {
    let list: Vec<Value> = items
        .iter()
        .enumerate()
        .map(|(ord, mail)| {
            json!({
                "ord": ord,
                "marketing": false,
                "destinations": mail.destinations(),
                "reply_authors": [],
                "topic": null,
            })
        })
        .collect();
    Value::Array(list)
}

/// The admission statement's rows: `crate::send`'s (the snapshot as structuredSnapshot builds it),
/// with what the accept decided for each mail.
fn admission_rows(
    mails: &dyn Submission,
    ids: &[String],
    bulk: &[bool],
    marks: &[Mark],
) -> Option<Value> {
    let mut rows: Value = serde_json::from_str(&mails.rows_for(ids)).ok()?;
    let list = rows.as_array_mut()?;
    if list.len() != marks.len() || list.len() != bulk.len() {
        return None;
    }
    for ((row, mark), bulk) in list.iter_mut().zip(marks).zip(bulk) {
        let row = row.as_object_mut()?;
        row.insert("screened".into(), (!mark.held).into());
        row.insert("count_screened".into(), mark.count_screened.into());
        let snapshot = row.get_mut("snapshot")?.as_object_mut()?;
        if *bulk {
            snapshot.insert("bulk".into(), true.into());
        } else {
            snapshot.remove("bulk");
        }
        if let Some(copy) = &mark.cleaned {
            snapshot.insert("subject".into(), copy.subject.as_str().into());
            if let Some(text) = &copy.text {
                snapshot.insert("text".into(), text.as_str().into());
            }
            if let Some(html) = &copy.html {
                snapshot.insert("html".into(), html.as_str().into());
            }
            if let Some(name) = &copy.from_name {
                snapshot.insert("fromName".into(), name.as_str().into());
            }
        }
        if let Some(verdict) = &mark.verdict {
            snapshot.insert("screenVerdict".into(), verdict.clone());
        }
    }
    Some(rows)
}

/// The dispatcher's wakes after a new admission (front-door.ts admitSends, app.ts): the mails not
/// held, by region, for the connection of the last of them that has one. `pg_notify` keys are
/// `<account>:<region>`; the edge's header adds each region's count and the transactional priority.
fn wake(decision: &Map<String, Value>, held: &[bool]) -> (Vec<String>, Option<String>) {
    let mails = decision
        .get("mails")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let mut account = String::new();
    let mut regions: Vec<(&str, usize)> = Vec::new();
    for (mail, held) in mails.iter().zip(held) {
        if *held {
            continue;
        }
        if let Some(connection) = mail.get("connection").filter(|c| truthy(Some(*c))) {
            account = match connection.get("aws_account_id") {
                Some(Value::String(account)) => account.clone(),
                Some(Value::Number(account)) => account.to_string(),
                _ => String::new(),
            };
        }
        let Some(region) = mail.get("region").and_then(Value::as_str) else {
            continue;
        };
        match regions.iter_mut().find(|(seen, _)| *seen == region) {
            Some((_, count)) => *count += 1,
            None => regions.push((region, 1)),
        }
    }
    let keys = regions
        .iter()
        .map(|(region, _)| format!("{account}:{region}"))
        .collect();
    // The header addresses a dispatcher shard: nothing is sent for an account or region it could not name.
    let plain = |text: &str| {
        (1..=40).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let addressed = plain(&account) && regions.iter().all(|(region, _)| plain(region));
    let header = (addressed && !regions.is_empty()).then(|| {
        let parts: Vec<String> = regions
            .iter()
            .map(|(region, count)| format!("{account}:{region}:{count}:1"))
            .collect();
        parts.join(",")
    });
    (keys, header)
}

/// One live request after its key was accepted.
struct Run<'a> {
    db: &'a Database,
    site: &'a Site<'a>,
    shared: &'a SharedState,
    prepared: &'a PreparedSend,
    request_id: RequestId,
    workspace: &'a str,
    caller: &'a Caller,
    screen_budget: Option<&'a SendScreenBudget>,
}

enum HtmlProbe {
    Allow(String),
    Unowned,
    Refused(Failure),
}

async fn probe_html_auth(db: &Database, settings: &Owned, key_hash: &str) -> HtmlProbe {
    let clock_iso = clock::now_iso();
    let values: [&(dyn ToSql + Sync); 3] = [&settings.rate_limit, &key_hash, &clock_iso];
    let rows = match db.query(&CREDENTIAL_HTML_PROBE, &values).await {
        Ok(rows) => rows,
        Err(failure) => return HtmlProbe::Refused(failure),
    };
    if rows.len() > 1 {
        return HtmlProbe::Refused(Failure::internal());
    }
    let Some(row) = rows.first() else {
        return HtmlProbe::Refused(Failure::unauthorized(
            "The API key is invalid or has been revoked.",
        ));
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return HtmlProbe::Refused(failure),
    };
    let gated_ok = match column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => return HtmlProbe::Refused(failure),
    };
    if gated_ok || key.used.is_some() {
        return HtmlProbe::Refused(Failure::internal());
    }
    if key.sender_id.is_some() || key.grant_id.is_some() {
        return HtmlProbe::Unowned;
    }
    match column::<bool>(row, "allow_parse") {
        Ok(true) => HtmlProbe::Allow(key.workspace_id),
        Ok(false) => HtmlProbe::Unowned,
        Err(failure) => HtmlProbe::Refused(failure),
    }
}

fn inspect_all_html<'a>(htmls: impl IntoIterator<Item = &'a str>) -> Result<bool, Failure> {
    for html in htmls {
        if !crate::html::check_budget_now() {
            return Err(html_screen::timeout_failure());
        }
        match html_screen::inspect_send_html_supported(html) {
            HtmlSupport::PassThrough => return Ok(false),
            HtmlSupport::TimedOut => return Err(html_screen::timeout_failure()),
            HtmlSupport::Ok | HtmlSupport::OverLimit => {}
        }
    }
    Ok(true)
}

fn validate_indexed_html_urls<'a>(
    entries: impl IntoIterator<Item = (usize, &'a str)>,
    batch: bool,
) -> Result<(), Failure> {
    for (index, html) in entries {
        if !crate::html::check_budget_now() {
            return Err(html_screen::timeout_failure());
        }
        let item = batch.then(|| u16::try_from(index).ok()).flatten();
        html_screen::validate_html_urls(html).map_err(|err| err.into_failure(item))?;
    }
    Ok(())
}

#[cfg(test)]
fn all_html_supported(items: &[Mail]) -> Result<bool, Failure> {
    inspect_all_html(items.iter().filter_map(|mail| mail.html.as_deref()))
}

#[cfg(test)]
fn validate_all_html_urls(items: &[Mail], batch: bool) -> Result<(), Failure> {
    validate_indexed_html_urls(
        items
            .iter()
            .enumerate()
            .filter_map(|(index, mail)| mail.html.as_deref().map(|html| (index, html))),
        batch,
    )
}

async fn all_html_supported_bounded(
    budget: &SendScreenBudget,
    items: &[Mail],
) -> Result<bool, Failure> {
    let htmls: Vec<String> = items
        .iter()
        .filter_map(|mail| mail.html.as_deref().filter(|h| !h.is_empty()))
        .map(str::to_owned)
        .collect();
    if htmls.is_empty() {
        return Ok(true);
    }
    budget
        .run(move || inspect_all_html(htmls.iter().map(String::as_str)))
        .await
}

async fn validate_all_html_urls_bounded(
    budget: &SendScreenBudget,
    items: &[Mail],
    batch: bool,
) -> Result<(), Failure> {
    let entries: Vec<(usize, String)> = items
        .iter()
        .enumerate()
        .filter_map(|(index, mail)| {
            mail.html
                .as_deref()
                .filter(|h| !h.is_empty())
                .map(|html| (index, html.to_owned()))
        })
        .collect();
    if entries.is_empty() {
        return Ok(());
    }
    budget
        .run(move || {
            validate_indexed_html_urls(
                entries.iter().map(|(index, html)| (*index, html.as_str())),
                batch,
            )
        })
        .await
}

async fn live(
    db: &Database,
    site: &Site<'_>,
    shared: &SharedState,
    key_hash: &str,
    prepared: &PreparedSend,
    request_id: RequestId,
) -> HostedSent {
    let mails = prepared.mails.submission();
    let started = Instant::now();
    let batch = prepared.kind.is_batch();
    let has_html = prepared.items.iter().any(|mail| mail.html.is_some());
    let html_count = prepared
        .items
        .iter()
        .filter(|mail| mail.html.as_deref().is_some_and(|h| !h.is_empty()))
        .count();
    let mut screen_budget: Option<SendScreenBudget> = None;
    if has_html {
        let probe_workspace = match probe_html_auth(db, site.settings, key_hash).await {
            HtmlProbe::Allow(workspace) => workspace,
            HtmlProbe::Unowned => {
                tracing::info!(
                    code = "HOSTED_SEND_UNOWNED",
                    reason = "probe",
                    batch,
                    html_count
                );
                return HostedSent::Unowned;
            }
            HtmlProbe::Refused(failure) => {
                return answer(
                    None,
                    started.elapsed(),
                    Reply::failure(failure).render(&request_id),
                );
            }
        };
        // Only inspected after the non-charging probe authenticated an active eligible key.
        if html_count > 0 {
            let budget = screen_budget.insert(SendScreenBudget::for_request(
                probe_workspace,
                batch,
                html_count,
            ));
            match all_html_supported_bounded(budget, &prepared.items).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(
                        code = "HOSTED_SEND_UNOWNED",
                        reason = "html_unsupported",
                        batch,
                        html_count
                    );
                    return HostedSent::Unowned;
                }
                Err(failure) if failure.code == "SCREENING_BUSY" => {
                    tracing::info!(
                        code = "HOSTED_SEND_UNOWNED",
                        reason = "screening_busy",
                        batch,
                        html_count
                    );
                    return HostedSent::Unowned;
                }
                Err(failure) => {
                    return answer(
                        None,
                        started.elapsed(),
                        Reply::failure(failure).render(&request_id),
                    );
                }
            }
        }
    }
    let key = authenticate(db, site.settings, key_hash, mails).await;
    let timing = started.elapsed();
    let caller = match key {
        Key::Unowned => {
            tracing::info!(
                code = "HOSTED_SEND_UNOWNED",
                reason = "auth_unowned",
                batch,
                html_count
            );
            return HostedSent::Unowned;
        }
        Key::Refused(failure) => {
            return answer(None, timing, Reply::failure(failure).render(&request_id));
        }
        Key::Caller(caller) => caller,
    };
    let workspace = caller.row.workspace_id.clone();
    let answered =
        |reply: Reply| answer(Some(workspace.clone()), timing, reply.render(&request_id));
    if let Err(failure) = auth::may_send(&caller.row) {
        return answered(Reply::failure(failure));
    }
    if html_count > 0 {
        let budget = screen_budget
            .get_or_insert_with(|| SendScreenBudget::for_request(&workspace, batch, html_count));
        if let Err(failure) = validate_all_html_urls_bounded(budget, &prepared.items, batch).await {
            return answered(Reply::failure(failure));
        }
    }
    // The overrides are read once, here, never inside the screening fan-out (#1384); every policy
    // of this request is resolved from this one snapshot.
    let active = shared.overrides.load(OverrideExec::Pool(db), true).await;
    let source = overrides::screen_source_of(Some(&caller.key_id), false);
    let ovr = overrides::screen_policy_overrides_from(&active, Some(&workspace), Some(source));
    let run = Run {
        db,
        site,
        shared,
        prepared,
        request_id,
        workspace: &workspace,
        caller: &caller,
        screen_budget: screen_budget.as_ref(),
    };
    let claim = mails.key().map(|key| Claim {
        path: prepared.kind.path(),
        key,
        hash: mails.request_hash(),
    });
    if let Some(claim) = &claim {
        match run.claim(claim).await {
            Ok(None) => {}
            Ok(Some(state)) => {
                let batch = prepared.kind.is_batch();
                return match replay(&state, &claim.hash, mails, batch, clock::unix_ms()) {
                    Ok(body) => answer(
                        Some(workspace.clone()),
                        timing,
                        Rendered {
                            status: None,
                            headers: Vec::new(),
                            result: Ok(body),
                        },
                    ),
                    Err(reply) => answered(reply),
                };
            }
            Err(failure) => return answered(Reply::failure(failure)),
        }
    }
    match run.admit(&ovr, claim.as_ref()).await {
        Ok(accepted) => HostedSent::Answered {
            outcome: Box::new(Outcome {
                workspace: Some(workspace.clone()),
                timing,
                etag: None,
                status: None,
                content_type: None,
                headers: Vec::new(),
                lease: None,
                result: Ok(accepted.body),
            }),
            wake_keys: accepted.wake_keys,
            wake_header: accepted.wake_header,
        },
        Err(stop) => {
            if let Some(claim) = &claim
                && stop.release
            {
                run.release(claim).await;
            }
            // After the release, as app.ts onError runs after idempotent()'s.
            if stop.reply.limit_reached() {
                run.limit_reached().await;
            }
            answered(stop.reply)
        }
    }
}

impl Run<'_> {
    fn note(&self, note: Option<Note>) {
        let Some((code, refusal)) = note else {
            return;
        };
        let mut fields: Vec<(&'static str, Value)> = vec![
            ("requestId", self.request_id.to_string().into()),
            ("code", code.into()),
        ];
        fields.extend(refusal.map(|refusal| ("refusal", refusal.into())));
        log::write("error", fields);
    }

    fn warn(&self, code: &'static str) {
        log::write(
            "warn",
            vec![
                ("requestId", self.request_id.to_string().into()),
                ("code", code.into()),
                ("workspaceId", self.workspace.into()),
            ],
        );
    }

    async fn claim_once(&self, claim: &Claim<'_>) -> Result<Option<Map<String, Value>>, Failure> {
        let values: [&(dyn ToSql + Sync); 5] = [
            &self.workspace,
            &self.caller.key_id,
            &claim.path,
            &claim.key,
            &claim.hash,
        ];
        let rows = self.db.query(&CLAIM, &values).await?;
        let row = rows.first().ok_or_else(Failure::internal)?;
        match column::<Option<Value>>(row, "state")? {
            None => Ok(None),
            Some(Value::Object(state)) => Ok(Some(state)),
            Some(_) => Err(Failure::internal()),
        }
    }

    /// `idempotent()`'s claim, committed before the classifier is asked: nothing when this request
    /// now owns the key, otherwise the state the replay rule answers. Under the fence a claim of
    /// this request left pending over ten minutes wrote nothing: it is freed and claimed again, once.
    async fn claim(&self, claim: &Claim<'_>) -> Result<Option<Map<String, Value>>, Failure> {
        let mut state = self.claim_once(claim).await?;
        let stale = state
            .as_ref()
            .is_some_and(|state| crashed(state, &claim.hash, clock::unix_ms()));
        if self.site.settings.claim_fence && stale {
            let values: [&(dyn ToSql + Sync); 5] = [
                &self.workspace,
                &self.caller.key_id,
                &claim.path,
                &claim.key,
                &claim.hash,
            ];
            self.db.query(&CLAIM_FREE_CRASHED, &values).await?;
            state = self.claim_once(claim).await?;
            // Still pending: younger by the database's clock, or another retry's new claim. Either is in flight.
            if state
                .as_ref()
                .is_some_and(|state| pending(state, &claim.hash))
            {
                return Err(in_progress());
            }
        }
        Ok(state)
    }

    /// Frees the claim of a request that wrote nothing (under the fence, only while it is still
    /// this request's). Best effort, as TypeScript's.
    async fn release(&self, claim: &Claim<'_>) {
        let released = if self.site.settings.claim_fence {
            let values: [&(dyn ToSql + Sync); 5] = [
                &self.workspace,
                &self.caller.key_id,
                &claim.path,
                &claim.key,
                &claim.hash,
            ];
            self.db.query(&CLAIM_RELEASE_FENCED, &values).await
        } else {
            let values: [&(dyn ToSql + Sync); 4] = [
                &self.workspace,
                &self.caller.key_id,
                &claim.path,
                &claim.key,
            ];
            self.db.query(&CLAIM_RELEASE, &values).await
        };
        if released.is_err() {
            self.warn("IDEMPOTENCY_CLAIM_NOT_RELEASED");
        }
    }

    /// A send refused at the daily limit is also told by email and to the operators, each at most
    /// once a day (auth/notices.ts limitReached, operator/alerts.ts dailyLimitAlert). Best effort,
    /// and never this request's failure.
    async fn limit_reached(&self) {
        let notice = format!("ant_{}", uuid::Uuid::new_v4().simple());
        let today = clock::now_iso();
        let dedupe = format!(
            "limit:{}:{}",
            self.workspace,
            today.get(..10).unwrap_or_default()
        );
        let (kind, data) = ("limit_reached", json!({}));
        let values: [&(dyn ToSql + Sync); 8] = [
            &notice,
            &self.workspace,
            &kind,
            &dedupe,
            &data,
            &self.workspace,
            &self.workspace,
            &kind,
        ];
        if self.db.query(&LIMIT_NOTICE, &values).await.is_err() {
            self.warn("NOTICE_NOT_QUEUED");
        }
        if !self.site.hs.operator_slack_configured {
            return;
        }
        // hosted_allowance_read(wid, 1, 0, caps.firstWeek, NULL, NULL, headroom): one incoming recipient.
        let first_week = POLICY_BASE
            .as_ref()
            .and_then(|policy| policy.get("caps")?.get("firstWeek")?.as_i64())
            .and_then(|cap| i32::try_from(cap).ok());
        let (Some(first_week), Some(headroom)) =
            (first_week, Numeric::parse(self.site.headroom_text))
        else {
            self.warn("OPERATOR_ALERT_NOT_QUEUED");
            return;
        };
        let (prefix, job, card) = (
            "operator-alert:daily_limit:",
            "operator.alert",
            "daily_limit",
        );
        let (today, yesterday) = ("0", "1 day");
        let (incoming, marketing) = (1_i32, 0_i32);
        let values: [&(dyn ToSql + Sync); 14] = [
            &prefix,
            &today,
            &job,
            &card,
            &self.workspace,
            &incoming,
            &marketing,
            &first_week,
            &headroom,
            &self.workspace,
            &prefix,
            &today,
            &prefix,
            &yesterday,
        ];
        if self.db.query(&LIMIT_OPERATOR_CARD, &values).await.is_err() {
            self.warn("OPERATOR_ALERT_NOT_QUEUED");
        }
    }

    /// The decision, or its refusal as the API's error (`admitted`).
    fn decided(
        &self,
        decision: Option<Value>,
        local: &Local<'_>,
    ) -> Result<Map<String, Value>, Reply> {
        let Some(Value::Object(decision)) = decision else {
            return Err(Reply::internal());
        };
        shadow_billing(&decision, self.workspace);
        match decision.get("allowed") {
            Some(Value::Bool(true)) => Ok(decision),
            allowed if !truthy(allowed) => {
                let (reply, note) = refusal(&decision, &self.site.refusal_site(), local);
                self.note(note);
                Err(reply)
            }
            // Truthy but not boolean true: the statement writes rows only for JSON true, and this is not guessed at.
            _ => {
                self.note(Some(("ADMISSION_DECISION_UNREADABLE", None)));
                Err(Reply::internal())
            }
        }
    }

    /// The precheck: `send_admission` outside the send locks, and why the workspace is on probation.
    async fn precheck(&self, policy: &Value, local: &Local<'_>) -> Result<Prechecked, Reply> {
        let actor = json!({ "id": self.caller.key_id, "domains": self.caller.row.domains });
        let values: [&(dyn ToSql + Sync); 4] = [&self.workspace, &actor, policy, &self.workspace];
        let rows = self
            .db
            .query(&PRECHECK, &values)
            .await
            .map_err(Reply::failure)?;
        let row = rows.first().ok_or_else(Reply::internal)?;
        let decision: Option<Value> = column(row, "s").map_err(Reply::failure)?;
        let probation: Option<String> = column(row, "probation").map_err(Reply::failure)?;
        Ok(Prechecked {
            decision: self.decided(decision, local)?,
            probation: probation.is_some(),
        })
    }

    /// `checkRecipientsEligible`: every ineligible recipient, or none.
    async fn eligible(&self) -> Result<(), Reply> {
        let items = &self.prepared.items;
        let input = eligibility_input(items);
        let values: [&(dyn ToSql + Sync); 2] = [&input, &self.workspace];
        let rows = self
            .db
            .query(&ELIGIBILITY, &values)
            .await
            .map_err(Reply::failure)?;
        if rows.is_empty() {
            return Ok(());
        }
        let found = rows
            .iter()
            .map(|row| {
                Ok(json!({
                    "ord": column::<i32>(row, "ord")?,
                    "email": column::<String>(row, "email")?,
                    "reason": column::<String>(row, "reason")?,
                }))
            })
            .collect::<Result<Vec<Value>, Failure>>()
            .map_err(Reply::failure)?;
        Err(recipient_ineligible(
            &found,
            self.prepared.kind.is_batch(),
            items.len(),
        ))
    }

    /// One classifier request, with the IDs its call record carries.
    async fn ask(
        &self,
        task: &Task<'_>,
        precomputed_measure: Option<&MeasuredItem>,
    ) -> Result<ScreenResult, ScreenError> {
        let hs = self.site.hs;
        let snapshot = task.snapshot();
        let call = ScreenCallContext {
            email_id: Some(task.id),
            workspace_id: Some(self.workspace),
            campaign_id: None,
            region: task.region,
            shard: None,
            kind: Some("transactional"),
            required: Some(task.required),
        };
        let request = ScreenRequest {
            cfg: &hs.screen,
            limits: &hs.screen_limits,
            overrides: self.shared.overrides.as_ref(),
            multi_tenant: true,
            workspace_id: self.workspace,
            snapshot: &snapshot,
            required: task.required,
            call: Some(call),
            options: ScreenOptions::default(),
            precomputed_measure,
            screen_budget: self.screen_budget,
        };
        self.shared.jevf.screen_snapshot(request).await
    }

    /// One of the batch's workers: takes the next task until none is left. Once
    /// BATCH_SCREEN_CONCURRENCY requests in a row found no classifier, the rest of the batch is held
    /// without asking; any verdict (a cached one included) starts the count again.
    async fn work(&self, bench: &Bench<'_>) {
        loop {
            let position = bench.next.fetch_add(1, Ordering::Relaxed);
            let Some(task) = bench.tasks.get(position) else {
                return;
            };
            let precomputed = bench.measures.get(position).and_then(Option::as_ref);
            let verdict = if bench.failing.load(Ordering::Relaxed) >= BATCH_SCREEN_CONCURRENCY {
                Verdict::Unavailable("Content screening is temporarily unavailable.".to_owned())
            } else {
                match self.ask(task, precomputed).await {
                    Ok(result) => {
                        bench.failing.store(0, Ordering::Relaxed);
                        let rejected =
                            rejects(self.site.hs, &result, bench.flag_only, task.required);
                        Verdict::Judged { result, rejected }
                    }
                    Err(ScreenError::Unavailable { message }) => {
                        bench.failing.fetch_add(1, Ordering::Relaxed);
                        Verdict::Unavailable(message)
                    }
                    Err(ScreenError::Refused(refusal)) => Verdict::Refused(refusal),
                    Err(ScreenError::TimedOut) => Verdict::TimedOut,
                    Err(ScreenError::Busy) => Verdict::Busy,
                }
            };
            let mut verdicts = bench
                .verdicts
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(slot) = verdicts.get_mut(position) {
                *slot = Some(verdict);
            }
        }
    }

    /// front-door.ts screenOutgoingAtAccept: the classifier is asked outside every lock and before
    /// anything enters `sending_emails`. A rejection refuses the whole request; an outage holds the
    /// mail it could not judge.
    async fn screen(
        &self,
        plan: &ScreenPlan<'_>,
        pre_measures: Option<&[MeasuredItem]>,
    ) -> Result<(Vec<Mark>, Vec<Option<MeasuredItem>>), Reply> {
        let batch = self.prepared.kind.is_batch();
        let cfg = self.site.policy_config();
        let measure_needed = self.site.hs.hosted_screen && !is_screen_bypassed(plan.ovr);
        let LaidOut {
            mut marks,
            tasks,
            cleaned_measures,
            task_measures,
        } = lay_out_bounded(
            self.screen_budget,
            self.workspace,
            &cfg,
            plan,
            &self.prepared.items,
            batch,
            measure_needed,
            pre_measures,
        )
        .await?;
        if tasks.is_empty() {
            return Ok((marks, cleaned_measures));
        }
        let bench = Bench {
            tasks: &tasks,
            measures: &task_measures,
            flag_only: plan.ovr.classifier_mode == Some(ClassifierMode::Flag),
            next: AtomicUsize::new(0),
            failing: AtomicUsize::new(0),
            verdicts: Mutex::new(tasks.iter().map(|_| None).collect()),
        };
        tokio::join!(
            self.work(&bench),
            self.work(&bench),
            self.work(&bench),
            self.work(&bench)
        );
        let verdicts = bench
            .verdicts
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        // An error that is not "unavailable" ends the request, after the call records are written.
        let broken = tasks
            .iter()
            .zip(&verdicts)
            .find_map(|(task, verdict)| match verdict {
                Some(Verdict::Refused(refusal)) => {
                    let mut refusal = refusal.clone();
                    if batch {
                        match &mut refusal {
                            ScreenRefusal::TooLarge { index, .. }
                            | ScreenRefusal::TooManyHosts { index, .. }
                                if index.is_none() =>
                            {
                                *index = Some(task.index);
                            }
                            _ => {}
                        }
                    }
                    Some(Reply::failure(jevf::screen_refusal_to_failure(&refusal)))
                }
                Some(Verdict::TimedOut) => Some(Reply::failure(html_screen::timeout_failure())),
                Some(Verdict::Busy) => Some(Reply::failure(screen_pool::pool_busy_failure())),
                None => Some(Reply::internal()),
                Some(_) => None,
            });
        if let Some(reply) = broken {
            self.shared.jevf.flush_calls(self.db).await;
            return Err(reply);
        }
        let judged: Vec<(&Task<'_>, &ScreenResult, bool)> = tasks
            .iter()
            .zip(&verdicts)
            .filter_map(|(task, verdict)| match verdict {
                Some(Verdict::Judged { result, rejected }) => Some((task, result, *rejected)),
                _ => None,
            })
            .collect();
        if let Some(reply) = self.rejected(&judged, batch).await {
            return Err(reply);
        }
        drop(judged);
        for (task, verdict) in tasks.into_iter().zip(verdicts) {
            let Some(mark) = marks.get_mut(task.index) else {
                continue;
            };
            match verdict {
                Some(Verdict::Judged { result, .. }) => {
                    if result.spam >= result.threshold {
                        log::write(
                            "warn",
                            vec![
                                ("code", "CONTENT_SPAM_SUSPECTED".into()),
                                ("workspaceId", self.workspace.into()),
                                ("emailId", task.id.into()),
                                ("spam", result.spam.into()),
                                ("model", result.model.as_str().into()),
                            ],
                        );
                    }
                    let mut verdict = Map::new();
                    verdict.insert("status".into(), "passed".into());
                    verdict.insert("spam".into(), result.spam.into());
                    verdict.insert("model".into(), result.model.into());
                    if let Some(digest) = result.digest {
                        verdict.insert("digest".into(), digest.into());
                    }
                    verdict.insert("rules".into(), task.rules.map(ContentRules::as_str).into());
                    mark.verdict = Some(Value::Object(verdict));
                    mark.summary = Some("passed");
                    mark.count_screened = task.hosted;
                    mark.cleaned = task.cleaned;
                }
                Some(Verdict::Unavailable(message)) => {
                    // Accepted and held (screened = false): screenHeldMail screens it once the
                    // classifier recovers, and the dispatcher never sends a row without a verdict.
                    mark.held = true;
                    let message: String = message.chars().take(200).collect();
                    log::write(
                        "warn",
                        vec![
                            ("code", "CONTENT_SCREEN_HELD".into()),
                            ("workspaceId", self.workspace.into()),
                            ("emailId", task.id.into()),
                            ("region", task.region.into()),
                            ("kind", "transactional".into()),
                            ("required", task.required.into()),
                            ("message", message.into()),
                        ],
                    );
                }
                _ => {}
            }
        }
        self.shared.jevf.flush_calls(self.db).await;
        Ok((marks, cleaned_measures))
    }

    /// The rejection, when the classifier refused any mail: every judged verdict of mail on the
    /// shared connection counts toward reputation though nothing enters `sending_emails`, in a
    /// statement of its own outside any transaction (#1386), its failure swallowed.
    async fn rejected(
        &self,
        judged: &[(&Task<'_>, &ScreenResult, bool)],
        batch: bool,
    ) -> Option<Reply> {
        let first = judged.iter().find(|(_, _, rejected)| *rejected)?.0;
        let counted: Vec<Value> = judged
            .iter()
            .filter(|(task, _, _)| task.hosted)
            .map(|(task, _, rejected)| {
                json!({
                    "recipients": task.mail.recipients().collect::<Vec<_>>(),
                    "rejected": u8::from(*rejected),
                })
            })
            .collect();
        if !counted.is_empty() {
            let counted = Value::Array(counted);
            let values: [&(dyn ToSql + Sync); 2] = [&self.workspace, &counted];
            drop(self.db.query(&SCREEN_REJECTED, &values).await);
        }
        let mut details = String::from("[");
        for (task, result, _) in judged.iter().filter(|(_, _, rejected)| *rejected) {
            log::write(
                "warn",
                vec![
                    ("code", "CONTENT_REJECTED_SPAM".into()),
                    ("workspaceId", self.workspace.into()),
                    ("emailId", task.id.into()),
                    ("spam", result.spam.into()),
                    ("model", result.model.as_str().into()),
                    ("threshold", result.threshold.into()),
                ],
            );
            if details.len() > 1 {
                details.push(',');
            }
            details.push_str(&format!(
                "{{\"index\":{},\"code\":\"CONTENT_REJECTED_SPAM\"}}",
                task.index
            ));
        }
        details.push(']');
        self.shared.jevf.flush_calls(self.db).await;
        let mut refusal = Refusal::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "CONTENT_REJECTED_SPAM",
            "The content classifier judged this message to be deceptive or harmful.",
        );
        if batch {
            refusal = refusal
                .item(u16::try_from(first.index).ok())
                .details(RefusalDetails::Raw(details));
        }
        Some(Reply::refusal(refusal))
    }

    /// The admission statement's row: the decision, unless it refused or a recipient is ineligible
    /// (then nothing was written).
    fn admitted(&self, rows: &[Row], local: &Local<'_>) -> Result<Map<String, Value>, Reply> {
        let row = rows.first().ok_or_else(Reply::internal)?;
        let decision: Option<Value> = column(row, "s").map_err(Reply::failure)?;
        let ineligible: Option<Value> = column(row, "ineligible").map_err(Reply::failure)?;
        let decision = self.decided(decision, local)?;
        if let Some(Value::Array(found)) = &ineligible
            && !found.is_empty()
        {
            return Err(recipient_ineligible(found, local.batch, local.count));
        }
        Ok(decision)
    }

    /// `completeHeld` under the fence (false when the claim is no longer this request's), else `complete`.
    async fn complete(
        &self,
        tx: &mut WriteTx<'_>,
        claim: &Claim<'_>,
        receipt: &Value,
    ) -> Result<bool, Failure> {
        if self.site.settings.claim_fence {
            let values: [&(dyn ToSql + Sync); 6] = [
                receipt,
                &self.workspace,
                &self.caller.key_id,
                &claim.path,
                &claim.key,
                &claim.hash,
            ];
            let rows = tx
                .query(&CLAIM_COMPLETE_FENCED, &values)
                .await
                .map_err(db::DbError::into_failure)?;
            return Ok(rows.len() == 1);
        }
        let values: [&(dyn ToSql + Sync); 5] = [
            receipt,
            &self.workspace,
            &self.caller.key_id,
            &claim.path,
            &claim.key,
        ];
        tx.query(&CLAIM_COMPLETE, &values)
            .await
            .map_err(db::DbError::into_failure)?;
        Ok(true)
    }

    /// The one admission statement, sent once and never again. Without an Idempotency-Key it is its
    /// own transaction, and a lost answer is SEND_RESULT_UNKNOWN. With one, the statement and the
    /// claim's completion commit together: the claim is released for whatever ended before COMMIT
    /// was sent (nothing can have been written), kept when the claim was lost to another attempt,
    /// and kept when the commit's own outcome is unknown (the key then answers
    /// IDEMPOTENCY_IN_PROGRESS, later IDEMPOTENCY_OUTCOME_UNKNOWN, never a second send).
    async fn store(
        &self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
        claim: Option<(&Claim<'_>, &Value)>,
        local: &Local<'_>,
    ) -> Result<Map<String, Value>, Stop> {
        let Some((claim, receipt)) = claim else {
            let rows = self
                .db
                .query(statement, values)
                .await
                .map_err(|failure| Stop::keep(Reply::failure(failure)))?;
            return self.admitted(&rows, local).map_err(Stop::keep);
        };
        let begun = writes::begin_tx_with_timeout(self.db, db::STATEMENT_DEADLINE).await;
        let (mut conn, deadline) =
            begun.map_err(|failure| Stop::release(Reply::failure(failure)))?;
        let mut tx = conn
            .transaction(deadline)
            .await
            .map_err(|failure| Stop::release(Reply::failure(failure)))?;
        let ran = match tx.query(statement, values).await {
            Ok(rows) => self.admitted(&rows, local),
            Err(error) => Err(Reply::failure(error.into_failure())),
        };
        let decision = match ran {
            Ok(decision) => decision,
            Err(reply) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                return Err(Stop::release(reply));
            }
        };
        match self.complete(&mut tx, claim, receipt).await {
            Ok(true) => {}
            Ok(false) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                return Err(Stop::keep(Reply::failure(claim_lost())));
            }
            Err(failure) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                return Err(Stop::release(Reply::failure(failure)));
            }
        }
        match tx.commit_send().await {
            Ok(()) => {
                conn.recycle();
                Ok(decision)
            }
            Err(failure) => Err(Stop {
                release: failure.code != "SEND_RESULT_UNKNOWN",
                reply: Reply::failure(failure),
            }),
        }
    }

    /// `prepareFrontDoor` then `admitSends`: the precheck, eligibility and the screen outside the
    /// send locks, then the admission.
    async fn admit(
        &self,
        ovr: &ScreenPolicyOverrides,
        claim: Option<&Claim<'_>>,
    ) -> Result<Accepted, Stop> {
        let unreadable = || Stop::release(Reply::internal());
        let mails = self.prepared.mails.submission();
        let items = &self.prepared.items;
        let batch = self.prepared.kind.is_batch();
        let millis = u64::try_from(clock::unix_ms()).unwrap_or_default();
        let ids: Vec<String> = items
            .iter()
            .map(|_| send::email_id(millis, uuid::Uuid::new_v4().into_bytes()))
            .collect();
        let bulk = bulk_flags(items);
        let (pre_oversize, pre_measures) = oversize_bounded(
            self.screen_budget,
            self.workspace,
            self.site.hs,
            ovr,
            items,
            batch,
        )
        .await
        .map_err(|failure| Stop::release(Reply::failure(failure)))?;
        let pre_local = Local {
            batch,
            count: items.len(),
            oversize: &pre_oversize,
        };
        let charge = Charge::of(items, &bulk);
        let inputs = self.site.policy_inputs();
        let pre_listed = policy_mails(mails, &pre_oversize, None).ok_or_else(unreadable)?;
        let check = policy(&inputs, "none", &pre_listed, &charge).ok_or_else(unreadable)?;

        let pre = self
            .precheck(&check, &pre_local)
            .await
            .map_err(Stop::release)?;
        self.eligible().await.map_err(Stop::release)?;
        // A workspace whose connection became its own between the key statement and here is still
        // answered: the policy below is TypeScript's for any connection (`shared` false screens
        // nothing), and passing through now would charge the key twice.
        let routes = routes(&pre.decision, items.len()).ok_or_else(unreadable)?;
        let plan = ScreenPlan {
            ovr,
            routes: &routes,
            probation: pre.probation,
            ids: &ids,
        };
        let (marks, cleaned_measures) = self
            .screen(&plan, pre_measures.as_deref())
            .await
            .map_err(Stop::release)?;
        // Re-measure and re-size any mail rewritten to its probation copy before the admission tx,
        // reusing the HTML measurements already computed on the blocking pool during `lay_out_bounded`.
        let any_cleaned = marks.iter().any(|mark| mark.cleaned.is_some());
        let (post_oversize, take) = if any_cleaned {
            let post = post_oversize_from_measures(
                self.site.hs,
                ovr,
                &marks,
                &pre_oversize,
                &cleaned_measures,
                batch,
            )
            .map_err(|failure| Stop::release(Reply::failure(failure)))?;
            let listed = policy_mails(mails, &post, Some(&marks)).ok_or_else(unreadable)?;
            let take = policy(&inputs, "take", &listed, &charge).ok_or_else(unreadable)?;
            (post, take)
        } else {
            let take = policy(&inputs, "take", &pre_listed, &charge).ok_or_else(unreadable)?;
            (pre_oversize, take)
        };
        let local = Local {
            batch,
            count: items.len(),
            oversize: &post_oversize,
        };

        let rows = admission_rows(mails, &ids, &bulk, &marks).ok_or_else(unreadable)?;
        let receipts: Vec<Receipt> = ids
            .iter()
            .zip(&marks)
            .map(|(id, mark)| Receipt {
                id: id.clone(),
                simulated: false,
                screen: mark.summary,
            })
            .collect();
        let body = answer_body(mails, batch, &receipts).ok_or_else(unreadable)?;
        let stored = stored_receipt(batch, &receipts);
        let statement: &Statement = if marks.iter().any(|mark| mark.count_screened) {
            &ADMISSION_COUNTED
        } else {
            &ADMISSION
        };
        let permissions = Value::from(self.caller.row.permissions.clone());
        let domains = Value::from(self.caller.row.domains.clone());
        let (simulated, status, scheduled_at) = (false, "queued", None::<&str>);
        let values: [&(dyn ToSql + Sync); 9] = [
            &self.caller.key_id,
            &self.workspace,
            &permissions,
            &domains,
            &rows,
            &take,
            &simulated,
            &status,
            &scheduled_at,
        ];
        let claim = claim.map(|claim| (claim, &stored));
        let decision = self.store(statement, &values, claim, &local).await?;
        let held: Vec<bool> = marks.iter().map(|mark| mark.held).collect();
        let (wake_keys, wake_header) = wake(&decision, &held);
        Ok(Accepted {
            body,
            wake_keys,
            wake_header,
        })
    }
}
/// The screen's size refusal of each mail the classifier would read (`screenRefusal`): none while
/// an override bypasses the Hosted classifier (`hostedClassifierBypassed`).
fn oversize(
    hs: &HostedSendConfig,
    ovr: &ScreenPolicyOverrides,
    items: &[Mail],
    marks: Option<&[Mark]>,
    batch: bool,
) -> Result<Vec<Option<ScreenRefusal>>, Failure> {
    let bypassed = matches!(
        ovr.classifier_mode,
        Some(ClassifierMode::BypassHosted | ClassifierMode::BypassAll)
    );
    let mut out = Vec::with_capacity(items.len());
    for (index, mail) in items.iter().enumerate() {
        if !hs.hosted_screen || bypassed {
            out.push(None);
            continue;
        }
        if !crate::html::check_budget_now() {
            return Err(html_screen::timeout_failure());
        }
        let (html, text) = match marks
            .and_then(|list| list.get(index))
            .and_then(|m| m.cleaned.as_ref())
        {
            Some(copy) => (copy.html.as_deref(), copy.text.as_deref()),
            None => (mail.html.as_deref(), mail.text.as_deref()),
        };
        let item = batch.then_some(index);
        // TS `unreadable()` carries no `emails.N` field (`classifier.ts:69`).
        let measure = match jevf::measure_screen(html, text, None) {
            Ok(measure) => measure,
            Err(ReadHtmlError::OverLimit) => {
                out.push(Some(ScreenRefusal::Unreadable { index: None }));
                continue;
            }
            Err(ReadHtmlError::TimedOut) => return Err(html_screen::timeout_failure()),
        };
        out.push(
            jevf::assert_screenable(
                &measure,
                hs.screen_limits.message_bytes,
                ScreenScope::Message,
                item,
            )
            .err(),
        );
    }
    Ok(out)
}

/// Runs [`oversize`] on the blocking pool in a single batch call when any item has non-empty HTML,
/// also returning the per-item measurements so subsequent JevF calls avoid re-parsing HTML.
async fn oversize_bounded(
    budget: Option<&SendScreenBudget>,
    workspace: &str,
    hs: &HostedSendConfig,
    ovr: &ScreenPolicyOverrides,
    items: &[Mail],
    batch: bool,
) -> Result<(Vec<Option<ScreenRefusal>>, Option<Vec<MeasuredItem>>), Failure> {
    if !hs.hosted_screen || is_screen_bypassed(ovr) {
        return Ok((vec![None; items.len()], None));
    }
    let html_count = items
        .iter()
        .filter(|mail| mail.html.as_deref().is_some_and(|h| !h.is_empty()))
        .count();
    if html_count == 0 {
        let refusals = oversize(hs, ovr, items, None, batch)?;
        return Ok((refusals, None));
    }
    let inputs: Vec<(Option<String>, Option<String>)> = items
        .iter()
        .map(|mail| (mail.html.clone(), mail.text.clone()))
        .collect();
    let limit = hs.screen_limits.message_bytes;
    let (refusals, measures) = run_with_budget(budget, workspace, batch, html_count, move || {
        let mut refusals = Vec::with_capacity(inputs.len());
        let mut measures = Vec::with_capacity(inputs.len());
        for (index, (html, text)) in inputs.iter().enumerate() {
            if !crate::html::check_budget_now() {
                return Err(html_screen::timeout_failure());
            }
            let measured = jevf::measure_screen(html.as_deref(), text.as_deref(), None);
            let item = batch.then_some(index);
            refusals.push(refusal_from_measure(&measured, limit, item)?);
            measures.push(measured);
        }
        Ok((refusals, measures))
    })
    .await?;
    Ok((refusals, Some(measures)))
}

fn post_oversize_from_measures(
    hs: &HostedSendConfig,
    ovr: &ScreenPolicyOverrides,
    marks: &[Mark],
    pre_oversize: &[Option<ScreenRefusal>],
    cleaned_measures: &[Option<MeasuredItem>],
    batch: bool,
) -> Result<Vec<Option<ScreenRefusal>>, Failure> {
    if !hs.hosted_screen || is_screen_bypassed(ovr) {
        return Ok(vec![None; marks.len()]);
    }
    let limit = hs.screen_limits.message_bytes;
    let mut out = Vec::with_capacity(marks.len());
    for (index, mark) in marks.iter().enumerate() {
        let item = batch.then_some(index);
        let refusal = if let Some(copy) = mark.cleaned.as_ref() {
            if let Some(measured) = cleaned_measures.get(index).and_then(Option::as_ref) {
                refusal_from_measure(measured, limit, item)?
            } else {
                let measured = Ok(jevf::measure_plain_screen(copy.text.as_deref(), None));
                refusal_from_measure(&measured, limit, item)?
            }
        } else {
            pre_oversize.get(index).cloned().flatten()
        };
        out.push(refusal);
    }
    Ok(out)
}

// ---------- shadow mode ----------

/// The key as shadow mode reads it: nothing is charged or touched.
struct ShadowKey {
    key_id: String,
    workspace: String,
    domains: Vec<String>,
    may_send: bool,
    /// Made for a child sender, or behind an approval.
    delegated: bool,
    ended: bool,
    byo: bool,
}

impl ShadowKey {
    fn read(row: &Row) -> Result<Self, Failure> {
        let permissions = list(row, "permissions")?;
        Ok(Self {
            key_id: column(row, "key_id")?,
            workspace: column(row, "workspace_id")?,
            domains: list(row, "domains")?,
            may_send: permissions
                .iter()
                .any(|permission| permission == "manage" || permission == "send"),
            delegated: column(row, "delegated")?,
            ended: column(row, "ended")?,
            byo: column(row, "byo")?,
        })
    }
}

/// What this server would have answered, as far as a dry run can know.
#[derive(Default)]
struct Seen {
    workspace: Option<String>,
    /// Nothing when the dry run could not be completed.
    status: Option<u16>,
    code: Option<&'static str>,
    screen: Option<&'static str>,
    /// Whether `screen` is a finding (no classifier needed, or a probe answered) or unknown.
    screen_known: bool,
    tasks: usize,
    /// Classifier windows the request's mails would be asked in.
    windows: usize,
    /// A digest of the verdict keys, for comparing runs (never the content).
    keys: Option<String>,
}

struct DryRun {
    decision: Map<String, Value>,
    probation: bool,
    ineligible: bool,
}

/// One in a hundred requests, from the request ID.
fn sampled(request_id: &RequestId) -> bool {
    auth::digest(&request_id.to_string())
        .get(..8)
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        .is_some_and(|number| number.is_multiple_of(100))
}

/// The edge's tagged copy of a request TypeScript answered: the same decision is made again with
/// strictly zero mutations (no budget, no `last_used_at`, no claim, no rows, no call records, no
/// wake, no SES) and compared with TypeScript's digest in one structured log line.
struct Shadow<'a> {
    db: &'a Database,
    site: &'a Site<'a>,
    shared: &'a SharedState,
    prepared: &'a PreparedSend,
    request_id: RequestId,
}

impl Shadow<'_> {
    async fn compare(&self, key_hash: &str, ts: &ShadowDigest) -> HostedSent {
        let started = Instant::now();
        let mails = self.prepared.mails.submission();
        // A key or workspace TypeScript owns: nothing to compare.
        let Some(seen) = self.decide(key_hash).await else {
            return HostedSent::Unowned;
        };
        let hash_match = ts.hash.as_deref().map(|hash| hash == mails.request_hash());
        // An accept this run could not judge against TypeScript's classifier answer is not a difference.
        let unjudged = !seen.screen_known
            && seen.status == Some(202)
            && ts.code.as_deref() == Some("CONTENT_REJECTED_SPAM");
        let status_match = match (seen.status, ts.status) {
            (Some(mine), Some(theirs)) if !unjudged => Some(mine == theirs),
            _ => None,
        };
        let code_match = match (seen.code, ts.code.as_deref()) {
            (Some(mine), Some(theirs)) => Some(mine == theirs),
            _ => None,
        };
        let screen_match =
            (seen.screen_known && seen.status == Some(202) && ts.status == Some(202))
                .then(|| seen.screen == ts.screen.as_deref());
        let differs = [hash_match, status_match, code_match, screen_match].contains(&Some(false));
        let ts_code = ts.code.as_deref().filter(|code| plain_code(code));
        let ts_screen = ts
            .screen
            .as_deref()
            .filter(|screen| matches!(*screen, "passed" | "skipped" | "held"));
        let took = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let code = if differs {
            "HOSTED_SEND_SHADOW_DIFF"
        } else {
            "HOSTED_SEND_SHADOW_MATCH"
        };
        let fields: Vec<(&'static str, Value)> = vec![
            ("requestId", self.request_id.to_string().into()),
            ("code", code.into()),
            ("path", self.prepared.kind.path().into()),
            ("workspaceId", seen.workspace.into()),
            ("verified", seen.status.is_some().into()),
            ("status", seen.status.into()),
            ("tsStatus", ts.status.into()),
            ("refusal", seen.code.into()),
            ("tsRefusal", ts_code.into()),
            ("hashMatch", hash_match.into()),
            ("statusMatch", status_match.into()),
            ("codeMatch", code_match.into()),
            ("screenMatch", screen_match.into()),
            ("screen", seen.screen.into()),
            ("tsScreen", ts_screen.into()),
            ("screened", seen.tasks.into()),
            ("windows", seen.windows.into()),
            ("screenKeys", seen.keys.into()),
            ("ms", took.into()),
        ];
        log::write(if differs { "warn" } else { "info" }, fields);
        HostedSent::ShadowDone
    }

    /// The precheck and the eligibility read in a transaction that is always rolled back: whatever
    /// `send_admission`'s helpers would write (a recharge job) never commits.
    async fn dry_run(&self, key: &ShadowKey, policy: &Value) -> Option<DryRun> {
        let (mut conn, deadline) = writes::begin_tx(self.db).await.ok()?;
        let mut tx = conn.transaction(deadline).await.ok()?;
        let actor = json!({ "id": key.key_id, "domains": key.domains });
        let values: [&(dyn ToSql + Sync); 4] = [&key.workspace, &actor, policy, &key.workspace];
        let pre = tx.query(&PRECHECK, &values).await;
        let input = eligibility_input(&self.prepared.items);
        let values: [&(dyn ToSql + Sync); 2] = [&input, &key.workspace];
        let ineligible = match &pre {
            Ok(_) => Some(tx.query(&ELIGIBILITY, &values).await),
            Err(_) => None,
        };
        if tx.rollback().await {
            conn.recycle();
        }
        let pre = pre.ok()?;
        let row = pre.first()?;
        let Some(Value::Object(decision)) = column::<Option<Value>>(row, "s").ok()? else {
            return None;
        };
        Some(DryRun {
            decision,
            probation: column::<Option<String>>(row, "probation").ok()?.is_some(),
            ineligible: !ineligible?.ok()?.is_empty(),
        })
    }

    /// Nothing for a request TypeScript owns (a delegated key, a workspace on its own connection).
    async fn decide(&self, key_hash: &str) -> Option<Seen> {
        let mut seen = Seen::default();
        let refused = |mut seen: Seen, status: u16, code: Option<&'static str>| {
            seen.status = Some(status);
            seen.code = code;
            Some(seen)
        };
        let values: [&(dyn ToSql + Sync); 1] = [&key_hash];
        let Ok(rows) = self.db.query(&CREDENTIAL_SHADOW, &values).await else {
            return Some(seen);
        };
        let Some(row) = rows.first() else {
            return refused(seen, 401, Some("AUTH_INVALID"));
        };
        let Ok(key) = ShadowKey::read(row) else {
            return Some(seen);
        };
        if key.ended {
            return refused(seen, 401, None);
        }
        if key.delegated || key.byo {
            return None;
        }
        seen.workspace = Some(key.workspace.clone());
        if !key.may_send {
            return refused(seen, 403, Some("PERMISSION_DENIED"));
        }
        let mails = self.prepared.mails.submission();
        let items = &self.prepared.items;
        let batch = self.prepared.kind.is_batch();
        let html_count = items
            .iter()
            .filter(|mail| mail.html.as_deref().is_some_and(|h| !h.is_empty()))
            .count();
        let screen_budget = (html_count > 0)
            .then(|| SendScreenBudget::for_request(&key.workspace, batch, html_count));
        if let Some(budget) = screen_budget.as_ref() {
            let entries: Vec<(usize, String)> = items
                .iter()
                .enumerate()
                .filter_map(|(index, mail)| {
                    mail.html
                        .as_deref()
                        .filter(|h| !h.is_empty())
                        .map(|html| (index, html.to_owned()))
                })
                .collect();
            match budget
                .run(move || {
                    if !inspect_all_html(entries.iter().map(|(_, html)| html.as_str()))? {
                        return Ok(false);
                    }
                    validate_indexed_html_urls(
                        entries.iter().map(|(index, html)| (*index, html.as_str())),
                        batch,
                    )?;
                    Ok(true)
                })
                .await
            {
                Ok(true) => {}
                Ok(false) => return None,
                Err(failure) => {
                    if failure.status == StatusCode::SERVICE_UNAVAILABLE {
                        return Some(seen);
                    }
                    return refused(seen, failure.status.as_u16(), Some(failure.code));
                }
            }
        }
        let hs = self.site.hs;
        let active = self
            .shared
            .overrides
            .load(OverrideExec::Pool(self.db), true)
            .await;
        let source = overrides::screen_source_of(Some(&key.key_id), false);
        let ovr =
            overrides::screen_policy_overrides_from(&active, Some(&key.workspace), Some(source));
        let Ok((oversize, pre_measures)) = oversize_bounded(
            screen_budget.as_ref(),
            &key.workspace,
            hs,
            &ovr,
            items,
            batch,
        )
        .await
        else {
            return Some(seen);
        };
        let bulk = bulk_flags(items);
        let check = policy_mails(mails, &oversize, None).and_then(|listed| {
            let charge = Charge::of(items, &bulk);
            policy(&self.site.policy_inputs(), "none", &listed, &charge)
        });
        let Some(check) = check else {
            return Some(seen);
        };
        let Some(dry) = self.dry_run(&key, &check).await else {
            return Some(seen);
        };
        // A refusal's screen outcome is known: there is none.
        seen.screen_known = !batch;
        if dry.decision.get("allowed") != Some(&Value::Bool(true)) {
            let local = Local {
                batch,
                count: items.len(),
                oversize: &oversize,
            };
            let (reply, _) = refusal(&dry.decision, &self.site.refusal_site(), &local);
            let (status, code) = reply.status_code();
            return refused(seen, status, Some(code));
        }
        if dry.ineligible {
            return refused(seen, 422, Some("RECIPIENT_INELIGIBLE"));
        }
        let Some(routes) = routes(&dry.decision, items.len()) else {
            return Some(seen);
        };
        let ids = vec![String::new(); items.len()];
        let plan = ScreenPlan {
            ovr: &ovr,
            routes: &routes,
            probation: dry.probation,
            ids: &ids,
        };
        let LaidOut {
            marks,
            tasks,
            task_measures,
            ..
        } = match lay_out_bounded(
            screen_budget.as_ref(),
            &key.workspace,
            &self.site.policy_config(),
            &plan,
            items,
            batch,
            false,
            pre_measures.as_deref(),
        )
        .await
        {
            Ok(laid) => laid,
            Err(reply) => {
                let (status, code) = reply.status_code();
                if status == StatusCode::SERVICE_UNAVAILABLE.as_u16()
                    && matches!(code, "SCREENING_BUSY" | "SCREENING_TIMEOUT")
                {
                    return Some(seen);
                }
                return refused(seen, status, Some(code));
            }
        };
        seen.status = Some(202);
        seen.tasks = tasks.len();
        let mut keys = Vec::with_capacity(tasks.len());
        for (task, cached) in tasks.iter().zip(&task_measures) {
            let snapshot = task.snapshot();
            let owned_plain;
            let measure: Option<&ScreenMeasure> = match cached {
                Some(Ok(measure)) => Some(measure),
                Some(Err(ReadHtmlError::TimedOut)) => return Some(seen),
                Some(Err(ReadHtmlError::OverLimit)) => None,
                None => {
                    owned_plain = jevf::measure_plain_screen(snapshot.text, None);
                    Some(&owned_plain)
                }
            };
            seen.windows += measure
                .and_then(|measure| {
                    jevf::complete_bodies(
                        &measure.content,
                        &measure.signals.join("\n"),
                        hs.screen_limits.message_bytes,
                        ScreenScope::Message,
                        None,
                    )
                    .ok()
                })
                .map_or(0, |bodies| bodies.len());
            keys.push(jevf::screen_key(
                &key.workspace,
                Some(&hs.screen),
                &snapshot,
                task.required,
            ));
        }
        if !keys.is_empty() {
            seen.keys = Some(auth::digest(&keys.join(",")));
        }
        if tasks.is_empty() {
            let skipped = marks.iter().any(|mark| mark.summary == Some("skipped"));
            seen.screen = skipped.then_some("skipped");
            return Some(seen);
        }
        // Whether the classifier would pass it is unknown without asking.
        seen.screen_known = false;
        let probe = hs.shadow_jevf && !batch && sampled(&self.request_id);
        if let (true, [task]) = (probe, tasks.as_slice()) {
            let snapshot = task.snapshot();
            // A probe never touches the live breaker, the verdict cache or the call records.
            let request = ScreenRequest {
                cfg: &hs.screen,
                limits: &hs.screen_limits,
                overrides: self.shared.overrides.as_ref(),
                multi_tenant: true,
                workspace_id: &key.workspace,
                snapshot: &snapshot,
                required: task.required,
                call: Some(ScreenCallContext {
                    email_id: None,
                    workspace_id: Some(&key.workspace),
                    campaign_id: None,
                    region: task.region,
                    shard: None,
                    kind: Some("transactional"),
                    required: Some(task.required),
                }),
                options: ScreenOptions {
                    shadow_probe: true,
                    ..ScreenOptions::default()
                },
                precomputed_measure: task_measures.first().and_then(Option::as_ref),
                screen_budget: screen_budget.as_ref(),
            };
            if let Ok(result) = self.shared.jevf.screen_snapshot(request).await {
                let flag_only = ovr.classifier_mode == Some(ClassifierMode::Flag);
                if rejects(hs, &result, flag_only, task.required) {
                    seen.status = Some(422);
                    seen.code = Some("CONTENT_REJECTED_SPAM");
                } else {
                    seen.screen = Some("passed");
                }
                seen.screen_known = true;
            }
        }
        Some(seen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEND: &str = r#"{"from":"sender@hosted.example","to":"reader@example.net","subject":"Your receipt","text":"Thanks for your order."}"#;

    fn single(body: &str) -> Option<PreparedSend> {
        prepare(SendKind::Single, body.as_bytes(), None)
    }

    fn mail(to: &[&str], headers: &[(&str, &str)], subject: &str) -> Mail {
        Mail {
            from: "sender@hosted.example".to_owned(),
            from_name: None,
            to: to.iter().map(|address| (*address).to_owned()).collect(),
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: subject.to_owned(),
            text: Some("Hi".to_owned()),
            html: None,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    /// The status, body and headers a reply is answered with.
    fn wire(reply: Reply, id: &RequestId) -> (u16, String, Vec<(String, String)>) {
        let (status, _) = reply.status_code();
        let rendered = reply.render(id);
        let mut headers: Vec<(String, String)> = rendered
            .headers
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.to_str().unwrap().to_owned()))
            .collect();
        let body = match rendered.result {
            Ok(body) => body,
            Err(failure) => {
                if let Some(after) = failure.retry_after {
                    headers.push(("retry-after".to_owned(), after.to_owned()));
                }
                if let Some(required) = failure.required {
                    headers.push((
                        "nightmail-required-permission".to_owned(),
                        required.header.to_owned(),
                    ));
                }
                failure.body(id)
            }
        };
        headers.sort();
        (status, body, headers)
    }

    #[test]
    fn every_refusal_answers_as_typescript_does() {
        let file: Value =
            serde_json::from_str(include_str!("../../fixtures/hosted/refusals.json")).unwrap();
        let id = RequestId::from_u128(7);
        let rows = file["rows"].as_array().unwrap();
        let unknown = file["unknown"].as_array().unwrap();
        let mut codes = std::collections::BTreeSet::new();
        let mut checked = 0;
        for row in rows.iter().chain(unknown) {
            let code = row["code"].as_str().unwrap_or_default();
            let variant = row["variant"].as_str().unwrap_or_default();
            codes.insert(code.to_owned());
            // INVALID_CONTENT comes from TypeScript's local finding (too many headers): unowned here.
            if code == "INVALID_CONTENT" {
                assert!(single(row["body"].as_str().unwrap()).is_none(), "{variant}");
                continue;
            }
            let oversize = if code == "CONTENT_TOO_LARGE_TO_SCREEN" {
                let parsed: Value =
                    serde_json::from_str(row["response"].as_str().unwrap()).unwrap();
                let detail = &parsed["error"]["details"][0];
                vec![Some(ScreenRefusal::TooLarge {
                    screened_bytes: usize::try_from(detail["screenedBytes"].as_u64().unwrap())
                        .unwrap(),
                    limit_bytes: usize::try_from(detail["limitBytes"].as_u64().unwrap()).unwrap(),
                    scope: ScreenScope::Message,
                    index: None,
                })]
            } else {
                Vec::new()
            };
            let site = RefusalSite {
                public_url: "https://nightmail.dev",
                builtin_scope: row["scope"].as_str().unwrap_or("members"),
            };
            let local = Local {
                batch: false,
                count: 1,
                oversize: &oversize,
            };
            let (reply, _) = refusal(row["decision"].as_object().unwrap(), &site, &local);
            let (status, body, headers) = wire(reply, &id);
            assert_eq!(
                u64::from(status),
                row["status"].as_u64().unwrap(),
                "{code} {variant}"
            );
            assert_eq!(
                body.replace(&id.to_string(), "req_<ID>"),
                row["response"].as_str().unwrap(),
                "{code} {variant}"
            );
            let mut expected: Vec<(String, String)> = row["headers"]
                .as_object()
                .unwrap()
                .iter()
                .filter(|(name, _)| name.as_str() != "content-type")
                .map(|(name, value)| (name.clone(), value.as_str().unwrap().to_owned()))
                .collect();
            expected.sort();
            assert_eq!(headers, expected, "{code} {variant}");
            checked += 1;
        }
        assert_eq!(checked, 176, "{checked}");
        // Every case of refusal()'s switch has a row.
        assert_eq!(file["codes"].as_array().unwrap().len(), 44);
        for listed in file["codes"].as_array().unwrap() {
            assert!(codes.contains(listed["code"].as_str().unwrap()));
        }
    }

    #[test]
    fn a_batch_names_the_item_and_a_bad_item_is_not_echoed() {
        let site = RefusalSite {
            public_url: "https://nightmail.dev",
            builtin_scope: "members",
        };
        let local = Local {
            batch: true,
            count: 3,
            oversize: &[],
        };
        let id = RequestId::from_u128(7);
        let decision = json!({"allowed": false, "code": "SENDER_DOMAIN_NOT_VERIFIED", "item": 2});
        let (reply, note) = refusal(decision.as_object().unwrap(), &site, &local);
        let (status, body, _) = wire(reply, &id);
        assert_eq!(status, 403);
        assert!(body.contains(r#""field":"emails.2.from""#));
        assert!(note.is_none());
        let decision = json!({"allowed": false, "code": "BUILTIN_DOMAIN_LIMIT", "item": 1,
            "host": "acme.nightmail.email", "window": "day", "resetAt": "2026-11-30T10:00:00.123456+00:00"});
        let (reply, _) = refusal(decision.as_object().unwrap(), &site, &local);
        let (status, body, headers) = wire(reply, &id);
        assert_eq!(status, 429);
        assert!(body.contains(r#""field":"emails.1","resetAt":"2026-11-30T10:00:00.123Z""#));
        assert_eq!(
            headers,
            [(
                "retry-after".to_owned(),
                "Mon, 30 Nov 2026 10:00:00 GMT".to_owned()
            )]
        );
        let decision = json!({"allowed": false, "code": "SENDER_DOMAIN_NOT_VERIFIED", "item": 3});
        let (reply, note) = refusal(decision.as_object().unwrap(), &site, &local);
        assert_eq!(reply.status_code(), (500, "INTERNAL_ERROR"));
        assert_eq!(
            note,
            Some((
                "ADMISSION_REFUSAL_UNREPRODUCED",
                Some("SENDER_DOMAIN_NOT_VERIFIED".to_owned())
            ))
        );
        // A day-window limit is told to the workspace and the operators; the hour window is not.
        let day = json!({"allowed": false, "code": "SEND_LIMIT_REACHED", "window": "day", "incoming": 1,
            "allowance": {"cap": 500, "marketingCap": 450, "used": 500, "resetAt": null}});
        assert!(
            refusal(day.as_object().unwrap(), &site, &local)
                .0
                .limit_reached()
        );
        let hour = json!({"allowed": false, "code": "SEND_LIMIT_REACHED", "window": "hour", "marketing": 10,
            "allowance": {"marketingHourCap": 5, "marketingHourUsed": 0, "marketingHourResetAt": "2026-11-29T16:00:00+00:00"}});
        assert!(
            !refusal(hour.as_object().unwrap(), &site, &local)
                .0
                .limit_reached()
        );
    }

    #[test]
    fn bulk_evidence_is_ten_real_recipients_a_list_header_or_ten_copies() {
        let ten: Vec<String> = (0..10).map(|n| format!("reader{n}@example.net")).collect();
        let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
        assert_eq!(bulk_flags(&[mail(&ten, &[], "a")]), [true]);
        assert_eq!(bulk_flags(&[mail(&ten[..9], &[], "a")]), [false]);
        // The SES mailbox simulator is no reputation evidence.
        let mut simulated = ten[..9].to_vec();
        simulated.push("Success@Simulator.AmazonSES.com");
        assert_eq!(bulk_flags(&[mail(&simulated, &[], "a")]), [false]);
        for (name, value, bulk) in [
            ("List-Id", "<news.example>", true),
            ("list-archive", "x", true),
            ("List-Other", "x", false),
            ("Precedence", " BULK ", true),
            ("precedence", "junk", true),
            ("Precedence", "first-class", false),
            ("X-Precedence", "bulk", false),
        ] {
            let one = mail(&["reader@example.net"], &[(name, value)], "a");
            assert_eq!(bulk_flags(&[one]), [bulk], "{name}: {value}");
        }
        let copies = |count: usize| -> Vec<Mail> {
            (0..count)
                .map(|_| mail(&["reader@example.net"], &[], "same"))
                .collect()
        };
        assert!(bulk_flags(&copies(10)).iter().all(|bulk| *bulk));
        let mut mixed = copies(9);
        mixed.push(mail(&["reader@example.net"], &[], "other"));
        assert!(bulk_flags(&mixed).iter().all(|bulk| !*bulk));
        // Every recipient is charged; a bulk mail's also count as marketing.
        let charged = [
            mail(&ten, &[], "a"),
            mail(&["reader@example.net"], &[], "b"),
        ];
        let charge = Charge::of(&charged, &bulk_flags(&charged));
        assert_eq!(
            (charge.cost, charge.marketing, charge.billable),
            (11, 10, 11)
        );
    }

    #[test]
    fn the_probation_copy_has_no_bidi_controls() {
        assert_eq!(
            screened_text("a\u{202a}b\u{202e}c\u{2066}d\u{2069}e\u{200f}f"),
            "abcde\u{200f}f"
        );
        let mut probation = mail(&["reader@example.net"], &[], "Re\u{202e}fund");
        probation.from_name = Some("Su\u{2067}pport".to_owned());
        let copy = Cleaned::of(&probation, None);
        assert_eq!(
            (copy.subject.as_str(), copy.from_name.as_deref()),
            ("Refund", Some("Support"))
        );
    }

    #[test]
    fn only_the_plain_text_grammar_is_prepared() {
        let owned = single(SEND).unwrap();
        assert_eq!(owned.items.len(), 1);
        assert_eq!(owned.items[0].host(), "hosted.example");
        let with = |extra: &str| SEND.replacen('{', &format!("{{{extra},"), 1);
        // Plain HTML (with or without text) is prepared without parsing HTML before auth.
        let html_only = r#"{"from":"sender@hosted.example","to":"reader@example.net","subject":"Hi","html":"<div><div><unclosed"}"#;
        let prep_html = single(html_only).unwrap();
        assert_eq!(
            prep_html.items[0].html.as_deref(),
            Some("<div><div><unclosed")
        );
        assert!(prep_html.items[0].text.is_none());
        let prep_both = single(&with(r#""html":"<p>Hi</p>""#)).unwrap();
        assert_eq!(prep_both.items[0].html.as_deref(), Some("<p>Hi</p>"));
        assert_eq!(
            prep_both.items[0].text.as_deref(),
            Some("Thanks for your order.")
        );
        // Legacy simulated send::owned remains plain-text only.
        assert!(send::owned(html_only.as_bytes(), None).is_none());

        for extra in [
            r#""attachments":["att_1"]"#,
            r#""template":{"name":"t","data":{}}"#,
            r#""screen":true"#,
            r#""kind":"marketing""#,
            r#""scheduledAt":"2027-01-01T00:00:00Z""#,
            r#""topicId":"topic_1""#,
            r#""replyAddressId":"addr_1""#,
            r#""replyMailboxId":"mbx_1""#,
            r#""raw":"x""#,
            r#""mime":"x""#,
            r#""senderId":"snd_1""#,
            r#""fromName":"=?UTF-8?Q?Alice?=""#,
        ] {
            assert!(single(&with(extra)).is_none(), "{extra}");
        }
        let named_single = SEND.replace("sender@hosted.example", "Sender <sender@hosted.example>");
        let prep_named = single(&named_single).unwrap();
        assert_eq!(prep_named.items[0].from, "sender@hosted.example");
        assert_eq!(prep_named.items[0].from_name.as_deref(), Some("Sender"));
        assert_eq!(prep_named.items[0].host(), "hosted.example");
        for body in [
            SEND.replace("sender@hosted.example", "Élodie <sender@hosted.example>"),
            SEND.replace("Thanks for your order.", &"x".repeat(70_000)),
            format!("\u{feff}{SEND}"),
            SEND.replace('}', ""),
        ] {
            assert!(single(&body).is_none());
        }
        let keyed = |key| prepare(SendKind::Single, SEND.as_bytes(), Some(key));
        assert!(keyed("order-4821").is_some());
        assert!(keyed("has space").is_none());
        assert!(keyed("").is_none());
        let batch = format!(r#"{{"emails":[{SEND},{SEND}]}}"#);
        let owned = prepare(SendKind::Batch, batch.as_bytes(), None).unwrap();
        assert_eq!(owned.items.len(), 2);
        assert!(owned.kind.is_batch());
        let batch_named = format!(r#"{{"emails":[{SEND},{named_single}]}}"#);
        assert!(prepare(SendKind::Batch, batch_named.as_bytes(), None).is_none());
        let html = batch.replacen(r#""subject""#, r#""html":"<p>x</p>","subject""#, 1);
        let prep_batch_html = prepare(SendKind::Batch, html.as_bytes(), None).unwrap();
        assert_eq!(prep_batch_html.items[0].html.as_deref(), Some("<p>x</p>"));
        assert!(send::owned_batch(html.as_bytes(), None).is_none());
        // A member this module does not read is never guessed at.
        let unknown = json!({"from": "a@b.example", "to": "c@d.example", "subject": "s", "text": "t", "extra": "<p>x</p>"});
        assert!(Mail::read(&unknown).is_none());
    }

    #[test]
    fn the_gate_opens_only_for_a_configured_live_hosted_installation() {
        let on = HostedSendMode::On;
        assert!(gate_open(on, true, true, Some(true), true));
        assert!(gate_open(
            HostedSendMode::Shadow,
            true,
            true,
            Some(true),
            true
        ));
        assert!(!gate_open(
            HostedSendMode::Off,
            true,
            true,
            Some(true),
            true
        ));
        assert!(!gate_open(on, false, true, Some(true), true));
        assert!(!gate_open(on, true, false, Some(true), true));
        assert!(!gate_open(on, true, true, Some(false), true));
        assert!(!gate_open(on, true, true, None, true));
        assert!(!gate_open(on, true, true, Some(true), false));
    }

    #[tokio::test]
    async fn nothing_is_owned_while_hosted_sends_are_off() {
        let vars = [
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
        ];
        let config = crate::config::Config::load(|name| {
            let found = vars.iter().find(|(key, _)| *key == name)?;
            Some(std::ffi::OsString::from(found.1))
        })
        .unwrap();
        let settings = config.owned.unwrap();
        assert_eq!(settings.hosted_sends, HostedSendMode::Off);
        assert!(Site::of(&settings).is_none());
        // Nothing listens here, and nothing is asked.
        let db = crate::db::tests::database("127.0.0.1:9".parse().unwrap());
        let shared = SharedState::with_import_wait(Duration::from_millis(1));
        let id = RequestId::from_u128(1);
        let sent = execute(
            &db,
            &settings,
            &shared,
            "hash",
            single(SEND).unwrap(),
            id,
            None,
        )
        .await;
        assert!(matches!(sent, HostedSent::Unowned));
        let digest = ShadowDigest::default();
        let prepared = single(SEND).unwrap();
        let sent = execute(&db, &settings, &shared, "hash", prepared, id, Some(digest)).await;
        assert!(matches!(sent, HostedSent::Unowned));
    }

    #[test]
    fn the_wake_names_each_region_of_the_mails_not_held() {
        let decision = json!({"allowed": true, "mails": [
            {"region": "us-east-2", "connection": {"aws_account_id": "009882681002", "kind": "shared"}},
            {"region": "us-east-2", "connection": {"aws_account_id": "009882681002", "kind": "shared"}},
            {"region": "eu-west-1", "connection": {"aws_account_id": "009882681002", "kind": "shared"}},
            {"region": "us-east-2", "connection": {"aws_account_id": "009882681002", "kind": "shared"}},
        ]});
        let decision = decision.as_object().unwrap();
        let (keys, header) = wake(decision, &[false, true, false, false]);
        assert_eq!(keys, ["009882681002:us-east-2", "009882681002:eu-west-1"]);
        assert_eq!(
            header.as_deref(),
            Some("009882681002:us-east-2:2:1,009882681002:eu-west-1:1:1")
        );
        assert_eq!(
            wake(decision, &[true, true, true, true]),
            (Vec::new(), None)
        );
        // An account the header could not address a shard with is only notified.
        let odd = json!({"mails": [{"region": "us-east-2", "connection": {"aws_account_id": "a b", "kind": "shared"}}]});
        let (keys, header) = wake(odd.as_object().unwrap(), &[false]);
        assert_eq!((keys.len(), header), (1, None));
    }

    #[test]
    fn the_policy_is_the_generated_one() {
        for (file, url, workspace, builtin) in [
            (
                include_str!("../../fixtures/hosted/policy-prod.json"),
                "https://nightmail.dev",
                Some("ws_90b0696c835f49fbaa9396fb726e9fe2"),
                Some("members"),
            ),
            (
                include_str!("../../fixtures/hosted/policy-dev.json"),
                "https://dev.nightmail.dev",
                None,
                None,
            ),
        ] {
            let file: Value = serde_json::from_str(file).unwrap();
            let headroom = headroom_number("10").unwrap();
            let inputs = PolicyInputs {
                regional: true,
                trusted_pool: true,
                require_dmarc: true,
                public_url: url,
                platform_workspace: workspace,
                headroom: &headroom,
                builtin_scope: builtin,
            };
            let charge = Charge {
                cost: 1,
                marketing: 0,
                billable: 1,
            };
            let mails = json!([]);
            let Some(Value::Object(mut made)) = policy(&inputs, "take", &mails, &charge) else {
                panic!("no policy");
            };
            assert_eq!(made.remove("mails"), Some(json!([])));
            assert_eq!(made.remove("cost"), Some(json!(1)));
            assert_eq!(made.remove("marketing"), Some(json!(0)));
            assert_eq!(made.remove("billable"), Some(json!(1)));
            assert_eq!(Value::Object(made), file["policy"], "{url}");
        }
        assert_eq!(
            platform_host("https://Mail.Example.:8443/x"),
            "mail.example"
        );
        assert_eq!(headroom_number("12.5"), Some(json!(12.5)));
        assert_eq!(headroom_number("10.0"), Some(json!(10)));
        assert_eq!(headroom_number("abc"), None);
    }

    #[test]
    fn a_receipt_keeps_the_schema_order_and_replays_as_stored() {
        let one = single(SEND).unwrap();
        let mails = one.mails.submission();
        let receipts = [Receipt {
            id: "email_0000000000007abc".to_owned(),
            simulated: false,
            screen: Some("passed"),
        }];
        let body = answer_body(mails, false, &receipts).unwrap();
        assert_eq!(
            body,
            r#"{"id":"email_0000000000007abc","status":"queued","simulated":false,"screen":{"status":"passed"}}"#
        );
        let stored = stored_receipt(false, &receipts);
        assert_eq!(
            stored,
            json!({"id": "email_0000000000007abc", "status": "queued", "simulated": false, "screen": {"status": "passed"}})
        );
        assert_eq!(
            replayed_body(mails, false, &stored).as_deref(),
            Some(body.as_str())
        );
        // Any other stored result is not guessed at.
        assert!(
            replayed_body(
                mails,
                false,
                &json!({"id": "x", "status": "sent", "simulated": false})
            )
            .is_none()
        );
        assert!(
            replayed_body(
                mails,
                false,
                &json!({"id": "x", "status": "queued", "simulated": false, "extra": 1})
            )
            .is_none()
        );

        let batch = format!(r#"{{"emails":[{SEND},{SEND}]}}"#);
        let two = prepare(SendKind::Batch, batch.as_bytes(), None).unwrap();
        let mails = two.mails.submission();
        let receipts = [
            Receipt {
                id: "email_a".to_owned(),
                simulated: false,
                screen: Some("skipped"),
            },
            // Held for the screen: no outcome to report.
            Receipt {
                id: "email_b".to_owned(),
                simulated: false,
                screen: None,
            },
        ];
        let body = answer_body(mails, true, &receipts).unwrap();
        assert_eq!(
            body,
            r#"{"data":[{"id":"email_a","status":"queued","simulated":false,"screen":{"status":"skipped"}},{"id":"email_b","status":"queued","simulated":false}]}"#
        );
        let stored = stored_receipt(true, &receipts);
        assert_eq!(replayed_body(mails, true, &stored), Some(body));
        assert!(replayed_body(mails, true, &json!({"data": [stored["data"][0]]})).is_none());
    }

    #[test]
    fn the_replay_rule() {
        let one = single(SEND).unwrap();
        let mails = one.mails.submission();
        let now = 1_800_000_000_000;
        let code = |state: Value| match replay(state.as_object().unwrap(), "h", mails, false, now) {
            Ok(_) => (202, "OK"),
            Err(reply) => reply.status_code(),
        };
        assert_eq!(
            code(json!({"previous": null, "hash": "h", "busy": true})),
            (409, "IDEMPOTENCY_IN_PROGRESS")
        );
        assert_eq!(
            code(
                json!({"previous": null, "hash": "other", "createdAt": "2027-01-15T08:00:00+00:00"})
            ),
            (409, "IDEMPOTENCY_CONFLICT")
        );
        let fresh = clock::iso(now - 1_000).unwrap().replace('Z', "+00:00");
        let old = clock::iso(now - CRASHED_MS).unwrap().replace('Z', "+00:00");
        let pending_state = |at: &str| json!({"previous": null, "hash": "h", "createdAt": at});
        assert_eq!(
            code(pending_state(&fresh)),
            (409, "IDEMPOTENCY_IN_PROGRESS")
        );
        assert_eq!(
            code(pending_state(&old)),
            (409, "IDEMPOTENCY_OUTCOME_UNKNOWN")
        );
        assert!(!crashed(
            pending_state(&fresh).as_object().unwrap(),
            "h",
            now
        ));
        assert!(crashed(pending_state(&old).as_object().unwrap(), "h", now));
        assert!(!crashed(
            pending_state(&old).as_object().unwrap(),
            "other",
            now
        ));
        assert_eq!(
            code(json!({"previous": {"unknown": true}, "hash": "h"})),
            (409, "IDEMPOTENCY_OUTCOME_UNKNOWN")
        );
        assert_eq!(
            code(json!({"previous": {"oversized": true, "id": "email_1"}, "hash": "h"})),
            (409, "IDEMPOTENT_RESPONSE_TOO_LARGE")
        );
        assert_eq!(
            code(
                json!({"previous": {"id": "email_1", "status": "queued", "simulated": false}, "hash": "h"})
            ),
            (202, "OK")
        );
        assert_eq!(
            code(json!({"previous": {"status": 200}, "hash": "h"})),
            (500, "INTERNAL_ERROR")
        );
        // The claim that was lost and the ambiguous commit never free the key by themselves.
        assert!(claim_lost().retryable);
        assert_eq!(in_progress().retry_after, Some("1"));
    }

    #[test]
    fn money_dates_and_numerics() {
        for (uc, text) in [
            (40_000, "$0.0004"),
            (-1, "\u{2212}$0.0000"),
            (999_999, "$0.0100"),
            (1_000_000, "$0.01"),
            (-1_234_567_890, "\u{2212}$12.35"),
            (123_456_789_012_345, "$1,234,567.89"),
        ] {
            assert_eq!(usd(uc), text);
        }
        assert_eq!(micro_cents(Some(&json!("-5"))), Some(-5));
        assert_eq!(micro_cents(Some(&json!("1.5"))), None);
        assert_eq!(micro_cents(Some(&json!(5))), None);
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(grouped(999), "999");
        assert_eq!(
            http_date(0).as_deref(),
            Some("Thu, 01 Jan 1970 00:00:00 GMT")
        );
        let (ms, iso) = instant(Some(&json!("2028-02-29T12:00:00.9995+00:00"))).unwrap();
        assert_eq!(iso, "2028-02-29T12:00:00.999Z");
        assert_eq!(
            http_date(ms).as_deref(),
            Some("Tue, 29 Feb 2028 12:00:00 GMT")
        );
        assert_eq!(
            Numeric::parse("10"),
            Some(Numeric {
                digits: vec![10],
                scale: 0
            })
        );
        assert_eq!(
            Numeric::parse("12.5"),
            Some(Numeric {
                digits: vec![12, 5000],
                scale: 1
            })
        );
        assert_eq!(
            Numeric::parse(".25"),
            Some(Numeric {
                digits: vec![0, 2500],
                scale: 2
            })
        );
        assert_eq!(Numeric::parse("1e1"), None);
        assert_eq!(Numeric::parse(""), None);
    }

    #[test]
    fn every_statement_is_the_generated_text_under_its_own_name() {
        let all = statements();
        assert_eq!(all.len(), 17);
        for statement in &all {
            assert!(
                statement.name.starts_with("send_r8a_dir_"),
                "{}",
                statement.name
            );
            assert!(
                !statement.sql.trim_start().starts_with("--"),
                "{}",
                statement.name
            );
        }
        // The two admission statements commit mail: a lost answer is SEND_RESULT_UNKNOWN, never a retry.
        assert!(ADMISSION.sql.contains("send_admission("));
        assert!(ADMISSION_COUNTED.sql.contains("hosted_screen_hourly"));
        assert!(!ADMISSION.sql.contains("hosted_screen_hourly"));
        // Neither key statement charges a workspace on its own connection, and the shadow one writes nothing.
        for statement in [&CREDENTIAL, &CREDENTIAL_KEY] {
            assert!(statement.sql.contains("pc.kind <> 'shared'"));
            assert!(statement.sql.contains("gate.ok"));
        }
        assert!(CREDENTIAL_KEY.sql.contains("idempotency_admits("));
        for write in ["INSERT", "UPDATE", "DELETE"] {
            assert!(!CREDENTIAL_SHADOW.sql.contains(write));
        }
    }

    #[test]
    fn the_rows_carry_what_the_accept_decided() {
        let batch = format!(r#"{{"emails":[{SEND},{SEND}]}}"#);
        let two = prepare(SendKind::Batch, batch.as_bytes(), None).unwrap();
        let mails = two.mails.submission();
        let ids = ["email_a".to_owned(), "email_b".to_owned()];
        let marks = [
            Mark {
                verdict: Some(
                    json!({"status": "passed", "spam": 0.01, "model": "jevf", "rules": "probation"}),
                ),
                summary: Some("passed"),
                count_screened: true,
                held: false,
                cleaned: Some(Cleaned {
                    subject: "Clean".to_owned(),
                    text: Some("Copy".to_owned()),
                    html: None,
                    from_name: None,
                }),
            },
            Mark {
                held: true,
                ..Mark::default()
            },
        ];
        let rows = admission_rows(mails, &ids, &[true, false], &marks).unwrap();
        assert_eq!(rows[0]["id"], "email_a");
        assert_eq!(rows[0]["screened"], true);
        assert_eq!(rows[0]["count_screened"], true);
        assert_eq!(rows[0]["snapshot"]["bulk"], true);
        assert_eq!(rows[0]["snapshot"]["subject"], "Clean");
        assert_eq!(rows[0]["snapshot"]["text"], "Copy");
        assert_eq!(rows[0]["snapshot"]["screenVerdict"]["status"], "passed");
        // Held: queued unscreened, without a verdict, as submitted.
        assert_eq!(rows[1]["screened"], false);
        assert_eq!(rows[1]["count_screened"], false);
        assert_eq!(rows[1]["snapshot"]["subject"], "Your receipt");
        assert!(rows[1]["snapshot"].get("screenVerdict").is_none());
        assert!(rows[1]["snapshot"].get("bulk").is_none());
        assert_eq!(rows[1]["destinations"], json!(["reader@example.net"]));
        assert!(admission_rows(mails, &ids, &[true], &marks).is_none());
        let listed = policy_mails(mails, &[None, None], None).unwrap();
        assert_eq!(listed[1]["oversize"], false);
        assert_eq!(eligibility_input(&two.items)[1]["ord"], 1);
    }

    #[test]
    fn html_probe_is_non_charging_and_hosted_copy_screens_probation_and_standard() {
        assert!(
            CREDENTIAL_HTML_PROBE
                .sql
                .contains("THEN coalesce(( false ), false)")
        );
        assert!(CREDENTIAL_HTML_PROBE.sql.contains("AS allow_parse"));
        assert!(CREDENTIAL_HTML_PROBE.sql.contains("pc.kind <> 'shared'"));
        assert!(
            CREDENTIAL_HTML_PROBE
                .sql
                .contains("< credential.max_requests")
        );

        // Prepare defers HTML parsing strictly until after auth (even deeply nested/invalid markup).
        let deep = format!(
            r#"{{"from":"sender@hosted.example","to":"reader@example.net","subject":"Hi","html":"{}"}}"#,
            "<div>".repeat(1000)
        );
        let prepared = single(&deep).unwrap();
        assert!(prepared.items[0].html.as_deref().unwrap().len() == 5000);

        let mut broken = mail(&["reader@example.net"], &[], "Hi");
        broken.html = Some("<div/>".to_owned());
        assert!(!all_html_supported(&[broken]).unwrap());

        let mut unsafe_mail = mail(&["reader@example.net"], &[], "Hi");
        unsafe_mail.html = Some("<a href=\"javascript:alert(1)\">x</a>".to_owned());
        let ok_mail = mail(&["reader@example.net"], &[], "Hi");
        let err = validate_all_html_urls(&[ok_mail, unsafe_mail], true).unwrap_err();
        assert_eq!(err.code, "UNSAFE_HTML_URL");
        assert_eq!(err.field_path().as_deref(), Some("emails.1"));

        // Unreadable HTML in a batch omits `emails.N` to match TS `classifier.ts:69 unreadable()`.
        let mut unreadable_mail = mail(&["reader@example.net"], &[], "Hi");
        unreadable_mail.html = Some("<div>".repeat(400));
        let vars = [
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:9"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("MULTI_TENANT", "true"),
            ("ENABLE_LIVE_SES", "true"),
            ("NIGHTMAIL_HOSTED_SCREEN", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            (
                "AWS_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
            ("NIGHTMAIL_RS_HOSTED_SENDS", "on"),
            ("JEVF_API_KEY", "test-key-placeholder"),
        ];
        let mut hs = crate::config::Config::load(|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| std::ffi::OsString::from(v))
        })
        .unwrap()
        .owned
        .unwrap()
        .hosted_send
        .unwrap();
        hs.hosted_screen = true;
        let ovr_empty = ScreenPolicyOverrides::default();
        let ref_list = oversize(
            &hs,
            &ovr_empty,
            &[mail(&["reader@example.net"], &[], "Hi"), unreadable_mail],
            None,
            true,
        )
        .unwrap();
        assert_eq!(ref_list[1], Some(ScreenRefusal::Unreadable { index: None }));

        // Expired wall-clock budget maps to retryable 503 SCREENING_TIMEOUT (never 422 or oversize).
        let mut valid_html = mail(&["reader@example.net"], &[], "Hi");
        valid_html.html = Some("<!doctype html><p>Hello</p>".to_owned());
        let past = std::time::Instant::now().checked_sub(Duration::from_millis(1));
        crate::html::with_budget(past, None, || {
            for failure in [
                all_html_supported(std::slice::from_ref(&valid_html)).unwrap_err(),
                validate_all_html_urls(std::slice::from_ref(&valid_html), false).unwrap_err(),
                oversize(
                    &hs,
                    &ovr_empty,
                    std::slice::from_ref(&valid_html),
                    None,
                    false,
                )
                .unwrap_err(),
            ] {
                assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(failure.code, "SCREENING_TIMEOUT");
                assert!(failure.retryable);
                assert_eq!(failure.retry_after, Some("1"));
            }
        });

        // `lay_out` applies `hosted_copy_html` for both probation and standard rules.
        let cfg = PolicyConfig {
            hosted_screen: true,
            trusted_pool: false,
            builtin_domain: None,
        };
        let ovr = ScreenPolicyOverrides::default();
        let routes = vec![Route {
            region: Some("us-east-1".to_owned()),
            shared: true,
            pool_tier: None,
            legacy_names: None,
        }];
        let ids = vec!["email_1".to_owned()];

        let mut html_mail = mail(&["reader@example.net"], &[], "Hi\u{202e}");
        html_mail.text = None;
        html_mail.html = Some("<!doctype html><script>x()</script><p>Hello world</p>".to_owned());
        let prob_plan = ScreenPlan {
            ovr: &ovr,
            routes: &routes,
            probation: true,
            ids: &ids,
        };
        let (_, tasks) =
            lay_out(&cfg, &prob_plan, std::slice::from_ref(&html_mail), false).unwrap();
        assert_eq!(tasks.len(), 1);
        let snap = tasks[0].snapshot();
        assert_eq!(snap.subject, "Hi");
        assert!(snap.text.is_none());
        let cleaned_html = snap.html.unwrap();
        assert!(!cleaned_html.contains("<script"));
        assert!(cleaned_html.contains("<p>Hello world</p>"));

        let mut svg_mail = mail(&["reader@example.net"], &[], "Hi");
        svg_mail.html = Some(
            "<!doctype html><style>body{background:url(data:image/svg+xml,x)}</style><p>hi</p>"
                .to_owned(),
        );
        let std_plan = ScreenPlan {
            ovr: &ovr,
            routes: &routes,
            probation: false,
            ids: &ids,
        };
        let std_err = match lay_out(&cfg, &std_plan, &[svg_mail], true) {
            Err(reply) => reply.status_code(),
            Ok(_) => panic!("expected svg refusal"),
        };
        assert_eq!(std_err, (422, "ATTACHMENT_TYPE_UNSCREENABLE"));

        // `bulk_flags` distinguishes different HTML bodies.
        let mut batch = Vec::new();
        for i in 0..10 {
            let mut m = mail(&["reader@example.net"], &[], "Same");
            m.text = None;
            m.html = Some(format!("<p>Body {i}</p>"));
            batch.push(m);
        }
        assert!(bulk_flags(&batch).into_iter().all(|b| !b));
        for m in &mut batch {
            m.html = Some("<p>Identical</p>".to_owned());
        }
        assert!(bulk_flags(&batch).into_iter().all(|b| b));
    }
}
