//! POST /v1/emails/send (api/src/sending/routes.ts sendEmail on the general path, front-door.ts admitSends): what S1 is
//! given, and the answer its one row gives. There is no admission logic here: every decision (budget, idempotency,
//! suppression, sender, region, pending cap) is made by the statement TypeScript generated; this reads what it said.

use std::sync::LazyLock;

use axum::http::StatusCode;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::auth;
use crate::clock;
use crate::db::{Admission, Database, SEND_PATH, SendRow};
use crate::emails::Outcome;
use crate::log;
use crate::respond::{Failure, RequestId, SEND_EMAIL_ON};
use crate::send::{self, Send};

/// api/scripts/rust-send-fixtures.ts's policy.json: the constant policy of the self-hosted simulated configuration, the
/// settings that feed it and the start-up rules (config.rs reads them).
pub const POLICY_FILE: &str = include_str!("../fixtures/send/policy.json");

/// How each key of the generated policy is kept true for this server: sent as generated, because nothing this server
/// runs under can change it. A key TypeScript adds fails a test until it is named here.
pub const POLICY_KEYS: [(&str, &str); 15] = [
    (
        "builtin",
        "null: a built-in domain needs MULTI_TENANT, refused at start",
    ),
    ("caps", "a code constant (hostedSendCaps)"),
    ("emailUc", "a code constant (RATES.emailUc)"),
    (
        "headroom",
        "DISPATCH_DAILY_HEADROOM_PERCENT, refused at start when present",
    ),
    ("limits", "a code constant (SEND_LIMITS)"),
    ("locks", "\"take\" for every send"),
    (
        "multiTenant",
        "MULTI_TENANT, refused at start unless unset or \"false\"",
    ),
    ("platform", "null: needs MULTI_TENANT, refused at start"),
    (
        "platformWorkspace",
        "null: needs MULTI_TENANT, refused at start",
    ),
    (
        "readiness",
        "null: needs ENABLE_LIVE_SES, refused at start unless unset or \"false\"",
    ),
    ("regional", "false: needs MULTI_TENANT, refused at start"),
    (
        "requireDmarc",
        "false: needs MULTI_TENANT or ENABLE_LIVE_SES, refused at start",
    ),
    (
        "simulated",
        "true: ENABLE_LIVE_SES, refused at start unless unset or \"false\"",
    ),
    ("stage", "\"send\" for every send"),
    ("trustedPool", "false: needs MULTI_TENANT, refused at start"),
];

/// The generated policy object; nothing when the file is not what the generator writes (start-up refuses then).
pub static POLICY: LazyLock<Option<Map<String, Value>>> = LazyLock::new(|| {
    let file: Value = serde_json::from_str(POLICY_FILE).ok()?;
    file.get("policy")?.as_object().cloned()
});

/// What S1 came to.
pub enum Sent {
    /// A key an approval made: S1 charged, claimed and wrote nothing, and TypeScript answers the request.
    Grant,
    /// This server's answer, and for a new admission the dispatcher's wake (S2's parameter).
    Answered {
        outcome: Box<Outcome>,
        wake: Option<String>,
    },
}

/// Runs S1 once, never again, and reads its row.
pub async fn send(
    db: &Database,
    rate_limit: i32,
    key_hash: &str,
    send: &Send,
    request_id: &RequestId,
) -> Sent {
    let id = send::email_id(
        u64::try_from(clock::unix_ms()).unwrap_or_default(),
        uuid::Uuid::new_v4().into_bytes(),
    );
    let failed = |result| Sent::Answered {
        outcome: Box::new(Outcome {
            workspace: None,
            timing: std::time::Duration::ZERO,
            result,
        }),
        wake: None,
    };
    let Some((rows, policy, claim)) = parameters(send, &id) else {
        return failed(Err(Failure::internal()));
    };
    let claim = claim
        .as_ref()
        .map(|(key, hash, claim)| (key.as_str(), hash.as_str(), claim));
    let admission = Admission {
        rows: &rows,
        policy: &policy,
        claim,
    };
    let started = Instant::now();
    let row = db.send_admission(rate_limit, key_hash, &admission).await;
    let timing = started.elapsed();
    let read = match row {
        Ok(row) => read(row, send, &id, clock::unix_ms()),
        Err(failure) => Read::Refused(failure),
    };
    let (workspace, result, wake) = match read {
        Read::Grant => return Sent::Grant,
        Read::Refused(failure) => (None, Err(failure), None),
        Read::Decided {
            workspace,
            result,
            wake,
            note,
        } => {
            if let Some((code, refusal)) = note {
                let mut fields = vec![
                    ("requestId", request_id.to_string().into()),
                    ("code", code.into()),
                ];
                fields.extend(refusal.map(|refusal| ("refusal", refusal.into())));
                log::write("error", fields);
            }
            (Some(workspace), result, wake)
        }
    };
    Sent::Answered {
        outcome: Box::new(Outcome {
            workspace,
            timing,
            result,
        }),
        wake,
    }
}

type Parameters = (Value, Value, Option<(String, String, Value)>);

/// S1's rows, policy and (with an Idempotency-Key) the key, the request hash and the claim holding the receipt.
fn parameters(send: &Send, id: &str) -> Option<Parameters> {
    let rows = serde_json::from_str(&send.rows(id)).ok()?;
    let mut policy = POLICY.clone()?;
    policy.insert(
        "mails".into(),
        serde_json::from_str(&send.policy_mails()).ok()?,
    );
    // Simulated: nothing is charged and nothing counts as marketing (admission.ts charges).
    policy.insert("cost".into(), 0.into());
    policy.insert("marketing".into(), 0.into());
    policy.insert("billable".into(), send.billable().into());
    let claim = match (send.idempotency_key(), send.claim_receipt(id)) {
        (Some(key), Some(receipt)) => {
            let hash = send.hash();
            let receipt: Value = serde_json::from_str(&receipt).ok()?;
            let claim = json!({ "claim": { "path": SEND_PATH, "key": key, "hash": hash, "receipt": receipt } });
            Some((key.to_owned(), hash, claim))
        }
        _ => None,
    };
    Some((rows, Value::Object(policy), claim))
}

/// What a row says, in the order the contract reads it (pr3-send-contract.md section 11).
#[derive(Debug, PartialEq)]
enum Read {
    Grant,
    /// Before the key was accepted: no workspace, no Server-Timing.
    Refused(Failure),
    Decided {
        workspace: String,
        result: Result<String, Failure>,
        wake: Option<String>,
        /// A line to write: its code and the refusal code behind it.
        note: Option<(&'static str, Option<String>)>,
    },
}

fn read(row: Option<SendRow>, send: &Send, id: &str, now_ms: i64) -> Read {
    let Some(SendRow {
        key,
        decision,
        ineligible,
    }) = row
    else {
        return Read::Refused(Failure::unauthorized(
            "The API key is invalid or has been revoked.",
        ));
    };
    if let Err(failure) = auth::ended(&key) {
        return Read::Refused(failure);
    }
    // The only pass-through after a database call: S1 wrote nothing for it (db.rs send_head).
    if key.grant_id.is_some() {
        return Read::Grant;
    }
    let decided = |result, wake, note| Read::Decided {
        workspace: key.workspace_id.clone(),
        result,
        wake,
        note,
    };
    // The idempotency gate refused: another open transaction holds this key's claim. Uncharged.
    let Some(used) = key.used else {
        return decided(Err(in_progress()), None, None);
    };
    if used > key.max_requests {
        return Read::Refused(auth::over_budget(key.max_requests));
    }
    if let Err(failure) = auth::may_send(&key) {
        return decided(Err(failure), None, None);
    }
    let Some(Value::Object(decision)) = decision else {
        return decided(Err(Failure::internal()), None, None);
    };
    if decision.contains_key("previous") {
        return decided(replay(&decision, send, now_ms), None, None);
    }
    match decision.get("allowed") {
        Some(Value::Bool(true)) => {}
        allowed if !truthy(allowed) => {
            let (failure, note) = refusal(&decision);
            return decided(Err(failure), None, note);
        }
        // Truthy but not boolean true: unreachable today (send_admission returns the boolean). The statement writes rows
        // when s->>'allowed' = 'true', JSON true or the string "true" alike, so they may have been written: a logged 500,
        // not a guess.
        _ => {
            return decided(
                Err(Failure::internal()),
                None,
                Some(("ADMISSION_DECISION_UNREADABLE", None)),
            );
        }
    }
    if let Some(Value::Array(rows)) = &ineligible
        && !rows.is_empty()
    {
        return decided(recipient_ineligible(rows), None, None);
    }
    decided(Ok(send.response(id)), wake_key(&decision), None)
}

/// Postgres's jit setting, read once when sends are on, in the background: with jit on, every S1 is JIT-compiled (about
/// 53 ms a send where 2.4 ms is the work), so one warning line says so. One attempt, bounded by the pool's checkout
/// wait; a database that cannot be read gets its own line. JIT is not turned off here: inside S1 the planner has
/// already decided, and a session-level SET would leak to other clients of a transaction pooler's server connection.
/// The code written, for tests.
pub async fn check_jit(db: &Database) -> Option<&'static str> {
    let (code, message) = match db.jit().await {
        Ok(Some(jit)) if jit == "on" => (
            "DATABASE_JIT_ON",
            "Postgres has jit on: each send's admission statement is JIT-compiled (about 50 ms a send). Set jit = off for the API's database or role.",
        ),
        Ok(Some(_)) => return None,
        Ok(None) | Err(_) => (
            "DATABASE_JIT_UNKNOWN",
            "The database's jit setting could not be read at start; with jit on, each send's admission statement is JIT-compiled.",
        ),
    };
    log::write(
        "warn",
        vec![("code", code.into()), ("message", message.into())],
    );
    Some(code)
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

fn in_progress() -> Failure {
    Failure::known(
        StatusCode::CONFLICT,
        "IDEMPOTENCY_IN_PROGRESS",
        "Another request with this Idempotency-Key is still running. Retry with the same key after Retry-After; do not repeat the request with a new key.",
    )
    .retry("1")
}

/// core/idempotency.ts replay, then routes.ts sendEmail's SingleReceipt of the stored receipt with fresh warnings.
fn replay(state: &Map<String, Value>, send: &Send, now_ms: i64) -> Result<String, Failure> {
    let conflict = StatusCode::CONFLICT;
    if truthy(state.get("busy")) {
        return Err(in_progress());
    }
    // TypeScript compares with this request's hash, or null without a key.
    let hash = send
        .idempotency_key()
        .map_or(Value::Null, |_| send.hash().into());
    if state.get("hash") != Some(&hash) {
        let message = "This Idempotency-Key was already used with a different request. Use a new key for a new request.";
        return Err(Failure::known(conflict, "IDEMPOTENCY_CONFLICT", message));
    }
    let stored = state.get("previous");
    let flag = |name| stored.and_then(|stored| stored.get(name)) == Some(&Value::Bool(true));
    if flag("unknown") {
        let message = "The original request failed after it may have committed. Check whether it took effect before starting another request.";
        return Err(Failure::known(
            conflict,
            "IDEMPOTENCY_OUTCOME_UNKNOWN",
            message,
        ));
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
        let mut failure = Failure::known(conflict, "IDEMPOTENT_RESPONSE_TOO_LARGE", message);
        failure.details = id.map(|id| Box::new(json!([{ "id": id }])));
        return Err(failure);
    }
    if !truthy(stored) {
        // Date.parse of the claim's created_at; one that does not parse is NaN, never ten minutes old.
        let created = state
            .get("createdAt")
            .and_then(Value::as_str)
            .and_then(clock::ms_from_json);
        if created.is_some_and(|created| now_ms - created >= 600_000) {
            let message = "No result was recorded within ten minutes. Check whether the request took effect before starting another.";
            return Err(Failure::known(
                conflict,
                "IDEMPOTENCY_OUTCOME_UNKNOWN",
                message,
            ));
        }
        return Err(in_progress());
    }
    // A send's receipt as a send claims it, and nothing else: any other stored result is not guessed at.
    let receipt = stored
        .and_then(Value::as_object)
        .filter(|receipt| receipt.len() == 3);
    let fields = receipt.and_then(|receipt| {
        let id = receipt.get("id")?.as_str()?;
        let simulated = receipt.get("simulated")?.as_bool()?;
        (receipt.get("status")? == "queued").then_some((id, simulated))
    });
    match fields {
        Some((id, simulated)) => Ok(send.response_as(id, simulated)),
        None => Err(Failure::internal()),
    }
}

/// The codes api/src/sending/admission.ts refusal answers. Those this mode reaches are reproduced below; the others
/// cannot be reached here, and would be answered 500 if they were.
const TYPESCRIPT_REFUSALS: [&str; 40] = [
    "BALANCE_EXHAUSTED",
    "HOSTED_SENDING_PAUSED",
    "MARKETING_HELD",
    "SEND_LIMIT_REACHED",
    "RAMP_LIMIT_REACHED",
    "RAMP_PAUSED",
    "INVALID_SCHEDULE",
    "SCHEDULED_EMAIL_LIMIT_EXCEEDED",
    "PENDING_EMAIL_LIMIT_EXCEEDED",
    "REGION_SETTINGS_NOT_INITIALIZED",
    "SENDER_DOMAIN_FORBIDDEN",
    "PLATFORM_SENDER_REFUSED",
    "SENDER_DOMAIN_NOT_VERIFIED",
    "SENDER_REGION_MISMATCH",
    "CONNECTION_REQUIRED",
    "TRUSTED_POOL_DISABLED",
    "TENANT_NOT_READY",
    "BULK_DMARC_REQUIRED",
    "REGION_NOT_CONFIGURED",
    "SES_SETUP_REQUIRED",
    "DUPLICATE_ATTACHMENT",
    "ATTACHMENT_NOT_FOUND",
    "ATTACHMENT_LIMIT_EXCEEDED",
    "DUPLICATE_CONTENT_ID",
    "ATTACHMENT_METADATA_INVALID",
    "ENCODED_MESSAGE_TOO_LARGE",
    "HOSTED_AUTO_PAUSE_REQUIRED",
    "CAMPAIGN_PENDING_LIMIT_EXCEEDED",
    "SENDER_BINDING_CHANGED",
    "NOT_FOUND",
    "CAMPAIGN_ARCHIVED",
    "CAMPAIGN_LOCKED",
    "BUILTIN_DOMAIN_RECIPIENT",
    "BUILTIN_DOMAIN_LIMIT",
    "BUILTIN_DOMAIN_UNSUPPORTED",
    "BUILTIN_DOMAIN_UNAVAILABLE",
    "BUILTIN_DOMAIN_REVOKED",
    "OWN_DOMAIN_VERIFIED",
    "INVALID_CONTENT",
    "CONTENT_TOO_LARGE_TO_SCREEN",
];

/// admission.ts refusal for a decision that refused, as the self-hosted simulated mode reaches them (spec 5.10). Nothing
/// was admitted: send_admission deleted the claim it made.
fn refusal(decision: &Map<String, Value>) -> (Failure, Option<(&'static str, Option<String>)>) {
    let code = decision.get("code");
    let known = |status, code, message: &str| Failure::known(status, code, message);
    let failure = match code.and_then(Value::as_str) {
        Some("REGION_SETTINGS_NOT_INITIALIZED") => known(
            StatusCode::SERVICE_UNAVAILABLE,
            "REGION_SETTINGS_NOT_INITIALIZED",
            "Run database migrations to initialize SES region settings.",
        ),
        Some("PENDING_EMAIL_LIMIT_EXCEEDED") => {
            let cap = decision
                .get("cap")
                .and_then(|cap| cap.as_i64().map(|cap| cap.to_string()));
            let Some(cap) = cap else {
                return unreproduced("PENDING_EMAIL_LIMIT_EXCEEDED");
            };
            let message = format!(
                "This submission exceeds the outstanding email limit of {cap} for this workspace. Wait for queued mail to dispatch before retrying."
            );
            let mut failure = known(
                StatusCode::TOO_MANY_REQUESTS,
                "PENDING_EMAIL_LIMIT_EXCEEDED",
                &message,
            );
            failure.retryable = true;
            failure
        }
        Some("REGION_NOT_CONFIGURED") => {
            let mut failure = known(
                StatusCode::UNPROCESSABLE_ENTITY,
                "REGION_NOT_CONFIGURED",
                "The requested SES region is not enabled.",
            );
            failure.field = Some("region");
            failure
        }
        Some("SENDER_DOMAIN_FORBIDDEN") => {
            let mut failure = known(
                StatusCode::FORBIDDEN,
                "SENDER_DOMAIN_FORBIDDEN",
                "This API key cannot send from this domain or its parent domain. Needs Send email.",
            );
            failure.field = Some("from");
            failure.required = Some(&SEND_EMAIL_ON);
            failure
        }
        Some("ENCODED_MESSAGE_TOO_LARGE") => known(
            StatusCode::PAYLOAD_TOO_LARGE,
            "ENCODED_MESSAGE_TOO_LARGE",
            "Estimated encoded MIME exceeds the 40 MB message limit, Amazon SES's maximum.",
        ),
        Some(code) if TYPESCRIPT_REFUSALS.contains(&code) => {
            return unreproduced(code);
        }
        _ => {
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
                return (Failure::internal(), note);
            };
            let message = format!("Unknown admission refusal {text}.");
            return (
                known(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR",
                    &message,
                ),
                note,
            );
        }
    };
    (failure, None)
}

/// A refusal TypeScript knows that this mode does not reach: answered as an unexpected failure, and written down.
fn unreproduced(code: &str) -> (Failure, Option<(&'static str, Option<String>)>) {
    let note = ("ADMISSION_REFUSAL_UNREPRODUCED", Some(code.to_owned()));
    (Failure::internal(), Some(note))
}

/// A code fit for a log line: upper-case letters, digits and underscores, as every refusal code is.
fn plain_code(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// front-door.ts recipientIneligibleError for a single send: the first recipient named, every one in details.
fn recipient_ineligible(rows: &[Value]) -> Result<String, Failure> {
    let mut details = Vec::with_capacity(rows.len());
    for row in rows {
        let (Some(email), Some(reason)) = (
            row.get("email").and_then(Value::as_str),
            row.get("reason").and_then(Value::as_str),
        ) else {
            return Err(Failure::internal());
        };
        details.push((email, reason));
    }
    let Some((email, reason)) = details.first() else {
        return Err(Failure::internal());
    };
    let message = format!("Recipient {email} is not eligible for delivery ({reason}).");
    let mut failure = Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "RECIPIENT_INELIGIBLE",
        message,
    );
    failure.field = Some("to");
    let details = details
        .iter()
        .map(|(email, reason)| json!({ "email": email, "reason": reason }));
    failure.details = Some(Box::new(Value::Array(details.collect())));
    Err(failure)
}

/// dispatcher.ts dispatchWakeKey for the decision's first mail: its connection's account or nothing, a colon, its
/// region. Nothing when the decision names no region (the dispatcher's poll finds the mail).
fn wake_key(decision: &Map<String, Value>) -> Option<String> {
    let mail = decision.get("mails")?.as_array()?.first()?;
    let region = mail.get("region")?.as_str()?;
    let connection = mail
        .get("connection")
        .filter(|connection| truthy(Some(connection)));
    let account = match connection.and_then(|connection| connection.get("aws_account_id")) {
        Some(Value::String(account)) => account.clone(),
        Some(Value::Number(account)) => account.to_string(),
        _ => String::new(),
    };
    Some(format!("{account}:{region}"))
}

#[cfg(test)]
mod tests;
