//! POST /v1/emails/send and /v1/emails/batch (api/src/sending/routes.ts sendEmail and sendEmailBatch on the general
//! path, front-door.ts admitSends): what S1 is given, and the answer its one row gives. A batch is one statement, one
//! claim and one decision for all of its mails. There is no admission logic here: every decision (budget, idempotency,
//! suppression, sender, region, pending cap) is made by the statement TypeScript generated; this reads what it said.

use std::sync::LazyLock;

use axum::http::StatusCode;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::auth;
use crate::clock;
use crate::db::{Admission, Database, SendRow};
use crate::emails::Outcome;
use crate::log;
use crate::respond::{Details, Failure, Recipient, RequestId, SEND_EMAIL_ON};
#[cfg(test)]
use crate::send::Send;
use crate::send::{self, Submission};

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
    /// A key made for a child sender: S1 charged, claimed and wrote nothing, and TypeScript answers the request.
    Sender,
    /// This server's answer, and for a new admission the dispatcher's wakes (S2's parameter): one per region.
    Answered {
        outcome: Box<Outcome>,
        wake: Vec<String>,
    },
}

/// Runs S1 once, never again, and reads its row.
pub async fn send(
    db: &Database,
    rate_limit: i32,
    key_hash: &str,
    mails: &dyn Submission,
    request_id: &RequestId,
) -> Sent {
    let millis = u64::try_from(clock::unix_ms()).unwrap_or_default();
    let ids: Vec<String> = (0..mails.count())
        .map(|_| send::email_id(millis, uuid::Uuid::new_v4().into_bytes()))
        .collect();
    let failed = |result| Sent::Answered {
        outcome: Box::new(Outcome {
            workspace: None,
            timing: std::time::Duration::ZERO,
            etag: None,
            status: None,
            content_type: None,
            headers: Vec::new(),
            lease: None,
            result,
        }),
        wake: Vec::new(),
    };
    let Some((rows, policy, claim)) = parameters_for(mails, &ids) else {
        return failed(Err(Failure::internal()));
    };
    let claim = claim
        .as_ref()
        .map(|(key, hash, claim)| (key.as_str(), hash.as_str(), claim));
    let admission = Admission {
        path: mails.path(),
        rows: &rows,
        policy: &policy,
        claim,
    };
    let started = Instant::now();
    let row = db.send_admission(rate_limit, key_hash, &admission).await;
    let timing = started.elapsed();
    let read = match row {
        Ok(row) => read_for(row, mails, &ids, clock::unix_ms()),
        Err(failure) => Read::Refused(failure),
    };
    let (workspace, result, wake) = match read {
        Read::Grant => return Sent::Grant,
        Read::Sender => return Sent::Sender,
        Read::Refused(failure) => (None, Err(failure), Vec::new()),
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
            etag: None,
            status: None,
            content_type: None,
            headers: Vec::new(),
            lease: None,
            result,
        }),
        wake,
    }
}

type Parameters = (Value, Value, Option<(String, String, Value)>);

/// A single send's parameters, as the tests name them.
#[cfg(test)]
fn parameters(send: &Send, id: &str) -> Option<Parameters> {
    parameters_for(send, &[id.to_owned()])
}

/// S1's rows (one per mail), the policy (one mails entry per mail, every recipient billable) and, with an
/// Idempotency-Key, the key, the request hash and the claim holding the receipt.
fn parameters_for(mails: &dyn Submission, ids: &[String]) -> Option<Parameters> {
    let rows = serde_json::from_str(&mails.rows_for(ids)).ok()?;
    let mut policy = POLICY.clone()?;
    policy.insert("mails".into(), serde_json::from_str(&mails.mails()).ok()?);
    // Simulated: nothing is charged and nothing counts as marketing (admission.ts charges).
    policy.insert("cost".into(), 0.into());
    policy.insert("marketing".into(), 0.into());
    policy.insert("billable".into(), mails.recipient_count().into());
    let claim = match (mails.key(), mails.claim_for(ids)) {
        (Some(key), Some(receipt)) => {
            let hash = mails.request_hash();
            let receipt: Value = serde_json::from_str(&receipt).ok()?;
            let claim = json!({ "claim": { "path": mails.path(), "key": key, "hash": hash, "receipt": receipt } });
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
    Sender,
    /// Before the key was accepted: no workspace, no Server-Timing.
    Refused(Failure),
    Decided {
        workspace: String,
        result: Result<String, Failure>,
        wake: Vec<String>,
        /// A line to write: its code and the refusal code behind it.
        note: Option<(&'static str, Option<String>)>,
    },
}

/// A single send's row, as the tests read it.
#[cfg(test)]
fn read(row: Option<SendRow>, send: &Send, id: &str, now_ms: i64) -> Read {
    read_for(row, send, &[id.to_owned()], now_ms)
}

fn read_for(row: Option<SendRow>, mails: &dyn Submission, ids: &[String], now_ms: i64) -> Read {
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
    // The two pass-throughs after a database call: S1 charged, claimed and wrote nothing for either key
    // (db.rs send_head).
    if key.sender_id.is_some() {
        return Read::Sender;
    }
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
        return decided(Err(in_progress()), Vec::new(), None);
    };
    if used > key.max_requests {
        return Read::Refused(auth::over_budget(key.max_requests));
    }
    if let Err(failure) = auth::may_send(&key) {
        return decided(Err(failure), Vec::new(), None);
    }
    let Some(Value::Object(decision)) = decision else {
        return decided(Err(Failure::internal()), Vec::new(), None);
    };
    if decision.contains_key("previous") {
        return decided(replay(&decision, mails, now_ms), Vec::new(), None);
    }
    match decision.get("allowed") {
        Some(Value::Bool(true)) => {}
        allowed if !truthy(allowed) => {
            let (failure, note) = refusal(&decision, mails.batch(), mails.count());
            return decided(Err(failure), Vec::new(), note);
        }
        // Truthy but not boolean true: unreachable today (send_admission returns the boolean). The statement writes rows
        // when s->>'allowed' = 'true', JSON true or the string "true" alike, so they may have been written: a logged 500,
        // not a guess.
        _ => {
            return decided(
                Err(Failure::internal()),
                Vec::new(),
                Some(("ADMISSION_DECISION_UNREADABLE", None)),
            );
        }
    }
    if let Some(Value::Array(rows)) = &ineligible
        && !rows.is_empty()
    {
        return decided(
            recipient_ineligible(rows, mails.batch(), mails.count()),
            Vec::new(),
            None,
        );
    }
    decided(Ok(mails.answer(ids)), wake_keys(&decision), None)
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

/// core/idempotency.ts replay, then routes.ts's SingleReceipt or BatchReceipt of the stored receipt with fresh warnings.
fn replay(
    state: &Map<String, Value>,
    mails: &dyn Submission,
    now_ms: i64,
) -> Result<String, Failure> {
    let conflict = StatusCode::CONFLICT;
    if truthy(state.get("busy")) {
        return Err(in_progress());
    }
    // TypeScript compares with this request's hash, or null without a key.
    let hash = mails
        .key()
        .map_or(Value::Null, |_| mails.request_hash().into());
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
        failure.details = id.map(|id| Box::new(Details::Json(json!([{ "id": id }]))));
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
    // A receipt as this route claims it (a send's, or a batch's list of exactly one per mail), and nothing else: any
    // other stored result is not guessed at.
    stored
        .and_then(|stored| mails.replayed(stored))
        .ok_or_else(Failure::internal)
}

/// The codes api/src/sending/admission.ts refusal answers. Those this mode reaches are reproduced below; the others
/// cannot be reached here, and would be answered 500 if they were. The three other sender codes cannot be reached
/// either: this server's actor never carries a sender.
const TYPESCRIPT_REFUSALS: [&str; 44] = [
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
    "SENDER_NOT_FOUND",
    "SENDER_PAUSED",
    "SENDER_DOMAIN_NOT_ASSIGNED",
    "SENDER_LIMIT_REACHED",
];

/// admission.ts refusal for a decision that refused, as the self-hosted simulated mode reaches them (spec 5.10). Nothing
/// was admitted: send_admission deleted the claim it made, for every mail of a batch. In a batch, a refusal of one mail
/// names it (refusal's item(): the field becomes emails.<item>.<field>); a batch-wide one (the pending cap, region
/// settings) has no item and names none.
fn refusal(
    decision: &Map<String, Value>,
    batch: bool,
    count: usize,
) -> (Failure, Option<(&'static str, Option<String>)>) {
    let code = decision.get("code");
    // d.item as admission.ts reads it: absent, or the mail's index send_admission counts from 0. One that names no mail
    // of this request is never echoed (TypeScript does not check; send_admission never returns one).
    let item = match decision.get("item") {
        Some(item) if batch => match in_request(item, count) {
            Some(item) => Some(item),
            None => return unreproduced(code.and_then(Value::as_str).unwrap_or_default()),
        },
        _ => None,
    };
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
            failure.item = item;
            failure
        }
        Some("SENDER_DOMAIN_FORBIDDEN") => {
            let mut failure = known(
                StatusCode::FORBIDDEN,
                "SENDER_DOMAIN_FORBIDDEN",
                "This API key cannot send from this domain or its parent domain. Needs Send email.",
            );
            failure.field = Some("from");
            failure.item = item;
            failure.required = Some(&SEND_EMAIL_ON);
            failure
        }
        Some("SENDER_DOMAIN_NOT_ASSIGNED") => {
            // d.owner and d.sender as admission.ts reads them: Some(None) for one that is absent or null, None for one
            // that is neither a string nor null (not guessed at).
            let member = |name: &str| match decision.get(name) {
                Some(Value::String(text)) => Some(Some(text.as_str())),
                None | Some(Value::Null) => Some(None),
                Some(_) => None,
            };
            let (Some(owner), Some(sender)) = (member("owner"), member("sender")) else {
                return unreproduced("SENDER_DOMAIN_NOT_ASSIGNED");
            };
            let message = match (
                owner.filter(|owner| !owner.is_empty()),
                sender.filter(|sender| !sender.is_empty()),
            ) {
                (Some(owner), _) => format!(
                    "This domain is assigned to sender {owner}: send as that sender (senderId, or a key made for it)."
                ),
                (None, Some(sender)) => format!(
                    "This domain isn't assigned to sender {sender}: it sends only from its own domains (updateSender domains)."
                ),
                (None, None) => "This domain isn\u{2019}t assigned to a sender.".to_owned(),
            };
            let mut failure = known(
                StatusCode::FORBIDDEN,
                "SENDER_DOMAIN_NOT_ASSIGNED",
                &message,
            );
            failure.field = Some("from");
            failure.item = item;
            failure
        }
        Some("ENCODED_MESSAGE_TOO_LARGE") => {
            let mut failure = known(
                StatusCode::PAYLOAD_TOO_LARGE,
                "ENCODED_MESSAGE_TOO_LARGE",
                "Estimated encoded MIME exceeds the 40 MB message limit, Amazon SES's maximum.",
            );
            failure.item = item;
            failure
        }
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
    // The code comes from the database: written only when it reads as a refusal code, as the unknown-code branch does.
    let note = (
        "ADMISSION_REFUSAL_UNREPRODUCED",
        Some(code.to_owned()).filter(|code| plain_code(code)),
    );
    (Failure::internal(), Some(note))
}

/// A code fit for a log line: upper-case letters, digits and underscores, as every refusal code is.
fn plain_code(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// front-door.ts recipientIneligibleError: the first recipient named, every one in details in (item, position) order. In
/// a batch the field names the first one's item (emails.<ord>.to) and each detail its index.
fn recipient_ineligible(rows: &[Value], batch: bool, count: usize) -> Result<String, Failure> {
    let mut details = Vec::with_capacity(rows.len());
    for row in rows {
        let (Some(email), Some(reason)) = (
            row.get("email").and_then(Value::as_str),
            row.get("reason").and_then(Value::as_str),
        ) else {
            return Err(Failure::internal());
        };
        // A batch names each recipient's mail, so an ord that is no mail of this request is unreadable. A single send
        // never writes the ord, so it is not read there.
        let index = match row.get("ord").and_then(|ord| in_request(ord, count)) {
            Some(ord) => Some(ord),
            None if batch => return Err(Failure::internal()),
            None => None,
        };
        details.push(Recipient {
            index: index.filter(|_| batch),
            email: email.to_owned(),
            reason: reason.to_owned(),
        });
    }
    let Some(first) = details.first() else {
        return Err(Failure::internal());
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
    Err(failure)
}

/// An index the database gave, when it names a mail of this request (0 to count - 1).
fn in_request(index: &Value, count: usize) -> Option<u16> {
    index
        .as_u64()
        .filter(|index| usize::try_from(*index).is_ok_and(|index| index < count))
        .and_then(|index| u16::try_from(index).ok())
}

/// The dispatcher's wakes after a new admission (app.ts: runtime.dispatch once per region the mails resolved to, first
/// seen first; server.ts: pg_notify of dispatchWakeKey). The account is the connection of the last mail that has one
/// (front-door.ts dispatchAccount); none on a self-hosted installation. A mail whose decision names no region is not
/// woken for (the dispatcher's poll finds it).
fn wake_keys(decision: &Map<String, Value>) -> Vec<String> {
    let mails = decision
        .get("mails")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let account = mails
        .iter()
        .rev()
        .find_map(|mail| mail.get("connection").filter(|c| truthy(Some(c))))
        .and_then(|connection| match connection.get("aws_account_id") {
            Some(Value::String(account)) => Some(account.clone()),
            Some(Value::Number(account)) => Some(account.to_string()),
            _ => None,
        })
        .unwrap_or_default();
    let mut keys: Vec<String> = Vec::new();
    for region in mails.iter().filter_map(|mail| mail.get("region")?.as_str()) {
        let key = format!("{account}:{region}");
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

/// A single send's wake, as the tests name it.
#[cfg(test)]
fn wake_key(decision: &Map<String, Value>) -> Option<String> {
    wake_keys(decision).into_iter().next()
}

#[cfg(test)]
mod tests;
