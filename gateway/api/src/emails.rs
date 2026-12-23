//! GET /v1/emails/{id} (api/src/sending/routes.ts getEmail): who may read which email, and how it is written.

use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::{HeaderName, HeaderValue};
use serde::Serialize;
use serde_json::Value;
use tokio::time::Instant;

use crate::auth::{self, KeyRow};
use crate::config::Owned;
use crate::db::Database;
use crate::respond::Failure;

/// The email a statement read, none that the key may see, or a row that could not be read.
pub type Found = Result<Option<MailRow>, Failure>;

/// The columns of api/src/campaigns/views.ts emailColumns, with timestamps as Postgres wrote them.
#[derive(Clone, Debug)]
pub struct MailRow {
    pub untrusted_content: bool,
    pub id: String,
    pub region: String,
    pub campaign_id: Option<String>,
    pub from: String,
    pub from_name: Option<String>,
    pub kind: Option<String>,
    pub to: Value,
    pub cc: Value,
    pub bcc: Value,
    pub subject: String,
    pub status: String,
    pub provider_id: Option<String>,
    pub simulated: bool,
    pub attempt_started_at: Option<String>,
    pub error_code: Option<String>,
    pub suppression_reason: Option<String>,
    pub scheduled_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub sender_id: Option<String>,
}

/// What an owned request came to.
pub struct Outcome {
    /// The caller's workspace, once its key was accepted.
    pub workspace: Option<String>,
    /// What the key statement took, waiting for a connection included.
    pub timing: Duration,
    /// Optional `ETag` response header emitted on success (e.g. `getRouting`, `getRules`).
    pub etag: Option<String>,
    /// Optional status and optional logged failure code override on `Ok` (e.g. `unsubscribeByLink`
    /// HTML 404, or `createInbox` `clientId` replay 200).
    pub status: Option<(StatusCode, Option<&'static str>)>,
    /// Optional `Content-Type` override on `Ok` (defaults to `application/json`).
    pub content_type: Option<&'static str>,
    /// Extra headers applied to both `Ok` and `Err` responses (`append` for `link`, `insert` otherwise).
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Optional import-read memory lease held until the `Ok` response body finishes writing or drops.
    pub(crate) lease: Option<crate::reads::ImportGuard>,
    pub result: Result<String, Failure>,
}

/// What a getEmail came to.
pub enum Read {
    /// A sender key, or an approval key in the dedicated read slot. Nothing was charged, touched or read.
    Unowned,
    /// This server's answer.
    Answered(Box<Outcome>),
}

pub async fn get_email(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    reads_only: bool,
) -> Read {
    let started = Instant::now();
    let row = db
        .key_get_email(settings.rate_limit, key_hash, id, reads_only)
        .await;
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
    let key = match row.and_then(auth::working_key) {
        Ok(key) => key,
        Err(failure) => return Read::Answered(outcome(None, Err(failure))),
    };
    // Fail closed if KEY_GET_EMAIL disagrees: never hand back a charged key or serve an uncharged read.
    let unowned = key.sender_id.is_some() || (reads_only && key.grant_id.is_some());
    match (unowned, key.used) {
        (true, None) => return Read::Unowned,
        (false, Some(_)) => {}
        _ => return Read::Answered(outcome(None, Err(Failure::internal()))),
    }
    let found = match &key.grant_id {
        None => key.mail.clone(),
        Some(grant) => match db.grant_get_email(settings, &key, grant, id).await {
            Ok(Some(found)) => found,
            Ok(None) => return Read::Answered(outcome(None, Err(auth::approval_ended()))),
            Err(failure) => return Read::Answered(outcome(None, Err(failure))),
        },
    };
    let result = answer(&key, found, settings.senders);
    Read::Answered(outcome(Some(key.workspace_id), result))
}

/// The answer to an accepted key.
fn answer(key: &KeyRow, found: Found, senders: bool) -> Result<String, Failure> {
    auth::may_read(key)?;
    let Some(row) = found? else {
        let message = "Email was not found.";
        return Err(Failure::new(StatusCode::NOT_FOUND, "NOT_FOUND", message));
    };
    view(&row, key.manages(), senders).ok_or_else(Failure::internal)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Email<'a> {
    untrusted_content: bool,
    id: &'a str,
    region: &'a str,
    campaign_id: Option<&'a str>,
    from: &'a str,
    from_name: Option<&'a str>,
    kind: &'a str,
    to: Vec<&'a str>,
    cc: Vec<&'a str>,
    bcc: Vec<&'a str>,
    subject: &'a str,
    status: &'a str,
    provider_id: Option<&'a str>,
    simulated: bool,
    attempt_started_at: Option<&'a str>,
    error_code: Option<&'a str>,
    suppression_reason: Option<&'a str>,
    scheduled: bool,
    scheduled_at: Option<&'a str>,
    created_at: &'a str,
    updated_at: &'a str,
    // Omitted while senders are off, null for the workspace itself while they are on.
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_id: Option<Option<&'a str>>,
}

/// api/src/sending/schemas.ts Status.
const STATUSES: [&str; 14] = [
    "queued",
    "attempting",
    "accepted",
    "sent",
    "delivered",
    "bounced",
    "complained",
    "rejected",
    "rendering_failed",
    "delayed",
    "suppressed",
    "canceled",
    "acceptance_unknown",
    "simulated",
];

/// api/src/campaigns/views.ts emailView: nothing for a stored row outside the published schema.
pub(crate) fn view(row: &MailRow, manages: bool, senders: bool) -> Option<String> {
    let scheduled = row.status == "scheduled";
    let status = if scheduled { "queued" } else { &row.status };
    let kind = row.kind.as_deref()?;
    if !["transactional", "marketing"].contains(&kind) || !STATUSES.contains(&status) {
        return None;
    }
    let subject = if manages {
        row.subject.clone()
    } else {
        redact(&row.subject)
    };
    let email = Email {
        untrusted_content: row.untrusted_content,
        id: &row.id,
        region: &row.region,
        campaign_id: row.campaign_id.as_deref(),
        from: &row.from,
        from_name: row.from_name.as_deref(),
        kind,
        to: strings(&row.to)?,
        cc: strings(&row.cc)?,
        bcc: strings(&row.bcc)?,
        subject: &subject,
        status,
        provider_id: row.provider_id.as_deref(),
        simulated: row.simulated,
        attempt_started_at: row.attempt_started_at.as_deref(),
        error_code: row.error_code.as_deref(),
        suppression_reason: row.suppression_reason.as_deref(),
        scheduled,
        scheduled_at: row.scheduled_at.as_deref(),
        created_at: &row.created_at,
        updated_at: &row.updated_at,
        sender_id: senders.then_some(row.sender_id.as_deref()),
    };
    serde_json::to_string(&email).ok()
}

/// A JSON array of strings and nothing else.
pub fn strings(value: &Value) -> Option<Vec<&str>> {
    value.as_array()?.iter().map(Value::as_str).collect()
}

/// api/src/core/errors.ts redactCapabilityText, whose pattern (api/src/core/capabilities.ts) is
/// `u_[0-9a-f]{64}|fwd_[0-9a-f]{64}|con_[0-9a-f]{32}\.[A-Za-z0-9_-]{43}|(?<=\blink=)[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{43}`.
pub(crate) fn redact(subject: &str) -> String {
    let mut clean = String::with_capacity(subject.len());
    let (mut kept, mut at) = (0, 0);
    // A match is ASCII from its first byte to its last, so it starts and ends between characters.
    while at < subject.len() {
        match capability(subject.as_bytes(), at) {
            Some(end) => {
                clean.push_str(&subject[kept..at]);
                clean.push_str("[redacted]");
                (kept, at) = (end, end);
            }
            None => at += 1,
        }
    }
    clean.push_str(&subject[kept..]);
    clean
}

/// Where a capability that starts at `at` ends.
fn capability(text: &[u8], at: usize) -> Option<usize> {
    let literal =
        |at: usize, word: &[u8]| text.get(at..)?.starts_with(word).then(|| at + word.len());
    let run = |at: usize, length: usize, of: fn(&u8) -> bool| {
        text.get(at..at + length)?
            .iter()
            .all(of)
            .then_some(at + length)
    };
    let hex: fn(&u8) -> bool = |byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    let base64: fn(&u8) -> bool =
        |byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    let token = |word: &[u8]| run(literal(at, word)?, 64, hex);
    let stop = || {
        run(
            literal(run(literal(at, b"con_")?, 32, hex)?, b".")?,
            43,
            base64,
        )
    };
    let link = || {
        // Read from the subject as stored, so it sees what an earlier match took.
        let before = text[..at].strip_suffix(b"link=")?;
        let boundary = !before
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
        boundary
            .then(|| run(literal(run(at, 24, base64)?, b".")?, 43, base64))
            .flatten()
    };
    token(b"u_")
        .or_else(|| token(b"fwd_"))
        .or_else(stop)
        .or_else(link)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::auth::tests::key;
    use serde_json::json;

    /// Worked example A of the specification.
    pub(crate) fn transactional() -> MailRow {
        MailRow {
            untrusted_content: false,
            id: "em_019ad0e1b2c374d5a6f7089abcdef012".into(),
            region: "us-east-2".into(),
            campaign_id: None,
            from: "hello@acme.com".into(),
            from_name: Some("Acme".into()),
            kind: Some("transactional".into()),
            to: json!(["reader@example.net"]),
            cc: json!([]),
            bcc: json!([]),
            subject: "Your receipt".into(),
            status: "delivered".into(),
            provider_id: Some("010f019ad0e1-example".into()),
            simulated: false,
            attempt_started_at: Some("2026-11-29 14:30:00.5+00".into()),
            error_code: None,
            suppression_reason: None,
            scheduled_at: None,
            created_at: "2026-11-29 14:30:00.123456+00".into(),
            updated_at: "2026-11-29 14:30:02.001+00".into(),
            sender_id: None,
        }
    }

    pub(crate) const TRANSACTIONAL: &str = r#"{"untrustedContent":false,"id":"em_019ad0e1b2c374d5a6f7089abcdef012","region":"us-east-2","campaignId":null,"from":"hello@acme.com","fromName":"Acme","kind":"transactional","to":["reader@example.net"],"cc":[],"bcc":[],"subject":"Your receipt","status":"delivered","providerId":"010f019ad0e1-example","simulated":false,"attemptStartedAt":"2026-11-29 14:30:00.5+00","errorCode":null,"suppressionReason":null,"scheduled":false,"scheduledAt":null,"createdAt":"2026-11-29 14:30:00.123456+00","updatedAt":"2026-11-29 14:30:02.001+00"}"#;

    #[test]
    fn a_transactional_email_for_a_full_access_key() {
        let manager = key(&["manage"], &[]);
        let prefix = TRANSACTIONAL.strip_suffix('}').unwrap();
        for (sender_id, expected) in [(None, "null"), (Some("snd_1"), r#""snd_1""#)] {
            let mut mail = transactional();
            mail.sender_id = sender_id.map(str::to_owned);
            let off = answer(&manager, Ok(Some(mail.clone())), false);
            assert_eq!(off.as_deref(), Ok(TRANSACTIONAL));
            let on = answer(&manager, Ok(Some(mail)), true).unwrap();
            assert_eq!(on, format!(r#"{prefix},"senderId":{expected}}}"#));
        }
    }

    #[test]
    fn a_campaign_email_for_a_read_key() {
        let row = MailRow {
            id: "em_019ad0e1b2c374d5a6f7089abcdef013".into(),
            campaign_id: Some("cmp_0123456789abcdef0123456789abcdef".into()),
            from: "news@acme.com".into(),
            from_name: Some("Acme News".into()),
            kind: Some("marketing".into()),
            subject: format!("Stop: u_{}", "0123456789abcdef".repeat(4)),
            status: "sent".into(),
            provider_id: Some("010f019ad0e1-example2".into()),
            attempt_started_at: Some("2026-11-29 14:31:00+00".into()),
            created_at: "2026-11-29 14:30:59.9+00".into(),
            updated_at: "2026-11-29 14:31:01.25+00".into(),
            ..transactional()
        };
        let got = answer(&key(&["read"], &[]), Ok(Some(row.clone())), false);
        assert_eq!(
            got.as_deref(),
            Ok(
                r#"{"untrustedContent":false,"id":"em_019ad0e1b2c374d5a6f7089abcdef013","region":"us-east-2","campaignId":"cmp_0123456789abcdef0123456789abcdef","from":"news@acme.com","fromName":"Acme News","kind":"marketing","to":["reader@example.net"],"cc":[],"bcc":[],"subject":"Stop: [redacted]","status":"sent","providerId":"010f019ad0e1-example2","simulated":false,"attemptStartedAt":"2026-11-29 14:31:00+00","errorCode":null,"suppressionReason":null,"scheduled":false,"scheduledAt":null,"createdAt":"2026-11-29 14:30:59.9+00","updatedAt":"2026-11-29 14:31:01.25+00"}"#
            )
        );
        for manager in [key(&["manage"], &[]), key(&["manage"], &["acme.com"])] {
            let stored = answer(&manager, Ok(Some(row.clone())), false).unwrap();
            assert!(stored.contains(&row.subject));
        }
    }

    #[test]
    fn the_permission_is_judged_before_the_email() {
        let sender = key(&["send"], &[]);
        for found in [
            Ok(None),
            Ok(Some(transactional())),
            Err(Failure::internal()),
        ] {
            assert_eq!(answer(&sender, found, false).unwrap_err().status, 403);
        }
        let missing = answer(&key(&["read"], &[]), Ok(None), false).unwrap_err();
        assert_eq!(
            missing,
            Failure::new(StatusCode::NOT_FOUND, "NOT_FOUND", "Email was not found.")
        );
        let unreadable = answer(&key(&["read"], &[]), Err(Failure::internal()), false);
        assert_eq!(unreadable, Err(Failure::internal()));
        let id = crate::respond::RequestId::from_u128(0x6f1c_0d7e_8a9b_4c2d_8e3f_4051_6273_8495);
        assert_eq!(
            missing.body(&id),
            r#"{"error":{"code":"NOT_FOUND","message":"Email was not found.","requestId":"req_6f1c0d7e8a9b4c2d8e3f405162738495","retryable":false}}"#
        );
    }

    #[test]
    fn a_scheduled_email_reads_queued() {
        let row = MailRow {
            status: "scheduled".into(),
            scheduled_at: Some("2026-12-01 10:00:00+00".into()),
            ..transactional()
        };
        let body = view(&row, true, false).unwrap();
        assert!(body.contains(r#""status":"queued","#));
        assert!(body.contains(r#""scheduled":true,"scheduledAt":"2026-12-01 10:00:00+00","#));
        // Mail waiting to be retried has a time too, and is not scheduled.
        let retried = MailRow {
            status: "queued".into(),
            ..row
        };
        let body = view(&retried, true, false).unwrap();
        assert!(body.contains(r#""scheduled":false,"scheduledAt":"2026-12-01 10:00:00+00","#));
    }

    #[test]
    fn rows_outside_the_schema_are_failures() {
        for status in STATUSES {
            let row = MailRow {
                status: status.into(),
                ..transactional()
            };
            assert!(view(&row, true, false).is_some(), "{status}");
        }
        let wrong = |change: fn(&mut MailRow)| {
            let mut row = transactional();
            change(&mut row);
            assert_eq!(
                answer(&key(&["manage"], &[]), Ok(Some(row)), false),
                Err(Failure::internal())
            );
        };
        wrong(|row| row.status = "lost".into());
        wrong(|row| row.status = String::new());
        wrong(|row| row.kind = None);
        wrong(|row| row.kind = Some("other".into()));
        wrong(|row| row.to = json!(["a@b.co", 1]));
        wrong(|row| row.cc = json!([null]));
        wrong(|row| row.bcc = json!({}));
        wrong(|row| row.to = json!("a@b.co"));
        wrong(|row| row.to = Value::Null);
    }

    #[test]
    fn strings_are_escaped_as_json_stringify_escapes_them() {
        let row = MailRow {
            subject: "\"\\/\u{8}\u{c}\n\r\t\u{1}\u{1f}\u{7f}\u{2028}é😀".into(),
            ..transactional()
        };
        let body = view(&row, true, false).unwrap();
        assert!(
            body.contains(
                "\"subject\":\"\\\"\\\\/\\b\\f\\n\\r\\t\\u0001\\u001f\u{7f}\u{2028}é😀\""
            )
        );
    }

    #[test]
    fn capabilities_are_redacted_as_the_pattern_matches_them() {
        let hex = "0123456789abcdef".repeat(4);
        let (u, fwd) = (format!("u_{hex}"), format!("fwd_{hex}"));
        let mac = "AZaz09_-".repeat(6)[..43].to_owned();
        let con = format!("con_{}.{mac}", &hex[..32]);
        let link = format!("{}.{mac}", "AZaz09_-".repeat(3));
        for (text, expected) in [
            (String::new(), String::new()),
            ("Your réceipt 😀".into(), "Your réceipt 😀".into()),
            (u.clone(), "[redacted]".into()),
            (
                format!("a {u} b {fwd} c {con}."),
                "a [redacted] b [redacted] c [redacted].".into(),
            ),
            (format!("é{u}é😀{fwd}é"), "é[redacted]é😀[redacted]é".into()),
            (format!("{u}{u}"), "[redacted][redacted]".into()),
            // Not anchored.
            (format!("xu_{hex}"), "x[redacted]".into()),
            (format!("u_{hex}0"), "[redacted]0".into()),
            (format!("u_u_{hex}"), "u_[redacted]".into()),
            // Case-sensitive, and whole.
            (format!("U_{hex}"), format!("U_{hex}")),
            (
                format!("u_{}", hex.to_uppercase()),
                format!("u_{}", hex.to_uppercase()),
            ),
            (format!("u_{}", &hex[1..]), format!("u_{}", &hex[1..])),
            (format!("fwd-{hex}"), format!("fwd-{hex}")),
            (con[..con.len() - 1].into(), con[..con.len() - 1].into()),
            (con.replace('.', ":"), con.replace('.', ":")),
            // A sign-in link's value, only after link= as a word of its own.
            (format!("link={link}"), "link=[redacted]".into()),
            (
                format!("a?x=1&link={link}&y"),
                "a?x=1&link=[redacted]&y".into(),
            ),
            (format!("élink={link}"), "élink=[redacted]".into()),
            (format!("xlink={link}"), format!("xlink={link}")),
            (format!("_link={link}"), format!("_link={link}")),
            (format!("9link={link}"), format!("9link={link}")),
            (format!("Link={link}"), format!("Link={link}")),
            (format!("link= {link}"), format!("link= {link}")),
            (link.clone(), link.clone()),
            (format!("link={link}Z"), "link=[redacted]Z".into()),
            (format!("link=x{link}"), format!("link=x{link}")),
            // The lookbehind sees what an earlier match took.
            (
                format!("con_{}.{}-link={link}", &hex[..32], &mac[..38]),
                "[redacted]=[redacted]".into(),
            ),
        ] {
            assert_eq!(redact(&text), expected, "{text}");
        }
    }
}
