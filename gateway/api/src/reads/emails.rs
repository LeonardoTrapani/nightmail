//! R1 single-round-trip read handlers for Emails & Attachments:
//! - `GET /v1/emails` (`listEmails`)
//! - `GET /v1/emails/{id}/events` (`listEmailEvents`)
//! - `GET /v1/attachments/{id}` (`getAttachment`)
//!
//! Each is api/src/sending/routes.ts's handler in one statement: the key, its charge and what it may read.

use std::collections::HashMap;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_postgres::types::{Json, ToSql, Type};

use crate::auth::{self, KeyRow};
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::{MailRow, Read, view};
use crate::reads::{
    BoundPageQuery, EmailListQuery, PAGE_MAX_BYTES, build_bounded_page_json, email_page_binding,
    email_page_binding_prefix, encode_bound_cursor, invalid_cursor, not_found, page_json,
    redact_data, run, valid_event_data, with_read_limit, without_verdict,
};
use crate::respond::{Details, Failure, SENT_MAIL_READ};

/// api/src/sending/schemas.ts READ_LIMIT.emails: the seconds listEmails' statement may run.
const EMAILS_READ_SECONDS: u32 = 5;
/// api/src/sending/attachment-limits.ts ATTACHMENT_CAPS.attachmentBytes: one email's files together, decoded.
const MAX_ATTACHMENT_BYTES: i64 = 25 * 1024 * 1024;
/// api/src/sending/attachment-limits.ts ATTACHMENT_LIMITS_TEXT.
const ATTACHMENT_LIMITS_TEXT: &str = "One file is at most 8 MiB decoded when sent as base64 in JSON (POST /v1/attachments), or 25 MiB as raw bytes (POST /v1/attachments/upload, with the name URI-encoded in X-Nightmail-Filename and the type in Content-Type). One email carries at most 100 files and 25 MiB of them together, decoded. A workspace keeps at most 100 GiB of uploaded files. For anything larger, link to the file from the email.";

/// $4 the limit, $5 and $6 the cursor's time and ID, $7 campaignId, $8 status, $9 kind, $10 the binding's canonical
/// JSON up to the workspace ID (reads/mod.rs email_page_binding_prefix), $11 the cursor's binding.
const LIST_EMAILS_PARAMS: &[Type] = auth_params!(
    Type::INT8,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT
);

/// listEmails: mailWhere and the filters, newest first, one row past the limit, cut where the rows' recipients and
/// subjects pass PAGE_MAX_BYTES. A cursor bound to other filters reads nothing (the answer is INVALID_CURSOR).
static LIST_EMAILS: Statement = read_statement!(
    "read_list_emails",
    LIST_EMAILS_PARAMS,
    r#"WITH candidate AS (
  SELECT (e.campaign_id IS NULL AND e.snapshot->'untrustedContent' IS DISTINCT FROM 'false'::jsonb) AS untrusted_content,
    e.id, e.region, e.campaign_id, e.from_address, e.snapshot->>'fromName' AS own_from_name, e.review_id, e.workspace_id,
    e.snapshot->>'kind' AS kind, e.to_addresses, e.cc_addresses, e.bcc_addresses, e.subject, e.status, e.provider_id,
    e.simulated, e.attempt_started_at, e.error_code, e.suppression_reason, e.scheduled_at, e.created_at AS created_at_ts,
    e.updated_at, e.sender_id AS email_sender_id,
    (octet_length(e.to_addresses::text) + octet_length(e.cc_addresses::text) + octet_length(e.bcc_addresses::text) + octet_length(e.subject) + 512) AS row_bytes
  FROM sending_emails e
  WHERE "#,
    auth_ok!(),
    "\n    AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')\n    AND ",
    mail_where!("e"),
    r#"
    AND ($5::text IS NULL OR substr(encode(sha256(convert_to($10::text || to_json(credential.workspace_id)::text || '}', 'UTF8')), 'hex'), 1, 24) = $11::text)
    AND ($5::text IS NULL OR (e.created_at, e.id) < ($5::timestamptz, $6::text))
    AND ($7::text IS NULL OR e.campaign_id = $7::text)
    AND ($8::text IS NULL OR CASE WHEN $8::text = 'queued' THEN e.status IN ('queued', 'scheduled') ELSE e.status = $8::text END)
    AND ($9::text IS NULL OR e.snapshot->>'kind' = $9::text)
  ORDER BY e.created_at DESC, e.id DESC LIMIT ($4::bigint + 1)
), sized AS (
  SELECT c.*, row_number() OVER (ORDER BY c.created_at_ts DESC, c.id DESC) AS rn,
    sum(c.row_bytes) OVER (ORDER BY c.created_at_ts DESC, c.id DESC ROWS UNBOUNDED PRECEDING) AS cum_bytes
  FROM candidate c
), page AS (
  SELECT s.* FROM sized s WHERE s.rn = 1 OR s.cum_bytes <= 524288
), reviewed AS MATERIALIZED (
  SELECT cr.id, cr.workspace_id, cr.draft->>'fromName' AS from_name FROM sending_campaign_reviews cr
  WHERE (cr.id, cr.workspace_id) IN (SELECT DISTINCT p.review_id, p.workspace_id FROM page p WHERE p.own_from_name IS NULL AND p.review_id IS NOT NULL)
)
SELECT (SELECT count(*)::int FROM candidate) AS candidate_count,
  coalesce((SELECT jsonb_agg(jsonb_build_object(
      'untrustedContent', p.untrusted_content, 'id', p.id, 'region', p.region, 'campaignId', p.campaign_id,
      'from', p.from_address, 'fromName', coalesce(p.own_from_name, r.from_name), 'kind', p.kind,
      'to', p.to_addresses, 'cc', p.cc_addresses, 'bcc', p.bcc_addresses, 'subject', p.subject, 'status', p.status,
      'providerId', p.provider_id, 'simulated', p.simulated, 'attemptStartedAt', p.attempt_started_at::text,
      'errorCode', p.error_code, 'suppressionReason', p.suppression_reason, 'scheduledAt', p.scheduled_at::text,
      'createdAt', p.created_at_ts::text, 'updatedAt', p.updated_at::text, 'senderId', p.email_sender_id) ORDER BY p.rn)
    FROM page p LEFT JOIN reviewed r ON r.id = p.review_id AND r.workspace_id = p.workspace_id), '[]'::jsonb) AS items"#
);

/// $4 the email's ID, $5 the limit, $6 and $7 the cursor's time and ID.
const LIST_EMAIL_EVENTS_PARAMS: &[Type] =
    auth_params!(Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT);

/// listEmailEvents: findEmail (mailWhere), then the email's events oldest first, one past the limit. No email, no
/// events read.
static LIST_EMAIL_EVENTS: Statement = read_statement!(
    "read_list_email_events",
    LIST_EMAIL_EVENTS_PARAMS,
    "WITH parent AS MATERIALIZED (\n  SELECT 1 AS ok FROM sending_emails e\n  WHERE ",
    auth_ok!(),
    "\n    AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')\n    AND ",
    mail_where!("e"),
    r#" AND e.id = $4::text
  LIMIT 1
)
SELECT EXISTS (SELECT 1 FROM parent) AS parent_found,
  coalesce((SELECT jsonb_agg(t.obj ORDER BY t.rn) FROM (
    SELECT row_number() OVER (ORDER BY ev.created_at ASC, ev.id ASC) AS rn,
      jsonb_build_object('id', ev.id, 'emailId', ev.email_id, 'type', ev.type, 'providerId', ev.provider_id,
        'simulated', ev.simulated, 'createdAt', ev.created_at::text, 'data', ev.data) AS obj
    FROM parent, sending_email_events ev
    WHERE ev.workspace_id = credential.workspace_id AND ev.email_id = $4::text
      AND ($6::text IS NULL OR (ev.created_at, ev.id) > ($6::timestamptz, $7::text))
    ORDER BY ev.created_at ASC, ev.id ASC LIMIT ($5::bigint + 1)
  ) t), '[]'::jsonb) AS items"#
);

/// $4 the attachment's ID.
const GET_ATTACHMENT_PARAMS: &[Type] = auth_params!(Type::TEXT);

/// getAttachment: attachmentRows' one row (scope and scopedAttachment), without what stores it or who uploaded it.
static GET_ATTACHMENT: Statement = read_statement!(
    "read_get_attachment",
    GET_ATTACHMENT_PARAMS,
    r#"SELECT jsonb_build_object('id', a.id, 'filename', a.filename, 'contentType', a.content_type, 'size', a.size,
    'disposition', a.disposition, 'contentId', a.content_id, 'createdAt', a.created_at::text) AS item
FROM sending_attachments a
WHERE "#,
    auth_ok!(),
    "\n  AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')\n  AND a.workspace_id = credential.workspace_id AND a.id = $4::text\n  AND ",
    scoped_attachment!("a"),
    "\nLIMIT 1"
);

static STATEMENTS: [&Statement; 3] = [&LIST_EMAILS, &LIST_EMAIL_EVENTS, &GET_ATTACHMENT];

pub(crate) fn statements() -> &'static [&'static Statement] {
    &STATEMENTS
}

pub(crate) async fn list_emails(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &EmailListQuery,
) -> Read {
    let prefix = email_page_binding_prefix(
        query.campaign_id.as_deref(),
        query.kind.as_deref(),
        query.status.as_deref(),
    );
    let cursor = query.cursor.as_ref();
    let cursor_at = cursor.map(|cursor| cursor.at.as_str());
    let cursor_id = cursor.map(|cursor| cursor.id.as_str());
    let cursor_binding = cursor.map(|cursor| cursor.binding.as_str());
    let extra: [&(dyn ToSql + Sync); 8] = [
        &query.limit,
        &cursor_at,
        &cursor_id,
        &query.campaign_id,
        &query.status,
        &query.kind,
        &prefix,
        &cursor_binding,
    ];
    let read = run(db, settings, key_hash, &LIST_EMAILS, &extra, |key, row| {
        let binding = page_binding(key, query, &prefix)?;
        let candidates = column::<Option<i32>>(row, "candidate_count")?.unwrap_or(0);
        let listed = column::<Option<Json<Vec<ListedEmail>>>>(row, "items")?
            .map_or_else(Vec::new, |Json(listed)| listed);
        let senders = settings.senders;
        email_page(key, senders, query.limit, &binding, candidates, listed)
    })
    .await;
    with_read_limit(read, EMAILS_READ_SECONDS)
}

pub(crate) async fn list_email_events(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    query: &BoundPageQuery,
) -> Read {
    let cursor = query.cursor.as_ref();
    let cursor_at = cursor.map(|cursor| cursor.at.as_str());
    let cursor_id = cursor.map(|cursor| cursor.id.as_str());
    let extra: [&(dyn ToSql + Sync); 4] = [&id, &query.limit, &cursor_at, &cursor_id];
    let statement = &LIST_EMAIL_EVENTS;
    run(db, settings, key_hash, statement, &extra, |key, row| {
        auth::require_read(key, &SENT_MAIL_READ)?;
        if !column::<Option<bool>>(row, "parent_found")?.unwrap_or(false) {
            return Err(not_found("Email"));
        }
        let events = column::<Option<Json<Vec<Event>>>>(row, "items")?
            .map_or_else(Vec::new, |Json(events)| events);
        event_page(key.manages(), id, query.limit, events)
    })
    .await
}

pub(crate) async fn get_attachment(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    let extra: [&(dyn ToSql + Sync); 1] = [&id];
    run(
        db,
        settings,
        key_hash,
        &GET_ATTACHMENT,
        &extra,
        |key, row| {
            auth::require_read(key, &SENT_MAIL_READ)?;
            let found = column::<Option<Json<Attachment>>>(row, "item")?;
            attachment_view(id, found.map(|Json(attachment)| attachment))
        },
    )
    .await
}

/// One email of the page as the statement builds it: api/src/campaigns/views.ts emailColumns, times as Postgres
/// wrote them.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListedEmail {
    untrusted_content: bool,
    id: String,
    region: String,
    campaign_id: Option<String>,
    from: String,
    from_name: Option<String>,
    kind: Option<String>,
    to: Value,
    cc: Value,
    bcc: Value,
    subject: String,
    status: String,
    provider_id: Option<String>,
    simulated: bool,
    attempt_started_at: Option<String>,
    error_code: Option<String>,
    suppression_reason: Option<String>,
    scheduled_at: Option<String>,
    created_at: String,
    updated_at: String,
    sender_id: Option<String>,
}

impl From<ListedEmail> for MailRow {
    fn from(listed: ListedEmail) -> Self {
        Self {
            untrusted_content: listed.untrusted_content,
            id: listed.id,
            region: listed.region,
            campaign_id: listed.campaign_id,
            from: listed.from,
            from_name: listed.from_name,
            kind: listed.kind,
            to: listed.to,
            cc: listed.cc,
            bcc: listed.bcc,
            subject: listed.subject,
            status: listed.status,
            provider_id: listed.provider_id,
            simulated: listed.simulated,
            attempt_started_at: listed.attempt_started_at,
            error_code: listed.error_code,
            suppression_reason: listed.suppression_reason,
            scheduled_at: listed.scheduled_at,
            created_at: listed.created_at,
            updated_at: listed.updated_at,
            sender_id: listed.sender_id,
        }
    }
}

/// What listEmails judges before it reads: the permission (actor), then that a cursor was made for these filters
/// (pageBinding and readCursor). The binding, for the next cursor.
fn page_binding(key: &KeyRow, query: &EmailListQuery, prefix: &str) -> Result<String, Failure> {
    auth::require_read(key, &SENT_MAIL_READ)?;
    let binding = email_page_binding(prefix, &key.workspace_id).ok_or_else(Failure::internal)?;
    match &query.cursor {
        Some(cursor) if cursor.binding != binding => Err(invalid_cursor(
            "Use the returned cursor with the same filters.",
        )),
        _ => Ok(binding),
    }
}

/// listEmails' page: at most `limit` emails as emailView writes them (listedSubject for a key without manage), cut to
/// PAGE_MAX_BYTES, and a cursor after the last one written when the statement found more or the page was cut.
fn email_page(
    key: &KeyRow,
    senders: bool,
    limit: i64,
    binding: &str,
    candidates: i32,
    mut listed: Vec<ListedEmail>,
) -> Result<String, Failure> {
    listed.truncate(usize::try_from(limit).unwrap_or(0));
    let manages = key.manages();
    let mut items = Vec::with_capacity(listed.len());
    let mut created = HashMap::with_capacity(listed.len());
    for email in listed {
        let row = MailRow::from(email);
        let item = view(&row, manages, senders).ok_or_else(Failure::internal)?;
        created.insert(row.id.clone(), row.created_at);
        items.push((row.id, item));
    }
    let more = usize::try_from(candidates.max(0)).unwrap_or(0) > items.len();
    build_bounded_page_json(&items, more, PAGE_MAX_BYTES, |last| {
        encode_bound_cursor(created.get(last)?, last, binding)
    })
    .ok_or_else(Failure::internal)
}

/// api/src/sending/schemas.ts Event, read from the statement and written in the schema's order.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    id: String,
    email_id: String,
    #[serde(rename = "type")]
    kind: String,
    provider_id: Option<String>,
    simulated: bool,
    created_at: String,
    data: Value,
}

/// listEmailEvents' page: visibleEmailEvent for each of the first `limit` events (capabilities redacted for a key
/// without manage, never the content screen's verdict), and nextCursor after the last when one more was read.
fn event_page(
    manages: bool,
    email_id: &str,
    limit: i64,
    mut events: Vec<Event>,
) -> Result<String, Failure> {
    let limit = usize::try_from(limit).unwrap_or(0);
    let last = limit.checked_sub(1).and_then(|at| events.get(at));
    let next = match last {
        Some(last) if events.len() > limit => {
            let binding = format!("email-events:{email_id}");
            let cursor = encode_bound_cursor(&last.created_at, &last.id, &binding);
            Some(cursor.ok_or_else(Failure::internal)?)
        }
        _ => None,
    };
    events.truncate(limit);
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

/// api/src/sending/schemas.ts AttachmentInfo, read from the statement and written in the schema's order.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Attachment {
    id: String,
    filename: String,
    content_type: String,
    size: i64,
    disposition: String,
    content_id: Option<String>,
    created_at: String,
}

/// getAttachment's answer: api/src/sending/mime.ts validateAttachmentRows for the one ID (a file that is missing, or
/// larger than an email carries), then AttachmentInfo.
fn attachment_view(id: &str, found: Option<Attachment>) -> Result<String, Failure> {
    let Some(attachment) = found else {
        return Err(attachment_not_found(id));
    };
    if attachment.size > MAX_ATTACHMENT_BYTES {
        return Err(attachment_too_large(&attachment).unwrap_or_else(Failure::internal));
    }
    if !matches!(attachment.disposition.as_str(), "attachment" | "inline") {
        return Err(Failure::internal());
    }
    serde_json::to_string(&attachment).map_err(|_| Failure::internal())
}

/// mime.ts attachmentProblems and attachmentRefusal for a file that is not there, or not this key's to read.
fn attachment_not_found(id: &str) -> Failure {
    let line = format!(
        "attachments.0: {id} was not found in this workspace: upload the file (POST /v1/attachments, or /v1/attachments/upload for raw bytes) and list the id it returns"
    );
    let message = format!("{line}.");
    let mut failure = Failure::new(StatusCode::NOT_FOUND, "ATTACHMENT_NOT_FOUND", message);
    failure.field = Some("attachments.0");
    failure.details = Some(Box::new(Details::Json(json!([{
        "attachment": 0,
        "id": id,
        "code": "ATTACHMENT_NOT_FOUND",
        "message": line,
    }]))));
    failure
}

/// mime.ts attachmentProblems and attachmentRefusal for a file larger than one email carries. Nothing if its name
/// cannot be written.
fn attachment_too_large(attachment: &Attachment) -> Option<Failure> {
    let size = size_text(attachment.size);
    let name = if attachment.filename.is_empty() {
        String::new()
    } else {
        format!(" {}", quoted(&attachment.filename)?)
    };
    let line = format!(
        "attachments: the files are {size} together, decoded (attachments.0{name} {size}), and one email carries at most 25 MiB: send fewer or smaller files, split them across emails, or link to large files from the email"
    );
    let message = format!("{line}. {ATTACHMENT_LIMITS_TEXT}");
    let mut failure = Failure::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "ATTACHMENT_LIMIT_EXCEEDED",
        message,
    );
    failure.field = Some("attachments");
    failure.details = Some(Box::new(Details::Json(json!([{
        "code": "ATTACHMENT_LIMIT_EXCEEDED",
        "message": line,
    }]))));
    Some(failure)
}

/// api/src/sending/outbound-content.ts sizeText. `(bytes / unit).toFixed(1)` rounds a half up, where `{:.1}` rounds
/// it to even: the tenths are counted in whole numbers.
fn size_text(bytes: i64) -> String {
    const KIB: i128 = 1024;
    const MIB: i128 = 1024 * 1024;
    let wide = i128::from(bytes);
    if wide < KIB {
        let plural = if bytes == 1 { "" } else { "s" };
        return format!("{bytes} byte{plural}");
    }
    let (unit, name) = if wide < MIB {
        (KIB, "KiB")
    } else {
        (MIB, "MiB")
    };
    let tenths = (wide * 20 + unit) / (unit * 2);
    let (whole, tenth) = (tenths / 10, tenths % 10);
    format!("{whole}.{tenth} {name} ({} bytes)", grouped(bytes))
}

/// `toLocaleString('en-US')` of a whole number: its digits in groups of three.
fn grouped(number: i64) -> String {
    let digits = number.unsigned_abs().to_string();
    let mut text = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if number < 0 {
        text.push('-');
    }
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// api/src/sending/outbound-content.ts quoted: JSON.stringify of the text, cut to its first 77 UTF-16 code units and
/// an ellipsis when it has more than 80. A pair the cut divides leaves its first half, which JSON.stringify escapes.
fn quoted(text: &str) -> Option<String> {
    if text.encode_utf16().count() <= 80 {
        return serde_json::to_string(text).ok();
    }
    let mut kept = String::new();
    let mut units = 0;
    let mut divided = None;
    for character in text.chars() {
        let width = character.len_utf16();
        if units + width > 77 {
            if units < 77 {
                divided = character.encode_utf16(&mut [0; 2]).first().copied();
            }
            break;
        }
        kept.push(character);
        units += width;
    }
    let mut quoted = serde_json::to_string(&kept).ok()?;
    quoted.pop();
    if let Some(half) = divided {
        quoted.push_str(&format!("\\u{half:04x}"));
    }
    quoted.push_str("…\"");
    Some(quoted)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::auth::tests::key;
    use crate::emails::tests::TRANSACTIONAL;
    use crate::reads::{BoundCursor, decode_bound_cursor};
    use crate::respond::RequestId;

    const EMPTY: &str = r#"{"data":[],"nextCursor":null}"#;

    /// Every `$n` a statement names.
    fn placeholders(sql: &str) -> BTreeSet<usize> {
        let mut found = BTreeSet::new();
        let mut rest = sql;
        while let Some(at) = rest.find('$') {
            rest = &rest[at + 1..];
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if let Ok(number) = rest[..digits].parse() {
                found.insert(number);
            }
        }
        found
    }

    /// A refusal's error, as the answer carries it.
    fn error(failure: &Failure) -> Value {
        let body = failure.body(&RequestId::from_u128(0));
        let mut body: Value = serde_json::from_str(&body).unwrap();
        body["error"].take()
    }

    /// Worked example A of crate::emails, as the statement's jsonb has it.
    fn listed(id: &str, created_at: &str) -> Value {
        json!({
            "untrustedContent": false,
            "id": id,
            "region": "us-east-2",
            "campaignId": null,
            "from": "hello@acme.com",
            "fromName": "Acme",
            "kind": "transactional",
            "to": ["reader@example.net"],
            "cc": [],
            "bcc": [],
            "subject": "Your receipt",
            "status": "delivered",
            "providerId": "010f019ad0e1-example",
            "simulated": false,
            "attemptStartedAt": "2026-11-29 14:30:00.5+00",
            "errorCode": null,
            "suppressionReason": null,
            "scheduledAt": null,
            "createdAt": created_at,
            "updatedAt": "2026-11-29 14:30:02.001+00",
            "senderId": null,
        })
    }

    fn emails(rows: Vec<Value>) -> Vec<ListedEmail> {
        serde_json::from_value(Value::Array(rows)).unwrap()
    }

    fn query(cursor: Option<BoundCursor>) -> EmailListQuery {
        EmailListQuery {
            cursor,
            limit: 25,
            campaign_id: None,
            status: Some("queued".into()),
            kind: None,
        }
    }

    fn event(id: &str, created_at: &str, data: Value) -> Value {
        json!({
            "id": id,
            "emailId": "em_1",
            "type": "bounced",
            "providerId": null,
            "simulated": false,
            "createdAt": created_at,
            "data": data,
        })
    }

    fn events(rows: Vec<Value>) -> Vec<Event> {
        serde_json::from_value(Value::Array(rows)).unwrap()
    }

    fn attachment(size: i64, filename: &str, disposition: &str) -> Attachment {
        let stored = json!({
            "id": "att_1",
            "filename": filename,
            "contentType": "application/pdf",
            "size": size,
            "disposition": disposition,
            "contentId": null,
            "createdAt": "2026-11-29 14:30:00.123456+00",
        });
        serde_json::from_value(stored).unwrap()
    }

    /// The IDs of a page's rows and its cursor, read back.
    fn page_of(page: &str) -> (Vec<String>, Option<BoundCursor>) {
        let page: Value = serde_json::from_str(page).unwrap();
        let rows = page["data"].as_array().unwrap().iter();
        let ids = rows.map(|row| row["id"].as_str().unwrap().to_owned());
        let next = page["nextCursor"].as_str();
        (
            ids.collect(),
            next.map(|cursor| decode_bound_cursor(cursor).unwrap()),
        )
    }

    #[test]
    fn every_statement_is_registered_and_names_exactly_its_parameters() {
        let all = statements();
        let names: Vec<_> = all.iter().map(|statement| statement.name).collect();
        assert_eq!(
            names,
            [
                "read_list_emails",
                "read_list_email_events",
                "read_get_attachment"
            ]
        );
        let counts: Vec<_> = all.iter().map(|statement| statement.params.len()).collect();
        assert_eq!(counts, [11, 7, 4]);
        let may_read = "credential.permissions ? 'manage' OR credential.permissions ? 'read'";
        for statement in all {
            let name = statement.name;
            let declared: BTreeSet<usize> = (1..=statement.params.len()).collect();
            assert_eq!(placeholders(statement.sql), declared, "{name}");
            // Only the shared head names touched.
            assert_eq!(statement.sql.matches("touched").count(), 1, "{name}");
            // Nothing is read for a key that is refused, or that is not this server's to answer.
            let (_, payload) = statement.sql.split_once("LEFT JOIN LATERAL (").unwrap();
            assert!(payload.contains(auth_ok!()), "{name}");
            assert!(payload.contains(may_read), "{name}");
            assert!(payload.ends_with("\n) payload ON true"), "{name}");
        }

        let emails = LIST_EMAILS.sql;
        assert!(emails.contains(mail_where!("e")));
        assert!(emails.contains(&format!("cum_bytes <= {PAGE_MAX_BYTES}")));
        assert!(emails.contains("(e.created_at, e.id) < ($5::timestamptz, $6::text)"));
        assert!(emails.contains("ORDER BY e.created_at DESC, e.id DESC LIMIT ($4::bigint + 1)"));
        let events = LIST_EMAIL_EVENTS.sql;
        assert!(events.contains(mail_where!("e")));
        assert!(events.contains("ev.workspace_id = credential.workspace_id"));
        assert!(events.contains("(ev.created_at, ev.id) > ($6::timestamptz, $7::text)"));
        assert!(events.contains("ORDER BY ev.created_at ASC, ev.id ASC LIMIT ($5::bigint + 1)"));
        assert!(!events.contains("external_id"));
        let attachment = GET_ATTACHMENT.sql;
        assert!(attachment.contains(scoped_attachment!("a")));
        assert!(
            attachment.contains("a.workspace_id = credential.workspace_id AND a.id = $4::text")
        );
        assert!(!attachment.contains("storage_key") && !attachment.contains("checksum"));
    }

    #[test]
    fn the_permission_is_judged_before_the_cursor() {
        let reader = key(&["read"], &[]);
        let prefix = email_page_binding_prefix(None, None, Some("queued"));
        let binding = email_page_binding(&prefix, &reader.workspace_id).unwrap();
        assert_eq!(binding.len(), 24);
        let cursor = |binding: &str| {
            Some(BoundCursor {
                at: "2026-11-29T14:30:00.123456+00:00".into(),
                id: "em_1".into(),
                binding: binding.into(),
            })
        };
        let first = page_binding(&reader, &query(None), &prefix);
        assert_eq!(first, Ok(binding.clone()));
        let same = query(cursor(&binding));
        assert_eq!(page_binding(&reader, &same, &prefix), Ok(binding.clone()));

        // A cursor of other filters, of another workspace, or of neither.
        let unfiltered = email_page_binding_prefix(None, None, None);
        let other = email_page_binding(&unfiltered, &reader.workspace_id).unwrap();
        let elsewhere = email_page_binding(&prefix, "ws_1").unwrap();
        for foreign in [other, elsewhere, "0".repeat(24)] {
            assert_ne!(foreign, binding);
            let asked = query(cursor(&foreign));
            let refused = page_binding(&reader, &asked, &prefix).unwrap_err();
            assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(
                error(&refused),
                json!({
                    "code": "INVALID_CURSOR",
                    "message": "Use the returned cursor with the same filters.",
                    "requestId": "req_00000000000000000000000000000000",
                    "retryable": false,
                    "field": "cursor",
                })
            );
        }

        let sender = key(&["send"], &[]);
        for asked in [query(None), same, query(cursor(&"0".repeat(24)))] {
            let refused = page_binding(&sender, &asked, &prefix).unwrap_err();
            assert_eq!(refused.status, StatusCode::FORBIDDEN);
            assert_eq!(refused.code, "PERMISSION_DENIED");
            assert_eq!(refused.required, Some(&SENT_MAIL_READ));
        }
    }

    #[test]
    fn a_page_of_emails_is_written_as_get_email_writes_each() {
        let manager = key(&["manage"], &[]);
        let id = "em_019ad0e1b2c374d5a6f7089abcdef012";
        let one = || emails(vec![listed(id, "2026-11-29 14:30:00.123456+00")]);
        let page = email_page(&manager, false, 25, "b", 1, one()).unwrap();
        assert_eq!(
            page,
            format!(r#"{{"data":[{TRANSACTIONAL}],"nextCursor":null}}"#)
        );

        // Senders on: the workspace itself is null.
        let page = email_page(&manager, true, 25, "b", 1, one()).unwrap();
        assert!(page.contains(r#""updatedAt":"2026-11-29 14:30:02.001+00","senderId":null}"#));

        let none = email_page(&manager, false, 25, "b", 0, Vec::new());
        assert_eq!(none.as_deref(), Ok(EMPTY));
        // The count is whatever Postgres said: never below nothing.
        let none = email_page(&manager, false, 25, "b", -1, Vec::new());
        assert_eq!(none.as_deref(), Ok(EMPTY));
    }

    #[test]
    fn a_page_of_emails_stops_at_the_limit_with_a_cursor_after_its_last() {
        let manager = key(&["manage"], &[]);
        let rows = || {
            emails(vec![
                listed("em_3", "2026-11-29 14:30:03+00"),
                listed("em_2", "2026-11-29 14:30:02.123456+00"),
                listed("em_1", "2026-11-29 14:30:01.5+00"),
            ])
        };
        let binding = "0123456789abcdef01234567";

        // One past the limit was read: the page is the limit, and more follow.
        let page = email_page(&manager, false, 2, binding, 3, rows()).unwrap();
        let (ids, next) = page_of(&page);
        assert_eq!(ids, ["em_3", "em_2"]);
        assert_eq!(
            next,
            Some(BoundCursor {
                at: "2026-11-29T14:30:02.123456+00:00".into(),
                id: "em_2".into(),
                binding: binding.into(),
            })
        );
        // The statement cut the page by size: fewer rows than it found.
        let cut = emails(vec![listed("em_3", "2026-11-29 14:30:03+00")]);
        let page = email_page(&manager, false, 25, binding, 3, cut).unwrap();
        let (ids, next) = page_of(&page);
        assert_eq!(ids, ["em_3"]);
        assert_eq!(next.unwrap().at, "2026-11-29T14:30:03+00:00");
        // Everything found fits.
        let page = email_page(&manager, false, 3, binding, 3, rows()).unwrap();
        let (ids, next) = page_of(&page);
        assert_eq!(ids, ["em_3", "em_2", "em_1"]);
        assert_eq!(next, None);
    }

    #[test]
    fn listed_emails_keep_get_emails_rules() {
        let token = format!("u_{}", "0123456789abcdef".repeat(4));
        let mut scheduled = listed("em_2", "2026-11-29 14:30:02+00");
        scheduled["status"] = json!("scheduled");
        scheduled["scheduledAt"] = json!("2026-12-01 10:00:00+00");
        scheduled["subject"] = json!(format!("Stop: {token}"));
        scheduled["senderId"] = json!("snd_1");
        let rows = || emails(vec![scheduled.clone()]);

        let read = email_page(&key(&["read"], &[]), true, 25, "b", 1, rows()).unwrap();
        assert!(read.contains(r#""subject":"Stop: [redacted]","status":"queued","#));
        assert!(read.contains(r#""scheduled":true,"scheduledAt":"2026-12-01 10:00:00+00","#));
        assert!(read.contains(r#""senderId":"snd_1"}"#));
        for manager in [key(&["manage"], &[]), key(&["manage"], &["acme.com"])] {
            let managed = email_page(&manager, false, 25, "b", 1, rows()).unwrap();
            assert!(managed.contains(&token));
            assert!(!managed.contains("senderId"));
        }

        // A stored row outside the published schema fails the page.
        let wrong = |change: fn(&mut Value)| {
            let mut row = listed("em_1", "2026-11-29 14:30:01+00");
            change(&mut row);
            let manager = key(&["manage"], &[]);
            let page = email_page(&manager, false, 25, "b", 1, emails(vec![row]));
            assert_eq!(page, Err(Failure::internal()));
        };
        wrong(|row| row["status"] = json!("lost"));
        wrong(|row| row["kind"] = Value::Null);
        wrong(|row| row["kind"] = json!("other"));
        wrong(|row| row["to"] = json!(["a@b.co", 1]));
        wrong(|row| row["bcc"] = json!({}));
        // And one the statement could not have built is not read at all.
        let mut unread = listed("em_1", "2026-11-29 14:30:01+00");
        unread["createdAt"] = Value::Null;
        assert!(serde_json::from_value::<Vec<ListedEmail>>(json!([unread])).is_err());
    }

    #[test]
    fn a_page_of_events_is_oldest_first_with_a_cursor_after_its_last() {
        let rows = || {
            events(vec![
                event("evt_b", "2026-11-29 14:30:01.5+00", json!({})),
                event(
                    "evt_a",
                    "2026-11-29 14:30:02+00",
                    json!({ "bounceType": "Permanent" }),
                ),
                event("evt_c", "2026-11-29 14:30:03+00", json!({})),
            ])
        };
        let page = event_page(true, "em_1", 3, rows()).unwrap();
        assert_eq!(
            page,
            concat!(
                r#"{"data":[{"id":"evt_b","emailId":"em_1","type":"bounced","providerId":null,"simulated":false,"createdAt":"2026-11-29 14:30:01.5+00","data":{}},"#,
                r#"{"id":"evt_a","emailId":"em_1","type":"bounced","providerId":null,"simulated":false,"createdAt":"2026-11-29 14:30:02+00","data":{"bounceType":"Permanent"}},"#,
                r#"{"id":"evt_c","emailId":"em_1","type":"bounced","providerId":null,"simulated":false,"createdAt":"2026-11-29 14:30:03+00","data":{}}],"nextCursor":null}"#
            )
        );

        let (ids, next) = page_of(&event_page(true, "em_1", 2, rows()).unwrap());
        assert_eq!(ids, ["evt_b", "evt_a"]);
        assert_eq!(
            next,
            Some(BoundCursor {
                at: "2026-11-29T14:30:02+00:00".into(),
                id: "evt_a".into(),
                binding: "email-events:em_1".into(),
            })
        );

        let none = event_page(false, "em_1", 25, Vec::new());
        assert_eq!(none.as_deref(), Ok(EMPTY));
    }

    #[test]
    fn event_data_is_redacted_for_readers_and_never_carries_the_verdict() {
        let token = format!("fwd_{}", "0123456789abcdef".repeat(4));
        let stored = || {
            let data = json!({
                "code": "CONTENT_REJECTED_SPAM",
                "screen": { "score": 0.97, "model": "m" },
                "diagnosticCode": format!("smtp; 550 {token}"),
                "links": [format!("https://x.test/{token}")],
            });
            events(vec![event("evt_1", "2026-11-29 14:30:01+00", data)])
        };
        let data = |manages: bool| -> Value {
            let page = event_page(manages, "em_1", 25, stored()).unwrap();
            let mut page: Value = serde_json::from_str(&page).unwrap();
            page["data"][0]["data"].take()
        };
        assert_eq!(
            data(true),
            json!({
                "code": "CONTENT_REJECTED_SPAM",
                "diagnosticCode": format!("smtp; 550 {token}"),
                "links": [format!("https://x.test/{token}")],
            })
        );
        assert_eq!(
            data(false),
            json!({
                "code": "CONTENT_REJECTED_SPAM",
                "diagnosticCode": "smtp; 550 [redacted]",
                "links": ["https://x.test/[redacted]"],
            })
        );

        // Data outside EmailEventData fails the page, whoever reads it; past the limit it is never looked at.
        for wrong in [
            json!({ "bounceType": 5 }),
            json!({ "expirationTime": null }),
            json!([]),
            Value::Null,
        ] {
            let rows = || {
                events(vec![
                    event("evt_1", "2026-11-29 14:30:01+00", json!({})),
                    event("evt_2", "2026-11-29 14:30:02+00", wrong.clone()),
                ])
            };
            for manages in [true, false] {
                let page = event_page(manages, "em_1", 2, rows());
                assert_eq!(page, Err(Failure::internal()), "{wrong}");
                assert!(event_page(manages, "em_1", 1, rows()).is_ok(), "{wrong}");
            }
        }
    }

    #[test]
    fn an_attachment_is_written_without_what_stores_it() {
        let found = attachment(3, "a.pdf", "attachment");
        assert_eq!(
            attachment_view("att_1", Some(found)).as_deref(),
            Ok(
                r#"{"id":"att_1","filename":"a.pdf","contentType":"application/pdf","size":3,"disposition":"attachment","contentId":null,"createdAt":"2026-11-29 14:30:00.123456+00"}"#
            )
        );
        // The largest file an email carries.
        let mut inline = attachment(MAX_ATTACHMENT_BYTES, "logo.png", "inline");
        inline.content_id = Some("logo@acme".into());
        let written = attachment_view("att_1", Some(inline)).unwrap();
        assert!(
            written.contains(r#""size":26214400,"disposition":"inline","contentId":"logo@acme","#)
        );
        // Whatever else a row held is not read, so not answered with.
        let more = json!({
            "id": "att_1", "filename": "a", "contentType": "t/s", "size": 1, "disposition": "inline", "contentId": null,
            "createdAt": "c", "storageKey": "k", "checksum": "s", "uploadedBy": "key_1", "workspaceId": "ws_0",
        });
        let written = attachment_view("att_1", serde_json::from_value(more).unwrap());
        assert_eq!(
            written.as_deref(),
            Ok(
                r#"{"id":"att_1","filename":"a","contentType":"t/s","size":1,"disposition":"inline","contentId":null,"createdAt":"c"}"#
            )
        );
        let other = attachment(3, "a.pdf", "form-data");
        assert_eq!(
            attachment_view("att_1", Some(other)),
            Err(Failure::internal())
        );
    }

    #[test]
    fn a_missing_attachment_is_refused_as_a_send_naming_it_is() {
        let refused = attachment_view("att_1", None).unwrap_err();
        assert_eq!(refused.status, StatusCode::NOT_FOUND);
        let line = "attachments.0: att_1 was not found in this workspace: upload the file (POST /v1/attachments, or /v1/attachments/upload for raw bytes) and list the id it returns";
        assert_eq!(
            error(&refused),
            json!({
                "code": "ATTACHMENT_NOT_FOUND",
                "message": format!("{line}."),
                "requestId": "req_00000000000000000000000000000000",
                "retryable": false,
                "field": "attachments.0",
                "details": [{ "attachment": 0, "id": "att_1", "code": "ATTACHMENT_NOT_FOUND", "message": line }],
            })
        );
    }

    #[test]
    fn an_attachment_larger_than_an_email_carries_is_refused_with_its_size() {
        // 26.25 MiB: toFixed(1) rounds the half up.
        let large = attachment(27_525_120, "big.zip", "attachment");
        let refused = attachment_view("att_1", Some(large)).unwrap_err();
        assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
        let line = r#"attachments: the files are 26.3 MiB (27,525,120 bytes) together, decoded (attachments.0 "big.zip" 26.3 MiB (27,525,120 bytes)), and one email carries at most 25 MiB: send fewer or smaller files, split them across emails, or link to large files from the email"#;
        assert_eq!(
            error(&refused),
            json!({
                "code": "ATTACHMENT_LIMIT_EXCEEDED",
                "message": format!("{line}. {ATTACHMENT_LIMITS_TEXT}"),
                "requestId": "req_00000000000000000000000000000000",
                "retryable": false,
                "field": "attachments",
                "details": [{ "code": "ATTACHMENT_LIMIT_EXCEEDED", "message": line }],
            })
        );
        let message = &refused.message;
        assert!(
            message.contains("URI-encoded in X-Nightmail-Filename and the type in Content-Type")
        );
        assert!(message.ends_with("For anything larger, link to the file from the email."));

        // A file without a name is named by its place alone; one byte past the limit is past it.
        let unnamed = attachment(MAX_ATTACHMENT_BYTES + 1, "", "attachment");
        let unnamed = attachment_view("att_1", Some(unnamed)).unwrap_err();
        assert!(unnamed.message.starts_with(
            "attachments: the files are 25.0 MiB (26,214,401 bytes) together, decoded (attachments.0 25.0 MiB (26,214,401 bytes)), and one email"
        ));
        // The size is judged before the disposition, as validateAttachmentRows runs before AttachmentInfo.parse.
        let both = attachment(MAX_ATTACHMENT_BYTES + 1, "a", "form-data");
        let both = attachment_view("att_1", Some(both)).unwrap_err();
        assert_eq!(both.code, "ATTACHMENT_LIMIT_EXCEEDED");
    }

    #[test]
    fn sizes_read_as_size_text_writes_them() {
        for (bytes, expected) in [
            (0, "0 bytes"),
            (1, "1 byte"),
            (512, "512 bytes"),
            (1023, "1023 bytes"),
            (1024, "1.0 KiB (1,024 bytes)"),
            (9612, "9.4 KiB (9,612 bytes)"),
            (1_048_575, "1024.0 KiB (1,048,575 bytes)"),
            (1_048_576, "1.0 MiB (1,048,576 bytes)"),
            (26_214_401, "25.0 MiB (26,214,401 bytes)"),
            (27_420_262, "26.1 MiB (27,420,262 bytes)"),
            (27_525_120, "26.3 MiB (27,525,120 bytes)"),
            (32_712_345, "31.2 MiB (32,712,345 bytes)"),
            (2_147_483_647, "2048.0 MiB (2,147,483,647 bytes)"),
        ] {
            assert_eq!(size_text(bytes), expected);
        }
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1000), "1,000");
        assert_eq!(grouped(-1_234_567), "-1,234,567");
        assert_eq!(grouped(i64::MIN), "-9,223,372,036,854,775,808");
    }

    #[test]
    fn names_are_quoted_as_json_and_cut_by_utf16_code_units() {
        let a = |count: usize| "a".repeat(count);
        let accents = |count: usize| "é".repeat(count);
        for (text, expected) in [
            ("a.pdf".to_owned(), r#""a.pdf""#.to_owned()),
            (r#"q"\.pdf"#.to_owned(), r#""q\"\\.pdf""#.to_owned()),
            (a(80), format!(r#""{}""#, a(80))),
            (a(81), format!(r#""{}…""#, a(77))),
            // 80 code units in 79 characters.
            (format!("{}😀", a(78)), format!(r#""{}😀""#, a(78))),
            // The cut keeps a whole pair, or divides one and leaves its escaped first half.
            (
                format!("{}😀{}", a(75), a(10)),
                format!(r#""{}😀…""#, a(75)),
            ),
            (
                format!("{}😀{}", a(76), a(10)),
                format!(r#""{}\ud83d…""#, a(76)),
            ),
            (
                format!(r#"q"\{}"#, accents(80)),
                format!(r#""q\"\\{}…""#, accents(74)),
            ),
        ] {
            assert_eq!(quoted(&text), Some(expected), "{text}");
        }
    }
}
