//! Milestone R6b `w4`: sandbox inbox message simulation (`simulateInboxMessage`).
//!
//! `POST /v1/inboxes/{id}/simulate` (`api/src/mailbox/inboxes/routes.ts`, `api/src/mailbox/inboxes/sandbox.ts`):
//! a literal message built from the validated fields, stored through the routine received mail is stored
//! through and marked simulated. Nothing is sent or received: there is no SMTP, DNS, SES or URL fetch, only
//! the PUT of the raw message to the installation's own object storage (`sandboxMailStore`'s `local:` store,
//! which on Node is `S3_BUCKET`).
//!
//! - The reservation, the PUT and the store are three steps as in TypeScript: no transaction is held across
//!   the PUT, and a reservation is not refunded when a later step fails.
//! - TypeScript writes no audit event for a simulated message, so neither does this.
//!
//! All live-send / JevF-screened campaign and mailbox send endpoints remain on TypeScript.
//! Every registered statement uses the `write_w4f_` prefix.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::types::{Json, ToSql, Type};
use uuid::Uuid;

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::outbound;
use crate::reads::webhook_crypto::base64_encode;
use crate::respond::{Failure, RECEIVED_MAIL_WRITE, RECEIVED_MAIL_WRITE_WORKSPACE};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, CampaignsSendsR6bTarget, WriteOk, authenticate,
    finish_write, js_len, js_trim, new_id,
};

/// `restrictedArea` of every `/v1/inboxes` path.
const MAIL_AREA: &str = "Received mail and inboxes need";

/// `api/src/adapters/storage.ts s3Storage`: a request is aborted after 15 seconds.
const PUT_TIMEOUT: Duration = Duration::from_secs(15);

/// `z.string().max(65536)` of `text` and `html`, in UTF-16 code units.
const MAX_BODY_UNITS: usize = 65_536;

/// `mimeIndex`'s bounds: the parts of one message, how deep they nest, and a part's header bytes.
const MIME_NODES: usize = 200;
const MIME_DEPTH: usize = 16;
const MIME_HEADER_BYTES: usize = 65_536;

/// Prepared `campaigns_sends_r6b` write command.
#[derive(Debug)]
pub(crate) enum Command {
    SimulateInboxMessage {
        id: String,
        from: String,
        subject: String,
        text: String,
        html: Option<String>,
    },
}

/// simulateInbox's reservation: `$1` the workspace, `$2` the inbox. One statement locks the sandbox inbox's
/// state, charges the workspace's daily budget and counts the message. No row is anything but a live sandbox
/// inbox of this workspace; a row with `ok = false` is one at either limit.
static RESERVE: Statement = Statement::write(
    "write_w4f_simulate_reserve",
    &[Type::TEXT, Type::TEXT],
    r"WITH target AS MATERIALIZED (
  SELECT b.address, s.inbox_id
  FROM mailboxes b
  JOIN inbox_state s ON s.inbox_id = b.id
  WHERE b.workspace_id = $1 AND b.id = $2
    AND b.create_request->>'type' = 'sandbox'
    AND b.delete_after > now()
    AND s.simulated_count < 50
  FOR UPDATE OF s
),
debit AS (
  INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used)
  SELECT $1, 'inbox-simulate:' || $1::text, date_trunc('day', now()), 1
  FROM target
  ON CONFLICT (workspace_id, key_id) DO UPDATE
    SET used = CASE WHEN b.window_start = excluded.window_start THEN b.used + 1 ELSE 1 END,
        window_start = excluded.window_start
    WHERE b.window_start <> excluded.window_start OR b.used < 1000
  RETURNING 1
),
reserved AS (
  UPDATE inbox_state
  SET simulated_count = simulated_count + 1
  FROM debit
  WHERE inbox_id IN (SELECT inbox_id FROM target)
  RETURNING 1
)
SELECT address, EXISTS(SELECT FROM reserved) AS ok
FROM mailboxes
WHERE workspace_id = $1 AND id = $2
  AND create_request->>'type' = 'sandbox'
  AND delete_after > now()",
);

/// storeIncoming (`api/src/mailbox/ingest/store.ts`) for one message with no files, references, plan,
/// receiving policy or preview, and storeNotice's `pg_notify` in the same statement (heard at its commit by
/// the polls of every process, `api/src/adapters/node.ts nodeInboxWake`): `$1` the message, `$2` its
/// envelope recipients, `$3` the notice's payload.
static STORE: Statement = Statement::write(
    "write_w4f_simulate_store",
    &[Type::JSONB, Type::JSONB, Type::TEXT],
    r"SELECT s.queued_count
FROM mail_store_incoming($1::jsonb, '[]'::jsonb, '[]'::jsonb, $2::jsonb, false, false,
    NULL::jsonb, NULL::jsonb, NULL::text, false) s,
  pg_notify('nightmail_inbox', $3)",
);

/// Every statement owned by `writes::campaigns_sends_r6b` (prefix `write_w4f_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![&RESERVE, &STORE]
}

/// Parses and validates the request body before auth/budget charge. Nothing for a body the schema refuses or
/// one whose answer could differ from TypeScript's: the request passes through with its bytes.
pub(crate) fn prepare(
    target: CampaignsSendsR6bTarget,
    body: &[u8],
    _settings: &Owned,
) -> Option<Command> {
    let CampaignsSendsR6bTarget::SimulateInboxMessage(id) = target;
    simulation(id, body)
}

/// The route's strict body: `from` (`z.email().max(254)`), `subject` (at most 200 characters on one line),
/// `text` and an optional `html` (at most 65,536 characters each). `serde_json` refuses an unpaired surrogate
/// escape, which `JSON.parse` takes, so such a body is TypeScript's.
fn simulation(id: String, body: &[u8]) -> Option<Command> {
    let raw: Value = serde_json::from_slice(body).ok()?;
    let fields = raw.as_object()?;
    if !fields
        .keys()
        .all(|name| matches!(name.as_str(), "from" | "subject" | "text" | "html"))
    {
        return None;
    }
    let from = fields.get("from")?.as_str()?;
    if from.len() > 254 || !zod_email(from) {
        return None;
    }
    let subject = fields.get("subject")?.as_str()?;
    if js_len(subject) > 200 || subject.contains(['\r', '\n']) {
        return None;
    }
    let text = fields.get("text")?.as_str()?;
    if js_len(text) > MAX_BODY_UNITS {
        return None;
    }
    let html = match fields.get("html") {
        Some(value) => {
            let html = value.as_str()?;
            if js_len(html) > MAX_BODY_UNITS {
                return None;
            }
            Some(html.to_owned())
        }
        None => None,
    };
    Some(Command::SimulateInboxMessage {
        id,
        from: from.to_owned(),
        subject: subject.to_owned(),
        text: text.to_owned(),
        html,
    })
}

/// Executes a prepared `campaigns_sends_r6b` write command.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    cmd: Command,
    _audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let key = match authenticate(db, settings, key_hash).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    let Command::SimulateInboxMessage {
        id,
        from,
        subject,
        text,
        html,
    } = cmd;
    let input = Simulated {
        from: &from,
        subject: &subject,
        text: &text,
        html: html.as_deref(),
    };
    let ran = simulate(db, settings, &key, &id, &input).await;
    finish_write(
        Some(key.row.workspace_id.clone()),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}

/// The validated fields of one simulated message.
struct Simulated<'a> {
    from: &'a str,
    subject: &'a str,
    text: &'a str,
    html: Option<&'a str>,
}

/// simulateInbox (`sandbox.ts`) behind the route's `access(c, 'modify')`.
async fn simulate(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    inbox: &str,
    input: &Simulated<'_>,
) -> Result<WriteOk, Failure> {
    // mailboxAuth for a workspace API key: no sender-domain limit, then manage. The route is received mail's
    // (core/errors.ts PERMISSION_ROUTES), and its administrator reaches every inbox, so `mailboxIds` is null.
    auth::require_mailbox_admin(
        &key.row,
        &key.id,
        MAIL_AREA,
        &RECEIVED_MAIL_WRITE,
        &RECEIVED_MAIL_WRITE_WORKSPACE,
    )?;
    // `supported_by` leaves the route to TypeScript without S3_BUCKET; checked before the quota is spent.
    let storage = settings.s3.as_ref().ok_or_else(Failure::internal)?;
    let workspace = key.row.workspace_id.as_str();

    let target: [&(dyn ToSql + Sync); 2] = [&workspace, &inbox];
    let rows = db.query(&RESERVE, &target).await?;
    let Some(row) = rows.first() else {
        return Err(Failure::new(
            StatusCode::NOT_FOUND,
            "SANDBOX_NOT_FOUND",
            "This operation requires a sandbox inbox.",
        ));
    };
    let address: String = column(row, "address")?;
    if !column::<bool>(row, "ok")? {
        return Err(Failure::new(
            StatusCode::TOO_MANY_REQUESTS,
            "SIMULATION_LIMIT",
            "Limit: 50 simulated messages per inbox and 1,000 per workspace per UTC day.",
        ));
    }

    let message_id = new_id("msg");
    let raw_key = mail_key(workspace, inbox, &message_id)?;
    let boundary = format!("bane_{}", Uuid::new_v4());
    let wire = raw_message(input, &address, &boundary).into_bytes();
    let mime = mime_index(&wire);
    let size = wire.len();

    // Outside any transaction. As in TypeScript, a failed PUT leaves the reservation spent.
    let put = outbound::s3_put(storage, &raw_key, wire, "message/rfc822", PUT_TIMEOUT).await;
    if put.is_err() {
        // A storage failure is an error TypeScript does not name.
        return Err(Failure::internal());
    }

    let message = stored_message(&StoredMessage {
        id: &message_id,
        workspace,
        address: &address,
        received_at: &clock::now_iso(),
        input,
        mime: mime.as_ref(),
        size,
        raw_key: &raw_key,
    });
    let envelopes = json!([{ "addr": address, "n": 0, "valid": store_address(&address) }]);
    // storeNotice: the workspace and the inbox the message went to.
    let notice = format!("{workspace}:{inbox}");
    let (message, envelopes) = (Json(&message), Json(&envelopes));
    let stored: [&(dyn ToSql + Sync); 3] = [&message, &envelopes, &notice];
    db.query(&STORE, &stored).await?;
    Ok(WriteOk::json(format!(
        r#"{{"messageId":"{message_id}","simulated":true}}"#
    )))
}

// ---------- the stored message ----------

/// What `storeIncoming` is given for a simulated message.
struct StoredMessage<'a> {
    id: &'a str,
    workspace: &'a str,
    address: &'a str,
    received_at: &'a str,
    input: &'a Simulated<'a>,
    mime: Option<&'a MimePart>,
    size: usize,
    raw_key: &'a str,
}

/// encodeIncoming's `msg` (`ingest/store.ts`): the message under `mail_messages`' column names
/// (`api/src/db/mailbox.ts`), with the author-verified result `storeIncoming` adds, as `mailJson` writes it.
fn stored_message(stored: &StoredMessage<'_>) -> Value {
    let input = stored.input;
    let mut message = json!({
        "id": stored.id,
        "workspace_id": stored.workspace,
        "direction": "inbound",
        "region": "sandbox",
        "ses_message_id": stored.id,
        "envelope_to": [stored.address],
        "lifecycle": "ephemeral",
        "received_at": stored.received_at,
        "subject": input.subject,
        "from_address": input.from.to_ascii_lowercase(),
        "to": [{ "name": null, "address": stored.address }],
        "cc": [],
        "bcc": [],
        "reply_to": [],
        "references": [],
        "text": input.text,
        "html": input.html,
        "snippet": snippet(input.text),
        "body_truncated": false,
        "mime": stored.mime.map(mime_json),
        "headers": [],
        "attachment_count": 0,
        "size_bytes": stored.size,
        // sandboxMailStore's bucket where no R2 mail bucket is bound: the runtime's private storage.
        "raw_bucket": "local:",
        "raw_key": stored.raw_key,
        "verdicts": {
            "simulated": true,
            "spf": "NONE",
            "dkim": "NONE",
            "dmarc": "NONE",
            "author": { "verified": false }
        },
        "reply_author_verified": false,
        "spam": false,
        "automated": false,
        "status": "received"
    });
    mail_text(&mut message);
    message
}

/// `mailJson` (`api/src/mailbox/text.ts`): Postgres text and jsonb refuse U+0000, so U+FFFD stands in for it
/// in every string. (The unpaired surrogates `mailText` also replaces cannot be in a Rust string.)
fn mail_text(value: &mut Value) {
    match value {
        Value::String(text) => {
            if text.contains('\0') {
                *text = text.replace('\0', "\u{fffd}");
            }
        }
        Value::Array(items) => items.iter_mut().for_each(mail_text),
        Value::Object(members) => members.values_mut().for_each(mail_text),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// A `MimePart` as `JSON.stringify` writes it: no member for a charset, filename or parts it does not have.
fn mime_json(part: &MimePart) -> Value {
    let mut members = Map::new();
    members.insert("offset".to_owned(), json!(part.offset));
    members.insert("length".to_owned(), json!(part.length));
    members.insert("headerLength".to_owned(), json!(part.header_length));
    members.insert("type".to_owned(), json!(part.kind));
    members.insert("encoding".to_owned(), json!(part.encoding));
    if let Some(charset) = &part.charset {
        members.insert("charset".to_owned(), json!(charset));
    }
    if let Some(filename) = &part.filename {
        members.insert("filename".to_owned(), json!(filename));
    }
    if let Some(parts) = &part.parts {
        let parts = parts.iter().map(mime_json).collect();
        members.insert("parts".to_owned(), Value::Array(parts));
    }
    Value::Object(members)
}

/// `mailKey(wid, 'ephemeral', inboxId, messageId)` and its `assertMailKey` (`api/src/mailbox/objects.ts`).
fn mail_key(workspace: &str, inbox: &str, message_id: &str) -> Result<String, Failure> {
    let key = format!("e/{workspace}/{inbox}/{message_id}.eml");
    let parts: Vec<&str> = key.split('/').collect();
    let sound = parts.first() == Some(&"e")
        && parts.get(1) == Some(&workspace)
        && parts.len() >= 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && *part != "."
                && *part != ".."
                && !part.chars().any(|c| c == '\\' || c <= '\u{1f}')
        });
    if sound {
        Ok(key)
    } else {
        Err(Failure::new(
            StatusCode::NOT_FOUND,
            "MAILBOX_OBJECT_NOT_FOUND",
            "The mail object was not found.",
        ))
    }
}

// ---------- the raw message ----------

/// What `z.email()` takes (zod 4 `regexes.email`): dot-separated words that end in a letter, digit, `_`, `+`
/// or `-`, then a domain of labels and a TLD of two letters or more. ASCII only, so nothing in it can break
/// out of the `From:` line it is written into.
fn zod_email(text: &str) -> bool {
    let Some((local, domain)) = text.rsplit_once('@') else {
        return false;
    };
    let word =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'\'' | b'+' | b'-');
    let ends_well = local
        .as_bytes()
        .last()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-'));
    if !ends_well
        || local.starts_with('.')
        || local.contains("..")
        || !local.bytes().all(|byte| word(byte) || byte == b'.')
    {
        return false;
    }
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(tld) = labels.pop() else {
        return false;
    };
    !labels.is_empty()
        && tld.len() >= 2
        && tld.bytes().all(|byte| byte.is_ascii_alphabetic())
        && labels.iter().all(|label| {
            label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// `ADDRESS` of `api/src/mailbox/store.ts`, encodeIncoming's `valid`: it only gates the automatic creation
/// of an address, which a simulated message never asks for. (`platformValidationMailbox` is false without
/// platform hosts.)
fn store_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    let plain = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(tld) = labels.pop() else {
        return false;
    };
    !local.is_empty()
        && local
            .bytes()
            .all(|byte| plain(&byte) || b".!#$%&'*+/=?^_`{|}~-".contains(&byte))
        && !labels.is_empty()
        && (2..=63).contains(&tld.len())
        && tld.bytes().all(|byte| byte.is_ascii_lowercase())
        && labels.iter().all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes.first().is_some_and(plain)
                && bytes.last().is_some_and(plain)
                && bytes.iter().all(|byte| plain(byte) || *byte == b'-')
        })
}

/// `input.text.slice(0, 240)` as `mailText` leaves it: 240 UTF-16 code units, and U+FFFD for the half of a
/// pair the cut splits.
fn snippet(text: &str) -> String {
    let mut out = String::new();
    let mut units = 0;
    for c in text.chars() {
        let width = c.len_utf16();
        if units + width > 240 {
            if units < 240 {
                out.push('\u{fffd}');
            }
            break;
        }
        out.push(c);
        units += width;
    }
    out
}

/// `Buffer.from(s).toString('base64')` in lines of 76 characters.
fn base64_lines(text: &str) -> String {
    let encoded = base64_encode(text.as_bytes());
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 76 * 2);
    for (n, c) in encoded.chars().enumerate() {
        if n > 0 && n.is_multiple_of(76) {
            out.push_str("\r\n");
        }
        out.push(c);
    }
    out
}

/// One `text/<subtype>` body of the message.
fn body_part(subtype: &str, text: &str) -> String {
    format!(
        "Content-Type: text/{subtype}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
        base64_lines(text)
    )
}

/// The message's wire bytes: the plain text alone, or `multipart/alternative` when there is HTML. An empty
/// `html` is none here (`input.html ? … : …`), though it is still stored as the message's HTML.
fn raw_message(input: &Simulated<'_>, address: &str, boundary: &str) -> String {
    let body = match input.html.filter(|html| !html.is_empty()) {
        Some(html) => format!(
            "Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n{}\r\n--{boundary}\r\n{}\r\n--{boundary}--",
            body_part("plain", input.text),
            body_part("html", html)
        ),
        None => body_part("plain", input.text),
    };
    format!(
        "From: {}\r\nTo: {address}\r\nSubject: =?UTF-8?B?{}?=\r\nMIME-Version: 1.0\r\n{body}\r\n",
        input.from,
        base64_encode(input.subject.as_bytes())
    )
}

// ---------- the MIME index ----------

/// `MimePart` of `api/src/mailbox/mime-index.ts`: byte offsets into the wire mail, never body text.
#[derive(Debug, PartialEq)]
struct MimePart {
    offset: usize,
    length: usize,
    header_length: usize,
    kind: String,
    encoding: String,
    charset: Option<String>,
    filename: Option<String>,
    parts: Option<Vec<MimePart>>,
}

/// `mimeIndex`: nothing for mail it cannot index (a header with no line end, an unclosed multipart, more
/// than 200 parts or 16 levels).
fn mime_index(raw: &[u8]) -> Option<MimePart> {
    MimeIndexer {
        bytes: raw,
        nodes: 0,
    }
    .part(0, raw.len(), 0, "text/plain")
}

struct MimeIndexer<'a> {
    bytes: &'a [u8],
    nodes: usize,
}

impl MimeIndexer<'_> {
    /// The part in `start..end`, whose content type is `fallback` when it names none.
    fn part(&mut self, start: usize, end: usize, depth: usize, fallback: &str) -> Option<MimePart> {
        self.nodes += 1;
        if self.nodes > MIME_NODES || depth > MIME_DEPTH {
            return None;
        }
        let bytes = self.bytes;
        let head = bytes
            .get(start..end.min(start.saturating_add(MIME_HEADER_BYTES)))
            .unwrap_or_default();
        // The header ends after its first blank line, or where the part does.
        let mut read = 0;
        while read < head.len() {
            let line = head.get(read..)?.iter().position(|&byte| byte == b'\n')?;
            let blank = line == 0 || (line == 1 && head.get(read) == Some(&b'\r'));
            read += line + 1;
            if blank {
                break;
            }
        }
        if read >= MIME_HEADER_BYTES {
            return None;
        }
        let body = start + read;
        let fields = header_fields(head.get(..read).unwrap_or_default());
        // A Map: the last field of a name is the one it keeps.
        let field = |name: &str| {
            fields
                .iter()
                .rev()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        let content_type = field("content-type").unwrap_or(fallback);
        let mut found = MimePart {
            offset: start,
            length: end.saturating_sub(start),
            header_length: read,
            kind: js_trim(content_type.split(';').next().unwrap_or_default()).to_lowercase(),
            encoding: field("content-transfer-encoding")
                .unwrap_or("7bit")
                .to_lowercase(),
            charset: param(content_type, "charset"),
            filename: param(field("content-disposition").unwrap_or_default(), "filename")
                .or_else(|| param(content_type, "name")),
            parts: None,
        };
        let boundary = param(content_type, "boundary").filter(|boundary| !boundary.is_empty());
        if found.kind.starts_with("multipart/")
            && let Some(boundary) = boundary
        {
            // Header text is Latin-1, so each character of the boundary is one byte again.
            let delimiter: Vec<u8> = b"--"
                .iter()
                .copied()
                .chain(boundary.chars().map(latin1_byte))
                .collect();
            let child = if found.kind == "multipart/digest" {
                "message/rfc822"
            } else {
                "text/plain"
            };
            found.parts = Some(self.multipart(body, end, depth + 1, &delimiter, child)?);
            return Some(found);
        }
        if found.kind == "message/rfc822"
            && matches!(found.encoding.as_str(), "7bit" | "8bit" | "binary")
        {
            found.parts = Some(vec![self.part(body, end, depth + 1, "text/plain")?]);
        }
        Some(found)
    }

    /// The parts between the `delimiter` lines of a multipart body in `body..end`, each a part at `depth`
    /// whose content type is `child` when it names none. Nothing for a body with no closing delimiter.
    fn multipart(
        &mut self,
        body: usize,
        end: usize,
        depth: usize,
        delimiter: &[u8],
        child: &str,
    ) -> Option<Vec<MimePart>> {
        let bytes = self.bytes;
        let at = |index: usize| bytes.get(index).copied();
        let mut parts = Vec::new();
        let mut from: Option<usize> = None;
        let mut line = body;
        while line < end {
            let next = bytes
                .get(line..end)
                .and_then(|rest| rest.iter().position(|&byte| byte == b'\n'))
                .map_or(end, |feed| line + feed + 1);
            if bytes.get(line..line + delimiter.len()) == Some(delimiter) {
                let mut cursor = line + delimiter.len();
                let last = at(cursor) == Some(b'-') && at(cursor + 1) == Some(b'-');
                if last {
                    cursor += 2;
                }
                while cursor < next && matches!(at(cursor), Some(b' ' | b'\t')) {
                    cursor += 1;
                }
                // Only a whole line is a delimiter.
                if cursor == end
                    || at(cursor) == Some(b'\n')
                    || (at(cursor) == Some(b'\r') && at(cursor + 1) == Some(b'\n'))
                {
                    if let Some(from) = from {
                        // The line end before a delimiter belongs to it.
                        let mut until = line;
                        if until > from && at(until - 1) == Some(b'\n') {
                            until -= 1;
                        }
                        if until > from && at(until - 1) == Some(b'\r') {
                            until -= 1;
                        }
                        parts.push(self.part(from, until, depth, child)?);
                    }
                    from = Some(next);
                    if last {
                        return Some(parts);
                    }
                }
            }
            line = next;
        }
        None
    }
}

/// `Buffer.from(text, 'latin1')` for one character.
fn latin1_byte(c: char) -> u8 {
    u8::try_from(u32::from(c) & 0xff).unwrap_or_default()
}

/// A part's header fields, names lowercased and values trimmed, in the order they appear: the bytes read as
/// Latin-1, folded lines joined (`/\r?\n[ \t]+/g` to one space) and split at `/\r?\n/`.
fn header_fields(head: &[u8]) -> Vec<(String, String)> {
    let text: Vec<char> = head.iter().map(|&byte| char::from(byte)).collect();
    let mut unfolded = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(&c) = text.get(at) {
        let feed = if c == '\r' && text.get(at + 1) == Some(&'\n') {
            at + 1
        } else {
            at
        };
        let folds = text.get(feed) == Some(&'\n')
            && matches!(text.get(feed + 1).copied(), Some(' ' | '\t'));
        if folds {
            at = feed + 1;
            while matches!(text.get(at).copied(), Some(' ' | '\t')) {
                at += 1;
            }
            unfolded.push(' ');
        } else {
            unfolded.push(c);
            at += 1;
        }
    }
    let mut fields = Vec::new();
    let mut lines = unfolded.split('\n').peekable();
    while let Some(line) = lines.next() {
        // The carriage return before a line feed ends the line with it.
        let line = if lines.peek().is_some() {
            line.strip_suffix('\r').unwrap_or(line)
        } else {
            line
        };
        if let Some((name, value)) = line.split_once(':')
            && !name.is_empty()
        {
            fields.push((name.to_lowercase(), js_trim(value).to_owned()));
        }
    }
    fields
}

/// JavaScript's `\s`.
fn js_space(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

/// mimeIndex's `param`: the first `; key=value` of a header field whose name is `key`, unquoted and cut to
/// 255 characters. `key` is lowercase; `field` is Latin-1 text, where a character is one UTF-16 code unit.
fn param(field: &str, key: &str) -> Option<String> {
    let text: Vec<char> = field.chars().collect();
    let mut at = 0;
    while at < text.len() {
        match param_at(&text, at) {
            Some((end, name, value)) => {
                if name.eq_ignore_ascii_case(key) {
                    return Some(value.chars().take(255).collect());
                }
                at = end;
            }
            None => at += 1,
        }
    }
    None
}

/// One match of `/;\s*([\w*-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;\s]+))/` starting at `start`: where it ends,
/// its name and its value. No step of the pattern can match another way after backtracking, so one pass
/// finds what the expression does.
fn param_at(text: &[char], start: usize) -> Option<(usize, String, String)> {
    if text.get(start) != Some(&';') {
        return None;
    }
    let spaces = |mut at: usize| {
        while text.get(at).copied().is_some_and(js_space) {
            at += 1;
        }
        at
    };
    let name_start = spaces(start + 1);
    let mut at = name_start;
    while text
        .get(at)
        .copied()
        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '*' | '-'))
    {
        at += 1;
    }
    if at == name_start {
        return None;
    }
    let name: String = text.get(name_start..at)?.iter().collect();
    at = spaces(at);
    if text.get(at) != Some(&'=') {
        return None;
    }
    at = spaces(at + 1);
    if text.get(at) == Some(&'"')
        && let Some((end, value)) = quoted(text, at + 1)
    {
        return Some((end, name, value));
    }
    // An opening quote that is never closed is an unquoted value like any other.
    let value_start = at;
    while text
        .get(at)
        .copied()
        .is_some_and(|c| c != ';' && !js_space(c))
    {
        at += 1;
    }
    if at == value_start {
        return None;
    }
    Some((at, name, text.get(value_start..at)?.iter().collect()))
}

/// The rest of a quoted value from `at`, after its opening quote: where it ends and its text with each
/// `\x` read as `x`. Nothing when the quote is not closed, or a backslash is followed by a line end or
/// nothing (`.` matches neither).
fn quoted(text: &[char], mut at: usize) -> Option<(usize, String)> {
    let mut value = String::new();
    loop {
        match text.get(at).copied()? {
            '"' => return Some((at + 1, value)),
            '\\' => {
                let escaped = text
                    .get(at + 1)
                    .copied()
                    .filter(|c| !matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}'))?;
                value.push(escaped);
                at += 2;
            }
            other => {
                value.push(other);
                at += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "abcdefghij@0123456789abcdef01234567.sandbox.invalid";
    const BOUNDARY: &str = "bane_11111111-2222-4333-8444-555555555555";

    fn parsed(body: &[u8]) -> Option<Command> {
        simulation("mbx_1".to_owned(), body)
    }

    fn input<'a>(
        from: &'a str,
        subject: &'a str,
        text: &'a str,
        html: Option<&'a str>,
    ) -> Simulated<'a> {
        Simulated {
            from,
            subject,
            text,
            html,
        }
    }

    fn leaf(
        offset: usize,
        length: usize,
        header_length: usize,
        kind: &str,
        encoding: &str,
        charset: Option<&str>,
        filename: Option<&str>,
    ) -> MimePart {
        MimePart {
            offset,
            length,
            header_length,
            kind: kind.to_owned(),
            encoding: encoding.to_owned(),
            charset: charset.map(str::to_owned),
            filename: filename.map(str::to_owned),
            parts: None,
        }
    }

    fn with_parts(mut part: MimePart, parts: Vec<MimePart>) -> MimePart {
        part.parts = Some(parts);
        part
    }

    #[test]
    fn bodies_are_the_strict_schema() {
        assert!(matches!(
            parsed(br#"{"from":"QA@Fixture.invalid","subject":"Sign-up check","text":"Verify code 543210"}"#),
            Some(Command::SimulateInboxMessage { id, from, subject, text, html: None })
                if id == "mbx_1" && from == "QA@Fixture.invalid" && subject == "Sign-up check" && text == "Verify code 543210"
        ));
        assert!(matches!(
            parsed(br#"{"from":"a.b+c@x-y.example","subject":"","text":"","html":""}"#),
            Some(Command::SimulateInboxMessage { subject, text, html: Some(html), .. })
                if subject.is_empty() && text.is_empty() && html.is_empty()
        ));
        // U+0000 is stored as U+FFFD, not refused.
        assert!(matches!(
            parsed(br#"{"from":"a@b.co","subject":"a\u0000b","text":"\u0000"}"#),
            Some(Command::SimulateInboxMessage { subject, .. }) if subject == "a\0b"
        ));
        let long_subject = format!(
            r#"{{"from":"a@b.co","subject":"{}","text":""}}"#,
            "s".repeat(201)
        );
        let long_text = format!(
            r#"{{"from":"a@b.co","subject":"","text":"{}"}}"#,
            "t".repeat(65_537)
        );
        let long_html = format!(
            r#"{{"from":"a@b.co","subject":"","text":"","html":"{}"}}"#,
            "😀".repeat(32_769)
        );
        let long_from = format!(
            r#"{{"from":"{}@b.co","subject":"","text":""}}"#,
            "a".repeat(250)
        );
        for refused in [
            &br#"{"from":"a@b.co","subject":"s"}"#[..],
            br#"{"subject":"s","text":"t"}"#,
            br#"{"from":"a@b.co","text":"t"}"#,
            br#"{"from":"a@b.co","subject":"s","text":"t","html":null}"#,
            br#"{"from":"a@b.co","subject":"s","text":"t","to":"c@d.co"}"#,
            br#"{"from":"a@b.co","subject":"s","text":7}"#,
            br#"{"from":"a@b.co","subject":"one\ntwo","text":"t"}"#,
            br#"{"from":"a@b.co","subject":"one\rtwo","text":"t"}"#,
            br#"{"from":"a@b.co","subject":"s","text":"\ud83d"}"#,
            br#"{"from":"a@b","subject":"s","text":"t"}"#,
            br#"{"from":"a@b.co\r\nBcc: x@y.co","subject":"s","text":"t"}"#,
            br#"{"from":"Name <a@b.co>","subject":"s","text":"t"}"#,
            br#"{"from":".a@b.co","subject":"s","text":"t"}"#,
            br#"{"from":"a.@b.co","subject":"s","text":"t"}"#,
            br#"{"from":"a..b@b.co","subject":"s","text":"t"}"#,
            br#"{"from":"a@-b.co","subject":"s","text":"t"}"#,
            br#"{"from":"a@b.c0","subject":"s","text":"t"}"#,
            "{\"from\":\"é@b.co\",\"subject\":\"s\",\"text\":\"t\"}".as_bytes(),
            long_subject.as_bytes(),
            long_text.as_bytes(),
            long_html.as_bytes(),
            long_from.as_bytes(),
            br#"["from"]"#,
            b"null",
            b"{",
            b"",
        ] {
            assert!(
                parsed(refused).is_none(),
                "{}",
                String::from_utf8_lossy(refused)
                    .chars()
                    .take(80)
                    .collect::<String>()
            );
        }
        // 200 characters of subject and 65,536 of text are UTF-16 code units, as zod counts them.
        let widest = format!(
            r#"{{"from":"a@b.co","subject":"{}","text":"{}"}}"#,
            "é".repeat(200),
            "😀".repeat(32_768)
        );
        assert!(parsed(widest.as_bytes()).is_some());
    }

    #[test]
    fn the_wire_is_what_sandbox_ts_writes() {
        // Each expectation is the Buffer `simulateInbox` builds for the same input and boundary.
        let plain = raw_message(
            &input(
                "qa@fixture.invalid",
                "Sign-up check",
                "Verify code 543210",
                None,
            ),
            ADDRESS,
            BOUNDARY,
        );
        assert_eq!(
            plain,
            "From: qa@fixture.invalid\r\nTo: abcdefghij@0123456789abcdef01234567.sandbox.invalid\r\nSubject: =?UTF-8?B?U2lnbi11cCBjaGVjaw==?=\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nVmVyaWZ5IGNvZGUgNTQzMjEw\r\n"
        );
        let empty = raw_message(
            &input("qa@fixture.invalid", "", "", None),
            ADDRESS,
            BOUNDARY,
        );
        assert_eq!(
            empty,
            "From: qa@fixture.invalid\r\nTo: abcdefghij@0123456789abcdef01234567.sandbox.invalid\r\nSubject: =?UTF-8?B??=\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n\r\n"
        );
        // An empty html is no alternative part.
        let empty_html = raw_message(
            &input("qa@fixture.invalid", "s", "t", Some("")),
            ADDRESS,
            BOUNDARY,
        );
        assert_eq!(
            empty_html,
            "From: qa@fixture.invalid\r\nTo: abcdefghij@0123456789abcdef01234567.sandbox.invalid\r\nSubject: =?UTF-8?B?cw==?=\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\ndA==\r\n"
        );
        let text = format!("{} é", "x".repeat(120));
        let alternative = raw_message(
            &input("QA@Fixture.invalid", "Héllo ✓", &text, Some("<p>Hi</p>")),
            ADDRESS,
            BOUNDARY,
        );
        assert_eq!(
            alternative,
            "From: QA@Fixture.invalid\r\nTo: abcdefghij@0123456789abcdef01234567.sandbox.invalid\r\nSubject: =?UTF-8?B?SMOpbGxvIOKckw==?=\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"bane_11111111-2222-4333-8444-555555555555\"\r\n\r\n--bane_11111111-2222-4333-8444-555555555555\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\neHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4\r\neHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4\r\neHh4eHh4IMOp\r\n--bane_11111111-2222-4333-8444-555555555555\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nPHA+SGk8L3A+\r\n--bane_11111111-2222-4333-8444-555555555555--\r\n"
        );

        // mimeIndex of the same buffers.
        assert_eq!(
            mime_index(plain.as_bytes()),
            Some(leaf(
                0,
                249,
                223,
                "text/plain",
                "base64",
                Some("utf-8"),
                None
            ))
        );
        assert_eq!(
            mime_index(empty.as_bytes()),
            Some(leaf(
                0,
                205,
                203,
                "text/plain",
                "base64",
                Some("utf-8"),
                None
            ))
        );
        assert_eq!(
            mime_index(empty_html.as_bytes()),
            Some(leaf(
                0,
                213,
                207,
                "text/plain",
                "base64",
                Some("utf-8"),
                None
            ))
        );
        assert_eq!(
            mime_index(alternative.as_bytes()),
            Some(with_parts(
                leaf(0, 710, 234, "multipart/alternative", "7bit", None, None),
                vec![
                    leaf(279, 246, 78, "text/plain", "base64", Some("utf-8"), None),
                    leaf(572, 89, 77, "text/html", "base64", Some("utf-8"), None),
                ]
            ))
        );
    }

    #[test]
    fn the_mime_index_is_typescripts() {
        // Each expectation is `mimeIndex(Buffer.from(raw, 'latin1'))`.
        let index = |raw: &str| mime_index(raw.as_bytes());
        assert_eq!(
            index(
                "Content-Type: multipart/mixed; boundary=xyz\r\n\r\npreamble\r\n--xyz\r\nContent-Type: text/plain; charset=\"us-ascii\"\r\n\r\nhello\r\n--xyz\r\nContent-Type: application/pdf; name=\"a\\\"b.pdf\"\r\nContent-Disposition: attachment;\r\n filename=report.pdf\r\nContent-Transfer-Encoding: BASE64\r\n\r\nAAAA\r\n--xyz--\r\nepilogue"
            ),
            Some(with_parts(
                leaf(0, 290, 47, "multipart/mixed", "7bit", None, None),
                vec![
                    leaf(64, 53, 48, "text/plain", "7bit", Some("us-ascii"), None),
                    leaf(
                        126,
                        145,
                        141,
                        "application/pdf",
                        "base64",
                        None,
                        Some("report.pdf")
                    ),
                ]
            ))
        );
        // A multipart that never closes, and a header with no line end.
        assert_eq!(
            index("Content-Type: multipart/mixed; boundary=xyz\r\n\r\n--xyz\r\n\r\nhello\r\n"),
            None
        );
        assert_eq!(index("no newline"), None);
        assert_eq!(
            index("Subject: x\r\n"),
            Some(leaf(0, 12, 12, "text/plain", "7bit", None, None))
        );
        assert_eq!(
            index("\r\nbody only"),
            Some(leaf(0, 11, 2, "text/plain", "7bit", None, None))
        );
        assert_eq!(
            index(
                "Content-Type: message/rfc822\r\n\r\nSubject: inner\r\nContent-Type: text/html\r\n\r\n<p>x</p>"
            ),
            Some(with_parts(
                leaf(0, 83, 32, "message/rfc822", "7bit", None, None),
                vec![leaf(32, 51, 43, "text/html", "7bit", None, None)]
            ))
        );
        // A digest's parts are messages: one whose own body has no line end cannot be indexed.
        assert_eq!(
            index(
                "Content-Type: multipart/digest; boundary=\"b b\"\n\n--b b  \nSubject: a\n\nbody\n--b b--"
            ),
            None
        );
        // An empty unquoted value is no parameter, and an unclosed quote is an unquoted value.
        assert_eq!(
            index("Content-Type: text/plain; charset=; name=\"unterminated\r\nX: y\r\n\r\nz"),
            Some(leaf(
                0,
                65,
                64,
                "text/plain",
                "7bit",
                None,
                Some("\"unterminated")
            ))
        );
        assert_eq!(
            index("Content-Type: text/plain; name=\"a\\\r\nb\"; x=1\r\n\r\n"),
            Some(leaf(0, 47, 47, "text/plain", "7bit", None, Some("\"a\\")))
        );
        // Names in any case, the last field of a name, and the first parameter of one.
        assert_eq!(
            index(
                "CONTENT-TYPE: Text/Plain ;CHARSET = \"UTF-8\" ; name*=x\r\ncontent-type: text/HTML; charset=a;charset=b\r\n\r\n"
            ),
            Some(leaf(0, 103, 103, "text/html", "7bit", Some("a"), None))
        );
        assert_eq!(
            index("Content-Type: multipart/mixed; boundary=\"\"\r\n\r\n--\r\nx\r\n----\r\n"),
            Some(leaf(0, 59, 46, "multipart/mixed", "7bit", None, None))
        );
        // Only whole lines delimit: `--qq`, `--q extra` and `--q--trailing` are body text.
        assert_eq!(
            index(
                "Content-Type: multipart/mixed; boundary=q\r\n\r\n--q\r\n\r\na\r\n--qq\r\n--q extra\r\n--q--trailing\r\n--q-- \t\r\n"
            ),
            Some(with_parts(
                leaf(0, 96, 45, "multipart/mixed", "7bit", None, None),
                vec![leaf(50, 35, 2, "text/plain", "7bit", None, None)]
            ))
        );
    }

    #[test]
    fn the_mime_index_is_bounded() {
        // 200 parts and their multipart are one node too many; 199 parts fit.
        let nested = |count: usize| {
            let mut raw = String::from("Content-Type: multipart/mixed; boundary=b\r\n\r\n");
            for _ in 0..count {
                raw.push_str("--b\r\n\r\nx\r\n");
            }
            raw.push_str("--b--\r\n");
            raw
        };
        assert!(mime_index(nested(199).as_bytes()).is_some());
        assert!(mime_index(nested(200).as_bytes()).is_none());
        // A header of 65,536 bytes or more is not read.
        let long = format!("X: {}\r\n\r\nbody", "a".repeat(65_536));
        assert!(mime_index(long.as_bytes()).is_none());
        let fits = format!("X: {}\r\n\r\nbody", "a".repeat(65_000));
        assert_eq!(
            mime_index(fits.as_bytes()).map(|part| part.header_length),
            Some(65_007)
        );
        // Messages nested 17 deep are past the depth limit.
        let deep = |levels: usize| {
            let mut raw = "Content-Type: message/rfc822\r\n\r\n".repeat(levels);
            raw.push_str("Subject: x\r\n\r\nbody\r\n");
            raw
        };
        assert!(mime_index(deep(16).as_bytes()).is_some());
        assert!(mime_index(deep(17).as_bytes()).is_none());
    }

    #[test]
    fn parameters_are_read_as_the_expression_reads_them() {
        assert_eq!(
            param("text/plain; charset=utf-8", "charset").as_deref(),
            Some("utf-8")
        );
        assert_eq!(
            param("x;a=1;charset=\"a\\\\b\\\"c\"", "charset").as_deref(),
            Some("a\\b\"c")
        );
        assert_eq!(param("x; charset=\"\"", "charset").as_deref(), Some(""));
        assert_eq!(param("x; charset = a b", "charset").as_deref(), Some("a"));
        assert_eq!(param("x; charset", "charset"), None);
        assert_eq!(param("x; =a", "charset"), None);
        assert_eq!(param("charset=a", "charset"), None);
        // A quoted `;` is not a new parameter, and `\u{a0}` is space to `\s`.
        assert_eq!(
            param("x; name=\"a;charset=b\"; charset=c", "charset").as_deref(),
            Some("c")
        );
        assert_eq!(
            param("x;\u{a0}charset=a\u{a0}b", "charset").as_deref(),
            Some("a")
        );
        assert_eq!(
            param(&format!("x; name={}", "n".repeat(300)), "name").map(|name| name.len()),
            Some(255)
        );
    }

    #[test]
    fn a_stored_message_is_what_store_incoming_is_given() {
        let simulated = input("QA@Fixture.invalid", "a\0b", "one\0two", Some(""));
        let wire = raw_message(&simulated, ADDRESS, BOUNDARY);
        let mime = mime_index(wire.as_bytes());
        let message = stored_message(&StoredMessage {
            id: "msg_1",
            workspace: "ws_1",
            address: ADDRESS,
            received_at: "2026-12-19T00:00:00.000Z",
            input: &simulated,
            mime: mime.as_ref(),
            size: wire.len(),
            raw_key: "e/ws_1/mbx_1/msg_1.eml",
        });
        assert_eq!(
            message,
            json!({
                "id": "msg_1", "workspace_id": "ws_1", "direction": "inbound", "region": "sandbox",
                "ses_message_id": "msg_1", "envelope_to": [ADDRESS], "lifecycle": "ephemeral",
                "received_at": "2026-12-19T00:00:00.000Z", "subject": "a\u{fffd}b",
                "from_address": "qa@fixture.invalid", "to": [{ "name": null, "address": ADDRESS }],
                "cc": [], "bcc": [], "reply_to": [], "references": [], "text": "one\u{fffd}two", "html": "",
                "snippet": "one\u{fffd}two", "body_truncated": false,
                "mime": { "offset": 0, "length": wire.len(), "headerLength": 207, "type": "text/plain", "encoding": "base64", "charset": "utf-8" },
                "headers": [], "attachment_count": 0, "size_bytes": wire.len(), "raw_bucket": "local:",
                "raw_key": "e/ws_1/mbx_1/msg_1.eml",
                "verdicts": { "simulated": true, "spf": "NONE", "dkim": "NONE", "dmarc": "NONE", "author": { "verified": false } },
                "reply_author_verified": false, "spam": false, "automated": false, "status": "received"
            })
        );
        // No html is null, and mail that cannot be indexed has no index.
        let bare = input("a@b.co", "s", "t", None);
        let message = stored_message(&StoredMessage {
            id: "msg_1",
            workspace: "ws_1",
            address: ADDRESS,
            received_at: "2026-12-19T00:00:00.000Z",
            input: &bare,
            mime: None,
            size: 1,
            raw_key: "e/ws_1/mbx_1/msg_1.eml",
        });
        assert_eq!(message["html"], Value::Null);
        assert_eq!(message["mime"], Value::Null);
    }

    #[test]
    fn a_snippet_is_240_code_units() {
        assert_eq!(snippet("short"), "short");
        assert_eq!(snippet(&"a".repeat(241)), "a".repeat(240));
        assert_eq!(snippet(&"😀".repeat(121)), "😀".repeat(120));
        // The cut falls inside a pair: its first half alone is U+FFFD once stored.
        let split = format!("{}😀", "a".repeat(239));
        assert_eq!(snippet(&split), format!("{}\u{fffd}", "a".repeat(239)));
        assert_eq!(snippet(""), "");
    }

    #[test]
    fn addresses_and_keys_are_checked_as_typescript_checks_them() {
        for valid in [ADDRESS, "a@b.co", "a.b!#$%&'*+/=?^_`{|}~-@x-1.example"] {
            assert!(store_address(valid), "{valid}");
        }
        for invalid in [
            "A@b.co", "a@B.co", "a@b", "a@b.c", "a@b.c0", "a@-b.co", "a@b-.co", "a@b..co", "@b.co",
            "a b@c.co", "a@b@c.co", "a@b.co\n",
        ] {
            assert!(!store_address(invalid), "{invalid}");
        }
        assert!(zod_email("O'Neil_+-@x.example"));
        assert!(zod_email("-@x.io"));
        assert!(!zod_email("a'@x.io"));
        assert!(!zod_email("a@x.io\n"));
        assert!(!zod_email("a@x_y.io"));

        assert_eq!(
            mail_key("ws_1", "mbx_1", "msg_1").ok().as_deref(),
            Some("e/ws_1/mbx_1/msg_1.eml")
        );
        for (workspace, inbox) in [
            ("ws_1", ".."),
            ("ws_1", ""),
            ("ws_1", "a\\b"),
            ("ws_1", "a\tb"),
            ("ws/1", "mbx_1"),
            ("", "mbx_1"),
        ] {
            let refused = mail_key(workspace, inbox, "msg_1").err();
            assert_eq!(
                refused.map(|failure| (failure.status, failure.code)),
                Some((StatusCode::NOT_FOUND, "MAILBOX_OBJECT_NOT_FOUND"))
            );
        }
    }

    #[test]
    fn statements_carry_the_modules_prefix_and_scope_the_workspace() {
        let all = statements();
        assert_eq!(all.len(), 2);
        assert!(
            all.iter()
                .all(|statement| statement.name.starts_with("write_w4f_"))
        );
        assert!(RESERVE.sql.contains("b.workspace_id = $1 AND b.id = $2"));
        assert!(RESERVE.sql.contains("WHERE workspace_id = $1 AND id = $2"));
        assert!(STORE.sql.contains("pg_notify('nightmail_inbox', $3)"));
    }
}
