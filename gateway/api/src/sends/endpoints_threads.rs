//! Hosted endpoint verification and inbound thread compose/reply:
//! - `POST /v1/endpoints/{name}/verification` (`api/src/webhooks/endpoints.ts:637-642`)
//! - `POST /v1/inbound/threads` (`api/src/mailbox/routes.ts:801-807`)
//! - `POST /v1/inbound/threads/{threadId}/reply` (`api/src/mailbox/routes.ts:808-816`)
//!
//! Gated behind `NIGHTMAIL_RS_HOSTED_SENDS=on` and `NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on`.
//! SQL statement prefix: `send_r8b_et_`.
//!
//! A thread message is answered here when it is plain text from the workspace's own unrestricted
//! manage key: `queueInboundThreadMessage` (`api/src/mailbox/inbound/threads.ts:598-618`) claims
//! the Idempotency-Key, asks the classifier outside any transaction, then resolves the message
//! again inside the transaction that queues it (`mailbox_core::send_from_mailbox`) and stores the
//! `InboundMessage` it answers with under the key.
//!
//! What stays TypeScript's is decided before the key is charged, in `prepare` or in the key's
//! statement (`GATE_CREATE`, `GATE_REPLY`, `GATE_VERIFY`):
//! - a body Zod would refuse, and one with `html`, attachments or a From address on the built-in
//!   domain;
//! - a workspace sending through its own AWS account, a key made for a sender or an approval, a key
//!   without `manage` or limited to sender domains, and a workspace without region settings;
//! - a mailbox with an address on the built-in domain, or a stored display name containing `=?`;
//! - a reply that quotes a parent stored with HTML or without text (`quoted` reads it with
//!   `htmlToPlain`);
//! - every endpoint verification, until the HTML notice it always carries can be screened here
//!   (`R7_HTML_SCREENING_READY`).
//!
//! A request that becomes one of those between the key's statement and its transaction (a newer
//! parent arrived, an address was added) is rolled back and answered 503 `DATABASE_CONFLICT`, to
//! retry: once a key is charged the request is never handed back.

use std::borrow::Cow;
use std::fmt;
use std::sync::LazyLock;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{Json, ToSql, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{self, Database, Statement, WriteTx, column, key_columns};
use crate::emails::Outcome;
use crate::html_screen::{self, HtmlSupport};
use crate::reads::SharedState;
use crate::reads::display_text::display_text;
use crate::reads::webhook_crypto::{WebhookKeys, random_secret};
use crate::reads::webhooks_endpoints::{RawEndpoint, endpoint_view, missing_endpoint};
use crate::respond::{Details, Failure, RequestId};
use crate::writes::{
    AuthResult, MAX_IDEMPOTENT_RESULT_BYTES, authenticate_gated, begin_tx_with_timeout, js_len,
    js_trim, lock_mailbox_lane, map_db_error, request_hash, valid_idempotency_key, value_has_nul,
};

use super::ExtendedSent;
use super::hosted_direct::{admission_policy_base, format_http_date};
use super::mailbox_core::{
    AutoSubmitted, MailAddress, MailHeader, MailboxActor, MailboxKind, MailboxRow,
    MailboxSendError, MailboxSendResult, OutgoingMailboxMessage, PreparedHtml, Prescreen,
    RetentionMode, SendLimits, StoredMessage, count_screen_rejection, finish_mailbox_archive,
    is_permanent_mailbox, is_reply_only_inbox, precompute_html_only, prescreen_mailbox_send,
    send_from_mailbox,
};
use super::overrides::is_builtin_host;
use super::screen_pool::SendScreenBudget;

/// Whether the HTML part of a forward's confirmation request can be screened natively
/// (`readHtml`, `hostedCopy`).
const R7_HTML_SCREENING_READY: bool = true;

/// `api/src/core/idempotency.ts CRASHED_SECONDS`, in milliseconds.
const CRASHED_MS: i64 = 600_000;

/// `Compose.text`: at most this many UTF-16 code units.
const TEXT_MAX: usize = 524_288;

/// `api/src/sending/custom-headers.ts MAX_TOTAL`.
const HEADERS_TOTAL_MAX: usize = 8192;

/// Matched endpoint verification or inbound thread send operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    SendEndpointVerification(String),
    CreateInboundThread,
    ReplyToInboundThread(String),
}

/// An Idempotency-Key and the hash of the body it was sent with.
struct Keyed {
    key: String,
    hash: String,
}

/// What `Compose` (`api/src/mailbox/routes.ts:714-721`) parses to for a plain-text message.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Compose {
    from: Option<String>,
    text: Option<String>,
    html: Option<String>,
    reply_to: Vec<String>,
    headers: Vec<MailHeader>,
    auto_submitted: Option<AutoSubmitted>,
}

/// `CreateInbound` (`api/src/mailbox/routes.ts:723-724`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct CreateBody {
    compose: Compose,
    address_id: String,
    to: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    subject: String,
}

/// `expectedRecipients` of a reviewed reply.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reviewed {
    to: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
}

/// `ReplyInbound` (`api/src/mailbox/routes.ts:725-734`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReplyBody {
    compose: Compose,
    address_id: Option<String>,
    reply_to_message_id: Option<String>,
    expected: Option<Reviewed>,
    reply_all: bool,
    to: Option<Vec<String>>,
    cc: Option<Vec<String>>,
    bcc: Vec<String>,
    subject: Option<String>,
    quote: bool,
    allow_automated: bool,
}

/// The request, as its route reads it.
enum Request {
    Verification {
        name: String,
        from: Option<String>,
    },
    Create(Box<CreateBody>),
    Reply {
        thread_id: String,
        body: Box<ReplyBody>,
    },
}

/// Opaque validated request constructed by [`prepare`].
pub(crate) struct Prepared {
    request: Request,
    idempotency: Option<Keyed>,
}

impl fmt::Debug for Prepared {
    /// Only the operation: the body is a message's text and addresses.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let operation = match self.request {
            Request::Verification { .. } => "sendEndpointVerification",
            Request::Create(_) => "createInboundThread",
            Request::Reply { .. } => "replyToInboundThread",
        };
        f.debug_struct("Prepared")
            .field("operation", &operation)
            .field("keyed", &self.idempotency.is_some())
            .finish()
    }
}

// ---------- the body ----------

/// A strict object's members: nothing for a name the schema doesn't list.
fn members<'a>(value: &'a Value, allowed: &[&str]) -> Option<&'a Map<String, Value>> {
    let members = value.as_object()?;
    members
        .keys()
        .all(|name| allowed.contains(&name.as_str()))
        .then_some(members)
}

/// `api/src/mailbox/store.ts ADDRESS` for an address already lowercased.
fn is_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    let local_ok = !local.is_empty()
        && local.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || b".!#$%&'*+/=?^_`{|}~-".contains(&byte)
        });
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(top) = labels.pop() else {
        return false;
    };
    let label_ok = |label: &&str| {
        let bytes = label.as_bytes();
        let edge = |byte: Option<&u8>| {
            byte.is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        };
        (1..=63).contains(&bytes.len())
            && edge(bytes.first())
            && edge(bytes.last())
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
    };
    local_ok
        && !labels.is_empty()
        && labels.iter().all(label_ok)
        && (2..=63).contains(&top.len())
        && top.bytes().all(|byte| byte.is_ascii_lowercase())
}

/// `EmailAddressInput` (`api/src/mailbox/routes.ts:459`): trimmed, lowercased, at most 254 characters
/// and an `ADDRESS`. An address written with anything outside ASCII is left to TypeScript, whose
/// `trim` and `toLowerCase` read it.
fn address(value: &Value) -> Option<String> {
    let written = value.as_str()?;
    if !written.is_ascii() {
        return None;
    }
    let trimmed =
        written.trim_matches(|ch| matches!(ch, '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' '));
    let lowered = trimmed.to_ascii_lowercase();
    (lowered.len() <= 254 && is_address(&lowered)).then_some(lowered)
}

/// `z.array(Address).max(max)`.
fn recipients(value: &Value, max: usize) -> Option<Vec<String>> {
    let listed = value.as_array()?;
    if listed.len() > max {
        return None;
    }
    listed.iter().map(address).collect()
}

/// `Id` (`api/src/mailbox/inbound/threads.ts:30`): 1 to 120 characters.
fn id(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    (1..=120).contains(&js_len(text)).then(|| text.to_owned())
}

/// `z.string().trim().min(1).max(998)` without line breaks. `writes::js_trim` also cuts U+0085, which
/// JavaScript's `trim` keeps, so a subject holding one is left to TypeScript. A reply's subject has
/// no line-break rule of its own in the schema: one with a break is left to TypeScript too.
fn subject(value: &Value) -> Option<String> {
    let written = value.as_str()?;
    if written.contains(['\u{85}', '\r', '\n']) {
        return None;
    }
    let trimmed = js_trim(written);
    (1..=998)
        .contains(&js_len(trimmed))
        .then(|| trimmed.to_owned())
}

/// `z.boolean().default(false)`.
fn flag(fields: &Map<String, Value>, name: &str) -> Option<bool> {
    match fields.get(name) {
        None => Some(false),
        Some(value) => value.as_bool(),
    }
}

/// `api/src/sending/custom-headers.ts RESERVED` for a lowercased header name.
fn reserved_header(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "from",
        "sender",
        "reply-to",
        "return-path",
        "to",
        "cc",
        "bcc",
        "subject",
        "date",
        "message-id",
        "mime-version",
        "authentication-results",
        "auto-submitted",
        "mail-reply-to",
        "mail-followup-to",
        "followup-to",
        "return-receipt-to",
        "errors-to",
        "bounces-to",
        "delivered-to",
        "x-original-to",
        "feedback-id",
        "tls-required",
        "openpgp",
    ];
    const PREFIXES: &[&str] = &[
        "content-",
        "dkim-",
        "arc-",
        "received",
        "resent-",
        "x-ses-",
        "list-unsubscribe",
        "disposition-notification-",
        "domainkey-",
        "bimi-",
        "autocrypt",
    ];
    EXACT.contains(&name) || PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// A character a Message-ID may hold on the wire: visible ASCII but `<` and `>`.
fn wire_byte(byte: u8) -> bool {
    matches!(byte, 0x21..=0x3b | 0x3d | 0x3f..=0x7e)
}

/// `custom-headers.ts MESSAGE_ID`: `<id@domain>`.
fn bracketed_message_id(value: &str) -> bool {
    let Some(inner) = value
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix('>'))
    else {
        return false;
    };
    let bytes = inner.as_bytes();
    bytes.iter().copied().all(wire_byte)
        && bytes
            .iter()
            .enumerate()
            .any(|(at, byte)| *byte == b'@' && at > 0 && at + 1 < bytes.len())
}

/// `CustomHeaders` (`api/src/sending/custom-headers.ts:12-30`): at most 15 strict `{ name, value }`
/// pairs, none reserved or repeated, each within an SMTP line, threading headers well-formed, 8 KB
/// in all.
fn custom_headers(value: &Value) -> Option<Vec<MailHeader>> {
    let listed = value.as_array()?;
    if listed.len() > 15 {
        return None;
    }
    let mut headers: Vec<MailHeader> = Vec::with_capacity(listed.len());
    let mut total = 0_usize;
    for item in listed {
        let fields = members(item, &["name", "value"])?;
        let name = fields.get("name")?.as_str()?;
        let text = fields.get("value")?.as_str()?;
        let name_ok = (1..=76).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        let value_ok = (1..=990).contains(&text.len())
            && text.bytes().all(|byte| (0x20..=0x7e).contains(&byte));
        if !name_ok || !value_ok || name.len() + 2 + text.len() > 998 {
            return None;
        }
        let lowered = name.to_ascii_lowercase();
        if reserved_header(&lowered)
            || headers
                .iter()
                .any(|seen| seen.name.eq_ignore_ascii_case(name))
        {
            return None;
        }
        if lowered == "in-reply-to" && !bracketed_message_id(text) {
            return None;
        }
        if lowered == "references" && !text.split(' ').all(bracketed_message_id) {
            return None;
        }
        total += name.len() + text.len();
        headers.push(MailHeader {
            name: name.to_owned(),
            value: text.to_owned(),
        });
    }
    (total <= HEADERS_TOTAL_MAX).then_some(headers)
}

/// The names `Compose` lists.
const COMPOSE_FIELDS: [&str; 7] = [
    "from",
    "text",
    "html",
    "attachments",
    "replyTo",
    "headers",
    "autoSubmitted",
];

/// `Compose` for a message this module queues: text and/or HTML (`needsBody`, raw HTML is never
/// parsed before authentication), no attachments, and a From address outside the built-in domain.
fn compose(fields: &Map<String, Value>, settings: &Owned) -> Option<Compose> {
    match fields.get("attachments") {
        None => {}
        Some(Value::Array(files)) if files.is_empty() => {}
        Some(_) => return None,
    }
    let from = match fields.get("from") {
        None => None,
        Some(value) => {
            let from = address(value)?;
            let host = from.rsplit('@').next().unwrap_or_default();
            if is_builtin_host(settings.builtin_domain.as_deref(), host) {
                return None;
            }
            Some(from)
        }
    };
    let text = match fields.get("text") {
        None => None,
        Some(value) => {
            let s = value.as_str()?;
            if !(1..=TEXT_MAX).contains(&js_len(s)) {
                return None;
            }
            Some(s.to_owned())
        }
    };
    let html = match fields.get("html") {
        None => None,
        Some(value) => {
            let s = value.as_str()?;
            if !(1..=TEXT_MAX).contains(&js_len(s)) {
                return None;
            }
            Some(s.to_owned())
        }
    };
    if text.is_none() && html.is_none() {
        return None;
    }
    let reply_to = match fields.get("replyTo") {
        None => Vec::new(),
        Some(value) => recipients(value, 10)?,
    };
    let headers = match fields.get("headers") {
        None => Vec::new(),
        Some(value) => custom_headers(value)?,
    };
    let auto_submitted = match fields.get("autoSubmitted") {
        None => None,
        Some(value) => Some(match value.as_str()? {
            "auto-generated" => AutoSubmitted::AutoGenerated,
            "auto-replied" => AutoSubmitted::AutoReplied,
            _ => return None,
        }),
    };
    Some(Compose {
        from,
        text,
        html,
        reply_to,
        headers,
        auto_submitted,
    })
}

/// `CreateInbound`.
fn create_body(raw: &Value, settings: &Owned) -> Option<CreateBody> {
    let mut allowed = COMPOSE_FIELDS.to_vec();
    allowed.extend(["addressId", "to", "cc", "bcc", "subject"]);
    let fields = members(raw, &allowed)?;
    let to = recipients(fields.get("to")?, 50)?;
    if to.is_empty() {
        return None;
    }
    let listed = |name: &str| match fields.get(name) {
        None => Some(Vec::new()),
        Some(value) => recipients(value, 50),
    };
    Some(CreateBody {
        compose: compose(fields, settings)?,
        address_id: id(fields.get("addressId")?)?,
        to,
        cc: listed("cc")?,
        bcc: listed("bcc")?,
        subject: subject(fields.get("subject")?)?,
    })
}

/// `ReplyInbound`.
fn reply_body(raw: &Value, settings: &Owned) -> Option<ReplyBody> {
    let mut allowed = COMPOSE_FIELDS.to_vec();
    allowed.extend([
        "addressId",
        "replyToMessageId",
        "expectedRecipients",
        "replyAll",
        "to",
        "cc",
        "bcc",
        "subject",
        "quote",
        "allowAutomated",
    ]);
    let fields = members(raw, &allowed)?;
    let optional_id = |name: &str| match fields.get(name) {
        None => Some(None),
        Some(value) => id(value).map(Some),
    };
    let optional_list = |name: &str| match fields.get(name) {
        None => Some(None),
        Some(value) => recipients(value, 50).map(Some),
    };
    let expected = match fields.get("expectedRecipients") {
        None => None,
        Some(value) => {
            let reviewed = members(value, &["to", "cc", "bcc"])?;
            Some(Reviewed {
                to: recipients(reviewed.get("to")?, 50)?,
                cc: recipients(reviewed.get("cc")?, 50)?,
                bcc: recipients(reviewed.get("bcc")?, 50)?,
            })
        }
    };
    let subject = match fields.get("subject") {
        None => None,
        Some(value) => Some(subject(value)?),
    };
    Some(ReplyBody {
        compose: compose(fields, settings)?,
        address_id: optional_id("addressId")?,
        reply_to_message_id: optional_id("replyToMessageId")?,
        expected,
        reply_all: flag(fields, "replyAll")?,
        to: optional_list("to")?,
        cc: optional_list("cc")?,
        bcc: optional_list("bcc")?.unwrap_or_default(),
        subject,
        quote: flag(fields, "quote")?,
        allow_automated: flag(fields, "allowAutomated")?,
    })
}

/// `sendEndpointVerification`'s body: `{ from?: string }`, at most 254 characters, as written. It
/// names an address or a mailbox ID; an address on the built-in domain is left to TypeScript.
fn verification_from(raw: &Value, settings: &Owned) -> Option<Option<String>> {
    let fields = members(raw, &["from"])?;
    let Some(value) = fields.get("from") else {
        return Some(None);
    };
    let from = value.as_str()?;
    if js_len(from) > 254 {
        return None;
    }
    let host = from.rsplit_once('@').map_or("", |(_, host)| host);
    if is_builtin_host(settings.builtin_domain.as_deref(), host) {
        return None;
    }
    Some(Some(from.to_owned()))
}

/// Whether a forward's link is one this module places as `linkChoice` does
/// (`api/src/domains/link-domains.ts:215-231`): on the installation's link domain, with no link
/// hosts of the workspaces' own to look up.
fn forward_links_owned(settings: &Owned) -> bool {
    settings.link_host.is_some()
        && settings.link_hosts.is_none()
        && !settings.r4_config_ambiguous
        && settings.public_url.is_some()
        && settings.webhook_keys.is_some()
}

/// Matches `mailbox_core`'s pre-charge requirements so a charged request cannot hit
/// `MAILBOX_SEND_UNREPRODUCED` on ambiguous or incomplete installation settings.
fn settings_supported(settings: &Owned) -> bool {
    !settings.r6_config_ambiguous
        && !settings.r6_mx_config_ambiguous
        && settings.hosted_send.is_some()
        && admission_policy_base(settings).is_some()
}

/// Parses and validates the request body before DB access or admission-guard checks.
/// Returns `None` (uncharged pass-through) when outside the supported canonical shape.
pub(crate) fn prepare(
    kind: Kind,
    body: &[u8],
    idempotency_key: Option<&str>,
    settings: &Owned,
) -> Option<Prepared> {
    if !settings_supported(settings) {
        return None;
    }
    // A key outside 1 to 200 visible ASCII characters is TypeScript's 422 to word.
    let key = match idempotency_key {
        None => None,
        Some(key) => Some(valid_idempotency_key(key).then_some(key)?),
    };
    // A byte-order mark, bytes that are not UTF-8 and anything after the value are not JSON to
    // either reader. Text holding U+0000 is TypeScript's to refuse.
    let raw: Value = serde_json::from_slice(body).ok()?;
    if value_has_nul(&raw) {
        return None;
    }
    let request = match kind {
        Kind::SendEndpointVerification(name) => {
            // The route takes no Idempotency-Key.
            if !R7_HTML_SCREENING_READY || key.is_some() || !forward_links_owned(settings) {
                return None;
            }
            Request::Verification {
                name,
                from: verification_from(&raw, settings)?,
            }
        }
        Kind::CreateInboundThread => Request::Create(Box::new(create_body(&raw, settings)?)),
        Kind::ReplyToInboundThread(thread_id) => Request::Reply {
            thread_id,
            body: Box::new(reply_body(&raw, settings)?),
        },
    };
    // queueInboundThreadMessage hashes the body as it was sent, before the schema's defaults.
    let idempotency = match key {
        None => None,
        Some(key) => Some(Keyed {
            key: key.to_owned(),
            hash: request_hash(&raw)?,
        }),
    };
    Some(Prepared {
        request,
        idempotency,
    })
}

/// What `splitThreadingHeaders` (`api/src/sending/custom-headers.ts:53-62`) finds.
struct Threading {
    in_reply_to: Option<String>,
    references: Vec<String>,
    present: bool,
    rest: Vec<MailHeader>,
}

/// `unbracket`: the IDs of a value `custom_headers` accepted, without their angle brackets.
fn unbracket(value: &str) -> Vec<String> {
    value
        .split(' ')
        .filter_map(|id| id.strip_prefix('<')?.strip_suffix('>'))
        .map(str::to_owned)
        .collect()
}

fn split_threading(headers: &[MailHeader]) -> Threading {
    let named = |name: &str| {
        headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
    };
    let (in_reply_to, references) = (named("in-reply-to"), named("references"));
    Threading {
        in_reply_to: in_reply_to.and_then(|header| unbracket(&header.value).into_iter().next()),
        references: references.map_or_else(Vec::new, |header| unbracket(&header.value)),
        present: in_reply_to.is_some() || references.is_some(),
        rest: headers
            .iter()
            .filter(|header| {
                !header.name.eq_ignore_ascii_case("in-reply-to")
                    && !header.name.eq_ignore_ascii_case("references")
            })
            .cloned()
            .collect(),
    }
}

// ---------- statements ----------

/// A workspace this module sends for, of the key's statement: on the shared connection (one with a
/// ready connection of its own AWS account sends through `AssumeRole`), with its region settings
/// (`withRegionSettings` answers a workspace without them before the route runs).
macro_rules! hosted_workspace {
    () => {
        "NOT EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = credential.workspace_id \
         AND pc.state = 'ready' AND pc.kind <> 'shared') \
         AND EXISTS (SELECT 1 FROM ses_installation_settings rs WHERE rs.workspace_id = credential.workspace_id)"
    };
}

/// The workspace's own unrestricted manage key (`mailboxAuth`: an admin of every address).
macro_rules! workspace_key {
    () => {
        "credential.permissions ? 'manage' AND jsonb_array_length(credential.domains) = 0"
    };
}

/// `isBuiltinHost` of the address `$address`: its host is under the built-in domain `$builtin`.
macro_rules! builtin_address {
    ($address:literal, $builtin:literal) => {
        concat!(
            "right(lower(split_part(",
            $address,
            ", '@', 2)), length(",
            $builtin,
            "::text) + 1) = '.' || ",
            $builtin,
            "::text"
        )
    };
}

/// Whether the mailbox `$mailbox` has an address on the built-in domain `$builtin` (NULL: none is
/// configured): what it would send from is then TypeScript's to judge.
macro_rules! builtin_mailbox {
    ($mailbox:literal, $builtin:literal) => {
        concat!(
            "(",
            $builtin,
            "::text IS NOT NULL AND (EXISTS (SELECT 1 FROM mailboxes bb WHERE bb.id = ",
            $mailbox,
            " AND ",
            builtin_address!("bb.address", $builtin),
            ") OR EXISTS (SELECT 1 FROM mailbox_addresses ba WHERE ba.mailbox_id = ",
            $mailbox,
            " AND ",
            builtin_address!("ba.address", $builtin),
            ")))"
        )
    };
}

/// `inboundReplyTarget`'s window (`api/src/mailbox/inbound/threads.ts:233-238`, `visibleLinks` for a
/// key on every address): the newest visible message of thread `$thread` in workspace `$workspace`,
/// with the addresses it is linked to. `$address` and `$message` narrow it, or are NULL.
macro_rules! reply_target {
    ($workspace:literal, $thread:literal, $address:literal, $message:literal) => {
        concat!(
            "SELECT l.message_id AS id, array_agg(l.mailbox_id ORDER BY l.mailbox_id) AS address_ids \
             FROM mailbox_messages l \
             WHERE NOT EXISTS (SELECT FROM mailboxes ended WHERE ended.id = l.mailbox_id \
             AND ended.delete_after <= statement_timestamp()) \
             AND l.held_reason IS NULL AND l.workspace_id = ",
            $workspace,
            " AND (",
            $address,
            " IS NULL OR l.mailbox_id = ",
            $address,
            ") AND l.thread_id = ",
            $thread,
            " AND (",
            $message,
            " IS NULL OR l.message_id = ",
            $message,
            ") GROUP BY l.received_at, l.message_id ORDER BY l.received_at DESC, l.message_id DESC LIMIT 1"
        )
    };
}

/// Whether the mailbox `$mailbox` in `credential.workspace_id` stores a display name containing an
/// RFC 2047 encoded word (`=?`), which only TypeScript decodes before screening.
macro_rules! encoded_mailbox_name {
    ($mailbox:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM mailboxes bn WHERE bn.id = ",
            $mailbox,
            " AND bn.workspace_id = credential.workspace_id AND bn.display_name IS NOT NULL AND position('=?' in bn.display_name) > 0)"
        )
    };
}

/// Whether a thread start is answered here. `$4` the address ID, `$5` the built-in domain or NULL.
macro_rules! create_shape {
    () => {
        concat!(
            "(",
            workspace_key!(),
            " AND ",
            hosted_workspace!(),
            " AND NOT ",
            builtin_mailbox!("$4::text", "$5"),
            " AND NOT ",
            encoded_mailbox_name!("$4::text"),
            ")"
        )
    };
}

/// Whether a reply is answered here. `$4` the thread, `$5` the address ID or NULL, `$6` the message
/// to answer or NULL, `$7` the built-in domain or NULL, `$8` whether the reply quotes its parent.
/// A thread with no visible target, or one linked to several addresses, is answered (404, 409).
/// C0/C1 control and Unicode noncharacter code points rejected by
/// `html_screen::inspect_html_supported` (excluding tab, LF, FF, CR), matching `html_screen.rs`
/// so `GATE_REPLY` leaves quoted parents carrying them to TypeScript uncharged.
macro_rules! unsupported_html_char_sql {
    () => {
        r"'[\u0001-\u0008\u000b\u000e-\u001f\u007f-\u009f\ufdd0-\ufdef\ufffe\uffff\U0001fffe-\U0001ffff\U0002fffe-\U0002ffff\U0003fffe-\U0003ffff\U0004fffe-\U0004ffff\U0005fffe-\U0005ffff\U0006fffe-\U0006ffff\U0007fffe-\U0007ffff\U0008fffe-\U0008ffff\U0009fffe-\U0009ffff\U000afffe-\U000affff\U000bfffe-\U000bffff\U000cfffe-\U000cffff\U000dfffe-\U000dffff\U000efffe-\U000effff\U000ffffe-\U000fffff\U0010fffe-\U0010ffff]'"
    };
}

macro_rules! reply_shape {
    () => {
        concat!(
            "(",
            workspace_key!(),
            " AND ",
            hosted_workspace!(),
            " AND NOT EXISTS (SELECT 1 FROM (",
            reply_target!(
                "credential.workspace_id",
                "$4::text",
                "$5::text",
                "$6::text"
            ),
            ") v JOIN mail_messages m ON m.id = v.id WHERE cardinality(v.address_ids) = 1 AND (",
            builtin_mailbox!("v.address_ids[1]", "$7"),
            " OR ",
            encoded_mailbox_name!("v.address_ids[1]"),
            " OR ($8::bool AND (m.text IS NULL OR m.html IS NOT NULL OR ($9::bool AND CASE WHEN octet_length(m.text) > 32768 THEN true ELSE m.text ~ ",
            unsupported_html_char_sql!(),
            " OR coalesce(m.from_name, '') ~ ",
            unsupported_html_char_sql!(),
            " OR m.from_address ~ ",
            unsupported_html_char_sql!(),
            " END))))))"
        )
    };
}

/// The key's statement of a thread route. TypeScript applies `idempotencyGate` only to
/// `POST /v1/emails/send` and `POST /v1/emails/batch` (`api/src/auth/keys.ts:284`), so thread
/// routes charge duplicate in-flight requests as `authenticate_gated` does here.
macro_rules! thread_gate {
    ($name:literal, $params:expr, $shape:expr) => {
        crate::reads::read_statement_gated!($name, $params, $shape, "SELECT true AS gated")
    };
}

static GATE_CREATE: Statement = thread_gate!(
    "send_r8b_et_gate_create",
    crate::reads::auth_params!(Type::TEXT, Type::TEXT),
    create_shape!()
);

static GATE_REPLY: Statement = thread_gate!(
    "send_r8b_et_gate_reply",
    crate::reads::auth_params!(
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::BOOL
    ),
    reply_shape!()
);

/// Non-charging authentication and eligibility probe used before parsing an inbound thread's `html`.
static GATE_THREAD_HTML_PROBE: Statement = crate::reads::read_statement_gated!(
    "send_r8b_et_gate_html_probe",
    crate::reads::auth_params!(),
    "false",
    concat!(
        "SELECT coalesce((NOT credential.ended AND credential.grant_id IS NULL AND credential.sender_id IS NULL AND ",
        workspace_key!(),
        " AND ",
        hosted_workspace!(),
        " AND coalesce((SELECT b.used FROM api_request_budgets b WHERE b.workspace_id = credential.workspace_id AND b.key_id = credential.id AND b.window_start = date_trunc('minute', now())), 0) < credential.max_requests), false) AS allow_parse"
    )
);

/// Read-only endpoint prefetch used outside the verification transaction so notice HTML screening
/// never runs under transaction locks.
static ENDPOINT_PREFETCH: Statement = Statement::read(
    "send_r8b_et_endpoint_prefetch",
    TEXT_2,
    "SELECT h.id, h.type, h.verified, h.encrypted_target FROM mailbox_webhooks h WHERE h.workspace_id = $1 AND h.key = $2 LIMIT 1",
);

/// `api/src/mailbox/store.ts workspaceSender` for mailbox `$b`: a permanent address, or a persistent
/// inbox created with sending on.
macro_rules! workspace_sender {
    ($b:literal) => {
        concat!(
            "(",
            $b,
            ".expires_at IS NULL AND ",
            $b,
            ".delete_after IS NULL AND (",
            $b,
            ".kind <> 'inbox' OR (",
            $b,
            ".retention_mode = 'forever' AND coalesce((",
            $b,
            ".send_limits->>'perDay')::numeric, 0) > 0)))"
        )
    };
}

/// A name `automated_from_name` reads exactly: printable ASCII with no encoded word.
macro_rules! plain_name {
    ($name:literal) => {
        concat!(
            "(",
            $name,
            " ~ '^[ -~]*$' AND position('=?' in ",
            $name,
            ") = 0)"
        )
    };
}

/// The key's statement of `sendEndpointVerification`: `$4` the built-in domain or NULL, `$5` the
/// body's `from` or NULL, `$6` that lowercased. Answered here for a workspace on the shared
/// connection with no address on the built-in domain (`cannotAsk` then never refuses), whose name
/// and whose senders' display names `automated_from_name` reads exactly, and that has the sender
/// `senderBox` would choose: `from` when it names a mailbox that sends for the workspace, else any
/// that does. A request with no such sender is TypeScript's `FORWARD_SENDER_REQUIRED` to word.
static GATE_VERIFY: Statement = crate::reads::read_statement_gated!(
    "send_r8b_et_gate_verify",
    crate::reads::auth_params!(Type::TEXT, Type::TEXT, Type::TEXT),
    concat!(
        hosted_workspace!(),
        " AND ($4::text IS NULL OR (NOT EXISTS (SELECT 1 FROM mailboxes b \
         WHERE b.workspace_id = credential.workspace_id AND ",
        builtin_address!("b.address", "$4"),
        ") AND NOT EXISTS (SELECT 1 FROM mailbox_addresses a \
         WHERE a.workspace_id = credential.workspace_id AND ",
        builtin_address!("a.address", "$4"),
        "))) AND coalesce((SELECT ",
        plain_name!("w.name"),
        " FROM workspaces w WHERE w.id = credential.workspace_id), true) \
         AND NOT EXISTS (SELECT 1 FROM mailboxes b WHERE b.workspace_id = credential.workspace_id AND ",
        workspace_sender!("b"),
        " AND b.display_name IS NOT NULL AND NOT ",
        plain_name!("b.display_name"),
        ") AND EXISTS (SELECT 1 FROM mailboxes b WHERE b.workspace_id = credential.workspace_id AND ",
        workspace_sender!("b"),
        " AND ($5::text IS NULL OR b.id = $5::text OR b.id = (SELECT a.mailbox_id FROM mailbox_addresses a \
         WHERE a.workspace_id = credential.workspace_id AND a.address = $6::text)))"
    ),
    "SELECT true AS gated"
);

const TEXT_2: &[Type] = &[Type::TEXT, Type::TEXT];
const TEXT_4: &[Type] = &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT];
const TEXT_5: &[Type] = &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT];

/// `idempotent()`'s claim, committed before the classifier is asked: `$1` the workspace, `$2` the
/// key's ID, `$3` the request path, `$4` the Idempotency-Key, `$5` the request's hash.
static CLAIM: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8b_et_claim",
        TEXT_5,
        db::hosted_fixture_sql(include_str!("../../fixtures/hosted/statements/claim.sql")),
    )
});

/// `complete`: `$1` the result, then the claim's scope.
static CLAIM_COMPLETE: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8b_et_claim_complete",
        &[Type::JSONB, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/claim-complete.sql"
        )),
    )
});

/// `completeHeld`: the claim only while it is still this request's, pending and with its hash (`$6`).
static CLAIM_COMPLETE_FENCED: Statement = Statement::write(
    "send_r8b_et_claim_complete_fenced",
    &[
        Type::JSONB,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE sending_idempotency SET result = $1::jsonb WHERE workspace_id = $2 AND actor_key_id = $3 \
     AND path = $4 AND request_key = $5 AND result IS NULL AND request_hash = $6 RETURNING 1 AS held",
);

/// `freeCrashedKey`: a pending claim of this request over ten minutes old by the database's clock.
static CLAIM_FREE_CRASHED: Statement = Statement::write(
    "send_r8b_et_claim_free_crashed",
    TEXT_5,
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 \
     AND request_key = $4 AND result IS NULL AND request_hash = $5 \
     AND created_at < clock_timestamp() - make_interval(secs => 600) RETURNING 1 AS freed",
);

/// `release`: a claim with no result.
static CLAIM_RELEASE: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8b_et_claim_release",
        TEXT_4,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/claim-release.sql"
        )),
    )
});

/// `release(db, scope, held)`: only a claim that is still this request's, by its hash.
static CLAIM_RELEASE_FENCED: Statement = Statement::write(
    "send_r8b_et_claim_release_fenced",
    TEXT_5,
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 \
     AND request_key = $4 AND result IS NULL AND request_hash = $5",
);

/// A mailbox `b` as `mailbox_row` reads it. `ended`: `mailboxFor` finds no mailbox past its
/// `delete_after`.
macro_rules! mailbox_columns {
    () => {
        "b.id, b.workspace_id, b.domain_id, b.address, b.display_name, b.kind, b.retention_mode, \
         b.send_limits, b.expires_at::text AS expires_at, b.delete_after::text AS delete_after, \
         coalesce(b.delete_after <= statement_timestamp(), false) AS ended"
    };
}

/// `mailboxFor` (`api/src/mailbox/routes.ts:61-67`): `$1` the workspace, `$2` the address ID.
static MAILBOX: Statement = Statement::read(
    "send_r8b_et_mailbox",
    TEXT_2,
    concat!(
        "SELECT ",
        mailbox_columns!(),
        " FROM mailboxes b WHERE b.workspace_id = $1 AND b.id = $2"
    ),
);

/// `senderAddress` and `prepareReply`'s own addresses: `$1` the mailbox, `$2` the body's `from` or
/// NULL. `owned`: `from` when the mailbox has it, its public address when no `from` was given.
static SENDER: Statement = Statement::read(
    "send_r8b_et_sender",
    TEXT_2,
    "SELECT (SELECT a.address FROM mailbox_addresses a WHERE a.mailbox_id = $1 \
       AND CASE WHEN $2::text IS NULL THEN a.kind = 'public' ELSE a.address = $2::text END LIMIT 1) AS owned, \
     ARRAY(SELECT a.address FROM mailbox_addresses a WHERE a.mailbox_id = $1) AS own",
);

/// `inboundReplyTarget`: `$1` the workspace, `$2` the thread, `$3` the address ID or NULL, `$4` the
/// message to answer or NULL. The parent as `Original` reads it, and the addresses it is linked to.
static REPLY_TARGET: Statement = Statement::read(
    "send_r8b_et_reply_target",
    TEXT_4,
    concat!(
        "SELECT m.id, m.thread_id, m.direction, m.message_id, m.in_reply_to, m.\"references\" AS refs, \
         m.subject, m.from_address, m.from_name, m.\"to\" AS to_list, m.cc AS cc_list, \
         m.reply_to AS reply_to_list, coalesce(m.sent_at, m.received_at)::text AS sent, m.text, \
         m.html IS NOT NULL AS has_html, m.headers, m.automated, m.sending_email_id, v.address_ids \
         FROM (",
        reply_target!("$1::text", "$2::text", "$3::text", "$4::text"),
        ") v JOIN mail_messages m ON m.id = v.id"
    ),
);

/// `replyParentId`: `$1` the parent's email, `$2` the workspace. What Amazon SES accepted it as.
static PROVIDER: Statement = Statement::read(
    "send_r8b_et_provider",
    TEXT_2,
    "SELECT e.provider_id, e.region FROM sending_emails e WHERE e.id = $1 AND e.workspace_id = $2",
);

/// `lockEndpoint`: `$1` the workspace, `$2` the endpoint's name.
static ENDPOINT_BY_NAME: Statement = Statement::write(
    "send_r8b_et_endpoint_by_name",
    TEXT_2,
    "SELECT h.id, h.type FROM mailbox_webhooks h WHERE h.workspace_id = $1 AND h.key = $2 LIMIT 1",
);

/// The transaction's lock wait as it was, and one second from here on (`lockEndpoint`).
static ENDPOINT_SHORT_WAIT: Statement = Statement::write(
    "send_r8b_et_endpoint_short_wait",
    &[],
    "SELECT current_setting('lock_timeout') AS prior, set_config('lock_timeout', '1s', true) AS applied",
);

/// `$1` the workspace, `$2` the endpoint's ID. The row, locked until the transaction ends.
static ENDPOINT_LOCK: Statement = Statement::write(
    "send_r8b_et_endpoint_lock",
    TEXT_2,
    "SELECT h.id, h.type, h.key, h.verified, h.encrypted_target FROM mailbox_webhooks h \
     WHERE h.workspace_id = $1 AND h.id = $2 FOR UPDATE",
);

/// `$1` the lock wait to put back.
static ENDPOINT_RESTORE_WAIT: Statement = Statement::write(
    "send_r8b_et_endpoint_restore_wait",
    &[Type::TEXT],
    "SELECT set_config('lock_timeout', $1, true) AS applied",
);

/// `senderBox` with a `from`: `$1` the workspace, `$2` `from` as a mailbox ID, `$3` `from` lowercased
/// as an address.
static SENDER_BOX_FROM: Statement = Statement::write(
    "send_r8b_et_sender_box_from",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "SELECT ",
        mailbox_columns!(),
        " FROM mailboxes b WHERE b.workspace_id = $1 AND (b.id = $2 OR b.id = (SELECT a.mailbox_id \
         FROM mailbox_addresses a WHERE a.workspace_id = $1 AND a.address = $3)) LIMIT 1"
    ),
);

/// `permanentSenders`: `$1` the workspace. Its permanent addresses, then its persistent inboxes that
/// send, each oldest first, those at a host that receives mail now before any other.
static PERMANENT_SENDERS: Statement = Statement::write(
    "send_r8b_et_permanent_senders",
    &[Type::TEXT],
    concat!(
        "SELECT ",
        mailbox_columns!(),
        " FROM mailboxes b WHERE b.workspace_id = $1 AND ",
        workspace_sender!("b"),
        " ORDER BY b.kind = 'inbox', (SELECT md.status = 'active' FROM mailbox_domains md \
         WHERE md.id = b.domain_id AND md.workspace_id = $1) IS NOT TRUE, b.created_at, b.id LIMIT 20"
    ),
);

/// `mayLink` (`api/src/domains/link-domains.ts:173`, `core/states.ts workspacePaused`): `$1` the
/// workspace.
static LINK_ALLOWED: Statement = Statement::write(
    "send_r8b_et_link_allowed",
    &[Type::TEXT],
    "SELECT NOT (EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = $1 AND pc.paused_at IS NOT NULL) \
       OR EXISTS (SELECT 1 FROM sender_standing s WHERE s.workspace_id = $1 AND s.step = 'pause')) AS ok",
);

/// `recordLinkUse` of a forward's link, which counts no recipients: `$1` the workspace, `$2` the
/// link domain. The workspace's row is what lets the link domain serve the link.
static LINK_USE: Statement = Statement::write(
    "send_r8b_et_link_use",
    TEXT_2,
    "INSERT INTO link_fallback_days AS f(workspace_id, host, day, recipients) \
     VALUES ($1, $2, (now() AT TIME ZONE 'UTC')::date, 0) \
     ON CONFLICT (workspace_id, host, day) DO UPDATE SET recipients = f.recipients + excluded.recipients \
     RETURNING f.recipients",
);

/// `requestConfirmation`: `$1` the workspace, `$2` the recipient's hash. Until when it declined.
static DECLINED: Statement = Statement::write(
    "send_r8b_et_declined",
    TEXT_2,
    "SELECT (declined_at + interval '30 days')::text AS until FROM mail_forward_declines \
     WHERE workspace_id = $1 AND address_hash = $2 AND declined_at > now() - interval '30 days' LIMIT 1",
);

/// `debit` by the day (`api/src/webhooks/endpoints.ts:386-391`): `$1` the workspace, `$2` the
/// budget's key, `$3` its limit. No row once the day's limit is used.
static DEBIT: Statement = Statement::write(
    "send_r8b_et_debit",
    &[Type::TEXT, Type::TEXT, Type::INT4],
    "INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used) \
     VALUES ($1, $2, date_trunc('day', now()), 1) \
     ON CONFLICT (workspace_id, key_id) DO UPDATE SET \
       used = CASE WHEN b.window_start = excluded.window_start THEN b.used + 1 ELSE 1 END, \
       window_start = excluded.window_start \
     WHERE b.window_start <> excluded.window_start OR b.used < $3 RETURNING 1 AS charged",
);

/// The new link, which replaces the earlier one: `$1` the token's hash, `$2` the address the request
/// comes from, `$3` the workspace, `$4` the endpoint.
static PROOF: Statement = Statement::write(
    "send_r8b_et_proof",
    TEXT_4,
    "UPDATE mailbox_webhooks SET proof_hash = $1, expires_at = now() + interval '24 hours', \
     requested_at = now(), request_from = $2, declined_at = NULL WHERE workspace_id = $3 AND id = $4",
);

/// `automatedFromName`: `$1` the workspace.
static WORKSPACE_NAME: Statement = Statement::write(
    "send_r8b_et_workspace_name",
    &[Type::TEXT],
    "SELECT w.name FROM workspaces w WHERE w.id = $1",
);

/// `findEndpoint`: `$1` the workspace, `$2` the endpoint's name. The row as `RawEndpoint` reads it
/// (`reads/webhooks_endpoints.rs endpoint_json`); a write's answer carries no last error.
static ENDPOINT_VIEW: Statement = Statement::read(
    "send_r8b_et_endpoint_view",
    TEXT_2,
    "SELECT jsonb_build_object('id', x.id, 'key', x.key, 'type', x.type, 'url', x.url, 'verified', x.verified, \
       'expiresAt', x.expires_at::text, 'declinedAt', x.declined_at::text, 'createdAt', x.created_at::text, \
       'paused', x.paused, 'reconfirm', x.reconfirm, 'encryptedTarget', x.encrypted_target, 'perMinute', x.per_minute, \
       'retryOnTimeout', x.retry_on_timeout, 'idempotent', x.idempotent, 'requestFrom', x.request_from, \
       'lastError', NULL::text) AS endpoint \
     FROM mailbox_webhooks x WHERE x.workspace_id = $1 AND x.key = $2 LIMIT 1",
);

/// SQL statements registered by `sends::endpoints_threads` (prefix `send_r8b_et_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GATE_CREATE,
        &GATE_REPLY,
        &GATE_THREAD_HTML_PROBE,
        &GATE_VERIFY,
        &ENDPOINT_PREFETCH,
        LazyLock::force(&CLAIM),
        LazyLock::force(&CLAIM_COMPLETE),
        &CLAIM_COMPLETE_FENCED,
        &CLAIM_FREE_CRASHED,
        LazyLock::force(&CLAIM_RELEASE),
        &CLAIM_RELEASE_FENCED,
        &MAILBOX,
        &SENDER,
        &REPLY_TARGET,
        &PROVIDER,
        &ENDPOINT_BY_NAME,
        &ENDPOINT_SHORT_WAIT,
        &ENDPOINT_LOCK,
        &ENDPOINT_RESTORE_WAIT,
        &SENDER_BOX_FROM,
        &PERMANENT_SENDERS,
        &LINK_ALLOWED,
        &LINK_USE,
        &DECLINED,
        &DEBIT,
        &PROOF,
        &WORKSPACE_NAME,
        &ENDPOINT_VIEW,
    ]
}

// ---------- refusals ----------

fn refusal(status: StatusCode, code: &'static str, message: impl Into<String>) -> Failure {
    Failure::known(status, code, message)
}

fn field_refusal(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: &'static str,
) -> Failure {
    let mut failure = refusal(status, code, message);
    failure.field = Some(field);
    failure
}

/// `mailboxFor`'s 404, for a mailbox that is missing, another workspace's or past its `delete_after`.
fn address_not_found() -> Failure {
    refusal(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        "Receiving address was not found.",
    )
}

/// What the key's statement left to TypeScript and a concurrent change brought back after the key
/// was charged: the request is rolled back and the caller retries, as after any conflicting change
/// (`core/errors.ts` DATABASE_CONFLICT).
fn raced() -> Failure {
    refusal(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
    .retry("1")
}

/// `api/src/mailbox/routes.ts:810`: a reply's threading headers come from its parent.
fn threading_header_not_allowed() -> Failure {
    field_refusal(
        StatusCode::UNPROCESSABLE_ENTITY,
        "THREADING_HEADER_NOT_ALLOWED",
        "Replies set In-Reply-To and References from the original message. Remove them from headers.",
        "headers",
    )
}

fn in_progress() -> Failure {
    refusal(
        StatusCode::CONFLICT,
        "IDEMPOTENCY_IN_PROGRESS",
        "Another request with this Idempotency-Key is still running. Retry with the same key after Retry-After; do not repeat the request with a new key.",
    )
    .retry("1")
}

/// `completeHeld`'s refusal: the claim was no longer this request's, so its rows were rolled back.
fn claim_lost() -> Failure {
    let mut failure = refusal(
        StatusCode::INTERNAL_SERVER_ERROR,
        "IDEMPOTENCY_CLAIM_LOST",
        "This request lost its Idempotency-Key before it finished, so it wrote nothing. Retry with the same key.",
    );
    failure.retryable = true;
    failure
}

// ---------- the Idempotency-Key ----------

/// JavaScript's truthiness of a JSON value (absent is undefined).
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

/// A claim of this request (its hash) that holds no result and that no open transaction holds.
fn pending(state: &Map<String, Value>, hash: &str) -> bool {
    !truthy(state.get("busy"))
        && state.get("hash").and_then(Value::as_str) == Some(hash)
        && !truthy(state.get("previous"))
}

/// `Date.parse` of the claim's `createdAt`; one that does not parse is NaN, never ten minutes old.
fn claim_age_ms(state: &Map<String, Value>, now_ms: i64) -> Option<i64> {
    let created = state.get("createdAt")?.as_str()?;
    Some(now_ms - clock::ms_from_json(created)?)
}

/// `crashed`: such a claim at least ten minutes old.
fn crashed(state: &Map<String, Value>, hash: &str, now_ms: i64) -> bool {
    pending(state, hash) && claim_age_ms(state, now_ms).is_some_and(|age| age >= CRASHED_MS)
}

/// A stored result as `JSON.stringify` writes what the driver parsed of a jsonb column: an object's
/// members in Postgres's order (shorter names first, then by bytes).
fn write_jsonb_order(value: &Value, out: &mut String) -> Result<(), Failure> {
    match value {
        Value::Array(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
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
            for (at, name) in names.into_iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(name).map_err(|_| Failure::internal())?);
                out.push(':');
                write_jsonb_order(members.get(name).ok_or_else(Failure::internal)?, out)?;
            }
            out.push('}');
        }
        scalar => out.push_str(&serde_json::to_string(scalar).map_err(|_| Failure::internal())?),
    }
    Ok(())
}

/// `core/idempotency.ts replay`: the stored `InboundMessage` of a finished request, or why there is
/// none to give. The parent, the recipients and the mailbox are never read again for a replay.
fn replay(state: &Map<String, Value>, hash: &str, now_ms: i64) -> Result<String, Failure> {
    if truthy(state.get("busy")) {
        return Err(in_progress());
    }
    if state.get("hash").and_then(Value::as_str) != Some(hash) {
        return Err(refusal(
            StatusCode::CONFLICT,
            "IDEMPOTENCY_CONFLICT",
            "This Idempotency-Key was already used with a different request. Use a new key for a new request.",
        ));
    }
    let stored = state.get("previous");
    let flagged =
        |name: &str| stored.and_then(|stored| stored.get(name)) == Some(&Value::Bool(true));
    if flagged("unknown") {
        return Err(refusal(
            StatusCode::CONFLICT,
            "IDEMPOTENCY_OUTCOME_UNKNOWN",
            "The original request failed after it may have committed. Check whether it took effect before starting another request.",
        ));
    }
    if flagged("oversized") {
        let id = stored
            .and_then(|stored| stored.get("id"))
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty());
        let mut failure = refusal(
            StatusCode::CONFLICT,
            "IDEMPOTENT_RESPONSE_TOO_LARGE",
            format!(
                "This Idempotency-Key already completed{}, but its response exceeded the replay size limit. Fetch the resource instead of repeating the request.",
                id.map(|id| format!(" ({id})")).unwrap_or_default()
            ),
        );
        failure.details = id.map(|id| Box::new(Details::Json(json!([{ "id": id }]))));
        return Err(failure);
    }
    let Some(stored) = stored.filter(|stored| truthy(Some(*stored))) else {
        if claim_age_ms(state, now_ms).is_some_and(|age| age >= CRASHED_MS) {
            return Err(refusal(
                StatusCode::CONFLICT,
                "IDEMPOTENCY_OUTCOME_UNKNOWN",
                "No result was recorded within ten minutes. Check whether the request took effect before starting another.",
            ));
        }
        return Err(in_progress());
    };
    let mut body = String::new();
    write_jsonb_order(stored, &mut body)?;
    Ok(body)
}

/// `stored` (`core/idempotency.ts`): the answer itself, or only the message it made when the answer
/// is too large to replay.
fn stored_result(body: &str, message_id: &str) -> Result<Value, Failure> {
    if body.len() <= MAX_IDEMPOTENT_RESULT_BYTES {
        return serde_json::from_str(body).map_err(|_| Failure::internal());
    }
    Ok(json!({ "oversized": true, "id": message_id }))
}

/// A request's claim on its Idempotency-Key.
struct Claim<'a> {
    db: &'a Database,
    fence: bool,
    workspace: &'a str,
    key_id: &'a str,
    path: &'a str,
    keyed: &'a Keyed,
}

impl Claim<'_> {
    fn scope(&self) -> [&(dyn ToSql + Sync); 4] {
        [&self.workspace, &self.key_id, &self.path, &self.keyed.key]
    }

    fn scope_and_hash(&self) -> [&(dyn ToSql + Sync); 5] {
        [
            &self.workspace,
            &self.key_id,
            &self.path,
            &self.keyed.key,
            &self.keyed.hash,
        ]
    }

    async fn take_once(&self) -> Result<Option<Map<String, Value>>, Failure> {
        let rows = self.db.query(&CLAIM, &self.scope_and_hash()).await?;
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
    async fn take(&self) -> Result<Option<Map<String, Value>>, Failure> {
        let mut state = self.take_once().await?;
        let stale = state
            .as_ref()
            .is_some_and(|state| crashed(state, &self.keyed.hash, clock::unix_ms()));
        if self.fence && stale {
            self.db
                .query(&CLAIM_FREE_CRASHED, &self.scope_and_hash())
                .await?;
            state = self.take_once().await?;
            // Still pending: younger by the database's clock, or another retry's new claim. Either
            // is in flight.
            if state
                .as_ref()
                .is_some_and(|state| pending(state, &self.keyed.hash))
            {
                return Err(in_progress());
            }
        }
        Ok(state)
    }

    /// Frees the claim of a request that wrote nothing (under the fence, only while it is still
    /// this request's). Best effort, as TypeScript's.
    async fn release(&self) {
        let released = if self.fence {
            self.db
                .query(&CLAIM_RELEASE_FENCED, &self.scope_and_hash())
                .await
        } else {
            self.db.query(&CLAIM_RELEASE, &self.scope()).await
        };
        if released.is_err() {
            tracing::warn!(code = "IDEMPOTENCY_CLAIM_NOT_RELEASED");
        }
    }

    /// `completeHeld` under the fence (false when the claim is no longer this request's), else
    /// `complete`.
    async fn complete(&self, tx: &mut WriteTx<'_>, result: &Value) -> Result<bool, Failure> {
        if self.fence {
            let values: [&(dyn ToSql + Sync); 6] = [
                result,
                &self.workspace,
                &self.key_id,
                &self.path,
                &self.keyed.key,
                &self.keyed.hash,
            ];
            let rows = tx
                .query(&CLAIM_COMPLETE_FENCED, &values)
                .await
                .map_err(db::DbError::into_failure)?;
            return Ok(rows.len() == 1);
        }
        let values: [&(dyn ToSql + Sync); 5] = [
            result,
            &self.workspace,
            &self.key_id,
            &self.path,
            &self.keyed.key,
        ];
        tx.query(&CLAIM_COMPLETE, &values)
            .await
            .map_err(db::DbError::into_failure)?;
        Ok(true)
    }
}

// ---------- what a message is resolved from ----------

/// Where a statement runs: on a pooled connection before the transaction (the classifier's pass),
/// or inside the transaction that queues the message.
enum Exec<'a, 'b> {
    Pool(&'a Database),
    Tx(&'a mut WriteTx<'b>),
}

impl Exec<'_, '_> {
    async fn query(
        &mut self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, Failure> {
        match self {
            Self::Pool(db) => db.query(statement, values).await,
            Self::Tx(tx) => tx.query(statement, values).await.map_err(map_db_error),
        }
    }
}

/// The caller of a thread route, as `send_from_mailbox` and the resolution read it.
struct Site<'a> {
    settings: &'a Owned,
    workspace: &'a str,
    actor: MailboxActor,
    /// `workspaceOperator` (`api/src/mailbox/routes.ts:57-60`): an unrestricted manage key that is
    /// not an agent's.
    as_workspace: bool,
}

/// One limit of `mailboxes.send_limits`, where a number, as `mailbox_core` reads a stored limit: the
/// whole number that compares with a count as the stored one does. No API writes anything but a
/// whole number; one that is not is never read as 0 (off).
fn send_limit(limits: &Value, name: &str) -> Option<i32> {
    let value = limits.get(name)?;
    if let Some(whole) = value.as_i64() {
        let capped = if whole < 0 { i32::MIN } else { i32::MAX };
        return Some(i32::try_from(whole).unwrap_or(capped));
    }
    let number = value.as_f64()?;
    #[allow(clippy::cast_possible_truncation)] // `as` saturates, which is the cap wanted here.
    let limit = number.ceil() as i32;
    Some(if limit == 0 { -1 } else { limit })
}

/// A row of `mailbox_columns!`.
fn mailbox_row(row: &Row) -> Result<MailboxRow, Failure> {
    let kind = match column::<String>(row, "kind")?.as_str() {
        "address" => MailboxKind::Address,
        "inbox" => MailboxKind::Inbox,
        _ => return Err(Failure::internal()),
    };
    let retention_mode = match column::<String>(row, "retention_mode")?.as_str() {
        "default" => RetentionMode::Default,
        "forever" => RetentionMode::Forever,
        "ephemeral" => RetentionMode::Ephemeral,
        _ => return Err(Failure::internal()),
    };
    let limits: Value = column(row, "send_limits")?;
    Ok(MailboxRow {
        id: column(row, "id")?,
        workspace_id: column(row, "workspace_id")?,
        domain_id: column(row, "domain_id")?,
        address: column(row, "address")?,
        display_name: column(row, "display_name")?,
        kind,
        retention_mode,
        send_limits: SendLimits {
            per_hour: send_limit(&limits, "perHour"),
            per_day: send_limit(&limits, "perDay"),
            per_recipient_per_hour: send_limit(&limits, "perRecipientPerHour"),
            per_thread_per_10_minutes: send_limit(&limits, "perThreadPer10Minutes"),
        },
        expires_at: column(row, "expires_at")?,
        delete_after: column(row, "delete_after")?,
    })
}

/// `mailboxFor` for a key on every address.
async fn mailbox_for(
    exec: &mut Exec<'_, '_>,
    workspace: &str,
    mailbox_id: &str,
) -> Result<MailboxRow, Failure> {
    let rows = exec.query(&MAILBOX, &[&workspace, &mailbox_id]).await?;
    let Some(row) = rows.first() else {
        return Err(address_not_found());
    };
    if column::<bool>(row, "ended")? {
        return Err(address_not_found());
    }
    mailbox_row(row)
}

/// `!mailbox.sendLimits.perDay` of an inbox: it was created with sending off.
fn inbox_cannot_send(mailbox: &MailboxRow) -> bool {
    mailbox.kind == MailboxKind::Inbox && mailbox.send_limits.per_day.unwrap_or(0) == 0
}

/// `replyOnlyRefusal` (`api/src/mailbox/send.ts:287-288`).
fn reply_only_refusal(mailbox: &MailboxRow) -> Failure {
    refusal(
        StatusCode::UNPROCESSABLE_ENTITY,
        "EPHEMERAL_REPLY_ONLY",
        if is_permanent_mailbox(mailbox) {
            "This credential can only reply from this inbox. A workspace owner or admin, or an unrestricted manage key, can start a thread from it."
        } else {
            "An ephemeral inbox cannot start a thread."
        },
    )
}

/// The address a message goes out as, and every address of its mailbox.
struct Sender {
    from: String,
    own: Vec<String>,
}

/// `senderAddress` (`api/src/mailbox/routes.ts:740-752`) for an administrator on a multi-tenant
/// installation: `from` as given (the mailbox's own or any other, which the send then judges), else
/// the mailbox's public address, else its primary one.
async fn sender_address(
    exec: &mut Exec<'_, '_>,
    site: &Site<'_>,
    mailbox: &MailboxRow,
    from: Option<&str>,
) -> Result<Sender, Failure> {
    let rows = exec.query(&SENDER, &[&mailbox.id, &from]).await?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let owned: Option<String> = column(row, "owned")?;
    let own: Vec<String> = column(row, "own")?;
    let from = match from {
        Some(from) => from.to_owned(),
        None => owned.unwrap_or_else(|| mailbox.address.clone()),
    };
    // The key's statement left a mailbox with an address on the built-in domain to TypeScript.
    let host = from.rsplit('@').next().unwrap_or_default();
    if is_builtin_host(site.settings.builtin_domain.as_deref(), host) {
        return Err(raced());
    }
    Ok(Sender { from, own })
}

/// `prepareSend` (`api/src/mailbox/routes.ts:760-769`) under `mailboxFor`.
async fn resolve_create(
    exec: &mut Exec<'_, '_>,
    site: &Site<'_>,
    body: &CreateBody,
) -> Result<OutgoingMailboxMessage, Failure> {
    let mailbox = mailbox_for(exec, site.workspace, &body.address_id).await?;
    // The key's statement left a mailbox storing an RFC 2047 encoded display name to TypeScript.
    if mailbox
        .display_name
        .as_deref()
        .is_some_and(|name| name.contains("=?"))
    {
        return Err(raced());
    }
    if is_reply_only_inbox(&mailbox, site.as_workspace) {
        return Err(reply_only_refusal(&mailbox));
    }
    if inbox_cannot_send(&mailbox) {
        return Err(refusal(
            StatusCode::FORBIDDEN,
            "EPHEMERAL_SEND_DISABLED",
            "Sending is off for this inbox: it was created without send: {\"enabled\": true}. Send from an address or inbox that sends, or create one with send enabled.",
        ));
    }
    let sender = sender_address(exec, site, &mailbox, body.compose.from.as_deref()).await?;
    let threading = split_threading(&body.compose.headers);
    Ok(OutgoingMailboxMessage {
        mailbox,
        actor: site.actor.clone(),
        from: sender.from,
        from_name: None,
        to: body.to.clone(),
        cc: body.cc.clone(),
        bcc: body.bcc.clone(),
        reply_to: body.compose.reply_to.clone(),
        region: None,
        subject: body.subject.clone(),
        text: body.compose.text.clone(),
        html: body.compose.html.clone(),
        attachments: Vec::new(),
        tracking: None,
        screen: None,
        thread_id: None,
        in_reply_to: threading.in_reply_to,
        references: threading.references,
        auto_submitted: body.compose.auto_submitted,
        headers: threading.rest,
        as_workspace: site.as_workspace,
        sealed: false,
        answering: None,
        resolve_sender: true,
        prescreen: None,
    })
}

/// The address of a stored message's sender or recipient (`MailAddress`, whose name a reply does
/// not read).
#[derive(Deserialize)]
struct Party {
    address: String,
}

/// What a reply reads of the message it answers (`mail_messages`).
struct Original {
    id: String,
    thread_id: String,
    outbound: bool,
    message_id: Option<String>,
    in_reply_to: Option<String>,
    references: Vec<String>,
    subject: String,
    from_address: String,
    from_name: Option<String>,
    to: Vec<Party>,
    cc: Vec<Party>,
    reply_to: Vec<Party>,
    /// `Date.parse(sentAt ?? receivedAt)`.
    sent_ms: Option<i64>,
    text: Option<String>,
    has_html: bool,
    /// The values of its stored In-Reply-To headers.
    in_reply_to_headers: Vec<String>,
    automated: bool,
    sending_email_id: Option<String>,
}

/// The values of the stored headers named In-Reply-To (`MailHeader[]`).
fn in_reply_to_headers(headers: &Value) -> Vec<String> {
    let Some(listed) = headers.as_array() else {
        return Vec::new();
    };
    listed
        .iter()
        .filter(|header| {
            header
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| name.to_lowercase() == "in-reply-to")
        })
        .filter_map(|header| header.get("value").and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// `inboundReplyTarget` (`api/src/mailbox/inbound/threads.ts:574-580`): the message a reply answers
/// and the one address it is linked to.
async fn reply_target(
    exec: &mut Exec<'_, '_>,
    workspace: &str,
    thread_id: &str,
    body: &ReplyBody,
) -> Result<(Original, String), Failure> {
    let values: [&(dyn ToSql + Sync); 4] = [
        &workspace,
        &thread_id,
        &body.address_id,
        &body.reply_to_message_id,
    ];
    let rows = exec.query(&REPLY_TARGET, &values).await?;
    let Some(row) = rows.first() else {
        return Err(refusal(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "There is no visible reply target in this conversation.",
        ));
    };
    let mut address_ids: Vec<String> = column(row, "address_ids")?;
    let (Some(address_id), true) = (address_ids.pop(), address_ids.is_empty()) else {
        return Err(field_refusal(
            StatusCode::CONFLICT,
            "ADDRESS_REQUIRED",
            "This message is linked to multiple addresses. Choose the sending address with addressId.",
            "addressId",
        ));
    };
    let Json(references): Json<Vec<String>> = column(row, "refs")?;
    let Json(to): Json<Vec<Party>> = column(row, "to_list")?;
    let Json(cc): Json<Vec<Party>> = column(row, "cc_list")?;
    let Json(reply_to): Json<Vec<Party>> = column(row, "reply_to_list")?;
    let headers: Value = column(row, "headers")?;
    let sent: String = column(row, "sent")?;
    let original = Original {
        id: column(row, "id")?,
        thread_id: column(row, "thread_id")?,
        outbound: column::<String>(row, "direction")? == "outbound",
        message_id: column(row, "message_id")?,
        in_reply_to: column(row, "in_reply_to")?,
        references,
        subject: column(row, "subject")?,
        from_address: column(row, "from_address")?,
        from_name: column(row, "from_name")?,
        to,
        cc,
        reply_to,
        sent_ms: clock::ms_from_iso(&sent),
        text: column(row, "text")?,
        has_html: column(row, "has_html")?,
        in_reply_to_headers: in_reply_to_headers(&headers),
        automated: column(row, "automated")?,
        sending_email_id: column(row, "sending_email_id")?,
    };
    Ok((original, address_id))
}

/// The first of each address, in order (`[...new Set(list)]`).
fn unique(list: Vec<String>) -> Vec<String> {
    let mut kept: Vec<String> = Vec::with_capacity(list.len());
    for item in list {
        if !kept.contains(&item) {
            kept.push(item);
        }
    }
    kept
}

/// `replyRecipients` (`api/src/mailbox/send.ts:591-597`): Reply-To (or From) of an inbound message,
/// the original recipients of an outbound one, never the mailbox's own addresses.
fn reply_recipients(
    original: &Original,
    own: &[String],
    reply_all: bool,
) -> (Vec<String>, Vec<String>) {
    let list = |parties: &[Party]| -> Vec<String> {
        parties
            .iter()
            .map(|party| party.address.to_lowercase())
            .filter(|address| !own.contains(address))
            .collect()
    };
    let author = [Party {
        address: original.from_address.clone(),
    }];
    let to = if original.outbound {
        list(&original.to)
    } else if original.reply_to.is_empty() {
        list(&author)
    } else {
        list(&original.reply_to)
    };
    let cc = if reply_all {
        let mut copied = if original.outbound {
            Vec::new()
        } else {
            list(&original.to)
        };
        copied.extend(list(&original.cc));
        unique(copied)
            .into_iter()
            .filter(|address| !to.contains(address))
            .collect()
    } else {
        Vec::new()
    };
    (unique(to), cc)
}

/// `assertInboundRecipients` (`api/src/mailbox/inbound/threads.ts:583-591`): the reply goes to
/// exactly the addresses that were reviewed.
fn assert_inbound_recipients(
    reviewed: &Reviewed,
    to: &[String],
    cc: &[String],
    bcc: &[String],
) -> Result<(), Failure> {
    let same = |reviewed: &[String], actual: &[String]| {
        let normalized = |list: &[String]| -> Vec<String> {
            unique(
                list.iter()
                    .map(|address| js_trim(address).to_lowercase())
                    .collect(),
            )
        };
        let (reviewed, actual) = (normalized(reviewed), normalized(actual));
        reviewed.len() == actual.len() && actual.iter().all(|address| reviewed.contains(address))
    };
    if same(&reviewed.to, to) && same(&reviewed.cc, cc) && same(&reviewed.bcc, bcc) {
        return Ok(());
    }
    Err(field_refusal(
        StatusCode::CONFLICT,
        "INBOUND_RECIPIENTS_CHANGED",
        "The reply recipients differ from those reviewed. Review To, Cc and Bcc before sending.",
        "expectedRecipients",
    ))
}

/// `NO_REPLY` (`api/src/mailbox/send.ts:41`): an address that reads as one nobody answers. Its
/// letters compare as `/i` compares ASCII ones.
fn no_reply(address: &str) -> bool {
    const NAMES: [&str; 10] = [
        "noreply",
        "no-reply",
        "donotreply",
        "do-notreply",
        "donot-reply",
        "do-not-reply",
        "mailer-daemon",
        "postmaster",
        "bounces",
        "bounce",
    ];
    NAMES.iter().any(|name| {
        let Some(head) = address.get(..name.len()) else {
            return false;
        };
        if !head.eq_ignore_ascii_case(name) {
            return false;
        }
        let rest = &address[name.len()..];
        let mut chars = rest.chars();
        match chars.next() {
            Some('@') => true,
            // `[+._-].*@`: the `.` stops at a line break.
            Some('+' | '.' | '_' | '-') => chars
                .as_str()
                .split(['\n', '\r', '\u{2028}', '\u{2029}'])
                .next()
                .is_some_and(|line| line.contains('@')),
            _ => false,
        }
    })
}

/// `assertReplyable` (`api/src/mailbox/send.ts:598-603`).
fn assert_replyable(
    original: &Original,
    to: &[String],
    allow_automated: bool,
) -> Result<(), Failure> {
    if allow_automated {
        return Ok(());
    }
    if !original.outbound && original.automated {
        return Err(refusal(
            StatusCode::CONFLICT,
            "REPLY_TO_AUTOMATED",
            "The original message is automated (auto-reply, bounce or bulk mail). Replying risks a mail loop; set allowAutomated=true to send anyway.",
        ));
    }
    match to.iter().find(|address| no_reply(address)) {
        None => Ok(()),
        Some(blocked) => Err(field_refusal(
            StatusCode::CONFLICT,
            "REPLY_TO_NO_REPLY",
            format!("{blocked} does not accept replies. Set allowAutomated=true to send anyway."),
            "to",
        )),
    }
}

/// JavaScript's `\s` (and what `String.prototype.trim` removes): WhiteSpace and LineTerminator.
fn js_space(ch: char) -> bool {
    matches!(
        ch,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// `text.trim()`.
fn js_trimmed(text: &str) -> &str {
    text.trim_matches(js_space)
}

/// `text` after `word` at its start, letters compared as `/i` compares ASCII ones.
fn after_word<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let head = text.get(..word.len())?;
    head.eq_ignore_ascii_case(word).then(|| &text[word.len()..])
}

/// One `/^(?:re|fwd?|aw|wg|sv|vs|antw|rif|tr)(?:\[\d+\])?\s*:\s*/i` off the start of a subject.
fn without_reply_prefix(subject: &str) -> Option<&str> {
    const PREFIXES: [&str; 10] = [
        "re", "fwd", "fw", "aw", "wg", "sv", "vs", "antw", "rif", "tr",
    ];
    PREFIXES.iter().find_map(|prefix| {
        let mut rest = after_word(subject, prefix)?;
        if let Some(counted) = rest.strip_prefix('[') {
            let digits = counted.trim_start_matches(|ch: char| ch.is_ascii_digit());
            if digits.len() == counted.len() {
                return None;
            }
            rest = digits.strip_prefix(']')?;
        }
        let rest = rest.trim_start_matches(js_space).strip_prefix(':')?;
        Some(rest.trim_start_matches(js_space))
    })
}

/// `normalizeSubject` (`api/src/mailbox/store.ts:38-42`): the subject without its reply and forward
/// prefixes, at most ten of them.
fn normalize_subject(value: &str) -> &str {
    let mut subject = js_trimmed(value);
    for _ in 0..10 {
        let Some(rest) = without_reply_prefix(subject) else {
            break;
        };
        let next = js_trimmed(rest);
        if next == subject {
            break;
        }
        subject = next;
    }
    subject
}

/// The first `units` UTF-16 code units of `text` (`slice(0, units)`), ending before a character the
/// cut would halve.
fn js_slice(text: &str, units: usize) -> &str {
    let mut used = 0_usize;
    for (at, ch) in text.char_indices() {
        used += ch.len_utf16();
        if used > units {
            return &text[..at];
        }
    }
    text
}

/// `replySubject` (`api/src/mailbox/send.ts:604`).
fn reply_subject(subject: &str) -> String {
    let base = normalize_subject(subject);
    let base = if base.is_empty() {
        "(no subject)"
    } else {
        base
    };
    js_slice(&format!("Re: {base}"), 998).to_owned()
}

/// `wireId` (`api/src/mailbox/send.ts:171`): an ID that fits unfolded on the header's line.
fn wire_id(value: &str, header: &str) -> bool {
    !value.is_empty() && value.bytes().all(wire_byte) && value.len() + 2 + header.len() <= 996
}

/// `normalizeMessageId` (`api/src/mailbox/store.ts:22-27`) of an item that holds no bracketed ID.
fn normalize_message_id(value: &str) -> Option<&str> {
    let trimmed = js_trimmed(value);
    let trimmed = trimmed.strip_prefix('<').unwrap_or(trimmed);
    let trimmed = trimmed.strip_suffix('>').unwrap_or(trimmed);
    let id = js_trimmed(trimmed);
    (!id.is_empty() && id.len() <= 998 && !id.chars().any(js_space)).then_some(id)
}

/// `messageIdList` (`api/src/mailbox/store.ts:28-37`): the bracketed IDs of a header's value, or its
/// items when it brackets none; each once, the last hundred.
fn message_id_list(value: &str) -> Vec<String> {
    let mut bracketed: Vec<String> = Vec::new();
    let mut rest = value;
    // `/<([^<>\s]+)>/g`.
    while let Some(open) = rest.find('<') {
        let inner = &rest[open + 1..];
        let end = inner
            .find(|ch: char| ch == '<' || ch == '>' || js_space(ch))
            .unwrap_or(inner.len());
        if end > 0 && inner[end..].starts_with('>') {
            bracketed.push(inner[..end].to_owned());
            rest = &inner[end + 1..];
        } else {
            rest = inner;
        }
    }
    let list = if bracketed.is_empty() {
        value
            .split(|ch: char| ch == ',' || js_space(ch))
            .filter_map(normalize_message_id)
            .map(str::to_owned)
            .collect()
    } else {
        bracketed
    };
    let mut list = unique(list);
    let extra = list.len().saturating_sub(100);
    list.drain(..extra);
    list
}

/// `replyReferences` (`api/src/mailbox/send.ts:173-179`, RFC 5322 §3.6.4): the parent's References,
/// or its single In-Reply-To when it has none, then the parent itself.
fn reply_references(original: &Original, parent_id: Option<&str>) -> Vec<String> {
    let raw = original.in_reply_to_headers.join(" ");
    let previous = if raw.is_empty() {
        original
            .in_reply_to
            .iter()
            .filter(|id| !id.is_empty())
            .cloned()
            .collect()
    } else {
        message_id_list(&raw)
    };
    let ancestors = if original.references.is_empty() {
        if previous.len() == 1 {
            previous
        } else {
            Vec::new()
        }
    } else {
        original.references.clone()
    };
    let mut references: Vec<String> = ancestors
        .into_iter()
        .filter(|id| Some(id.as_str()) != parent_id && wire_id(id, "References"))
        .collect();
    references.extend(parent_id.map(str::to_owned));
    references
}

/// `sesMessageId` (`api/src/mailbox/store.ts:10`).
fn ses_message_id(provider_id: &str, region: &str) -> String {
    let host = if region == "us-east-1" {
        "email"
    } else {
        region
    };
    format!("{provider_id}@{host}.amazonses.com")
}

/// `replyParentId` (`api/src/mailbox/send.ts:607-616`): the Message-ID the reply answers. A received
/// message may have none; a sent one has the ID Amazon SES accepted it under, once it has.
async fn reply_parent_id(
    exec: &mut Exec<'_, '_>,
    workspace: &str,
    original: &Original,
) -> Result<Option<String>, Failure> {
    if let Some(id) = original
        .message_id
        .as_deref()
        .filter(|id| wire_id(id, "In-Reply-To"))
    {
        return Ok(Some(id.to_owned()));
    }
    if !original.outbound {
        return Ok(None);
    }
    if let Some(email_id) = original
        .sending_email_id
        .as_deref()
        .filter(|id| !id.is_empty())
    {
        let rows = exec.query(&PROVIDER, &[&email_id, &workspace]).await?;
        if let Some(row) = rows.first() {
            let provider_id: Option<String> = column(row, "provider_id")?;
            let region: Option<String> = column(row, "region")?;
            if let Some(provider_id) = provider_id.filter(|id| !id.is_empty()) {
                return Ok(Some(ses_message_id(
                    &provider_id,
                    region.as_deref().unwrap_or_default(),
                )));
            }
        }
    }
    Err(refusal(
        StatusCode::CONFLICT,
        "REPLY_TARGET_NOT_ACCEPTED",
        "The original outbound email has no provider Message-ID. Wait for acceptance or reply to an earlier received message.",
    ))
}

/// `quoted(original).text` (`api/src/mailbox/routes.ts:753-759`) for a parent stored with its text:
/// who wrote it and when, then its lines, each marked.
fn quoted_text(original: &Original, text: &str) -> Result<String, Failure> {
    let who = match original
        .from_name
        .as_deref()
        .filter(|name| !name.is_empty())
    {
        Some(name) => format!("{name} <{}>", original.from_address),
        None => original.from_address.clone(),
    };
    let when = original
        .sent_ms
        .and_then(format_http_date)
        .ok_or_else(Failure::internal)?;
    let lines: Vec<String> = text.split('\n').map(|line| format!("> {line}")).collect();
    Ok(format!("\n\nOn {when}, {who} wrote:\n{}", lines.join("\n")))
}

/// Representative `quoted_html` wrapper used to inspect `html + quote` for parse errors before
/// charging the API key. `quoted_html` escapes `&`, `<`, and `>` in both slots, so markup parse
/// errors depend on this wrapper structure, while `GATE_REPLY` rejects disallowed control and
/// noncharacter code points in the parent text/sender.
const QUOTED_HTML_SENTINEL: &str = "<br><br><div>x</div><blockquote style=\"margin:0 0 0 .8ex;border-left:1px solid #ccc;padding-left:1ex\"><pre>x</pre></blockquote>";

fn thread_html_supported(raw_html: &str, quote: bool) -> Result<bool, Failure> {
    match html_screen::inspect_html_supported(raw_html) {
        HtmlSupport::PassThrough => return Ok(false),
        HtmlSupport::TimedOut => return Err(html_screen::timeout_failure()),
        HtmlSupport::Ok | HtmlSupport::OverLimit => {}
    }
    if quote {
        if !crate::html::check_budget_now() {
            return Err(html_screen::timeout_failure());
        }
        let mut combined = String::with_capacity(raw_html.len() + QUOTED_HTML_SENTINEL.len());
        combined.push_str(raw_html);
        combined.push_str(QUOTED_HTML_SENTINEL);
        match html_screen::inspect_html_supported(&combined) {
            HtmlSupport::PassThrough => return Ok(false),
            HtmlSupport::TimedOut => return Err(html_screen::timeout_failure()),
            HtmlSupport::Ok | HtmlSupport::OverLimit => {}
        }
    }
    Ok(true)
}

/// `quoted(original).html` (`api/src/mailbox/routes.ts:758`) for a plain-text parent (`original.html`
/// is always absent when this module accepts a quoted reply).
fn quoted_html(original: &Original, text: &str) -> Result<String, Failure> {
    let who = match original
        .from_name
        .as_deref()
        .filter(|name| !name.is_empty())
    {
        Some(name) => format!("{name} <{}>", original.from_address),
        None => original.from_address.clone(),
    };
    let when = original
        .sent_ms
        .and_then(format_http_date)
        .ok_or_else(Failure::internal)?;
    let intro = format!("On {when}, {who} wrote:");
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    Ok(format!(
        "<br><br><div>{}</div><blockquote style=\"margin:0 0 0 .8ex;border-left:1px solid #ccc;padding-left:1ex\"><pre>{}</pre></blockquote>",
        esc(&intro),
        esc(text)
    ))
}

/// `inboundReplyTarget`, `mailboxFor`, then `prepareReply` (`api/src/mailbox/routes.ts:770-790`).
async fn resolve_reply(
    exec: &mut Exec<'_, '_>,
    site: &Site<'_>,
    thread_id: &str,
    body: &ReplyBody,
) -> Result<OutgoingMailboxMessage, Failure> {
    let (original, address_id) = reply_target(exec, site.workspace, thread_id, body).await?;
    let mailbox = mailbox_for(exec, site.workspace, &address_id).await?;
    // The key's statement left a mailbox storing an RFC 2047 encoded display name to TypeScript.
    if mailbox
        .display_name
        .as_deref()
        .is_some_and(|name| name.contains("=?"))
    {
        return Err(raced());
    }
    if inbox_cannot_send(&mailbox) {
        return Err(refusal(
            StatusCode::FORBIDDEN,
            "EPHEMERAL_SEND_DISABLED",
            "Replies are off for this inbox: it was created without send: {\"enabled\": true}, and sandbox inboxes never send. Reply from an address or inbox that sends, or create one with send enabled.",
        ));
    }
    let sender = sender_address(exec, site, &mailbox, body.compose.from.as_deref()).await?;
    // The chosen sender is the mailbox's too: never copied back on a reply-all.
    let mut own = sender.own;
    own.push(sender.from.clone());
    let (computed_to, computed_cc) = reply_recipients(&original, &own, body.reply_all);
    let to = body.to.clone().unwrap_or(computed_to);
    let cc = body.cc.clone().unwrap_or(computed_cc);
    if let Some(reviewed) = &body.expected {
        assert_inbound_recipients(reviewed, &to, &cc, &body.bcc)?;
    }
    assert_replyable(&original, &to, body.allow_automated)?;
    let parent_id = reply_parent_id(exec, site.workspace, &original).await?;
    let (quote_t, quote_h) = if body.quote {
        // The key's statement left a parent stored with HTML or without text (or > 32 KiB text when
        // quoting into HTML) to TypeScript; a newer one that arrived since is the retry's.
        let parent = match (original.text.as_deref(), original.has_html) {
            (Some(parent), false) if body.compose.html.is_none() || parent.len() <= 32_768 => {
                parent
            }
            _ => return Err(raced()),
        };
        let qt = body
            .compose
            .text
            .is_some()
            .then(|| quoted_text(&original, parent))
            .transpose()?;
        let qh = body
            .compose
            .html
            .is_some()
            .then(|| quoted_html(&original, parent))
            .transpose()?;
        (qt, qh)
    } else {
        (None, None)
    };
    let text = body
        .compose
        .text
        .as_ref()
        .map(|t| match quote_t.as_deref() {
            Some(q) => format!("{t}{q}"),
            None => t.clone(),
        });
    let html = body
        .compose
        .html
        .as_ref()
        .map(|h| match quote_h.as_deref() {
            Some(q) => format!("{h}{q}"),
            None => h.clone(),
        });
    let references = reply_references(&original, parent_id.as_deref());
    Ok(OutgoingMailboxMessage {
        mailbox,
        actor: site.actor.clone(),
        from: sender.from,
        from_name: None,
        to,
        cc,
        bcc: body.bcc.clone(),
        reply_to: body.compose.reply_to.clone(),
        region: None,
        subject: body
            .subject
            .clone()
            .unwrap_or_else(|| reply_subject(&original.subject)),
        text,
        html,
        attachments: Vec::new(),
        tracking: None,
        screen: None,
        thread_id: Some(original.thread_id),
        in_reply_to: parent_id,
        references,
        auto_submitted: body.compose.auto_submitted,
        headers: body.compose.headers.clone(),
        // For the workspace itself a persistent inbox replies as an address does, to any recipient.
        as_workspace: site.as_workspace,
        sealed: false,
        answering: Some(original.id),
        resolve_sender: true,
        prescreen: None,
    })
}

/// The message of a thread route, resolved from the database as it reads through `exec`.
async fn resolve(
    exec: &mut Exec<'_, '_>,
    site: &Site<'_>,
    request: &Request,
) -> Result<OutgoingMailboxMessage, Failure> {
    match request {
        Request::Create(body) => resolve_create(exec, site, body).await,
        Request::Reply { thread_id, body } => resolve_reply(exec, site, thread_id, body).await,
        Request::Verification { .. } => Err(Failure::internal()),
    }
}

// ---------- the answer ----------

// mailbox/store.ts replyText's line tests, as `reads/remaining_pg.rs` reads them for the thread reads.

/// What `.` leaves out of a line that holds no `\n`.
fn line_end(ch: char) -> bool {
    matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// `/^\s*On\s/i`: what follows the space after "On".
fn after_on(line: &str) -> Option<&str> {
    let rest = after_word(line.trim_start_matches(js_space), "on")?;
    let mut chars = rest.chars();
    chars.next().filter(|ch| js_space(*ch))?;
    Some(chars.as_str())
}

/// `/\swrote:\s*$/i`: what precedes the space before "wrote:".
fn before_wrote(line: &str) -> Option<&str> {
    let body = line.trim_end_matches(js_space);
    let cut = body.len().checked_sub("wrote:".len())?;
    if !body.get(cut..)?.eq_ignore_ascii_case("wrote:") {
        return None;
    }
    let mut chars = body.get(..cut)?.chars();
    chars.next_back().filter(|ch| js_space(*ch))?;
    Some(chars.as_str())
}

/// `/^\s*On\s.{0,300}\swrote:\s*$/i`: an attribution on one line.
fn attribution(line: &str) -> bool {
    let (Some(rest), Some(head)) = (after_on(line), before_wrote(line)) else {
        return false;
    };
    // Where `.{0,300}` starts and where it must end, both counted from the line's start.
    let start = line.len() - rest.len();
    let Some(between) = line.get(start..head.len()) else {
        return false;
    };
    !between.chars().any(line_end) && between.encode_utf16().count() <= 300
}

/// `/^-{2,}\s*(?:Original Message|Forwarded message)\s*-{2,}/i`.
fn forwarded(line: &str) -> bool {
    let rest = line.trim_start_matches('-');
    if line.len() - rest.len() < 2 {
        return false;
    }
    let rest = rest.trim_start_matches(js_space);
    let Some(rest) =
        after_word(rest, "original message").or_else(|| after_word(rest, "forwarded message"))
    else {
        return false;
    };
    rest.trim_start_matches(js_space).starts_with("--")
}

/// `/^_{10,}\s*$/`.
fn ruled(line: &str) -> bool {
    let rest = line.trim_start_matches('_');
    line.len() - rest.len() >= 10 && rest.chars().all(js_space)
}

/// `/^From:\s.+/`.
fn from_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("From:") else {
        return false;
    };
    let mut chars = rest.chars();
    chars.next().is_some_and(js_space) && chars.next().is_some_and(|ch| !line_end(ch))
}

/// `/^(?:Sent|Date):\s/`.
fn sent_header(line: &str) -> bool {
    line.strip_prefix("Sent:")
        .or_else(|| line.strip_prefix("Date:"))
        .is_some_and(|rest| rest.chars().next().is_some_and(js_space))
}

/// `replyText` (`api/src/mailbox/store.ts:44`): plain text without quoted history. It drops "> "
/// lines and everything from a reply attribution line (also one wrapped onto a second line), an
/// "Original Message" or "Forwarded message" rule, a row of underscores, or a From: header followed
/// by Sent: or Date:.
fn reply_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let unix = text.replace("\r\n", "\n");
    let lines: Vec<&str> = unix.split('\n').collect();
    let mut kept: Vec<&str> = Vec::with_capacity(lines.len());
    for (at, line) in lines.iter().copied().enumerate() {
        let next = lines.get(at + 1).copied().unwrap_or("");
        if attribution(line) || (after_on(line).is_some() && before_wrote(next).is_some()) {
            break;
        }
        if forwarded(line) || ruled(line) || (from_header(line) && sent_header(next)) {
            break;
        }
        if line.trim_start_matches(js_space).starts_with('>') {
            continue;
        }
        kept.push(line);
    }
    // `.replace(/\n{3,}/g, '\n\n')`: an empty line is kept, a second one in a row is not.
    let mut out = String::with_capacity(unix.len());
    let mut run = 0_usize;
    for (at, line) in kept.iter().enumerate() {
        if at > 0 {
            run += 1;
            if run <= 2 {
                out.push('\n');
            }
        }
        if !line.is_empty() {
            run = 0;
            out.push_str(line);
        }
    }
    js_trimmed(&out).to_owned()
}

/// `displayText(text)`, noting in `hidden` that it removed something.
fn clean<'a>(text: &'a str, hidden: &mut bool) -> Cow<'a, str> {
    let shown = display_text(text);
    if shown != text {
        *hidden = true;
    }
    shown
}

/// `{ name, address }` as `messageView` answers one.
#[derive(Serialize)]
struct Shown<'a> {
    name: Option<Cow<'a, str>>,
    address: &'a str,
}

fn shown<'a>(party: &'a MailAddress, hidden: &mut bool) -> Shown<'a> {
    Shown {
        name: party.name.as_deref().map(|name| clean(name, hidden)),
        address: &party.address,
    }
}

/// `InboundMessage` (`api/src/mailbox/inbound/threads.ts:250-266`), in `messageView`'s order.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MessageView<'a> {
    simulated: bool,
    id: &'a str,
    thread_id: &'a str,
    address_ids: [&'a str; 1],
    direction: &'a str,
    status: &'a str,
    read: bool,
    error_code: Option<&'a str>,
    suppression_reason: Option<&'a str>,
    from: Shown<'a>,
    to: Vec<Shown<'a>>,
    to_count: usize,
    cc: Vec<Shown<'a>>,
    cc_count: usize,
    reply_to: Vec<Shown<'a>>,
    reply_to_count: usize,
    subject: Cow<'a, str>,
    snippet: Cow<'a, str>,
    text: &'a str,
    reply_text: String,
    received_at: String,
    body_truncated: bool,
    hidden_content: bool,
    attachment_count: i32,
    email_id: Option<&'a str>,
    message_id: Option<&'a str>,
    in_reply_to: Option<&'a str>,
    references: &'a [String],
    references_count: usize,
}

/// `messageView(queued.message, [mailbox.id])`: the message just stored, read (it is the caller's
/// own). It has a text part and no HTML, so `safeMailText` returns the text as written and only
/// reports what `displayText` would remove.
fn message_view(message: &StoredMessage, mailbox_id: &str) -> Result<String, Failure> {
    let text = message.text.as_deref().unwrap_or("");
    let mut hidden = display_text(text) != text;
    let from = shown(&message.from, &mut hidden);
    let to: Vec<Shown<'_>> = message
        .to
        .iter()
        .map(|party| shown(party, &mut hidden))
        .collect();
    let cc: Vec<Shown<'_>> = message
        .cc
        .iter()
        .map(|party| shown(party, &mut hidden))
        .collect();
    let reply_to: Vec<Shown<'_>> = message
        .reply_to
        .iter()
        .map(|party| shown(party, &mut hidden))
        .collect();
    let subject = clean(&message.subject, &mut hidden);
    let snippet = clean(&message.snippet, &mut hidden);
    // `timestamp(row.receivedAt)`: the time Postgres wrote, as JavaScript's toISOString.
    let received_at = clock::ms_from_iso(&message.received_at)
        .and_then(clock::iso)
        .ok_or_else(Failure::internal)?;
    let view = MessageView {
        simulated: message.simulated,
        id: &message.id,
        thread_id: &message.thread_id,
        address_ids: [mailbox_id],
        direction: &message.direction,
        status: &message.status,
        read: true,
        error_code: message.error_code.as_deref(),
        suppression_reason: message.suppression_reason.as_deref(),
        from,
        to_count: to.len(),
        to,
        cc_count: cc.len(),
        cc,
        reply_to_count: reply_to.len(),
        reply_to,
        subject,
        snippet,
        text,
        reply_text: reply_text(text),
        received_at,
        body_truncated: message.body_truncated,
        hidden_content: hidden,
        attachment_count: message.attachment_count,
        email_id: message.sending_email_id.as_deref(),
        message_id: message.message_id.as_deref(),
        in_reply_to: message.in_reply_to.as_deref(),
        references: &message.references,
        references_count: message.references.len(),
    };
    serde_json::to_string(&view).map_err(|_| Failure::internal())
}

// ---------- queueing a thread message ----------

/// Why a request queued nothing: this module's own refusal, or the send's.
enum Refused {
    Failure(Failure),
    Send(MailboxSendError),
}

impl From<Failure> for Refused {
    fn from(failure: Failure) -> Self {
        Self::Failure(failure)
    }
}

/// A send attempt that failed inside its transaction, carrying the outgoing message when refused
/// with `422 CONTENT_REJECTED_SPAM` so `hosted_screen_hourly` is recorded after rollback.
struct SendFailure {
    refused: Box<Refused>,
    rejected: Option<Box<OutgoingMailboxMessage>>,
    /// The locked HTML body that missed `Prescreen::html_cache`, carried past rollback so the
    /// caller can re-inspect and precompute it strictly outside any transaction.
    retry_html: Option<String>,
}

impl From<Failure> for SendFailure {
    fn from(failure: Failure) -> Self {
        Self {
            refused: Box::new(Refused::Failure(failure)),
            rejected: None,
            retry_html: None,
        }
    }
}

fn is_spam_rejection(refused: &Refused) -> bool {
    matches!(
        refused,
        Refused::Send(MailboxSendError::Failure(failure))
            if failure.code == "CONTENT_REJECTED_SPAM"
    )
}

fn outcome(
    workspace: Option<String>,
    started: Instant,
    result: Result<String, Failure>,
) -> Box<Outcome> {
    Box::new(Outcome {
        workspace,
        timing: started.elapsed(),
        etag: None,
        status: None,
        content_type: None,
        headers: Vec::new(),
        lease: None,
        result,
    })
}

impl Refused {
    fn into_outcome(self, workspace: Option<String>, started: Instant) -> Box<Outcome> {
        match self {
            Self::Failure(failure) => outcome(workspace, started, Err(failure)),
            Self::Send(error) => error.into_outcome(workspace, started.elapsed()),
        }
    }
}

/// An answer that queued nothing, so wakes no dispatcher and no job.
fn answered(
    workspace: Option<String>,
    started: Instant,
    result: Result<String, Failure>,
) -> ExtendedSent {
    ExtendedSent::Answered {
        outcome: outcome(workspace, started, result),
        wake_keys: Vec::new(),
        wake_header: None,
        job_wake: 0,
    }
}

/// A request that ended without a committed message, and whether its Idempotency-Key is freed: for
/// whatever ended before COMMIT was sent (nothing can have been written), never for a claim lost
/// to another attempt or a commit whose own outcome is unknown.
struct Stop {
    refused: Refused,
    release: bool,
    retry_html: Option<String>,
}

impl Stop {
    fn release(failure: Failure) -> Self {
        Self {
            refused: Refused::Failure(failure),
            release: true,
            retry_html: None,
        }
    }

    fn keep(failure: Failure) -> Self {
        Self {
            refused: Refused::Failure(failure),
            release: false,
            retry_html: None,
        }
    }
}

/// A message queued and the `InboundMessage` its request answers with.
struct Queued {
    result: MailboxSendResult,
    body: String,
}

/// `queueInboundThreadMessage`'s work inside its transaction: the message resolved again on the rows
/// the transaction reads, queued with the verdict the classifier gave outside it (which counts only
/// for exactly the content queued here), and viewed.
async fn queue_in(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    shared: &SharedState,
    site: &Site<'_>,
    request: &Request,
    prescreen: Option<Prescreen>,
    request_id: &RequestId,
) -> Result<Queued, SendFailure> {
    let mut outgoing = {
        let mut exec = Exec::Tx(&mut *tx);
        resolve(&mut exec, site, request).await?
    };
    outgoing.prescreen = prescreen;
    let mut overrides_failed = false;
    let result = match send_from_mailbox(
        tx,
        settings,
        shared,
        &mut overrides_failed,
        &outgoing,
        request_id,
    )
    .await
    {
        Ok(result) => result,
        Err(error) => {
            let retry_html = matches!(error, MailboxSendError::HtmlCacheMiss)
                .then(|| outgoing.html.clone())
                .flatten();
            let refused = Refused::Send(error);
            let rejected = is_spam_rejection(&refused).then(|| Box::new(outgoing));
            return Err(SendFailure {
                refused: Box::new(refused),
                rejected,
                retry_html,
            });
        }
    };
    let body = message_view(&result.message, &outgoing.mailbox.id)?;
    Ok(Queued { result, body })
}

/// The transaction of a thread message: the send, then the claim's completion, committed together.
#[allow(clippy::too_many_arguments)]
async fn queue(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    site: &Site<'_>,
    request: &Request,
    prescreen: Option<Prescreen>,
    claim: Option<&Claim<'_>>,
    request_id: &RequestId,
) -> Result<Queued, Box<Stop>> {
    let begun = begin_tx_with_timeout(db, db::STATEMENT_DEADLINE).await;
    let (mut conn, deadline) = begun.map_err(|failure| Box::new(Stop::release(failure)))?;
    let mut tx = conn
        .transaction(deadline)
        .await
        .map_err(|failure| Box::new(Stop::release(failure)))?;
    let ran = queue_in(
        &mut tx, settings, shared, site, request, prescreen, request_id,
    )
    .await;
    let queued = match ran {
        Ok(queued) => queued,
        Err(SendFailure {
            refused,
            rejected,
            retry_html,
        }) => {
            // A connection whose rollback did not finish is closed, not reused.
            if tx.rollback().await {
                conn.recycle();
            }
            if let Some(message) = rejected {
                count_screen_rejection(db, settings, &message).await;
            }
            return Err(Box::new(Stop {
                refused: *refused,
                release: true,
                retry_html,
            }));
        }
    };
    if let Some(claim) = claim {
        let completed = match stored_result(&queued.body, &queued.result.message.id) {
            Ok(stored) => claim.complete(&mut tx, &stored).await,
            Err(failure) => Err(failure),
        };
        let stop = match completed {
            Ok(true) => None,
            Ok(false) => Some(Stop::keep(claim_lost())),
            Err(failure) => Some(Stop::release(failure)),
        };
        if let Some(stop) = stop {
            if tx.rollback().await {
                conn.recycle();
            }
            return Err(Box::new(stop));
        }
    }
    match tx.commit_send().await {
        Ok(()) => {
            conn.recycle();
            Ok(queued)
        }
        Err(failure) => Err(Box::new(Stop {
            release: failure.code != "SEND_RESULT_UNKNOWN",
            refused: Refused::Failure(failure),
            retry_html: None,
        })),
    }
}

enum HtmlProbe {
    Allow(String),
    Unowned,
    Refused(Failure),
}

async fn probe_thread_html_auth(db: &Database, settings: &Owned, key_hash: &str) -> HtmlProbe {
    let clock_iso = clock::now_iso();
    let values: [&(dyn ToSql + Sync); 3] = [&settings.rate_limit, &key_hash, &clock_iso];
    let rows = match db.query(&GATE_THREAD_HTML_PROBE, &values).await {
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

/// Resolves and prescreens a thread message strictly outside any transaction. Re-checks
/// `inspect_html_supported` on the resolved combined HTML (and any `extra_html` captured from a
/// rolled-back cache miss) so a concurrently arriving parent with unsupported characters returns
/// `raced()` instead of being parsed unsupported.
/// Inspects parser support and precomputes HTML validation/screening in one blocking-pool task.
async fn inspect_and_precompute_thread_html(
    budget: &SendScreenBudget,
    html: String,
) -> Result<Prescreen, Failure> {
    budget
        .run(move || {
            match html_screen::inspect_html_supported(&html) {
                HtmlSupport::PassThrough => return Err(raced()),
                HtmlSupport::TimedOut => return Err(html_screen::timeout_failure()),
                HtmlSupport::Ok | HtmlSupport::OverLimit => {}
            }
            if !crate::html::check_budget_now() {
                return Err(html_screen::timeout_failure());
            }
            let pre = precompute_html_only(&html);
            if pre.html_cache.values().any(PreparedHtml::has_timeout) {
                return Err(html_screen::timeout_failure());
            }
            Ok(pre)
        })
        .await
}

async fn prepare_thread_prescreen(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    site: &Site<'_>,
    request: &Request,
    extra_html: Option<&str>,
    screen_budget: &mut Option<SendScreenBudget>,
) -> Result<Option<Prescreen>, Failure> {
    let (mut prescreen, resolved_html) = match resolve(&mut Exec::Pool(db), site, request).await {
        Ok(outgoing) => {
            let precomputed_html =
                if let Some(h) = outgoing.html.as_deref().filter(|h| !h.is_empty()) {
                    let budget = screen_budget
                        .get_or_insert_with(|| SendScreenBudget::single(site.workspace));
                    Some(
                        inspect_and_precompute_thread_html(budget, h.to_owned())
                            .await?
                            .html_cache,
                    )
                } else {
                    None
                };
            let pre = prescreen_mailbox_send(
                db,
                settings,
                shared,
                &outgoing,
                precomputed_html,
                screen_budget,
            )
            .await?;
            (pre, outgoing.html)
        }
        Err(_) => (None, None),
    };
    if let Some(html) = extra_html
        && !html.is_empty()
        && resolved_html.as_deref() != Some(html)
    {
        let budget = screen_budget.get_or_insert_with(|| SendScreenBudget::single(site.workspace));
        let extra = inspect_and_precompute_thread_html(budget, html.to_owned()).await?;
        match &mut prescreen {
            Some(existing) => existing.html_cache.extend(extra.html_cache),
            None => prescreen = Some(extra),
        }
    }
    Ok(prescreen)
}

/// `createInboundThread` and `replyToInboundThread`.
#[allow(clippy::too_many_arguments)]
async fn execute_thread(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    path: &str,
    request: &Request,
    idempotency: Option<&Keyed>,
    request_id: RequestId,
) -> ExtendedSent {
    let started = Instant::now();
    let (incoming_html, quote_html) = match request {
        Request::Create(body) => (body.compose.html.as_deref(), false),
        Request::Reply { body, .. } => (body.compose.html.as_deref(), body.quote),
        Request::Verification { .. } => return ExtendedSent::Unowned,
    };
    let mut screen_budget: Option<SendScreenBudget> = None;
    if let Some(raw_html) = incoming_html {
        let probe_workspace = match probe_thread_html_auth(db, settings, key_hash).await {
            HtmlProbe::Allow(workspace) => workspace,
            HtmlProbe::Unowned => return ExtendedSent::Unowned,
            HtmlProbe::Refused(failure) => return answered(None, started, Err(failure)),
        };
        // Only inspect HTML after the non-charging probe authenticates an active eligible key.
        // For quoted replies, inspect the combined `html + quote` wrapper before charging.
        if !raw_html.is_empty() || quote_html {
            let budget = screen_budget.insert(SendScreenBudget::single(probe_workspace));
            let owned = raw_html.to_owned();
            match budget
                .run(move || thread_html_supported(&owned, quote_html))
                .await
            {
                Ok(true) => {}
                Ok(false) => return ExtendedSent::Unowned,
                Err(failure) if failure.code == "SCREENING_BUSY" => return ExtendedSent::Unowned,
                Err(failure) => return answered(None, started, Err(failure)),
            }
        }
    }
    let builtin = settings.builtin_domain.as_deref();
    let key = match request {
        Request::Create(body) => {
            let gate: [&(dyn ToSql + Sync); 2] = [&body.address_id, &builtin];
            authenticate_gated(db, settings, key_hash, &GATE_CREATE, &gate).await
        }
        Request::Reply { thread_id, body } => {
            let has_html = body.compose.html.is_some();
            let gate: [&(dyn ToSql + Sync); 6] = [
                thread_id,
                &body.address_id,
                &body.reply_to_message_id,
                &builtin,
                &body.quote,
                &has_html,
            ];
            authenticate_gated(db, settings, key_hash, &GATE_REPLY, &gate).await
        }
        Request::Verification { .. } => return ExtendedSent::Unowned,
    };
    let caller = match key {
        AuthResult::Ok(caller) => caller,
        AuthResult::Unowned => return ExtendedSent::Unowned,
        AuthResult::Refused(failure) => return answered(None, started, Err(failure)),
    };
    let workspace = caller.row.workspace_id.clone();
    // access(c, 'send') holds for the workspace's manage key. A reply's threading headers are
    // refused before its key is claimed.
    if let Request::Reply { body, .. } = request
        && split_threading(&body.compose.headers).present
    {
        return answered(
            Some(workspace),
            started,
            Err(threading_header_not_allowed()),
        );
    }
    let site = Site {
        settings,
        workspace: &workspace,
        actor: MailboxActor {
            workspace_id: workspace.clone(),
            key_id: caller.id.clone(),
            permissions: caller.row.permissions.clone(),
            domains: caller.row.domains.clone(),
            sender_id: None,
        },
        as_workspace: !caller.row.agent_setup,
    };
    let claim = idempotency.map(|keyed| Claim {
        db,
        fence: settings.claim_fence,
        workspace: &workspace,
        key_id: &caller.id,
        path,
        keyed,
    });
    if let Some(claim) = &claim {
        match claim.take().await {
            Ok(None) => {}
            Ok(Some(state)) => {
                let replayed = replay(&state, &claim.keyed.hash, clock::unix_ms());
                return answered(Some(workspace.clone()), started, replayed);
            }
            Err(failure) => return answered(Some(workspace.clone()), started, Err(failure)),
        }
    }
    // The classifier and HTML validation/screening run strictly outside the transaction once the
    // key is claimed. If the locked read sees HTML that missed the cache (e.g. a prefetch miss or
    // a newer reply target arrived), `queue` rolls back without parsing HTML and we precompute and
    // retry once outside the transaction.
    let prescreen = match prepare_thread_prescreen(
        db,
        settings,
        shared,
        &site,
        request,
        None,
        &mut screen_budget,
    )
    .await
    {
        Ok(pre) => pre,
        Err(failure) => {
            if let Some(claim) = &claim {
                claim.release().await;
            }
            return answered(Some(workspace), started, Err(failure));
        }
    };
    let ran = match queue(
        db,
        settings,
        shared,
        &site,
        request,
        prescreen,
        claim.as_ref(),
        &request_id,
    )
    .await
    {
        Err(stop) if matches!(stop.refused, Refused::Send(MailboxSendError::HtmlCacheMiss)) => {
            let Some(retry_html) = stop.retry_html else {
                if let Some(claim) = &claim {
                    claim.release().await;
                }
                return answered(Some(workspace), started, Err(raced()));
            };
            let retry_pre = match prepare_thread_prescreen(
                db,
                settings,
                shared,
                &site,
                request,
                Some(&retry_html),
                &mut screen_budget,
            )
            .await
            {
                Ok(pre) => pre,
                Err(failure) => {
                    if let Some(claim) = &claim {
                        claim.release().await;
                    }
                    return answered(Some(workspace), started, Err(failure));
                }
            };
            queue(
                db,
                settings,
                shared,
                &site,
                request,
                retry_pre,
                claim.as_ref(),
                &request_id,
            )
            .await
        }
        other => other,
    };
    match ran {
        Ok(Queued { result, body }) => {
            // The mailbox keeps its sent mail whole: the Sent copy is written now. The job that
            // would write it is durable, so this is best effort.
            if result.archive_needed || result.message.attachment_count > 0 {
                finish_mailbox_archive(db, settings, &workspace, &result.message.id).await;
            }
            ExtendedSent::Answered {
                outcome: outcome(Some(workspace.clone()), started, Ok(body)),
                wake_keys: result.wake.wake_keys,
                wake_header: result.wake.wake_header,
                job_wake: result.runnable,
            }
        }
        Err(stop) => {
            if stop.release
                && let Some(claim) = &claim
            {
                claim.release().await;
            }
            ExtendedSent::Answered {
                outcome: stop.refused.into_outcome(Some(workspace.clone()), started),
                wake_keys: Vec::new(),
                wake_header: None,
                job_wake: 0,
            }
        }
    }
}

// ---------- a forward's confirmation request ----------

/// The endpoint a confirmation is asked for, locked.
struct Locked {
    id: String,
    kind: String,
    key: Option<String>,
    verified: bool,
    encrypted_target: Option<String>,
}

/// `lockEndpoint(tx, c, w, { name }, false)` (`api/src/webhooks/endpoints.ts:226-242`): the address
/// lane, then the row, waiting at most a second for it (409 ENDPOINT_BUSY past that) before the
/// transaction's own lock wait applies again. Nothing when the workspace has no such endpoint.
async fn lock_endpoint(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    name: &str,
) -> Result<Option<Locked>, Failure> {
    lock_mailbox_lane(tx, workspace, "address")
        .await
        .map_err(map_db_error)?;
    let found = tx
        .query(&ENDPOINT_BY_NAME, &[&workspace, &name])
        .await
        .map_err(map_db_error)?;
    let Some(found) = found.first() else {
        return Ok(None);
    };
    let id: String = column(found, "id")?;
    let kind: String = column(found, "type")?;
    let waited = tx
        .query(&ENDPOINT_SHORT_WAIT, &[])
        .await
        .map_err(map_db_error)?;
    let prior: String = column(waited.first().ok_or_else(Failure::internal)?, "prior")?;
    let locked = match tx.query(&ENDPOINT_LOCK, &[&workspace, &id]).await {
        Ok(rows) => rows,
        Err(error) if error.is_lock_timeout() => {
            let what = if kind == "forward" {
                "This forward"
            } else {
                "This endpoint"
            };
            // Retryable, with no Retry-After.
            let mut busy = refusal(
                StatusCode::CONFLICT,
                "ENDPOINT_BUSY",
                format!(
                    "{what} is busy: a message to it is being sent or it is being changed. Try again in a moment."
                ),
            );
            busy.retryable = true;
            return Err(busy);
        }
        Err(error) => return Err(map_db_error(error)),
    };
    tx.query(&ENDPOINT_RESTORE_WAIT, &[&prior])
        .await
        .map_err(map_db_error)?;
    let Some(row) = locked.first() else {
        return Ok(None);
    };
    Ok(Some(Locked {
        id: column(row, "id")?,
        kind: column(row, "type")?,
        key: column(row, "key")?,
        verified: column(row, "verified")?,
        encrypted_target: column(row, "encrypted_target")?,
    }))
}

/// A name this module reads as `shownName` and `displayNameAllowed` do: printable ASCII with no
/// encoded word. The key's statement left every other to TypeScript.
fn plain_name(name: &str) -> bool {
    name.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) && !name.contains("=?")
}

/// `sendsForWorkspace` (`api/src/mailbox/store.ts:104`).
fn sends_for_workspace(mailbox: &MailboxRow) -> bool {
    is_permanent_mailbox(mailbox)
        && (mailbox.kind != MailboxKind::Inbox
            || (mailbox.retention_mode == RetentionMode::Forever
                && mailbox.send_limits.per_day.unwrap_or(0) != 0))
}

/// `senderBox` (`api/src/webhooks/endpoints.ts:462-495`) for a workspace the key's statement found a
/// sender in: `from` when it names a mailbox that sends for the workspace, else the first of its
/// permanent senders, none of which the built-in domain's limits refuse (`cannotAsk`). A workspace
/// that has lost that sender since is the retry's, which TypeScript answers.
async fn sender_box(
    exec: &mut Exec<'_, '_>,
    settings: &Owned,
    workspace: &str,
    from: Option<&str>,
) -> Result<MailboxRow, Failure> {
    let rows = match from {
        Some(from) => {
            let lowered = from.to_lowercase();
            exec.query(&SENDER_BOX_FROM, &[&workspace, &from, &lowered])
                .await
        }
        None => exec.query(&PERMANENT_SENDERS, &[&workspace]).await,
    }?;
    let Some(row) = rows.first() else {
        return Err(raced());
    };
    let mailbox = mailbox_row(row)?;
    let host = mailbox.address.rsplit('@').next().unwrap_or_default();
    let named = mailbox.display_name.as_deref().is_none_or(plain_name);
    if !sends_for_workspace(&mailbox)
        || !named
        || is_builtin_host(settings.builtin_domain.as_deref(), host)
    {
        return Err(raced());
    }
    Ok(mailbox)
}

/// `domainOf` (`api/src/domains/link-domains.ts:35`).
fn domain_of(address: &str) -> String {
    let host = address.rsplit('@').next().unwrap_or_default();
    let host = js_trimmed(host).to_lowercase();
    match host.strip_suffix('.') {
        Some(stripped) => stripped.to_owned(),
        None => host,
    }
}

/// `linkOrigin(env, tx, w, from, 'forward')` on an installation with a link domain and no link hosts
/// of its workspaces' own (`sharedChoice`): the link domain, unless the workspace's sending is
/// paused. The forward's link counts no recipients, but its use lets the link domain serve it.
async fn forward_origin(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    link_host: &str,
    from: &str,
) -> Result<String, Failure> {
    let rows = tx
        .query(&LINK_ALLOWED, &[&workspace])
        .await
        .map_err(map_db_error)?;
    let allowed: bool = column(rows.first().ok_or_else(Failure::internal)?, "ok")?;
    if !allowed {
        return Err(field_refusal(
            StatusCode::CONFLICT,
            "LINK_RECORD_REQUIRED",
            format!(
                "Mail from {} that carries an unsubscribe or forwarding link isn\u{2019}t sent while this workspace\u{2019}s sending is paused.",
                domain_of(from)
            ),
            "from",
        ));
    }
    tx.query(&LINK_USE, &[&workspace, &link_host])
        .await
        .map_err(map_db_error)?;
    Ok(format!("https://{link_host}"))
}

/// `debit` by the day (`api/src/webhooks/endpoints.ts:386-391`).
async fn debit(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    key: &str,
    limit: i32,
    message: &'static str,
) -> Result<(), Failure> {
    let rows = tx
        .query(&DEBIT, &[&workspace, &key, &limit])
        .await
        .map_err(map_db_error)?;
    if rows.is_empty() {
        let mut failure = refusal(StatusCode::TOO_MANY_REQUESTS, "FORWARD_LIMIT", message);
        failure.retryable = true;
        return Err(failure);
    }
    Ok(())
}

/// `shownName` (`api/src/auth/customer-notices.ts:74-82`) of a `plain_name`: its words of letters,
/// digits, dashes, underscores, apostrophes and "&", without any that reads as an address, a URL or
/// a host; without every word holding a digit when there are enough digits for a phone number; at
/// most forty characters.
fn shown_name(value: &str) -> String {
    fn keeps(ch: char) -> bool {
        ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '\'' | '&')
    }
    let points_somewhere = |word: &&str| {
        word.contains('@')
            || word.contains("://")
            || word.as_bytes().windows(3).any(|window| {
                matches!(window, [before, b'.', after]
                    if before.is_ascii_alphanumeric() && after.is_ascii_alphanumeric())
            })
    };
    let words: Vec<&str> = value
        .split(' ')
        .filter(|word| !points_somewhere(word))
        .flat_map(|word| word.split(|ch: char| !keeps(ch)))
        .filter(|word| *word == "&" || word.bytes().any(|byte| byte.is_ascii_alphanumeric()))
        .collect();
    let digits = words
        .iter()
        .flat_map(|word| word.bytes())
        .filter(u8::is_ascii_digit)
        .count();
    let phone = digits >= 7;
    let name = words
        .into_iter()
        .filter(|word| !phone || !word.bytes().any(|byte| byte.is_ascii_digit()))
        .collect::<Vec<&str>>()
        .join(" ");
    if name.len() > 40 {
        format!("{}\u{2026}", name[..40].trim_end_matches(' '))
    } else {
        name
    }
}

/// `automatedFromName` (`api/src/mailbox/send.ts:278-284`) for a request sent from the mailbox's own
/// address: the mailbox's display name (its first eighty characters), else the workspace's name as
/// the product shows it, else the address's host. Nothing for a name outside `plain_name`.
fn automated_from_name(workspace_name: &str, mailbox: &MailboxRow) -> Option<String> {
    let display = mailbox.display_name.as_deref().unwrap_or("");
    let host = mailbox.address.rsplit('@').next().unwrap_or_default();
    if !plain_name(display) || !plain_name(workspace_name) || !plain_name(host) {
        return None;
    }
    let own: String = display.trim_matches(' ').chars().take(80).collect();
    let host: String = host.chars().take(200).collect();
    // displayNameAllowed of a plain name: nothing that reads as an address.
    [own, shown_name(workspace_name), host]
        .into_iter()
        .find(|name| !name.is_empty() && !name.contains(['"', '@', '<', '>']))
}

/// `escapeHtml` (`api/src/auth/customer-notices.ts:41`).
fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const NOTICE_FONT: &str =
    "Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const NOTICE_PAGE: &str = "class=\"nm-page\" bgcolor=\"#ffffff\"";
const NOTICE_DARK: &str = ".nm-page{background-color:#181818!important;color:#ededed!important}.nm-text{color:#ededed!important}.nm-quote{color:#ededed!important;border-left-color:#4a4a4a!important}.nm-why{color:#a3a3a3!important}.nm-action-cell{background-color:#f2f2f2!important;border-color:#f2f2f2!important}.nm-action{background-color:#f2f2f2!important;color:#111111!important}";

/// `fontFace` (`api/src/auth/customer-notices.ts:108-109`): the dashboard's Inter, from an origin
/// that is safe to write into a style sheet.
fn font_face(origin: &str) -> String {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"));
    let safe = rest.is_some_and(|rest| {
        !rest.is_empty()
            && !rest
                .chars()
                .any(|ch| js_space(ch) || matches!(ch, '\'' | '"' | '(' | ')'))
    });
    if !safe {
        return String::new();
    }
    [
        "<style>@media screen{@font-face{font-family:'Inter';font-style:normal;font-weight:100 900;font-display:swap;src:url('",
        origin,
        "/fonts/inter-basic.woff2') format('woff2');unicode-range:U+0020-007E,U+00A0,U+00A9,U+00AB,U+00AE,U+00B7,U+00BB,U+00D7,U+2010-2027,U+2030,U+2039-203A,U+20AC,U+2122,U+2190-2193,U+2212,U+2713,U+FEFF,U+FFFD}}</style>",
    ]
    .concat()
}

/// What a confirmation request says.
struct Notice<'a> {
    subject: &'a str,
    lines: [&'a str; 2],
    action_label: &'a str,
    action_url: &'a str,
    why: &'a str,
}

/// `renderNotice(...).html` (`api/src/auth/customer-notices.ts:148-170`) of a notice with plain
/// lines, one action and no card, records or links: the account emails' layout.
fn render_notice_html(notice: &Notice<'_>, origin: &str) -> String {
    let font_face = font_face(origin);
    let subject = escape_html(notice.subject);
    let url = escape_html(notice.action_url);
    let label = escape_html(notice.action_label);
    let why = escape_html(notice.why);
    let mut html = String::with_capacity(4096);
    for piece in [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"x-apple-disable-message-reformatting\"><meta name=\"format-detection\" content=\"telephone=no,date=no,address=no,email=no,url=no\"><meta name=\"color-scheme\" content=\"light dark\"><meta name=\"supported-color-schemes\" content=\"light dark\"><title>",
        subject.as_str(),
        "</title>",
        font_face.as_str(),
        "<style>:root{color-scheme:light dark;supported-color-schemes:light dark}a[x-apple-data-detectors]{color:inherit!important;text-decoration:none!important;font-size:inherit!important;font-family:inherit!important;font-weight:inherit!important;line-height:inherit!important}@media (prefers-color-scheme:dark){",
        NOTICE_DARK,
        "}</style></head><body ",
        NOTICE_PAGE,
        " style=\"margin:0;padding:0;background-color:#ffffff;color:#171717;-webkit-font-smoothing:antialiased;-webkit-text-size-adjust:100%\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" ",
        NOTICE_PAGE,
        " style=\"background-color:#ffffff\"><tr><td ",
        NOTICE_PAGE,
        " style=\"padding:28px 20px 40px;background-color:#ffffff;color:#171717\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"max-width:520px\"><tr><td class=\"nm-text\" style=\"font-family:",
        NOTICE_FONT,
        ";font-size:16px;line-height:26px;color:#171717\">",
    ] {
        html.push_str(piece);
    }
    for line in notice.lines {
        html.push_str("<p class=\"nm-text\" style=\"margin:0 0 16px;color:#171717\">");
        html.push_str(&escape_html(line));
        html.push_str("</p>");
    }
    for piece in [
        // A table cell carries the fill, so a client that pads no link still draws the button.
        "<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"margin:8px 0 0\"><tr><td class=\"nm-action-cell\" bgcolor=\"#111111\" style=\"border:1px solid #3a3a3a;border-radius:8px;background-color:#111111\"><a class=\"nm-action\" href=\"",
        url.as_str(),
        "\" style=\"display:inline-block;padding:12px 20px;border-radius:8px;background-color:#111111;color:#ffffff;font-family:",
        NOTICE_FONT,
        ";font-size:15px;line-height:20px;font-weight:600;text-decoration:none\">",
        label.as_str(),
        "</a></td></tr></table><p class=\"nm-why\" style=\"margin:32px 0 0;font-size:13px;line-height:20px;color:#5d5d5d\">",
        why.as_str(),
        "</p></td></tr></table></td></tr></table></body></html>",
    ] {
        html.push_str(piece);
    }
    html
}

/// The words of a confirmation request (`requestConfirmation`).
struct Confirmation {
    subject: String,
    text: String,
    html: String,
}

fn confirmation(from: &str, to: &str, url: &str, origin: &str) -> Confirmation {
    let subject = format!("Confirm email forwarding from {from}");
    let asked = format!("{from} would like to forward the email it receives to {to}.");
    let held = "Nothing is forwarded until you allow it. Forwarded emails arrive with their attachments, and each one has a link to stop.";
    let unknown = format!(
        "If you don\u{2019}t recognize this request, ignore this email or choose Decline. Declining stops {from} from asking again for 30 days."
    );
    // The text part carries the link itself; the HTML keeps to the one button.
    let html = render_notice_html(
        &Notice {
            subject: &subject,
            lines: [&asked, held],
            action_label: "Review the request",
            action_url: url,
            why: &format!("The link works for 24 hours. {unknown}"),
        },
        origin,
    );
    let text = format!(
        "{asked}\n\n{held}\n\nTo allow or decline, open this link within 24 hours:\n{url}\n\n{unknown}\n"
    );
    Confirmation {
        subject,
        text,
        html,
    }
}

/// What a confirmation request is sent with, beyond its endpoint.
struct Asking<'a> {
    settings: &'a Owned,
    shared: &'a SharedState,
    keys: &'a WebhookKeys,
    link_host: &'a str,
    public_url: &'a str,
    workspace: &'a str,
    actor: MailboxActor,
    request_id: &'a RequestId,
}

/// `resendForwardConfirmation` then `requestConfirmation` (`api/src/webhooks/endpoints.ts:503-531,
/// 552-559`): a new single-use, 24-hour link, which replaces the earlier one, emailed to the
/// forward's recipient from one of the workspace's permanent addresses. The message is sealed (the
/// link alone confirms) and never screened under the endpoint's lock: it is held for the screen
/// that runs after it is stored.
/// Confirmation token and pre-screened notice HTML computed strictly outside the transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
struct VerificationTarget {
    endpoint_id: String,
    from: String,
    to: String,
    origin: String,
}

struct PreparedVerification {
    target: VerificationTarget,
    token: String,
    prescreen: Prescreen,
}

enum ConfirmStop {
    Failed(SendFailure),
    NeedsPrecompute(VerificationTarget),
}

impl From<Failure> for ConfirmStop {
    fn from(failure: Failure) -> Self {
        Self::Failed(SendFailure::from(failure))
    }
}

fn prepare_verification_html(
    public_url: &str,
    target: VerificationTarget,
) -> Result<PreparedVerification, Failure> {
    let token = random_secret("fwd_")?;
    let url = format!(
        "{}/v1/forwarding/confirm/{token}",
        target.origin.trim_end_matches('/')
    );
    let words = confirmation(&target.from, &target.to, &url, public_url);
    let prescreen = precompute_html_only(&words.html);
    Ok(PreparedVerification {
        target,
        token,
        prescreen,
    })
}

fn take_matching_verification(
    precomputed: Option<PreparedVerification>,
    locked: &VerificationTarget,
) -> Result<(String, Prescreen), VerificationTarget> {
    match precomputed {
        Some(pre) if pre.target == *locked => Ok((pre.token, pre.prescreen)),
        _ => Err(locked.clone()),
    }
}

async fn prepare_verification_html_bounded(
    budget: &SendScreenBudget,
    public_url: &str,
    target: VerificationTarget,
) -> Result<PreparedVerification, Failure> {
    let public_url = public_url.to_owned();
    budget
        .run(move || {
            let prepared = prepare_verification_html(&public_url, target)?;
            if prepared
                .prescreen
                .html_cache
                .values()
                .any(PreparedHtml::has_timeout)
            {
                return Err(html_screen::timeout_failure());
            }
            Ok(prepared)
        })
        .await
}

async fn prefetch_verification_html(
    db: &Database,
    asking: &Asking<'_>,
    name: &str,
    from: Option<&str>,
    screen_budget: &SendScreenBudget,
) -> Result<Option<PreparedVerification>, Failure> {
    let workspace = asking.workspace;
    let Ok(rows) = db.query(&ENDPOINT_PREFETCH, &[&workspace, &name]).await else {
        return Ok(None);
    };
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let Ok(endpoint_id) = column::<String>(row, "id") else {
        return Ok(None);
    };
    let Ok(kind) = column::<String>(row, "type") else {
        return Ok(None);
    };
    let Ok(verified) = column::<bool>(row, "verified") else {
        return Ok(None);
    };
    let Ok(sealed) = column::<Option<String>>(row, "encrypted_target") else {
        return Ok(None);
    };
    if kind != "forward" || verified {
        return Ok(None);
    }
    let Some(sealed) = sealed.as_deref() else {
        return Ok(None);
    };
    let binding = format!("{workspace}:endpoint:{endpoint_id}");
    let Ok(to) = asking.keys.decrypt(sealed, &binding) else {
        return Ok(None);
    };
    let Ok(mailbox) = sender_box(&mut Exec::Pool(db), asking.settings, workspace, from).await
    else {
        return Ok(None);
    };
    let origin = format!("https://{}", asking.link_host);
    prepare_verification_html_bounded(
        screen_budget,
        asking.public_url,
        VerificationTarget {
            endpoint_id,
            from: mailbox.address,
            to,
            origin,
        },
    )
    .await
    .map(Some)
}

async fn request_confirmation(
    tx: &mut WriteTx<'_>,
    asking: &Asking<'_>,
    name: &str,
    from: Option<&str>,
    precomputed: Option<PreparedVerification>,
) -> Result<MailboxSendResult, ConfirmStop> {
    let workspace = asking.workspace;
    let Some(endpoint) = lock_endpoint(tx, workspace, name).await? else {
        return Err(missing_endpoint(name).into());
    };
    if endpoint.kind != "forward" {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VERIFICATION_NOT_NEEDED",
            format!(
                "{} endpoints need no recipient confirmation.",
                endpoint.kind
            ),
        )
        .into());
    }
    if endpoint.verified {
        return Err(refusal(
            StatusCode::CONFLICT,
            "ALREADY_CONFIRMED",
            format!(
                "{} is already confirmed.",
                endpoint.key.as_deref().unwrap_or(name)
            ),
        )
        .into());
    }
    let sealed = endpoint
        .encrypted_target
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let binding = format!("{workspace}:endpoint:{}", endpoint.id);
    let address = asking.keys.decrypt(sealed, &binding)?;

    let mailbox = sender_box(&mut Exec::Tx(tx), asking.settings, workspace, from).await?;
    let origin = forward_origin(tx, workspace, asking.link_host, &mailbox.address).await?;
    let address_hash = auth::digest(&address);
    let declined = tx
        .query(&DECLINED, &[&workspace, &address_hash])
        .await
        .map_err(map_db_error)?;
    if let Some(row) = declined.first() {
        let until: String = column(row, "until")?;
        let until = clock::iso_from_postgres(&until).ok_or_else(Failure::internal)?;
        return Err(field_refusal(
            StatusCode::CONFLICT,
            "FORWARD_DECLINED",
            format!(
                "{address} declined forwarding from this workspace. You can ask again after {until}."
            ),
            "address",
        )
        .into());
    }
    let per_address = format!("forward-verification:{address_hash}");
    debit(
        tx,
        workspace,
        "forward-verification",
        20,
        "At most 20 forward confirmation requests per workspace per day.",
    )
    .await?;
    debit(
        tx,
        workspace,
        &per_address,
        3,
        "At most 3 confirmation requests per address per day.",
    )
    .await?;
    // Across every workspace: one address cannot be flooded with requests by many workspaces.
    debit(
        tx,
        "global",
        &per_address,
        5,
        "This address has received too many confirmation requests today.",
    )
    .await?;
    let target = VerificationTarget {
        endpoint_id: endpoint.id.clone(),
        from: mailbox.address.clone(),
        to: address.clone(),
        origin: origin.clone(),
    };
    let (token, prescreen) = match take_matching_verification(precomputed, &target) {
        Ok((token, prescreen)) => (token, Some(prescreen)),
        Err(needed) => return Err(ConfirmStop::NeedsPrecompute(needed)),
    };
    let proof = auth::digest(&token);
    tx.query(
        &PROOF,
        &[&proof, &mailbox.address, &workspace, &endpoint.id],
    )
    .await
    .map_err(map_db_error)?;

    let named = tx
        .query(&WORKSPACE_NAME, &[&workspace])
        .await
        .map_err(map_db_error)?;
    let workspace_name: Option<String> = match named.first() {
        Some(row) => column(row, "name")?,
        None => None,
    };
    // A name the key's statement would have left to TypeScript was set since: the retry's.
    let from_name =
        automated_from_name(workspace_name.as_deref().unwrap_or(""), &mailbox).ok_or_else(raced)?;
    let url = format!(
        "{}/v1/forwarding/confirm/{token}",
        origin.trim_end_matches('/')
    );
    let words = confirmation(&mailbox.address, &address, &url, asking.public_url);
    let outgoing = OutgoingMailboxMessage {
        from: mailbox.address.clone(),
        mailbox,
        actor: asking.actor.clone(),
        from_name: Some(from_name),
        to: vec![address],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        region: None,
        subject: words.subject,
        text: Some(words.text),
        html: Some(words.html),
        attachments: Vec::new(),
        tracking: None,
        screen: None,
        thread_id: None,
        in_reply_to: None,
        references: Vec::new(),
        auto_submitted: Some(AutoSubmitted::AutoGenerated),
        headers: Vec::new(),
        // The workspace's own request, from a sender `sender_box` chose.
        as_workspace: true,
        sealed: true,
        answering: None,
        resolve_sender: true,
        prescreen,
    };
    let mut overrides_failed = false;
    send_from_mailbox(
        tx,
        asking.settings,
        asking.shared,
        &mut overrides_failed,
        &outgoing,
        asking.request_id,
    )
    .await
    .map_err(|error| {
        let refused = Refused::Send(error);
        let rejected = is_spam_rejection(&refused).then(|| Box::new(outgoing));
        ConfirmStop::Failed(SendFailure {
            refused: Box::new(refused),
            rejected,
            retry_html: None,
        })
    })
}

/// The route's transaction, then `endpointView` of the endpoint as it then reads.
async fn verify(
    db: &Database,
    asking: &Asking<'_>,
    name: &str,
    from: Option<&str>,
) -> Result<(MailboxSendResult, String), Refused> {
    // Precompute HTML validation and screening strictly outside the transaction (zero JevF call,
    // matching TS). On prefetch miss or target mismatch under locks, roll back, rebuild and
    // precompute outside the transaction, and retry once.
    let screen_budget = SendScreenBudget::single(asking.workspace);
    let mut precomputed =
        prefetch_verification_html(db, asking, name, from, &screen_budget).await?;
    let mut confirmed = None;
    for attempt in 0..2 {
        let (mut conn, deadline) = begin_tx_with_timeout(db, db::STATEMENT_DEADLINE).await?;
        let mut tx = conn.transaction(deadline).await?;
        let result =
            match request_confirmation(&mut tx, asking, name, from, precomputed.take()).await {
                Ok(result) => result,
                Err(ConfirmStop::NeedsPrecompute(target)) => {
                    if tx.rollback().await {
                        conn.recycle();
                    } else {
                        drop(conn);
                    }
                    if attempt == 0 {
                        precomputed = Some(
                            prepare_verification_html_bounded(
                                &screen_budget,
                                asking.public_url,
                                target,
                            )
                            .await?,
                        );
                        continue;
                    }
                    return Err(Refused::Failure(raced()));
                }
                Err(ConfirmStop::Failed(SendFailure {
                    refused, rejected, ..
                })) => {
                    // A connection whose rollback did not finish is closed, not reused.
                    if tx.rollback().await {
                        conn.recycle();
                    }
                    if let Some(message) = rejected {
                        count_screen_rejection(db, asking.settings, &message).await;
                    }
                    return Err(*refused);
                }
            };
        tx.commit_send().await?;
        conn.recycle();
        confirmed = Some(result);
        break;
    }
    let Some(result) = confirmed else {
        return Err(Refused::Failure(raced()));
    };
    if result.archive_needed || result.message.attachment_count > 0 {
        finish_mailbox_archive(db, asking.settings, asking.workspace, &result.message.id).await;
    }
    let rows = db
        .query(&ENDPOINT_VIEW, &[&asking.workspace, &name])
        .await?;
    let row = rows.first().ok_or_else(|| missing_endpoint(name))?;
    let endpoint: Value = column(row, "endpoint")?;
    let raw: RawEndpoint = serde_json::from_value(endpoint).map_err(|_| Failure::internal())?;
    let body = endpoint_view(asking.keys, asking.workspace, &raw, clock::unix_ms())?;
    Ok((result, body))
}

/// `sendEndpointVerification` (`api/src/webhooks/endpoints.ts:637-642`). The route takes no
/// Idempotency-Key and asks the classifier nothing before its transaction.
async fn execute_endpoint_verification(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    name: &str,
    from: Option<&str>,
    request_id: RequestId,
) -> ExtendedSent {
    let started = Instant::now();
    let builtin = settings.builtin_domain.as_deref();
    let lowered = from.map(str::to_lowercase);
    let gate: [&(dyn ToSql + Sync); 3] = [&builtin, &from, &lowered];
    let key = match authenticate_gated(db, settings, key_hash, &GATE_VERIFY, &gate).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return ExtendedSent::Unowned,
        AuthResult::Refused(failure) => return answered(None, started, Err(failure)),
    };
    let workspace = key.row.workspace_id.clone();
    // receivingAdmin(c, manage).
    if let Err(failure) = auth::require_receiving_admin_write(&key.row) {
        return answered(Some(workspace), started, Err(failure));
    }
    // `prepare` hands this over only with all three set.
    let (Some(keys), Some(link_host), Some(public_url)) = (
        settings.webhook_keys.as_ref(),
        settings.link_host.as_deref(),
        settings.public_url.as_deref(),
    ) else {
        return answered(Some(workspace), started, Err(Failure::internal()));
    };
    let asking = Asking {
        settings,
        shared,
        keys,
        link_host,
        public_url,
        workspace: &workspace,
        actor: MailboxActor {
            workspace_id: workspace.clone(),
            key_id: key.id.clone(),
            permissions: key.row.permissions.clone(),
            domains: key.row.domains.clone(),
            sender_id: None,
        },
        request_id: &request_id,
    };
    match verify(db, &asking, name, from).await {
        Ok((result, body)) => ExtendedSent::Answered {
            outcome: outcome(Some(workspace.clone()), started, Ok(body)),
            wake_keys: result.wake.wake_keys,
            wake_header: result.wake.wake_header,
            // The route wakes one job runner whatever the send queued (`wakeJobs = 1`).
            job_wake: 1,
        },
        Err(refused) => ExtendedSent::Answered {
            outcome: refused.into_outcome(Some(workspace.clone()), started),
            wake_keys: Vec::new(),
            wake_header: None,
            job_wake: 0,
        },
    }
}

/// Executes a validated endpoint verification or inbound thread send request.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    path: &str,
    prepared: Prepared,
    request_id: RequestId,
) -> ExtendedSent {
    if !settings_supported(settings) {
        return ExtendedSent::Unowned;
    }
    let Prepared {
        request,
        idempotency,
    } = prepared;
    match &request {
        Request::Verification { name, from } => {
            execute_endpoint_verification(
                db,
                settings,
                shared,
                key_hash,
                name,
                from.as_deref(),
                request_id,
            )
            .await
        }
        Request::Create(_) | Request::Reply { .. } => {
            execute_thread(
                db,
                settings,
                shared,
                key_hash,
                path,
                &request,
                idempotency.as_ref(),
                request_id,
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    const ROOT_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

    fn hosted_settings(extra: &[(&str, &str)]) -> Owned {
        let mut vars: Vec<(&str, &str)> = vec![
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:9"),
            ("DATABASE_URL", "postgres://api@127.0.0.1:5432/nightmail"),
            ("MULTI_TENANT", "true"),
            ("ENABLE_LIVE_SES", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            (
                "AWS_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
            ("JEVF_API_KEY", "jevf-secret-primary-123"),
            ("NIGHTMAIL_RS_HOSTED_SENDS", "on"),
            ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "on"),
        ];
        vars.retain(|(k, _)| !extra.iter().any(|(ek, _)| ek == k));
        vars.extend_from_slice(extra);
        Config::load(|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).into())
        })
        .unwrap()
        .owned
        .unwrap()
    }

    /// Settings with a built-in domain, so a From address on it can be told apart.
    fn settings() -> Owned {
        let mut settings = hosted_settings(&[]);
        settings.builtin_domain = Some("nightmail.app".to_owned());
        settings
    }

    fn prepared(kind: Kind, body: &str, key: Option<&str>) -> Option<Prepared> {
        prepare(kind, body.as_bytes(), key, &settings())
    }

    /// A thread start with `extra` members after the three every start needs.
    fn start(extra: &str) -> String {
        format!(r#"{{"addressId":"mbx_1","to":["bob@example.net"],"subject":"Hello"{extra}}}"#)
    }

    fn created(body: &str) -> Option<CreateBody> {
        match prepared(Kind::CreateInboundThread, body, None)?.request {
            Request::Create(body) => Some(*body),
            _ => None,
        }
    }

    fn replied(body: &str) -> Option<ReplyBody> {
        let kind = Kind::ReplyToInboundThread("thr_1".to_owned());
        match prepared(kind, body, None)?.request {
            Request::Reply { thread_id, body } => {
                assert_eq!(thread_id, "thr_1");
                Some(*body)
            }
            _ => None,
        }
    }

    fn party(address: &str) -> Party {
        Party {
            address: address.to_owned(),
        }
    }

    fn original() -> Original {
        Original {
            id: "msg_parent".to_owned(),
            thread_id: "thr_1".to_owned(),
            outbound: false,
            message_id: Some("parent@mail.example".to_owned()),
            in_reply_to: None,
            references: Vec::new(),
            subject: "Hello".to_owned(),
            from_address: "Ada@Example.com".to_owned(),
            from_name: Some("Ada".to_owned()),
            to: vec![party("box@ours.example"), party("carol@example.org")],
            cc: vec![party("dave@example.org")],
            reply_to: Vec::new(),
            sent_ms: clock::ms_from_iso("2026-12-19T10:11:12Z"),
            text: Some("First line\nSecond line".to_owned()),
            has_html: false,
            in_reply_to_headers: Vec::new(),
            automated: false,
            sending_email_id: None,
        }
    }

    fn mailbox(kind: MailboxKind) -> MailboxRow {
        MailboxRow {
            id: "mbx_1".to_owned(),
            workspace_id: "ws_1".to_owned(),
            domain_id: "dom_1".to_owned(),
            address: "box@ours.example".to_owned(),
            display_name: None,
            kind,
            retention_mode: RetentionMode::Default,
            send_limits: SendLimits::default(),
            expires_at: None,
            delete_after: None,
        }
    }

    fn list(addresses: &[&str]) -> Vec<String> {
        addresses
            .iter()
            .map(|address| (*address).to_owned())
            .collect()
    }

    #[test]
    fn prepare_reads_a_thread_start() {
        let body = start(
            r#","text":"Hi","cc":["Carol@Example.org"],"replyTo":[" r@example.com "],"autoSubmitted":"auto-replied","attachments":[],"headers":[{"name":"X-Trace","value":"1"},{"name":"In-Reply-To","value":"<a@b>"}]"#,
        );
        let parsed = created(&body).unwrap();
        assert_eq!(parsed.address_id, "mbx_1");
        assert_eq!(parsed.to, list(&["bob@example.net"]));
        assert_eq!(parsed.cc, list(&["carol@example.org"]));
        assert!(parsed.bcc.is_empty());
        assert_eq!(parsed.subject, "Hello");
        assert_eq!(parsed.compose.from, None);
        assert_eq!(parsed.compose.text.as_deref(), Some("Hi"));
        assert!(parsed.compose.html.is_none());
        assert_eq!(parsed.compose.reply_to, list(&["r@example.com"]));
        assert_eq!(
            parsed.compose.auto_submitted,
            Some(AutoSubmitted::AutoReplied)
        );
        assert_eq!(parsed.compose.headers.len(), 2);

        // A start may thread itself: its threading headers are stored on the message.
        let threading = split_threading(&parsed.compose.headers);
        assert!(threading.present);
        assert_eq!(threading.in_reply_to.as_deref(), Some("a@b"));
        assert!(threading.references.is_empty());
        assert_eq!(threading.rest.len(), 1);
        assert_eq!(threading.rest[0].name, "X-Trace");

        // The subject is trimmed and addresses are lowercased, as Zod parses them.
        let spaced = r#"{"addressId":"mbx_1","to":[" Bob@Example.NET "],"subject":"  Hello  ","text":"Hi","from":"Me@Ours.Example"}"#;
        let parsed = created(spaced).unwrap();
        assert_eq!(parsed.to, list(&["bob@example.net"]));
        assert_eq!(parsed.subject, "Hello");
        assert_eq!(parsed.compose.from.as_deref(), Some("me@ours.example"));
    }

    #[test]
    fn prepare_leaves_other_thread_starts_to_typescript() {
        assert!(created(&start(r#","text":"Hi""#)).is_some());
        let many_headers = format!(
            r#","text":"Hi","headers":[{}]"#,
            (0..16)
                .map(|at| format!(r#"{{"name":"X-H{at}","value":"v"}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let many_reply_to = format!(
            r#","text":"Hi","replyTo":[{}]"#,
            (0..11)
                .map(|at| format!(r#""r{at}@example.com""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        for extra in [
            "",
            r#","text":"""#,
            r#","text":5"#,
            r#","text":"Hi","html":null"#,
            r#","text":"Hi","html":"""#,
            r#","html":"""#,
            r#","text":"Hi","attachments":[{"id":"attachment_1"}]"#,
            r#","text":"Hi","attachments":null"#,
            r#","text":"Hi","from":"me@box.nightmail.app""#,
            r#","text":"Hi","from":"not an address""#,
            r#","text":"Hi","from":null"#,
            r#","text":"Hi","extra":true"#,
            r#","text":"Hi","cc":["bøb@example.net"]"#,
            r#","text":"Hi","cc":"carol@example.org""#,
            r#","text":"Hi","autoSubmitted":"yes""#,
            r#","text":"Hi","headers":[{"name":"Subject","value":"x"}]"#,
            r#","text":"Hi","headers":[{"name":"X-A","value":"1"},{"name":"x-a","value":"2"}]"#,
            r#","text":"Hi","headers":[{"name":"In-Reply-To","value":"a@b"}]"#,
            r#","text":"Hi","headers":[{"name":"References","value":"<a@b>  <c@d>"}]"#,
            r#","text":"Hi","headers":[{"name":"X-A","value":"1","extra":1}]"#,
            r#","text":"Hi","headers":[{"name":"X A","value":"1"}]"#,
            r#","text":"a\u0000b""#,
            many_headers.as_str(),
            many_reply_to.as_str(),
        ] {
            assert!(created(&start(extra)).is_none(), "{extra}");
        }
        for body in [
            "",
            "[]",
            "null",
            "{}",
            r#"{"to":["bob@example.net"],"subject":"Hello","text":"Hi"}"#,
            r#"{"addressId":"","to":["bob@example.net"],"subject":"Hello","text":"Hi"}"#,
            r#"{"addressId":"mbx_1","to":[],"subject":"Hello","text":"Hi"}"#,
            r#"{"addressId":"mbx_1","to":["bob@example.net"],"text":"Hi"}"#,
            r#"{"addressId":"mbx_1","to":["bob@example.net"],"subject":"   ","text":"Hi"}"#,
            r#"{"addressId":"mbx_1","to":["bob@example.net"],"subject":"a\nb","text":"Hi"}"#,
            r#"{"addressId":"mbx_1","to":["bob@example.net"],"subject":"Hello","text":"Hi"} x"#,
            "\u{feff}{\"addressId\":\"mbx_1\",\"to\":[\"bob@example.net\"],\"subject\":\"Hello\",\"text\":\"Hi\"}",
        ] {
            assert!(created(body).is_none(), "{body}");
        }
        // An Idempotency-Key outside 1 to 200 visible ASCII characters.
        let body = start(r#","text":"Hi""#);
        assert!(prepared(Kind::CreateInboundThread, &body, Some("has space")).is_none());
        assert!(prepared(Kind::CreateInboundThread, &body, Some("")).is_none());
        assert!(prepared(Kind::CreateInboundThread, &body, Some("order-1")).is_some());
    }

    #[test]
    fn prepare_reads_a_reply() {
        let plain = replied(r#"{"text":"Thanks"}"#).unwrap();
        assert_eq!(plain.compose.text.as_deref(), Some("Thanks"));
        assert_eq!(plain.address_id, None);
        assert_eq!(plain.reply_to_message_id, None);
        assert_eq!(plain.expected, None);
        assert_eq!(plain.to, None);
        assert_eq!(plain.cc, None);
        assert!(plain.bcc.is_empty());
        assert_eq!(plain.subject, None);
        assert!(!plain.reply_all && !plain.quote && !plain.allow_automated);

        let full = replied(
            r#"{"text":"Thanks","addressId":"mbx_1","replyToMessageId":"msg_9","replyAll":true,"quote":true,
            "allowAutomated":true,"to":[],"cc":["Carol@example.org"],"bcc":["eve@example.org"],"subject":" Re: Hello ",
            "expectedRecipients":{"to":["bob@example.net"],"cc":[],"bcc":[]}}"#,
        )
        .unwrap();
        assert_eq!(full.address_id.as_deref(), Some("mbx_1"));
        assert_eq!(full.reply_to_message_id.as_deref(), Some("msg_9"));
        assert!(full.reply_all && full.quote && full.allow_automated);
        assert_eq!(full.to, Some(Vec::new()));
        assert_eq!(full.cc, Some(list(&["carol@example.org"])));
        assert_eq!(full.bcc, list(&["eve@example.org"]));
        assert_eq!(full.subject.as_deref(), Some("Re: Hello"));
        assert_eq!(
            full.expected,
            Some(Reviewed {
                to: list(&["bob@example.net"]),
                cc: Vec::new(),
                bcc: Vec::new(),
            })
        );

        for body in [
            "{}",
            r#"{"text":"Thanks","replyAll":"yes"}"#,
            r#"{"text":"Thanks","quote":null}"#,
            r#"{"text":"Thanks","expectedRecipients":{"to":[],"cc":[]}}"#,
            r#"{"text":"Thanks","expectedRecipients":{"to":[],"cc":[],"bcc":[],"x":1}}"#,
            r#"{"text":"Thanks","subject":"a\nb"}"#,
            r#"{"text":"Thanks","subject":""}"#,
            r#"{"text":"Thanks","replyToMessageId":""}"#,
            r#"{"text":"Thanks","html":""}"#,
            r#"{"html":""}"#,
            r#"{"html":123}"#,
            r#"{"text":"Thanks","threadId":"thr_1"}"#,
        ] {
            assert!(replied(body).is_none(), "{body}");
        }
    }

    #[test]
    fn a_replys_threading_headers_are_refused_after_its_key() {
        // The body stays this module's: the route refuses it once the key is known.
        let body =
            replied(r#"{"text":"Thanks","headers":[{"name":"References","value":"<a@b> <c@d>"}]}"#)
                .unwrap();
        let threading = split_threading(&body.compose.headers);
        assert!(threading.present);
        assert_eq!(threading.references, list(&["a@b", "c@d"]));
        assert!(threading.rest.is_empty());

        let failure = threading_header_not_allowed();
        assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(failure.code, "THREADING_HEADER_NOT_ALLOWED");
        assert_eq!(failure.field, Some("headers"));
        assert_eq!(
            failure.message,
            "Replies set In-Reply-To and References from the original message. Remove them from headers."
        );
    }

    #[test]
    fn the_request_hash_is_of_the_body_as_sent() {
        let hash = |body: &str| {
            prepared(Kind::CreateInboundThread, body, Some("order-1"))
                .unwrap()
                .idempotency
                .unwrap()
                .hash
        };
        // canonical(): sorted keys, and none of the schema's defaults or trims.
        assert_eq!(
            hash(r#"{"to":["bob@example.net"],"text":"Hi","subject":"Hello","addressId":"mbx_1"}"#),
            auth::digest(
                r#"{"addressId":"mbx_1","subject":"Hello","text":"Hi","to":["bob@example.net"]}"#
            )
        );
        assert_ne!(
            hash(&start(r#","text":"Hi""#)),
            hash(&start(r#","text":"Hi","cc":[]"#))
        );
        let keyed = prepared(
            Kind::CreateInboundThread,
            &start(r#","text":"Hi""#),
            Some("order-1"),
        )
        .unwrap();
        assert_eq!(keyed.idempotency.unwrap().key, "order-1");
    }

    #[test]
    fn endpoint_verification_is_left_to_typescript() {
        let mut settings = hosted_settings(&[("NIGHTMAIL_ROOT_SECRET", ROOT_SECRET)]);
        assert!(settings.webhook_keys.is_some());
        settings.link_host = None;
        settings.link_hosts = None;
        settings.r4_config_ambiguous = false;
        assert!(!forward_links_owned(&settings));
        settings.link_host = Some("links.example".to_owned());
        assert!(forward_links_owned(&settings));
        settings.r4_config_ambiguous = true;
        assert!(!forward_links_owned(&settings));
        settings.r4_config_ambiguous = false;

        // Once link placement is owned and no Idempotency-Key is present, verification is prepared.
        let kind = Kind::SendEndpointVerification("ops-alert".to_owned());
        assert!(prepare(kind.clone(), b"{}", None, &settings).is_some());
        assert!(prepare(kind.clone(), b"{}", Some("k1"), &settings).is_none());
        assert!(prepare(kind, br#"{"from":"box@ours.example"}"#, None, &settings).is_some());

        settings.builtin_domain = Some("nightmail.app".to_owned());
        let from = |body: &str| verification_from(&serde_json::from_str(body).unwrap(), &settings);
        assert_eq!(from("{}"), Some(None));
        assert_eq!(
            from(r#"{"from":"Box@Ours.Example"}"#),
            Some(Some("Box@Ours.Example".to_owned()))
        );
        assert_eq!(from(r#"{"from":"mbx_1"}"#), Some(Some("mbx_1".to_owned())));
        assert_eq!(from(r#"{"from":5}"#), None);
        assert_eq!(from(r#"{"from":"a@b.co","createSender":true}"#), None);
        assert_eq!(from(r#"{"from":"forward@team.nightmail.app"}"#), None);
        let long = format!(r#"{{"from":"{}"}}"#, "a".repeat(255));
        assert_eq!(from(&long), None);
    }

    #[test]
    fn ambiguous_or_incomplete_settings_pass_through_uncharged() {
        let body = start("");
        let mut ambiguous = settings();
        ambiguous.r6_config_ambiguous = true;
        assert!(prepare(Kind::CreateInboundThread, body.as_bytes(), None, &ambiguous).is_none());
        let mut mx_ambiguous = settings();
        mx_ambiguous.r6_mx_config_ambiguous = true;
        assert!(
            prepare(
                Kind::CreateInboundThread,
                body.as_bytes(),
                None,
                &mx_ambiguous
            )
            .is_none()
        );
        let mut no_hosted = settings();
        no_hosted.hosted_send = None;
        assert!(prepare(Kind::CreateInboundThread, body.as_bytes(), None, &no_hosted).is_none());
    }

    #[test]
    fn spam_rejection_matches_only_content_rejected_spam() {
        let spam = Refused::Send(MailboxSendError::Failure(Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "CONTENT_REJECTED_SPAM",
            "rejected",
        )));
        let other = Refused::Send(MailboxSendError::Failure(Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
            "bad",
        )));
        assert!(is_spam_rejection(&spam));
        assert!(!is_spam_rejection(&other));
        assert!(!is_spam_rejection(&Refused::Failure(Failure::internal())));
    }

    #[test]
    fn prepared_debug_names_only_the_operation() {
        let body = start(r#","text":"A private message""#);
        let shown = format!(
            "{:?}",
            prepared(Kind::CreateInboundThread, &body, Some("order-1")).unwrap()
        );
        assert!(shown.contains("createInboundThread"));
        assert!(!shown.contains("private"));
        assert!(!shown.contains("bob@example.net"));
        assert!(!shown.contains("order-1"));
    }

    #[test]
    fn addresses_follow_the_mailbox_schema() {
        for good in [
            "a@b.co",
            "first.last+tag@sub.example.com",
            "x_y@a-b.example",
        ] {
            assert!(is_address(good), "{good}");
        }
        for bad in [
            "", "a", "@b.co", "a@", "a@b", "a@b.c", "a@-b.co", "a@b-.co", "a@b..co", "a@b.c0",
            "a b@c.co", "a@b@c.co", "A@b.co",
        ] {
            assert!(!is_address(bad), "{bad}");
        }
        assert_eq!(address(&json!("\tA@B.Co \n")), Some("a@b.co".to_owned()));
        assert_eq!(address(&json!("a@b.co\u{a0}")), None);
        assert_eq!(address(&json!(7)), None);
    }

    #[test]
    fn custom_headers_follow_the_schema() {
        let headers = |value: Value| custom_headers(&value);
        let parsed = headers(json!([
            { "name": "X-Trace", "value": "abc" },
            { "name": "References", "value": "<a@b> <c@d>" }
        ]))
        .unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].value, "<a@b> <c@d>");
        assert_eq!(headers(json!([])), Some(Vec::new()));

        for reserved in [
            "From",
            "content-type",
            "DKIM-Signature",
            "Received",
            "received-spf",
            "List-Unsubscribe-Post",
            "Auto-Submitted",
            "X-SES-CONFIGURATION-SET",
            "Autocrypt",
            "OpenPGP",
        ] {
            assert!(
                reserved_header(&reserved.to_ascii_lowercase()),
                "{reserved}"
            );
            assert_eq!(
                headers(json!([{ "name": reserved, "value": "x" }])),
                None,
                "{reserved}"
            );
        }
        for allowed in [
            "x-trace",
            "list-id",
            "precedence",
            "in-reply-to",
            "references",
        ] {
            assert!(!reserved_header(allowed), "{allowed}");
        }
        assert!(bracketed_message_id("<a@b>"));
        for bad in [
            "a@b",
            "<a>",
            "<@b>",
            "<a@>",
            "<a@b> ",
            "<a b@c>",
            "<a@b><c@d>",
        ] {
            assert!(!bracketed_message_id(bad), "{bad}");
        }
        // A header's own line, and all of them together.
        assert_eq!(
            headers(json!([{ "name": "X-Long", "value": "v".repeat(990) }])).map(|h| h.len()),
            Some(1)
        );
        assert_eq!(
            headers(json!([{ "name": "X-Longer", "value": "v".repeat(990) }])),
            None
        );
        assert_eq!(headers(json!([{ "name": "X-A", "value": "" }])), None);
        assert_eq!(headers(json!([{ "name": "X-A", "value": "a\tb" }])), None);
        let bulky: Vec<Value> = (0..9)
            .map(|at| json!({ "name": format!("X-B{at}"), "value": "v".repeat(980) }))
            .collect();
        assert_eq!(headers(Value::Array(bulky)), None);
    }

    #[test]
    fn reply_recipients_follow_the_original() {
        let own = list(&["box@ours.example", "alias@ours.example"]);
        // A received message: its author, and on reply-all everyone else it went to.
        assert_eq!(
            reply_recipients(&original(), &own, false),
            (list(&["ada@example.com"]), Vec::new())
        );
        assert_eq!(
            reply_recipients(&original(), &own, true),
            (
                list(&["ada@example.com"]),
                list(&["carol@example.org", "dave@example.org"])
            )
        );
        // Reply-To wins over From.
        let mut redirected = original();
        redirected.reply_to = vec![party("Desk@example.com"), party("desk@example.com")];
        redirected.cc.push(party("desk@example.com"));
        assert_eq!(
            reply_recipients(&redirected, &own, true),
            (
                list(&["desk@example.com"]),
                list(&["carol@example.org", "dave@example.org"])
            )
        );
        // A sent message: the people it was sent to.
        let mut sent = original();
        sent.outbound = true;
        sent.from_address = "box@ours.example".to_owned();
        assert_eq!(
            reply_recipients(&sent, &own, true),
            (list(&["carol@example.org"]), list(&["dave@example.org"]))
        );
    }

    #[test]
    fn reviewed_recipients_must_match_as_sets() {
        let reviewed = Reviewed {
            to: list(&["bob@example.net", "ada@example.com"]),
            cc: Vec::new(),
            bcc: list(&["eve@example.org"]),
        };
        let to = list(&["ada@example.com", "bob@example.net", "ada@example.com"]);
        let bcc = list(&["eve@example.org"]);
        assert!(assert_inbound_recipients(&reviewed, &to, &[], &bcc).is_ok());

        for (to, cc, bcc) in [
            (list(&["ada@example.com"]), Vec::new(), bcc.clone()),
            (to.clone(), list(&["carol@example.org"]), bcc.clone()),
            (to.clone(), Vec::new(), Vec::new()),
        ] {
            let failure = assert_inbound_recipients(&reviewed, &to, &cc, &bcc).unwrap_err();
            assert_eq!(failure.status, StatusCode::CONFLICT);
            assert_eq!(failure.code, "INBOUND_RECIPIENTS_CHANGED");
            assert_eq!(failure.field, Some("expectedRecipients"));
        }
    }

    #[test]
    fn automated_mail_and_no_reply_addresses_are_not_answered() {
        for address in [
            "noreply@example.com",
            "No-Reply+abc@example.com",
            "do-not-reply@example.com",
            "DONOTREPLY.news@example.com",
            "mailer-daemon@example.com",
            "postmaster@example.com",
            "bounce@example.com",
            "bounces-123@example.com",
        ] {
            assert!(no_reply(address), "{address}");
        }
        for address in [
            "reply@example.com",
            "noreplyteam@example.com",
            "postmastery@example.com",
            "ada+noreply@example.com",
            "bounced@example.com",
        ] {
            assert!(!no_reply(address), "{address}");
        }

        let to = list(&["ada@example.com", "noreply@example.com"]);
        let failure = assert_replyable(&original(), &to, false).unwrap_err();
        assert_eq!(failure.status, StatusCode::CONFLICT);
        assert_eq!(failure.code, "REPLY_TO_NO_REPLY");
        assert_eq!(failure.field, Some("to"));
        assert_eq!(
            failure.message,
            "noreply@example.com does not accept replies. Set allowAutomated=true to send anyway."
        );
        assert!(assert_replyable(&original(), &to, true).is_ok());

        let mut automated = original();
        automated.automated = true;
        let failure = assert_replyable(&automated, &to[..1], false).unwrap_err();
        assert_eq!(failure.code, "REPLY_TO_AUTOMATED");
        assert_eq!(failure.field, None);
        // Our own automated mail can be followed up.
        automated.outbound = true;
        assert!(assert_replyable(&automated, &to[..1], false).is_ok());
    }

    #[test]
    fn a_reply_subject_drops_earlier_prefixes() {
        assert_eq!(normalize_subject("Re: Fwd: RE[2]: Hello"), "Hello");
        assert_eq!(normalize_subject("  AW:Hi  "), "Hi");
        assert_eq!(normalize_subject("fw : tr: x"), "x");
        assert_eq!(normalize_subject("Regarding: x"), "Regarding: x");
        assert_eq!(normalize_subject("Re[x]: y"), "Re[x]: y");
        assert_eq!(normalize_subject("Re[]: y"), "Re[]: y");
        assert_eq!(reply_subject("Re: Hi"), "Re: Hi");
        assert_eq!(reply_subject("Hi"), "Re: Hi");
        assert_eq!(reply_subject("  "), "Re: (no subject)");
        assert_eq!(reply_subject("Re: re: "), "Re: (no subject)");
        // At most 998 UTF-16 code units, never half a character.
        assert_eq!(reply_subject(&"x".repeat(1200)).len(), 998);
        let wide = reply_subject(&"\u{1f600}".repeat(600));
        assert_eq!(wide.encode_utf16().count(), 998);
        assert_eq!(js_slice("a\u{1f600}b", 2), "a");
    }

    #[test]
    fn references_follow_rfc_5322() {
        assert!(wire_id("a@b", "References"));
        assert!(!wire_id("", "References"));
        assert!(!wire_id("a b@c", "References"));
        assert!(!wire_id("a<b@c", "References"));
        assert!(!wire_id(&"a".repeat(985), "References"));
        assert!(wire_id(&"a".repeat(984), "References"));

        assert_eq!(message_id_list("<a@b> <c@d>,<a@b>"), list(&["a@b", "c@d"]));
        assert_eq!(message_id_list("a@b, c@d"), list(&["a@b", "c@d"]));
        assert_eq!(message_id_list("<a b>"), list(&["a", "b"]));
        assert_eq!(message_id_list("<<a@b>"), list(&["a@b"]));
        assert_eq!(message_id_list(""), Vec::<String>::new());
        let many: String = (0..120).map(|at| format!("<{at}@x> ")).collect();
        let kept = message_id_list(&many);
        assert_eq!(kept.len(), 100);
        assert_eq!(kept[0], "20@x");

        let mut parent = original();
        parent.references = list(&["root@x", "parent@mail.example", "bad id@x"]);
        assert_eq!(
            reply_references(&parent, Some("parent@mail.example")),
            list(&["root@x", "parent@mail.example"])
        );
        // No References: the parent's single In-Reply-To stands in for them.
        parent.references.clear();
        parent.in_reply_to = Some("first@x".to_owned());
        assert_eq!(
            reply_references(&parent, Some("parent@mail.example")),
            list(&["first@x", "parent@mail.example"])
        );
        parent.in_reply_to_headers = list(&["<one@x> <two@x>"]);
        assert_eq!(
            reply_references(&parent, Some("parent@mail.example")),
            list(&["parent@mail.example"])
        );
        parent.in_reply_to_headers = list(&["<one@x>"]);
        assert_eq!(reply_references(&parent, None), list(&["one@x"]));

        assert_eq!(
            ses_message_id("0100abc", "us-east-1"),
            "0100abc@email.amazonses.com"
        );
        assert_eq!(
            ses_message_id("0100abc", "eu-west-1"),
            "0100abc@eu-west-1.amazonses.com"
        );
    }

    #[test]
    fn a_quote_names_its_author_and_marks_each_line() {
        let parent = original();
        assert_eq!(
            quoted_text(&parent, "First line\nSecond line").unwrap(),
            "\n\nOn Sat, 19 Dec 2026 10:11:12 GMT, Ada <Ada@Example.com> wrote:\n> First line\n> Second line"
        );
        let mut unnamed = original();
        unnamed.from_name = Some(String::new());
        assert_eq!(
            quoted_text(&unnamed, "").unwrap(),
            "\n\nOn Sat, 19 Dec 2026 10:11:12 GMT, Ada@Example.com wrote:\n> "
        );
        unnamed.sent_ms = None;
        assert!(quoted_text(&unnamed, "x").is_err());
    }

    #[test]
    fn reply_text_drops_quoted_history() {
        assert_eq!(reply_text(""), "");
        assert_eq!(reply_text("Hi Bob\n\n> earlier"), "Hi Bob");
        assert_eq!(
            reply_text("Thanks\r\n\r\nOn Sat, 19 Dec 2026, Ada <ada@example.com> wrote:\r\n> Hi"),
            "Thanks"
        );
        assert_eq!(
            reply_text("Thanks\n\nOn Sat, 19 Dec 2026, Ada\n<ada@example.com> wrote:\n> Hi"),
            "Thanks"
        );
        assert_eq!(
            reply_text("See below\n-----Original Message-----\nFrom: x"),
            "See below"
        );
        assert_eq!(reply_text("One\n__________\nTwo"), "One");
        assert_eq!(reply_text("One\nFrom: Ada\nSent: Monday\nTwo"), "One");
        assert_eq!(reply_text("One\n\n\n\nTwo"), "One\n\nTwo");
        assert_eq!(
            reply_text("From: Ada\nnot a header"),
            "From: Ada\nnot a header"
        );
    }

    #[test]
    fn the_answer_is_the_stored_message_in_message_views_order() {
        let message = StoredMessage {
            id: "msg_1".to_owned(),
            thread_id: "thr_1".to_owned(),
            sending_email_id: Some("eml_1".to_owned()),
            direction: "outbound".to_owned(),
            status: "queued".to_owned(),
            from: MailAddress {
                name: Some("Ada".to_owned()),
                address: "ada@ours.example".to_owned(),
            },
            to: vec![MailAddress {
                name: None,
                address: "bob@example.net".to_owned(),
            }],
            cc: Vec::new(),
            reply_to: Vec::new(),
            subject: "Hello".to_owned(),
            snippet: "Hi Bob".to_owned(),
            text: Some("Hi Bob\n\n> earlier".to_owned()),
            received_at: "2026-12-19 10:11:12.345678+00".to_owned(),
            body_truncated: false,
            attachment_count: 0,
            error_code: None,
            suppression_reason: None,
            message_id: None,
            in_reply_to: Some("parent@mail.example".to_owned()),
            references: list(&["parent@mail.example"]),
            simulated: false,
        };
        assert_eq!(
            message_view(&message, "mbx_1").unwrap(),
            concat!(
                r#"{"simulated":false,"id":"msg_1","threadId":"thr_1","addressIds":["mbx_1"],"direction":"outbound","#,
                r#""status":"queued","read":true,"errorCode":null,"suppressionReason":null,"#,
                r#""from":{"name":"Ada","address":"ada@ours.example"},"to":[{"name":null,"address":"bob@example.net"}],"toCount":1,"#,
                r#""cc":[],"ccCount":0,"replyTo":[],"replyToCount":0,"subject":"Hello","snippet":"Hi Bob","#,
                r#""text":"Hi Bob\n\n> earlier","replyText":"Hi Bob","receivedAt":"2026-12-19T10:11:12.345Z","#,
                r#""bodyTruncated":false,"hiddenContent":false,"attachmentCount":0,"emailId":"eml_1","messageId":null,"#,
                r#""inReplyTo":"parent@mail.example","references":["parent@mail.example"],"referencesCount":1}"#
            )
        );

        // A time that cannot be read is a failure, never a guess.
        let mut undated = message;
        undated.received_at = "soon".to_owned();
        assert!(message_view(&undated, "mbx_1").is_err());
    }

    #[test]
    fn a_claimed_key_replays_or_refuses() {
        let now = clock::ms_from_json("2026-12-19T10:20:00.000000+00:00").unwrap();
        let state = |value: Value| value.as_object().cloned().unwrap();
        // A finished request: its stored answer, in jsonb's member order.
        let finished = state(json!({
            "previous": { "threadId": "thr_1", "id": "msg_1", "read": true, "to": [{ "name": null, "address": "b@x.co" }] },
            "hash": "h1",
            "createdAt": "2026-12-19T10:00:00.000000+00:00"
        }));
        assert_eq!(
            replay(&finished, "h1", now).unwrap(),
            r#"{"id":"msg_1","to":[{"name":null,"address":"b@x.co"}],"read":true,"threadId":"thr_1"}"#
        );
        assert_eq!(
            replay(&finished, "h2", now).unwrap_err().code,
            "IDEMPOTENCY_CONFLICT"
        );

        let busy = state(json!({ "previous": null, "busy": true }));
        let failure = replay(&busy, "h1", now).unwrap_err();
        assert_eq!(failure.code, "IDEMPOTENCY_IN_PROGRESS");
        assert_eq!(failure.status, StatusCode::CONFLICT);
        assert_eq!(failure.retry_after, Some("1"));

        let young = state(
            json!({ "previous": null, "hash": "h1", "createdAt": "2026-12-19T10:15:00.000000+00:00" }),
        );
        assert_eq!(
            replay(&young, "h1", now).unwrap_err().code,
            "IDEMPOTENCY_IN_PROGRESS"
        );
        assert!(pending(&young, "h1"));
        assert!(!pending(&young, "h2"));
        assert!(!crashed(&young, "h1", now));

        let old = state(
            json!({ "previous": null, "hash": "h1", "createdAt": "2026-12-19T10:10:00.000000+00:00" }),
        );
        assert!(crashed(&old, "h1", now));
        let failure = replay(&old, "h1", now).unwrap_err();
        assert_eq!(failure.code, "IDEMPOTENCY_OUTCOME_UNKNOWN");
        assert_eq!(
            failure.message,
            "No result was recorded within ten minutes. Check whether the request took effect before starting another."
        );

        let unknown = state(json!({ "previous": { "unknown": true }, "hash": "h1" }));
        assert_eq!(
            replay(&unknown, "h1", now).unwrap_err().message,
            "The original request failed after it may have committed. Check whether it took effect before starting another request."
        );

        let oversized =
            state(json!({ "previous": { "oversized": true, "id": "msg_1" }, "hash": "h1" }));
        let failure = replay(&oversized, "h1", now).unwrap_err();
        assert_eq!(failure.code, "IDEMPOTENT_RESPONSE_TOO_LARGE");
        assert!(failure.message.contains("already completed (msg_1), but"));
        assert_eq!(
            failure.details,
            Some(Box::new(Details::Json(json!([{ "id": "msg_1" }]))))
        );
    }

    #[test]
    fn an_answer_too_large_to_replay_stores_only_its_message() {
        assert_eq!(
            stored_result(r#"{"id":"msg_1"}"#, "msg_1").unwrap(),
            json!({ "id": "msg_1" })
        );
        let large = format!(
            r#"{{"id":"msg_1","text":"{}"}}"#,
            "x".repeat(MAX_IDEMPOTENT_RESULT_BYTES)
        );
        assert_eq!(
            stored_result(&large, "msg_1").unwrap(),
            json!({ "oversized": true, "id": "msg_1" })
        );
        assert!(stored_result("not json", "msg_1").is_err());
    }

    #[test]
    fn refusals_read_as_typescripts() {
        let failure = raced();
        assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(failure.code, "DATABASE_CONFLICT");
        assert!(failure.retryable);
        assert_eq!(failure.retry_after, Some("1"));

        let failure = claim_lost();
        assert_eq!(failure.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(failure.code, "IDEMPOTENCY_CLAIM_LOST");
        assert!(failure.retryable);
        assert_eq!(failure.retry_after, None);

        let failure = address_not_found();
        assert_eq!(failure.status, StatusCode::NOT_FOUND);
        assert_eq!(failure.message, "Receiving address was not found.");

        // An inbox starts a thread only for the workspace itself, and only one that lasts.
        let mut inbox = mailbox(MailboxKind::Inbox);
        assert!(inbox_cannot_send(&inbox));
        assert!(!sends_for_workspace(&inbox));
        assert_eq!(
            reply_only_refusal(&inbox).message,
            "This credential can only reply from this inbox. A workspace owner or admin, or an unrestricted manage key, can start a thread from it."
        );
        inbox.send_limits.per_day = Some(50);
        inbox.retention_mode = RetentionMode::Forever;
        assert!(!inbox_cannot_send(&inbox));
        assert!(sends_for_workspace(&inbox));
        inbox.expires_at = Some("2027-01-01 00:00:00+00".to_owned());
        assert!(!sends_for_workspace(&inbox));
        let failure = reply_only_refusal(&inbox);
        assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(failure.code, "EPHEMERAL_REPLY_ONLY");
        assert_eq!(failure.message, "An ephemeral inbox cannot start a thread.");
        assert!(!inbox_cannot_send(&mailbox(MailboxKind::Address)));
        assert!(sends_for_workspace(&mailbox(MailboxKind::Address)));

        assert_eq!(send_limit(&json!({ "perDay": 50 }), "perDay"), Some(50));
        assert_eq!(send_limit(&json!({ "perDay": 0 }), "perDay"), Some(0));
        assert_eq!(send_limit(&json!({ "perDay": 0.5 }), "perDay"), Some(1));
        assert_eq!(send_limit(&json!({ "perDay": -0.5 }), "perDay"), Some(-1));
        assert_eq!(send_limit(&json!({ "perDay": "50" }), "perDay"), None);
        assert_eq!(send_limit(&json!({}), "perDay"), None);
    }

    #[test]
    fn a_refusal_wakes_nothing() {
        let sent = answered(Some("ws_1".to_owned()), Instant::now(), Err(raced()));
        let ExtendedSent::Answered {
            outcome,
            wake_keys,
            wake_header,
            job_wake,
        } = sent
        else {
            unreachable!("a refusal is answered here");
        };
        assert_eq!(outcome.workspace.as_deref(), Some("ws_1"));
        assert_eq!(outcome.result.unwrap_err().code, "DATABASE_CONFLICT");
        assert!(wake_keys.is_empty());
        assert_eq!(wake_header, None);
        assert_eq!(job_wake, 0);

        // The send's own failure is answered as it stands.
        let refused = Refused::from(threading_header_not_allowed());
        let outcome = refused.into_outcome(Some("ws_1".to_owned()), Instant::now());
        assert_eq!(outcome.workspace.as_deref(), Some("ws_1"));
        assert_eq!(
            outcome.result.unwrap_err().code,
            "THREADING_HEADER_NOT_ALLOWED"
        );
        assert!(Stop::release(raced()).release);
        assert!(!Stop::keep(claim_lost()).release);
    }

    #[test]
    fn a_shown_name_is_a_few_plain_words() {
        assert_eq!(shown_name("Acme  Inc."), "Acme Inc");
        assert_eq!(shown_name("acme.com Support"), "Support");
        assert_eq!(shown_name("me@acme.test https://x"), "");
        assert_eq!(shown_name("R&D & Co"), "R&D & Co");
        assert_eq!(shown_name("Call 555 123 4567 now"), "Call now");
        assert_eq!(shown_name("Team 42"), "Team 42");
        assert_eq!(shown_name("-- !!"), "");
        assert_eq!(
            shown_name("aaaaaaaaaa bbbbbbbbbb cccccccccc dddddddddd eeee"),
            "aaaaaaaaaa bbbbbbbbbb cccccccccc ddddddd\u{2026}"
        );
        // The cut ends on a word, never on the space after it.
        assert_eq!(
            shown_name("aaaaaaaaaa bbbbbbbbbb cccccccccc dddddd eeee ffff"),
            "aaaaaaaaaa bbbbbbbbbb cccccccccc dddddd\u{2026}"
        );
    }

    #[test]
    fn a_confirmation_is_from_a_name_never_a_bare_address() {
        let mut sender = mailbox(MailboxKind::Address);
        assert_eq!(
            automated_from_name("Acme Inc.", &sender).as_deref(),
            Some("Acme Inc")
        );
        assert_eq!(
            automated_from_name("", &sender).as_deref(),
            Some("ours.example")
        );
        sender.display_name = Some("  Support Team ".to_owned());
        assert_eq!(
            automated_from_name("Acme", &sender).as_deref(),
            Some("Support Team")
        );
        // A display name that reads as an address, or holds a quote, is passed over.
        sender.display_name = Some("help@ours.example".to_owned());
        assert_eq!(
            automated_from_name("Acme", &sender).as_deref(),
            Some("Acme")
        );
        sender.display_name = Some("The \"Team\"".to_owned());
        assert_eq!(
            automated_from_name("Acme", &sender).as_deref(),
            Some("Acme")
        );
        // Names outside plain ASCII are TypeScript's to read.
        sender.display_name = Some("Équipe".to_owned());
        assert_eq!(automated_from_name("Acme", &sender), None);
        sender.display_name = None;
        assert_eq!(automated_from_name("=?utf-8?q?x?=", &sender), None);
        assert!(plain_name("Acme Inc."));
        assert!(!plain_name("Acme\tInc"));
    }

    #[test]
    fn a_confirmation_request_says_who_asks_and_carries_one_link() {
        let url = "https://links.example/v1/forwarding/confirm/fwd_abc";
        let words = confirmation(
            "box@ours.example",
            "bob@example.net",
            url,
            "https://nightmail.dev",
        );
        assert_eq!(
            words.subject,
            "Confirm email forwarding from box@ours.example"
        );
        assert_eq!(
            words.text,
            "box@ours.example would like to forward the email it receives to bob@example.net.\n\n\
             Nothing is forwarded until you allow it. Forwarded emails arrive with their attachments, and each one has a link to stop.\n\n\
             To allow or decline, open this link within 24 hours:\nhttps://links.example/v1/forwarding/confirm/fwd_abc\n\n\
             If you don\u{2019}t recognize this request, ignore this email or choose Decline. Declining stops box@ours.example from asking again for 30 days.\n"
        );
        assert!(
            words
                .html
                .starts_with("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
        );
        assert!(
            words
                .html
                .ends_with("</p></td></tr></table></td></tr></table></body></html>")
        );
        assert!(
            words
                .html
                .contains("<title>Confirm email forwarding from box@ours.example</title>")
        );
        assert!(
            words.html.contains(
                "src:url('https://nightmail.dev/fonts/inter-basic.woff2') format('woff2')"
            )
        );
        assert!(words.html.contains(
            "<p class=\"nm-text\" style=\"margin:0 0 16px;color:#171717\">box@ours.example would like to forward the email it receives to bob@example.net.</p>"
        ));
        assert_eq!(words.html.matches(url).count(), 1);
        assert!(words.html.contains(
            "<a class=\"nm-action\" href=\"https://links.example/v1/forwarding/confirm/fwd_abc\""
        ));
        assert!(words.html.contains(">Review the request</a>"));
        assert!(
            words.html.contains(
                "The link works for 24 hours. If you don\u{2019}t recognize this request"
            )
        );

        // What the notice is made from is escaped, and an origin unsafe in a style sheet loads no font.
        let escaped = confirmation(
            "a&b@ours.example",
            "<bob>@example.net",
            url,
            "javascript:alert(1)",
        );
        assert!(escaped.html.contains("a&amp;b@ours.example would like"));
        assert!(escaped.html.contains("&lt;bob&gt;@example.net"));
        assert!(!escaped.html.contains("@font-face"));
        assert_eq!(font_face("https://x.test/a b"), "");
        assert_eq!(
            escape_html("\"a\" < b & c > d"),
            "&quot;a&quot; &lt; b &amp; c &gt; d"
        );
        assert_eq!(domain_of("Box@Ours.Example."), "ours.example");
    }

    #[test]
    fn statements_carry_the_modules_prefix_once_each() {
        let all = statements();
        assert_eq!(all.len(), 28);
        let mut names: Vec<&str> = all.iter().map(|statement| statement.name).collect();
        assert!(names.iter().all(|name| name.starts_with("send_r8b_et_")));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 28);

        // Each key's statement takes the three key parameters and its own.
        assert_eq!(GATE_CREATE.params.len(), 5);
        assert_eq!(GATE_REPLY.params.len(), 9);
        assert_eq!(GATE_THREAD_HTML_PROBE.params.len(), 3);
        assert_eq!(ENDPOINT_PREFETCH.params.len(), 2);
        assert_eq!(GATE_VERIFY.params.len(), 6);
        for gate in [&GATE_CREATE, &GATE_REPLY] {
            assert!(!gate.sql.contains("idempotency_admits"));
            assert!(gate.sql.contains("position('=?' in bn.display_name) > 0"));
            assert!(
                gate.sql
                    .contains("bn.workspace_id = credential.workspace_id")
            );
            assert!(gate.sql.contains("credential.permissions ? 'manage'"));
            assert!(gate.sql.contains("pc.kind <> 'shared'"));
        }
        assert!(
            GATE_REPLY
                .sql
                .contains("m.text IS NULL OR m.html IS NOT NULL")
        );
        // The claim is TypeScript's own statement.
        assert!(
            CLAIM
                .sql
                .starts_with("SELECT idempotency_claim($1, $2, $3, $4, $5")
        );
        assert!(CLAIM_RELEASE.sql.trim_end().ends_with("AND result IS NULL"));
    }

    #[test]
    fn html_threads_and_verification_notice_parity_and_probe_pinning() {
        // Html bodies (with or without text) are accepted in prepare without parsing before auth.
        let start_html = created(&start(r#","html":"<div><div><unclosed""#)).unwrap();
        assert!(start_html.compose.text.is_none());
        assert_eq!(
            start_html.compose.html.as_deref(),
            Some("<div><div><unclosed")
        );

        let reply_html = replied(r#"{"html":"<p>Thanks</p>","quote":true}"#).unwrap();
        assert_eq!(reply_html.compose.html.as_deref(), Some("<p>Thanks</p>"));
        assert!(reply_html.quote);

        // Non-charging probe uses gate `false` and checks manage scope, hosted workspace, and budget.
        assert!(
            GATE_THREAD_HTML_PROBE
                .sql
                .contains("THEN coalesce(( false ), false)")
        );
        assert!(GATE_THREAD_HTML_PROBE.sql.contains("AS allow_parse"));
        assert!(
            GATE_THREAD_HTML_PROBE
                .sql
                .contains("credential.permissions ? 'manage'")
        );
        assert!(GATE_THREAD_HTML_PROBE.sql.contains("pc.kind <> 'shared'"));
        assert!(
            GATE_THREAD_HTML_PROBE
                .sql
                .contains("< credential.max_requests")
        );
        assert!(GATE_REPLY.sql.contains("octet_length(m.text) > 32768"));
        assert!(ENDPOINT_PREFETCH.sql.contains("encrypted_target"));

        // `quoted_html` escapes `<`, `>`, and `&` in both intro and plain-text body.
        let qh = quoted_html(&original(), "a < b & c > d").unwrap();
        assert!(qh.contains("&lt;Ada@Example.com&gt;"));
        assert!(qh.contains("<pre>a &lt; b &amp; c &gt; d</pre>"));

        // `confirmation` HTML matches TypeScript's `renderNotice` output byte-for-byte and passes screening.
        let url = format!(
            "https://links.example/v1/forwarding/confirm/fwd_{}",
            "a".repeat(64)
        );
        let words = confirmation(
            "box@ours.example",
            "bob@example.net",
            &url,
            "https://nightmail.dev",
        );
        let expected_html = concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
            "<meta name=\"x-apple-disable-message-reformatting\">",
            "<meta name=\"format-detection\" content=\"telephone=no,date=no,address=no,email=no,url=no\">",
            "<meta name=\"color-scheme\" content=\"light dark\">",
            "<meta name=\"supported-color-schemes\" content=\"light dark\">",
            "<title>Confirm email forwarding from box@ours.example</title>",
            "<style>@media screen{@font-face{font-family:'Inter';font-style:normal;font-weight:100 900;font-display:swap;src:url('https://nightmail.dev/fonts/inter-basic.woff2') format('woff2');unicode-range:U+0020-007E,U+00A0,U+00A9,U+00AB,U+00AE,U+00B7,U+00BB,U+00D7,U+2010-2027,U+2030,U+2039-203A,U+20AC,U+2122,U+2190-2193,U+2212,U+2713,U+FEFF,U+FFFD}}</style>",
            "<style>:root{color-scheme:light dark;supported-color-schemes:light dark}a[x-apple-data-detectors]{color:inherit!important;text-decoration:none!important;font-size:inherit!important;font-family:inherit!important;font-weight:inherit!important;line-height:inherit!important}@media (prefers-color-scheme:dark){.nm-page{background-color:#181818!important;color:#ededed!important}.nm-text{color:#ededed!important}.nm-quote{color:#ededed!important;border-left-color:#4a4a4a!important}.nm-why{color:#a3a3a3!important}.nm-action-cell{background-color:#f2f2f2!important;border-color:#f2f2f2!important}.nm-action{background-color:#f2f2f2!important;color:#111111!important}}</style></head>",
            "<body class=\"nm-page\" bgcolor=\"#ffffff\" style=\"margin:0;padding:0;background-color:#ffffff;color:#171717;-webkit-font-smoothing:antialiased;-webkit-text-size-adjust:100%\">",
            "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" class=\"nm-page\" bgcolor=\"#ffffff\" style=\"background-color:#ffffff\"><tr><td class=\"nm-page\" bgcolor=\"#ffffff\" style=\"padding:28px 20px 40px;background-color:#ffffff;color:#171717\">",
            "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"max-width:520px\"><tr><td class=\"nm-text\" style=\"font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:16px;line-height:26px;color:#171717\">",
            "<p class=\"nm-text\" style=\"margin:0 0 16px;color:#171717\">box@ours.example would like to forward the email it receives to bob@example.net.</p>",
            "<p class=\"nm-text\" style=\"margin:0 0 16px;color:#171717\">Nothing is forwarded until you allow it. Forwarded emails arrive with their attachments, and each one has a link to stop.</p>",
            "<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"margin:8px 0 0\"><tr><td class=\"nm-action-cell\" bgcolor=\"#111111\" style=\"border:1px solid #3a3a3a;border-radius:8px;background-color:#111111\"><a class=\"nm-action\" href=\"https://links.example/v1/forwarding/confirm/fwd_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" style=\"display:inline-block;padding:12px 20px;border-radius:8px;background-color:#111111;color:#ffffff;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:15px;line-height:20px;font-weight:600;text-decoration:none\">Review the request</a></td></tr></table>",
            "<p class=\"nm-why\" style=\"margin:32px 0 0;font-size:13px;line-height:20px;color:#5d5d5d\">The link works for 24 hours. If you don\u{2019}t recognize this request, ignore this email or choose Decline. Declining stops box@ours.example from asking again for 30 days.</p>",
            "</td></tr></table></td></tr></table></body></html>"
        );
        assert_eq!(words.html, expected_html);
        const { assert!(R7_HTML_SCREENING_READY) };
        assert_eq!(
            html_screen::inspect_html_supported(&words.html),
            HtmlSupport::Ok
        );
        let pre = precompute_html_only(&words.html);
        assert_eq!(pre.html_cache.len(), 1);
        let entry = pre.html_cache.values().next().unwrap();
        assert_eq!(entry.validation, Some(Ok(())));
        assert_eq!(entry.standard, Some(Ok(())));
        assert!(entry.probation.as_ref().is_some_and(Result::is_ok));
        let (_, signals) = entry.read.as_ref().unwrap().as_ref().unwrap();
        assert!(signals.contains(&"nightmail.dev".to_owned()));
        assert!(signals.contains(&"links.example".to_owned()));

        // Quoted HTML replies inspect the combined `html + quote` before charging.
        assert!(thread_html_supported("<html><body>hi</body></html>", false).unwrap());
        assert!(!thread_html_supported("<html><body>hi</body></html>", true).unwrap());
        assert!(!thread_html_supported("<!doctype html><table>", true).unwrap());
        assert!(thread_html_supported("<!doctype html><p>hi</p>", true).unwrap());
        assert!(!thread_html_supported("<div/>", true).unwrap());
        let past = std::time::Instant::now().checked_sub(std::time::Duration::from_millis(1));
        crate::html::with_budget(past, None, || {
            let failure = thread_html_supported("<p>hi</p>", false).unwrap_err();
            assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(failure.code, "SCREENING_TIMEOUT");
            assert!(failure.retryable);
            assert_eq!(failure.retry_after, Some("1"));
        });
        assert!(GATE_REPLY.sql.contains(r"\u000b"));

        // Verification prefetch miss/mismatch requests outside-tx precompute instead of `None`.
        let target = VerificationTarget {
            endpoint_id: "ep_1".to_owned(),
            from: "box@ours.example".to_owned(),
            to: "bob@example.net".to_owned(),
            origin: "https://links.example".to_owned(),
        };
        assert!(matches!(
            take_matching_verification(None, &target),
            Err(ref needed) if needed == &target
        ));
        let prepared = prepare_verification_html("https://nightmail.dev", target.clone()).unwrap();
        let mut changed = target.clone();
        changed.to = "carol@example.net".to_owned();
        assert!(matches!(
            take_matching_verification(Some(prepared), &changed),
            Err(ref needed) if needed == &changed
        ));
        let prepared_ok =
            prepare_verification_html("https://nightmail.dev", changed.clone()).unwrap();
        assert!(take_matching_verification(Some(prepared_ok), &changed).is_ok());
    }
}
