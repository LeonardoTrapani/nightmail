//! POST /v1/emails/send (api/src/sending/routes.ts sendEmail, front-door.ts): which bodies the Rust server may answer
//! itself, and what TypeScript computes from one. No I/O: the route and the statement are built on what this gives.
//!
//! Owning is a positive grammar: a body is owned only when it is provably the common shape TypeScript's schema accepts
//! and its general path answers in one way (pr3-send-contract.md section 1). Anything else, including anything the
//! schema refuses, passes through to TypeScript untouched, so a refusal is always TypeScript's own.

pub(crate) mod hygiene;
mod json;

use std::collections::BTreeSet;

use json::Json;
use serde_json::{Map, Value};

use crate::auth::digest;

/// The largest body Rust reads: 64 KiB. A larger one passes through unread.
pub(crate) const MAX_BODY: usize = 64 * 1024;

/// A send body Rust owns, as TypeScript's schema reads it (SingleSendInput, defaults kept apart from what was sent).
#[derive(Debug)]
pub(crate) struct Send {
    key: Option<String>,
    from: String,
    from_name: Option<String>,
    to: To,
    cc: Vec<String>,
    bcc: Vec<String>,
    reply_to: Vec<String>,
    region: Option<String>,
    subject: String,
    text: Option<String>,
    html: Option<String>,
    tracking: Option<bool>,
    /// screen: false was sent (it is hashed, never stored).
    screen_false: bool,
    headers: Option<Vec<Header>>,
    unsubscribe: Option<String>,
}

/// to as sent: hashed as sent, stored as an array.
#[derive(Debug)]
enum To {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug)]
struct Header {
    name: String,
    value: String,
}

/// The body as a send Rust owns, or None: not provably the common shape, so the request passes through to TypeScript.
/// idempotency_key is the request's one Idempotency-Key header, if it has one.
pub(crate) fn owned(body: &[u8], idempotency_key: Option<&str>) -> Option<Send> {
    let (members, key) = object(body, idempotency_key, &json::SEND)?;
    Send::read(members, key, false)?.checked(true)
}

/// Hosted-send variant of [`owned`] that also accepts an optional `html` string without parsing it.
pub(crate) fn owned_hosted(body: &[u8], idempotency_key: Option<&str>) -> Option<Send> {
    let (members, key) = object(body, idempotency_key, &json::SEND_HOSTED)?;
    Send::read(members, key, true)?.checked(true)
}

/// A POST /v1/emails/batch body Rust owns (BatchInput): exactly {"emails": [1 to 100 items]}, each item a send this
/// module owns. None for anything else: the whole request passes through.
pub(crate) fn owned_batch(body: &[u8], idempotency_key: Option<&str>) -> Option<Batch> {
    owned_batch_inner(body, idempotency_key, &json::BATCH, false)
}

/// Hosted-send variant of [`owned_batch`] where each item may also carry an optional `html` string.
pub(crate) fn owned_batch_hosted(body: &[u8], idempotency_key: Option<&str>) -> Option<Batch> {
    owned_batch_inner(body, idempotency_key, &json::BATCH_HOSTED, true)
}

/// Why Rust does not own a hosted body, for the log: names of the schema's members (SingleSendInput, BatchInput), comma
/// separated, never a value or a name the caller made up. Asked only once [`owned_hosted`] or [`owned_batch_hosted`]
/// gave None.
pub(crate) fn declined(body: &[u8], idempotency_key: Option<&str>, batch: bool) -> String {
    let Ok(Value::Object(members)) = serde_json::from_slice(body) else {
        return "json".to_owned();
    };
    let mut names = BTreeSet::new();
    if batch {
        names.extend(
            members
                .keys()
                .filter(|key| *key != "emails")
                .map(|key| member_name(key)),
        );
        let emails = members.get("emails").and_then(Value::as_array);
        for mail in emails.into_iter().flatten().filter_map(Value::as_object) {
            names.extend(unread(mail));
        }
    } else {
        names.extend(unread(&members));
    }
    if names.is_empty() {
        names.insert(refused_value(body, idempotency_key, batch));
    }
    names.into_iter().collect::<Vec<_>>().join(",")
}

/// The members [`Send::read`] does not take: ones it never reads, and ones of another kind or value.
fn unread(mail: &Map<String, Value>) -> impl Iterator<Item = &'static str> {
    mail.iter()
        .filter(|(name, value)| match (name.as_str(), value) {
            (
                "from" | "fromName" | "to" | "region" | "subject" | "text" | "html",
                Value::String(_),
            )
            | ("to" | "cc" | "bcc" | "replyTo" | "headers", Value::Array(_))
            | ("tracking", Value::Bool(_))
            | ("screen", Value::Bool(false))
            | ("unsubscribe", Value::Object(_)) => false,
            ("kind", Value::String(kind)) => kind != "transactional",
            ("attachments", Value::Array(files)) => !files.is_empty(),
            _ => true,
        })
        .map(|(name, _)| member_name(name))
}

/// The schema's own spelling of a member, or "unknown".
fn member_name(name: &str) -> &'static str {
    const MEMBERS: [&str; 22] = [
        "attachments",
        "bcc",
        "cc",
        "from",
        "fromName",
        "headers",
        "html",
        "kind",
        "region",
        "replyAddressId",
        "replyMailboxId",
        "replyTo",
        "scheduledAt",
        "screen",
        "senderId",
        "subject",
        "template",
        "text",
        "to",
        "topicId",
        "tracking",
        "unsubscribe",
    ];
    MEMBERS
        .into_iter()
        .find(|member| *member == name)
        .unwrap_or("unknown")
}

/// What stops a body whose members are all ones Rust reads: the Idempotency-Key, the strict reader (`strict`), a
/// missing or malformed member (`shape`), or the member whose value is out of bounds.
fn refused_value(body: &[u8], idempotency_key: Option<&str>, batch: bool) -> &'static str {
    if idempotency_key.is_some_and(|key| !valid_key(key)) {
        return "idempotencyKey";
    }
    let limits = if batch {
        &json::BATCH_HOSTED
    } else {
        &json::SEND_HOSTED
    };
    let Some((members, _)) = object(body, None, limits) else {
        return "strict";
    };
    let mails = if batch {
        let Some((_, Json::Arr(emails))) = members.into_iter().next() else {
            return "shape";
        };
        emails
    } else {
        vec![Json::Obj(members)]
    };
    mails
        .into_iter()
        .find_map(|mail| match mail {
            Json::Obj(members) => match Send::read(members, None, true) {
                Some(send) => send.refused(!batch),
                None => Some("shape"),
            },
            _ => Some("shape"),
        })
        .unwrap_or("shape")
}

fn owned_batch_inner(
    body: &[u8],
    idempotency_key: Option<&str>,
    limits: &json::Limits,
    allow_html: bool,
) -> Option<Batch> {
    let (members, key) = object(body, idempotency_key, limits)?;
    let mut members = members.into_iter();
    let (Some((name, Json::Arr(emails))), None) = (members.next(), members.next()) else {
        return None;
    };
    if name != "emails" || !(1..=MAX_ITEMS).contains(&emails.len()) {
        return None;
    }
    let items = emails
        .into_iter()
        .map(|item| match item {
            Json::Obj(members) => Send::read(members, None, allow_html)?.checked(false),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Batch { key, items })
}

/// The most mails in a batch (BatchInput emails max(100)).
const MAX_ITEMS: usize = 100;

/// An object's members, in order.
type Members = Vec<(String, Json)>;

/// The rules every owned body shares: a valid Idempotency-Key or none, at most 64 KiB, no BOM, strict UTF-8 JSON
/// within the route's limits, an object at the top.
fn object(
    body: &[u8],
    idempotency_key: Option<&str>,
    limits: &json::Limits,
) -> Option<(Members, Option<String>)> {
    let key = match idempotency_key {
        Some(key) if !valid_key(key) => return None,
        key => key.map(str::to_owned),
    };
    // A BOM: TypeScript drops it before parsing (WHATWG decoding), Rust does not guess.
    if body.len() > MAX_BODY || body.starts_with(b"\xef\xbb\xbf") {
        return None;
    }
    let Json::Obj(members) = json::parse(std::str::from_utf8(body).ok()?, limits)? else {
        return None;
    };
    Some((members, key))
}

/// core/idempotency.ts validIdempotencyKey, and not empty: 1 to 200 characters of \x21-\x7e.
fn valid_key(key: &str) -> bool {
    (1..=200).contains(&key.len()) && key.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl Send {
    /// The body's members into their fields: only owned keys, each of the one JSON kind TypeScript accepts for it.
    fn read(members: Vec<(String, Json)>, key: Option<String>, allow_html: bool) -> Option<Self> {
        let (mut from, mut subject, mut text, mut html, mut to) = (None, None, None, None, None);
        let mut send = Send {
            key,
            from: String::new(),
            from_name: None,
            to: To::Many(Vec::new()),
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            region: None,
            subject: String::new(),
            text: None,
            html: None,
            tracking: None,
            screen_false: false,
            headers: None,
            unsubscribe: None,
        };
        for (name, value) in members {
            match (name.as_str(), value) {
                ("from", Json::Str(value)) => from = Some(value),
                ("fromName", Json::Str(value)) => send.from_name = Some(value),
                ("to", Json::Str(value)) => to = Some(To::One(value)),
                ("to", Json::Arr(items)) => to = Some(To::Many(strings(items)?)),
                ("cc", Json::Arr(items)) => send.cc = strings(items)?,
                ("bcc", Json::Arr(items)) => send.bcc = strings(items)?,
                ("replyTo", Json::Arr(items)) => send.reply_to = strings(items)?,
                ("region", Json::Str(value)) => send.region = Some(value),
                ("kind", Json::Str(value)) if value == "transactional" => {}
                ("subject", Json::Str(value)) => subject = Some(value),
                ("text", Json::Str(value)) => text = Some(value),
                ("html", Json::Str(value)) if allow_html => html = Some(value),
                ("attachments", Json::Arr(items)) if items.is_empty() => {}
                ("tracking", Json::Bool(value)) => send.tracking = Some(value),
                ("screen", Json::Bool(false)) => send.screen_false = true,
                ("headers", Json::Arr(items)) => {
                    send.headers = Some(items.into_iter().map(header).collect::<Option<_>>()?);
                }
                ("unsubscribe", Json::Obj(members)) => {
                    send.unsubscribe = Some(unsubscribe(members)?)
                }
                // html, marketing, templates, attachments, screen: true, topicId, scheduled sends, reply ids, an unknown
                // key, or a known key of another kind.
                _ => return None,
            }
        }
        if !allow_html && text.is_none() {
            return None;
        }
        if text.is_none() && html.is_none() {
            return None;
        }
        (send.from, send.subject, send.text, send.html, send.to) =
            (from?, subject?, text, html, to?);
        Some(send)
    }

    /// The send, when every field holds what the schema and the contract accept.
    /// Single sends (`allow_named_from`) normalise `"Display Name <address>"` as `normalizeSender` does.
    fn checked(mut self, allow_named_from: bool) -> Option<Self> {
        if self.refused(allow_named_from).is_some() {
            return None;
        }
        if allow_named_from && let Some((bare, Some(name))) = parse_sender(&self.from) {
            self.from = bare.to_owned();
            if self.from_name.is_none() {
                self.from_name = Some(name);
            }
        }
        Some(self)
    }

    /// The first member whose value the schema or the contract does not accept.
    fn refused(&self, allow_named_from: bool) -> Option<&'static str> {
        let to: &[String] = match &self.to {
            To::One(address) => std::slice::from_ref(address),
            To::Many(addresses) => addresses,
        };
        let addresses = |list: &[String]| list.iter().all(|a| address(a));
        let body = |text: &Option<String>| {
            text.as_deref()
                .is_none_or(|t| (1..=512 * 1024).contains(&t.encode_utf16().count()))
        };
        // api/src/sending/mime.ts sesHeaders: at most 15, the two unsubscribe headers counted.
        let header_count =
            self.headers.as_ref().map_or(0, Vec::len) + 2 * usize::from(self.unsubscribe.is_some());
        let (from_ok, from_name_ok) = if allow_named_from {
            match parse_sender(&self.from) {
                Some((_, Some(in_from))) => (
                    true,
                    self.from_name
                        .as_deref()
                        .is_none_or(|name| name == in_from && display_name(name)),
                ),
                Some((_, None)) => (true, self.from_name.as_deref().is_none_or(display_name)),
                None => (false, true),
            }
        } else {
            (
                address(&self.from),
                self.from_name.as_deref().is_none_or(display_name),
            )
        };
        [
            ("from", from_ok),
            ("fromName", from_name_ok),
            (
                "to",
                (1..=50).contains(&to.len())
                    && to.len() + self.cc.len() + self.bcc.len() <= 50
                    && addresses(to),
            ),
            ("cc", self.cc.len() <= 49 && addresses(&self.cc)),
            ("bcc", self.bcc.len() <= 49 && addresses(&self.bcc)),
            (
                "replyTo",
                self.reply_to.len() <= 10 && addresses(&self.reply_to),
            ),
            ("region", self.region.as_deref().is_none_or(region)),
            ("subject", subject(&self.subject)),
            ("text", body(&self.text)),
            ("html", body(&self.html)),
            (
                "headers",
                self.headers.as_deref().is_none_or(headers) && header_count <= 15,
            ),
        ]
        .into_iter()
        .find_map(|(member, ok)| (!ok).then_some(member))
    }

    /// The request's Idempotency-Key, if it sent one.
    pub(crate) fn idempotency_key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    /// The recipients in to, cc, bcc order, duplicates kept.
    fn recipients(&self) -> impl Iterator<Item = &String> {
        let to: &[String] = match &self.to {
            To::One(address) => std::slice::from_ref(address),
            To::Many(addresses) => addresses,
        };
        to.iter().chain(&self.cc).chain(&self.bcc)
    }

    /// core/idempotency.ts canonical() of the schema's output: defaults added, optional keys only when sent, to as
    /// sent, keys sorted (all ASCII here, so byte order is UTF-16 order), JSON.stringify's escaping.
    pub(crate) fn canonical(&self) -> String {
        let mut out = String::from("{\"attachments\":[],\"bcc\":");
        strings_json(&mut out, &self.bcc);
        out.push_str(",\"cc\":");
        strings_json(&mut out, &self.cc);
        member(&mut out, "from", &self.from);
        if let Some(name) = &self.from_name {
            member(&mut out, "fromName", name);
        }
        if let Some(headers) = &self.headers {
            out.push_str(",\"headers\":[");
            for (i, header) in headers.iter().enumerate() {
                out.push_str(if i == 0 { "{\"name\":" } else { ",{\"name\":" });
                string_json(&mut out, &header.name);
                member(&mut out, "value", &header.value);
                out.push('}');
            }
            out.push(']');
        }
        if let Some(html) = &self.html {
            member(&mut out, "html", html);
        }
        member(&mut out, "kind", "transactional");
        if let Some(region) = &self.region {
            member(&mut out, "region", region);
        }
        out.push_str(",\"replyTo\":");
        strings_json(&mut out, &self.reply_to);
        if self.screen_false {
            out.push_str(",\"screen\":false");
        }
        member(&mut out, "subject", &self.subject);
        if let Some(text) = &self.text {
            member(&mut out, "text", text);
        }
        out.push_str(",\"to\":");
        match &self.to {
            To::One(address) => string_json(&mut out, address),
            To::Many(addresses) => strings_json(&mut out, addresses),
        }
        if let Some(tracking) = self.tracking {
            out.push_str(if tracking {
                ",\"tracking\":true"
            } else {
                ",\"tracking\":false"
            });
        }
        if let Some(url) = &self.unsubscribe {
            out.push_str(",\"unsubscribe\":{\"url\":");
            string_json(&mut out, url);
            out.push('}');
        }
        out.push('}');
        out
    }

    /// TypeScript's requestHash: sha256 of the canonical text, lower-case hex.
    pub(crate) fn hash(&self) -> String {
        digest(&self.canonical())
    }

    /// The admission statement's rows parameter for this send's one email (front-door.ts admitSends rows), the
    /// snapshot as structuredSnapshot builds it.
    pub(crate) fn rows(&self, id: &str) -> String {
        let mut out = String::from("[");
        self.row(&mut out, 0, id, false);
        out.push(']');
        out
    }

    /// One row: `ord` its place in the request, `copies` whether 10 or more mails of the request share its content.
    fn row(&self, out: &mut String, ord: usize, id: &str, copies: bool) {
        out.push_str("{\"ord\":");
        out.push_str(&ord.to_string());
        member(out, "id", id);
        out.push_str(",\"snapshot\":");
        self.snapshot(out, copies);
        out.push_str(
            ",\"screened\":true,\"count_screened\":false,\"marketing\":false,\"destinations\":[",
        );
        for (i, address) in self.recipients().enumerate() {
            if i > 0 {
                out.push(',');
            }
            string_json(out, &address.to_ascii_lowercase());
        }
        out.push_str("],\"reply_authors\":[]}");
    }

    /// front-door.ts structuredSnapshot, with bulk as directMessages sets it, keys in TypeScript's order.
    fn snapshot(&self, out: &mut String, copies: bool) {
        out.push_str("{\"testCampaignId\":null,\"untrustedContent\":false");
        member(out, "from", &self.from);
        if let Some(name) = &self.from_name {
            member(out, "fromName", name);
        }
        out.push_str(",\"to\":");
        match &self.to {
            To::One(address) => strings_json(out, std::slice::from_ref(address)),
            To::Many(addresses) => strings_json(out, addresses),
        }
        out.push_str(",\"cc\":");
        strings_json(out, &self.cc);
        out.push_str(",\"bcc\":");
        strings_json(out, &self.bcc);
        out.push_str(",\"replyTo\":");
        strings_json(out, &self.reply_to);
        member(out, "region", self.region.as_deref().unwrap_or(""));
        member(out, "kind", "transactional");
        member(out, "subject", &self.subject);
        if let Some(html) = &self.html {
            member(out, "html", html);
        }
        if let Some(text) = &self.text {
            member(out, "text", text);
        }
        out.push_str(",\"attachments\":[],\"tracking\":");
        out.push_str(if self.tracking == Some(true) {
            "true"
        } else {
            "false"
        });
        out.push_str(",\"headers\":[");
        let custom = self
            .headers
            .iter()
            .flatten()
            .map(|h| (h.name.as_str(), h.value.clone()));
        let unsubscribe = self.unsubscribe.iter().flat_map(|url| {
            [
                ("List-Unsubscribe", format!("<{url}>")),
                (
                    "List-Unsubscribe-Post",
                    "List-Unsubscribe=One-Click".to_owned(),
                ),
            ]
        });
        for (i, (name, value)) in custom.chain(unsubscribe).enumerate() {
            out.push_str(if i == 0 { "{\"Name\":" } else { ",{\"Name\":" });
            string_json(out, name);
            member(out, "Value", &value);
            out.push('}');
        }
        out.push(']');
        if self.bulk() || copies {
            out.push_str(",\"bulk\":true");
        }
        out.push('}');
    }

    /// api/src/sending/hosted-sending.ts bulkFlags of the mail's own: ten recipients outside the SES mailbox simulator,
    /// or a list or bulk-precedence header. (Ten copies of one content, the batch's rule, are Batch's to say.)
    fn bulk(&self) -> bool {
        let real = self
            .recipients()
            .filter(|a| !a.to_ascii_lowercase().ends_with("@simulator.amazonses.com"))
            .count();
        let list = |name: &str| {
            let name = name.to_ascii_lowercase();
            name.strip_prefix("list-").is_some_and(|rest| {
                [
                    "id",
                    "unsubscribe",
                    "unsubscribe-post",
                    "help",
                    "subscribe",
                    "post",
                    "owner",
                    "archive",
                ]
                .contains(&rest)
            })
        };
        let precedence = |h: &Header| {
            let value = h.value.trim_matches(' ');
            h.name.eq_ignore_ascii_case("precedence")
                && ["bulk", "list", "junk"]
                    .iter()
                    .any(|v| value.eq_ignore_ascii_case(v))
        };
        real >= 10
            || self
                .headers
                .iter()
                .flatten()
                .any(|h| list(&h.name) || precedence(h))
    }

    /// The mails array of the admission statement's policy parameter (front-door.ts admissionMails).
    pub(crate) fn policy_mails(&self) -> String {
        let mut out = String::from("[");
        self.policy_mail(&mut out);
        out.push(']');
        out
    }

    fn policy_mail(&self, out: &mut String) {
        let host = self.from.rsplit_once('@').map_or("", |(_, host)| host);
        out.push_str("{\"host\":");
        string_json(out, &host.to_ascii_lowercase());
        if let Some(region) = &self.region {
            member(out, "region", region);
        }
        // api/src/sending/limits.ts contentBytes: the UTF-8 bytes of html, text and subject.
        let body_bytes = self.html.as_deref().map_or(0, str::len)
            + self.text.as_deref().map_or(0, str::len)
            + self.subject.len();
        out.push_str(",\"kind\":\"transactional\",\"attachments\":[],\"bodyBytes\":");
        out.push_str(&body_bytes.to_string());
        out.push_str(",\"duplicate\":false,\"invalid\":false,\"oversize\":false}");
    }

    /// The policy parameter's billable: every recipient in to, cc and bcc, duplicates counted (hostedCost).
    pub(crate) fn billable(&self) -> usize {
        self.recipients().count()
    }

    /// The receipt the Idempotency-Key's claim holds (front-door.ts admitSends), or None for a request without a key.
    /// Owned sends are simulated (pr3-send-contract.md section 1).
    pub(crate) fn claim_receipt(&self, id: &str) -> Option<String> {
        self.key.as_ref().map(|_| receipt(id, true))
    }

    /// The 202 body TypeScript's general path answers (routes.ts sendEmail: SingleReceipt of the receipt and its
    /// warnings), for a new admission or a replay of the receipt with this id.
    pub(crate) fn response(&self, id: &str) -> String {
        self.response_as(id, true)
    }

    /// The same for a replayed receipt that says whether it was simulated: a key first used while this installation sent
    /// live mail keeps the receipt it got then.
    pub(crate) fn response_as(&self, id: &str, simulated: bool) -> String {
        let mut warnings = String::new();
        for email in self.recipients() {
            let Some((risk, suggestion)) = hygiene::classify(email) else {
                continue;
            };
            warnings.push_str(if warnings.is_empty() {
                "[{\"email\":"
            } else {
                ",{\"email\":"
            });
            string_json(&mut warnings, email);
            member(&mut warnings, "risk", risk);
            warnings.push_str(",\"suggestion\":");
            match suggestion {
                Some(suggestion) => string_json(&mut warnings, &suggestion),
                None => warnings.push_str("null"),
            }
            warnings.push('}');
        }
        let mut out = receipt(id, simulated);
        if !warnings.is_empty() {
            // Before the receipt's closing brace: SingleReceipt's keys in schema order, warnings last.
            out.pop();
            out.push_str(",\"warnings\":");
            out.push_str(&warnings);
            out.push_str("]}");
        }
        out
    }
}

/// A batch Rust owns: its mails in order, each read exactly as a single send is.
#[derive(Debug)]
pub(crate) struct Batch {
    key: Option<String>,
    items: Vec<Send>,
}

impl Batch {
    /// canonical() of {emails: [each item's schema output]}: one key, then the items as a single send writes them
    /// (TypeScript hashes batches without normalising senders, so owned batch items are bare addresses only).
    pub(crate) fn canonical(&self) -> String {
        let mut out = String::from("{\"emails\":[");
        for (i, item) in self.items.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&item.canonical());
        }
        out.push_str("]}");
        out
    }

    /// Whether each mail is bulk by the batch's rule: 10 or more mails of the request with the same content
    /// (hosted-sending.ts bulkFlags: the same subject, html, text and template; here subject and text).
    fn copies(&self) -> Vec<bool> {
        fn content(mail: &Send) -> (&str, Option<&str>, Option<&str>) {
            (&mail.subject, mail.html.as_deref(), mail.text.as_deref())
        }
        let mut counts = std::collections::HashMap::new();
        for mail in &self.items {
            *counts.entry(content(mail)).or_insert(0_usize) += 1;
        }
        self.items
            .iter()
            .map(|mail| counts.get(&content(mail)).is_some_and(|n| *n >= 10))
            .collect()
    }
}

/// What a request for one statement needs of its mails, a single send's or a batch's: S1's parameters and the answers
/// that depend on the request (admit.rs).
pub(crate) trait Submission: Sync {
    /// The route's path: Idempotency-Key claims are scoped to it.
    fn path(&self) -> &'static str;
    /// How many mails, so how many ids.
    fn count(&self) -> usize;
    /// Whether it is a batch: refusals then name the item.
    fn batch(&self) -> bool;
    fn key(&self) -> Option<&str>;
    /// TypeScript's requestHash of the schema's output.
    fn request_hash(&self) -> String;
    /// S1's rows, one per mail with its id.
    fn rows_for(&self, ids: &[String]) -> String;
    /// The policy's mails, one per mail.
    fn mails(&self) -> String;
    /// Every recipient of every mail.
    fn recipient_count(&self) -> usize;
    /// The receipt the claim holds, with a key.
    fn claim_for(&self, ids: &[String]) -> Option<String>;
    /// The 202 body for a new admission.
    fn answer(&self, ids: &[String]) -> String;
    /// The 202 body replaying a stored result, when it is exactly what a request of this shape stores; None otherwise.
    fn replayed(&self, stored: &Value) -> Option<String>;
}

impl Submission for Send {
    fn path(&self) -> &'static str {
        "/v1/emails/send"
    }
    fn count(&self) -> usize {
        1
    }
    fn batch(&self) -> bool {
        false
    }
    fn key(&self) -> Option<&str> {
        self.idempotency_key()
    }
    fn request_hash(&self) -> String {
        self.hash()
    }
    fn rows_for(&self, ids: &[String]) -> String {
        self.rows(first(ids))
    }
    fn mails(&self) -> String {
        self.policy_mails()
    }
    fn recipient_count(&self) -> usize {
        self.billable()
    }
    fn claim_for(&self, ids: &[String]) -> Option<String> {
        self.claim_receipt(first(ids))
    }
    fn answer(&self, ids: &[String]) -> String {
        self.response(first(ids))
    }
    fn replayed(&self, stored: &Value) -> Option<String> {
        let (id, simulated) = plain_receipt(stored)?;
        Some(self.response_as(id, simulated))
    }
}

impl Submission for Batch {
    fn path(&self) -> &'static str {
        "/v1/emails/batch"
    }
    fn count(&self) -> usize {
        self.items.len()
    }
    fn batch(&self) -> bool {
        true
    }
    fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }
    fn request_hash(&self) -> String {
        digest(&self.canonical())
    }
    fn rows_for(&self, ids: &[String]) -> String {
        let mut out = String::from("[");
        for (ord, ((item, id), copies)) in self.items.iter().zip(ids).zip(self.copies()).enumerate()
        {
            if ord > 0 {
                out.push(',');
            }
            item.row(&mut out, ord, id, copies);
        }
        out.push(']');
        out
    }
    fn mails(&self) -> String {
        let mut out = String::from("[");
        for (i, item) in self.items.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            item.policy_mail(&mut out);
        }
        out.push(']');
        out
    }
    fn recipient_count(&self) -> usize {
        self.items.iter().map(Send::billable).sum()
    }
    /// front-door.ts admitSends: {data: [each mail's receipt]}.
    fn claim_for(&self, ids: &[String]) -> Option<String> {
        self.key.as_ref()?;
        Some(data(ids.iter().map(|id| receipt(id, true))))
    }
    /// routes.ts sendEmailBatch: BatchReceipt of each receipt with its own mail's warnings.
    fn answer(&self, ids: &[String]) -> String {
        data(
            self.items
                .iter()
                .zip(ids)
                .map(|(item, id)| item.response(id)),
        )
    }
    /// A stored {data: [...]} of exactly one plain receipt per mail. TypeScript maps the stored list: one shorter than
    /// the request would be answered with its own receipts, one longer fails (500); neither can be stored under the
    /// same hash, and neither is guessed at here.
    fn replayed(&self, stored: &Value) -> Option<String> {
        let stored = stored.as_object().filter(|stored| stored.len() == 1)?;
        let receipts = stored.get("data")?.as_array()?;
        if receipts.len() != self.items.len() {
            return None;
        }
        let answers = self
            .items
            .iter()
            .zip(receipts)
            .map(|(item, stored)| {
                plain_receipt(stored).map(|(id, simulated)| item.response_as(id, simulated))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(data(answers.into_iter()))
    }
}

/// The one id a single send is given.
fn first(ids: &[String]) -> &str {
    ids.first().map_or("", String::as_str)
}

/// {"data":[...]}.
fn data(items: impl Iterator<Item = String>) -> String {
    let mut out = String::from("{\"data\":[");
    for (i, item) in items.enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&item);
    }
    out.push_str("]}");
    out
}

/// A send's receipt as a send claims it, and nothing else: exactly {id, status: "queued", simulated}.
fn plain_receipt(stored: &Value) -> Option<(&str, bool)> {
    let receipt = stored.as_object().filter(|receipt| receipt.len() == 3)?;
    let id = receipt.get("id")?.as_str()?;
    let simulated = receipt.get("simulated")?.as_bool()?;
    (receipt.get("status")? == "queued").then_some((id, simulated))
}

/// The receipt of a single send.
fn receipt(id: &str, simulated: bool) -> String {
    let mut out = String::from("{\"id\":");
    string_json(&mut out, id);
    out.push_str(if simulated {
        ",\"status\":\"queued\",\"simulated\":true}"
    } else {
        ",\"status\":\"queued\",\"simulated\":false}"
    });
    out
}

/// A new email id in core/http.ts rowId's layout: "email_", the milliseconds in 12 hex digits, "7", then the last 19
/// hex digits of a version 4 UUID made from the 16 random bytes (its variant digit first among them but three).
pub(crate) fn email_id(millis: u64, random: [u8; 16]) -> String {
    let mut bytes = random;
    if let Some(byte) = bytes.get_mut(6) {
        *byte = (*byte & 0x0f) | 0x40;
    }
    if let Some(byte) = bytes.get_mut(8) {
        *byte = (*byte & 0x3f) | 0x80;
    }
    let mut id = format!("email_{millis:012x}7");
    let digits = bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .skip(13);
    id.extend(digits.filter_map(|digit| char::from_digit(u32::from(digit), 16)));
    id
}

fn strings(items: Vec<Json>) -> Option<Vec<String>> {
    items
        .into_iter()
        .map(|item| match item {
            Json::Str(value) => Some(value),
            _ => None,
        })
        .collect()
}

/// A header object: exactly name and value, both strings (CustomHeaders' strict object).
fn header(item: Json) -> Option<Header> {
    let Json::Obj(members) = item else {
        return None;
    };
    let (mut name, mut value) = (None, None);
    for (key, member) in members {
        match (key.as_str(), member) {
            ("name", Json::Str(text)) => name = Some(text),
            ("value", Json::Str(text)) => value = Some(text),
            _ => return None,
        }
    }
    Some(Header {
        name: name?,
        value: value?,
    })
}

/// The unsubscribe object: exactly a url the contract owns.
fn unsubscribe(members: Vec<(String, Json)>) -> Option<String> {
    let mut members = members.into_iter();
    let (Some((key, Json::Str(url))), None) = (members.next(), members.next()) else {
        return None;
    };
    (key == "url" && unsubscribe_url(&url)).then_some(url)
}

/// api/src/sending/outbound-content.ts mailAddress (spec 2.3): printable ASCII, at most 254 characters, no leading dot
/// and no two dots together, one @; a local part of [A-Za-z0-9_'+.-] not ending in a dot or an apostrophe, at most
/// 64; then labels of letters, digits and inner hyphens, at most 63 each, and a top-level label of two or more
/// letters or xn-- and at least two more characters.
fn address(address: &str) -> bool {
    let printable = address.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !printable
        || !(1..=254).contains(&address.len())
        || address.starts_with('.')
        || address.contains("..")
    {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    let local_ok = local.len() <= 64
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_'+.-".contains(&b))
        && local
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b));
    let mut labels = domain.split('.');
    let Some(top) = labels.next_back() else {
        return false;
    };
    let mut inner = 0;
    let labels_ok = labels.all(|label| {
        inner += 1;
        label.len() <= 63 && inner_label(label)
    });
    let top_ok = top.len() <= 63
        && ((top.len() >= 2 && top.bytes().all(|b| b.is_ascii_alphabetic()))
            || top
                .get(..4)
                .is_some_and(|xn| xn.eq_ignore_ascii_case("xn--"))
                && top
                    .get(4..)
                    .is_some_and(|rest| rest.len() >= 2 && inner_label(rest)));
    local_ok && labels_ok && inner >= 1 && top_ok
}

/// [A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?
fn inner_label(label: &str) -> bool {
    label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && label
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && label
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
}

/// fromName within the contract: printable ASCII, at most 200, without @ < > or "=?". For such a name TypeScript's
/// displayNameAllowed reduces exactly to "no @, < or >" (spec 2.3).
fn display_name(name: &str) -> bool {
    name.len() <= 200
        && name
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && !b"@<>".contains(&b))
        && !name.contains("=?")
}

/// api/src/sending/outbound-content.ts parseSenderAddress and schemas.ts SendFrom (max 460), within the contract:
/// either a bare address or printable ASCII (0x20..=0x7e) "Name <address>" (optionally double-quoted with \" and \\
/// unescaped) whose name passes `display_name` and whose address passes `address`. Odd whitespace, non-ASCII,
/// encoded words and invalid shapes return None so TypeScript decides those.
fn parse_sender(raw: &str) -> Option<(&str, Option<String>)> {
    if address(raw) {
        return Some((raw, None));
    }
    if raw.len() > 460 || !raw.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    let inner = raw.trim_matches(' ').strip_suffix('>')?;
    let (before, after) = inner.rsplit_once('<')?;
    let addr = after.trim_matches(' ');
    if !address(addr) {
        return None;
    }
    let name_part = before.trim_matches(' ');
    let name = match name_part
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        Some(quoted) => {
            let mut unescaped = String::with_capacity(quoted.len());
            let mut bytes = quoted.bytes();
            while let Some(byte) = bytes.next() {
                if byte == b'\\' {
                    match bytes.next() {
                        Some(next @ (b'"' | b'\\')) => unescaped.push(char::from(next)),
                        Some(next) => {
                            unescaped.push('\\');
                            unescaped.push(char::from(next));
                        }
                        None => unescaped.push('\\'),
                    }
                } else {
                    unescaped.push(char::from(byte));
                }
            }
            unescaped.trim_matches(' ').to_owned()
        }
        None => name_part.to_owned(),
    };
    if name.is_empty() || !display_name(&name) {
        return None;
    }
    Some((addr, Some(name)))
}

/// api/src/ses/region-state.ts regionPattern, ^[a-z]{2}(?:-[a-z]+)+-\d$, within the schema's 40 characters.
fn region(region: &str) -> bool {
    let mut parts = region.split('-');
    let (Some(first), Some(last)) = (parts.next(), parts.next_back()) else {
        return false;
    };
    let letters = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase());
    let mut middle = 0;
    let middle_ok = parts.all(|part| {
        middle += 1;
        letters(part)
    });
    region.len() <= 40
        && first.len() == 2
        && letters(first)
        && middle_ok
        && middle >= 1
        && last.len() == 1
        && last.bytes().all(|b| b.is_ascii_digit())
}

/// The schema's Subject: 1 to 998 code points, no CR or LF.
fn subject(subject: &str) -> bool {
    (1..=998).contains(&subject.chars().count()) && !subject.contains(['\r', '\n'])
}

/// api/src/sending/custom-headers.ts CustomHeaders exactly, and no In-Reply-To (a reply passes through).
fn headers(headers: &[Header]) -> bool {
    let mut total = 0;
    headers.len() <= 15
        && headers.iter().enumerate().all(|(i, header)| {
            let (name, value) = (header.name.as_str(), header.value.as_str());
            let lower = name.to_ascii_lowercase();
            total += name.len() + value.len();
            (1..=76).contains(&name.len())
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && (1..=990).contains(&value.len())
                && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
                && !reserved(&lower)
                && lower != "in-reply-to"
                && !headers
                    .iter()
                    .take(i)
                    .any(|seen| seen.name.eq_ignore_ascii_case(name))
                && name.len() + 2 + value.len() <= 998
                && (lower != "references" || value.split(' ').all(message_id))
        })
        && total <= 8192
}

/// custom-headers.ts RESERVED, for a lower-cased name of letters, digits and hyphens.
fn reserved(name: &str) -> bool {
    const EXACT: [&str; 24] = [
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
    const PREFIXES: [&str; 11] = [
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

/// custom-headers.ts MESSAGE_ID, <[\x21-\x3b\x3d\x3f-\x7e]+@[\x21-\x3b\x3d\x3f-\x7e]+>: the class holds @, so any @
/// with a character on each side splits it.
fn message_id(id: &str) -> bool {
    let Some(inner) = id.strip_prefix('<').and_then(|rest| rest.strip_suffix('>')) else {
        return false;
    };
    inner
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'<' && b != b'>')
        && inner
            .bytes()
            .enumerate()
            .any(|(i, b)| b == b'@' && i > 0 && i + 1 < inner.len())
}

/// An unsubscribe URL the contract owns (spec 2.8; the generator's contractUnsubscribe): at most 1000 characters,
/// https:// in any case, a host of letters, digits, dots and inner hyphens whose last label starts with a letter and
/// no label is punycode, an optional port up to 65535, then nothing or [/?#] and printable ASCII; no @ or \ at all.
/// Every such URL passes TypeScript's own check (outbound-content.ts unsubscribePageAllowed).
fn unsubscribe_url(url: &str) -> bool {
    let scheme = url
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"));
    let Some(rest) = url
        .get(8..)
        .filter(|_| scheme && url.len() <= 1000 && !url.contains(['@', '\\']))
    else {
        return false;
    };
    let (host, mut after) = rest
        .split_at_checked(rest.find([':', '/', '?', '#']).unwrap_or(rest.len()))
        .unwrap_or((rest, ""));
    let host_ok = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && host
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && host
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && host
            .rsplit('.')
            .next()
            .is_some_and(|top| top.bytes().next().is_some_and(|b| b.is_ascii_alphabetic()))
        && !host.split('.').any(|label| {
            label
                .get(..4)
                .is_some_and(|xn| xn.eq_ignore_ascii_case("xn--"))
        });
    if let Some(port) = after.strip_prefix(':') {
        let digits = port.bytes().take_while(u8::is_ascii_digit).count();
        let (number, path) = port.split_at_checked(digits).unwrap_or((port, ""));
        if !(1..=5).contains(&digits) || !number.parse::<u32>().is_ok_and(|n| n <= 65535) {
            return false;
        }
        after = path;
    }
    let path_ok = after.is_empty()
        || (after.starts_with(['/', '?', '#'])
            && after.bytes().all(|b| (0x21..=0x7e).contains(&b)));
    host_ok && path_ok
}

/// ,"key":"value"
fn member(out: &mut String, key: &str, value: &str) {
    out.push(',');
    string_json(out, key);
    out.push(':');
    string_json(out, value);
}

fn strings_json(out: &mut String, values: &[String]) {
    out.push('[');
    for (i, value) in values.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        string_json(out, value);
    }
    out.push(']');
}

/// A string as JSON.stringify writes it (serde_json writes the same): " and \ escaped, \b \f \n \r \t short, other
/// controls as lower-case \u00xx, everything else (/, U+007F, U+2028, non-ASCII) as it is.
fn string_json(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                out.push_str("\\u00");
                out.extend(char::from_digit(u32::from(c) >> 4, 16));
                out.extend(char::from_digit(u32::from(c) & 0xf, 16));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests;
