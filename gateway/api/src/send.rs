//! POST /v1/emails/send (api/src/sending/routes.ts sendEmail, front-door.ts): which bodies the Rust server may answer
//! itself, and what TypeScript computes from one. No I/O: the route and the statement are built on what this gives.
//!
//! Owning is a positive grammar: a body is owned only when it is provably the common shape TypeScript's schema accepts
//! and its general path answers in one way (pr3-send-contract.md section 1). Anything else, including anything the
//! schema refuses, passes through to TypeScript untouched, so a refusal is always TypeScript's own.

mod hygiene;
mod json;

use json::Json;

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
    text: String,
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
    let key = match idempotency_key {
        Some(key) if !valid_key(key) => return None,
        key => key.map(str::to_owned),
    };
    // A BOM: TypeScript drops it before parsing (WHATWG decoding), Rust does not guess.
    if body.len() > MAX_BODY || body.starts_with(b"\xef\xbb\xbf") {
        return None;
    }
    let Json::Obj(members) = json::parse(std::str::from_utf8(body).ok()?)? else {
        return None;
    };
    Send::read(members, key)?.checked()
}

/// core/idempotency.ts validIdempotencyKey, and not empty: 1 to 200 characters of \x21-\x7e.
fn valid_key(key: &str) -> bool {
    (1..=200).contains(&key.len()) && key.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl Send {
    /// The body's members into their fields: only owned keys, each of the one JSON kind TypeScript accepts for it.
    fn read(members: Vec<(String, Json)>, key: Option<String>) -> Option<Self> {
        let (mut from, mut subject, mut text, mut to) = (None, None, None, None);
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
            text: String::new(),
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
        (send.from, send.subject, send.text, send.to) = (from?, subject?, text?, to?);
        Some(send)
    }

    /// The send, when every field holds what the schema and the contract accept.
    fn checked(self) -> Option<Self> {
        let to: &[String] = match &self.to {
            To::One(address) => std::slice::from_ref(address),
            To::Many(addresses) => addresses,
        };
        let ok = address(&self.from)
            && self.from_name.as_deref().is_none_or(display_name)
            && (1..=50).contains(&to.len())
            && self.cc.len() <= 49
            && self.bcc.len() <= 49
            && self.reply_to.len() <= 10
            && to.len() + self.cc.len() + self.bcc.len() <= 50
            && to
                .iter()
                .chain(&self.cc)
                .chain(&self.bcc)
                .chain(&self.reply_to)
                .all(|a| address(a))
            && self.region.as_deref().is_none_or(region)
            && subject(&self.subject)
            && (1..=512 * 1024).contains(&self.text.chars().count())
            && self.headers.as_deref().is_none_or(headers)
            // api/src/sending/mime.ts sesHeaders: at most 15, the two unsubscribe headers counted.
            && self.headers.as_ref().map_or(0, Vec::len) + 2 * usize::from(self.unsubscribe.is_some()) <= 15;
        ok.then_some(self)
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
        member(&mut out, "text", &self.text);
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
        let mut out = String::from("[{\"ord\":0");
        member(&mut out, "id", id);
        out.push_str(",\"snapshot\":");
        self.snapshot(&mut out);
        out.push_str(
            ",\"screened\":true,\"count_screened\":false,\"marketing\":false,\"destinations\":[",
        );
        for (i, address) in self.recipients().enumerate() {
            if i > 0 {
                out.push(',');
            }
            string_json(&mut out, &address.to_ascii_lowercase());
        }
        out.push_str("],\"reply_authors\":[]}]");
        out
    }

    /// front-door.ts structuredSnapshot, with bulk as directMessages sets it, keys in TypeScript's order.
    fn snapshot(&self, out: &mut String) {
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
        member(out, "text", &self.text);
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
        if self.bulk() {
            out.push_str(",\"bulk\":true");
        }
        out.push('}');
    }

    /// api/src/sending/hosted-sending.ts bulkFlags for a single send: ten recipients outside the SES mailbox
    /// simulator, or a list or bulk-precedence header. (Ten copies of one content need ten mails: never one.)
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
        let host = self.from.rsplit_once('@').map_or("", |(_, host)| host);
        let mut out = String::from("[{\"host\":");
        string_json(&mut out, &host.to_ascii_lowercase());
        if let Some(region) = &self.region {
            member(&mut out, "region", region);
        }
        // api/src/sending/limits.ts contentBytes: the UTF-8 bytes of the text and the subject (no html, raw or mime).
        let body_bytes = self.text.len() + self.subject.len();
        out.push_str(",\"kind\":\"transactional\",\"attachments\":[],\"bodyBytes\":");
        out.push_str(&body_bytes.to_string());
        out.push_str(",\"duplicate\":false,\"invalid\":false,\"oversize\":false}]");
        out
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
