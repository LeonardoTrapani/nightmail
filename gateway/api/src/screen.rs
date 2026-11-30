//! The hosted screened send's pure part (api/src/screening/classifier.ts, api/src/sending/front-door.ts
//! screenOutgoingAtAccept, api/src/sending/mime.ts resolveHostedContentPolicy): which text mails Rust can screen, the
//! classifier requests it sends for them, how it reads an answer, the failover and its breaker, and what a verdict
//! becomes. No I/O: the classifier client, the statements and the route are built on this.
//!
//! Screening is a positive grammar, as owning is (send.rs): Rust stores screened = true only with a passing verdict it
//! obtained itself for classifier input byte-identical to TypeScript's. [Screenable::new] answers None for every mail
//! whose input it cannot prove identical, and that mail passes through to TypeScript.
//!
//! The narrowing, ASCII only: the sender's address and name, the subject and the text may hold only tab (0x09), LF
//! (0x0A), CR (0x0D) and 0x20 to 0x7E; any other character (U+000B, U+000C, DEL, every other control and everything
//! from U+0080 up) is not Rust's. For such strings TypeScript's folding reduces to what this module does:
//! - normalize (classifier.ts:66): NFKC leaves U+0000 to U+007F unchanged (none has a decomposition and no pair of them
//!   composes), and \p{Cf}, \p{Mn} and \p{Default_Ignorable_Code_Point} hold nothing below U+0080 (each begins at U+00AD,
//!   U+0300 and U+00AD): the identity.
//! - \s (copy, screenTextSignals) and String.prototype.trim match, of these characters, exactly tab, LF, CR and space.
//! - slice(0, 100) and slice(0, 200) count UTF-16 code units: one per character here, one per byte.
//! - formattedSender (mime.ts:114): a name the send grammar owns is printable ASCII without @, < or > and without "=?",
//!   so FromName accepts it, decodedDisplayName returns it as it is (outbound-content.ts:59) and it is written
//!   "name" <address> with " and \ escaped; an empty name gives the address alone.
//! - probationCopy (screened-html.ts:735) removes only bidi controls (U+202A to U+202E, U+2066 to U+2069): a probation
//!   sender's ASCII text mail goes out as written, so the probation copy is the mail itself.
//! - JSON.stringify writes ", \ and the C0 controls escaped (send::string_json) and every other character as it is.

use std::collections::HashSet;

use axum::http::StatusCode;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::respond::{Details, Failure, ScreenedSize};
use crate::send::string_json;

/// A window's body: at most 8,000 bytes, each later one beginning 256 bytes before the previous one ended
/// (classifier.ts MAX_BODY, OVERLAP). Text mail has no link signals to repeat in front of it.
const WINDOW: usize = 8000;
const OVERLAP: usize = 256;
/// The most answer bytes read (classifier.ts jevQuestions): past them the answer is no score. The client reads one more
/// than this, at most, and gives what it read to [read_answer].
pub(crate) const ANSWER_BYTES: usize = 32_768;
/// The primary's breaker (classifier.ts PRIMARY_FAILURES, PRIMARY_COOLDOWN_MS; classifier.json failover.breakerRule).
const PRIMARY_FAILURES: u32 = 3;
const COOLDOWN_MS: u64 = 60_000;

/// What the screen reads of an owned send: its sender, subject and text as sent, and its recipients (to, cc and bcc,
/// duplicates kept).
pub(crate) struct Mail<'a> {
    pub from: &'a str,
    pub from_name: Option<&'a str>,
    pub subject: &'a str,
    pub text: &'a str,
    pub recipients: usize,
}

/// A mail whose classifier input Rust reproduces exactly.
pub(crate) struct Screenable<'a> {
    mail: Mail<'a>,
    /// formattedSender: the cache key's sender.
    sender: String,
    /// copy() of the sender and of the subject: the request's from and subject.
    from: String,
    subject: String,
    /// The screen text (screenTextSignals content): the text's whitespace runs as one space, trimmed.
    content: String,
}

/// The characters the ASCII rule allows (see the module doc).
fn allowed(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\r' | 0x20..=0x7e)
}

/// JavaScript's \s and trim, within the allowed characters.
fn space(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\r' | b' ')
}

/// s.replace(/\s+/g, ' ').trim(): the words, one space between them.
fn collapse(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split(|c: char| c.is_ascii() && space(c as u8)) {
        if word.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// classifier.ts copy(): split at every run of LF, and at every whitespace run after . ! or ? (the regex
/// /\n+|(?<=[.!?])\s+/ as String.prototype.split applies it, left to right); each piece collapsed; empty pieces dropped;
/// the first of equal pieces kept; joined by one space.
fn copy(text: &str) -> String {
    let bytes = text.as_bytes();
    let run = |from: usize, of: fn(u8) -> bool| {
        let mut end = from;
        while bytes.get(end).is_some_and(|b| of(*b)) {
            end += 1;
        }
        end
    };
    let mut pieces = Vec::new();
    let (mut start, mut at) = (0, 0);
    while let Some(&byte) = bytes.get(at) {
        let after_end = at > 0 && matches!(bytes.get(at - 1), Some(b'.' | b'!' | b'?'));
        let matched = if byte == b'\n' {
            Some(run(at, |b| b == b'\n'))
        } else if space(byte) && after_end {
            Some(run(at, space))
        } else {
            None
        };
        match matched {
            Some(end) => {
                pieces.push(text.get(start..at).unwrap_or_default());
                (start, at) = (end, end);
            }
            None => at += 1,
        }
    }
    pieces.push(text.get(start..).unwrap_or_default());
    let mut seen = HashSet::new();
    let mut out = String::new();
    for piece in pieces {
        let folded = collapse(piece);
        if folded.is_empty() || !seen.insert(folded.clone()) {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&folded);
    }
    out
}

/// The first n characters (slice(0, n) of an ASCII string).
fn cut(text: &str, n: usize) -> &str {
    text.get(..n).unwrap_or(text)
}

impl<'a> Screenable<'a> {
    /// The mail's classifier input, or None when Rust cannot prove it identical to TypeScript's: a character outside the
    /// ASCII rule, or a sender name outside the send grammar's (printable ASCII, at most 200, no @ < > or "=?").
    pub(crate) fn new(mail: Mail<'a>) -> Option<Self> {
        let name = mail.from_name.unwrap_or_default();
        let fields = [mail.from, name, mail.subject, mail.text];
        let name_owned = name.len() <= 200
            && name
                .bytes()
                .all(|b| (0x20..=0x7e).contains(&b) && !b"@<>".contains(&b))
            && !name.contains("=?");
        if !name_owned || !fields.iter().all(|field| field.bytes().all(allowed)) {
            return None;
        }
        let sender = if name.is_empty() {
            mail.from.to_owned()
        } else {
            let mut sender = String::from("\"");
            for c in name.chars() {
                if c == '"' || c == '\\' {
                    sender.push('\\');
                }
                sender.push(c);
            }
            format!("{sender}\" <{}>", mail.from)
        };
        Some(Self {
            from: copy(&sender),
            subject: copy(mail.subject),
            content: collapse(mail.text),
            sender,
            mail,
        })
    }

    /// measureScreen and the window split (classifier.ts completeBodies) against the message limit.
    pub(crate) fn measure(&self, limit_bytes: usize) -> Measure {
        let screened_bytes = self.content.len();
        let mut windows = Vec::new();
        if screened_bytes <= limit_bytes {
            let bytes = self.content.as_bytes();
            let continuation = |at: usize| bytes.get(at).is_some_and(|b| b & 0xc0 == 0x80);
            let mut start = 0;
            loop {
                let mut end = bytes.len().min(start + WINDOW);
                while end < bytes.len() && continuation(end) {
                    end -= 1;
                }
                windows.push((start, end));
                if end == bytes.len() {
                    break;
                }
                start = end.saturating_sub(OVERLAP);
                while continuation(start) {
                    start -= 1;
                }
            }
        }
        Measure {
            screened_bytes,
            limit_bytes,
            windows,
        }
    }

    /// Each window's request body, exactly as JSON.stringify({model, state, questions}) writes it (classifier.ts
    /// jevQuestions, classifierState): required mail names its sender and subject whole, other mail cuts them at 100 and
    /// 200 characters. `questions` is the questions object as JSON.stringify writes it, configuration like the model.
    pub(crate) fn requests(
        &self,
        measure: &Measure,
        model: &str,
        questions: &str,
        required: bool,
    ) -> Vec<String> {
        let (from, subject) = if required {
            (self.from.as_str(), self.subject.as_str())
        } else {
            (cut(&self.from, 100), cut(&self.subject, 200))
        };
        measure
            .windows
            .iter()
            .map(|(start, end)| {
                let body = self.content.get(*start..*end).unwrap_or_default();
                let mut out = String::from("{\"model\":");
                string_json(&mut out, model);
                out.push_str(",\"state\":{\"email\":{\"from\":");
                string_json(&mut out, from);
                out.push_str(",\"kind\":\"transactional\",\"subject\":");
                string_json(&mut out, subject);
                out.push_str(",\"body\":");
                string_json(&mut out, body);
                out.push_str(&format!(
                    "}},\"signals\":{{\"recipients\":{}}}}},\"questions\":",
                    self.mail.recipients
                ));
                out.push_str(questions);
                out.push('}');
                out
            })
            .collect()
    }

    /// The verdict cache key's preimage (classifier.ts screenSnapshot): JSON.stringify([workspace, policyKey, required,
    /// sender, kind, subject, text, html, raw, recipients]), the subject and text as sent.
    pub(crate) fn cache_preimage(
        &self,
        workspace: &str,
        key: &PolicyKey,
        required: bool,
    ) -> String {
        let mut out = String::from("[");
        string_json(&mut out, workspace);
        out.push_str(",[\"harm-v1\",");
        string_json(&mut out, key.primary);
        for provider in [&key.jevf, &key.jev] {
            out.push(',');
            match provider {
                Some(p) => {
                    out.push('[');
                    string_json(&mut out, p.endpoint);
                    out.push(',');
                    string_json(&mut out, p.model);
                    out.push(',');
                    out.push_str(&js_number(p.threshold));
                    out.push(']');
                }
                None => out.push_str("null"),
            }
        }
        out.push_str(if required { "],true," } else { "],false," });
        string_json(&mut out, &self.sender);
        out.push_str(",\"transactional\",");
        string_json(&mut out, self.mail.subject);
        out.push(',');
        string_json(&mut out, self.mail.text);
        out.push_str(&format!(",null,null,{}]", self.mail.recipients));
        out
    }

    /// The verdict's digest: the preimage's SHA-256 in lowercase hex (core/http.ts digest).
    pub(crate) fn cache_key(&self, workspace: &str, key: &PolicyKey, required: bool) -> String {
        let hash = Sha256::digest(self.cache_preimage(workspace, key, required).as_bytes());
        hash.iter()
            .fold(String::with_capacity(64), |mut hex, byte| {
                hex.push_str(&format!("{byte:02x}"));
                hex
            })
    }
}

/// classifier.ts policyKey: the question, the primary's name ("jev" or "jevf") and each classifier's endpoint, model
/// and threshold, JevF's first; a verdict made under other settings is never reused.
pub(crate) struct PolicyKey<'a> {
    pub primary: &'a str,
    pub jevf: Option<Provider<'a>>,
    pub jev: Option<Provider<'a>>,
}

pub(crate) struct Provider<'a> {
    pub endpoint: &'a str,
    pub model: &'a str,
    pub threshold: f64,
}

/// What the screen reads of a mail, measured.
pub(crate) struct Measure {
    pub screened_bytes: usize,
    pub limit_bytes: usize,
    /// Each window's byte range in the screen text; none when the mail is over the limit.
    windows: Vec<(usize, usize)>,
}

impl Measure {
    pub(crate) fn windows(&self) -> usize {
        self.windows.len()
    }

    /// The refusal of a mail over the limit (classifier.ts tooLarge), which send_admission reports for a shared
    /// connection after every other rule. [Measure::refusal] says who is refused.
    pub(crate) fn too_large(&self) -> Option<Failure> {
        if self.screened_bytes <= self.limit_bytes {
            return None;
        }
        let message = format!(
            "The screened text is {} UTF-8 bytes; Hosted sending screens at most {} per message. It counts the HTML's \
             text (with its alt and title text), the text part and raw MIME. Shorten the copy by {} bytes.",
            grouped(self.screened_bytes),
            grouped(self.limit_bytes),
            grouped(self.screened_bytes - self.limit_bytes)
        );
        let mut failure = Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "CONTENT_TOO_LARGE_TO_SCREEN",
            message,
        );
        failure.details = Some(Box::new(Details::Screened(vec![ScreenedSize {
            screened_bytes: self.screened_bytes,
            limit_bytes: self.limit_bytes,
        }])));
        Some(failure)
    }
}

impl Measure {
    /// The refusal of a mail over the limit when the policy screens it, on its own connection too (the screen cannot read
    /// it: classifier.ts body, the vectors' oversizeByo); mail the policy does not screen is admitted as it is
    /// (oversizeByoUnscreened). A shared connection's is refused the same way by send_admission, before the screen.
    pub(crate) fn refusal(&self, policy: &Policy) -> Option<Failure> {
        self.too_large().filter(|_| policy.screened)
    }
}

/// n.toLocaleString('en-US') for a whole number: groups of three digits joined by commas.
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// A number as JSON.stringify writes it (Number::toString): the shortest digits that round-trip, plain between 1e-7
/// and 1e21, exponent form outside; -0 as 0, NaN and infinities as null.
fn js_number(x: f64) -> String {
    if !x.is_finite() {
        return "null".to_owned();
    }
    if x == 0.0 {
        return "0".to_owned();
    }
    // Rust's {:e} gives the same shortest round-trip digits: d[.ddd]e[-]n.
    let scientific = format!("{:e}", x.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let k = i64::try_from(digits.len()).unwrap_or(i64::MAX);
    let n = exponent.parse::<i64>().unwrap_or(0) + 1;
    let sign = if x < 0.0 { "-" } else { "" };
    let zeros = |count: i64| "0".repeat(usize::try_from(count).unwrap_or(0));
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", zeros(n - k))
    } else if 0 < n && n <= 21 {
        let (whole, fraction) = digits.split_at(usize::try_from(n).unwrap_or(0));
        format!("{whole}.{fraction}")
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", zeros(-n))
    } else {
        let (first, rest) = digits.split_at(1.min(digits.len()));
        let point = if rest.is_empty() { "" } else { "." };
        let e = n - 1;
        format!(
            "{first}{point}{rest}e{}{}",
            if e < 0 { "-" } else { "+" },
            e.abs()
        )
    };
    format!("{sign}{body}")
}

// ----- The content policy ------------------------------------------------------------------------------------------

/// What resolveHostedContentPolicy reads of one mail: its connection (shared or the workspace's own), the
/// connection's pool tier and legacy-names flag, whether the precheck gave a probation reason, whether the sender's
/// domain is built in (isBuiltinHost: a subdomain of the built-in domain, never the domain itself), the screen field
/// (None when absent), its kind and whether SES is simulated.
pub(crate) struct Facts<'a> {
    pub shared: bool,
    pub pool_tier: Option<&'a str>,
    pub legacy_names: Option<bool>,
    pub probation: bool,
    pub builtin: bool,
    pub screen: Option<bool>,
    pub marketing: bool,
    pub simulated: bool,
}

/// The installation's two settings the policy reads: the Hosted screen on, the trusted pool on.
pub(crate) struct Switches {
    pub hosted_screen: bool,
    pub trusted_pool: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Rules {
    Probation,
    Standard,
}

impl Rules {
    fn name(self) -> &'static str {
        match self {
            Rules::Probation => "probation",
            Rules::Standard => "standard",
        }
    }
}

/// How one mail is screened: hosted (shared, screen on), trusted (the trusted tier, never the built-in domain), its
/// content rules, screened (the classifier reads it), required (a verdict before it is sent), and counted (a passing
/// verdict sets count_screened: Hosted mail only).
#[derive(Debug, PartialEq)]
pub(crate) struct Policy {
    pub hosted: bool,
    pub trusted: bool,
    pub rules: Option<Rules>,
    pub screened: bool,
    pub required: bool,
    pub counted: bool,
}

/// sending/mime.ts resolveHostedContentPolicy (364-370), and front-door.ts:411 for counted.
pub(crate) fn policy(facts: &Facts, switches: &Switches) -> Policy {
    let hosted = facts.shared && switches.hosted_screen;
    let trusted = !facts.builtin
        && switches.trusted_pool
        && facts.pool_tier == Some("trusted")
        && facts.legacy_names == Some(false);
    let rules = if facts.simulated || !hosted || trusted {
        None
    } else if facts.probation || facts.builtin {
        Some(Rules::Probation)
    } else {
        Some(Rules::Standard)
    };
    let screened = !facts.simulated && (hosted || (facts.screen == Some(true) && !facts.marketing));
    Policy {
        hosted,
        trusted,
        rules,
        screened,
        required: hosted && (!trusted || facts.marketing),
        counted: hosted && screened,
    }
}

// ----- Answers -----------------------------------------------------------------------------------------------------

/// A classifier's score for one window, with the model the verdict names and the threshold of the classifier that
/// gave it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Score {
    pub spam: f64,
    pub model: String,
    pub threshold: f64,
}

/// An answer that is no score.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Unusable {
    /// A 2xx without a valid score: not JSON, no answers.harm.noul, not a finite number in [0, 1], or past 32,768 bytes.
    Invalid,
    /// Any status outside 200 to 299, a redirect included (never followed).
    Http(u16),
    /// No answer: the connection failed.
    Network,
    /// The deadline passed, before the headers or while reading the body.
    Timeout,
}

impl Unusable {
    /// The CONTENT_SCREEN_CALL outcome: invalid, http_<status>, network or timeout.
    pub(crate) fn outcome(self) -> String {
        match self {
            Unusable::Invalid => "invalid".to_owned(),
            Unusable::Http(status) => format!("http_{status}"),
            Unusable::Network => "network".to_owned(),
            Unusable::Timeout => "timeout".to_owned(),
        }
    }
    /// classifier.ts failoverEligible: the fallback is asked after a timeout, a network failure, an invalid answer, or
    /// HTTP 401, 402, 403, 429, 451 or 500 and up. Anything else (another 3xx or 4xx) holds the mail.
    pub(crate) fn fails_over(self) -> bool {
        match self {
            Unusable::Invalid | Unusable::Network | Unusable::Timeout => true,
            Unusable::Http(status) => {
                matches!(status, 401 | 402 | 403 | 429 | 451) || status >= 500
            }
        }
    }
    /// tripsPrimaryBreaker: every failure that fails over but HTTP 451 (one country's edge, not an outage).
    fn trips(self) -> bool {
        self.fails_over() && self != Unusable::Http(451)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Answer {
    Scored(Score),
    Unusable(Unusable),
}

impl Answer {
    /// The outcome the call's record and CONTENT_SCREEN_CALL line name (classifier.ts ask, failed, responded): ok for a
    /// score, else [Unusable::outcome].
    pub(crate) fn outcome(&self) -> String {
        match self {
            Answer::Scored(_) => "ok".to_owned(),
            Answer::Unusable(unusable) => unusable.outcome(),
        }
    }
}

/// One classifier answer (classifier.ts jevQuestions and ask): the HTTP status and the body bytes read (at most one past
/// [ANSWER_BYTES]). The body is decoded as Buffer.toString does (invalid UTF-8 as U+FFFD) and parsed as JSON; the score
/// is answers.harm.noul when it is a number in [0, 1]; the verdict names the answer's model when it matches
/// ^[a-zA-Z0-9._:/-]{1,100}$, else `model`, the one asked.
///
/// One known difference, in the safe direction: a number anywhere in the answer past f64's range (1e500) is Infinity to
/// JSON.parse, so TypeScript reads a score beside it, while serde_json refuses the whole answer and Rust holds the mail.
/// So do a lone surrogate escape and nesting past 128 levels. Rust never scores an answer TypeScript would not.
pub(crate) fn read_answer(status: u16, body: &[u8], model: &str, threshold: f64) -> Answer {
    if !(200..=299).contains(&status) {
        return Answer::Unusable(Unusable::Http(status));
    }
    if body.len() > ANSWER_BYTES {
        return Answer::Unusable(Unusable::Invalid);
    }
    let Ok(parsed) = serde_json::from_str::<Value>(&String::from_utf8_lossy(body)) else {
        return Answer::Unusable(Unusable::Invalid);
    };
    let spam = parsed
        .get("answers")
        .and_then(|answers| answers.get("harm"))
        .and_then(|harm| harm.get("noul"))
        .and_then(Value::as_f64)
        .filter(|spam| spam.is_finite() && (0.0..=1.0).contains(spam));
    let Some(spam) = spam else {
        return Answer::Unusable(Unusable::Invalid);
    };
    let named = parsed.get("model").and_then(Value::as_str).filter(|named| {
        (1..=100).contains(&named.len())
            && named
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
    });
    Answer::Scored(Score {
        spam,
        model: named.unwrap_or(model).to_owned(),
        threshold,
    })
}

// ----- Failover and the breaker ------------------------------------------------------------------------------------

/// Whom a window asks next.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Ask {
    /// The primary, under the breaker's claim.
    Primary(Claim),
    /// The fallback: the same request but for its model.
    Fallback,
}

/// What follows an answer: another request, the window's score, or no score (the mail is held).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Next {
    Ask(Ask),
    Scored(Score),
    Held,
}

/// With one classifier (no fallback configured): its answer decides.
pub(crate) fn alone(answer: Answer) -> Next {
    match answer {
        Answer::Scored(score) => Next::Scored(score),
        Answer::Unusable(_) => Next::Held,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Circuit {
    /// Primary failures in a row.
    Closed {
        failures: u32,
    },
    Open {
        retry_at: u64,
    },
    /// One probe in flight until its lease ends; `probe` names it.
    Probing {
        lease_until: u64,
        probe: u64,
    },
}

/// The primary's breaker, one per (primary, endpoint, model) per process (shadow.ts CircuitBreaker as classifier.ts
/// evaluate uses it): three tripping failures in a row open it for 60 s, during which windows ask the fallback; then one
/// probe, whose success closes it and whose failure opens it for 60 s more. Times are milliseconds the caller gives.
pub(crate) struct Breaker {
    circuit: Circuit,
    probes: u64,
}

/// The breaker's permission for one primary request: a closed breaker's, or one probe's. `at` is when it was given.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Claim {
    probe: Option<u64>,
    at: u64,
}

impl Breaker {
    pub(crate) fn new() -> Self {
        Self {
            circuit: Circuit::Closed { failures: 0 },
            probes: 0,
        }
    }

    /// A window's first request: the primary when the breaker admits it (tryAcquire), else the fallback.
    pub(crate) fn first(&mut self, now: u64) -> Ask {
        match self.circuit {
            Circuit::Closed { .. } => Ask::Primary(Claim {
                probe: None,
                at: now,
            }),
            Circuit::Open { retry_at } if now < retry_at => Ask::Fallback,
            Circuit::Probing { lease_until, .. } if now < lease_until => Ask::Fallback,
            Circuit::Open { .. } | Circuit::Probing { .. } => {
                self.probes += 1;
                self.circuit = Circuit::Probing {
                    lease_until: now.saturating_add(COOLDOWN_MS),
                    probe: self.probes,
                };
                Ask::Primary(Claim {
                    probe: Some(self.probes),
                    at: now,
                })
            }
        }
    }

    /// What follows the answer to `asked`, received at `now`.
    pub(crate) fn answered(&mut self, asked: Ask, answer: Answer, now: u64) -> Next {
        let Ask::Primary(claim) = asked else {
            return alone(answer);
        };
        match answer {
            Answer::Scored(score) => {
                self.succeeded(claim);
                Next::Scored(score)
            }
            Answer::Unusable(failure) => {
                if failure.trips() {
                    self.failed(claim, now);
                } else if !failure.fails_over() {
                    self.succeeded(claim);
                } else if let (Some(probe), Circuit::Probing { probe: current, .. }) =
                    (claim.probe, self.circuit)
                {
                    // releaseProbe: no outage shown; the next window may probe at once.
                    if probe == current {
                        self.circuit = Circuit::Open { retry_at: claim.at };
                    }
                }
                if failure.fails_over() {
                    Next::Ask(Ask::Fallback)
                } else {
                    Next::Held
                }
            }
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        !matches!(self.circuit, Circuit::Closed { .. })
    }

    /// Whether the claim is still the breaker's (a stale one, from before it opened or re-probed, changes nothing).
    fn owns(&self, claim: Claim) -> bool {
        match (claim.probe, self.circuit) {
            (Some(probe), Circuit::Probing { probe: current, .. }) => probe == current,
            (None, Circuit::Closed { .. }) => true,
            _ => false,
        }
    }

    fn succeeded(&mut self, claim: Claim) {
        if self.owns(claim) {
            self.circuit = Circuit::Closed { failures: 0 };
        }
    }

    fn failed(&mut self, claim: Claim, now: u64) {
        if !self.owns(claim) {
            return;
        }
        let open = Circuit::Open {
            retry_at: now.saturating_add(COOLDOWN_MS),
        };
        self.circuit = match self.circuit {
            Circuit::Closed { failures }
                if claim.probe.is_none() && failures + 1 < PRIMARY_FAILURES =>
            {
                Circuit::Closed {
                    failures: failures + 1,
                }
            }
            _ => open,
        };
    }
}

// ----- Verdicts ----------------------------------------------------------------------------------------------------

/// JEV_SCREEN_MODE: whether a flagged mail that is not required is rejected (the default) or passes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Mode {
    Reject,
    Flag,
}

/// The mail's verdict from its windows in order (classifier.ts decisiveVerdict, reduced from the first): a flagged
/// window wins over a clean one, else the higher score, the earlier on a tie. None when any window has no score:
/// TypeScript's Promise.all fails with it and the mail is held, flagged windows or not.
pub(crate) fn verdict(windows: impl IntoIterator<Item = Option<Score>>) -> Option<Score> {
    let mut decisive: Option<Score> = None;
    for window in windows {
        let window = window?;
        decisive = Some(match decisive {
            None => window,
            Some(a) => {
                let (flagged_a, flagged_b) =
                    (a.spam >= a.threshold, window.spam >= window.threshold);
                if flagged_a != flagged_b {
                    if flagged_a { a } else { window }
                } else if a.spam >= window.spam {
                    a
                } else {
                    window
                }
            }
        });
    }
    decisive
}

/// What a mail's verdict becomes (front-door.ts screenOutgoingAtAccept, 359-412).
///
/// TypeScript stores screened = false only for held mail (front-door.ts:397-403, 456 screened: !heldForScreen), and
/// screened = true in three cases: with a passed verdict; with a high score (spam >= threshold) when the mode is flag and
/// the mail is not required, which is a bring-your-own connection's transactional mail with screen: true (counted false,
/// the vectors' flagged) or Hosted transactional mail on the trusted pool tier (counted true, trustedFlagged), since it
/// rejects only a flagged verdict on required mail or in reject mode (:375); and with no verdict at all for mail that is
/// not screened, a bring-your-own connection's mail without screen: true (byoUnscreened). count_screened is a passed
/// verdict on counted (Hosted) mail. With the default mode (reject) a high score never passes.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Outcome {
    /// Admitted screened: its verdict for snapshot.screenVerdict, and whether it counts toward Hosted screening.
    Passed {
        verdict: Score,
        digest: String,
        rules: Option<Rules>,
        counted: bool,
    },
    /// 422 CONTENT_REJECTED_SPAM: nothing is admitted.
    Rejected,
    /// Admitted unscreened (screened = false), for TypeScript's held-mail job: no screen in the receipt, no wake.
    Held,
    /// Not screened at all (policy.screened false: bring-your-own without screen: true): admitted with screened = true
    /// and no verdict, never asked, no screen in the receipt, and woken.
    Unscreened,
}

/// A mail's outcome: `verdict` from [verdict] (nothing when a window has no score, or none was asked), `digest` its
/// cache key. A mail the policy does not screen is [Outcome::Unscreened] whatever it is given.
pub(crate) fn decide(verdict: Option<Score>, policy: &Policy, mode: Mode, digest: &str) -> Outcome {
    if !policy.screened {
        return Outcome::Unscreened;
    }
    let Some(verdict) = verdict else {
        return Outcome::Held;
    };
    if verdict.spam >= verdict.threshold && (policy.required || mode == Mode::Reject) {
        return Outcome::Rejected;
    }
    Outcome::Passed {
        verdict,
        digest: digest.to_owned(),
        rules: policy.rules,
        counted: policy.counted,
    }
}

/// The row's screened and count_screened (front-door.ts:456).
#[derive(Debug, PartialEq)]
pub(crate) struct RowFlags {
    pub screened: bool,
    pub count_screened: bool,
}

impl Outcome {
    /// The admitted row's flags; None when nothing is admitted.
    pub(crate) fn row_flags(&self) -> Option<RowFlags> {
        match self {
            Outcome::Passed { counted, .. } => Some(RowFlags {
                screened: true,
                count_screened: *counted,
            }),
            Outcome::Held => Some(RowFlags {
                screened: false,
                count_screened: false,
            }),
            Outcome::Unscreened => Some(RowFlags {
                screened: true,
                count_screened: false,
            }),
            Outcome::Rejected => None,
        }
    }

    /// snapshot.screenVerdict as JSON: {status, spam, model, digest, rules}, in that order.
    pub(crate) fn screen_verdict(&self) -> Option<String> {
        let Outcome::Passed {
            verdict,
            digest,
            rules,
            ..
        } = self
        else {
            return None;
        };
        let mut out = format!(
            "{{\"status\":\"passed\",\"spam\":{},\"model\":",
            js_number(verdict.spam)
        );
        string_json(&mut out, &verdict.model);
        out.push_str(",\"digest\":");
        string_json(&mut out, digest);
        out.push_str(",\"rules\":");
        match rules {
            Some(rules) => string_json(&mut out, rules.name()),
            None => out.push_str("null"),
        }
        out.push('}');
        Some(out)
    }

    /// The receipt the Idempotency-Key's claim keeps: None for a request without a key, or when nothing is admitted.
    /// Live, never simulated: a simulated installation screens nothing.
    pub(crate) fn receipt(&self, id: &str, keyed: bool) -> Option<String> {
        if !keyed {
            return None;
        }
        let mut out = String::from("{\"id\":");
        string_json(&mut out, id);
        out.push_str(",\"status\":\"queued\",\"simulated\":false");
        match self {
            Outcome::Passed { .. } => out.push_str(",\"screen\":{\"status\":\"passed\"}}"),
            Outcome::Held | Outcome::Unscreened => out.push('}'),
            Outcome::Rejected => return None,
        }
        Some(out)
    }

    /// The answer: the 202 body (`unscreened` is the send's own, send::Send::response_as(id, false), with screen added
    /// after simulated for a pass), or the 422 refusal; 500 INTERNAL_ERROR when a pass is given a body without
    /// "simulated":false.
    pub(crate) fn answer(&self, unscreened: &str) -> Result<String, Failure> {
        const SIMULATED: &str = "\"simulated\":false";
        match self {
            Outcome::Held | Outcome::Unscreened => Ok(unscreened.to_owned()),
            Outcome::Passed { .. } => {
                // Not a live receipt's body: never patched into something else.
                let Some(at) = unscreened.find(SIMULATED) else {
                    return Err(Failure::internal());
                };
                let (receipt, rest) = unscreened.split_at(at + SIMULATED.len());
                Ok(format!(
                    "{receipt},\"screen\":{{\"status\":\"passed\"}}{rest}"
                ))
            }
            Outcome::Rejected => Err(Failure::known(
                StatusCode::UNPROCESSABLE_ENTITY,
                "CONTENT_REJECTED_SPAM",
                "The content classifier judged this message to be deceptive or harmful.",
            )),
        }
    }

    /// Whether the dispatcher is woken: for a pass and for mail not screened (a held mail waits for the held-mail job).
    pub(crate) fn wakes(&self) -> bool {
        matches!(self, Outcome::Passed { .. } | Outcome::Unscreened)
    }
}

#[cfg(test)]
mod tests;
