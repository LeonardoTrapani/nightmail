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
//!
//! The flow must (what this module cannot enforce for it):
//! - give [Screenable::new] only a send that send::owned accepted: that is what caps the body at 64 KiB (send.rs
//!   MAX_BODY) and the text, subject and name at their schema lengths; this module bounds nothing itself.
//! - treat an installation without a classifier configured as not Rust's: TypeScript answers required mail 503
//!   CONTENT_SCREEN_UNAVAILABLE and records a skipped verdict for the rest (front-door.ts:316-329), which this module
//!   does not do. A [Classifiers] exists only when one is configured.
//! - give [Outcome::answer] the mail's id and the body send::Send::response_as(id, false) wrote for it, and nothing else.
//! - persist [Outcome::row_flags] as they are and wake the dispatcher only when [Outcome::wakes] says so: send.rs's own
//!   row writer (send.rs rows) writes "screened":true for simulated mail and must not be reused for held mail.
//! - treat every transport oddity it cannot map exactly to a TypeScript outcome as [Unusable::Unreadable]: held, never a
//!   reason to ask the fallback.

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

    /// The mail's screen under one configuration: decided at once when the policy does not screen it, refused when it
    /// is over the limit, else the [Screen] whose windows are to be asked.
    pub(crate) fn screen<'s>(
        &'s self,
        policy: &'s Policy,
        classifiers: &'s Classifiers,
        workspace: &'s str,
        limit_bytes: usize,
    ) -> Screening<'s, 'a> {
        if !policy.screened {
            return Screening::Decided(Outcome::Unscreened);
        }
        let measure = self.measure(limit_bytes);
        if let Some(failure) = measure.too_large() {
            return Screening::Refused(failure);
        }
        let mut screen = Screen {
            mail: self,
            windows: measure.windows,
            policy,
            classifiers,
            workspace,
            digest: String::new(),
        };
        let hash = Sha256::digest(screen.cache_preimage().as_bytes());
        screen.digest = hash
            .iter()
            .fold(String::with_capacity(64), |mut hex, byte| {
                hex.push_str(&format!("{byte:02x}"));
                hex
            });
        Screening::Ask(screen)
    }
}

/// How a mail's screen begins.
pub(crate) enum Screening<'s, 'a> {
    /// Nothing to ask: the policy does not screen the mail ([Outcome::Unscreened]).
    Decided(Outcome),
    /// Over the limit (classifier.ts tooLarge), refused before any classifier is asked: a shared connection's as
    /// send_admission refuses it, the mail's own connection's because the screen cannot read it (the vectors' oversizeByo).
    Refused(Failure),
    Ask(Screen<'s, 'a>),
}

/// One mail's screen: its windows, its policy, the workspace and the one configuration its requests, its cache key and
/// its verdict all come from, so none of them can describe another mail, other settings or fewer windows.
pub(crate) struct Screen<'s, 'a> {
    mail: &'s Screenable<'a>,
    /// Each window's byte range in the screen text.
    windows: Vec<(usize, usize)>,
    policy: &'s Policy,
    classifiers: &'s Classifiers,
    workspace: &'s str,
    /// The cache key.
    digest: String,
}

impl Screen<'_, '_> {
    pub(crate) fn windows(&self) -> usize {
        self.windows.len()
    }

    pub(crate) fn classifiers(&self) -> &Classifiers {
        self.classifiers
    }

    pub(crate) fn required(&self) -> bool {
        self.policy.required
    }

    /// The verdict cache key (classifier.ts screenSnapshot): the digest a passing verdict stores.
    pub(crate) fn cache_key(&self) -> &str {
        &self.digest
    }

    /// Window \`window\`'s request body for the configuration's classifier \`which\`, exactly as
    /// JSON.stringify({model, state, questions}) writes it (classifier.ts jevQuestions, classifierState): required mail
    /// names its sender and subject whole, other mail cuts them at 100 and 200 characters. None past the last window or
    /// for a fallback the configuration does not have.
    pub(crate) fn request(&self, window: usize, which: Which) -> Option<String> {
        let classifier = self.classifiers.get(which)?;
        let (start, end) = *self.windows.get(window)?;
        let mail = self.mail;
        let (from, subject) = if self.policy.required {
            (mail.from.as_str(), mail.subject.as_str())
        } else {
            (cut(&mail.from, 100), cut(&mail.subject, 200))
        };
        let body = mail.content.get(start..end)?;
        let mut out = String::from("{\"model\":");
        string_json(&mut out, &classifier.model);
        out.push_str(",\"state\":{\"email\":{\"from\":");
        string_json(&mut out, from);
        out.push_str(",\"kind\":\"transactional\",\"subject\":");
        string_json(&mut out, subject);
        out.push_str(",\"body\":");
        string_json(&mut out, body);
        out.push_str(&format!(
            "}},\"signals\":{{\"recipients\":{}}}}},\"questions\":",
            mail.mail.recipients
        ));
        out.push_str(&self.classifiers.questions);
        out.push('}');
        Some(out)
    }

    /// Every window's request for \`which\`, in order.
    pub(crate) fn requests(&self, which: Which) -> Vec<String> {
        (0..self.windows())
            .filter_map(|w| self.request(w, which))
            .collect()
    }

    /// The cache key's preimage: JSON.stringify([workspace, policyKey, required, sender, kind, subject, text, html, raw,
    /// recipients]), the subject and text as sent; policyKey (classifier.ts policyKey) the question, the primary's name
    /// and each classifier's endpoint, model and threshold, JevF's first.
    pub(crate) fn cache_preimage(&self) -> String {
        let mail = self.mail;
        let mut out = String::from("[");
        string_json(&mut out, self.workspace);
        out.push_str(",[\"harm-v1\",");
        string_json(&mut out, self.classifiers.primary.name.as_str());
        for name in [Name::JevF, Name::Jev] {
            out.push(',');
            match self.classifiers.named(name) {
                Some(c) => {
                    out.push('[');
                    string_json(&mut out, &c.endpoint);
                    out.push(',');
                    string_json(&mut out, &c.model);
                    out.push(',');
                    out.push_str(&js_number(c.threshold.0));
                    out.push(']');
                }
                None => out.push_str("null"),
            }
        }
        out.push_str(if self.policy.required {
            "],true,"
        } else {
            "],false,"
        });
        string_json(&mut out, &mail.sender);
        out.push_str(",\"transactional\",");
        string_json(&mut out, mail.mail.subject);
        out.push(',');
        string_json(&mut out, mail.mail.text);
        out.push_str(&format!(",null,null,{}]", mail.mail.recipients));
        out
    }

    /// The mail's verdict from exactly one answer per window, in window order (classifier.ts decisiveVerdict, reduced
    /// from the first, 538-549): a flagged window wins over a clean one, else the higher score, the earlier on a tie.
    /// None, so held, when any window has no score (TypeScript's Promise.all fails with it, flagged windows or not) or
    /// the answers are not one per window.
    pub(crate) fn verdict(&self, answers: Vec<Option<Score>>) -> Option<Verdict> {
        if answers.len() != self.windows() {
            return None;
        }
        let mut decisive: Option<Score> = None;
        for window in answers {
            let window = window?;
            decisive = Some(match decisive {
                None => window,
                Some(a) => {
                    let (flagged_a, flagged_b) = (a.flagged(), window.flagged());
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
        Some(Verdict {
            score: decisive?,
            digest: self.digest.clone(),
        })
    }

    /// The outcome: held without a verdict, or with a verdict of another mail, workspace or configuration (its digest is
    /// not this screen's cache key); else rejected or passed as front-door.ts:375-411 decide (see [Outcome]).
    pub(crate) fn decide(&self, verdict: Option<&Verdict>) -> Outcome {
        let Some(verdict) = verdict.filter(|v| v.digest == self.digest) else {
            return Outcome::Held;
        };
        let score = &verdict.score;
        if score.flagged() && (self.policy.required || self.classifiers.mode == Mode::Reject) {
            return Outcome::Rejected;
        }
        Outcome::Passed {
            verdict: score.clone(),
            digest: verdict.digest.clone(),
            rules: self.policy.rules,
            counted: self.policy.counted,
        }
    }
}

/// A mail's verdict: its decisive score and the cache key it was made under, which is what the verdict cache keeps and
/// what [Screen::decide] checks it against. Made only by [Screen::verdict].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Verdict {
    score: Score,
    digest: String,
}

impl Verdict {
    pub(crate) fn score(&self) -> &Score {
        &self.score
    }
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }
}

// ----- The classifiers ---------------------------------------------------------------------------------------------

/// A threshold as config.ts 232-233 accept one: a finite number from 0 to 1. Only [Threshold::new] makes one.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Threshold(f64);

impl Threshold {
    pub(crate) fn new(value: f64) -> Option<Self> {
        (value.is_finite() && (0.0..=1.0).contains(&value)).then_some(Self(value))
    }
    pub(crate) fn get(self) -> f64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Name {
    Jev,
    JevF,
}

impl Name {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Name::Jev => "jev",
            Name::JevF => "jevf",
        }
    }
}

/// One classifier as configured (config.ts 412-415): its name, endpoint, model and threshold.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Classifier {
    name: Name,
    endpoint: String,
    model: String,
    threshold: Threshold,
}

impl Classifier {
    pub(crate) fn new(name: Name, endpoint: String, model: String, threshold: Threshold) -> Self {
        Self {
            name,
            endpoint,
            model,
            threshold,
        }
    }
    pub(crate) fn name(&self) -> Name {
        self.name
    }
    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }
    pub(crate) fn model(&self) -> &str {
        &self.model
    }
    pub(crate) fn threshold(&self) -> Threshold {
        self.threshold
    }
}

/// Which of a configuration's classifiers.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Which {
    Primary,
    Fallback,
}

/// The one screening configuration (config.ts screen): the primary, the fallback if any (the other classifier), the
/// questions object as JSON.stringify writes it, and the mode. Requests, cache keys and verdicts are all made from it.
#[derive(Debug, PartialEq)]
pub(crate) struct Classifiers {
    primary: Classifier,
    fallback: Option<Classifier>,
    questions: String,
    mode: Mode,
}

impl Classifiers {
    /// None when the fallback is not the other classifier, or the questions are not a JSON object.
    pub(crate) fn new(
        primary: Classifier,
        fallback: Option<Classifier>,
        questions: String,
        mode: Mode,
    ) -> Option<Self> {
        let object = serde_json::from_str::<Value>(&questions).is_ok_and(|q| q.is_object());
        let other = fallback.as_ref().is_none_or(|f| f.name != primary.name);
        (object && other).then_some(Self {
            primary,
            fallback,
            questions,
            mode,
        })
    }
    pub(crate) fn get(&self, which: Which) -> Option<&Classifier> {
        match which {
            Which::Primary => Some(&self.primary),
            Which::Fallback => self.fallback.as_ref(),
        }
    }
    fn named(&self, name: Name) -> Option<&Classifier> {
        [Some(&self.primary), self.fallback.as_ref()]
            .into_iter()
            .flatten()
            .find(|c| c.name == name)
    }
    pub(crate) fn mode(&self) -> Mode {
        self.mode
    }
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
    /// connection after every other rule; [Screenable::screen] says who is refused.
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
/// gave it. Made only by [read_answer], from an answer, under a configured [Threshold].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Score {
    spam: f64,
    model: String,
    threshold: Threshold,
}

impl Score {
    pub(crate) fn spam(&self) -> f64 {
        self.spam
    }
    pub(crate) fn model(&self) -> &str {
        &self.model
    }
    pub(crate) fn threshold(&self) -> f64 {
        self.threshold.0
    }
    /// Flagged at its classifier's threshold, not only above it (classifier.json thresholdApplied).
    fn flagged(&self) -> bool {
        self.spam >= self.threshold.0
    }
}

/// An answer that is no score.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Unusable {
    /// An answer TypeScript calls invalid too: over 32,768 bytes, a 204 or 205 (no body: jevQuestions returns null), or
    /// a body that parses whose answers.harm.noul is not a finite number in [0, 1]. Fails over.
    Invalid,
    /// A 2xx body within the cap that serde_json does not parse. JSON.parse might have read a score from it (an
    /// overflowing number elsewhere is Infinity to it, a lone surrogate escape a string, deep nesting fine), and that
    /// score might have rejected the mail at the primary's threshold, so the fallback is never asked: the mail is held
    /// and the breaker counts it as an answer, never as an outage (classifier.ts 479-481, a failure that does not fail
    /// over). Recorded as invalid, where TypeScript may have recorded ok.
    Unreadable,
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
            Unusable::Invalid | Unusable::Unreadable => "invalid".to_owned(),
            Unusable::Http(status) => format!("http_{status}"),
            Unusable::Network => "network".to_owned(),
            Unusable::Timeout => "timeout".to_owned(),
        }
    }
    /// classifier.ts failoverEligible: the fallback is asked after a timeout, a network failure, an invalid answer, or
    /// HTTP 401, 402, 403, 429, 451 or 500 and up. Anything else (another 3xx or 4xx, an unreadable answer) holds the
    /// mail.
    pub(crate) fn fails_over(self) -> bool {
        match self {
            Unusable::Invalid | Unusable::Network | Unusable::Timeout => true,
            Unusable::Unreadable => false,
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

/// One answer of \`classifier\` (classifier.ts jevQuestions and ask): the HTTP status and the body bytes read (at most one
/// past [ANSWER_BYTES]). The body is decoded as Buffer.toString does (invalid UTF-8 as U+FFFD) and parsed as JSON; the
/// score is answers.harm.noul when it is a number in [0, 1], under the classifier's threshold; the verdict names the
/// answer's model when it matches ^[a-zA-Z0-9._:/-]{1,100}$, else the classifier's.
///
/// Why a body serde_json parses is read exactly as JSON.parse reads it, for the two fields read: serde_json accepts a
/// subset of what JSON.parse does (RFC 8259 exactly: the same four whitespace characters, no BOM, no trailing text, no
/// leading zeros or bare points; it refuses numbers past f64's range, lone surrogate escapes and nesting past 128,
/// which JSON.parse reads). Within that subset both give the same value: a repeated key is the last in both; numbers
/// are correctly rounded in both (float_roundtrip); -0 is 0 to serde_json and -0 to JSON.parse, both 0 to every
/// comparison and to JSON.stringify; an integer serde_json holds as u64 or i64 is outside [0, 1] unless it is 0 or 1;
/// strings decode alike, after the same lossy UTF-8 decoding (WHATWG's, which Rust's from_utf8_lossy follows: one
/// U+FFFD per maximal invalid subpart), and a model with U+FFFD fails the pattern in both. A body serde_json refuses is
/// [Unusable::Unreadable], never a reason to ask the fallback.
pub(crate) fn read_answer(status: u16, body: &[u8], classifier: &Classifier) -> Answer {
    if !(200..=299).contains(&status) {
        return Answer::Unusable(Unusable::Http(status));
    }
    // A null body (Fetch's null body statuses): jevQuestions returns null without parsing anything.
    if matches!(status, 204 | 205) || body.len() > ANSWER_BYTES {
        return Answer::Unusable(Unusable::Invalid);
    }
    let Ok(parsed) = serde_json::from_str::<Value>(&String::from_utf8_lossy(body)) else {
        return Answer::Unusable(Unusable::Unreadable);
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
        model: named.unwrap_or(&classifier.model).to_owned(),
        threshold: classifier.threshold,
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

    /// The answer: the 202 body, or the 422 refusal. \`unscreened\` must be the body send::Send::response_as(id, false)
    /// wrote for this mail: the receipt, then its warnings. It is checked against the receipt this module writes for
    /// \`id\` (the insertion point is found by structure, never by searching the body, so no text in it can move it), and
    /// anything else is 500 INTERNAL_ERROR.
    pub(crate) fn answer(&self, id: &str, unscreened: &str) -> Result<String, Failure> {
        let mut receipt = String::from("{\"id\":");
        string_json(&mut receipt, id);
        receipt.push_str(",\"status\":\"queued\",\"simulated\":false");
        let rest = unscreened.strip_prefix(&receipt).filter(|rest| {
            *rest == "}" || (rest.starts_with(",\"warnings\":[") && rest.ends_with("]}"))
        });
        let Some(rest) = rest else {
            return Err(Failure::internal());
        };
        match self {
            Outcome::Held | Outcome::Unscreened => Ok(unscreened.to_owned()),
            Outcome::Passed { .. } => Ok(format!(
                "{receipt},\"screen\":{{\"status\":\"passed\"}}{rest}"
            )),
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
