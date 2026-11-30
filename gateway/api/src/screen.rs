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
//! What can be made by hand: nothing that says screened. An [Outcome] comes only from a [Screen]'s decision (or from a
//! [Policy] that does not screen the mail), a [Policy] only from [policy], a [WindowAnswer] only from a [Screen] given
//! what one classifier answered for one window, a [Verdict] only from one such answer per window, and the question, its
//! name in the cache key, the thresholds and the models from one [Classifiers]. What goes in is still the caller's word:
//!
//! The flow must (what this module cannot enforce for it):
//! - give [Screenable::new] only a send that send::owned accepted: that is what caps the body at 64 KiB (send.rs
//!   MAX_BODY) and the text, subject and name at their schema lengths; this module bounds nothing itself.
//! - treat an installation without a classifier configured as not Rust's: TypeScript answers required mail 503
//!   CONTENT_SCREEN_UNAVAILABLE and records a skipped verdict for the rest (front-door.ts:316-329), which this module
//!   does not do. A [Classifiers] exists only when one is configured.
//! - derive the policy's [Facts], the workspace and the recipient count from the admission data the database returned for
//!   this mail, never from the request.
//! - give [Screen::answer] one complete HTTP exchange for one window and the classifier it actually asked, the status and
//!   the body as they came; never a substitute for a score, and never another window's or another mail's.
//! - persist only the outcome that belongs to the admitted mail: its [Outcome::row_flags] as they are, waking the
//!   dispatcher only when [Outcome::wakes] says so. send.rs's own row writer (send.rs rows) writes "screened":true for
//!   simulated mail and must not be reused for held mail.
//! - give [Outcome::answer] the same send and the id it was admitted under.

use std::collections::HashSet;
use std::sync::Arc;

use axum::http::StatusCode;
use sha2::{Digest, Sha256};

use crate::respond::{Details, Failure, ScreenedSize};
use crate::send::{Send, string_json};

/// A window's body: at most 8,000 bytes, each later one beginning 256 bytes before the previous one ended
/// (classifier.ts MAX_BODY, OVERLAP). Text mail has no link signals to repeat in front of it.
const WINDOW: usize = 8000;
const OVERLAP: usize = 256;
/// The most answer bytes read (classifier.ts jevQuestions): past them the answer is no score. The client reads one more
/// than this, at most, and gives what it read to [Screen::answer].
pub(crate) const ANSWER_BYTES: usize = 32_768;
/// The primary's breaker (classifier.ts PRIMARY_FAILURES, PRIMARY_COOLDOWN_MS; classifier.json failover.breakerRule).
const PRIMARY_FAILURES: u32 = 3;
const COOLDOWN_MS: u64 = 60_000;
/// The question every request asks (classifier.ts QUESTIONS), as JSON.stringify writes it, and the name the cache key
/// knows it by (policyKey): they change together. classifier.json request.questionsJson, which a test compares.
const QUESTIONS: &str = r#"{"harm":{"type":"noul","instructions":"You screen outgoing email for a sending platform. Flag only mail that would deceive or harm the person receiving it. Cold sales emails and promotions are allowed. Sign-in links, verification codes and account notices from the service the recipient uses are allowed. A notification that merely quotes someone else's message is allowed.","criteria":{"true":"The sender pretends to be a company, bank, courier, government body or news outlet that it is not; asks for passwords, card details, fees or payments under false pretences; promises money, prizes, investment returns or miracle cures that are not real; or sells something illegal such as stolen personal data","false":"The sender is honest about who it is and what it wants, including unsolicited sales pitches, marketing, receipts, codes and notifications"}}}"#;
const QUESTIONS_NAME: &str = "harm-v1";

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
            return Screening::Decided(Outcome(Decision::Unscreened));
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
    /// Nothing to ask: the policy does not screen the mail.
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

    /// Window `window`'s request body for the configuration's classifier `which`, exactly as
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
        out.push_str(QUESTIONS);
        out.push('}');
        Some(out)
    }

    /// Every window's request for `which`, in order.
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
        out.push_str(",[");
        string_json(&mut out, QUESTIONS_NAME);
        out.push(',');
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

    /// What the classifier `which` answered for window `window`: the status, and the body bytes read (at most one past
    /// [ANSWER_BYTES]; the body of a status that is not 2xx is not read). None past the last window or for a fallback
    /// the configuration does not have.
    pub(crate) fn answer(
        &self,
        window: usize,
        which: Which,
        status: u16,
        body: &[u8],
    ) -> Option<WindowAnswer> {
        let read = read_answer(status, body, self.classifiers.get(which)?);
        self.stamped(window, which, read)
    }

    /// The same for a request that got no answer.
    pub(crate) fn unanswered(
        &self,
        window: usize,
        which: Which,
        why: Unanswered,
    ) -> Option<WindowAnswer> {
        let unusable = match why {
            Unanswered::Network => Unusable::Network,
            Unanswered::Timeout => Unusable::Timeout,
        };
        self.stamped(window, which, Answer::Unusable(unusable))
    }

    fn stamped(&self, window: usize, which: Which, answer: Answer) -> Option<WindowAnswer> {
        self.classifiers.get(which)?;
        (window < self.windows()).then(|| WindowAnswer {
            digest: self.digest.clone(),
            window,
            answer,
        })
    }

    /// The mail's verdict from its windows' answers (classifier.ts decisiveVerdict, reduced from the first window,
    /// 538-549): a flagged window wins over a clean one, else the higher score, the earlier window on a tie. None, so
    /// held, when a window has no score (TypeScript's Promise.all fails with it, flagged windows or not), or unless
    /// there is exactly one answer of this screen for each of its windows.
    pub(crate) fn verdict(&self, answers: Vec<WindowAnswer>) -> Option<Verdict> {
        let mut windows: Vec<Option<Score>> = Vec::new();
        windows.resize_with(self.windows(), || None);
        for answered in answers {
            let Answer::Scored(score) = answered.answer else {
                return None;
            };
            let slot = windows.get_mut(answered.window)?;
            if answered.digest != self.digest || slot.is_some() {
                return None;
            }
            *slot = Some(score);
        }
        let mut decisive: Option<Score> = None;
        for window in windows {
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

    /// The verdict a cache kept, when it was kept under this screen's cache key.
    pub(crate) fn cached<'k>(&self, kept: &'k Kept) -> Option<&'k Verdict> {
        Some(&*kept.0).filter(|verdict| verdict.digest == self.digest)
    }

    /// The outcome under a verdict: held for a verdict of another mail, workspace or configuration (its digest is not
    /// this screen's cache key); else rejected or passed as front-door.ts:375-411 decide (see [Outcome]).
    pub(crate) fn decide(&self, verdict: &Verdict) -> Outcome {
        if verdict.digest != self.digest {
            return self.held();
        }
        let score = &verdict.score;
        if score.flagged() && (self.policy.required || self.classifiers.mode == Mode::Reject) {
            return Outcome(Decision::Rejected);
        }
        Outcome(Decision::Passed {
            spam: score.spam,
            model: score.model.clone(),
            digest: verdict.digest.clone(),
            rules: self.policy.rules,
            counted: self.policy.counted,
        })
    }

    /// The outcome without a verdict.
    pub(crate) fn held(&self) -> Outcome {
        Outcome(Decision::Held)
    }
}

/// What one classifier answered for one window of one screen. Made only by [Screen::answer] and [Screen::unanswered],
/// so its threshold and its fallback model are that screen's own configuration's.
#[derive(Debug)]
pub(crate) struct WindowAnswer {
    digest: String,
    window: usize,
    answer: Answer,
}

impl WindowAnswer {
    /// The outcome the call's record and CONTENT_SCREEN_CALL line name (classifier.ts ask, failed, responded): ok,
    /// invalid, http_<status>, network or timeout.
    pub(crate) fn outcome(&self) -> String {
        match &self.answer {
            Answer::Scored(_) => "ok".to_owned(),
            Answer::Unusable(Unusable::Invalid) => "invalid".to_owned(),
            Answer::Unusable(Unusable::Http(status)) => format!("http_{status}"),
            Answer::Unusable(Unusable::Network) => "network".to_owned(),
            Answer::Unusable(Unusable::Timeout) => "timeout".to_owned(),
        }
    }

    pub(crate) fn score(&self) -> Option<&Score> {
        match &self.answer {
            Answer::Scored(score) => Some(score),
            Answer::Unusable(_) => None,
        }
    }

    /// The message TypeScript holds the mail with when this is its window's last answer (classifier.ts jevQuestions and
    /// ask): CONTENT_SCREEN_HELD's message.
    pub(crate) fn held_message(&self) -> String {
        match &self.answer {
            Answer::Unusable(Unusable::Invalid) => {
                "The content classifier returned no valid harm score.".to_owned()
            }
            Answer::Unusable(Unusable::Http(status)) => {
                format!("The content classifier failed with HTTP {status}.")
            }
            Answer::Unusable(Unusable::Network | Unusable::Timeout) | Answer::Scored(_) => {
                UNREACHED.to_owned()
            }
        }
    }
}

/// jevQuestions' message for a classifier that gave no answer.
pub(crate) const UNREACHED: &str = "The content classifier could not be reached.";

/// Why a request got no answer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Unanswered {
    /// The connection failed.
    Network,
    /// The deadline passed, before the headers or while reading the body.
    Timeout,
}

/// A mail's verdict: its decisive score and the cache key it was made under. Made only by [Screen::verdict].
#[derive(Debug)]
pub(crate) struct Verdict {
    score: Score,
    digest: String,
}

impl Verdict {
    pub(crate) fn score(&self) -> &Score {
        &self.score
    }

    /// What the verdict cache keeps of it (classifier.ts cache: the result under its key).
    pub(crate) fn keep(self) -> Kept {
        Kept(Arc::new(self))
    }
}

/// A verdict as the cache keeps it: good for nothing but [Screen::cached], on a screen of the same cache key.
#[derive(Clone, Debug)]
pub(crate) struct Kept(Arc<Verdict>);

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

/// The one screening configuration (config.ts screen): the primary, the fallback if any (the other classifier), and the
/// mode. Requests, cache keys and verdicts are all made from it, and from the one question ([QUESTIONS]).
#[derive(Debug, PartialEq)]
pub(crate) struct Classifiers {
    primary: Classifier,
    fallback: Option<Classifier>,
    mode: Mode,
}

impl Classifiers {
    /// None when the fallback is not the other classifier.
    pub(crate) fn new(
        primary: Classifier,
        fallback: Option<Classifier>,
        mode: Mode,
    ) -> Option<Self> {
        let other = fallback.as_ref().is_none_or(|f| f.name != primary.name);
        other.then_some(Self {
            primary,
            fallback,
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
    screened_bytes: usize,
    limit_bytes: usize,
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
enum Rules {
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
/// verdict sets count_screened: Hosted mail only). Made only by [policy].
#[derive(Debug, PartialEq)]
pub(crate) struct Policy {
    hosted: bool,
    trusted: bool,
    rules: Option<Rules>,
    screened: bool,
    required: bool,
    counted: bool,
}

impl Policy {
    /// Whether a rejection counts toward the workspace's reputation (front-door.ts:378-387, hosted_screen_hourly).
    pub(crate) fn hosted(&self) -> bool {
        self.hosted
    }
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
#[derive(Debug, PartialEq)]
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
    pub(crate) fn flagged(&self) -> bool {
        self.spam >= self.threshold.0
    }
}

/// An answer that is no score, as TypeScript classifies it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Unusable {
    /// A 2xx without a valid score: over 32,768 bytes, a 204 or 205 (no body: jevQuestions returns null), text JSON.parse
    /// refuses, or a value whose answers.harm.noul is not a finite number in [0, 1].
    Invalid,
    /// Any status outside 200 to 299, a redirect included (never followed).
    Http(u16),
    /// No answer: the connection failed.
    Network,
    /// The deadline passed, before the headers or while reading the body.
    Timeout,
}

impl Unusable {
    /// classifier.ts failoverEligible: the fallback is asked after a timeout, a network failure, an invalid answer, or
    /// HTTP 401, 402, 403, 429, 451 or 500 and up. Anything else (another 3xx or 4xx) holds the mail.
    fn fails_over(self) -> bool {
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

#[derive(Debug, PartialEq)]
enum Answer {
    Scored(Score),
    Unusable(Unusable),
}

/// One answer of `classifier` (classifier.ts jevQuestions and ask): the score is answers.harm.noul of what JSON.parse
/// gives, when it is a number in [0, 1], under the classifier's threshold; the verdict names the answer's model when it
/// is a string that matches ^[a-zA-Z0-9._:/-]{1,100}$, else the classifier's.
fn read_answer(status: u16, body: &[u8], classifier: &Classifier) -> Answer {
    if !(200..=299).contains(&status) {
        return Answer::Unusable(Unusable::Http(status));
    }
    // A null body (Fetch's null body statuses): jevQuestions returns null without parsing anything.
    if matches!(status, 204 | 205) || body.len() > ANSWER_BYTES {
        return Answer::Unusable(Unusable::Invalid);
    }
    let Some(parsed) = parse(body) else {
        return Answer::Unusable(Unusable::Invalid);
    };
    // Number.isFinite, then 0 <= score <= 1: -0 is in it, as it is there.
    let Some(spam) = parsed.noul.filter(|spam| (0.0..=1.0).contains(spam)) else {
        return Answer::Unusable(Unusable::Invalid);
    };
    let named = parsed.model.filter(|named| {
        (1..=100).contains(&named.len())
            && named
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
    });
    Answer::Scored(Score {
        spam,
        model: named.unwrap_or_else(|| classifier.model.clone()),
        threshold: classifier.threshold,
    })
}

// ----- What JSON.parse reads of an answer --------------------------------------------------------------------------
//
// The language of JSON.parse (ECMA-404 as ECMA-262 applies it), the whole text validated, and of its value only what
// classifier.ts 453-459 read: parsed?.answers?.harm?.noul when it is a number and parsed?.model when it is a string.
// One pass, no recursion (V8's parser has none either: nesting is bounded by the answer's 32,768 bytes alone), one byte
// of stack per open container.
//
// Why bytes and not Buffer.toString's text: decoding replaces ill-formed UTF-8 with U+FFFD and never consumes a byte
// below 0x80 doing so, and it keeps a leading EF BB BF as U+FEFF (TextDecoder drops it, Buffer.toString does not). So
// every byte from 0x80 up stands for part of some character that is not ASCII, whichever one, and such a character is
// allowed in exactly one place, inside a string, where it is neither a control, a quote nor a backslash (U+2028 and
// U+2029 included), and makes the string no key or model this reads. Outside one (a BOM first of all) JSON.parse refuses
// it, as a byte no token begins with is refused here.
//
// Values: a later duplicate of a key replaces the earlier one whole, at every level; __proto__ is an own key like any
// other, so it never lends its members to the object. Optional chaining over anything that is not an object gives
// undefined: null by ?. itself, and a string, number, boolean or array because neither it nor its prototypes have a
// property named answers, harm, noul or model.
//
// Numbers: validated here, then Rust's str::parse::<f64>, which is correctly rounded (nearest, ties to even) for any
// number of digits, gives infinity past the largest double and zero below the smallest, and keeps -0: what ECMA-262's
// StringNumericLiteral rounding gives, which V8 implements exactly for JSON text.

/// What an answer's value holds where TypeScript looks.
#[derive(Debug, Default, PartialEq)]
struct Parsed {
    /// answers.harm.noul, when it is a number.
    noul: Option<f64>,
    /// model, when it is a string of at most 100 characters, all ASCII (no other matches the pattern).
    model: Option<String>,
}

/// Where a value stands in the answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Place {
    Root,
    Answers,
    Harm,
    Noul,
    Model,
    Elsewhere,
}

impl Place {
    /// Where the member `key` of an object standing here stands.
    fn member(self, key: Option<&str>) -> Self {
        match (self, key) {
            (Place::Root, Some("answers")) => Place::Answers,
            (Place::Root, Some("model")) => Place::Model,
            (Place::Answers, Some("harm")) => Place::Harm,
            (Place::Harm, Some("noul")) => Place::Noul,
            _ => Place::Elsewhere,
        }
    }
}

/// A container being read.
#[derive(Clone, Copy)]
enum Open {
    Array,
    Object(Place),
}

/// The value of `text`, or None when JSON.parse refuses it.
fn parse(text: &[u8]) -> Option<Parsed> {
    let mut reader = Reader {
        text,
        at: 0,
        string: String::new(),
        kept: false,
    };
    let mut parsed = Parsed::default();
    let mut open: Vec<Open> = Vec::new();
    let mut place = Place::Root;
    loop {
        // A value at `place`, replacing whatever an earlier member of the same name gave.
        match place {
            Place::Answers | Place::Harm | Place::Noul => parsed.noul = None,
            Place::Model => parsed.model = None,
            Place::Root | Place::Elsewhere => {}
        }
        reader.space();
        match reader.next()? {
            b'{' => {
                reader.space();
                if !reader.eat(b'}') {
                    open.push(Open::Object(place));
                    place = place.member(reader.key()?);
                    continue;
                }
            }
            b'[' => {
                reader.space();
                if !reader.eat(b']') {
                    open.push(Open::Array);
                    place = Place::Elsewhere;
                    continue;
                }
            }
            b'"' => {
                reader.string()?;
                if place == Place::Model {
                    parsed.model = reader.kept().map(str::to_owned);
                }
            }
            first @ (b'-' | b'0'..=b'9') => {
                let number = reader.number(first)?;
                if place == Place::Noul {
                    parsed.noul = Some(number);
                }
            }
            b't' => reader.literal(b"rue")?,
            b'f' => reader.literal(b"alse")?,
            b'n' => reader.literal(b"ull")?,
            _ => return None,
        }
        // The value is whole: the next one after a comma, or the end of what it closes.
        loop {
            reader.space();
            match open.last().copied() {
                None => return (reader.at == text.len()).then_some(parsed),
                Some(Open::Array) => {
                    if reader.eat(b',') {
                        place = Place::Elsewhere;
                        break;
                    }
                    if !reader.eat(b']') {
                        return None;
                    }
                }
                Some(Open::Object(at)) => {
                    if reader.eat(b',') {
                        reader.space();
                        place = at.member(reader.key()?);
                        break;
                    }
                    if !reader.eat(b'}') {
                        return None;
                    }
                }
            }
            open.pop();
        }
    }
}

struct Reader<'t> {
    text: &'t [u8],
    at: usize,
    /// The last string read, unescaped, as far as it can be a key or a model this reads: while `kept`.
    string: String,
    kept: bool,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    fn eat(&mut self, byte: u8) -> bool {
        let eaten = self.peek() == Some(byte);
        self.at += usize::from(eaten);
        eaten
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn literal(&mut self, rest: &[u8]) -> Option<()> {
        self.text
            .get(self.at..)?
            .starts_with(rest)
            .then(|| self.at += rest.len())
    }

    /// A member's key and its colon.
    fn key(&mut self) -> Option<Option<&str>> {
        if !self.eat(b'"') {
            return None;
        }
        self.string()?;
        self.space();
        if !self.eat(b':') {
            return None;
        }
        Some(self.kept())
    }

    fn kept(&self) -> Option<&str> {
        self.kept.then_some(self.string.as_str())
    }

    /// A string after its opening quote.
    fn string(&mut self) -> Option<()> {
        self.string.clear();
        self.kept = true;
        loop {
            let unit = match self.next()? {
                b'"' => return Some(()),
                b'\\' => match self.next()? {
                    byte @ (b'"' | b'\\' | b'/') => u16::from(byte),
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => 0x0a,
                    b'r' => 0x0d,
                    b't' => 0x09,
                    b'u' => self.hex()?,
                    _ => return None,
                },
                0..=0x1f => return None,
                byte => u16::from(byte),
            };
            match u8::try_from(unit) {
                Ok(byte) if byte.is_ascii() && self.string.len() < 100 => {
                    self.string.push(char::from(byte));
                }
                _ => self.kept = false,
            }
        }
    }

    /// The four digits of a \u escape: any code unit, a lone surrogate too.
    fn hex(&mut self) -> Option<u16> {
        let mut unit = 0;
        for _ in 0..4 {
            let digit = char::from(self.next()?).to_digit(16)?;
            unit = unit << 4 | u16::try_from(digit).ok()?;
        }
        Some(unit)
    }

    /// A number whose first character was read.
    fn number(&mut self, first: u8) -> Option<f64> {
        let start = self.at.checked_sub(1)?;
        let whole = if first == b'-' { self.next()? } else { first };
        match whole {
            b'0' => {}
            b'1'..=b'9' => self.digits(),
            _ => return None,
        }
        if self.eat(b'.') {
            self.one_or_more()?;
        }
        if self.eat(b'e') || self.eat(b'E') {
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            self.one_or_more()?;
        }
        std::str::from_utf8(self.text.get(start..self.at)?)
            .ok()?
            .parse()
            .ok()
    }

    fn digits(&mut self) {
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.at += 1;
        }
    }

    fn one_or_more(&mut self) -> Option<()> {
        if !self.next()?.is_ascii_digit() {
            return None;
        }
        self.digits();
        Some(())
    }
}

// ----- Failover and the breaker ------------------------------------------------------------------------------------

/// Whom a window asks. Given back to the breaker once: with the answer, or released.
#[derive(Debug, PartialEq)]
pub(crate) enum Ask {
    /// The primary, under the breaker's claim.
    Primary(Claim),
    /// The fallback: the same request but for its model.
    Fallback,
}

/// What follows an answer: the fallback is asked, or it is the window's last (a score, or the mail is held). With one
/// classifier every answer is the last.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Next {
    Fallback,
    Last,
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
#[derive(Debug, PartialEq)]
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
    pub(crate) fn answered(&mut self, asked: Ask, answer: &WindowAnswer, now: u64) -> Next {
        let Ask::Primary(claim) = asked else {
            return Next::Last;
        };
        let Answer::Unusable(failure) = &answer.answer else {
            self.succeeded(&claim);
            return Next::Last;
        };
        // classifier.ts 479-485.
        if failure.trips() {
            self.failed(&claim, now);
        } else if failure.fails_over() {
            self.release_probe(&claim);
        } else {
            self.succeeded(&claim);
        }
        if failure.fails_over() {
            Next::Fallback
        } else {
            Next::Last
        }
    }

    /// A request that ended without anything TypeScript would count (it was dropped, or never made): neither a success
    /// nor a failure, as classifier.ts 484 for an inconclusive answer.
    pub(crate) fn release(&mut self, asked: Ask) {
        if let Ask::Primary(claim) = asked {
            self.release_probe(&claim);
        }
    }

    /// shadow.ts releaseProbe, with the time the claim was given: the next window may probe at once. A closed breaker's
    /// claim holds nothing.
    fn release_probe(&mut self, claim: &Claim) {
        if claim.probe.is_some() && self.owns(claim) {
            self.circuit = Circuit::Open { retry_at: claim.at };
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        !matches!(self.circuit, Circuit::Closed { .. })
    }

    /// Whether the claim is still the breaker's (a stale one, from before it opened or re-probed, changes nothing).
    fn owns(&self, claim: &Claim) -> bool {
        match (claim.probe, self.circuit) {
            (Some(probe), Circuit::Probing { probe: current, .. }) => probe == current,
            (None, Circuit::Closed { .. }) => true,
            _ => false,
        }
    }

    fn succeeded(&mut self, claim: &Claim) {
        if self.owns(claim) {
            self.circuit = Circuit::Closed { failures: 0 };
        }
    }

    fn failed(&mut self, claim: &Claim, now: u64) {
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
///
/// Opaque: only a [Screen] decides one, or [Screenable::screen] when the policy does not screen the mail.
#[derive(Debug, PartialEq)]
pub(crate) struct Outcome(Decision);

#[derive(Debug, PartialEq)]
enum Decision {
    /// Admitted screened: its verdict for snapshot.screenVerdict, and whether it counts toward Hosted screening.
    Passed {
        spam: f64,
        model: String,
        digest: String,
        rules: Option<Rules>,
        counted: bool,
    },
    /// 422 CONTENT_REJECTED_SPAM: nothing is admitted.
    Rejected,
    /// Admitted unscreened (screened = false), for TypeScript's held-mail job: no screen in the receipt, no wake.
    Held,
    /// Not screened at all (the policy's screened false: bring-your-own without screen: true): admitted with screened =
    /// true and no verdict, never asked, no screen in the receipt, and woken.
    Unscreened,
}

/// The row's screened and count_screened (front-door.ts:456). Made only by [Outcome::row_flags].
#[derive(Debug, PartialEq)]
pub(crate) struct RowFlags {
    screened: bool,
    count_screened: bool,
}

impl RowFlags {
    pub(crate) fn screened(&self) -> bool {
        self.screened
    }
    pub(crate) fn count_screened(&self) -> bool {
        self.count_screened
    }
}

impl Outcome {
    /// The admitted row's flags; None when nothing is admitted (rejected).
    pub(crate) fn row_flags(&self) -> Option<RowFlags> {
        let (screened, count_screened) = match self.0 {
            Decision::Passed { counted, .. } => (true, counted),
            Decision::Held => (false, false),
            Decision::Unscreened => (true, false),
            Decision::Rejected => return None,
        };
        Some(RowFlags {
            screened,
            count_screened,
        })
    }

    /// snapshot.screenVerdict as JSON: {status, spam, model, digest, rules}, in that order.
    pub(crate) fn screen_verdict(&self) -> Option<String> {
        let Decision::Passed {
            spam,
            model,
            digest,
            rules,
            ..
        } = &self.0
        else {
            return None;
        };
        let mut out = format!(
            "{{\"status\":\"passed\",\"spam\":{},\"model\":",
            js_number(*spam)
        );
        string_json(&mut out, model);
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
        let mut out = live_receipt(id);
        match self.0 {
            Decision::Passed { .. } => out.push_str(",\"screen\":{\"status\":\"passed\"}}"),
            Decision::Held | Decision::Unscreened => out.push('}'),
            Decision::Rejected => return None,
        }
        Some(out)
    }

    /// The answer: the 202 body for the send admitted as `id` (its receipt and its warnings, send.rs response_as, with
    /// screen after simulated for a pass), or the 422 refusal.
    pub(crate) fn answer(&self, send: &Send, id: &str) -> Result<String, Failure> {
        let unscreened = send.response_as(id, false);
        match self.0 {
            Decision::Held | Decision::Unscreened => Ok(unscreened),
            Decision::Passed { .. } => {
                let receipt = live_receipt(id);
                // Never None: response_as begins with this receipt. Not patched into anything else.
                let rest = unscreened
                    .strip_prefix(&receipt)
                    .ok_or_else(Failure::internal)?;
                Ok(format!(
                    "{receipt},\"screen\":{{\"status\":\"passed\"}}{rest}"
                ))
            }
            Decision::Rejected => Err(rejected()),
        }
    }

    /// The refusal of a rejected mail.
    pub(crate) fn refusal(&self) -> Option<Failure> {
        (self.0 == Decision::Rejected).then(rejected)
    }

    /// Whether the dispatcher is woken: for a pass and for mail not screened (a held mail waits for the held-mail job).
    pub(crate) fn wakes(&self) -> bool {
        matches!(self.0, Decision::Passed { .. } | Decision::Unscreened)
    }
}

/// front-door.ts:393.
fn rejected() -> Failure {
    Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "CONTENT_REJECTED_SPAM",
        "The content classifier judged this message to be deceptive or harmful.",
    )
}

/// A live send's receipt, its object still open.
fn live_receipt(id: &str) -> String {
    let mut out = String::from("{\"id\":");
    string_json(&mut out, id);
    out.push_str(",\"status\":\"queued\",\"simulated\":false");
    out
}

#[cfg(test)]
mod tests;
