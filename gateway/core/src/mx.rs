//! An inbound MX session (RFC 5321) as a pure state machine: no sockets, clocks or files. The network shell feeds it the
//! bytes it reads and carries out the steps it answers.
//!
//! # Interface
//!
//! ```text
//! Mx::new(hostname, limits, tls_active, tls_offered)   one per connection
//! mx.greeting() -> bytes                               "220 <hostname> ESMTP", written first
//! mx.next(&mut src, &mut body) -> Step                 consumes from src; call it until it answers Step::More
//! ```
//!
//! | Step | The shell |
//! |---|---|
//! | `More` | reads more bytes: `src` is used up |
//! | `Reply(bytes)` | writes them |
//! | `Close(bytes)` | writes them and closes |
//! | `StartTls(bytes)` | writes them, discards every byte it has already read, does the handshake, calls `tls_established()` (which does nothing at any other time); or, when it has no place for the handshake, writes nothing of them and calls `tls_busy()` instead |
//! | `Rcpt(address)` | decides about a valid, lower-cased recipient and calls `rcpt()` |
//! | `Data` | decides whether it can take a message now and calls `data()` |
//! | `Body` | takes `body` (at most BODY_STEP bytes) and must clear it before it calls `next()` again: a `body` that isn't empty is answered `421` and Close. If it can't keep the bytes it calls `fail_body()` |
//! | `EndOfData { size }` | stores and commits the message of `size` bytes, then calls `finish()` |
//!
//! `rcpt()`, `data()`, `tls_busy()` and `finish()` answer a Step (`Reply` or `Close`) that is carried out like any other, and each must
//! be called before `next()` is called again. Calling one at another time, or `next()` too early, answers `421` and Close.
//! `mail_from()`, `recipients()` and `helo()` describe the current transaction until `finish()` is called. `answer()` says
//! why the last `Reply`, `Close` or `StartTls` was what it is: its stage, code and reason. A decision the shell makes
//! (`RcptDecision`, `DataDecision`, `Outcome`, `fail_body()`) names its reason, so no refusal is without one.
//!
//! `Close` and `StartTls` from `next()` also empty `src`, and the session ignores whatever it is given after a Close and
//! while a handshake is due, so nothing sent before a handshake or after a close is executed even if the shell didn't
//! discard it. After any other step, what is left in `src` belongs to what follows: commands pipelined after the one that
//! was answered, or after the end of a message.
//!
//! # Rules the session enforces itself
//!
//! Command order; one reply per command, in order; SIZE; `max_recipients` per transaction (then 452). A message over
//! `max_size` is read to its end without Body steps and answered 552; past 8 MiB of excess the answer is Close with that
//! 552. After `fail_body()` the rest is read the same way and answered 451 (552 if it also turns out too large). Only
//! CRLF.CRLF ends a message. There is no AUTH, and TLS is never required.
//!
//! The connection is closed with 421 by the `max_unclaimed`th unclaimed recipient, by the tenth command that would be
//! answered 500, 502 or 503 (the 503s of RCPT and DATA behind a MAIL answered 500, 503, 552, 553 or 555 don't count, until the
//! next MAIL, RSET, HELO or EHLO), and by the command after the 1,000th, whatever it is; and with 500 once 64 KiB of one
//! command line has been thrown away. These counts outlive the handshake. The shell limits time and messages itself.
//!
//! An address is ASCII and at most 254 bytes, with its host after the last `@` and a local part that is one quoted string
//! or has no space, quote or `@`. A source route before it is ignored. `helo()` is ASCII and at most 255 bytes.
//!
//! # Memory
//!
//! The session holds the current command line (at most MAX_LINE bytes), the HELO name, and the envelope (at most
//! `max_recipients` addresses). It never holds message bytes.
use crate::{
    data::{Decoder, Stop},
    reason::{Answer, Reason, Stage},
};

/// The longest command line, with its CRLF.
pub const MAX_LINE: usize = 4096;
/// The most bytes one `Step::Body` appends.
pub const BODY_STEP: usize = 64 << 10;
/// How far past `max_size` a message is read before the connection is closed.
const MAX_EXCESS: u64 = 8 << 20;
/// The longest address: RFC 5321's 256-byte path without its angle brackets.
const MAX_ADDRESS: usize = 254;
const MAX_HELO: usize = 255;
/// The command answered 500, 502 or 503 that ends the connection.
const MAX_ERRORS: u8 = 10;
/// Commands per connection.
const MAX_COMMANDS: u16 = 1000;
/// How much of one command line is thrown away before the connection is closed.
const MAX_DISCARD: usize = 64 << 10;

const TOO_LARGE: &str = "552 5.3.4 Message too large";

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The largest message, in bytes as decoded (SIZE).
    pub max_size: u64,
    /// Recipients per transaction.
    pub max_recipients: usize,
    /// The unclaimed recipient that ends the connection.
    pub max_unclaimed: u8,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// The source is used up.
    More,
    /// Write it.
    Reply(Vec<u8>),
    /// Write it, then close.
    Close(Vec<u8>),
    /// Write it, discard any bytes already buffered, do the handshake, then call `tls_established`, or, without a place
    /// for it, call `tls_busy` instead of writing it.
    StartTls(Vec<u8>),
    /// A syntactically valid recipient, lower-cased. Answer with `rcpt`.
    Rcpt(String),
    /// DATA with at least one recipient. Answer with `data`.
    Data,
    /// The body vector has bytes to keep.
    Body,
    /// The end of a message within the size limit. Store and commit it, then answer with `finish`.
    EndOfData { size: u64 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RcptDecision {
    Accept,
    /// Refused for good: 550, or the close of the `max_unclaimed`th.
    Unclaimed(Reason),
    Temporary(Reason),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataDecision {
    Go,
    Busy(Reason),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Stored and committed under this ID.
    Accepted(String),
    Temporary(Reason),
    Virus,
    /// The API keeps it for nobody, whoever sends it again.
    Refused(Reason),
}

struct Body {
    decoder: Decoder,
    /// Decoded bytes so far, kept or not.
    size: u64,
    /// False once the rest is only read to its end.
    keep: bool,
    /// Why the shell couldn't keep it.
    failed: Option<Reason>,
}
enum Phase {
    Command,
    /// A handshake is due.
    Tls,
    /// The shell decides about this recipient.
    Rcpt(String),
    /// The shell decides about DATA.
    Data,
    Body(Body),
    /// The shell stores the message.
    Finish,
    Closed,
}

pub struct Mx {
    hostname: String,
    limits: Limits,
    tls_active: bool,
    tls_offered: bool,
    phase: Phase,
    line: Vec<u8>,
    /// How much of the current line was thrown away, once it is too long.
    discarded: usize,
    helo: String,
    from: Option<String>,
    rcpt: Vec<String>,
    unclaimed: u8,
    errors: u8,
    commands: u16,
    /// The 503s that follow a refused MAIL don't count.
    mail_refused: bool,
    answer: Option<Answer>,
    /// Decoded bytes of the current or last message.
    body_size: u64,
}
impl Mx {
    pub fn new(hostname: &str, limits: Limits, tls_active: bool, tls_offered: bool) -> Self {
        Self {
            hostname: hostname.to_owned(),
            limits,
            tls_active,
            tls_offered,
            phase: Phase::Command,
            line: vec![],
            discarded: 0,
            helo: String::new(),
            from: None,
            rcpt: vec![],
            unclaimed: 0,
            errors: 0,
            commands: 0,
            mail_refused: false,
            answer: None,
            body_size: 0,
        }
    }
    pub fn greeting(&self) -> Vec<u8> {
        line(&format!("220 {} ESMTP", self.hostname))
    }
    /// The envelope sender; empty for the null sender.
    pub fn mail_from(&self) -> &str {
        self.from.as_deref().unwrap_or("")
    }
    /// The accepted recipients, in order.
    pub fn recipients(&self) -> &[String] {
        &self.rcpt
    }
    /// The HELO or EHLO name as the client sent it: at most 255 bytes, no controls, and `?` for each byte that isn't ASCII.
    pub fn helo(&self) -> &str {
        &self.helo
    }
    /// Why the last reply was what it is.
    pub fn answer(&self) -> Option<Answer> {
        self.answer
    }
    /// The decoded bytes of the message being received, or of the last one: kept or not.
    pub fn body_size(&self) -> u64 {
        self.body_size
    }
    /// Consumes from `src`. Decoded message bytes are appended to `body`.
    pub fn next(&mut self, src: &mut &[u8], body: &mut Vec<u8>) -> Step {
        let step = match self.phase {
            Phase::Tls | Phase::Closed => {
                *src = &[];
                Step::More
            }
            // The shell did not take the bytes of the last Body.
            _ if !body.is_empty() => self.misused(Stage::Body),
            Phase::Command => self.command(src),
            Phase::Body(_) => self.body(src, body),
            Phase::Rcpt(_) => self.misused(Stage::Rcpt),
            Phase::Data => self.misused(Stage::Data),
            Phase::Finish => self.misused(Stage::Eod),
        };
        if matches!(step, Step::Close(_) | Step::StartTls(_)) {
            *src = &[];
        }
        step
    }
    /// The handshake is done: the session starts over, with TLS. Does nothing unless a handshake is due.
    pub fn tls_established(&mut self) {
        if !matches!(self.phase, Phase::Tls) {
            return;
        }
        self.tls_active = true;
        self.phase = Phase::Command;
        self.mail_refused = false;
        self.helo.clear();
        self.reset();
    }
    /// Instead of carrying out `Step::StartTls`, before anything of it is written: there is no place for a handshake now.
    /// Answers 454, and the session goes on without TLS, as it was before the STARTTLS. Calling it at another time
    /// answers `421` and Close.
    pub fn tls_busy(&mut self, reason: Reason) -> Step {
        if !matches!(self.phase, Phase::Tls) {
            return self.misused(Stage::Tls);
        }
        self.phase = Phase::Command;
        self.say(
            Stage::Tls,
            reason,
            "454 4.7.0 TLS not available due to temporary reason",
        )
    }
    /// Answers `Step::Rcpt`.
    pub fn rcpt(&mut self, decision: RcptDecision) -> Step {
        let Phase::Rcpt(address) = std::mem::replace(&mut self.phase, Phase::Command) else {
            return self.misused(Stage::Rcpt);
        };
        match decision {
            RcptDecision::Accept => {
                self.rcpt.push(address);
                self.say(Stage::Rcpt, Reason::Ok, "250 2.1.5 Recipient ok")
            }
            RcptDecision::Unclaimed(reason) => {
                self.unclaimed = self.unclaimed.saturating_add(1);
                if self.unclaimed >= self.limits.max_unclaimed {
                    let text = "421 4.7.0 Too many unknown recipients";
                    return self.close(Stage::Rcpt, Reason::UnknownLimit, text);
                }
                self.say(
                    Stage::Rcpt,
                    reason,
                    "550 5.7.1 No mail is received here for that domain",
                )
            }
            RcptDecision::Temporary(reason) => {
                self.say(Stage::Rcpt, reason, "451 4.4.3 Try again later")
            }
        }
    }
    /// Answers `Step::Data`.
    pub fn data(&mut self, decision: DataDecision) -> Step {
        if !matches!(self.phase, Phase::Data) {
            return self.misused(Stage::Data);
        }
        match decision {
            DataDecision::Go => {
                self.phase = Phase::Body(Body {
                    decoder: Decoder::default(),
                    size: 0,
                    keep: true,
                    failed: None,
                });
                self.body_size = 0;
                self.say(Stage::Data, Reason::Ok, "354 End data with <CRLF>.<CRLF>")
            }
            // The envelope stays, so the client can try DATA again.
            DataDecision::Busy(reason) => {
                self.phase = Phase::Command;
                self.say(Stage::Data, reason, "452 4.3.1 Busy, try again later")
            }
        }
    }
    /// The shell could not keep the body, for this reason: the rest is read without Body steps and the end of data
    /// answers 451 with it (552 for size when it also turns out too large). Has no effect outside a message (after
    /// `Step::EndOfData`, answer `Outcome::Temporary`). The first reason given is kept.
    pub fn fail_body(&mut self, reason: Reason) {
        if let Phase::Body(body) = &mut self.phase {
            body.keep = false;
            body.failed.get_or_insert(reason);
        }
    }
    /// Answers `Step::EndOfData`. The envelope is cleared.
    pub fn finish(&mut self, outcome: Outcome) -> Step {
        if !matches!(self.phase, Phase::Finish) {
            return self.misused(Stage::Eod);
        }
        let (reason, text) = match outcome {
            Outcome::Accepted(id) => (Reason::Accepted, format!("250 2.0.0 Ok: {id}")),
            Outcome::Temporary(reason) => (reason, "451 4.3.0 Try again later".into()),
            Outcome::Virus => (
                Reason::OfficialVirus,
                "550 5.7.1 Message refused: it contains a virus".into(),
            ),
            Outcome::Refused(reason) => (reason, "550 5.7.1 Message refused".into()),
        };
        self.end(Stage::Eod, reason, &text)
    }

    fn body(&mut self, src: &mut &[u8], out: &mut Vec<u8>) -> Step {
        let max = self.limits.max_size;
        loop {
            let Phase::Body(body) = &mut self.phase else {
                return self.misused(Stage::Body);
            };
            let limit = if body.keep {
                max
            } else {
                max.saturating_add(MAX_EXCESS)
            };
            let room = usize::try_from(limit.saturating_sub(body.size))
                .map_or(BODY_STEP, |n| n.min(BODY_STEP));
            let (kept, stop) = body
                .decoder
                .decode(src, room, body.keep.then_some(&mut *out));
            body.size += kept as u64;
            self.body_size = body.size;
            if body.keep && kept > 0 {
                return Step::Body;
            }
            match stop {
                Stop::More => return Step::More,
                Stop::Full if kept > 0 => (),
                // Not one more byte fits.
                Stop::Full if body.keep => body.keep = false,
                Stop::Full => return self.close(Stage::Body, Reason::SizeExcessClose, TOO_LARGE),
                Stop::End if body.size > max => {
                    return self.end(Stage::Body, Reason::SizeBody, TOO_LARGE);
                }
                Stop::End if !body.keep => {
                    let reason = body.failed.unwrap_or(Reason::SpoolWrite);
                    return self.end(Stage::Body, reason, "451 4.3.0 Try again later");
                }
                Stop::End => {
                    let size = body.size;
                    self.phase = Phase::Finish;
                    return Step::EndOfData { size };
                }
            }
        }
    }
    fn command(&mut self, src: &mut &[u8]) -> Step {
        let n = memchr::memchr(b'\n', src).map_or(src.len(), |n| n + 1);
        let (chunk, rest) = src.split_at(n);
        *src = rest;
        if self.discarded > 0 || self.line.len() + n > MAX_LINE {
            self.discarded += self.line.len() + n;
            self.line.clear();
            if self.discarded >= MAX_DISCARD {
                let text = "500 5.5.2 Line too long";
                return self.close(Stage::Command, Reason::LineDiscardLimit, text);
            }
        } else {
            self.line.extend_from_slice(chunk);
        }
        if !chunk.ends_with(b"\n") {
            return Step::More;
        }
        let bytes = std::mem::take(&mut self.line);
        let discarded = std::mem::take(&mut self.discarded);
        if self.commands >= MAX_COMMANDS {
            let text = "421 4.7.0 Too many commands";
            return self.close(Stage::Command, Reason::CommandLimit, text);
        }
        self.commands += 1;
        if discarded > 0 {
            return self.refuse(Stage::Command, Reason::LineLong, "500 5.5.2 Line too long");
        }
        match bytes.strip_suffix(b"\r\n") {
            Some(command) => self.execute(command),
            None => self.refuse(
                Stage::Command,
                Reason::LineEnding,
                "500 5.5.2 Lines end with CRLF",
            ),
        }
    }
    fn execute(&mut self, command: &[u8]) -> Step {
        let space = memchr::memchr(b' ', command).unwrap_or(command.len());
        let (verb, args) = command.split_at(space);
        let args = args.trim_ascii();
        let verb = verb.to_ascii_uppercase();
        match verb.as_slice() {
            // Until it is accepted.
            b"MAIL" => self.mail_refused = true,
            b"RSET" | b"HELO" | b"EHLO" => self.mail_refused = false,
            _ => (),
        }
        if command.iter().any(u8::is_ascii_control) {
            return self.refuse(Stage::Command, Reason::SyntaxControl, SYNTAX);
        }
        match (verb.as_slice(), args) {
            (b"EHLO", [_, ..]) if args.len() <= MAX_HELO => {
                let reason = self.hello(args);
                let mut r = line(&format!("250-{}", self.hostname));
                r.extend(line("250-PIPELINING"));
                r.extend(line(&format!("250-SIZE {}", self.limits.max_size)));
                r.extend(line("250-8BITMIME"));
                if self.tls_offered && !self.tls_active {
                    r.extend(line("250-ENHANCEDSTATUSCODES"));
                    r.extend(line("250 STARTTLS"));
                } else {
                    r.extend(line("250 ENHANCEDSTATUSCODES"));
                }
                self.answer = Some(Answer::of(Stage::Command, reason, &r));
                Step::Reply(r)
            }
            (b"HELO", [_, ..]) if args.len() <= MAX_HELO => {
                let reason = self.hello(args);
                let text = format!("250 {}", self.hostname);
                self.say(Stage::Command, reason, &text)
            }
            (b"STARTTLS", []) => {
                if !self.tls_offered || self.tls_active {
                    let reason = match self.tls_active {
                        true => Reason::TlsAlreadyActive,
                        false => Reason::TlsNotOffered,
                    };
                    return self.say(Stage::Tls, reason, "454 4.7.0 TLS not available");
                }
                self.phase = Phase::Tls;
                let text = line("220 2.0.0 Ready to start TLS");
                self.answer = Some(Answer::of(Stage::Tls, Reason::Ok, &text));
                Step::StartTls(text)
            }
            (b"MAIL", _) => self.mail(args),
            (b"RCPT", _) => self.recipient(args),
            (b"DATA", []) => {
                if self.rcpt.is_empty() {
                    let text = "503 5.5.1 Send RCPT first";
                    return self.out_of_order(Stage::Data, Reason::NeedRcpt, text);
                }
                self.phase = Phase::Data;
                Step::Data
            }
            (b"RSET", []) => {
                self.reset();
                self.say(Stage::Command, Reason::Reset, "250 2.0.0 Ok")
            }
            (b"NOOP", _) => self.say(Stage::Command, Reason::Ok, "250 2.0.0 Ok"),
            (b"QUIT", []) => self.close(Stage::Command, Reason::Quit, "221 2.0.0 Bye"),
            (b"VRFY", _) => {
                let text = "252 2.5.2 Send the message to find out";
                self.say(Stage::Command, Reason::Vrfy, text)
            }
            (
                b"AUTH" | b"EXPN" | b"HELP" | b"BDAT" | b"TURN" | b"ETRN" | b"ATRN" | b"BURL"
                | b"SEND" | b"SOML" | b"SAML" | b"LHLO",
                _,
            ) => {
                let text = "502 5.5.1 Command not supported";
                self.refuse(Stage::Command, Reason::UnsupportedCommand, text)
            }
            // The verb is one the session knows, with arguments it doesn't take.
            (b"EHLO" | b"HELO", _) => self.refuse(Stage::Command, Reason::SyntaxHelo, SYNTAX),
            (b"STARTTLS" | b"DATA" | b"RSET" | b"QUIT", _) => {
                self.refuse(Stage::Command, Reason::SyntaxArgs, SYNTAX)
            }
            _ => self.refuse(Stage::Command, Reason::SyntaxVerb, SYNTAX),
        }
    }
    fn mail(&mut self, args: &[u8]) -> Step {
        if self.helo.is_empty() {
            return self.refuse(Stage::Mail, Reason::NeedHelo, "503 5.5.1 Send EHLO first");
        }
        if self.from.is_some() {
            let text = "503 5.5.1 A transaction is already open";
            return self.refuse(Stage::Mail, Reason::NestedMail, text);
        }
        let Some((path, params)) = path(args, b"FROM:") else {
            return self.refuse(Stage::Mail, Reason::SyntaxMail, SYNTAX);
        };
        for param in params.split(|&b| b == b' ').filter(|p| !p.is_empty()) {
            let (name, value) = match memchr::memchr(b'=', param) {
                Some(n) => (&param[..n], &param[n + 1..]),
                None => (param, &b""[..]),
            };
            match name.to_ascii_uppercase().as_slice() {
                b"SIZE" if !value.is_empty() && value.iter().all(u8::is_ascii_digit) => {
                    // Digits that don't fit a u64 are over any limit.
                    let size = str::from_utf8(value).ok().and_then(|v| v.parse().ok());
                    if size.is_none_or(|n: u64| n > self.limits.max_size) {
                        return self.say(Stage::Mail, Reason::SizeDeclared, TOO_LARGE);
                    }
                }
                b"BODY"
                    if value.eq_ignore_ascii_case(b"7BIT")
                        || value.eq_ignore_ascii_case(b"8BITMIME") => {}
                _ => return self.say(Stage::Mail, Reason::MailParam, PARAMETER),
            }
        }
        let sender = if path.is_empty() {
            Some("")
        } else {
            address(path)
        };
        let Some(sender) = sender else {
            let text = "553 5.1.7 Invalid sender address";
            return self.say(Stage::Mail, Reason::SenderInvalid, text);
        };
        self.from = Some(sender.to_owned());
        self.mail_refused = false;
        self.say(Stage::Mail, Reason::Ok, "250 2.1.0 Sender ok")
    }
    fn recipient(&mut self, args: &[u8]) -> Step {
        if self.from.is_none() {
            return self.out_of_order(Stage::Rcpt, Reason::NeedMail, "503 5.5.1 Send MAIL first");
        }
        let Some((path, params)) = path(args, b"TO:") else {
            return self.refuse(Stage::Rcpt, Reason::SyntaxRcpt, SYNTAX);
        };
        if !params.is_empty() {
            return self.say(Stage::Rcpt, Reason::RcptParam, PARAMETER);
        }
        let Some(address) = address(path) else {
            let text = "553 5.1.3 Invalid recipient address";
            return self.say(Stage::Rcpt, Reason::RcptInvalid, text);
        };
        if self.rcpt.len() >= self.limits.max_recipients {
            let text = "452 4.5.3 Too many recipients";
            return self.say(Stage::Rcpt, Reason::RcptLimit, text);
        }
        let address = address.to_ascii_lowercase();
        self.phase = Phase::Rcpt(address.clone());
        Step::Rcpt(address)
    }
    /// Ok for the first, rehello for any after it.
    fn hello(&mut self, name: &[u8]) -> Reason {
        self.reset();
        let again = !self.helo.is_empty();
        self.helo = name
            .iter()
            .map(|&b| if b.is_ascii() { char::from(b) } else { '?' })
            .collect();
        if again { Reason::Rehello } else { Reason::Ok }
    }
    /// Ends the transaction. The connection's counts stay.
    fn reset(&mut self) {
        self.from = None;
        self.rcpt = vec![];
    }
    /// The reply to a message; the next command follows.
    fn end(&mut self, stage: Stage, reason: Reason, text: &str) -> Step {
        self.phase = Phase::Command;
        self.reset();
        self.say(stage, reason, text)
    }
    /// A 500, 502 or 503, or the end of the connection when it has had too many.
    fn refuse(&mut self, stage: Stage, reason: Reason, text: &str) -> Step {
        self.errors = self.errors.saturating_add(1);
        if self.errors >= MAX_ERRORS {
            return self.close(stage, Reason::ErrorLimit, "421 4.7.0 Too many errors");
        }
        self.say(stage, reason, text)
    }
    /// The 503 of RCPT or DATA.
    fn out_of_order(&mut self, stage: Stage, reason: Reason, text: &str) -> Step {
        if self.mail_refused {
            return self.say(stage, reason, text);
        }
        self.refuse(stage, reason, text)
    }
    fn close(&mut self, stage: Stage, reason: Reason, text: &str) -> Step {
        self.phase = Phase::Closed;
        let text = line(text);
        self.answer = Some(Answer::of(stage, reason, &text));
        Step::Close(text)
    }
    /// The shell called a method out of turn: a temporary failure, whatever the client sent.
    fn misused(&mut self, stage: Stage) -> Step {
        self.close(stage, Reason::CoreState, "421 4.3.0 Try again later")
    }
    /// A reply, and why.
    fn say(&mut self, stage: Stage, reason: Reason, text: &str) -> Step {
        let text = line(text);
        self.answer = Some(Answer::of(stage, reason, &text));
        Step::Reply(text)
    }
}

const SYNTAX: &str = "500 5.5.2 Syntax error";
const PARAMETER: &str = "555 5.5.4 Parameter not supported";

fn line(text: &str) -> Vec<u8> {
    [text.as_bytes(), b"\r\n"].concat()
}
/// The path between angle brackets after `keyword`, and the parameters after it. Only a quoted local part may hold a `>`.
fn path<'a>(args: &'a [u8], keyword: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let (head, rest) = args.split_at_checked(keyword.len())?;
    if !head.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let rest = rest.trim_ascii_start().strip_prefix(b"<")?;
    let mut skip = route(rest);
    if rest[skip..].starts_with(b"\"") {
        skip += quoted(&rest[skip..])?;
    }
    let end = skip + memchr::memchr(b'>', &rest[skip..])?;
    let params = &rest[end + 1..];
    (params.is_empty() || params.starts_with(b" ")).then(|| (&rest[..end], params.trim_ascii()))
}
/// The length of the source route a path starts with (`@relay.example,@other.example:`), or 0.
fn route(path: &[u8]) -> usize {
    let mut literal = false;
    let colon = path.iter().position(|&b| {
        match b {
            b'[' => literal = true,
            b']' => literal = false,
            _ => (),
        }
        b == b':' && !literal
    });
    let Some(colon) = colon else { return 0 };
    let hop = |h: &[u8]| {
        h.len() > 1
            && h[0] == b'@'
            && h[1..]
                .iter()
                .all(|b| b.is_ascii_graphic() && !b"@<>\"".contains(b))
    };
    if path[..colon].split(|&b| b == b',').all(hop) {
        colon + 1
    } else {
        0
    }
}
/// The length of the quoted string `text` starts with: to the first quote that isn't escaped by a backslash.
fn quoted(text: &[u8]) -> Option<usize> {
    let mut escaped = false;
    let end = text.strip_prefix(b"\"")?.iter().position(|&b| {
        let end = b == b'"' && !escaped;
        escaped = b == b'\\' && !escaped;
        end
    })?;
    Some(end + 2)
}
/// The address of a path, without its source route: ASCII, with a host after the last `@` and a local part before it that
/// is one quoted string or has no space, quote or `@`.
fn address(path: &[u8]) -> Option<&str> {
    let text = str::from_utf8(&path[route(path)..]).ok()?;
    let (local, host) = text.rsplit_once('@')?;
    let graphic = |s: &str| s.bytes().all(|b| b.is_ascii_graphic() && b != b'"');
    let local_ok = if local.starts_with('"') {
        quoted(local.as_bytes()) == Some(local.len())
            && local.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    } else {
        !local.is_empty() && !local.contains('@') && graphic(local)
    };
    (local_ok && !host.is_empty() && graphic(host) && text.len() <= MAX_ADDRESS).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const EHLO: &str =
        "250-mx.test|250-PIPELINING|250-SIZE 1000|250-8BITMIME|250 ENHANCEDSTATUSCODES";
    const EHLO_TLS: &str = "250-mx.test|250-PIPELINING|250-SIZE 1000|250-8BITMIME|250-ENHANCEDSTATUSCODES|250 STARTTLS";
    const OK: &str = "250 2.0.0 Ok";
    const FROM: &str = "250 2.1.0 Sender ok";
    const RCPT: &str = "250 2.1.5 Recipient ok";
    const UNCLAIMED: &str = "550 5.7.1 No mail is received here for that domain";
    const RCPT_LATER: &str = "451 4.4.3 Try again later";
    const RCPT_BAD: &str = "553 5.1.3 Invalid recipient address";
    const GO: &str = "354 End data with <CRLF>.<CRLF>";
    const SENT: &str = "250 2.0.0 Ok: mx-1";
    const LATER: &str = "451 4.3.0 Try again later";
    const BYE: &str = "close 221 2.0.0 Bye";
    const SYNTAX: &str = "500 5.5.2 Syntax error";
    const LF: &str = "500 5.5.2 Lines end with CRLF";
    const LONG: &str = "500 5.5.2 Line too long";
    const PARAM: &str = "555 5.5.4 Parameter not supported";
    const NO_EHLO: &str = "503 5.5.1 Send EHLO first";
    const NO_MAIL: &str = "503 5.5.1 Send MAIL first";
    const NO_RCPT: &str = "503 5.5.1 Send RCPT first";
    const OPEN: &str = "503 5.5.1 A transaction is already open";
    const UNSUPPORTED: &str = "502 5.5.1 Command not supported";
    const NO_TLS: &str = "454 4.7.0 TLS not available";
    const START: &str = "EHLO c.test\r\nMAIL FROM:<s@c.test>\r\nRCPT TO:<a@d.test>\r\nDATA\r\n";
    const STARTED: &[&str] = &[EHLO, FROM, "rcpt a@d.test", RCPT, "data", GO];

    fn limits() -> Limits {
        Limits {
            max_size: 1000,
            max_recipients: 100,
            max_unclaimed: 3,
        }
    }
    /// A scripted shell. Recipients at "none.test" are unclaimed and at "later.test" temporary; DATA with one
    /// at "busy.test" is busy; every other decision comes from a list, with the good answer once it is used up.
    #[derive(Clone, Copy, PartialEq)]
    enum Fail {
        Never,
        AtGo,
        AtBody,
    }
    #[derive(Clone)]
    struct Shell {
        limits: Limits,
        tls_active: bool,
        tls_offered: bool,
        data: Vec<DataDecision>,
        outcomes: Vec<Outcome>,
        fail: Fail,
    }
    impl Default for Shell {
        fn default() -> Self {
            Self {
                limits: limits(),
                tls_active: false,
                tls_offered: false,
                data: vec![],
                outcomes: vec![],
                fail: Fail::Never,
            }
        }
    }
    /// What happened, in order, with adjacent Body steps joined.
    #[derive(Debug, Default, PartialEq)]
    struct Log {
        steps: Vec<String>,
        /// The body bytes kept for each message the session asked to store.
        messages: Vec<Vec<u8>>,
        /// Every byte kept, also of messages refused later.
        body: Vec<u8>,
        /// How much was left to hand over when each message ended.
        left: Vec<usize>,
        /// The longest command line buffer seen.
        line: usize,
        /// Why each reply was what it is.
        answers: Vec<Answer>,
    }
    impl Shell {
        /// Writes are handed over in pieces of the sizes in `pieces`, then whole. A handshake drops what is left of its
        /// write, as the network shell does.
        fn run(&self, writes: &[&[u8]], pieces: impl Fn(usize) -> usize) -> Log {
            let mut mx = Mx::new("mx.test", self.limits, self.tls_active, self.tls_offered);
            let mut data = self.data.iter().copied();
            let mut outcomes = self.outcomes.iter().cloned();
            let (mut log, mut kept, mut body) = (Log::default(), vec![], vec![]);
            let mut piece = 0;
            'writes: for write in writes {
                let mut rest = *write;
                while !rest.is_empty() {
                    let (mut src, after) = rest.split_at(pieces(piece).clamp(1, rest.len()));
                    (rest, piece) = (after, piece + 1);
                    loop {
                        let before = src.len();
                        let asked = mx.next(&mut src, &mut body);
                        if matches!(asked, Step::Close(_) | Step::StartTls(_)) {
                            assert!(src.is_empty());
                        }
                        log.line = log.line.max(mx.line.capacity());
                        let step = match asked {
                            Step::Rcpt(a) => {
                                let d = match a.split_once('@') {
                                    Some((_, "none.test")) => {
                                        RcptDecision::Unclaimed(Reason::Unclaimed)
                                    }
                                    Some((_, "later.test")) => {
                                        RcptDecision::Temporary(Reason::LookupTimeout)
                                    }
                                    _ => RcptDecision::Accept,
                                };
                                log.steps.push(format!("rcpt {a}"));
                                mx.rcpt(d)
                            }
                            Step::Data => {
                                log.steps.push("data".into());
                                let busy = |r: &String| r.ends_with("@busy.test");
                                let step = if mx.recipients().iter().any(busy) {
                                    mx.data(DataDecision::Busy(Reason::UploadIp))
                                } else {
                                    mx.data(data.next().unwrap_or(DataDecision::Go))
                                };
                                if self.fail == Fail::AtGo {
                                    mx.fail_body(Reason::SpoolWrite);
                                }
                                step
                            }
                            Step::EndOfData { size } => {
                                assert_eq!(size, kept.len() as u64);
                                log.steps.push(format!("end {size}"));
                                log.messages.push(std::mem::take(&mut kept));
                                log.left.push(src.len() + rest.len());
                                let o = outcomes.next();
                                let step = mx.finish(o.unwrap_or(Outcome::Accepted("mx-1".into())));
                                assert_eq!((mx.mail_from(), mx.recipients().len()), ("", 0));
                                step
                            }
                            step => step,
                        };
                        let text = |r: &[u8]| {
                            let r = str::from_utf8(r).unwrap().strip_suffix("\r\n").unwrap();
                            r.replace("\r\n", "|")
                        };
                        // Every reply has its reason, and a permanent refusal is one of the allowlist.
                        if let Step::Reply(r) | Step::Close(r) | Step::StartTls(r) = &step {
                            let answer = mx.answer().unwrap();
                            assert_eq!(answer.code.to_string().as_bytes(), &r[..3], "{answer:?}");
                            assert!(answer.allowed(), "{answer:?} {}", text(r));
                            log.answers.push(answer);
                        }
                        match step {
                            Step::More => {
                                assert!(src.is_empty());
                                break;
                            }
                            Step::Reply(r) => {
                                log.steps.push(text(&r));
                                // A message refused without EndOfData leaves nothing behind.
                                kept.clear();
                            }
                            Step::Close(r) => {
                                log.steps.push(format!("close {}", text(&r)));
                                break 'writes;
                            }
                            Step::StartTls(r) => {
                                log.steps.push(format!("tls {}", text(&r)));
                                mx.tls_established();
                                rest = &[];
                                break;
                            }
                            Step::Body => {
                                assert!((1..=BODY_STEP).contains(&body.len()));
                                assert!(body.len() <= before - src.len() + 1);
                                log.body.extend_from_slice(&body);
                                kept.append(&mut body);
                                if log.steps.last().is_none_or(|s| s != "body") {
                                    log.steps.push("body".into());
                                }
                                if self.fail == Fail::AtBody {
                                    mx.fail_body(Reason::SpoolBytesNet);
                                }
                            }
                            step => panic!("{step:?}"),
                        }
                    }
                }
            }
            log
        }
    }
    /// Runs a transcript whole, byte by byte, and cut at every place, and expects the same steps each time.
    fn check(name: &str, shell: &Shell, writes: &[&str], expected: &[&str]) -> Log {
        let writes: Vec<&[u8]> = writes.iter().map(|w| w.as_bytes()).collect();
        let log = shell.run(&writes, |_| usize::MAX);
        assert_eq!(log.steps, expected, "{name}");
        let same = |got: &Log, how: &str| {
            assert_eq!(
                (&got.steps, &got.messages),
                (&log.steps, &log.messages),
                "{name}, {how}"
            );
        };
        same(&shell.run(&writes, |_| 1), "byte by byte");
        let len: usize = writes.iter().map(|w| w.len()).sum();
        // Long scripts are cut at about 300 places.
        for cut in (1..len).step_by(len / 300 + 1) {
            same(
                &shell.run(&writes, |n| if n == 0 { cut } else { usize::MAX }),
                &format!("cut at {cut}"),
            );
        }
        log
    }
    fn after<'a>(first: &[&'a str], rest: &[&'a str]) -> Vec<&'a str> {
        [first, rest].concat()
    }

    #[test]
    fn transcripts() {
        let plain = Shell::default();
        let tls = Shell {
            tls_offered: true,
            ..plain.clone()
        };
        let cases: &[(&str, &[&str], &[&str])] = &[
            (
                "one recipient, HELO",
                &[
                    "HELO c.test\r\nMAIL FROM:<s@c.test>\r\nRCPT TO:<A@D.test>\r\nDATA\r\nhi\r\n.\r\nQUIT\r\n",
                ],
                &[
                    "250 mx.test",
                    FROM,
                    "rcpt a@d.test",
                    RCPT,
                    "data",
                    GO,
                    "body",
                    "end 4",
                    SENT,
                    BYE,
                ],
            ),
            (
                "several recipients, pipelined in one write",
                &[
                    "EHLO c.test\r\nMAIL FROM:<s@c.test> SIZE=10 BODY=8BITMIME\r\nRCPT TO:<a@d.test>\r\nRCPT TO:<b@d.test>\r\nDATA\r\n",
                    "hi\r\n.\r\nQUIT\r\n",
                ],
                &[
                    EHLO,
                    FROM,
                    "rcpt a@d.test",
                    RCPT,
                    "rcpt b@d.test",
                    RCPT,
                    "data",
                    GO,
                    "body",
                    "end 4",
                    SENT,
                    BYE,
                ],
            ),
            (
                "commands are case-insensitive and allow a space after the colon",
                &[
                    "ehlo c.test\r\nmail from: <s@c.test> body=7bit\r\nrcpt to: <a@d.test> \r\nnoop \r\nquit\r\n",
                ],
                &[EHLO, FROM, "rcpt a@d.test", RCPT, OK, BYE],
            ),
            (
                "an empty message, the null sender, then a second message",
                &[
                    "EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<a@d.test>\r\nDATA\r\n.\r\nMAIL FROM:<s@c.test>\r\nRCPT TO:<b@d.test>\r\nDATA\r\n",
                    "x\r\n.\r\n",
                ],
                &[
                    EHLO,
                    FROM,
                    "rcpt a@d.test",
                    RCPT,
                    "data",
                    GO,
                    "end 0",
                    SENT,
                    FROM,
                    "rcpt b@d.test",
                    RCPT,
                    "data",
                    GO,
                    "body",
                    "end 3",
                    SENT,
                ],
            ),
            (
                "RSET in every state",
                &[
                    "RSET\r\nEHLO c\r\nRSET\r\nMAIL FROM:<s@c.test>\r\nRSET\r\nRCPT TO:<a@d.test>\r\nMAIL FROM:<s@c.test>\r\nRCPT TO:<a@d.test>\r\nRSET\r\nDATA\r\nMAIL FROM:<>\r\n",
                ],
                &[
                    OK,
                    EHLO,
                    OK,
                    FROM,
                    OK,
                    NO_MAIL,
                    FROM,
                    "rcpt a@d.test",
                    RCPT,
                    OK,
                    NO_RCPT,
                    FROM,
                ],
            ),
            (
                "EHLO again ends the transaction",
                &["EHLO c\r\nMAIL FROM:<s@c.test>\r\nRCPT TO:<a@d.test>\r\nEHLO c\r\nDATA\r\n"],
                &[EHLO, FROM, "rcpt a@d.test", RCPT, EHLO, NO_RCPT],
            ),
            (
                "commands before HELO, and HELO without a name",
                &[
                    "NOOP\r\nMAIL FROM:<s@c.test>\r\nRCPT TO:<a@d.test>\r\nDATA\r\nEHLO\r\nHELO \r\nMAIL FROM:<>\r\n",
                ],
                &[OK, NO_EHLO, NO_MAIL, NO_RCPT, SYNTAX, SYNTAX, NO_EHLO],
            ),
            (
                "MAIL twice, RCPT before MAIL, DATA without recipients",
                &[
                    "EHLO c\r\nRCPT TO:<a@d.test>\r\nMAIL FROM:<s@c.test>\r\nMAIL FROM:<t@c.test>\r\nDATA\r\n",
                ],
                &[EHLO, NO_MAIL, FROM, OPEN, NO_RCPT],
            ),
            (
                "SIZE declared",
                &[
                    "EHLO c\r\nMAIL FROM:<> SIZE=1001\r\nMAIL FROM:<> SIZE=99999999999999999999999\r\nMAIL FROM:<> SIZE=1000\r\n",
                ],
                &[
                    EHLO,
                    "552 5.3.4 Message too large",
                    "552 5.3.4 Message too large",
                    FROM,
                ],
            ),
            (
                "MAIL parameters",
                &[
                    "EHLO c\r\nMAIL FROM:<> SIZE=-1\r\nMAIL FROM:<> SIZE\r\nMAIL FROM:<> BODY=BINARYMIME\r\nMAIL FROM:<> SMTPUTF8\r\nMAIL FROM:<> AUTH=<>\r\nMAIL FROM:<> RET=FULL\r\nMAIL FROM:<>x\r\n",
                ],
                &[EHLO, PARAM, PARAM, PARAM, PARAM, PARAM, PARAM, SYNTAX],
            ),
            (
                "MAIL syntax",
                &[
                    "EHLO c\r\nMAIL\r\nMAIL TO:<s@c.test>\r\nMAIL FROM:s@c.test\r\nMAIL FROM:<s@c.test\r\nMAIL FROM:<s>\r\nMAIL FROM:<\u{fc}@c.test>\r\n",
                ],
                &[
                    EHLO,
                    SYNTAX,
                    SYNTAX,
                    SYNTAX,
                    SYNTAX,
                    "553 5.1.7 Invalid sender address",
                    "553 5.1.7 Invalid sender address",
                ],
            ),
            (
                "RCPT syntax",
                &[
                    "EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<>\r\nRCPT TO:<a>\r\nRCPT TO:<@d.test>\r\nRCPT TO:<a@>\r\nRCPT TO:<a@b@d.test>\r\nRCPT TO:<\u{fc}@d.test>\r\nRCPT TO:<a b@d.test>\r\nRCPT TO:<a@d test>\r\nRCPT TO:<a@d.test> NOTIFY=NEVER\r\nRCPT\r\nRCPT TO:a@d.test\r\nRCPT TO:<\"a>b \\\" c\"@d.test>\r\n",
                ],
                &[
                    EHLO,
                    FROM,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    PARAM,
                    SYNTAX,
                    SYNTAX,
                    "rcpt \"a>b \\\" c\"@d.test",
                    RCPT,
                ],
            ),
            (
                "accepted, unclaimed and temporary recipients",
                &[
                    "EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<a@d.test>\r\nRCPT TO:<b@none.test>\r\nRCPT TO:<c@later.test>\r\nRCPT TO:<d@d.test>\r\nRCPT TO:<e@none.test>\r\nDATA\r\n.\r\n",
                ],
                &[
                    EHLO,
                    FROM,
                    "rcpt a@d.test",
                    RCPT,
                    "rcpt b@none.test",
                    UNCLAIMED,
                    "rcpt c@later.test",
                    RCPT_LATER,
                    "rcpt d@d.test",
                    RCPT,
                    "rcpt e@none.test",
                    UNCLAIMED,
                    "data",
                    GO,
                    "end 0",
                    SENT,
                ],
            ),
            (
                "only refused recipients",
                &[
                    "EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<b@none.test>\r\nRCPT TO:<c@later.test>\r\nDATA\r\n",
                ],
                &[
                    EHLO,
                    FROM,
                    "rcpt b@none.test",
                    UNCLAIMED,
                    "rcpt c@later.test",
                    RCPT_LATER,
                    NO_RCPT,
                ],
            ),
            (
                "the third unclaimed recipient of the connection, across transactions",
                &[
                    "EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<a@none.test>\r\nRSET\r\nMAIL FROM:<>\r\nRCPT TO:<b@none.test>\r\nRCPT TO:<c@none.test>\r\nNOOP\r\n",
                ],
                &[
                    EHLO,
                    FROM,
                    "rcpt a@none.test",
                    UNCLAIMED,
                    OK,
                    FROM,
                    "rcpt b@none.test",
                    UNCLAIMED,
                    "rcpt c@none.test",
                    "close 421 4.7.0 Too many unknown recipients",
                ],
            ),
            (
                "AUTH, VRFY and the commands not offered",
                &[
                    "EHLO c\r\nAUTH PLAIN AAAA\r\nVRFY a@d.test\r\nEXPN list\r\nHELP\r\nBDAT 3 LAST\r\nTURN\r\nBOGUS\r\n",
                ],
                &[
                    EHLO,
                    UNSUPPORTED,
                    "252 2.5.2 Send the message to find out",
                    UNSUPPORTED,
                    UNSUPPORTED,
                    UNSUPPORTED,
                    UNSUPPORTED,
                    SYNTAX,
                ],
            ),
            (
                "arguments where there are none, empty lines, control characters",
                &[
                    "EHLO c\r\nRSET x\r\nQUIT x\r\nDATA x\r\nSTARTTLS x\r\n\r\n NOOP\r\nNOOP\r\r\nNOOP \0\r\nNOOP x y\r\n",
                ],
                &[
                    EHLO, SYNTAX, SYNTAX, SYNTAX, SYNTAX, SYNTAX, SYNTAX, SYNTAX, SYNTAX, OK,
                ],
            ),
            (
                "bare-LF command lines",
                &["EHLO c\nEHLO c\r\nMAIL FROM:<>\nMAIL FROM:<>\r\nNOOP\rNOOP\nNOOP\r\n\n"],
                &[LF, EHLO, LF, FROM, LF, OK, LF],
            ),
            (
                "ten commands refused",
                &[
                    "EHLO c\r\nX\r\nX\r\nAUTH\r\nDATA\r\nX\nNOOP\r\nX\r\nRSET\r\nX\r\nX\r\nX\r\nX\r\nNOOP\r\n",
                ],
                &[
                    EHLO,
                    SYNTAX,
                    SYNTAX,
                    UNSUPPORTED,
                    NO_RCPT,
                    LF,
                    OK,
                    SYNTAX,
                    OK,
                    SYNTAX,
                    SYNTAX,
                    SYNTAX,
                    "close 421 4.7.0 Too many errors",
                ],
            ),
            (
                "quoted local parts",
                &[
                    "EHLO c\r\nMAIL FROM:<\"a@b\"@example.com> SIZE=1\r\nRCPT TO:<\"a@b>\\\\c\"@d.test>\r\nRCPT TO:<\"\"@d.test>\r\nRCPT TO:<\"a\\\\\"@d.test>\r\nRCPT TO:<\"a\" b@d.test>\r\nRCPT TO:<\"a\"b\"@d.test>\r\nRCPT TO:<\"a\"@b@d.test>\r\nRCPT TO:<\"a\"@\"b\"@d.test>\r\nRCPT TO:<\"a\"@\"b>\r\nRCPT TO:<a\"b@d.test>\r\nRCPT TO:<a\"b>c\"@d.test>\r\nRCPT TO:<\"a@d.test>\r\nRCPT TO:<\"a\\\"@d.test>\r\nRCPT TO:<\">\r\n",
                ],
                &[
                    EHLO,
                    FROM,
                    "rcpt \"a@b>\\\\c\"@d.test",
                    RCPT,
                    "rcpt \"\"@d.test",
                    RCPT,
                    "rcpt \"a\\\\\"@d.test",
                    RCPT,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    SYNTAX,
                    SYNTAX,
                    SYNTAX,
                    SYNTAX,
                ],
            ),
            (
                "a source route is ignored",
                &[
                    "EHLO c\r\nMAIL FROM:<@relay.example:>\r\nMAIL FROM:<@relay.example:user@host> SIZE=1\r\nRCPT TO:<@a.test,@b.test:U@d.test>\r\nRCPT TO:<@[IPv6:::1]:u@d.test>\r\nRCPT TO:<@a.test:\"x>y\"@d.test>\r\nRCPT TO:<@:u@d.test>\r\nRCPT TO:<@a.test,b.test:u@d.test>\r\nRCPT TO:<@a.test:@b.test:u@d.test>\r\nRCPT TO:<@a@b:u@d.test>\r\nRCPT TO:<@a.test:>\r\n",
                ],
                &[
                    EHLO,
                    "553 5.1.7 Invalid sender address",
                    FROM,
                    "rcpt u@d.test",
                    RCPT,
                    "rcpt u@d.test",
                    RCPT,
                    "rcpt \"x>y\"@d.test",
                    RCPT,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                    RCPT_BAD,
                ],
            ),
            (
                "a close drops what came with it",
                &["EHLO c\r\nQUIT\r\nMAIL FROM:<>\r\nNOOP\r\n"],
                &[EHLO, BYE],
            ),
            (
                "STARTTLS when it is not offered",
                &["STARTTLS\r\nEHLO c\r\nSTARTTLS\r\nMAIL FROM:<>\r\n"],
                &[NO_TLS, EHLO, NO_TLS, FROM],
            ),
        ];
        for (name, writes, expected) in cases {
            check(name, &plain, writes, expected);
        }
        // RCPT and DATA pipelined behind a refused MAIL don't count as errors, up to the next MAIL, RSET, HELO or EHLO.
        let followers = format!("{}DATA\r\n", "RCPT TO:<a@d.test>\r\n".repeat(15));
        let refused = after(&[NO_MAIL; 15], &[NO_RCPT]);
        for (mail, reply) in [
            ("MAIL FROM:<> SIZE=1001\r\n", TOO_LARGE),
            ("MAIL FROM:<s>\r\n", "553 5.1.7 Invalid sender address"),
            ("MAIL FROM:<> RET=FULL\r\n", PARAM),
            ("MAIL FROM:s@c.test\r\n", SYNTAX),
            ("MAIL FROM:<s\t@c.test>\r\n", SYNTAX),
        ] {
            check(
                "behind a refused MAIL",
                &plain,
                &[&format!(
                    "EHLO c\r\n{mail}{followers}{mail}{followers}NOOP\r\n"
                )],
                &[&[EHLO, reply], &refused[..], &[reply], &refused[..], &[OK]].concat(),
            );
            let close = "close 421 4.7.0 Too many errors";
            for (next, answer) in [
                ("RSET\r\n", Some(OK)),
                ("HELO c\r\n", Some("250 mx.test")),
                ("EHLO c\r\n", Some(EHLO)),
                ("MAIL FROM:<>\r\nRSET\r\n", None),
            ] {
                let answer = answer.map_or(vec![FROM, OK], |a| vec![a]);
                check(
                    "counting resumes",
                    &plain,
                    &[&format!("EHLO c\r\n{mail}{followers}{next}{followers}")],
                    &[
                        &[EHLO, reply],
                        &refused[..],
                        &answer,
                        // The MAIL itself counts when it was answered 500.
                        &refused[..if reply == SYNTAX { 8 } else { 9 }],
                        &[close],
                    ]
                    .concat(),
                );
            }
        }
        check(
            "behind a MAIL before EHLO, and a second MAIL",
            &plain,
            &[&format!(
                "MAIL FROM:<>\r\n{followers}EHLO c\r\nMAIL FROM:<>\r\nMAIL FROM:<>\r\n{}NOOP\r\n",
                "DATA\r\n".repeat(15)
            )],
            &[
                &[NO_EHLO],
                &refused[..],
                &[EHLO, FROM, OPEN],
                &[NO_RCPT; 15],
                &[OK],
            ]
            .concat(),
        );
        check(
            "a command that can't be read still counts behind a refused MAIL",
            &plain,
            &[&format!(
                "EHLO c\r\nMAIL FROM:<s>\r\n{}",
                "DATA x\r\n".repeat(11)
            )],
            &[
                &[EHLO, "553 5.1.7 Invalid sender address"],
                &[SYNTAX; 9][..],
                &["close 421 4.7.0 Too many errors"],
            ]
            .concat(),
        );
        // Every command counts, whatever its reply; message bytes don't.
        check(
            "1,000 commands",
            &plain,
            &[&format!(
                "{START}{}.\r\n{}QUIT\r\n",
                "NOOP\r\n".repeat(3),
                "VRFY x\r\n".repeat(996)
            )],
            &[
                STARTED,
                &["body", "end 18", SENT],
                &["252 2.5.2 Send the message to find out"; 996][..],
                &["close 421 4.7.0 Too many commands"],
            ]
            .concat(),
        );
        check(
            "the thousandth command",
            &plain,
            &[&format!("{}QUIT\r\nNOOP\r\n", "NOOP\r\n".repeat(999))],
            &[&[OK; 999][..], &[BYE]].concat(),
        );
        check(
            "STARTTLS starts over, drops what came with it, and is not offered twice",
            &tls,
            &[
                "EHLO c\r\nMAIL FROM:<s@c.test>\r\nRCPT TO:<a@d.test>\r\nSTARTTLS\r\nMAIL FROM:<x@c.test>\r\nNO",
                "RCPT TO:<a@d.test>\r\nDATA\r\nMAIL FROM:<>\r\nEHLO c\r\nSTARTTLS\r\nMAIL FROM:<>\r\n",
            ],
            &[
                EHLO_TLS,
                FROM,
                "rcpt a@d.test",
                RCPT,
                "tls 220 2.0.0 Ready to start TLS",
                NO_MAIL,
                NO_RCPT,
                NO_EHLO,
                EHLO,
                NO_TLS,
                FROM,
            ],
        );
        check(
            "implicit TLS",
            &Shell {
                tls_active: true,
                ..tls.clone()
            },
            &["EHLO c\r\nSTARTTLS\r\n"],
            &[EHLO, NO_TLS],
        );
        check(
            "counts outlive the handshake",
            &tls,
            &[
                "EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<a@none.test>\r\nRCPT TO:<b@none.test>\r\nSTARTTLS\r\n",
                "EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<c@none.test>\r\n",
            ],
            &[
                EHLO_TLS,
                FROM,
                "rcpt a@none.test",
                UNCLAIMED,
                "rcpt b@none.test",
                UNCLAIMED,
                "tls 220 2.0.0 Ready to start TLS",
                EHLO,
                FROM,
                "rcpt c@none.test",
                "close 421 4.7.0 Too many unknown recipients",
            ],
        );
        check(
            "busy at DATA, then more commands",
            &Shell {
                data: vec![
                    DataDecision::Busy(Reason::SpoolBytesGlobal),
                    DataDecision::Busy(Reason::UploadIp),
                ],
                ..plain.clone()
            },
            &[&format!("{START}DATA\r\nNOOP\r\nDATA\r\nx\r\n.\r\n")],
            &after(
                &STARTED[..5],
                &[
                    "452 4.3.1 Busy, try again later",
                    "data",
                    "452 4.3.1 Busy, try again later",
                    OK,
                    "data",
                    GO,
                    "body",
                    "end 3",
                    SENT,
                ],
            ),
        );
        check(
            "every outcome",
            &Shell {
                outcomes: vec![
                    Outcome::Temporary(Reason::CommitZero),
                    Outcome::Virus,
                    Outcome::Refused(Reason::BuiltinSpam),
                    Outcome::Accepted("mx-2".into()),
                ],
                ..plain.clone()
            },
            &[&format!("{START}.\r\n").repeat(4)],
            &[
                STARTED,
                &["end 0", LATER],
                STARTED,
                &["end 0", "550 5.7.1 Message refused: it contains a virus"],
                STARTED,
                &["end 0", "550 5.7.1 Message refused"],
                STARTED,
                &["end 0", "250 2.0.0 Ok: mx-2"],
            ]
            .concat(),
        );
        check(
            "a body the shell could not keep",
            &Shell {
                fail: Fail::AtBody,
                ..plain.clone()
            },
            &[&format!("{START}one\r\ntwo\r\n.\r\nDATA\r\n")],
            &after(STARTED, &["body", LATER, NO_RCPT]),
        );
    }
    #[test]
    fn size_is_counted_on_decoded_bytes_and_enforced_at_the_end() {
        let shell = Shell::default();
        let line = format!("{}\r\n", "a".repeat(498));
        // The removed dot doesn't count: exactly the limit.
        let log = check(
            "at the limit",
            &shell,
            &[&format!("{START}{line}.{line}.\r\n")],
            &after(STARTED, &["body", "end 1000", SENT]),
        );
        assert_eq!(log.messages[0], format!("{line}{line}").into_bytes());
        for over in ["b\r\n", "\r\n", "..\r\n", "b\r\n.b\r\n\n.\n"] {
            let log = check(
                "over the limit",
                &shell,
                &[&format!("{START}{line}{line}{over}\r\n.\r\nDATA\r\n")],
                &after(STARTED, &["body", TOO_LARGE, NO_RCPT]),
            );
            assert!(log.messages.is_empty());
        }
        check(
            "not kept, and over the limit",
            &Shell {
                fail: Fail::AtBody,
                ..shell.clone()
            },
            &[&format!("{START}{line}{line}x\r\n.\r\n")],
            &after(STARTED, &["body", TOO_LARGE]),
        );
        // Exactly 8 MiB over is still read to its end; a byte more closes.
        for (extra, last) in [(0, TOO_LARGE), (1, "close 552 5.3.4 Message too large")] {
            for fail in [Fail::Never, Fail::AtBody] {
                let shell = Shell {
                    fail,
                    ..shell.clone()
                };
                let body = vec![b'a'; 1000 + (8 << 20) - 2 + extra];
                let writes: &[&[u8]] = &[START.as_bytes(), &body, b"\r\n.\r\n"];
                for size in [usize::MAX, 70_001, 4096] {
                    let log = shell.run(writes, |_| size);
                    assert_eq!(log.steps, after(STARTED, &["body", last]));
                }
            }
        }
    }
    #[test]
    fn a_transaction_takes_100_recipients() {
        let mut script = "EHLO c\r\nMAIL FROM:<>\r\n".to_owned();
        let mut expected = vec![EHLO.to_owned(), FROM.into()];
        for i in 0..100 {
            script += &format!("RCPT TO:<r{i}@d.test>\r\n");
            expected.extend([format!("rcpt r{i}@d.test"), RCPT.into()]);
        }
        script +=
            "RCPT TO:<late@d.test>\r\nDATA\r\nx\r\n.\r\nMAIL FROM:<>\r\nRCPT TO:<late@d.test>\r\n";
        expected.extend(
            [
                "452 4.5.3 Too many recipients",
                "data",
                GO,
                "body",
                "end 3",
                SENT,
                FROM,
                "rcpt late@d.test",
                RCPT,
            ]
            .map(String::from),
        );
        let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
        check(
            "100 and 101 recipients",
            &Shell::default(),
            &[&script],
            &expected,
        );
    }
    #[test]
    fn addresses_and_lines_have_limits() {
        let shell = Shell::default();
        let host = "d.test";
        let local = "a".repeat(254 - host.len() - 1);
        check(
            "address length",
            &shell,
            &[&format!(
                "EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<{local}@{host}>\r\nRCPT TO:<a{local}@{host}>\r\n"
            )],
            &[EHLO, FROM, &format!("rcpt {local}@{host}"), RCPT, RCPT_BAD],
        );
        let name = "c".repeat(255);
        check(
            "HELO length",
            &shell,
            &[&format!("EHLO {name}c\r\nEHLO {name}\r\n")],
            &[SYNTAX, EHLO],
        );
        let noop = |len: usize| format!("NOOP {}\r\n", "x".repeat(len - 7));
        check(
            "line length, with the CRLF",
            &shell,
            &[&format!("{}{}NOOP\r\n", noop(4096), noop(4097))],
            &[OK, LONG, OK],
        );
        check(
            "an over-long line ended by a bare LF is one line",
            &shell,
            &[&format!("{}\nNOOP\r\n", "x".repeat(9000))],
            &[LONG, OK],
        );
        // 64 KiB of one line, its end included.
        let long = |len: usize| "x".repeat(len);
        check(
            "just under the discard limit, twice",
            &shell,
            &[&format!("{0}\r\n{0}\r\nNOOP\r\n", long((64 << 10) - 3))],
            &[LONG, LONG, OK],
        );
        for line in [
            format!("{}\r\nNOOP\r\n", long((64 << 10) - 2)),
            long(64 << 10),
            long(70_000),
        ] {
            check(
                "a line that does not end",
                &shell,
                &[&line],
                &["close 500 5.5.2 Line too long"],
            );
        }
    }
    /// The command buffer never grows past a line, and a message line of any length is not buffered at all.
    #[test]
    fn long_lines_are_not_buffered() {
        let long = vec![b'a'; 8 << 20];
        let shell = Shell {
            limits: Limits {
                max_size: 16 << 20,
                ..limits()
            },
            ..Shell::default()
        };
        let log = shell.run(&[&long[..60_000], b"\r\nNOOP\r\n"], |_| 1000);
        assert_eq!(log.steps, [LONG, OK]);
        assert!(log.line <= 2 * MAX_LINE, "{}", log.line);
        let log = shell.run(&[&long], |_| 1000);
        assert_eq!(log.steps, ["close 500 5.5.2 Line too long"]);
        assert!(log.line <= 2 * MAX_LINE, "{}", log.line);
        let log = shell.run(&[START.as_bytes(), &long, b"\r\n.\r\n"], |n| {
            if n < 2 { usize::MAX } else { 5 }
        });
        assert_eq!(log.messages[0].len(), long.len() + 2);
        assert!(log.line <= 2 * MAX_LINE, "{}", log.line);
    }
    /// Calling a method out of turn closes with a temporary failure and never executes what was sent.
    #[test]
    fn out_of_turn_calls_close() {
        let late: &[u8] = b"421 4.3.0 Try again later\r\n";
        let mx = || Mx::new("mx.test", limits(), false, true);
        let closes = |step| assert_eq!(step, Step::Close(late.to_vec()));
        closes(mx().rcpt(RcptDecision::Accept));
        closes(mx().data(DataDecision::Go));
        closes(mx().finish(Outcome::Virus));
        let mut m = mx();
        let mut src: &[u8] = b"EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<a@d.test>\r\nNOOP\r\n";
        let mut body = vec![];
        while !matches!(m.next(&mut src, &mut body), Step::Rcpt(_)) {}
        closes(m.next(&mut src, &mut body));
        assert_eq!(m.next(&mut src, &mut body), Step::More);
        // Between STARTTLS and the handshake nothing is executed, even if the shell hands it over.
        let mut m = mx();
        let mut src: &[u8] = b"STARTTLS\r\nEHLO c\r\nMAIL FROM:<>\r\n";
        assert!(matches!(m.next(&mut src, &mut body), Step::StartTls(_)));
        assert!(src.is_empty());
        let mut src: &[u8] = b"EHLO c\r\nMAIL FROM:<>\r\n";
        assert_eq!(m.next(&mut src, &mut body), Step::More);
        m.tls_established();
        assert_eq!((m.helo(), src), ("", &b""[..]));
        // A close answered by rcpt(), which has no source to empty: what follows is ignored.
        let mut m = Mx::new(
            "mx.test",
            Limits {
                max_unclaimed: 1,
                ..limits()
            },
            false,
            true,
        );
        let mut src: &[u8] = b"EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<a@d.test>\r\nNOOP\r\n";
        while !matches!(m.next(&mut src, &mut body), Step::Rcpt(_)) {}
        assert!(matches!(
            m.rcpt(RcptDecision::Unclaimed(Reason::Unclaimed)),
            Step::Close(_)
        ));
        assert_eq!((m.next(&mut src, &mut body), src), (Step::More, &b""[..]));
        // No handshake is due: the transaction goes on, and a closed session stays closed.
        m.tls_established();
        let mut src: &[u8] = b"NOOP\r\n";
        assert_eq!(m.next(&mut src, &mut body), Step::More);
        let mut m = mx();
        let mut src: &[u8] = b"EHLO c\r\nMAIL FROM:<@r.test:s@c.test>\r\n";
        while m.next(&mut src, &mut body) != Step::More {}
        m.tls_established();
        assert_eq!((m.helo(), m.mail_from()), ("c", "s@c.test"));
        let mut src: &[u8] = b"EHLO c\r\n";
        let Step::Reply(r) = m.next(&mut src, &mut body) else {
            panic!()
        };
        assert!(r.ends_with(b"250 STARTTLS\r\n"));
    }
    /// A STARTTLS with no place for its handshake is answered 454 without counting as an error, and the session goes on
    /// as it was before it.
    #[test]
    fn a_handshake_without_a_place_is_refused_for_now_and_the_session_goes_on() {
        let reply =
            Step::Reply(b"454 4.7.0 TLS not available due to temporary reason\r\n".to_vec());
        let mx = || Mx::new("mx.test", limits(), false, true);
        let mut body = vec![];
        let mut m = mx();
        let mut src: &[u8] =
            b"EHLO c\r\nMAIL FROM:<s@c.test>\r\nRCPT TO:<a@d.test>\r\nSTARTTLS\r\nNOOP\r\n";
        while !matches!(m.next(&mut src, &mut body), Step::Rcpt(_)) {}
        m.rcpt(RcptDecision::Accept);
        assert!(matches!(m.next(&mut src, &mut body), Step::StartTls(_)));
        assert!(src.is_empty());
        assert_eq!(m.tls_busy(Reason::TlsWaitGlobal), reply);
        let answer = m.answer().unwrap();
        assert_eq!(
            (answer.stage, answer.code, answer.reason),
            (Stage::Tls, 454, Reason::TlsWaitGlobal)
        );
        assert!(answer.allowed());
        assert_eq!((m.helo(), m.mail_from()), ("c", "s@c.test"));
        assert_eq!(m.recipients(), &["a@d.test".to_owned()][..]);
        let mut src: &[u8] = b"DATA\r\n";
        assert_eq!(m.next(&mut src, &mut body), Step::Data);
        // Nothing is due, so the handshake neither starts TLS nor ends the session.
        let mut m = mx();
        let mut src: &[u8] = b"STARTTLS\r\n";
        assert!(matches!(m.next(&mut src, &mut body), Step::StartTls(_)));
        assert_eq!(m.tls_busy(Reason::TlsWaitNet), reply);
        m.tls_established();
        let mut src: &[u8] = b"EHLO c\r\n";
        let Step::Reply(r) = m.next(&mut src, &mut body) else {
            panic!()
        };
        assert!(r.ends_with(b"250 STARTTLS\r\n"));
        // More than the ten errors that close a session.
        let mut m = mx();
        let mut src: &[u8] = b"EHLO c\r\n";
        assert!(matches!(m.next(&mut src, &mut body), Step::Reply(_)));
        for _ in 0..12 {
            let mut src: &[u8] = b"STARTTLS\r\n";
            assert!(matches!(m.next(&mut src, &mut body), Step::StartTls(_)));
            assert_eq!(m.tls_busy(Reason::TlsWaitIp), reply);
        }
        let mut src: &[u8] = b"NOOP\r\n";
        let ok = Step::Reply(b"250 2.0.0 Ok\r\n".to_vec());
        assert_eq!(m.next(&mut src, &mut body), ok);
        // Out of turn.
        let late: &[u8] = b"421 4.3.0 Try again later\r\n";
        assert_eq!(mx().tls_busy(Reason::TlsWaitIp), Step::Close(late.to_vec()));
    }
    /// Each refusal and deferral says why, at the stage it was decided.
    #[test]
    fn every_refusal_names_its_reason() {
        use Reason::*;
        use Stage::*;
        let hello = "EHLO c.test\r\n";
        let mail = "EHLO c.test\r\nMAIL FROM:<s@c.test>\r\n";
        let long = format!("{}\r\n", "x".repeat(MAX_LINE));
        let endless = "x".repeat(MAX_DISCARD + MAX_LINE);
        let oversize = format!("{START}{}\r\n.\r\n", "x".repeat(1_100));
        let excess = format!("{START}{}", "x".repeat(1_000 + (8 << 20) + 10));
        let tls = Shell {
            tls_offered: true,
            ..Shell::default()
        };
        let errors = "NOOP\0\r\n".repeat(usize::from(MAX_ERRORS));
        let commands = "NOOP\r\n".repeat(usize::from(MAX_COMMANDS) + 1);
        let unknown = format!("{mail}{}", "RCPT TO:<a@none.test>\r\n".repeat(3));
        let plain = Shell::default();
        let failing = Shell {
            fail: Fail::AtBody,
            ..Shell::default()
        };
        let finished = |outcome: Outcome| Shell {
            outcomes: vec![outcome],
            ..Shell::default()
        };
        let cases: Vec<(Shell, String, (Stage, u16, Reason))> = vec![
            (plain.clone(), long.clone(), (Command, 500, LineLong)),
            (plain.clone(), endless, (Command, 500, LineDiscardLimit)),
            (plain.clone(), "NOOP\n".into(), (Command, 500, LineEnding)),
            (
                plain.clone(),
                "NOOP\0\r\n".into(),
                (Command, 500, SyntaxControl),
            ),
            (
                plain.clone(),
                "HELLO\r\n".into(),
                (Command, 500, SyntaxVerb),
            ),
            (plain.clone(), "EHLO\r\n".into(), (Command, 500, SyntaxHelo)),
            (
                plain.clone(),
                format!("HELO {}\r\n", "h".repeat(256)),
                (Command, 500, SyntaxHelo),
            ),
            (
                plain.clone(),
                "RSET now\r\n".into(),
                (Command, 500, SyntaxArgs),
            ),
            (
                plain.clone(),
                format!("{hello}MAIL FROM:x\r\n"),
                (Mail, 500, SyntaxMail),
            ),
            (
                plain.clone(),
                format!("{mail}RCPT TO:x\r\n"),
                (Rcpt, 500, SyntaxRcpt),
            ),
            (
                plain.clone(),
                "AUTH LOGIN\r\n".into(),
                (Command, 502, UnsupportedCommand),
            ),
            (
                plain.clone(),
                "MAIL FROM:<>\r\n".into(),
                (Mail, 503, NeedHelo),
            ),
            (
                plain.clone(),
                format!("{mail}MAIL FROM:<>\r\n"),
                (Mail, 503, NestedMail),
            ),
            (
                plain.clone(),
                format!("{hello}RCPT TO:<a@d.test>\r\n"),
                (Rcpt, 503, NeedMail),
            ),
            (
                plain.clone(),
                format!("{mail}DATA\r\n"),
                (Data, 503, NeedRcpt),
            ),
            (
                plain.clone(),
                format!("{hello}MAIL FROM:<a b@c>\r\n"),
                (Mail, 553, SenderInvalid),
            ),
            (
                plain.clone(),
                format!("{mail}RCPT TO:<a>\r\n"),
                (Rcpt, 553, RcptInvalid),
            ),
            (
                plain.clone(),
                format!("{hello}MAIL FROM:<> X=1\r\n"),
                (Mail, 555, MailParam),
            ),
            (
                plain.clone(),
                format!("{mail}RCPT TO:<a@d.test> X=1\r\n"),
                (Rcpt, 555, RcptParam),
            ),
            (
                plain.clone(),
                format!("{hello}MAIL FROM:<> SIZE=1001\r\n"),
                (Mail, 552, SizeDeclared),
            ),
            (plain.clone(), oversize, (Body, 552, SizeBody)),
            (plain.clone(), excess, (Body, 552, SizeExcessClose)),
            (
                plain.clone(),
                format!("{mail}RCPT TO:<a@none.test>\r\n"),
                (Rcpt, 550, Unclaimed),
            ),
            (plain.clone(), unknown, (Rcpt, 421, UnknownLimit)),
            (
                plain.clone(),
                format!("{mail}RCPT TO:<a@later.test>\r\n"),
                (Rcpt, 451, LookupTimeout),
            ),
            (
                plain.clone(),
                format!("{mail}RCPT TO:<a@busy.test>\r\nDATA\r\n"),
                (Data, 452, UploadIp),
            ),
            (
                failing.clone(),
                format!("{START}x\r\n.\r\n"),
                (Body, 451, SpoolBytesNet),
            ),
            (
                finished(Outcome::Virus),
                format!("{START}.\r\n"),
                (Eod, 550, OfficialVirus),
            ),
            (
                finished(Outcome::Refused(BuiltinVirus)),
                format!("{START}.\r\n"),
                (Eod, 550, BuiltinVirus),
            ),
            (
                finished(Outcome::Temporary(StoreTimeout)),
                format!("{START}.\r\n"),
                (Eod, 451, StoreTimeout),
            ),
            (plain.clone(), format!("{START}.\r\n"), (Eod, 250, Accepted)),
            (
                plain.clone(),
                "STARTTLS\r\n".into(),
                (Tls, 454, TlsNotOffered),
            ),
            (tls.clone(), "STARTTLS\r\n".into(), (Tls, 220, Ok)),
            (plain.clone(), errors, (Command, 421, ErrorLimit)),
            (plain.clone(), commands, (Command, 421, CommandLimit)),
            (plain.clone(), "QUIT\r\n".into(), (Command, 221, Quit)),
            (plain.clone(), "RSET\r\n".into(), (Command, 250, Reset)),
            (plain.clone(), "VRFY a\r\n".into(), (Command, 252, Vrfy)),
            (
                plain.clone(),
                format!("{hello}{hello}"),
                (Command, 250, Rehello),
            ),
        ];
        let mut permanent = std::collections::HashSet::new();
        for (shell, wire, (stage, code, reason)) in cases {
            let log = shell.run(&[wire.as_bytes()], |_| usize::MAX);
            let last = *log.answers.last().unwrap();
            assert_eq!(
                last,
                Answer {
                    stage,
                    code,
                    reason
                },
                "{}",
                &wire[..wire.len().min(60)]
            );
            if code >= 500 {
                permanent.insert((stage, code, reason));
            }
        }
        // TLS already active, and every permanent refusal the core decides by itself was seen.
        let active = Shell {
            tls_offered: true,
            tls_active: true,
            ..Shell::default()
        };
        let log = active.run(&[b"STARTTLS\r\n"], |_| usize::MAX);
        assert_eq!(log.answers[0].reason, TlsAlreadyActive);
        let shell_decides = [RcptUnrecordable, BuiltinSpam, BuiltinNonrole, BuiltinMixed];
        for (stage, code, reason) in crate::reason::PERMANENT {
            let seen = permanent.contains(&(*stage, *code, *reason));
            assert!(seen || shell_decides.contains(reason), "{reason:?}");
        }
    }
    /// A shell that doesn't take the bytes of a Body can't go on: the vector never grows past one Body step.
    #[test]
    fn a_body_not_taken_closes() {
        let closed = Step::Close(b"421 4.3.0 Try again later\r\n".to_vec());
        let mut mx = Mx::new(
            "mx.test",
            Limits {
                max_size: 1 << 20,
                ..limits()
            },
            false,
            true,
        );
        let wire = [START.as_bytes(), &[b'a'; 131_072]].concat();
        let (mut src, mut body) = (&wire[..], vec![]);
        loop {
            match mx.next(&mut src, &mut body) {
                Step::Rcpt(_) => drop(mx.rcpt(RcptDecision::Accept)),
                Step::Data => drop(mx.data(DataDecision::Go)),
                Step::Body => break,
                _ => (),
            }
        }
        assert_eq!((body.len(), src.len()), (BODY_STEP, 131_072 - BODY_STEP));
        assert_eq!(mx.next(&mut src, &mut body), closed);
        assert_eq!((body.len(), src.len()), (BODY_STEP, 0));
        // A closed session, and one waiting for its handshake, still ignore what they are given.
        let mut src: &[u8] = b"NOOP\r\n";
        assert_eq!((mx.next(&mut src, &mut body), src), (Step::More, &b""[..]));
        let mut mx = Mx::new("mx.test", limits(), false, true);
        let mut src: &[u8] = b"STARTTLS\r\n";
        assert!(matches!(mx.next(&mut src, &mut vec![]), Step::StartTls(_)));
        let mut src: &[u8] = b"NOOP\r\n";
        assert_eq!((mx.next(&mut src, &mut body), src), (Step::More, &b""[..]));
        // The same between messages: no command runs.
        mx.tls_established();
        let mut src: &[u8] = b"NOOP\r\n";
        assert_eq!((mx.next(&mut src, &mut body), src), (closed, &b""[..]));
    }
    #[test]
    fn helo_names_are_kept_as_ascii() {
        for (name, kept) in [
            (&b"c.test"[..], "c.test".to_owned()),
            (b" my host ", "my host".into()),
            ("b\u{fc}ro".as_bytes(), "b??ro".into()),
            (&[0xff; 255], "?".repeat(255)),
        ] {
            for verb in [b"HELO ", b"EHLO "] {
                let mut mx = Mx::new("mx.test", limits(), false, false);
                let line = [verb, name, b"\r\n"].concat();
                assert!(matches!(
                    mx.next(&mut &line[..], &mut vec![]),
                    Step::Reply(_)
                ));
                assert_eq!(mx.helo(), kept);
            }
        }
    }

    /// The message a whole DATA stream holds and what follows it, found without the decoder: the first .CRLF at the very
    /// start or right after CRLF ends it, and then a dot at the start of any line goes.
    fn reference(wire: &[u8]) -> Option<(Vec<u8>, &[u8])> {
        let (raw, rest) = if let Some(rest) = wire.strip_prefix(b".\r\n") {
            (&wire[..0], rest)
        } else {
            let n = wire.windows(5).position(|w| w == b"\r\n.\r\n")?;
            (&wire[..n + 2], &wire[n + 5..])
        };
        let mut message = vec![];
        for (i, &b) in raw.iter().enumerate() {
            if b != b'.' || !(i == 0 || raw[..i].ends_with(b"\r\n")) {
                message.push(b);
            }
        }
        Some((message, rest))
    }
    fn stuffed(message: &[u8]) -> Vec<u8> {
        let mut wire = vec![];
        for (i, &b) in message.iter().enumerate() {
            if b == b'.' && (i == 0 || message[..i].ends_with(b"\r\n")) {
                wire.push(b'.');
            }
            wire.push(b);
        }
        wire.extend(b".\r\n");
        wire
    }

    /// A dot beside any mix of bare CRs and LFs, followed by a second envelope, is one message: the sequence and the
    /// envelope are body text, and no command in it is executed. At every place the stream can be cut.
    #[test]
    fn only_crlf_dot_crlf_ends_a_message() {
        const ENVELOPE: &str = "MAIL FROM:<x@y>\r\nRCPT TO:<z@w>\r\nDATA\r\nsecond\r\n";
        let forms = [
            "\n.\n",
            "\r.\r",
            "\n.\r\n",
            "\r\n.\n",
            "\r\n.\r",
            "\r.\r\n",
            "\n.\r",
            "\r.\n",
            // Mixed forms.
            "\n\n.\n\n",
            "\r\r.\r\r",
            "\n\r.\r\n",
            "\n\r.\n\r",
            "\r\r\n.\r\r\n",
            "\r\n.\r\r\n",
            "\r\n.\n\r\n",
            "\r\n.\r.\r\n",
            "\r\n.\n.\r\n",
            "\r\n..\r\n",
            "\r\n.\0\r\n",
            "\r\n. \r\n",
            "\r\n\0.\r\n",
            "\r\n .\r\n",
            "\n.\r\n\n.\r\n",
            "\r.\r\n\r.\r\n",
        ];
        for form in forms {
            for start in ["first", "first\r\n", ""] {
                let sent = format!("{start}{form}{ENVELOPE}");
                let wire = format!("{sent}.\r\n");
                // With no dot at the start of a CRLF line the bytes are kept exactly; otherwise that one dot is removed.
                let at = if sent.starts_with('.') {
                    Some(0)
                } else {
                    sent.find("\r\n.").map(|n| n + 2)
                };
                let mut expected = sent.clone();
                if let Some(at) = at {
                    expected.remove(at);
                }
                assert!(expected.ends_with(ENVELOPE));
                assert_eq!(
                    reference(wire.as_bytes()),
                    Some((expected.clone().into_bytes(), &b""[..]))
                );
                let end = format!("end {}", expected.len());
                let script = format!("{START}{wire}NOOP\r\n");
                let steps = after(STARTED, &["body", &end, SENT, OK]);
                let log = check(
                    &format!("{start}{form:?}"),
                    &Shell::default(),
                    &[&script],
                    &steps,
                );
                assert_eq!(log.messages, [expected.into_bytes()]);
                for cut in 1..script.len() {
                    let cut = Shell::default().run(&[script.as_bytes()], |n| {
                        if n == 0 { cut } else { usize::MAX }
                    });
                    assert_eq!((&cut.steps, &cut.messages), (&log.steps, &log.messages));
                }
                // The same with the body at max_size when the form begins, past it, and not kept: still one end.
                let room = start.len() as u64;
                for (max_size, fail, last) in [
                    (room, Fail::Never, TOO_LARGE),
                    (room.saturating_sub(1), Fail::Never, TOO_LARGE),
                    (room, Fail::AtGo, TOO_LARGE),
                    (1000, Fail::AtGo, LATER),
                    (1000, Fail::AtBody, LATER),
                ] {
                    let shell = Shell {
                        limits: Limits {
                            max_size,
                            ..limits()
                        },
                        fail,
                        ..Shell::default()
                    };
                    let mut steps = started(max_size);
                    if fail != Fail::AtGo && max_size > 0 {
                        steps.push("body".into());
                    }
                    steps.extend([last.to_owned(), OK.into()]);
                    for cut in 1..script.len() {
                        let cut =
                            shell.run(
                                &[script.as_bytes()],
                                |n| {
                                    if n == 0 { cut } else { usize::MAX }
                                },
                            );
                        assert_eq!(cut.steps, steps, "{start}{form:?}");
                        assert!(cut.messages.is_empty());
                    }
                    assert_eq!(shell.run(&[script.as_bytes()], |_| 1).steps, steps);
                }
            }
        }
    }
    /// STARTED with another SIZE.
    fn started(max_size: u64) -> Vec<String> {
        STARTED
            .iter()
            .map(|s| s.replace("SIZE 1000", &format!("SIZE {max_size}")))
            .collect()
    }
    /// The steps of these commands on a connection that has only said EHLO, as after a message.
    fn fresh(shell: &Shell, commands: &[u8]) -> Vec<String> {
        let log = shell.run(&[b"EHLO c\r\n", commands], |_| usize::MAX);
        log.steps[1..].to_vec()
    }
    /// Pieces of a script that always mean the same, with the replies each of their commands may get, in order.
    fn pieces() -> Vec<(String, Vec<Vec<&'static str>>)> {
        let one = |line: &str, replies: &[&'static str]| (line.to_owned(), vec![replies.to_vec()]);
        let sequence = "503 5.5.1 ";
        vec![
            one("EHLO c\r\n", &["250-mx.test|"]),
            one("HELO c\r\n", &["250 mx.test"]),
            one("MAIL FROM:<s@c.test>\r\n", &[FROM, sequence]),
            one("MAIL FROM:<> SIZE=9999\r\n", &[TOO_LARGE, sequence]),
            one("MAIL FROM:<s>\r\n", &["553 5.1.7 ", sequence]),
            one("RCPT TO:<a@busy.test>\r\n", &[RCPT, NO_MAIL]),
            one("RCPT TO:<c@later.test>\r\n", &[RCPT_LATER, NO_MAIL]),
            one("RCPT TO:<>\r\n", &[RCPT_BAD, NO_MAIL]),
            one("DATA\r\n", &["452 4.3.1 ", NO_RCPT]),
            one("RSET\r\n", &[OK]),
            one("NOOP\r\n", &[OK]),
            one("VRFY x\r\n", &["252 2.5.2 "]),
            one("STARTTLS\r\n", &[NO_TLS]),
            one("AUTH\r\n", &[UNSUPPORTED]),
            one("BOGUS\r\n", &[SYNTAX]),
            one("NOOP\n", &[LF]),
            one(&format!("{}\r\n", "x".repeat(5000)), &[LONG]),
            (
                format!("{START}MAIL FROM:<>\r\n.\r\n"),
                vec![
                    vec!["250-mx.test|"],
                    vec![FROM],
                    vec![RCPT],
                    vec![GO],
                    vec![SENT],
                ],
            ),
        ]
    }

    /// Bytes that are often the ones the decoder looks at.
    fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
        let byte = prop_oneof![
            3 => Just(b'.'), 3 => Just(b'\r'), 3 => Just(b'\n'), 2 => Just(b'a'), 1 => any::<u8>()
        ];
        prop::collection::vec(byte, 0..max)
    }
    /// Commands, good and bad, and noise between them.
    fn script() -> impl Strategy<Value = Vec<u8>> {
        let part = prop_oneof![
            prop::sample::select(vec![
                "EHLO c\r\n",
                "HELO c\r\n",
                "MAIL FROM:<s@c.test>\r\n",
                "MAIL FROM:<>\r\n",
                "RCPT TO:<a@d.test>\r\n",
                "RCPT TO:<b@none.test>\r\n",
                "RCPT TO:<c@later.test>\r\n",
                "DATA\r\n",
                "RSET\r\n",
                "NOOP\r\n",
                "VRFY x\r\n",
                "STARTTLS\r\n",
                "AUTH\r\n",
                "NOOP\n",
                ".\r\n",
                "\r\n.\r\n",
                "QUIT\r\n",
                START,
                START,
            ])
            .prop_map(|s| s.as_bytes().to_vec()),
            bytes(40),
        ];
        prop::collection::vec(part, 0..30).prop_map(|parts| parts.concat())
    }
    proptest! {
        #[test]
        fn chunks_do_not_matter(script in script(), sizes in prop::collection::vec(1..40usize, 1..20), max_size in 0..60u64) {
            let shell = Shell { limits: Limits { max_size, ..limits() }, data: vec![DataDecision::Go, DataDecision::Busy(Reason::UploadIp)], ..Shell::default() };
            let whole = shell.run(&[&script], |_| usize::MAX);
            let cut = shell.run(&[&script], |n| sizes[n % sizes.len()]);
            prop_assert_eq!(whole.steps, cut.steps);
            prop_assert_eq!(whole.messages, cut.messages);
            prop_assert_eq!(whole.body, cut.body);
        }
        #[test]
        fn a_sent_message_comes_out_as_it_went_in(x in bytes(300), sizes in prop::collection::vec(1..40usize, 1..20)) {
            let mut message = x;
            if !message.is_empty() && !message.ends_with(b"\r\n") {
                message.extend(b"\r\n");
            }
            let script = [START.as_bytes(), &stuffed(&message), b"NOOP\r\n"].concat();
            let log = Shell::default().run(&[&script], |n| sizes[n % sizes.len()]);
            prop_assert_eq!(log.steps.iter().filter(|s| s.starts_with("end ")).count(), 1);
            prop_assert_eq!(log.steps.last().map(String::as_str), Some(OK));
            prop_assert_eq!(log.messages, vec![message]);
        }
        #[test]
        fn any_bytes_decode_as_the_reference_does(wire in bytes(300), sizes in prop::collection::vec(1..40usize, 1..20)) {
            let shell = Shell::default();
            let script = [START.as_bytes(), &wire].concat();
            let log = shell.run(&[&script], |n| sizes[n % sizes.len()]);
            match reference(&wire) {
                Some((message, rest)) => {
                    prop_assert_eq!(&log.messages[0], &message);
                    prop_assert_eq!(log.left[0], rest.len());
                    let reply = log.steps.iter().position(|s| s == SENT).unwrap();
                    prop_assert_eq!(&log.steps[reply + 1..], &fresh(&shell, rest));
                }
                None => prop_assert!(log.messages.is_empty()),
            }
        }
        /// A message refused as too large is refused at its end, wherever the limit falls, nothing past the limit is kept,
        /// and the commands after it run as on a fresh connection.
        #[test]
        fn the_limit_is_exact(wire in bytes(120), max_size in 0..60u64, sizes in prop::collection::vec(1..40usize, 1..20)) {
            let shell = Shell { limits: Limits { max_size, ..limits() }, ..Shell::default() };
            let wire = [&wire[..], b"\r\n.\r\nNOOP\r\nMAIL FROM:<>\r\nRSET\r\nVRFY\r\n"].concat();
            let Some((message, rest)) = reference(&wire) else { panic!("no end") };
            let kept = message.len().min(max_size as usize);
            let mut steps = started(max_size);
            if kept > 0 {
                steps.push("body".into());
            }
            if kept < message.len() {
                steps.push(TOO_LARGE.into());
            } else {
                steps.extend([format!("end {kept}"), SENT.into()]);
            }
            steps.extend(fresh(&shell, rest));
            let script = [START.as_bytes(), &wire].concat();
            for whole in [true, false] {
                let log = shell.run(&[&script], |n| if whole { usize::MAX } else { sizes[n % sizes.len()] });
                prop_assert_eq!(&log.steps, &steps);
                prop_assert_eq!(&log.body, &message[..kept]);
            }
        }
        /// One reply per command, in order, whatever is pipelined. A connection that closes answers no command after that.
        #[test]
        fn every_command_gets_one_reply(
            script in prop::collection::vec(prop::sample::select(pieces()), 0..20),
            sizes in prop::collection::vec(1..400usize, 1..20),
        ) {
            let wire: String = script.iter().map(|(text, _)| text.as_str()).collect();
            let log = Shell::default().run(&[wire.as_bytes()], |n| sizes[n % sizes.len()]);
            let asked = |s: &str| s == "data" || s == "body" || s.starts_with("rcpt ") || s.starts_with("end ");
            let mut replies: Vec<_> = log.steps.iter().filter(|s| !asked(s)).collect();
            let commands: Vec<_> = script.iter().flat_map(|(_, replies)| replies).collect();
            if replies.last().is_some_and(|r| r.starts_with("close ")) {
                prop_assert_eq!(replies.pop().unwrap(), "close 421 4.7.0 Too many errors");
                prop_assert!(replies.len() < commands.len());
            } else {
                prop_assert_eq!(replies.len(), commands.len());
            }
            for (reply, allowed) in replies.iter().zip(commands) {
                prop_assert!(allowed.iter().any(|a| reply.starts_with(a)), "{} not in {:?}", reply, allowed);
            }
        }
    }
}
