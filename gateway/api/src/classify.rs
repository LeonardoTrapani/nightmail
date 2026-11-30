//! The hosted screen's classifier client (api/src/screening/classifier.ts screenSnapshot, evaluate, jevQuestions;
//! api/src/config.ts 225-244, 305, 412-415, 483-484): the configuration, one HTTPS exchange, a mail's windows, the verdict
//! cache, and the call records and log lines. Every decision is screen.rs's (requests, cache key, what an answer is, the
//! verdict, the outcome); this is configuration, I/O, concurrency and time. hosted.rs asks it, for the sends it owns with
//! NIGHTMAIL_RS_SENDS=hosted-screened.
//!
//! One classifier is asked, once per window, and never a second one: asked and without a score, it holds the mail, as
//! TypeScript holds it when it has one (classifier.ts evaluate: "if (!backup) return ask(primary, ...)"; no breaker exists without a
//! backup). A configuration with two is not Rust's ([asked]).
//!
//! Its lines, written as they happen: CONTENT_SCREEN_CALL per request, then for the mail CONTENT_SCREEN_HELD,
//! CONTENT_REJECTED_SPAM or CONTENT_SPAM_SUSPECTED (front-door.ts:389, 402, 406), from the cache too. The request's own
//! line, and everything the statements log, is the flow's.
//!
//! Bounds. One exchange is one future: TCP, TLS and the HTTP/1.1 connection are driven inside it and nothing is
//! spawned, so the deadline (or a caller that stops waiting) drops the socket with it. At most 32,769 answer bytes are
//! kept and hyper reads at most 32,768 ahead. A mail asks at most four windows at once, one request each; connections are
//! not reused (TypeScript's fetch may keep one alive), so every request pays a TCP and TLS handshake inside its deadline.
//! TypeScript has no cap per process on its one classifier; this has [EXCHANGES], of which one workspace holds at most
//! [SHARE]. Its name is resolved once at a time ([Names]) and used again for [REUSE_MS]. A window waits at most [PERMIT_WAIT]
//! for its share, an exchange and the address together, before its deadline begins.
//!
//! Where this differs from TypeScript, and in which direction. The rule: never in the permissive direction. Held is the
//! strict direction: the mail waits, unscreened, for TypeScript's own held-mail job.
//! Failover. Stricter: where TypeScript asks its second classifier, this server never has one.
//! Unmapped answers. Stricter. TypeScript here is Node 24.16.0's fetch (undici 7.25.0), which the fixtures were recorded on
//! and against which each case below was run; the Worker's own runtime may answer some of them otherwise. A request that
//! ends in one of these is *unmapped* and the mail held. The complete list:
//! 1. fetch reads it, this does not: an answer with a content-encoding other than identity (fetch asked for and decodes
//!    gzip, deflate and, on TLS, br; it passes an unknown one through); a transfer-encoding other than one chunked, or on
//!    HTTP/1.0; a chunk extension or a trailer; a 1xx answer before the one that counts; more than 1,024 header lines or
//!    32,768 bytes of head on the wire (fetch has only a limit of 16,383 bytes of names and values together, whatever
//!    their number); a reason or status line hyper's parser refuses; a lost connection in a body that only its end
//!    delimits; an answer whose model holds the classifier's key.
//! 2. fetch refuses it, and TypeScript holds too, as network (recorded apart here, rather than prove each refusal the
//!    same): names and values of 16,384 bytes or more; a bare LF in the head; content-length repeated, not plain digits, or beside transfer-encoding;
//!    chunks in any form but hexadecimal digits, CRLF, the data, CRLF; a 100 or 101; a version other than 1.0 and 1.1;
//!    whatever else hyper refuses in the head or the framing; a TLS error once the request is sent.
//!
//! No room. Stricter: where a window does not get its workspace's share, an exchange and the address within [PERMIT_WAIT],
//! the mail is not judged at all ([Unjudged::Busy]; the flow answers 503 and admits nothing). TypeScript has no such bound
//! and would have asked: want of room here is no failure of the classifier, so it never holds a mail. No request is made
//! for that window and nothing recorded or kept; what the mail's other windows asked is recorded.
//! After a failure. Neutral for the mail: once one of its windows has no score no further one is begun, where TypeScript's
//! other workers go on. It is held in both; fewer call records are written here.
//! The lookup. TypeScript's is inside its request's deadline and a failed or late one holds the mail. Here it comes before
//! the deadline, in the second for room: late is no room (stricter), and one that takes part of that second leaves the
//! request its whole deadline (the same judge, as under luck below). For [REUSE_MS] what it resolved to is used again. Where
//! such an address takes no connection (refused, reset or unreachable, its TLS handshake failed, or not both done by the
//! deadline; never once the handshake is done) this server has shown nothing about the classifier: the address is forgotten
//! and the name resolved once more for that window, in what is left of its second. A connection that fails then is the
//! classifier's (held); no resolution by then is no room. The first try is not recorded: nothing was asked.
//! The same otherwise: a resolver's error, a failure to connect or shake hands, a reset or an end before a whole head, or
//! inside a body with a length or chunks, is network; the deadline, over all of it but the lookup, is timeout; any status
//! outside 200 to 299 is that status, its body never read.
//! The transport's own luck. Stricter where only this one fails (a new connection's handshake): held. Where only
//! TypeScript's fails, this has the score the same classifier gave to the same question, under the same threshold, and
//! TypeScript would have held the mail and asked for it again: the same judge either way.
//! The cache is this process's own, as each TypeScript process's is its own: neither knows a verdict another keeps.
//! Later. The same decision: a mail one of whose windows failed is answered held once those in flight with it have ended
//! (TypeScript answers at the first failure), at most their own waits later.
//! A caller that goes away. Stricter: its screen stops asking (TypeScript's runs on), its requests in flight dropped
//! unrecorded; a mail that shared its request asks for itself instead.
//! Not a difference in any direction: fetch adds connection, accept, accept-language, accept-encoding, user-agent and
//! sec-fetch-mode. This sends authorization and content-type exactly as TypeScript passes them (the vectors'
//! headersAsSent), and host and content-length, which HTTP/1.1 needs and fetch sends too. The question is the body.
//! A build with lab-loopback-classifier (never a release: main.rs) also takes a classifier on this machine's loopback,
//! over TLS with the lab's own root; nothing else differs.
//! A failed request's error type and message are TypeScript's (TimeoutError, TypeError "fetch failed"), never Rust's.

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::body::{Body, HttpBody};
use axum::http::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING,
};
use axum::http::{HeaderMap, Method, Version};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::pki_types::ServerName;
#[cfg(feature = "lab-loopback-classifier")]
use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::clock;
use crate::config::Invalid;
use crate::respond::Failure;
use crate::screen::{
    ANSWER_BYTES, Classifier, Judge, Kept, Mode, Name, Outcome, Policy, RowFlags, Screen,
    Screenable, Screening, Threshold, UNREACHED, Unanswered, WindowAnswer,
};

/// Jev's deadline (classifier.ts DEADLINE_MS; classifier.json failover.configuration primaryDeadlineMs.jevAlone), and the
/// most a first classifier has.
const DEADLINE: Duration = Duration::from_millis(500);
/// Windows asked at once per mail (classifier.ts WINDOW_CONCURRENCY; failover.configuration windowConcurrency).
pub(crate) const WINDOW_CONCURRENCY: usize = 4;
/// The verdict cache (classifier.ts TTL_MS, MAX_ENTRIES; failover.configuration verdictCache).
const CACHE_TTL_MS: u64 = 3_600_000;
const CACHE_ENTRIES: usize = 5000;

/// Windows in an exchange at once, in this process. The listener serves at most 1,024 connections (its own cap), so at
/// most 1,024 sends and, at four windows each, 4,096 exchanges would start at once; a quarter of the connections keeps the
/// sockets of the worst case at 1,024 clients + 1,024 upstream + 256 here, under twice the listener's own, and still gives
/// 512 windows a second when every request times out (500 ms each) and several thousand when they answer.
pub(crate) const EXCHANGES: usize = 256;
/// Of those, the most one workspace holds at a time: a quarter, sixteen four-window mails. Over its share a workspace waits
/// for itself, with nothing of the others', so no burst of one leaves another's mail without room.
const SHARE: usize = 64;
/// How long what the classifier's name resolved to is used again. There is nothing exact to mirror: Node resolves in a pool
/// of its own, caches nothing and keeps connections. Long enough that a burst asks once, short enough that a changed address
/// is seen at once by any measure of the mail's.
const REUSE_MS: u64 = 5_000;
/// How long a window waits for its share, an exchange and the address, all three together, before its deadline begins.
const PERMIT_WAIT: Duration = Duration::from_secs(1);
/// How long one address of several is tried (node's autoSelectFamilyAttemptTimeout), so that an address nobody answers
/// at does not take the whole deadline.
const ATTEMPT: Duration = Duration::from_millis(250);
/// The header lines read, and undici's limit on their names and values together (node's maxHeaderSize).
const HEADERS: usize = 1024;
const HEADER_BYTES: usize = 16_384;
/// The outcome a record and its line name for an unmapped request (see the module doc): TypeScript has none such, and
/// content_screen_calls.outcome is text without a constraint (migration 397).
const UNMAPPED: &str = "unmapped";

/// Whether this binary takes a loopback classifier: production refuses to start with it.
pub(crate) const LAB_BUILD: bool = cfg!(feature = "lab-loopback-classifier");

// ----- Configuration -----------------------------------------------------------------------------------------------

/// A classifier key: sent as the bearer token and nowhere else. Its Debug prints nothing of it.
#[derive(Clone)]
pub(crate) struct Key(String);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key")
    }
}

/// An endpoint in the one form whose request fetch sends exactly as this does: https, two or more labels of a-z, 0-9 and
/// inner hyphens, none beginning xn--, the last of letters alone (so no number WHATWG reads as an IPv4 address), no port;
/// and a path that is / or segments of unreserved characters, none empty, . or .. (which fetch resolves). No credentials,
/// query or fragment.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Endpoint {
    host: String,
    port: u16,
    path: String,
    /// A lab's stub: the literal loopback address it is at, the only one connected to.
    #[cfg(feature = "lab-loopback-classifier")]
    loopback: Option<SocketAddr>,
    /// A test's loopback fake: connected at this address instead of the host's, over TLS or (plain) not. Never outside
    /// tests.
    #[cfg(test)]
    via: Option<SocketAddr>,
    #[cfg(test)]
    plain: bool,
}

impl Endpoint {
    fn parse(text: &str) -> Option<Self> {
        let rest = text.strip_prefix("https://")?;
        let (host, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        let label = |l: &str| {
            (1..=63).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
                && !l.starts_with("xn--")
        };
        let labels: Vec<&str> = host.split('.').collect();
        let last_ok = labels
            .last()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_lowercase()));
        let segment = |l: &str| {
            !matches!(l, "" | "." | "..")
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        };
        let path_ok = path == "/"
            || path
                .strip_prefix('/')
                .is_some_and(|rest| rest.split('/').all(segment));
        #[cfg(feature = "lab-loopback-classifier")]
        if path_ok && let Some(endpoint) = Self::loopback(host, path) {
            return Some(endpoint);
        }
        let host_ok =
            host.len() <= 253 && labels.len() >= 2 && labels.iter().all(|l| label(l)) && last_ok;
        (host_ok && path_ok).then(|| Self {
            host: host.to_owned(),
            port: 443,
            path: path.to_owned(),
            #[cfg(feature = "lab-loopback-classifier")]
            loopback: None,
            #[cfg(test)]
            via: None,
            #[cfg(test)]
            plain: false,
        })
    }

    /// Exactly 127.0.0.1:port or [::1]:port, the port in its canonical form.
    #[cfg(feature = "lab-loopback-classifier")]
    fn loopback(host: &str, path: &str) -> Option<Self> {
        let (address, port) = host.rsplit_once(':')?;
        let ip: std::net::IpAddr = match address {
            "127.0.0.1" => std::net::Ipv4Addr::LOCALHOST.into(),
            "[::1]" => std::net::Ipv6Addr::LOCALHOST.into(),
            _ => return None,
        };
        let number: u16 = port.parse().ok()?;
        // 443 is the scheme's own: fetch would send the host without it.
        if number == 0 || number == 443 || number.to_string() != port {
            return None;
        }
        Some(Self {
            host: host.to_owned(),
            port: number,
            path: path.to_owned(),
            loopback: Some(SocketAddr::new(ip, number)),
            #[cfg(test)]
            via: None,
            #[cfg(test)]
            plain: false,
        })
    }
}

/// How one classifier is reached: its key and endpoint.
#[derive(Clone, Debug)]
struct Transport {
    key: Key,
    endpoint: Endpoint,
}

/// The classifier configuration, as config.ts reads it.
#[derive(Debug)]
pub(crate) struct Settings {
    judge: Judge,
    transport: Transport,
    deadline: Duration,
    /// JEV_MESSAGE_LIMIT_BYTES.
    limit_bytes: usize,
    /// A JEVF_* setting was set but invalid: TypeScript turned JevF off (and said so, OPTIONAL_FEATURE_DISABLED).
    pub jevf_disabled: bool,
    /// The root a loopback endpoint's certificate is verified against, and no other's.
    #[cfg(feature = "lab-loopback-classifier")]
    lab_root: Option<CertificateDer<'static>>,
}

impl Settings {
    pub(crate) fn judge(&self) -> &Judge {
        &self.judge
    }

    pub(crate) fn limit_bytes(&self) -> usize {
        self.limit_bytes
    }

    /// The longest a mail of so many windows is waited for: each its wait for room and its deadline, four at a time. A window
    /// is begun when one of the four before it has ended, so by round k/4, and none after one that has no score. One whose
    /// reused address took no connection begins again only by the end of the same wait for room, so it too has ended one
    /// deadline after that: its first try began by then and lasts a deadline, its second begins by then or not at all.
    pub(crate) fn longest(&self, windows: usize) -> Duration {
        let rounds = u32::try_from(windows.div_ceil(WINDOW_CONCURRENCY)).unwrap_or(u32::MAX);
        (PERMIT_WAIT + self.deadline).saturating_mul(rounds)
    }
}

/// What the configuration means for Rust.
#[derive(Debug)]
pub(crate) enum Loaded {
    Rust(Box<Settings>),
    /// TypeScript does something with it that Rust does not: the flow passes every screened mail through.
    NotRusts(&'static str),
}

/// Why a setting is not taken: TypeScript refuses it too (a JEV_* setting stops it starting; a JEVF_* one turns JevF
/// off), or Rust cannot tell what TypeScript makes of it.
enum Problem {
    Invalid(&'static str),
    NotRusts(&'static str),
}

/// config.ts loadConfig for the classifier settings: TypeScript's names, defaults and validation, an empty value as
/// unset (its preprocess). Invalid when TypeScript would refuse to start.
pub(crate) fn load(env: impl Fn(&str) -> Option<OsString>) -> Result<Loaded, Invalid> {
    match loaded(&env) {
        Ok(loaded) => Ok(loaded),
        Err(Problem::Invalid(name)) => Err(Invalid(name)),
        Err(Problem::NotRusts(why)) => Ok(Loaded::NotRusts(why)),
    }
}

/// A set value, or None when unset or empty.
fn value(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
) -> Result<Option<String>, Problem> {
    match env(name) {
        None => Ok(None),
        Some(value) => match value.into_string() {
            Ok(value) if value.is_empty() => Ok(None),
            Ok(value) => Ok(Some(value)),
            Err(_) => Err(Problem::NotRusts("a classifier setting is not UTF-8")),
        },
    }
}

/// z.coerce.number() of the forms Rust reads exactly as Number() does: digits, a point, an exponent, nothing else.
fn number(text: &str, name: &'static str) -> Result<f64, Problem> {
    let bytes = text.as_bytes();
    let (mantissa, exponent) = match text.find(['e', 'E']) {
        Some(at) => (text.get(..at).unwrap_or(""), text.get(at + 1..)),
        None => (text, None),
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mantissa_ok = match mantissa.split_once('.') {
        Some((whole, fraction)) => {
            (digits(whole) || whole.is_empty())
                && (fraction.is_empty() || digits(fraction))
                && !(whole.is_empty() && fraction.is_empty())
        }
        None => digits(mantissa),
    };
    let exponent_ok = exponent.is_none_or(|e| digits(e.strip_prefix(['+', '-']).unwrap_or(e)));
    if bytes.is_empty() || !mantissa_ok || !exponent_ok {
        return Err(Problem::NotRusts(name));
    }
    text.parse().map_err(|_| Problem::NotRusts(name))
}

fn threshold(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    default: f64,
) -> Result<Threshold, Problem> {
    let value = match value(env, name)? {
        None => default,
        Some(text) => number(&text, name)?,
    };
    Threshold::new(value).ok_or(Problem::Invalid(name))
}

fn integer(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    default: u32,
    range: std::ops::RangeInclusive<u32>,
) -> Result<u32, Problem> {
    let Some(text) = value(env, name)? else {
        return Ok(default);
    };
    let n = number(&text, name)?;
    // .int().min().max() on the number Number() gives.
    if n.fract() != 0.0 || n < f64::from(*range.start()) || n > f64::from(*range.end()) {
        return Err(Problem::Invalid(name));
    }
    Ok(n as u32)
}

fn endpoint(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    default: &str,
) -> Result<(String, Endpoint), Problem> {
    let text = value(env, name)?.unwrap_or_else(|| default.to_owned());
    // The refine: anything not starting https:// is refused by TypeScript too.
    if !text.starts_with("https://") {
        return Err(Problem::Invalid(name));
    }
    let parsed = Endpoint::parse(&text).ok_or(Problem::NotRusts(
        "an endpoint not in the form Rust sends exactly as fetch would",
    ))?;
    Ok((text, parsed))
}

fn model(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    default: &str,
) -> Result<String, Problem> {
    let text = value(env, name)?.unwrap_or_else(|| default.to_owned());
    // min(1).max(100) in UTF-16 code units.
    if (1..=100).contains(&text.encode_utf16().count()) {
        Ok(text)
    } else {
        Err(Problem::Invalid(name))
    }
}

fn key(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
) -> Result<Option<Key>, Problem> {
    // A key fetch would refuse as a header value, or trim, is a request TypeScript makes differently.
    match value(env, name)? {
        Some(key) if !key.bytes().all(|b| b.is_ascii_graphic()) => {
            Err(Problem::NotRusts("a key that is not visible ASCII"))
        }
        key => Ok(key.map(Key)),
    }
}

fn choice<T: Copy>(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    default: T,
    choices: &[(&str, T)],
) -> Result<T, Problem> {
    match value(env, name)? {
        None => Ok(default),
        Some(text) => choices
            .iter()
            .find(|(c, _)| *c == text)
            .map(|(_, v)| *v)
            .ok_or(Problem::Invalid(name)),
    }
}

/// The first invalid setting of a group, else the first Rust cannot read: TypeScript validates every setting at once,
/// so an invalid one decides even beside one Rust does not read.
fn settled(problems: &[Option<&Problem>]) -> Result<(), Problem> {
    let mut unread = None;
    for problem in problems.iter().flatten() {
        match problem {
            Problem::Invalid(name) => return Err(Problem::Invalid(name)),
            Problem::NotRusts(why) => unread = unread.or(Some(*why)),
        }
    }
    unread.map_or(Ok(()), |why| Err(Problem::NotRusts(why)))
}

/// One configured classifier and how it is asked.
struct Asked {
    classifier: Classifier,
    transport: Transport,
    deadline: Duration,
}

/// The one classifier this server asks, of what TypeScript would have configured: Jev, and JevF when its key is set and its
/// settings are valid, the first as JEV_SCREEN_PRIMARY says. Only the configuration with one is taken. With two,
/// TypeScript's verdict may be either's, by a failover that depends on its own process's history and transport; asking the
/// first alone, and holding on its failure, would be decided here and nowhere else.
fn asked(jev: Asked, jevf: Option<Asked>, first: Name) -> Result<Asked, &'static str> {
    match (jevf, first) {
        (None, _) => Ok(jev),
        (Some(_), Name::JevF) => {
            Err("a second classifier is configured: this server does not fail over")
        }
        // config.ts 483: JevF is asked beside every Jev request.
        (Some(_), Name::Jev) => Err(
            "JEV_SCREEN_PRIMARY=jev with JevF configured: TypeScript runs the shadow classifier",
        ),
    }
}

fn loaded(env: &impl Fn(&str) -> Option<OsString>) -> Result<Loaded, Problem> {
    // Every JEV_* setting is validated whether or not a key is set: an invalid one stops TypeScript starting.
    let jev_key = key(env, "TYPESAFE_API_KEY");
    let jev_endpoint = endpoint(env, "JEV_ENDPOINT", "https://api.typesafe.ai/v1/systemone");
    let jev_model = model(env, "JEV_MODEL", "jev-latest");
    let modes = [("reject", Mode::Reject), ("flag", Mode::Flag)];
    let mode = choice(env, "JEV_SCREEN_MODE", Mode::Reject, &modes);
    let names = [("jevf", Name::JevF), ("jev", Name::Jev)];
    let wanted = choice(env, "JEV_SCREEN_PRIMARY", Name::JevF, &names);
    let jev_threshold = threshold(env, "JEV_SCREEN_THRESHOLD", 0.70);
    let limit_bytes = integer(env, "JEV_MESSAGE_LIMIT_BYTES", 65_536, 4096..=262_144);
    // Not this path's, and TypeScript refuses to start on a bad one (config.ts 238).
    let campaign_bytes = integer(env, "JEV_CAMPAIGN_LIMIT_BYTES", 131_072, 4096..=262_144);
    settled(&[
        jev_key.as_ref().err(),
        jev_endpoint.as_ref().err(),
        jev_model.as_ref().err(),
        mode.as_ref().err(),
        wanted.as_ref().err(),
        jev_threshold.as_ref().err(),
        limit_bytes.as_ref().err(),
        campaign_bytes.as_ref().err(),
    ])?;
    let (
        Ok(jev_key),
        Ok((jev_url, jev_endpoint)),
        Ok(jev_model),
        Ok(mode),
        Ok(wanted),
        Ok(jev_threshold),
        Ok(limit_bytes),
    ) = (
        jev_key,
        jev_endpoint,
        jev_model,
        mode,
        wanted,
        jev_threshold,
        limit_bytes,
    )
    else {
        return Err(Problem::NotRusts("a classifier setting"));
    };
    // The JEVF_* settings are one optional feature (config.ts 305, 318-323): any invalid one turns JevF off and none of
    // them is read.
    let jevf_key = key(env, "JEVF_API_KEY");
    let jevf_endpoint = endpoint(
        env,
        "JEVF_ENDPOINT",
        "https://jevf-inference.opencode.ai/v1/systemone",
    );
    let jevf_model = model(env, "JEVF_MODEL", "jevf");
    let jevf_deadline = integer(env, "JEVF_DEADLINE_MS", 5000, 100..=30_000);
    let jevf_concurrency = integer(env, "JEVF_MAX_CONCURRENCY", 8, 1..=64);
    let jevf_threshold = threshold(env, "JEVF_SCREEN_THRESHOLD", 0.50);
    let feature = settled(&[
        jevf_key.as_ref().err(),
        jevf_endpoint.as_ref().err(),
        jevf_model.as_ref().err(),
        jevf_deadline.as_ref().err(),
        jevf_concurrency.as_ref().err(),
        jevf_threshold.as_ref().err(),
    ]);
    let (jevf, jevf_disabled) = match (
        feature,
        jevf_key,
        jevf_endpoint,
        jevf_model,
        jevf_deadline,
        jevf_threshold,
    ) {
        (Err(Problem::Invalid(_)), ..) => (None, true),
        (Err(problem), ..) => return Err(problem),
        (Ok(()), Ok(key), Ok(endpoint), Ok(model), Ok(deadline), Ok(threshold)) => (
            key.map(|key| (key, endpoint, model, deadline, threshold)),
            false,
        ),
        _ => return Err(Problem::NotRusts("a JevF setting")),
    };
    let Some(jev_key) = jev_key else {
        return Ok(Loaded::NotRusts(
            "no classifier configured (TYPESAFE_API_KEY): TypeScript answers required mail 503 and skips the rest",
        ));
    };
    let jev = Asked {
        classifier: Classifier::new(Name::Jev, jev_url, jev_model, jev_threshold),
        transport: Transport {
            key: jev_key,
            endpoint: jev_endpoint,
        },
        deadline: DEADLINE,
    };
    let jevf = jevf.map(|(key, (url, endpoint), model, deadline, threshold)| Asked {
        classifier: Classifier::new(Name::JevF, url, model, threshold),
        transport: Transport { key, endpoint },
        deadline: DEADLINE.min(Duration::from_millis(deadline.into())),
    });
    let Asked {
        classifier,
        transport,
        deadline,
    } = asked(jev, jevf, wanted).map_err(Problem::NotRusts)?;
    #[cfg(feature = "lab-loopback-classifier")]
    let lab_root = transport
        .endpoint
        .loopback
        .is_some()
        .then(|| lab_root(env))
        .transpose()?;
    Ok(Loaded::Rust(Box::new(Settings {
        judge: Judge::new(classifier, mode),
        transport,
        deadline,
        limit_bytes: limit_bytes as usize,
        jevf_disabled,
        #[cfg(feature = "lab-loopback-classifier")]
        lab_root,
    })))
}

/// The one certificate in the PEM file NIGHTMAIL_LAB_CLASSIFIER_CA names.
#[cfg(feature = "lab-loopback-classifier")]
fn lab_root(env: &impl Fn(&str) -> Option<OsString>) -> Result<CertificateDer<'static>, Problem> {
    const NAME: &str = "NIGHTMAIL_LAB_CLASSIFIER_CA";
    let invalid = || Problem::Invalid(NAME);
    let path = value(env, NAME)?.ok_or_else(invalid)?;
    let pem = std::fs::read(path).map_err(|_| invalid())?;
    let mut found = CertificateDer::pem_slice_iter(&pem);
    match (found.next(), found.next()) {
        (Some(Ok(root)), None) => Ok(root),
        _ => Err(invalid()),
    }
}

// ----- Records -----------------------------------------------------------------------------------------------------

/// One classifier request's row for content_screen_calls (screening/calls.ts keepScreenCall, its columns and bounds),
/// the same as its CONTENT_SCREEN_CALL line. campaign_id and shard are a campaign's and always null here; ses_in_flight
/// is the Worker's SES sends in flight, none in this process.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CallRecord {
    /// When the request began, ms since 1970.
    pub at: u64,
    pub workspace_id: String,
    pub email_id: String,
    pub kind: &'static str,
    pub required: bool,
    pub region: String,
    pub outcome: String,
    pub phase: Option<&'static str>,
    pub http_status: Option<u16>,
    pub headers_ms: Option<u64>,
    pub ms: u64,
    pub request_bytes: usize,
    pub response_bytes: Option<usize>,
    pub in_flight: usize,
    pub ses_in_flight: usize,
    pub window_index: usize,
    pub windows: usize,
    pub request_id: Option<String>,
    pub sample_rate: f64,
}

/// A log line: its level and fields in TypeScript's order, written through log.rs.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct LogLine {
    pub level: &'static str,
    pub fields: Vec<(&'static str, Value)>,
}

/// Who a screen is for, for its records and log lines: the workspace, the email's ID and its region. Never content.
pub(crate) struct Call<'a> {
    pub workspace: &'a str,
    pub email_id: &'a str,
    pub region: &'a str,
}

/// This process had no room to ask the classifier: nothing is known of the mail, so nothing may be stored of it.
#[derive(Debug)]
pub(crate) struct Busy;

/// Why a mail has no outcome. Neither can be made one: an [Outcome] comes from a screen's answers alone (screen.rs), and the
/// row's flags, its verdict and its receipt come from an [Outcome] alone.
#[derive(Debug)]
pub(crate) enum Unjudged {
    /// Too large to screen: its refusal.
    Refused(Failure),
    /// No room in this process ([Busy]). TypeScript has no such bound: it would have asked, so this is no failure of the
    /// classifier and never holds the mail.
    Busy,
}

/// A mail's screen: its outcome, if it has one, and the records and lines its requests made, in the order they ended.
#[must_use = "a mail is admitted only as its screen says"]
pub(crate) struct Screened {
    /// Ok is not "passed": a held and a rejected mail are Ok too. What may be stored and done is what [Screened::persist]
    /// says.
    pub result: Result<Outcome, Unjudged>,
    pub records: Vec<CallRecord>,
    /// The lines, already written.
    pub logs: Vec<LogLine>,
}

/// What a screened mail may become. With a refusal nothing is admitted: no row, no wake. The rows for content_screen_calls
/// are [Screened::records], whatever became of the mail.
#[must_use]
pub(crate) struct Persist {
    /// The answer instead of a 202: too large to screen, or rejected.
    pub refusal: Option<Failure>,
    /// The admitted row's flags; None exactly when there is a refusal.
    pub row_flags: Option<RowFlags>,
    /// snapshot.screenVerdict, for a pass.
    pub screen_verdict: Option<String>,
    /// Whether the dispatcher is woken once the row is in.
    pub wakes: bool,
}

impl Screened {
    fn of(result: Result<Outcome, Unjudged>) -> Self {
        Self {
            result,
            records: Vec::new(),
            logs: Vec::new(),
        }
    }

    /// What may be stored of the mail; nothing for one this process had no room to screen. Its records are kept either way.
    pub(crate) fn persist(&self) -> Result<Persist, Busy> {
        let (outcome, refusal) = match &self.result {
            Ok(outcome) => (Some(outcome), outcome.refusal()),
            Err(Unjudged::Refused(failure)) => (None, Some(failure.clone())),
            Err(Unjudged::Busy) => return Err(Busy),
        };
        Ok(Persist {
            refusal,
            row_flags: outcome.and_then(Outcome::row_flags),
            screen_verdict: outcome.and_then(Outcome::screen_verdict),
            wakes: outcome.is_some_and(Outcome::wakes),
        })
    }
}

/// calls.ts text(): at most n characters.
fn bounded(text: &str, n: usize) -> String {
    text.chars().take(n).collect()
}

// ----- The verdict cache -------------------------------------------------------------------------------------------

/// classifier.ts cache: verdicts by cache key for an hour, the 5,000 newest by when they were first kept (a Map's
/// insertion order); an expired one is dropped when it is looked up. Failures are never kept.
#[derive(Default)]
struct Cache {
    entries: HashMap<String, (u64, Kept)>,
    order: VecDeque<String>,
}

impl Cache {
    fn hit(&mut self, key: &str, now: u64) -> Option<Kept> {
        let (expires, kept) = self.entries.get(key)?;
        if *expires > now {
            return Some(kept.clone());
        }
        self.entries.remove(key);
        self.order.retain(|k| k != key);
        None
    }

    /// Keeps the verdict of the screen that began at `now`, and gives back the one to answer with. classifier.ts's Map.set
    /// replaces whatever the key holds, but never holds a verdict that is still good: the screen that made this one began
    /// because there was none, and no other began since. Should there be one, it stays, and is the answer.
    fn keep(&mut self, key: &str, kept: Kept, now: u64) -> Kept {
        if let Some((expires, there)) = self.entries.get(key)
            && *expires > now
        {
            return there.clone();
        }
        let entry = (now.saturating_add(CACHE_TTL_MS), kept.clone());
        // Map.set on a key it holds keeps the key where it was.
        if self.entries.insert(key.to_owned(), entry).is_none() {
            self.order.push_back(key.to_owned());
        }
        while self.entries.len() > CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        kept
    }
}

/// Why a window, or the mail it is of, has no score.
#[derive(Clone, Debug, PartialEq)]
enum Missed {
    /// The classifier did not give one: the message the mail is held with.
    Failed(String),
    /// It was not asked: this process had no room.
    Busy,
}

/// What a screen in flight ends with: the verdict, or why there is none.
type Flown = Result<Kept, Missed>;

/// The verdicts kept and the screens in flight, by cache key, under one lock: what a key has is looked up and a new screen
/// of it begun in one step, as in classifier.ts, which awaits nothing between cache.get, pending.get and pending.set.
#[derive(Default)]
struct Verdicts {
    cache: Cache,
    flights: HashMap<String, watch::Receiver<Option<Flown>>>,
}

/// What there was under a key.
enum Found<'c> {
    Kept(Kept),
    InFlight(watch::Receiver<Option<Flown>>),
    Nothing(Leading<'c>),
}

/// A screen in flight, led. However it ends it is taken out of the ones in flight first, and only then do those waiting
/// on it learn that there is nothing to wait for.
struct Leading<'c> {
    verdicts: &'c Mutex<Verdicts>,
    key: String,
    /// When it began: what a verdict's hour is counted from.
    now: u64,
    sender: watch::Sender<Option<Flown>>,
}

impl Leading<'_> {
    /// The verdict kept, or the failure forgotten; what those who wait get too.
    fn landed(self, flown: Flown) -> Flown {
        let flown = flown.map(|kept| locked(self.verdicts).cache.keep(&self.key, kept, self.now));
        self.sender.send_replace(Some(flown.clone()));
        flown
    }
}

impl Drop for Leading<'_> {
    fn drop(&mut self) {
        locked(self.verdicts).flights.remove(&self.key);
    }
}

fn found<'c>(verdicts: &'c Mutex<Verdicts>, key: &str, now: u64) -> Found<'c> {
    let mut held = locked(verdicts);
    if let Some(kept) = held.cache.hit(key, now) {
        return Found::Kept(kept);
    }
    if let Some(waiting) = held.flights.get(key) {
        return Found::InFlight(waiting.clone());
    }
    let (sender, receiver) = watch::channel(None);
    held.flights.insert(key.to_owned(), receiver);
    Found::Nothing(Leading {
        verdicts,
        key: key.to_owned(),
        now,
        sender,
    })
}

// ----- The classifier's name ---------------------------------------------------------------------------------------

/// What the classifier's name resolved to.
#[derive(Clone)]
enum Looked {
    Found(Vec<SocketAddr>),
    /// The resolver said so: a failed request, as fetch's.
    Failed,
}

/// No connection was made to an address an earlier window resolved.
struct Stale;

/// The one name this process looks up: when it last resolved and to what, and the resolution in flight. One at most, since
/// getaddrinfo cannot be cancelled and holds its thread until it ends.
#[derive(Default)]
struct Names {
    kept: Option<(u64, Vec<SocketAddr>)>,
    resolving: Option<watch::Receiver<Option<Looked>>>,
}

impl Names {
    /// Not after a clock that went back, whose "less than" would last.
    fn fresh(&self, now: u64) -> Option<Vec<SocketAddr>> {
        let (at, addresses) = self.kept.as_ref()?;
        let fresh = now.checked_sub(*at).is_some_and(|age| age < REUSE_MS);
        fresh.then(|| addresses.clone())
    }

    fn forget(&mut self, addresses: &[SocketAddr]) {
        if self
            .kept
            .as_ref()
            .is_some_and(|(_, kept)| kept == addresses)
        {
            self.kept = None;
        }
    }
}

/// A resolution in flight, on its own thread. However it ends it is no longer the one in flight; addresses are kept, a
/// failure is not, and those who wait are told.
struct Resolving {
    names: Arc<Mutex<Names>>,
    sender: watch::Sender<Option<Looked>>,
    ended: Option<(u64, Looked)>,
}

impl Resolving {
    fn end(mut self, at: u64, looked: Looked) {
        self.ended = Some((at, looked));
    }
}

impl Drop for Resolving {
    fn drop(&mut self) {
        let mut names = locked(&self.names);
        names.resolving = None;
        if let Some((at, looked)) = self.ended.take() {
            if let Looked::Found(addresses) = &looked
                && !addresses.is_empty()
            {
                names.kept = Some((at, addresses.clone()));
            }
            self.sender.send_replace(Some(looked));
        }
    }
}

// ----- Each workspace's share --------------------------------------------------------------------------------------

/// The workspaces with a window in an exchange or waiting for one, each with how many and its permits: as many entries as
/// there are such windows at most, and none once they have ended.
type Shares = Mutex<HashMap<String, (usize, Arc<Semaphore>)>>;

/// A window's place in its workspace's share: waited for, then held, until dropped.
struct Share<'c> {
    shares: &'c Shares,
    workspace: String,
    permits: Arc<Semaphore>,
    permit: Option<OwnedSemaphorePermit>,
}

impl<'c> Share<'c> {
    fn of(shares: &'c Shares, workspace: &str) -> Self {
        let mut held = locked(shares);
        let (windows, permits) = held
            .entry(workspace.to_owned())
            .or_insert_with(|| (0, Arc::new(Semaphore::new(SHARE))));
        *windows += 1;
        Self {
            shares,
            workspace: workspace.to_owned(),
            permits: permits.clone(),
            permit: None,
        }
    }

    async fn taken(&mut self, until: Instant) -> bool {
        self.permit = permit(&self.permits, until).await;
        self.permit.is_some()
    }
}

impl Drop for Share<'_> {
    fn drop(&mut self) {
        // Before the entry: whoever comes after it finds all the permits free.
        self.permit = None;
        let mut held = locked(self.shares);
        if let Some((windows, _)) = held.get_mut(&self.workspace) {
            *windows -= 1;
            if *windows == 0 {
                held.remove(&self.workspace);
            }
        }
    }
}

async fn permit(of: &Arc<Semaphore>, until: Instant) -> Option<OwnedSemaphorePermit> {
    let permit = tokio::time::timeout_at(until, of.clone().acquire_owned()).await;
    permit.ok()?.ok()
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ----- What may be logged ------------------------------------------------------------------------------------------

/// api/src/log.ts scrubString: addresses as [email], runs of 40 or more letters, digits and _ with a lowercase letter and
/// a digit as [redacted], the first 2,000 characters.
fn scrub(text: &str) -> String {
    let scrubbed = credentials(&emails(text));
    bounded(&scrubbed, 2000)
}

/// /[A-Za-z0-9._%+-]+(@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})?/g, a match with a domain replaced.
fn emails(text: &str) -> String {
    let local = |c: char| c.is_ascii_alphanumeric() || "._%+-".contains(c);
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(local) {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        let end = from.find(|c| !local(c)).unwrap_or(from.len());
        let (run, after) = from.split_at(end);
        match after.strip_prefix('@').and_then(domain) {
            Some(length) => {
                out.push_str("[email]");
                rest = after.get(1 + length..).unwrap_or_default();
            }
            None => {
                out.push_str(run);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The length of the longest domain at the start: labels, the last of which begins with at least two letters, cut after
/// its leading letters.
fn domain(text: &str) -> Option<usize> {
    let (mut at, mut found) = (0, None);
    for (i, label) in text.split('.').enumerate() {
        let length = label
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .count();
        if length == 0 {
            break;
        }
        let letters = label.bytes().take_while(u8::is_ascii_alphabetic).count();
        if i > 0 && letters >= 2 {
            found = Some(at + letters);
        }
        if length < label.len() {
            break;
        }
        at += length + 1;
    }
    found
}

fn credentials(text: &str) -> String {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(word) {
        let (before, from) = rest.split_at(at);
        let (run, after) = from.split_at(from.find(|c| !word(c)).unwrap_or(from.len()));
        out.push_str(before);
        let like = run.len() >= 40
            && run.bytes().any(|b| b.is_ascii_lowercase())
            && run.bytes().any(|b| b.is_ascii_digit());
        out.push_str(if like { "[redacted]" } else { run });
        rest = after;
    }
    out.push_str(rest);
    out
}

// ----- The client --------------------------------------------------------------------------------------------------

type Resolve = dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync;

/// One per process: the configuration, the TLS client, the verdict cache and the screens in flight (classifier.ts cache,
/// flights), and the bounds on what it does at once.
pub(crate) struct Client {
    settings: Box<Settings>,
    tls: TlsConnector,
    /// For a loopback endpoint alone: the lab's root, and none of the built-in ones.
    #[cfg(feature = "lab-loopback-classifier")]
    lab_tls: Option<TlsConnector>,
    verdicts: Mutex<Verdicts>,
    in_flight: AtomicUsize,
    shares: Shares,
    exchanges: Arc<Semaphore>,
    names: Arc<Mutex<Names>>,
    permit_wait: Duration,
    resolve: Arc<Resolve>,
    /// Milliseconds since 1970: the cache's time and the records'.
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// TLS verified against these roots, HTTP/1.1 only: fetch's request is one, and no server can choose another.
fn connector(roots: RootCertStore) -> Option<TlsConnector> {
    let provider = CryptoProvider::get_default()?.clone();
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Some(TlsConnector::from(Arc::new(config)))
}

/// A request in flight, counted until it ends or is dropped.
struct InFlight<'c>(&'c AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One mail's screen as its windows see it.
struct Job<'j> {
    screen: &'j Screen<'j, 'j>,
    call: &'j Call<'j>,
    records: Mutex<Vec<CallRecord>>,
    logs: Mutex<Vec<LogLine>>,
}

/// What one request ended with, for its record and line.
#[derive(Default)]
struct Timing {
    /// Whether the classifier took the connection, its handshake included: what follows is its own.
    connected: bool,
    headers_ms: Option<u64>,
    http_status: Option<u16>,
    response_bytes: Option<usize>,
    /// Bytes of the body read so far.
    read: usize,
    phase: Option<&'static str>,
    request_id: Option<String>,
    cf_ray: Option<String>,
    server_timing: Option<String>,
    retry_after: Option<String>,
    error: Option<(&'static str, Option<&'static str>)>,
}

/// How a request ended.
enum Ended {
    /// The status and the body, as [Screen::answer] takes them.
    Answered(u16, Vec<u8>),
    Unanswered(Unanswered),
    /// Nothing TypeScript is known to make the same of (see the module doc).
    Unmapped,
}

fn millis(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

impl Client {
    /// The client for a configuration Rust takes, trusting the built-in roots only. None without a crypto provider.
    pub(crate) fn new(settings: Box<Settings>) -> Option<Self> {
        Self::trusting(
            settings,
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect(),
        )
    }

    fn trusting(settings: Box<Settings>, roots: RootCertStore) -> Option<Self> {
        #[cfg(feature = "lab-loopback-classifier")]
        let lab_tls = match &settings.lab_root {
            Some(root) => {
                let mut only = RootCertStore::empty();
                only.add(root.clone()).ok()?;
                Some(connector(only)?)
            }
            None => None,
        };
        Some(Self {
            settings,
            tls: connector(roots)?,
            #[cfg(feature = "lab-loopback-classifier")]
            lab_tls,
            verdicts: Mutex::default(),
            in_flight: AtomicUsize::new(0),
            shares: Mutex::default(),
            exchanges: Arc::new(Semaphore::new(EXCHANGES)),
            names: Arc::default(),
            permit_wait: PERMIT_WAIT,
            resolve: Arc::new(|host, port| Ok((host, port).to_socket_addrs()?.collect())),
            now: Arc::new(|| u64::try_from(clock::unix_ms()).unwrap_or(0)),
        })
    }

    pub(crate) fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Screens one mail under `policy` (classifier.ts screenSnapshot): refused or decided without asking when screen.rs
    /// says so; else from the verdict cache, from a screen of the same mail already in flight, or by asking its windows.
    pub(crate) async fn screen(
        &self,
        mail: &Screenable<'_>,
        policy: &Policy,
        call: &Call<'_>,
    ) -> Screened {
        let screen = match mail.screen(
            policy,
            &self.settings.judge,
            call.workspace,
            self.settings.limit_bytes,
        ) {
            Screening::Decided(outcome) => return Screened::of(Ok(outcome)),
            Screening::Refused(failure) => return Screened::of(Err(Unjudged::Refused(failure))),
            Screening::Ask(screen) => screen,
        };
        let job = Job {
            screen: &screen,
            call,
            records: Mutex::default(),
            logs: Mutex::default(),
        };
        let result = self.decided(&job).await;
        Screened {
            result,
            records: job
                .records
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner),
            logs: job
                .logs
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner),
        }
    }

    /// The mail's outcome, with the line front-door.ts:388-407 writes for it. None of either for want of room.
    async fn decided(&self, job: &Job<'_>) -> Result<Outcome, Unjudged> {
        let (screen, call) = (job.screen, job.call);
        let line = |code: &'static str| {
            vec![
                ("code", json!(code)),
                ("workspaceId", json!(call.workspace)),
                ("emailId", json!(call.email_id)),
            ]
        };
        let flown = self.flown(job).await;
        let message = match &flown {
            Ok(kept) => match screen.cached(kept) {
                Some(verdict) => {
                    let outcome = screen.decide(verdict);
                    let score = verdict.score();
                    let rejected = outcome.refusal().is_some();
                    if rejected || score.flagged() {
                        let mut fields = line(if rejected {
                            "CONTENT_REJECTED_SPAM"
                        } else {
                            "CONTENT_SPAM_SUSPECTED"
                        });
                        fields.extend([
                            ("spam", json!(score.spam())),
                            ("model", json!(score.model())),
                        ]);
                        if rejected {
                            fields.push(("threshold", json!(score.threshold())));
                        }
                        self.log(job, "warn", fields);
                    }
                    return Ok(outcome);
                }
                // Never: kept under this screen's own key. Held.
                None => UNREACHED,
            },
            Err(Missed::Failed(message)) => message,
            Err(Missed::Busy) => return Err(Unjudged::Busy),
        };
        let mut fields = line("CONTENT_SCREEN_HELD");
        fields.extend([
            ("region", json!(call.region)),
            ("kind", json!("transactional")),
            ("required", json!(screen.required())),
            ("message", json!(message)),
        ]);
        self.log(job, "warn", fields);
        Ok(screen.held())
    }

    async fn flown(&self, job: &Job<'_>) -> Flown {
        let key = job.screen.cache_key();
        loop {
            match found(&self.verdicts, key, (self.now)()) {
                Found::Kept(kept) => return Ok(kept),
                Found::InFlight(mut waiting) => {
                    let flown = waiting.wait_for(Option::is_some).await;
                    if let Some(flown) = flown.ok().and_then(|flown| flown.clone()) {
                        return flown;
                    }
                    // Its leader's caller went away: this screen asks for itself.
                }
                Found::Nothing(leading) => {
                    let flown = self.windows(job).await;
                    return leading.landed(flown);
                }
            }
        }
    }

    /// Every window, by four workers as classifier.ts 538-548 has them: each takes the next window until there is none. Once
    /// one has no score no further window is begun (TypeScript's other workers go on): the mail's result no longer depends on
    /// them, and so its windows never take more than [Settings::longest]. Those in flight end and are recorded. The verdict
    /// once all answered, else why there is none. One window without room and the mail is not judged, whatever the others came
    /// to: a verdict needs them all, and one that failed held the mail here for a reason this process may have made itself.
    async fn windows(&self, job: &Job<'_>) -> Flown {
        let windows = job.screen.windows();
        let next = AtomicUsize::new(0);
        let answers = Mutex::new(Vec::new());
        let failed = Mutex::new(None);
        let worker = || async {
            loop {
                let window = next.fetch_add(1, Ordering::Relaxed);
                if window >= windows {
                    return;
                }
                match self.window(job, window).await {
                    Ok(answer) => locked(&answers).push(answer),
                    Err(missed) => {
                        next.store(windows, Ordering::Relaxed);
                        let mut failed = locked(&failed);
                        if failed.is_none() || matches!(missed, Missed::Busy) {
                            *failed = Some(missed);
                        }
                        return;
                    }
                }
            }
        };
        let mut running: Vec<Pin<Box<dyn Future<Output = ()> + Send + '_>>> = Vec::new();
        for _ in 0..windows.min(WINDOW_CONCURRENCY) {
            running.push(Box::pin(worker()));
        }
        poll_fn(|cx| {
            running.retain_mut(|worker| worker.as_mut().poll(cx).is_pending());
            if running.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        drop(running);
        if let Some(missed) = failed.into_inner().unwrap_or_else(PoisonError::into_inner) {
            return Err(missed);
        }
        let answers = answers.into_inner().unwrap_or_else(PoisonError::into_inner);
        match job.screen.verdict(answers) {
            Some(verdict) => Ok(verdict.keep()),
            None => Err(Missed::Failed(UNREACHED.to_owned())),
        }
    }

    /// One window (classifier.ts evaluate with one classifier): its answer when it has a score, else the message the mail is
    /// held with, or that there was no room to ask.
    async fn window(&self, job: &Job<'_>, window: usize) -> Result<WindowAnswer, Missed> {
        let until = Instant::now() + self.permit_wait;
        // Its workspace's share first: over it, a window takes nothing the others could have.
        let mut share = Share::of(&self.shares, job.call.workspace);
        if !share.taken(until).await {
            return Err(Missed::Busy);
        }
        let Some(_room) = permit(&self.exchanges, until).await else {
            return Err(Missed::Busy);
        };
        // Not resolved in time is this process's (one that resolves to an error is the classifier's: network).
        let Some((looked, reused)) = self.addresses(until).await else {
            return Err(Missed::Busy);
        };
        let answer = match self.ask(job, window, looked, reused).await {
            Ok(answer) => answer,
            // What it resolved to before may no longer be the classifier's: forgotten, and resolved once more, by the same
            // time. What comes back then is this window's own, whatever it answers.
            Err(Stale) => {
                let Some((looked, _)) = self.addresses(until).await else {
                    return Err(Missed::Busy);
                };
                match self.ask(job, window, looked, false).await {
                    Ok(answer) => answer,
                    // Never: its address is not an earlier one's.
                    Err(Stale) => return Err(Missed::Busy),
                }
            }
        };
        match answer {
            Some(answer) if answer.score().is_some() => Ok(answer),
            Some(answer) => Err(Missed::Failed(answer.held_message())),
            None => Err(Missed::Failed(UNREACHED.to_owned())),
        }
    }

    /// One request (classifier.ts ask and jevQuestions), with its record and line. None when it is unmapped. [Stale], without
    /// either, when no connection was made to an address an earlier window resolved: nothing was asked.
    async fn ask(
        &self,
        job: &Job<'_>,
        window: usize,
        looked: Looked,
        reused: bool,
    ) -> Result<Option<WindowAnswer>, Stale> {
        let Some(body) = job.screen.request(window) else {
            return Ok(None);
        };
        let at = (self.now)();
        let in_flight = self.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        let counted = InFlight(&self.in_flight);
        let started = Instant::now();
        let mut timing = Timing::default();
        let request_bytes = body.len();
        let exchange = self.exchange(body, &looked, &mut timing, started);
        let ended = tokio::time::timeout(self.settings.deadline, exchange).await;
        drop(counted);
        // Not connected: refused, unreachable, reset, not shaken hands with, or none of it by the deadline. The addresses are
        // not used again.
        if !timing.connected
            && let Looked::Found(addresses) = &looked
        {
            locked(&self.names).forget(addresses);
            if reused {
                return Err(Stale);
            }
        }
        let ended = ended.unwrap_or_else(|_| {
            // AbortSignal.timeout: before the headers, or while the body was read.
            if timing.http_status.is_some() {
                timing.phase = Some("body");
                timing.response_bytes = Some(timing.read);
            } else {
                timing.phase = Some("headers");
            }
            let message = "The operation was aborted due to timeout";
            timing.error = Some(("TimeoutError", Some(message)));
            Ended::Unanswered(Unanswered::Timeout)
        });
        let answer = match ended {
            Ended::Answered(status, body) => job.screen.answer(window, status, &body),
            Ended::Unanswered(why) => job.screen.unanswered(window, why),
            Ended::Unmapped => None,
        };
        // A model that names the key would be stored with the verdict.
        let named = answer
            .as_ref()
            .and_then(WindowAnswer::score)
            .map(|s| s.model());
        let answer = match named {
            Some(model) if self.redacted(model) != model => None,
            _ => answer,
        };
        let ended = Recorded {
            at,
            ms: millis(started),
            in_flight,
            request_bytes,
            window,
            answer: answer.as_ref(),
            timing,
        };
        self.record(job, ended);
        Ok(answer)
    }

    /// The request's record and its CONTENT_SCREEN_CALL line (classifier.ts logCall), level info when it scored.
    fn record(&self, job: &Job<'_>, of: Recorded<'_>) {
        let (screen, call, timing) = (job.screen, job.call, of.timing);
        let outcome = match of.answer {
            Some(answer) => answer.outcome(),
            None => UNMAPPED.to_owned(),
        };
        // The key is taken out before anything is cut, so no cut leaves part of it.
        // What the classifier supplied is scrubbed whole first (TypeScript cuts it to 80, 40, 300 or 40, then scrubs).
        let own = |text: &str, max| bounded(&self.redacted(text), max);
        let request_id = timing
            .request_id
            .as_deref()
            .map(|id| own(&scrub(&self.redacted(id)), 80));
        locked(&job.records).push(CallRecord {
            at: of.at,
            workspace_id: own(call.workspace, 100),
            email_id: own(call.email_id, 100),
            kind: "transactional",
            required: screen.required(),
            region: own(call.region, 100),
            outcome: outcome.clone(),
            phase: timing.phase,
            http_status: timing.http_status,
            headers_ms: timing.headers_ms,
            ms: of.ms,
            request_bytes: of.request_bytes,
            response_bytes: timing.response_bytes,
            in_flight: of.in_flight,
            ses_in_flight: 0,
            window_index: of.window,
            windows: screen.windows(),
            // calls.ts text(): an empty one is null.
            request_id: request_id.clone().filter(|id| !id.is_empty()),
            sample_rate: 1.0,
        });
        let mut fields: Vec<(&'static str, Value)> = vec![
            ("code", json!("CONTENT_SCREEN_CALL")),
            ("emailId", json!(call.email_id)),
            ("workspaceId", json!(call.workspace)),
            ("region", json!(call.region)),
            ("kind", json!("transactional")),
            ("required", json!(screen.required())),
            ("window", json!(of.window)),
            ("windows", json!(screen.windows())),
            (
                "classifier",
                json!(screen.judge().classifier().name().as_str()),
            ),
            ("inFlight", json!(of.in_flight)),
            ("sesInFlight", json!(0)),
            ("requestBytes", json!(of.request_bytes)),
        ];
        let header =
            |value: Option<String>, max| value.map(|v| json!(own(&scrub(&self.redacted(&v)), max)));
        let optional = [
            ("headersMs", timing.headers_ms.map(|v| json!(v))),
            ("httpStatus", timing.http_status.map(|v| json!(v))),
            ("requestId", request_id.map(|v| json!(v))),
            ("cfRay", header(timing.cf_ray, 40)),
            ("serverTiming", header(timing.server_timing, 300)),
            ("retryAfter", header(timing.retry_after, 40)),
            ("responseBytes", timing.response_bytes.map(|v| json!(v))),
            ("ms", Some(json!(of.ms))),
            ("outcome", Some(json!(outcome))),
            ("phase", timing.phase.map(|v| json!(v))),
            ("errorType", timing.error.map(|(t, _)| json!(t))),
            (
                "errorMessage",
                timing.error.and_then(|(_, m)| m).map(|v| json!(v)),
            ),
        ];
        fields.extend(
            optional
                .into_iter()
                .filter_map(|(name, value)| value.map(|v| (name, v))),
        );
        let score = of.answer.and_then(WindowAnswer::score);
        if let Some(score) = score {
            fields.extend([
                ("score", json!(score.spam())),
                ("threshold", json!(score.threshold())),
                ("model", json!(score.model())),
            ]);
        }
        self.log(job, if score.is_some() { "info" } else { "warn" }, fields);
    }

    /// Writes a line, every string in it without the key and scrubbed as TypeScript's log does.
    fn log(&self, job: &Job<'_>, level: &'static str, mut fields: Vec<(&'static str, Value)>) {
        for (_, value) in &mut fields {
            if let Value::String(text) = value {
                *text = scrub(&self.redacted(text));
            }
        }
        crate::log::write(level, fields.clone());
        locked(&job.logs).push(LogLine { level, fields });
    }

    /// The text without the classifier's key.
    fn redacted(&self, text: &str) -> String {
        text.replace(&self.settings.transport.key.0, "[redacted]")
    }

    /// One POST of `body` to the classifier and how it ended, as jevQuestions makes it: what its name resolved to, TCP, TLS
    /// (the built-in roots, the endpoint's name, HTTP/1.1), the request, the status, at most 32,768 body bytes and one more.
    /// The caller's deadline covers all of it but the lookup, which came before ([Client::addresses]).
    async fn exchange(
        &self,
        body: String,
        looked: &Looked,
        timing: &mut Timing,
        started: Instant,
    ) -> Ended {
        let transport = &self.settings.transport;
        let endpoint = &transport.endpoint;
        let Looked::Found(addresses) = looked else {
            return network(timing, "headers");
        };
        let Some(stream) = connected(addresses.clone()).await else {
            return network(timing, "headers");
        };
        stream.set_nodelay(true).unwrap_or_default();
        #[cfg(test)]
        if endpoint.plain {
            timing.connected = true;
            return http(stream, transport, body, timing, started).await;
        }
        #[cfg(feature = "lab-loopback-classifier")]
        if let Some(address) = endpoint.loopback {
            let name = ServerName::IpAddress(address.ip().into());
            let Some(tls) = &self.lab_tls else {
                return network(timing, "headers");
            };
            return match tls.connect(name, stream).await {
                Ok(stream) => {
                    timing.connected = true;
                    http(stream, transport, body, timing, started).await
                }
                Err(_) => network(timing, "headers"),
            };
        }
        let Ok(name) = ServerName::try_from(endpoint.host.clone()) else {
            return network(timing, "headers");
        };
        match self.tls.connect(name, stream).await {
            Ok(stream) => {
                timing.connected = true;
                http(stream, transport, body, timing, started).await
            }
            Err(_) => network(timing, "headers"),
        }
    }

    /// What the classifier's name resolves to: what it did less than [REUSE_MS] ago, or what the one resolution in flight
    /// ends with, begun here if there is none. None when that is not known by `until`; the resolution, which nothing can
    /// stop, goes on for those who come after. Whether it is the former: what an earlier window resolved.
    async fn addresses(&self, until: Instant) -> Option<(Looked, bool)> {
        let endpoint = &self.settings.transport.endpoint;
        #[cfg(test)]
        if let Some(address) = endpoint.via {
            return Some((Looked::Found(vec![address]), false));
        }
        #[cfg(feature = "lab-loopback-classifier")]
        if let Some(address) = endpoint.loopback {
            return Some((Looked::Found(vec![address]), false));
        }
        let (mut waiting, begun) = {
            let mut names = locked(&self.names);
            if let Some(addresses) = names.fresh((self.now)()) {
                return Some((Looked::Found(addresses), true));
            }
            match &names.resolving {
                Some(waiting) => (waiting.clone(), None),
                None => {
                    let (sender, waiting) = watch::channel(None);
                    names.resolving = Some(waiting.clone());
                    let begun = Resolving {
                        names: self.names.clone(),
                        sender,
                        ended: None,
                    };
                    (waiting, Some(begun))
                }
            }
        };
        if let Some(begun) = begun {
            let (resolve, now) = (self.resolve.clone(), self.now.clone());
            let (host, port) = (endpoint.host.clone(), endpoint.port);
            tokio::task::spawn_blocking(move || {
                let looked = resolve(&host, port).map_or(Looked::Failed, Looked::Found);
                begun.end(now(), looked);
            });
        }
        let looked = tokio::time::timeout_at(until, waiting.wait_for(Option::is_some)).await;
        // Not in time, or its resolver died.
        Some((looked.ok()?.ok()?.clone()?, false))
    }

    #[cfg(test)]
    fn with_clock(mut self, now: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.now = now;
        self
    }

    #[cfg(test)]
    fn with_deadline(mut self, deadline: Duration) -> Self {
        self.settings.deadline = deadline;
        self
    }
}

/// What a request's record is made of.
struct Recorded<'a> {
    at: u64,
    ms: u64,
    in_flight: usize,
    request_bytes: usize,
    window: usize,
    answer: Option<&'a WindowAnswer>,
    timing: Timing,
}

// ----- One exchange ------------------------------------------------------------------------------------------------

/// The first address that accepts, in node's order (the families in turn, the first address's first), each but the last
/// tried for [ATTEMPT].
async fn connected(addresses: Vec<SocketAddr>) -> Option<TcpStream> {
    let first = addresses.first()?.is_ipv4();
    let (mut one, mut other): (VecDeque<_>, VecDeque<_>) =
        addresses.into_iter().partition(|a| a.is_ipv4() == first);
    while let Some(address) = one.pop_front() {
        let attempt = TcpStream::connect(address);
        if one.is_empty() && other.is_empty() {
            return attempt.await.ok();
        }
        if let Ok(Ok(stream)) = tokio::time::timeout(ATTEMPT, attempt).await {
            return Some(stream);
        }
        if !other.is_empty() {
            std::mem::swap(&mut one, &mut other);
        }
    }
    None
}

/// A failed request, as fetch's TypeError says it.
fn network(timing: &mut Timing, phase: &'static str) -> Ended {
    timing.phase = Some(phase);
    timing.error = Some(("TypeError", (phase == "headers").then_some("fetch failed")));
    Ended::Unanswered(Unanswered::Network)
}

/// Whether the connection was lost, which is all that fetch and this are known to call alike: a reset, or an end where
/// something had to come (`ends`: where an end of the connection is not itself the end of the body).
fn lost(error: &hyper::Error, ends: bool) -> bool {
    if error.is_parse() || error.is_user() {
        return false;
    }
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if let Some(cause) = cause.downcast_ref::<io::Error>() {
            return match cause.kind() {
                io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected => ends,
                io::ErrorKind::UnexpectedEof => ends,
                _ => false,
            };
        }
        source = cause.source();
    }
    ends && (error.is_incomplete_message() || error.is_closed() || error.is_canceled())
}

/// A response header for the record, as Headers.get gives it: every value, joined, its bytes as Latin-1.
fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter().peekable();
    values.peek()?;
    let values: Vec<String> = values
        .map(|v| v.as_bytes().iter().copied().map(char::from).collect())
        .collect();
    Some(values.join(", "))
}

/// Whether undici frames and reads this head as hyper does (see the module doc).
fn framed_alike(version: Version, headers: &HeaderMap) -> bool {
    let size: usize = headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len())
        .sum();
    let lengths: Vec<_> = headers.get_all(CONTENT_LENGTH).iter().collect();
    let encodings: Vec<_> = headers.get_all(TRANSFER_ENCODING).iter().collect();
    let length_ok = match lengths.as_slice() {
        [] => true,
        [length] => {
            encodings.is_empty()
                && !length.is_empty()
                && length.as_bytes().iter().all(u8::is_ascii_digit)
        }
        _ => false,
    };
    let chunked = match encodings.as_slice() {
        [] => true,
        [encoding] => version == Version::HTTP_11 && encoding.as_bytes() == b"chunked",
        _ => false,
    };
    matches!(version, Version::HTTP_10 | Version::HTTP_11)
        && size < HEADER_BYTES
        && length_ok
        && chunked
}

/// What hyper takes and undici does not, as seen in the bytes: in the head, a line that ended in a bare LF; after it, were
/// it chunked, anything but digits, CRLF, the data, CRLF and the empty last chunk (hyper lets extensions, spaces and
/// trailers by; see the module doc).
#[derive(Default)]
struct Odd {
    head: AtomicBool,
    chunks: AtomicBool,
}

/// Where in a chunked body.
#[derive(Clone, Copy)]
enum Chunk {
    /// The size so far; whether it has a digit.
    Size(usize, bool),
    SizeEnd(usize),
    Data(usize),
    DataCr(bool),
    DataEnd(bool),
    Over,
}

impl Chunk {
    /// The next place, or None for a byte that has none in the strict form.
    fn next(self, byte: u8) -> Option<Self> {
        Some(match (self, byte) {
            (Chunk::Size(size, true), b'\r') => Chunk::SizeEnd(size),
            (Chunk::Size(size, _), _) => {
                let digit = char::from(byte).to_digit(16)?;
                let size = size
                    .checked_mul(16)?
                    .checked_add(usize::try_from(digit).ok()?)?;
                Chunk::Size(size, true)
            }
            (Chunk::SizeEnd(0), b'\n') => Chunk::DataCr(true),
            (Chunk::SizeEnd(size), b'\n') => Chunk::Data(size),
            (Chunk::Data(1), _) => Chunk::DataCr(false),
            (Chunk::Data(left), _) => Chunk::Data(left.checked_sub(1)?),
            (Chunk::DataCr(last), b'\r') => Chunk::DataEnd(last),
            (Chunk::DataEnd(false), b'\n') => Chunk::Size(0, false),
            (Chunk::DataEnd(true), b'\n') | (Chunk::Over, _) => Chunk::Over,
            _ => return None,
        })
    }
}

/// The bytes of a connection, watched for what is [Odd].
struct Lines<T> {
    io: T,
    odd: Arc<Odd>,
    /// The bytes of the line so far, its CR not counted; the last byte; whether a line has begun.
    line: usize,
    last: u8,
    begun: bool,
    /// Once the head is over.
    chunk: Option<Chunk>,
}

impl<T> Lines<T> {
    fn watch(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if let Some(chunk) = self.chunk {
                self.chunk = Some(chunk.next(byte).unwrap_or_else(|| {
                    self.odd.chunks.store(true, Ordering::Relaxed);
                    Chunk::Over
                }));
                continue;
            }
            if byte == b'\n' {
                if self.last != b'\r' {
                    self.odd.head.store(true, Ordering::Relaxed);
                }
                // An empty line ends the head, or comes before it.
                if self.begun && self.line == 0 {
                    self.chunk = Some(Chunk::Size(0, false));
                }
                self.line = 0;
            } else if byte != b'\r' {
                self.begun = true;
                self.line += 1;
            }
            self.last = byte;
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Lines<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if let Some(bytes) = buf.filled().get(before..) {
            self.watch(bytes);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Lines<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

async fn http<T: AsyncRead + AsyncWrite + Unpin + Send>(
    io: T,
    transport: &Transport,
    body: String,
    timing: &mut Timing,
    started: Instant,
) -> Ended {
    let odd = Arc::new(Odd::default());
    let io = Lines {
        io,
        odd: odd.clone(),
        line: 0,
        last: 0,
        begun: false,
        chunk: None,
    };
    let mut builder = http1::Builder::new();
    builder.max_buf_size(ANSWER_BYTES).max_headers(HEADERS);
    let Ok((mut sender, connection)) = builder.handshake::<_, Body>(TokioIo::new(io)).await else {
        return Ended::Unmapped;
    };
    let length = body.len();
    let request = hyper::Request::builder()
        .method(Method::POST)
        .uri(transport.endpoint.path.as_str())
        .header(AUTHORIZATION, format!("Bearer {}", transport.key.0))
        .header(CONTENT_TYPE, "application/json")
        .header(HOST, transport.endpoint.host.as_str())
        .header(CONTENT_LENGTH, length)
        .body(Body::from(body));
    let Ok(mut request) = request else {
        return Ended::Unmapped;
    };
    let informed = Arc::new(AtomicBool::new(false));
    let seen = informed.clone();
    hyper::ext::on_informational(&mut request, move |_| seen.store(true, Ordering::Relaxed));
    let exchange = async {
        let response = match sender.send_request(request).await {
            Ok(response) => response,
            Err(error) if lost(&error, true) && !odd.head.load(Ordering::Relaxed) => {
                return network(timing, "headers");
            }
            Err(_) => return Ended::Unmapped,
        };
        let status = response.status().as_u16();
        let headers = response.headers();
        timing.headers_ms = Some(millis(started));
        timing.http_status = Some(status);
        timing.request_id =
            header(headers, "x-typesafe-request-id").or_else(|| header(headers, "x-request-id"));
        timing.cf_ray = header(headers, "cf-ray");
        timing.server_timing = header(headers, "server-timing");
        timing.retry_after = header(headers, "retry-after");
        if status < 200
            || informed.load(Ordering::Relaxed)
            || odd.head.load(Ordering::Relaxed)
            || !framed_alike(response.version(), headers)
        {
            return Ended::Unmapped;
        }
        // Not ok: the body is never read (jevQuestions cancels it). A null body status: nothing to read either.
        if !(200..=299).contains(&status) || matches!(status, 204 | 205) {
            return Ended::Answered(status, Vec::new());
        }
        // An encoded answer, which fetch decodes.
        let encoded = headers
            .get_all(CONTENT_ENCODING)
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
        if encoded {
            return Ended::Unmapped;
        }
        let ends = headers.contains_key(CONTENT_LENGTH) || headers.contains_key(TRANSFER_ENCODING);
        let chunked = headers.contains_key(TRANSFER_ENCODING);
        let odd = || chunked && odd.chunks.load(Ordering::Relaxed);
        let mut body = response.into_body();
        let mut read = Vec::new();
        loop {
            match poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                None => break,
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    timing.read += data.len();
                    // What passes the cap is counted, and kept only to one byte past it (jevQuestions: bytes +=
                    // value.length).
                    let room = (ANSWER_BYTES + 1).saturating_sub(read.len());
                    read.extend_from_slice(data.get(..room).unwrap_or(&data));
                    if timing.read > ANSWER_BYTES {
                        break;
                    }
                }
                Some(Err(error)) => {
                    if lost(&error, ends) && !odd() {
                        timing.response_bytes = Some(timing.read);
                        return network(timing, "body");
                    }
                    return Ended::Unmapped;
                }
            }
        }
        timing.response_bytes = Some(timing.read);
        if odd() {
            return Ended::Unmapped;
        }
        Ended::Answered(status, read)
    };
    // The connection is driven here, in the same future: when this returns or is dropped, the socket goes with it.
    let mut connection = pin!(connection);
    let mut exchange = pin!(exchange);
    let mut ended = false;
    poll_fn(|cx| {
        if let Poll::Ready(answer) = exchange.as_mut().poll(cx) {
            return Poll::Ready(answer);
        }
        if !ended && connection.as_mut().poll(cx).is_ready() {
            ended = true;
            // What the connection delivered may still be read: poll once more.
            if let Poll::Ready(answer) = exchange.as_mut().poll(cx) {
                return Poll::Ready(answer);
            }
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
pub(crate) mod tests;
