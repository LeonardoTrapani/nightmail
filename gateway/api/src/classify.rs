//! The hosted screen's classifier client (api/src/screening/classifier.ts screenSnapshot, evaluate, jevQuestions;
//! api/src/config.ts 225-244, 305, 412-415, 483-484): the configuration, one HTTPS exchange, a mail's windows with
//! failover under the breaker, the verdict cache, and the call records and log lines. Every decision is screen.rs's
//! (requests, cache key, read_answer, Breaker, verdict, decide); this is configuration, I/O, concurrency and time.
//! Its lines are CONTENT_SCREEN_CALL per request, then CONTENT_SCREEN_HELD or CONTENT_REJECTED_SPAM for the mail
//! (front-door.ts:389, 402); the request's own line is the flow's.
//! Not wired to any route.
//!
//! Bounds. One exchange is one future: TCP, TLS and the HTTP/1.1 connection are driven inside it and nothing is
//! spawned, so the deadline (or a caller that stops waiting) drops the socket with it. The one thing that can outlive
//! it is the name lookup, which tokio runs on its blocking pool (getaddrinfo cannot be cancelled; the system resolver
//! bounds it). At most 32,768 answer bytes are kept, and hyper's read buffer is capped at the same. A mail asks at most
//! four windows at once, each one request at a time (the primary, then the fallback), and TypeScript has no cap on
//! classifier requests per process for these configurations (JEVF_MAX_CONCURRENCY bounds JevF only as the fallback,
//! which only the shadow configuration has, and that is not Rust's). So the worst case is sends in flight x 4 windows x
//! 1 request: behind the listener's cap (NIGHTMAIL_MAX_CONNECTIONS, 1,024 by default) at most 4,096 classifier
//! connections, each at most 500 ms. Connections are not reused (TypeScript's fetch may keep one alive): every request
//! pays a TCP and TLS handshake inside its deadline.
//!
//! What TypeScript's fetch sends or does that this does not: it adds accept, accept-language, accept-encoding,
//! user-agent and sec-fetch-mode (undici; the Workers runtime adds its own), may decompress an answer, and may reuse
//! a connection. This sends authorization and content-type exactly as TypeScript passes them (the vectors'
//! headersAsSent), and host and content-length, which HTTP/1.1 needs and fetch sends too. Without accept-encoding the
//! classifier answers uncompressed; an answer with a content-encoding all the same is [Unusable::Unreadable], held, as
//! is any transport oddity this cannot map exactly to a TypeScript outcome. None of the missing headers is part of
//! what the classifier reads: the question is the body.
//!
//! Not reproduced from classifier.ts: after one window fails, TypeScript's other workers keep asking the remaining
//! windows (Promise.all has already failed) and record those requests later; Rust stops asking and drops the requests
//! in flight, with the same outcome (held). The error type and message of a failed request are TypeScript's
//! (TimeoutError, TypeError "fetch failed" as Node writes them), never Rust's own.

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use axum::body::{Body, HttpBody};
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use axum::http::{HeaderMap, Method};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::clock;
use crate::config::Invalid;
use crate::respond::Failure;
use crate::screen::{
    ANSWER_BYTES, Answer, Ask, Breaker, Classifier, Classifiers, Mode, Name, Next, Outcome, Policy,
    Score, Screen, Screenable, Screening, Threshold, Unusable, Verdict, Which, alone, read_answer,
};

/// Jev's deadline, alone or as the fallback, and JevF's as the primary at most (classifier.ts DEADLINE_MS; classifier.json
/// failover.configuration primaryDeadlineMs, fallbackDeadlineMs.jev).
const DEADLINE: Duration = Duration::from_millis(500);
/// Windows asked at once per mail (classifier.ts WINDOW_CONCURRENCY; failover.configuration windowConcurrency): Jev as the
/// fallback keeps it (failoverConcurrency.jevAsFallback).
const WINDOW_CONCURRENCY: usize = 4;
/// The verdict cache (classifier.ts TTL_MS, MAX_ENTRIES; failover.configuration verdictCache).
const CACHE_TTL_MS: u64 = 3_600_000;
const CACHE_ENTRIES: usize = 5000;

/// classifier.ts QUESTIONS as JSON.stringify writes it: classifier.json request.questionsJson, the bytes TypeScript sends.
static QUESTIONS: LazyLock<Option<String>> = LazyLock::new(|| {
    let fixture: Value =
        serde_json::from_str(include_str!("../fixtures/hosted/classifier.json")).ok()?;
    fixture["request"]["questionsJson"]
        .as_str()
        .map(str::to_owned)
});

// ----- Configuration -----------------------------------------------------------------------------------------------

/// A classifier key: sent as the bearer token and nowhere else. Its Debug prints nothing of it.
#[derive(Clone)]
pub(crate) struct Key(String);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key")
    }
}

/// An endpoint in the one form whose request fetch would send exactly as this does: https, a lowercase host name (not
/// ending in a number, which WHATWG reads as IPv4), a port other than 443 or none, and a path of unreserved characters;
/// no credentials, query or fragment.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Endpoint {
    host: String,
    port: u16,
    path: String,
    /// A test's loopback fake: connected at this address instead of the host's, over TLS or (plain) not. Never outside
    /// tests.
    #[cfg(test)]
    via: Option<std::net::SocketAddr>,
    #[cfg(test)]
    plain: bool,
}

impl Endpoint {
    fn parse(text: &str) -> Option<Self> {
        let rest = text.strip_prefix("https://")?;
        let (authority, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => {
                let canonical = !port.is_empty()
                    && !port.starts_with('0')
                    && port.bytes().all(|b| b.is_ascii_digit());
                let port: u16 = port
                    .parse()
                    .ok()
                    .filter(|p| canonical && *p != 443 && *p != 0)?;
                (host, port)
            }
            None => (authority, 443),
        };
        let label = |l: &str| {
            (1..=63).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        };
        let labels: Vec<&str> = host.split('.').collect();
        let numeric = labels
            .last()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
        let path_ok = path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b));
        (host.len() <= 253 && labels.iter().all(|l| label(l)) && !numeric && path_ok).then(|| {
            Self {
                host: host.to_owned(),
                port,
                path: path.to_owned(),
                #[cfg(test)]
                via: None,
                #[cfg(test)]
                plain: false,
            }
        })
    }

    /// The Host header: the port only when it is not 443.
    fn authority(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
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
    classifiers: Classifiers,
    primary: Transport,
    fallback: Option<Transport>,
    primary_deadline: Duration,
    /// JEV_MESSAGE_LIMIT_BYTES.
    limit_bytes: usize,
    /// A JEVF_* setting was set but invalid: TypeScript turned JevF off (and said so, OPTIONAL_FEATURE_DISABLED).
    pub jevf_disabled: bool,
}

impl Settings {
    pub(crate) fn classifiers(&self) -> &Classifiers {
        &self.classifiers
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
    settled(&[
        jev_key.as_ref().err(),
        jev_endpoint.as_ref().err(),
        jev_model.as_ref().err(),
        mode.as_ref().err(),
        wanted.as_ref().err(),
        jev_threshold.as_ref().err(),
        limit_bytes.as_ref().err(),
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
    let primary = if jevf.is_some() { wanted } else { Name::Jev };
    let jev = (
        Classifier::new(Name::Jev, jev_url, jev_model, jev_threshold),
        Transport {
            key: jev_key,
            endpoint: jev_endpoint,
        },
    );
    let jevf = jevf.map(|(key, (url, endpoint), model, deadline, threshold)| {
        (
            Classifier::new(Name::JevF, url, model, threshold),
            Transport { key, endpoint },
            deadline,
        )
    });
    let questions = QUESTIONS
        .clone()
        .ok_or(Problem::NotRusts("the questions fixture is unreadable"))?;
    let (classifiers, primary_transport, fallback, primary_deadline) = match (primary, jevf) {
        (Name::JevF, Some((jevf, transport, deadline))) => {
            let deadline = DEADLINE.min(Duration::from_millis(deadline.into()));
            (
                Classifiers::new(jevf, Some(jev.0), questions, mode),
                transport,
                Some(jev.1),
                deadline,
            )
        }
        (Name::Jev, None) => (
            Classifiers::new(jev.0, None, questions, mode),
            jev.1,
            None,
            DEADLINE,
        ),
        // Primary jev with JevF configured: TypeScript's shadow (config.ts 483) asks JevF beside every Jev request.
        (Name::Jev, Some(_)) => {
            return Ok(Loaded::NotRusts(
                "JEV_SCREEN_PRIMARY=jev with JevF configured: TypeScript runs the shadow classifier",
            ));
        }
        (Name::JevF, None) => return Err(Problem::NotRusts("JevF primary without JevF")),
    };
    let classifiers =
        classifiers.ok_or(Problem::NotRusts("the questions fixture is not an object"))?;
    Ok(Loaded::Rust(Box::new(Settings {
        classifiers,
        primary: primary_transport,
        fallback,
        primary_deadline,
        limit_bytes: limit_bytes as usize,
        jevf_disabled,
    })))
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

/// A mail's screen: its outcome (or its refusal), and the records and lines its requests made, in the order they ended.
pub(crate) struct Screened {
    pub result: Result<Outcome, Failure>,
    pub records: Vec<CallRecord>,
    pub logs: Vec<LogLine>,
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
    entries: HashMap<String, (u64, Verdict)>,
    order: VecDeque<String>,
}

impl Cache {
    fn hit(&mut self, key: &str, now: u64) -> Option<Verdict> {
        let (expires, verdict) = self.entries.get(key)?;
        if *expires > now {
            return Some(verdict.clone());
        }
        self.entries.remove(key);
        self.order.retain(|k| k != key);
        None
    }

    fn keep(&mut self, key: String, verdict: Verdict, expires: u64) {
        // Map.set on a key it holds keeps the key where it was.
        if self
            .entries
            .insert(key.clone(), (expires, verdict))
            .is_none()
        {
            self.order.push_back(key);
        }
        while self.entries.len() > CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

/// What a screen in flight ends with: the verdict, or the message of the failure that held it.
type Flown = Result<Verdict, String>;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ----- The client --------------------------------------------------------------------------------------------------

/// One per process: the configuration, the TLS client, the primary's breaker, the verdict cache and the screens in
/// flight (classifier.ts primaryBreakers, cache, flights).
pub(crate) struct Client {
    settings: Box<Settings>,
    tls: TlsConnector,
    breaker: Mutex<Breaker>,
    cache: Mutex<Cache>,
    flights: Mutex<HashMap<String, watch::Receiver<Option<Flown>>>>,
    in_flight: AtomicUsize,
    /// Milliseconds since 1970: the breaker's and the cache's time.
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// The deadlines: the primary's, the fallback's.
    deadlines: (Duration, Duration),
}

/// Removes a screen from the ones in flight when its leader ends, however it ends: those waiting on it then hold.
struct Leading<'c> {
    flights: &'c Mutex<HashMap<String, watch::Receiver<Option<Flown>>>>,
    key: String,
}

impl Drop for Leading<'_> {
    fn drop(&mut self) {
        locked(self.flights).remove(&self.key);
    }
}

/// What one request ended with, for its record and line.
#[derive(Default)]
struct Timing {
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

const UNREACHED: &str = "The content classifier could not be reached.";

/// The message TypeScript holds a mail with (classifier.ts jevQuestions and ask): CONTENT_SCREEN_HELD's message.
fn held_message(answer: &Answer) -> String {
    match answer {
        Answer::Unusable(Unusable::Invalid | Unusable::Unreadable) => {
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
        let provider = CryptoProvider::get_default()?.clone();
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // HTTP/1.1 only: fetch's request is one, and no server can choose another.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let deadlines = (settings.primary_deadline, DEADLINE);
        Some(Self {
            settings,
            tls: TlsConnector::from(Arc::new(config)),
            breaker: Mutex::new(Breaker::new()),
            cache: Mutex::new(Cache::default()),
            flights: Mutex::new(HashMap::new()),
            in_flight: AtomicUsize::new(0),
            now: Arc::new(|| u64::try_from(clock::unix_ms()).unwrap_or(0)),
            deadlines,
        })
    }

    pub(crate) fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Screens one mail under `policy` (classifier.ts screenSnapshot): refused or decided without asking when screen.rs
    /// says so; else from the verdict cache, from a screen of the same mail already in flight, or by asking its windows.
    /// Its CONTENT_SCREEN_CALL lines are written as its requests end, and CONTENT_SCREEN_HELD when it is held.
    pub(crate) async fn screen(
        &self,
        mail: &Screenable<'_>,
        policy: &Policy,
        call: &Call<'_>,
    ) -> Screened {
        let screen = match mail.screen(
            policy,
            &self.settings.classifiers,
            call.workspace,
            self.settings.limit_bytes,
        ) {
            Screening::Decided(outcome) => {
                return Screened {
                    result: Ok(outcome),
                    records: Vec::new(),
                    logs: Vec::new(),
                };
            }
            Screening::Refused(failure) => {
                return Screened {
                    result: Err(failure),
                    records: Vec::new(),
                    logs: Vec::new(),
                };
            }
            Screening::Ask(screen) => screen,
        };
        let key = screen.cache_key().to_owned();
        let now = (self.now)();
        if let Some(verdict) = locked(&self.cache).hit(&key, now) {
            return Screened {
                result: Ok(screen.decide(Some(&verdict))),
                records: Vec::new(),
                logs: Vec::new(),
            };
        }
        let joined = {
            let mut flights = locked(&self.flights);
            match flights.get(&key) {
                Some(waiting) => Err(waiting.clone()),
                None => {
                    let (sender, receiver) = watch::channel(None);
                    flights.insert(key.clone(), receiver);
                    Ok(sender)
                }
            }
        };
        let (flown, records, logs) = match joined {
            Err(mut waiting) => {
                let flown = match waiting.wait_for(Option::is_some).await {
                    Ok(flown) => flown.clone().unwrap_or_else(|| Err(UNREACHED.to_owned())),
                    Err(_) => Err(UNREACHED.to_owned()),
                };
                (flown, Vec::new(), Vec::new())
            }
            Ok(sender) => {
                let leading = Leading {
                    flights: &self.flights,
                    key: key.clone(),
                };
                let made = Mutex::new((Vec::new(), Vec::new()));
                let flown = self.windows(&screen, call, &made).await;
                if let Ok(verdict) = &flown {
                    locked(&self.cache).keep(
                        key,
                        verdict.clone(),
                        now.saturating_add(CACHE_TTL_MS),
                    );
                }
                sender.send_replace(Some(flown.clone()));
                drop(leading);
                let (records, logs) = made.into_inner().unwrap_or_else(PoisonError::into_inner);
                (flown, records, logs)
            }
        };
        let mut logs = logs;
        let result = match flown {
            Ok(verdict) => {
                let outcome = screen.decide(Some(&verdict));
                // front-door.ts:389: the rejection's own line (the request's line, with the 422, is the flow's).
                if outcome == Outcome::Rejected {
                    let score = verdict.score();
                    let line = LogLine {
                        level: "warn",
                        fields: vec![
                            ("code", json!("CONTENT_REJECTED_SPAM")),
                            ("workspaceId", json!(call.workspace)),
                            ("emailId", json!(call.email_id)),
                            ("spam", json!(score.spam())),
                            ("model", json!(score.model())),
                            ("threshold", json!(score.threshold())),
                        ],
                    };
                    crate::log::write(line.level, line.fields.clone());
                    logs.push(line);
                }
                outcome
            }
            Err(message) => {
                let line = LogLine {
                    level: "warn",
                    fields: vec![
                        ("code", json!("CONTENT_SCREEN_HELD")),
                        ("workspaceId", json!(call.workspace)),
                        ("emailId", json!(call.email_id)),
                        ("region", json!(call.region)),
                        ("kind", json!("transactional")),
                        ("required", json!(screen.required())),
                        ("message", json!(message)),
                    ],
                };
                crate::log::write(line.level, line.fields.clone());
                logs.push(line);
                screen.decide(None)
            }
        };
        Screened {
            result: Ok(result),
            records,
            logs,
        }
    }

    /// Every window, four at a time, in order (classifier.ts screenSnapshot's workers): the verdict once all answered,
    /// or the first failure's message, at which the windows still in flight are dropped.
    async fn windows(
        &self,
        screen: &Screen<'_, '_>,
        call: &Call<'_>,
        made: &Mutex<(Vec<CallRecord>, Vec<LogLine>)>,
    ) -> Flown {
        let windows = screen.windows();
        let mut answers: Vec<Option<Score>> = vec![None; windows];
        type Running<'f> =
            Pin<Box<dyn Future<Output = (usize, Result<Score, String>)> + Send + 'f>>;
        let mut running: Vec<Running<'_>> = Vec::new();
        let mut next = 0;
        loop {
            while running.len() < WINDOW_CONCURRENCY && next < windows {
                let window = next;
                next += 1;
                running.push(Box::pin(async move {
                    (window, self.window(screen, window, call, made).await)
                }));
            }
            if running.is_empty() {
                break;
            }
            let (at, (window, answered)) = poll_fn(|cx| {
                for (at, future) in running.iter_mut().enumerate() {
                    if let Poll::Ready(done) = future.as_mut().poll(cx) {
                        return Poll::Ready((at, done));
                    }
                }
                Poll::Pending
            })
            .await;
            drop(running.swap_remove(at));
            match answered {
                Ok(score) => {
                    if let Some(slot) = answers.get_mut(window) {
                        *slot = Some(score);
                    }
                }
                Err(message) => return Err(message),
            }
        }
        screen.verdict(answers).ok_or_else(|| UNREACHED.to_owned())
    }

    /// One window (classifier.ts evaluate): the primary under the breaker, then the fallback when the primary's failure
    /// fails over or the breaker is open; with one classifier, it alone.
    async fn window(
        &self,
        screen: &Screen<'_, '_>,
        window: usize,
        call: &Call<'_>,
        made: &Mutex<(Vec<CallRecord>, Vec<LogLine>)>,
    ) -> Result<Score, String> {
        let (primary_deadline, fallback_deadline) = self.deadlines;
        if self.settings.fallback.is_none() {
            let answer = self
                .ask(
                    screen,
                    window,
                    Which::Primary,
                    primary_deadline,
                    None,
                    call,
                    made,
                )
                .await;
            return match alone(answer.clone()) {
                Next::Scored(score) => Ok(score),
                _ => Err(held_message(&answer)),
            };
        }
        let first = locked(&self.breaker).first((self.now)());
        let reason = match first {
            Ask::Primary(_) => {
                let answer = self
                    .ask(
                        screen,
                        window,
                        Which::Primary,
                        primary_deadline,
                        None,
                        call,
                        made,
                    )
                    .await;
                let outcome = answer.outcome();
                match locked(&self.breaker).answered(first, answer.clone(), (self.now)()) {
                    Next::Scored(score) => return Ok(score),
                    Next::Held => return Err(held_message(&answer)),
                    Next::Ask(_) => outcome,
                }
            }
            Ask::Fallback => "primary_breaker".to_owned(),
        };
        let answer = self
            .ask(
                screen,
                window,
                Which::Fallback,
                fallback_deadline,
                Some(reason),
                call,
                made,
            )
            .await;
        match alone(answer.clone()) {
            Next::Scored(score) => Ok(score),
            _ => Err(held_message(&answer)),
        }
    }

    /// One request (classifier.ts ask and jevQuestions), with its record and line.
    #[allow(clippy::too_many_arguments)]
    async fn ask(
        &self,
        screen: &Screen<'_, '_>,
        window: usize,
        which: Which,
        deadline: Duration,
        failover_reason: Option<String>,
        call: &Call<'_>,
        made: &Mutex<(Vec<CallRecord>, Vec<LogLine>)>,
    ) -> Answer {
        let at = (self.now)();
        let in_flight = self.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        let started = Instant::now();
        let mut timing = Timing::default();
        let classifier = screen.classifiers().get(which);
        let transport = match which {
            Which::Primary => Some(&self.settings.primary),
            Which::Fallback => self.settings.fallback.as_ref(),
        };
        let body = screen.request(window, which);
        let request_bytes = body.as_ref().map_or(0, String::len);
        let answer = match (classifier, transport, body) {
            (Some(classifier), Some(transport), Some(body)) => {
                match tokio::time::timeout(
                    deadline,
                    exchange(&self.tls, transport, body, classifier, &mut timing),
                )
                .await
                {
                    Ok(answer) => answer,
                    Err(_) => {
                        // AbortSignal.timeout: before the headers, or while the body was read.
                        if timing.http_status.is_some() {
                            timing.phase = Some("body");
                            timing.response_bytes = Some(timing.read);
                        } else {
                            timing.phase = Some("headers");
                        }
                        timing.error = Some((
                            "TimeoutError",
                            Some("The operation was aborted due to timeout"),
                        ));
                        Answer::Unusable(Unusable::Timeout)
                    }
                }
            }
            // Never: the screen and the configuration are one. Held, never asked.
            _ => Answer::Unusable(Unusable::Unreadable),
        };
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
        let ms = millis(started);
        let name = classifier.map_or(Name::Jev, Classifier::name);
        self.recorded(
            RecordOf {
                at,
                ms,
                in_flight,
                request_bytes,
                window,
                which: name,
                failover_reason,
                answer: &answer,
                timing,
            },
            screen,
            call,
            made,
        );
        answer
    }

    /// The request's record and its CONTENT_SCREEN_CALL line (classifier.ts logCall), level info when it scored.
    fn recorded(
        &self,
        of: RecordOf<'_>,
        screen: &Screen<'_, '_>,
        call: &Call<'_>,
        made: &Mutex<(Vec<CallRecord>, Vec<LogLine>)>,
    ) {
        let RecordOf {
            at,
            ms,
            in_flight,
            request_bytes,
            window,
            which,
            failover_reason,
            answer,
            timing,
        } = of;
        let outcome = answer.outcome();
        let record = CallRecord {
            at,
            workspace_id: bounded(call.workspace, 100),
            email_id: bounded(call.email_id, 100),
            kind: "transactional",
            required: screen.required(),
            region: bounded(call.region, 100),
            outcome: outcome.clone(),
            phase: timing.phase,
            http_status: timing.http_status,
            headers_ms: timing.headers_ms,
            ms,
            request_bytes,
            response_bytes: timing.response_bytes,
            in_flight,
            ses_in_flight: 0,
            window_index: window,
            windows: screen.windows(),
            request_id: timing.request_id.as_deref().map(|id| bounded(id, 80)),
            sample_rate: 1.0,
        };
        let mut fields: Vec<(&'static str, Value)> = vec![
            ("code", json!("CONTENT_SCREEN_CALL")),
            ("emailId", json!(call.email_id)),
            ("workspaceId", json!(call.workspace)),
            ("region", json!(call.region)),
            ("kind", json!("transactional")),
            ("required", json!(screen.required())),
            ("window", json!(window)),
            ("windows", json!(screen.windows())),
            ("classifier", json!(which.as_str())),
        ];
        if let Some(reason) = failover_reason {
            fields.push(("failoverReason", json!(reason)));
        }
        fields.extend([
            ("inFlight", json!(in_flight)),
            ("sesInFlight", json!(0)),
            ("requestBytes", json!(request_bytes)),
        ]);
        let optional = [
            ("headersMs", timing.headers_ms.map(|v| json!(v))),
            ("httpStatus", timing.http_status.map(|v| json!(v))),
            ("requestId", timing.request_id.map(|v| json!(v))),
            ("cfRay", timing.cf_ray.map(|v| json!(v))),
            ("serverTiming", timing.server_timing.map(|v| json!(v))),
            ("retryAfter", timing.retry_after.map(|v| json!(v))),
            ("responseBytes", timing.response_bytes.map(|v| json!(v))),
            ("ms", Some(json!(ms))),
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
        if let Answer::Scored(score) = answer {
            fields.extend([
                ("score", json!(score.spam())),
                ("threshold", json!(score.threshold())),
                ("model", json!(score.model())),
            ]);
        }
        let level = if matches!(answer, Answer::Scored(_)) {
            "info"
        } else {
            "warn"
        };
        let line = LogLine { level, fields };
        crate::log::write(line.level, line.fields.clone());
        let mut made = locked(made);
        made.0.push(record);
        made.1.push(line);
    }

    #[cfg(test)]
    fn with_clock(mut self, now: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.now = now;
        self
    }

    #[cfg(test)]
    fn with_deadlines(mut self, primary: Duration, fallback: Duration) -> Self {
        self.deadlines = (primary, fallback);
        self
    }
}

/// What a request's record is made of.
struct RecordOf<'a> {
    at: u64,
    ms: u64,
    in_flight: usize,
    request_bytes: usize,
    window: usize,
    which: Name,
    failover_reason: Option<String>,
    answer: &'a Answer,
    timing: Timing,
}

// ----- One exchange ------------------------------------------------------------------------------------------------

/// One POST of `body` to `transport` and its answer, as jevQuestions makes it: TCP, TLS (the built-in roots, the
/// endpoint's name, HTTP/1.1), the request, the status, at most 32,768 body bytes. A connection that fails before
/// the answer's headers is Network; the caller's deadline covers all of it.
async fn exchange(
    tls: &TlsConnector,
    transport: &Transport,
    body: String,
    classifier: &Classifier,
    timing: &mut Timing,
) -> Answer {
    let started = Instant::now();
    let endpoint = &transport.endpoint;
    let connected = TcpStream::connect((endpoint.host.as_str(), endpoint.port));
    #[cfg(test)]
    let connected = async {
        match endpoint.via {
            Some(address) => TcpStream::connect(address).await,
            None => connected.await,
        }
    };
    let Ok(stream) = connected.await else {
        return network(timing, "headers");
    };
    #[cfg(test)]
    if endpoint.plain {
        return http(stream, transport, body, classifier, timing, started).await;
    }
    stream.set_nodelay(true).unwrap_or_default();
    let Ok(name) = ServerName::try_from(endpoint.host.clone()) else {
        return network(timing, "headers");
    };
    match tls.connect(name, stream).await {
        Ok(stream) => http(stream, transport, body, classifier, timing, started).await,
        Err(_) => network(timing, "headers"),
    }
}

/// A failed request, as fetch's TypeError says it.
fn network(timing: &mut Timing, phase: &'static str) -> Answer {
    timing.phase = Some(phase);
    timing.error = Some(("TypeError", (phase == "headers").then_some("fetch failed")));
    Answer::Unusable(Unusable::Network)
}

/// A response header for the record, cut as classifier.ts responded cuts it.
fn header(headers: &HeaderMap, name: &str, max: usize) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|v| bounded(v, max))
}

async fn http<T: AsyncRead + AsyncWrite + Unpin + Send>(
    io: T,
    transport: &Transport,
    body: String,
    classifier: &Classifier,
    timing: &mut Timing,
    started: Instant,
) -> Answer {
    let mut builder = http1::Builder::new();
    builder.max_buf_size(ANSWER_BYTES);
    let Ok((mut sender, connection)) = builder.handshake::<_, Body>(TokioIo::new(io)).await else {
        return network(timing, "headers");
    };
    let length = body.len();
    let request = hyper::Request::builder()
        .method(Method::POST)
        .uri(transport.endpoint.path.as_str())
        .header(AUTHORIZATION, format!("Bearer {}", transport.key.0))
        .header(CONTENT_TYPE, "application/json")
        .header(HOST, transport.endpoint.authority())
        .header(CONTENT_LENGTH, length)
        .body(Body::from(body));
    let Ok(request) = request else {
        return network(timing, "headers");
    };
    let exchange = async {
        let Ok(response) = sender.send_request(request).await else {
            return network(timing, "headers");
        };
        let status = response.status().as_u16();
        let headers = response.headers();
        timing.headers_ms = Some(millis(started));
        timing.http_status = Some(status);
        timing.request_id = header(headers, "x-typesafe-request-id", 80)
            .or_else(|| header(headers, "x-request-id", 80));
        timing.cf_ray = header(headers, "cf-ray", 40);
        timing.server_timing = header(headers, "server-timing", 300);
        timing.retry_after = header(headers, "retry-after", 40);
        // Not ok: the body is never read (jevQuestions cancels it). A null body status: nothing to read either.
        if !(200..=299).contains(&status) || matches!(status, 204 | 205) {
            return read_answer(status, b"", classifier);
        }
        // An encoded answer fetch would have decoded: not one this can read as TypeScript did.
        let encoded = headers
            .get_all(CONTENT_ENCODING)
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
        if encoded {
            return Answer::Unusable(Unusable::Unreadable);
        }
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
                    // The chunk that passes the cap is counted, never kept (jevQuestions: bytes += value.length).
                    if timing.read > ANSWER_BYTES {
                        timing.response_bytes = Some(timing.read);
                        return Answer::Unusable(Unusable::Invalid);
                    }
                    read.extend_from_slice(&data);
                }
                Some(Err(_)) => {
                    timing.response_bytes = Some(timing.read);
                    return network(timing, "body");
                }
            }
        }
        timing.response_bytes = Some(read.len());
        read_answer(status, &read, classifier)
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
mod tests;
