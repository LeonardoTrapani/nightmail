//! Open-loop HTTP/1.1 load: request n is due at start + n / rate whatever the server does, and its latency runs from
//! that due time to the last byte of the response, so time spent waiting for a free connection is counted.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1::{self, SendRequest};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HOST, HeaderName, HeaderValue};
use hyper::{Method, Request, Uri};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::Flags;

/// A request still unanswered after this long is a transport error.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// An idle connection is reused in turn only while it has idled at most this long (Node closes one after 5 s).
const FRESH: Duration = Duration::from_secs(2);
/// With source addresses, the pool opens a connection per address, but no more than this much of the rate, before it
/// reuses any: each is then reused well within FRESH.
const ROTATION: Duration = Duration::from_secs(1);

type Error = Box<dyn std::error::Error + Send + Sync>;
type Sender = SendRequest<Full<Bytes>>;

pub struct Plan {
    pub method: Method,
    pub authority: HeaderValue,
    /// Request targets, used round robin by request number. Never empty.
    pub targets: Vec<String>,
    /// Authorization values ("Bearer " and the token), used round robin; empty: no Authorization header.
    pub keys: Vec<HeaderValue>,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
    pub rate: f64,
    pub seconds: f64,
    pub warmup: f64,
    pub connections: usize,
    /// Local addresses connection slot i binds to, i mod len; empty: the system picks.
    pub sources: Vec<Ipv4Addr>,
    /// --seq-token: the body and --header values with a number unique to each request in place of the token.
    pub seq: Option<Seq>,
}

/// The body and the --header values cut at every occurrence of the token, and the number request 0 gets: request n
/// carries first + n.
pub struct Seq {
    first: u64,
    /// The body's pieces between occurrences (one more than there are occurrences).
    body: Vec<Bytes>,
    /// For each of Plan.headers: its value's pieces when it holds the token.
    headers: Vec<Option<Vec<Bytes>>>,
}

/// What request n sends in place of the plan's body and header values.
struct Unique {
    body: Bytes,
    headers: Vec<Option<HeaderValue>>,
}

impl Seq {
    /// None when the token occurs nowhere. `header_values` are the --header values, in Plan.headers order.
    fn new(token: &[u8], body: &[u8], header_values: &[&[u8]], first: u64) -> Option<Self> {
        let body = pieces(body, token);
        let headers: Vec<_> = header_values
            .iter()
            .map(|value| Some(pieces(value, token)).filter(|pieces| pieces.len() > 1))
            .collect();
        let found = body.len() > 1 || headers.iter().any(Option::is_some);
        found.then_some(Self {
            first,
            body,
            headers,
        })
    }

    fn number(&self, n: u64) -> u64 {
        self.first.saturating_add(n)
    }

    /// Request n's body and header values: one allocation each, the size of the result.
    fn unique(&self, n: u64) -> Result<Unique, hyper::http::Error> {
        let mut buffer = [0; 20];
        let number = digits(self.number(n), &mut buffer);
        let headers = self
            .headers
            .iter()
            .map(|pieces| {
                pieces
                    .as_ref()
                    .map(|pieces| {
                        HeaderValue::from_maybe_shared(Bytes::from(filled(pieces, number)))
                    })
                    .transpose()
            })
            .collect::<Result<_, _>>()?;
        Ok(Unique {
            body: Bytes::from(filled(&self.body, number)),
            headers,
        })
    }
}

/// The text cut at each occurrence of the token, left to right, occurrences not overlapping.
fn pieces(text: &[u8], token: &[u8]) -> Vec<Bytes> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.windows(token.len()).position(|window| window == token) {
        pieces.push(Bytes::copy_from_slice(&rest[..at]));
        rest = &rest[at + token.len()..];
    }
    pieces.push(Bytes::copy_from_slice(rest));
    pieces
}

/// The pieces joined by the number, in one allocation of exactly the result's size.
fn filled(pieces: &[Bytes], number: &[u8]) -> Vec<u8> {
    let size = pieces.iter().map(Bytes::len).sum::<usize>() + number.len() * (pieces.len() - 1);
    let mut out = Vec::with_capacity(size);
    for (i, piece) in pieces.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(number);
        }
        out.extend_from_slice(piece);
    }
    out
}

/// n in decimal, written into the buffer.
fn digits(mut n: u64, buffer: &mut [u8; 20]) -> &[u8] {
    let mut at = buffer.len();
    loop {
        at -= 1;
        buffer[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buffer[at..];
        }
    }
}

/// The number a run's first request gets: the wall clock in nanoseconds since 1970 when the run is planned. A run that
/// starts after another has finished starts past every number the other used (it sends fewer than one request a
/// nanosecond), so two runs reuse a number only if they overlap and the later one starts within as many nanoseconds of
/// the earlier as the earlier sends requests.
fn first_number() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX / 2)
        })
}

impl Plan {
    /// Which source address a connection slot uses (always 0 without binding).
    fn source_index(&self, slot: usize) -> usize {
        slot % self.sources.len().max(1)
    }

    fn source(&self, slot: usize) -> Option<Ipv4Addr> {
        self.sources.get(self.source_index(slot)).copied()
    }

    /// Connections opened before any idle one is reused.
    fn rotation(&self) -> usize {
        let per_rotation = (self.rate * ROTATION.as_secs_f64()).floor() as usize;
        self.sources.len().min(per_rotation).max(1)
    }

    /// Requests due before this many seconds from the start: n < seconds * rate.
    fn due_before(&self, seconds: f64) -> u64 {
        (seconds * self.rate - 1e-9).ceil().max(0.0) as u64
    }

    /// When request n is due, after the start.
    fn offset(&self, n: u64) -> Duration {
        Duration::from_nanos((n as f64 * 1e9 / self.rate).round() as u64)
    }

    /// Request n; with --seq-token, its unique body and header values.
    fn request(
        &self,
        n: u64,
        unique: Option<&Unique>,
    ) -> Result<Request<Full<Bytes>>, hyper::http::Error> {
        let n = n as usize;
        let mut request = Request::builder()
            .method(self.method.clone())
            .uri(self.targets[n % self.targets.len()].as_str())
            .header(HOST, self.authority.clone());
        if !self.keys.is_empty() {
            request = request.header(AUTHORIZATION, self.keys[n % self.keys.len()].clone());
        }
        for (i, (name, value)) in self.headers.iter().enumerate() {
            let unique = unique
                .and_then(|unique| unique.headers.get(i))
                .and_then(Option::as_ref);
            request = request.header(name, unique.unwrap_or(value));
        }
        // A Full body has an exact size: hyper writes Content-Length from it, the substituted body's own.
        let body = unique.map_or_else(|| self.body.clone(), |unique| unique.body.clone());
        request.body(Full::new(body))
    }
}

struct Sample {
    n: u64,
    slot: usize,
    /// The response status, or None for a transport error (connect, I/O, protocol, timeout).
    status: Option<u16>,
    latency: Duration,
    done: Instant,
}

pub struct Report {
    rate: f64,
    seconds: f64,
    warmup: f64,
    connections: usize,
    requests: usize,
    achieved: f64,
    statuses: BTreeMap<u16, u64>,
    transport_errors: u64,
    /// Measured latencies of answered requests in microseconds, sorted.
    latencies: Vec<u64>,
    warmup_requests: usize,
    warmup_latencies: Vec<u64>,
    /// Measured requests by source address, when binding.
    sources: Option<BTreeMap<Ipv4Addr, u64>>,
    /// With --seq-token: the first and last number sent (warm-up included).
    seq: Option<(u64, u64)>,
}

impl Report {
    pub fn failed(&self) -> bool {
        self.transport_errors > 0 || self.statuses.keys().any(|status| *status >= 500)
    }

    pub fn json(&self) -> Value {
        let statuses: serde_json::Map<String, Value> = self
            .statuses
            .iter()
            .map(|(status, count)| (status.to_string(), json!(count)))
            .collect();
        let latency = |p: f64| percentile(&self.latencies, p);
        let mut report = json!({
            "rate_asked": self.rate,
            "rate_achieved": (self.achieved * 100.0).round() / 100.0,
            "seconds": self.seconds,
            "warmup": self.warmup,
            "connections": self.connections,
            "requests": self.requests,
            "status": statuses,
            "transport_errors": self.transport_errors,
            "latency_us": {
                "min": self.latencies.first(),
                "p50": latency(0.5),
                "p90": latency(0.9),
                "p99": latency(0.99),
                "p99_9": latency(0.999),
                "max": self.latencies.last(),
            },
            "warmup_requests": self.warmup_requests,
            "warmup_p50_us": percentile(&self.warmup_latencies, 0.5),
        });
        if let Some(sources) = &self.sources {
            let sources: serde_json::Map<String, Value> = sources
                .iter()
                .map(|(source, count)| (source.to_string(), json!(count)))
                .collect();
            report["sources"] = Value::Object(sources);
        }
        if let Some((first, last)) = self.seq {
            report["seq_token"] = json!(true);
            report["seq_first"] = json!(first);
            report["seq_last"] = json!(last);
        }
        report
    }
}

/// Nearest rank: the smallest sample with at least p of all samples at or below it.
fn percentile(sorted: &[u64], p: f64) -> Option<u64> {
    let rank = (p * sorted.len() as f64).ceil() as usize;
    sorted.get(rank.max(1) - 1).copied()
}

/// A connection waiting for its next request, since when.
struct Idle {
    slot: usize,
    sender: Sender,
    since: Instant,
}

/// Which connection slot request n uses, and its idle connection if it has one; None: every slot is busy.
///
/// Rotating (with source addresses, at a rate that turns over every address within ROTATION), the request goes to the
/// address that has served the fewest requests: its oldest idle connection idle at most FRESH, else a new connection on
/// one of its free slots, so busy addresses grow their own connections and each carries an equal share. Otherwise,
/// and when that address has neither, it takes the oldest connection idle at most FRESH (on the least-served address),
/// else the most recently returned one (a low rate keeps one warm connection instead of reviving ones a server with a
/// 5 s keep-alive may have closed), else a new connection on the free slot of the least-served address.
fn choose(
    plan: &Plan,
    idle: &mut VecDeque<Idle>,
    free: &mut BTreeSet<usize>,
    served: &[u64],
    now: Instant,
) -> Option<(usize, Option<Sender>)> {
    let address = |slot: usize| plan.source_index(slot);
    let fresh = |c: &Idle| now.duration_since(c.since) <= FRESH;
    let reuse =
        |idle: &mut VecDeque<Idle>, index| idle.remove(index).map(|c| (c.slot, Some(c.sender)));
    let rotation = plan.rotation();
    if rotation > 1 && rotation == plan.sources.len() {
        let least = (0..served.len()).min_by_key(|a| served[*a]).unwrap_or(0);
        if let Some(index) = idle
            .iter()
            .position(|c| address(c.slot) == least && fresh(c))
        {
            return reuse(idle, index);
        }
        if let Some(slot) = free.iter().copied().find(|slot| address(*slot) == least) {
            free.remove(&slot);
            return Some((slot, None));
        }
    } else if plan.connections - free.len() < rotation {
        return free.pop_first().map(|slot| (slot, None));
    }
    let oldest_fresh = idle
        .iter()
        .enumerate()
        .filter(|(_, c)| fresh(c))
        .min_by_key(|(_, c)| served[address(c.slot)])
        .map(|(index, _)| index);
    if let Some(index) = oldest_fresh {
        return reuse(idle, index);
    }
    if let Some(c) = idle.pop_back() {
        return Some((c.slot, Some(c.sender)));
    }
    let slot = free
        .iter()
        .copied()
        .min_by_key(|slot| served[address(*slot)])?;
    free.remove(&slot);
    Some((slot, None))
}

/// Runs the plan. Connection slots 0 to connections - 1 are opened on demand as choose() decides; connect gets the slot.
pub async fn run<C, F, S>(plan: Arc<Plan>, connect: C) -> Report
where
    C: Fn(usize) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<S>> + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let connect = Arc::new(connect);
    let (samples_tx, mut samples_rx) = mpsc::unbounded_channel::<Sample>();
    // A finished request hands back its slot with its connection, or None when it has none left (the slot is free).
    let (back_tx, mut back_rx) = mpsc::unbounded_channel::<(usize, Option<Sender>, Instant)>();
    let mut idle: VecDeque<Idle> = VecDeque::new();
    let mut free: BTreeSet<usize> = (0..plan.connections).collect();
    let mut served = vec![0_u64; plan.sources.len().max(1)];
    let start = Instant::now();
    let mut sent = 0;
    for n in 0..plan.due_before(plan.warmup + plan.seconds) {
        let due = start + plan.offset(n);
        // Made before the request is due, while the loop waits for it: due times stay start + n / rate, and the
        // substitution is never part of a latency.
        let unique = match &plan.seq {
            Some(seq) => match seq.unique(n) {
                Ok(unique) => Some(unique),
                Err(_) => break,
            },
            None => None,
        };
        tokio::time::sleep_until(due).await;
        while let Ok((slot, sender, since)) = back_rx.try_recv() {
            match sender {
                Some(sender) => idle.push_back(Idle {
                    slot,
                    sender,
                    since,
                }),
                None => {
                    free.insert(slot);
                }
            }
        }
        let chosen = choose(&plan, &mut idle, &mut free, &served, Instant::now());
        let (slot, sender) = match chosen {
            Some(chosen) => chosen,
            // Every connection is busy: wait for one. A freed slot (None) is taken over by this request.
            None => match back_rx.recv().await {
                Some((slot, sender, _)) => (slot, sender),
                None => break,
            },
        };
        served[plan.source_index(slot)] += 1;
        sent = n + 1;
        let (plan, connect, samples, back) = (
            plan.clone(),
            connect.clone(),
            samples_tx.clone(),
            back_tx.clone(),
        );
        tokio::spawn(async move {
            let exchanged = exchange(&plan, n, unique, sender, || connect(slot));
            let (status, sender) = match tokio::time::timeout(REQUEST_TIMEOUT, exchanged).await {
                Ok(Ok((status, sender))) => (Some(status), Some(sender)),
                Ok(Err(_)) | Err(_) => (None, None),
            };
            let done = Instant::now();
            let _sent = samples.send(Sample {
                n,
                slot,
                status,
                latency: done - due,
                done,
            });
            let _sent = back.send((slot, sender, done));
        });
    }
    drop(samples_tx);
    let mut samples = Vec::new();
    while let Some(sample) = samples_rx.recv().await {
        samples.push(sample);
    }
    let mut report = summarize(&plan, start, samples);
    report.seq = plan
        .seq
        .as_ref()
        .filter(|_| sent > 0)
        .map(|seq| (seq.number(0), seq.number(sent - 1)));
    report
}

async fn exchange<C, F, S>(
    plan: &Plan,
    n: u64,
    unique: Option<Unique>,
    sender: Option<Sender>,
    connect: C,
) -> Result<(u16, Sender), Error>
where
    C: FnOnce() -> F,
    F: Future<Output = io::Result<S>> + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut reusable = None;
    if let Some(mut sender) = sender
        && sender.ready().await.is_ok()
    {
        reusable = Some(sender);
    }
    let mut sender = match reusable {
        Some(sender) => sender,
        None => {
            let (sender, connection) = http1::handshake(TokioIo::new(connect().await?)).await?;
            tokio::spawn(connection);
            sender
        }
    };
    let response = sender
        .send_request(plan.request(n, unique.as_ref())?)
        .await?;
    let status = response.status().as_u16();
    response.into_body().collect().await?;
    Ok((status, sender))
}

fn summarize(plan: &Plan, start: Instant, samples: Vec<Sample>) -> Report {
    let warm = plan.due_before(plan.warmup);
    let window = start + plan.offset(warm);
    let micros = |s: &Sample| u64::try_from(s.latency.as_micros()).unwrap_or(u64::MAX);
    let (mut measured, mut warmup_latencies, mut statuses, mut transport_errors) =
        (Vec::new(), Vec::new(), BTreeMap::new(), 0);
    let (mut requests, mut warmup_requests, mut last) = (0, 0, window);
    let mut sources = BTreeMap::new();
    for sample in &samples {
        if sample.n < warm {
            warmup_requests += 1;
            if sample.status.is_some() {
                warmup_latencies.push(micros(sample));
            }
            continue;
        }
        requests += 1;
        last = last.max(sample.done);
        if let Some(source) = plan.source(sample.slot) {
            *sources.entry(source).or_insert(0) += 1;
        }
        match sample.status {
            Some(status) => {
                *statuses.entry(status).or_insert(0) += 1;
                measured.push(micros(sample));
            }
            None => transport_errors += 1,
        }
    }
    measured.sort_unstable();
    warmup_latencies.sort_unstable();
    let span = (last - window).as_secs_f64().max(plan.seconds);
    Report {
        rate: plan.rate,
        seconds: plan.seconds,
        warmup: plan.warmup,
        connections: plan.connections,
        requests,
        achieved: requests as f64 / span,
        statuses,
        transport_errors,
        latencies: measured,
        warmup_requests,
        warmup_latencies,
        sources: (!plan.sources.is_empty()).then_some(sources),
        seq: None,
    }
}

/// --bind-from and --bind-count to the source addresses: count consecutive addresses within the last octet.
fn bind_sources(from: Option<&str>, count: Option<&str>) -> Result<Vec<Ipv4Addr>, String> {
    let (from, count) = match (from, count) {
        (None, None) => return Ok(Vec::new()),
        (Some(from), Some(count)) => (from, count),
        _ => return Err("give --bind-from and --bind-count together".into()),
    };
    let first: Ipv4Addr = from
        .parse()
        .map_err(|_| format!("--bind-from must be an IPv4 address, not {from}"))?;
    let count: u8 = count
        .parse()
        .ok()
        .filter(|count| (1..=250).contains(count))
        .ok_or(format!("--bind-count must be 1 to 250, not {count}"))?;
    let [a, b, c, d] = first.octets();
    let last = d.checked_add(count - 1).ok_or(format!(
        "{count} addresses from {first} pass {a}.{b}.{c}.255"
    ))?;
    Ok((d..=last).map(|d| Ipv4Addr::new(a, b, c, d)).collect())
}

/// An http origin (http://host:port) to the Host header value and the address to connect to.
fn origin(url: &str) -> Result<(String, String), String> {
    let authority = url
        .strip_prefix("http://")
        .map(|rest| rest.strip_suffix('/').unwrap_or(rest));
    match authority {
        Some(authority) if !authority.is_empty() && !authority.contains(['/', '?', '#', '@']) => {
            let has_port = authority
                .rsplit_once(':')
                .is_some_and(|(_, port)| !port.is_empty() && !port.ends_with(']'));
            let address = if has_port {
                authority.to_string()
            } else {
                format!("{authority}:80")
            };
            Ok((authority.to_string(), address))
        }
        _ => Err(format!(
            "--url must be an http origin such as http://127.0.0.1:8787, not {url}"
        )),
    }
}

fn lines(path: &str) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(String::from)
        .collect())
}

fn parse(args: &[String]) -> Result<(Plan, String), String> {
    let known = [
        "url",
        "method",
        "path",
        "path-file",
        "keys-file",
        "body-file",
        "content-type",
        "header",
        "rate",
        "seconds",
        "warmup",
        "connections",
        "bind-from",
        "bind-count",
        "seq-token",
    ];
    let flags = Flags::parse(args, &known)?;
    let (authority, address) = origin(flags.one("url").ok_or("--url is required")?)?;
    let targets = match (flags.one("path"), flags.one("path-file")) {
        (Some(path), None) => vec![path.to_string()],
        (None, Some(file)) => lines(file)?,
        _ => return Err("give exactly one of --path and --path-file".into()),
    };
    if targets.is_empty() {
        return Err("no request targets".into());
    }
    if let Some(target) = targets
        .iter()
        .find(|t| !t.starts_with('/') || t.parse::<Uri>().is_err())
    {
        return Err(format!("not a request target: {target}"));
    }
    let keys = match flags.one("keys-file") {
        Some(file) => lines(file)?,
        None => Vec::new(),
    };
    let keys = keys
        .iter()
        .map(|key| {
            HeaderValue::from_str(&format!("Bearer {key}"))
                .map_err(|_| "a key is not a valid header value".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut headers = Vec::new();
    for header in flags.all("header") {
        let (name, value) = header
            .split_once(':')
            .ok_or(format!("--header must be 'name: value', not {header}"))?;
        let name = HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|_| format!("bad header name: {name}"))?;
        let value = HeaderValue::from_str(value.trim())
            .map_err(|_| format!("bad header value for {name}"))?;
        headers.push((name, value));
    }
    if let Some(content_type) = flags.one("content-type") {
        headers.push((
            CONTENT_TYPE,
            HeaderValue::from_str(content_type).map_err(|_| "bad --content-type")?,
        ));
    }
    let body = match flags.one("body-file") {
        Some(file) => Bytes::from(std::fs::read(file).map_err(|error| format!("{file}: {error}"))?),
        None => Bytes::new(),
    };
    // Only the --header values (not --content-type, which follows them) and the body.
    let seq = match flags.one("seq-token") {
        None => None,
        Some("") => return Err("--seq-token must not be empty".into()),
        Some(token) => {
            let values: Vec<&[u8]> = headers.iter().map(|(_, value)| value.as_bytes()).collect();
            let values = &values[..flags.all("header").count()];
            let seq = Seq::new(token.as_bytes(), &body, values, first_number());
            Some(seq.ok_or(format!(
                "--seq-token {token} occurs neither in the --body-file nor in a --header value"
            ))?)
        }
    };
    let plan = Plan {
        method: Method::from_bytes(flags.one("method").unwrap_or("GET").as_bytes())
            .map_err(|_| "bad --method")?,
        authority: HeaderValue::from_str(&authority).map_err(|_| "bad host in --url")?,
        targets,
        keys,
        headers,
        body,
        rate: flags.number("rate", 50.0)?,
        seconds: flags.number("seconds", 60.0)?,
        warmup: flags.number("warmup", 10.0)?,
        connections: flags.number("connections", 32)?,
        sources: bind_sources(flags.one("bind-from"), flags.one("bind-count"))?,
        seq,
    };
    let valid = plan.rate > 0.0 && plan.seconds > 0.0 && plan.warmup >= 0.0 && plan.connections > 0;
    if !valid || !(plan.rate * (plan.seconds + plan.warmup)).is_finite() {
        return Err(
            "--rate and --seconds must be above 0, --warmup at least 0, --connections at least 1"
                .into(),
        );
    }
    let mut plan = plan;
    if plan.sources.len() > plan.connections {
        return Err(
            "--connections must be at least --bind-count, or some addresses go unused".into(),
        );
    }
    // Every source address gets as many connection slots, so none is capped below its share.
    plan.connections -= plan.connections % plan.sources.len().max(1);
    Ok((plan, address))
}

pub async fn main(args: &[String]) -> Result<ExitCode, String> {
    let (plan, address) = parse(args)?;
    let resolved = tokio::net::lookup_host(&address)
        .await
        .map_err(|error| format!("{address}: {error}"))?
        .next();
    let address = resolved.ok_or(format!("{address}: no address"))?;
    if !plan.sources.is_empty() && !address.is_ipv4() {
        return Err(format!(
            "--bind-from needs an IPv4 server address, not {address}"
        ));
    }
    let plan = Arc::new(plan);
    let bound = plan.clone();
    let report = run(plan, move |slot| {
        let source = bound.source(slot);
        async move {
            let stream = match source {
                Some(source) => {
                    let socket = tokio::net::TcpSocket::new_v4()?;
                    socket.bind(SocketAddr::new(source.into(), 0))?;
                    socket.connect(address).await?
                }
                None => tokio::net::TcpStream::connect(address).await?,
            };
            stream.set_nodelay(true)?;
            Ok(stream)
        }
    })
    .await;
    println!("{}", report.json());
    Ok(if report.failed() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::body::Incoming;
    use hyper::{Response, StatusCode};
    use std::convert::Infallible;
    use std::sync::Mutex;
    use tokio::io::DuplexStream;

    fn plan(
        rate: f64,
        seconds: f64,
        warmup: f64,
        connections: usize,
        targets: &[&str],
        keys: &[&str],
    ) -> Arc<Plan> {
        Arc::new(Plan {
            method: Method::GET,
            authority: HeaderValue::from_static("bench.test"),
            targets: targets.iter().map(|t| t.to_string()).collect(),
            keys: keys
                .iter()
                .map(|k| HeaderValue::from_str(&format!("Bearer {k}")).unwrap())
                .collect(),
            headers: Vec::new(),
            body: Bytes::new(),
            rate,
            seconds,
            warmup,
            connections,
            sources: Vec::new(),
            seq: None,
        })
    }

    fn bound(plan: Arc<Plan>, from: &str, count: &str) -> Arc<Plan> {
        let mut plan = Arc::try_unwrap(plan).ok().unwrap();
        plan.sources = bind_sources(Some(from), Some(count)).unwrap();
        Arc::new(plan)
    }

    /// Connects to an in-process HTTP/1.1 server over an in-memory pipe: with a paused clock nothing takes time
    /// except what the handler awaits, so latencies are exact.
    fn server<H, R>(
        handler: H,
    ) -> impl Fn(usize) -> std::future::Ready<io::Result<DuplexStream>> + Send + Sync + 'static
    where
        H: Fn(Request<Incoming>) -> R + Clone + Send + Sync + 'static,
        R: Future<Output = Response<Full<Bytes>>> + Send + 'static,
    {
        move |_slot| {
            let (client, server) = tokio::io::duplex(1 << 16);
            let handler = handler.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |request| {
                    let response = handler(request);
                    async move { Ok::<_, Infallible>(response.await) }
                });
                let _served = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(server), service)
                    .await;
            });
            std::future::ready(Ok(client))
        }
    }

    fn ok() -> Response<Full<Bytes>> {
        Response::new(Full::new(Bytes::from_static(b"{}")))
    }

    #[tokio::test(start_paused = true)]
    async fn an_instant_server_at_rate_r_for_s_seconds_gets_r_times_s_requests() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        let connect = server(move |request: Request<Incoming>| {
            let auth = request.headers()[AUTHORIZATION]
                .to_str()
                .unwrap()
                .to_string();
            record
                .lock()
                .unwrap()
                .push((request.uri().to_string(), auth));
            async { ok() }
        });
        let report = run(
            plan(200.0, 1.0, 0.5, 4, &["/a", "/b", "/c"], &["k1", "k2"]),
            connect,
        )
        .await;
        let json = report.json();
        assert_eq!(json["requests"], 200);
        assert_eq!(json["warmup_requests"], 100);
        assert_eq!(json["status"], json!({"200": 200}));
        assert_eq!(json["transport_errors"], 0);
        assert_eq!(json["rate_achieved"], 200.0);
        assert_eq!(
            json["latency_us"],
            json!({"min": 0, "p50": 0, "p90": 0, "p99": 0, "p99_9": 0, "max": 0})
        );
        assert!(!report.failed());
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 300);
        for target in ["/a", "/b", "/c"] {
            assert_eq!(seen.iter().filter(|(t, _)| t == target).count(), 100);
        }
        assert_eq!(
            seen.iter().filter(|(_, auth)| auth == "Bearer k2").count(),
            150
        );
    }

    #[tokio::test(start_paused = true)]
    async fn held_responses_are_timed_from_each_due_time_including_the_wait_for_a_connection() {
        // Ten requests due 100 ms apart on one connection; the server answers nothing until 2 s. Request k is sent when
        // request k-1 is answered, and its latency is 2 s - k * 100 ms: the queue behind the held request counts.
        let (release, released) = tokio::sync::watch::channel(false);
        let connect = server(move |_request| {
            let mut released = released.clone();
            async move {
                released.wait_for(|open| *open).await.unwrap();
                ok()
            }
        });
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            release.send(true).unwrap();
        });
        let report = run(plan(10.0, 1.0, 0.0, 1, &["/"], &[]), connect).await;
        assert_eq!(
            report.latencies,
            (0..10)
                .rev()
                .map(|k| 2_000_000 - k * 100_000)
                .collect::<Vec<_>>()
        );
        let expected = json!({"min": 1_100_000, "p50": 1_500_000, "p90": 1_900_000, "p99": 2_000_000, "p99_9": 2_000_000, "max": 2_000_000});
        assert_eq!(report.json()["latency_us"], expected);
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_slower_than_the_rate_shows_its_queue() {
        // 100 a second on one connection, 50 ms each: request k ends at 50 ms * (k + 1) but was due at 10 ms * k.
        let connect = server(|_request| async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            ok()
        });
        let report = run(plan(100.0, 1.0, 0.0, 1, &["/"], &[]), connect).await;
        assert_eq!(
            report.latencies,
            (0..100).map(|k| 50_000 + k * 40_000).collect::<Vec<_>>()
        );
        assert_eq!(report.requests, 100);
        assert_eq!(report.json()["rate_achieved"], 20.0);
    }

    #[tokio::test(start_paused = true)]
    async fn server_errors_and_transport_errors_fail_the_run() {
        let connect = server(|request: Request<Incoming>| {
            let fail = request.uri().path() == "/bad";
            async move {
                let mut response = ok();
                if fail {
                    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                }
                response
            }
        });
        let report = run(plan(10.0, 1.0, 0.0, 2, &["/ok", "/bad"], &[]), connect).await;
        assert_eq!(report.json()["status"], json!({"200": 5, "503": 5}));
        assert!(report.failed());

        let refused = |_slot| {
            std::future::ready(Err::<DuplexStream, _>(io::Error::from(
                io::ErrorKind::ConnectionRefused,
            )))
        };
        let report = run(plan(10.0, 1.0, 0.0, 2, &["/"], &[]), refused).await;
        let json = report.json();
        assert_eq!(
            (json["requests"].clone(), json["transport_errors"].clone()),
            (json!(10), json!(10))
        );
        assert_eq!(json["latency_us"]["p50"], Value::Null);
        assert!(report.failed());
    }

    #[test]
    fn percentiles_are_nearest_rank() {
        let samples: Vec<u64> = (1..=1000).collect();
        let picks: Vec<_> = [0.5, 0.9, 0.99, 0.999, 1.0]
            .iter()
            .map(|p| percentile(&samples, *p))
            .collect();
        assert_eq!(
            picks,
            [Some(500), Some(900), Some(990), Some(999), Some(1000)]
        );
        assert_eq!(percentile(&[7], 0.5), Some(7));
        assert_eq!(percentile(&[], 0.5), None);
    }

    #[test]
    fn origins() {
        assert_eq!(
            origin("http://127.0.0.1:8787").unwrap(),
            ("127.0.0.1:8787".into(), "127.0.0.1:8787".into())
        );
        assert_eq!(
            origin("http://localhost/").unwrap(),
            ("localhost".into(), "localhost:80".into())
        );
        assert_eq!(origin("http://[::1]:9000").unwrap().1, "[::1]:9000");
        assert_eq!(origin("http://[::1]").unwrap().1, "[::1]:80");
        assert!(origin("https://a.test").is_err() && origin("http://a.test/v1").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn under_sustained_load_every_source_address_carries_a_similar_share() {
        // 100 a second; 30 ms each over 4 addresses keeps 3 in flight, fewer than the addresses. 50 ms over 4 and
        // 70 ms over 3 keep 5 and 7 in flight: more connections than addresses, in a number that is not a multiple.
        for (millis, count, connections) in [(30, 4, 8), (50, 4, 8), (70, 3, 9)] {
            let connect = server(move |_request| async move {
                tokio::time::sleep(Duration::from_millis(millis)).await;
                ok()
            });
            let plan = bound(
                plan(100.0, 2.0, 0.0, connections, &["/"], &[]),
                "127.0.0.2",
                &count.to_string(),
            );
            let report = run(plan, connect).await;
            let sources = report.sources.clone().unwrap();
            assert_eq!(sources.len(), count, "{millis} ms: {sources:?}");
            assert_eq!(sources.values().sum::<u64>(), 200);
            let (least, most) = (
                sources.values().min().unwrap(),
                sources.values().max().unwrap(),
            );
            assert!(*most * 4 <= *least * 5, "{millis} ms: {sources:?}");
            assert_eq!(
                report.json()["sources"]["127.0.0.2"],
                json!(sources[&Ipv4Addr::new(127, 0, 0, 2)])
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_low_rate_keeps_one_warm_connection() {
        // 1 a second: a turn over four connections would leave each idle 4 s, near Node's 5 s keep-alive.
        let opened = Arc::new(Mutex::new(Vec::new()));
        let record = opened.clone();
        let inner = server(|_request| async { ok() });
        let connect = move |slot| {
            record.lock().unwrap().push(slot);
            inner(slot)
        };
        let report = run(
            bound(plan(1.0, 10.0, 0.0, 8, &["/"], &[]), "127.0.0.2", "4"),
            connect,
        )
        .await;
        assert_eq!(report.json()["sources"], json!({"127.0.0.2": 10}));
        assert_eq!(*opened.lock().unwrap(), [0]);
    }

    #[test]
    fn connection_slots_map_onto_the_source_addresses() {
        let three = bound(plan(1.0, 1.0, 0.0, 8, &["/"], &[]), "127.0.0.2", "3");
        let sources: Vec<_> = (0..7)
            .map(|slot| three.source(slot).unwrap().to_string())
            .collect();
        assert_eq!(
            sources,
            [
                "127.0.0.2",
                "127.0.0.3",
                "127.0.0.4",
                "127.0.0.2",
                "127.0.0.3",
                "127.0.0.4",
                "127.0.0.2"
            ]
        );
        let last = bind_sources(Some("127.0.0.250"), Some("6")).unwrap();
        assert_eq!(last.last(), Some(&Ipv4Addr::new(127, 0, 0, 255)));
        assert_eq!(plan(1.0, 1.0, 0.0, 1, &["/"], &[]).source(3), None);
    }

    #[test]
    fn binding_flags_are_checked() {
        let error = |extra: &str| {
            let mut args: Vec<String> = [
                "--url",
                "http://127.0.0.1:1",
                "--path",
                "/",
                "--connections",
                "8",
            ]
            .iter()
            .map(|a| a.to_string())
            .collect();
            args.extend(extra.split_whitespace().map(String::from));
            parse(&args).err()
        };
        assert_eq!(error(""), None);
        assert_eq!(error("--bind-from 127.0.0.2 --bind-count 8"), None);
        let together = Some("give --bind-from and --bind-count together".to_string());
        assert_eq!(error("--bind-from 127.0.0.2"), together);
        assert_eq!(error("--bind-count 2"), together);
        for count in ["0", "251", "x"] {
            assert_eq!(
                error(&format!("--bind-from 127.0.0.2 --bind-count {count}")),
                Some(format!("--bind-count must be 1 to 250, not {count}"))
            );
        }
        assert_eq!(
            error("--bind-from 127.0.0.250 --bind-count 7 --connections 8"),
            Some("7 addresses from 127.0.0.250 pass 127.0.0.255".to_string())
        );
        assert!(
            error("--bind-from ::1 --bind-count 2")
                .unwrap()
                .contains("IPv4")
        );
        assert!(
            error("--bind-from 127.0.0.2 --bind-count 9")
                .unwrap()
                .contains("--connections")
        );
        let args: Vec<String> =
            "--url http://127.0.0.1:1 --path / --connections 8 --bind-from 127.0.0.2 --bind-count 3"
                .split(' ')
                .map(String::from)
                .collect();
        assert_eq!(parse(&args).ok().map(|(plan, _)| plan.connections), Some(6));
    }
    fn text(bytes: &[u8]) -> &str {
        std::str::from_utf8(bytes).unwrap()
    }

    #[test]
    fn the_token_is_replaced_wherever_it_occurs() {
        let unique = |body: &str, token: &str, n: u64| {
            let seq = Seq::new(token.as_bytes(), body.as_bytes(), &[], 1000).unwrap();
            let unique = seq.unique(n).unwrap();
            String::from_utf8(unique.body.to_vec()).unwrap()
        };
        assert_eq!(
            unique(r#"{"key":"{seq}"}"#, "{seq}", 0),
            r#"{"key":"1000"}"#
        );
        assert_eq!(
            unique("{seq} and {seq} and {seq}", "{seq}", 5),
            "1005 and 1005 and 1005"
        );
        assert_eq!(unique("{seq}x", "{seq}", 1), "1001x");
        assert_eq!(unique("x{seq}", "{seq}", 2), "x1002");
        assert_eq!(unique("{seq}", "{seq}", 3), "1003");
        // A literal match, left to right, never overlapping: within other text too.
        assert_eq!(unique("seq seqs xseq", "seq", 0), "1000 1000s x1000");
        assert_eq!(unique("aaa", "aa", 0), "1000a");
        // No occurrence anywhere: no Seq at all.
        assert!(Seq::new(b"{seq}", b"{\"key\":1}", &[b"plain"], 0).is_none());
    }

    #[test]
    fn header_values_carry_the_number_and_others_stay_as_they_are() {
        let seq = Seq::new(
            b"{seq}",
            b"{}",
            &[b"plain", b"req-{seq}", b"{seq}/{seq}"],
            7,
        )
        .unwrap();
        let unique = seq.unique(3).unwrap();
        let values: Vec<_> = unique
            .headers
            .iter()
            .map(|v| v.as_ref().map(|v| text(v.as_bytes()).to_string()))
            .collect();
        assert_eq!(values, [None, Some("req-10".into()), Some("10/10".into())]);
        assert_eq!(&unique.body[..], b"{}");
        // Only a header holds it: still unique.
        assert!(Seq::new(b"{seq}", b"{}", &[b"k-{seq}"], 0).is_some());
    }

    #[test]
    fn the_substituted_body_is_exactly_its_size_and_numbers_are_digits() {
        let pieces = pieces(b"ab{seq}cd{seq}", b"{seq}");
        let mut buffer = [0; 20];
        for n in [0, 9, 10, u64::MAX] {
            let number = digits(n, &mut buffer).to_vec();
            assert_eq!(text(&number), n.to_string());
            let body = filled(&pieces, &number);
            assert_eq!(body.len(), 4 + 2 * number.len());
            assert_eq!(
                body.capacity(),
                body.len(),
                "one allocation of the body's size"
            );
        }
        assert!(
            first_number()
                .to_string()
                .bytes()
                .all(|b| b.is_ascii_digit())
        );
        assert!(first_number() > 1_700_000_000_000_000_000);
    }

    #[test]
    fn a_token_that_occurs_nowhere_is_a_usage_error() {
        let dir = std::env::temp_dir().join(format!("bench-seq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let body = dir.join("body.json");
        std::fs::write(&body, r#"{"key":"{seq}"}"#).unwrap();
        let parsed = |extra: &str| {
            let mut args: Vec<String> = [
                "--url",
                "http://127.0.0.1:1",
                "--path",
                "/",
                "--body-file",
                body.to_str().unwrap(),
            ]
            .iter()
            .map(|a| a.to_string())
            .collect();
            args.extend(extra.split('|').filter(|a| !a.is_empty()).map(String::from));
            parse(&args).map(|(plan, _)| plan)
        };
        assert!(parsed("").unwrap().seq.is_none(), "no option, no scanning");
        assert!(parsed("--seq-token|{seq}").unwrap().seq.is_some());
        assert!(
            parsed("--seq-token|{key}|--header|idempotency-key: k-{key}")
                .unwrap()
                .seq
                .is_some()
        );
        assert_eq!(
            parsed("--seq-token|{nope}").err(),
            Some(
                "--seq-token {nope} occurs neither in the --body-file nor in a --header value"
                    .to_string()
            )
        );
        // --content-type is not a --header value.
        assert!(parsed("--seq-token|json|--content-type|application/json").is_err());
        assert!(parsed("--seq-token|").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn every_request_carries_its_own_number_in_body_and_header() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        let connect = server(move |request: Request<Incoming>| {
            let record = record.clone();
            async move {
                let header = request.headers()["idempotency-key"]
                    .to_str()
                    .unwrap()
                    .to_string();
                let length = request.headers()["content-length"]
                    .to_str()
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                let body = request.into_body().collect().await.unwrap().to_bytes();
                record.lock().unwrap().push((
                    header,
                    length,
                    String::from_utf8(body.to_vec()).unwrap(),
                ));
                ok()
            }
        });
        let mut plan = Arc::try_unwrap(plan(100.0, 0.5, 0.2, 4, &["/"], &[]))
            .ok()
            .unwrap();
        plan.method = Method::POST;
        plan.headers = vec![(
            HeaderName::from_static("idempotency-key"),
            HeaderValue::from_static("key-{seq}"),
        )];
        plan.body = Bytes::from_static(br#"{"to":"r@example.net","subject":"run {seq}"}"#);
        plan.seq = Seq::new(b"{seq}", &plan.body, &[b"key-{seq}"], 5_000);
        let report = run(Arc::new(plan), connect).await;
        let json = report.json();
        assert_eq!(
            (json["requests"].clone(), json["warmup_requests"].clone()),
            (json!(50), json!(20))
        );
        assert_eq!(json["seq_token"], true);
        assert_eq!(
            (json["seq_first"].clone(), json["seq_last"].clone()),
            (json!(5_000), json!(5_069))
        );
        let seen = seen.lock().unwrap();
        let mut numbers: Vec<u64> = seen
            .iter()
            .map(|(header, length, body)| {
                let number = header.strip_prefix("key-").unwrap();
                assert_eq!(
                    *body,
                    format!(r#"{{"to":"r@example.net","subject":"run {number}"}}"#)
                );
                assert_eq!(*length, body.len());
                number.parse().unwrap()
            })
            .collect();
        numbers.sort_unstable();
        assert_eq!(
            numbers,
            (5_000..5_070).collect::<Vec<_>>(),
            "70 requests, 70 numbers, none twice"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn without_the_option_requests_are_as_they_were() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        let connect = server(move |request: Request<Incoming>| {
            let record = record.clone();
            async move {
                let body = request.into_body().collect().await.unwrap().to_bytes();
                record.lock().unwrap().push(body);
                ok()
            }
        });
        let mut plan = Arc::try_unwrap(plan(10.0, 1.0, 0.0, 1, &["/"], &[]))
            .ok()
            .unwrap();
        plan.body = Bytes::from_static(b"{seq}");
        let report = run(Arc::new(plan), connect).await;
        assert!(report.json().get("seq_token").is_none());
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .all(|body| &body[..] == b"{seq}")
        );
    }
}
