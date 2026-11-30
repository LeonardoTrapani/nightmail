//! The classifier client against a loopback fake driven by gateway/api/fixtures/hosted/classifier.json and the vectors:
//! the answer table, the failover cases and the breaker's steps over the wire, the request bytes and headers, the
//! deadline, the cap, redirects, TLS, what this stack refuses, the bounds, the windows, the cache, the lines and the
//! configuration. No test
//! depends on how fast the machine is: a deadline is asserted as "not before", every other wait is generous.

use super::*;
use crate::screen::{Facts, Mail, Switches, policy};
use std::sync::atomic::AtomicU64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::sleep;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::ring;
#[cfg(not(feature = "lab-loopback-classifier"))]
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

fn fixture(name: &str) -> Value {
    let path = format!("{}/fixtures/hosted/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn crypto() {
    ring::default_provider().install_default().ok();
}

const LONG: Duration = Duration::from_secs(30);
const KEY: &str = "fixture-classifier-key";

// ----- The fake ----------------------------------------------------------------------------------------------------

/// What the fake does with one request.
#[derive(Clone, Debug)]
enum Reply {
    /// These bytes, then close.
    Raw(Vec<u8>),
    /// Close without a word.
    Close,
    /// Never answer.
    Stall,
    /// These bytes (a head), then nothing more.
    Then(Vec<u8>),
    /// Each piece after a pause.
    Slow(Vec<Vec<u8>>, Duration),
    /// These bytes once `n` requests are in flight at once, or all `m` expected have arrived.
    Gate(usize, usize, Vec<u8>),
    /// These bytes after a pause.
    Late(Duration, Vec<u8>),
}

fn answer(status: &str, headers: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\n{headers}connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}
fn ok(body: &str) -> Vec<u8> {
    answer("200 OK", "content-type: application/json\r\n", body)
}
fn score(spam: &str) -> Vec<u8> {
    ok(&format!("{{\"answers\":{{\"harm\":{{\"noul\":{spam}}}}}}}"))
}

/// One request as the fake read it: its head's lines and its body.
#[derive(Clone, Debug)]
struct Seen {
    head: Vec<String>,
    body: String,
}

pub(crate) struct Fake {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    replies: Arc<Mutex<VecDeque<Reply>>>,
    in_flight: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
    moved: Arc<Notify>,
}

impl Fake {
    fn push(&self, reply: Reply) {
        locked(&self.replies).push_back(reply);
    }
    fn seen(&self) -> Vec<Seen> {
        locked(&self.seen).clone()
    }
    /// How many requests it has had.
    pub(crate) fn asked(&self) -> usize {
        locked(&self.seen).len()
    }
}

async fn fake() -> Fake {
    fake_with(None).await
}

/// A fake classifier on a port of its own (bound once, never closed while the test runs), over TLS when given an
/// acceptor. With no reply queued it answers a clean score.
async fn fake_with(tls: Option<TlsAcceptor>) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fake = Fake {
        address,
        seen: Arc::default(),
        replies: Arc::default(),
        in_flight: Arc::default(),
        most: Arc::default(),
        moved: Arc::default(),
    };
    let (seen, replies, in_flight, most, moved) = (
        fake.seen.clone(),
        fake.replies.clone(),
        fake.in_flight.clone(),
        fake.most.clone(),
        fake.moved.clone(),
    );
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (seen, replies, in_flight, most, moved, tls) = (
                seen.clone(),
                replies.clone(),
                in_flight.clone(),
                most.clone(),
                moved.clone(),
                tls.clone(),
            );
            tokio::spawn(async move {
                match tls {
                    Some(tls) => {
                        if let Ok(stream) = tls.accept(stream).await {
                            serve(stream, seen, replies, in_flight, most, moved).await;
                        }
                    }
                    None => serve(stream, seen, replies, in_flight, most, moved).await,
                }
            });
        }
    });
    fake
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    seen: Arc<Mutex<Vec<Seen>>>,
    replies: Arc<Mutex<VecDeque<Reply>>>,
    in_flight: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
    moved: Arc<Notify>,
) {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    let end = loop {
        if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => bytes.extend_from_slice(&buf[..n]),
        }
    };
    let head: Vec<String> = String::from_utf8_lossy(&bytes[..end])
        .split("\r\n")
        .map(str::to_owned)
        .collect();
    let length: usize = head
        .iter()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .map(|n| n.parse().unwrap())
        })
        .unwrap_or(0);
    let mut body = bytes[end + 4..].to_vec();
    while body.len() < length {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    locked(&seen).push(Seen {
        head,
        body: String::from_utf8(body).unwrap(),
    });
    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    most.fetch_max(now, Ordering::SeqCst);
    moved.notify_waiters();
    let reply = locked(&replies)
        .pop_front()
        .unwrap_or_else(|| Reply::Raw(score("0.01")));
    match reply {
        Reply::Raw(bytes) => stream.write_all(&bytes).await.unwrap_or_default(),
        Reply::Close => {}
        Reply::Stall => sleep(Duration::from_secs(120)).await,
        Reply::Then(bytes) => {
            stream.write_all(&bytes).await.unwrap_or_default();
            sleep(Duration::from_secs(120)).await;
        }
        Reply::Slow(pieces, pause) => {
            for piece in pieces {
                stream.write_all(&piece).await.unwrap_or_default();
                stream.flush().await.unwrap_or_default();
                sleep(pause).await;
            }
        }
        Reply::Gate(n, all, bytes) => {
            // Until n are in flight at once (never longer than the test's own bound).
            tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    let notified = moved.notified();
                    if in_flight.load(Ordering::SeqCst) >= n || locked(&seen).len() >= all {
                        break;
                    }
                    notified.await;
                }
            })
            .await
            .unwrap_or_default();
            stream.write_all(&bytes).await.unwrap_or_default();
        }
        Reply::Late(pause, bytes) => {
            sleep(pause).await;
            stream.write_all(&bytes).await.unwrap_or_default();
        }
    }
    stream.shutdown().await.unwrap_or_default();
    in_flight.fetch_sub(1, Ordering::SeqCst);
    moved.notify_waiters();
}

// ----- Settings, mails and the client -------------------------------------------------------------------------------

fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
    let vars: Vec<(String, String)> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.into())
}

fn configured(vars: &[(&str, &str)]) -> Box<Settings> {
    match load(env(vars)) {
        Ok(Loaded::Rust(settings)) => settings,
        other => panic!("{other:?}"),
    }
}

/// policy-prod.json: Jev alone, at a fake.
fn jev_alone(jev: &Fake) -> Box<Settings> {
    let mut settings = configured(&[("TYPESAFE_API_KEY", KEY)]);
    settings.primary.endpoint.via = Some(jev.address);
    settings.primary.endpoint.plain = true;
    settings
}

/// classifier.json failover.configuration: JevF first, Jev as the fallback, each at a fake.
fn jevf_first(jevf: &Fake, jev: &Fake) -> Box<Settings> {
    let mut settings = configured(&[("TYPESAFE_API_KEY", KEY), ("JEVF_API_KEY", "jevf-key")]);
    settings.primary.endpoint.via = Some(jevf.address);
    settings.primary.endpoint.plain = true;
    let fallback = settings.fallback.as_mut().unwrap();
    fallback.endpoint.via = Some(jev.address);
    fallback.endpoint.plain = true;
    settings
}

/// A client with deadlines no loaded machine reaches; a test of a deadline sets the real one for the request it stalls.
fn client(settings: Box<Settings>) -> Client {
    crypto();
    Client::new(settings).unwrap().with_deadlines(LONG, LONG)
}

/// For other modules' tests: Jev alone under this JEV_SCREEN_MODE, at a fake that answers every request of one mail with
/// this score, or closes every one.
pub(crate) async fn answering(mode: &str, spam: Option<&str>) -> (Client, Fake) {
    let fake = fake().await;
    for _ in 0..64 {
        fake.push(match spam {
            Some(spam) => Reply::Raw(score(spam)),
            None => Reply::Close,
        });
    }
    let mut settings = configured(&[("TYPESAFE_API_KEY", KEY), ("JEV_SCREEN_MODE", mode)]);
    settings.primary.endpoint.via = Some(fake.address);
    settings.primary.endpoint.plain = true;
    (client(settings), fake)
}

/// The real deadline for a request the fake stalls, a long one otherwise.
fn deadline_for(stalls: bool) -> Duration {
    if stalls { DEADLINE } else { LONG }
}

fn standard() -> Facts<'static> {
    Facts {
        shared: true,
        pool_tier: Some("standard"),
        legacy_names: Some(false),
        probation: false,
        builtin: false,
        screen: None,
        marketing: false,
        simulated: false,
    }
}

/// Whether each fake was asked and each request got as far as the recorded one: to its status, or to none.
fn got_to(fakes: &[&Fake], screened: &Screened, calls: &Value) -> bool {
    let calls = calls.as_array().unwrap();
    fakes.iter().all(|fake| fake.seen().len() == 1)
        && screened.records.len() == calls.len()
        && screened
            .records
            .iter()
            .zip(calls)
            .all(|(record, call)| json!(record.http_status) == call["http_status"])
}

fn hosted() -> Policy {
    policy(
        &standard(),
        &Switches {
            hosted_screen: true,
            trusted_pool: true,
        },
    )
}

fn minimal() -> Mail<'static> {
    Mail {
        from: "sender@example.com",
        from_name: None,
        subject: "Hello",
        text: "Hi there",
        recipients: 1,
    }
}

/// classifier.json responses.requestBody: the mail every recorded answer, failover case and breaker step screened.
fn recorded_mail() -> Screenable<'static> {
    let send = fixture("classifier.json")["responses"]["requestBody"]["send"].clone();
    let body: Value = serde_json::from_str(send.as_str().unwrap()).unwrap();
    let mail = Mail {
        from: "sender@hosted.example",
        from_name: None,
        subject: "Your receipt",
        text: "Thanks for your order.",
        recipients: 1,
    };
    assert_eq!(
        body,
        json!({"from": mail.from, "to": "reader@example.net", "subject": mail.subject, "text": mail.text})
    );
    Screenable::new(mail).unwrap()
}

/// What each classifier is sent for it.
fn recorded_request(classifier: &str) -> Value {
    let request =
        fixture("classifier.json")["responses"]["requestBody"]["classifier"][classifier].clone();
    assert_eq!(
        request["bytes"],
        json!(request["body"].as_str().unwrap().len())
    );
    request
}

/// Every request a fake received is exactly the recorded one.
fn received_as_recorded(fake: &Fake, classifier: &str) {
    let request = recorded_request(classifier);
    for seen in fake.seen() {
        assert_eq!(json!(seen.body), request["body"], "{classifier}");
    }
}

fn call(workspace: &str) -> Call<'_> {
    Call {
        workspace,
        email_id: "email_1",
        region: "us-east-2",
    }
}

fn result(screened: &Screened) -> &'static str {
    let Ok(outcome) = &screened.result else {
        return "refused";
    };
    if outcome.refusal().is_some() {
        "rejected"
    } else if outcome.screen_verdict().is_some() {
        "passed"
    } else if outcome.wakes() {
        "unscreened"
    } else {
        "held"
    }
}

/// The record's columns the fixtures pin (the rest are times and counters).
fn pinned(record: &CallRecord) -> Value {
    json!({
        "http_status": record.http_status, "kind": record.kind, "outcome": record.outcome, "phase": record.phase,
        "region": record.region, "request_bytes": record.request_bytes, "required": record.required,
        "response_bytes": record.response_bytes, "sample_rate": record.sample_rate as u64, "window_index": record.window_index,
        "windows": record.windows,
    })
}

/// The log line's fields the fixtures pin, with its level.
const LOGGED: [&str; 15] = [
    "classifier",
    "code",
    "errorMessage",
    "errorType",
    "failoverReason",
    "httpStatus",
    "level",
    "message",
    "model",
    "outcome",
    "phase",
    "required",
    "score",
    "threshold",
    "window",
];
fn logged(line: &LogLine) -> Value {
    let mut out = serde_json::Map::new();
    out.insert("level".into(), json!(line.level));
    for (name, value) in &line.fields {
        if LOGGED.contains(name) || *name == "windows" {
            out.insert((*name).to_owned(), value.clone());
        }
    }
    Value::Object(out)
}
/// Numbers compared as numbers: the fixture writes 0 where Rust writes 0.0.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| same(v, w)))
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(v, w)| same(v, w))
        }
        _ => a == b,
    }
}

/// What classifier.json's answer spec makes the fake do.
fn reply_of(spec: &Value) -> Reply {
    match spec.get("fail").and_then(Value::as_str) {
        Some("network") => return Reply::Close,
        Some("timeout") => return Reply::Stall,
        Some("body-timeout") => {
            return Reply::Then(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n".to_vec());
        }
        _ => {}
    }
    match (
        spec.get("status").and_then(Value::as_u64),
        spec.get("raw").or(spec.get("body")).and_then(Value::as_str),
    ) {
        (Some(204), _) => {
            Reply::Raw(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n".to_vec())
        }
        (Some(status), body) => Reply::Raw(answer(
            &format!("{status} X"),
            "location: /elsewhere\r\n",
            body.unwrap_or(""),
        )),
        (None, body) => Reply::Raw(ok(body.unwrap_or(""))),
    }
}

// ----- The fixtures over the wire ----------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_answer_in_the_table_over_the_wire() {
    let classifier = fixture("classifier.json");
    let table = classifier["responses"]["table"].as_array().unwrap();
    assert_eq!(table.len(), 44);
    let mail = recorded_mail();
    for row in table {
        let name = row["name"].as_str().unwrap();
        let stalls = row["answer"].get("fail").is_some_and(|f| f != "network");
        // A fake and a client (so an empty cache) of its own, and for an answer that stalls the real deadline; a longer
        // one only while this machine was too slow to get as far as the stall.
        let mut deadline = deadline_for(stalls);
        let (screened, jev, took) = loop {
            let jev = fake().await;
            jev.push(reply_of(&row["answer"]));
            let client = client(jev_alone(&jev)).with_deadlines(deadline, LONG);
            let started = Instant::now();
            let screened = client.screen(&mail, &hosted(), &call("ws_1")).await;
            let took = started.elapsed();
            if !stalls || deadline > LONG || got_to(&[&jev], &screened, &row["call"]) {
                break (screened, jev, took);
            }
            deadline *= 2;
        };
        assert_eq!(
            result(&screened),
            row["outcome"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(screened.records.len(), 1, "{name}");
        let mut got = pinned(&screened.records[0]);
        let want = &row["call"][0];
        if name == "body over 32768 bytes" {
            // TypeScript counts the chunk that passed the cap; how the body arrives in chunks is the transport's.
            let counted = got["response_bytes"].as_u64().unwrap();
            assert!(
                counted > 32_768 && counted <= want["response_bytes"].as_u64().unwrap(),
                "{counted}"
            );
            got["response_bytes"] = want["response_bytes"].clone();
        }
        assert!(same(&got, want), "{name}: {got} != {want}");
        let lines: Vec<Value> = screened.logs.iter().map(logged).collect();
        // The rejection's request line (code and level only) is the flow's, not the client's.
        let recorded: Vec<Value> = row["logs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|l| !(l["code"] == "CONTENT_REJECTED_SPAM" && l.get("threshold").is_none()))
            .cloned()
            .collect();
        assert!(
            same(&json!(lines), &json!(recorded)),
            "{name}: {} != {}",
            json!(lines),
            row["logs"]
        );
        if want["outcome"] == "timeout" {
            assert!(took >= DEADLINE, "{name}: the deadline came early");
        }
        assert_eq!(jev.seen().len(), 1, "{name}");
        received_as_recorded(&jev, "jev");
    }
}

/// What a step's call names makes the fake do.
fn reply_named(call: &str) -> Reply {
    match call {
        "ok" => Reply::Raw(score("0.01")),
        "timeout" => Reply::Stall,
        "network" => Reply::Close,
        "invalid" => Reply::Raw(ok("{\"answers\":{\"harm\":{\"noul\":2}}}")),
        http => {
            let status = http.trim_start_matches("http_").trim_start_matches("HTTP ");
            Reply::Raw(answer(&format!("{status} X"), "", "upstream"))
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failover_case_over_the_wire() {
    let failover = fixture("classifier.json")["failover"].clone();
    let cases = failover["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 19);
    let mail = recorded_mail();
    for case in cases {
        let label = case["primary"].as_str().unwrap();
        let primary_stalls = label == "timeout"
            || label == "body timeout"
            || case["answer"].get("fail").is_some_and(|f| f != "network");
        let backup_stalls = case.get("backup").is_some_and(|b| b == "timeout");
        // As in the table: the real deadlines, longer ones only while this machine was too slow to reach the stall.
        let mut times = 1;
        let (screened, jevf, jev) = loop {
            let (jevf, jev) = (fake().await, fake().await);
            jevf.push(
                case.get("answer")
                    .map_or_else(|| reply_named(label), reply_of),
            );
            if let Some(backup) = case.get("backup").and_then(Value::as_str) {
                jev.push(reply_named(backup));
            }
            let client = client(jevf_first(&jevf, &jev)).with_deadlines(
                deadline_for(primary_stalls) * times,
                deadline_for(backup_stalls) * times,
            );
            let screened = client.screen(&mail, &hosted(), &call("ws_1")).await;
            let fakes = [&jevf, &jev];
            let asked = &fakes[..case["classifiers"].as_array().unwrap().len()];
            if !(primary_stalls || backup_stalls)
                || times > 64
                || got_to(asked, &screened, &case["callRecords"])
            {
                break (screened, jevf, jev);
            }
            times *= 2;
        };
        let asked: Vec<Value> = screened
            .logs
            .iter()
            .filter_map(|l| l.fields.iter().find(|(n, _)| *n == "classifier"))
            .map(|(_, v)| v.clone())
            .collect();
        let records: Vec<Value> = screened.records.iter().map(pinned).collect();
        assert_eq!(
            (json!(asked), result(&screened)),
            (
                case["classifiers"].clone(),
                case["outcome"].as_str().unwrap()
            ),
            "{label}"
        );
        assert!(
            same(&json!(records), &case["callRecords"]),
            "{label}: {} != {}",
            json!(records),
            case["callRecords"]
        );
        let lines: Vec<Value> = screened.logs.iter().map(logged).collect();
        assert!(
            same(&json!(lines), &case["logs"]),
            "{label}: {} != {}",
            json!(lines),
            case["logs"]
        );
        received_as_recorded(&jevf, "jevf");
        received_as_recorded(&jev, "jev");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_breaker_takes_every_step_over_the_wire() {
    let failover = fixture("classifier.json")["failover"].clone();
    let steps = failover["breaker"].as_array().unwrap();
    let (jevf, jev) = (fake().await, fake().await);
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let time = clock.clone();
    let client =
        client(jevf_first(&jevf, &jev)).with_clock(Arc::new(move || time.load(Ordering::SeqCst)));
    let mail = recorded_mail();
    let (mut now, mut opened) = (1_000_000, 1_000_000);
    for (i, step) in steps.iter().enumerate() {
        let text = step["step"].as_str().unwrap();
        let seconds = text
            .split_once(" s ")
            .filter(|(_, rest)| rest.starts_with("later") || rest.starts_with("after that"));
        now = match seconds {
            Some((n, _)) => opened + n.parse::<u64>().unwrap() * 1000,
            None => now + 1000,
        };
        clock.store(now, Ordering::SeqCst);
        for (classifier, call) in step["classifiers"]
            .as_array()
            .unwrap()
            .iter()
            .zip(step["calls"].as_array().unwrap())
        {
            let fake = if classifier == "jevf" { &jevf } else { &jev };
            fake.push(reply_named(call.as_str().unwrap()));
        }
        // A workspace per step: never a cached verdict.
        let workspace = format!("ws_{i}");
        let screened = client.screen(&mail, &hosted(), &call(&workspace)).await;
        let asked: Vec<Value> = screened
            .logs
            .iter()
            .filter_map(|l| l.fields.iter().find(|(n, _)| *n == "classifier"))
            .map(|(_, v)| v.clone())
            .collect();
        assert_eq!(
            (json!(asked), result(&screened)),
            (
                step["classifiers"].clone(),
                step["outcome"].as_str().unwrap()
            ),
            "{text}"
        );
        if locked(&client.breaker).is_open() && asked.first().is_some_and(|a| a == "jevf") {
            opened = now;
        }
    }
    assert!(!locked(&client.breaker).is_open());
    received_as_recorded(&jevf, "jevf");
    received_as_recorded(&jev, "jev");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_on_the_wire_are_typescripts() {
    let vectors: Vec<Value> = (1..=4)
        .flat_map(|i| {
            fixture(&format!("vectors-screen-{i}.json"))["vectors"]
                .as_array()
                .unwrap()
                .clone()
        })
        .collect();
    for name in [
        "minimal",
        "fromName-ascii",
        "screen-recipients-cc-bcc",
        "screen-text-16000-bytes",
        "screen-text-8001-bytes",
    ] {
        let vector = vectors.iter().find(|v| v["name"] == name).unwrap();
        let body: Value = serde_json::from_str(vector["body"].as_str().unwrap()).unwrap();
        let count = |field: &str| {
            body.get(field)
                .and_then(Value::as_array)
                .map_or(0, Vec::len)
        };
        let to = if body["to"].is_string() {
            1
        } else {
            count("to")
        };
        let mail = Screenable::new(Mail {
            from: body["from"].as_str().unwrap(),
            from_name: body.get("fromName").and_then(Value::as_str),
            subject: body["subject"].as_str().unwrap(),
            text: body["text"].as_str().unwrap(),
            recipients: to + count("cc") + count("bcc"),
        })
        .unwrap();
        let jev = fake().await;
        let client = client(jev_alone(&jev));
        let screened = client.screen(&mail, &hosted(), &call("ws_1")).await;
        assert_eq!(result(&screened), "passed", "{name}");
        let mut sent: Vec<Seen> = jev.seen();
        let mut want: Vec<&Value> = vector["requests"].as_array().unwrap().iter().collect();
        assert_eq!(sent.len(), want.len(), "{name}");
        sent.sort_by(|a, b| a.body.cmp(&b.body));
        want.sort_by_key(|r| r["body"].as_str().unwrap().to_owned());
        for (seen, request) in sent.iter().zip(want) {
            assert_eq!(
                seen.body,
                request["body"].as_str().unwrap(),
                "{name}: the body"
            );
            // The request line, then exactly the headers TypeScript passes, then what HTTP/1.1 needs.
            let mut expected = vec!["POST /v1/systemone HTTP/1.1".to_owned()];
            for pair in request["headersAsSent"].as_array().unwrap() {
                expected.push(format!(
                    "{}: {}",
                    pair[0].as_str().unwrap(),
                    pair[1].as_str().unwrap()
                ));
            }
            expected.push("host: api.typesafe.ai".to_owned());
            expected.push(format!("content-length: {}", seen.body.len()));
            assert_eq!(seen.head, expected, "{name}: the head");
        }
    }
}

// ----- The exchange's edges ----------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirect_is_an_answer_never_followed() {
    let (jev, elsewhere) = (fake().await, fake().await);
    let location = format!("location: http://{}/v1/systemone\r\n", elsewhere.address);
    jev.push(Reply::Raw(answer("302 Found", &location, "")));
    let screened = client(jev_alone(&jev))
        .screen(
            &Screenable::new(minimal()).unwrap(),
            &hosted(),
            &call("ws_1"),
        )
        .await;
    assert_eq!(result(&screened), "held");
    assert_eq!(
        (
            screened.records[0].outcome.as_str(),
            screened.records[0].http_status
        ),
        ("http_302", Some(302))
    );
    assert_eq!((jev.seen().len(), elsewhere.seen().len()), (1, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cap_is_32768_bytes_and_one_more_is_no_score() {
    let mail = Screenable::new(minimal()).unwrap();
    for (bytes, outcome) in [(ANSWER_BYTES, "passed"), (ANSWER_BYTES + 1, "held")] {
        let head = "{\"answers\":{\"harm\":{\"noul\":0.1}},\"pad\":\"";
        let body = format!("{head}{}\"}}", "p".repeat(bytes - head.len() - 2));
        assert_eq!(body.len(), bytes);
        let jev = fake().await;
        jev.push(Reply::Raw(ok(&body)));
        let screened = client(jev_alone(&jev))
            .screen(&mail, &hosted(), &call("ws_1"))
            .await;
        assert_eq!(result(&screened), outcome, "{bytes}");
        let record = &screened.records[0];
        if outcome == "held" {
            assert_eq!(record.outcome, "invalid");
            assert!(record.response_bytes.unwrap() > ANSWER_BYTES);
        } else {
            assert_eq!(record.response_bytes, Some(ANSWER_BYTES));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_body_is_read_and_a_stalled_one_times_out_not_before_the_deadline() {
    let mail = Screenable::new(minimal()).unwrap();
    // Slow but within a generous deadline: read whole.
    let jev = fake().await;
    let whole = score("0.01");
    let pieces: Vec<Vec<u8>> = whole.chunks(7).map(<[u8]>::to_vec).collect();
    jev.push(Reply::Slow(pieces, Duration::from_millis(20)));
    let screened = client(jev_alone(&jev))
        .with_deadlines(LONG, LONG)
        .screen(&mail, &hosted(), &call("ws_1"))
        .await;
    assert_eq!(result(&screened), "passed");
    // The head and some of the body, then nothing: the real deadline, after the headers.
    // (A longer one only while this machine was too slow to read that much.)
    let mut deadline = DEADLINE;
    let screened = loop {
        let jev = fake().await;
        jev.push(Reply::Then(
            b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{\"answ".to_vec(),
        ));
        let started = Instant::now();
        let screened = client(jev_alone(&jev))
            .with_deadlines(deadline, LONG)
            .screen(&mail, &hosted(), &call("ws_1"))
            .await;
        assert!(started.elapsed() >= deadline);
        if deadline > LONG || screened.records[0].response_bytes == Some(6) {
            break screened;
        }
        deadline *= 2;
    };
    let record = &screened.records[0];
    assert_eq!(
        (
            result(&screened),
            record.outcome.as_str(),
            record.phase,
            record.http_status
        ),
        ("held", "timeout", Some("body"), Some(200))
    );
    assert_eq!(record.response_bytes, Some(6));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_cannot_be_made_is_a_network_failure() {
    // Port 0: no connection can be made to it (refused on Linux, not available on macOS), and no port is taken or freed.
    let mut settings = configured(&[("TYPESAFE_API_KEY", KEY)]);
    settings.primary.endpoint.via = Some("127.0.0.1:0".parse().unwrap());
    settings.primary.endpoint.plain = true;
    let screened = client(settings)
        .screen(
            &Screenable::new(minimal()).unwrap(),
            &hosted(),
            &call("ws_1"),
        )
        .await;
    let record = &screened.records[0];
    assert_eq!(
        (result(&screened), record.outcome.as_str(), record.phase),
        ("held", "network", Some("headers"))
    );
    let line = logged(&screened.logs[0]);
    assert_eq!(
        (&line["errorType"], &line["errorMessage"]),
        (&json!("TypeError"), &json!("fetch failed"))
    );
}

// ----- What this stack refuses (K2) --------------------------------------------------------------------------------

const OK_BODY: &str = "{\"answers\":{\"harm\":{\"noul\":0.01}}}";

/// The raw answers fetch and this stack may not read alike, and what a mail whose JevF gives one ends as: "passed" (JevF
/// scored), "unmapped" (held, Jev not asked), or "failover" (Jev asked and scored). Each was run against node 24.16.0's
/// fetch, whose own reading is beside it.
fn refusals() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let head = |status: &str, headers: &str| {
        format!(
            "HTTP/1.1 {status}\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{OK_BODY}",
            OK_BODY.len()
        )
    };
    let plain = |headers: &str| head("200 OK", headers);
    let chunked = |chunks: &str| {
        let size = format!("{:x}", OK_BODY.len());
        format!(
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n{chunks}"
        )
        .replace("SIZE", &size)
        .replace("BODY", OK_BODY)
    };
    let rows: Vec<(&str, String, &str)> = vec![
        // fetch: each of these is read.
        ("plain", plain(""), "passed"),
        ("101 headers", plain(&"a: b\r\n".repeat(101)), "passed"),
        ("1,000 headers", plain(&"a: b\r\n".repeat(1000)), "passed"),
        (
            "a value of 16,300",
            plain(&format!("x: {}\r\n", "v".repeat(16_300))),
            "passed",
        ),
        ("chunked", chunked("SIZE\r\nBODY\r\n0\r\n\r\n"), "passed"),
        (
            "chunked, with zeros",
            chunked("000SIZE\r\nBODY\r\n00\r\n\r\n"),
            "passed",
        ),
        (
            "closed by the end",
            format!("HTTP/1.1 200 OK\r\n\r\n{OK_BODY}"),
            "passed",
        ),
        (
            "identity",
            plain("content-encoding: identity\r\n"),
            "passed",
        ),
        ("no reason", head("200", ""), "passed"),
        ("more after the body", plain("") + "EXTRA", "passed"),
        (
            "more after the chunks",
            chunked("SIZE\r\nBODY\r\n0\r\n\r\n\n\n"),
            "passed",
        ),
        // fetch: read too, and this is stricter.
        ("1,025 headers", plain(&"a: b\r\n".repeat(1023)), "unmapped"),
        ("8,000 headers", plain(&"a: b\r\n".repeat(8000)), "unmapped"),
        ("gzip", plain("content-encoding: gzip\r\n"), "unmapped"),
        (
            "an unknown encoding",
            plain("content-encoding: foo\r\n"),
            "unmapped",
        ),
        (
            "gzip, chunked",
            chunked("SIZE\r\nBODY\r\n0\r\n\r\n").replace(": chunked", ": gzip, chunked"),
            "unmapped",
        ),
        (
            "chunked on 1.0",
            chunked("SIZE\r\nBODY\r\n0\r\n\r\n").replace("1.1", "1.0"),
            "unmapped",
        ),
        (
            "a chunk extension",
            chunked("SIZE;a=b\r\nBODY\r\n0\r\n\r\n"),
            "unmapped",
        ),
        (
            "a trailer",
            chunked("SIZE\r\nBODY\r\n0\r\nx: y\r\n\r\n"),
            "unmapped",
        ),
        (
            "103 first",
            format!("HTTP/1.1 103 Early Hints\r\n\r\n{}", plain("")),
            "unmapped",
        ),
        (
            "a key as the model",
            answer_text("{\"model\":\"my-jevf-key\",\"answers\":{\"harm\":{\"noul\":0.01}}}"),
            "unmapped",
        ),
        (
            "the other key as the model",
            answer_text(
                "{\"model\":\"fixture-classifier-ke\\u0079\",\"answers\":{\"harm\":{\"noul\":0.01}}}",
            ),
            "unmapped",
        ),
        // fetch: refused (and TypeScript fails over), and this holds.
        (
            "a value of 17,000",
            plain(&format!("x: {}\r\n", "v".repeat(17_000))),
            "unmapped",
        ),
        (
            "a head of 40,000",
            plain(&format!("x: {}\r\n", "v".repeat(40_000))),
            "unmapped",
        ),
        ("bare LF head", plain("").replace("\r\n", "\n"), "unmapped"),
        ("one bare LF", plain("x: y\n"), "unmapped"),
        ("bare CR", plain("x: y\rz\r\n"), "unmapped"),
        (
            "100 first",
            format!("HTTP/1.1 100 Continue\r\n\r\n{}", plain("")),
            "unmapped",
        ),
        (
            "101",
            "HTTP/1.1 101 X\r\nconnection: upgrade\r\nupgrade: x\r\n\r\n".to_owned(),
            "unmapped",
        ),
        ("HTTP/1.2", plain("").replace("1.1", "1.2"), "unmapped"),
        ("HTTP/2.0", plain("").replace("1.1", "2.0"), "unmapped"),
        (
            "length twice",
            plain(&format!("content-length: {}\r\n", OK_BODY.len())),
            "unmapped",
        ),
        ("two lengths", plain("content-length: 5\r\n"), "unmapped"),
        (
            "a signed length",
            plain("").replace("length: ", "length: +"),
            "unmapped",
        ),
        (
            "length and chunked",
            chunked("SIZE\r\nBODY\r\n0\r\n\r\n")
                .replace("connection", "content-length: 5\r\nconnection"),
            "unmapped",
        ),
        ("space before the colon", plain("x : y\r\n"), "unmapped"),
        ("folded", plain("x: y\r\n z\r\n"), "unmapped"),
        ("no name", plain(": y\r\n"), "unmapped"),
        ("NUL", plain("x: a\0b\r\n"), "unmapped"),
        ("garbage", "garbage\r\n\r\n".to_owned(), "unmapped"),
        (
            "a space after the size",
            chunked("SIZE \r\nBODY\r\n0\r\n\r\n"),
            "unmapped",
        ),
        (
            "an odd extension",
            chunked("SIZE;a=\"\u{1}\"\r\nBODY\r\n0\r\n\r\n"),
            "unmapped",
        ),
        (
            "a bare LF after the size",
            chunked("SIZE\nBODY\r\n0\r\n\r\n"),
            "unmapped",
        ),
        (
            "a bare LF in a trailer",
            chunked("SIZE\r\nBODY\r\n0\r\nx: y\nz: w\r\n\r\n"),
            "unmapped",
        ),
        (
            "no CRLF after the data",
            chunked("SIZE\r\nBODY0\r\n\r\n"),
            "unmapped",
        ),
        (
            "a size of no digits",
            chunked("zz\r\nBODY\r\n0\r\n\r\n"),
            "unmapped",
        ),
        // fetch: refused, and the same here: the connection was lost.
        ("nothing", String::new(), "failover"),
        (
            "half a head",
            "HTTP/1.1 200 OK\r\ncontent-le".to_owned(),
            "failover",
        ),
        (
            "a short body",
            plain("").replace(OK_BODY, "{\"answ"),
            "failover",
        ),
        ("half a chunk", chunked("ff\r\nBODY"), "failover"),
        // An answer, never read.
        (
            "500 in an encoding",
            head("500 X", "content-encoding: gzip\r\n"),
            "failover",
        ),
        ("599", head("599 X", ""), "failover"),
    ];
    rows.into_iter()
        .map(|(name, bytes, want)| (name, bytes.into_bytes(), want))
        .collect()
}

fn answer_text(body: &str) -> String {
    String::from_utf8(ok(body)).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_this_stack_refuses_holds_and_asks_nobody_else() {
    let mail = recorded_mail();
    for (name, bytes, want) in refusals() {
        let (jevf, jev) = (fake().await, fake().await);
        jevf.push(Reply::Raw(bytes));
        let screened = client(jevf_first(&jevf, &jev))
            .screen(&mail, &hosted(), &call("ws_1"))
            .await;
        let outcomes: Vec<&str> = screened
            .records
            .iter()
            .map(|r| r.outcome.as_str())
            .collect();
        let got = match (result(&screened), outcomes.as_slice(), jev.seen().len()) {
            ("passed", ["ok"], 0) => "passed",
            ("held", ["unmapped"], 0) => "unmapped",
            ("passed", [_, "ok"], 1) => "failover",
            _ => "something else",
        };
        assert_eq!(got, want, "{name}: {outcomes:?} {:?}", screened.logs);
        assert_eq!(jevf.seen().len(), 1, "{name}");
        assert_eq!(
            client_line(&screened, 0)["outcome"],
            json!(outcomes[0]),
            "{name}"
        );
    }
}

fn client_line(screened: &Screened, at: usize) -> Value {
    let fields = screened.logs[at].fields.iter();
    Value::Object(fields.map(|(n, v)| ((*n).to_owned(), v.clone())).collect())
}

/// A client whose primary's breaker is open, one second before its next probe; its clock.
async fn opened(jevf: &Fake, jev: &Fake) -> (Client, Arc<AtomicU64>) {
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let time = clock.clone();
    let client =
        client(jevf_first(jevf, jev)).with_clock(Arc::new(move || time.load(Ordering::SeqCst)));
    for n in 0..3 {
        jevf.push(Reply::Close);
        let screened = client
            .screen(&recorded_mail(), &hosted(), &call(&format!("open_{n}")))
            .await;
        assert_eq!((result(&screened), screened.records.len()), ("passed", 2));
    }
    assert!(locked(&client.breaker).is_open());
    clock.store(1_059_999, Ordering::SeqCst);
    let screened = client
        .screen(&recorded_mail(), &hosted(), &call("still_open"))
        .await;
    assert_eq!((result(&screened), jevf.seen().len()), ("passed", 3));
    clock.store(1_060_000, Ordering::SeqCst);
    (client, clock)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unmapped_answer_leaves_the_breaker_as_it_was() {
    // A probe: released, so the next mail probes at once, and the breaker is open until one answers.
    let (jevf, jev) = (fake().await, fake().await);
    let (client_open, _) = opened(&jevf, &jev).await;
    for n in 0..2 {
        jevf.push(Reply::Raw(b"garbage\r\n\r\n".to_vec()));
        let screened = client_open
            .screen(&recorded_mail(), &hosted(), &call(&format!("ws_{n}")))
            .await;
        assert_eq!((result(&screened), jevf.seen().len()), ("held", 4 + n));
        assert!(locked(&client_open.breaker).is_open());
    }
    let screened = client_open
        .screen(&recorded_mail(), &hosted(), &call("ws_2"))
        .await;
    assert_eq!((result(&screened), jevf.seen().len()), ("passed", 6));
    assert!(!locked(&client_open.breaker).is_open());
    // Closed: neither a failure (two and two unmapped do not open it) nor a success (the third failure does).
    let (jevf, jev) = (fake().await, fake().await);
    let closed = client(jevf_first(&jevf, &jev));
    for (n, reply) in [
        Reply::Close,
        Reply::Close,
        Reply::Raw(b"garbage\r\n\r\n".to_vec()),
        Reply::Raw(b"garbage\r\n\r\n".to_vec()),
    ]
    .into_iter()
    .enumerate()
    {
        jevf.push(reply);
        let _screened = closed
            .screen(&recorded_mail(), &hosted(), &call(&format!("ws_{n}")))
            .await;
        assert!(!locked(&closed.breaker).is_open(), "{n}");
    }
    jevf.push(Reply::Close);
    let _screened = closed
        .screen(&recorded_mail(), &hosted(), &call("ws_4"))
        .await;
    assert!(locked(&closed.breaker).is_open());
}

// ----- A screen nobody waits for any more, and windows that fail (K1) ----------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_screen_releases_what_it_held() {
    let (jevf, jev) = (fake().await, fake().await);
    let (client, _) = opened(&jevf, &jev).await;
    jevf.push(Reply::Stall);
    {
        let mail = recorded_mail();
        let (policy, who) = (hosted(), call("ws_1"));
        let mut screen = pin!(client.screen(&mail, &policy, &who));
        // Until the probe is in flight, then dropped.
        tokio::select! {
            _ = &mut screen => panic!("answered"),
            () = async {
                while jevf.seen().len() < 4 {
                    sleep(Duration::from_millis(1)).await;
                }
            } => {}
        }
        assert_eq!(client.in_flight.load(Ordering::SeqCst), 1);
        // While it is in flight another mail asks Jev.
        let mail = recorded_mail();
        let other = client.screen(&mail, &policy, &call("ws_2")).await;
        assert_eq!((result(&other), jevf.seen().len()), ("passed", 4));
    }
    assert_eq!(client.in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(client.exchanges.available_permits(), EXCHANGES);
    assert!(locked(&client.flights).is_empty());
    let next = client
        .screen(&recorded_mail(), &hosted(), &call("ws_3"))
        .await;
    assert_eq!((result(&next), jevf.seen().len()), ("passed", 5));
    assert!(!locked(&client.breaker).is_open());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_screen_waiting_on_a_dropped_one_asks_for_itself() {
    let jev = fake().await;
    jev.push(Reply::Stall);
    let client = client(jev_alone(&jev));
    let mail = recorded_mail();
    let (policy, who) = (hosted(), call("ws_1"));
    let mut waiting = pin!(client.screen(&mail, &policy, &who));
    {
        let mut leading = pin!(client.screen(&mail, &policy, &who));
        tokio::select! {
            biased;
            _ = &mut leading => panic!("answered"),
            _ = &mut waiting => panic!("answered"),
            () = async {
                while jev.seen().is_empty() {
                    sleep(Duration::from_millis(1)).await;
                }
            } => {}
        }
    }
    let screened = waiting.await;
    assert_eq!(
        (result(&screened), screened.records.len(), jev.seen().len()),
        ("passed", 1, 2)
    );
    assert!(locked(&client.flights).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_window_ends_recorded_and_reaches_the_breaker_though_one_failed() {
    let text = "x".repeat(60_000);
    let mail = long_mail(&text);
    // Jev alone: the first answer fails its mail; the other workers ask the remaining windows, as TypeScript's do.
    let jev = fake().await;
    jev.push(Reply::Raw(answer("503 X", "", "")));
    let alone = client(jev_alone(&jev));
    let screened = alone.screen(&mail, &hosted(), &call("ws_1")).await;
    assert_eq!(
        (result(&screened), screened.records.len(), jev.seen().len()),
        ("held", 8, 8)
    );
    let failed = screened
        .records
        .iter()
        .filter(|r| r.outcome == "http_503")
        .count();
    assert_eq!((failed, alone.in_flight.load(Ordering::SeqCst)), (1, 0));
    // JevF and Jev both failing four windows: four workers, four windows, eight records, and JevF's breaker open.
    let (jevf, jev) = (fake().await, fake().await);
    for _ in 0..8 {
        jevf.push(Reply::Close);
        jev.push(Reply::Raw(answer("500 X", "", "")));
    }
    let first = client(jevf_first(&jevf, &jev));
    let screened = first.screen(&mail, &hosted(), &call("ws_1")).await;
    assert_eq!((result(&screened), screened.records.len()), ("held", 8));
    assert!(locked(&first.breaker).is_open());
}

// ----- The bounds (K5) ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_room_holds_without_a_request() {
    let (jevf, jev) = (fake().await, fake().await);
    let (mut client, _) = opened(&jevf, &jev).await;
    client.exchanges = Arc::new(Semaphore::new(1));
    client.permit_wait = Duration::from_millis(10);
    let taken = client.permit(&client.exchanges).await.unwrap();
    let before = (jevf.seen().len(), jev.seen().len());
    let screened = client
        .screen(&recorded_mail(), &hosted(), &call("ws_1"))
        .await;
    assert_eq!((result(&screened), screened.records.len()), ("held", 0));
    assert_eq!(screened.logs.len(), 1);
    let held = client_line(&screened, 0);
    assert_eq!(
        (&held["code"], &held["message"]),
        (&json!("CONTENT_SCREEN_HELD"), &json!(UNREACHED))
    );
    assert_eq!((jevf.seen().len(), jev.seen().len()), before);
    // The wait is before the request: nothing in flight, and the breaker's probe not taken.
    assert_eq!(client.in_flight.load(Ordering::SeqCst), 0);
    drop(taken);
    client.permit_wait = LONG;
    let screened = client
        .screen(&recorded_mail(), &hosted(), &call("ws_1"))
        .await;
    assert_eq!(
        (result(&screened), jevf.seen().len()),
        ("passed", before.0 + 1)
    );
    assert_eq!(client.exchanges.available_permits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_keeps_its_permit_until_it_ends() {
    let jev = fake().await;
    let address = jev.address;
    let mut settings = configured(&[("TYPESAFE_API_KEY", KEY)]);
    settings.primary.endpoint.plain = true;
    let mut client = client(settings).with_deadlines(Duration::from_millis(50), LONG);
    client.lookups = Arc::new(Semaphore::new(1));
    client.permit_wait = Duration::from_millis(10);
    let (release, stuck) = std::sync::mpsc::channel::<()>();
    let (stuck, lookups) = (Mutex::new(stuck), Arc::new(AtomicUsize::new(0)));
    let counted = lookups.clone();
    client.resolve = Arc::new(move |host, port| {
        assert_eq!((host, port), ("api.typesafe.ai", 443));
        if counted.fetch_add(1, Ordering::SeqCst) == 0 {
            locked(&stuck).recv().ok();
        }
        Ok(vec![address])
    });
    // The lookup outlives its request, which times out; its permit stays with it.
    let screened = client
        .screen(&recorded_mail(), &hosted(), &call("ws_1"))
        .await;
    assert_eq!(
        (result(&screened), screened.records[0].outcome.as_str()),
        ("held", "timeout")
    );
    assert_eq!(
        (
            screened.records[0].phase,
            client.lookups.available_permits()
        ),
        (Some("headers"), 0)
    );
    while lookups.load(Ordering::SeqCst) == 0 {
        sleep(Duration::from_millis(1)).await;
    }
    // No room for another: held, nothing asked or recorded.
    let screened = client
        .screen(&recorded_mail(), &hosted(), &call("ws_2"))
        .await;
    assert_eq!((result(&screened), screened.records.len()), ("held", 0));
    assert_eq!(
        (
            lookups.load(Ordering::SeqCst),
            client.in_flight.load(Ordering::SeqCst)
        ),
        (1, 0)
    );
    // It ends: there is room again.
    release.send(()).unwrap();
    client.permit_wait = LONG;
    client.deadlines = (LONG, LONG);
    let screened = client
        .screen(&recorded_mail(), &hosted(), &call("ws_3"))
        .await;
    assert_eq!((result(&screened), jev.seen().len()), ("passed", 1));
    assert_eq!(client.lookups.available_permits(), 1);
}

// ----- The lines (K4, K6) and what may be stored (K7) --------------------------------------------------------------

/// Texts and what log.ts scrubText makes of each, by node 24.16.0.
#[rustfmt::skip]
const SCRUBBED: &[(&str, &str)] = &[
    ("a@b.co", "[email]"),
    ("a@b.c", "a@b.c"),
    ("a@b.c.dd1", "[email]1"),
    ("a@b.co.c", "[email].c"),
    ("a@@b.co", "a@@b.co"),
    ("a@b..co", "a@b..co"),
    ("a@b.co@c.de", "[email]@c.de"),
    ("x a@b.co-d y", "x [email]-d y"),
    ("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", "[redacted]"),
    ("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a", "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a"),
    ("A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1", "A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1"),
    ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ("é@b.co", "é@b.co"),
    ("a@é.co", "a@é.co"),
    ("  b1 x@y.zzcom", "  b1 [email]"),
    (" 1x@y.zz@@%ac0mb1", " [email]@@%ac0mb1"),
    ("x@y.zz %%com...c0mx@y.zz", "[email] [email]"),
    ("..-é x@y.zz", "..-é [email]"),
    ("@-comZé..x@y.zz@@", "@-comZé[email]@@"),
    (" x@y.zz..b1x@y.zz", " [email][email]"),
    ("....x@y.zzb111x@y.zza", "[email][email]"),
    (" b11 b1x@y.zz ", " b11 [email] "),
    (" x@y.zzcom@%", " [email]@%"),
    (" x@y.zzx@y.zzx@y.zzacom", " [email]@[email]"),
    (" b1b1x@y.zz..  ", " [email]..  "),
    ("..x@y.zz..b11....x@y.zz", "[email][email]"),
    ("x@y.zz_é", "[email]_é"),
    ("-x@y.zz", "[email]"),
    ("x@y.zzx@y.zz..", "[email]@y.zz.."),
    (" x@y.zz11b1b1", " [email]11b1b1"),
];

#[test]
fn lines_are_scrubbed_as_typescripts_are() {
    for (text, want) in SCRUBBED {
        assert_eq!(scrub(text), *want, "{text}");
    }
    assert_eq!(scrub(&"é ".repeat(1500)).chars().count(), 2000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_classifier_supplies_is_scrubbed_bounded_and_never_a_key() {
    let (jevf, jev) = (fake().await, fake().await);
    let headers = format!(
        "x-request-id: Bearer jevf-key {KEY}jevf-key reader@example.com {}\r\ncf-ray: {KEY}{}\r\nserver-timing: a@b.co {}\r\nretry-after: {}\r\n",
        "s3cret".repeat(10),
        "r ".repeat(60),
        "t ".repeat(300),
        "7".repeat(60),
    );
    jevf.push(Reply::Raw(answer("500 X", &headers, "")));
    let screened = client(jevf_first(&jevf, &jev))
        .screen(&recorded_mail(), &hosted(), &call("ws_1"))
        .await;
    let line = client_line(&screened, 0);
    let all = format!("{:?}{:?}", screened.records, screened.logs);
    for secret in ["jevf-key", KEY, "reader@", "a@b.co", "s3cret"] {
        assert!(!all.contains(secret), "{secret}: {all}");
    }
    assert_eq!(
        line["requestId"],
        json!("Bearer [redacted] [redacted][redacted] [email] [redacted]")
    );
    assert_eq!(
        screened.records[0].request_id.as_deref(),
        line["requestId"].as_str()
    );
    for (field, most) in [
        ("requestId", 80),
        ("cfRay", 40),
        ("serverTiming", 300),
        ("retryAfter", 40),
    ] {
        assert!(
            line[field].as_str().unwrap().chars().count() <= most,
            "{field}"
        );
    }
    assert!(line["cfRay"].as_str().unwrap().starts_with("[redacted]r r"));
    // A long run of one character class is no credential; bounded.
    assert_eq!(line["retryAfter"], json!("7".repeat(40)));
    // The caller's own values, too.
    jev.push(Reply::Raw(score("0.02")));
    let other = format!("ws_{KEY}");
    let alone = fake().await;
    let screened = client(jev_alone(&alone))
        .screen(&recorded_mail(), &hosted(), &call(&other))
        .await;
    assert_eq!(screened.records[0].workspace_id, "ws_[redacted]");
    assert_eq!(
        client_line(&screened, 0)["workspaceId"],
        json!("ws_[redacted]")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_rejection_and_every_suspicion_is_said_from_the_cache_too() {
    let jev = fake().await;
    let mut settings = configured(&[("TYPESAFE_API_KEY", KEY), ("JEV_SCREEN_MODE", "flag")]);
    settings.primary.endpoint.via = Some(jev.address);
    settings.primary.endpoint.plain = true;
    let client = client(settings);
    let mail = recorded_mail();
    // Required mail is rejected whatever the mode; trusted mail in flag mode passes.
    let trusted = policy(
        &Facts {
            pool_tier: Some("trusted"),
            ..standard()
        },
        &Switches {
            hosted_screen: true,
            trusted_pool: true,
        },
    );
    for (workspace, policy, want, code) in [
        ("ws_1", hosted(), "rejected", "CONTENT_REJECTED_SPAM"),
        ("ws_2", trusted, "passed", "CONTENT_SPAM_SUSPECTED"),
    ] {
        jev.push(Reply::Raw(score("0.9")));
        for (asked, at) in [(1, 1), (0, 0)] {
            let screened = client.screen(&mail, &policy, &call(workspace)).await;
            assert_eq!(
                (result(&screened), screened.records.len()),
                (want, asked),
                "{code}"
            );
            assert_eq!(screened.logs.len(), asked + 1, "{code}");
            assert_eq!(screened.logs[at].level, "warn");
            let mut line = json!({"code": code, "workspaceId": workspace, "emailId": "email_1", "spam": 0.9, "model": "jev-latest"});
            if want == "rejected" {
                line["threshold"] = json!(0.7);
            }
            assert_eq!(client_line(&screened, at), line);
            // What may be stored.
            let persist = screened.persist();
            assert_eq!(persist.refusal.is_some(), want == "rejected");
            assert_eq!(persist.row_flags.is_some(), want == "passed");
            assert_eq!(
                (persist.screen_verdict.is_some(), persist.wakes),
                (want == "passed", want == "passed")
            );
            assert_eq!(persist.records.len(), asked);
        }
    }
    // A clean pass, asked and from the cache, says nothing of its own.
    for asked in [1, 0] {
        let screened = client.screen(&mail, &hosted(), &call("ws_3")).await;
        assert_eq!((result(&screened), screened.logs.len()), ("passed", asked));
    }
    // Held: a row without a verdict, no wake.
    jev.push(Reply::Raw(answer("500 X", "", "")));
    let screened = client.screen(&mail, &hosted(), &call("ws_4")).await;
    let persist = screened.persist();
    let flags = persist.row_flags.as_ref().unwrap();
    assert!(!flags.screened() && !flags.count_screened() && !persist.wakes);
    assert!(persist.refusal.is_none() && persist.screen_verdict.is_none());
    // Too large: nothing but its refusal.
    let text = "x".repeat(70_000);
    let screened = client
        .screen(&long_mail(&text), &hosted(), &call("ws_5"))
        .await;
    let persist = screened.persist();
    assert!(
        persist.refusal.is_some()
            && persist.row_flags.is_none()
            && persist.screen_verdict.is_none()
            && !persist.wakes
    );
}

// ----- TLS ---------------------------------------------------------------------------------------------------------

fn authority() -> (
    rcgen::Issuer<'static, rcgen::KeyPair>,
    RootCertStore,
    String,
) {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test CA");
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    (rcgen::Issuer::new(params, key), roots, certificate.pem())
}

fn acceptor(name: &str, issuer: &rcgen::Issuer<'static, rcgen::KeyPair>) -> TlsAcceptor {
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .signed_by(&key, issuer)
        .unwrap();
    let key: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(key.serialize_der()).into();
    let chain: Vec<CertificateDer<'static>> = vec![certificate.der().clone()];
    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(config))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_is_verified_against_the_endpoints_name() {
    crypto();
    let (issuer, roots, _) = authority();
    let mail = Screenable::new(minimal()).unwrap();
    let tls_at = |fake: &Fake| {
        let mut settings = configured(&[("TYPESAFE_API_KEY", KEY)]);
        settings.primary.endpoint.via = Some(fake.address);
        settings
    };
    // The endpoint's own name, from a root the client trusts: answered.
    let good = fake_with(Some(acceptor("api.typesafe.ai", &issuer))).await;
    let screened = Client::trusting(tls_at(&good), roots.clone())
        .unwrap()
        .with_deadlines(LONG, LONG)
        .screen(&mail, &hosted(), &call("ws_1"))
        .await;
    assert_eq!(result(&screened), "passed");
    assert_eq!(good.seen()[0].head[0], "POST /v1/systemone HTTP/1.1");
    // Another name, or a root the client does not trust: never a request.
    for (fake, roots) in [
        (
            fake_with(Some(acceptor("elsewhere.example", &issuer))).await,
            roots.clone(),
        ),
        (
            fake_with(Some(acceptor("api.typesafe.ai", &issuer))).await,
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect(),
        ),
    ] {
        let screened = Client::trusting(tls_at(&fake), roots)
            .unwrap()
            .with_deadlines(LONG, LONG)
            .screen(&mail, &hosted(), &call("ws_1"))
            .await;
        assert_eq!(
            (result(&screened), screened.records[0].outcome.as_str()),
            ("held", "network")
        );
        assert!(fake.seen().is_empty());
    }
}

// ----- Concurrency -------------------------------------------------------------------------------------------------

fn long_mail(text: &str) -> Screenable<'_> {
    Screenable::new(Mail {
        from: "sender@example.com",
        from_name: None,
        subject: "Hello",
        text,
        recipients: 1,
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_windows_at_once_and_jev_as_the_fallback_keeps_four() {
    // A 60,000-byte mail: eight windows (classifier.json measuredBy).
    let text = "x".repeat(60_000);
    let mail = long_mail(&text);
    let jev = fake().await;
    for _ in 0..8 {
        jev.push(Reply::Gate(WINDOW_CONCURRENCY, 8, score("0.01")));
    }
    let screened = client(jev_alone(&jev))
        .with_deadlines(LONG, LONG)
        .screen(&mail, &hosted(), &call("ws_1"))
        .await;
    assert_eq!((result(&screened), screened.records.len()), ("passed", 8));
    assert_eq!(jev.most.load(Ordering::SeqCst), WINDOW_CONCURRENCY);
    // JevF failing every window: Jev as the fallback gets four at once too.
    let (jevf, jev) = (fake().await, fake().await);
    for _ in 0..8 {
        jevf.push(Reply::Raw(answer("500 X", "", "")));
        jev.push(Reply::Gate(WINDOW_CONCURRENCY, 8, score("0.01")));
    }
    let screened = client(jevf_first(&jevf, &jev))
        .with_deadlines(LONG, LONG)
        .screen(&mail, &hosted(), &call("ws_1"))
        .await;
    assert_eq!(result(&screened), "passed");
    assert_eq!(jev.most.load(Ordering::SeqCst), WINDOW_CONCURRENCY);
    let configuration = &fixture("classifier.json")["failover"]["configuration"];
    assert_eq!(
        configuration["windowConcurrency"],
        json!(WINDOW_CONCURRENCY)
    );
    assert_eq!(
        configuration["failoverConcurrency"]["jevAsFallback"],
        json!(WINDOW_CONCURRENCY)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_failed_window_holds_the_mail_with_its_message() {
    let text = "x".repeat(16_000);
    let mail = long_mail(&text);
    let jev = fake().await;
    jev.push(Reply::Raw(answer("503 X", "", "")));
    let screened = client(jev_alone(&jev))
        .with_deadlines(LONG, LONG)
        .screen(&mail, &hosted(), &call("ws_1"))
        .await;
    assert_eq!(result(&screened), "held");
    let held = screened.logs.last().map(logged).unwrap();
    assert_eq!(
        held["message"],
        json!("The content classifier failed with HTTP 503.")
    );
}

// ----- The cache ---------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verdict_is_kept_an_hour_and_a_failure_never() {
    let jev = fake().await;
    let clock = Arc::new(AtomicU64::new(5_000_000));
    let time = clock.clone();
    let client = client(jev_alone(&jev)).with_clock(Arc::new(move || time.load(Ordering::SeqCst)));
    let mail = Screenable::new(minimal()).unwrap();
    let (policy, who) = (hosted(), call("ws_1"));
    let screen = || client.screen(&mail, &policy, &who);
    // A failure: held, not kept, asked again.
    jev.push(Reply::Raw(answer("500 X", "", "")));
    assert_eq!(result(&screen().await), "held");
    let first = screen().await;
    assert_eq!((result(&first), first.records.len()), ("passed", 1));
    // Kept: no request, the same pass, until an hour has passed.
    clock.store(5_000_000 + CACHE_TTL_MS - 1, Ordering::SeqCst);
    let kept = screen().await;
    assert_eq!((result(&kept), kept.records.len()), ("passed", 0));
    assert_eq!(
        kept.result.as_ref().unwrap().screen_verdict(),
        first.result.as_ref().unwrap().screen_verdict()
    );
    clock.store(5_000_000 + CACHE_TTL_MS, Ordering::SeqCst);
    assert_eq!(screen().await.records.len(), 1);
    assert_eq!(jev.seen().len(), 3);
    // Another workspace is another key.
    assert_eq!(
        client
            .screen(&mail, &hosted(), &call("ws_2"))
            .await
            .records
            .len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn screens_of_one_mail_at_once_share_one_request() {
    let jev = fake().await;
    jev.push(Reply::Late(Duration::from_millis(300), score("0.01")));
    let client = client(jev_alone(&jev)).with_deadlines(LONG, LONG);
    let mail = Screenable::new(minimal()).unwrap();
    let (policy, who) = (hosted(), call("ws_1"));
    let (a, b) = tokio::join!(
        client.screen(&mail, &policy, &who),
        client.screen(&mail, &policy, &who)
    );
    assert_eq!((result(&a), result(&b)), ("passed", "passed"));
    assert_eq!(a.records.len() + b.records.len(), 1);
    assert_eq!(jev.seen().len(), 1);
    assert!(locked(&client.flights).is_empty());
}

#[test]
fn the_cache_keeps_the_newest_5000_by_when_they_came() {
    let configuration = &fixture("classifier.json")["failover"]["configuration"]["verdictCache"];
    assert_eq!(
        (
            configuration["entries"].clone(),
            configuration["ttlMs"].clone()
        ),
        (json!(CACHE_ENTRIES), json!(CACHE_TTL_MS))
    );
    let classifiers = Classifiers::new(
        Classifier::new(
            Name::Jev,
            "https://e".into(),
            "m".into(),
            Threshold::new(0.7).unwrap(),
        ),
        None,
        Mode::Reject,
    )
    .unwrap();
    let mail = Screenable::new(minimal()).unwrap();
    let policy = hosted();
    let Screening::Ask(screen) = mail.screen(&policy, &classifiers, "ws", 65_536) else {
        panic!()
    };
    let answer = screen
        .answer(0, Which::Primary, 200, OK_BODY.as_bytes())
        .unwrap();
    let kept = screen.verdict(vec![answer]).unwrap().keep();
    let mut cache = Cache::default();
    for n in 0..=CACHE_ENTRIES {
        cache.keep(format!("k{n}"), kept.clone(), 10);
    }
    assert!(cache.hit("k0", 0).is_none());
    assert!(cache.hit("k1", 0).is_some());
    // Kept again, a key keeps its place: it is the next to go.
    cache.keep("k1".into(), kept.clone(), 10);
    cache.keep("new".into(), kept.clone(), 10);
    assert!(cache.hit("k1", 0).is_none());
    // Expired at its time, and dropped.
    assert!(cache.hit("k2", 10).is_none());
    assert_eq!(cache.entries.len(), CACHE_ENTRIES - 1);
}

// ----- Configuration -----------------------------------------------------------------------------------------------

fn not_rusts(vars: &[(&str, &str)]) -> bool {
    matches!(load(env(vars)), Ok(Loaded::NotRusts(why)) if !why.is_empty())
}

#[test]
fn the_configuration_is_typescripts() {
    // Jev alone by default: its endpoint, model, threshold and the 500 ms deadline.
    let settings = configured(&[
        ("TYPESAFE_API_KEY", KEY),
        ("JEV_MODEL", ""),
        ("JEVF_MODEL", ""),
    ]);
    let primary = settings.classifiers.get(Which::Primary).unwrap();
    assert_eq!(
        (
            primary.name(),
            primary.endpoint(),
            primary.model(),
            primary.threshold().get()
        ),
        (
            Name::Jev,
            "https://api.typesafe.ai/v1/systemone",
            "jev-latest",
            0.7
        )
    );
    assert!(settings.fallback.is_none() && settings.classifiers.get(Which::Fallback).is_none());
    assert_eq!(
        (
            settings.primary_deadline,
            settings.limit_bytes,
            settings.jevf_disabled
        ),
        (DEADLINE, 65_536, false)
    );
    // With JevF's key: JevF first at 0.5 and min(500, JEVF_DEADLINE_MS), Jev after.
    let settings = configured(&[
        ("TYPESAFE_API_KEY", KEY),
        ("JEVF_API_KEY", "k"),
        ("JEVF_DEADLINE_MS", "200"),
    ]);
    let (first, then) = (
        settings.classifiers.get(Which::Primary).unwrap(),
        settings.classifiers.get(Which::Fallback).unwrap(),
    );
    assert_eq!(
        (
            first.name(),
            first.model(),
            first.threshold().get(),
            then.name()
        ),
        (Name::JevF, "jevf", 0.5, Name::Jev)
    );
    assert_eq!(settings.primary_deadline, Duration::from_millis(200));
    // The measured deadlines.
    let configuration = &fixture("classifier.json")["failover"]["configuration"];
    for deadline in [
        &configuration["primaryDeadlineMs"]["jevAlone"],
        &configuration["primaryDeadlineMs"]["jevfFirst"],
        &configuration["fallbackDeadlineMs"]["jev"],
    ] {
        assert_eq!(deadline, &json!(DEADLINE.as_millis() as u64));
    }
    assert_eq!(configuration["jevf"]["deadlineMs"], json!(5000));
    // Not Rust's: no classifier, the shadow, an endpoint not in the canonical form, a key fetch would refuse or trim, a
    // number in a form Rust does not read.
    for vars in [
        vec![],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEVF_API_KEY", "k"),
            ("JEV_SCREEN_PRIMARY", "jev"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://API.typesafe.ai/v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.typesafe.ai:443/v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.typesafe.ai/v1?x=1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://10.0.0.1/v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://u:p@api.typesafe.ai/v1"),
        ],
        // A label of another alphabet, a number for a host, one label, a trailing dot, a port, dots fetch resolves, escapes.
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://xn--80ak6aa92e.com/v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.xn--p1ai/v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.0x7f/v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://localhost/v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.typesafe.ai./v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://-api.typesafe.ai/v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api_x.typesafe.ai/v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.typesafe.ai/v1/../x"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.typesafe.ai/./v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.typesafe.ai/%2e%2e/v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.typesafe.ai//v1"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.typesafe.ai/v1/"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.typesafe.ai/v1\\x"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://api.typesafe.ai/v1\t"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "https://ap\u{ff49}.typesafe.ai/v1"),
        ],
        vec![("TYPESAFE_API_KEY", "a key")],
        vec![("TYPESAFE_API_KEY", KEY), ("JEV_SCREEN_THRESHOLD", " 0.5")],
        vec![("TYPESAFE_API_KEY", KEY), ("JEV_SCREEN_THRESHOLD", "0x1")],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEVF_API_KEY", "k"),
            ("JEVF_DEADLINE_MS", "0x100"),
        ],
    ] {
        assert!(not_rusts(&vars), "{vars:?}");
    }
    // Refused by TypeScript at start: Invalid, the setting named.
    for (vars, name) in [
        (
            vec![
                ("TYPESAFE_API_KEY", KEY),
                ("JEV_ENDPOINT", "http://api.typesafe.ai/v1"),
            ],
            "JEV_ENDPOINT",
        ),
        (
            vec![("TYPESAFE_API_KEY", KEY), ("JEV_SCREEN_THRESHOLD", "1.5")],
            "JEV_SCREEN_THRESHOLD",
        ),
        (
            vec![("TYPESAFE_API_KEY", KEY), ("JEV_SCREEN_MODE", "Flag")],
            "JEV_SCREEN_MODE",
        ),
        (
            vec![("TYPESAFE_API_KEY", KEY), ("JEV_SCREEN_PRIMARY", "both")],
            "JEV_SCREEN_PRIMARY",
        ),
        (
            vec![
                ("TYPESAFE_API_KEY", KEY),
                ("JEV_MESSAGE_LIMIT_BYTES", "4095"),
            ],
            "JEV_MESSAGE_LIMIT_BYTES",
        ),
        (
            vec![
                ("TYPESAFE_API_KEY", KEY),
                ("JEV_MESSAGE_LIMIT_BYTES", "65536.5"),
            ],
            "JEV_MESSAGE_LIMIT_BYTES",
        ),
        (
            vec![
                ("TYPESAFE_API_KEY", KEY),
                ("JEV_CAMPAIGN_LIMIT_BYTES", "262145"),
            ],
            "JEV_CAMPAIGN_LIMIT_BYTES",
        ),
        (
            vec![
                ("TYPESAFE_API_KEY", KEY),
                ("JEV_CAMPAIGN_LIMIT_BYTES", "4096.5"),
            ],
            "JEV_CAMPAIGN_LIMIT_BYTES",
        ),
        (
            vec![("TYPESAFE_API_KEY", KEY), ("JEV_MODEL", &"m".repeat(101))],
            "JEV_MODEL",
        ),
        // Invalid wins over a form Rust does not read, as TypeScript validates all at once.
        (
            vec![
                ("TYPESAFE_API_KEY", KEY),
                ("JEV_ENDPOINT", "https://API.x/v1"),
                ("JEV_SCREEN_MODE", "x"),
            ],
            "JEV_SCREEN_MODE",
        ),
    ] {
        assert_eq!(load(env(&vars)).err(), Some(Invalid(name)), "{vars:?}");
    }
    // An invalid JEVF_* setting turns JevF off: Jev alone, said so. Also beside one Rust does not read.
    for vars in [
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEVF_API_KEY", "k"),
            ("JEVF_ENDPOINT", "http://x"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEVF_API_KEY", "k"),
            ("JEVF_SCREEN_THRESHOLD", "2"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEVF_API_KEY", "k"),
            ("JEVF_MAX_CONCURRENCY", "65"),
        ],
        vec![
            ("TYPESAFE_API_KEY", KEY),
            ("JEVF_API_KEY", "k"),
            ("JEVF_DEADLINE_MS", "0x100"),
            ("JEVF_SCREEN_THRESHOLD", "2"),
        ],
    ] {
        let settings = configured(&vars);
        assert!(
            settings.jevf_disabled && settings.fallback.is_none(),
            "{vars:?}"
        );
        assert_eq!(
            settings.classifiers.get(Which::Primary).unwrap().name(),
            Name::Jev
        );
    }
    // Forms Rust reads as Number() does.
    let settings = configured(&[
        ("TYPESAFE_API_KEY", KEY),
        ("JEV_SCREEN_THRESHOLD", ".5"),
        ("JEV_MESSAGE_LIMIT_BYTES", "4096"),
        ("JEVF_API_KEY", "k"),
        ("JEVF_DEADLINE_MS", "1e2"),
    ]);
    assert_eq!(
        settings
            .classifiers
            .get(Which::Fallback)
            .unwrap()
            .threshold()
            .get(),
        0.5
    );
    assert_eq!(
        (settings.limit_bytes, settings.primary_deadline),
        (4096, Duration::from_millis(100))
    );
    // A key never shows in Debug.
    let shown = format!("{settings:?}");
    assert!(!shown.contains(KEY) && !shown.contains("\"k\""), "{shown}");
    assert_eq!(format!("{:?}", Key("secret".into())), "Key");
}

#[tokio::test]
async fn unscreened_and_refused_mail_asks_nothing() {
    let jev = fake().await;
    let client = client(jev_alone(&jev));
    let byo = policy(
        &Facts {
            shared: false,
            pool_tier: None,
            legacy_names: None,
            probation: false,
            builtin: false,
            screen: None,
            marketing: false,
            simulated: false,
        },
        &Switches {
            hosted_screen: true,
            trusted_pool: true,
        },
    );
    let screened = client
        .screen(&Screenable::new(minimal()).unwrap(), &byo, &call("ws_1"))
        .await;
    assert_eq!(
        (result(&screened), screened.records.len()),
        ("unscreened", 0)
    );
    let text = "x".repeat(70_000);
    let screened = client
        .screen(&long_mail(&text), &hosted(), &call("ws_1"))
        .await;
    assert_eq!((result(&screened), screened.records.len()), ("refused", 0));
    assert!(jev.seen().is_empty());
    assert_eq!(client.settings().classifiers().mode(), Mode::Reject);
}

// ----- The lab's build (lab-loopback-classifier) -------------------------------------------------------------------

/// What a build input may not say, as it is found: the feature, the lab profile, every feature in anything but a debug
/// test, lint or check, or debug assertions (with which a release build would take the feature).
fn lab_in(name: &str, text: &str) -> Option<String> {
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    for line in joined.lines() {
        let line = line.replace(['"', '\''], "").to_ascii_lowercase();
        let words: Vec<&str> = line
            .split(|c: char| c.is_whitespace() || "=,[]();&|".contains(c))
            .filter(|word| !word.is_empty())
            .collect();
        let has = |word: &str| words.contains(&word);
        let pair = |a: &str, b: &str| words.windows(2).any(|w| w == [a, b]);
        let builds = [
            "build",
            "install",
            "rustc",
            "run",
            "zigbuild",
            "--release",
            "-r",
            "--profile",
        ];
        let debug_run = ["test", "clippy", "check"]
            .iter()
            .any(|run| pair("cargo", run) || pair("gc", run))
            && !builds.iter().any(|w| has(w));
        let docker = name.to_ascii_lowercase().contains("dockerfile");
        let profile = pair("--profile", "lab")
            || ["profile.lab", "profile_lab"]
                .iter()
                .any(|p| line.contains(p));
        let asserts = ["debug-assertions", "debug_assertions"]
            .iter()
            .any(|a| line.contains(a));
        let why = if line.contains("lab-loopback-classifier") {
            "the feature"
        } else if profile {
            "the lab profile"
        } else if line.contains("--all-features") && (docker || !debug_run) {
            "--all-features"
        } else if asserts {
            "debug assertions"
        } else {
            continue;
        };
        return Some(format!("{name}: {why}: {line}"));
    }
    None
}

/// Whether a file could build or ship this binary: everything under .github, image and compose files, task runners, shell
/// scripts, Cargo's configuration, package scripts, and the scripts of infra and api that may run cargo.
fn build_input(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let ends = |of: &[&str]| of.iter().any(|end| name.ends_with(end));
    path.starts_with(".github/")
        || name.contains("dockerfile")
        || name.contains("compose") && ends(&[".yml", ".yaml"])
        || ["justfile", "makefile", "package.json", "build.rs"].contains(&name.as_str())
        || ends(&[".sh", ".bash", ".zsh", ".just", ".mk"])
        || path.contains(".cargo/")
        || path.starts_with("infra/") && ends(&[".ts", ".js", ".mjs", ".py", ".yml", ".yaml"])
        || path.starts_with("api/scripts/") && ends(&[".ts", ".js", ".mjs", ".py"])
}

fn walk(
    root: &std::path::Path,
    at: &std::path::Path,
    found: &mut Vec<(String, std::path::PathBuf)>,
) {
    for entry in std::fs::read_dir(at).unwrap() {
        let entry = entry.unwrap();
        let (path, kind) = (entry.path(), entry.file_type().unwrap());
        let name = entry.file_name().to_string_lossy().into_owned();
        if kind.is_dir() {
            let skipped = [".git", "node_modules", "dist"].contains(&name.as_str())
                || name.starts_with("target");
            if !skipped {
                walk(root, &path, found);
            }
        } else if kind.is_file() {
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            found.push((relative, path));
        }
    }
}

#[test]
fn no_release_or_image_build_takes_the_labs_feature() {
    for (name, text) in [
        ("x.sh", "cargo build --features lab-loopback-classifier"),
        (
            "x.sh",
            "cargo build -F nightmail-api/lab-loopback-classifier",
        ),
        ("x.sh", "cargo build --profile lab"),
        ("x.sh", "cargo build --profile=lab"),
        ("x.sh", "cargo build --profile \\\n  \"lab\""),
        ("x.sh", "cargo build --release --all-features"),
        ("x.sh", "cargo build --release \\\n --all-features"),
        ("x.yml", "- --all-features"),
        ("x.sh", "cargo test --release --all-features"),
        ("x.sh", "cargo test && cargo build --all-features"),
        ("Dockerfile", "RUN cargo test --all-features"),
        (
            "x.sh",
            "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true cargo build --release",
        ),
        ("x.toml", "[profile.release]\ndebug-assertions = true"),
        (
            "x.sh",
            "RUSTFLAGS='-C debug-assertions=on' cargo build --release",
        ),
    ] {
        assert!(lab_in(name, text).is_some(), "{text}");
    }
    for text in [
        "rustup toolchain install 1 --profile minimal && cargo build --release --locked --bin nightmail-api",
        "cargo test --locked --all-features",
        "cargo build --profile label",
    ] {
        assert_eq!(lab_in("ci.yml", text), None);
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap();
    let mut files = Vec::new();
    walk(root, root, &mut files);
    let mut inputs: Vec<&(String, std::path::PathBuf)> =
        files.iter().filter(|(path, _)| build_input(path)).collect();
    inputs.sort();
    // Those known to build, test or ship it or its neighbours: a missing one fails, whatever the rest say.
    for known in [
        ".github/workflows/ci.yml",
        ".github/workflows/deploy.yml",
        ".github/workflows/nightly.yml",
        ".github/workflows/release.yml",
        ".github/scripts/acceptance.sh",
        ".github/scripts/deploy-worker.sh",
        "api/Dockerfile",
        "api/compose.yaml",
        "gateway/Dockerfile",
        "gateway/justfile",
        "gateway/bench/local.sh",
        "gateway/bench/.cargo/config.toml",
        "infra/pulumi/mail-gateway.ts",
    ] {
        assert!(
            inputs.iter().any(|(path, _)| path == known),
            "{known} is gone"
        );
    }
    for (path, file) in &inputs {
        let text = String::from_utf8_lossy(&std::fs::read(file).unwrap()).into_owned();
        assert_eq!(lab_in(path, &text), None);
    }
    eprintln!("{} build inputs read", inputs.len());
    // Cargo's own: the feature is named once, off; debug assertions once, in the lab profile; no manifest turns it on.
    let (mut named, mut asserting) = (Vec::new(), Vec::new());
    let manifests: Vec<_> = files
        .iter()
        .filter(|(path, _)| path.starts_with("gateway/") && path.ends_with("Cargo.toml"))
        .collect();
    for known in ["gateway/Cargo.toml", "gateway/api/Cargo.toml"] {
        assert!(
            manifests.iter().any(|(path, _)| path == known),
            "{known} is gone"
        );
    }
    for (path, file) in manifests {
        let mut section = String::new();
        for line in std::fs::read_to_string(file).unwrap().lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.starts_with('[') && line.ends_with(']') {
                section = line.to_owned();
            }
            let at = format!("{path} {section} {line}");
            if line.contains("lab-loopback-classifier") {
                named.push(at.clone());
            }
            if line.contains("debug-assertions") {
                asserting.push(at);
            }
        }
    }
    assert_eq!(
        named,
        ["gateway/api/Cargo.toml [features] lab-loopback-classifier = []"]
    );
    assert_eq!(
        asserting,
        ["gateway/Cargo.toml [profile.lab] debug-assertions = true"]
    );
}

const LOOPBACK: [&str; 2] = [
    "https://127.0.0.1:9443/v1/systemone",
    "https://[::1]:9443/v1/systemone",
];

#[cfg(not(feature = "lab-loopback-classifier"))]
#[test]
fn a_loopback_classifier_is_not_rusts() {
    const { assert!(!LAB_BUILD) };
    for endpoint in LOOPBACK {
        assert!(not_rusts(&[
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", endpoint)
        ]));
        assert!(not_rusts(&[
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", endpoint),
            ("NIGHTMAIL_LAB_CLASSIFIER_CA", "/nowhere"),
        ]));
    }
}

#[cfg(feature = "lab-loopback-classifier")]
mod lab {
    use super::*;

    /// A PEM file of its own, removed at the end.
    struct Pem(std::path::PathBuf);
    impl Pem {
        fn of(text: &str) -> Self {
            static FILES: AtomicUsize = AtomicUsize::new(0);
            let n = FILES.fetch_add(1, Ordering::SeqCst);
            let path =
                std::env::temp_dir().join(format!("nightmail-lab-{}-{n}.pem", std::process::id()));
            std::fs::write(&path, text).unwrap();
            Self(path)
        }
        fn path(&self) -> &str {
            self.0.to_str().unwrap()
        }
    }
    impl Drop for Pem {
        fn drop(&mut self) {
            std::fs::remove_file(&self.0).unwrap_or_default();
        }
    }

    fn at(fake: &Fake) -> String {
        format!("https://127.0.0.1:{}/v1/systemone", fake.address.port())
    }

    /// No name is ever looked up.
    fn unresolving(mut client: Client) -> Client {
        client.resolve = Arc::new(|host, _| panic!("{host} was looked up"));
        client
    }

    #[test]
    fn only_a_literal_loopback_address_with_a_port_is_taken() {
        crypto();
        const { assert!(LAB_BUILD) };
        let (_, _, pem) = authority();
        let root = Pem::of(&pem);
        for endpoint in LOOPBACK {
            let vars = [
                ("TYPESAFE_API_KEY", KEY),
                ("JEV_ENDPOINT", endpoint),
                ("NIGHTMAIL_LAB_CLASSIFIER_CA", root.path()),
            ];
            let settings = configured(&vars);
            assert!(
                settings
                    .primary
                    .endpoint
                    .loopback
                    .unwrap()
                    .ip()
                    .is_loopback()
            );
            // Without its root, or with anything but one certificate, it does not start.
            assert_eq!(
                load(env(&vars[..2])).err(),
                Some(Invalid("NIGHTMAIL_LAB_CLASSIFIER_CA"))
            );
            let two = Pem::of(&format!("{pem}{pem}"));
            let none = Pem::of("none");
            for path in [two.path(), none.path(), "/nowhere/at/all.pem"] {
                let vars = [vars[0], vars[1], ("NIGHTMAIL_LAB_CLASSIFIER_CA", path)];
                assert_eq!(
                    load(env(&vars)).err(),
                    Some(Invalid("NIGHTMAIL_LAB_CLASSIFIER_CA"))
                );
            }
        }
        for endpoint in [
            "https://127.0.0.2:9443/v1",
            "https://127.0.0.2",
            "https://10.0.0.1",
            "https://10.0.0.1:9443/v1",
            "https://192.168.1.1",
            "https://192.168.1.1:9443/v1",
            "https://169.254.169.254",
            "https://169.254.169.254:9443/v1",
            "https://0.0.0.0:9443/v1",
            "https://127.0.0.1",
            "https://127.0.0.1/v1",
            "https://127.0.0.1:0/v1",
            "https://127.0.0.1:09443/v1",
            "https://127.0.0.1:+9443/v1",
            "https://127.0.0.1:443/v1",
            "https://127.0.0.1:65536/v1",
            "https://127.0.0.1:/v1",
            "https://127.1:9443/v1",
            "https://2130706433:9443/v1",
            "https://0x7f.0.0.1:9443/v1",
            "https://[::1]",
            "https://[::2]:9443/v1",
            "https://[0:0:0:0:0:0:0:1]:9443/v1",
            "https://[::ffff:127.0.0.1]:9443/v1",
            "https://[::1%25lo0]:9443/v1",
            "https://u:p@127.0.0.1:9443/v1",
            "https://u@127.0.0.1:9443/v1",
            "https://127.0.0.1:9443/v1?x=1",
            "https://127.0.0.1:9443?x=1",
            "https://127.0.0.1:9443/v1#x",
            "https://127.0.0.1:9443/../v1",
            "https://127.0.0.1:9443@evil.example/v1",
            "https://localhost:9443/v1",
            "https://localhost/v1",
            "https://lab.example.com:9443/v1",
        ] {
            let vars = [
                ("TYPESAFE_API_KEY", KEY),
                ("JEV_ENDPOINT", endpoint),
                ("NIGHTMAIL_LAB_CLASSIFIER_CA", root.path()),
            ];
            assert!(not_rusts(&vars), "{endpoint}");
        }
        let http = [
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", "http://127.0.0.1:1"),
        ];
        assert_eq!(load(env(&http)).err(), Some(Invalid("JEV_ENDPOINT")));
        // Not read for any other endpoint.
        let other = [
            ("TYPESAFE_API_KEY", KEY),
            ("NIGHTMAIL_LAB_CLASSIFIER_CA", "/nowhere"),
        ];
        assert!(configured(&other).lab_root.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stub_on_loopback_is_asked_over_verified_tls_and_nothing_is_looked_up() {
        crypto();
        let (issuer, _, pem) = authority();
        let (stranger, _, _) = authority();
        let root = Pem::of(&pem);
        let mail = recorded_mail();
        for (name, issuer, want) in [
            ("127.0.0.1", &issuer, "passed"),
            ("127.0.0.2", &issuer, "held"),
            ("localhost", &issuer, "held"),
            ("127.0.0.1", &stranger, "held"),
        ] {
            let stub = fake_with(Some(acceptor(name, issuer))).await;
            let settings = configured(&[
                ("TYPESAFE_API_KEY", KEY),
                ("JEV_ENDPOINT", &at(&stub)),
                ("NIGHTMAIL_LAB_CLASSIFIER_CA", root.path()),
            ]);
            let client = unresolving(client(settings));
            let screened = client.screen(&mail, &hosted(), &call("ws_1")).await;
            assert_eq!(result(&screened), want, "{name}");
            if want == "passed" {
                let seen = stub.seen();
                assert_eq!(seen[0].head[0], "POST /v1/systemone HTTP/1.1");
                assert!(seen[0].head.contains(&format!("host: {}", stub.address)));
                received_as_recorded(&stub, "jev");
            } else {
                assert_eq!(screened.records[0].outcome, "network", "{name}");
                assert!(stub.seen().is_empty(), "{name}");
            }
        }
        // A redirect is an answer here too.
        let (stub, elsewhere) = (
            fake_with(Some(acceptor("127.0.0.1", &issuer))).await,
            fake().await,
        );
        let location = format!("location: http://{}/\r\n", elsewhere.address);
        stub.push(Reply::Raw(answer("307 X", &location, "")));
        let settings = configured(&[
            ("TYPESAFE_API_KEY", KEY),
            ("JEV_ENDPOINT", &at(&stub)),
            ("NIGHTMAIL_LAB_CLASSIFIER_CA", root.path()),
        ]);
        let screened = unresolving(client(settings))
            .screen(&mail, &hosted(), &call("ws_1"))
            .await;
        assert_eq!(
            (result(&screened), screened.records[0].http_status),
            ("held", Some(307))
        );
        assert!(elsewhere.seen().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_labs_root_is_trusted_for_no_other_endpoint() {
        crypto();
        let (issuer, _, pem) = authority();
        let root = Pem::of(&pem);
        // JevF is the stub, so the root is loaded; Jev's name is looked up to this machine, its certificate from the root.
        let stub = fake_with(Some(acceptor("127.0.0.1", &issuer))).await;
        let named = fake_with(Some(acceptor("lab.example.com", &issuer))).await;
        stub.push(Reply::Raw(answer("500 X", "", "")));
        let settings = configured(&[
            ("TYPESAFE_API_KEY", KEY),
            ("JEVF_API_KEY", "jevf-key"),
            ("JEVF_ENDPOINT", &at(&stub)),
            ("JEV_ENDPOINT", "https://lab.example.com/v1/systemone"),
            ("NIGHTMAIL_LAB_CLASSIFIER_CA", root.path()),
        ]);
        assert!(settings.lab_root.is_some());
        let address = named.address;
        let mut client = client(settings);
        client.resolve = Arc::new(move |host, port| {
            assert_eq!((host, port), ("lab.example.com", 443));
            Ok(vec![address])
        });
        let screened = client
            .screen(&recorded_mail(), &hosted(), &call("ws_1"))
            .await;
        let outcomes: Vec<&str> = screened
            .records
            .iter()
            .map(|r| r.outcome.as_str())
            .collect();
        assert_eq!(
            (result(&screened), outcomes),
            ("held", vec!["http_500", "network"])
        );
        assert_eq!((stub.seen().len(), named.seen().len()), (1, 0));
        // The same server is trusted by a client that has the root for every name: only the root was wanting.
        let trusted = Client::trusting(
            configured(&[
                ("TYPESAFE_API_KEY", KEY),
                ("JEV_ENDPOINT", "https://lab.example.com/v1/systemone"),
            ]),
            {
                let mut roots = RootCertStore::empty();
                roots
                    .add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap())
                    .unwrap();
                roots
            },
        );
        let mut trusted = trusted.unwrap().with_deadlines(LONG, LONG);
        trusted.resolve = Arc::new(move |_, _| Ok(vec![address]));
        let screened = trusted
            .screen(&recorded_mail(), &hosted(), &call("ws_1"))
            .await;
        assert_eq!((result(&screened), named.seen().len()), ("passed", 1));
    }
}
