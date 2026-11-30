//! The classifier client against a loopback fake driven by gateway/api/fixtures/hosted/classifier.json and the vectors:
//! the answer table, the failover cases and the breaker's steps over the wire, the request bytes and headers, the
//! deadline, the cap, redirects, TLS, the window and failover concurrency, the cache and the configuration. No test
//! depends on how fast the machine is: a deadline is asserted as "not before", every other wait is generous.

use super::*;
use crate::screen::{Facts, Mail, Switches, policy};
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::sleep;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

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

struct Fake {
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

/// The real deadline for a request the fake stalls, a long one otherwise.
fn deadline_for(stalls: bool) -> Duration {
    if stalls { DEADLINE } else { LONG }
}

fn hosted() -> Policy {
    let facts = Facts {
        shared: true,
        pool_tier: Some("standard"),
        legacy_names: Some(false),
        probation: false,
        builtin: false,
        screen: None,
        marketing: false,
        simulated: false,
    };
    policy(
        &facts,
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

fn call(workspace: &str) -> Call<'_> {
    Call {
        workspace,
        email_id: "email_1",
        region: "us-east-2",
    }
}

fn result(screened: &Screened) -> &'static str {
    match &screened.result {
        Ok(Outcome::Passed { .. }) => "passed",
        Ok(Outcome::Rejected) => "rejected",
        Ok(Outcome::Held) => "held",
        Ok(Outcome::Unscreened) => "unscreened",
        Err(_) => "refused",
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
    let jev = fake().await;
    let mail = Screenable::new(minimal()).unwrap();
    for row in table {
        let name = row["name"].as_str().unwrap();
        jev.push(reply_of(&row["answer"]));
        // A client of its own: its cache starts empty.
        let stalls = row["answer"].get("fail").is_some_and(|f| f != "network");
        let client = client(jev_alone(&jev)).with_deadlines(deadline_for(stalls), LONG);
        let started = Instant::now();
        let screened = client.screen(&mail, &hosted(), &call("ws_1")).await;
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
        // The fixture does not record the mail it ran (its requests are 1,047 bytes; no vector's is): the size is the
        // body the fake received, compared there; every other column as recorded.
        let sent = jev.seen().last().map(|s| s.body.len()).unwrap();
        assert_eq!(got["request_bytes"], json!(sent), "{name}");
        got["request_bytes"] = want["request_bytes"].clone();
        assert!(same(&got, &pinned_fixture(want)), "{name}: {got} != {want}");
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
            assert!(
                started.elapsed() >= DEADLINE,
                "{name}: the deadline came early"
            );
        }
    }
}

/// A fixture record without the window index's name change: it is the same column.
fn pinned_fixture(record: &Value) -> Value {
    record.clone()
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
    let mail = Screenable::new(minimal()).unwrap();
    let mut held_instead = Vec::new();
    for case in cases {
        let label = case["primary"].as_str().unwrap();
        let (jevf, jev) = (fake().await, fake().await);
        jevf.push(
            case.get("answer")
                .map_or_else(|| reply_named(label), reply_of),
        );
        if let Some(backup) = case.get("backup").and_then(Value::as_str) {
            jev.push(reply_named(backup));
        }
        let primary_stalls = label == "timeout"
            || label == "body timeout"
            || case["answer"].get("fail").is_some_and(|f| f != "network");
        let backup_stalls = case.get("backup").is_some_and(|b| b == "timeout");
        let client = client(jevf_first(&jevf, &jev))
            .with_deadlines(deadline_for(primary_stalls), deadline_for(backup_stalls));
        let screened = client.screen(&mail, &hosted(), &call("ws_1")).await;
        let asked: Vec<Value> = screened
            .logs
            .iter()
            .filter_map(|l| l.fields.iter().find(|(n, _)| *n == "classifier"))
            .map(|(_, v)| v.clone())
            .collect();
        let mut records: Vec<Value> = screened.records.iter().map(pinned).collect();
        // The fixture's mail is not recorded (see the table's test): each request's size is the body its fake received,
        // and JevF's and Jev's differ by their models' lengths, as the recorded ones do.
        let mut sent = jevf
            .seen()
            .into_iter()
            .chain(jev.seen())
            .map(|s| s.body.len());
        for (record, want) in records
            .iter_mut()
            .zip(case["callRecords"].as_array().unwrap())
        {
            assert_eq!(
                record["request_bytes"],
                json!(sent.next().unwrap()),
                "{label}"
            );
            record["request_bytes"] = want["request_bytes"].clone();
        }
        if let [a, b] = screened.records.as_slice() {
            let recorded = case["callRecords"][1]["request_bytes"].as_u64().unwrap()
                - case["callRecords"][0]["request_bytes"].as_u64().unwrap();
            assert_eq!(
                (b.request_bytes - a.request_bytes) as u64,
                recorded,
                "{label}"
            );
        }
        // An answer serde_json cannot parse: TypeScript fails over from it, Rust holds and never asks Jev.
        if label == "not JSON" {
            held_instead.push(label);
            assert_eq!((json!(asked), result(&screened)), (json!(["jevf"]), "held"));
            assert!(
                same(&json!(records), &json!([case["callRecords"][0]])),
                "{label}"
            );
            assert!(jev.seen().is_empty());
            continue;
        }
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
        // Each classifier was asked with its own model.
        for (fake, model) in [(&jevf, "jevf"), (&jev, "jev-latest")] {
            for seen in fake.seen() {
                assert!(
                    seen.body.starts_with(&format!("{{\"model\":\"{model}\",")),
                    "{label}"
                );
            }
        }
    }
    assert_eq!(held_instead, ["not JSON"]);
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
    let mail = Screenable::new(minimal()).unwrap();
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
    let jev = fake().await;
    jev.push(Reply::Then(
        b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{\"answ".to_vec(),
    ));
    let started = Instant::now();
    let screened = client(jev_alone(&jev))
        .with_deadlines(DEADLINE, LONG)
        .screen(&mail, &hosted(), &call("ws_1"))
        .await;
    assert!(started.elapsed() >= DEADLINE);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_encoded_answer_is_unreadable_and_never_fails_over() {
    let (jevf, jev) = (fake().await, fake().await);
    jevf.push(Reply::Raw(answer(
        "200 OK",
        "content-encoding: gzip\r\n",
        "\u{1f}x",
    )));
    let screened = client(jevf_first(&jevf, &jev))
        .screen(
            &Screenable::new(minimal()).unwrap(),
            &hosted(),
            &call("ws_1"),
        )
        .await;
    assert_eq!((result(&screened), screened.records.len()), ("held", 1));
    assert_eq!(screened.records[0].outcome, "invalid");
    assert!(jev.seen().is_empty());
}

// ----- TLS ---------------------------------------------------------------------------------------------------------

fn authority() -> (rcgen::Issuer<'static, rcgen::KeyPair>, RootCertStore) {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test CA");
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    (rcgen::Issuer::new(params, key), roots)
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
    let (issuer, roots) = authority();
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
        "{}".into(),
        Mode::Reject,
    )
    .unwrap();
    let mail = Screenable::new(minimal()).unwrap();
    let policy = hosted();
    let Screening::Ask(screen) = mail.screen(&policy, &classifiers, "ws", 65_536) else {
        panic!()
    };
    let Answer::Scored(score) = read_answer(
        200,
        b"{\"answers\":{\"harm\":{\"noul\":0.01}}}",
        classifiers.get(Which::Primary).unwrap(),
    ) else {
        panic!()
    };
    let verdict = screen.verdict(vec![Some(score)]).unwrap();
    let mut cache = Cache::default();
    for n in 0..=CACHE_ENTRIES {
        cache.keep(format!("k{n}"), verdict.clone(), 10);
    }
    assert!(cache.hit("k0", 0).is_none());
    assert!(cache.hit("k1", 0).is_some());
    // Kept again, a key keeps its place: it is the next to go.
    cache.keep("k1".into(), verdict.clone(), 10);
    cache.keep("new".into(), verdict.clone(), 10);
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
    // The questions are the fixture's own text.
    assert_eq!(
        QUESTIONS.as_deref(),
        fixture("classifier.json")["request"]["questionsJson"].as_str()
    );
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
