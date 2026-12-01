//! In-process stand-ins for the object store (S3's PutObject and HeadObject) and for `POST /internal/v1/mx`, which fail
//! on request. Each operation has a [`Script`]: what happens to its next calls, then to every later one. The recording
//! probe's calls have scripts of their own, which fail as the store's writes and the API's commits always do unless they
//! are told otherwise: a broken way to record fails its probe too, and a probe takes none of a message's scripted faults.
use super::api::{CONFIG_SCOPE, CONFIG_SIGNATURE, PATH};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet, spawn_blocking},
};

pub const KEY: &str = "test-key-test-key-test-key-test-key";
pub const BUCKET: &str = "inbound";
/// The body of every error the API answers itself, as it does.
const API_ERROR: &[u8] = br#"{"error":{"code":"SCRIPTED","message":"Scripted."}}"#;

// Return the same definite refusal envelopes that the recording API sends.
fn api_refusal(status: u16) -> Reply {
    let code = match status {
        400 => "INVALID_JSON",
        401 => "AUTH_REQUIRED",
        403 => "PROTOCOL_DENIED",
        404 => "NOT_FOUND",
        409 => "MX_OBJECT_MISMATCH",
        413 => "REQUEST_TOO_LARGE",
        422 => "INVALID_REQUEST",
        _ => "SCRIPTED",
    };
    Reply::new(
        status,
        json!({"error":{"code":code}}).to_string().into_bytes(),
    )
}

/// What happens to one call.
#[derive(Clone, Debug, Default)]
pub enum Fault {
    #[default]
    None,
    /// Wait, then apply and answer, also when the client has given up by then.
    Delay(Duration),
    /// Read the request and never answer.
    Hang,
    /// Answer with this status, not applied. The API's answer has its error body.
    Status(u16),
    /// Answer with this status and an HTML page, as a proxy on the way does; not applied.
    Page(u16),
    /// Answer 429 with this Retry-After, not applied.
    Throttle(String),
    /// Answer with this status and body, not applied.
    Answer(u16, Vec<u8>),
    /// Close the connection, not applied.
    Close,
    /// Apply, then close the connection without answering.
    ApplyThenClose,
    /// Apply, answer `200` and close the connection before the end of the answer.
    ApplyThenCut,
    /// Answer with this status, not applied, and never send the rest of the body.
    StallBody(u16),
    /// Store: keep the object under another object's checksum, and answer success.
    WrongChecksum,
    /// Store: keep the object as naming another commit, and answer success.
    WrongCommit,
}

/// One operation's faults and calls.
#[derive(Clone, Default)]
pub struct Script(Arc<Mutex<Calls>>);
#[derive(Default)]
struct Calls {
    next: VecDeque<Fault>,
    then: Fault,
    /// `then` was set.
    told: bool,
    count: usize,
    bodies: Vec<Vec<u8>>,
    forget: bool,
}
impl Script {
    /// What happens to the next calls, one each.
    pub fn script(&self, faults: impl IntoIterator<Item = Fault>) {
        self.0.lock().unwrap().next.extend(faults);
    }
    /// What happens to every call after those.
    pub fn always(&self, fault: Fault) {
        let mut calls = self.0.lock().unwrap();
        (calls.then, calls.told) = (fault, true);
    }
    pub fn calls(&self) -> usize {
        self.0.lock().unwrap().count
    }
    /// Keeps no more bodies, for a run with more of them than fit in memory.
    pub fn forget(&self) {
        self.0.lock().unwrap().forget = true;
    }
    /// The body of every call, in order.
    pub fn bodies(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().bodies.clone()
    }
    fn call(&self, body: &[u8]) -> Fault {
        let mut calls = self.0.lock().unwrap();
        calls.count += 1;
        if !calls.forget {
            calls.bodies.push(body.to_vec());
        }
        let then = calls.then.clone();
        calls.next.pop_front().unwrap_or(then)
    }
    /// A probe's call: its own faults, or else what every call of the operation it probes gets.
    fn probe(&self, body: &[u8], of: &Script) -> Fault {
        let mut calls = self.0.lock().unwrap();
        calls.count += 1;
        calls.bodies.push(body.to_vec());
        let own = calls
            .next
            .pop_front()
            .or_else(|| calls.told.then(|| calls.then.clone()));
        drop(calls);
        own.unwrap_or_else(|| of.0.lock().unwrap().then.clone())
    }
}

/// Runs a future with the clock paused and 25 times faster than real time, with loopback calls still answered in time:
/// the clock only moves after a real pause in which they can be.
pub async fn fast<F: Future>(work: F) -> F::Output {
    let mut work = pin!(work);
    tokio::time::pause();
    let output = loop {
        // A blocking task in flight keeps Tokio from jumping to the next timer by itself.
        let real = spawn_blocking(|| std::thread::sleep(Duration::from_millis(2)));
        tokio::select! {
            output = &mut work => break output,
            _ = real => tokio::time::advance(Duration::from_millis(50)).await,
        }
    };
    tokio::time::resume();
    output
}

/// The clock stands still while this lives, so that setting something up takes none of it, however long that really
/// takes. Tokio doesn't move a paused clock by itself while a blocking task is in flight.
pub struct Still {
    _held: std::sync::mpsc::Sender<()>,
}
pub fn still() -> Still {
    tokio::time::pause();
    let (held, gone) = std::sync::mpsc::channel::<()>();
    drop(spawn_blocking(move || gone.recv()));
    Still { _held: held }
}
impl Drop for Still {
    fn drop(&mut self) {
        tokio::time::resume();
    }
}
/// Really waits, also while the clock stands still.
pub async fn really(time: Duration) {
    spawn_blocking(move || std::thread::sleep(time))
        .await
        .unwrap();
}
/// Until something is true that another task is about to make so.
pub async fn until(what: impl Fn() -> bool) {
    within(async {
        while !what() {
            really(Duration::from_millis(5)).await;
        }
    })
    .await
}
/// Work that has nothing to wait for but the machine, also while the clock stands still.
pub async fn within<F: Future>(work: F) -> F::Output {
    let mut work = pin!(work);
    let start = std::time::Instant::now();
    loop {
        tokio::select! {
            biased;
            output = &mut work => return output,
            () = really(Duration::from_millis(20)) => {
                assert!(start.elapsed() < Duration::from_secs(60), "it never was");
            }
        }
    }
}

#[derive(Clone)]
pub struct Object {
    /// All of them, or only the first of them after `FakeStore::forget`.
    pub bytes: Vec<u8>,
    pub size: usize,
    /// Base64, as the store keeps it.
    pub sha256: String,
    /// The hex SHA-256 of its commit, from its metadata; empty without it.
    pub commit: String,
}
type Objects = Arc<Mutex<HashMap<String, Object>>>;
type Log = Arc<Mutex<Vec<String>>>;

pub struct FakeStore {
    /// The endpoint; objects are at `/{BUCKET}/staging/{id}`.
    pub url: String,
    pub put: Script,
    /// Writes of the recording probe's objects.
    pub probe: Script,
    objects: Objects,
    forget: Arc<AtomicBool>,
    only_new: Arc<AtomicBool>,
    named: Log,
    refused: Log,
    _server: Server,
}
impl FakeStore {
    pub async fn start() -> Self {
        let (put, probe) = (Script::default(), Script::default());
        let (objects, refused) = (Objects::default(), Log::default());
        let (forget, named) = (Arc::<AtomicBool>::default(), Log::default());
        let only_new = Arc::<AtomicBool>::default();
        let handler = {
            let (put, probe, forget) = (put.clone(), probe.clone(), forget.clone());
            let named = named.clone();
            let only_new = only_new.clone();
            let (objects, refused) = (objects.clone(), refused.clone());
            move |request: &Request| {
                let objects = objects.clone();
                let key = request.path.split('?').next().unwrap_or_default();
                let key = key.strip_prefix(&format!("/{BUCKET}/")).unwrap_or_default();
                let reply = match request.method.as_str() {
                    _ if key.is_empty() => Err("a bucket or a key that isn't ours"),
                    "HEAD" => Ok(head_object(&objects, key)),
                    "PUT" => check_put(request, only_new.load(Relaxed)).map(|()| {
                        let keep = match forget.load(Relaxed) {
                            true => 1 << 10,
                            false => usize::MAX,
                        };
                        if !probed(key) {
                            named.lock().unwrap().push(commit_named(request));
                        }
                        put_object(objects, key, request, keep)
                    }),
                    _ => Err("a method the store's credential doesn't have"),
                };
                match reply {
                    Ok(apply) if request.method == "HEAD" => (Fault::None, apply),
                    Ok(apply) if probed(key) => (probe.probe(&request.body, &put), apply),
                    Ok(apply) => (put.call(&request.body), apply),
                    Err(why) => refuse(&refused, 403, why),
                }
            }
        };
        let server = Server::start(handler, b"").await;
        Self {
            url: server.url.clone(),
            put,
            probe,
            objects,
            forget,
            only_new,
            named,
            refused,
            _server: server,
        }
    }
    /// Refuses from now on, as the deployed credential does, a write that could replace an object: one without
    /// `If-None-Match: *`. It answers one that has it `412` when the object is there already.
    pub fn only_new(&self) {
        self.only_new.store(true, Relaxed);
    }
    /// Keeps only the start of every object from now on (and its checksum), for a run with more of them than fit in
    /// memory.
    pub fn forget(&self) {
        self.forget.store(true, Relaxed);
        self.put.forget();
    }
    pub fn object(&self, id: &str) -> Option<Object> {
        let objects = self.objects.lock().unwrap();
        objects.get(&format!("staging/{id}")).cloned()
    }
    /// Messages' objects.
    pub fn objects(&self) -> usize {
        let objects = self.objects.lock().unwrap();
        objects.keys().filter(|key| !probed(key)).count()
    }
    /// The recording probe's objects.
    pub fn probes(&self) -> usize {
        let objects = self.objects.lock().unwrap();
        objects.keys().filter(|key| probed(key)).count()
    }
    /// The commit each write named, in order.
    pub fn named(&self) -> Vec<String> {
        self.named.lock().unwrap().clone()
    }
    /// Why each request that broke the contract was refused.
    pub fn refused(&self) -> Vec<String> {
        self.refused.lock().unwrap().clone()
    }
}
/// A key of the recording probe's objects.
fn probed(key: &str) -> bool {
    key.starts_with("staging/mx-probe-")
}
fn check_put(request: &Request, only_new: bool) -> Result<(), &'static str> {
    let header = |name: &str| request.headers.get(name).map(String::as_str);
    if header("content-length") != Some(&request.body.len().to_string()) {
        return Err("no content length");
    }
    if header("x-amz-checksum-sha256") != Some(&STANDARD.encode(Sha256::digest(&request.body))) {
        return Err("no checksum of the object");
    }
    let named = commit_named(request);
    let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    if !(named.len() == 64 && named.bytes().all(hex)) {
        return Err("no commit named");
    }
    if header("if-match").is_some() || header("if-none-match").is_some_and(|value| value != "*") {
        return Err("a write on another condition than If-None-Match: *");
    }
    if only_new && header("if-none-match").is_none() {
        return Err("a write that could replace an object");
    }
    if !header("authorization").is_some_and(|value| value.starts_with("AWS4-HMAC-SHA256 ")) {
        return Err("no signature");
    }
    Ok(())
}
fn commit_named(request: &Request) -> String {
    let named = request.headers.get("x-amz-meta-commit-sha256");
    named.cloned().unwrap_or_default()
}
fn put_object(objects: Objects, key: &str, request: &Request, keep: usize) -> Apply {
    let (key, mut bytes) = (key.to_owned(), request.body.clone());
    let named = commit_named(request);
    let new = request.headers.contains_key("if-none-match");
    Box::new(move |fault| {
        if new && objects.lock().unwrap().contains_key(&key) {
            return Reply::new(412, vec![]);
        }
        let commit = match fault {
            Fault::WrongCommit => hex::encode(Sha256::digest(b"another commit")),
            _ => named,
        };
        let sha256 = match fault {
            Fault::WrongChecksum => Sha256::digest(b"another object"),
            _ => Sha256::digest(&bytes),
        };
        let (size, sha256) = (bytes.len(), STANDARD.encode(sha256));
        bytes.truncate(keep);
        bytes.shrink_to_fit();
        let object = Object {
            bytes,
            size,
            sha256,
            commit,
        };
        objects.lock().unwrap().insert(key, object);
        Reply::new(200, vec![])
    })
}
fn head_object(objects: &Objects, key: &str) -> Apply {
    let object = objects.lock().unwrap().get(key).cloned();
    Box::new(move |_| match object {
        None => Reply::new(404, vec![]),
        Some(object) => Reply {
            status: 200,
            headers: format!(
                "x-amz-checksum-sha256: {}\r\nx-amz-meta-commit-sha256: {}\r\n",
                object.sha256, object.commit
            ),
            length: object.size,
            body: vec![],
        },
    })
}

pub struct FakeApi {
    pub url: String,
    pub host: Script,
    pub drops: Script,
    pub commit: Script,
    /// The pulls of the levers' rules.
    pub config: Script,
    levers: Levers,
    replay: Arc<AtomicBool>,
    /// The recording probe.
    pub probe: Script,
    claimed: Arc<Mutex<HashSet<String>>>,
    asked: Arc<Mutex<HashSet<String>>>,
    dropped: Arc<Mutex<HashSet<String>>>,
    commits: Commits,
    /// The milliseconds each commit had left when it came.
    deadlines: Arc<Mutex<Vec<i64>>>,
    /// Commits answered, also when their client had gone.
    answered: Arc<AtomicUsize>,
    refused: Log,
    /// The scope (its hex SHA-256) of every request, in order.
    scopes: Log,
    server: Server,
}
/// The levers' version and rules, each with its expiry.
type Levers = Arc<Mutex<(u64, Vec<(Value, tokio::time::Instant)>)>>;
/// The recorded messages by ID, with the hex SHA-256 of the body that recorded each.
type Commits = Arc<Mutex<HashMap<String, (Value, String)>>>;
impl FakeApi {
    /// With a store, commits and probes check the object's size, checksum and request digest. A probe leaves no
    /// receipt; a commit also checks its deadline and records nothing once it expires.
    pub async fn start(store: Option<&FakeStore>) -> Self {
        let (host, commit) = (Script::default(), Script::default());
        let (drops, config) = (Script::default(), Script::default());
        let levers = Levers::default();
        let replay = Arc::<AtomicBool>::default();
        let last = Arc::<Mutex<Option<(Vec<u8>, String)>>>::default();
        let probe = Script::default();
        let claimed = Arc::<Mutex<HashSet<String>>>::default();
        let asked = Arc::<Mutex<HashSet<String>>>::default();
        let dropped = Arc::<Mutex<HashSet<String>>>::default();
        let (commits, refused) = (Commits::default(), Log::default());
        let (deadlines, answered) = (
            Arc::<Mutex<Vec<i64>>>::default(),
            Arc::<AtomicUsize>::default(),
        );
        let scopes = Log::default();
        let objects = store.map(|store| store.objects.clone());
        let handler = {
            let (host, commit, claimed) = (host.clone(), commit.clone(), claimed.clone());
            let (drops, asked, dropped) = (drops.clone(), asked.clone(), dropped.clone());
            let (commits, refused) = (commits.clone(), refused.clone());
            let (deadlines, answered) = (deadlines.clone(), answered.clone());
            let (config, levers, replay) = (config.clone(), levers.clone(), replay.clone());
            let (probe, scopes) = (probe.clone(), scopes.clone());
            move |request: &Request| {
                let scope = request.headers.get("x-bane-scope").cloned();
                scopes.lock().unwrap().push(scope.unwrap_or_default());
                let body = match check_signed(request) {
                    Ok(body) => body,
                    Err(why) => return refuse(&refused, 403, why),
                };
                if body["op"] == "config" {
                    if let Err(why) = check_config(&body) {
                        return refuse(&refused, 422, why);
                    }
                    // What is left of each rule's time, as the API reads it from its expiry: none once it is over.
                    let (version, rules) = levers.lock().unwrap().clone();
                    let rules: Vec<_> = rules
                        .into_iter()
                        .filter_map(|(mut rule, until)| {
                            let left = until.checked_duration_since(tokio::time::Instant::now())?;
                            rule["expiresInMs"] = json!(left.as_millis() as u64);
                            Some(rule)
                        })
                        .collect();
                    let answer = json!({"version":version,"slot":body["slot"],"nonce":body["nonce"],"rules":rules});
                    let answer = answer.to_string().into_bytes();
                    let signature = config_signature(request, &answer);
                    // Replaying: the answer to an earlier request, as it was signed then.
                    let mut last = last.lock().unwrap();
                    let (answer, signature) = match (replay.load(Relaxed), last.clone()) {
                        (true, Some(earlier)) => earlier,
                        _ => (answer, signature),
                    };
                    *last = Some((answer.clone(), signature.clone()));
                    let apply: Apply = Box::new(move |_| Reply {
                        status: 200,
                        headers: format!("{CONFIG_SIGNATURE}: {signature}\r\n"),
                        length: answer.len(),
                        body: answer,
                    });
                    return (config.call(&request.body), apply);
                }
                if body["op"] == "probe" {
                    if let Err(why) = check_probe(&body) {
                        return refuse(&refused, 422, why);
                    }
                    let objects = objects.clone();
                    let sha256 = hex::encode(Sha256::digest(&request.body));
                    let apply: Apply = Box::new(move |_| {
                        let key = body["key"].as_str().unwrap_or_default();
                        let kept = objects.is_none_or(|objects| {
                            let objects = objects.lock().unwrap();
                            let object = objects.get(&format!("staging/{key}"));
                            object.is_some_and(|object| {
                                same(object, &body) && object.commit == sha256
                            })
                        });
                        let mismatch = json!({"error":{"code":"MX_OBJECT_MISMATCH"}});
                        match kept {
                            true => Reply::json(json!({"probed":true})),
                            false => Reply::new(409, mismatch.to_string().into_bytes()),
                        }
                    });
                    return (probe.probe(&request.body, &commit), apply);
                }
                let hosts = claimed.lock().unwrap().clone();
                if body["op"] == "host" {
                    let name = body["host"].as_str().unwrap_or_default();
                    let mut answer = json!({"claimed":hosts.contains(name)});
                    if asked.lock().unwrap().contains(name) {
                        answer["ask"] = json!(true);
                    }
                    let apply: Apply = Box::new(move |_| Reply::json(answer));
                    return (host.call(&request.body), apply);
                }
                let gone = dropped.lock().unwrap().clone();
                if body["op"] == "drops" {
                    if let Err(why) = check_drops(&body) {
                        return refuse(&refused, 422, why);
                    }
                    let all = recipients(&body).all(|address| gone.contains(address));
                    let apply: Apply = Box::new(move |_| Reply::json(json!({"dropped":all})));
                    return (drops.call(&request.body), apply);
                }
                if let Err(why) = check_commit(&body) {
                    return refuse(&refused, 422, why);
                }
                let Some(deadline) = request.headers.get("x-bane-deadline") else {
                    return refuse(&refused, 422, "a commit without a deadline");
                };
                let (objects, commits) = (objects.clone(), commits.clone());
                let (refused, answered) = (refused.clone(), answered.clone());
                let sha256 = hex::encode(Sha256::digest(&request.body));
                // On this clock, which a test may have stopped or sped up.
                let left =
                    deadline.parse::<i64>().unwrap_or_default() - Utc::now().timestamp_millis();
                deadlines.lock().unwrap().push(left);
                let until = tokio::time::Instant::now() + Duration::from_millis(left.max(0) as u64);
                let apply: Apply = Box::new(move |_| {
                    answered.fetch_add(1, Relaxed);
                    if tokio::time::Instant::now() >= until {
                        return Reply::new(503, API_ERROR.to_vec());
                    }
                    let id = body["id"].as_str().unwrap_or_default().to_owned();
                    let kept = objects.is_none_or(|objects| {
                        let objects = objects.lock().unwrap();
                        objects
                            .get(&format!("staging/{id}"))
                            .is_some_and(|object| same(object, &body) && object.commit == sha256)
                    });
                    if !kept {
                        return api_refusal(409);
                    }
                    let recorded = recipients(&body)
                        .filter(|address| hosts.contains(&host_of(address)))
                        .filter(|address| !gone.contains(*address))
                        .count();
                    let mut commits = commits.lock().unwrap();
                    if recorded > 0 {
                        let commit = (body, sha256);
                        let first = commits.entry(id).or_insert_with(|| commit.clone());
                        if *first != commit {
                            refused.lock().unwrap().push("a repeat that differs".into());
                            return api_refusal(409);
                        }
                    }
                    Reply::json(json!({"recorded":recorded,"queued":recorded}))
                });
                (commit.call(&request.body), apply)
            }
        };
        let server = Server::start(handler, API_ERROR).await;
        Self {
            url: server.url.clone(),
            host,
            drops,
            commit,
            config,
            levers,
            replay,
            probe,
            claimed,
            asked,
            dropped,
            commits,
            deadlines,
            answered,
            refused,
            scopes,
            server,
        }
    }
    /// The levers' rules from now on, under this version: each as the API words it, for this long from now.
    pub fn levers(&self, version: u64, rules: &[(Value, Duration)]) {
        let now = tokio::time::Instant::now();
        let rules = rules.iter().map(|(rule, time)| (rule.clone(), now + *time));
        *self.levers.lock().unwrap() = (version, rules.collect());
    }
    /// Answers every pull from now on with the answer to the one before, signed as it was.
    pub fn replay(&self) {
        self.replay.store(true, Relaxed);
    }
    /// What each pull told the API, in order.
    pub fn pulls(&self) -> Vec<Value> {
        let bodies = self.config.bodies();
        bodies
            .iter()
            .map(|body| serde_json::from_slice(body).unwrap())
            .collect()
    }
    pub fn claim(&self, host: &str) {
        self.claimed.lock().unwrap().insert(host.to_owned());
    }
    pub fn unclaim(&self, host: &str) {
        self.claimed.lock().unwrap().remove(host);
    }
    /// The API wants to be asked before a message for this host is stored.
    pub fn ask(&self, host: &str) {
        self.asked.lock().unwrap().insert(host.to_owned());
    }
    /// The API drops mail for this address on purpose.
    pub fn drop(&self, address: &str) {
        self.dropped.lock().unwrap().insert(address.to_owned());
    }
    pub fn keep(&self, address: &str) {
        self.dropped.lock().unwrap().remove(address);
    }
    /// The recorded messages by ID, each once however often it was sent.
    pub fn commits(&self) -> HashMap<String, Value> {
        let commits = self.commits.lock().unwrap();
        let bodies = commits
            .iter()
            .map(|(id, (body, _))| (id.clone(), body.clone()));
        bodies.collect()
    }
    /// The hex SHA-256 of the body that recorded this message.
    pub fn applied(&self, id: &str) -> Option<String> {
        let commits = self.commits.lock().unwrap();
        commits.get(id).map(|(_, sha256)| sha256.clone())
    }
    /// Why each request that broke the contract was refused.
    pub fn refused(&self) -> Vec<String> {
        self.refused.lock().unwrap().clone()
    }
    /// The milliseconds each commit had left when it came.
    pub fn deadlines(&self) -> Vec<i64> {
        self.deadlines.lock().unwrap().clone()
    }
    /// The commits answered so far, also those whose client had gone.
    pub fn answered(&self) -> usize {
        self.answered.load(Relaxed)
    }
    /// The scope of every request, in order.
    pub fn scopes(&self) -> Vec<String> {
        self.scopes.lock().unwrap().clone()
    }
    /// Waits for a client to close before it took a whole answer: how much of it was sent.
    pub async fn cut_off(&self) -> usize {
        let mut cut_off = self.server.cut_off.clone();
        let sent = cut_off.wait_for(Option::is_some).await.unwrap();
        sent.unwrap_or_default()
    }
}
fn recipients(body: &Value) -> impl Iterator<Item = &str> {
    let list = body["recipients"].as_array();
    list.into_iter().flatten().filter_map(Value::as_str)
}
fn host_of(address: &str) -> String {
    let host = address.rsplit_once('@').map(|(_, host)| host);
    host.unwrap_or_default().to_ascii_lowercase()
}
fn same(object: &Object, body: &Value) -> bool {
    let sha256 = hex::decode(body["sha256"].as_str().unwrap_or_default()).unwrap_or_default();
    body["size"] == object.size && STANDARD.encode(sha256) == object.sha256
}
fn check_signed(request: &Request) -> Result<Value, &'static str> {
    let header = |name: &str| {
        let value = request.headers.get(name).map(String::as_str);
        value.unwrap_or_default()
    };
    if request.method != "POST" || request.path != PATH {
        return Err("another path");
    }
    if header("content-type") != "application/json" || request.body.len() > 128 << 10 {
        return Err("not a JSON body of at most 128 KiB");
    }
    let (at, content, scope) = (
        header("x-bane-timestamp"),
        header("x-bane-content"),
        header("x-bane-scope"),
    );
    // Signed with the rest when they are there, together, as the API takes them.
    let digits = |value: &str, most: usize| {
        (1..=most).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
    };
    let deadline = match (
        request.headers.get("x-bane-deadline"),
        request.headers.get("x-bane-try-ms"),
    ) {
        (Some(deadline), Some(length))
            if deadline.len() == 13 && digits(deadline, 13) && digits(length, 6) =>
        {
            format!("\n{deadline}\n{length}")
        }
        (None, None) => String::new(),
        _ => return Err("a deadline that isn't one"),
    };
    let seconds: i64 = at.parse().unwrap_or_default();
    if at.len() != 10 || (Utc::now().timestamp() - seconds).abs() > 60 {
        return Err("a timestamp that isn't now");
    }
    if content != hex::encode(Sha256::digest(&request.body)) {
        return Err("a body that isn't the one signed");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(KEY.as_bytes()).unwrap();
    mac.update(format!("POST\n{PATH}\n{at}\n{content}\n{scope}{deadline}").as_bytes());
    if header("x-bane-signature") != hex::encode(mac.finalize().into_bytes()) {
        return Err("a wrong signature");
    }
    let body: Value = serde_json::from_slice(&request.body).map_err(|_| "not JSON")?;
    let host = match body["op"].as_str() {
        Some("host") => body["host"].as_str().unwrap_or_default().to_owned(),
        Some("commit" | "drops") => host_of(recipients(&body).next().unwrap_or_default()),
        Some("config") => CONFIG_SCOPE.to_owned(),
        Some("probe") => super::api::PROBE_SCOPE.to_owned(),
        _ => return Err("an unknown operation"),
    };
    if scope != hex::encode(Sha256::digest(host.to_ascii_lowercase())) {
        return Err("a scope that isn't the host's");
    }
    Ok(body)
}
/// The API's signature of its answer to a pull: over the request's time and body, and the answer.
fn config_signature(request: &Request, answer: &[u8]) -> String {
    let header = |name: &str| request.headers.get(name).cloned().unwrap_or_default();
    let (at, content) = (header("x-bane-timestamp"), header("x-bane-content"));
    let mut mac = Hmac::<Sha256>::new_from_slice(KEY.as_bytes()).unwrap();
    let answered = hex::encode(Sha256::digest(answer));
    mac.update(format!("MXCONFIG\n{at}\n{content}\n{answered}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}
fn check_config(body: &Value) -> Result<(), &'static str> {
    let slot = &body["slot"];
    let nonce = body["nonce"].as_str().unwrap_or_default();
    let hex = nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let known = (slot.is_null() || slot == "A" || slot == "B")
        && (body["applied"].is_null() || body["applied"].is_u64())
        && body["ready"].is_boolean()
        && body["drained"].is_boolean()
        && body["stopping"].is_boolean()
        && (body["appliedAgeMs"].is_null() || body["appliedAgeMs"].is_u64())
        && (body["configReason"].is_null() || body["configReason"].is_string())
        && body.as_object().unwrap().len() == 9;
    (hex && known).then_some(()).ok_or("not the agreed pull")
}
fn check_commit(body: &Value) -> Result<(), &'static str> {
    let id = body["id"].as_str().and_then(|id| id.strip_prefix("mx-"));
    let crockford = |c: char| "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c);
    if !id.is_some_and(|id| id.len() == 26 && id.chars().all(crockford)) {
        return Err("an ID that isn't ours");
    }
    if !(1..=40 << 20).contains(&body["size"].as_u64().unwrap_or_default()) {
        return Err("a size outside the limits");
    }
    let at = body["receivedAt"].as_str().unwrap_or_default();
    let at: DateTime<Utc> = at.parse().map_err(|_| "no receive time")?;
    if (Utc::now() - at).abs() > chrono::Duration::minutes(5) {
        return Err("a receive time that isn't now");
    }
    if !(1..=100).contains(&recipients(body).count()) {
        return Err("not 1 to 100 recipients");
    }
    Ok(())
}
fn check_probe(body: &Value) -> Result<(), &'static str> {
    let key = body["key"].as_str().unwrap_or_default();
    let key = key.strip_prefix("mx-probe-").unwrap_or_default();
    let ours = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    if key.is_empty() || key.len() > 64 || !key.chars().all(ours) {
        return Err("a key that isn't the probe's");
    }
    let size = body["size"].as_u64().unwrap_or_default();
    let known = (1..=1024).contains(&size) && body.as_object().unwrap().len() == 4;
    known.then_some(()).ok_or("not the agreed probe")
}
fn check_drops(body: &Value) -> Result<(), &'static str> {
    if !(1..=100).contains(&recipients(body).count()) {
        return Err("not 1 to 100 recipients");
    }
    let verdict = |name: &str| {
        let verdict = body[name].as_str().unwrap_or_default();
        ["PASS", "FAIL", "GRAY", "PROCESSING_FAILED"].contains(&verdict)
    };
    let known = verdict("spam") && verdict("virus") && body.as_object().unwrap().len() == 4;
    known.then_some(()).ok_or("not the agreed question")
}
fn refuse(log: &Log, status: u16, why: &str) -> (Fault, Apply) {
    log.lock().unwrap().push(why.to_owned());
    (Fault::None, Box::new(move |_| api_refusal(status)))
}

struct Request {
    method: String,
    path: String,
    /// Names in lower case.
    headers: HashMap<String, String>,
    body: Vec<u8>,
}
struct Reply {
    status: u16,
    headers: String,
    length: usize,
    body: Vec<u8>,
}
impl Reply {
    fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: String::new(),
            length: body.len(),
            body,
        }
    }
    fn json(body: Value) -> Self {
        Self::new(200, body.to_string().into_bytes())
    }
}
/// Does what the request asks and gives its answer.
type Apply = Box<dyn FnOnce(&Fault) -> Reply + Send>;

/// HTTP/1.1 until it is dropped. A connection is used again after a whole answer, so a long run doesn't use up the ports.
struct Server {
    url: String,
    cut_off: watch::Receiver<Option<usize>>,
    task: JoinHandle<()>,
}
impl Server {
    /// `errors` is the body of an error the server answers itself (`Fault::Status`).
    async fn start(
        handler: impl Fn(&Request) -> (Fault, Apply) + Send + Sync + 'static,
        errors: &'static [u8],
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (cut_off, watching) = watch::channel(None);
        let shared = Arc::new((handler, cut_off));
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let shared = shared.clone();
                connections.spawn(async move {
                    let (handler, cut_off) = &*shared;
                    if let Some(sent) = exchange(stream, handler, errors).await {
                        cut_off.send_replace(Some(sent));
                    }
                });
            }
        });
        Self {
            url,
            cut_off: watching,
            task,
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
/// One connection's requests and their answers. How much of an answer was sent, when the client closed before all of it.
async fn exchange(
    stream: TcpStream,
    handler: &impl Fn(&Request) -> (Fault, Apply),
    errors: &[u8],
) -> Option<usize> {
    stream.set_nodelay(true).ok()?;
    let mut stream = BufReader::new(stream);
    loop {
        let sent = answer(&mut stream, handler, errors).await?;
        if sent.is_some() {
            return sent;
        }
    }
}
/// Nothing at the end of the connection, and otherwise as `exchange`.
async fn answer(
    stream: &mut BufReader<TcpStream>,
    handler: &impl Fn(&Request) -> (Fault, Apply),
    errors: &[u8],
) -> Option<Option<usize>> {
    let request = read_request(stream).await?;
    let (fault, apply) = handler(&request);
    let reply = match &fault {
        Fault::None | Fault::WrongChecksum | Fault::WrongCommit => apply(&fault),
        Fault::Delay(time) => {
            tokio::time::sleep(*time).await;
            apply(&fault)
        }
        Fault::Hang => std::future::pending().await,
        Fault::Status(status) if errors == API_ERROR => api_refusal(*status),
        Fault::Status(status) => Reply::new(*status, errors.to_vec()),
        Fault::Page(status) => Reply::new(
            *status,
            b"<html><body>502 Bad Gateway</body></html>".to_vec(),
        ),
        Fault::Throttle(after) => Reply {
            headers: format!("retry-after: {after}\r\n"),
            ..Reply::new(429, errors.to_vec())
        },
        Fault::Answer(status, body) => Reply::new(*status, body.clone()),
        Fault::Close => return None,
        Fault::ApplyThenClose => {
            apply(&fault);
            return None;
        }
        Fault::ApplyThenCut => {
            apply(&fault);
            let head = b"HTTP/1.1 200 Scripted\r\ncontent-length: 64\r\n\r\n{";
            stream.write_all(head).await.ok()?;
            return None;
        }
        Fault::StallBody(status) => {
            let head = format!("HTTP/1.1 {status} Scripted\r\ncontent-length: 64\r\n\r\n{{");
            stream.write_all(head.as_bytes()).await.ok()?;
            std::future::pending::<()>().await;
            return None;
        }
    };
    let head = format!(
        "HTTP/1.1 {} Scripted\r\n{}content-length: {}\r\n\r\n",
        reply.status, reply.headers, reply.length
    );
    stream.write_all(head.as_bytes()).await.ok()?;
    let mut sent = 0;
    for chunk in reply.body.chunks(64 << 10) {
        if stream.write_all(chunk).await.is_err() {
            return Some(Some(sent));
        }
        sent += chunk.len();
    }
    Some(None)
}
async fn read_request(stream: &mut BufReader<TcpStream>) -> Option<Request> {
    let mut head = vec![];
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    let head = String::from_utf8(head).ok()?;
    let mut lines = head.lines();
    let mut start = lines.next()?.split(' ');
    let (method, path) = (start.next()?.to_owned(), start.next()?.to_owned());
    let headers: HashMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    if headers.contains_key("expect") {
        let go_on = b"HTTP/1.1 100 Continue\r\n\r\n";
        stream.write_all(go_on).await.ok()?;
    }
    let length = headers.get("content-length").map_or(Ok(0), |v| v.parse());
    let mut body = vec![0; length.ok().filter(|length: &usize| *length <= 64 << 20)?];
    stream.read_exact(&mut body).await.ok()?;
    Some(Request {
        method,
        path,
        headers,
        body,
    })
}
