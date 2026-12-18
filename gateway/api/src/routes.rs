//! Which requests this server answers itself, and the ledger that says so. Everything else passes through.

use std::net::SocketAddr;
use std::sync::Arc;

use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Request, State};
use axum::http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, EXPECT, HOST, HeaderValue,
    TRANSFER_ENCODING, UPGRADE,
};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, Version};
use axum::response::Response;
use serde_json::Value;
use tokio::time::Instant;

use crate::admit::{self, Sent};
use crate::auth::{bearer_key, digest};
use crate::db::Database;
use crate::emails::{self, Outcome};
use crate::guard::{Admission, Failures, Verdict, counts_failures};
use crate::health::Counters;
use crate::log::{self, RequestLine};
use crate::proxy::{Proxy, admission_peer, forward, read_whole};
use crate::reads;
use crate::respond::{Failure, RequestId, add_timing, respond};
use crate::send::{self, Batch, Send, Submission};
use crate::server::Peer;
use crate::{clock, config};

#[derive(Clone, Copy)]
pub struct Route {
    pub operation_id: &'static str,
    pub method: &'static str,
    pub path: &'static str,
    /// Which of the operation's requests this server answers.
    pub shape: &'static str,
}

const GET_EMAIL: Route = Route {
    operation_id: "getEmail",
    method: "GET",
    path: "/v1/emails/{id}",
    shape: "bearer API key, ID of 1 to 120 letters, digits, _ or -, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
};
const SEND_EMAIL: Route = Route {
    operation_id: "sendEmail",
    method: "POST",
    path: "/v1/emails/send",
    shape: "only with NIGHTMAIL_RS_SENDS=self-hosted-simulated (a self-hosted installation sending simulated mail): bearer API key, no query, at most one Idempotency-Key, Content-Type application/json, a Content-Length of at most 65,536, a text-only transactional single send (no html, attachments, template, marketing, schedule, reply IDs, topicId, screen: true, In-Reply-To or \"Name <address>\" sender; at most 15 headers counting 2 for unsubscribe; strict JSON), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
};
const SEND_EMAIL_BATCH: Route = Route {
    operation_id: "sendEmailBatch",
    method: "POST",
    path: "/v1/emails/batch",
    shape: "only with NIGHTMAIL_RS_SENDS=self-hosted-simulated: the head sendEmail owns, and a body of exactly {\"emails\": [1 to 100 items]} whose every item is the single send sendEmail owns; admitted all or nothing by one statement (a body over 65,536 bytes passes through)",
};
pub const OWNED: [Route; 3] = [GET_EMAIL, SEND_EMAIL, SEND_EMAIL_BATCH];

/// How long an owned send's body may take to arrive (it is at most 64 KiB) before the request passes through with what
/// was read in front of the rest, for TypeScript to wait on. This route's own bound: the general upload lifetime is not
/// this server's yet.
const BODY_DEADLINE: Duration = Duration::from_secs(10);

/// How an owned route's answers are written, counted and timed.
pub(crate) struct Answering {
    /// The request line's route template, and the method.
    pub(crate) route: &'static str,
    pub(crate) method: &'static str,
    /// The health counters' route key.
    pub(crate) health: &'static str,
    pub(crate) success: StatusCode,
    /// The Server-Timing entry the statement is timed under.
    pub(crate) timing: &'static str,
}

const GET_EMAIL_ANSWERS: Answering = Answering {
    route: "/v1/emails/:id",
    method: "GET",
    health: "GET /v1/emails/:id",
    success: StatusCode::OK,
    timing: "budget-db",
};

/// TypeScript's general path times the key and the admission apart (budget-db, admit-db); here one statement does both.
const SEND_ANSWERS: Answering = Answering {
    route: "/v1/emails/send",
    method: "POST",
    health: "POST /v1/emails/send",
    success: StatusCode::ACCEPTED,
    timing: "admit-db",
};

const BATCH_ANSWERS: Answering = Answering {
    route: "/v1/emails/batch",
    method: "POST",
    health: "POST /v1/emails/batch",
    success: StatusCode::ACCEPTED,
    timing: "admit-db",
};

/// The two routes that admit mail with one statement: the same head, flow and statement; their body grammar, path and
/// answers differ.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Sending {
    One,
    Many,
}

/// An owned body of either route.
enum Mails {
    One(Box<Send>),
    Many(Batch),
}

impl Sending {
    fn path(self) -> &'static str {
        match self {
            Sending::One => SEND_EMAIL.path,
            Sending::Many => SEND_EMAIL_BATCH.path,
        }
    }
    fn answers(self) -> &'static Answering {
        match self {
            Sending::One => &SEND_ANSWERS,
            Sending::Many => &BATCH_ANSWERS,
        }
    }
    /// The body, when it is one this route owns.
    fn owned(self, body: &[u8], idempotency_key: Option<&str>) -> Option<Mails> {
        match self {
            Sending::One => {
                send::owned(body, idempotency_key).map(|send| Mails::One(Box::new(send)))
            }
            Sending::Many => send::owned_batch(body, idempotency_key).map(Mails::Many),
        }
    }
}

impl Mails {
    fn submission(&self) -> &dyn Submission {
        match self {
            Mails::One(send) => send.as_ref(),
            Mails::Many(batch) => batch,
        }
    }
}

/// api/src/brand.ts requestHeaderNames('environment').
const ENVIRONMENT: [&str; 3] = [
    "x-nightmail-environment",
    "x-bane-environment",
    "x-opensend-environment",
];
/// Node refuses a request whose head (request line and header lines) is more than 16 KiB.
const HEAD_BYTES: usize = 15_000;

/// What answering requests takes.
pub struct Owned {
    pub db: Database,
    pub settings: config::Owned,
    pub admission: Admission,
    pub failures: Failures,
    /// The requests answered, for health_minutes.
    pub health: Counters,
    /// The minute now.
    pub clock: fn() -> u64,
    /// How long an owned send's body may take to arrive.
    pub body_deadline: Duration,
}

impl Owned {
    pub fn new(settings: config::Owned) -> Option<Self> {
        Some(Self {
            db: Database::new(&settings.connection)?,
            settings,
            admission: Admission::default(),
            failures: Failures::default(),
            health: Counters::default(),
            clock: clock::minute,
            body_deadline: BODY_DEADLINE,
        })
    }
}

impl Owned {
    /// What runs once at start, in the background: with sends on, the jit check (admit.rs check_jit). Never awaited by
    /// start-up.
    pub fn start(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<Option<&'static str>>> {
        let owned = self.clone();
        self.settings
            .sends
            .then(|| tokio::spawn(async move { admit::check_jit(&owned.db).await }))
    }
}

struct App {
    proxy: Proxy,
    owned: Option<Arc<Owned>>,
}

/// Without `owned` every request passes through.
pub fn router(proxy: Proxy, owned: Option<Arc<Owned>>) -> Router {
    Router::new()
        .fallback(dispatch)
        .with_state(Arc::new(App { proxy, owned }))
}

async fn dispatch(
    State(app): State<Arc<App>>,
    Extension(Peer(peer)): Extension<Peer>,
    mut request: Request,
) -> Response {
    // Both native requests and requests that fall back to Node use the same authenticated peer.
    let peer = match app.proxy.authorize(peer, &mut request) {
        Ok(peer) => peer,
        Err(status) => {
            // Omit x-request-id so the edge treats this pre-forward refusal as an unforwarded
            // origin rejection and trips its cooldown instead of forwarding a raw 503.
            let mut response =
                Failure::known(status, "ORIGIN_REFUSED", "Request refused by the origin.")
                    .response(&RequestId::new());
            response.headers_mut().remove("x-request-id");
            return response;
        }
    };
    if request.method() == Method::GET && request.uri() == "/readyz" {
        return crate::readiness::probe(&app.proxy, app.owned.as_deref(), peer).await;
    }
    match &app.owned {
        Some(owned) => guarded(&app.proxy, owned, peer, request).await,
        None => forward(&app.proxy, peer, request).await,
    }
}

async fn guarded(
    proxy: &Proxy,
    owned: &Arc<Owned>,
    peer: SocketAddr,
    request: Request,
) -> Response {
    let started = Instant::now();
    let minute = (owned.clock)();
    let address = admission_peer(peer);
    // AWS publishes from few addresses: its callbacks are not counted (api/src/server.ts, snsIngress).
    let sns = request.method() == Method::POST
        && matches!(
            request.uri().path(),
            "/v1/events/ses" | "/v1/events/cloudformation" | "/v1/events/mx"
        );
    let admitted = sns || owned.admission.admit(minute, &address);
    let peer_hash = digest(&address);
    let guard = Guard {
        admitted,
        peer_hash,
    };
    if owned.settings.sends
        && let Some(head) = send_head(&request)
    {
        return send_email(proxy, owned, peer, started, guard, head, request).await;
    }
    if let Some(target) = get_email_target(&request) {
        let reads_only = proxy.reads_only();
        return spawn_read(
            proxy,
            owned,
            peer,
            started,
            &guard,
            &GET_EMAIL_ANSWERS,
            request,
            move |owned| async move {
                emails::get_email(
                    &owned.db,
                    &owned.settings,
                    &target.key_hash,
                    &target.id,
                    reads_only,
                )
                .await
            },
        )
        .await;
    }
    // Dedicated read-slot mode (NIGHTMAIL_ORIGIN_MODE=reads) uses a restricted database role whose
    // grants (api/scripts/grant-origin-reads.ts) currently cover only GET /v1/emails/{id} and
    // GET /v1/emails (listEmails). The other 17 R1 reads stay gated to reverse-proxy mode until
    // their column grants land and `Target::reads_slot_eligible` expands.
    if let Some((target, key_hash)) = read_target(&request)
        && (!proxy.reads_only() || target.reads_slot_eligible())
        && target.supported_by(&owned.settings)
    {
        let answering = target.answering();
        return spawn_read(
            proxy,
            owned,
            peer,
            started,
            &guard,
            answering,
            request,
            move |owned| async move {
                reads::execute(&owned.db, &owned.settings, &key_hash, target).await
            },
        )
        .await;
    }
    pass_through(proxy, owned, peer, &guard, request).await
}

#[allow(clippy::too_many_arguments)]
async fn spawn_read<F, Fut>(
    proxy: &Proxy,
    owned: &Arc<Owned>,
    peer: SocketAddr,
    started: Instant,
    guard: &Guard,
    answering: &'static Answering,
    request: Request,
    run: F,
) -> Response
where
    F: FnOnce(Arc<Owned>) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = emails::Read> + std::marker::Send + 'static,
{
    let verdict = match guard.verdict(owned) {
        Ok(verdict) => verdict,
        Err(refused) => return *refused,
    };
    let request_id = RequestId::new();
    // A task of its own: a client that goes away neither takes back the charge nor leaves its request unlogged.
    let answer = {
        let (owned, peer_hash) = (owned.clone(), guard.peer_hash.clone());
        async move {
            match run(owned.clone()).await {
                emails::Read::Unowned => None,
                emails::Read::Answered(outcome) => {
                    let unauthorized = matches!(&outcome.result, Err(failure) if failure.status == StatusCode::UNAUTHORIZED);
                    if unauthorized && verdict == Verdict::Counted {
                        owned.failures.failed((owned.clock)(), &peer_hash);
                    }
                    Some(finish(
                        answering,
                        &request_id,
                        started,
                        Some(outcome),
                        &owned.health,
                    ))
                }
            }
        }
    };
    match tokio::spawn(answer).await {
        Ok(Some(response)) => response,
        Ok(None) => pass_through(proxy, owned, peer, guard, request).await,
        Err(_) => finish(answering, &request_id, started, None, &owned.health),
    }
}

/// The per-address guards of a request: whether admission let it in (counted at its start), and the hash of the address
/// the failed-request budget counts. That budget is always checked and charged in the minute read then, never one read
/// before an await (api/src/core/http.ts guardPublicRequest reads it right before its check).
#[derive(Clone)]
struct Guard {
    admitted: bool,
    peer_hash: String,
}

impl Guard {
    /// For a request this server answers: its 429 when a guard refuses it, else how its failures count.
    fn verdict(&self, owned: &Owned) -> Result<Verdict, Box<Response>> {
        if !self.admitted {
            return Err(Box::new(refuse(
                "admission",
                "ADMISSION_RATE_LIMITED",
                "Too many requests from this connection. Retry after one minute.",
            )));
        }
        let verdict = owned.failures.check((owned.clock)(), &self.peer_hash);
        if verdict == Verdict::Refused {
            return Err(Box::new(refuse(
                "public-failure",
                "PUBLIC_RATE_LIMITED",
                "Too many failed public requests from this connection. Retry after one minute.",
            )));
        }
        Ok(verdict)
    }
}

/// A request this server does not answer: to TypeScript as it came, its 401 counted as a failed request.
async fn pass_through(
    proxy: &Proxy,
    owned: &Owned,
    peer: SocketAddr,
    guard: &Guard,
    request: Request,
) -> Response {
    let counted = counts_failures(request.uri().path(), request.headers())
        && owned.failures.check((owned.clock)(), &guard.peer_hash) != Verdict::Uncounted;
    let response = forward(proxy, peer, request).await;
    if counted && response.status() == StatusCode::UNAUTHORIZED {
        owned.failures.failed((owned.clock)(), &guard.peer_hash);
    }
    response
}

/// POST /v1/emails/send or /v1/emails/batch with an owned head: the body is read whole, then either this server admits
/// it with one statement or the request passes through with the bytes already read, unchanged. Once S1 is sent nothing
/// passes through, except a key an approval made or one made for a child sender, for which S1 wrote nothing.
async fn send_email(
    proxy: &Proxy,
    owned: &Arc<Owned>,
    peer: SocketAddr,
    started: Instant,
    guard: Guard,
    head: SendHead,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match read_whole(body, head.length, owned.body_deadline).await {
        Ok(bytes) => bytes,
        Err(rest) => {
            return pass_through(proxy, owned, peer, &guard, Request::from_parts(parts, rest))
                .await;
        }
    };
    let answers = head.sending.answers();
    let Some(mails) = head.sending.owned(&bytes, head.idempotency_key.as_deref()) else {
        return pass_through(proxy, owned, peer, &guard, buffered(parts, bytes)).await;
    };
    let verdict = match guard.verdict(owned) {
        Ok(verdict) => verdict,
        Err(refused) => return *refused,
    };
    let request_id = RequestId::new();
    // A task of its own: a client that goes away stops neither S1 nor its answer's line, count and wake.
    let answer = {
        let (owned, guard, key_hash) = (owned.clone(), guard.clone(), head.key_hash);
        async move {
            admitted(
                &owned,
                &mails,
                &key_hash,
                &request_id,
                started,
                (verdict, &guard),
            )
            .await
        }
    };
    match tokio::spawn(answer).await {
        Ok(Some(response)) => response,
        Ok(None) => pass_through(proxy, owned, peer, &guard, buffered(parts, bytes)).await,
        Err(_) => finish(answers, &request_id, started, None, &owned.health),
    }
}

/// The request again, with the body that was read.
fn buffered(parts: Parts, bytes: Bytes) -> Request {
    Request::from_parts(parts, Body::from(bytes))
}

/// S1 and its answer; nothing for a key an approval made or one made for a child sender (TypeScript answers them).
/// After a new admission, S2.
async fn admitted(
    owned: &Arc<Owned>,
    mails: &Mails,
    key_hash: &str,
    request_id: &RequestId,
    started: Instant,
    (verdict, guard): (Verdict, &Guard),
) -> Option<Response> {
    let sent = admit::send(
        &owned.db,
        owned.settings.rate_limit,
        key_hash,
        mails.submission(),
        request_id,
    )
    .await;
    let Sent::Answered { outcome, wake } = sent else {
        return None;
    };
    let unauthorized =
        matches!(&outcome.result, Err(failure) if failure.status == StatusCode::UNAUTHORIZED);
    if unauthorized && verdict == Verdict::Counted {
        owned.failures.failed((owned.clock)(), &guard.peer_hash);
    }
    let answers = match mails {
        Mails::One(_) => Sending::One.answers(),
        Mails::Many(_) => Sending::Many.answers(),
    };
    let response = finish(answers, request_id, started, Some(*outcome), &owned.health);
    if !wake.is_empty() && response.status() == StatusCode::ACCEPTED {
        tokio::spawn(wake_dispatcher(owned.clone(), wake, *request_id));
    }
    Some(response)
}

/// S2, best effort: one statement for every region woken; the mail is durable, and the dispatcher's poll finds it if
/// the wake is lost.
/// The lines it wrote (0 or 1), for tests.
async fn wake_dispatcher(owned: Arc<Owned>, keys: Vec<String>, request_id: RequestId) -> usize {
    let (kept, dropped) = notifiable(keys);
    let failed = !kept.is_empty() && owned.db.send_wake(&kept).await.is_err();
    if dropped || failed {
        let fields = vec![
            ("requestId", request_id.to_string().into()),
            ("code", "DISPATCH_WAKE_FAILED".into()),
            (
                "message",
                "Queued mail is durable; the dispatcher polls and the scheduler pings it.".into(),
            ),
        ];
        log::write("warn", fields);
        return 1;
    }
    0
}

/// Postgres refuses a NOTIFY payload of 8000 bytes or more, and one refused payload would fail S2 for every region:
/// such a key is left out (TypeScript wakes each region on its own, so its failure is that region's alone). The keys
/// that fit, in order, and whether any was left out.
fn notifiable(keys: Vec<String>) -> (Vec<String>, bool) {
    let count = keys.len();
    let kept: Vec<String> = keys.into_iter().filter(|key| key.len() < 8000).collect();
    let dropped = kept.len() < count;
    (kept, dropped)
}

/// The response, its line and its count; without an outcome the request's task died.
fn finish(
    answering: &Answering,
    request_id: &RequestId,
    started: Instant,
    outcome: Option<Outcome>,
    health: &Counters,
) -> Response {
    let died = Err(Failure::internal());
    let (result, workspace, timing) = match &outcome {
        Some(outcome) => (
            &outcome.result,
            outcome.workspace.as_deref(),
            Some(outcome.timing),
        ),
        None => (&died, None, None),
    };
    let mut response = match result {
        Ok(body) => {
            let mut res = respond(answering.success, request_id, body.clone());
            if let Some(tag) = outcome
                .as_ref()
                .and_then(|o| o.etag.as_deref())
                .and_then(|tag| HeaderValue::from_str(tag).ok())
            {
                res.headers_mut().insert(ETAG, tag);
            }
            res
        }
        Err(failure) => failure.response(request_id),
    };
    if let (Some(_), Some(took)) = (workspace, timing) {
        add_timing(&mut response, answering.timing, took);
    }
    let line = RequestLine {
        request_id,
        route: answering.route,
        method: answering.method,
        status: response.status().as_u16(),
        took: started.elapsed(),
        failure: result.as_ref().err(),
        workspace,
        timing: timing.map(|took| (answering.timing, took)),
    };
    line.write();
    health.count(
        answering.health,
        line.status,
        line.took,
        workspace,
        line.failure,
    );
    response
}

/// A guard's 429 (api/src/core/http.ts admissionDenied and publicFailureDenied): its own line instead of a request line.
fn refuse(operation: &'static str, code: &'static str, message: &'static str) -> Response {
    let request_id = RequestId::new();
    let fields = vec![
        ("requestId", request_id.to_string().into()),
        ("code", code.into()),
        ("operation", operation.into()),
    ];
    log::write("warn", fields);
    Failure::new(StatusCode::TOO_MANY_REQUESTS, code, message)
        .retry("60")
        .response(&request_id)
}

#[derive(Debug, PartialEq)]
struct Target {
    id: String,
    key_hash: String,
}

/// The request, if it is one this server answers: decided without the database, and nothing when in doubt. The TypeScript
/// server keeps every odd spelling of path, host and credential.
fn get_email_target(request: &Request) -> Option<Target> {
    if request.method() != Method::GET {
        return None;
    }
    let id = request.uri().path().strip_prefix("/v1/emails/")?;
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-';
    if !(1..=120).contains(&id.len()) || !id.bytes().all(plain) {
        return None;
    }
    if !bodiless(request) {
        return None;
    }
    Some(Target {
        id: id.to_owned(),
        key_hash: credential(request)?,
    })
}

fn bodiless(request: &Request) -> bool {
    request
        .headers()
        .get_all(CONTENT_LENGTH)
        .iter()
        .all(|length| length == "0")
}

fn read_target(request: &Request) -> Option<(reads::Target, String)> {
    if request.method() != Method::GET || !bodiless(request) {
        return None;
    }
    let uri = request.uri();
    let target = reads::match_route(uri.path(), uri.query())?;
    Some((target, credential(request)?))
}

/// The one value of a header sent once.
fn only(request: &Request, name: axum::http::HeaderName) -> Option<&[u8]> {
    let mut values = request.headers().get_all(name).iter();
    let first = values.next()?;
    values.next().is_none().then(|| first.as_bytes())
}

/// The hash of the bearer key of a request whose head this server may answer: HTTP/1.1, an origin-form target, one
/// Host Node takes as it is, no environment header, a head of at most 15,000 bytes, no Transfer-Encoding, Expect or
/// Upgrade, Connection naming nothing but close or keep-alive, and one well-formed key.
fn credential(request: &Request) -> Option<String> {
    let (uri, headers) = (request.uri(), request.headers());
    if request.version() != Version::HTTP_11 || uri.scheme().is_some() || uri.authority().is_some()
    {
        return None;
    }
    if !plain_host(str::from_utf8(only(request, HOST)?).ok()?) {
        return None;
    }
    let framed = [TRANSFER_ENCODING, EXPECT, UPGRADE]
        .iter()
        .any(|name| headers.contains_key(name));
    // The pass-through drops every header Connection names (proxy.rs end_to_end), so a request that names one is
    // never owned: it would be read here with headers TypeScript does not get if it passed through later.
    let hop_named = headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(<[u8]>::trim_ascii)
        .any(|token| {
            !token.eq_ignore_ascii_case(b"close") && !token.eq_ignore_ascii_case(b"keep-alive")
        });
    let environment = ENVIRONMENT.iter().any(|name| headers.contains_key(*name));
    // As Node counts it: the method, the target with its query, " HTTP/1.1" and each line's ": " and line ending.
    let target = uri
        .path_and_query()
        .map_or(0, |target| target.as_str().len());
    let head = headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 4)
        .sum::<usize>()
        + target
        + request.method().as_str().len()
        + 14;
    if framed || hop_named || environment || head > HEAD_BYTES {
        return None;
    }
    Some(digest(bearer_key(only(request, AUTHORIZATION)?)?))
}

/// An owned send's head: the key, its Idempotency-Key and the length of the body to read.
#[derive(Debug, PartialEq)]
struct SendHead {
    sending: Sending,
    key_hash: String,
    idempotency_key: Option<String>,
    length: usize,
}

/// POST /v1/emails/send or /v1/emails/batch exactly, no query, one Content-Type of application/json (or with
/// charset=utf-8), one Content-Length of at most 65,536 in plain digits, at most one Idempotency-Key, and the head every
/// owned request has. Whether the body is owned is the route's grammar's to say once it is read.
fn send_head(request: &Request) -> Option<SendHead> {
    let target = request.uri().path_and_query().map(|target| target.as_str());
    let sending = [Sending::One, Sending::Many]
        .into_iter()
        .find(|sending| target == Some(sending.path()))?;
    if request.method() != Method::POST {
        return None;
    }
    let content_type = only(request, CONTENT_TYPE)?;
    if !content_type.eq_ignore_ascii_case(b"application/json")
        && !content_type.eq_ignore_ascii_case(b"application/json; charset=utf-8")
    {
        return None;
    }
    let length = only(request, CONTENT_LENGTH)?;
    let digits = length.iter().all(u8::is_ascii_digit) && !length.starts_with(b"0");
    let length: usize = str::from_utf8(length)
        .ok()
        .filter(|_| digits)?
        .parse()
        .ok()?;
    if length > send::MAX_BODY {
        return None;
    }
    let mut keys = request.headers().get_all("idempotency-key").iter();
    let idempotency_key = match (keys.next(), keys.next()) {
        (None, _) => None,
        (Some(key), None) => Some(key.to_str().ok()?.to_owned()),
        (Some(_), Some(_)) => return None,
    };
    Some(SendHead {
        sending,
        key_hash: credential(request)?,
        idempotency_key,
        length,
    })
}

/// A host Node takes without a second look (@hono/node-server reValidHost) and that a URL can hold: it answers a bare 500
/// for one that cannot be, such as 256.256.256.256.
fn plain_host(host: &str) -> bool {
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    let port = port.is_none_or(|port| {
        let digits = port.bytes().all(|byte| byte.is_ascii_digit());
        let range = match port.len() {
            4 => b'1'..=b'9',
            5 => b'1'..=b'5',
            _ => return false,
        };
        digits
            && port
                .bytes()
                .next()
                .is_some_and(|first| range.contains(&first))
    });
    let allowed = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
    };
    if !port || !name.bytes().all(allowed) {
        return false;
    }
    if name.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // A name whose last label is a number is read as an IPv4 address, and an xn-- label is decoded: either can be refused.
    let labels = name.strip_suffix('.').unwrap_or(name);
    let last = labels.rsplit('.').next().unwrap_or_default();
    let number = last.bytes().all(|byte| byte.is_ascii_digit()) || last.starts_with("0x");
    let letter = name.bytes().any(|byte| byte.is_ascii_lowercase());
    letter && !number && !labels.split('.').any(|label| label.starts_with("xn--"))
}

/// The contract this server's routes are held to.
pub const OPENAPI: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../api/openapi.json");

/// Every operation of the contract: its path, method and ID.
fn operations(openapi: &Value) -> Vec<(&str, String, &str)> {
    let mut operations = Vec::new();
    for (path, methods) in openapi["paths"].as_object().into_iter().flatten() {
        for (method, operation) in methods.as_object().into_iter().flatten() {
            if let Some(id) = operation["operationId"].as_str() {
                operations.push((path.as_str(), method.to_uppercase(), id));
            }
        }
    }
    operations.sort();
    operations
}

/// gateway/api/PARITY.md.
pub fn ledger(openapi: &Value) -> String {
    let ops = operations(openapi);
    let mut owned_count = 0usize;
    let mut read_count = 0usize;
    let mut rows = String::new();
    for (path, method, id) in &ops {
        let owned = OWNED.iter().chain(&reads::ROUTES).find(|route| {
            (route.path, route.method, route.operation_id) == (*path, method.as_str(), *id)
        });
        let owner = match owned {
            Some(route) => {
                owned_count += 1;
                if route.method == "GET" {
                    read_count += 1;
                }
                format!("rust: {}", route.shape)
            }
            None => "typescript".to_owned(),
        };
        rows.push_str(&format!("| {id} | {method} | {path} | {owner} |\n"));
    }
    let send_count = owned_count - read_count;
    let ts_count = ops.len() - owned_count;
    let total = ops.len();
    format!(
        "{LEDGER_HEAD}Coverage: {owned_count}/{total} public OpenAPI operations owned in Rust on their stated request shapes ({read_count} GET reads: 1 existing `getEmail` + {} R1/R2/R3 reads [18 R1 + 21 R2 + 27 R3], of which 2 — `getEmail` and `listEmails` — are enabled in `NIGHTMAIL_ORIGIN_MODE=reads`; {send_count} POST sends behind `NIGHTMAIL_RS_SENDS=self-hosted-simulated`). {ts_count}/{total} pass through to TypeScript.\n\n| Operation | Method | Path | Owner |\n| --- | --- | --- | --- |\n{rows}",
        reads::ROUTES.len(),
    )
}

const LEDGER_HEAD: &str = "\
# Parity ledger

Generated by `nightmail-api --parity-ledger` from the crate's route table and api/openapi.json. Do not edit: a test fails
when this file differs.

`typescript`: the request passes through. `rust`: this server answers requests of the shape named; every other request to
the operation passes through.

A Rust answer is counted in `health_minutes` as the TypeScript server counts it. The database is reached over TLS, always
verified, or without it on this machine; statements are unnamed unless NIGHTMAIL_DB_STATEMENTS=prepared (a comparison for
direct connections, never behind a pooler). A pooled connection closes after 30 s idle (NIGHTMAIL_DB_IDLE_MS, as
node-postgres's idleTimeoutMillis) or 30 minutes after it was made (NIGHTMAIL_DB_LIFETIME_MS; node-postgres keeps one
while it works). Still to come for the Rust rows: benchmark tooling.

Every request, owned or not, meets these limits before it is routed:
- A head of more than 16,384 bytes as sent (the request line and header lines with their padding and line endings) or
  of more than 100 headers is answered 431 and the connection closes. Node counts its 16 KiB over fewer of the same bytes
  (the target, header names and values) and keeps any number of headers, so a head between the two limits passes Node
  but not this server: never one Node refuses.
- At most NIGHTMAIL_MAX_CONNECTIONS (1,024) connections at once: past it nothing more is accepted until one ends, and
  the next clients wait in the listen queue. Node takes any number.
- A head must arrive within 30 s of the wait for it starting (a new connection, or the end of the previous response),
  or the connection closes without an answer; Node allows 60 s, checks every 30 s, and answers 408.
- Between requests a connection closes after 5 s without a byte, as Node's keepAliveTimeout; a request may take as long
  as it takes.
- A write the client leaves waiting for 60 s ends the connection; Node waits for as long as the client does.

Every statement this server sends waits at most 5 seconds for a row or notification lock (55P03, answered 503
DATABASE_UNAVAILABLE), where TypeScript waits for as long as the lock is held. Reads and other non-send statements wait
at most 5 seconds for their answer (matching the edge's read deadline); send admissions wait at most 15 seconds. On
direct connections (not port 6432), startup `options` sets `statement_timeout` to 4.5 seconds (14 seconds with sends
enabled) unless `DATABASE_URL` already specifies it; behind transaction-pooler port 6432 the database role bounds
`statement_timeout`. A statement still running past its client deadline keeps its pool slot at most 2 seconds for reads
(5 seconds for sends) waiting for an empty-query fence before closing. A timeout or lost connection during send
execution answers 503 SEND_RESULT_UNKNOWN without retry advice: the send may already have committed. A timeout before
execution or on a read answers 503 DATABASE_UNAVAILABLE. Neither is retried or passed through.

sendEmailBatch, where this server owns it, is sendEmail's flow for many mails: one statement and one Idempotency-Key
claim for the whole batch, admitted all or nothing (a refusal of one mail, or one ineligible recipient, admits none).
A batch body over 65,536 bytes passes through.

sendEmail, where this server owns it, differs from TypeScript's general path in four stated ways, accepted for the
self-hosted simulated mode only:
- The pass-throughs after a database call: a key an approval (an MCP grant) made, or one made for a child sender. On
  the send routes the one statement charges, claims and writes nothing for such a key, and the request then passes
  through with the body already read; on getEmail a key made for a child sender is neither charged nor read for, and the
  request passes through; on the 66 R1/R2/R3 read routes (`reads/`) both approval-backed and child-sender keys are left
  uncharged, untouched and unread and pass through (or answer 204 `x-nightmail-origin-unowned: 1` in `reads` mode);
  `nm_mbx_` inbox keys also pass through on inbound/inbox routes without touching the database.
  Never on an error, a timeout or a lost connection, which are answered here.
- `server-timing` is `admit-db` alone, where the general path has `budget-db, admit-db`: one statement does both.
- `warnings` come from the typo and role rules and the built-in 60-domain disposable list, which is what a TypeScript
  process answers before it has loaded the large hygiene lists.
- The statement's lock waits end after 5 seconds with 503 DATABASE_UNAVAILABLE, where TypeScript waits for as long as
  the lock is held.

Deferred from Milestone R2 to R4 (12 of the 33 planned R2 operations remain proxied to TypeScript):
- `getPublicStats` (`GET /v1/public/stats`): unauthenticated (`security: []`, outside `api_keys` auth) with a 60 s `cachedDashboardRead` returning `x-nightmail-stats-cache: hit|miss`.
- `listInboxAppPasswords` (`GET /v1/inboxes/{id}/app-passwords`): retiring/deprecated (`Deprecation`/`Sunset`/`Link` headers and background write to `deprecated_call_days`) behind `mailboxAuth`.
- `listDomains` (`GET /v1/domains`), `getDomain` (`GET /v1/domains/{id}`), `getOverviewSetup` (`GET /v1/overview/setup`): complex TS-only `derivedReadiness` + `withLinkRecords` + `domainHosts`; self-hosted paths call AWS SES and DNS (`localDmarc`).
- `getSesSettings` (`GET /v1/settings/ses`): calls external AWS SES `GetAccountCommand`.
- `getSenderScore` (`GET /v1/sender-score`): complex TS-only standing/scoring model (30-day decay, factor re-weighting, hysteresis, ladder/self-service).
- `listCampaigns` (`GET /v1/campaigns`), `getCampaign` (`GET /v1/campaigns/{id}`), `getCampaignStats` (`GET /v1/campaigns/{id}/stats`): read-side background `campaignStats` job enqueues (`listId` / `statsDue`), Durable Object `agentVisit` presence, and `campaignViews`/`sendEstimates`/`deliveryView`.
- `getNewsletter` (`GET /v1/newsletters/{id}`): read-side background `audience.newsletterReaders` job enqueue for stale large lists (`> 10,000` members).
- `getContactImport` (`GET /v1/contact-imports/{id}`): streams up to 50,000-row JSON payloads under `IMPORT_GET_RESERVATION_BYTES` concurrency lease (`429`/`503 IMPORT_CONCURRENCY_LIMIT`).

Deferred from Milestone R3 to R4 (11 of the 38 planned R3 operations remain proxied to TypeScript):
- `listEndpoints` (`GET /v1/endpoints`), `getEndpoint` (`GET /v1/endpoints/{name}`), `getEndpointReplyForwarding` (`GET /v1/endpoints/{name}/reply-forwarding`), `listInboundEndpoints` (`GET /v1/inbound/endpoints`), `getInboundOverview` (`GET /v1/inbound/overview`): decrypt `mailbox_webhooks.encrypted_target` via AES-256-GCM (`endpointTarget`/`endpointView`, plus `compileConfig` fallback in `getInboundOverview`).
- `listInboundEvents` (`GET /v1/inbound/events`): optional long-poll `wait` (0–30 s) with `reservePolls` budget reservation and `longPoll` waiting.
- `listInboxMessages` (`GET /v1/inboxes/{id}/messages`): optional Durable-Object-backed long-poll `wait` (0–30 s) with `reservePolls`, plus `visibleMail` (`parse5` HTML/CSS parsing and OTP/link extraction).
- `getRuleVersion` (`GET /v1/rules/version`): long-poll (`wait` defaults to 25 s) with mandatory `reservePolls` extra budget charge and `waitForPollTick`.
- `getInboundMessage` (`GET /v1/inbound/messages/{messageId}`): `includeDelivery=true` performs S3/R2 URL signing (`mailboxS3`/`signedUrl`) and `archiveMailboxFiles`; `includeHtml=true` parses HTML via `parse5` (`boundedHtmlFragment`); default calls `safeMailText`/`visibleMail` (`parse5`) when `text IS NULL`.
- `getInboundThread` (`GET /v1/inbound/threads/{threadId}`): calls `messageView` -> `safeMailText`/`visibleMail` (`parse5`) when `text IS NULL`, plus `htmlToPlain` and `replyText`.
- `getInboxMessage` (`GET /v1/inboxes/{id}/messages/{messageId}`): performs S3/R2 attachment URL signing (`mailboxS3`/`signedUrl`), `safeForwardHtml` sanitization, and `visibleMail` (`parse5`).

";

#[cfg(test)]
mod batch_tests;
#[cfg(test)]
mod send_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::db::tests::{Reply, Seen, database, stand_in};
    use crate::db::{GRANT_GET_EMAIL, KEY_GET_EMAIL};
    use crate::emails::tests::TRANSACTIONAL;
    use crate::proxy::tests::{WAIT, exchange, head, values};
    use crate::respond::SECURITY_HEADERS;
    use axum::body::Body;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, oneshot};
    use tokio::time::{sleep, timeout};
    use tokio_postgres::types::Type;

    const KEY: &str = "nm_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const ID: &str = "em_019ad0e1b2c374d5a6f7089abcdef012";

    fn bearer() -> String {
        format!("Bearer {KEY}")
    }

    fn request(method: &str, target: &str, headers: &[(&str, &str)]) -> Request {
        let mut request = axum::http::Request::builder().method(method).uri(target);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(Body::empty()).unwrap()
    }

    /// Whether a request is owned, with a good host and key unless `headers` names its own.
    fn owns(method: &str, target: &str, headers: &[(&str, &str)]) -> bool {
        let bearer = bearer();
        let mut all = headers.to_vec();
        for default in [("host", "127.0.0.1:8787"), ("authorization", &bearer)] {
            if !headers.iter().any(|(name, _)| *name == default.0) {
                all.push(default);
            }
        }
        get_email_target(&request(method, target, &all)).is_some()
    }

    #[test]
    fn an_owned_request_names_its_email_and_the_hash_of_its_key() {
        let bearer = bearer();
        let headers = [("host", "api.example"), ("authorization", bearer.as_str())];
        let target = get_email_target(&request("GET", &format!("/v1/emails/{ID}"), &headers));
        assert_eq!(
            target,
            Some(Target {
                id: ID.into(),
                key_hash: digest(KEY),
            })
        );
    }

    #[test]
    fn only_plain_paths_are_owned() {
        let long = "a".repeat(120);
        for target in [
            "/v1/emails/abc",
            "/v1/emails/send",
            "/v1/emails/-_A9",
            "/v1/emails/abc?",
            "/v1/emails/abc?x=/y",
            "/v1/emails/abc?x=%2F..&y=a b".split(' ').next().unwrap(),
            &format!("/v1/emails/{long}"),
        ] {
            assert!(owns("GET", target, &[]), "{target}");
        }
        for target in [
            "/",
            "/v1/emails",
            "/v1/emails?x",
            "/v1/emails/",
            "/v1/emails//",
            "/v1/emails/abc/",
            "/v1/emails/abc/events",
            "/v1/emails//abc",
            "/v1//emails/abc",
            "//v1/emails/abc",
            "/V1/emails/abc",
            "/v1/Emails/abc",
            "/v1/emails/%61bc",
            "/v1/%65mails/abc",
            "/v1/emails/a%2Fb",
            "/v1/emails%2Fabc",
            "/v1/emails/%2565",
            "/v1/emails/%25",
            "/v1/emails/%",
            "/v1/emails/%ff",
            "/v1/emails/%00",
            "/v1/emails/.",
            "/v1/emails/..",
            "/v1/emails/%2e%2e/x",
            "/v1/emails/../emails/abc",
            "/v1/emails/a.b",
            "/v1/emails/a;b",
            "/v1/emails/a+b",
            "/v1/emails/a%20b",
            "/v1/emails/:id",
            "/v1/emails/a\\b",
            "/v1/emails/é",
            "/v1/emails/a~",
            "/v1/campaigns/abc",
            "http://127.0.0.1:8787/v1/emails/abc",
            &format!("/v1/emails/{long}a"),
        ] {
            // A target the parser refuses never becomes a request at all.
            if target.parse::<axum::http::Uri>().is_ok() {
                assert!(!owns("GET", target, &[]), "{target}");
            }
        }
        for method in [
            "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE", "get", "QUERY",
        ] {
            assert!(!owns(method, "/v1/emails/abc", &[]), "{method}");
        }
        for version in [Version::HTTP_10, Version::HTTP_2] {
            let bearer = bearer();
            let headers = [("host", "a"), ("authorization", bearer.as_str())];
            let mut request = request("GET", "/v1/emails/abc", &headers);
            *request.version_mut() = version;
            assert_eq!(get_email_target(&request), None);
        }
    }

    #[test]
    fn only_hosts_node_takes_are_owned() {
        for host in [
            "localhost",
            "127.0.0.1",
            "127.0.0.1:8787",
            "api.nightmail.dev",
            "a_b-c.example:59999",
            "a:1000",
            "a:9999",
            "1a.example",
            "256.example",
            "a.example.",
        ] {
            assert!(owns("GET", "/v1/emails/abc", &[("host", host)]), "{host}");
        }
        for host in [
            "",
            "256.256.256.256",
            "1.2.3",
            "127.1",
            "1",
            "0x7f.1",
            "0x7f",
            "a.256",
            "a.1.",
            "a.0x1",
            "010.0.0.1",
            "...",
            "_",
            "xn--a.example",
            "a.xn--b",
            "A.example",
            "[::1]",
            "[::1]:8787",
            "a b",
            "a/b",
            "a@b",
            "a:80",
            "a:443",
            "a:0999",
            "a:60000",
            "a:65535",
            "a:100000",
            "a:",
            "a:x",
            "a:1000:1000",
            "é.example",
        ] {
            assert!(!owns("GET", "/v1/emails/abc", &[("host", host)]), "{host}");
        }
        let two = [("host", "a"), ("host", "a")];
        assert!(!owns("GET", "/v1/emails/abc", &two));
        let bearer = bearer();
        let none = [("authorization", bearer.as_str())];
        assert_eq!(
            get_email_target(&request("GET", "/v1/emails/abc", &none)),
            None
        );
    }

    #[test]
    fn only_one_well_formed_bearer_key_is_owned() {
        let bearer = bearer();
        let upper = format!("bEARER {}", KEY.to_uppercase());
        let padded = format!(" {bearer}\t");
        for value in [bearer.as_str(), &upper, &padded] {
            let headers = [("authorization", value)];
            assert!(owns("GET", "/v1/emails/abc", &headers), "{value}");
        }
        for value in [
            "".to_owned(),
            "Bearer".into(),
            "Basic YTpi".into(),
            KEY.into(),
            format!("Bearer  {KEY}"),
            format!("Bearer\t{KEY}"),
            format!("{bearer}, {bearer}"),
            format!("{bearer}0"),
            "Bearer nm_agent_0123".into(),
            "Bearer nm_mbx_0123".into(),
            format!("Bearer {}", "a".repeat(17_000)),
        ] {
            let headers = [("authorization", value.as_str())];
            assert!(!owns("GET", "/v1/emails/abc", &headers), "{value}");
        }
        let two = [
            ("authorization", bearer.as_str()),
            ("authorization", bearer.as_str()),
        ];
        assert!(!owns("GET", "/v1/emails/abc", &two));
        let cookie = [("host", "a"), ("cookie", "nightmail.session_token=a")];
        assert_eq!(
            get_email_target(&request("GET", "/v1/emails/abc", &cookie)),
            None
        );
    }

    #[test]
    fn bodies_environments_and_large_headers_are_not_owned() {
        for header in [
            ("content-length", "0"),
            ("cookie", "nightmail.session_token=a"),
            ("x-nightmail-account", "a"),
            ("x-nightmail-workspace", "a"),
            ("x-request-id", "a"),
            ("idempotency-key", "a"),
            ("if-none-match", "*"),
            ("range", "bytes=0-1"),
            ("accept-encoding", "gzip"),
            ("connection", "close"),
            ("connection", "keep-alive"),
            ("connection", "Keep-Alive, close"),
            ("connection", " close ,keep-alive"),
            ("keep-alive", "timeout=5"),
        ] {
            assert!(owns("GET", "/v1/emails/abc", &[header]), "{header:?}");
        }
        for header in [
            ("content-length", "1"),
            ("content-length", "00"),
            ("content-length", ""),
            ("transfer-encoding", "chunked"),
            ("expect", "100-continue"),
            ("upgrade", "h2c"),
            // A header the pass-through would drop is never read here.
            ("connection", "authorization"),
            ("connection", "close, Authorization"),
            ("connection", "x-anything"),
            ("connection", "close,"),
            ("x-nightmail-environment", "live"),
            ("x-bane-environment", ""),
            ("x-opensend-environment", "test"),
        ] {
            assert!(!owns("GET", "/v1/emails/abc", &[header]), "{header:?}");
        }
        // The request line 4 + 14 + 11 and the last line ending 2; each header line its name, value and 4:
        // host 4 + 14, authorization 13 + 74, x and its value.
        let filler = "a".repeat(15_000 - 31 - 22 - 91 - 5);
        assert!(owns("GET", "/v1/emails/abc", &[("x", &filler)]));
        let longer = format!("{filler}a");
        assert!(!owns("GET", "/v1/emails/abc", &[("x", &longer)]));
        // The query is part of the head, and so is the framing of many small headers.
        let query = format!("/v1/emails/abc?q={}", "a".repeat(15_000));
        assert!(!owns("GET", &query, &[]));
        let many: Vec<(String, &str)> = (0..2_000)
            .map(|n| format!("x{n}"))
            .map(|name| (name, "y"))
            .collect();
        let many: Vec<(&str, &str)> = many
            .iter()
            .map(|(name, value)| (name.as_str(), *value))
            .collect();
        assert!(!owns("GET", "/v1/emails/abc", &many));
    }

    fn openapi() -> Value {
        serde_json::from_str(&std::fs::read_to_string(OPENAPI).unwrap()).unwrap()
    }

    #[test]
    fn owned_routes_are_the_contracts() {
        let openapi = openapi();
        let operations = operations(&openapi);
        for route in OWNED.iter().chain(&reads::ROUTES) {
            let found: Vec<_> = operations
                .iter()
                .filter(|(_, _, id)| *id == route.operation_id)
                .map(|(path, method, _)| (*path, method.as_str()))
                .collect();
            assert_eq!(
                found,
                [(route.path, route.method)],
                "{}",
                route.operation_id
            );
            assert!(!route.shape.contains('|'));
        }
        assert!(operations.len() > 200);
    }

    #[test]
    fn the_ledger_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/PARITY.md");
        let checked_in = std::fs::read_to_string(path).unwrap_or_default();
        let stale = "gateway/api/PARITY.md is stale: write `nightmail-api --parity-ledger` to it";
        assert!(checked_in == ledger(&openapi()), "{stale}");
    }

    /// A server whose database is the stand-in and whose upstream answers 401 to everything.
    pub(crate) struct Server {
        pub(crate) address: SocketAddr,
        pub(crate) owned: Arc<Owned>,
        pub(crate) statements: mpsc::UnboundedReceiver<Seen>,
        /// Each request the upstream got: its head and the body its Content-Length frames.
        pub(crate) upstream: mpsc::UnboundedReceiver<String>,
    }

    /// How a test's server differs from the default one (sends on, one connection, the real waits).
    pub(crate) struct Options {
        pub(crate) sends: bool,
        pub(crate) checkout: Duration,
        pub(crate) body_deadline: Duration,
        /// How long a request waits for its statement's answer.
        pub(crate) deadline: Duration,
        /// The minute now, as the guards read it.
        pub(crate) clock: fn() -> u64,
    }

    impl Default for Options {
        fn default() -> Self {
            Self {
                sends: true,
                checkout: Duration::from_secs(10),
                body_deadline: BODY_DEADLINE,
                deadline: crate::db::STATEMENT_DEADLINE,
                clock: || 7,
            }
        }
    }

    pub(crate) async fn server(replies: Vec<Reply>) -> Server {
        serving_with(replies, Options::default()).await
    }

    pub(crate) async fn serving_with(replies: Vec<Reply>, options: Options) -> Server {
        let (postgres, statements) = stand_in(replies).await;
        serve_on(postgres, statements, options).await
    }

    async fn serving(postgres: SocketAddr, statements: mpsc::UnboundedReceiver<Seen>) -> Server {
        serve_on(postgres, statements, Options::default()).await
    }

    pub(crate) async fn serve_on(
        postgres: SocketAddr,
        statements: mpsc::UnboundedReceiver<Seen>,
        options: Options,
    ) -> Server {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = upstream.local_addr().unwrap();
        let (sender, seen) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = upstream.accept().await {
                let sender = sender.clone();
                tokio::spawn(async move {
                    let mut request = head(&mut stream).await;
                    let length = values(&request, "content-length")
                        .first()
                        .map(|n| n.parse::<usize>().unwrap());
                    let mut body = vec![0; length.unwrap_or(0)];
                    if timeout(WAIT, stream.read_exact(&mut body)).await.is_ok() {
                        request.push_str(&String::from_utf8_lossy(&body));
                    }
                    sender.send(request).unwrap_or_default();
                    let answer = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 8\r\nConnection: close\r\n\r\nupstream";
                    stream
                        .write_all(answer.as_bytes())
                        .await
                        .unwrap_or_default();
                });
            }
        });
        let settings = config::Owned {
            connection: config::Connection {
                postgres: format!("postgres://api@{postgres}").parse().unwrap(),
                pool: 1,
                statements: config::Statements::Unnamed,
                idle: Duration::from_secs(30),
                lifetime: Duration::from_secs(1800),
            },
            rate_limit: 1200,
            account_issuer: "https://account.example".into(),
            multi_tenant: false,
            senders: false,
            allowed_subjects: vec!["s".into()],
            sends: options.sends,
            public_url: Some("https://mail.example".into()),
            ses_feedback_url: None,
            ses_feedback_url_invalid: false,
            live_enabled: Some(false),
            aws_configured: false,
            aws_fingerprint: Some(crate::auth::digest("null")),
            daily_headroom_percent: Some("10".into()),
            oauth_scope_prefix: Some("bane"),
            dashboard_analytics: false,
            mailgw_enabled: false,
            flows: false,
            has_builtin_domain: false,
            regional_sending: Some(false),
            has_mx_inbound_region: false,
        };
        let config = config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            upstream: target.to_string().parse().unwrap(),
            header_timeout: WAIT,
            owned: None,
        };
        let owned = Arc::new(Owned {
            db: database(postgres)
                .with_checkout(options.checkout)
                .with_deadline(options.deadline),
            settings,
            admission: Admission::default(),
            failures: Failures::default(),
            health: Counters::default(),
            clock: options.clock,
            body_deadline: options.body_deadline,
        });
        let app = App {
            proxy: Proxy::new(&config),
            owned: Some(owned.clone()),
        };
        let router = Router::new().fallback(dispatch).with_state(Arc::new(app));
        let listener = TcpListener::bind(config.listen).await.unwrap();
        let address = listener.local_addr().unwrap();
        let never = std::future::pending();
        tokio::spawn(async move {
            let limits = crate::server::Limits::new(1024);
            crate::server::serve(listener, router, never, Duration::ZERO, limits).await;
        });
        Server {
            address,
            owned,
            statements,
            upstream: seen,
        }
    }

    fn get(path: &str) -> String {
        format!(
            "GET {path} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nAuthorization: Bearer {KEY}\r\n\r\n"
        )
    }

    fn get_email() -> String {
        get(&format!("/v1/emails/{ID}?x=1"))
    }

    /// The columns and values of the key statement, then those of the email, as Postgres sends them.
    pub(crate) fn text(value: &str) -> Option<Vec<u8>> {
        Some(value.as_bytes().to_vec())
    }
    pub(crate) fn jsonb(value: &str) -> Option<Vec<u8>> {
        Some([b"\x01", value.as_bytes()].concat())
    }
    pub(crate) type Cells = Vec<(&'static str, Type, Option<Vec<u8>>)>;

    fn key_cells(permissions: &str, grant: Option<&str>) -> Cells {
        vec![
            ("key_id", Type::TEXT, text("key_1")),
            ("workspace_id", Type::TEXT, text("ws_1")),
            ("permissions", Type::JSONB, jsonb(permissions)),
            ("domains", Type::JSONB, jsonb("[]")),
            ("grant_id", Type::TEXT, grant.and_then(text)),
            ("agent_setup", Type::BOOL, Some(vec![0])),
            ("expires_at", Type::TEXT, None),
            ("revoked_at", Type::TEXT, None),
            ("revoked_via", Type::TEXT, None),
            ("ended", Type::BOOL, Some(vec![0])),
            (
                "max_requests",
                Type::INT4,
                Some(1200_i32.to_be_bytes().into()),
            ),
            ("used", Type::INT4, Some(3_i32.to_be_bytes().into())),
            ("sender_id", Type::TEXT, None),
        ]
    }

    fn mail_cells() -> Cells {
        vec![
            ("untrusted_content", Type::BOOL, Some(vec![0])),
            ("email_id", Type::TEXT, text(ID)),
            ("region", Type::TEXT, text("us-east-2")),
            ("campaign_id", Type::TEXT, None),
            ("from_address", Type::TEXT, text("hello@acme.com")),
            ("from_name", Type::TEXT, text("Acme")),
            ("kind", Type::TEXT, text("transactional")),
            (
                "to_addresses",
                Type::JSONB,
                jsonb("[\"reader@example.net\"]"),
            ),
            ("cc_addresses", Type::JSONB, jsonb("[]")),
            ("bcc_addresses", Type::JSONB, jsonb("[]")),
            ("subject", Type::TEXT, text("Your receipt")),
            ("status", Type::TEXT, text("delivered")),
            ("provider_id", Type::TEXT, text("010f019ad0e1-example")),
            ("simulated", Type::BOOL, Some(vec![0])),
            (
                "attempt_started_at",
                Type::TEXT,
                text("2026-11-29 14:30:00.5+00"),
            ),
            ("error_code", Type::TEXT, None),
            ("suppression_reason", Type::TEXT, None),
            ("scheduled_at", Type::TEXT, None),
            (
                "created_at",
                Type::TEXT,
                text("2026-11-29 14:30:00.123456+00"),
            ),
            ("updated_at", Type::TEXT, text("2026-11-29 14:30:02.001+00")),
            ("email_sender_id", Type::TEXT, None),
        ]
    }

    fn no_mail_cells() -> Cells {
        let empty = |(name, kind, _)| (name, kind, None);
        mail_cells().into_iter().map(empty).collect()
    }

    pub(crate) fn row(cells: Vec<Cells>) -> Reply {
        let cells: Cells = cells.into_iter().flatten().collect();
        let columns = cells.iter().map(|(name, kind, _)| (*name, kind.clone()));
        let columns = columns.collect();
        let values = cells.into_iter().map(|(_, _, value)| value).collect();
        Reply::Rows(columns, Some(values))
    }

    pub(crate) fn nothing() -> Reply {
        Reply::Rows(vec![], None)
    }

    pub(crate) fn sent_as(statement: &crate::db::Statement, seen: &Seen) {
        assert_eq!(seen.tags, "PBDES", "one round trip");
        let unnamed = format!("\0{}\0", statement.sql);
        assert!(
            seen.parse.starts_with(unnamed.as_bytes()),
            "unnamed, verbatim"
        );
        let types = &seen.parse[unnamed.len()..];
        let mut declared = u16::try_from(statement.params.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        for kind in statement.params {
            declared.extend(kind.oid().to_be_bytes());
        }
        assert_eq!(types, declared);
    }

    /// The answer's status and body, after checking what every answer carries.
    pub(crate) fn read(answer: &str) -> (u16, &str, &str) {
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        let status = head[9..12].parse().unwrap();
        for (name, value) in SECURITY_HEADERS {
            assert_eq!(values(head, name), [value]);
        }
        assert_eq!(values(head, "content-type"), ["application/json"]);
        assert_eq!(values(head, "cache-control"), ["no-store"]);
        assert_eq!(values(head, "content-length"), [body.len().to_string()]);
        let id = values(head, "x-request-id")[0];
        assert!(id.starts_with("req_") && id.len() == 36);
        if status >= 400 {
            assert!(body.contains(&format!("\"requestId\":\"{id}\"")));
        }
        (status, head, body)
    }

    fn timed(head: &str) -> bool {
        let values = values(head, "server-timing");
        for value in &values {
            let dur = value.strip_prefix("budget-db;dur=").unwrap();
            let (whole, tenth) = dur.split_once('.').unwrap();
            assert!(whole.parse::<u32>().is_ok() && tenth.len() == 1);
        }
        assert!(values.len() < 2);
        !values.is_empty()
    }

    #[tokio::test]
    async fn one_round_trip_reads_an_email() {
        let mail = row(vec![key_cells("[\"read\"]", None), mail_cells()]);
        let mut server = server(vec![mail]).await;
        let answer = exchange(server.address, &get_email()).await;
        let (status, head, body) = read(&answer);
        assert_eq!((status, body), (200, TRANSACTIONAL));
        assert!(timed(head));
        assert!(values(head, "retry-after").is_empty());
        sent_as(&KEY_GET_EMAIL, &server.statements.recv().await.unwrap());
        assert!(server.statements.try_recv().is_err());
        assert!(server.upstream.try_recv().is_err());
    }

    #[tokio::test]
    async fn refusals_before_and_after_the_key_is_accepted() {
        let mut revoked = key_cells("[\"manage\"]", None);
        revoked[7].2 = text("2026-11-29 14:30:12.9996+00");
        revoked[8].2 = text("dashboard");
        revoked[9].2 = Some(vec![1]);
        revoked[11].2 = None;
        let mut over = key_cells("[\"manage\"]", None);
        over[11].2 = Some(1201_i32.to_be_bytes().into());
        let mut unreadable = key_cells("[\"manage\"]", None);
        unreadable[2].2 = jsonb("[1]");
        let mut odd = mail_cells();
        odd[6].2 = None;
        let replies = vec![
            nothing(),
            row(vec![revoked, no_mail_cells()]),
            row(vec![over, no_mail_cells()]),
            Reply::Error("40P01", "deadlock"),
            Reply::Error("42P01", "x"),
            row(vec![unreadable, no_mail_cells()]),
            row(vec![key_cells("[\"send\"]", None), no_mail_cells()]),
            row(vec![key_cells("[\"read\"]", None), no_mail_cells()]),
            row(vec![key_cells("[\"read\"]", None), odd]),
        ];
        let mut server = server(replies).await;
        for (status, code, retry, timing) in [
            (401, "AUTH_INVALID", None, false),
            (401, "KEY_REVOKED", None, false),
            (429, "REQUEST_RATE_LIMITED", Some("60"), false),
            (503, "DATABASE_CONFLICT", Some("1"), false),
            (500, "INTERNAL_ERROR", None, false),
            (500, "INTERNAL_ERROR", None, false),
            (403, "PERMISSION_DENIED", None, true),
            (404, "NOT_FOUND", None, true),
            (500, "INTERNAL_ERROR", None, true),
        ] {
            let answer = exchange(server.address, &get_email()).await;
            let (got, head, body) = read(&answer);
            assert_eq!(got, status, "{body}");
            assert!(body.starts_with(&format!("{{\"error\":{{\"code\":\"{code}\",")));
            assert_eq!(
                values(head, "retry-after").first().copied(),
                retry,
                "{code}"
            );
            assert_eq!(timed(head), timing, "{code}");
            let permission = values(head, "nightmail-required-permission");
            assert_eq!(
                permission.first().copied(),
                (status == 403).then_some("sent_mail=read")
            );
            server.statements.recv().await.unwrap();
        }
        assert!(server.statements.try_recv().is_err());
        assert_eq!(
            server.owned.failures.count(&digest("127.0.0.1")),
            2,
            "only the 401s"
        );
        assert!(server.upstream.try_recv().is_err());
        // Each answer as countRequest counts it, the error line of each 5xx first.
        let counted: Vec<_> = server.owned.health.counted();
        let expected = [
            ("route", "GET /v1/emails/:id", 9),
            ("status", "4xx", 5),
            ("error", "DATABASE_CONFLICT", 1),
            ("status", "5xx", 4),
            ("code", "DATABASE_CONFLICT", 1),
            ("sqlstate", "40P01", 1),
            ("error", "INTERNAL_ERROR", 3),
            ("code", "INTERNAL_ERROR", 3),
            ("sqlstate", "42P01", 1),
            ("read", "ws_1", 3),
        ];
        let expected = expected.map(|(kind, key, n)| (kind.to_owned(), key.to_owned(), n));
        assert_eq!(counted, expected);
    }

    #[tokio::test]
    async fn a_key_an_approval_made_takes_a_second_statement() {
        let key = || row(vec![key_cells("[\"manage\"]", Some("g1")), no_mail_cells()]);
        let replies = vec![
            key(),
            row(vec![mail_cells()]),
            key(),
            row(vec![no_mail_cells()]),
            key(),
            nothing(),
            key(),
            Reply::Error("57014", "x"),
        ];
        let mut server = server(replies).await;
        for (status, timing) in [(200, true), (404, true), (401, false), (503, false)] {
            let answer = exchange(server.address, &get_email()).await;
            let (got, head, body) = read(&answer);
            assert_eq!(got, status, "{body}");
            assert_eq!(timed(head), timing);
            if status == 200 {
                assert_eq!(body, TRANSACTIONAL);
            }
            sent_as(&KEY_GET_EMAIL, &server.statements.recv().await.unwrap());
            sent_as(&GRANT_GET_EMAIL, &server.statements.recv().await.unwrap());
        }
        assert_eq!(server.owned.failures.count(&digest("127.0.0.1")), 1);
    }

    #[tokio::test]
    async fn a_key_made_for_a_child_sender_passes_through_after_one_statement() {
        let mut cells = key_cells("[\"manage\"]", None);
        // A key made for a child sender: TypeScript answers it, and nothing here is charged, touched or read.
        cells[11].2 = None;
        cells[12].2 = text("snd_1");
        let mut server = server(vec![row(vec![cells, no_mail_cells()])]).await;
        let request = get_email();
        let answer = exchange(server.address, &request).await;
        assert!(
            answer.starts_with("HTTP/1.1 401 ") && answer.ends_with("upstream"),
            "TypeScript's answer"
        );
        sent_as(&KEY_GET_EMAIL, &server.statements.recv().await.unwrap());
        assert!(server.statements.try_recv().is_err(), "one statement only");
        let seen = server.upstream.recv().await.unwrap();
        assert_eq!(seen.lines().next(), request.lines().next());
        for name in ["authorization", "host"] {
            assert_eq!(values(&seen, name), values(&request, name), "{name}");
        }
        assert!(
            server.owned.health.counted().is_empty(),
            "TypeScript's answer, not this server's"
        );
        assert_eq!(
            server.owned.failures.count(&digest("127.0.0.1")),
            1,
            "its 401 counted as any relayed one"
        );
    }

    #[tokio::test]
    async fn a_child_senders_key_that_has_ended_is_answered_here() {
        let mut cells = key_cells("[\"manage\"]", None);
        cells[7].2 = text("2026-11-29 14:30:12.9996+00");
        cells[8].2 = text("dashboard");
        cells[9].2 = Some(vec![1]);
        cells[11].2 = None;
        cells[12].2 = text("snd_1");
        let mut server = server(vec![row(vec![cells, no_mail_cells()])]).await;
        let answer = exchange(server.address, &get_email()).await;
        let (status, head, body) = read(&answer);
        assert_eq!(status, 401, "{body}");
        assert!(body.starts_with("{\"error\":{\"code\":\"KEY_REVOKED\","));
        assert!(!timed(head));
        sent_as(&KEY_GET_EMAIL, &server.statements.recv().await.unwrap());
        assert!(server.statements.try_recv().is_err(), "one statement only");
        assert!(server.upstream.try_recv().is_err(), "answered here");
    }

    #[tokio::test]
    async fn a_database_that_is_away_is_a_retryable_503() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let refused = serving(address, mpsc::unbounded_channel().1).await;
        let dropped = server(vec![Reply::HangUp]).await;
        for server in [refused, dropped] {
            let answer = exchange(server.address, &get_email()).await;
            let (status, head, body) = read(&answer);
            assert_eq!(status, 503);
            assert!(body.starts_with(
                "{\"error\":{\"code\":\"DATABASE_UNAVAILABLE\",\"message\":\"The database is briefly unavailable. Retry the request.\","
            ));
            assert!(body.ends_with(",\"retryable\":true}}"));
            assert_eq!(values(head, "retry-after"), ["1"]);
            assert!(!timed(head));
        }
    }

    #[tokio::test]
    async fn a_client_that_goes_away_does_not_stop_its_statement() {
        let (release, released) = oneshot::channel();
        let mut server = server(vec![Reply::Held(released)]).await;
        let mut client = TcpStream::connect(server.address).await.unwrap();
        client.write_all(get_email().as_bytes()).await.unwrap();
        timeout(WAIT, server.statements.recv())
            .await
            .unwrap()
            .unwrap();
        drop(client);
        // Long enough for the connection to notice; were it not, the statement would still have to finish.
        sleep(Duration::from_millis(200)).await;
        release.send(()).unwrap();
        let peer = digest("127.0.0.1");
        timeout(WAIT, async {
            while server.owned.failures.count(&peer) == 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_requests_refuse_owned_ones_only() {
        let mut server = server(vec![]).await;
        // 401s relayed for credentialed /v1 requests; the second kind carries no credential.
        for _ in 0..40 {
            let answer = exchange(server.address, &get("/v1/domains")).await;
            assert!(answer.ends_with("upstream"));
            let bare = "GET /v1/domains HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
            exchange(server.address, bare).await;
        }
        assert_eq!(server.owned.failures.count(&digest("127.0.0.1")), 40);
        let answer = exchange(server.address, &get_email()).await;
        let (status, head, body) = read(&answer);
        assert_eq!(status, 429);
        assert!(body.starts_with(
            "{\"error\":{\"code\":\"PUBLIC_RATE_LIMITED\",\"message\":\"Too many failed public requests from this connection. Retry after one minute.\",\"requestId\":\"req_"
        ));
        assert!(body.ends_with(",\"retryable\":true}}"));
        assert_eq!(values(head, "retry-after"), ["60"]);
        assert!(!timed(head));
        assert!(server.statements.try_recv().is_err(), "uncharged");
        assert!(
            exchange(server.address, &get("/v1/domains"))
                .await
                .ends_with("upstream")
        );
        // Neither the guard's 429 nor what passed through is counted here.
        assert!(server.owned.health.counted().is_empty());
    }

    #[tokio::test]
    async fn admission_counts_everything_and_refuses_owned_requests_only() {
        let server = server(vec![]).await;
        for _ in 0..5998 {
            assert!(server.owned.admission.admit(7, "127.0.0.1"));
        }
        // AWS's callbacks are relayed uncounted, as the Node server leaves them out.
        let callback = get("/v1/events/ses").replace("GET ", "POST ");
        assert!(
            exchange(server.address, &callback)
                .await
                .ends_with("upstream")
        );
        assert!(
            exchange(server.address, &get("/health"))
                .await
                .ends_with("upstream")
        );
        // The pass-through request was the 5999th, so this is the 6000th and the last one admitted.
        assert!(server.owned.admission.admit(7, "127.0.0.1"));
        let answer = exchange(server.address, &get_email()).await;
        let (status, head, body) = read(&answer);
        assert_eq!(status, 429);
        assert!(body.starts_with(
            "{\"error\":{\"code\":\"ADMISSION_RATE_LIMITED\",\"message\":\"Too many requests from this connection. Retry after one minute.\",\"requestId\":\"req_"
        ));
        assert!(body.ends_with(",\"retryable\":true}}"));
        assert_eq!(values(head, "retry-after"), ["60"]);
        assert!(
            exchange(server.address, &get("/health"))
                .await
                .ends_with("upstream")
        );
        assert!(server.owned.health.counted().is_empty());
    }

    #[tokio::test]
    async fn a_request_that_is_not_owned_reaches_the_upstream_as_it_came() {
        let mut server = server(vec![]).await;
        let path = format!("/v1/emails/{ID}");
        for request in [
            get(&format!("{path}/")),
            get("/v1/emails/%61bc?x=1"),
            get(&path).replace("GET ", "HEAD "),
            get(&path).replace("Bearer ", "Bearer  "),
            get(&path).replace("\r\n\r\n", "\r\nX-Nightmail-Environment: test\r\n\r\n"),
            get(&path).replace("\r\n\r\n", "\r\nContent-Length: 2\r\n\r\nhi"),
            get(&path).replace("\r\n\r\n", "\r\nAuthorization: Bearer x\r\n\r\n"),
        ] {
            exchange(server.address, &request).await;
            let seen = server.upstream.recv().await.unwrap();
            assert_eq!(seen.lines().next(), request.lines().next());
            assert_eq!(
                values(&seen, "authorization"),
                values(&request, "authorization")
            );
            for name in ["x-nightmail-environment", "content-length", "host"] {
                assert_eq!(values(&seen, name), values(&request, name), "{name}");
            }
        }
        assert!(server.statements.try_recv().is_err());
    }

    #[tokio::test]
    async fn origin_authorize_refusals_omit_request_id() {
        let token = "a".repeat(64);
        let origin = crate::origin::Origin::load_from(|name| match name {
            "NIGHTMAIL_ORIGIN_MODE" => Some("reads".into()),
            "NIGHTMAIL_ORIGIN_TOKEN" => Some(token.clone().into()),
            "ENABLE_LIVE_SES" => Some("true".into()),
            _ => None,
        })
        .unwrap();
        let config = config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            upstream: "127.0.0.1:9".parse().unwrap(),
            header_timeout: WAIT,
            owned: None,
        };
        let router = router(Proxy::new(&config).with_origin(origin), None);
        let listener = TcpListener::bind(config.listen).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let limits = crate::server::Limits::new(16);
            crate::server::serve(
                listener,
                router,
                std::future::pending(),
                Duration::ZERO,
                limits,
            )
            .await;
        });
        let path = format!("/v1/emails/{ID}");
        let mismatch = format!(
            "GET {path} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nx-nightmail-origin-token: {token}\r\nx-nightmail-client-ip: 198.51.100.1\r\nx-nightmail-origin-live: false\r\n\r\n"
        );
        let bad_token = format!(
            "GET {path} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nx-nightmail-origin-token: wrong\r\nx-nightmail-client-ip: 198.51.100.1\r\nx-nightmail-origin-live: true\r\n\r\n"
        );
        for (request, expected) in [(mismatch, 503u16), (bad_token, 403u16)] {
            let answer = exchange(address, &request).await;
            let (head, body) = answer.split_once("\r\n\r\n").unwrap();
            let status: u16 = head[9..12].parse().unwrap();
            assert_eq!(status, expected, "{body}");
            assert!(values(head, "x-request-id").is_empty(), "{head}");
            assert_eq!(values(head, "content-type"), ["application/json"]);
            assert_eq!(values(head, "cache-control"), ["no-store"]);
            assert_eq!(values(head, "content-length"), [body.len().to_string()]);
            assert!(body.contains("\"code\":\"ORIGIN_REFUSED\""), "{body}");
        }
        let ok_list = format!(
            "GET /v1/emails?limit=10 HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nx-nightmail-origin-token: {token}\r\nx-nightmail-client-ip: 198.51.100.1\r\nx-nightmail-origin-live: true\r\n\r\n"
        );
        let answer = exchange(address, &ok_list).await;
        let (head, _) = answer.split_once("\r\n\r\n").unwrap();
        assert_eq!(&head[9..12], "204", "{head}");
        assert_eq!(values(head, "x-nightmail-origin-unowned"), ["1"]);
        for blocked in [
            "/v1/emails?region=us-east-1",
            "/v1/emails?limit=0",
            "/v1/contacts",
            "/v1/settings/workspace",
            "/v1/billing",
            "/v1/me",
            "/v1/logs",
            "/v1/metrics",
            "/v1/api-keys",
            "/v1/templates",
            "/v1/inbound/policy",
            "/v1/inbound/domains",
            "/v1/inbound/addresses",
            "/v1/inboxes",
            "/v1/inboxes/mbx_1/changes?since=0",
            "/v1/inbound/threads",
            "/v1/inbound/messages",
            "/v1/routing",
            "/v1/rules",
        ] {
            let req = format!(
                "GET {blocked} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nx-nightmail-origin-token: {token}\r\nx-nightmail-client-ip: 198.51.100.1\r\nx-nightmail-origin-live: true\r\n\r\n"
            );
            let answer = exchange(address, &req).await;
            let (head, _) = answer.split_once("\r\n\r\n").unwrap();
            assert_eq!(&head[9..12], "403", "{blocked}: {head}");
            assert!(values(head, "x-request-id").is_empty(), "{blocked}: {head}");
        }
    }
}
