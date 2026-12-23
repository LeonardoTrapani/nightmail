//! Which requests this server answers itself, and the ledger that says so. Everything else passes through.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Extension, Request, State};
use axum::http::header::{
    ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, ETAG, EXPECT, HOST,
    HeaderValue, IF_MATCH, LINK, TRANSFER_ENCODING, UPGRADE, USER_AGENT,
};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, Version};
use axum::response::Response;
use hyper::body::{Frame, SizeHint};
use serde_json::Value;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::admit::{self, Sent};
use crate::auth::{bearer_key, digest};
use crate::db::Database;
use crate::emails::{self, Outcome};
use crate::guard::{Admission, Failures, Lane, Verdict, failure_lane};
use crate::health::Counters;
use crate::log::{self, RequestLine};
use crate::proxy::{Proxy, admission_peer, forward, read_whole};
use crate::reads;
use crate::respond::{Failure, RequestId, add_timing, respond, respond_body};
use crate::send::{self, Batch, Send, Submission};
use crate::server::Peer;
use crate::writes::{self, AuditMeta, BodyMode};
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
    shape: "only with NIGHTMAIL_RS_SENDS=self-hosted-simulated (a self-hosted installation sending simulated plain-text mail) or NIGHTMAIL_RS_HOSTED_SENDS=shadow or on (default off; live hosted screened transactional mode, where shadow compares authenticated edge copies read-only and returns 204): bearer API key, no query, at most one Idempotency-Key, Content-Type application/json, a Content-Length of at most 65,536, a transactional single send with text (or, in hosted mode, text and/or html, validated and screened strictly after authentication; HTML with non-doctype parser errors passes through uncharged after a non-charging auth probe; no attachments, template, marketing, schedule, reply IDs, topicId, screen: true or In-Reply-To; bare address or printable-ASCII \"Name <address>\" in from; at most 15 headers counting 2 for unsubscribe; strict JSON; in hosted mode BYO connections, built-in domains, and sender-bound or approval-backed keys pass through uncharged; in simulated mode html still passes through), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
};
const SEND_EMAIL_BATCH: Route = Route {
    operation_id: "sendEmailBatch",
    method: "POST",
    path: "/v1/emails/batch",
    shape: "only with NIGHTMAIL_RS_SENDS=self-hosted-simulated or NIGHTMAIL_RS_HOSTED_SENDS=shadow or on (default off; live hosted screened transactional mode): the head sendEmail owns, and a body of exactly {\"emails\": [1 to 100 items]} whose every item is the single send sendEmail owns with a bare address in from; admitted all or nothing by one statement (a body over 65,536 bytes, and in hosted mode HTML with non-doctype parser errors, BYO connections, built-in domains, and sender-bound or approval-backed keys, pass through uncharged)",
};
const SEND_CAMPAIGN: Route = Route {
    operation_id: "sendCampaign",
    method: "POST",
    path: "/v1/campaigns/{id}/send",
    shape: "only with NIGHTMAIL_RS_HOSTED_SENDS=on and NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on (default off; reverse-proxy and owned modes, not NIGHTMAIL_ORIGIN_MODE=reads or shadow; requires MULTI_TENANT, ENABLE_LIVE_SES, PUBLIC_URL, AWS credentials, canonical link/built-in/headroom settings, and NIGHTMAIL_RAMP unset): ordinary bearer API key (sender-bound and approval-backed keys and ready BYO connections pass through uncharged; domain-restricted keys and keys without manage/send are refused 403), ID 1..=120, no query, at most one valid Idempotency-Key (replays and in-flight duplicates pass through uncharged; fresh launches store CampaignQueued directly in the launch transaction), Content-Type application/json (or charset=utf-8), Content-Length 1..=65,536, valid CampaignSend JSON without senderId (plain numbers up to 15 chars without exponents, no NUL or U+0085 in consent.source); runs natively (202 queued with x-nightmail-job-wake: 12 on authenticated edge responses, plus 4xx/5xx refusals) for drafts with blank/missing HTML (refusals) or canonical block HTML up to 65,536 bytes and 256 `<` delimiters without `{{` placeholders (including tag-split `{{`) in HTML, subject, or previewText, plain-ASCII trimmed name/fromName, lowercase plain-ASCII from/replyTo, no attachments, no unsubscribePageUrl, plain `{}` or `{ listId }` audience (sync snapshot for lists up to 5,000 members; bounded estimate/deferred capture for larger unsegmented lists), optional topicId and requiredNotice, defaults up to 32 KiB with string/boolean/null scalars, and workspace postal address up to 8,192 bytes; block HTML rendering, override refresh, and screen-size measurement run strictly post-auth and outside Postgres transactions (one out-of-transaction retry on concurrent change, then retryable 503 DATABASE_CONFLICT); built-in domain senders (configured or workspace builtin_domains), non-canonical/larger HTML, `{{` templates, segments/exclusions/priority, attachments, unsubscribePageUrl, and unknown draft fields pass through uncharged, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
};
const SCHEDULE_CAMPAIGN: Route = Route {
    operation_id: "scheduleCampaign",
    method: "POST",
    path: "/v1/campaigns/{id}/schedule",
    shape: "only with NIGHTMAIL_RS_HOSTED_SENDS=on and NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on (default off; same installation, header, key, draft, transaction-safety, and uncharged pass-through rules as sendCampaign): valid CampaignSchedule JSON without senderId and UTC Z scheduledAt (second or millisecond precision); runs the canonical 202 queued schedule launch path and all 4xx/5xx refusals (including 422 INVALID_SCHEDULE) natively with campaign.run queued immediately and sending.campaignStats scheduled at scheduledAt",
};
const TEST_CAMPAIGN: Route = Route {
    operation_id: "testCampaign",
    method: "POST",
    path: "/v1/campaigns/{id}/test",
    shape: "only with NIGHTMAIL_RS_HOSTED_SENDS=on and NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on (default off; reverse-proxy and owned modes, not NIGHTMAIL_ORIGIN_MODE=reads or shadow; requires MULTI_TENANT, ENABLE_LIVE_SES, PUBLIC_URL, AWS credentials, and canonical link/built-in settings with a link host when PUBLIC_URL is a served domain): ordinary unrestricted bearer API key (domain-restricted, sender-bound, or approval-backed keys and ready BYO connections pass through uncharged), ID 1..=120, no query, at most one valid Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=131,072, valid TestCampaign JSON without senderId; runs natively (202 queued and 4xx refusals) for canonical block HTML drafts where `draft.html` is a string or null, up to 65,536 bytes and 256 `<` delimiters, subject is at most 8,192 bytes when HTML is present, and without `{{` in HTML or subject (plus blank-HTML refusals), including complete block validation, preheader, footer, URL validation, and hosted HTML screening; drafts with non-string/non-null, non-canonical, or larger HTML, subjects over 8,192 bytes alongside HTML, `{{` in HTML or subject alongside HTML, attachments, or a built-in domain sender pass through uncharged, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
};
const SEND_ENDPOINT_VERIFICATION: Route = Route {
    operation_id: "sendEndpointVerification",
    method: "POST",
    path: "/v1/endpoints/{name}/verification",
    shape: "only with NIGHTMAIL_RS_HOSTED_SENDS=on and NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on (default off; reverse-proxy and owned modes, not NIGHTMAIL_ORIGIN_MODE=reads or shadow; requires MULTI_TENANT, ENABLE_LIVE_SES, PUBLIC_URL, AWS credentials, NIGHTMAIL_ROOT_SECRET, and a single shared link host): ordinary unrestricted manage bearer API key (no Idempotency-Key; ready BYO connections, built-in domains, and non-plain workspace/sender display names pass through uncharged), Content-Type application/json (or charset=utf-8), Content-Length 1..=65,536, valid { from?: string }; renders the confirmation notice HTML, precomputes HTML validation and screening outside the transaction, and queues via the mailbox send path (holding unscreened for background screening, matching TypeScript)",
};
const CREATE_INBOUND_THREAD: Route = Route {
    operation_id: "createInboundThread",
    method: "POST",
    path: "/v1/inbound/threads",
    shape: "only with NIGHTMAIL_RS_HOSTED_SENDS=on and NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on (default off; reverse-proxy and owned modes, not NIGHTMAIL_ORIGIN_MODE=reads or shadow; requires MULTI_TENANT, ENABLE_LIVE_SES, PUBLIC_URL, AWS credentials, and unambiguous R6/MX config): ordinary unrestricted manage bearer API key (non-manage, domain-restricted, inbox, sender-bound, or approval-backed keys and ready BYO connections pass through uncharged), no query, at most one valid Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=65,536, strict CreateInbound JSON with text and/or html (native live queued send and screening outside transactions; HTML is parsed strictly after a non-charging auth probe and HTML with non-doctype parser errors, non-empty attachments, built-in domain senders/mailboxes, and mailboxes whose stored display name contains =? pass through uncharged), no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes",
};
const REPLY_TO_INBOUND_THREAD: Route = Route {
    operation_id: "replyToInboundThread",
    method: "POST",
    path: "/v1/inbound/threads/{threadId}/reply",
    shape: "only with NIGHTMAIL_RS_HOSTED_SENDS=on and NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on (default off; same installation, header, and key rules as createInboundThread): threadId 1..=120, no query, at most one valid Idempotency-Key, Content-Type application/json (or charset=utf-8), Content-Length 1..=65,536, strict ReplyInbound JSON with text and/or html (native live queued reply and screening outside transactions; HTML (including the combined `html + quote` markup for `quote=true`) with non-doctype parser errors, non-empty attachments, built-in domain senders/mailboxes, mailboxes whose stored display name contains =?, and quote=true against a parent without text, with HTML, or (when replying with HTML) with text over 32,768 bytes or disallowed control/noncharacter code points in the quoted parent text/sender pass through uncharged)",
};
pub const OWNED: [Route; 9] = [
    GET_EMAIL,
    SEND_EMAIL,
    SEND_EMAIL_BATCH,
    SEND_CAMPAIGN,
    SCHEDULE_CAMPAIGN,
    TEST_CAMPAIGN,
    SEND_ENDPOINT_VERIFICATION,
    CREATE_INBOUND_THREAD,
    REPLY_TO_INBOUND_THREAD,
];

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
    /// Process-local shared state for R4 reads (`getPublicStats` cache and `getContactImport` cap).
    pub(crate) shared: Arc<reads::SharedState>,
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
            shared: Arc::new(reads::SharedState::default()),
        })
    }
}

impl Owned {
    /// What runs once at start, in the background: with sends on, the jit check (admit.rs check_jit). Never awaited by
    /// start-up.
    pub fn start(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<Option<&'static str>>> {
        let owned = self.clone();
        (self.settings.sends || self.settings.hosted_sends.is_enabled())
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
        None if crate::origin::shadow_send(&request).is_some() => shadow_noop(&RequestId::new()),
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
        hand_back: !proxy.has_upstream(),
        peer_hash,
    };
    if crate::origin::shadow_send(&request).is_some() && !owned.settings.hosted_sends.is_shadow() {
        return shadow_noop(&RequestId::new());
    }
    if owned.settings.sends
        && let Some(head) = send_head(&request)
    {
        return send_email(proxy, owned, peer, started, guard, head, request).await;
    }
    if !proxy.reads_only()
        && !proxy.is_shadow()
        && owned.settings.hosted_sends.is_enabled()
        && let Some(head) = send_head(&request)
    {
        return send_hosted(proxy, owned, peer, started, guard, head, request).await;
    }
    if crate::origin::shadow_send(&request).is_some() {
        return shadow_noop(&RequestId::new());
    }
    if !proxy.reads_only()
        && !proxy.is_shadow()
        && owned.settings.hosted_sends.is_on()
        && owned.settings.hosted_sends_extended
        && let Some(head) = send_extended_head(&request, &owned.settings)
    {
        return send_extended(proxy, owned, peer, started, guard, head, request).await;
    }
    // Pure-Postgres R5a/R5b writes run strictly in reverse-proxy mode (never NIGHTMAIL_ORIGIN_MODE=reads).
    if !proxy.reads_only()
        && let Some(head) = write_head(&request, &owned.settings)
    {
        return write_request(proxy, owned, peer, started, guard, head, request).await;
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
            move |owned, _cancelled, _audit| async move {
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
    // grants (api/scripts/grant-origin-reads.ts) cover getEmail and the 69 reads `reads_slot_eligible`
    // names. The 16 reads it defers stay gated to reverse-proxy mode.
    if let Some(target) = public_read_target(&request)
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
            move |owned, _cancelled, _audit| async move {
                reads::execute_public(&owned.db, &owned.settings, &owned.shared, target).await
            },
        )
        .await;
    }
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
            move |owned, cancelled, audit| async move {
                reads::execute(
                    &owned.db,
                    &owned.settings,
                    &owned.shared,
                    &key_hash,
                    target,
                    cancelled,
                    &audit,
                )
                .await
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
    F: FnOnce(Arc<Owned>, oneshot::Receiver<()>, AuditMeta) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = emails::Read> + std::marker::Send + 'static,
{
    let path = request.uri().path();
    let lane = failure_lane(path, request.headers()).or_else(|| {
        ((path == "/v1" || path.starts_with("/v1/")) && crate::origin::key_hash(&request).is_some())
            .then_some(Lane::Auth)
    });
    let verdict = match guard.verdict(owned, lane) {
        Ok(verdict) => verdict,
        Err(refused) => return *refused,
    };
    let request_id = RequestId::new();
    let audit = build_audit_meta(proxy, peer, request.headers(), request_id);
    let (cancel, cancelled) = oneshot::channel();
    // A task of its own: a client that goes away neither takes back the charge nor leaves its request unlogged.
    // Dropping `cancel` on disconnect lets queued import reads leave the wait queue immediately.
    let answer = {
        let (owned, peer_hash) = (owned.clone(), guard.peer_hash.clone());
        async move {
            match run(owned.clone(), cancelled, audit).await {
                emails::Read::Unowned => None,
                emails::Read::Answered(outcome) => {
                    let response = finish(
                        answering,
                        &request_id,
                        started,
                        Some(*outcome),
                        &owned.health,
                    );
                    if let Some(lane) = lane
                        && lane.counts(response.status())
                        && verdict == Verdict::Counted
                    {
                        owned.failures.failed((owned.clock)(), lane, &peer_hash);
                    }
                    Some(response)
                }
            }
        }
    };
    let joined = tokio::spawn(answer).await;
    drop(cancel);
    match joined {
        Ok(Some(response)) => response,
        Ok(None) => pass_through(proxy, owned, peer, guard, request).await,
        Err(_) => finish(answering, &request_id, started, None, &owned.health),
    }
}

/// The per-address guards of a request: whether admission let it in (counted at its start), and the hash of the address
/// the failed-request budget counts. That budget is always checked and charged in the minute read then, never one read
/// before an await (api/src/core/admission.ts guardPublicRequest reads it right before its check).
#[derive(Clone)]
struct Guard {
    admitted: bool,
    hand_back: bool,
    peer_hash: String,
}

impl Guard {
    /// For a request this server answers: hands back 204 unowned on a no-upstream origin hop when
    /// admission refuses (so the edge's own limiter decides), or returns 429 otherwise.
    fn verdict(&self, owned: &Owned, lane: Option<Lane>) -> Result<Verdict, Box<Response>> {
        if !self.admitted {
            if self.hand_back {
                return Err(Box::new(crate::proxy::unowned()));
            }
            return Err(Box::new(refuse(
                "admission",
                "ADMISSION_RATE_LIMITED",
                "Too many requests from this connection. Retry after one minute.",
            )));
        }
        let Some(lane) = lane else {
            return Ok(Verdict::Uncounted);
        };
        let verdict = owned.failures.check((owned.clock)(), lane, &self.peer_hash);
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

/// A request this server does not answer: to TypeScript as it came, its counted failure recorded in its lane.
async fn pass_through(
    proxy: &Proxy,
    owned: &Owned,
    peer: SocketAddr,
    guard: &Guard,
    request: Request,
) -> Response {
    let lane = failure_lane(request.uri().path(), request.headers());
    let counted = lane.is_some_and(|lane| {
        owned
            .failures
            .check((owned.clock)(), lane, &guard.peer_hash)
            != Verdict::Uncounted
    });
    let response = forward(proxy, peer, request).await;
    if let Some(lane) = lane
        && counted
        && lane.counts(response.status())
    {
        owned
            .failures
            .failed((owned.clock)(), lane, &guard.peer_hash);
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
    let verdict = match guard.verdict(owned, Some(Lane::Auth)) {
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

fn shadow_noop(request_id: &RequestId) -> Response {
    let mut response = respond(StatusCode::NO_CONTENT, request_id, String::new());
    response.headers_mut().remove(CONTENT_TYPE);
    response
}

/// POST /v1/emails/send or /v1/emails/batch under `NIGHTMAIL_RS_HOSTED_SENDS=shadow|on`.
/// Strictly separate from `NIGHTMAIL_RS_SENDS=self-hosted-simulated` (`send_email`).
/// Any unowned request shape (including `html` needing unported R7 `readHtml`/`screened-html`)
/// returns `Unowned` uncharged before any admission or mutation. Shadow-tagged requests
/// (`x-nightmail-shadow-send: 1` from an authenticated edge hop) always end in 204 and are never
/// forwarded to an upstream Node server.
#[allow(clippy::too_many_arguments)]
async fn send_hosted(
    proxy: &Proxy,
    owned: &Arc<Owned>,
    peer: SocketAddr,
    started: Instant,
    guard: Guard,
    head: SendHead,
    request: Request,
) -> Response {
    use crate::sends::hosted_direct::{self, HostedSent, SendKind};

    let shadow = crate::origin::shadow_send(&request);
    let is_shadow = shadow.is_some();
    let mode = owned.settings.hosted_sends;
    if mode.is_shadow() && !is_shadow {
        return pass_through(proxy, owned, peer, &guard, request).await;
    }
    if mode.is_on() && is_shadow {
        return shadow_noop(&RequestId::new());
    }
    let has_origin = proxy.has_origin();
    let run_pg_notify = !has_origin || proxy.has_upstream();
    let (parts, body) = request.into_parts();
    let bytes = match read_whole(body, head.length, owned.body_deadline).await {
        Ok(bytes) => bytes,
        Err(rest) => {
            if is_shadow {
                return shadow_noop(&RequestId::new());
            }
            return pass_through(proxy, owned, peer, &guard, Request::from_parts(parts, rest))
                .await;
        }
    };
    let kind = match head.sending {
        Sending::One => SendKind::Single,
        Sending::Many => SendKind::Batch,
    };
    let answers = head.sending.answers();
    let Some(prepared) = hosted_direct::prepare(kind, &bytes, head.idempotency_key.as_deref())
    else {
        if is_shadow {
            return shadow_noop(&RequestId::new());
        }
        tracing::info!(
            code = "HOSTED_SEND_UNOWNED",
            reason = "prepare",
            declined =
                crate::send::declined(&bytes, head.idempotency_key.as_deref(), kind.is_batch()),
            path = head.sending.path(),
            bytes = bytes.len()
        );
        return pass_through(proxy, owned, peer, &guard, buffered(parts, bytes)).await;
    };
    let verdict = if is_shadow {
        None
    } else {
        match guard.verdict(owned, Some(Lane::Auth)) {
            Ok(verdict) => Some(verdict),
            Err(refused) => return *refused,
        }
    };
    let request_id = RequestId::new();
    let answer = {
        let (owned, peer_hash, key_hash) = (owned.clone(), guard.peer_hash.clone(), head.key_hash);
        async move {
            match hosted_direct::execute(
                &owned.db,
                &owned.settings,
                &owned.shared,
                &key_hash,
                prepared,
                request_id,
                shadow,
            )
            .await
            {
                HostedSent::Unowned => None,
                HostedSent::ShadowDone => Some(shadow_noop(&request_id)),
                HostedSent::Answered {
                    outcome,
                    wake_keys,
                    wake_header,
                } => {
                    let unauthorized = matches!(
                        &outcome.result,
                        Err(failure) if failure.status == StatusCode::UNAUTHORIZED
                    );
                    if unauthorized && verdict == Some(Verdict::Counted) {
                        owned
                            .failures
                            .failed((owned.clock)(), Lane::Auth, &peer_hash);
                    }
                    let mut response =
                        finish(answers, &request_id, started, Some(*outcome), &owned.health);
                    if response.status() == StatusCode::ACCEPTED {
                        if has_origin
                            && let Some(raw_wake) = wake_header
                            && let Ok(val) = HeaderValue::from_str(&raw_wake)
                        {
                            response
                                .headers_mut()
                                .insert(crate::sends::DISPATCH_WAKE_HEADER, val);
                        }
                        if run_pg_notify && !wake_keys.is_empty() {
                            tokio::spawn(wake_dispatcher(owned.clone(), wake_keys, request_id));
                        }
                    }
                    Some(response)
                }
            }
        }
    };
    match tokio::spawn(answer).await {
        Ok(Some(response)) => response,
        Ok(None) if is_shadow => shadow_noop(&request_id),
        Ok(None) => pass_through(proxy, owned, peer, &guard, buffered(parts, bytes)).await,
        Err(_) if is_shadow => shadow_noop(&request_id),
        Err(_) => finish(answers, &request_id, started, None, &owned.health),
    }
}

/// Extended hosted-send request head (`POST` to one of the 6 R8b routes, no query, bounded JSON body).
#[derive(Debug, PartialEq)]
struct ExtendedSendHead {
    target: crate::sends::ExtendedTarget,
    key_hash: String,
    idempotency_key: Option<String>,
    length: usize,
}

fn send_extended_head(request: &Request, settings: &config::Owned) -> Option<ExtendedSendHead> {
    if request.method() != Method::POST || request.uri().query().is_some() {
        return None;
    }
    let target = crate::sends::match_extended(request.uri().path())?;
    if !target.supported_by(settings) {
        return None;
    }
    let length = json_body_length(request, target.max_body())?;
    let idempotency_key = if target.supports_idempotency() {
        let mut keys = request.headers().get_all("idempotency-key").iter();
        match (keys.next(), keys.next()) {
            (None, _) => None,
            (Some(key), None) => {
                let text = key.to_str().ok()?;
                Some(writes::valid_idempotency_key(text).then(|| text.to_owned())?)
            }
            (Some(_), Some(_)) => return None,
        }
    } else {
        None
    };
    Some(ExtendedSendHead {
        target,
        key_hash: credential(request)?,
        idempotency_key,
        length,
    })
}

/// Extended hosted-send routes (`sendCampaign`, `scheduleCampaign`, `testCampaign`,
/// `sendEndpointVerification`, `createInboundThread`, `replyToInboundThread`), gated by
/// `NIGHTMAIL_RS_HOSTED_SENDS=on` and `NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on`.
/// Unowned shapes (including HTML requiring unported helpers) pass through uncharged with buffered
/// bytes. Never handles shadow-tagged requests (already dropped to 204 above).
#[allow(clippy::too_many_arguments)]
async fn send_extended(
    proxy: &Proxy,
    owned: &Arc<Owned>,
    peer: SocketAddr,
    started: Instant,
    guard: Guard,
    head: ExtendedSendHead,
    request: Request,
) -> Response {
    use crate::sends::{self, ExtendedSent};

    let has_origin = proxy.has_origin();
    let run_pg_notify = !has_origin || proxy.has_upstream();
    let answering = head.target.answering();
    let (parts, body) = request.into_parts();
    let bytes = match read_whole(body, head.length, owned.body_deadline).await {
        Ok(bytes) => bytes,
        Err(rest) => {
            return pass_through(proxy, owned, peer, &guard, Request::from_parts(parts, rest))
                .await;
        }
    };
    let Some(prepared) = sends::prepare_extended(
        head.target,
        &bytes,
        head.idempotency_key.as_deref(),
        &owned.settings,
    ) else {
        return pass_through(proxy, owned, peer, &guard, buffered(parts, bytes)).await;
    };
    let verdict = match guard.verdict(owned, Some(Lane::Auth)) {
        Ok(verdict) => verdict,
        Err(refused) => return *refused,
    };
    let request_id = RequestId::new();
    let audit = build_audit_meta(proxy, peer, &parts.headers, request_id);
    let path = parts.uri.path().to_owned();
    let answer = {
        let (owned, peer_hash, key_hash) = (owned.clone(), guard.peer_hash.clone(), head.key_hash);
        async move {
            match sends::execute_extended(
                &owned.db,
                &owned.settings,
                &owned.shared,
                &key_hash,
                &path,
                prepared,
                &audit,
            )
            .await
            {
                ExtendedSent::Unowned => None,
                ExtendedSent::Answered {
                    outcome,
                    wake_keys,
                    wake_header,
                    job_wake,
                } => {
                    let unauthorized = matches!(
                        &outcome.result,
                        Err(failure) if failure.status == StatusCode::UNAUTHORIZED
                    );
                    if unauthorized && verdict == Verdict::Counted {
                        owned
                            .failures
                            .failed((owned.clock)(), Lane::Auth, &peer_hash);
                    }
                    let mut response = finish(
                        answering,
                        &request_id,
                        started,
                        Some(*outcome),
                        &owned.health,
                    );
                    if response.status() == StatusCode::ACCEPTED {
                        if has_origin
                            && let Some(raw_wake) = wake_header
                            && let Ok(val) = HeaderValue::from_str(&raw_wake)
                        {
                            response
                                .headers_mut()
                                .insert(crate::sends::DISPATCH_WAKE_HEADER, val);
                        }
                        if has_origin
                            && job_wake > 0
                            && let Ok(val) = HeaderValue::from_str(&job_wake.to_string())
                        {
                            response
                                .headers_mut()
                                .insert(crate::sends::JOB_WAKE_HEADER, val);
                        }
                        if run_pg_notify && !wake_keys.is_empty() {
                            tokio::spawn(wake_dispatcher(owned.clone(), wake_keys, request_id));
                        }
                    }
                    Some(response)
                }
            }
        }
    };
    match tokio::spawn(answer).await {
        Ok(Some(response)) => response,
        Ok(None) => pass_through(proxy, owned, peer, &guard, buffered(parts, bytes)).await,
        Err(_) => finish(
            answering,
            &request_id,
            started,
            Some(Outcome {
                workspace: None,
                timing: started.elapsed(),
                etag: None,
                status: None,
                content_type: None,
                headers: Vec::new(),
                lease: None,
                result: Err(Failure::send_result_unknown()),
            }),
            &owned.health,
        ),
    }
}
/// An owned R5a write route: read any bounded JSON body, parse/validate via `writes::prepare`
/// before admission-failure verdict or DB access, then authenticate and execute in its own task.
/// Unowned bodies and sender/approval-backed keys pass through unchanged with the buffered bytes.
#[allow(clippy::too_many_arguments)]
async fn write_request(
    proxy: &Proxy,
    owned: &Arc<Owned>,
    peer: SocketAddr,
    started: Instant,
    guard: Guard,
    head: WriteHead,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match head.length {
        Some(length) => match read_whole(body, length, owned.body_deadline).await {
            Ok(bytes) => bytes,
            Err(rest) => {
                return pass_through(proxy, owned, peer, &guard, Request::from_parts(parts, rest))
                    .await;
            }
        },
        None => Bytes::new(),
    };
    let answering = head.target.answering();
    let Some(prepared) = writes::prepare(
        head.target,
        &bytes,
        head.idempotency_key.as_deref(),
        head.if_match.as_deref(),
        &head.host,
        &owned.settings,
    ) else {
        return pass_through(proxy, owned, peer, &guard, buffered(parts, bytes)).await;
    };
    let lane = if head.key_hash.is_some() {
        Some(Lane::Auth)
    } else {
        failure_lane(parts.uri.path(), &parts.headers)
    };
    let verdict = match guard.verdict(owned, lane) {
        Ok(verdict) => verdict,
        Err(refused) => return *refused,
    };
    let request_id = RequestId::new();
    let audit = build_audit_meta(proxy, peer, &parts.headers, request_id);
    let path = parts.uri.path().to_owned();
    let answer = {
        let (owned, peer_hash, key_hash) = (owned.clone(), guard.peer_hash.clone(), head.key_hash);
        async move {
            match writes::execute(
                &owned.db,
                &owned.settings,
                &owned.shared,
                key_hash.as_deref(),
                &path,
                prepared,
                audit,
            )
            .await
            {
                emails::Read::Unowned => None,
                emails::Read::Answered(outcome) => {
                    let response = finish(
                        answering,
                        &request_id,
                        started,
                        Some(*outcome),
                        &owned.health,
                    );
                    if let Some(lane) = lane
                        && lane.counts(response.status())
                        && verdict == Verdict::Counted
                    {
                        owned.failures.failed((owned.clock)(), lane, &peer_hash);
                    }
                    Some(response)
                }
            }
        }
    };
    match tokio::spawn(answer).await {
        Ok(Some(response)) => response,
        Ok(None) => pass_through(proxy, owned, peer, &guard, buffered(parts, bytes)).await,
        Err(_) => finish(answering, &request_id, started, None, &owned.health),
    }
}

fn build_audit_meta(
    proxy: &Proxy,
    peer: SocketAddr,
    headers: &axum::http::HeaderMap,
    request_id: RequestId,
) -> AuditMeta {
    let peer_key = admission_peer(peer);
    let client_ip = if proxy.has_origin() {
        peer.ip().to_string()
    } else {
        peer_key.clone()
    };
    let ua_raw = joined_header(headers, USER_AGENT);
    AuditMeta {
        request_id,
        ip_network: writes::ip_network(&client_ip),
        user_agent: ua_raw.as_deref().and_then(writes::user_agent_family),
        peer_key,
    }
}

fn joined_header(headers: &axum::http::HeaderMap, name: axum::http::HeaderName) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?.to_str().ok()?;
    let Some(second) = values.next() else {
        return Some(first.to_owned());
    };
    let mut out = String::from(first);
    out.push_str(", ");
    out.push_str(second.to_str().ok()?);
    for value in values {
        out.push_str(", ");
        out.push_str(value.to_str().ok()?);
    }
    Some(out)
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
        owned
            .failures
            .failed((owned.clock)(), Lane::Auth, &guard.peer_hash);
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

/// `api/src/core/read-bounds.ts streamTextPartsResponse` chunk size and
/// `api/src/core/isolate-memory.ts` `streamIdleMs` / `streamMaxMs`.
const LEASED_CHUNK_BYTES: usize = 64 * 1024;
const LEASED_STREAM_IDLE: Duration = Duration::from_secs(6);
const LEASED_STREAM_MAX: Duration = Duration::from_secs(60);

/// Streams a response body in 64 KiB chunks while keeping its `ImportGuard` alive until the body
/// finishes draining or is dropped (disconnect or `server.rs` write-stall), enforcing the idle and
/// hard stream deadlines from `api/src/audience/imports.ts importStream`.
struct LeasedBody {
    remaining: Bytes,
    idle_deadline: Instant,
    hard_deadline: Instant,
    _lease: reads::ImportGuard,
}

impl LeasedBody {
    fn new(remaining: Bytes, lease: reads::ImportGuard) -> Self {
        let now = Instant::now();
        Self {
            remaining,
            idle_deadline: now + LEASED_STREAM_IDLE,
            hard_deadline: now + LEASED_STREAM_MAX,
            _lease: lease,
        }
    }
}

impl HttpBody for LeasedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.remaining.is_empty() {
            return Poll::Ready(None);
        }
        let now = Instant::now();
        if now >= self.hard_deadline || now >= self.idle_deadline {
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Stream response read timed out.",
            ))));
        }
        let take = self.remaining.len().min(LEASED_CHUNK_BYTES);
        let chunk = self.remaining.split_to(take);
        self.idle_deadline = (now + LEASED_STREAM_IDLE).min(self.hard_deadline);
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.remaining.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(u64::try_from(self.remaining.len()).unwrap_or(u64::MAX))
    }
}

/// The response, its line and its count; without an outcome the request's task died.
fn finish(
    answering: &Answering,
    request_id: &RequestId,
    started: Instant,
    outcome: Option<Outcome>,
    health: &Counters,
) -> Response {
    let (workspace, timing, etag, status_override, content_type, headers, lease, result) =
        match outcome {
            Some(outcome) => (
                outcome.workspace,
                Some(outcome.timing),
                outcome.etag,
                outcome.status,
                outcome.content_type,
                outcome.headers,
                outcome.lease,
                outcome.result,
            ),
            None => (
                None,
                None,
                None,
                None,
                None,
                Vec::new(),
                None,
                Err(Failure::internal()),
            ),
        };
    let (mut response, failure) = match result {
        Ok(body) => {
            let (status, synthetic) = match status_override {
                Some((code, reason)) => (code, reason.map(|r| Failure::known(code, r, ""))),
                None => (answering.success, None),
            };
            let mut res = match lease {
                Some(lease) => respond_body(
                    status,
                    request_id,
                    Body::new(LeasedBody::new(Bytes::from(body), lease)),
                ),
                None => respond(status, request_id, body),
            };
            if let Some(ct) = content_type {
                res.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static(ct));
            }
            if let Some(tag) = etag
                .as_deref()
                .and_then(|tag| HeaderValue::from_str(tag).ok())
            {
                res.headers_mut().insert(ETAG, tag);
            }
            (res, synthetic)
        }
        Err(failure) => {
            drop(lease);
            let res = failure.response(request_id);
            (res, Some(failure))
        }
    };
    let map = response.headers_mut();
    for (name, value) in headers {
        if name == LINK {
            map.append(name, value);
        } else {
            map.insert(name, value);
        }
    }
    let workspace = workspace.as_deref();
    if let (Some(_), Some(took)) = (workspace, timing) {
        add_timing(&mut response, answering.timing, took);
    }
    let line = RequestLine {
        request_id,
        route: answering.route,
        method: answering.method,
        status: response.status().as_u16(),
        took: started.elapsed(),
        failure: failure.as_ref(),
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

fn public_read_target(request: &Request) -> Option<reads::PublicTarget> {
    if request.method() != Method::GET || !bodiless(request) {
        return None;
    }
    let host = plain_head(request)?;
    let mut accepts = request.headers().get_all(ACCEPT).iter();
    let accept = match (accepts.next(), accepts.next()) {
        (None, _) => None,
        (Some(val), None) => Some(val.to_str().ok()?),
        (Some(_), Some(_)) => return None,
    };
    let uri = request.uri();
    let mut target = reads::match_public_route(uri.path(), uri.query(), host, accept)?;
    if let reads::PublicTarget::CompleteDomainDnsSetup {
        cookie,
        has_authorization,
        ..
    } = &mut target
    {
        let mut cookies = Vec::new();
        for value in request.headers().get_all(COOKIE) {
            cookies.push(value.to_str().ok()?);
        }
        if crate::origin::key_hash(request).is_some() {
            return None;
        }
        if !cookies.is_empty() {
            *cookie = Some(cookies.join("; "));
        }
        *has_authorization = request.headers().contains_key(AUTHORIZATION);
    }
    Some(target)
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

/// Validates an HTTP/1.1 origin-form request head (one plain Host, no hop-by-hop framing or
/// environment header, head of at most 15,000 bytes) and returns the raw `Host` header value.
fn plain_head(request: &Request) -> Option<&str> {
    let (uri, headers) = (request.uri(), request.headers());
    if request.version() != Version::HTTP_11 || uri.scheme().is_some() || uri.authority().is_some()
    {
        return None;
    }
    let host = str::from_utf8(only(request, HOST)?).ok()?;
    if !plain_host(host) {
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
    Some(host)
}

/// The hash of the bearer key of a request whose head this server may answer.
fn credential(request: &Request) -> Option<String> {
    let _host = plain_head(request)?;
    if let Some(hash) = crate::origin::key_hash(request) {
        return request
            .headers()
            .get(AUTHORIZATION)
            .is_none()
            .then(|| hash.to_owned());
    }
    Some(digest(bearer_key(only(request, AUTHORIZATION)?)?))
}

/// An owned R5a/R5b write's head: its matched target, optional bearer key hash (`None` for public
/// `/v1/agent/{setup,device,device/token}`), optional `Idempotency-Key` / `If-Match`, and exact
/// `Content-Length` when a JSON body is carried.
#[derive(Debug, PartialEq)]
struct WriteHead {
    target: writes::Target,
    host: String,
    key_hash: Option<String>,
    idempotency_key: Option<String>,
    if_match: Option<String>,
    length: Option<usize>,
}

fn form_body_length(request: &Request) -> Option<usize> {
    let content_type = only(request, CONTENT_TYPE)?;
    let valid = content_type.eq_ignore_ascii_case(b"application/x-www-form-urlencoded")
        || content_type.eq_ignore_ascii_case(b"application/x-www-form-urlencoded; charset=utf-8");
    if !valid {
        return None;
    }
    let raw_len = only(request, CONTENT_LENGTH)?;
    if raw_len == b"0" {
        return Some(0);
    }
    let digits = raw_len.iter().all(u8::is_ascii_digit) && !raw_len.starts_with(b"0");
    let length: usize = str::from_utf8(raw_len)
        .ok()
        .filter(|_| digits)?
        .parse()
        .ok()?;
    (length <= writes::MAX_BODY).then_some(length)
}

fn json_body_length(request: &Request, max_bytes: usize) -> Option<usize> {
    let content_type = only(request, CONTENT_TYPE)?;
    if !content_type.eq_ignore_ascii_case(b"application/json")
        && !content_type.eq_ignore_ascii_case(b"application/json; charset=utf-8")
    {
        return None;
    }
    let raw_len = only(request, CONTENT_LENGTH)?;
    let digits = raw_len.iter().all(u8::is_ascii_digit) && !raw_len.starts_with(b"0");
    let length: usize = str::from_utf8(raw_len)
        .ok()
        .filter(|_| digits)?
        .parse()
        .ok()?;
    (length <= max_bytes).then_some(length)
}

fn sns_body_length(request: &Request, max_bytes: usize) -> Option<usize> {
    let content_type = only(request, CONTENT_TYPE)?;
    let mut parts = content_type.split(|&b| b == b';');
    let media = parts.next()?.trim_ascii();
    if !media.eq_ignore_ascii_case(b"application/json")
        && !media.eq_ignore_ascii_case(b"text/plain")
    {
        return None;
    }
    if let Some(param) = parts.next() {
        let param = param.trim_ascii();
        if !param.eq_ignore_ascii_case(b"charset=utf-8") || parts.next().is_some() {
            return None;
        }
    }
    let raw_len = only(request, CONTENT_LENGTH)?;
    let digits = raw_len.iter().all(u8::is_ascii_digit) && !raw_len.starts_with(b"0");
    let length: usize = str::from_utf8(raw_len)
        .ok()
        .filter(|_| digits)?
        .parse()
        .ok()?;
    (length <= max_bytes).then_some(length)
}

fn write_head(request: &Request, settings: &config::Owned) -> Option<WriteHead> {
    let method = request.method();
    if method == Method::GET || method == Method::HEAD || method == Method::OPTIONS {
        return None;
    }
    let uri = request.uri();
    let target = writes::match_route(method, uri.path(), uri.query())?;
    if !target.supported_by(settings) {
        return None;
    }
    let length = match target.body_mode() {
        BodyMode::None => {
            if !bodiless(request) {
                return None;
            }
            None
        }
        BodyMode::Json => Some(json_body_length(request, target.max_body())?),
        BodyMode::OptionalJson => {
            if !request.headers().contains_key(CONTENT_TYPE) && bodiless(request) {
                None
            } else {
                Some(json_body_length(request, target.max_body())?)
            }
        }
        BodyMode::OptionalForm => {
            if !request.headers().contains_key(CONTENT_TYPE) && bodiless(request) {
                None
            } else {
                let len = form_body_length(request)?;
                (len > 0).then_some(len)
            }
        }
        BodyMode::SnsJson => Some(sns_body_length(request, target.max_body())?),
    };
    let idempotency_key = if target.supports_idempotency() {
        let mut keys = request.headers().get_all("idempotency-key").iter();
        match (keys.next(), keys.next()) {
            (None, _) => None,
            (Some(key), None) => {
                let text = key.to_str().ok()?;
                Some(writes::valid_idempotency_key(text).then(|| text.to_owned())?)
            }
            (Some(_), Some(_)) => return None,
        }
    } else {
        None
    };
    let if_match = if target.accepts_if_match() {
        let mut tags = request.headers().get_all(IF_MATCH).iter();
        match (tags.next(), tags.next()) {
            (None, _) if target.requires_if_match() => return None,
            (None, _) => None,
            (Some(tag), None) => {
                let text = tag.to_str().ok()?;
                (text.len() <= 32).then(|| text.to_owned())?.into()
            }
            (Some(_), Some(_)) => return None,
        }
    } else {
        None
    };
    let raw_host = plain_head(request)?;
    let host = raw_host
        .split_once(':')
        .map_or(raw_host, |(h, _)| h)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let key_hash = if target.is_public() {
        if request.headers().contains_key(AUTHORIZATION)
            || request.headers().contains_key(COOKIE)
            || crate::origin::key_hash(request).is_some()
        {
            return None;
        }
        None
    } else {
        Some(credential(request)?)
    };
    Some(WriteHead {
        target,
        host,
        key_hash,
        idempotency_key,
        if_match,
        length,
    })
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
        let owned = OWNED
            .iter()
            .chain(&reads::ROUTES)
            .chain(&writes::ROUTES)
            .find(|route| {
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
    let write_count = writes::ROUTES.len();
    let send_count = owned_count - read_count - write_count;
    let ts_count = ops.len() - owned_count;
    let total = ops.len();
    let reads_slot = reads::ROUTES
        .iter()
        .filter(|route| {
            route
                .shape
                .starts_with("reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads")
        })
        .count();
    format!(
        "{LEDGER_HEAD}Coverage: {owned_count}/{total} public OpenAPI operations registered in Rust on their stated request shapes ({read_count}/110 GET reads: 1 existing `getEmail` + {} R1–R7 reads [18 R1 + 21 R2 + 27 R3 + 19 R4 + 8 R5c + 4 R5d + 6 R6a + 4 R6b + 2 R7], of which {} — `getEmail` and {} R1–R4 reads whose columns `api/scripts/grant-origin-reads.ts` grants — are enabled in `NIGHTMAIL_ORIGIN_MODE=reads`; {write_count} R5a–R7b writes behind `!proxy.reads_only()` [35 R5a + 36 R5b + 27 R5c + 16 R5d + 16 R6a + 6 R6b + 5 R7/R7b: 3 rules_r7 + 1 email_preview_r7 + 1 email_check_r7b]; {send_count} POST sends [2 R8a direct/batch behind `NIGHTMAIL_RS_SENDS=self-hosted-simulated` or `NIGHTMAIL_RS_HOSTED_SENDS=shadow`/`on` + 6 R8b extended hosted sends (4 native with HTML screening, 2 refusal-only) behind `NIGHTMAIL_RS_HOSTED_SENDS=on` and `NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on`, all default off]). {ts_count}/{total} remain solely on TypeScript.\n\n| Operation | Method | Path | Owner |\n| --- | --- | --- | --- |\n{rows}",
        reads::ROUTES.len(),
        reads_slot + 1,
        reads_slot,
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
  request passes through; on the 109 R1–R7 read routes (`reads/`) both approval-backed and child-sender keys (plus
  R5c–R7 rows failing their gated ownership predicate) are left uncharged, untouched and unread and pass through (or
  answer 204 `x-nightmail-origin-unowned: 1` in `reads`/`owned` mode); `nm_mbx_` inbox keys also pass through on
  inbound/inbox routes without touching the database.
  On the 141 R5a–R7b write routes (`writes/`), the same ordinary-key rule applies whenever
  `!proxy.reads_only()` (plus 6 unauthenticated routes: `/v1/agent/{setup,device,device/token}`,
  `POST /unsubscribe/{token}`, and AWS-signed `POST /v1/events/{cloudformation,ses}`, requiring no
  `Authorization`, `Cookie`, or `x-nightmail-key-hash` header): bodies
  outside the stated canonical shape (or exceeding 65,536 bytes, 524,288 bytes for SNS envelopes, sandbox inbox
  simulation and rule check/save, 1,048,576 bytes for rule dry-run tests, 2,097,152 bytes for email preview and check,
  or 12,582,912 bytes for attachment and template-asset JSON uploads, or carrying non-safe JSON numbers
  under `Idempotency-Key`) pass through with the buffered bytes
  untouched before touching the database; sender-bound, approval-backed, and R5c–R7 gated-out keys (and unconfigured
  external-I/O routes) pass through uncharged and untouched.
  Never on an error, a timeout or a lost connection, which are answered here.
- `server-timing` is `admit-db` alone, where the general path has `budget-db, admit-db`: one statement does both.
- `warnings` come from the typo and role rules and the built-in 60-domain disposable list, which is what a TypeScript
  process answers before it has loaded the large hygiene lists.
- The statement's lock waits end after 5 seconds with 503 DATABASE_UNAVAILABLE, where TypeScript waits for as long as
  the lock is held.

Behind `NIGHTMAIL_RS_HOSTED_SENDS=shadow` or `on` (default off; mutually exclusive with
`NIGHTMAIL_RS_SENDS`), `sendEmail` and `sendEmailBatch` run the live hosted screened accept path
(`sends/`) for plain-text and HTML transactional messages without calling AWS SESv2 synchronously on accept.
HTML is validated and screened strictly after API-key authentication (HTML with non-doctype parser errors passes
through uncharged after a non-charging auth probe). Ready BYO connections, built-in domains, and sender-bound or
approval-backed keys pass through uncharged; `shadow` handles only authenticated edge shadow copies read-only
(always returning 204, never forwarding upstream).

Behind `NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on` (default off; requires `NIGHTMAIL_RS_HOSTED_SENDS=on`,
never active in `reads` or `shadow` origin modes), the remaining 6 public POST send operations are registered:
- `createInboundThread` and `replyToInboundThread` run the live hosted send and screening path natively for text and
  HTML bodies, with HTML validation/screening and classifier calls executed outside Postgres transactions (HTML with
  non-doctype parser errors, attachments, built-in domains, and mailboxes whose stored display name contains `=?`
  pass through uncharged).
- `sendEndpointVerification` runs natively for eligible forward endpoints on the shared link host, rendering the
  confirmation notice HTML and precomputing HTML validation and screening outside the transaction before queueing.
- `testCampaign` runs natively for canonical block HTML drafts (`draft.html` string or null, up to 65,536 bytes and
  256 `<` delimiters, subject at most 8,192 bytes when HTML is present, without `{{` in HTML or subject alongside
  HTML) as well as blank-HTML refusals; non-string/non-null or non-canonical/larger HTML, subjects over 8,192 bytes
  alongside HTML, drafts with `{{` in HTML or subject alongside HTML, attachments, and built-in domains pass through
  uncharged.
- `sendCampaign` and `scheduleCampaign` run both blank-HTML refusals and the canonical 202 launch/schedule
  success path natively (with block HTML rendering, runtime override refresh, and screen-size measurement executed
  strictly post-auth and outside Postgres transactions; sync audience snapshot for lists up to 5,000 members and
  bounded estimate/deferred capture for larger unsegmented lists; untuned send readiness with `NIGHTMAIL_RAMP`
  unset; non-canonical/larger HTML, `{{` placeholders, segments/exclusions/priority, attachments,
  `unsubscribePageUrl`, built-in domain senders, sender-bound/approval-backed keys, ready BYO connections, and
  idempotency replays/in-flight duplicates pass through uncharged).

Remaining public operations solely on TypeScript: 0 of 110 public GETs and 0 of 259 public OpenAPI operations (100% registered in Rust on their stated request shapes).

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
        for route in OWNED.iter().chain(&reads::ROUTES).chain(&writes::ROUTES) {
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
            webhook_keys: None,
            link_host: None,
            link_warmup: None,
            link_hosts: None,
            r4_config_ambiguous: false,
            previous_public_hosts: Vec::new(),
            builtin_domain: None,
            builtin_scope: "anyone",
            default_ses_region: Some("us-east-1".into()),
            hygiene_dns_enabled: Some(false),
            stripe: None,
            aws_credentials: None,
            platform_aws_account: None,
            claim_fence: false,
            s3: None,
            mail_bucket: None,
            mail_store_r2: false,
            doh_url: None,
            doh_fallback_url: None,
            mx_inbound_region: None,
            receiving_mx_host: None,
            outbound_webhooks: false,
            public_image_import: false,
            sns_ingress: false,
            byo_v2: Some(false),
            r6_config_ambiguous: false,
            r6_mx_config_ambiguous: false,
            hosted_sends: config::HostedSendMode::Off,
            hosted_send: None,
            browser_cdp_url: None,
            jevf: None,
            screen_message_limit_bytes: 64 * 1024,
            screen_campaign_limit_bytes: 128 * 1024,
            r7_config_ambiguous: false,
            hosted_sends_extended: false,
            dispatch_mode: config::DispatchMode::Off,
            dispatch: None,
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
            shared: Arc::new(reads::SharedState::default()),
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
            let answer = exchange(server.address, &get("/v1/settings/ses")).await;
            assert!(answer.ends_with("upstream"));
            let bare = "GET /v1/settings/ses HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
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
            exchange(server.address, &get("/v1/settings/ses"))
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
    async fn admission_refusal_hands_back_204_unowned_without_upstream() {
        let server = server(vec![]).await;
        let refused = Guard {
            admitted: false,
            hand_back: true,
            peer_hash: String::from("h"),
        }
        .verdict(&server.owned, Some(Lane::Auth))
        .expect_err("hand-back refusal returns response");
        assert_eq!(refused.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            refused
                .headers()
                .get("x-nightmail-origin-unowned")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        assert!(refused.headers().get("x-request-id").is_none());
        let direct = Guard {
            admitted: false,
            hand_back: false,
            peer_hash: String::from("h"),
        }
        .verdict(&server.owned, Some(Lane::Auth))
        .expect_err("upstream mode returns 429");
        assert_eq!(direct.status(), StatusCode::TOO_MANY_REQUESTS);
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
        // Every granted read reaches the slot (unowned here: this test has no database); the 16
        // deferred reads and every write are refused before routing.
        let mut allowed = 0;
        for (operation_id, path, query) in reads::READ_SAMPLES {
            let target = query.map_or(path.to_owned(), |query| format!("{path}?{query}"));
            let req = format!(
                "GET {target} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nx-nightmail-origin-token: {token}\r\nx-nightmail-client-ip: 198.51.100.1\r\nx-nightmail-origin-live: true\r\n\r\n"
            );
            let answer = exchange(address, &req).await;
            let (head, _) = answer.split_once("\r\n\r\n").unwrap();
            if reads::READS_SLOT_DEFERRED.contains(&operation_id) {
                assert_eq!(&head[9..12], "403", "{operation_id}: {head}");
                assert!(
                    values(head, "x-request-id").is_empty(),
                    "{operation_id}: {head}"
                );
            } else {
                assert_eq!(&head[9..12], "204", "{operation_id}: {head}");
                assert_eq!(values(head, "x-nightmail-origin-unowned"), ["1"]);
                allowed += 1;
            }
        }
        assert_eq!(allowed, 69);
        for blocked in [
            "/v1/emails?region=us-east-1",
            "/v1/emails?limit=0",
            "/v1/public/stats?x=1",
            "/v1/inboxes/mbx_1/changes",
            "/v1/emails/send",
            "/v1/unknown",
        ] {
            let req = format!(
                "GET {blocked} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nx-nightmail-origin-token: {token}\r\nx-nightmail-client-ip: 198.51.100.1\r\nx-nightmail-origin-live: true\r\n\r\n"
            );
            let answer = exchange(address, &req).await;
            let (head, _) = answer.split_once("\r\n\r\n").unwrap();
            assert_eq!(&head[9..12], "403", "{blocked}: {head}");
            assert!(values(head, "x-request-id").is_empty(), "{blocked}: {head}");
        }
        // No write (35 R5a + 36 R5b + 27 R5c + 16 R5d + 16 R6a + 6 R6b + 5 R7/R7b + 2 sends + 6 extended sends) ever executes in NIGHTMAIL_ORIGIN_MODE=reads.
        let writes: Vec<_> = OWNED
            .iter()
            .chain(&crate::writes::ROUTES)
            .filter(|route| route.method != "GET")
            .collect();
        assert_eq!(writes.len(), 149);
        for route in writes {
            let path = route
                .path
                .split('/')
                .map(|segment| {
                    if segment.starts_with('{') {
                        "x_1"
                    } else {
                        segment
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            let req = format!(
                "{} {path} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nx-nightmail-origin-token: {token}\r\nx-nightmail-client-ip: 198.51.100.1\r\nx-nightmail-origin-live: true\r\n\r\n",
                route.method
            );
            let answer = exchange(address, &req).await;
            let (head, _) = answer.split_once("\r\n\r\n").unwrap();
            assert_eq!(&head[9..12], "403", "{} {path}: {head}", route.operation_id);
            assert!(values(head, "x-request-id").is_empty(), "{head}");
        }
    }

    #[tokio::test]
    async fn unsubscribe_and_public_stats_use_their_own_failure_lanes() {
        let token = format!("u_{}", "a".repeat(64));
        let unsub_path = format!("/unsubscribe/{token}");
        let peer = digest("127.0.0.1");
        let stats_row = row(vec![vec![(
            "stats",
            Type::TEXT,
            text(r#"{"available":false}"#),
        )]]);
        let unsub_ok = row(vec![vec![
            ("page_url", Type::TEXT, None),
            ("topic_id", Type::TEXT, None),
            ("served", Type::BOOL, Some(vec![1])),
            ("consent", Type::TEXT, text("subscribed")),
            ("topics", Type::JSONB, jsonb("[]")),
        ]]);
        // 1) Auth lane at 40 does NOT block bare getPublicStats, non-session cookie getPublicStats,
        //    or unsubscribeByLink (even with Authorization), but DOES block credentialed getPublicStats.
        // 2) unsubscribeByLink 200 and 503 do NOT count; HTML 404, JSON 404 and relayed /unsubscribe/u_short
        //    and /v1/forwarding/x 4xx DO count in Lane::Unsubscribe, refusing the 41st with 429 without DB.
        let mut replies = vec![stats_row, unsub_ok, Reply::Error("57014", "timeout")];
        for _ in 0..38 {
            replies.push(nothing());
        }
        let mut server = server(replies).await;
        for _ in 0..40 {
            server.owned.failures.failed(7, Lane::Auth, &peer);
        }

        let bare_stats =
            "GET /v1/public/stats HTTP/1.1\r\nHost: mail.example\r\nConnection: close\r\n\r\n";
        let answer = exchange(server.address, bare_stats).await;
        let (status, _, body) = read(&answer);
        assert_eq!(status, 200, "{body}");
        server.statements.recv().await.unwrap();

        let other_cookie = "GET /v1/public/stats HTTP/1.1\r\nHost: mail.example\r\nCookie: theme=dark\r\nConnection: close\r\n\r\n";
        let answer = exchange(server.address, other_cookie).await;
        let (status, _, body) = read(&answer);
        assert_eq!(status, 200, "{body}");

        for cred_header in [
            format!("Authorization: Bearer {KEY}"),
            "Cookie: nightmail.session_token=abc".to_owned(),
        ] {
            let req = format!(
                "GET /v1/public/stats HTTP/1.1\r\nHost: mail.example\r\n{cred_header}\r\nConnection: close\r\n\r\n"
            );
            let answer = exchange(server.address, &req).await;
            let (status, head, body) = read(&answer);
            assert_eq!(status, 429, "{cred_header}: {body}");
            assert!(body.contains("\"PUBLIC_RATE_LIMITED\""), "{body}");
            assert_eq!(values(head, "retry-after"), ["60"]);
        }

        fn raw_response(answer: &str) -> (u16, &str, &str) {
            let (head, body) = answer.split_once("\r\n\r\n").unwrap();
            (head[9..12].parse::<u16>().unwrap(), head, body)
        }
        // Unsubscribe 200 (even carrying Authorization) and 503 leave the unsubscribe lane at 0.
        let unsub_with_auth = format!(
            "GET {unsub_path} HTTP/1.1\r\nHost: mail.example\r\nAuthorization: Bearer {KEY}\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
        );
        let answer = exchange(server.address, &unsub_with_auth).await;
        let (status, _, body) = raw_response(&answer);
        assert_eq!(status, 200, "{body}");
        server.statements.recv().await.unwrap();

        let unsub_json =
            format!("GET {unsub_path} HTTP/1.1\r\nHost: mail.example\r\nConnection: close\r\n\r\n");
        let answer = exchange(server.address, &unsub_json).await;
        let (status, _, body) = read(&answer);
        assert_eq!(status, 503, "{body}");
        server.statements.recv().await.unwrap();
        assert_eq!(server.owned.failures.count_in(Lane::Unsubscribe, &peer), 0);

        // 19 HTML 404s + 19 JSON 404s answered natively + 2 pass-through 4xx = 40.
        let unsub_html = format!(
            "GET {unsub_path} HTTP/1.1\r\nHost: mail.example\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
        );
        for i in 0..38 {
            let req = if i % 2 == 0 { &unsub_html } else { &unsub_json };
            let answer = exchange(server.address, req).await;
            let (status, _, body) = raw_response(&answer);
            assert_eq!(status, 404, "{i}: {body}");
            server.statements.recv().await.unwrap();
        }
        assert_eq!(server.owned.failures.count_in(Lane::Unsubscribe, &peer), 38);
        for relayed in [
            "GET /unsubscribe/u_short HTTP/1.1\r\nHost: mail.example\r\nConnection: close\r\n\r\n",
            "GET /v1/forwarding/tok HTTP/1.1\r\nHost: mail.example\r\nConnection: close\r\n\r\n",
        ] {
            assert!(
                exchange(server.address, relayed)
                    .await
                    .ends_with("upstream")
            );
            server.upstream.recv().await.unwrap();
        }
        assert_eq!(server.owned.failures.count_in(Lane::Unsubscribe, &peer), 40);

        // 41st unsubscribe is refused with 429 PUBLIC_RATE_LIMITED without hitting the database.
        let answer = exchange(server.address, &unsub_html).await;
        let (status, head, body) = read(&answer);
        assert_eq!(status, 429, "{body}");
        assert!(body.contains("\"PUBLIC_RATE_LIMITED\""), "{body}");
        assert_eq!(values(head, "retry-after"), ["60"]);
        assert!(server.statements.try_recv().is_err(), "no DB query on 429");

        // Conversely, 40 unsubscribe failures alone do NOT block getEmail (auth lane).
        let mut s2 = server_with_unsub_full().await;
        let answer = exchange(s2.address, &get_email()).await;
        let (status, _, body) = read(&answer);
        assert_eq!(status, 401, "{body}");
        s2.statements.recv().await.unwrap();
    }

    async fn server_with_unsub_full() -> Server {
        let s = server(vec![nothing()]).await;
        let peer = digest("127.0.0.1");
        for _ in 0..40 {
            s.owned.failures.failed(7, Lane::Unsubscribe, &peer);
        }
        s
    }

    #[tokio::test]
    async fn contact_import_reserves_after_auth_by_workspace_and_holds_through_body() {
        let peer = digest("127.0.0.1");
        let meta = r#"{"id":"imp_1","workspaceId":"ws_1","listId":null,"status":"preview","imported":0,"createdAt":"2026-12-18 12:00:00+00","updatedAt":"2026-12-18 12:00:00+00","rowsRetained":true,"errorsRetained":true,"riskSummary":{"invalid":0,"disposable":0,"typo_domain":0,"role":0,"dead":0,"no_mail_domain":0}}"#;
        let import_row = row(vec![vec![
            ("meta", Type::JSONB, jsonb(meta)),
            ("rows_text", Type::TEXT, text("[]")),
            ("errors_text", Type::TEXT, text("[]")),
        ]]);
        let mut restricted = key_cells("[\"manage\"]", None);
        restricted[3].2 = jsonb("[\"example.com\"]");
        let mut sender = key_cells("[\"manage\"]", None);
        sender[11].2 = None;
        sender[12].2 = text("snd_1");
        let mut server = server(vec![
            // 1) Invalid key -> 401, no import query, counts in auth lane.
            nothing(),
            // 2) Domain-restricted key -> 403, no import query, never acquires lease.
            row(vec![restricted]),
            // 3) Sender-bound key -> passes through uncharged without touching the import lease.
            row(vec![sender]),
            // 4) Valid key (ws_1) when ws_1's 8-waiter queue is full -> 429 IMPORT_CONCURRENCY_LIMIT.
            row(vec![key_cells("[\"read\"]", None)]),
            // 5) Valid key (ws_1) while ws_1 already holds a lease -> queues until released, then runs payload query.
            row(vec![key_cells("[\"read\"]", None)]),
            import_row,
            // 6) Valid key (ws_1) whose client disconnects while queued -> leaves queue immediately.
            row(vec![key_cells("[\"read\"]", None)]),
        ])
        .await;

        let req = get("/v1/contact-imports/imp_1");
        // Hold ws_1's 24 MiB lease AND ws_2's 24 MiB lease and fill ws_1's 8-waiter queue:
        // junk 401 and forbidden 403 must still get 401/403, not 429/503.
        let (_c1, r1) = oneshot::channel();
        let g1 = server
            .owned
            .shared
            .acquire_import_read("ws_1", r1)
            .await
            .unwrap();
        let (_c2, r2) = oneshot::channel();
        let g2 = server
            .owned
            .shared
            .acquire_import_read("ws_2", r2)
            .await
            .unwrap();
        let mut waiter_cancels = Vec::new();
        let mut waiter_tasks = Vec::new();
        for _ in 0..8 {
            let (tx, rx) = oneshot::channel();
            waiter_cancels.push(tx);
            let shared = server.owned.shared.clone();
            waiter_tasks.push(tokio::spawn(async move {
                shared.acquire_import_read("ws_1", rx).await
            }));
        }
        while server.owned.shared.import_usage("ws_1").2 < 8 {
            tokio::task::yield_now().await;
        }

        let answer = exchange(server.address, &req).await;
        let (status, _, body) = read(&answer);
        assert_eq!(status, 401, "{body}");
        assert_eq!(server.owned.failures.count(&peer), 1);
        sent_as(
            &reads::workspace_identity::READ_AUTH_ONLY,
            &server.statements.recv().await.unwrap(),
        );
        assert!(server.statements.try_recv().is_err());

        let answer = exchange(server.address, &req).await;
        let (status, _, body) = read(&answer);
        assert_eq!(status, 403, "{body}");
        sent_as(
            &reads::workspace_identity::READ_AUTH_ONLY,
            &server.statements.recv().await.unwrap(),
        );
        assert!(server.statements.try_recv().is_err());

        assert!(exchange(server.address, &req).await.ends_with("upstream"));
        sent_as(
            &reads::workspace_identity::READ_AUTH_ONLY,
            &server.statements.recv().await.unwrap(),
        );
        server.upstream.recv().await.unwrap();
        assert!(server.statements.try_recv().is_err());

        let answer = exchange(server.address, &req).await;
        let (status, head, body) = read(&answer);
        assert_eq!(status, 429, "{body}");
        assert!(body.contains("\"IMPORT_CONCURRENCY_LIMIT\""), "{body}");
        assert_eq!(values(head, "retry-after"), ["1"]);
        assert!(timed(head));
        sent_as(
            &reads::workspace_identity::READ_AUTH_ONLY,
            &server.statements.recv().await.unwrap(),
        );
        assert!(server.statements.try_recv().is_err());

        // Clear the 8 waiters and ws_2; keep ws_1's 24 MiB lease held and send a second ws_1 read with a DIFFERENT key.
        drop(waiter_cancels);
        for task in waiter_tasks {
            assert!(task.await.unwrap().is_err());
        }
        drop(g2);
        let other_key_req = format!(
            "GET /v1/contact-imports/imp_1 HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nAuthorization: Bearer nm_{}\r\n\r\n",
            "f".repeat(64)
        );
        let addr = server.address;
        let in_flight = tokio::spawn(async move { exchange(addr, &other_key_req).await });
        timeout(WAIT, server.statements.recv())
            .await
            .unwrap()
            .unwrap();
        timeout(WAIT, async {
            while server.owned.shared.import_usage("ws_1").2 < 1 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            server.statements.try_recv().is_err(),
            "payload query must wait for ws_1's lease"
        );
        // Releasing ws_1's lease lets the queued second key proceed and succeed.
        drop(g1);
        let answer = timeout(WAIT, in_flight).await.unwrap().unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        let status: u16 = head[9..12].parse().unwrap();
        assert_eq!(status, 200, "{body}");
        assert!(timed(head));
        assert_eq!(
            values(head, "content-type"),
            ["application/json; charset=UTF-8"]
        );
        assert_eq!(values(head, "content-length"), [body.len().to_string()]);
        assert!(body.contains("\"id\":\"imp_1\""), "{body}");
        assert!(body.contains("\"rows\":[]"), "{body}");
        sent_as(
            &reads::domains_campaigns::GET_CONTACT_IMPORT,
            &server.statements.recv().await.unwrap(),
        );
        timeout(WAIT, async {
            while server.owned.shared.import_usage("ws_1").0 != 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        // Client disconnect while queued releases the waiter immediately without running the payload query.
        let (_c3, r3) = oneshot::channel();
        let g3 = server
            .owned
            .shared
            .acquire_import_read("ws_1", r3)
            .await
            .unwrap();
        let mut client = TcpStream::connect(server.address).await.unwrap();
        client.write_all(req.as_bytes()).await.unwrap();
        timeout(WAIT, server.statements.recv())
            .await
            .unwrap()
            .unwrap();
        timeout(WAIT, async {
            while server.owned.shared.import_usage("ws_1").2 < 1 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        drop(client);
        timeout(WAIT, async {
            while server.owned.shared.import_usage("ws_1").2 != 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        drop(g3);
        assert_eq!(server.owned.shared.import_usage("ws_1"), (0, 0, 0));
        assert!(server.statements.try_recv().is_err());

        // LeasedBody holds the shrunk lease across 64 KiB chunks until finished or dropped.
        let (_cl, rl) = oneshot::channel();
        let mut lease = server
            .owned
            .shared
            .acquire_import_read("ws_1", rl)
            .await
            .unwrap();
        let payload = vec![b'x'; LEASED_CHUNK_BYTES + 17];
        lease.shrink(reads::import_stream_bytes(payload.len()));
        let mut leased = LeasedBody::new(Bytes::from(payload.clone()), lease);
        assert_eq!(leased.size_hint().exact(), Some(payload.len() as u64));
        assert_eq!(server.owned.shared.import_usage("ws_1").1, 256 * 1024);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let first = match Pin::new(&mut leased).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => frame.into_data().unwrap(),
            _ => panic!("expected first chunk"),
        };
        assert_eq!(first.len(), LEASED_CHUNK_BYTES);
        assert_eq!(
            server.owned.shared.import_usage("ws_1").1,
            256 * 1024,
            "lease stays held while remaining chunks have not been drained"
        );
        leased.idle_deadline = Instant::now();
        let err = match Pin::new(&mut leased).poll_frame(&mut cx) {
            Poll::Ready(Some(Err(err))) => err,
            _ => panic!("expected idle timeout"),
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        drop(leased);
        assert_eq!(server.owned.shared.import_usage("ws_1"), (0, 0, 0));
    }

    #[tokio::test]
    async fn origin_key_hash_routes_without_authorization() {
        let token = "a".repeat(64);
        let hash = digest(KEY);
        let loopback: SocketAddr = "127.0.0.1:43210".parse().unwrap();
        let origin = crate::origin::Origin::load_from(|name| match name {
            "NIGHTMAIL_ORIGIN_MODE" => Some("owned".into()),
            "NIGHTMAIL_ORIGIN_TOKEN" => Some(token.clone().into()),
            "ENABLE_LIVE_SES" => Some("true".into()),
            _ => None,
        })
        .unwrap()
        .unwrap();

        let mail = row(vec![key_cells("[\"read\"]", None), mail_cells()]);
        let mut backend = serving_with(
            vec![mail, nothing()],
            Options {
                sends: false,
                ..Options::default()
            },
        )
        .await;

        let authorize_with_hash = |method: &str, uri: &str, extra: &[(&str, &str)]| {
            let mut headers = vec![
                ("host", "api.example"),
                ("x-nightmail-origin-token", token.as_str()),
                ("x-nightmail-origin-live", "true"),
                ("x-nightmail-client-ip", "198.51.100.7"),
                ("x-nightmail-key-hash", hash.as_str()),
            ];
            headers.extend_from_slice(extra);
            let mut req = request(method, uri, &headers);
            origin.authorize(loopback, &mut req).unwrap();
            req
        };

        let mut email_req = authorize_with_hash("GET", &format!("/v1/emails/{ID}"), &[]);
        assert_eq!(
            get_email_target(&email_req),
            Some(Target {
                id: ID.into(),
                key_hash: hash.clone(),
            })
        );
        email_req
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_str(&bearer()).unwrap());
        assert_eq!(credential(&email_req), None);

        let me_req = authorize_with_hash("GET", "/v1/me", &[]);
        assert_eq!(
            read_target(&me_req).map(|(_, key_hash)| key_hash),
            Some(hash.clone())
        );

        let del_req = authorize_with_hash("DELETE", "/v1/contacts/cnt_1", &[]);
        assert_eq!(
            write_head(&del_req, &backend.owned.settings).and_then(|head| head.key_hash),
            Some(hash.clone())
        );

        let bare_public = request(
            "POST",
            "/v1/agent/device",
            &[
                ("host", "api.example"),
                ("content-type", "application/json"),
                ("content-length", "2"),
            ],
        );
        assert!(write_head(&bare_public, &backend.owned.settings).is_some());
        let hashed_public = authorize_with_hash(
            "POST",
            "/v1/agent/device",
            &[
                ("content-type", "application/json"),
                ("content-length", "2"),
            ],
        );
        assert_eq!(write_head(&hashed_public, &backend.owned.settings), None);

        let config = config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            upstream: "127.0.0.1:9".parse().unwrap(),
            header_timeout: WAIT,
            owned: None,
        };
        let router = router(
            Proxy::new(&config).with_origin(Some(origin)),
            Some(backend.owned.clone()),
        );
        let listener = TcpListener::bind(config.listen).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            crate::server::serve(
                listener,
                router,
                std::future::pending(),
                Duration::ZERO,
                crate::server::Limits::new(16),
            )
            .await;
        });

        let raw = format!(
            "GET /v1/emails/{ID} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nx-nightmail-origin-token: {token}\r\nx-nightmail-origin-live: true\r\nx-nightmail-client-ip: 198.51.100.7\r\nx-nightmail-key-hash: {hash}\r\n\r\n"
        );
        let answer = exchange(address, &raw).await;
        let (status, _, body) = read(&answer);
        assert_eq!((status, body), (200, TRANSACTIONAL));
        sent_as(&KEY_GET_EMAIL, &backend.statements.recv().await.unwrap());

        let peer = digest("198.51.100.7");
        let answer = exchange(address, &raw).await;
        let (status, _, _) = read(&answer);
        assert_eq!(status, 401);
        assert_eq!(backend.owned.failures.count_in(Lane::Auth, &peer), 1);
        assert!(backend.statements.recv().await.is_some());
        for _ in 1..40 {
            backend.owned.failures.failed(7, Lane::Auth, &peer);
        }
        let answer = exchange(address, &raw).await;
        let (status, _, body) = read(&answer);
        assert_eq!(status, 429, "{body}");
        assert!(body.contains("\"PUBLIC_RATE_LIMITED\""), "{body}");
        assert!(backend.statements.try_recv().is_err());
    }

    #[tokio::test]
    async fn r6a_unconfigured_routes_return_204_unowned_without_db_in_owned_mode() {
        let mut backend = server(vec![]).await;
        let token = "b".repeat(64);
        let hash = "c".repeat(64);
        let origin = crate::origin::Origin::load_from(|name| match name {
            "NIGHTMAIL_ORIGIN_MODE" => Some("owned".into()),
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
        let router = router(
            Proxy::new(&config).with_origin(origin),
            Some(backend.owned.clone()),
        );
        let listener = TcpListener::bind(config.listen).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let limits = crate::server::Limits::new(32);
            crate::server::serve(
                listener,
                router,
                std::future::pending(),
                Duration::ZERO,
                limits,
            )
            .await;
        });
        let cases = [
            ("GET", "/v1/settings/ses", false),
            ("GET", "/v1/attachments/attachment_1/content", false),
            ("GET", "/v1/template-assets/tasset_1/content", false),
            (
                "GET",
                "/v1/inbound/messages/msg_1/attachments/matt_1",
                false,
            ),
            ("GET", "/v1/inbound/messages/msg_1/parts/matt_1", false),
            (
                "GET",
                "/v1/inboxes/mbx_1/messages/msg_1/attachments/matt_1",
                false,
            ),
            ("POST", "/v1/inbound/domains/dom_1/check", false),
            ("POST", "/v1/inbound/domains/dom_1/enable", true),
            ("POST", "/v1/inbound/domains/dom_1/hosts", true),
            ("POST", "/v1/domains/dom_1/receiving-host", true),
            ("POST", "/v1/inbound/domains/dom_1/subdomains", true),
            ("POST", "/v1/billing/top-up-links", true),
            ("POST", "/v1/endpoints/ops-alert/test", false),
            ("POST", "/v1/inbound/webhooks/mwh_1/test", true),
            ("PUT", "/v1/regions/us-east-2/auto-validation", true),
            ("POST", "/v1/domains", true),
            ("DELETE", "/v1/domains/dom_1", false),
            ("POST", "/v1/domains/dom_1/mail-from", true),
            ("DELETE", "/v1/domains/dom_1/mail-from", false),
            ("POST", "/v1/attachments", true),
            ("POST", "/v1/template-assets", true),
            ("POST", "/v1/template-assets/import", true),
        ];
        for (method, path, has_body) in cases {
            let (body_hdr, body) = if has_body {
                (
                    "Content-Type: application/json\r\nContent-Length: 2\r\n",
                    "{}",
                )
            } else {
                ("", "")
            };
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\n{body_hdr}x-nightmail-origin-token: {token}\r\nx-nightmail-origin-live: true\r\nx-nightmail-client-ip: 198.51.100.9\r\nx-nightmail-key-hash: {hash}\r\n\r\n{body}"
            );
            let answer = exchange(address, &raw).await;
            let (head, _) = answer.split_once("\r\n\r\n").unwrap();
            assert_eq!(&head[9..12], "204", "{method} {path}: {head}");
            assert_eq!(values(head, "x-nightmail-origin-unowned"), ["1"]);
        }
        assert!(backend.statements.try_recv().is_err());
    }

    #[tokio::test]
    async fn r6b_unconfigured_routes_return_204_unowned_without_db_in_owned_mode() {
        let (postgres, mut statements) = stand_in(vec![]).await;
        let token = "b".repeat(64);
        let hash = "c".repeat(64);
        let origin = crate::origin::Origin::load_from(|name| match name {
            "NIGHTMAIL_ORIGIN_MODE" => Some("owned".into()),
            "NIGHTMAIL_ORIGIN_TOKEN" => Some(token.clone().into()),
            "ENABLE_LIVE_SES" => Some("true".into()),
            _ => None,
        })
        .unwrap();
        let config = config::Config::load(|name| match name {
            "NIGHTMAIL_TS_UPSTREAM" => Some("http://127.0.0.1:9".into()),
            "DATABASE_URL" => Some(format!("postgres://api@{postgres}").into()),
            _ => None,
        })
        .unwrap();
        let unconfigured = Arc::new(Owned::new(config.owned.clone().unwrap()).unwrap());
        let router = router(Proxy::new(&config).with_origin(origin), Some(unconfigured));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let limits = crate::server::Limits::new(32);
            crate::server::serve(
                listener,
                router,
                std::future::pending(),
                Duration::ZERO,
                limits,
            )
            .await;
        });
        let cases = [
            ("GET", "/v1/templates/tpl_1/preview", None, true),
            ("GET", "/v1/campaigns/cmp_1/preview", None, true),
            (
                "GET",
                "/v1/domains/dom_1/dns-setup/return/abc.def",
                None,
                false,
            ),
            ("GET", "/v1/regions/us-east-1/discovery", None, true),
            (
                "POST",
                "/v1/events/cloudformation",
                Some("text/plain"),
                false,
            ),
            ("POST", "/v1/events/ses", Some("text/plain"), false),
            ("POST", "/v1/domains/dom_1/verify", None, true),
            ("POST", "/v1/rules/recipes", Some("application/json"), true),
            (
                "PUT",
                "/v1/rules/scripts/my-rule/recipe",
                Some("application/json"),
                true,
            ),
            (
                "POST",
                "/v1/inboxes/mbx_1/simulate",
                Some("application/json"),
                true,
            ),
        ];
        for (method, path, ct, with_hash) in cases {
            let (body_hdr, body) = match ct {
                Some(ct) => (format!("Content-Type: {ct}\r\nContent-Length: 2\r\n"), "{}"),
                None => (String::new(), ""),
            };
            let auth_hdr = if with_hash {
                format!("x-nightmail-key-hash: {hash}\r\n")
            } else {
                String::new()
            };
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\n{body_hdr}x-nightmail-origin-token: {token}\r\nx-nightmail-origin-live: true\r\nx-nightmail-client-ip: 198.51.100.9\r\n{auth_hdr}\r\n{body}"
            );
            let answer = exchange(address, &raw).await;
            let (head, _) = answer.split_once("\r\n\r\n").unwrap();
            assert_eq!(&head[9..12], "204", "{method} {path}: {head}");
            assert_eq!(values(head, "x-nightmail-origin-unowned"), ["1"]);
        }
        assert!(statements.try_recv().is_err());
        // Verify public R6b routes reject x-nightmail-key-hash even when fully configured.
        let origin_raw = crate::origin::Origin::load_from(|name| match name {
            "NIGHTMAIL_ORIGIN_MODE" => Some("owned".into()),
            "NIGHTMAIL_ORIGIN_TOKEN" => Some(token.clone().into()),
            "ENABLE_LIVE_SES" => Some("true".into()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        let loopback: SocketAddr = "127.0.0.1:43211".parse().unwrap();
        let sns_hosted = config::Config::load(|name| match name {
            "NIGHTMAIL_TS_UPSTREAM" => Some("http://127.0.0.1:9".into()),
            "DATABASE_URL" => Some(format!("postgres://api@{postgres}").into()),
            "MULTI_TENANT" => Some("true".into()),
            "PUBLIC_URL" => Some("https://nightmail.dev".into()),
            "NIGHTMAIL_PLATFORM_AWS_ACCOUNT" => Some("123456789012".into()),
            "NIGHTMAIL_RS_SNS" => Some("on".into()),
            "NIGHTMAIL_ROOT_SECRET" => {
                Some("0123456789abcdef0123456789abcdef0123456789abcdef".into())
            }
            _ => None,
        })
        .unwrap()
        .owned
        .unwrap();
        let mut dc_req = request(
            "GET",
            "/v1/domains/dom_1/dns-setup/return/abc.def",
            &[
                ("host", "api.example"),
                ("x-nightmail-origin-token", token.as_str()),
                ("x-nightmail-origin-live", "true"),
                ("x-nightmail-client-ip", "198.51.100.9"),
                ("x-nightmail-key-hash", hash.as_str()),
            ],
        );
        origin_raw.authorize(loopback, &mut dc_req).unwrap();
        assert!(public_read_target(&dc_req).is_none());
        let mut cfn_req = request(
            "POST",
            "/v1/events/cloudformation",
            &[
                ("host", "api.example"),
                ("content-type", "text/plain"),
                ("content-length", "2"),
                ("x-nightmail-origin-token", token.as_str()),
                ("x-nightmail-origin-live", "true"),
                ("x-nightmail-client-ip", "198.51.100.9"),
                ("x-nightmail-key-hash", hash.as_str()),
            ],
        );
        origin_raw.authorize(loopback, &mut cfn_req).unwrap();
        assert!(write_head(&cfn_req, &sns_hosted).is_none());
        let cfn_empty = request(
            "POST",
            "/v1/events/cloudformation",
            &[
                ("host", "api.example"),
                ("content-type", "text/plain"),
                ("content-length", "0"),
            ],
        );
        assert!(write_head(&cfn_empty, &sns_hosted).is_none());
    }

    #[tokio::test]
    async fn r7_unconfigured_routes_return_204_unowned_without_db_in_owned_mode() {
        let (postgres, mut statements) = stand_in(vec![]).await;
        let token = "d".repeat(64);
        let hash = "e".repeat(64);
        let origin = crate::origin::Origin::load_from(|name| match name {
            "NIGHTMAIL_ORIGIN_MODE" => Some("owned".into()),
            "NIGHTMAIL_ORIGIN_TOKEN" => Some(token.clone().into()),
            "ENABLE_LIVE_SES" => Some("true".into()),
            _ => None,
        })
        .unwrap();
        let config = config::Config::load(|name| match name {
            "NIGHTMAIL_TS_UPSTREAM" => Some("http://127.0.0.1:9".into()),
            "DATABASE_URL" => Some(format!("postgres://api@{postgres}").into()),
            _ => None,
        })
        .unwrap();
        let unconfigured = Arc::new(Owned::new(config.owned.clone().unwrap()).unwrap());
        let router = router(Proxy::new(&config).with_origin(origin), Some(unconfigured));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let limits = crate::server::Limits::new(32);
            crate::server::serve(
                listener,
                router,
                std::future::pending(),
                Duration::ZERO,
                limits,
            )
            .await;
        });
        let cases = [
            ("GET", "/v1/campaigns/cmp_1/preview-image", None),
            ("GET", "/v1/templates/tpl_1/preview-image", None),
            ("POST", "/v1/rules/check", Some("application/json")),
            ("PUT", "/v1/rules/scripts/my-rule", Some("application/json")),
            ("POST", "/v1/rules/test", Some("application/json")),
            ("POST", "/v1/emails/preview", Some("application/json")),
            // checkEmail (R7b) returns 204 unowned without DB when unconfigured or body is {}.
            ("POST", "/v1/emails/check", Some("application/json")),
        ];
        for (method, path, ct) in cases {
            let (body_hdr, body) = match ct {
                Some(ct) => (format!("Content-Type: {ct}\r\nContent-Length: 2\r\n"), "{}"),
                None => (String::new(), ""),
            };
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\n{body_hdr}x-nightmail-origin-token: {token}\r\nx-nightmail-origin-live: true\r\nx-nightmail-client-ip: 198.51.100.9\r\nx-nightmail-key-hash: {hash}\r\n\r\n{body}"
            );
            let answer = exchange(address, &raw).await;
            let (head, _) = answer.split_once("\r\n\r\n").unwrap();
            assert_eq!(&head[9..12], "204", "{method} {path}: {head}");
            assert_eq!(values(head, "x-nightmail-origin-unowned"), ["1"]);
        }
        assert!(statements.try_recv().is_err());
    }

    #[tokio::test]
    async fn shadow_send_without_owned_config_never_forwards_to_upstream() {
        let token = "b".repeat(64);
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = upstream.local_addr().unwrap();
        let (hit_tx, mut hit_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = upstream.accept().await {
                let mut buf = [0u8; 64];
                drop(stream.read(&mut buf).await);
                hit_tx.send(()).unwrap_or_default();
                drop(
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await,
                );
            }
        });
        let front = "c".repeat(64);
        let origin = crate::origin::Origin::load_from(|name| match name {
            "NIGHTMAIL_ORIGIN_MODE" => Some("active".into()),
            "NIGHTMAIL_ORIGIN_TOKEN" => Some(token.clone().into()),
            "NIGHTMAIL_FRONT_TOKEN" => Some(front.clone().into()),
            "ENABLE_LIVE_SES" => Some("true".into()),
            _ => None,
        })
        .unwrap();
        let config = config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            upstream: target.to_string().parse().unwrap(),
            header_timeout: WAIT,
            owned: None,
        };
        let router = router(Proxy::new(&config).with_origin(origin), None);
        let listener = TcpListener::bind(config.listen).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            crate::server::serve(
                listener,
                router,
                std::future::pending(),
                Duration::ZERO,
                crate::server::Limits::new(16),
            )
            .await;
        });
        let body = "{}";
        for path in ["/v1/emails/send", "/v1/campaigns/cmp_1/send"] {
            let wire = format!(
                "POST {path} HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nx-nightmail-origin-token: {token}\r\nx-nightmail-client-ip: 198.51.100.1\r\nx-nightmail-origin-live: true\r\nx-nightmail-shadow-send: 1\r\n\r\n{body}",
                body.len()
            );
            let answer = exchange(address, &wire).await;
            let (head, resp_body) = answer.split_once("\r\n\r\n").unwrap();
            assert_eq!(&head[9..12], "204", "{path}: {head}");
            assert!(resp_body.is_empty(), "{path}: {resp_body}");
            assert_eq!(values(head, "x-request-id").len(), 1, "{path}: {head}");
            assert!(
                values(head, "x-nightmail-origin-unowned").is_empty(),
                "{path}: {head}"
            );
        }
        assert!(
            hit_rx.try_recv().is_err(),
            "upstream must not receive shadow copy"
        );
    }

    #[test]
    fn send_extended_head_gates_on_flag_and_headers() {
        let load_owned = |extra: &[(&str, &str)]| {
            let mut vars: Vec<(&str, &str)> = vec![
                ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:9"),
                ("DATABASE_URL", "postgres://api@127.0.0.1:5432/nightmail"),
                ("MULTI_TENANT", "true"),
                ("ENABLE_LIVE_SES", "true"),
                ("PUBLIC_URL", "https://nightmail.dev"),
                ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                (
                    "AWS_SECRET_ACCESS_KEY",
                    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                ),
                ("JEVF_API_KEY", "jevf-secret-primary-123"),
                (
                    "NIGHTMAIL_ROOT_SECRET",
                    "0123456789abcdef0123456789abcdef0123456789abcdef",
                ),
                ("NIGHTMAIL_RS_HOSTED_SENDS", "on"),
                ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "on"),
            ];
            vars.retain(|(k, _)| !extra.iter().any(|(ek, _)| ek == k));
            vars.extend_from_slice(extra);
            config::Config::load(|name| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).into())
            })
            .unwrap()
            .owned
            .unwrap()
        };
        let auth = format!("Bearer nm_{}", "a".repeat(64));
        let off = load_owned(&[("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "off")]);
        let shadow = load_owned(&[
            ("NIGHTMAIL_RS_HOSTED_SENDS", "shadow"),
            ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "off"),
        ]);
        let on = load_owned(&[]);

        for path in [
            "/v1/campaigns/cmp_1/send",
            "/v1/campaigns/cmp_1/schedule",
            "/v1/campaigns/cmp_1/test",
            "/v1/endpoints/ops-alert/verification",
            "/v1/inbound/threads",
            "/v1/inbound/threads/thr_1/reply",
        ] {
            let req = request(
                "POST",
                path,
                &[
                    ("host", "api.example"),
                    ("authorization", &auth),
                    ("content-type", "application/json"),
                    ("content-length", "2"),
                    ("idempotency-key", "idem-1"),
                ],
            );
            assert!(send_extended_head(&req, &off).is_none(), "off {path}");
            assert!(send_extended_head(&req, &shadow).is_none(), "shadow {path}");
            let matched = send_extended_head(&req, &on).expect(path);
            let want_key = if path.ends_with("/verification") {
                None
            } else {
                Some("idem-1")
            };
            assert_eq!(matched.idempotency_key.as_deref(), want_key, "{path}");
        }

        // Invalid Idempotency-Key or query string passes through.
        let bad_key = request(
            "POST",
            "/v1/campaigns/cmp_1/send",
            &[
                ("host", "api.example"),
                ("authorization", &auth),
                ("content-type", "application/json"),
                ("content-length", "2"),
                ("idempotency-key", "has space"),
            ],
        );
        assert!(send_extended_head(&bad_key, &on).is_none());
        let with_query = request(
            "POST",
            "/v1/inbound/threads?foo=bar",
            &[
                ("host", "api.example"),
                ("authorization", &auth),
                ("content-type", "application/json"),
                ("content-length", "2"),
            ],
        );
        assert!(send_extended_head(&with_query, &on).is_none());
    }
}
