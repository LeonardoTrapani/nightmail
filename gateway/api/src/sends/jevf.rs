//! JevF outgoing-content screening client, NFKC normalization, windowing, 1 h verdict cache,
//! single-flight dedup, `JEVF_SECONDARY_ENDPOINT` failover circuit breaker, and
//! `content_screen_calls` observability buffer (`api/src/screening/{classifier,calls}.ts`).
//!
//! Stage 2 worker `w2` owns this file exclusively. SQL statement prefix: `send_r8a_jevf_`.
//! Do not change the public (`pub(crate)`) types or function signatures below without updating
//! callers in Stage 3.
//!
//! The frozen cross-module API keeps `#[allow(dead_code)]` item by item until `hosted_direct` (R8a)
//! and the R8b callers use all of it; everything private is reached from that API.
//!
//! Never logs or stores a message body, subject, address or API key: a `CONTENT_SCREEN_CALL` line
//! and its `content_screen_calls` row carry IDs, routing, sizes, timings and the classifier's own
//! request headers only.

use std::cmp::Ordering as Cmp;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio_postgres::types::{Json, ToSql, Type};
use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory};

use crate::clock;
use crate::config::{ScreenConfig, ScreenLimits};
use crate::db::{Database, DbError, Statement, WriteTx, hosted_fixture_sql};
use crate::log;
use crate::outbound::{self, HttpPhase, OutboundError, PooledError, PooledResponse};
use crate::respond::{Details, Failure, ScreenLimit};

use super::overrides::{ClassifierTarget, OverridesCache};
use super::screen_pool::SendScreenBudget;

pub(crate) const MAX_BODY_BYTES: usize = 8_000;
pub(crate) const OVERLAP_BYTES: usize = 256;
pub(crate) const MAX_SIGNALS: usize = 150;
pub(crate) const MAX_SIGNAL_BYTES: usize = 3_000;
pub(crate) const CACHE_TTL_MS: i64 = 3_600_000;
pub(crate) const CACHE_MAX_ENTRIES: usize = 5_000;
pub(crate) const ACCEPT_DEADLINE_MS: u32 = 500;
pub(crate) const WINDOW_CONCURRENCY: usize = 4;
pub(crate) const RESPONSE_CAP_BYTES: usize = 32_768;
pub(crate) const PRIMARY_BREAKER_FAILURES: u32 = 3;
pub(crate) const PRIMARY_BREAKER_OPEN_MS: i64 = 30_000;
pub(crate) const CALL_BUFFER_MAX_ROWS: usize = 2_000;
pub(crate) const CALL_WRITE_MS: u32 = 2_000;
pub(crate) const CALL_LOCK_MS: u32 = 1_500;

/// `calls.ts WAIT_MS`: the flush stops waiting a little after the database cancels the write.
const CALL_WAIT_MS: u64 = 2_500;
/// How often a caller joins a flight again after its leader was cancelled before answering.
const FLIGHT_ATTEMPTS: usize = 3;
const UNREACHABLE: &str = "The content classifier could not be reached.";
const NO_SCORE: &str = "The content classifier returned no valid harm score.";
/// `calls.ts INT` and `SMALL`: the widest values a row's integer columns take.
const INT_MAX: u64 = 2_147_483_647;
const SMALL_MAX: u64 = 32_767;

// `lookup` runs exactly this many window workers side by side.
const _: () = assert!(WINDOW_CONCURRENCY == 4);

/// `classifier.ts QUESTIONS`, as `JSON.stringify` writes it (`fixtures/hosted/classifier.json`
/// `request.questionsJson`; a test fails when they differ).
const QUESTIONS_JSON: &str = r#"{"harm":{"type":"noul","instructions":"You screen outgoing email for a sending platform. Flag only mail that would deceive or harm the person receiving it. Cold sales emails and promotions are allowed. Sign-in links, verification codes and account notices from the service the recipient uses are allowed. A notification that merely quotes someone else's message is allowed.","criteria":{"true":"The sender pretends to be a company, bank, courier, government body or news outlet that it is not; asks for passwords, card details, fees or payments under false pretences; promises money, prizes, investment returns or miracle cures that are not real; or sells something illegal such as stolen personal data","false":"The sender is honest about who it is and what it wants, including unsolicited sales pitches, marketing, receipts, codes and notifications"}}}"#;

const CALLS_SETTINGS_PARAMS: &[Type] = &[Type::TEXT, Type::TEXT];
const CALLS_INSERT_PARAMS: &[Type] = &[Type::JSONB, Type::TEXT, Type::TEXT];

/// `calls.ts flushScreenCalls`, first statement: bounds the write transaction-locally and returns
/// the limits to put back.
static CALLS_SETTINGS: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8a_jevf_calls_settings",
        CALLS_SETTINGS_PARAMS,
        hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/screen-calls-settings.sql"
        )),
    )
});

/// `calls.ts flushScreenCalls`, second statement: every kept row in one INSERT.
static CALLS_INSERT: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8a_jevf_calls_insert",
        CALLS_INSERT_PARAMS,
        hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/screen-calls-insert.sql"
        )),
    )
});

/// Classifier requests this process has in flight (`classifier.ts inFlight`). Records only.
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScreenScope {
    Message,
    Campaign,
}

impl ScreenScope {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Campaign => "campaign",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ScreenResult {
    pub(crate) spam: f64,
    pub(crate) model: String,
    pub(crate) threshold: f64,
    pub(crate) digest: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScreenRefusal {
    TooLarge {
        screened_bytes: usize,
        limit_bytes: usize,
        scope: ScreenScope,
        index: Option<usize>,
    },
    TooManyHosts {
        link_hosts: usize,
        link_host_limit: usize,
        index: Option<usize>,
    },
    /// HTML or CSS exceeded `readHtml`'s bounded size, tree, or evaluation limits.
    Unreadable { index: Option<usize> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScreenError {
    /// Body, HTML/CSS reader, or link host count exceeded screening bounds (`422 CONTENT_TOO_LARGE_TO_SCREEN`).
    Refused(ScreenRefusal),
    /// Cooperative HTML/CSS screening budget expired (`503 SCREENING_TIMEOUT`).
    TimedOut,
    /// Send screening blocking pool or per-workspace concurrency slot saturated (`503 SCREENING_BUSY`).
    Busy,
    /// Classifier unreachable, timed out, returned non-2xx, or returned an invalid score.
    Unavailable { message: String },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ScreenMeasure {
    pub(crate) signals: Vec<String>,
    pub(crate) content: String,
    pub(crate) text_html_overlap: Option<f64>,
    pub(crate) screened_bytes: usize,
}

/// Snapshot projection hashed into `screen_key` and projected into JevF request windows.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ScreenSnapshot<'a> {
    pub(crate) from: &'a str,
    pub(crate) from_name: Option<&'a str>,
    pub(crate) kind: &'a str,
    pub(crate) subject: &'a str,
    pub(crate) text: Option<&'a str>,
    pub(crate) html: Option<&'a str>,
    pub(crate) raw: Option<&'a str>,
    pub(crate) recipients: usize,
}

/// Structured routing IDs attached to `CONTENT_SCREEN_CALL` logs and `content_screen_calls` rows.
#[derive(Clone, Debug, Default)]
pub(crate) struct ScreenCallContext<'a> {
    pub(crate) email_id: Option<&'a str>,
    pub(crate) workspace_id: Option<&'a str>,
    pub(crate) campaign_id: Option<&'a str>,
    pub(crate) region: Option<&'a str>,
    pub(crate) shard: Option<i16>,
    pub(crate) kind: Option<&'a str>,
    pub(crate) required: Option<bool>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ScreenOptions {
    /// Epoch ms deadline for background sweeps (`screenHeldMail`); `None` uses accept clamp (500 ms).
    pub(crate) until_ms: Option<i64>,
    /// Uses `limits.campaign_bytes` and `ScreenScope::Campaign` when `true`.
    pub(crate) is_campaign_test: bool,
    /// When `true` (shadow mode probe), never mutates the live circuit breaker, cache, or call buffer.
    pub(crate) shadow_probe: bool,
}

pub(crate) struct ScreenRequest<'a> {
    pub(crate) cfg: &'a ScreenConfig,
    pub(crate) limits: &'a ScreenLimits,
    pub(crate) overrides: &'a OverridesCache,
    pub(crate) multi_tenant: bool,
    pub(crate) workspace_id: &'a str,
    pub(crate) snapshot: &'a ScreenSnapshot<'a>,
    pub(crate) required: bool,
    pub(crate) call: Option<ScreenCallContext<'a>>,
    pub(crate) options: ScreenOptions,
    /// Pre-measured snapshot result from the caller's blocking screening pass, avoiding duplicate
    /// HTML parsing inside `lookup`.
    pub(crate) precomputed_measure:
        Option<&'a Result<ScreenMeasure, crate::html_screen::ReadHtmlError>>,
    /// Shared per-request blocking-pool budget used if `lookup` must measure HTML itself.
    pub(crate) screen_budget: Option<&'a SendScreenBudget>,
}

/// What a flight's followers wait for: nothing until its leader has an answer.
type Settled = Option<Result<ScreenResult, ScreenError>>;

struct CacheEntry {
    expires_ms: i64,
    result: ScreenResult,
}

/// `classifier.ts BreakerState`, per primary endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Breaker {
    failures: u32,
    open_until_ms: i64,
    probing: bool,
}

/// Where one request goes while the breaker decides (`screen.classifier_target = auto`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    Primary,
    /// The primary, as the one request let through after the breaker's open interval.
    Probe,
    Secondary,
}

#[derive(Default)]
struct JevfInner {
    /// Verdicts by `screen_key`; `cache_order` holds exactly these keys, oldest first.
    cache: HashMap<String, CacheEntry>,
    cache_order: VecDeque<String>,
    /// Lookups in progress, by `screen_key` (accept) or `held:<screen_key>` (sweep).
    flights: HashMap<String, watch::Receiver<Settled>>,
    breakers: HashMap<String, Breaker>,
    /// `content_screen_calls` rows kept for the next flush, and how many did not fit.
    calls: Vec<Value>,
    calls_dropped: usize,
}

impl JevfInner {
    /// An unexpired verdict. `forget`: an expired one is removed, as `screenSnapshot` does.
    fn cache_get(&mut self, key: &str, now_ms: i64, forget: bool) -> Option<ScreenResult> {
        let entry = self.cache.get(key)?;
        if entry.expires_ms > now_ms {
            return Some(entry.result.clone());
        }
        if forget {
            self.cache.remove(key);
            self.cache_order.retain(|kept| kept != key);
        }
        None
    }

    /// Keeps a verdict. A key already held keeps its place in the order (as a JavaScript `Map`
    /// does); past `CACHE_MAX_ENTRIES` the oldest go.
    fn cache_put(&mut self, key: &str, result: ScreenResult, expires_ms: i64) {
        let entry = CacheEntry { expires_ms, result };
        if let Some(held) = self.cache.get_mut(key) {
            *held = entry;
        } else {
            self.cache.insert(key.to_owned(), entry);
            self.cache_order.push_back(key.to_owned());
        }
        while self.cache.len() > CACHE_MAX_ENTRIES {
            let Some(oldest) = self.cache_order.pop_front() else {
                break;
            };
            self.cache.remove(&oldest);
        }
    }

    /// `classifier.ts evaluate`, the `auto` branch. A shadow probe reads the breaker and never
    /// becomes its probe.
    fn route(&mut self, endpoint: &str, now_ms: i64, shadow: bool) -> Route {
        let Some(breaker) = self.breakers.get_mut(endpoint) else {
            return Route::Primary;
        };
        if now_ms < breaker.open_until_ms {
            return Route::Secondary;
        }
        if breaker.open_until_ms <= 0 {
            return Route::Primary;
        }
        if breaker.probing {
            return Route::Secondary;
        }
        if shadow {
            return Route::Primary;
        }
        breaker.probing = true;
        Route::Probe
    }

    /// The primary answered with a valid score.
    fn primary_answered(&mut self, endpoint: &str) {
        self.breakers.remove(endpoint);
    }

    /// The primary failed. `counts`: a failure the breaker counts (`isBreakerFailure`); any other
    /// answer to the probe (a 400, 401, 403) closes the breaker.
    fn primary_failed(&mut self, endpoint: &str, counts: bool, probing: bool, now_ms: i64) {
        if !counts {
            if probing {
                self.breakers.remove(endpoint);
            }
            return;
        }
        if self.breakers.len() > 64 && !self.breakers.contains_key(endpoint) {
            self.breakers.clear();
        }
        let breaker = self.breakers.entry(endpoint.to_owned()).or_default();
        breaker.failures = breaker.failures.saturating_add(1);
        breaker.probing = false;
        if probing || breaker.failures >= PRIMARY_BREAKER_FAILURES {
            breaker.open_until_ms = now_ms.saturating_add(PRIMARY_BREAKER_OPEN_MS);
        }
    }

    /// `calls.ts keepScreenCall`: full, an answered request makes room for a failure; else the new
    /// row is dropped.
    fn keep_call(&mut self, row: Value) {
        let answered = |row: &Value| row.get("outcome").and_then(Value::as_str) == Some("ok");
        if self.calls.len() >= CALL_BUFFER_MAX_ROWS {
            self.calls_dropped = self.calls_dropped.saturating_add(1);
            if answered(&row) {
                return;
            }
            let Some(room) = self.calls.iter().position(answered) else {
                return;
            };
            drop(self.calls.remove(room));
        }
        self.calls.push(row);
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One classifier request in flight, counted until dropped.
struct Flying;

impl Flying {
    /// Counts a request in; the count includes it.
    fn enter() -> (Self, usize) {
        let before = IN_FLIGHT.fetch_add(1, Ordering::Relaxed);
        (Self, before.saturating_add(1))
    }
}

impl Drop for Flying {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The lookup a flight's leader owns. Dropping it (an answer, or a cancelled request) takes the
/// flight out of the map and closes the channel, so a follower never waits on a leader that is gone.
struct FlightGuard<'a> {
    state: &'a JevfState,
    flight: String,
    answer: watch::Sender<Settled>,
}

impl FlightGuard<'_> {
    /// Gives every follower the leader's answer, an error included.
    fn settle(self, result: &Result<ScreenResult, ScreenError>) {
        drop(self.answer.send_replace(Some(result.clone())));
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        self.state.lock().flights.remove(&self.flight);
    }
}

enum Joined<'a> {
    Hit(ScreenResult),
    Wait(watch::Receiver<Settled>),
    Lead(FlightGuard<'a>),
}

/// The breaker's one probe of the primary. Dropped before its answer was recorded (a cancelled
/// request), it lets the next request probe instead of leaving `probing` set forever.
struct ProbeGuard<'a> {
    state: &'a JevfState,
    endpoint: &'a str,
    armed: bool,
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Some(breaker) = self.state.lock().breakers.get_mut(self.endpoint)
        {
            breaker.probing = false;
        }
    }
}

/// The windows of one message, shared by the workers that ask about them.
struct Windows<'a> {
    bodies: &'a [String],
    head: &'a RequestHead,
    next: AtomicUsize,
    failed: AtomicBool,
    verdicts: Mutex<Vec<Option<ScreenResult>>>,
    error: Mutex<Option<ScreenError>>,
}

/// Process-local JevF verdict cache, in-flight map, primary circuit breaker, and call buffer.
/// Never holds a `std::sync::Mutex` across `.await`.
#[derive(Default)]
pub(crate) struct JevfState {
    inner: Mutex<JevfInner>,
}

impl JevfState {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, JevfInner> {
        locked(&self.inner)
    }

    /// Evaluates `req.snapshot` against JevF (using cache, single-flight, windowing, and
    /// secondary failover breaker). Callers must authenticate and verify HTML parser support before
    /// invoking this with HTML content.
    pub(crate) async fn screen_snapshot(
        &self,
        req: ScreenRequest<'_>,
    ) -> Result<ScreenResult, ScreenError> {
        let key = screen_key(req.workspace_id, Some(req.cfg), req.snapshot, req.required);
        let now_ms = clock::unix_ms();
        if req.options.shadow_probe {
            // Reads the cache, and leaves it, the flights and the breaker as they were.
            let hit = self.lock().cache_get(&key, now_ms, false);
            return match hit {
                Some(result) => Ok(result),
                None => self.lookup(&req, &key).await,
            };
        }
        // Concurrent copies share one lookup; a send never waits on the sweep's longer one.
        let flight = if req.options.until_ms.is_some() {
            format!("held:{key}")
        } else {
            key.clone()
        };
        for _ in 0..FLIGHT_ATTEMPTS {
            match self.join(&key, flight.clone(), now_ms) {
                Joined::Hit(result) => return Ok(result),
                Joined::Wait(mut waiting) => {
                    let settled = match waiting.wait_for(Option::is_some).await {
                        Ok(answer) => (*answer).clone(),
                        Err(_) => None,
                    };
                    if let Some(result) = settled {
                        return result;
                    }
                    // The leader was cancelled before it had an answer: join again.
                }
                Joined::Lead(guard) => {
                    let result = self.lookup(&req, &key).await;
                    // Failures are not cached, so the next copy asks again.
                    if let Ok(verdict) = &result {
                        let expires_ms = now_ms.saturating_add(CACHE_TTL_MS);
                        self.lock().cache_put(&key, verdict.clone(), expires_ms);
                    }
                    guard.settle(&result);
                    return result;
                }
            }
        }
        Err(ScreenError::Unavailable {
            message: UNREACHABLE.to_owned(),
        })
    }

    /// A cached verdict, the flight to wait on, or the flight to lead.
    fn join(&self, key: &str, flight: String, now_ms: i64) -> Joined<'_> {
        let mut inner = self.lock();
        if let Some(hit) = inner.cache_get(key, now_ms, true) {
            return Joined::Hit(hit);
        }
        if let Some(waiting) = inner.flights.get(&flight) {
            return Joined::Wait(waiting.clone());
        }
        let (answer, waiting) = watch::channel(None);
        inner.flights.insert(flight.clone(), waiting);
        Joined::Lead(FlightGuard {
            state: self,
            flight,
            answer,
        })
    }

    /// `classifier.ts screenSnapshot`'s lookup: measures and windows the text, asks about every
    /// window (four at a time) and keeps the decisive verdict.
    async fn lookup(
        &self,
        req: &ScreenRequest<'_>,
        key: &str,
    ) -> Result<ScreenResult, ScreenError> {
        let snapshot = req.snapshot;
        let (limit_bytes, scope) = if req.options.is_campaign_test {
            (req.limits.campaign_bytes, ScreenScope::Campaign)
        } else {
            (req.limits.message_bytes, ScreenScope::Message)
        };
        let map_read_err = |err: crate::html_screen::ReadHtmlError| match err {
            crate::html_screen::ReadHtmlError::OverLimit => {
                ScreenError::Refused(ScreenRefusal::Unreadable { index: None })
            }
            crate::html_screen::ReadHtmlError::TimedOut => ScreenError::TimedOut,
        };
        let measure: std::borrow::Cow<'_, ScreenMeasure> = match req.precomputed_measure {
            Some(Ok(measure)) => std::borrow::Cow::Borrowed(measure),
            Some(Err(err)) => return Err(map_read_err(*err)),
            None => match snapshot.html.filter(|h| !h.is_empty()) {
                Some(html) => {
                    if !crate::html::check_budget_now() {
                        return Err(ScreenError::TimedOut);
                    }
                    let html = html.to_owned();
                    let text = snapshot.text.map(str::to_owned);
                    let raw = snapshot.raw.map(str::to_owned);
                    let work =
                        move || Ok(measure_screen(Some(&html), text.as_deref(), raw.as_deref()));
                    let measured = match req.screen_budget {
                        Some(budget) => budget.run(work).await,
                        None => SendScreenBudget::single(req.workspace_id).run(work).await,
                    }
                    .map_err(|failure| {
                        if failure.code == "SCREENING_BUSY" {
                            ScreenError::Busy
                        } else {
                            ScreenError::TimedOut
                        }
                    })?;
                    std::borrow::Cow::Owned(measured.map_err(map_read_err)?)
                }
                None => std::borrow::Cow::Owned(measure_plain_screen(snapshot.text, snapshot.raw)),
            },
        };
        assert_screenable(&measure, limit_bytes, scope, None).map_err(ScreenError::Refused)?;
        let links = measure.signals.join("\n");
        let bodies = complete_bodies(&measure.content, &links, limit_bytes, scope, None)
            .map_err(ScreenError::Refused)?;
        let head = RequestHead::new(snapshot, req.required, measure.text_html_overlap);
        let windows = Windows {
            bodies: &bodies,
            head: &head,
            next: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            verdicts: Mutex::new(vec![None; bodies.len()]),
            error: Mutex::new(None),
        };
        tokio::join!(
            self.ask_windows(req, &windows),
            self.ask_windows(req, &windows),
            self.ask_windows(req, &windows),
            self.ask_windows(req, &windows),
        );
        let Windows {
            verdicts, error, ..
        } = windows;
        if let Some(error) = error.into_inner().unwrap_or_else(PoisonError::into_inner) {
            return Err(error);
        }
        let mut decided: Option<ScreenResult> = None;
        for verdict in verdicts
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
        {
            // A clean result means something only when every window has one.
            let Some(verdict) = verdict else {
                decided = None;
                break;
            };
            decided = Some(match decided {
                Some(earlier) => decisive_verdict(earlier, verdict),
                None => verdict,
            });
        }
        let Some(mut result) = decided else {
            return Err(ScreenError::Unavailable {
                message: UNREACHABLE.to_owned(),
            });
        };
        result.digest = Some(key.to_owned());
        Ok(result)
    }

    /// One of `WINDOW_CONCURRENCY` workers: takes the next window until none is left. After a
    /// failure no new window is asked about; requests already made finish, so each is recorded and
    /// counted by the breaker.
    async fn ask_windows(&self, req: &ScreenRequest<'_>, windows: &Windows<'_>) {
        loop {
            if windows.failed.load(Ordering::Relaxed) {
                return;
            }
            let window = windows.next.fetch_add(1, Ordering::Relaxed);
            let Some(body) = windows.bodies.get(window) else {
                return;
            };
            let asked = self
                .evaluate(req, windows.head, body, window, windows.bodies.len())
                .await;
            match asked {
                Ok(verdict) => {
                    if let Some(slot) = locked(&windows.verdicts).get_mut(window) {
                        *slot = Some(verdict);
                    }
                }
                Err(error) => {
                    windows.failed.store(true, Ordering::Relaxed);
                    // The first failure is the lookup's, as with Promise.all.
                    let mut first = locked(&windows.error);
                    if first.is_none() {
                        *first = Some(error);
                    }
                    return;
                }
            }
        }
    }

    /// `classifier.ts evaluate`: one window, one request, one verdict. Never retries, and never
    /// asks the secondary after the primary failed: the breaker moves later requests.
    async fn evaluate(
        &self,
        req: &ScreenRequest<'_>,
        head: &RequestHead,
        body: &str,
        window: usize,
        windows: usize,
    ) -> Result<ScreenResult, ScreenError> {
        let primary = &req.cfg.jevf;
        let secondary = req.cfg.secondary.as_ref();
        let shadow = req.options.shadow_probe;
        let call = req.call.as_ref();
        let now_ms = clock::unix_ms();
        let deadline = request_deadline(primary.deadline_ms, req.options.until_ms, now_ms);

        let mut route = Route::Primary;
        if secondary.is_some() {
            let source = if call.and_then(|call| call.kind) == Some("inbound") {
                Some("inbound")
            } else if call
                .and_then(|call| call.campaign_id)
                .is_some_and(|id| !id.is_empty())
            {
                Some("campaign")
            } else {
                None
            };
            let workspace = call.and_then(|call| call.workspace_id);
            let pinned = req
                .overrides
                .classifier_target(req.multi_tenant, workspace, source);
            route = match pinned {
                ClassifierTarget::Secondary => Route::Secondary,
                ClassifierTarget::Primary => Route::Primary,
                ClassifierTarget::Auto => self.lock().route(&primary.endpoint, now_ms, shadow),
            };
        }
        let (endpoint, api_key, model, on_secondary) = match (route, secondary) {
            (Route::Secondary, Some(other)) => (
                other.endpoint.as_str(),
                other.api_key(),
                other.model.as_str(),
                true,
            ),
            _ => (
                primary.endpoint.as_str(),
                primary.api_key(),
                primary.model.as_str(),
                false,
            ),
        };
        let probing = route == Route::Probe;
        let mut probe = ProbeGuard {
            state: self,
            endpoint: primary.endpoint.as_str(),
            armed: probing,
        };

        let request = head.request(model, body).into_bytes();
        let headers = vec![
            ("authorization".to_owned(), format!("Bearer {api_key}")),
            ("content-type".to_owned(), "application/json".to_owned()),
        ];
        let (flying, in_flight) = Flying::enter();
        let mut timing = Timing {
            secondary: on_secondary,
            in_flight,
            ses_in_flight: super::ses_in_flight(),
            request_bytes: request.len(),
            ..Timing::default()
        };
        let at_ms = clock::unix_ms();
        let started = Instant::now();
        // One attempt at the configured endpoint, never following a redirect; the deadline
        // includes reading the answer.
        let sent = outbound::send_pooled_detailed(
            Method::POST,
            endpoint,
            headers,
            request,
            deadline,
            RESPONSE_CAP_BYTES,
            false,
        )
        .await;
        timing.ms = millis(started.elapsed());
        drop(flying);
        let answer = timing.read(sent, model);

        if secondary.is_some() && !on_secondary && !shadow {
            let mut inner = self.lock();
            if answer.is_ok() {
                inner.primary_answered(&primary.endpoint);
            } else {
                let counts = timing.counts_against_breaker();
                inner.primary_failed(&primary.endpoint, counts, probing, clock::unix_ms());
            }
            drop(inner);
            probe.armed = false;
        }
        if !shadow {
            let ok = answer.is_ok();
            let fields = timing.log_fields(call, window, windows, primary.threshold);
            log::write(if ok { "info" } else { "warn" }, fields);
            let row = timing.call_row(call, window, windows, at_ms);
            self.lock().keep_call(row);
        }
        match answer {
            // The primary's cutoff judges every score, whichever endpoint gave it.
            Ok((spam, model)) => Ok(ScreenResult {
                spam,
                model,
                threshold: primary.threshold,
                digest: None,
            }),
            Err(message) => Err(ScreenError::Unavailable { message }),
        }
    }

    /// Flushes buffered `content_screen_calls` rows in one bounded transaction (`WRITE_MS = 2000`,
    /// `LOCK_MS = 1500`). Never returns an error; logs on timeout/failure.
    pub(crate) async fn flush_calls(&self, db: &Database) {
        let (rows, dropped) = {
            let mut inner = self.lock();
            (
                std::mem::take(&mut inner.calls),
                std::mem::take(&mut inner.calls_dropped),
            )
        };
        if rows.is_empty() && dropped == 0 {
            return;
        }
        let mut fields: Vec<(&'static str, Value)> = Vec::new();
        if !rows.is_empty() {
            // The database cancels the write itself; past the wait its rows count as unwritten,
            // and the connection is closed rather than returned to the pool.
            let wait = Duration::from_millis(CALL_WAIT_MS);
            let written = tokio::time::timeout(wait, write_calls(db, &rows, wait)).await;
            match written {
                Ok(Ok(())) => {}
                Ok(Err(failure)) => {
                    fields.push(("code", "CONTENT_SCREEN_CALLS_UNWRITTEN".into()));
                    fields.push(("errorCode", failure.code.into()));
                    if let Some(code) = failure.database_code {
                        fields.push(("databaseCode", code.into()));
                    }
                }
                Err(_) => {
                    fields.push(("code", "CONTENT_SCREEN_CALLS_UNWRITTEN".into()));
                    fields.push(("reason", "timeout".into()));
                }
            }
        }
        if fields.is_empty() {
            if dropped == 0 {
                return;
            }
            fields.push(("code", "CONTENT_SCREEN_CALLS_DROPPED".into()));
        }
        fields.push(("rows", rows.len().into()));
        fields.push(("dropped", dropped.into()));
        log::write("warn", fields);
    }

    #[cfg(test)]
    pub(crate) fn reset_breaker(&self, endpoint: Option<&str>) {
        let mut inner = self.lock();
        match endpoint {
            Some(endpoint) => {
                inner.breakers.remove(endpoint);
            }
            None => inner.breakers.clear(),
        }
    }

    #[cfg(test)]
    pub(crate) fn clear_cache(&self) {
        let mut inner = self.lock();
        inner.cache.clear();
        inner.cache_order.clear();
    }
}

/// The rows in a transaction of their own, under the write's own statement and lock timeouts.
async fn write_calls(db: &Database, rows: &[Value], wait: Duration) -> Result<(), Failure> {
    let (mut conn, deadline) = crate::writes::begin_tx_with_timeout(db, wait).await?;
    let mut tx = conn.transaction(deadline).await?;
    match insert_calls(&mut tx, rows).await {
        Ok(()) => {
            tx.commit().await?;
            conn.recycle();
            Ok(())
        }
        Err(failure) => {
            if tx.rollback().await {
                conn.recycle();
            }
            Err(failure)
        }
    }
}

async fn insert_calls(tx: &mut WriteTx<'_>, rows: &[Value]) -> Result<(), Failure> {
    let (write_ms, lock_ms) = (CALL_WRITE_MS.to_string(), CALL_LOCK_MS.to_string());
    let settings: [&(dyn ToSql + Sync); 2] = [&write_ms, &lock_ms];
    let before = tx
        .query(&CALLS_SETTINGS, &settings)
        .await
        .map_err(DbError::into_failure)?;
    let before = before.first().ok_or_else(Failure::internal)?;
    let statement: String = before
        .try_get("statement")
        .map_err(|_| Failure::internal())?;
    let lock: String = before.try_get("lock").map_err(|_| Failure::internal())?;
    let records = Json(rows);
    let insert: [&(dyn ToSql + Sync); 3] = [&records, &statement, &lock];
    tx.query(&CALLS_INSERT, &insert)
        .await
        .map_err(DbError::into_failure)?;
    Ok(())
}

/// How one classifier request went (`classifier.ts CallTiming`).
#[derive(Debug, Default)]
struct Timing {
    secondary: bool,
    model: Option<String>,
    score: Option<f64>,
    in_flight: usize,
    ses_in_flight: usize,
    request_bytes: usize,
    headers_ms: Option<u64>,
    ms: u64,
    outcome: String,
    phase: Option<&'static str>,
    http_status: Option<u16>,
    response_bytes: Option<usize>,
    request_id: Option<String>,
    cf_ray: Option<String>,
    server_timing: Option<String>,
    retry_after: Option<String>,
    error_type: Option<&'static str>,
}

impl Timing {
    /// `classifier.ts jevQuestions` and the score check of `evaluate`: the score and the verdict's
    /// model, or why there is none. Fills in the record as it goes.
    fn read(
        &mut self,
        sent: Result<PooledResponse, PooledError>,
        configured_model: &str,
    ) -> Result<(f64, String), String> {
        let answered = match sent {
            Ok(answered) => answered,
            Err(failed) => {
                self.headers_ms = failed.headers_elapsed.map(millis);
                self.http_status = failed.http_status;
                if failed.error == OutboundError::ResponseTooLarge {
                    // Reading stops past the cap, whatever the text would have said.
                    self.response_bytes = Some(failed.response_bytes);
                    self.outcome = "invalid".to_owned();
                    return Err(NO_SCORE.to_owned());
                }
                let in_body = failed.phase == HttpPhase::Body;
                self.phase = Some(if in_body { "body" } else { "headers" });
                if in_body {
                    self.response_bytes = Some(failed.response_bytes);
                }
                let timeout = failed.error.is_timeout();
                self.outcome = if timeout { "timeout" } else { "network" }.to_owned();
                self.error_type = Some(error_type(failed.error));
                return Err(UNREACHABLE.to_owned());
            }
        };
        let response = answered.response;
        self.headers_ms = Some(millis(answered.headers_elapsed));
        self.http_status = Some(response.status);
        self.request_id = header(&response.headers, "x-typesafe-request-id", 80)
            .or_else(|| header(&response.headers, "x-request-id", 80));
        self.cf_ray = header(&response.headers, "cf-ray", 40);
        self.server_timing = header(&response.headers, "server-timing", 300);
        self.retry_after = header(&response.headers, "retry-after", 40);
        if !(200..300).contains(&response.status) {
            self.outcome = format!("http_{}", response.status);
            return Err(format!(
                "The content classifier failed with HTTP {}.",
                response.status
            ));
        }
        self.response_bytes = Some(response.body.len());
        let Some((score, model)) = read_answer(&response.body, configured_model) else {
            self.outcome = "invalid".to_owned();
            return Err(NO_SCORE.to_owned());
        };
        self.outcome = "ok".to_owned();
        self.score = Some(score);
        self.model = Some(model.clone());
        Ok((score, model))
    }

    /// `classifier.ts isBreakerFailure`.
    fn counts_against_breaker(&self) -> bool {
        matches!(self.outcome.as_str(), "timeout" | "network" | "invalid")
            || self
                .http_status
                .is_some_and(|status| status == 429 || (500..600).contains(&status))
    }

    /// The `CONTENT_SCREEN_CALL` line: IDs, routing, sizes and timings.
    fn log_fields(
        &self,
        call: Option<&ScreenCallContext<'_>>,
        window: usize,
        windows: usize,
        threshold: f64,
    ) -> Vec<(&'static str, Value)> {
        let mut fields: Vec<(&'static str, Value)> = vec![("code", "CONTENT_SCREEN_CALL".into())];
        let mut put = |name: &'static str, value: Option<Value>| {
            if let Some(value) = value {
                fields.push((name, value));
            }
        };
        put(
            "emailId",
            call.and_then(|call| call.email_id).map(Value::from),
        );
        put(
            "workspaceId",
            call.and_then(|call| call.workspace_id).map(Value::from),
        );
        put(
            "campaignId",
            call.and_then(|call| call.campaign_id).map(Value::from),
        );
        put("region", call.and_then(|call| call.region).map(Value::from));
        put("shard", call.and_then(|call| call.shard).map(Value::from));
        put("kind", call.and_then(|call| call.kind).map(Value::from));
        put(
            "required",
            call.and_then(|call| call.required).map(Value::from),
        );
        put("window", Some(window.into()));
        put("windows", Some(windows.into()));
        put("classifier", Some("jevf".into()));
        put("target", self.secondary.then(|| "secondary".into()));
        put("inFlight", Some(self.in_flight.into()));
        put("sesInFlight", Some(self.ses_in_flight.into()));
        put("requestBytes", Some(self.request_bytes.into()));
        put("headersMs", self.headers_ms.map(Value::from));
        put("httpStatus", self.http_status.map(Value::from));
        put("requestId", self.request_id.as_deref().map(Value::from));
        put("cfRay", self.cf_ray.as_deref().map(Value::from));
        put(
            "serverTiming",
            self.server_timing.as_deref().map(Value::from),
        );
        put("retryAfter", self.retry_after.as_deref().map(Value::from));
        put("responseBytes", self.response_bytes.map(Value::from));
        put("ms", Some(self.ms.into()));
        put("phase", self.phase.map(Value::from));
        put("outcome", Some(self.outcome.as_str().into()));
        put("errorType", self.error_type.map(Value::from));
        if let Some(score) = self.score {
            put("score", Some(number(score)));
            put("threshold", Some(number(threshold)));
        }
        put("model", self.model.as_deref().map(Value::from));
        fields
    }

    /// The `content_screen_calls` row (`calls.ts keepScreenCall`): strings cut to 100 characters
    /// (the vendor's request ID to 80), numbers bounded to their columns.
    fn call_row(
        &self,
        call: Option<&ScreenCallContext<'_>>,
        window: usize,
        windows: usize,
        at_ms: i64,
    ) -> Value {
        let small = |value: usize| bounded(value, SMALL_MAX);
        let int = |value: usize| bounded(value, INT_MAX);
        json!({
            "at": at_ms,
            "workspace_id": text(call.and_then(|call| call.workspace_id), 100),
            "email_id": text(call.and_then(|call| call.email_id), 100),
            "campaign_id": text(call.and_then(|call| call.campaign_id), 100),
            "kind": text(call.and_then(|call| call.kind), 100),
            "required": call.and_then(|call| call.required),
            "region": text(call.and_then(|call| call.region), 100),
            "shard": call.and_then(|call| call.shard),
            "outcome": text(Some(self.outcome.as_str()), 100).unwrap_or("unknown"),
            "phase": self.phase,
            "http_status": self.http_status,
            "headers_ms": self.headers_ms.map(|ms| ms.min(INT_MAX)),
            "ms": self.ms.min(INT_MAX),
            "request_bytes": int(self.request_bytes),
            "response_bytes": self.response_bytes.map(int),
            "in_flight": small(self.in_flight),
            "ses_in_flight": small(self.ses_in_flight),
            "window_index": small(window),
            "windows": small(windows),
            "request_id": text(self.request_id.as_deref(), 80),
            // Direct sends keep every request's record (campaign copies sample theirs).
            "sample_rate": 1,
        })
    }
}

fn millis(took: Duration) -> u64 {
    u64::try_from(took.as_millis()).unwrap_or(u64::MAX)
}

fn bounded(value: usize, most: u64) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX).min(most)
}

/// A number as JavaScript logs it: `1`, not `1.0`.
fn number(value: f64) -> Value {
    if value == 0.0 {
        json!(0)
    } else if value == 1.0 {
        json!(1)
    } else {
        json!(value)
    }
}

/// What kind of failure it was, never text that could carry a URL, an address or a header.
fn error_type(error: OutboundError) -> &'static str {
    match error {
        OutboundError::InvalidUrl(_) => "InvalidUrl",
        OutboundError::AddressBlocked => "AddressBlocked",
        OutboundError::DnsFailed => "DnsFailed",
        OutboundError::ConnectFailed => "ConnectFailed",
        OutboundError::TlsFailed => "TlsFailed",
        OutboundError::Timeout => "TimeoutError",
        OutboundError::HttpFailed => "HttpFailed",
        OutboundError::ResponseTooLarge => "ResponseTooLarge",
        OutboundError::InvalidResponse(_) => "InvalidResponse",
    }
}

/// A response header cut to `most` UTF-16 code units (`classifier.ts responded`).
fn header(headers: &HeaderMap, name: &str, most: usize) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?;
    Some(utf16_prefix(value, most).to_owned())
}

/// `calls.ts text`: a non-empty string cut to `most` UTF-16 code units, or nothing.
fn text(value: Option<&str>, most: usize) -> Option<&str> {
    value
        .filter(|value| !value.is_empty())
        .map(|value| utf16_prefix(value, most))
}

/// The longest prefix of at most `most` UTF-16 code units that ends on a character.
fn utf16_prefix(value: &str, most: usize) -> &str {
    let mut units = 0_usize;
    for (at, c) in value.char_indices() {
        units = units.saturating_add(c.len_utf16());
        if units > most {
            return value.get(..at).unwrap_or(value);
        }
    }
    value
}

/// `min(JEVF_DEADLINE_MS, 500)` while a send waits; with `until` (no caller waits) the configured
/// deadline cut to what is left of the run's budget, never below the accept path's.
fn request_deadline(configured_ms: u32, until_ms: Option<i64>, now_ms: i64) -> Duration {
    let accept = i64::from(ACCEPT_DEADLINE_MS);
    let budget = until_ms.map_or(accept, |until| until.saturating_sub(now_ms).max(accept));
    let ms = i64::from(configured_ms).min(budget);
    Duration::from_millis(u64::try_from(ms).unwrap_or(u64::from(ACCEPT_DEADLINE_MS)))
}

// ----- The classifier's request -------------------------------------------------------------------

/// `JSON.stringify` of a string.
fn json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
}

/// `JSON.stringify(value.slice(0, most))`: the first `most` UTF-16 code units. A cut inside a
/// surrogate pair leaves its first half, which JSON.stringify writes as an escape.
fn json_utf16_prefix(value: &str, most: usize) -> String {
    let mut units = 0_usize;
    let mut end = value.len();
    let mut lone: Option<u16> = None;
    for (at, c) in value.char_indices() {
        let width = c.len_utf16();
        if units.saturating_add(width) > most {
            end = at;
            if units < most {
                let mut pair = [0_u16; 2];
                lone = c.encode_utf16(&mut pair).first().copied();
            }
            break;
        }
        units = units.saturating_add(width);
    }
    let mut out = json_string(value.get(..end).unwrap_or(value));
    if let Some(unit) = lone {
        out.pop();
        out.push_str(&format!("\\u{unit:04x}\""));
    }
    out
}

fn js_number_text(value: f64) -> String {
    crate::reads::audience_campaigns::js_number(value).unwrap_or_else(|| "null".to_owned())
}

/// What every window's request says about the message, as JSON (`classifier.ts classifierState`).
struct RequestHead {
    from: String,
    kind: String,
    subject: String,
    signals: String,
}

impl RequestHead {
    /// A message that need not pass (`required` false) has its sender cut at 100 and its subject
    /// at 200 UTF-16 code units.
    fn new(snapshot: &ScreenSnapshot<'_>, required: bool, overlap: Option<f64>) -> Self {
        let sender = copy(&formatted_sender(snapshot.from, snapshot.from_name));
        let subject = copy(snapshot.subject);
        let (from, subject) = if required {
            (json_string(&sender), json_string(&subject))
        } else {
            (
                json_utf16_prefix(&sender, 100),
                json_utf16_prefix(&subject, 200),
            )
        };
        let mut signals = format!("{{\"recipients\":{}", snapshot.recipients);
        if let Some(overlap) = overlap {
            signals.push_str(",\"textHtmlOverlap\":");
            signals.push_str(&js_number_text(overlap));
        }
        signals.push('}');
        Self {
            from,
            kind: json_string(snapshot.kind),
            subject,
            signals,
        }
    }

    /// `JSON.stringify({ model, state, questions })` for one window, in TypeScript's key order.
    fn request(&self, model: &str, window: &str) -> String {
        let window = json_string(window);
        let mut out = String::with_capacity(
            QUESTIONS_JSON.len() + window.len() + self.from.len() + self.subject.len() + 160,
        );
        out.push_str("{\"model\":");
        out.push_str(&json_string(model));
        out.push_str(",\"state\":{\"email\":{\"from\":");
        out.push_str(&self.from);
        out.push_str(",\"kind\":");
        out.push_str(&self.kind);
        out.push_str(",\"subject\":");
        out.push_str(&self.subject);
        out.push_str(",\"body\":");
        out.push_str(&window);
        out.push_str("},\"signals\":");
        out.push_str(&self.signals);
        out.push_str("},\"questions\":");
        out.push_str(QUESTIONS_JSON);
        out.push('}');
        out
    }
}

// ----- The classifier's answer --------------------------------------------------------------------
// TypeScript reads an answer with `JSON.parse(Buffer.concat(chunks).toString())` and takes
// `parsed?.answers?.harm?.noul` and `parsed?.model`. A strict parser refuses answers JSON.parse
// accepts (nesting past 128, numbers past a double's range, lone surrogate escapes, bytes that are
// not UTF-8) and would hold mail TypeScript passes, so the text is scanned here by JSON.parse's own
// rules, without recursion, keeping only those two values (the last of duplicate keys wins).

/// The harm score and the verdict's model, or nothing for an answer without a valid score.
fn read_answer(body: &[u8], configured_model: &str) -> Option<(f64, String)> {
    let answer = parse_answer(body)?;
    let score = answer.score?;
    if !score.is_finite() || !(0.0..=1.0).contains(&score) {
        return None;
    }
    // Only a model identifier may enter verdicts or logs; an upstream can return anything.
    let model = answer
        .model
        .filter(|model| {
            (1..=100).contains(&model.len())
                && model.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
                })
        })
        .unwrap_or_else(|| configured_model.to_owned());
    // JSON.stringify stores -0 as 0.
    Some((if score == 0.0 { 0.0 } else { score }, model))
}

struct Answer {
    score: Option<f64>,
    model: Option<String>,
}

/// What the value being read is, by where it sits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Other,
    Root,
    Answers,
    Harm,
    Noul,
    Model,
}

#[derive(Clone, Copy)]
enum Frame {
    Array,
    /// An object, as the value of this slot (`Root`, `Answers`, `Harm` or `Other`).
    Object(Slot),
}

/// What the scan has kept so far, each reset when its key appears again.
#[derive(Default)]
struct Kept {
    /// `noul` of the `harm` object being read, then `harm.noul` of the `answers` object being
    /// read, then `answers.harm.noul` of the text.
    noul: Option<f64>,
    harm: Option<f64>,
    score: Option<f64>,
    model: Option<String>,
}

impl Kept {
    fn opened(&mut self, role: Slot) {
        match role {
            Slot::Answers => self.harm = None,
            Slot::Harm => self.noul = None,
            _ => {}
        }
    }

    fn closed(&mut self, role: Slot) {
        match role {
            Slot::Answers => self.score = self.harm,
            Slot::Harm => self.harm = self.noul,
            _ => {}
        }
    }

    /// The slot of the value after `key` in an object of `role`.
    fn key(&mut self, role: Slot, key: &str) -> Slot {
        match (role, key) {
            (Slot::Root, "answers") => {
                self.score = None;
                Slot::Answers
            }
            (Slot::Root, "model") => {
                self.model = None;
                Slot::Model
            }
            (Slot::Answers, "harm") => {
                self.harm = None;
                Slot::Harm
            }
            (Slot::Harm, "noul") => {
                self.noul = None;
                Slot::Noul
            }
            _ => Slot::Other,
        }
    }
}

struct Scan<'a> {
    text: &'a str,
    at: usize,
}

impl Scan<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        if found {
            self.at += 1;
        }
        found
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    fn literal(&mut self, word: &str) -> Option<()> {
        let rest = self.text.as_bytes().get(self.at..)?;
        if !rest.starts_with(word.as_bytes()) {
            return None;
        }
        self.at += word.len();
        Some(())
    }

    /// A number token, as `Number` reads it (past a double's range it is an infinity).
    fn number(&mut self) -> Option<f64> {
        let start = self.at;
        self.eat(b'-');
        match self.peek()? {
            b'0' => self.at += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.eat(b'.') && self.digits() == 0 {
            return None;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        self.text.get(start..self.at)?.parse::<f64>().ok()
    }

    /// A string token, from its opening quote, unescaped into `out`. Half a surrogate pair reads as
    /// U+FFFD: it can be neither a key this scan looks for nor part of a model name.
    fn string(&mut self, out: &mut String) -> Option<()> {
        const REPLACEMENT: char = '\u{fffd}';
        out.clear();
        self.at += 1;
        let mut high: Option<u32> = None;
        loop {
            let byte = self.peek()?;
            if byte == b'\\' {
                self.at += 1;
                let escape = self.peek()?;
                self.at += 1;
                if escape == b'u' {
                    let hex = self.text.as_bytes().get(self.at..self.at + 4)?;
                    let mut unit = 0_u32;
                    for digit in hex {
                        unit = unit * 16 + char::from(*digit).to_digit(16)?;
                    }
                    self.at += 4;
                    match unit {
                        0xd800..=0xdbff => {
                            if high.replace(unit).is_some() {
                                out.push(REPLACEMENT);
                            }
                        }
                        0xdc00..=0xdfff => {
                            let pair = high
                                .take()
                                .map(|high| 0x10000 + ((high - 0xd800) << 10) + (unit - 0xdc00));
                            out.push(pair.and_then(char::from_u32).unwrap_or(REPLACEMENT));
                        }
                        _ => {
                            if high.take().is_some() {
                                out.push(REPLACEMENT);
                            }
                            out.push(char::from_u32(unit).unwrap_or(REPLACEMENT));
                        }
                    }
                    continue;
                }
                let plain = match escape {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    _ => return None,
                };
                if high.take().is_some() {
                    out.push(REPLACEMENT);
                }
                out.push(plain);
                continue;
            }
            if high.take().is_some() {
                out.push(REPLACEMENT);
            }
            match byte {
                b'"' => {
                    self.at += 1;
                    return Some(());
                }
                0..=0x1f => return None,
                _ => {
                    let c = self.text.get(self.at..)?.chars().next()?;
                    out.push(c);
                    self.at += c.len_utf8();
                }
            }
        }
    }

    /// An object's next key and its colon: the slot of the value that follows.
    fn key(&mut self, role: Slot, kept: &mut Kept, name: &mut String) -> Option<Slot> {
        self.skip_space();
        if self.peek()? != b'"' {
            return None;
        }
        self.string(name)?;
        self.skip_space();
        if !self.eat(b':') {
            return None;
        }
        Some(kept.key(role, name))
    }
}

/// The two values TypeScript reads from an answer, or nothing when JSON.parse would refuse it.
fn parse_answer(body: &[u8]) -> Option<Answer> {
    // As Buffer.toString: bytes that are not UTF-8 read as U+FFFD, and a BOM stays (and is refused).
    let text = String::from_utf8_lossy(body);
    let mut scan = Scan { text: &text, at: 0 };
    let mut kept = Kept::default();
    let mut open: Vec<Frame> = Vec::new();
    let mut slot = Slot::Root;
    let mut name = String::new();
    loop {
        // A value.
        scan.skip_space();
        let mut inside = false;
        match scan.peek()? {
            b'{' => {
                scan.at += 1;
                let role = match slot {
                    Slot::Root | Slot::Answers | Slot::Harm => slot,
                    _ => Slot::Other,
                };
                kept.opened(role);
                scan.skip_space();
                if scan.eat(b'}') {
                    kept.closed(role);
                } else {
                    open.push(Frame::Object(role));
                    slot = scan.key(role, &mut kept, &mut name)?;
                    inside = true;
                }
            }
            b'[' => {
                scan.at += 1;
                scan.skip_space();
                if !scan.eat(b']') {
                    open.push(Frame::Array);
                    slot = Slot::Other;
                    inside = true;
                }
            }
            b'"' => {
                scan.string(&mut name)?;
                if slot == Slot::Model {
                    kept.model = Some(name.clone());
                }
            }
            b'-' | b'0'..=b'9' => {
                let value = scan.number()?;
                if slot == Slot::Noul {
                    kept.noul = Some(value);
                }
            }
            b't' => scan.literal("true")?,
            b'f' => scan.literal("false")?,
            b'n' => scan.literal("null")?,
            _ => return None,
        }
        if inside {
            continue;
        }
        // What follows a value: the end of the text, or of containers, or the next member.
        loop {
            scan.skip_space();
            let Some(frame) = open.last().copied() else {
                return (scan.at == scan.text.len()).then_some(Answer {
                    score: kept.score,
                    model: kept.model,
                });
            };
            match (frame, scan.peek()?) {
                (Frame::Object(role), b',') => {
                    scan.at += 1;
                    slot = scan.key(role, &mut kept, &mut name)?;
                    break;
                }
                (Frame::Object(role), b'}') => {
                    scan.at += 1;
                    open.pop();
                    kept.closed(role);
                }
                (Frame::Array, b',') => {
                    scan.at += 1;
                    slot = Slot::Other;
                    break;
                }
                (Frame::Array, b']') => {
                    scan.at += 1;
                    open.pop();
                }
                _ => return None,
            }
        }
    }
}

// ----- The sender as the classifier and the verdict key see it ------------------------------------

/// `Default_Ignorable_Code_Point` (Unicode `DerivedCoreProperties.txt`), sorted for binary search.
const DEFAULT_IGNORABLE: [(u32, u32); 17] = [
    (0xAD, 0xAD),
    (0x34F, 0x34F),
    (0x61C, 0x61C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

fn default_ignorable(c: char) -> bool {
    let code = u32::from(c);
    DEFAULT_IGNORABLE
        .binary_search_by(|&(first, last)| {
            if code < first {
                Cmp::Greater
            } else if code > last {
                Cmp::Less
            } else {
                Cmp::Equal
            }
        })
        .is_ok()
}

fn is_format(c: char) -> bool {
    matches!(c.general_category(), GeneralCategory::Format)
}

fn is_mark(c: char) -> bool {
    matches!(c.general_category_group(), GeneralCategoryGroup::Mark)
}

/// ECMAScript's `\s`.
fn js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// `outbound-content.ts CONFUSABLES`: Unicode TR39 confusables whose prototype is `a`, `A`, `@`,
/// an angle bracket or one of TR39's angle bracket exemplars, sorted for binary search.
const CONFUSABLES: [(char, &str); 80] = [
    ('\u{251}', "a"),
    ('\u{2c2}', "<"),
    ('\u{2c3}', ">"),
    ('\u{391}', "A"),
    ('\u{3b1}', "a"),
    ('\u{410}', "A"),
    ('\u{430}', "a"),
    ('\u{13aa}', "A"),
    ('\u{15c5}', "A"),
    ('\u{2039}', "<"),
    ('\u{203a}', ">"),
    ('\u{226a}', "<<"),
    ('\u{226b}', ">>"),
    ('\u{22d6}', "<\u{b7}"),
    ('\u{22d7}', "\u{b7}>"),
    ('\u{22d8}', "<<<"),
    ('\u{22d9}', ">>>"),
    ('\u{237a}', "a"),
    ('\u{276e}', "<"),
    ('\u{276f}', ">"),
    ('\u{27e8}', "\u{276c}"),
    ('\u{27e9}', "\u{276d}"),
    ('\u{2a20}', ">>"),
    ('\u{2aa5}', "><"),
    ('\u{3008}', "\u{276c}"),
    ('\u{3009}', "\u{276d}"),
    ('\u{31db}', "\u{276c}"),
    ('\u{a4ee}', "A"),
    ('\u{ab64}', "a"),
    ('\u{fe64}', "<"),
    ('\u{fe65}', ">"),
    ('\u{fe6b}', "@"),
    ('\u{ff1c}', "<"),
    ('\u{ff1e}', ">"),
    ('\u{ff20}', "@"),
    ('\u{ff21}', "A"),
    ('\u{ff41}', "a"),
    ('\u{102a0}', "A"),
    ('\u{16f40}', "A"),
    ('\u{1ccd6}', "A"),
    ('\u{1d236}', "<"),
    ('\u{1d237}', ">"),
    ('\u{1d400}', "A"),
    ('\u{1d41a}', "a"),
    ('\u{1d434}', "A"),
    ('\u{1d44e}', "a"),
    ('\u{1d468}', "A"),
    ('\u{1d482}', "a"),
    ('\u{1d49c}', "A"),
    ('\u{1d4b6}', "a"),
    ('\u{1d4d0}', "A"),
    ('\u{1d4ea}', "a"),
    ('\u{1d504}', "A"),
    ('\u{1d51e}', "a"),
    ('\u{1d538}', "A"),
    ('\u{1d552}', "a"),
    ('\u{1d56c}', "A"),
    ('\u{1d586}', "a"),
    ('\u{1d5a0}', "A"),
    ('\u{1d5ba}', "a"),
    ('\u{1d5d4}', "A"),
    ('\u{1d5ee}', "a"),
    ('\u{1d608}', "A"),
    ('\u{1d622}', "a"),
    ('\u{1d63c}', "A"),
    ('\u{1d656}', "a"),
    ('\u{1d670}', "A"),
    ('\u{1d68a}', "a"),
    ('\u{1d6a8}', "A"),
    ('\u{1d6c2}', "a"),
    ('\u{1d6e2}', "A"),
    ('\u{1d6fc}', "a"),
    ('\u{1d71c}', "A"),
    ('\u{1d736}', "a"),
    ('\u{1d756}', "A"),
    ('\u{1d770}', "a"),
    ('\u{1d790}', "A"),
    ('\u{1d7aa}', "a"),
    ('\u{1df5a}', "a"),
    ('\u{1df6a}', "A"),
];

/// `outbound-content.ts CONTROL`: characters a display name may not carry.
fn name_control(c: char) -> bool {
    matches!(
        c,
        '\0'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{180e}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

/// `outbound-content.ts foldedDisplayName`: the name as a client could read it, for the check
/// that it holds no address or angle-bracketed route.
fn folded_display_name(value: &str) -> String {
    // TR39's skeleton: NFD, format characters removed, each confusable replaced, NFD again.
    let mut skeleton = String::with_capacity(value.len());
    for c in value.nfd() {
        if is_format(c) {
            continue;
        }
        let confusable = CONFUSABLES
            .binary_search_by(|(from, _)| from.cmp(&c))
            .ok()
            .and_then(|at| CONFUSABLES.get(at));
        match confusable {
            Some((_, prototype)) => skeleton.push_str(prototype),
            None => skeleton.push(c),
        }
    }
    // A circled a is an @ before NFKC reads it as the letter.
    let circled: String = skeleton
        .nfd()
        .map(|c| {
            if matches!(c, '\u{24b6}' | '\u{24d0}' | '\u{1f150}') {
                '@'
            } else {
                c
            }
        })
        .collect();
    let chars: Vec<char> = circled.nfkc().collect::<String>().nfd().collect();
    let mut out = String::with_capacity(chars.len());
    let mut at = 0_usize;
    while let Some(&c) = chars.get(at) {
        at += 1;
        if matches!(c, 'a' | 'A') {
            // An a under a combining enclosing mark is an @, with every mark up to the last one.
            let rest = chars.get(at..).unwrap_or_default();
            let marks = rest.iter().take_while(|mark| is_mark(**mark)).count();
            let enclosing = rest.get(..marks).unwrap_or_default().iter().rposition(
                |mark| matches!(*mark, '\u{20dd}'..='\u{20e0}' | '\u{20e2}'..='\u{20e4}'),
            );
            if let Some(last) = enclosing {
                out.push('@');
                at += last + 1;
                continue;
            }
        }
        let c = match c {
            '\u{276c}' => '<',
            '\u{276d}' => '>',
            other => other,
        };
        if !is_mark(c) && !is_format(c) {
            out.push(c);
        }
    }
    out
}

/// `sending/schemas.ts FromName` for a name that is not an RFC 2047 encoded word: at most 200
/// UTF-16 code units, no control characters, and nothing that reads as an address.
fn display_name_allowed(name: &str) -> bool {
    name.encode_utf16().count() <= 200
        && !name.chars().any(name_control)
        && !folded_display_name(name).contains(['@', '<', '>'])
}

/// `api/src/sending/mime.ts formattedSender` (unfolded): the bare address, or the display name
/// quoted (printable ASCII) or as RFC 2047 encoded words of at most 42 UTF-8 bytes, then the address.
///
/// A name holding `=?` (itself an encoded word, which TypeScript decodes with postal-mime before
/// formatting) is outside the R8a contract (`send.rs display_name`) and reads here as a name that
/// no longer passes the policy: the bare address. Callers must leave such a send to TypeScript.
pub(crate) fn formatted_sender(from: &str, from_name: Option<&str>) -> String {
    let Some(name) = from_name.filter(|name| !name.is_empty()) else {
        return from.to_owned();
    };
    if name.contains("=?") || !display_name_allowed(name) {
        return from.to_owned();
    }
    if name.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        let mut out = String::with_capacity(name.len() + from.len() + 5);
        out.push('"');
        for c in name.chars() {
            if matches!(c, '"' | '\\') {
                out.push('\\');
            }
            out.push(c);
        }
        out.push_str("\" <");
        out.push_str(from);
        out.push('>');
        return out;
    }
    let word = |chunk: &str| {
        format!(
            "=?UTF-8?B?{}?=",
            crate::reads::webhook_crypto::base64_encode(chunk.as_bytes())
        )
    };
    let mut words: Vec<String> = Vec::new();
    let mut chunk = String::new();
    for c in name.chars() {
        if chunk.len() + c.len_utf8() > 42 {
            words.push(word(&chunk));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        words.push(word(&chunk));
    }
    format!("{} <{from}>", words.join(" "))
}

/// `screened-html.ts screenedText`: a probation copy's subject, text and sender name, without the
/// bidi embedding, override and isolate controls (U+202A to U+202E, U+2066 to U+2069) that reorder
/// what a reader sees. A probation sender's mail is screened, keyed and delivered as this copy, so
/// the caller builds its `ScreenSnapshot` from these fields, not from the mail as submitted.
pub(crate) fn probation_text(value: &str) -> String {
    value
        .chars()
        .filter(|&c| !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .collect()
}

// ----- The text as the screen reads it ------------------------------------------------------------
/// The text as a reader sees it: compatibility forms folded (NFKC), and the characters that draw
/// nothing (format controls, nonspacing marks and other default-ignorable code points) removed.
pub(crate) fn normalize(input: &str) -> String {
    input
        .nfkc()
        .filter(|&c| {
            !matches!(
                c.general_category(),
                GeneralCategory::Format | GeneralCategory::NonspacingMark
            ) && !default_ignorable(c)
        })
        .collect()
}

/// Whitespace runs as one space, none at either end.
fn collapsed(chars: impl Iterator<Item = char>) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in chars {
        if js_space(c) {
            gap = !out.is_empty();
        } else {
            if gap {
                out.push(' ');
                gap = false;
            }
            out.push(c);
        }
    }
    out
}

/// `classifier.ts copy` (the sender and the subject): normalized, split into sentences at line
/// breaks and at whitespace after `.`, `!` or `?`, each sentence once, in first-seen order.
pub(crate) fn copy(input: &str) -> String {
    let chars: Vec<char> = normalize(input).chars().collect();
    let mut sentences: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut keep = |piece: &[char]| {
        let sentence = collapsed(piece.iter().copied());
        if !sentence.is_empty() && seen.insert(sentence.clone()) {
            sentences.push(sentence);
        }
    };
    let (mut start, mut at) = (0_usize, 0_usize);
    while let Some(&c) = chars.get(at) {
        // /\n+|(?<=[.!?])\s+/: a run of line breaks, else a run of whitespace after a full stop.
        let line_break = c == '\n';
        let after_stop = js_space(c)
            && at
                .checked_sub(1)
                .and_then(|before| chars.get(before))
                .is_some_and(|before| matches!(*before, '.' | '!' | '?'));
        if !line_break && !after_stop {
            at += 1;
            continue;
        }
        let run = chars
            .get(at..)
            .unwrap_or_default()
            .iter()
            .take_while(|c| {
                if line_break {
                    **c == '\n'
                } else {
                    js_space(**c)
                }
            })
            .count();
        keep(chars.get(start..at).unwrap_or_default());
        at += run;
        start = at;
    }
    keep(chars.get(start..).unwrap_or_default());
    sentences.join(" ")
}

/// `classifier.ts screenTextSignals project` (the body): normalized, whitespace collapsed. Order and
/// repetitions stay: dropping a repeated sentence could make an over-limit message appear to fit.
pub(crate) fn project(input: &str) -> String {
    collapsed(normalize(input).chars())
}

pub(crate) fn chunks_for(limit_bytes: usize) -> usize {
    let width = MAX_BODY_BYTES - MAX_SIGNAL_BYTES - 1;
    let step = width - OVERLAP_BYTES - 6;
    1 + limit_bytes.saturating_sub(width).div_ceil(step)
}

pub(crate) fn measure_plain_screen(text: Option<&str>, raw: Option<&str>) -> ScreenMeasure {
    measure_screen_parts("", Vec::new(), text, raw)
}

/// `classifier.ts measureScreen`: reads HTML via the bounded shared reader when present, then
/// combines rendered text, plain text, raw MIME, and link/mismatch signals.
pub(crate) fn measure_screen(
    html: Option<&str>,
    text: Option<&str>,
    raw: Option<&str>,
) -> Result<ScreenMeasure, crate::html_screen::ReadHtmlError> {
    if let Some(html) = html.filter(|h| !h.is_empty()) {
        let read = crate::html_screen::read_html_signals(html)?;
        let mut signals = read.mismatches;
        signals.extend(read.hosts);
        Ok(measure_screen_parts(&read.text, signals, text, raw))
    } else {
        Ok(measure_plain_screen(text, raw))
    }
}

/// `screened-html.ts VISIBLE_WORDS` over the lower-cased text: runs of letters and digits.
fn visible_words(text: &str) -> HashSet<String> {
    let mut words = HashSet::new();
    let mut word = String::new();
    for c in text.to_lowercase().chars() {
        let letter = matches!(
            c.general_category_group(),
            GeneralCategoryGroup::Letter | GeneralCategoryGroup::Number
        ) && !default_ignorable(c);
        if letter {
            word.push(c);
        } else if !word.is_empty() {
            words.insert(std::mem::take(&mut word));
        }
    }
    if !word.is_empty() {
        words.insert(word);
    }
    words
}

/// What the screen reads of a message (`classifier.ts measureScreen` after `readHtml`):
/// `rendered_html` is the text an HTML body shows, `signals` its link signals.
pub(crate) fn measure_screen_parts(
    rendered_html: &str,
    signals: Vec<String>,
    text: Option<&str>,
    raw: Option<&str>,
) -> ScreenMeasure {
    let rendered = project(rendered_html);
    let plain = project(text.unwrap_or_default());
    let raw = project(raw.unwrap_or_default());
    // How much of the text part's vocabulary the HTML shares (Jaccard), when both have words.
    let (text_words, html_words) = (visible_words(&plain), visible_words(&rendered));
    let text_html_overlap = if text_words.is_empty() || html_words.is_empty() {
        None
    } else {
        let common = text_words.intersection(&html_words).count();
        let either = text_words.len() + html_words.len() - common;
        Some(common as f64 / either as f64)
    };
    let content = [rendered.as_str(), plain.as_str(), raw.as_str()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let screened_bytes = content.len();
    ScreenMeasure {
        signals,
        content,
        text_html_overlap,
        screened_bytes,
    }
}

/// Refuses a message the screen cannot read within a limit; `index` names a batch item.
pub(crate) fn assert_screenable(
    measure: &ScreenMeasure,
    limit_bytes: usize,
    scope: ScreenScope,
    index: Option<usize>,
) -> Result<(), ScreenRefusal> {
    let joined = measure.signals.iter().map(String::len).sum::<usize>()
        + measure.signals.len().saturating_sub(1);
    if measure.signals.len() > MAX_SIGNALS || joined > MAX_SIGNAL_BYTES {
        return Err(ScreenRefusal::TooManyHosts {
            link_hosts: measure.signals.len(),
            link_host_limit: MAX_SIGNALS,
            index,
        });
    }
    if measure.screened_bytes > limit_bytes {
        return Err(ScreenRefusal::TooLarge {
            screened_bytes: measure.screened_bytes,
            limit_bytes,
            scope,
            index,
        });
    }
    Ok(())
}

/// `classifier.ts completeBodies`: the windows of a message's text, each at most `MAX_BODY_BYTES`
/// with the link signals repeated in front, each after the first starting `OVERLAP_BYTES` back,
/// all cut on UTF-8 boundaries.
pub(crate) fn complete_bodies(
    content: &str,
    links: &str,
    limit_bytes: usize,
    scope: ScreenScope,
    index: Option<usize>,
) -> Result<Vec<String>, ScreenRefusal> {
    let too_large = || ScreenRefusal::TooLarge {
        screened_bytes: content.len(),
        limit_bytes,
        scope,
        index,
    };
    if content.len() > limit_bytes {
        return Err(too_large());
    }
    if links.len() > MAX_SIGNAL_BYTES {
        return Err(ScreenRefusal::TooManyHosts {
            link_hosts: links.split('\n').count(),
            link_host_limit: MAX_SIGNALS,
            index,
        });
    }
    let prefix = if links.is_empty() {
        String::new()
    } else {
        format!("{links}\n")
    };
    let most = chunks_for(limit_bytes);
    // At least 4,999 bytes, since the signals were just held to 3,000.
    let width = MAX_BODY_BYTES.saturating_sub(prefix.len());
    let mut bodies: Vec<String> = Vec::new();
    let mut start = 0_usize;
    loop {
        if bodies.len() == most {
            return Err(too_large());
        }
        let mut end = content.len().min(start.saturating_add(width));
        while end > start && !content.is_char_boundary(end) {
            end -= 1;
        }
        let Some(window) = content.get(start..end) else {
            return Err(too_large());
        };
        bodies.push(format!("{prefix}{window}"));
        if end == content.len() {
            return Ok(bodies);
        }
        let mut next = end.saturating_sub(OVERLAP_BYTES);
        while next > 0 && !content.is_char_boundary(next) {
            next -= 1;
        }
        // Never true while a window is wider than its overlap; a window that made no progress
        // would repeat forever.
        if next <= start {
            return Err(too_large());
        }
        start = next;
    }
}

/// Verdicts for a different question, endpoint, model or cutoff cannot be reused
/// (`classifier.ts policyKey`). Always the primary's: the secondary never forks the key.
#[allow(dead_code)]
pub(crate) fn policy_key_json(cfg: Option<&ScreenConfig>) -> Value {
    let model = cfg.map_or(Value::Null, |cfg| {
        json!([
            cfg.jevf.endpoint,
            cfg.jevf.model,
            number(cfg.jevf.threshold)
        ])
    });
    json!(["harm-v1", model])
}

/// What `screen_key` hashes: `JSON.stringify([workspaceId, policyKey, required, formattedSender,
/// kind, subject, text, html, raw, recipients])`, an absent part as `null`.
fn screen_key_preimage(
    workspace_id: &str,
    cfg: Option<&ScreenConfig>,
    snapshot: &ScreenSnapshot<'_>,
    required: bool,
) -> String {
    let part = |value: Option<&str>| value.map_or_else(|| "null".to_owned(), json_string);
    let policy = cfg.map_or_else(
        || "null".to_owned(),
        |cfg| {
            format!(
                "[{},{},{}]",
                json_string(&cfg.jevf.endpoint),
                json_string(&cfg.jevf.model),
                js_number_text(cfg.jevf.threshold)
            )
        },
    );
    format!(
        "[{},[\"harm-v1\",{policy}],{required},{},{},{},{},{},{},{}]",
        json_string(workspace_id),
        json_string(&formatted_sender(snapshot.from, snapshot.from_name)),
        json_string(snapshot.kind),
        json_string(snapshot.subject),
        part(snapshot.text),
        part(snapshot.html),
        part(snapshot.raw),
        snapshot.recipients
    )
}

/// A snapshot's verdict key (its verdict's digest): everything the classifier is sent for it, and
/// the policy and workspace it is judged under.
pub(crate) fn screen_key(
    workspace_id: &str,
    cfg: Option<&ScreenConfig>,
    snapshot: &ScreenSnapshot<'_>,
    required: bool,
) -> String {
    crate::auth::digest(&screen_key_preimage(workspace_id, cfg, snapshot, required))
}

/// A flagged window wins over a clean one, even if the clean model gave a higher raw score.
pub(crate) fn decisive_verdict(a: ScreenResult, b: ScreenResult) -> ScreenResult {
    let (flagged_a, flagged_b) = (a.spam >= a.threshold, b.spam >= b.threshold);
    if flagged_a != flagged_b {
        return if flagged_a { a } else { b };
    }
    if a.spam >= b.spam { a } else { b }
}

/// `toLocaleString('en-US')` of an integer.
fn grouped(value: i128) -> String {
    let digits = value.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if value < 0 {
        out.push('-');
    }
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// `classifier.ts tooLarge` and `tooManyHosts`: 422 `CONTENT_TOO_LARGE_TO_SCREEN` with the measured
/// size and the limit, so the sender knows how much to cut.
pub(crate) fn screen_refusal_to_failure(refusal: &ScreenRefusal) -> Failure {
    let wide = |value: usize| i128::try_from(value).unwrap_or(i128::MAX);
    let (message, detail, index) = match *refusal {
        ScreenRefusal::TooLarge {
            screened_bytes,
            limit_bytes,
            scope,
            index,
        } => (
            format!(
                "The screened text is {} UTF-8 bytes; Hosted sending screens at most {} per {}. It counts the HTML's text (with its alt and title text), the text part and raw MIME. Shorten the copy by {} bytes.",
                grouped(wide(screened_bytes)),
                grouped(wide(limit_bytes)),
                scope.as_str(),
                grouped(wide(screened_bytes) - wide(limit_bytes)),
            ),
            Some(ScreenLimit::Bytes {
                screened_bytes,
                limit_bytes,
                index,
            }),
            index,
        ),
        ScreenRefusal::TooManyHosts {
            link_hosts,
            link_host_limit,
            index,
        } => (
            format!(
                "The message links to or loads {link_hosts} distinct hosts (counting link labels that name another host); Hosted sending screens at most {link_host_limit}, with {} bytes of host names in all. Link to fewer domains.",
                grouped(wide(MAX_SIGNAL_BYTES)),
            ),
            Some(ScreenLimit::Hosts {
                link_hosts,
                link_host_limit,
                index,
            }),
            index,
        ),
        ScreenRefusal::Unreadable { index } => (
            "Shorten the message so Hosted sending can screen it.".to_owned(),
            None,
            index,
        ),
    };
    let mut failure = Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "CONTENT_TOO_LARGE_TO_SCREEN",
        message,
    );
    failure.item = index.and_then(|index| u16::try_from(index).ok());
    failure.details = detail.map(|d| Box::new(Details::ScreenLimit(vec![d])));
    failure
}

#[allow(dead_code)]
pub(crate) fn unavailable_failure() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "CONTENT_SCREEN_UNAVAILABLE",
        "Content screening is temporarily unavailable; retry shortly.",
    )
    .retry("30")
}

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        LazyLock::force(&CALLS_SETTINGS),
        LazyLock::force(&CALLS_INSERT),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{JevfEndpointConfig, JevfSecondaryConfig, ScreenMode};
    use crate::outbound::HttpResponse;

    const CLASSIFIER: &str = include_str!("../../fixtures/hosted/classifier.json");
    const REFUSALS: &str = include_str!("../../fixtures/hosted/refusals.json");
    const VECTORS: [&str; 4] = [
        include_str!("../../fixtures/hosted/vectors-screen-1.json"),
        include_str!("../../fixtures/hosted/vectors-screen-2.json"),
        include_str!("../../fixtures/hosted/vectors-screen-3.json"),
        include_str!("../../fixtures/hosted/vectors-screen-4.json"),
    ];
    const ENDPOINT: &str = "https://jevf-inference.opencode.ai/v1/systemone";

    fn config(threshold: f64, secondary: bool) -> ScreenConfig {
        ScreenConfig {
            mode: ScreenMode::Reject,
            jevf: JevfEndpointConfig::for_test(
                "fixture-classifier-key",
                ENDPOINT,
                "jevf",
                threshold,
                5_000,
            ),
            secondary: secondary.then(|| {
                JevfSecondaryConfig::for_test(
                    "fixture-secondary-key",
                    "https://secondary.example/v1/systemone",
                    "jevf-b",
                )
            }),
        }
    }

    fn plain<'a>(subject: &'a str, text: &'a str) -> ScreenSnapshot<'a> {
        ScreenSnapshot {
            from: "sender@example.com",
            from_name: None,
            kind: "transactional",
            subject,
            text: Some(text),
            html: None,
            raw: None,
            recipients: 1,
        }
    }

    fn request<'a>(
        cfg: &'a ScreenConfig,
        limits: &'a ScreenLimits,
        overrides: &'a OverridesCache,
        snapshot: &'a ScreenSnapshot<'a>,
    ) -> ScreenRequest<'a> {
        ScreenRequest {
            cfg,
            limits,
            overrides,
            multi_tenant: true,
            workspace_id: "ws_test",
            snapshot,
            required: true,
            call: None,
            options: ScreenOptions::default(),
            precomputed_measure: None,
            screen_budget: None,
        }
    }

    fn verdict(spam: f64) -> ScreenResult {
        ScreenResult {
            spam,
            model: "jevf".to_owned(),
            threshold: 0.5,
            digest: None,
        }
    }

    fn count(value: &Value) -> usize {
        usize::try_from(value.as_u64().unwrap()).unwrap()
    }

    fn addresses(body: &Value, field: &str) -> usize {
        match body.get(field) {
            Some(Value::Array(list)) => list.len(),
            Some(Value::String(_)) => 1,
            _ => 0,
        }
    }

    fn unhex(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn answered(status: u16, body: &[u8]) -> Result<PooledResponse, PooledError> {
        Ok(PooledResponse {
            response: HttpResponse {
                status,
                headers: HeaderMap::new(),
                body: body.to_vec(),
            },
            headers_elapsed: Duration::from_millis(7),
        })
    }

    fn failed(error: OutboundError, phase: HttpPhase) -> Result<PooledResponse, PooledError> {
        Err(PooledError {
            error,
            phase,
            http_status: (phase == HttpPhase::Body).then_some(200),
            headers_elapsed: (phase == HttpPhase::Body).then_some(Duration::from_millis(7)),
            response_bytes: 0,
        })
    }

    #[test]
    fn questions_and_limits_are_the_fixtures() {
        let file: Value = serde_json::from_str(CLASSIFIER).unwrap();
        assert_eq!(file["request"]["questionsJson"], QUESTIONS_JSON);
        let questions: Value = serde_json::from_str(QUESTIONS_JSON).unwrap();
        assert_eq!(file["request"]["questions"], questions);
        let measured = &file["measured"];
        assert_eq!(count(&measured["windowBytes"]), MAX_BODY_BYTES);
        assert_eq!(count(&measured["overlapBytes"]), OVERLAP_BYTES);
        assert_eq!(count(&measured["responseCapBytes"]), RESPONSE_CAP_BYTES);
        assert_eq!(count(&measured["windowConcurrency"]), WINDOW_CONCURRENCY);
        assert_eq!(
            count(&measured["verdictCache"]["entries"]),
            CACHE_MAX_ENTRIES
        );
        assert_eq!(measured["verdictCache"]["ttlMs"], CACHE_TTL_MS);
        assert_eq!(measured["deadlineMs"]["default"], ACCEPT_DEADLINE_MS);
        assert_eq!(
            request_deadline(5_000, None, 1_000),
            Duration::from_millis(500)
        );
        assert_eq!(
            request_deadline(100, None, 1_000),
            Duration::from_millis(100)
        );
        assert_eq!(
            request_deadline(5_000, Some(4_000), 1_000),
            Duration::from_millis(3_000)
        );
        assert_eq!(
            request_deadline(5_000, Some(90_000), 1_000),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            request_deadline(5_000, Some(900), 1_000),
            Duration::from_millis(500)
        );
    }

    /// Normalises the sender of an owned single-send vector, matching TypeScript's `normalizeSender`.
    fn normalized_sender(raw: &str, body: &Value) -> (String, Option<String>) {
        if let Some(send) = crate::send::owned(raw.as_bytes(), None) {
            let canonical: Value = serde_json::from_str(&send.canonical()).unwrap();
            return (
                canonical["from"].as_str().unwrap().to_owned(),
                canonical
                    .get("fromName")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            );
        }
        (
            body["from"].as_str().unwrap().to_owned(),
            body.get("fromName")
                .and_then(Value::as_str)
                .map(str::to_owned),
        )
    }

    #[test]
    fn screen_vectors_match_typescript() {
        let cfg = config(0.5, false);
        let (mut vectors, mut requests) = (0, 0);
        for file in VECTORS {
            let file: Value = serde_json::from_str(file).unwrap();
            for vector in file["vectors"].as_array().unwrap() {
                vectors += 1;
                let name = vector["name"].as_str().unwrap();
                let raw = vector["body"].as_str().unwrap();
                let body: Value = serde_json::from_str(raw).unwrap();
                assert!(body.get("html").is_none(), "{name}");
                let (from, from_name) = normalized_sender(raw, &body);
                let text = body.get("text").and_then(Value::as_str);
                let snapshot = ScreenSnapshot {
                    from: &from,
                    from_name: from_name.as_deref(),
                    kind: body
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("transactional"),
                    subject: body["subject"].as_str().unwrap(),
                    text,
                    html: None,
                    raw: None,
                    recipients: addresses(&body, "to")
                        + addresses(&body, "cc")
                        + addresses(&body, "bcc"),
                };
                let limit = count(&vector["measure"]["limitBytes"]);
                let measure = measure_plain_screen(text, None);
                assert_eq!(
                    measure.screened_bytes,
                    count(&vector["measure"]["screenedBytes"]),
                    "{name}"
                );
                assert_eq!(measure.text_html_overlap, None, "{name}");
                let screenable = assert_screenable(&measure, limit, ScreenScope::Message, None);
                let bodies =
                    complete_bodies(&measure.content, "", limit, ScreenScope::Message, None);
                if vector["measure"]["oversize"].as_bool().unwrap() {
                    let refusal = ScreenRefusal::TooLarge {
                        screened_bytes: measure.screened_bytes,
                        limit_bytes: limit,
                        scope: ScreenScope::Message,
                        index: None,
                    };
                    assert_eq!(screenable, Err(refusal.clone()), "{name}");
                    assert_eq!(bodies, Err(refusal), "{name}");
                    continue;
                }
                assert_eq!(screenable, Ok(()), "{name}");
                let bodies = bodies.unwrap();
                assert_eq!(bodies.len(), count(&vector["measure"]["windows"]), "{name}");

                let workspace = vector["cacheKey"]["workspace"].as_str().unwrap();
                assert_eq!(
                    screen_key_preimage(workspace, Some(&cfg), &snapshot, true),
                    vector["cacheKey"]["preimage"].as_str().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    screen_key(workspace, Some(&cfg), &snapshot, true),
                    vector["cacheKey"]["sha256"].as_str().unwrap(),
                    "{name}"
                );

                let required = RequestHead::new(&snapshot, true, None);
                let sent = vector["requests"].as_array().unwrap();
                assert_eq!(sent.len(), bodies.len(), "{name}");
                for (window, request) in sent.iter().enumerate() {
                    requests += 1;
                    assert_eq!(request["url"], ENDPOINT, "{name}");
                    assert_eq!(
                        required.request("jevf", &bodies[window]),
                        request["body"].as_str().unwrap(),
                        "{name} window {window}"
                    );
                }
                // Mail that need not pass: the sender cut at 100, the subject at 200.
                let cut = RequestHead::new(&snapshot, false, None);
                for field in ["requestsByo", "requestsTrusted"] {
                    let Some(sent) = vector[field].as_array() else {
                        continue;
                    };
                    for (window, request) in sent.iter().enumerate() {
                        requests += 1;
                        let want = request
                            .as_str()
                            .or_else(|| request["body"].as_str())
                            .unwrap();
                        assert_eq!(
                            cut.request("jevf", &bodies[window]),
                            want,
                            "{name} {field} window {window}"
                        );
                    }
                }
            }
        }
        assert!(vectors > 100 && requests > vectors, "{vectors} {requests}");
    }

    #[test]
    fn outcome_keys_match_typescript_probation_copies_included() {
        assert_eq!(
            probation_text("a\u{202e}b\u{2066}c\u{2069}\u{200f}d"),
            "abc\u{200f}d"
        );
        let cfg = config(0.5, false);
        let (mut keys, mut copies) = (0, 0);
        for file in VECTORS {
            let file: Value = serde_json::from_str(file).unwrap();
            for vector in file["vectors"].as_array().unwrap() {
                let name = vector["name"].as_str().unwrap();
                let Some(outcomes) = vector["outcomes"].as_object() else {
                    continue;
                };
                for (outcome, ran) in outcomes {
                    let Some(key) = ran.get("cacheKey").filter(|key| key.is_object()) else {
                        continue;
                    };
                    // The built-in domain's run sends a body of its own.
                    let raw = match (outcome.as_str(), ran.get("body").and_then(Value::as_str)) {
                        ("builtin", Some(body)) => body,
                        _ => vector["body"].as_str().unwrap(),
                    };
                    let body: Value = serde_json::from_str(raw).unwrap();
                    let (from, raw_from_name) = normalized_sender(raw, &body);
                    // A probation sender's mail (a built-in domain's always) is screened as its copy.
                    let stripped = matches!(outcome.as_str(), "probation" | "builtin");
                    let clean = |value: &str| {
                        if stripped {
                            probation_text(value)
                        } else {
                            value.to_owned()
                        }
                    };
                    let member = |member: &str| body.get(member).and_then(Value::as_str).map(clean);
                    let from_name = raw_from_name.as_deref().map(clean);
                    let (subject, text) = (member("subject"), member("text"));
                    let snapshot = ScreenSnapshot {
                        from: &from,
                        from_name: from_name.as_deref(),
                        kind: body
                            .get("kind")
                            .and_then(Value::as_str)
                            .unwrap_or("transactional"),
                        subject: subject.as_deref().unwrap(),
                        text: text.as_deref(),
                        html: None,
                        raw: None,
                        recipients: addresses(&body, "to")
                            + addresses(&body, "cc")
                            + addresses(&body, "bcc"),
                    };
                    let required = key["required"].as_bool().unwrap();
                    let workspace = key["workspace"].as_str().unwrap();
                    assert_eq!(
                        screen_key(workspace, Some(&cfg), &snapshot, required),
                        key["sha256"].as_str().unwrap(),
                        "{name} {outcome}"
                    );
                    keys += 1;
                    if key["preimageDiffers"]
                        .as_object()
                        .is_some_and(|differs| !differs.is_empty())
                    {
                        copies += 1;
                    }
                }
            }
        }
        assert!(keys > 500 && copies > 0, "{keys} {copies}");
    }

    #[test]
    fn classifier_answers_read_as_typescript_reads_them() {
        let file: Value = serde_json::from_str(CLASSIFIER).unwrap();
        let parse = &file["responses"]["parse"];
        let rows = parse["rows"].as_array().unwrap();
        assert_eq!(rows.len(), count(&parse["counts"]["rows"]));
        let mut ok = 0;
        for row in rows {
            let name = row["name"].as_str().unwrap();
            let bytes = match row.get("hex") {
                Some(hex) => unhex(hex.as_str().unwrap()),
                None => {
                    let mut text = String::new();
                    for part in row["recipe"].as_array().unwrap() {
                        text.push_str(&part[0].as_str().unwrap().repeat(count(&part[1])));
                    }
                    assert_eq!(text.len(), count(&row["length"]), "{name}");
                    assert_eq!(crate::auth::digest(&text), row["sha256"], "{name}");
                    text.into_bytes()
                }
            };
            let wanted = row["outcome"] == "ok";
            if bytes.len() > RESPONSE_CAP_BYTES {
                // Reading stops past the cap (outbound.rs): invalid whatever the text says.
                assert!(!wanted, "{name}");
                continue;
            }
            assert_eq!(
                parse_answer(&bytes).is_some(),
                row["parses"].as_bool().unwrap(),
                "{name}"
            );
            match read_answer(&bytes, "jevf") {
                Some((score, model)) => {
                    ok += 1;
                    assert!(wanted, "{name}");
                    let text = row["scoreText"].as_str().unwrap();
                    assert_eq!(score, text.parse::<f64>().unwrap(), "{name}");
                    assert!(score.is_sign_positive(), "{name}");
                    assert_eq!(model, row["model"].as_str().unwrap(), "{name}");
                }
                None => assert!(!wanted, "{name}"),
            }
        }
        assert_eq!(ok, count(&parse["counts"]["ok"]));
    }

    #[test]
    fn response_table_answers_and_request_match_typescript() {
        let file: Value = serde_json::from_str(CLASSIFIER).unwrap();
        let responses = &file["responses"];
        let mut read = 0;
        for row in responses["table"].as_array().unwrap() {
            let name = row["name"].as_str().unwrap();
            let Some(raw) = row["answer"].get("raw").and_then(Value::as_str) else {
                continue;
            };
            if raw.len() > RESPONSE_CAP_BYTES {
                continue;
            }
            read += 1;
            let mut timing = Timing::default();
            let answer = timing.read(answered(200, raw.as_bytes()), "jevf");
            assert_eq!(timing.outcome, row["call"][0]["outcome"], "{name}");
            assert_eq!(
                timing.response_bytes,
                Some(count(&row["call"][0]["response_bytes"])),
                "{name}"
            );
            assert_eq!(timing.phase, None, "{name}");
            if let (Ok((spam, model)), Some(stored)) = (answer, row["verdict"].as_object()) {
                assert_eq!(Some(spam), stored["spam"].as_f64(), "{name}");
                assert_eq!(model, stored["model"], "{name}");
            }
        }
        assert!(read > 20, "{read}");

        let sent = &responses["requestBody"]["classifier"]["jevf"];
        let mut snapshot = plain("Your receipt", "Thanks for your order.");
        snapshot.from = "sender@hosted.example";
        let body =
            RequestHead::new(&snapshot, true, None).request("jevf", "Thanks for your order.");
        assert_eq!(body, sent["body"].as_str().unwrap());
        assert_eq!(body.len(), count(&sent["bytes"]));
    }

    #[test]
    fn failures_are_recorded_as_typescript_records_them() {
        let mut timing = Timing::default();
        let message = timing.read(answered(503, b""), "jevf").unwrap_err();
        assert_eq!(message, "The content classifier failed with HTTP 503.");
        assert_eq!(timing.outcome, "http_503");
        assert_eq!(timing.http_status, Some(503));
        assert_eq!(timing.headers_ms, Some(7));
        assert!(timing.counts_against_breaker());

        for (status, counts) in [
            (429, true),
            (500, true),
            (599, true),
            (302, false),
            (400, false),
            (401, false),
            (403, false),
            (404, false),
        ] {
            let mut timing = Timing::default();
            assert!(timing.read(answered(status, b""), "jevf").is_err());
            assert_eq!(timing.outcome, format!("http_{status}"));
            assert_eq!(timing.counts_against_breaker(), counts, "{status}");
        }

        // A 2xx without a body has no score.
        let mut timing = Timing::default();
        assert_eq!(
            timing.read(answered(204, b""), "jevf").unwrap_err(),
            NO_SCORE
        );
        assert_eq!(timing.outcome, "invalid");
        assert!(timing.counts_against_breaker());

        let mut timing = Timing::default();
        let sent = failed(OutboundError::Timeout, HttpPhase::Headers);
        assert_eq!(timing.read(sent, "jevf").unwrap_err(), UNREACHABLE);
        assert_eq!(
            (timing.outcome.as_str(), timing.phase),
            ("timeout", Some("headers"))
        );
        assert_eq!((timing.headers_ms, timing.response_bytes), (None, None));
        assert!(timing.counts_against_breaker());

        let mut timing = Timing::default();
        let sent = failed(OutboundError::Timeout, HttpPhase::Body);
        assert_eq!(timing.read(sent, "jevf").unwrap_err(), UNREACHABLE);
        assert_eq!(
            (timing.outcome.as_str(), timing.phase, timing.http_status),
            ("timeout", Some("body"), Some(200))
        );
        assert_eq!(
            (timing.headers_ms, timing.response_bytes),
            (Some(7), Some(0))
        );

        let mut timing = Timing::default();
        let sent = failed(OutboundError::ConnectFailed, HttpPhase::Headers);
        assert_eq!(timing.read(sent, "jevf").unwrap_err(), UNREACHABLE);
        assert_eq!(
            (timing.outcome.as_str(), timing.phase),
            ("network", Some("headers"))
        );
        assert_eq!(timing.error_type, Some("ConnectFailed"));
        assert!(timing.counts_against_breaker());

        // Over the 32 KiB cap: no score, and no phase (the read stopped; nothing failed).
        let mut timing = Timing::default();
        let sent = Err(PooledError {
            error: OutboundError::ResponseTooLarge,
            phase: HttpPhase::Body,
            http_status: Some(200),
            headers_elapsed: Some(Duration::from_millis(3)),
            response_bytes: 32_810,
        });
        assert_eq!(timing.read(sent, "jevf").unwrap_err(), NO_SCORE);
        assert_eq!(
            (timing.outcome.as_str(), timing.phase, timing.http_status),
            ("invalid", None, Some(200))
        );
        assert_eq!(timing.response_bytes, Some(32_810));

        // The answer's model when it is an identifier, else the configured one of the endpoint asked.
        let named = br#"{"model":"jev-2026.11","answers":{"harm":{"noul":0.25}}}"#;
        assert_eq!(
            read_answer(named, "jevf-b"),
            Some((0.25, "jev-2026.11".to_owned()))
        );
        let odd = br#"{"model":"jev 2026!","answers":{"harm":{"noul":0.25}}}"#;
        assert_eq!(
            read_answer(odd, "jevf-b"),
            Some((0.25, "jevf-b".to_owned()))
        );
        let long = format!(
            r#"{{"model":"{}","answers":{{"harm":{{"noul":1}}}}}}"#,
            "m".repeat(101)
        );
        assert_eq!(
            read_answer(long.as_bytes(), "jevf"),
            Some((1.0, "jevf".to_owned()))
        );
    }

    #[test]
    fn call_lines_and_rows_carry_ids_and_sizes_only() {
        let long = "w".repeat(140);
        let call = ScreenCallContext {
            email_id: Some("email_1"),
            workspace_id: Some(&long),
            campaign_id: Some(""),
            region: Some("us-east-2"),
            shard: Some(3),
            kind: Some("transactional"),
            required: Some(true),
        };
        let mut timing = Timing {
            secondary: true,
            in_flight: 40_000,
            ses_in_flight: 2,
            request_bytes: 1_041,
            ms: 12,
            ..Timing::default()
        };
        let mut sent = answered(200, br#"{"answers":{"harm":{"noul":0}}}"#).unwrap();
        sent.response
            .headers
            .insert("x-request-id", "r".repeat(90).parse().unwrap());
        assert!(timing.read(Ok(sent), "jevf").is_ok());

        let row = timing.call_row(Some(&call), 1, 2, 1_700_000_000_000);
        assert_eq!(row["at"], 1_700_000_000_000_i64);
        assert_eq!(row["workspace_id"].as_str().unwrap().len(), 100);
        assert_eq!(row["campaign_id"], Value::Null);
        assert_eq!(row["email_id"], "email_1");
        assert_eq!(row["required"], json!(true));
        assert_eq!(row["shard"], 3);
        assert_eq!(row["outcome"], "ok");
        assert_eq!(row["phase"], Value::Null);
        assert_eq!(row["http_status"], 200);
        assert_eq!(row["in_flight"], 32_767);
        assert_eq!(row["request_bytes"], 1_041);
        assert_eq!(row["response_bytes"], 31);
        assert_eq!(
            (&row["window_index"], &row["windows"]),
            (&json!(1), &json!(2))
        );
        assert_eq!(row["request_id"].as_str().unwrap().len(), 80);
        assert_eq!(row["sample_rate"], 1);

        let fields = timing.log_fields(Some(&call), 1, 2, 0.5);
        let field = |name: &str| {
            fields
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value)
        };
        assert_eq!(field("code"), Some(&json!("CONTENT_SCREEN_CALL")));
        assert_eq!(field("target"), Some(&json!("secondary")));
        assert_eq!(field("classifier"), Some(&json!("jevf")));
        assert_eq!(field("score"), Some(&json!(0)));
        assert_eq!(field("threshold"), Some(&json!(0.5)));
        assert_eq!(field("model"), Some(&json!("jevf")));
        assert_eq!(field("outcome"), Some(&json!("ok")));
        assert_eq!(field("phase"), None);

        // Nothing about the caller: the row still has every column.
        let bare = Timing::default().call_row(None, 0, 1, 5);
        assert_eq!(bare["outcome"], "unknown");
        assert_eq!(bare["workspace_id"], Value::Null);
        assert_eq!(bare.as_object().unwrap().len(), 21);
    }

    #[test]
    fn normalization_folds_and_strips_what_draws_nothing() {
        assert_eq!(normalize("\u{fb01}x \u{ff21}"), "fix A");
        assert_eq!(normalize("a\u{200b}b\u{ad}c\u{feff}"), "abc");
        // Composed by NFKC first, so an accented letter stays; a mark with no base goes.
        assert_eq!(normalize("e\u{301}"), "\u{e9}");
        assert_eq!(normalize("x\u{20dd}\u{303}y"), "x\u{20dd}y");
        assert_eq!(normalize("x\u{3164}\u{fe0f}\u{e0041}y"), "xy");
        assert!(default_ignorable('\u{115f}') && default_ignorable('\u{e0fff}'));
        assert!(!default_ignorable('a') && !default_ignorable('\u{2010}'));
        assert_eq!(
            project("  one\ttwo\r\n\n three\u{a0}\u{3000}four  "),
            "one two three four"
        );
        assert_eq!(project("Buy. Buy. Buy."), "Buy. Buy. Buy.");
        assert_eq!(
            copy("Your order. Your order. Your order!"),
            "Your order. Your order!"
        );
        assert_eq!(copy("One\n\n\nTwo \n One"), "One Two");
        assert_eq!(copy("a.b? c!\td . e"), "a.b? c! d . e");
        assert_eq!(copy(" \n "), "");
    }

    #[test]
    fn senders_are_formatted_as_the_mime_boundary_formats_them() {
        let from = "s@example.com";
        assert_eq!(formatted_sender(from, None), from);
        assert_eq!(formatted_sender(from, Some("")), from);
        assert_eq!(
            formatted_sender(from, Some("Acme \"Co\" \\ Ltd")),
            "\"Acme \\\"Co\\\" \\\\ Ltd\" <s@example.com>"
        );
        assert_eq!(
            formatted_sender(from, Some("Jos\u{e9}")),
            "=?UTF-8?B?Sm9zw6k=?= <s@example.com>"
        );
        // Words of at most 42 bytes, never splitting a character.
        let words = formatted_sender(from, Some(&"\u{e9}".repeat(30)));
        assert_eq!(words.matches("=?UTF-8?B?").count(), 2);
        // A name that reads as an address, or carries what reorders it, is left out.
        for name in [
            "a@b",
            "<x>",
            "a\u{20dd}",
            "\u{ff20}home",
            "x\u{202e}y",
            "=?UTF-8?B?QQ==?=",
        ] {
            assert_eq!(formatted_sender(from, Some(name)), from, "{name:?}");
        }
        assert_eq!(formatted_sender(from, Some(&"n".repeat(201))), from);
        assert!(formatted_sender(from, Some(&"n".repeat(200))).starts_with('"'));
    }

    #[test]
    fn windows_are_cut_on_characters_and_overlap() {
        let scope = ScreenScope::Message;
        let ascii = "x".repeat(8_001);
        let bodies = complete_bodies(&ascii, "", 65_536, scope, None).unwrap();
        assert_eq!(
            bodies.iter().map(String::len).collect::<Vec<_>>(),
            [8_000, 257]
        );

        // A two-byte character across byte 8,000 goes whole into the next window.
        let text = format!("{}\u{e9}{}", "a".repeat(7_999), "b".repeat(300));
        let bodies = complete_bodies(&text, "", 65_536, scope, None).unwrap();
        assert_eq!(bodies[0].len(), 7_999);
        assert_eq!(bodies[1], text[7_743..]);

        // The overlap starts on a character too.
        let text = format!("{}\u{1f600}{}", "a".repeat(7_742), "b".repeat(400));
        let bodies = complete_bodies(&text, "", 65_536, scope, None).unwrap();
        assert_eq!(bodies[0].len(), 8_000);
        assert_eq!(bodies[1], text[7_742..]);

        // Link signals repeat in front of every window and narrow it.
        let bodies = complete_bodies(&ascii, "a.example\nb.example", 65_536, scope, None).unwrap();
        assert!(
            bodies
                .iter()
                .all(|body| body.starts_with("a.example\nb.example\nx"))
        );
        assert_eq!(bodies[0].len(), 8_000);
        assert_eq!(bodies.len(), 2);

        assert_eq!(
            complete_bodies("", "", 65_536, scope, None),
            Ok(vec![String::new()])
        );
        assert_eq!(
            (chunks_for(65_536), chunks_for(131_072), chunks_for(100)),
            (14, 28, 1)
        );
        assert_eq!(
            complete_bodies(&ascii, "", 8_000, ScreenScope::Campaign, Some(2)),
            Err(ScreenRefusal::TooLarge {
                screened_bytes: 8_001,
                limit_bytes: 8_000,
                scope: ScreenScope::Campaign,
                index: Some(2),
            })
        );
        let links = ["h.example"; 301].join("\n");
        assert_eq!(
            complete_bodies("x", &links, 65_536, scope, None),
            Err(ScreenRefusal::TooManyHosts {
                link_hosts: 301,
                link_host_limit: 150,
                index: None,
            })
        );
        let measure = measure_screen_parts("", vec!["h.example".to_owned(); 151], Some("x"), None);
        assert_eq!(
            assert_screenable(&measure, 65_536, scope, Some(4)),
            Err(ScreenRefusal::TooManyHosts {
                link_hosts: 151,
                link_host_limit: 150,
                index: Some(4),
            })
        );
    }

    #[test]
    fn measures_join_parts_and_compare_vocabularies() {
        let measure =
            measure_screen_parts("Hello  World", Vec::new(), Some("hello there"), Some("raw"));
        assert_eq!(measure.content, "Hello World\nhello there\nraw");
        assert_eq!(measure.screened_bytes, measure.content.len());
        // hello in both, of hello, world and there.
        assert_eq!(measure.text_html_overlap, Some(1.0 / 3.0));
        assert_eq!(
            measure_plain_screen(Some("only text"), None).text_html_overlap,
            None
        );
        assert_eq!(measure_plain_screen(None, None).content, "");
        let snapshot = plain("Hello", "Hi");
        let head = RequestHead::new(&snapshot, true, Some(0.5));
        assert!(
            head.request("jevf", "Hi")
                .contains("\"signals\":{\"recipients\":1,\"textHtmlOverlap\":0.5}},\"questions\"")
        );
    }

    #[test]
    fn cut_strings_are_written_as_json_stringify_writes_them() {
        assert_eq!(json_utf16_prefix("abc", 2), "\"ab\"");
        assert_eq!(json_utf16_prefix("abc", 3), "\"abc\"");
        assert_eq!(json_utf16_prefix("a\u{1f600}b", 3), "\"a\u{1f600}\"");
        // Cut inside a surrogate pair: its first half, escaped.
        assert_eq!(
            json_utf16_prefix("a\u{1f600}b", 2),
            concat!("\"a\\", "ud83d\"")
        );
        assert_eq!(utf16_prefix("a\u{1f600}b", 2), "a");
        assert_eq!(utf16_prefix("abc", 9), "abc");
        assert_eq!(
            json_string("a\"\n\u{1}\u{7f}/"),
            concat!("\"a\\\"\\n\\", "u0001\u{7f}/\"")
        );
        assert_eq!(text(Some(""), 100), None);
        assert_eq!(text(None, 100), None);
    }

    #[test]
    fn keys_follow_the_primary_policy() {
        let snapshot = plain("Hello", "Hi there");
        let cfg = config(0.5, true);
        assert_eq!(
            policy_key_json(Some(&cfg)),
            json!(["harm-v1", [ENDPOINT, "jevf", 0.5]])
        );
        assert_eq!(policy_key_json(None), json!(["harm-v1", null]));
        assert_eq!(
            serde_json::to_string(&policy_key_json(Some(&config(1.0, false)))).unwrap(),
            format!("[\"harm-v1\",[\"{ENDPOINT}\",\"jevf\",1]]")
        );
        // A secondary never forks the key; the workspace, the policy and `required` do.
        let key = screen_key("ws_a", Some(&cfg), &snapshot, true);
        assert_eq!(
            key,
            screen_key("ws_a", Some(&config(0.5, false)), &snapshot, true)
        );
        assert_ne!(key, screen_key("ws_b", Some(&cfg), &snapshot, true));
        assert_ne!(key, screen_key("ws_a", Some(&cfg), &snapshot, false));
        assert_ne!(
            key,
            screen_key("ws_a", Some(&config(0.7, true)), &snapshot, true)
        );
        assert!(
            screen_key_preimage("ws_a", Some(&config(1.0, false)), &snapshot, true)
                .contains("\"jevf\",1]]")
        );
        assert!(
            screen_key_preimage("ws_a", None, &snapshot, false)
                .starts_with("[\"ws_a\",[\"harm-v1\",null],false,")
        );
    }

    #[test]
    fn a_flagged_window_decides() {
        let pick = |a: f64, b: f64| decisive_verdict(verdict(a), verdict(b)).spam;
        assert_eq!(pick(0.1, 0.9), 0.9);
        assert_eq!(pick(0.9, 0.1), 0.9);
        assert_eq!(pick(0.2, 0.1), 0.2);
        // Flagged under its own cutoff beats a higher clean score.
        let strict = ScreenResult {
            threshold: 0.3,
            ..verdict(0.35)
        };
        let lax = ScreenResult {
            threshold: 0.9,
            ..verdict(0.8)
        };
        assert_eq!(decisive_verdict(lax.clone(), strict.clone()), strict);
        // Of equal verdicts, the earlier.
        let earlier = ScreenResult {
            model: "first".to_owned(),
            ..verdict(0.2)
        };
        assert_eq!(decisive_verdict(earlier.clone(), verdict(0.2)), earlier);
    }

    #[test]
    fn refusals_read_as_typescript_writes_them() {
        let file: Value = serde_json::from_str(REFUSALS).unwrap();
        let id = crate::respond::RequestId::from_u128(7);
        let mut seen = 0;
        for row in file["rows"].as_array().unwrap() {
            if row["code"] != "CONTENT_TOO_LARGE_TO_SCREEN" {
                continue;
            }
            seen += 1;
            let expected = row["response"].as_str().unwrap();
            let response: Value = serde_json::from_str(expected).unwrap();
            let error = &response["error"];
            let failure = screen_refusal_to_failure(&ScreenRefusal::TooLarge {
                screened_bytes: count(&error["details"][0]["screenedBytes"]),
                limit_bytes: count(&error["details"][0]["limitBytes"]),
                scope: ScreenScope::Message,
                index: None,
            });
            assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(failure.code, error["code"]);
            assert_eq!(failure.message, error["message"]);
            assert!(!failure.retryable && failure.known && failure.item.is_none());
            // Byte-for-byte parity, including details key order (screenedBytes before limitBytes).
            assert_eq!(
                failure.body(&id).replace(&id.to_string(), "req_<ID>"),
                expected
            );
        }
        assert_eq!(seen, 5);

        let item = screen_refusal_to_failure(&ScreenRefusal::TooLarge {
            screened_bytes: 140_000,
            limit_bytes: 131_072,
            scope: ScreenScope::Campaign,
            index: Some(3),
        });
        assert_eq!(
            item.message,
            "The screened text is 140,000 UTF-8 bytes; Hosted sending screens at most 131,072 per campaign. It counts the HTML's text (with its alt and title text), the text part and raw MIME. Shorten the copy by 8,928 bytes."
        );
        assert_eq!(item.field_path().as_deref(), Some("emails.3"));
        assert!(
            item.body(&id)
                .contains(r#""details":[{"screenedBytes":140000,"limitBytes":131072,"index":3}]"#)
        );
        let hosts = screen_refusal_to_failure(&ScreenRefusal::TooManyHosts {
            link_hosts: 151,
            link_host_limit: 150,
            index: None,
        });
        assert_eq!(
            hosts.message,
            "The message links to or loads 151 distinct hosts (counting link labels that name another host); Hosted sending screens at most 150, with 3,000 bytes of host names in all. Link to fewer domains."
        );
        assert!(
            hosts
                .body(&id)
                .contains(r#""details":[{"linkHosts":151,"linkHostLimit":150}]"#)
        );
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1,000");
        assert_eq!(grouped(-1_234_567), "-1,234,567");
        let unavailable = unavailable_failure();
        assert_eq!(
            (unavailable.status.as_u16(), unavailable.retry_after),
            (503, Some("30"))
        );
    }

    #[test]
    fn the_cache_keeps_the_newest_five_thousand_for_an_hour() {
        let mut inner = JevfInner::default();
        for n in 0..CACHE_MAX_ENTRIES + 3 {
            inner.cache_put(&format!("k{n}"), verdict(0.1), 10_000);
        }
        assert_eq!(
            (inner.cache.len(), inner.cache_order.len()),
            (CACHE_MAX_ENTRIES, CACHE_MAX_ENTRIES)
        );
        assert_eq!(inner.cache_get("k2", 0, true), None);
        assert_eq!(inner.cache_get("k3", 0, true), Some(verdict(0.1)));
        // Set again, a key keeps its age: it is still the next to go.
        inner.cache_put("k3", verdict(0.2), 10_000);
        assert_eq!(inner.cache_get("k3", 0, true), Some(verdict(0.2)));
        inner.cache_put("newer", verdict(0.3), 10_000);
        assert_eq!(inner.cache_get("k3", 0, true), None);
        assert!(inner.cache_get("k4", 9_999, true).is_some());
        // At its expiry a verdict is gone; a shadow probe reads without removing it.
        assert_eq!(inner.cache_get("k4", 10_000, false), None);
        assert_eq!(inner.cache.len(), CACHE_MAX_ENTRIES);
        assert_eq!(inner.cache_get("k4", 10_000, true), None);
        assert_eq!(
            (inner.cache.len(), inner.cache_order.len()),
            (CACHE_MAX_ENTRIES - 1, CACHE_MAX_ENTRIES - 1)
        );

        let state = JevfState::new();
        state.lock().cache_put("k", verdict(0.1), 10_000);
        state.clear_cache();
        let inner = state.lock();
        assert!(inner.cache.is_empty() && inner.cache_order.is_empty());
    }

    #[test]
    fn the_breaker_opens_after_three_failures_and_lets_one_probe_through() {
        let mut inner = JevfInner::default();
        let t0 = 1_000_000;
        assert_eq!(inner.route(ENDPOINT, t0, false), Route::Primary);
        inner.primary_failed(ENDPOINT, true, false, t0);
        inner.primary_failed(ENDPOINT, true, false, t0);
        // A failure the breaker does not count (a 401) changes nothing.
        inner.primary_failed(ENDPOINT, false, false, t0);
        assert_eq!(inner.route(ENDPOINT, t0, false), Route::Primary);
        inner.primary_failed(ENDPOINT, true, false, t0);
        assert_eq!(
            inner.breakers[ENDPOINT],
            Breaker {
                failures: 3,
                open_until_ms: t0 + 30_000,
                probing: false
            }
        );
        assert_eq!(inner.route(ENDPOINT, t0, false), Route::Secondary);
        assert_eq!(inner.route(ENDPOINT, t0 + 29_999, false), Route::Secondary);
        // Half open: a shadow probe asks the primary without becoming the probe.
        assert_eq!(inner.route(ENDPOINT, t0 + 30_000, true), Route::Primary);
        assert!(!inner.breakers[ENDPOINT].probing);
        assert_eq!(inner.route(ENDPOINT, t0 + 30_000, false), Route::Probe);
        // While the probe is out, everything else (a shadow probe too) asks the secondary.
        assert_eq!(inner.route(ENDPOINT, t0 + 30_000, false), Route::Secondary);
        assert_eq!(inner.route(ENDPOINT, t0 + 30_000, true), Route::Secondary);
        // The probe fails: open for another 30 s from then.
        inner.primary_failed(ENDPOINT, true, true, t0 + 30_400);
        assert_eq!(inner.route(ENDPOINT, t0 + 60_399, false), Route::Secondary);
        assert_eq!(inner.route(ENDPOINT, t0 + 60_400, false), Route::Probe);
        // The probe is answered: closed, counting from nothing.
        inner.primary_answered(ENDPOINT);
        assert!(inner.breakers.is_empty());
        assert_eq!(inner.route(ENDPOINT, t0 + 60_400, false), Route::Primary);
    }

    #[test]
    fn a_probe_answered_with_a_client_error_closes_the_breaker() {
        let mut inner = JevfInner::default();
        for _ in 0..3 {
            inner.primary_failed(ENDPOINT, true, false, 0);
        }
        assert_eq!(inner.route(ENDPOINT, 30_000, false), Route::Probe);
        inner.primary_failed(ENDPOINT, false, true, 30_100);
        assert!(inner.breakers.is_empty());

        // A probe that fails once reopens it, whatever the count was.
        let mut inner = JevfInner::default();
        inner.breakers.insert(
            ENDPOINT.to_owned(),
            Breaker {
                failures: 0,
                open_until_ms: 1,
                probing: true,
            },
        );
        inner.primary_failed(ENDPOINT, true, true, 50);
        assert_eq!(
            inner.breakers[ENDPOINT],
            Breaker {
                failures: 1,
                open_until_ms: 30_050,
                probing: false
            }
        );

        // Past 64 endpoints the map starts over rather than grow.
        let mut inner = JevfInner::default();
        for n in 0..65 {
            inner.primary_failed(&format!("https://e{n}.example/"), true, false, 0);
        }
        assert_eq!(inner.breakers.len(), 65);
        inner.primary_failed("https://e0.example/", true, false, 0);
        assert_eq!(inner.breakers.len(), 65);
        inner.primary_failed(ENDPOINT, true, false, 0);
        assert_eq!(inner.breakers.len(), 1);
    }

    #[test]
    fn a_cancelled_probe_leaves_the_next_request_to_probe() {
        let state = JevfState::new();
        {
            let mut inner = state.lock();
            for _ in 0..3 {
                inner.primary_failed(ENDPOINT, true, false, 0);
            }
            assert_eq!(inner.route(ENDPOINT, 30_000, false), Route::Probe);
            assert_eq!(inner.route(ENDPOINT, 30_000, false), Route::Secondary);
        }
        drop(ProbeGuard {
            state: &state,
            endpoint: ENDPOINT,
            armed: true,
        });
        assert_eq!(state.lock().route(ENDPOINT, 30_000, false), Route::Probe);
        // Once its answer is recorded the guard changes nothing.
        drop(ProbeGuard {
            state: &state,
            endpoint: ENDPOINT,
            armed: false,
        });
        assert_eq!(
            state.lock().route(ENDPOINT, 30_000, false),
            Route::Secondary
        );

        state.reset_breaker(Some("https://other.example/"));
        assert_eq!(state.lock().breakers.len(), 1);
        state.reset_breaker(Some(ENDPOINT));
        assert!(state.lock().breakers.is_empty());
        state.lock().primary_failed(ENDPOINT, true, false, 0);
        state.reset_breaker(None);
        assert!(state.lock().breakers.is_empty());
    }

    #[test]
    fn a_full_call_buffer_keeps_failures() {
        let mut inner = JevfInner::default();
        for n in 0..CALL_BUFFER_MAX_ROWS {
            let outcome = if n == 7 { "ok" } else { "timeout" };
            inner.keep_call(json!({ "outcome": outcome, "n": n }));
        }
        // An answered request does not fit.
        inner.keep_call(json!({ "outcome": "ok", "n": "late" }));
        assert_eq!(
            (inner.calls.len(), inner.calls_dropped),
            (CALL_BUFFER_MAX_ROWS, 1)
        );
        assert_eq!(inner.calls[7]["outcome"], "ok");
        // A failure takes the place of the first answered one.
        inner.keep_call(json!({ "outcome": "network", "n": "failure" }));
        assert_eq!(
            (inner.calls.len(), inner.calls_dropped),
            (CALL_BUFFER_MAX_ROWS, 2)
        );
        assert_eq!(inner.calls[7]["n"], 8);
        assert_eq!(inner.calls[CALL_BUFFER_MAX_ROWS - 1]["n"], "failure");
        // With none left to give way, it is dropped.
        inner.keep_call(json!({ "outcome": "http_500", "n": "dropped" }));
        assert_eq!(
            (inner.calls.len(), inner.calls_dropped),
            (CALL_BUFFER_MAX_ROWS, 3)
        );
        assert_eq!(inner.calls[CALL_BUFFER_MAX_ROWS - 1]["n"], "failure");
    }

    #[test]
    fn copies_share_a_flight_and_never_wait_on_a_leader_that_is_gone() {
        let state = JevfState::new();
        let Joined::Lead(leader) = state.join("k", "k".to_owned(), 0) else {
            panic!("the first copy leads");
        };
        let Joined::Wait(follower) = state.join("k", "k".to_owned(), 0) else {
            panic!("the second copy waits");
        };
        // The sweep's longer lookup is a flight of its own.
        let Joined::Lead(sweep) = state.join("k", "held:k".to_owned(), 0) else {
            panic!("the sweep leads its own flight");
        };
        assert_eq!(state.lock().flights.len(), 2);
        drop(sweep);
        assert_eq!(state.lock().flights.len(), 1);
        // A cancelled leader: the flight is gone and its follower is told, with no answer.
        drop(leader);
        assert!(state.lock().flights.is_empty());
        assert!(follower.has_changed().is_err());
        assert!(follower.borrow().is_none());

        // An answer, an error included, reaches every follower.
        let Joined::Lead(leader) = state.join("k", "k".to_owned(), 0) else {
            panic!("the next copy leads");
        };
        let Joined::Wait(follower) = state.join("k", "k".to_owned(), 0) else {
            panic!("and the one after waits");
        };
        let answer = Err(ScreenError::Unavailable {
            message: UNREACHABLE.to_owned(),
        });
        leader.settle(&answer);
        assert!(state.lock().flights.is_empty());
        assert_eq!(*follower.borrow(), Some(answer));

        // A cached verdict needs no flight.
        state.lock().cache_put("k", verdict(0.1), 10);
        assert!(matches!(state.join("k", "k".to_owned(), 0), Joined::Hit(_)));
        assert!(state.lock().flights.is_empty());
    }

    #[tokio::test]
    async fn html_is_measured_and_oversize_is_refused_before_any_request() {
        let (cfg, limits) = (config(0.5, true), ScreenLimits::default());
        let (overrides, state) = (OverridesCache::new(), JevfState::new());

        let mut html = plain("Hello", "Hi there");
        html.html = Some("<p>Hi <a href=\"https://evil.example\">bank.example</a></p>");
        let measured = measure_screen(html.html, html.text, None).unwrap();
        assert_eq!(
            measured.signals,
            vec!["bank.example → evil.example", "evil.example"]
        );
        assert_eq!(measured.content, "Hi bank.example\nHi there");
        let deep = "<div>".repeat(400);
        html.html = Some(&deep);
        assert_eq!(
            state
                .screen_snapshot(request(&cfg, &limits, &overrides, &html))
                .await,
            Err(ScreenError::Refused(ScreenRefusal::Unreadable {
                index: None
            }))
        );

        let mut simple_html = plain("Hello", "Hi");
        simple_html.html = Some("<p>Hello</p>");
        let past = std::time::Instant::now().checked_sub(Duration::from_millis(1));
        crate::html::with_budget(past, None, || {
            assert_eq!(
                measure_screen(simple_html.html, simple_html.text, None),
                Err(crate::html_screen::ReadHtmlError::TimedOut)
            );
        });
        let cancel = std::sync::Arc::new(AtomicBool::new(true));
        let timed_res = {
            let mut fut = std::pin::pin!(state.screen_snapshot(request(
                &cfg,
                &limits,
                &overrides,
                &simple_html
            )));
            std::future::poll_fn(|cx| {
                crate::html::with_budget(None, Some(std::sync::Arc::clone(&cancel)), || {
                    fut.as_mut().poll(cx)
                })
            })
            .await
        };
        assert_eq!(timed_res, Err(ScreenError::TimedOut));
        let expired_budget = SendScreenBudget::with_deadline(
            "ws_test",
            std::time::Instant::now()
                .checked_sub(Duration::from_millis(1))
                .unwrap(),
        );
        let mut expired_req = request(&cfg, &limits, &overrides, &simple_html);
        expired_req.screen_budget = Some(&expired_budget);
        assert_eq!(
            state.screen_snapshot(expired_req).await,
            Err(ScreenError::TimedOut)
        );

        let text = "x".repeat(65_537);
        let large = plain("Hello", &text);
        let refused = Err(ScreenError::Refused(ScreenRefusal::TooLarge {
            screened_bytes: 65_537,
            limit_bytes: 65_536,
            scope: ScreenScope::Message,
            index: None,
        }));
        assert_eq!(
            state
                .screen_snapshot(request(&cfg, &limits, &overrides, &large))
                .await,
            refused
        );
        let mut held = request(&cfg, &limits, &overrides, &large);
        held.options.until_ms = Some(clock::unix_ms() + 60_000);
        assert_eq!(state.screen_snapshot(held).await, refused);
        let mut probe = request(&cfg, &limits, &overrides, &large);
        probe.options.shadow_probe = true;
        assert_eq!(state.screen_snapshot(probe).await, refused);
        // A campaign test has the campaign limit.
        let mut test = request(&cfg, &limits, &overrides, &large);
        test.options.is_campaign_test = true;
        let small = ScreenLimits {
            message_bytes: 10,
            campaign_bytes: 20,
        };
        test.limits = &small;
        assert_eq!(
            state.screen_snapshot(test).await,
            Err(ScreenError::Refused(ScreenRefusal::TooLarge {
                screened_bytes: 65_537,
                limit_bytes: 20,
                scope: ScreenScope::Campaign,
                index: None,
            }))
        );
        // A refusal is not cached, and leaves no flight, record or breaker behind.
        let inner = state.lock();
        assert!(inner.cache.is_empty() && inner.flights.is_empty());
        assert!(inner.calls.is_empty() && inner.breakers.is_empty());
    }

    #[tokio::test]
    async fn a_cached_verdict_answers_without_a_request() {
        let (cfg, limits) = (config(0.5, false), ScreenLimits::default());
        let (overrides, state) = (OverridesCache::new(), JevfState::new());
        let snapshot = plain("Hello", "Hi there");
        let key = screen_key("ws_test", Some(&cfg), &snapshot, true);
        let kept = ScreenResult {
            digest: Some(key.clone()),
            ..verdict(0.01)
        };
        state
            .lock()
            .cache_put(&key, kept.clone(), clock::unix_ms() + 60_000);

        let asked = state
            .screen_snapshot(request(&cfg, &limits, &overrides, &snapshot))
            .await;
        assert_eq!(asked, Ok(kept.clone()));
        let mut probe = request(&cfg, &limits, &overrides, &snapshot);
        probe.options.shadow_probe = true;
        assert_eq!(state.screen_snapshot(probe).await, Ok(kept));
        let inner = state.lock();
        assert!(inner.flights.is_empty() && inner.calls.is_empty());
        assert_eq!(inner.cache.len(), 1);
    }

    #[test]
    fn statements_are_the_generated_fixtures() {
        let all = statements();
        assert_eq!(
            all.iter()
                .map(|statement| statement.name)
                .collect::<Vec<_>>(),
            ["send_r8a_jevf_calls_settings", "send_r8a_jevf_calls_insert"]
        );
        assert!(
            all.iter()
                .all(|statement| statement.name.starts_with("send_r8a_jevf_"))
        );
        assert!(all[0].sql.starts_with("WITH before AS MATERIALIZED"));
        assert!(all[0].sql.contains("set_config('lock_timeout',$2,true)"));
        assert_eq!(all[0].params.len(), 2);
        assert!(
            all[1]
                .sql
                .starts_with("WITH written AS (INSERT INTO content_screen_calls(")
        );
        assert!(all[1].sql.contains("jsonb_to_recordset($1::jsonb)"));
        assert_eq!(all[1].params.len(), 3);
        assert_eq!(
            (CALL_WRITE_MS, CALL_LOCK_MS, CALL_WAIT_MS),
            (2_000, 1_500, 2_500)
        );
    }
}
