//! Break-glass `runtime_overrides` TTL cache, in-transaction `SAVEPOINT` reader, and hosted content
//! policy resolution (`api/src/operator/overrides.ts`, `api/src/sending/mime.ts:365-403`).
//!
//! Stage 2 worker `w1` owns this file exclusively. SQL statement prefix: `send_r8a_ovr_`.
//! Do not change the public (`pub(crate)`) types or function signatures below without updating
//! callers in Stage 3.
//!
//! A row that does not parse is dropped, never repaired: a missing override means the default
//! (enforcing) policy, so nothing here can synthesize a bypass. Row payloads and `reason` are never
//! logged.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use axum::http::StatusCode;
use serde_json::Value;
use tokio::sync::watch;
use tokio_postgres::Row;

use crate::clock;
use crate::db::{Database, DbError, Statement, WriteTx};
use crate::log;
use crate::respond::Failure;

pub(crate) const CACHE_TTL_MS: i64 = 15_000;
pub(crate) const FAIL_BACKOFF_MS: i64 = 15_000;
pub(crate) const REFRESH_LEASE_MS: i64 = 20_000;
pub(crate) const LOAD_WARN_COOLDOWN_MS: i64 = 30_000;
pub(crate) const SAVEPOINT_NAME: &str = "runtime_overrides_read";

/// `loadRuntimeOverrides`'s one statement (overrides.ts): the overrides in force, newest version first, which is the
/// order [`match_override`] breaks ties in.
static SEND_R8A_OVR_SELECT: Statement = Statement::read(
    "send_r8a_ovr_select",
    &[],
    "SELECT id, key, value, scope, (extract(epoch FROM expires_at) * 1000)::float8 AS \"expiresAtMs\", version::int AS version \
     FROM runtime_overrides \
     WHERE ended_at IS NULL AND expires_at > now() \
     ORDER BY version DESC, created_at DESC, id DESC \
     LIMIT 200",
);

/// Executor passed to [`OverridesCache::load`]. Callers inside an active `WriteTx` MUST pass
/// `Tx` (never `Pool`) to prevent single-connection pool self-deadlocks (#1381).
pub(crate) enum OverrideExec<'a, 'b> {
    Pool(&'a Database),
    /// Active transaction plus a per-transaction flag set to `true` after a failed savepoint read
    /// so later calls in the same transaction skip Postgres without poisoning the global backoff.
    #[allow(dead_code)]
    Tx(&'a mut WriteTx<'b>, &'a mut bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum OverrideKey {
    ScreenClassifier,
    ScreenContentRules,
    ScreenClassifierTarget,
    StandingAutoPause,
    OriginReadSampleRate,
}

impl OverrideKey {
    /// `OVERRIDE_KEYS` (overrides.ts): any other key is not an override this server knows.
    fn parse(key: &str) -> Option<Self> {
        Some(match key {
            "screen.classifier" => Self::ScreenClassifier,
            "screen.content_rules" => Self::ScreenContentRules,
            "screen.classifier_target" => Self::ScreenClassifierTarget,
            "standing.auto_pause" => Self::StandingAutoPause,
            "origin.read_sample_rate" => Self::OriginReadSampleRate,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ClassifierMode {
    #[default]
    Enforce,
    Flag,
    BypassHosted,
    BypassAll,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ContentRulesMode {
    Enforce,
    StandardOnly,
    Off,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ClassifierTarget {
    #[default]
    Auto,
    Primary,
    Secondary,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum StandingAutoPauseMode {
    #[default]
    On,
    MonitorOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ContentRules {
    Probation,
    Standard,
}

impl ContentRules {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Probation => "probation",
            Self::Standard => "standard",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OverrideScope {
    pub(crate) workspace_id: Option<String>,
    pub(crate) source: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum OverrideValue {
    Classifier(ClassifierMode),
    ContentRules(ContentRulesMode),
    ClassifierTarget(ClassifierTarget),
    StandingAutoPause(StandingAutoPauseMode),
    OriginReadSampleRate(f64),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CachedOverride {
    pub(crate) id: String,
    pub(crate) key: OverrideKey,
    pub(crate) value: OverrideValue,
    pub(crate) scope: Option<OverrideScope>,
    pub(crate) expires_at_ms: i64,
    pub(crate) version: i32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ScreenPolicyOverrides {
    pub(crate) classifier_mode: Option<ClassifierMode>,
    pub(crate) content_rules: Option<ContentRulesMode>,
    pub(crate) classifier_override_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PolicyConfig<'a> {
    pub(crate) hosted_screen: bool,
    pub(crate) trusted_pool: bool,
    pub(crate) builtin_domain: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PolicyInput<'a> {
    pub(crate) shared: bool,
    pub(crate) pool_tier: Option<&'a str>,
    pub(crate) legacy_names: Option<bool>,
    pub(crate) from: &'a str,
    pub(crate) probation: bool,
    pub(crate) simulated: bool,
    /// `"transactional"` or `"marketing"`.
    pub(crate) kind: &'a str,
    pub(crate) screen: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HostedContentPolicy {
    pub(crate) shared: bool,
    pub(crate) hosted: bool,
    pub(crate) trusted: bool,
    pub(crate) rules: Option<ContentRules>,
    pub(crate) screened: bool,
    pub(crate) required: bool,
}

/// What one pool refresh hands every caller that waited for it: nothing until it has finished.
type Shared = Option<Vec<CachedOverride>>;

/// The pool refresh in flight (overrides.ts `inflight`): callers that find it wait for its answer instead of asking
/// Postgres again.
struct Flight {
    id: u64,
    done: watch::Receiver<Shared>,
}

#[derive(Default)]
struct CacheInner {
    rows: Option<(Vec<CachedOverride>, i64)>,
    retry_after_ms: i64,
    refresh_lease: Option<(u64, i64)>,
    next_lease_token: u64,
    last_warn_ms: i64,
    flight: Option<Flight>,
    next_flight_id: u64,
}

impl CacheInner {
    /// `activeOnly` of what is cached: nothing on a cold cache.
    fn unexpired(&self, now_ms: i64) -> Vec<CachedOverride> {
        self.rows
            .as_ref()
            .map_or_else(Vec::new, |(rows, _)| active_only(rows, now_ms))
    }

    fn is_fresh(&self, now_ms: i64) -> bool {
        self.rows
            .as_ref()
            .is_some_and(|(_, fetched_at_ms)| now_ms.saturating_sub(*fetched_at_ms) < CACHE_TTL_MS)
    }

    /// The answer that takes no statement: a warm cache, or what is left of a stale one while the pool backs off or
    /// this transaction's own read has already failed.
    fn settled(&self, now_ms: i64, tx_failed: bool) -> Option<Vec<CachedOverride>> {
        (self.is_fresh(now_ms) || now_ms < self.retry_after_ms || tx_failed)
            .then(|| self.unexpired(now_ms))
    }
}

/// What a pool caller does next, decided under the lock and acted on outside it.
enum Plan<'c> {
    Settled(Vec<CachedOverride>),
    Join(watch::Receiver<Shared>),
    Lead(FlightGuard<'c>),
}

/// The flight a pool caller leads. Dropped when its owner finishes or is cancelled: the slot is freed first, and only
/// if it is still this flight's (a forced refresh may have replaced it), then `answer` closes, so a waiter of a
/// cancelled flight finds the slot empty and plans again.
struct FlightGuard<'c> {
    cache: &'c OverridesCache,
    id: u64,
    answer: watch::Sender<Shared>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self.cache.lock();
        if inner
            .flight
            .as_ref()
            .is_some_and(|flight| flight.id == self.id)
        {
            inner.flight = None;
        }
    }
}

/// Process-local TTL cache for active `runtime_overrides` rows. Never holds its mutex across `.await`.
#[derive(Default)]
pub(crate) struct OverridesCache {
    inner: Mutex<CacheInner>,
}

impl OverridesCache {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Reads active overrides (at most once per `CACHE_TTL_MS`; warm hit does 0 DB round trips).
    /// Fails closed (`Vec::new()`) when `multi_tenant` is false or on cold-cache DB error.
    pub(crate) async fn load(
        &self,
        exec: OverrideExec<'_, '_>,
        multi_tenant: bool,
    ) -> Vec<CachedOverride> {
        self.load_with_options(exec, multi_tenant, false, clock::unix_ms())
            .await
    }

    /// Like [`Self::load`] with explicit `force` and `now_ms` for deterministic tests and
    /// background refresh.
    pub(crate) async fn load_with_options(
        &self,
        exec: OverrideExec<'_, '_>,
        multi_tenant: bool,
        force: bool,
        now_ms: i64,
    ) -> Vec<CachedOverride> {
        if !multi_tenant {
            return Vec::new();
        }
        match exec {
            OverrideExec::Pool(db) => self.load_pool(db, force, now_ms).await,
            OverrideExec::Tx(tx, tx_failed) => self.load_tx(tx, tx_failed, force, now_ms).await,
        }
    }

    /// Synchronous snapshot of unexpired cached overrides (never calls Postgres).
    pub(crate) fn peek(&self, multi_tenant: bool) -> Vec<CachedOverride> {
        self.peek_at(multi_tenant, clock::unix_ms())
    }

    /// Synchronous snapshot of unexpired cached overrides as of `now_ms`.
    pub(crate) fn peek_at(&self, multi_tenant: bool, now_ms: i64) -> Vec<CachedOverride> {
        if !multi_tenant {
            return Vec::new();
        }
        self.lock().unexpired(now_ms)
    }

    /// Reserves a single refresh lease when stale and outside backoff; returns owner token (`> 0`)
    /// or `0` if another refresh holds the lease or none is due.
    #[allow(dead_code)]
    pub(crate) fn claim_refresh(&self, now_ms: i64) -> u64 {
        let mut inner = self.lock();
        if inner.is_fresh(now_ms) || now_ms < inner.retry_after_ms {
            return 0;
        }
        if inner
            .refresh_lease
            .is_some_and(|(_, until_ms)| until_ms > now_ms)
        {
            return 0;
        }
        // Never 0, which is "no lease", even after the counter wraps.
        let token = inner.next_lease_token.checked_add(1).unwrap_or(1);
        inner.next_lease_token = token;
        inner.refresh_lease = Some((token, now_ms.saturating_add(REFRESH_LEASE_MS)));
        token
    }

    /// Releases the refresh lease only when `token` matches the active lease (#1384).
    #[allow(dead_code)]
    pub(crate) fn release_refresh(&self, token: u64) {
        if token == 0 {
            return;
        }
        let mut inner = self.lock();
        if inner
            .refresh_lease
            .is_some_and(|(active, _)| active == token)
        {
            inner.refresh_lease = None;
        }
    }

    #[allow(dead_code)]
    pub(crate) fn screen_policy_overrides(
        &self,
        multi_tenant: bool,
        workspace_id: Option<&str>,
        source: Option<&str>,
    ) -> ScreenPolicyOverrides {
        let rows = self.peek(multi_tenant);
        screen_policy_overrides_from(&rows, workspace_id, source)
    }

    #[allow(dead_code)]
    pub(crate) fn has_any_active_screen_override(&self, multi_tenant: bool) -> bool {
        self.peek(multi_tenant).iter().any(|row| {
            matches!(
                row.key,
                OverrideKey::ScreenClassifier | OverrideKey::ScreenContentRules
            )
        })
    }

    pub(crate) fn classifier_target(
        &self,
        multi_tenant: bool,
        workspace_id: Option<&str>,
        source: Option<&str>,
    ) -> ClassifierTarget {
        let rows = self.peek(multi_tenant);
        classifier_target_from(&rows, workspace_id, source)
    }

    #[allow(dead_code)]
    pub(crate) fn standing_auto_pause(
        &self,
        multi_tenant: bool,
        workspace_id: Option<&str>,
    ) -> StandingAutoPauseMode {
        let rows = self.peek(multi_tenant);
        standing_auto_pause_from(&rows, workspace_id)
    }

    #[cfg(test)]
    pub(crate) fn seed(&self, rows: Vec<CachedOverride>, fetched_at_ms: i64) {
        self.lock().rows = Some((rows, fetched_at_ms));
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        let mut inner = self.lock();
        inner.rows = None;
        inner.retry_after_ms = 0;
        inner.refresh_lease = None;
    }
}

impl OverridesCache {
    /// A panic elsewhere never takes the overrides with it: what the cache holds is whole after every assignment.
    fn lock(&self) -> MutexGuard<'_, CacheInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn settled(&self, now_ms: i64, tx_failed: bool) -> Option<Vec<CachedOverride>> {
        self.lock().settled(now_ms, tx_failed)
    }

    /// The pool's read, one at a time: whoever finds a refresh in flight waits for its answer. A forced read asks
    /// Postgres whatever the cache, the backoff or a flight say, and becomes the flight later callers wait for.
    async fn load_pool(&self, db: &Database, force: bool, now_ms: i64) -> Vec<CachedOverride> {
        let started = Instant::now();
        let mut at_ms = now_ms;
        loop {
            match self.plan(force, at_ms) {
                Plan::Settled(rows) => return rows,
                Plan::Join(mut done) => {
                    let shared = match done.wait_for(Option::is_some).await {
                        Ok(rows) => rows.clone(),
                        // Its owner was cancelled before answering: nothing was read, so plan again.
                        Err(_) => None,
                    };
                    if let Some(rows) = shared {
                        return rows;
                    }
                    at_ms = later(now_ms, started);
                }
                Plan::Lead(flight) => {
                    let read = db.query(&SEND_R8A_OVR_SELECT, &[]).await;
                    let done_ms = later(now_ms, started);
                    let rows = match read {
                        Ok(raw) => self.store(&raw, done_ms),
                        Err(failure) => self.failed(
                            done_ms,
                            true,
                            failure.database_code.as_deref(),
                            failure.code,
                        ),
                    };
                    drop(flight.answer.send_replace(Some(rows.clone())));
                    return rows;
                }
            }
        }
    }

    fn plan(&self, force: bool, now_ms: i64) -> Plan<'_> {
        let mut inner = self.lock();
        if !force {
            if let Some(rows) = inner.settled(now_ms, false) {
                return Plan::Settled(rows);
            }
            if let Some(flight) = &inner.flight {
                return Plan::Join(flight.done.clone());
            }
        }
        let id = inner.next_flight_id.wrapping_add(1);
        inner.next_flight_id = id;
        let (answer, done) = watch::channel(None);
        inner.flight = Some(Flight { id, done });
        Plan::Lead(FlightGuard {
            cache: self,
            id,
            answer,
        })
    }

    /// The caller's transaction reads for itself, behind a savepoint, and never through the pool (#1381): on a pool
    /// of one connection the transaction already holds the only one. Its failure is its own: `tx_failed` keeps this
    /// transaction from asking again, and the pool's backoff is left alone.
    async fn load_tx(
        &self,
        tx: &mut WriteTx<'_>,
        tx_failed: &mut bool,
        force: bool,
        now_ms: i64,
    ) -> Vec<CachedOverride> {
        if !force && let Some(rows) = self.settled(now_ms, *tx_failed) {
            return rows;
        }
        let started = Instant::now();
        let read = read_in_savepoint(tx).await;
        let done_ms = later(now_ms, started);
        match read {
            Ok(raw) => self.store(&raw, done_ms),
            Err(error) => {
                *tx_failed = true;
                self.failed(done_ms, false, error.code(), error.failure.code)
            }
        }
    }

    /// A read that worked ends the backoff and replaces the cache with the rows still in force when it answered.
    fn store(&self, raw: &[Row], fetched_at_ms: i64) -> Vec<CachedOverride> {
        let rows: Vec<_> = raw
            .iter()
            .filter_map(parse_row)
            .filter(|row| row.expires_at_ms > fetched_at_ms)
            .collect();
        let mut inner = self.lock();
        inner.retry_after_ms = 0;
        inner.rows = Some((rows.clone(), fetched_at_ms));
        rows
    }

    /// A read that failed keeps the last rows read, each until its own expiry and no longer, and answers nothing on a
    /// cold cache. Only the pool's own failure (`backoff`) rests the pool. The warning names the SQLSTATE and the
    /// failure's code: never a message, a reason or a row.
    fn failed(
        &self,
        at_ms: i64,
        backoff: bool,
        database_code: Option<&str>,
        error_name: &'static str,
    ) -> Vec<CachedOverride> {
        let (fallback, stale_kept, warn) = {
            let mut inner = self.lock();
            if backoff {
                inner.retry_after_ms = at_ms.saturating_add(FAIL_BACKOFF_MS);
            }
            let warn = at_ms.saturating_sub(inner.last_warn_ms) >= LOAD_WARN_COOLDOWN_MS;
            if warn {
                inner.last_warn_ms = at_ms;
            }
            (inner.unexpired(at_ms), inner.rows.is_some(), warn)
        };
        if warn {
            let mut fields = vec![
                ("code", Value::from("RUNTIME_OVERRIDES_LOAD_FAILED")),
                ("staleKept", Value::from(stale_kept)),
            ];
            if let Some(code) = database_code {
                fields.push(("databaseCode", Value::from(code)));
            }
            fields.push(("errorName", Value::from(error_name)));
            log::write("warn", fields);
        }
        fallback
    }
}

/// `Date.now()` once the statement has answered: the caller's clock plus what the statement took.
fn later(now_ms: i64, started: Instant) -> i64 {
    let took = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    now_ms.saturating_add(took)
}

/// The read inside the caller's transaction. Whatever fails after the savepoint was taken is rolled back to it, so the
/// caller's transaction is never left aborted (25P02) by a read it did not ask to depend on. A transaction whose
/// connection is gone is left as it is: the caller's next statement says so.
async fn read_in_savepoint(tx: &mut WriteTx<'_>) -> Result<Vec<Row>, DbError> {
    tx.savepoint(SAVEPOINT_NAME).await?;
    let read = match tx.query(&SEND_R8A_OVR_SELECT, &[]).await {
        Ok(rows) => tx.release_savepoint(SAVEPOINT_NAME).await.map(|()| rows),
        Err(error) => Err(error),
    };
    if read.is_err() && !tx.is_poisoned() && tx.rollback_savepoint(SAVEPOINT_NAME).await.is_ok() {
        drop(tx.release_savepoint(SAVEPOINT_NAME).await);
    }
    read
}

fn active_only(rows: &[CachedOverride], now_ms: i64) -> Vec<CachedOverride> {
    rows.iter()
        .filter(|row| row.expires_at_ms > now_ms)
        .cloned()
        .collect()
}

/// One row of [`SEND_R8A_OVR_SELECT`]. A column that does not decode drops the row, as a value that does not parse
/// does.
fn parse_row(row: &Row) -> Option<CachedOverride> {
    let id: String = row.try_get("id").ok()?;
    let key: String = row.try_get("key").ok()?;
    let value: Value = row.try_get("value").ok()?;
    let scope: Option<Value> = row.try_get("scope").ok()?;
    let expires_at_ms: f64 = row.try_get("expiresAtMs").ok()?;
    let version: i32 = row.try_get("version").ok()?;
    parse_cached(id, &key, &value, scope.as_ref(), expires_at_ms, version)
}

/// `parseCachedRow` (overrides.ts). A JSON `null` scope is no scope, as a SQL NULL is.
fn parse_cached(
    id: String,
    key: &str,
    value: &Value,
    scope: Option<&Value>,
    expires_at_ms: f64,
    version: i32,
) -> Option<CachedOverride> {
    let key = OverrideKey::parse(key)?;
    let value = parse_value(key, value)?;
    let scope = match scope {
        None | Some(Value::Null) => None,
        // The read sample rate is the installation's alone: a scoped row is not one this server wrote.
        Some(_) if key == OverrideKey::OriginReadSampleRate => return None,
        Some(raw) => parse_scope(raw)?,
    };
    if !expires_at_ms.is_finite() {
        return None;
    }
    // Rounded up, so that `expires_at_ms > now` over whole milliseconds answers as TypeScript's comparison of the
    // fractional value does. The cast saturates.
    let expires_at_ms = expires_at_ms.ceil() as i64;
    Some(CachedOverride {
        id,
        key,
        value,
        scope,
        expires_at_ms,
        version,
    })
}

/// `OverrideValueSchemas` (overrides.ts): each key's own values and nothing else.
fn parse_value(key: OverrideKey, value: &Value) -> Option<OverrideValue> {
    Some(match key {
        OverrideKey::ScreenClassifier => OverrideValue::Classifier(match value.as_str()? {
            "enforce" => ClassifierMode::Enforce,
            "flag" => ClassifierMode::Flag,
            "bypass_hosted" => ClassifierMode::BypassHosted,
            "bypass_all" => ClassifierMode::BypassAll,
            _ => return None,
        }),
        OverrideKey::ScreenContentRules => OverrideValue::ContentRules(match value.as_str()? {
            "enforce" => ContentRulesMode::Enforce,
            "standard_only" => ContentRulesMode::StandardOnly,
            "off" => ContentRulesMode::Off,
            _ => return None,
        }),
        OverrideKey::ScreenClassifierTarget => {
            OverrideValue::ClassifierTarget(match value.as_str()? {
                "auto" => ClassifierTarget::Auto,
                "primary" => ClassifierTarget::Primary,
                "secondary" => ClassifierTarget::Secondary,
                _ => return None,
            })
        }
        OverrideKey::StandingAutoPause => {
            OverrideValue::StandingAutoPause(match value.as_str()? {
                "on" => StandingAutoPauseMode::On,
                "monitor_only" => StandingAutoPauseMode::MonitorOnly,
                _ => return None,
            })
        }
        OverrideKey::OriginReadSampleRate => {
            let rate = value.as_f64()?;
            if !rate.is_finite() || !(0.0..=1.0).contains(&rate) {
                return None;
            }
            OverrideValue::OriginReadSampleRate(rate)
        }
    })
}

/// `OverrideScopeSchema` (overrides.ts), strict: an object of `workspaceId` and `source` and no other key. `None` is
/// a scope the schema refuses (the row is dropped); `Some(None)` is `{}`, which scopes nothing.
fn parse_scope(raw: &Value) -> Option<Option<OverrideScope>> {
    let mut scope = OverrideScope::default();
    for (name, value) in raw.as_object()? {
        match name.as_str() {
            "workspaceId" => scope.workspace_id = Some(scope_text(value, 100)?),
            "source" => scope.source = Some(scope_text(value, 64)?),
            _ => return None,
        }
    }
    Some((scope.workspace_id.is_some() || scope.source.is_some()).then_some(scope))
}

/// `z.string().trim().min(1).max(max)`: trimmed as JavaScript trims, counted as JavaScript counts (UTF-16 units).
fn scope_text(value: &Value, max: usize) -> Option<String> {
    let text = value.as_str()?.trim_matches(is_js_whitespace);
    (1..=max)
        .contains(&text.encode_utf16().count())
        .then(|| text.to_owned())
}

/// What `String.prototype.trim` removes: ECMAScript's WhiteSpace and LineTerminator. Unlike `char::is_whitespace` it
/// has U+FEFF and has not U+0085.
fn is_js_whitespace(character: char) -> bool {
    matches!(
        character,
        '\u{9}'..='\u{d}'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

/// `matchOverride` (overrides.ts): the most specific row of this key whose scope names this workspace (2) and this
/// source (1), or names neither. Rows come newest first, so the first of equal rows wins.
fn match_override<'r>(
    rows: &'r [CachedOverride],
    key: OverrideKey,
    workspace_id: Option<&str>,
    source: Option<&str>,
) -> Option<&'r CachedOverride> {
    let mut best: Option<(&CachedOverride, u8)> = None;
    for row in rows {
        if row.key != key {
            continue;
        }
        let mut score = 0_u8;
        if let Some(scope) = &row.scope {
            if let Some(wanted) = scope.workspace_id.as_deref().filter(|id| !id.is_empty()) {
                if workspace_id != Some(wanted) {
                    continue;
                }
                score += 2;
            }
            if let Some(wanted) = scope.source.as_deref().filter(|name| !name.is_empty()) {
                if source != Some(wanted) {
                    continue;
                }
                score += 1;
            }
        }
        if best.is_none_or(|(_, top)| score > top) {
            best = Some((row, score));
        }
    }
    best.map(|(row, _)| row)
}

pub(crate) fn screen_policy_overrides_from(
    rows: &[CachedOverride],
    workspace_id: Option<&str>,
    source: Option<&str>,
) -> ScreenPolicyOverrides {
    let classifier = match_override(rows, OverrideKey::ScreenClassifier, workspace_id, source)
        .and_then(|row| match row.value {
            OverrideValue::Classifier(mode) => Some((mode, row.id.clone())),
            _ => None,
        });
    let content_rules = match_override(rows, OverrideKey::ScreenContentRules, workspace_id, source)
        .and_then(|row| match row.value {
            OverrideValue::ContentRules(mode) => Some(mode),
            _ => None,
        });
    let (classifier_mode, classifier_override_id) = classifier.unzip();
    ScreenPolicyOverrides {
        classifier_mode,
        content_rules,
        classifier_override_id,
    }
}

pub(crate) fn classifier_target_from(
    rows: &[CachedOverride],
    workspace_id: Option<&str>,
    source: Option<&str>,
) -> ClassifierTarget {
    match_override(
        rows,
        OverrideKey::ScreenClassifierTarget,
        workspace_id,
        source,
    )
    .and_then(|row| match row.value {
        OverrideValue::ClassifierTarget(target) => Some(target),
        _ => None,
    })
    .unwrap_or_default()
}

/// `getStandingAutoPauseMode` (overrides.ts): matched by workspace alone, so a row scoped to a source never applies.
fn standing_auto_pause_from(
    rows: &[CachedOverride],
    workspace_id: Option<&str>,
) -> StandingAutoPauseMode {
    match_override(rows, OverrideKey::StandingAutoPause, workspace_id, None)
        .and_then(|row| match row.value {
            OverrideValue::StandingAutoPause(mode) => Some(mode),
            _ => None,
        })
        .unwrap_or_default()
}

/// `screenSourceOf` (mime.ts): the coarse source a runtime override's `scope.source` is matched against.
pub(crate) fn screen_source_of(key_id: Option<&str>, mail_app: bool) -> &'static str {
    match key_id {
        Some(id) if id.starts_with("forward:") => "forward",
        Some(id) if id.starts_with("relay:") => "relay",
        _ if mail_app => "smtp",
        _ => "api",
    }
}

/// `isBuiltinHost` (domains/builtin-domain.ts): a host under the configured parent, lowercased as JavaScript's
/// `toLowerCase` does (the Kelvin sign is a `k` there too).
pub(crate) fn is_builtin_host(builtin_domain: Option<&str>, host: &str) -> bool {
    builtin_domain.is_some_and(|domain| {
        !domain.is_empty() && host.to_lowercase().ends_with(&format!(".{domain}"))
    })
}

/// `hostedContentRulesActive` (mime.ts).
#[allow(dead_code)]
pub(crate) fn hosted_content_rules_active(
    hosted_screen: bool,
    multi_tenant: bool,
    overrides: &ScreenPolicyOverrides,
) -> bool {
    match overrides.content_rules {
        Some(ContentRulesMode::Off) => false,
        Some(ContentRulesMode::Enforce | ContentRulesMode::StandardOnly) => multi_tenant,
        None => hosted_screen,
    }
}

/// `resolveHostedContentPolicy` (mime.ts): the local content rules (`rules`) answer to `screen.content_rules` alone,
/// and the classifier (`screened`, `required`) to `screen.classifier` alone.
pub(crate) fn resolve_hosted_content_policy(
    cfg: &PolicyConfig<'_>,
    input: &PolicyInput<'_>,
    overrides: &ScreenPolicyOverrides,
) -> HostedContentPolicy {
    let hosted = input.shared && cfg.hosted_screen;
    let host = input.from.split('@').nth(1).unwrap_or("");
    let builtin = is_builtin_host(cfg.builtin_domain, host);
    let trusted = !builtin
        && cfg.trusted_pool
        && input.pool_tier == Some("trusted")
        && input.legacy_names == Some(false);
    let rules_enabled = match overrides.content_rules {
        Some(ContentRulesMode::Off) => false,
        Some(ContentRulesMode::Enforce | ContentRulesMode::StandardOnly) => input.shared,
        None => hosted,
    };
    let rules = if input.simulated || !rules_enabled || trusted {
        None
    } else if overrides.content_rules == Some(ContentRulesMode::StandardOnly) {
        Some(ContentRules::Standard)
    } else if input.probation || builtin {
        Some(ContentRules::Probation)
    } else {
        Some(ContentRules::Standard)
    };
    let mode = overrides.classifier_mode.unwrap_or_default();
    let explicit = input.screen && input.kind == "transactional";
    let screened = !input.simulated
        && match mode {
            ClassifierMode::BypassAll => false,
            ClassifierMode::BypassHosted => explicit,
            ClassifierMode::Enforce | ClassifierMode::Flag => hosted || explicit,
        };
    let required =
        mode == ClassifierMode::Enforce && hosted && (!trusted || input.kind == "marketing");
    HostedContentPolicy {
        shared: input.shared,
        hosted,
        trusted,
        rules,
        screened,
        required,
    }
}

/// `sharedFormatRefusal` (mime.ts): shared sending takes structured content only, and a signed or encrypted message
/// as written only from the trusted tier.
pub(crate) fn shared_format_refusal(
    has_raw: bool,
    has_mime: bool,
    policy: &HostedContentPolicy,
) -> Option<Failure> {
    if policy.shared && has_raw {
        return Some(Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "SHARED_RAW_UNSUPPORTED",
            "Hosted sending requires structured SES content.",
        ));
    }
    if policy.shared && has_mime && !policy.trusted {
        return Some(Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "SEALED_MAIL_UNAVAILABLE",
            "Signed and encrypted mail goes out as written, which a sender can do once its first messages are evaluated.",
        ));
    }
    None
}

/// `isAuditedSkipVerdict` (mime.ts): `skipped` with `override:<id>`, `/^override:[a-zA-Z0-9_-]{1,100}$/`. A bare
/// `skipped` is no verdict.
#[allow(dead_code)]
pub(crate) fn is_audited_skip_verdict(status: Option<&str>, reason: Option<&str>) -> bool {
    status == Some("skipped")
        && reason
            .and_then(|reason| reason.strip_prefix("override:"))
            .is_some_and(|id| {
                (1..=100).contains(&id.len())
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            })
}

/// `hasUsableScreenVerdict` (mime.ts).
#[allow(dead_code)]
pub(crate) fn has_usable_screen_verdict(status: Option<&str>, reason: Option<&str>) -> bool {
    matches!(status, Some("passed" | "platform")) || is_audited_skip_verdict(status, reason)
}

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![&SEND_R8A_OVR_SELECT]
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use tokio::sync::{mpsc, oneshot};
    use tokio_postgres::types::Type;

    use super::*;
    use crate::db::tests::{Reply, Seen, database, stand_in};

    const NOW: i64 = 1_000_000;
    const FAR: i64 = 9_000_000;

    fn entry(
        id: &str,
        value: OverrideValue,
        scope: Option<(Option<&str>, Option<&str>)>,
        expires_at_ms: i64,
    ) -> CachedOverride {
        let key = match value {
            OverrideValue::Classifier(_) => OverrideKey::ScreenClassifier,
            OverrideValue::ContentRules(_) => OverrideKey::ScreenContentRules,
            OverrideValue::ClassifierTarget(_) => OverrideKey::ScreenClassifierTarget,
            OverrideValue::StandingAutoPause(_) => OverrideKey::StandingAutoPause,
            OverrideValue::OriginReadSampleRate(_) => OverrideKey::OriginReadSampleRate,
        };
        CachedOverride {
            id: id.to_owned(),
            key,
            value,
            scope: scope.map(|(workspace_id, source)| OverrideScope {
                workspace_id: workspace_id.map(str::to_owned),
                source: source.map(str::to_owned),
            }),
            expires_at_ms,
            version: 1,
        }
    }

    fn classifier(
        id: &str,
        mode: ClassifierMode,
        scope: Option<(Option<&str>, Option<&str>)>,
    ) -> CachedOverride {
        entry(id, OverrideValue::Classifier(mode), scope, FAR)
    }

    fn parsed(key: &str, value: Value, scope: Option<Value>) -> Option<CachedOverride> {
        parse_cached(
            "ovr_1".to_owned(),
            key,
            &value,
            scope.as_ref(),
            5_000_000.0,
            3,
        )
    }

    fn scope_of(scope: Value) -> Option<Option<OverrideScope>> {
        parsed("screen.classifier", json!("flag"), Some(scope)).map(|row| row.scope)
    }

    fn scoped(workspace_id: Option<&str>, source: Option<&str>) -> Option<Option<OverrideScope>> {
        Some(Some(OverrideScope {
            workspace_id: workspace_id.map(str::to_owned),
            source: source.map(str::to_owned),
        }))
    }

    /// jsonb in the binary format: its version byte, then the JSON.
    fn jsonb(value: &Value) -> Vec<u8> {
        let mut bytes = vec![1];
        bytes.extend(value.to_string().into_bytes());
        bytes
    }

    /// One row of the select, as Postgres would answer it.
    fn db_row(
        id: &str,
        key: &str,
        value: Value,
        scope: Option<Value>,
        expires_at_ms: f64,
        version: i32,
    ) -> Reply {
        let columns = vec![
            ("id", Type::TEXT),
            ("key", Type::TEXT),
            ("value", Type::JSONB),
            ("scope", Type::JSONB),
            ("expiresAtMs", Type::FLOAT8),
            ("version", Type::INT4),
        ];
        let values = vec![
            Some(id.as_bytes().to_vec()),
            Some(key.as_bytes().to_vec()),
            Some(jsonb(&value)),
            scope.as_ref().map(jsonb),
            Some(expires_at_ms.to_be_bytes().to_vec()),
            Some(version.to_be_bytes().to_vec()),
        ];
        Reply::Rows(columns, Some(values))
    }

    /// The answer to a statement that returns no row (a transaction's lock timeout).
    fn ok() -> Reply {
        Reply::Rows(vec![], None)
    }

    fn drain(seen: &mut mpsc::UnboundedReceiver<Seen>) -> Vec<Seen> {
        let mut all = Vec::new();
        while let Ok(statement) = seen.try_recv() {
            all.push(statement);
        }
        all
    }

    /// The simple queries seen (the transaction's start, the savepoint's statements), as text.
    fn simple(seen: &[Seen]) -> Vec<String> {
        seen.iter()
            .filter(|statement| statement.tags == "Q")
            .map(|statement| {
                String::from_utf8_lossy(&statement.parse)
                    .trim_end_matches('\0')
                    .to_owned()
            })
            .collect()
    }

    /// The statements sent with parameters and a described answer: the select, and a transaction's lock timeout.
    fn extended(seen: &[Seen]) -> Vec<&Seen> {
        seen.iter()
            .filter(|statement| statement.tags != "Q")
            .collect()
    }

    fn is_select(seen: &Seen) -> bool {
        let wanted = SEND_R8A_OVR_SELECT.sql.as_bytes();
        seen.parse
            .windows(wanted.len())
            .any(|window| window == wanted)
    }

    fn deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(5)
    }

    fn retry_after(cache: &OverridesCache) -> i64 {
        cache.lock().retry_after_ms
    }

    #[test]
    fn the_statement_is_registered_under_the_workers_prefix() {
        let all = statements();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "send_r8a_ovr_select");
        assert!(all[0].params.is_empty());
        assert!(all[0].sql.contains("FROM runtime_overrides"));
        assert!(
            all[0]
                .sql
                .contains("WHERE ended_at IS NULL AND expires_at > now()")
        );
        assert!(
            all[0]
                .sql
                .contains("ORDER BY version DESC, created_at DESC, id DESC LIMIT 200")
        );
    }

    #[test]
    fn each_key_takes_its_own_values_and_no_others() {
        let value = |key: &str, value: Value| parsed(key, value, None).map(|row| row.value);
        for (text, mode) in [
            ("enforce", ClassifierMode::Enforce),
            ("flag", ClassifierMode::Flag),
            ("bypass_hosted", ClassifierMode::BypassHosted),
            ("bypass_all", ClassifierMode::BypassAll),
        ] {
            assert_eq!(
                value("screen.classifier", json!(text)),
                Some(OverrideValue::Classifier(mode))
            );
        }
        for (text, mode) in [
            ("enforce", ContentRulesMode::Enforce),
            ("standard_only", ContentRulesMode::StandardOnly),
            ("off", ContentRulesMode::Off),
        ] {
            assert_eq!(
                value("screen.content_rules", json!(text)),
                Some(OverrideValue::ContentRules(mode))
            );
        }
        for (text, target) in [
            ("auto", ClassifierTarget::Auto),
            ("primary", ClassifierTarget::Primary),
            ("secondary", ClassifierTarget::Secondary),
        ] {
            assert_eq!(
                value("screen.classifier_target", json!(text)),
                Some(OverrideValue::ClassifierTarget(target))
            );
        }
        for (text, mode) in [
            ("on", StandingAutoPauseMode::On),
            ("monitor_only", StandingAutoPauseMode::MonitorOnly),
        ] {
            assert_eq!(
                value("standing.auto_pause", json!(text)),
                Some(OverrideValue::StandingAutoPause(mode))
            );
        }
        for rate in [0.0, 0.25, 1.0] {
            assert_eq!(
                value("origin.read_sample_rate", json!(rate)),
                Some(OverrideValue::OriginReadSampleRate(rate))
            );
        }
        assert_eq!(
            value("origin.read_sample_rate", json!(1)),
            Some(OverrideValue::OriginReadSampleRate(1.0))
        );

        // Another key's value, a near miss, a wrong type, an unknown key: the row is dropped, never read as a bypass.
        for (key, bad) in [
            ("screen.classifier", json!("off")),
            ("screen.classifier", json!("BYPASS_ALL")),
            ("screen.classifier", json!(" bypass_all")),
            ("screen.classifier", json!(true)),
            ("screen.classifier", json!(null)),
            ("screen.classifier", json!(["bypass_all"])),
            ("screen.classifier", json!({"mode": "bypass_all"})),
            ("screen.content_rules", json!("bypass_all")),
            ("screen.content_rules", json!("")),
            ("screen.classifier_target", json!("tertiary")),
            ("standing.auto_pause", json!("off")),
            ("standing.auto_pause", json!(false)),
            ("origin.read_sample_rate", json!(1.0001)),
            ("origin.read_sample_rate", json!(-0.1)),
            ("origin.read_sample_rate", json!("0.5")),
            ("origin.read_sample_rate", json!(null)),
            ("screen.unknown", json!("enforce")),
            ("SCREEN.CLASSIFIER", json!("enforce")),
            ("", json!("enforce")),
        ] {
            assert_eq!(parsed(key, bad.clone(), None), None, "{key} {bad}");
        }
    }

    #[test]
    fn a_row_keeps_its_id_version_and_expiry() {
        let row = parse_cached(
            "ovr_9".to_owned(),
            "screen.classifier",
            &json!("bypass_hosted"),
            None,
            5_000_000.0,
            42,
        );
        assert_eq!(
            row,
            Some(CachedOverride {
                id: "ovr_9".to_owned(),
                key: OverrideKey::ScreenClassifier,
                value: OverrideValue::Classifier(ClassifierMode::BypassHosted),
                scope: None,
                expires_at_ms: 5_000_000,
                version: 42,
            })
        );
        let expiry = |at: f64| {
            parse_cached(
                "ovr_9".to_owned(),
                "screen.classifier",
                &json!("flag"),
                None,
                at,
                1,
            )
            .map(|row| row.expires_at_ms)
        };
        // A fraction of a millisecond still counts: in force at 5_000_000, as 5_000_000.25 > 5_000_000 is.
        assert_eq!(expiry(5_000_000.25), Some(5_000_001));
        assert_eq!(expiry(f64::NAN), None);
        assert_eq!(expiry(f64::INFINITY), None);
        assert_eq!(expiry(f64::NEG_INFINITY), None);
    }

    #[test]
    fn a_scope_is_workspace_and_source_and_nothing_else() {
        assert_eq!(
            scope_of(json!({"workspaceId": "ws_1"})),
            scoped(Some("ws_1"), None)
        );
        assert_eq!(
            scope_of(json!({"source": "smtp"})),
            scoped(None, Some("smtp"))
        );
        assert_eq!(
            scope_of(json!({"workspaceId": "ws_1", "source": "api"})),
            scoped(Some("ws_1"), Some("api"))
        );
        // Trimmed as JavaScript trims: the byte order mark goes, U+0085 stays.
        assert_eq!(
            scope_of(json!({"workspaceId": " \t ws_1\u{a0}\n", "source": "\u{feff}api\u{2028}"})),
            scoped(Some("ws_1"), Some("api"))
        );
        assert_eq!(
            scope_of(json!({"source": "\u{85}"})),
            scoped(None, Some("\u{85}"))
        );
        // No scope at all: a JSON null as a SQL NULL, and an empty object.
        assert_eq!(scope_of(json!({})), Some(None));
        assert_eq!(scope_of(json!(null)), Some(None));
        assert_eq!(
            parsed("screen.classifier", json!("flag"), None).map(|row| row.scope),
            Some(None)
        );

        // The lengths are JavaScript's: UTF-16 units after trimming.
        let workspace = "w".repeat(100);
        let source = "s".repeat(64);
        let faces = "\u{1f600}".repeat(32);
        assert_eq!(
            scope_of(json!({"workspaceId": workspace.as_str()})),
            scoped(Some(workspace.as_str()), None)
        );
        assert_eq!(scope_of(json!({"workspaceId": "w".repeat(101)})), None);
        assert_eq!(
            scope_of(json!({"workspaceId": format!("  {workspace}  ")})),
            scoped(Some(workspace.as_str()), None)
        );
        assert_eq!(
            scope_of(json!({"source": source.as_str()})),
            scoped(None, Some(source.as_str()))
        );
        assert_eq!(scope_of(json!({"source": "s".repeat(65)})), None);
        assert_eq!(
            scope_of(json!({"source": faces.as_str()})),
            scoped(None, Some(faces.as_str()))
        );
        assert_eq!(scope_of(json!({"source": "\u{1f600}".repeat(33)})), None);

        // What the strict schema refuses drops the row: it is never read as a wider scope.
        for bad in [
            json!({"workspaceId": "ws_1", "extra": 1}),
            json!({"workspace_id": "ws_1"}),
            json!({"workspaceId": ""}),
            json!({"workspaceId": "   "}),
            json!({"workspaceId": null}),
            json!({"workspaceId": 7}),
            json!({"source": ""}),
            json!({"source": ["api"]}),
            json!({"workspaceId": "ws_1", "source": null}),
            json!([]),
            json!(["ws_1"]),
            json!("ws_1"),
            json!(0),
            json!(false),
        ] {
            assert_eq!(scope_of(bad.clone()), None, "{bad}");
        }
    }

    #[test]
    fn the_read_sample_rate_is_never_scoped() {
        let rate = |scope: Option<Value>| parsed("origin.read_sample_rate", json!(0.5), scope);
        assert!(rate(None).is_some());
        assert!(rate(Some(json!(null))).is_some());
        assert_eq!(rate(Some(json!({"workspaceId": "ws_1"}))), None);
        assert_eq!(rate(Some(json!({"source": "api"}))), None);
        // Even a scope that scopes nothing.
        assert_eq!(rate(Some(json!({}))), None);
    }

    #[test]
    fn the_most_specific_row_wins_and_the_first_breaks_a_tie() {
        let rows = vec![
            classifier("global_new", ClassifierMode::Flag, None),
            classifier("global_old", ClassifierMode::BypassAll, None),
            classifier(
                "source",
                ClassifierMode::BypassHosted,
                Some((None, Some("smtp"))),
            ),
            classifier(
                "workspace_new",
                ClassifierMode::Enforce,
                Some((Some("ws_1"), None)),
            ),
            classifier(
                "workspace_old",
                ClassifierMode::BypassAll,
                Some((Some("ws_1"), None)),
            ),
            classifier(
                "both",
                ClassifierMode::Flag,
                Some((Some("ws_1"), Some("smtp"))),
            ),
            classifier(
                "elsewhere",
                ClassifierMode::BypassAll,
                Some((Some("ws_2"), Some("api"))),
            ),
        ];
        let id = |workspace_id: Option<&str>, source: Option<&str>| {
            match_override(&rows, OverrideKey::ScreenClassifier, workspace_id, source)
                .map(|row| row.id.clone())
        };
        let named = |name: &str| Some(name.to_owned());
        assert_eq!(id(None, None), named("global_new"));
        assert_eq!(id(Some("ws_9"), Some("api")), named("global_new"));
        assert_eq!(id(Some("ws_9"), Some("smtp")), named("source"));
        assert_eq!(id(None, Some("smtp")), named("source"));
        // A workspace (2) outranks a source (1); both (3) outrank either.
        assert_eq!(id(Some("ws_1"), Some("api")), named("workspace_new"));
        assert_eq!(id(Some("ws_1"), None), named("workspace_new"));
        assert_eq!(id(Some("ws_1"), Some("smtp")), named("both"));
        assert_eq!(id(Some("ws_2"), Some("api")), named("elsewhere"));
        // A row scoped to a workspace and a source needs both.
        assert_eq!(id(Some("ws_2"), Some("smtp")), named("source"));
        assert_eq!(id(Some("ws_2"), None), named("global_new"));
        // Another key's rows are not this key's.
        assert!(
            match_override(&rows, OverrideKey::ScreenContentRules, Some("ws_1"), None).is_none()
        );
        // An empty scope member scopes nothing, as in JavaScript.
        let empty = vec![classifier(
            "empty",
            ClassifierMode::Flag,
            Some((Some(""), Some(""))),
        )];
        assert_eq!(
            match_override(&empty, OverrideKey::ScreenClassifier, None, None)
                .map(|row| row.id.clone()),
            named("empty")
        );
    }

    #[test]
    fn the_screen_overrides_come_from_the_matched_rows() {
        let rows = vec![
            classifier("ovr_global", ClassifierMode::Flag, None),
            classifier(
                "ovr_ws",
                ClassifierMode::BypassHosted,
                Some((Some("ws_1"), None)),
            ),
            entry(
                "ovr_rules",
                OverrideValue::ContentRules(ContentRulesMode::StandardOnly),
                Some((None, Some("api"))),
                FAR,
            ),
            entry(
                "ovr_target",
                OverrideValue::ClassifierTarget(ClassifierTarget::Secondary),
                Some((Some("ws_1"), None)),
                FAR,
            ),
            entry(
                "ovr_pause",
                OverrideValue::StandingAutoPause(StandingAutoPauseMode::MonitorOnly),
                Some((Some("ws_1"), None)),
                FAR,
            ),
            entry(
                "ovr_pause_source",
                OverrideValue::StandingAutoPause(StandingAutoPauseMode::MonitorOnly),
                Some((None, Some("api"))),
                FAR,
            ),
        ];
        assert_eq!(
            screen_policy_overrides_from(&rows, Some("ws_1"), Some("api")),
            ScreenPolicyOverrides {
                classifier_mode: Some(ClassifierMode::BypassHosted),
                content_rules: Some(ContentRulesMode::StandardOnly),
                classifier_override_id: Some("ovr_ws".to_owned()),
            }
        );
        assert_eq!(
            screen_policy_overrides_from(&rows, Some("ws_2"), Some("smtp")),
            ScreenPolicyOverrides {
                classifier_mode: Some(ClassifierMode::Flag),
                content_rules: None,
                classifier_override_id: Some("ovr_global".to_owned()),
            }
        );
        assert_eq!(
            screen_policy_overrides_from(&[], Some("ws_1"), Some("api")),
            ScreenPolicyOverrides::default()
        );
        assert_eq!(
            classifier_target_from(&rows, Some("ws_1"), Some("api")),
            ClassifierTarget::Secondary
        );
        assert_eq!(
            classifier_target_from(&rows, Some("ws_2"), Some("api")),
            ClassifierTarget::Auto
        );
        assert_eq!(
            standing_auto_pause_from(&rows, Some("ws_1")),
            StandingAutoPauseMode::MonitorOnly
        );
        // Matched by workspace alone: the row scoped to a source applies to no one.
        assert_eq!(
            standing_auto_pause_from(&rows, Some("ws_2")),
            StandingAutoPauseMode::On
        );
        assert_eq!(
            standing_auto_pause_from(&rows, None),
            StandingAutoPauseMode::On
        );
    }

    #[test]
    fn the_cache_answers_only_rows_still_in_force_and_only_when_multi_tenant() {
        let cache = OverridesCache::new();
        assert!(cache.peek_at(true, NOW).is_empty());
        assert!(!cache.has_any_active_screen_override(true));
        let soon = entry(
            "ovr_soon",
            OverrideValue::Classifier(ClassifierMode::BypassAll),
            None,
            NOW + 10,
        );
        let late = entry(
            "ovr_late",
            OverrideValue::ClassifierTarget(ClassifierTarget::Primary),
            None,
            NOW + 20_000,
        );
        cache.seed(vec![soon.clone(), late.clone()], NOW);
        assert_eq!(cache.peek_at(true, NOW + 9), vec![soon, late.clone()]);
        // In force until its expiry, not at it.
        assert_eq!(cache.peek_at(true, NOW + 10), vec![late.clone()]);
        // A stale cache still answers what has not expired, and nothing that has.
        assert_eq!(cache.peek_at(true, NOW + 19_999), vec![late]);
        assert!(cache.peek_at(true, NOW + 20_000).is_empty());
        assert!(cache.peek_at(false, NOW).is_empty());

        // The wall clock's own readers: rows in force for a long time yet, and rows long expired.
        cache.seed(
            vec![
                entry(
                    "ovr_ws",
                    OverrideValue::Classifier(ClassifierMode::Flag),
                    Some((Some("ws_1"), None)),
                    i64::MAX,
                ),
                entry(
                    "ovr_target",
                    OverrideValue::ClassifierTarget(ClassifierTarget::Secondary),
                    None,
                    i64::MAX,
                ),
                entry(
                    "ovr_pause",
                    OverrideValue::StandingAutoPause(StandingAutoPauseMode::MonitorOnly),
                    None,
                    i64::MAX,
                ),
                entry(
                    "ovr_expired",
                    OverrideValue::Classifier(ClassifierMode::BypassAll),
                    None,
                    1,
                ),
            ],
            clock::unix_ms(),
        );
        assert!(cache.has_any_active_screen_override(true));
        assert!(!cache.has_any_active_screen_override(false));
        assert_eq!(
            cache.screen_policy_overrides(true, Some("ws_1"), Some("api")),
            ScreenPolicyOverrides {
                classifier_mode: Some(ClassifierMode::Flag),
                content_rules: None,
                classifier_override_id: Some("ovr_ws".to_owned()),
            }
        );
        // The expired bypass is no one's override.
        assert_eq!(
            cache.screen_policy_overrides(true, Some("ws_2"), Some("api")),
            ScreenPolicyOverrides::default()
        );
        assert_eq!(
            cache.screen_policy_overrides(false, Some("ws_1"), Some("api")),
            ScreenPolicyOverrides::default()
        );
        assert_eq!(
            cache.classifier_target(true, None, None),
            ClassifierTarget::Secondary
        );
        assert_eq!(
            cache.classifier_target(false, None, None),
            ClassifierTarget::Auto
        );
        assert_eq!(
            cache.standing_auto_pause(true, Some("ws_1")),
            StandingAutoPauseMode::MonitorOnly
        );
        assert_eq!(
            cache.standing_auto_pause(false, Some("ws_1")),
            StandingAutoPauseMode::On
        );
        cache.clear();
        assert!(cache.peek(true).is_empty());
        assert!(!cache.has_any_active_screen_override(true));
    }

    /// #1384: a refresh whose lease ran out and was claimed again must not release its successor's.
    #[test]
    fn a_refresh_lease_is_released_only_by_its_owner() {
        let cache = OverridesCache::new();
        let first = cache.claim_refresh(NOW);
        assert!(first > 0);
        // One refresh at a time.
        assert_eq!(cache.claim_refresh(NOW), 0);
        assert_eq!(cache.claim_refresh(NOW + REFRESH_LEASE_MS - 1), 0);
        // No token and another's token release nothing.
        cache.release_refresh(0);
        cache.release_refresh(first + 1);
        assert_eq!(cache.claim_refresh(NOW + 1), 0);

        // The first refresh overran its lease: the slot is claimed again.
        let second = cache.claim_refresh(NOW + REFRESH_LEASE_MS);
        assert!(second > first);
        // The first finishes late and releases: the second's lease stands.
        cache.release_refresh(first);
        assert_eq!(cache.claim_refresh(NOW + REFRESH_LEASE_MS + 1), 0);
        // Its owner releases it.
        cache.release_refresh(second);
        let third = cache.claim_refresh(NOW + REFRESH_LEASE_MS + 1);
        assert!(third > second);
        // Released once: a second release of the same token frees no one else's.
        cache.release_refresh(third);
        let fourth = cache.claim_refresh(NOW + REFRESH_LEASE_MS + 2);
        assert!(fourth > third);
        cache.release_refresh(third);
        assert_eq!(cache.claim_refresh(NOW + REFRESH_LEASE_MS + 3), 0);
    }

    #[test]
    fn a_refresh_is_claimed_only_when_stale_and_outside_the_backoff() {
        let cache = OverridesCache::new();
        cache.seed(vec![], NOW);
        // Warm: nothing is due.
        assert_eq!(cache.claim_refresh(NOW), 0);
        assert_eq!(cache.claim_refresh(NOW + CACHE_TTL_MS - 1), 0);
        let token = cache.claim_refresh(NOW + CACHE_TTL_MS);
        assert!(token > 0);
        cache.release_refresh(token);

        // The pool is backing off: nothing is due until it ends.
        cache.lock().retry_after_ms = NOW + 60_000;
        assert_eq!(cache.claim_refresh(NOW + 59_999), 0);
        assert!(cache.claim_refresh(NOW + 60_000) > token);

        // Clearing the cache frees the lease and the backoff, and tokens still only grow.
        cache.lock().retry_after_ms = NOW + 600_000;
        cache.clear();
        assert!(cache.claim_refresh(NOW) > token);
    }

    #[tokio::test]
    async fn a_pool_read_is_cached_for_its_ttl_and_drops_what_does_not_parse() {
        let (address, mut seen) = stand_in(vec![
            db_row(
                "ovr_1",
                "screen.classifier",
                json!("flag"),
                Some(json!({"workspaceId": " ws_1 "})),
                5_000_000.5,
                7,
            ),
            db_row(
                "ovr_bad",
                "screen.classifier",
                json!("bypass_everything"),
                None,
                5_000_000.0,
                8,
            ),
        ])
        .await;
        let db = database(address);
        let cache = OverridesCache::new();
        let wanted = CachedOverride {
            id: "ovr_1".to_owned(),
            key: OverrideKey::ScreenClassifier,
            value: OverrideValue::Classifier(ClassifierMode::Flag),
            scope: Some(OverrideScope {
                workspace_id: Some("ws_1".to_owned()),
                source: None,
            }),
            expires_at_ms: 5_000_001,
            version: 7,
        };

        // Not multi-tenant: no statement, no rows.
        let off = cache
            .load_with_options(OverrideExec::Pool(&db), false, true, NOW)
            .await;
        assert!(off.is_empty());
        assert!(drain(&mut seen).is_empty());

        let first = cache
            .load_with_options(OverrideExec::Pool(&db), true, false, NOW)
            .await;
        assert_eq!(first, vec![wanted.clone()]);
        let statements = drain(&mut seen);
        assert_eq!(statements.len(), 1);
        assert!(is_select(&statements[0]));
        // The select has no parameters: nothing of a request reaches it.
        assert!(SEND_R8A_OVR_SELECT.params.is_empty());

        // Warm: no statement.
        let warm = cache
            .load_with_options(OverrideExec::Pool(&db), true, false, NOW + CACHE_TTL_MS - 1)
            .await;
        assert_eq!(warm, vec![wanted.clone()]);
        assert!(drain(&mut seen).is_empty());
        assert_eq!(cache.peek_at(true, NOW), vec![wanted]);

        // Forced: read again whatever the cache says. This row does not parse, so nothing is in force.
        let forced = cache
            .load_with_options(OverrideExec::Pool(&db), true, true, NOW + 1)
            .await;
        assert!(forced.is_empty());
        assert_eq!(drain(&mut seen).len(), 1);
        assert!(cache.peek_at(true, NOW + 1).is_empty());
        assert_eq!(retry_after(&cache), 0);
    }

    #[tokio::test]
    async fn a_row_that_expired_by_the_time_it_was_read_is_not_cached() {
        let (address, _seen) = stand_in(vec![db_row(
            "ovr_gone",
            "screen.classifier",
            json!("bypass_all"),
            None,
            (NOW - 1) as f64,
            2,
        )])
        .await;
        let db = database(address);
        let cache = OverridesCache::new();
        let rows = cache
            .load_with_options(OverrideExec::Pool(&db), true, false, NOW)
            .await;
        assert!(rows.is_empty());
        // Read and found empty, which is not a cold cache.
        let cached = cache.lock().rows.as_ref().map(|(rows, _)| rows.len());
        assert_eq!(cached, Some(0));
        assert_eq!(cache.claim_refresh(NOW), 0);
    }

    #[tokio::test]
    async fn a_failed_pool_read_backs_the_pool_off_and_keeps_rows_until_their_own_expiry() {
        let (address, mut seen) = stand_in(vec![Reply::Error("57014", "never shown"), ok()]).await;
        let db = database(address);
        let cache = OverridesCache::new();
        let kept = classifier("ovr_kept", ClassifierMode::Flag, None);
        let gone = entry(
            "ovr_gone",
            OverrideValue::Classifier(ClassifierMode::BypassAll),
            None,
            NOW,
        );
        cache.seed(vec![gone, kept.clone()], NOW - CACHE_TTL_MS);

        let rows = cache
            .load_with_options(OverrideExec::Pool(&db), true, false, NOW)
            .await;
        // The last rows read, less the one that has expired since.
        assert_eq!(rows, vec![kept.clone()]);
        assert_eq!(drain(&mut seen).len(), 1);
        assert!(retry_after(&cache) >= NOW + FAIL_BACKOFF_MS);

        // Backing off: no statement from the pool, and no refresh is due.
        let again = cache
            .load_with_options(
                OverrideExec::Pool(&db),
                true,
                false,
                NOW + FAIL_BACKOFF_MS - 1,
            )
            .await;
        assert_eq!(again, vec![kept.clone()]);
        assert!(drain(&mut seen).is_empty());
        assert_eq!(cache.claim_refresh(NOW + FAIL_BACKOFF_MS - 1), 0);

        // Nor from a transaction, whose own flag the pool's failure does not set.
        let mut conn = db.connect_write().await.unwrap();
        let mut tx = conn.transaction(deadline()).await.unwrap();
        let mut tx_failed = false;
        let in_tx = cache
            .load_with_options(
                OverrideExec::Tx(&mut tx, &mut tx_failed),
                true,
                false,
                NOW + 1,
            )
            .await;
        assert_eq!(in_tx, vec![kept]);
        assert!(!tx_failed);
        let statements = drain(&mut seen);
        assert_eq!(
            simple(&statements).len(),
            1,
            "the transaction's start alone"
        );
        assert_eq!(extended(&statements).len(), 1, "its lock timeout alone");

        // Once every kept row has expired, nothing is left to answer.
        assert!(cache.peek_at(true, FAR).is_empty());
    }

    #[tokio::test]
    async fn a_failed_read_on_a_cold_cache_answers_nothing() {
        // No reply: the stand-in hangs up on the statement.
        let (address, _seen) = stand_in(vec![]).await;
        let db = database(address);
        let cache = OverridesCache::new();
        let rows = cache
            .load_with_options(OverrideExec::Pool(&db), true, false, NOW)
            .await;
        assert!(rows.is_empty());
        assert!(cache.lock().rows.is_none());
        assert!(retry_after(&cache) >= NOW + FAIL_BACKOFF_MS);
        assert_eq!(
            cache.screen_policy_overrides(true, Some("ws_1"), Some("api")),
            ScreenPolicyOverrides::default()
        );
    }

    #[tokio::test]
    async fn a_read_inside_a_transaction_runs_on_it_behind_a_savepoint() {
        let (address, mut seen) = stand_in(vec![
            ok(),
            db_row(
                "ovr_tx",
                "screen.content_rules",
                json!("standard_only"),
                None,
                FAR as f64,
                4,
            ),
        ])
        .await;
        // A pool of one connection, which the transaction holds: a read through the pool could never be answered.
        let db = database(address);
        let cache = OverridesCache::new();
        let mut conn = db.connect_write().await.unwrap();
        let mut tx = conn.transaction(deadline()).await.unwrap();
        let mut tx_failed = false;
        let rows = cache
            .load_with_options(OverrideExec::Tx(&mut tx, &mut tx_failed), true, false, NOW)
            .await;
        let wanted = CachedOverride {
            version: 4,
            ..entry(
                "ovr_tx",
                OverrideValue::ContentRules(ContentRulesMode::StandardOnly),
                None,
                FAR,
            )
        };
        assert_eq!(rows, vec![wanted.clone()]);
        assert!(!tx_failed);
        assert!(!tx.is_poisoned());
        let statements = drain(&mut seen);
        let simple = simple(&statements);
        assert_eq!(simple.len(), 3);
        assert_eq!(simple[1], "SAVEPOINT runtime_overrides_read");
        assert_eq!(simple[2], "RELEASE SAVEPOINT runtime_overrides_read");
        let sent = extended(&statements);
        assert_eq!(sent.len(), 2);
        assert!(is_select(sent[1]));

        // The cache is the process's: warm for the transaction's next read, and for everyone else's.
        let warm = cache
            .load_with_options(
                OverrideExec::Tx(&mut tx, &mut tx_failed),
                true,
                false,
                NOW + 1,
            )
            .await;
        assert_eq!(warm, vec![wanted.clone()]);
        assert!(drain(&mut seen).is_empty());
        assert_eq!(cache.peek_at(true, NOW + 1), vec![wanted]);
        assert_eq!(cache.claim_refresh(NOW + 1), 0);
    }

    #[tokio::test]
    async fn a_failed_read_inside_a_transaction_is_rolled_back_and_stays_its_own() {
        let (address, mut seen) = stand_in(vec![ok(), Reply::Error("57014", "never shown")]).await;
        let db = database(address);
        let cache = OverridesCache::new();
        let kept = classifier("ovr_kept", ClassifierMode::Flag, None);
        cache.seed(vec![kept.clone()], NOW - CACHE_TTL_MS);
        let mut conn = db.connect_write().await.unwrap();
        let mut tx = conn.transaction(deadline()).await.unwrap();
        let mut tx_failed = false;

        let rows = cache
            .load_with_options(OverrideExec::Tx(&mut tx, &mut tx_failed), true, false, NOW)
            .await;
        assert_eq!(rows, vec![kept.clone()]);
        assert!(tx_failed);
        // The transaction goes on: the failure was rolled back to the savepoint.
        assert!(!tx.is_poisoned());
        let statements = drain(&mut seen);
        let simple = simple(&statements);
        assert_eq!(simple.len(), 4);
        assert_eq!(simple[1], "SAVEPOINT runtime_overrides_read");
        assert_eq!(simple[2], "ROLLBACK TO SAVEPOINT runtime_overrides_read");
        assert_eq!(simple[3], "RELEASE SAVEPOINT runtime_overrides_read");
        assert_eq!(extended(&statements).len(), 2);

        // This transaction does not ask again.
        let again = cache
            .load_with_options(
                OverrideExec::Tx(&mut tx, &mut tx_failed),
                true,
                false,
                NOW + 1,
            )
            .await;
        assert_eq!(again, vec![kept]);
        assert!(drain(&mut seen).is_empty());

        // And the pool is not backed off: the next refresh is due at once.
        assert_eq!(retry_after(&cache), 0);
        assert!(cache.claim_refresh(NOW + 1) > 0);
    }

    #[tokio::test]
    async fn concurrent_pool_reads_share_one_statement() {
        let (release, held) = oneshot::channel::<()>();
        let (address, mut seen) = stand_in(vec![Reply::Held(held)]).await;
        let db = database(address);
        let cache = OverridesCache::new();
        let (first, second, ()) = tokio::join!(
            cache.load_with_options(OverrideExec::Pool(&db), true, false, NOW),
            cache.load_with_options(OverrideExec::Pool(&db), true, false, NOW),
            async {
                release.send(()).unwrap();
            }
        );
        assert!(first.is_empty());
        assert!(second.is_empty());
        assert_eq!(drain(&mut seen).len(), 1);
        assert!(cache.lock().flight.is_none());
        assert!(cache.lock().rows.is_some());
        assert_eq!(retry_after(&cache), 0);
    }

    #[tokio::test]
    async fn a_cancelled_pool_read_frees_its_flight_and_backs_nothing_off() {
        let (_hold, held) = oneshot::channel::<()>();
        let (address, _seen) = stand_in(vec![Reply::Held(held)]).await;
        let db = database(address);
        let cache = OverridesCache::new();
        let cut = tokio::time::timeout(
            Duration::from_millis(50),
            cache.load_with_options(OverrideExec::Pool(&db), true, false, NOW),
        )
        .await;
        assert!(cut.is_err());
        assert!(cache.lock().flight.is_none());
        assert!(cache.lock().rows.is_none());
        assert_eq!(retry_after(&cache), 0);
    }

    #[test]
    fn the_source_an_override_is_matched_by() {
        assert_eq!(screen_source_of(Some("forward:fwd_1"), false), "forward");
        assert_eq!(screen_source_of(Some("forward:fwd_1"), true), "forward");
        assert_eq!(screen_source_of(Some("relay:rly_1"), true), "relay");
        assert_eq!(screen_source_of(Some("key_1"), true), "smtp");
        assert_eq!(screen_source_of(None, true), "smtp");
        assert_eq!(screen_source_of(Some("key_1"), false), "api");
        assert_eq!(screen_source_of(Some("xforward:1"), false), "api");
        assert_eq!(screen_source_of(None, false), "api");
    }

    #[test]
    fn a_builtin_host_is_under_the_configured_parent() {
        let parent = Some("nightmail.app");
        assert!(is_builtin_host(parent, "team.nightmail.app"));
        assert!(is_builtin_host(parent, "TEAM.NightMail.APP"));
        assert!(is_builtin_host(parent, "a.b.nightmail.app"));
        // JavaScript's toLowerCase reads the Kelvin sign as k.
        assert!(is_builtin_host(Some("k.example"), "team.\u{212a}.example"));
        assert!(!is_builtin_host(parent, "nightmail.app"));
        assert!(!is_builtin_host(parent, "teamnightmail.app"));
        assert!(!is_builtin_host(parent, "team.nightmail.app.example.com"));
        assert!(!is_builtin_host(parent, ""));
        assert!(!is_builtin_host(None, "team.nightmail.app"));
        assert!(!is_builtin_host(Some(""), "team."));
    }

    #[test]
    fn the_local_content_rules_follow_their_own_override() {
        let with = |content_rules: Option<ContentRulesMode>| ScreenPolicyOverrides {
            content_rules,
            // The classifier's override never decides the local rules.
            classifier_mode: Some(ClassifierMode::BypassAll),
            classifier_override_id: Some("ovr_1".to_owned()),
        };
        for hosted_screen in [false, true] {
            for multi_tenant in [false, true] {
                let active = |content_rules: Option<ContentRulesMode>| {
                    hosted_content_rules_active(hosted_screen, multi_tenant, &with(content_rules))
                };
                assert_eq!(active(None), hosted_screen);
                assert!(!active(Some(ContentRulesMode::Off)));
                assert_eq!(active(Some(ContentRulesMode::Enforce)), multi_tenant);
                assert_eq!(active(Some(ContentRulesMode::StandardOnly)), multi_tenant);
            }
        }
    }

    const HOSTED: PolicyConfig<'static> = PolicyConfig {
        hosted_screen: true,
        trusted_pool: true,
        builtin_domain: Some("nightmail.app"),
    };

    /// A new sender on shared sending: no tier, not on probation.
    const MAIL: PolicyInput<'static> = PolicyInput {
        shared: true,
        pool_tier: None,
        legacy_names: None,
        from: "sender@example.com",
        probation: false,
        simulated: false,
        kind: "transactional",
        screen: false,
    };

    const TRUSTED: PolicyInput<'static> = PolicyInput {
        pool_tier: Some("trusted"),
        legacy_names: Some(false),
        ..MAIL
    };

    const STANDARD: Option<ContentRules> = Some(ContentRules::Standard);
    const PROBATION: Option<ContentRules> = Some(ContentRules::Probation);

    fn policy(
        cfg: PolicyConfig<'_>,
        input: PolicyInput<'_>,
        classifier_mode: Option<ClassifierMode>,
        content_rules: Option<ContentRulesMode>,
    ) -> HostedContentPolicy {
        let overrides = ScreenPolicyOverrides {
            classifier_mode,
            content_rules,
            classifier_override_id: classifier_mode.map(|_| "ovr_1".to_owned()),
        };
        resolve_hosted_content_policy(&cfg, &input, &overrides)
    }

    /// What shared sending resolves to.
    fn outcome(
        hosted: bool,
        trusted: bool,
        rules: Option<ContentRules>,
        screened: bool,
        required: bool,
    ) -> HostedContentPolicy {
        HostedContentPolicy {
            shared: true,
            hosted,
            trusted,
            rules,
            screened,
            required,
        }
    }

    #[test]
    fn hosted_mail_without_an_override_is_screened_by_its_tier() {
        // A standard sender: the standard rules, a verdict before sending, refused above the threshold.
        assert_eq!(
            policy(HOSTED, MAIL, None, None),
            outcome(true, false, STANDARD, true, true)
        );
        let on_probation = PolicyInput {
            probation: true,
            ..MAIL
        };
        assert_eq!(
            policy(HOSTED, on_probation, None, None),
            outcome(true, false, PROBATION, true, true)
        );
        // The trusted tier: as written, screened, and refused only for marketing.
        assert_eq!(
            policy(HOSTED, TRUSTED, None, None),
            outcome(true, true, None, true, false)
        );
        let marketing = PolicyInput {
            kind: "marketing",
            ..TRUSTED
        };
        assert_eq!(
            policy(HOSTED, marketing, None, None),
            outcome(true, true, None, true, true)
        );

        // Trusted takes the tier, new names and the trusted pool, all three.
        for not_trusted in [
            PolicyInput {
                pool_tier: Some("standard"),
                ..TRUSTED
            },
            PolicyInput {
                pool_tier: None,
                ..TRUSTED
            },
            PolicyInput {
                legacy_names: Some(true),
                ..TRUSTED
            },
            PolicyInput {
                legacy_names: None,
                ..TRUSTED
            },
        ] {
            assert_eq!(
                policy(HOSTED, not_trusted, None, None),
                outcome(true, false, STANDARD, true, true)
            );
        }
        let no_pool = PolicyConfig {
            trusted_pool: false,
            ..HOSTED
        };
        assert_eq!(
            policy(no_pool, TRUSTED, None, None),
            outcome(true, false, STANDARD, true, true)
        );

        // A built-in domain's mail is a new sender's, whatever the tier, however the host is written.
        for from in ["team@acme.nightmail.app", "team@ACME.NightMail.App"] {
            let builtin = PolicyInput { from, ..TRUSTED };
            assert_eq!(
                policy(HOSTED, builtin, None, None),
                outcome(true, false, PROBATION, true, true)
            );
        }
        // Without a configured parent no host is built in.
        let no_parent = PolicyConfig {
            builtin_domain: None,
            ..HOSTED
        };
        let builtin = PolicyInput {
            from: "team@acme.nightmail.app",
            ..TRUSTED
        };
        assert_eq!(
            policy(no_parent, builtin, None, None),
            outcome(true, true, None, true, false)
        );
        // An address without a host has none to be built in.
        let no_host = PolicyInput {
            from: "sender",
            probation: true,
            ..MAIL
        };
        assert_eq!(
            policy(HOSTED, no_host, None, None),
            outcome(true, false, PROBATION, true, true)
        );

        // Simulated mail is never screened and goes out as written.
        let simulated = PolicyInput {
            simulated: true,
            screen: true,
            ..MAIL
        };
        assert_eq!(
            policy(HOSTED, simulated, None, None),
            outcome(true, false, None, false, true)
        );
    }

    #[test]
    fn mail_outside_the_hosted_screen_is_screened_only_on_request() {
        let own = PolicyInput {
            shared: false,
            ..TRUSTED
        };
        let unscreened = HostedContentPolicy {
            shared: false,
            hosted: false,
            trusted: true,
            rules: None,
            screened: false,
            required: false,
        };
        assert_eq!(policy(HOSTED, own, None, None), unscreened);
        // screen: true is a transactional message's to ask.
        let asked = PolicyInput {
            screen: true,
            ..own
        };
        assert_eq!(
            policy(HOSTED, asked, None, None),
            HostedContentPolicy {
                screened: true,
                ..unscreened
            }
        );
        let marketing = PolicyInput {
            kind: "marketing",
            ..asked
        };
        assert_eq!(policy(HOSTED, marketing, None, None), unscreened);
        // An override turns no rules on for mail that is not shared.
        assert_eq!(
            policy(HOSTED, own, None, Some(ContentRulesMode::Enforce)),
            unscreened
        );

        // Shared sending with the hosted screen off: nothing, until an override turns the local rules on.
        let off = PolicyConfig {
            hosted_screen: false,
            ..HOSTED
        };
        assert_eq!(
            policy(off, MAIL, None, None),
            outcome(false, false, None, false, false)
        );
        let on_probation = PolicyInput {
            probation: true,
            ..MAIL
        };
        assert_eq!(
            policy(off, on_probation, None, Some(ContentRulesMode::Enforce)),
            outcome(false, false, PROBATION, false, false)
        );
        assert_eq!(
            policy(
                off,
                on_probation,
                None,
                Some(ContentRulesMode::StandardOnly)
            ),
            outcome(false, false, STANDARD, false, false)
        );
        assert_eq!(
            policy(off, on_probation, None, Some(ContentRulesMode::Off)),
            outcome(false, false, None, false, false)
        );
    }

    #[test]
    fn the_classifier_override_decides_the_verdict_and_never_the_local_rules() {
        let on_probation = PolicyInput {
            probation: true,
            ..MAIL
        };
        let asked = PolicyInput {
            screen: true,
            ..on_probation
        };
        let under = |mode: ClassifierMode, input: PolicyInput<'static>| {
            policy(HOSTED, input, Some(mode), None)
        };
        // enforce is no override at all.
        assert_eq!(
            under(ClassifierMode::Enforce, on_probation),
            policy(HOSTED, on_probation, None, None)
        );
        // flag: still screened, never refused.
        assert_eq!(
            under(ClassifierMode::Flag, on_probation),
            outcome(true, false, PROBATION, true, false)
        );
        // bypass_hosted: only what asked to be screened.
        assert_eq!(
            under(ClassifierMode::BypassHosted, on_probation),
            outcome(true, false, PROBATION, false, false)
        );
        assert_eq!(
            under(ClassifierMode::BypassHosted, asked),
            outcome(true, false, PROBATION, true, false)
        );
        let marketing = PolicyInput {
            kind: "marketing",
            ..asked
        };
        assert_eq!(
            under(ClassifierMode::BypassHosted, marketing),
            outcome(true, false, PROBATION, false, false)
        );
        // bypass_all: nothing, asked or not. The local rules stand throughout.
        assert_eq!(
            under(ClassifierMode::BypassAll, asked),
            outcome(true, false, PROBATION, false, false)
        );
        // Trusted marketing is refused under enforce alone.
        let trusted_marketing = PolicyInput {
            kind: "marketing",
            ..TRUSTED
        };
        assert_eq!(
            under(ClassifierMode::Flag, trusted_marketing),
            outcome(true, true, None, true, false)
        );
    }

    #[test]
    fn the_content_rules_override_decides_the_local_rules_and_never_the_verdict() {
        let on_probation = PolicyInput {
            probation: true,
            ..MAIL
        };
        let under = |content_rules: ContentRulesMode, input: PolicyInput<'static>| {
            policy(HOSTED, input, None, Some(content_rules))
        };
        assert_eq!(
            under(ContentRulesMode::Enforce, on_probation),
            policy(HOSTED, on_probation, None, None)
        );
        assert_eq!(
            under(ContentRulesMode::StandardOnly, on_probation),
            outcome(true, false, STANDARD, true, true)
        );
        let builtin = PolicyInput {
            from: "team@acme.nightmail.app",
            ..MAIL
        };
        assert_eq!(
            under(ContentRulesMode::StandardOnly, builtin),
            outcome(true, false, STANDARD, true, true)
        );
        assert_eq!(
            under(ContentRulesMode::Off, on_probation),
            outcome(true, false, None, true, true)
        );
        // The trusted tier goes out as written whatever the override.
        assert_eq!(
            under(ContentRulesMode::Enforce, TRUSTED),
            outcome(true, true, None, true, false)
        );
        // Both overrides at once: each decides its own half.
        assert_eq!(
            policy(
                HOSTED,
                on_probation,
                Some(ClassifierMode::BypassAll),
                Some(ContentRulesMode::StandardOnly)
            ),
            outcome(true, false, STANDARD, false, false)
        );
        assert_eq!(ContentRules::Probation.as_str(), "probation");
        assert_eq!(ContentRules::Standard.as_str(), "standard");
    }

    #[test]
    fn shared_sending_refuses_raw_mail_and_sealed_mail_below_the_trusted_tier() {
        let refusal = |has_raw: bool, has_mime: bool, shared: bool, trusted: bool| {
            let policy = HostedContentPolicy {
                shared,
                hosted: shared,
                trusted,
                rules: None,
                screened: shared,
                required: false,
            };
            shared_format_refusal(has_raw, has_mime, &policy)
                .map(|failure| (failure.status.as_u16(), failure.code, failure.known))
        };
        let raw = Some((422_u16, "SHARED_RAW_UNSUPPORTED", true));
        let sealed = Some((422_u16, "SEALED_MAIL_UNAVAILABLE", true));
        assert_eq!(refusal(true, false, true, false), raw);
        // Raw is refused first, and from the trusted tier too.
        assert_eq!(refusal(true, true, true, false), raw);
        assert_eq!(refusal(true, true, true, true), raw);
        assert_eq!(refusal(false, true, true, false), sealed);
        assert_eq!(refusal(false, true, true, true), None);
        assert_eq!(refusal(false, false, true, false), None);
        // A sender's own connection sends what it likes.
        assert_eq!(refusal(true, true, false, false), None);
        assert_eq!(refusal(true, true, false, true), None);

        let policy = outcome(true, false, None, true, true);
        assert_eq!(
            shared_format_refusal(true, false, &policy).map(|failure| failure.message),
            Some("Hosted sending requires structured SES content.".to_owned())
        );
        assert_eq!(
            shared_format_refusal(false, true, &policy).map(|failure| failure.message),
            Some("Signed and encrypted mail goes out as written, which a sender can do once its first messages are evaluated.".to_owned())
        );
    }

    #[test]
    fn only_an_audited_skip_is_a_verdict() {
        let hundred = format!("override:{}", "a".repeat(100));
        let too_long = format!("override:{}", "a".repeat(101));
        for reason in [
            "override:ovr_1",
            "override:rel_A-b_9",
            "override:-",
            hundred.as_str(),
        ] {
            assert!(
                is_audited_skip_verdict(Some("skipped"), Some(reason)),
                "{reason}"
            );
            assert!(
                has_usable_screen_verdict(Some("skipped"), Some(reason)),
                "{reason}"
            );
        }
        for reason in [
            "override:",
            "override",
            "Override:ovr_1",
            " override:ovr_1",
            "override:ovr_1 ",
            "override:ovr_1\n",
            "override:ovr.1",
            "override:ovr:1",
            "override:\u{e9}",
            "x-override:ovr_1",
            "",
            too_long.as_str(),
        ] {
            assert!(
                !is_audited_skip_verdict(Some("skipped"), Some(reason)),
                "{reason:?}"
            );
            assert!(
                !has_usable_screen_verdict(Some("skipped"), Some(reason)),
                "{reason:?}"
            );
        }
        // A bare skipped is unjudged, and an override's reason makes no other status a skip.
        assert!(!is_audited_skip_verdict(Some("skipped"), None));
        assert!(!is_audited_skip_verdict(
            Some("passed"),
            Some("override:ovr_1")
        ));
        assert!(!is_audited_skip_verdict(None, Some("override:ovr_1")));

        assert!(has_usable_screen_verdict(Some("passed"), None));
        assert!(has_usable_screen_verdict(Some("platform"), None));
        assert!(has_usable_screen_verdict(Some("passed"), Some("anything")));
        for status in [
            None,
            Some("skipped"),
            Some("flagged"),
            Some("rejected"),
            Some("held"),
            Some(""),
        ] {
            assert!(!has_usable_screen_verdict(status, None), "{status:?}");
        }
    }
}
