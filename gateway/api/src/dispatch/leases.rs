//! PostgreSQL partition lease fencing (`dispatch_partition_leases`) and fail-closed `dispatch.owner`
//! runtime-override resolution. SQL statement prefix: **`disp_r9_lease_`**.
//!
//! Safety contracts:
//! - Hosts never have to agree on a wall clock. Lease expiry and every `epoch` transition run on
//!   PostgreSQL's `clock_timestamp()`. Locally a lease is used only while a monotonic
//!   `tokio::time::Instant`, taken *before* the statement was sent, is still more than
//!   `DEFAULT_LEASE_SAFETY_MARGIN_MS` (3,000 ms) short of the granted TTL.
//! - `epoch` only ever grows. A release sets `lease_until = clock_timestamp()` and never deletes
//!   the row, and a restarted process (which knows no epoch, so sends `0`) waits out the previous
//!   lease and takes `epoch + 1`. Two hosts, or the blue and green slots of one host, can therefore
//!   never both hold the same `(partition, epoch)`, and `claimGroup` refuses every epoch but the
//!   current one.
//! - Locally an epoch is never served again once it was given up (demoted, released, refused or
//!   left unrenewed), even when a renewal sent before that answers afterwards: the grant is refused
//!   and its lease expired, so the next acquisition takes a new epoch.
//! - `dispatch.owner` answers [`DispatchOwner::Worker`] unless a row in force says `"rust"` for the
//!   partition: when no row matches, when the row does not parse, when it has expired (migration
//!   `638_runtime_overrides.sql` caps a row at 24 hours), and when Postgres cannot be read and
//!   nothing cached is still in force. A lease is handed out only while its partition's owner is
//!   `Rust`, so this dispatcher never spends the SES send rate alongside another dispatcher.
//! - In [`DispatchMode::Shadow`] nothing here writes: partitions are discovered read-only, and
//!   acquiring or releasing a lease is refused before any statement is sent.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{RwLock, RwLockReadGuard};
use tokio::time::{Instant, sleep};
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::clock;
use crate::config::{DispatchConfig, DispatchMode, DispatchSlot};
use crate::db::{Database, DbError, READ_STATEMENT_DEADLINE, Statement, WriteTx};
use crate::dispatch::store::DispatchStore;
use crate::dispatch::{DEFAULT_LEASE_SAFETY_MARGIN_MS, PartitionKey, ShutdownSignal};
use crate::log;
use crate::respond::Failure;

/// Cache TTL and failure backoff for `dispatch.owner` rows (matches `sends/overrides.rs`).
pub(crate) const OWNER_CACHE_TTL_MS: i64 = 15_000;
pub(crate) const OWNER_FAIL_BACKOFF_MS: i64 = 15_000;
pub(crate) const OWNER_OVERRIDE_KEY: &str = "dispatch.owner";
/// Standby probe interval while waiting to acquire an unowned or expiring partition.
pub(crate) const STANDBY_PROBE_INTERVAL: Duration = Duration::from_secs(2);
/// Active partition discovery interval when `NIGHTMAIL_DISPATCH_PARTITIONS` is empty.
pub(crate) const DISCOVERY_INTERVAL: Duration = Duration::from_secs(10);

const OWNER_CACHE_TTL: Duration = Duration::from_millis(OWNER_CACHE_TTL_MS.unsigned_abs());
const OWNER_FAIL_BACKOFF: Duration = Duration::from_millis(OWNER_FAIL_BACKOFF_MS.unsigned_abs());
/// A lease is renewed every third of its TTL, and never more often than this.
const MIN_RENEW_INTERVAL_MS: u64 = 1_000;
/// The shortest pause between two rounds of the lease loop.
const MIN_TICK: Duration = Duration::from_millis(100);
/// How long one warning code stays quiet after it was written.
const WARN_COOLDOWN: Duration = Duration::from_secs(30);
/// How long a skipped BYO partition stays quiet after it was reported.
const BYO_SKIP_COOLDOWN: Duration = Duration::from_secs(600);
/// The most BYO partitions remembered for that cooldown.
const BYO_SKIP_REMEMBERED: usize = 1_024;
/// 2^53 milliseconds: the last `expiresAtMs` a `float8` still holds to the millisecond.
const MAX_EXPIRES_AT_MS: f64 = 9_007_199_254_740_992.0;

const LAYOUT_LOCK_PARAMS: &[Type] = &[Type::TEXT];
const LAYOUT_CONFLICT_PARAMS: &[Type] = &[Type::TEXT, Type::TEXT, Type::TEXT];
const ACQUIRE_PARAMS: &[Type] = &[Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8, Type::INT8];
const RELEASE_PARAMS: &[Type] = &[Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8];

/// Serializes cross-host lease acquisition and shard-layout checks for one `<account>:<region>`
/// base key for the duration of the enclosing transaction (safe under transaction pooling).
static LEASE_LAYOUT_LOCK: Statement = Statement::write(
    "disp_r9_lease_layout_lock",
    LAYOUT_LOCK_PARAMS,
    "SELECT pg_advisory_xact_lock(hashtextextended('dispatch-lease:' || $1, 0))",
);

/// Checks whether any live lease for the same `<account>:<region>` base key uses a conflicting
/// shard layout, without writing a synthetic base-key row (so `hasLiveDispatchLease` never sees
/// an unleased shard as leased). `$1` is the canonical base key, `$2` is the `LIKE`-escaped
/// base key, and `$3` is the shard count as decimal text (or `NULL` when unsharded).
static LEASE_LAYOUT_CONFLICT: Statement = Statement::read(
    "disp_r9_lease_layout_conflict",
    LAYOUT_CONFLICT_PARAMS,
    r#"SELECT partition_key
FROM dispatch_partition_leases
WHERE lease_until > clock_timestamp()
  AND (
    ($3::text IS NULL AND partition_key LIKE $2 || ':%' ESCAPE '\')
    OR (
      $3::text IS NOT NULL
      AND (
        partition_key = $1
        OR (
          partition_key LIKE $2 || ':%' ESCAPE '\'
          AND (split_part(partition_key, '/', 2) <> $3 OR split_part(partition_key, '/', 3) <> '')
        )
      )
    )
  )
LIMIT 1"#,
);

/// Acquires or renews one partition lease. `$1` the partition key, `$2` this host, `$3` this slot,
/// `$4` the epoch this process holds (`0` when it holds none), `$5` the TTL in milliseconds.
///
/// The row is taken only when its lease has expired or it is already this owner's at exactly `$4`.
/// The epoch is kept only for that owner renewing a lease that has not lapsed; every other grant is
/// `epoch + 1`. Since `epoch >= 1`, a process that sends `0` can only wait for the expiry. No row
/// back means another owner (or an earlier run of this one) still holds the lease.
static LEASE_ACQUIRE: Statement = Statement::write(
    "disp_r9_lease_acquire",
    ACQUIRE_PARAMS,
    "INSERT INTO dispatch_partition_leases (partition_key, owner_host, owner_slot, epoch, lease_until, acquired_at, updated_at)
VALUES ($1, $2, $3, 1, clock_timestamp() + ($5 * interval '1 millisecond'), clock_timestamp(), clock_timestamp())
ON CONFLICT (partition_key) DO UPDATE
SET owner_host  = excluded.owner_host,
    owner_slot  = excluded.owner_slot,
    epoch       = CASE
                    WHEN dispatch_partition_leases.owner_host = excluded.owner_host
                     AND dispatch_partition_leases.owner_slot = excluded.owner_slot
                     AND dispatch_partition_leases.lease_until > clock_timestamp()
                     AND dispatch_partition_leases.epoch = $4
                    THEN dispatch_partition_leases.epoch
                    ELSE dispatch_partition_leases.epoch + 1
                  END,
    lease_until = clock_timestamp() + ($5 * interval '1 millisecond'),
    acquired_at = CASE
                    WHEN dispatch_partition_leases.owner_host = excluded.owner_host
                     AND dispatch_partition_leases.owner_slot = excluded.owner_slot
                     AND dispatch_partition_leases.lease_until > clock_timestamp()
                     AND dispatch_partition_leases.epoch = $4
                    THEN dispatch_partition_leases.acquired_at
                    ELSE clock_timestamp()
                  END,
    updated_at  = clock_timestamp()
WHERE dispatch_partition_leases.lease_until <= clock_timestamp()
   OR (dispatch_partition_leases.owner_host = excluded.owner_host
       AND dispatch_partition_leases.owner_slot = excluded.owner_slot
       AND dispatch_partition_leases.epoch = $4)
RETURNING epoch, (extract(epoch FROM lease_until - clock_timestamp()) * 1000)::bigint AS ttl_ms",
);

/// Expires this owner's lease at exactly this epoch. The row stays, so the epoch never starts over.
/// `$1` the partition key, `$2` this host, `$3` this slot, `$4` the epoch held.
static LEASE_RELEASE: Statement = Statement::write(
    "disp_r9_lease_release",
    RELEASE_PARAMS,
    "UPDATE dispatch_partition_leases
SET lease_until = clock_timestamp(), updated_at = clock_timestamp()
WHERE partition_key = $1
  AND owner_host = $2
  AND owner_slot = $3
  AND epoch = $4
  AND lease_until > clock_timestamp()
RETURNING partition_key",
);

/// The `dispatch.owner` overrides in force, newest version first: the order [`owner_from_rows`]
/// breaks ties in. Read-only, and the row's `reason` is never selected.
static LEASE_OWNER_OVERRIDES: Statement = Statement::read(
    "disp_r9_lease_owner_overrides",
    &[],
    "SELECT id, value, scope, (extract(epoch FROM expires_at) * 1000)::float8 AS \"expiresAtMs\", version::int AS version
FROM runtime_overrides
WHERE key = 'dispatch.owner' AND ended_at IS NULL AND expires_at > now()
ORDER BY version DESC, created_at DESC, id DESC
LIMIT 200",
);

/// The partitions with screened mail due now, as `dispatchPartitions` (api/src/dispatch.ts) finds
/// them for a multi-tenant installation sending through SES: one row for each account, region and
/// kind of a ready, unpaused sending connection. Shared partitions come first, so the limit never
/// cuts one off in favour of a BYO partition. Read-only.
static LEASE_DISCOVER: Statement = Statement::read(
    "disp_r9_lease_discover",
    &[],
    "SELECT DISTINCT c.aws_account_id, c.region, c.kind, l.max_send_rate::float8 AS max_send_rate
FROM regional_sending_connections c
LEFT JOIN provider_account_limits l ON l.aws_account_id = c.aws_account_id AND l.region = c.region AND l.max_send_rate > 0
WHERE c.paused_at IS NULL AND EXISTS (
  SELECT 1 FROM sending_emails e WHERE e.workspace_id = c.workspace_id AND e.region = c.region AND e.status = 'queued' AND e.screened
    AND e.scheduled_at IS NULL AND (e.lease_until IS NULL OR e.lease_until < now())
  UNION ALL
  SELECT 1 FROM sending_emails e WHERE e.workspace_id = c.workspace_id AND e.region = c.region AND e.status = 'queued' AND e.screened
    AND e.scheduled_at <= now() AND (e.lease_until IS NULL OR e.lease_until < now()))
ORDER BY c.kind DESC, c.aws_account_id, c.region
LIMIT 512",
);

/// Which dispatcher currently owns a partition's SES rate budget (`runtime_overrides`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DispatchOwner {
    /// Default fail-closed owner: Cloudflare `DispatcherShard` DOs (or Node runner).
    #[default]
    Worker,
    /// Local Rust SQLite WAL dispatcher.
    Rust,
}

impl DispatchOwner {
    fn as_str(self) -> &'static str {
        match self {
            Self::Worker => "worker",
            Self::Rust => "rust",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PartitionKind {
    Shared,
    Byo,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DiscoveredPartition {
    pub(crate) partition: PartitionKey,
    pub(crate) kind: PartitionKind,
    pub(crate) max_send_rate: Option<f64>,
}

/// Active Postgres lease held by this `(owner_host, owner_slot)` at `epoch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OwnedLease {
    pub(crate) partition: PartitionKey,
    pub(crate) owner_host: String,
    pub(crate) owner_slot: DispatchSlot,
    pub(crate) epoch: i64,
    pub(crate) acquired_at: Instant,
    pub(crate) ttl: Duration,
    pub(crate) safety_margin: Duration,
}

impl OwnedLease {
    /// Returns `true` only while monotonic time remains strictly before `acquired_at + ttl - safety_margin`.
    #[must_use]
    pub(crate) fn is_fresh_at(&self, now: Instant) -> bool {
        let usable = self.ttl.saturating_sub(self.safety_margin);
        !usable.is_zero() && now.saturating_duration_since(self.acquired_at) < usable
    }

    #[allow(dead_code)]
    #[must_use]
    pub(crate) fn remaining_at(&self, now: Instant) -> Duration {
        self.ttl
            .saturating_sub(now.saturating_duration_since(self.acquired_at))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LeaseEvent {
    Acquired(OwnedLease),
    Renewed(OwnedLease),
    Demoted {
        partition: PartitionKey,
        old_epoch: i64,
        reason: &'static str,
    },
    OwnerChanged {
        partition: PartitionKey,
        owner: DispatchOwner,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaseError {
    #[allow(dead_code)]
    Unimplemented,
    Database,
    ShadowMode,
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unimplemented => f.write_str("dispatch lease manager is not yet implemented"),
            Self::Database => f.write_str("dispatch lease database error"),
            Self::ShadowMode => f.write_str("cannot acquire partition lease in shadow mode"),
        }
    }
}

impl std::error::Error for LeaseError {}

/// What a `dispatch.owner` row covers.
#[derive(Clone, Debug, PartialEq, Eq)]
enum OwnerScope {
    /// No scope: every partition.
    Global,
    /// One canonical partition key: a whole key, or the unsharded base that every shard of it shares.
    Partition(String),
}

/// One `dispatch.owner` row that parsed. Its `reason` is never read.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnerRow {
    owner: DispatchOwner,
    scope: OwnerScope,
    expires_at_ms: i64,
}

/// The last `dispatch.owner` rows read, newest first. Its age and its backoff are measured on the
/// monotonic clock; only a row's own expiry is compared with the wall clock.
#[derive(Default)]
struct OwnerCache {
    rows: Option<(Vec<OwnerRow>, Instant)>,
    retry_after: Option<Instant>,
    refreshing: bool,
}

impl OwnerCache {
    fn is_fresh(&self, now: Instant) -> bool {
        self.rows.as_ref().is_some_and(|(_, fetched_at)| {
            now.saturating_duration_since(*fetched_at) < OWNER_CACHE_TTL
        })
    }

    fn is_backing_off(&self, now: Instant) -> bool {
        self.retry_after.is_some_and(|until| now < until)
    }

    fn effective_default<'a>(&self, default_rust: &'a [PartitionKey]) -> &'a [PartitionKey] {
        if self.retry_after.is_none() {
            default_rust
        } else {
            &[]
        }
    }

    /// A cold cache owns nothing: the worker's. After a failed override read, configured defaults
    /// are suppressed (failing closed to `Worker`) until a later read succeeds so a break-glass
    /// `dispatch.owner=worker` row can never be bypassed while overrides are unreadable.
    fn owner_of(
        &self,
        default_rust: &[PartitionKey],
        partition: &PartitionKey,
        now_ms: i64,
    ) -> DispatchOwner {
        let defaults = self.effective_default(default_rust);
        self.rows
            .as_ref()
            .map_or(DispatchOwner::Worker, |(rows, _)| {
                owner_from_rows(rows, defaults, partition, now_ms)
            })
    }

    /// Whether any row in force (or configured default when the last override read succeeded and is
    /// not overridden to `Worker`) names this dispatcher: without one there is nothing to look for.
    fn grants_rust(&self, default_rust: &[PartitionKey], now_ms: i64) -> bool {
        let defaults = self.effective_default(default_rust);
        self.rows.as_ref().is_some_and(|(rows, _)| {
            rows.iter()
                .any(|row| row.owner == DispatchOwner::Rust && row.expires_at_ms > now_ms)
                || defaults.iter().any(|partition| {
                    owner_from_rows(rows, defaults, partition, now_ms) == DispatchOwner::Rust
                })
        })
    }
}

/// The one read of `dispatch.owner` in flight. Dropped when it ends or is cancelled, which frees
/// the slot for the next caller.
struct RefreshGuard<'m> {
    manager: &'m LeaseManager,
}

impl Drop for RefreshGuard<'_> {
    fn drop(&mut self) {
        self.manager.lock_owners().refreshing = false;
    }
}

#[derive(Default)]
struct LeaseState {
    /// The leases this process holds, fresh or not: only [`OwnedLease::is_fresh_at`] says which
    /// may still be used.
    held: BTreeMap<PartitionKey, OwnedLease>,
    /// The highest epoch of each partition this process has given up. Never served again.
    retired: HashMap<PartitionKey, i64>,
    /// The shared partitions last found in shadow mode.
    shadow: Vec<DiscoveredPartition>,
    /// When each warning code was last written.
    warned: HashMap<&'static str, Instant>,
}

impl LeaseState {
    fn retired_epoch(&self, partition: &PartitionKey) -> i64 {
        self.retired.get(partition).copied().unwrap_or_default()
    }

    fn retire(&mut self, partition: &PartitionKey, epoch: i64) {
        let floor = self.retired.entry(partition.clone()).or_default();
        *floor = (*floor).max(epoch);
    }

    /// Stops serving `partition` only if it is held at exactly `epoch`, and retires that epoch.
    fn drop_held(&mut self, partition: &PartitionKey, epoch: i64) -> bool {
        if self
            .held
            .get(partition)
            .is_none_or(|lease| lease.epoch != epoch)
        {
            return false;
        }
        self.held.remove(partition);
        self.retire(partition, epoch);
        true
    }

    /// Stops serving every lease at once, and retires each epoch.
    fn drain_held(&mut self) -> Vec<(PartitionKey, i64)> {
        let drained: Vec<(PartitionKey, i64)> = std::mem::take(&mut self.held)
            .into_values()
            .map(|lease| (lease.partition, lease.epoch))
            .collect();
        for (partition, epoch) in &drained {
            self.retire(partition, *epoch);
        }
        drained
    }
}

/// What one answer to an acquisition asks of the lease loop, decided under the lock and carried
/// out outside it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Step {
    event: Option<LeaseEvent>,
    /// Evict the local `ready`/`deferred` rows staged under an epoch below this one.
    evict_below: Option<i64>,
    /// Expire the Postgres lease of this epoch: it was granted and is not served.
    release_epoch: Option<i64>,
}

/// What the lease loop remembers between rounds. Its own: nothing else reads it.
#[derive(Default)]
struct Round {
    discovered: Vec<PartitionKey>,
    next_discovery: Option<Instant>,
    /// When each candidate is next asked for.
    due: HashMap<PartitionKey, Instant>,
    /// Each candidate's owner as last seen, to report a change once.
    owners: HashMap<PartitionKey, DispatchOwner>,
    byo_reported: HashMap<PartitionKey, Instant>,
}

/// Coordinates partition discovery, `dispatch.owner` caching, and fenced Postgres leases.
/// Neither mutex is ever held across an `.await`, nor both at once. `claim_gate` is never held
/// together with `state` or `owners`: `worker::claim_group` shares it for its connection and claim
/// statement, `acquire_or_renew` holds it alone for its transaction.
pub(crate) struct LeaseManager {
    mode: DispatchMode,
    owner_host: String,
    owner_slot: DispatchSlot,
    lease_ttl_ms: u64,
    safety_margin: Duration,
    explicit: Vec<PartitionKey>,
    default_rust: Vec<PartitionKey>,
    state: Mutex<LeaseState>,
    owners: Mutex<OwnerCache>,
    claim_gate: RwLock<()>,
}

impl LeaseManager {
    pub(crate) fn new(
        config: &DispatchConfig,
        node_id: String,
        explicit_partitions: Vec<PartitionKey>,
    ) -> Self {
        let mut explicit = explicit_partitions;
        explicit.sort_unstable();
        explicit.dedup();
        let mut default_rust: Vec<PartitionKey> = config
            .rust_partitions
            .iter()
            .filter_map(|raw| PartitionKey::parse(raw))
            .collect();
        default_rust.sort_unstable();
        default_rust.dedup();
        Self {
            mode: config.mode,
            owner_host: node_id,
            owner_slot: config.slot,
            lease_ttl_ms: config.lease_ttl_ms,
            safety_margin: Duration::from_millis(DEFAULT_LEASE_SAFETY_MARGIN_MS),
            explicit,
            default_rust,
            state: Mutex::default(),
            owners: Mutex::default(),
            claim_gate: RwLock::new(()),
        }
    }

    /// Background loop: in `On` mode refreshes `dispatch.owner`, discovers partitions, and
    /// acquires/renews `Rust`-owned leases (evicting stale-epoch SQLite rows on demotion).
    /// In `Shadow` mode discovers partitions read-only with zero Postgres writes.
    ///
    /// Returns as soon as `shutdown` fires and releases nothing itself: work already claimed still
    /// needs its lease, and `release_all` runs once that has drained.
    pub(crate) async fn run(
        &self,
        db: &Database,
        mut shutdown: ShutdownSignal,
        store: &DispatchStore,
    ) {
        match self.mode {
            DispatchMode::On => self.run_on(db, &mut shutdown, store).await,
            DispatchMode::Shadow => self.run_shadow(db, &mut shutdown).await,
            DispatchMode::Off => shutdown.wait().await,
        }
    }

    /// Resolves `dispatch.owner` for `partition`, refreshing the 15 s cache on miss/expiry.
    /// Fails closed to [`DispatchOwner::Worker`].
    #[allow(dead_code)]
    pub(crate) async fn resolve_owner(
        &self,
        db: &Database,
        partition: &PartitionKey,
    ) -> DispatchOwner {
        self.refresh_owners(db).await;
        self.cached_owner(partition)
    }

    /// Reads the cached `dispatch.owner` without hitting Postgres (fails closed to `Worker`).
    #[must_use]
    pub(crate) fn cached_owner(&self, partition: &PartitionKey) -> DispatchOwner {
        self.lock_owners()
            .owner_of(&self.default_rust, partition, clock::unix_ms())
    }

    /// Returns the currently held lease for `partition` only if still fresh against `Instant::now()`
    /// and only while the partition's cached owner is still `Rust`.
    #[must_use]
    pub(crate) fn current_lease(&self, partition: &PartitionKey) -> Option<OwnedLease> {
        let now = Instant::now();
        let fresh = self
            .lock_state()
            .held
            .get(partition)
            .filter(|lease| lease.is_fresh_at(now))
            .cloned()?;
        (self.cached_owner(partition) == DispatchOwner::Rust).then_some(fresh)
    }

    /// Returns all currently held fresh leases whose partition's cached owner is still `Rust`.
    #[must_use]
    pub(crate) fn snapshot_leases(&self) -> Vec<OwnedLease> {
        let now = Instant::now();
        let mut fresh: Vec<OwnedLease> = self
            .lock_state()
            .held
            .values()
            .filter(|lease| lease.is_fresh_at(now))
            .cloned()
            .collect();
        if fresh.is_empty() {
            return fresh;
        }
        let now_ms = clock::unix_ms();
        let owners = self.lock_owners();
        fresh.retain(|lease| {
            owners.owner_of(&self.default_rust, &lease.partition, now_ms) == DispatchOwner::Rust
        });
        fresh
    }

    /// Returns `true` when `partition` was explicitly configured in `NIGHTMAIL_DISPATCH_PARTITIONS`.
    #[must_use]
    pub(crate) fn is_explicit(&self, partition: &PartitionKey) -> bool {
        self.explicit.binary_search(partition).is_ok()
    }

    /// Returns the latest discovered shared partitions (used by `puller.rs` in `Shadow` mode).
    #[must_use]
    pub(crate) fn snapshot_shadow_partitions(&self) -> Vec<DiscoveredPartition> {
        self.lock_state().shadow.clone()
    }

    /// Marks `partition` demoted locally when `claimGroup` observes epoch loss. Only the lease held
    /// at exactly `old_epoch` is dropped: a newer epoch acquired since is left alone.
    pub(crate) fn demote(&self, partition: &PartitionKey, old_epoch: i64, reason: &'static str) {
        let dropped = self.lock_state().drop_held(partition, old_epoch);
        if dropped {
            log_event(&LeaseEvent::Demoted {
                partition: partition.clone(),
                old_epoch,
                reason,
            });
        }
    }

    /// Holds the shared side of the claim/renewal gate while `claimGroup` runs in Postgres so
    /// concurrent claims cannot starve a waiting `acquire_or_renew` on the lease row.
    pub(crate) async fn claim_guard(&self) -> RwLockReadGuard<'_, ()> {
        self.claim_gate.read().await
    }

    /// Attempts to acquire (`current_epoch == 0`) or renew (`current_epoch >= 1`) a partition lease.
    ///
    /// Serializes per `<account>:<region>` base key via a transaction-scoped advisory lock and
    /// refuses acquisition when a live lease holds a conflicting shard layout. `Ok(None)` means
    /// another owner holds the lease or a conflicting live shard layout exists. The lease returned
    /// counts its TTL from before the `LEASE_ACQUIRE` statement was sent (and after the claim gate
    /// is held), so waiting or the round trip only ever shortens it. It is not served until the
    /// lease loop has accepted it.
    pub(crate) async fn acquire_or_renew(
        &self,
        db: &Database,
        partition: &PartitionKey,
        current_epoch: i64,
    ) -> Result<Option<OwnedLease>, LeaseError> {
        if !self.mode.is_on() {
            return Err(LeaseError::ShadowMode);
        }
        match self.acquire_gated(db, partition, current_epoch).await {
            Ok(AcquireOutcome::Granted(lease)) => Ok(Some(lease)),
            Ok(AcquireOutcome::Contended) => Ok(None),
            Ok(AcquireOutcome::LayoutConflict(conflicting)) => {
                if self.should_warn("DISPATCH_LAYOUT_CONFLICT", Instant::now()) {
                    tracing::warn!(
                        code = "DISPATCH_LAYOUT_CONFLICT",
                        partition = partition.as_str(),
                        conflicting_partition = conflicting.as_deref().unwrap_or(""),
                        "refusing partition lease due to conflicting live shard layout"
                    );
                }
                Ok(None)
            }
            Err(failure) => Err(self.fail_acquire(partition, &failure)),
        }
    }

    async fn acquire_gated(
        &self,
        db: &Database,
        partition: &PartitionKey,
        current_epoch: i64,
    ) -> Result<AcquireOutcome, Failure> {
        // The connection first: waiting for one behind the gate would hold up every claim as well.
        let mut conn = db.connect_write().await?;
        let _gate = self.claim_gate.write().await;
        let deadline = Instant::now() + READ_STATEMENT_DEADLINE;
        let mut tx = conn.transaction(deadline).await?;
        match self.acquire_in_tx(&mut tx, partition, current_epoch).await {
            Ok(AcquireOutcome::Granted(lease)) => {
                tx.commit().await?;
                conn.recycle();
                Ok(AcquireOutcome::Granted(lease))
            }
            Ok(other) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                Ok(other)
            }
            Err(failure) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                Err(failure)
            }
        }
    }

    async fn acquire_in_tx(
        &self,
        tx: &mut WriteTx<'_>,
        partition: &PartitionKey,
        current_epoch: i64,
    ) -> Result<AcquireOutcome, Failure> {
        let base = partition.base_key();
        // Run the advisory lock as its own statement before reading so READ COMMITTED takes a
        // fresh snapshot after any peer holding the lock for this base key commits.
        tx.query(&LEASE_LAYOUT_LOCK, &[&base])
            .await
            .map_err(DbError::into_failure)?;
        let base_escaped = escape_like(base);
        let shard_count = partition.shard().map(|shard| shard.count.to_string());
        let conflicts = tx
            .query(
                &LEASE_LAYOUT_CONFLICT,
                &[&base, &base_escaped, &shard_count],
            )
            .await
            .map_err(DbError::into_failure)?;
        if let Some(row) = conflicts.first() {
            return Ok(AcquireOutcome::LayoutConflict(
                row.try_get("partition_key").ok(),
            ));
        }
        let key = partition.as_str();
        let slot = self.owner_slot.as_str();
        let epoch = current_epoch.max(0);
        let ttl_ms = i64::try_from(self.lease_ttl_ms).unwrap_or(i64::MAX);
        let acquired_at = Instant::now();
        let rows = tx
            .query(
                &LEASE_ACQUIRE,
                &[&key, &self.owner_host, &slot, &epoch, &ttl_ms],
            )
            .await
            .map_err(DbError::into_failure)?;
        let Some(row) = rows.first() else {
            return Ok(AcquireOutcome::Contended);
        };
        let granted_epoch: i64 = row.try_get("epoch").map_err(|_| Failure::internal())?;
        let granted_ttl_ms: i64 = row.try_get("ttl_ms").map_err(|_| Failure::internal())?;
        let lease = self
            .lease_from_grant(partition, granted_epoch, granted_ttl_ms, acquired_at)
            .ok_or_else(Failure::internal)?;
        Ok(AcquireOutcome::Granted(lease))
    }

    fn fail_acquire(&self, partition: &PartitionKey, failure: &Failure) -> LeaseError {
        self.warn_database(
            "DISPATCH_LEASE_ACQUIRE_FAILED",
            Some(partition),
            failure.database_code.as_deref(),
            failure.code,
        );
        LeaseError::Database
    }

    /// Expires `lease_until = clock_timestamp()` for `(partition, owner_host, owner_slot, epoch)`.
    ///
    /// The lease stops being served here before Postgres is asked, whatever the answer: another
    /// owner may take the partition the moment the statement commits.
    pub(crate) async fn release_partition(
        &self,
        db: &Database,
        partition: &PartitionKey,
        epoch: i64,
    ) -> Result<bool, LeaseError> {
        if !self.mode.is_on() {
            return Err(LeaseError::ShadowMode);
        }
        self.lock_state().drop_held(partition, epoch);
        self.expire_in_postgres(db, partition, epoch).await
    }

    /// Releases every currently held lease during graceful shutdown. Returns the count released.
    ///
    /// Every lease stops being served at once, before the first statement, so a release cut short
    /// by its caller's deadline leaves the rest to expire by their TTL, never in use.
    pub(crate) async fn release_all(&self, db: &Database) -> usize {
        if !self.mode.is_on() {
            return 0;
        }
        let drained = self.lock_state().drain_held();
        let mut released = 0_usize;
        for (partition, epoch) in drained {
            if matches!(
                self.expire_in_postgres(db, &partition, epoch).await,
                Ok(true)
            ) {
                released += 1;
            }
        }
        released
    }

    /// Discovers due partitions (matching `api/src/dispatch.ts:dispatchPartitions` for multi-tenant).
    /// Read-only in every mode. A row that does not parse is dropped.
    pub(crate) async fn discover_partitions(
        &self,
        db: &Database,
    ) -> Result<Vec<DiscoveredPartition>, LeaseError> {
        match db.query(&LEASE_DISCOVER, &[]).await {
            Ok(rows) => Ok(merge_discovered(rows.iter().filter_map(discovered_row))),
            Err(failure) => {
                self.warn_database(
                    "DISPATCH_DISCOVER_FAILED",
                    None,
                    failure.database_code.as_deref(),
                    failure.code,
                );
                Err(LeaseError::Database)
            }
        }
    }
}

impl LeaseManager {
    /// A panic elsewhere never takes the leases with it: what the state holds is whole after every assignment.
    fn lock_state(&self) -> MutexGuard<'_, LeaseState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_owners(&self) -> MutexGuard<'_, OwnerCache> {
        self.owners.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn held_epoch(&self, partition: &PartitionKey) -> Option<i64> {
        self.lock_state()
            .held
            .get(partition)
            .map(|lease| lease.epoch)
    }

    /// Whether `code` may be written now: once per [`WARN_COOLDOWN`].
    fn should_warn(&self, code: &'static str, now: Instant) -> bool {
        let mut state = self.lock_state();
        if state
            .warned
            .get(code)
            .is_some_and(|at| now.saturating_duration_since(*at) < WARN_COOLDOWN)
        {
            return false;
        }
        state.warned.insert(code, now);
        true
    }

    /// A failed statement, by its SQLSTATE and the failure's own code: never a message or a row.
    fn warn_database(
        &self,
        code: &'static str,
        partition: Option<&PartitionKey>,
        database_code: Option<&str>,
        error_name: &'static str,
    ) {
        if !self.should_warn(code, Instant::now()) {
            return;
        }
        let mut fields = vec![("code", Value::from(code))];
        if let Some(partition) = partition {
            fields.push(("partition", Value::from(partition.as_str())));
        }
        if let Some(database_code) = database_code {
            fields.push(("databaseCode", Value::from(database_code)));
        }
        fields.push(("errorName", Value::from(error_name)));
        log::write("warn", fields);
    }

    /// The lease a grant stands for. An epoch below 1 is not one the table can hold. The TTL is
    /// never negative and never longer than the one asked for.
    fn lease_from_grant(
        &self,
        partition: &PartitionKey,
        epoch: i64,
        ttl_ms: i64,
        acquired_at: Instant,
    ) -> Option<OwnedLease> {
        if epoch < 1 {
            return None;
        }
        let ttl_ms = u64::try_from(ttl_ms.max(0))
            .unwrap_or_default()
            .min(self.lease_ttl_ms);
        Some(OwnedLease {
            partition: partition.clone(),
            owner_host: self.owner_host.clone(),
            owner_slot: self.owner_slot,
            epoch,
            acquired_at,
            ttl: Duration::from_millis(ttl_ms),
            safety_margin: self.safety_margin,
        })
    }

    async fn expire_in_postgres(
        &self,
        db: &Database,
        partition: &PartitionKey,
        epoch: i64,
    ) -> Result<bool, LeaseError> {
        let key = partition.as_str();
        let slot = self.owner_slot.as_str();
        match db
            .query(&LEASE_RELEASE, &[&key, &self.owner_host, &slot, &epoch])
            .await
        {
            Ok(rows) => Ok(!rows.is_empty()),
            Err(failure) => {
                self.warn_database(
                    "DISPATCH_LEASE_RELEASE_FAILED",
                    Some(partition),
                    failure.database_code.as_deref(),
                    failure.code,
                );
                Err(LeaseError::Database)
            }
        }
    }

    /// The slot for one read of `dispatch.owner`: `None` while the cache is fresh, while a failed
    /// read backs off, and while another read is in flight.
    fn plan_refresh(&self, now: Instant) -> Option<RefreshGuard<'_>> {
        let mut cache = self.lock_owners();
        if cache.refreshing || cache.is_fresh(now) || cache.is_backing_off(now) {
            return None;
        }
        cache.refreshing = true;
        Some(RefreshGuard { manager: self })
    }

    /// Reads `dispatch.owner` when the cache is stale, one read at a time. A caller that finds a
    /// read in flight does not wait for it: it answers from what is cached, which fails closed.
    async fn refresh_owners(&self, db: &Database) {
        let Some(flight) = self.plan_refresh(Instant::now()) else {
            return;
        };
        let read = db.query(&LEASE_OWNER_OVERRIDES, &[]).await;
        let now = Instant::now();
        match read {
            Ok(raw) => {
                let rows: Vec<OwnerRow> = raw.iter().filter_map(owner_row).collect();
                let dropped = raw.len().saturating_sub(rows.len());
                self.store_owner_rows(rows, now, clock::unix_ms());
                if dropped > 0 && self.should_warn("DISPATCH_OWNER_ROWS_DROPPED", now) {
                    log::write(
                        "warn",
                        vec![
                            ("code", "DISPATCH_OWNER_ROWS_DROPPED".into()),
                            ("key", OWNER_OVERRIDE_KEY.into()),
                            ("count", dropped.into()),
                        ],
                    );
                }
            }
            Err(failure) => {
                self.owner_read_failed(now, failure.database_code.as_deref(), failure.code);
            }
        }
        drop(flight);
    }

    /// A read that worked ends the backoff and replaces the cache with the rows still in force.
    fn store_owner_rows(&self, rows: Vec<OwnerRow>, now: Instant, now_ms: i64) {
        let rows: Vec<OwnerRow> = rows
            .into_iter()
            .filter(|row| row.expires_at_ms > now_ms)
            .collect();
        let mut cache = self.lock_owners();
        cache.retry_after = None;
        cache.rows = Some((rows, now));
    }

    /// A read that failed keeps the rows last read, each until its own expiry and no longer, and
    /// rests Postgres for the backoff. A cold cache keeps answering `Worker`.
    fn owner_read_failed(
        &self,
        now: Instant,
        database_code: Option<&str>,
        error_name: &'static str,
    ) {
        let stale_kept = {
            let mut cache = self.lock_owners();
            cache.retry_after = Some(now + OWNER_FAIL_BACKOFF);
            cache.rows.is_some()
        };
        if !self.should_warn("DISPATCH_OWNER_LOAD_FAILED", now) {
            return;
        }
        let mut fields = vec![
            ("code", Value::from("DISPATCH_OWNER_LOAD_FAILED")),
            ("key", Value::from(OWNER_OVERRIDE_KEY)),
            ("staleKept", Value::from(stale_kept)),
        ];
        if let Some(database_code) = database_code {
            fields.push(("databaseCode", Value::from(database_code)));
        }
        fields.push(("errorName", Value::from(error_name)));
        log::write("warn", fields);
    }

    /// Applies one answer of [`Self::acquire_or_renew`], asked with `attempted_epoch` (`0` when no
    /// lease was held), to what is held. Pure state: no statement, no log.
    fn settle(
        &self,
        partition: &PartitionKey,
        attempted_epoch: i64,
        outcome: Result<Option<OwnedLease>, LeaseError>,
        now: Instant,
    ) -> Step {
        let mut state = self.lock_state();
        let held_epoch = state.held.get(partition).map(|lease| lease.epoch);
        match outcome {
            Ok(Some(lease)) => {
                let floor = state
                    .retired_epoch(partition)
                    .max(attempted_epoch.saturating_sub(1));
                if lease.epoch <= floor {
                    // An epoch this process gave up while the statement was in flight, or one below
                    // the epoch it asked with. Neither is served: the grant is expired instead, so
                    // the next acquisition takes a new epoch.
                    let dropped = state.drop_held(partition, attempted_epoch);
                    return Step {
                        event: dropped.then(|| LeaseEvent::Demoted {
                            partition: partition.clone(),
                            old_epoch: attempted_epoch,
                            reason: "epoch_regressed",
                        }),
                        evict_below: dropped.then(|| attempted_epoch.saturating_add(1)),
                        release_epoch: Some(lease.epoch),
                    };
                }
                let renewed = held_epoch == Some(lease.epoch);
                if let Some(old_epoch) = held_epoch.filter(|old_epoch| *old_epoch < lease.epoch) {
                    state.retire(partition, old_epoch);
                }
                state.held.insert(partition.clone(), lease.clone());
                if renewed {
                    Step {
                        event: Some(LeaseEvent::Renewed(lease)),
                        evict_below: None,
                        release_epoch: None,
                    }
                } else {
                    Step {
                        evict_below: Some(lease.epoch),
                        event: Some(LeaseEvent::Acquired(lease)),
                        release_epoch: None,
                    }
                }
            }
            Ok(None) => match held_epoch {
                Some(old_epoch) => {
                    state.drop_held(partition, old_epoch);
                    Step {
                        event: Some(LeaseEvent::Demoted {
                            partition: partition.clone(),
                            old_epoch,
                            reason: "lease_lost",
                        }),
                        evict_below: Some(old_epoch.saturating_add(1)),
                        release_epoch: None,
                    }
                }
                None => Step::default(),
            },
            Err(_) => {
                // No answer: the lease may or may not have been renewed. It is kept for as long as
                // the last grant is still fresh and not a moment longer.
                let expired = state
                    .held
                    .get(partition)
                    .filter(|lease| !lease.is_fresh_at(now))
                    .map(|lease| lease.epoch);
                match expired {
                    Some(old_epoch) => {
                        state.drop_held(partition, old_epoch);
                        Step {
                            event: Some(LeaseEvent::Demoted {
                                partition: partition.clone(),
                                old_epoch,
                                reason: "renew_failed_expired",
                            }),
                            evict_below: Some(old_epoch.saturating_add(1)),
                            release_epoch: None,
                        }
                    }
                    None => Step::default(),
                }
            }
        }
    }

    /// The partitions to hold a lease for: the configured ones, or else the shared ones discovered,
    /// and always the ones already held.
    fn candidates(&self, discovered: &[PartitionKey]) -> Vec<PartitionKey> {
        let mut all = if self.explicit.is_empty() {
            discovered.to_vec()
        } else {
            self.explicit.clone()
        };
        all.extend(self.lock_state().held.keys().cloned());
        all.sort_unstable();
        all.dedup();
        all
    }

    fn explicit_as_shared(&self) -> Vec<DiscoveredPartition> {
        self.explicit
            .iter()
            .map(|partition| DiscoveredPartition {
                partition: partition.clone(),
                kind: PartitionKind::Shared,
                max_send_rate: None,
            })
            .collect()
    }

    /// Shadow mode: the shared partitions with mail due, read and nothing else. No lease is
    /// acquired, renewed or released, and `dispatch.owner` is not consulted.
    async fn run_shadow(&self, db: &Database, shutdown: &mut ShutdownSignal) {
        let mut reported: Option<usize> = None;
        while !shutdown.is_triggered() {
            let found = if self.explicit.is_empty() {
                self.discover_partitions(db).await.ok()
            } else {
                Some(self.explicit_as_shared())
            };
            // A failed read keeps the partitions last found.
            if let Some(found) = found {
                let shared: Vec<DiscoveredPartition> = found
                    .into_iter()
                    .filter(|found| found.kind == PartitionKind::Shared)
                    .collect();
                let count = shared.len();
                self.lock_state().shadow = shared;
                if reported != Some(count) {
                    reported = Some(count);
                    log::write(
                        "info",
                        vec![
                            ("code", "DISPATCH_SHADOW_PARTITIONS".into()),
                            ("count", count.into()),
                        ],
                    );
                }
            }
            tokio::select! {
                () = shutdown.wait() => return,
                () = sleep(DISCOVERY_INTERVAL) => {}
            }
        }
    }

    async fn run_on(&self, db: &Database, shutdown: &mut ShutdownSignal, store: &DispatchStore) {
        let renew_every = Duration::from_millis((self.lease_ttl_ms / 3).max(MIN_RENEW_INTERVAL_MS));
        let idle = renew_every.min(STANDBY_PROBE_INTERVAL);
        let mut round = Round::default();
        while !shutdown.is_triggered() {
            self.refresh_owners(db).await;
            self.discover_candidates(db, &mut round).await;
            let candidates = self.candidates(&round.discovered);
            round
                .due
                .retain(|partition, _| candidates.binary_search(partition).is_ok());
            round
                .owners
                .retain(|partition, _| candidates.binary_search(partition).is_ok());
            for partition in &candidates {
                if shutdown.is_triggered() {
                    return;
                }
                self.tend(db, store, partition, &mut round, renew_every)
                    .await;
            }
            let now = Instant::now();
            let pause = round
                .due
                .values()
                .map(|at| at.saturating_duration_since(now))
                .min()
                .unwrap_or(idle)
                .min(idle)
                .max(MIN_TICK);
            tokio::select! {
                () = shutdown.wait() => return,
                () = sleep(pause) => {}
            }
        }
    }

    /// The shared partitions with mail due, looked for only while some row in force names this
    /// dispatcher: a partition nothing gives to it is never acquired, so never looked for.
    async fn discover_candidates(&self, db: &Database, round: &mut Round) {
        if !self.explicit.is_empty() {
            return;
        }
        let wanted = self
            .lock_owners()
            .grants_rust(&self.default_rust, clock::unix_ms());
        if !wanted {
            round.discovered.clear();
            round.next_discovery = None;
            return;
        }
        let now = Instant::now();
        if round.next_discovery.is_some_and(|at| now < at) {
            return;
        }
        round.next_discovery = Some(now + DISCOVERY_INTERVAL);
        // A failed read keeps the partitions last found.
        let Ok(found) = self.discover_partitions(db).await else {
            return;
        };
        let mut shared = Vec::with_capacity(found.len());
        for found in found {
            match found.kind {
                PartitionKind::Shared => shared.push(found.partition),
                PartitionKind::Byo => self.report_byo(found.partition, round, now),
            }
        }
        round.discovered = shared;
    }

    /// A BYO partition given to this dispatcher is skipped: it sends with the shared account's
    /// credentials only. Said once per partition and cooldown.
    fn report_byo(&self, partition: PartitionKey, round: &mut Round, now: Instant) {
        if self.cached_owner(&partition) != DispatchOwner::Rust {
            return;
        }
        if round
            .byo_reported
            .get(&partition)
            .is_some_and(|at| now.saturating_duration_since(*at) < BYO_SKIP_COOLDOWN)
        {
            return;
        }
        if round.byo_reported.len() >= BYO_SKIP_REMEMBERED {
            round.byo_reported.clear();
        }
        log::write(
            "info",
            vec![
                ("code", "DISPATCH_BYO_PARTITION_SKIPPED".into()),
                ("partition", partition.as_str().into()),
            ],
        );
        round.byo_reported.insert(partition, now);
    }

    /// One candidate, one round. A partition whose owner is not `Rust` is given up at once, due or
    /// not. One whose owner is `Rust` is asked for when due: renewed while held, probed otherwise.
    async fn tend(
        &self,
        db: &Database,
        store: &DispatchStore,
        partition: &PartitionKey,
        round: &mut Round,
        renew_every: Duration,
    ) {
        let owner = self.cached_owner(partition);
        let before = round
            .owners
            .insert(partition.clone(), owner)
            .unwrap_or_default();
        if before != owner {
            log_event(&LeaseEvent::OwnerChanged {
                partition: partition.clone(),
                owner,
            });
        }
        if owner != DispatchOwner::Rust {
            round.due.remove(partition);
            if let Some(epoch) = self.held_epoch(partition) {
                self.surrender(db, store, partition, epoch).await;
            }
            return;
        }
        if round
            .due
            .get(partition)
            .is_some_and(|at| Instant::now() < *at)
        {
            return;
        }
        let attempted_epoch = self.held_epoch(partition).unwrap_or_default();
        let outcome = self.acquire_or_renew(db, partition, attempted_epoch).await;
        let step = self.settle(partition, attempted_epoch, outcome, Instant::now());
        let holding = matches!(
            step.event,
            Some(LeaseEvent::Acquired(_) | LeaseEvent::Renewed(_))
        );
        self.carry_out(db, store, partition, step).await;
        // A lease in hand is renewed a third of the way into its TTL. Anything else (a lease
        // another owner holds, a statement that failed) is asked again at the standby pace.
        let wait = if holding {
            renew_every
        } else {
            renew_every.min(STANDBY_PROBE_INTERVAL)
        };
        round.due.insert(partition.clone(), Instant::now() + wait);
    }

    /// The partition's owner is no longer `Rust`: the lease stops being served, is expired in
    /// Postgres, and every row staged for it and not yet claimed is evicted.
    async fn surrender(
        &self,
        db: &Database,
        store: &DispatchStore,
        partition: &PartitionKey,
        epoch: i64,
    ) {
        let released = self.release_partition(db, partition, epoch).await;
        self.evict(store, partition, i64::MAX).await;
        log::write(
            "info",
            vec![
                ("code", "DISPATCH_LEASE_RELEASED_OWNER_WORKER".into()),
                ("partition", partition.as_str().into()),
                ("epoch", epoch.into()),
                ("released", matches!(released, Ok(true)).into()),
            ],
        );
    }

    async fn carry_out(
        &self,
        db: &Database,
        store: &DispatchStore,
        partition: &PartitionKey,
        step: Step,
    ) {
        if let Some(event) = &step.event {
            log_event(event);
        }
        if let Some(epoch) = step.release_epoch {
            // A grant left unexpired only delays the next epoch by its TTL.
            let released = self.expire_in_postgres(db, partition, epoch).await;
            log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_LEASE_GRANT_REFUSED".into()),
                    ("partition", partition.as_str().into()),
                    ("epoch", epoch.into()),
                    ("released", matches!(released, Ok(true)).into()),
                ],
            );
        }
        if let Some(min_epoch) = step.evict_below {
            self.evict(store, partition, min_epoch).await;
        }
    }

    /// Evicts the rows staged under an epoch below `min_epoch` and not yet claimed. A row that
    /// stays behind is never dequeued under another epoch, and expires with its staging lease.
    async fn evict(&self, store: &DispatchStore, partition: &PartitionKey, min_epoch: i64) {
        let evicted = store.evict_stale_epoch(partition.as_str(), min_epoch).await;
        if evicted.is_err() && self.should_warn("DISPATCH_LEASE_EVICT_FAILED", Instant::now()) {
            log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_LEASE_EVICT_FAILED".into()),
                    ("partition", partition.as_str().into()),
                ],
            );
        }
    }
}

fn log_event(event: &LeaseEvent) {
    match event {
        LeaseEvent::Acquired(lease) => log::write(
            "info",
            vec![
                ("code", "DISPATCH_LEASE_ACQUIRED".into()),
                ("partition", lease.partition.as_str().into()),
                ("epoch", lease.epoch.into()),
                (
                    "ttlMs",
                    u64::try_from(lease.ttl.as_millis())
                        .unwrap_or(u64::MAX)
                        .into(),
                ),
            ],
        ),
        // Every few seconds for every partition held: not worth a line.
        LeaseEvent::Renewed(_) => {}
        LeaseEvent::Demoted {
            partition,
            old_epoch,
            reason,
        } => log::write(
            "warn",
            vec![
                ("code", "DISPATCH_LEASE_LOST".into()),
                ("partition", partition.as_str().into()),
                ("oldEpoch", (*old_epoch).into()),
                ("reason", (*reason).into()),
            ],
        ),
        LeaseEvent::OwnerChanged { partition, owner } => log::write(
            "info",
            vec![
                ("code", "DISPATCH_OWNER_CHANGED".into()),
                ("partition", partition.as_str().into()),
                ("owner", owner.as_str().into()),
            ],
        ),
    }
}

/// The owner the rows give `partition`: the most specific row in force (the whole key, then the
/// unsharded base key, then no scope), and the first of equals, which is the newest. When no row in
/// force matches, a canonical exact or base-key match in `default_rust` resolves to `Rust`;
/// otherwise `Worker`.
fn owner_from_rows(
    rows: &[OwnerRow],
    default_rust: &[PartitionKey],
    partition: &PartitionKey,
    now_ms: i64,
) -> DispatchOwner {
    let mut best: Option<(u8, DispatchOwner)> = None;
    for row in rows {
        if row.expires_at_ms <= now_ms {
            continue;
        }
        let score = match &row.scope {
            OwnerScope::Global => 0_u8,
            OwnerScope::Partition(key) if key.as_str() == partition.as_str() => 2,
            OwnerScope::Partition(key) if key.as_str() == partition.base_key() => 1,
            OwnerScope::Partition(_) => continue,
        };
        if best.is_none_or(|(top, _)| score > top) {
            best = Some((score, row.owner));
        }
    }
    if let Some((_, owner)) = best {
        return owner;
    }
    let key = partition.as_str();
    let base = partition.base_key();
    if default_rust
        .iter()
        .any(|entry| entry.as_str() == key || entry.as_str() == base)
    {
        DispatchOwner::Rust
    } else {
        DispatchOwner::Worker
    }
}

/// One row of [`LEASE_OWNER_OVERRIDES`]. A column that does not decode drops the row, as a value
/// that does not parse does.
fn owner_row(row: &Row) -> Option<OwnerRow> {
    let value: Value = row.try_get("value").ok()?;
    let scope: Option<Value> = row.try_get("scope").ok()?;
    let expires_at_ms: f64 = row.try_get("expiresAtMs").ok()?;
    parse_owner(&value, scope.as_ref(), expires_at_ms)
}

/// A row is dropped, never repaired: the value is the string `"rust"` or `"worker"` and nothing
/// else, and the expiry a finite number of milliseconds a `float8` holds exactly.
fn parse_owner(value: &Value, scope: Option<&Value>, expires_at_ms: f64) -> Option<OwnerRow> {
    let owner = match value.as_str()? {
        "rust" => DispatchOwner::Rust,
        "worker" => DispatchOwner::Worker,
        _ => return None,
    };
    let scope = parse_owner_scope(scope)?;
    if !expires_at_ms.is_finite() || !(0.0..=MAX_EXPIRES_AT_MS).contains(&expires_at_ms) {
        return None;
    }
    // Rounded up, so that `expires_at_ms > now` over whole milliseconds answers as a comparison of
    // the fractional value does.
    let expires_at_ms = expires_at_ms.ceil() as i64;
    Some(OwnerRow {
        owner,
        scope,
        expires_at_ms,
    })
}

/// No scope (a SQL NULL, or a JSON `null`, which the other readers of this table take for one) is
/// every partition. Otherwise strictly `{"partition": "<canonical key>"}`: an empty object, any
/// other key, or a key that is not a canonical partition key drops the row.
fn parse_owner_scope(scope: Option<&Value>) -> Option<OwnerScope> {
    let object = match scope {
        None | Some(Value::Null) => return Some(OwnerScope::Global),
        Some(raw) => raw.as_object()?,
    };
    if object.len() != 1 {
        return None;
    }
    let partition = PartitionKey::parse(object.get("partition")?.as_str()?)?;
    Some(OwnerScope::Partition(partition.as_str().to_owned()))
}

/// One row of [`LEASE_DISCOVER`].
fn discovered_row(row: &Row) -> Option<DiscoveredPartition> {
    let account_id: String = row.try_get("aws_account_id").ok()?;
    let region: String = row.try_get("region").ok()?;
    let kind: String = row.try_get("kind").ok()?;
    let max_send_rate: Option<f64> = row.try_get("max_send_rate").ok()?;
    parse_discovered(&account_id, &region, &kind, max_send_rate)
}

/// An account and region that do not make a canonical partition key, or a kind this server does not
/// know, drop the row. A rate that is not a positive finite number is no rate.
fn parse_discovered(
    account_id: &str,
    region: &str,
    kind: &str,
    max_send_rate: Option<f64>,
) -> Option<DiscoveredPartition> {
    let kind = match kind {
        "shared" => PartitionKind::Shared,
        "byo" => PartitionKind::Byo,
        _ => return None,
    };
    // An account and a region, and nothing after them: a shard is never discovered.
    let partition = PartitionKey::from_account_region(account_id, region)
        .filter(|partition| partition.shard().is_none())?;
    Some(DiscoveredPartition {
        partition,
        kind,
        max_send_rate: max_send_rate.filter(|rate| rate.is_finite() && *rate > 0.0),
    })
}

/// One entry per partition, in key order. A partition found as both kinds is BYO, which this
/// dispatcher leaves alone.
fn merge_discovered(
    found: impl IntoIterator<Item = DiscoveredPartition>,
) -> Vec<DiscoveredPartition> {
    let mut merged: BTreeMap<PartitionKey, DiscoveredPartition> = BTreeMap::new();
    for found in found {
        match merged.entry(found.partition.clone()) {
            Entry::Vacant(slot) => {
                slot.insert(found);
            }
            Entry::Occupied(mut slot) => {
                let kept = slot.get_mut();
                if kept.kind != found.kind {
                    kept.kind = PartitionKind::Byo;
                }
                if kept.max_send_rate.is_none() {
                    kept.max_send_rate = found.max_send_rate;
                }
            }
        }
    }
    merged.into_values().collect()
}

enum AcquireOutcome {
    Granted(OwnedLease),
    Contended,
    LayoutConflict(Option<String>),
}

/// Escapes `\`, `%`, and `_` for a `LIKE ... ESCAPE '\'` prefix match.
fn escape_like(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// Every Postgres statement owned by `leases.rs` (prefix `disp_r9_lease_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &LEASE_LAYOUT_LOCK,
        &LEASE_LAYOUT_CONFLICT,
        &LEASE_ACQUIRE,
        &LEASE_RELEASE,
        &LEASE_OWNER_OVERRIDES,
        &LEASE_DISCOVER,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::path::PathBuf;

    use serde_json::json;
    use tokio::sync::watch;

    const BASE: &str = "123456789012:us-east-1";
    const SHARD: &str = "123456789012:us-east-1:0/4";
    const OTHER_SHARD: &str = "123456789012:us-east-1:1/4";
    const ELSEWHERE: &str = "123456789012:eu-west-1";
    const NOW_MS: i64 = 1_000_000;
    const FAR_MS: f64 = 9_000_000.0;

    fn key(raw: &str) -> PartitionKey {
        PartitionKey::parse(raw).unwrap()
    }

    fn leases(mode: DispatchMode, explicit: &[&str]) -> LeaseManager {
        leases_with_defaults(mode, explicit, &[])
    }

    fn leases_with_defaults(
        mode: DispatchMode,
        explicit: &[&str],
        defaults: &[&str],
    ) -> LeaseManager {
        let mut config =
            DispatchConfig::default_for_test(PathBuf::from("/nonexistent/dispatch.db"));
        config.mode = mode;
        config.rust_partitions = defaults.iter().map(|raw| (*raw).to_owned()).collect();
        LeaseManager::new(
            &config,
            "host-a".to_owned(),
            explicit.iter().copied().map(key).collect(),
        )
    }

    /// A pool that has connected to nothing and, in these tests, never does.
    fn unreached() -> Database {
        crate::db::tests::database(SocketAddr::from(([127, 0, 0, 1], 9)))
    }

    fn row(value: Value, scope: Option<Value>) -> Option<OwnerRow> {
        parse_owner(&value, scope.as_ref(), FAR_MS)
    }

    fn rust_for(scope: Option<&str>) -> OwnerRow {
        owner_for(DispatchOwner::Rust, scope)
    }

    fn worker_for(scope: Option<&str>) -> OwnerRow {
        owner_for(DispatchOwner::Worker, scope)
    }

    fn owner_for(owner: DispatchOwner, scope: Option<&str>) -> OwnerRow {
        OwnerRow {
            owner,
            scope: scope.map_or(OwnerScope::Global, |key| {
                OwnerScope::Partition(key.to_owned())
            }),
            expires_at_ms: i64::MAX,
        }
    }

    fn expiring_at(mut row: OwnerRow, expires_at_ms: i64) -> OwnerRow {
        row.expires_at_ms = expires_at_ms;
        row
    }

    /// The whole installation given to this dispatcher, for as long as the test runs.
    fn give_all_to_rust(manager: &LeaseManager) {
        manager.store_owner_rows(vec![rust_for(None)], Instant::now(), 0);
    }

    fn grant(manager: &LeaseManager, raw: &str, epoch: i64, at: Instant) -> OwnedLease {
        manager
            .lease_from_grant(&key(raw), epoch, 15_000, at)
            .unwrap()
    }

    /// Holds `raw` at `epoch` as the lease loop would after a grant.
    fn hold(manager: &LeaseManager, raw: &str, epoch: i64, at: Instant) -> Step {
        let attempted = manager.held_epoch(&key(raw)).unwrap_or_default();
        let lease = grant(manager, raw, epoch, at);
        manager.settle(&key(raw), attempted, Ok(Some(lease)), at)
    }

    fn served(manager: &LeaseManager) -> Vec<PartitionKey> {
        manager
            .snapshot_leases()
            .into_iter()
            .map(|lease| lease.partition)
            .collect()
    }

    #[test]
    fn a_lease_is_fresh_until_the_safety_margin_before_its_ttl() {
        let now = Instant::now();
        let lease = grant(&leases(DispatchMode::On, &[]), BASE, 1, now);
        assert_eq!(lease.ttl, Duration::from_secs(15));
        assert_eq!(lease.safety_margin, Duration::from_secs(3));
        assert!(lease.is_fresh_at(now));
        assert!(lease.is_fresh_at(now + Duration::from_millis(11_999)));
        assert!(!lease.is_fresh_at(now + Duration::from_secs(12)));
        assert!(!lease.is_fresh_at(now + Duration::from_secs(60)));
        assert_eq!(
            lease.remaining_at(now + Duration::from_secs(5)),
            Duration::from_secs(10)
        );
        assert_eq!(
            lease.remaining_at(now + Duration::from_secs(60)),
            Duration::ZERO
        );

        // A TTL no longer than the margin is never usable.
        let short = OwnedLease {
            ttl: Duration::from_secs(3),
            ..lease
        };
        assert!(!short.is_fresh_at(now));
    }

    #[test]
    fn a_grant_is_this_owners_and_never_longer_than_asked_for() {
        let manager = leases(DispatchMode::On, &[]);
        let now = Instant::now();
        let lease = manager
            .lease_from_grant(&key(BASE), 7, 14_998, now)
            .unwrap();
        assert_eq!(lease.partition, key(BASE));
        assert_eq!(lease.owner_host, "host-a");
        assert_eq!(lease.owner_slot, DispatchSlot::Blue);
        assert_eq!(lease.epoch, 7);
        assert_eq!(lease.acquired_at, now);
        assert_eq!(lease.ttl, Duration::from_millis(14_998));

        let negative = manager.lease_from_grant(&key(BASE), 7, -5, now).unwrap();
        assert_eq!(negative.ttl, Duration::ZERO);
        assert!(!negative.is_fresh_at(now));
        let long = manager
            .lease_from_grant(&key(BASE), 7, 3_600_000, now)
            .unwrap();
        assert_eq!(long.ttl, Duration::from_secs(15));

        assert_eq!(manager.lease_from_grant(&key(BASE), 0, 15_000, now), None);
        assert_eq!(manager.lease_from_grant(&key(BASE), -1, 15_000, now), None);
    }

    #[test]
    fn an_owner_is_rust_or_worker_and_nothing_else() {
        assert_eq!(
            row(json!("rust"), None),
            Some(OwnerRow {
                owner: DispatchOwner::Rust,
                scope: OwnerScope::Global,
                expires_at_ms: 9_000_000,
            })
        );
        assert_eq!(
            row(json!("worker"), None).map(|row| row.owner),
            Some(DispatchOwner::Worker)
        );
        for value in [
            json!("Rust"),
            json!("rust "),
            json!(""),
            json!("node"),
            json!(true),
            json!(1),
            json!(null),
            json!(["rust"]),
            json!({ "owner": "rust" }),
        ] {
            assert_eq!(row(value.clone(), None), None, "{value}");
        }
    }

    #[test]
    fn a_scope_is_one_canonical_partition_and_nothing_else() {
        assert_eq!(parse_owner_scope(None), Some(OwnerScope::Global));
        assert_eq!(
            parse_owner_scope(Some(&json!(null))),
            Some(OwnerScope::Global)
        );
        assert_eq!(
            parse_owner_scope(Some(&json!({ "partition": BASE }))),
            Some(OwnerScope::Partition(BASE.to_owned()))
        );
        assert_eq!(
            parse_owner_scope(Some(&json!({ "partition": SHARD }))),
            Some(OwnerScope::Partition(SHARD.to_owned()))
        );
        for scope in [
            json!({}),
            json!({ "partition": "" }),
            json!({ "partition": "us-east-1" }),
            json!({ "partition": " 123456789012:us-east-1" }),
            json!({ "partition": "123456789012:us-east-1:4/4" }),
            json!({ "partition": 7 }),
            json!({ "partition": null }),
            json!({ "partition": [BASE] }),
            json!({ "workspaceId": "ws_1" }),
            json!({ "partition": BASE, "workspaceId": "ws_1" }),
            json!({ "partition": BASE, "source": "api" }),
            json!({ "Partition": BASE }),
            json!(BASE),
            json!([BASE]),
            json!(true),
            json!(0),
        ] {
            assert_eq!(parse_owner_scope(Some(&scope)), None, "{scope}");
            // And the row with it, whatever it says.
            assert_eq!(row(json!("rust"), Some(scope.clone())), None, "{scope}");
        }
    }

    #[test]
    fn an_expiry_is_a_finite_time_rounded_up() {
        let at = |expires_at_ms: f64| {
            parse_owner(&json!("rust"), None, expires_at_ms).map(|row| row.expires_at_ms)
        };
        assert_eq!(at(1_000.0), Some(1_000));
        assert_eq!(at(1_000.25), Some(1_001));
        assert_eq!(at(0.0), Some(0));
        assert_eq!(at(MAX_EXPIRES_AT_MS), Some(9_007_199_254_740_992));
        for bad in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            MAX_EXPIRES_AT_MS * 2.0,
            f64::MAX,
        ] {
            assert_eq!(at(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_most_specific_row_wins_and_the_newest_breaks_a_tie() {
        let (base, shard, other, elsewhere) =
            (key(BASE), key(SHARD), key(OTHER_SHARD), key(ELSEWHERE));
        fn owner(rows: &[OwnerRow], partition: &PartitionKey) -> DispatchOwner {
            owner_from_rows(rows, &[], partition, NOW_MS)
        }

        // Nothing in force: the worker's.
        assert_eq!(owner(&[], &base), DispatchOwner::Worker);

        // No scope covers every partition.
        let global = [rust_for(None)];
        for partition in [&base, &shard, &elsewhere] {
            assert_eq!(owner(&global, partition), DispatchOwner::Rust);
        }

        // A base key covers itself and every shard of it, and nothing else.
        let based = [rust_for(Some(BASE))];
        assert_eq!(owner(&based, &base), DispatchOwner::Rust);
        assert_eq!(owner(&based, &shard), DispatchOwner::Rust);
        assert_eq!(owner(&based, &other), DispatchOwner::Rust);
        assert_eq!(owner(&based, &elsewhere), DispatchOwner::Worker);

        // A shard's key covers that shard alone.
        let sharded = [rust_for(Some(SHARD))];
        assert_eq!(owner(&sharded, &shard), DispatchOwner::Rust);
        assert_eq!(owner(&sharded, &other), DispatchOwner::Worker);
        assert_eq!(owner(&sharded, &base), DispatchOwner::Worker);

        // The whole key beats the base key, which beats no scope, wherever each stands.
        let layered = [
            rust_for(None),
            worker_for(Some(BASE)),
            rust_for(Some(SHARD)),
        ];
        assert_eq!(owner(&layered, &shard), DispatchOwner::Rust);
        assert_eq!(owner(&layered, &other), DispatchOwner::Worker);
        assert_eq!(owner(&layered, &base), DispatchOwner::Worker);
        assert_eq!(owner(&layered, &elsewhere), DispatchOwner::Rust);
        let pulled_back = [
            worker_for(Some(SHARD)),
            rust_for(Some(BASE)),
            rust_for(None),
        ];
        assert_eq!(owner(&pulled_back, &shard), DispatchOwner::Worker);
        assert_eq!(owner(&pulled_back, &other), DispatchOwner::Rust);

        // Of equals the first, which is the newest version.
        let taken_back = [worker_for(None), rust_for(None)];
        assert_eq!(owner(&taken_back, &base), DispatchOwner::Worker);
        let given = [rust_for(None), worker_for(None)];
        assert_eq!(owner(&given, &base), DispatchOwner::Rust);

        // A row past its expiry is not there: neither to give nor to take back.
        let lapsed = [expiring_at(rust_for(Some(BASE)), NOW_MS)];
        assert_eq!(owner(&lapsed, &base), DispatchOwner::Worker);
        let lapsed_refusal = [expiring_at(worker_for(Some(BASE)), NOW_MS), rust_for(None)];
        assert_eq!(owner(&lapsed_refusal, &base), DispatchOwner::Rust);
        let last_moment = [expiring_at(rust_for(None), NOW_MS + 1)];
        assert_eq!(owner(&last_moment, &base), DispatchOwner::Rust);
    }

    #[test]
    fn the_cache_fails_closed_when_cold_and_when_its_rows_expire() {
        let manager = leases(DispatchMode::On, &[]);
        let base = key(BASE);
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Worker);
        assert!(!manager.lock_owners().grants_rust(&[], clock::unix_ms()));

        // A row already expired when it was read is not cached at all.
        let now = Instant::now();
        manager.store_owner_rows(vec![expiring_at(rust_for(None), NOW_MS)], now, NOW_MS);
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Worker);
        let cached = manager
            .lock_owners()
            .rows
            .as_ref()
            .map(|(rows, _)| rows.len());
        assert_eq!(cached, Some(0));

        // A row in force when it was read answers until its own expiry, and not after it: even
        // when every later read fails.
        manager.store_owner_rows(vec![expiring_at(rust_for(None), NOW_MS + 500)], now, NOW_MS);
        manager.owner_read_failed(now + Duration::from_secs(20), Some("57P01"), "UNAVAILABLE");
        let cache = manager.lock_owners();
        assert_eq!(
            cache.owner_of(&[], &base, NOW_MS + 499),
            DispatchOwner::Rust
        );
        assert!(cache.grants_rust(&[], NOW_MS + 499));
        assert_eq!(
            cache.owner_of(&[], &base, NOW_MS + 500),
            DispatchOwner::Worker
        );
        assert!(!cache.grants_rust(&[], NOW_MS + 500));
        drop(cache);
        // By this clock that expiry is long past.
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Worker);

        // A failed read on a cold cache leaves it cold.
        let cold = leases(DispatchMode::On, &[]);
        cold.owner_read_failed(now, None, "UNAVAILABLE");
        assert_eq!(cold.cached_owner(&base), DispatchOwner::Worker);
        assert!(cold.lock_owners().rows.is_none());
    }

    #[test]
    fn default_rust_partitions_precedence_and_fail_closed_on_override_error() {
        let (base, shard, other, elsewhere) =
            (key(BASE), key(SHARD), key(OTHER_SHARD), key(ELSEWHERE));
        let base_default = [base.clone()];
        let shard_default = [shard.clone()];

        // Base default covers itself and every shard of it; unconfigured stays Worker.
        assert_eq!(
            owner_from_rows(&[], &base_default, &base, NOW_MS),
            DispatchOwner::Rust
        );
        assert_eq!(
            owner_from_rows(&[], &base_default, &shard, NOW_MS),
            DispatchOwner::Rust
        );
        assert_eq!(
            owner_from_rows(&[], &base_default, &other, NOW_MS),
            DispatchOwner::Rust
        );
        assert_eq!(
            owner_from_rows(&[], &base_default, &elsewhere, NOW_MS),
            DispatchOwner::Worker
        );

        // Sharded default covers that shard alone.
        assert_eq!(
            owner_from_rows(&[], &shard_default, &shard, NOW_MS),
            DispatchOwner::Rust
        );
        assert_eq!(
            owner_from_rows(&[], &shard_default, &other, NOW_MS),
            DispatchOwner::Worker
        );
        assert_eq!(
            owner_from_rows(&[], &shard_default, &base, NOW_MS),
            DispatchOwner::Worker
        );

        // Active worker override (exact, base, or global) wins over configured default Rust.
        let exact_kill = [worker_for(Some(SHARD))];
        assert_eq!(
            owner_from_rows(&exact_kill, &base_default, &shard, NOW_MS),
            DispatchOwner::Worker
        );
        assert_eq!(
            owner_from_rows(&exact_kill, &base_default, &other, NOW_MS),
            DispatchOwner::Rust
        );
        assert_eq!(
            owner_from_rows(&exact_kill, &base_default, &base, NOW_MS),
            DispatchOwner::Rust
        );
        assert_eq!(
            owner_from_rows(&exact_kill, &shard_default, &shard, NOW_MS),
            DispatchOwner::Worker
        );

        let base_kill = [worker_for(Some(BASE))];
        assert_eq!(
            owner_from_rows(&base_kill, &base_default, &base, NOW_MS),
            DispatchOwner::Worker
        );
        assert_eq!(
            owner_from_rows(&base_kill, &base_default, &shard, NOW_MS),
            DispatchOwner::Worker
        );
        assert_eq!(
            owner_from_rows(&base_kill, &shard_default, &shard, NOW_MS),
            DispatchOwner::Worker
        );

        let global_kill = [worker_for(None)];
        assert_eq!(
            owner_from_rows(&global_kill, &base_default, &base, NOW_MS),
            DispatchOwner::Worker
        );
        assert_eq!(
            owner_from_rows(&global_kill, &base_default, &shard, NOW_MS),
            DispatchOwner::Worker
        );
        assert_eq!(
            owner_from_rows(&global_kill, &shard_default, &shard, NOW_MS),
            DispatchOwner::Worker
        );

        // More-specific active Rust row still beats a global Worker kill switch.
        let global_kill_shard_rust = [worker_for(None), rust_for(Some(SHARD))];
        assert_eq!(
            owner_from_rows(&global_kill_shard_rust, &base_default, &shard, NOW_MS),
            DispatchOwner::Rust
        );
        assert_eq!(
            owner_from_rows(&global_kill_shard_rust, &base_default, &other, NOW_MS),
            DispatchOwner::Worker
        );

        // Expired worker overrides fall back to configured default Rust.
        for scope in [Some(SHARD), Some(BASE), None] {
            let expired = [expiring_at(worker_for(scope), NOW_MS)];
            assert_eq!(
                owner_from_rows(&expired, &base_default, &shard, NOW_MS),
                DispatchOwner::Rust
            );
        }

        // Cache fails closed when cold and after an override-read error (so an unreadable
        // break-glass worker override can never be bypassed by a configured default).
        let manager = leases_with_defaults(DispatchMode::On, &[], &[BASE, "not-a-partition"]);
        let now = Instant::now();
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Worker);
        assert!(
            !manager
                .lock_owners()
                .grants_rust(&manager.default_rust, NOW_MS)
        );
        manager.owner_read_failed(now, None, "UNAVAILABLE");
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Worker);

        // Once a read succeeds with 0 overrides, the configured default applies and discovery runs.
        manager.store_owner_rows(Vec::new(), now, NOW_MS);
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Rust);
        assert_eq!(manager.cached_owner(&shard), DispatchOwner::Rust);
        assert_eq!(manager.cached_owner(&elsewhere), DispatchOwner::Worker);
        assert!(
            manager
                .lock_owners()
                .grants_rust(&manager.default_rust, NOW_MS)
        );
        hold(&manager, BASE, 1, now);
        assert!(manager.current_lease(&base).is_some());
        assert_eq!(manager.snapshot_leases().len(), 1);

        // Base or global worker override flips ownership and stops discovery; shard-only keeps discovery for siblings.
        manager.store_owner_rows(vec![worker_for(Some(BASE))], now, NOW_MS);
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Worker);
        assert!(
            !manager
                .lock_owners()
                .grants_rust(&manager.default_rust, NOW_MS)
        );
        manager.store_owner_rows(vec![worker_for(None)], now, NOW_MS);
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Worker);
        assert!(
            !manager
                .lock_owners()
                .grants_rust(&manager.default_rust, NOW_MS)
        );
        manager.store_owner_rows(vec![worker_for(Some(SHARD))], now, NOW_MS);
        assert_eq!(manager.cached_owner(&shard), DispatchOwner::Worker);
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Rust);
        assert!(
            manager
                .lock_owners()
                .grants_rust(&manager.default_rust, NOW_MS)
        );

        // A failed refresh on a warm cache fails closed to Worker (even after the worker row
        // expires and even after the backoff period) until a later read succeeds.
        manager.store_owner_rows(Vec::new(), now, NOW_MS);
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Rust);
        let fail_at = now + OWNER_CACHE_TTL;
        manager.owner_read_failed(fail_at, Some("57P01"), "UNAVAILABLE");
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Worker);
        assert!(manager.current_lease(&base).is_none());
        assert!(manager.snapshot_leases().is_empty());
        assert!(
            !manager
                .lock_owners()
                .grants_rust(&manager.default_rust, NOW_MS + 60_000)
        );

        manager.store_owner_rows(
            vec![expiring_at(worker_for(Some(BASE)), NOW_MS + 500)],
            fail_at,
            NOW_MS,
        );
        manager.owner_read_failed(fail_at + OWNER_CACHE_TTL, Some("57P01"), "UNAVAILABLE");
        assert_eq!(
            manager
                .lock_owners()
                .owner_of(&manager.default_rust, &base, NOW_MS + 1_000),
            DispatchOwner::Worker
        );

        // Recovery restores default Rust ownership.
        manager.store_owner_rows(
            Vec::new(),
            fail_at + OWNER_CACHE_TTL + OWNER_FAIL_BACKOFF,
            NOW_MS + 60_000,
        );
        assert_eq!(manager.cached_owner(&base), DispatchOwner::Rust);
        assert!(
            manager
                .lock_owners()
                .grants_rust(&manager.default_rust, NOW_MS + 60_000)
        );
    }

    #[test]
    fn the_owner_is_read_once_per_ttl_one_read_at_a_time_and_rests_after_a_failure() {
        let manager = leases(DispatchMode::On, &[]);
        let start = Instant::now();

        // A cold cache is read, by one caller at a time.
        let flight = manager.plan_refresh(start);
        assert!(flight.is_some());
        assert!(manager.plan_refresh(start).is_none());
        // A cancelled read frees the slot and backs nothing off.
        drop(flight);
        let flight = manager.plan_refresh(start);
        assert!(flight.is_some());
        manager.store_owner_rows(vec![rust_for(None)], start, NOW_MS);
        drop(flight);

        // Fresh for the TTL, then read again.
        let almost_stale = start + OWNER_CACHE_TTL - Duration::from_millis(1);
        assert!(manager.plan_refresh(almost_stale).is_none());
        let stale = start + OWNER_CACHE_TTL;
        let flight = manager.plan_refresh(stale);
        assert!(flight.is_some());
        manager.owner_read_failed(stale, Some("57014"), "UNAVAILABLE");
        drop(flight);

        // A failed read rests Postgres for the backoff, and keeps what was read.
        let resting = stale + OWNER_FAIL_BACKOFF - Duration::from_millis(1);
        assert!(manager.plan_refresh(resting).is_none());
        assert_eq!(manager.cached_owner(&key(BASE)), DispatchOwner::Rust);
        let retry = stale + OWNER_FAIL_BACKOFF;
        let flight = manager.plan_refresh(retry);
        assert!(flight.is_some());

        // A read that works ends the backoff.
        manager.store_owner_rows(Vec::new(), retry, NOW_MS);
        drop(flight);
        assert!(manager.lock_owners().retry_after.is_none());
        assert!(manager.plan_refresh(retry).is_none());
        assert_eq!(manager.cached_owner(&key(BASE)), DispatchOwner::Worker);
    }

    #[test]
    fn a_first_grant_is_acquired_and_evicts_what_older_epochs_staged() {
        let manager = leases(DispatchMode::On, &[]);
        give_all_to_rust(&manager);
        let now = Instant::now();
        let lease = grant(&manager, BASE, 4, now);

        let step = manager.settle(&key(BASE), 0, Ok(Some(lease.clone())), now);
        assert_eq!(
            step,
            Step {
                event: Some(LeaseEvent::Acquired(lease.clone())),
                evict_below: Some(4),
                release_epoch: None,
            }
        );
        assert_eq!(manager.current_lease(&key(BASE)), Some(lease.clone()));
        assert_eq!(manager.snapshot_leases(), [lease]);
        assert_eq!(manager.current_lease(&key(ELSEWHERE)), None);
    }

    #[test]
    fn a_renewal_keeps_the_epoch_and_restarts_the_ttl() {
        let manager = leases(DispatchMode::On, &[]);
        give_all_to_rust(&manager);
        let now = Instant::now();
        hold(&manager, BASE, 4, now);

        let later = now + Duration::from_secs(5);
        let renewed = grant(&manager, BASE, 4, later);
        let step = manager.settle(&key(BASE), 4, Ok(Some(renewed.clone())), later);
        assert_eq!(
            step,
            Step {
                event: Some(LeaseEvent::Renewed(renewed.clone())),
                evict_below: None,
                release_epoch: None,
            }
        );
        assert_eq!(manager.current_lease(&key(BASE)), Some(renewed));
        assert_eq!(manager.lock_state().retired_epoch(&key(BASE)), 0);
    }

    #[test]
    fn a_lapsed_lease_taken_again_is_a_new_epoch() {
        let manager = leases(DispatchMode::On, &[]);
        give_all_to_rust(&manager);
        let now = Instant::now();
        hold(&manager, BASE, 4, now);

        // Postgres found the lease expired: the same owner, the next epoch.
        let next = grant(&manager, BASE, 5, now);
        let step = manager.settle(&key(BASE), 4, Ok(Some(next.clone())), now);
        assert_eq!(
            step,
            Step {
                event: Some(LeaseEvent::Acquired(next.clone())),
                evict_below: Some(5),
                release_epoch: None,
            }
        );
        assert_eq!(manager.snapshot_leases(), [next]);
        assert_eq!(manager.lock_state().retired_epoch(&key(BASE)), 4);
    }

    #[test]
    fn a_lease_another_owner_holds_is_lost_at_once() {
        let manager = leases(DispatchMode::On, &[]);
        give_all_to_rust(&manager);
        let now = Instant::now();

        // Standing by: nothing held, nothing to do.
        assert_eq!(
            manager.settle(&key(BASE), 0, Ok(None), now),
            Step::default()
        );

        hold(&manager, BASE, 4, now);
        let step = manager.settle(&key(BASE), 4, Ok(None), now);
        assert_eq!(
            step,
            Step {
                event: Some(LeaseEvent::Demoted {
                    partition: key(BASE),
                    old_epoch: 4,
                    reason: "lease_lost",
                }),
                evict_below: Some(5),
                release_epoch: None,
            }
        );
        assert_eq!(manager.current_lease(&key(BASE)), None);
        assert!(manager.snapshot_leases().is_empty());
    }

    #[test]
    fn a_lease_that_cannot_be_renewed_is_kept_only_while_it_is_fresh() {
        let manager = leases(DispatchMode::On, &[]);
        give_all_to_rust(&manager);
        let start = Instant::now();
        hold(&manager, BASE, 4, start);

        let fresh = start + Duration::from_millis(11_999);
        assert_eq!(
            manager.settle(&key(BASE), 4, Err(LeaseError::Database), fresh),
            Step::default()
        );
        assert_eq!(manager.held_epoch(&key(BASE)), Some(4));

        let stale = start + Duration::from_secs(12);
        assert_eq!(
            manager.settle(&key(BASE), 4, Err(LeaseError::Database), stale),
            Step {
                event: Some(LeaseEvent::Demoted {
                    partition: key(BASE),
                    old_epoch: 4,
                    reason: "renew_failed_expired",
                }),
                evict_below: Some(5),
                release_epoch: None,
            }
        );
        assert_eq!(manager.held_epoch(&key(BASE)), None);

        // Nothing held: a failed probe changes nothing.
        assert_eq!(
            manager.settle(&key(BASE), 0, Err(LeaseError::Database), stale),
            Step::default()
        );
    }

    #[test]
    fn a_lease_past_its_safety_margin_is_held_and_not_served() {
        let manager = leases(DispatchMode::On, &[]);
        give_all_to_rust(&manager);
        let now = Instant::now();
        // Granted with 2.5 s left: inside the safety margin from the start.
        let closing = manager.lease_from_grant(&key(BASE), 4, 2_500, now).unwrap();
        manager.settle(&key(BASE), 0, Ok(Some(closing)), now);
        hold(&manager, ELSEWHERE, 2, now);

        assert_eq!(manager.held_epoch(&key(BASE)), Some(4));
        assert_eq!(manager.current_lease(&key(BASE)), None);
        assert_eq!(served(&manager), [key(ELSEWHERE)]);
    }

    #[test]
    fn a_lease_is_served_only_while_its_partition_is_rusts() {
        let manager = leases(DispatchMode::On, &[]);
        let now = Instant::now();
        hold(&manager, BASE, 4, now);
        hold(&manager, ELSEWHERE, 2, now);

        // Held, and nothing gives either partition to this dispatcher.
        assert!(manager.snapshot_leases().is_empty());
        assert_eq!(manager.current_lease(&key(BASE)), None);

        manager.store_owner_rows(vec![rust_for(Some(BASE))], now, 0);
        assert_eq!(served(&manager), [key(BASE)]);
        assert!(manager.current_lease(&key(BASE)).is_some());
        assert_eq!(manager.current_lease(&key(ELSEWHERE)), None);

        // Taken back: not served from that read on, before the lease loop has released it.
        manager.store_owner_rows(vec![worker_for(Some(BASE)), rust_for(None)], now, 0);
        assert_eq!(served(&manager), [key(ELSEWHERE)]);
        assert_eq!(manager.current_lease(&key(BASE)), None);
    }

    #[test]
    fn demote_drops_only_the_epoch_it_names() {
        let manager = leases(DispatchMode::On, &[]);
        give_all_to_rust(&manager);
        let now = Instant::now();
        hold(&manager, BASE, 5, now);

        // An older epoch's claim reports its loss late: the newer lease is not clobbered.
        manager.demote(&key(BASE), 4, "claim_group_epoch_lost");
        assert_eq!(manager.held_epoch(&key(BASE)), Some(5));
        assert_eq!(manager.lock_state().retired_epoch(&key(BASE)), 0);
        // Nor does a newer one that was never held, or another partition's.
        manager.demote(&key(BASE), 6, "claim_group_epoch_lost");
        manager.demote(&key(ELSEWHERE), 5, "claim_group_epoch_lost");
        assert_eq!(manager.held_epoch(&key(BASE)), Some(5));
        assert_eq!(served(&manager), [key(BASE)]);

        manager.demote(&key(BASE), 5, "claim_group_epoch_lost");
        assert_eq!(manager.held_epoch(&key(BASE)), None);
        assert!(manager.snapshot_leases().is_empty());
        assert_eq!(manager.lock_state().retired_epoch(&key(BASE)), 5);
        // Again: nothing left to drop.
        manager.demote(&key(BASE), 5, "claim_group_epoch_lost");
        assert_eq!(manager.lock_state().retired_epoch(&key(BASE)), 5);
    }

    #[test]
    fn an_epoch_given_up_is_never_served_again() {
        let manager = leases(DispatchMode::On, &[]);
        give_all_to_rust(&manager);
        let now = Instant::now();
        hold(&manager, BASE, 5, now);

        // A renewal is in flight when a claim finds the epoch lost. Its grant arrives afterwards.
        manager.demote(&key(BASE), 5, "claim_group_epoch_lost");
        let late = grant(&manager, BASE, 5, now);
        assert_eq!(
            manager.settle(&key(BASE), 5, Ok(Some(late)), now),
            Step {
                event: None,
                evict_below: None,
                release_epoch: Some(5),
            }
        );
        assert_eq!(manager.held_epoch(&key(BASE)), None);
        assert!(manager.snapshot_leases().is_empty());

        // The grant was expired, so the next acquisition is the next epoch: that one is served.
        let next = hold(&manager, BASE, 6, now);
        assert_eq!(next.evict_below, Some(6));
        assert_eq!(manager.held_epoch(&key(BASE)), Some(6));
        assert_eq!(served(&manager), [key(BASE)]);
    }

    #[test]
    fn an_epoch_below_the_one_held_is_refused_and_the_lease_dropped() {
        let manager = leases(DispatchMode::On, &[]);
        give_all_to_rust(&manager);
        let now = Instant::now();
        hold(&manager, BASE, 5, now);

        // Only a table whose row was removed can answer so. Nothing of it is trusted.
        let regressed = grant(&manager, BASE, 1, now);
        assert_eq!(
            manager.settle(&key(BASE), 5, Ok(Some(regressed)), now),
            Step {
                event: Some(LeaseEvent::Demoted {
                    partition: key(BASE),
                    old_epoch: 5,
                    reason: "epoch_regressed",
                }),
                evict_below: Some(6),
                release_epoch: Some(1),
            }
        );
        assert_eq!(manager.held_epoch(&key(BASE)), None);
        assert_eq!(manager.lock_state().retired_epoch(&key(BASE)), 5);
    }

    #[test]
    fn draining_stops_serving_every_lease_and_retires_each_epoch() {
        let manager = leases(DispatchMode::On, &[]);
        give_all_to_rust(&manager);
        let now = Instant::now();
        hold(&manager, BASE, 5, now);
        hold(&manager, ELSEWHERE, 2, now);

        let drained = manager.lock_state().drain_held();
        assert_eq!(drained, [(key(ELSEWHERE), 2), (key(BASE), 5)]);
        assert!(manager.snapshot_leases().is_empty());
        assert_eq!(manager.lock_state().retired_epoch(&key(BASE)), 5);
        assert_eq!(manager.lock_state().retired_epoch(&key(ELSEWHERE)), 2);
        let again = manager.lock_state().drain_held();
        assert!(again.is_empty());
    }

    #[test]
    fn the_candidates_are_the_configured_or_the_discovered_and_always_the_held() {
        let now = Instant::now();
        let discovered = [key(ELSEWHERE)];

        let found = leases(DispatchMode::On, &[]);
        assert_eq!(found.candidates(&discovered), [key(ELSEWHERE)]);
        hold(&found, BASE, 1, now);
        assert_eq!(found.candidates(&discovered), [key(ELSEWHERE), key(BASE)]);
        // No mail due any more: the lease held is still tended.
        assert_eq!(found.candidates(&[]), [key(BASE)]);

        let configured = leases(DispatchMode::On, &[SHARD, SHARD, BASE]);
        assert_eq!(configured.candidates(&discovered), [key(BASE), key(SHARD)]);
        assert!(configured.is_explicit(&key(BASE)));
        assert!(configured.is_explicit(&key(SHARD)));
        assert!(!configured.is_explicit(&key(ELSEWHERE)));
    }

    #[tokio::test]
    async fn shadow_mode_refuses_every_lease_statement_before_it_is_sent() {
        let manager = leases(DispatchMode::Shadow, &[BASE]);
        give_all_to_rust(&manager);
        let db = unreached();
        assert_eq!(
            manager.acquire_or_renew(&db, &key(BASE), 0).await,
            Err(LeaseError::ShadowMode)
        );
        assert_eq!(
            manager.acquire_or_renew(&db, &key(BASE), 3).await,
            Err(LeaseError::ShadowMode)
        );
        assert_eq!(
            manager.release_partition(&db, &key(BASE), 3).await,
            Err(LeaseError::ShadowMode)
        );
        assert_eq!(manager.release_all(&db).await, 0);
        assert!(manager.snapshot_leases().is_empty());
        assert_eq!(manager.current_lease(&key(BASE)), None);
    }

    #[tokio::test]
    async fn shadow_mode_lists_its_configured_partitions_and_holds_no_lease() {
        let manager = leases(DispatchMode::Shadow, &[SHARD, BASE]);
        give_all_to_rust(&manager);
        let db = unreached();
        let (_external, external) = watch::channel(());
        let (stop, local) = watch::channel(false);
        let mut shutdown = ShutdownSignal::new(external, local);

        tokio::join!(manager.run_shadow(&db, &mut shutdown), async {
            tokio::task::yield_now().await;
            stop.send_replace(true);
        });

        let shared = |raw: &str| DiscoveredPartition {
            partition: key(raw),
            kind: PartitionKind::Shared,
            max_send_rate: None,
        };
        assert_eq!(
            manager.snapshot_shadow_partitions(),
            [shared(BASE), shared(SHARD)]
        );
        assert!(manager.snapshot_leases().is_empty());
        assert!(manager.lock_state().held.is_empty());
    }

    #[test]
    fn a_discovered_partition_is_a_canonical_key_of_a_known_kind() {
        assert_eq!(
            parse_discovered("123456789012", "us-east-1", "shared", Some(14.0)),
            Some(DiscoveredPartition {
                partition: key(BASE),
                kind: PartitionKind::Shared,
                max_send_rate: Some(14.0),
            })
        );
        assert_eq!(
            parse_discovered("123456789012", "us-east-1", "byo", None).map(|found| found.kind),
            Some(PartitionKind::Byo)
        );
        for rate in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(
                parse_discovered("123456789012", "us-east-1", "shared", Some(rate))
                    .map(|found| found.max_send_rate),
                Some(None),
                "{rate}"
            );
        }
        for (account_id, region, kind) in [
            ("123456789012", "us-east-1", "Shared"),
            ("123456789012", "us-east-1", ""),
            ("12345678901", "us-east-1", "shared"),
            ("", "us-east-1", "shared"),
            ("123456789012", "US-EAST-1", "shared"),
            ("123456789012", "us-east-1:0/4", "shared"),
        ] {
            assert_eq!(
                parse_discovered(account_id, region, kind, None),
                None,
                "{account_id} {region} {kind}"
            );
        }
    }

    #[test]
    fn discovered_partitions_are_one_each_in_key_order() {
        let found =
            |raw: &str, kind: PartitionKind, max_send_rate: Option<f64>| DiscoveredPartition {
                partition: key(raw),
                kind,
                max_send_rate,
            };
        let merged = merge_discovered([
            found(BASE, PartitionKind::Shared, None),
            found(ELSEWHERE, PartitionKind::Shared, Some(14.0)),
            found(BASE, PartitionKind::Shared, Some(50.0)),
            found(ELSEWHERE, PartitionKind::Byo, Some(1.0)),
        ]);
        assert_eq!(
            merged,
            [
                found(ELSEWHERE, PartitionKind::Byo, Some(14.0)),
                found(BASE, PartitionKind::Shared, Some(50.0)),
            ]
        );
        assert!(merge_discovered(Vec::new()).is_empty());
    }

    #[test]
    fn the_statements_are_registered_under_the_workers_prefix() {
        let all = statements();
        let names: Vec<_> = all.iter().map(|statement| statement.name).collect();
        assert_eq!(
            names,
            [
                "disp_r9_lease_layout_lock",
                "disp_r9_lease_layout_conflict",
                "disp_r9_lease_acquire",
                "disp_r9_lease_release",
                "disp_r9_lease_owner_overrides",
                "disp_r9_lease_discover",
            ]
        );
        for statement in all {
            assert!(statement.name.starts_with("disp_r9_lease_"));
            let last = statement.params.len();
            for n in 1..=last {
                assert!(
                    statement.sql.contains(&format!("${n}")),
                    "{} ${n}",
                    statement.name
                );
            }
            assert!(
                !statement.sql.contains(&format!("${}", last + 1)),
                "{}",
                statement.name
            );
        }
        assert_eq!(LEASE_LAYOUT_LOCK.params.len(), 1);
        assert_eq!(LEASE_LAYOUT_CONFLICT.params.len(), 3);
        assert_eq!(LEASE_ACQUIRE.params.len(), 5);
        assert_eq!(LEASE_RELEASE.params.len(), 4);
        assert!(LEASE_LAYOUT_LOCK.sql.contains("pg_advisory_xact_lock("));
        assert!(LEASE_LAYOUT_CONFLICT.sql.contains("clock_timestamp()"));
        assert!(!LEASE_LAYOUT_CONFLICT.sql.contains("now()"));
        assert!(!LEASE_LAYOUT_CONFLICT.sql.contains("INSERT"));
        assert_eq!(
            escape_like("123456789012:us-east-1"),
            "123456789012:us-east-1"
        );
        assert_eq!(escape_like(r"a%b_c\d"), r"a\%b\_c\\d");
    }

    #[test]
    fn the_statements_keep_the_epoch_monotonic_on_postgres_own_clock() {
        // Every time a lease is measured against is the database's, at the moment it is read.
        for statement in [&LEASE_ACQUIRE, &LEASE_RELEASE] {
            let sql = statement.sql;
            assert!(sql.contains("clock_timestamp()"), "{}", statement.name);
            assert!(!sql.contains("now()"), "{}", statement.name);
            assert!(!sql.contains("DELETE"), "{}", statement.name);
        }
        // The epoch is kept only for the same owner renewing an unexpired lease at the epoch it
        // holds, and is otherwise the next one. It is never written any other way.
        let acquire = LEASE_ACQUIRE.sql;
        assert!(acquire.contains("ELSE dispatch_partition_leases.epoch + 1"));
        assert!(acquire.contains("AND dispatch_partition_leases.epoch = $4"));
        assert!(
            acquire.contains("WHERE dispatch_partition_leases.lease_until <= clock_timestamp()")
        );
        assert_eq!(acquire.matches("epoch + 1").count(), 1);
        // A release expires the lease of exactly this owner and epoch, and leaves the epoch alone.
        let release = LEASE_RELEASE.sql;
        assert!(release.starts_with("UPDATE dispatch_partition_leases\nSET lease_until = clock_timestamp(), updated_at = clock_timestamp()\nWHERE "));
        for fence in [
            "partition_key = $1",
            "owner_host = $2",
            "owner_slot = $3",
            "epoch = $4",
        ] {
            assert!(release.contains(fence), "{fence}");
        }
        assert!(!release.contains("epoch +"));
    }

    #[test]
    fn what_shadow_mode_runs_writes_nothing() {
        for statement in [&LEASE_OWNER_OVERRIDES, &LEASE_DISCOVER] {
            let sql = statement.sql.to_ascii_uppercase();
            assert!(sql.starts_with("SELECT "), "{}", statement.name);
            for write in [
                "INSERT",
                "UPDATE",
                "DELETE",
                "FOR SHARE",
                "NOTIFY",
                "SET_CONFIG",
            ] {
                assert!(!sql.contains(write), "{} {write}", statement.name);
            }
            assert!(statement.params.is_empty(), "{}", statement.name);
        }
        // The owner's rows are this key's alone, and a row's reason is never read.
        let owners = LEASE_OWNER_OVERRIDES.sql;
        assert!(owners.contains(&format!("key = '{OWNER_OVERRIDE_KEY}'")));
        assert!(owners.contains("ended_at IS NULL AND expires_at > now()"));
        assert!(!owners.contains("reason"));
        // Discovery leaves a paused connection and unscreened or leased mail alone.
        let discover = LEASE_DISCOVER.sql;
        assert!(discover.contains("FROM regional_sending_connections c"));
        assert!(discover.contains("c.paused_at IS NULL"));
        assert_eq!(
            discover
                .matches("e.status = 'queued' AND e.screened")
                .count(),
            2
        );
        assert_eq!(
            discover
                .matches("(e.lease_until IS NULL OR e.lease_until < now())")
                .count(),
            2
        );
    }
}
