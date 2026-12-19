//! Bundled `rusqlite` WAL queue store.
//!
//! Performs **zero** Postgres I/O (contributes no entries to `dispatch::statements()`).
//!
//! Architecture:
//! - 1 dedicated OS writer thread (`sqlite-writer`) draining a bounded `mpsc` channel and greedily
//!   group-committing up to `group_commit_max_cmds` (128) commands / `group_commit_max_wait` (2 ms)
//!   inside a single `BEGIN IMMEDIATE ... COMMIT` using `prepare_cached`. Each command of a
//!   multi-command batch runs inside its own savepoint, so one command's failure never rolls back
//!   its neighbours, and every reply is sent only after `COMMIT` succeeded.
//! - 1–4 read-only connections (`SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`, `query_only = ON`)
//!   used strictly for short metrics/status snapshots (`stats()`, `list_open_dlq()`) via
//!   `tokio::task::spawn_blocking` with a 100 ms deadline.
//! - Creation pragmas: `page_size = 4096`, `auto_vacuum = INCREMENTAL`, `journal_mode = WAL`.
//! - Writer pragmas: `synchronous = NORMAL`, `busy_timeout = 5000`, `mmap_size = 268435456`,
//!   `cache_size = -65536`, `temp_store = MEMORY`, `wal_autocheckpoint = 0`,
//!   `journal_size_limit = 268435456`, `foreign_keys = ON`, `trusted_schema = OFF`.
//! - Checkpointing via `rusqlite::Connection::wal_checkpoint_v2`: `PASSIVE` every 1 s when WAL
//!   frames changed; `PRAGMA incremental_vacuum(256)` + `TRUNCATE` when WAL >= 128 MiB or idle 5 s.
//! - Never holds `unsafe` code (`unsafe_code = "forbid"`), never panics outside tests, and never
//!   logs raw row payloads, addresses, or bodies (only numeric SQLite result codes).
//!
//! Pacing contract of [`DispatchStore::dequeue_batch`] (mirrors `api/src/sending/quota.ts`):
//! - The account bucket is `(Account, <partition key>)`, falling back to `(Account, <base key>)`
//!   for a sharded partition. Without a bucket (and without `bypass_bucket`) nothing is released.
//! - `refill_per_sec` is the provider's raw `MaxSendRate`; `rate_factor`, `target_rate`, the shard
//!   count and an active brake are applied here, exactly as `shardRate` does.
//! - `tokens` / `capacity` carry the rate with sub-millisecond precision (one token per recipient,
//!   burst bounded to one second of the rate), while `next_allowed_at_ms`, `tx_allowed_at_ms` and
//!   `mkt_allowed_at_ms` are not-before gates that throttle and outage handling move forward.
//!
//! Do not change the frozen `pub(crate)` types or function signatures below without updating
//! their callers.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rusqlite::wal::CheckpointMode;
use rusqlite::{
    CachedStatement, Connection, OpenFlags, OptionalExtension, Row, ToSql, TransactionBehavior,
    params,
};
use tokio::sync::oneshot;

use crate::config::{DispatchConfig, DispatchSlot};
use crate::dispatch::{PartitionKey, SCHEMA_VERSION, ShardSpec};

pub(crate) const DEFAULT_WRITER_QUEUE_CAP: usize = 4_096;
pub(crate) const DEFAULT_GROUP_COMMIT_MAX_CMDS: usize = 128;
pub(crate) const DEFAULT_GROUP_COMMIT_MAX_WAIT: Duration = Duration::from_millis(2);
pub(crate) const DEFAULT_MMAP_SIZE_BYTES: i64 = 268_435_456;
pub(crate) const DEFAULT_WRITER_CACHE_KIB: i64 = -65_536;
pub(crate) const DEFAULT_READER_CACHE_KIB: i64 = -16_384;
pub(crate) const DEFAULT_JOURNAL_SIZE_LIMIT_BYTES: i64 = 268_435_456;
pub(crate) const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;
pub(crate) const DEFAULT_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(1);
pub(crate) const DEFAULT_CHECKPOINT_WAL_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const DEFAULT_IDLE_TRUNCATE_AFTER: Duration = Duration::from_secs(5);
pub(crate) const DEFAULT_INCREMENTAL_VACUUM_PAGES: i64 = 256;
pub(crate) const DEFAULT_READ_DEADLINE: Duration = Duration::from_millis(100);
pub(crate) const INLINE_SNAPSHOT_BYTES: usize = 65_536;
pub(crate) const SYNC_KEY_SCHEMA_VERSION: &str = "schema_version";

/// `RECENT_TX_MS` in `api/src/sending/quota.ts`: how long marketing keeps a reserve free after a
/// transactional send.
const RECENT_TX_MS: i64 = 2_000;
/// An account-level sending pause holds every dequeue this long (`dispatcher.ts`).
const ACCOUNT_PAUSE_MS: i64 = 300_000;
/// Retry hint when no usable quota sample exists or the daily allowance is spent.
const QUOTA_RETRY_MS: i64 = 1_000;
/// Retry hint while a single post-outage probe is still in flight.
const PROBE_RETRY_MS: i64 = 250;
/// After an outage window ends, one email at a time probes the provider for at most this long
/// (`OUTAGE_MAX_MS`); it ends earlier once `outage_streak` returns to zero.
const PROBE_MAX_MS: i64 = 300_000;
/// Burst a bucket holds when its `capacity` is unset: this many seconds of the rate.
const DEFAULT_BURST_SECS: f64 = 0.25;
/// A bucket never holds more than this many seconds of the rate, whatever its `capacity`.
const MAX_BURST_SECS: f64 = 1.0;
const TOKEN_EPSILON: f64 = 1e-9;
/// Resolved `dlq` rows are kept this long for inspection, then pruned.
const DLQ_RESOLVED_RETENTION_MS: i64 = 86_400_000;
/// A `TRUNCATE` checkpoint waits at most this long for readers before trying again later.
const TRUNCATE_BUSY_TIMEOUT: Duration = Duration::from_millis(100);
const MIN_CHECKPOINT_INTERVAL: Duration = Duration::from_millis(10);
/// How long the writer sleeps when nothing is queued and no checkpoint is due.
const IDLE_WAIT: Duration = Duration::from_secs(60);
const MAX_TIMER: Duration = Duration::from_secs(86_400);
const FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(5);
const STATEMENT_CACHE_CAPACITY: usize = 96;
/// A row whose text column holds a value this version does not know.
const CORRUPT: StoreError = StoreError::Sqlite { code: None };

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoreConfig {
    pub(crate) db_path: PathBuf,
    pub(crate) read_conns: usize,
    pub(crate) writer_queue_cap: usize,
    pub(crate) group_commit_max_cmds: usize,
    pub(crate) group_commit_max_wait: Duration,
    pub(crate) mmap_size_bytes: i64,
    pub(crate) writer_cache_kib: i64,
    pub(crate) reader_cache_kib: i64,
    pub(crate) journal_size_limit_bytes: i64,
    pub(crate) checkpoint_interval: Duration,
    pub(crate) checkpoint_wal_bytes: u64,
    pub(crate) idle_truncate_after: Duration,
    pub(crate) incremental_vacuum_pages: i64,
}

impl StoreConfig {
    #[must_use]
    pub(crate) fn from_dispatch(config: &DispatchConfig) -> Self {
        Self {
            db_path: config.db_path.clone(),
            read_conns: config.read_conns,
            writer_queue_cap: DEFAULT_WRITER_QUEUE_CAP,
            group_commit_max_cmds: DEFAULT_GROUP_COMMIT_MAX_CMDS,
            group_commit_max_wait: DEFAULT_GROUP_COMMIT_MAX_WAIT,
            mmap_size_bytes: DEFAULT_MMAP_SIZE_BYTES,
            writer_cache_kib: DEFAULT_WRITER_CACHE_KIB,
            reader_cache_kib: DEFAULT_READER_CACHE_KIB,
            journal_size_limit_bytes: DEFAULT_JOURNAL_SIZE_LIMIT_BYTES,
            checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
            checkpoint_wal_bytes: DEFAULT_CHECKPOINT_WAL_BYTES,
            idle_truncate_after: DEFAULT_IDLE_TRUNCATE_AFTER,
            incremental_vacuum_pages: DEFAULT_INCREMENTAL_VACUUM_PAGES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QueueState {
    Ready,
    Leased,
    Deferred,
    Recording,
}

impl QueueState {
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Leased => "leased",
            Self::Deferred => "deferred",
            Self::Recording => "recording",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EmailKind {
    Transactional,
    Marketing,
}

impl EmailKind {
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Transactional => "transactional",
            Self::Marketing => "marketing",
        }
    }
}

/// Row stored in SQLite `dispatch_queue`.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct QueueRow {
    pub(crate) email_id: String,
    pub(crate) workspace_id: String,
    pub(crate) partition_key: String,
    pub(crate) region: String,
    pub(crate) account_id: Option<String>,
    pub(crate) actor_key_id: String,
    pub(crate) sender_id: Option<String>,
    pub(crate) from_address: String,
    pub(crate) from_domain: String,
    pub(crate) kind: EmailKind,
    pub(crate) is_bulk: bool,
    /// `0` = unheld transactional, `1` = bulk/marketing/campaign.
    pub(crate) priority: u8,
    pub(crate) campaign_id: Option<String>,
    pub(crate) review_id: Option<String>,
    pub(crate) review_ordinal: Option<i64>,
    pub(crate) recipient_count: u32,
    pub(crate) simulated: bool,
    pub(crate) dispatch_version: i32,
    pub(crate) rate_retries: u32,
    pub(crate) snapshot_json: Vec<u8>,
    pub(crate) snapshot_truncated: bool,
    pub(crate) available_at_ms: i64,
    pub(crate) created_at_ms: i64,
    pub(crate) pg_lease_until_ms: i64,
    pub(crate) pg_epoch: i64,
    pub(crate) state: QueueState,
    pub(crate) local_attempts: u32,
    pub(crate) enqueued_at_ms: i64,
    pub(crate) updated_at_ms: i64,
}

impl fmt::Debug for QueueRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueRow")
            .field("email_id", &self.email_id)
            .field("workspace_id", &self.workspace_id)
            .field("partition_key", &self.partition_key)
            .field("kind", &self.kind)
            .field("priority", &self.priority)
            .field("dispatch_version", &self.dispatch_version)
            .field("pg_epoch", &self.pg_epoch)
            .field("state", &self.state)
            .field("snapshot_bytes", &self.snapshot_json.len())
            .field("snapshot_truncated", &self.snapshot_truncated)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum TokenBucketScope {
    Account,
    Workspace,
    WsDomain,
    SponsorGrowth,
}

impl TokenBucketScope {
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Workspace => "workspace",
            Self::WsDomain => "ws_domain",
            Self::SponsorGrowth => "sponsor_growth",
        }
    }
}

/// Row stored in SQLite `token_buckets` (mirrors `GateState` in `api/src/sending/quota.ts`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct TokenBucket {
    pub(crate) scope_kind: TokenBucketScope,
    pub(crate) scope_key: String,
    pub(crate) capacity: f64,
    pub(crate) tokens: f64,
    pub(crate) refill_per_sec: f64,
    pub(crate) last_refill_ms: i64,
    pub(crate) max_24h: Option<f64>,
    pub(crate) sent_24h: Option<f64>,
    pub(crate) customer_sent_24h: Option<f64>,
    pub(crate) sent_since_refresh: i64,
    pub(crate) quota_checked_at_ms: Option<i64>,
    pub(crate) refresh_after_ms: Option<i64>,
    pub(crate) next_allowed_at_ms: i64,
    pub(crate) tx_allowed_at_ms: i64,
    pub(crate) mkt_allowed_at_ms: i64,
    pub(crate) recent_tx_until_ms: i64,
    pub(crate) brake_until_ms: i64,
    pub(crate) mkt_brake_until_ms: i64,
    pub(crate) outage_until_ms: i64,
    pub(crate) outage_streak: i64,
    pub(crate) storage_until_ms: i64,
    pub(crate) storage_streak: i64,
    pub(crate) daily_blocked_until_ms: i64,
    pub(crate) account_pause_at_ms: Option<i64>,
    pub(crate) bulk_refused_until_ms: i64,
    pub(crate) owner_cursor: Option<String>,
    pub(crate) generation: i64,
    pub(crate) updated_at_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeasePhase {
    LocalLeased,
    PgClaiming,
    SesInflight,
    PgRecording,
}

impl LeasePhase {
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::LocalLeased => "local_leased",
            Self::PgClaiming => "pg_claiming",
            Self::SesInflight => "ses_inflight",
            Self::PgRecording => "pg_recording",
        }
    }
}

/// Row stored in SQLite `leases` (tracks per-email execution phase & crash-safe `outcome_json`).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LeaseRow {
    pub(crate) lease_id: String,
    pub(crate) email_id: String,
    pub(crate) workspace_id: String,
    pub(crate) partition_key: String,
    pub(crate) worker_id: String,
    pub(crate) host_id: String,
    pub(crate) slot: DispatchSlot,
    pub(crate) pg_epoch: i64,
    pub(crate) dispatch_version: i32,
    pub(crate) phase: LeasePhase,
    pub(crate) outcome_json: Option<Vec<u8>>,
    pub(crate) provider_id: Option<String>,
    pub(crate) acquired_at_ms: i64,
    pub(crate) expires_at_ms: i64,
    pub(crate) heartbeat_at_ms: i64,
}

impl fmt::Debug for LeaseRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseRow")
            .field("lease_id", &self.lease_id)
            .field("email_id", &self.email_id)
            .field("partition_key", &self.partition_key)
            .field("pg_epoch", &self.pg_epoch)
            .field("dispatch_version", &self.dispatch_version)
            .field("phase", &self.phase)
            .field("has_outcome", &self.outcome_json.is_some())
            .field("provider_id", &self.provider_id)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DlqReason {
    PgRecordFailed,
    PayloadCorrupt,
    SesAcceptanceUnknownUnflushed,
    MaxLocalRetries,
    VersionMismatch,
    EpochLostPostSend,
}

impl DlqReason {
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::PgRecordFailed => "pg_record_failed",
            Self::PayloadCorrupt => "payload_corrupt",
            Self::SesAcceptanceUnknownUnflushed => "ses_acceptance_unknown_unflushed",
            Self::MaxLocalRetries => "max_local_retries",
            Self::VersionMismatch => "version_mismatch",
            Self::EpochLostPostSend => "epoch_lost_post_send",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NewDlqEntry {
    pub(crate) email_id: String,
    pub(crate) workspace_id: String,
    pub(crate) partition_key: String,
    pub(crate) dispatch_version: i32,
    pub(crate) reason: DlqReason,
    pub(crate) outcome_json: Option<Vec<u8>>,
    pub(crate) provider_id: Option<String>,
    pub(crate) error_code: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DlqRow {
    pub(crate) id: i64,
    pub(crate) email_id: String,
    pub(crate) workspace_id: String,
    pub(crate) partition_key: String,
    pub(crate) dispatch_version: i32,
    pub(crate) reason: DlqReason,
    pub(crate) outcome_json: Option<Vec<u8>>,
    pub(crate) provider_id: Option<String>,
    pub(crate) error_code: Option<String>,
    pub(crate) attempts: u32,
    pub(crate) first_seen_at_ms: i64,
    pub(crate) last_seen_at_ms: i64,
    pub(crate) resolved_at_ms: Option<i64>,
}

impl fmt::Debug for DlqRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DlqRow")
            .field("id", &self.id)
            .field("email_id", &self.email_id)
            .field("reason", &self.reason)
            .field("attempts", &self.attempts)
            .field("error_code", &self.error_code)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DequeueRequest {
    pub(crate) partition_key: String,
    pub(crate) limit: usize,
    pub(crate) max_recipients: usize,
    pub(crate) now_ms: i64,
    pub(crate) worker_id: String,
    pub(crate) host_id: String,
    pub(crate) slot: DispatchSlot,
    pub(crate) pg_epoch: i64,
    pub(crate) lease_ttl_ms: i64,
    pub(crate) rate_factor: f64,
    pub(crate) target_rate: Option<u32>,
    pub(crate) tx_reserve_percent: f64,
    pub(crate) daily_headroom_percent: f64,
    pub(crate) shard: Option<ShardSpec>,
    /// When `true`, skips `token_buckets` pacing gate checks (used only if caller paces externally
    /// or in tests; production dequeue passes `false`).
    pub(crate) bypass_bucket: bool,
}

/// `next_ready_at_ms` is the earliest time a later dequeue can release more when this one was held
/// back by pacing, a hold or rows that are not due yet; `None` when nothing limited it.
#[derive(Clone, Debug, Default)]
pub(crate) struct DequeueBatch {
    pub(crate) rows: Vec<(QueueRow, LeaseRow)>,
    pub(crate) next_ready_at_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CheckpointReport {
    pub(crate) mode: &'static str,
    pub(crate) log_frames: i32,
    pub(crate) checkpointed_frames: i32,
    pub(crate) wal_bytes: u64,
    pub(crate) vacuumed: bool,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StoreStats {
    pub(crate) ready_count: u64,
    pub(crate) leased_count: u64,
    pub(crate) deferred_count: u64,
    pub(crate) recording_count: u64,
    pub(crate) open_dlq_count: u64,
    pub(crate) active_leases_count: u64,
    pub(crate) wal_bytes: u64,
    pub(crate) writer_queue_depth: usize,
    pub(crate) schema_version: u32,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RecoveryReport {
    pub(crate) stale_evicted: usize,
    pub(crate) pending_pg_check: Vec<LeaseRow>,
    pub(crate) inflight_abandoned: Vec<LeaseRow>,
    pub(crate) pending_recording: Vec<LeaseRow>,
    pub(crate) open_dlq: Vec<DlqRow>,
}

/// Redacted SQLite store error (never embeds SQLite error text that might echo row values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreError {
    #[allow(dead_code)]
    Unimplemented,
    InvalidPath,
    SchemaMismatch {
        found: u32,
        expected: u32,
    },
    Io,
    Sqlite {
        code: Option<i32>,
    },
    Closed,
    Overloaded,
    Timeout,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unimplemented => f.write_str("dispatch sqlite store is not yet implemented"),
            Self::InvalidPath => f.write_str("invalid dispatch sqlite path"),
            Self::SchemaMismatch { found, expected } => {
                write!(
                    f,
                    "sqlite schema mismatch (found {found}, expected {expected})"
                )
            }
            Self::Io => f.write_str("sqlite filesystem error"),
            Self::Sqlite { code } => write!(f, "sqlite error (code={code:?})"),
            Self::Closed => f.write_str("dispatch sqlite store is closed"),
            Self::Overloaded => f.write_str("dispatch sqlite writer queue is full"),
            Self::Timeout => f.write_str("dispatch sqlite read timed out"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        match err {
            rusqlite::Error::SqliteFailure(failure, _) => Self::Sqlite {
                code: Some(failure.extended_code),
            },
            _ => Self::Sqlite { code: None },
        }
    }
}

// ---------------------------------------------------------------------------------------------
// SQL
// ---------------------------------------------------------------------------------------------

const SCHEMA_SQL: &str = r"
BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS dispatch_queue (
  email_id            TEXT    PRIMARY KEY,
  workspace_id        TEXT    NOT NULL,
  partition_key       TEXT    NOT NULL,
  region              TEXT    NOT NULL,
  account_id          TEXT,
  actor_key_id        TEXT    NOT NULL,
  sender_id           TEXT,
  from_address        TEXT    NOT NULL,
  from_domain         TEXT    NOT NULL,
  kind                TEXT    NOT NULL CHECK (kind IN ('transactional', 'marketing')),
  is_bulk             INTEGER NOT NULL DEFAULT 0 CHECK (is_bulk IN (0, 1)),
  priority            INTEGER NOT NULL CHECK (priority IN (0, 1)),
  campaign_id         TEXT,
  review_id           TEXT,
  review_ordinal      INTEGER,
  recipient_count     INTEGER NOT NULL CHECK (recipient_count >= 1),
  simulated           INTEGER NOT NULL CHECK (simulated IN (0, 1)),
  dispatch_version    INTEGER NOT NULL,
  rate_retries        INTEGER NOT NULL DEFAULT 0,
  snapshot_json       BLOB    NOT NULL,
  snapshot_truncated  INTEGER NOT NULL DEFAULT 0 CHECK (snapshot_truncated IN (0, 1)),
  available_at_ms     INTEGER NOT NULL,
  created_at_ms       INTEGER NOT NULL,
  pg_lease_until_ms   INTEGER NOT NULL,
  pg_epoch            INTEGER NOT NULL,
  state               TEXT    NOT NULL CHECK (state IN ('ready', 'leased', 'deferred', 'recording')),
  local_attempts      INTEGER NOT NULL DEFAULT 0,
  enqueued_at_ms      INTEGER NOT NULL,
  updated_at_ms       INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_dq_pop
  ON dispatch_queue (partition_key, state, priority, available_at_ms, created_at_ms, email_id);

CREATE INDEX IF NOT EXISTS idx_dq_owner
  ON dispatch_queue (partition_key, state, priority, workspace_id, available_at_ms, created_at_ms, email_id);

CREATE INDEX IF NOT EXISTS idx_dq_review
  ON dispatch_queue (partition_key, state, review_id, review_ordinal)
  WHERE review_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_dq_lease_exp
  ON dispatch_queue (pg_lease_until_ms)
  WHERE state IN ('ready', 'deferred');

CREATE TABLE IF NOT EXISTS token_buckets (
  scope_kind             TEXT    NOT NULL CHECK (scope_kind IN ('account', 'workspace', 'ws_domain', 'sponsor_growth')),
  scope_key              TEXT    NOT NULL,
  capacity               REAL    NOT NULL,
  tokens                 REAL    NOT NULL,
  refill_per_sec         REAL    NOT NULL,
  last_refill_ms         INTEGER NOT NULL,
  max_24h                REAL,
  sent_24h               REAL,
  customer_sent_24h      REAL,
  sent_since_refresh     INTEGER NOT NULL DEFAULT 0,
  quota_checked_at_ms    INTEGER,
  refresh_after_ms       INTEGER,
  next_allowed_at_ms     INTEGER NOT NULL DEFAULT 0,
  tx_allowed_at_ms       INTEGER NOT NULL DEFAULT 0,
  mkt_allowed_at_ms      INTEGER NOT NULL DEFAULT 0,
  recent_tx_until_ms     INTEGER NOT NULL DEFAULT 0,
  brake_until_ms         INTEGER NOT NULL DEFAULT 0,
  mkt_brake_until_ms     INTEGER NOT NULL DEFAULT 0,
  outage_until_ms        INTEGER NOT NULL DEFAULT 0,
  outage_streak          INTEGER NOT NULL DEFAULT 0,
  storage_until_ms       INTEGER NOT NULL DEFAULT 0,
  storage_streak         INTEGER NOT NULL DEFAULT 0,
  daily_blocked_until_ms INTEGER NOT NULL DEFAULT 0,
  account_pause_at_ms    INTEGER,
  bulk_refused_until_ms  INTEGER NOT NULL DEFAULT 0,
  owner_cursor           TEXT,
  generation             INTEGER NOT NULL DEFAULT 0,
  updated_at_ms          INTEGER NOT NULL,
  PRIMARY KEY (scope_kind, scope_key)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS leases (
  lease_id         TEXT    PRIMARY KEY,
  email_id         TEXT    NOT NULL UNIQUE,
  workspace_id     TEXT    NOT NULL,
  partition_key    TEXT    NOT NULL,
  worker_id        TEXT    NOT NULL,
  host_id          TEXT    NOT NULL,
  slot             TEXT    NOT NULL,
  pg_epoch         INTEGER NOT NULL,
  dispatch_version INTEGER NOT NULL,
  phase            TEXT    NOT NULL CHECK (phase IN ('local_leased', 'pg_claiming', 'ses_inflight', 'pg_recording')),
  outcome_json     BLOB,
  provider_id      TEXT,
  acquired_at_ms   INTEGER NOT NULL,
  expires_at_ms    INTEGER NOT NULL,
  heartbeat_at_ms  INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_leases_phase_exp ON leases (phase, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_leases_partition ON leases (partition_key, pg_epoch);

CREATE TABLE IF NOT EXISTS dlq (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  email_id          TEXT    NOT NULL,
  workspace_id      TEXT    NOT NULL,
  partition_key     TEXT    NOT NULL,
  dispatch_version  INTEGER NOT NULL,
  reason            TEXT    NOT NULL CHECK (reason IN (
                      'pg_record_failed',
                      'payload_corrupt',
                      'ses_acceptance_unknown_unflushed',
                      'max_local_retries',
                      'version_mismatch',
                      'epoch_lost_post_send'
                    )),
  outcome_json      BLOB,
  provider_id       TEXT,
  error_code        TEXT,
  attempts          INTEGER NOT NULL DEFAULT 1,
  first_seen_at_ms  INTEGER NOT NULL,
  last_seen_at_ms   INTEGER NOT NULL,
  resolved_at_ms    INTEGER
);

CREATE INDEX IF NOT EXISTS idx_dlq_open ON dlq (resolved_at_ms, last_seen_at_ms) WHERE resolved_at_ms IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_dlq_dedupe
  ON dlq (email_id, dispatch_version, reason) WHERE resolved_at_ms IS NULL;

CREATE TABLE IF NOT EXISTS sync_state (
  key        TEXT    PRIMARY KEY,
  value_text TEXT    NOT NULL,
  updated_ms INTEGER NOT NULL
) WITHOUT ROWID;

COMMIT;
";

macro_rules! queue_columns {
    () => {
        "email_id, workspace_id, partition_key, region, account_id, actor_key_id, sender_id, \
         from_address, from_domain, kind, is_bulk, priority, campaign_id, review_id, \
         review_ordinal, recipient_count, simulated, dispatch_version, rate_retries, \
         snapshot_json, snapshot_truncated, available_at_ms, created_at_ms, pg_lease_until_ms, \
         pg_epoch, state, local_attempts, enqueued_at_ms, updated_at_ms"
    };
}

macro_rules! lease_columns {
    () => {
        "lease_id, email_id, workspace_id, partition_key, worker_id, host_id, slot, pg_epoch, \
         dispatch_version, phase, outcome_json, provider_id, acquired_at_ms, expires_at_ms, \
         heartbeat_at_ms"
    };
}

macro_rules! dlq_columns {
    () => {
        "id, email_id, workspace_id, partition_key, dispatch_version, reason, outcome_json, \
         provider_id, error_code, attempts, first_seen_at_ms, last_seen_at_ms, resolved_at_ms"
    };
}

macro_rules! bucket_columns {
    () => {
        "scope_kind, scope_key, capacity, tokens, refill_per_sec, last_refill_ms, max_24h, \
         sent_24h, customer_sent_24h, sent_since_refresh, quota_checked_at_ms, refresh_after_ms, \
         next_allowed_at_ms, tx_allowed_at_ms, mkt_allowed_at_ms, recent_tx_until_ms, \
         brake_until_ms, mkt_brake_until_ms, outage_until_ms, outage_streak, storage_until_ms, \
         storage_streak, daily_blocked_until_ms, account_pause_at_ms, bulk_refused_until_ms, \
         owner_cursor, generation, updated_at_ms"
    };
}

/// A staged row replaces the local copy only while that copy is still unleased and the new one
/// carries a newer attempt version, partition epoch or Postgres staging lease.
const ENQUEUE_SQL: &str = concat!(
    "INSERT INTO dispatch_queue (",
    queue_columns!(),
    ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, \
     ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29) \
     ON CONFLICT (email_id) DO UPDATE SET \
       workspace_id = excluded.workspace_id, partition_key = excluded.partition_key, \
       region = excluded.region, account_id = excluded.account_id, \
       actor_key_id = excluded.actor_key_id, sender_id = excluded.sender_id, \
       from_address = excluded.from_address, from_domain = excluded.from_domain, \
       kind = excluded.kind, is_bulk = excluded.is_bulk, priority = excluded.priority, \
       campaign_id = excluded.campaign_id, review_id = excluded.review_id, \
       review_ordinal = excluded.review_ordinal, recipient_count = excluded.recipient_count, \
       simulated = excluded.simulated, dispatch_version = excluded.dispatch_version, \
       rate_retries = excluded.rate_retries, snapshot_json = excluded.snapshot_json, \
       snapshot_truncated = excluded.snapshot_truncated, \
       available_at_ms = excluded.available_at_ms, created_at_ms = excluded.created_at_ms, \
       pg_lease_until_ms = excluded.pg_lease_until_ms, pg_epoch = excluded.pg_epoch, \
       state = excluded.state, updated_at_ms = excluded.updated_at_ms \
     WHERE dispatch_queue.state IN ('ready', 'deferred') \
       AND (excluded.dispatch_version > dispatch_queue.dispatch_version \
         OR excluded.pg_epoch > dispatch_queue.pg_epoch \
         OR excluded.pg_lease_until_ms > dispatch_queue.pg_lease_until_ms)"
);

/// The next owner's oldest due row after `?4`, in `idx_dq_owner` order (no sort, one seek).
const SEEK_SQL: &str = concat!(
    "SELECT ",
    queue_columns!(),
    " FROM dispatch_queue INDEXED BY idx_dq_owner \
     WHERE partition_key = ?1 AND state = ?2 AND priority = ?3 AND workspace_id > ?4 \
       AND available_at_ms <= ?5 AND pg_lease_until_ms > ?5 AND pg_epoch = ?6 \
     ORDER BY workspace_id, available_at_ms, created_at_ms, email_id LIMIT 1"
);

const HAS_DEFERRED_SQL: &str = "SELECT EXISTS (SELECT 1 FROM dispatch_queue \
     WHERE partition_key = ?1 AND state = 'deferred')";

const PENDING_DUE_SQL: &str = "SELECT EXISTS (SELECT 1 FROM dispatch_queue \
     WHERE partition_key = ?1 AND state IN ('ready', 'deferred') AND priority IN (0, 1) \
       AND available_at_ms <= ?2 AND pg_lease_until_ms > ?2 AND pg_epoch = ?3)";

const NEXT_AVAILABLE_SQL: &str = "SELECT min(available_at_ms) FROM dispatch_queue \
     WHERE partition_key = ?1 AND state IN ('ready', 'deferred') AND priority IN (0, 1) \
       AND available_at_ms > ?2 AND pg_lease_until_ms > ?2 AND pg_epoch = ?3";

const PARTITION_HAS_LEASES_SQL: &str =
    "SELECT EXISTS (SELECT 1 FROM leases WHERE partition_key = ?1)";

const ANY_LEASES_SQL: &str = "SELECT EXISTS (SELECT 1 FROM leases)";

const READY_DEPTH_SQL: &str =
    "SELECT count(*) FROM dispatch_queue WHERE partition_key = ?1 AND state = 'ready'";

const LEASE_FLIP_SQL: &str = "UPDATE dispatch_queue \
     SET state = 'leased', local_attempts = local_attempts + 1, updated_at_ms = ?2 \
     WHERE email_id = ?1 AND state IN ('ready', 'deferred')";

const LEASE_INSERT_SQL: &str = "INSERT OR REPLACE INTO leases (lease_id, email_id, workspace_id, \
     partition_key, worker_id, host_id, slot, pg_epoch, dispatch_version, phase, outcome_json, \
     provider_id, acquired_at_ms, expires_at_ms, heartbeat_at_ms) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'local_leased', NULL, NULL, ?10, ?11, ?10)";

/// Phases only move forward: a late caller never returns an attempted email to an earlier phase.
const SET_PHASE_SQL: &str = "UPDATE leases SET phase = ?2, heartbeat_at_ms = ?3 \
     WHERE lease_id = ?1 \
       AND CASE phase WHEN 'local_leased' THEN 0 WHEN 'pg_claiming' THEN 1 \
                      WHEN 'ses_inflight' THEN 2 ELSE 3 END <= ?4 \
     RETURNING email_id";

const STAGE_OUTCOME_SQL: &str = "UPDATE leases \
     SET phase = 'pg_recording', outcome_json = ?2, provider_id = coalesce(?3, provider_id), \
         heartbeat_at_ms = ?4 \
     WHERE lease_id = ?1 RETURNING email_id";

const MARK_RECORDING_SQL: &str = "UPDATE dispatch_queue \
     SET state = 'recording', updated_at_ms = ?2 WHERE email_id = ?1 AND state = 'leased'";

const HEARTBEAT_SQL: &str = "UPDATE leases \
     SET expires_at_ms = max(expires_at_ms, ?2), heartbeat_at_ms = ?3 WHERE lease_id = ?1";

const DELETE_LEASE_SQL: &str = "DELETE FROM leases WHERE email_id = ?1";

const DELETE_QUEUE_SQL: &str = "DELETE FROM dispatch_queue WHERE email_id = ?1";

const REQUEUE_LEASE_SQL: &str =
    "DELETE FROM leases WHERE email_id = ?1 AND phase IN ('local_leased', 'pg_claiming')";

const REQUEUE_QUEUE_SQL: &str = "UPDATE dispatch_queue \
     SET state = CASE WHEN ?2 > ?3 THEN 'deferred' ELSE 'ready' END, \
         available_at_ms = ?2, updated_at_ms = ?3 \
     WHERE email_id = ?1 AND state = 'leased'";

/// An outcome already staged on the lease is carried over when the caller passes none.
const DLQ_UPSERT_SQL: &str = "INSERT INTO dlq (email_id, workspace_id, partition_key, \
     dispatch_version, reason, outcome_json, provider_id, error_code, attempts, \
     first_seen_at_ms, last_seen_at_ms, resolved_at_ms) \
     VALUES (?1, ?2, ?3, ?4, ?5, \
       coalesce(?6, (SELECT l.outcome_json FROM leases l WHERE l.email_id = ?1)), \
       coalesce(?7, (SELECT l.provider_id FROM leases l WHERE l.email_id = ?1)), \
       ?8, 1, ?9, ?9, NULL) \
     ON CONFLICT (email_id, dispatch_version, reason) WHERE resolved_at_ms IS NULL DO UPDATE SET \
       attempts = dlq.attempts + 1, \
       last_seen_at_ms = excluded.last_seen_at_ms, \
       outcome_json = coalesce(excluded.outcome_json, dlq.outcome_json), \
       provider_id = coalesce(excluded.provider_id, dlq.provider_id), \
       error_code = excluded.error_code";

const DLQ_OPEN_SQL: &str = concat!(
    "SELECT ",
    dlq_columns!(),
    " FROM dlq WHERE resolved_at_ms IS NULL ORDER BY last_seen_at_ms ASC, id ASC LIMIT ?1"
);

const DLQ_ATTEMPT_SQL: &str = "UPDATE dlq \
     SET attempts = attempts + 1, last_seen_at_ms = ?2, error_code = ?3 \
     WHERE id = ?1 AND resolved_at_ms IS NULL";

const DLQ_RESOLVE_SQL: &str =
    "UPDATE dlq SET resolved_at_ms = ?2 WHERE id = ?1 AND resolved_at_ms IS NULL";

const DLQ_PRUNE_SQL: &str =
    "DELETE FROM dlq WHERE resolved_at_ms IS NOT NULL AND resolved_at_ms < ?1";

const BUCKET_SELECT_SQL: &str = concat!(
    "SELECT ",
    bucket_columns!(),
    " FROM token_buckets WHERE scope_kind = ?1 AND scope_key = ?2"
);

const BUCKET_WRITE_SQL: &str = concat!(
    "INSERT OR REPLACE INTO token_buckets (",
    bucket_columns!(),
    ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, \
     ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)"
);

const BUCKET_AFTER_DEQUEUE_SQL: &str = "UPDATE token_buckets \
     SET tokens = ?3, last_refill_ms = ?4, \
         recent_tx_until_ms = max(recent_tx_until_ms, ?5), \
         sent_since_refresh = sent_since_refresh + ?6, owner_cursor = ?7, \
         generation = generation + 1, updated_at_ms = ?4 \
     WHERE scope_kind = ?1 AND scope_key = ?2";

const EVICT_EPOCH_SQL: &str = "DELETE FROM dispatch_queue \
     WHERE partition_key = ?1 AND state IN ('ready', 'deferred') AND pg_epoch < ?2";

const EVICT_EXPIRED_SQL: &str =
    "DELETE FROM dispatch_queue WHERE state IN ('ready', 'deferred') AND pg_lease_until_ms <= ?1";

/// A wave that stopped before its provider call, and whose Postgres staging lease has run out as
/// well, gives its rows back: Postgres hands them out again and its attempt fence decides.
const REAP_QUEUE_SQL: &str = "DELETE FROM dispatch_queue \
     WHERE state = 'leased' AND pg_lease_until_ms <= ?1 \
       AND email_id IN (SELECT email_id FROM leases \
                        WHERE phase IN ('local_leased', 'pg_claiming') AND expires_at_ms <= ?1)";

const REAP_LEASES_SQL: &str = "DELETE FROM leases \
     WHERE phase IN ('local_leased', 'pg_claiming') AND expires_at_ms <= ?1 \
       AND NOT EXISTS (SELECT 1 FROM dispatch_queue q WHERE q.email_id = leases.email_id)";

const ORPHANED_QUEUE_SQL: &str = "DELETE FROM dispatch_queue \
     WHERE state IN ('leased', 'recording') \
       AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.email_id = dispatch_queue.email_id)";

const LEASES_ALL_SQL: &str = concat!(
    "SELECT ",
    lease_columns!(),
    " FROM leases ORDER BY acquired_at_ms, lease_id"
);

const SYNC_GET_SQL: &str = "SELECT value_text FROM sync_state WHERE key = ?1";

const SYNC_SET_SQL: &str = "INSERT INTO sync_state (key, value_text, updated_ms) \
     VALUES (?1, ?2, ?3) \
     ON CONFLICT (key) DO UPDATE SET value_text = excluded.value_text, \
       updated_ms = excluded.updated_ms";

const STATS_STATES_SQL: &str = "SELECT state, count(*) FROM dispatch_queue GROUP BY state";

const STATS_DLQ_SQL: &str = "SELECT count(*) FROM dlq WHERE resolved_at_ms IS NULL";

const STATS_LEASES_SQL: &str = "SELECT count(*) FROM leases";

const SAVEPOINT_SQL: &str = "SAVEPOINT nm_cmd";
const SAVEPOINT_RELEASE_SQL: &str = "RELEASE nm_cmd";
const SAVEPOINT_ROLLBACK_SQL: &str = "ROLLBACK TO nm_cmd";
// ---------------------------------------------------------------------------------------------
// Row decoding
// ---------------------------------------------------------------------------------------------

fn queue_state_from(text: &str) -> Option<QueueState> {
    [
        QueueState::Ready,
        QueueState::Leased,
        QueueState::Deferred,
        QueueState::Recording,
    ]
    .into_iter()
    .find(|state| state.as_str() == text)
}

fn email_kind_from(text: &str) -> Option<EmailKind> {
    [EmailKind::Transactional, EmailKind::Marketing]
        .into_iter()
        .find(|kind| kind.as_str() == text)
}

fn lease_phase_from(text: &str) -> Option<LeasePhase> {
    [
        LeasePhase::LocalLeased,
        LeasePhase::PgClaiming,
        LeasePhase::SesInflight,
        LeasePhase::PgRecording,
    ]
    .into_iter()
    .find(|phase| phase.as_str() == text)
}

fn lease_phase_rank(phase: LeasePhase) -> i64 {
    match phase {
        LeasePhase::LocalLeased => 0,
        LeasePhase::PgClaiming => 1,
        LeasePhase::SesInflight => 2,
        LeasePhase::PgRecording => 3,
    }
}

fn dlq_reason_from(text: &str) -> Option<DlqReason> {
    [
        DlqReason::PgRecordFailed,
        DlqReason::PayloadCorrupt,
        DlqReason::SesAcceptanceUnknownUnflushed,
        DlqReason::MaxLocalRetries,
        DlqReason::VersionMismatch,
        DlqReason::EpochLostPostSend,
    ]
    .into_iter()
    .find(|reason| reason.as_str() == text)
}

fn bucket_scope_from(text: &str) -> Option<TokenBucketScope> {
    [
        TokenBucketScope::Account,
        TokenBucketScope::Workspace,
        TokenBucketScope::WsDomain,
        TokenBucketScope::SponsorGrowth,
    ]
    .into_iter()
    .find(|scope| scope.as_str() == text)
}

fn slot_from(text: &str) -> DispatchSlot {
    if text == DispatchSlot::Green.as_str() {
        DispatchSlot::Green
    } else {
        DispatchSlot::Blue
    }
}

fn count_from(value: i64) -> u32 {
    u32::try_from(value.max(0)).unwrap_or(u32::MAX)
}

fn to_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn queue_row_from(row: &Row<'_>) -> Result<QueueRow, StoreError> {
    let kind: String = row.get(9)?;
    let state: String = row.get(25)?;
    Ok(QueueRow {
        email_id: row.get(0)?,
        workspace_id: row.get(1)?,
        partition_key: row.get(2)?,
        region: row.get(3)?,
        account_id: row.get(4)?,
        actor_key_id: row.get(5)?,
        sender_id: row.get(6)?,
        from_address: row.get(7)?,
        from_domain: row.get(8)?,
        kind: email_kind_from(&kind).ok_or(CORRUPT)?,
        is_bulk: row.get(10)?,
        priority: row.get(11)?,
        campaign_id: row.get(12)?,
        review_id: row.get(13)?,
        review_ordinal: row.get(14)?,
        recipient_count: count_from(row.get(15)?),
        simulated: row.get(16)?,
        dispatch_version: row.get(17)?,
        rate_retries: count_from(row.get(18)?),
        snapshot_json: row.get(19)?,
        snapshot_truncated: row.get(20)?,
        available_at_ms: row.get(21)?,
        created_at_ms: row.get(22)?,
        pg_lease_until_ms: row.get(23)?,
        pg_epoch: row.get(24)?,
        state: queue_state_from(&state).ok_or(CORRUPT)?,
        local_attempts: count_from(row.get(26)?),
        enqueued_at_ms: row.get(27)?,
        updated_at_ms: row.get(28)?,
    })
}

fn lease_row_from(row: &Row<'_>) -> Result<LeaseRow, StoreError> {
    let slot: String = row.get(6)?;
    let phase: String = row.get(9)?;
    Ok(LeaseRow {
        lease_id: row.get(0)?,
        email_id: row.get(1)?,
        workspace_id: row.get(2)?,
        partition_key: row.get(3)?,
        worker_id: row.get(4)?,
        host_id: row.get(5)?,
        slot: slot_from(&slot),
        pg_epoch: row.get(7)?,
        dispatch_version: row.get(8)?,
        phase: lease_phase_from(&phase).ok_or(CORRUPT)?,
        outcome_json: row.get(10)?,
        provider_id: row.get(11)?,
        acquired_at_ms: row.get(12)?,
        expires_at_ms: row.get(13)?,
        heartbeat_at_ms: row.get(14)?,
    })
}

fn dlq_row_from(row: &Row<'_>) -> Result<DlqRow, StoreError> {
    let reason: String = row.get(5)?;
    Ok(DlqRow {
        id: row.get(0)?,
        email_id: row.get(1)?,
        workspace_id: row.get(2)?,
        partition_key: row.get(3)?,
        dispatch_version: row.get(4)?,
        reason: dlq_reason_from(&reason).ok_or(CORRUPT)?,
        outcome_json: row.get(6)?,
        provider_id: row.get(7)?,
        error_code: row.get(8)?,
        attempts: count_from(row.get(9)?),
        first_seen_at_ms: row.get(10)?,
        last_seen_at_ms: row.get(11)?,
        resolved_at_ms: row.get(12)?,
    })
}

fn bucket_from(row: &Row<'_>) -> Result<TokenBucket, StoreError> {
    let scope: String = row.get(0)?;
    Ok(TokenBucket {
        scope_kind: bucket_scope_from(&scope).ok_or(CORRUPT)?,
        scope_key: row.get(1)?,
        capacity: row.get(2)?,
        tokens: row.get(3)?,
        refill_per_sec: row.get(4)?,
        last_refill_ms: row.get(5)?,
        max_24h: row.get(6)?,
        sent_24h: row.get(7)?,
        customer_sent_24h: row.get(8)?,
        sent_since_refresh: row.get(9)?,
        quota_checked_at_ms: row.get(10)?,
        refresh_after_ms: row.get(11)?,
        next_allowed_at_ms: row.get(12)?,
        tx_allowed_at_ms: row.get(13)?,
        mkt_allowed_at_ms: row.get(14)?,
        recent_tx_until_ms: row.get(15)?,
        brake_until_ms: row.get(16)?,
        mkt_brake_until_ms: row.get(17)?,
        outage_until_ms: row.get(18)?,
        outage_streak: row.get(19)?,
        storage_until_ms: row.get(20)?,
        storage_streak: row.get(21)?,
        daily_blocked_until_ms: row.get(22)?,
        account_pause_at_ms: row.get(23)?,
        bulk_refused_until_ms: row.get(24)?,
        owner_cursor: row.get(25)?,
        generation: row.get(26)?,
        updated_at_ms: row.get(27)?,
    })
}

fn query_exists(conn: &Connection, sql: &str, args: &[&dyn ToSql]) -> Result<bool, StoreError> {
    let mut stmt = conn.prepare_cached(sql)?;
    let found: bool = stmt.query_row(args, |row| row.get(0))?;
    Ok(found)
}

fn query_count(conn: &Connection, sql: &str, args: &[&dyn ToSql]) -> Result<u64, StoreError> {
    let mut stmt = conn.prepare_cached(sql)?;
    let count: i64 = stmt.query_row(args, |row| row.get(0))?;
    Ok(u64::try_from(count).unwrap_or(0))
}

// ---------------------------------------------------------------------------------------------
// Token buckets
// ---------------------------------------------------------------------------------------------

fn finite_or_zero(value: f64) -> f64 {
    if value.is_finite() { value } else { 0.0 }
}

/// SQLite stores a NaN as NULL, which the `NOT NULL` columns would refuse.
fn sanitized(mut bucket: TokenBucket) -> TokenBucket {
    bucket.capacity = finite_or_zero(bucket.capacity);
    bucket.tokens = finite_or_zero(bucket.tokens);
    bucket.refill_per_sec = finite_or_zero(bucket.refill_per_sec);
    bucket.max_24h = bucket.max_24h.filter(|value| value.is_finite());
    bucket.sent_24h = bucket.sent_24h.filter(|value| value.is_finite());
    bucket.customer_sent_24h = bucket.customer_sent_24h.filter(|value| value.is_finite());
    bucket
}

/// Folds a caller's bucket into the stored one so a read-modify-write that raced a dequeue (or
/// another caller) can never make the store pace faster than it already decided to:
/// - pacing gates, brakes and the outage window only move forward, and `tokens` only down;
/// - a quota sample older than the stored one (or none at all) keeps the stored sample, and the
///   sends counted since a sample survive a rewrite of that same sample (`observeQuota`);
/// - `owner_cursor` and `generation` belong to the store.
///
/// Streaks, the storage hold, the daily block and the account pause are the caller's to set and
/// clear, so the last writer wins there.
fn merge_bucket(existing: &TokenBucket, incoming: TokenBucket) -> TokenBucket {
    let mut merged = incoming;
    let stale_sample = match (existing.quota_checked_at_ms, merged.quota_checked_at_ms) {
        (Some(stored), Some(offered)) => offered < stored,
        (Some(_), None) => true,
        (None, _) => false,
    };
    if stale_sample {
        merged.capacity = existing.capacity;
        merged.refill_per_sec = existing.refill_per_sec;
        merged.max_24h = existing.max_24h;
        merged.sent_24h = existing.sent_24h;
        merged.customer_sent_24h = existing.customer_sent_24h;
        merged.quota_checked_at_ms = existing.quota_checked_at_ms;
        merged.sent_since_refresh = existing.sent_since_refresh;
    } else if existing.quota_checked_at_ms == merged.quota_checked_at_ms {
        merged.sent_since_refresh = merged.sent_since_refresh.max(existing.sent_since_refresh);
    }
    merged.tokens = merged.tokens.min(existing.tokens);
    merged.last_refill_ms = merged.last_refill_ms.max(existing.last_refill_ms);
    merged.next_allowed_at_ms = merged.next_allowed_at_ms.max(existing.next_allowed_at_ms);
    merged.tx_allowed_at_ms = merged.tx_allowed_at_ms.max(existing.tx_allowed_at_ms);
    merged.mkt_allowed_at_ms = merged.mkt_allowed_at_ms.max(existing.mkt_allowed_at_ms);
    merged.recent_tx_until_ms = merged.recent_tx_until_ms.max(existing.recent_tx_until_ms);
    merged.brake_until_ms = merged.brake_until_ms.max(existing.brake_until_ms);
    merged.mkt_brake_until_ms = merged.mkt_brake_until_ms.max(existing.mkt_brake_until_ms);
    merged.outage_until_ms = merged.outage_until_ms.max(existing.outage_until_ms);
    merged.bulk_refused_until_ms = merged
        .bulk_refused_until_ms
        .max(existing.bulk_refused_until_ms);
    merged.owner_cursor.clone_from(&existing.owner_cursor);
    merged.generation = existing.generation.saturating_add(1);
    merged.updated_at_ms = merged.updated_at_ms.max(existing.updated_at_ms);
    merged
}

fn load_bucket(
    conn: &Connection,
    scope: TokenBucketScope,
    key: &str,
) -> Result<Option<TokenBucket>, StoreError> {
    let mut stmt = conn.prepare_cached(BUCKET_SELECT_SQL)?;
    let mut rows = stmt.query(params![scope.as_str(), key])?;
    match rows.next()? {
        Some(row) => Ok(Some(bucket_from(row)?)),
        None => Ok(None),
    }
}

/// The account bucket pacing `partition_key`: its own, else the unsharded account's.
fn load_partition_bucket(
    conn: &Connection,
    partition_key: &str,
) -> Result<Option<TokenBucket>, StoreError> {
    if let Some(bucket) = load_bucket(conn, TokenBucketScope::Account, partition_key)? {
        return Ok(Some(bucket));
    }
    match PartitionKey::parse(partition_key) {
        Some(key) if key.base_key() != partition_key => {
            load_bucket(conn, TokenBucketScope::Account, key.base_key())
        }
        _ => Ok(None),
    }
}

fn write_bucket(conn: &Connection, bucket: &TokenBucket) -> Result<(), StoreError> {
    conn.prepare_cached(BUCKET_WRITE_SQL)?.execute(params![
        bucket.scope_kind.as_str(),
        bucket.scope_key,
        bucket.capacity,
        bucket.tokens,
        bucket.refill_per_sec,
        bucket.last_refill_ms,
        bucket.max_24h,
        bucket.sent_24h,
        bucket.customer_sent_24h,
        bucket.sent_since_refresh,
        bucket.quota_checked_at_ms,
        bucket.refresh_after_ms,
        bucket.next_allowed_at_ms,
        bucket.tx_allowed_at_ms,
        bucket.mkt_allowed_at_ms,
        bucket.recent_tx_until_ms,
        bucket.brake_until_ms,
        bucket.mkt_brake_until_ms,
        bucket.outage_until_ms,
        bucket.outage_streak,
        bucket.storage_until_ms,
        bucket.storage_streak,
        bucket.daily_blocked_until_ms,
        bucket.account_pause_at_ms,
        bucket.bulk_refused_until_ms,
        bucket.owner_cursor,
        bucket.generation,
        bucket.updated_at_ms,
    ])?;
    Ok(())
}

fn op_upsert_bucket(conn: &Connection, bucket: TokenBucket) -> Result<(), StoreError> {
    let incoming = sanitized(bucket);
    let merged = match load_bucket(conn, incoming.scope_kind, &incoming.scope_key)? {
        Some(existing) => merge_bucket(&existing, incoming),
        None => incoming,
    };
    write_bucket(conn, &merged)
}

// ---------------------------------------------------------------------------------------------
// Pacing
// ---------------------------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct AttachmentProbe {
    #[serde(default)]
    attachments: Option<Vec<serde::de::IgnoredAny>>,
}

/// A snapshot that cannot be read is held with the mail that needs object storage.
fn has_attachments(snapshot_json: &[u8]) -> bool {
    serde_json::from_slice::<AttachmentProbe>(snapshot_json)
        .map(|probe| probe.attachments.is_some_and(|list| !list.is_empty()))
        .unwrap_or(true)
}

/// What the account's sample still affords today: every stream, then marketing (which leaves the
/// daily headroom free and takes this shard's share), both net of what went since the sample.
fn daily_allowance(bucket: &TokenBucket, req: &DequeueRequest) -> (f64, f64) {
    let Some(max) = bucket.max_24h.filter(|max| max.is_finite() && *max >= 0.0) else {
        return (f64::INFINITY, f64::INFINITY);
    };
    let sent = bucket
        .sent_24h
        .filter(|sent| sent.is_finite())
        .unwrap_or(0.0);
    let since = bucket.sent_since_refresh.max(0) as f64;
    let headroom = if req.daily_headroom_percent.is_finite() {
        req.daily_headroom_percent.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let reserve = (max * headroom / 100.0).ceil();
    let remaining = (max - sent - reserve).max(0.0).floor();
    let (index, count) = req.shard.map_or((0.0, 1.0), |shard| {
        (f64::from(shard.index), f64::from(shard.count.max(1)))
    });
    let extra = if index < remaining % count { 1.0 } else { 0.0 };
    let share = (remaining / count).floor() + extra;
    (max - sent - since, share - since)
}

/// One dequeue's view of the account bucket (`shardRate`, `marketingShardRate`, `reserve` and
/// `dailyRemaining` in `api/src/sending/quota.ts`, with the evenly spaced slots held as tokens).
struct Pacer {
    now_ms: i64,
    /// Recipients per second for transactional mail and for unbraked marketing.
    rate: f64,
    tokens: f64,
    /// Tokens one marketing recipient costs: above 1 while marketing is braked to its share.
    mkt_cost: f64,
    /// Tokens marketing leaves untouched while transactional mail was sent recently.
    mkt_floor: f64,
    tx_closed: bool,
    mkt_closed: bool,
    tx_retry_ms: i64,
    mkt_retry_ms: i64,
    tx_left: f64,
    mkt_left: f64,
    quota_retry_ms: i64,
    storage_until_ms: i64,
    retry_at_ms: Option<i64>,
    taken_recipients: i64,
    took_transactional: bool,
}

impl Pacer {
    /// `Err(until)` when the whole account is held: an outage window, an account pause, a daily
    /// denial, no usable rate, or a spent daily limit.
    fn open(bucket: &TokenBucket, req: &DequeueRequest) -> Result<Self, i64> {
        let now = req.now_ms;
        let mut hold = bucket.outage_until_ms.max(bucket.daily_blocked_until_ms);
        if let Some(paused_at) = bucket.account_pause_at_ms {
            hold = hold.max(paused_at.saturating_add(ACCOUNT_PAUSE_MS));
        }
        if hold > now {
            return Err(hold);
        }
        let raw = bucket.refill_per_sec;
        if !raw.is_finite() || raw <= 0.0 {
            return Err(now.saturating_add(QUOTA_RETRY_MS));
        }
        let quota_retry_ms = bucket
            .refresh_after_ms
            .filter(|at| *at > now)
            .unwrap_or_else(|| now.saturating_add(QUOTA_RETRY_MS));
        let (tx_left, mkt_left) = daily_allowance(bucket, req);
        if tx_left <= 0.0 {
            return Err(quota_retry_ms);
        }

        let braked = bucket.brake_until_ms > now;
        let mkt_braked = braked || bucket.mkt_brake_until_ms > now;
        let factor = if req.rate_factor.is_finite() && req.rate_factor > 0.0 {
            req.rate_factor
        } else {
            1.0
        };
        let target = match req.target_rate {
            _ if braked => raw,
            Some(target) if target > 0 => f64::from(target),
            _ => raw * factor,
        };
        let shards = req.shard.map_or(1.0, |shard| f64::from(shard.count.max(1)));
        let split = |value: f64| {
            if shards > 1.0 {
                (value / shards).max(0.01)
            } else {
                value
            }
        };
        let rate = split(target);
        let reserve = if req.tx_reserve_percent.is_finite() {
            (req.tx_reserve_percent / 100.0).clamp(0.0, 0.9)
        } else {
            0.15
        };
        let mkt_rate = if mkt_braked {
            split(raw * (1.0 - reserve)).max(0.01)
        } else {
            rate
        };
        let mkt_cost = if rate > mkt_rate {
            rate / mkt_rate
        } else {
            1.0
        };

        let capacity = if bucket.capacity.is_finite() && bucket.capacity >= 1.0 {
            bucket.capacity.min((rate * MAX_BURST_SECS).max(1.0))
        } else {
            (rate * DEFAULT_BURST_SECS).max(1.0)
        };
        let tx_gate =
            bucket
                .tx_allowed_at_ms
                .max(if braked { bucket.next_allowed_at_ms } else { 0 });
        let mkt_gate = bucket.next_allowed_at_ms.max(bucket.mkt_allowed_at_ms);
        // Time spent behind a throttle's gate earns nothing: the account resumes at its pace
        // instead of with a burst.
        let accrual_from = bucket.last_refill_ms.max(tx_gate.min(now));
        let elapsed_ms = now.saturating_sub(accrual_from).max(0) as f64;
        let tokens = (finite_or_zero(bucket.tokens) + elapsed_ms * rate / 1000.0).min(capacity);
        let mkt_floor = if bucket.recent_tx_until_ms > now {
            (capacity * reserve).min(capacity - 1.0).max(0.0)
        } else {
            0.0
        };

        Ok(Self {
            now_ms: now,
            rate,
            tokens,
            mkt_cost,
            mkt_floor,
            tx_closed: tx_gate > now,
            mkt_closed: mkt_gate > now,
            tx_retry_ms: tx_gate,
            mkt_retry_ms: mkt_gate,
            tx_left,
            mkt_left,
            quota_retry_ms,
            storage_until_ms: bucket.storage_until_ms,
            retry_at_ms: None,
            taken_recipients: 0,
            took_transactional: false,
        })
    }

    fn note_retry(&mut self, at_ms: i64) {
        self.retry_at_ms = Some(self.retry_at_ms.map_or(at_ms, |known| known.min(at_ms)));
    }

    /// Reserves the row's recipients, or says why not by noting when to look again.
    fn admit(&mut self, row: &QueueRow) -> bool {
        let marketing = row.kind == EmailKind::Marketing;
        let closed = if marketing {
            self.mkt_closed
        } else {
            self.tx_closed
        };
        if closed {
            let at_ms = if marketing {
                self.mkt_retry_ms
            } else {
                self.tx_retry_ms
            };
            self.note_retry(at_ms);
            return false;
        }
        if self.storage_until_ms > self.now_ms && has_attachments(&row.snapshot_json) {
            self.note_retry(self.storage_until_ms);
            return false;
        }
        let count = row.recipient_count.max(1);
        let recipients = f64::from(count);
        if recipients > self.tx_left || (marketing && recipients > self.mkt_left) {
            self.note_retry(self.quota_retry_ms);
            return false;
        }
        let need = if marketing { 1.0 + self.mkt_floor } else { 1.0 };
        if self.tokens + TOKEN_EPSILON < need {
            let wait_ms = ((need - self.tokens) * 1000.0 / self.rate).ceil().max(1.0);
            let at_ms = self.now_ms.saturating_add(wait_ms as i64);
            // Marketing never needs fewer tokens than transactional mail does.
            if !self.mkt_closed {
                self.mkt_closed = true;
                self.mkt_retry_ms = at_ms;
            }
            if !marketing {
                self.tx_closed = true;
                self.tx_retry_ms = at_ms;
            }
            self.note_retry(at_ms);
            return false;
        }
        self.tokens -= if marketing {
            recipients * self.mkt_cost
        } else {
            recipients
        };
        self.tx_left -= recipients;
        self.mkt_left -= recipients;
        self.taken_recipients = self.taken_recipients.saturating_add(i64::from(count));
        if !marketing {
            self.took_transactional = true;
        }
        true
    }
}

// ---------------------------------------------------------------------------------------------
// Queue operations (run on the writer thread, inside its transaction)
// ---------------------------------------------------------------------------------------------

/// Round-robin positions kept in memory per partition: (transactional, marketing without bucket).
type Cursors = HashMap<String, (String, String)>;

struct WriteCtx<'a> {
    conn: &'a Connection,
    cursors: &'a mut Cursors,
}

fn op_enqueue(conn: &Connection, rows: &[QueueRow], now_ms: i64) -> Result<usize, StoreError> {
    let mut stmt = conn.prepare_cached(ENQUEUE_SQL)?;
    let mut changed = 0;
    for row in rows {
        let state = if row.available_at_ms > now_ms {
            QueueState::Deferred
        } else {
            QueueState::Ready
        };
        changed += stmt.execute(params![
            row.email_id,
            row.workspace_id,
            row.partition_key,
            row.region,
            row.account_id,
            row.actor_key_id,
            row.sender_id,
            row.from_address,
            row.from_domain,
            row.kind.as_str(),
            row.is_bulk,
            row.priority.min(1),
            row.campaign_id,
            row.review_id,
            row.review_ordinal,
            row.recipient_count.max(1),
            row.simulated,
            row.dispatch_version,
            row.rate_retries,
            row.snapshot_json,
            row.snapshot_truncated,
            row.available_at_ms,
            row.created_at_ms,
            row.pg_lease_until_ms,
            row.pg_epoch,
            state.as_str(),
            row.local_attempts,
            now_ms,
            now_ms,
        ])?;
    }
    Ok(changed)
}

fn seek_state(
    stmt: &mut CachedStatement<'_>,
    req: &DequeueRequest,
    state: QueueState,
    priority: u8,
    after: &str,
) -> Result<Option<QueueRow>, StoreError> {
    let mut rows = stmt.query(params![
        req.partition_key,
        state.as_str(),
        priority,
        after,
        req.now_ms,
        req.pg_epoch,
    ])?;
    match rows.next()? {
        Some(row) => Ok(Some(queue_row_from(row)?)),
        None => Ok(None),
    }
}

fn owner_order(row: &QueueRow) -> (&str, i64, i64, &str) {
    (
        row.workspace_id.as_str(),
        row.available_at_ms,
        row.created_at_ms,
        row.email_id.as_str(),
    )
}

/// The oldest due row of the first owner after `after`, whichever unleased state it is in.
fn seek_next(
    conn: &Connection,
    req: &DequeueRequest,
    priority: u8,
    after: &str,
    has_deferred: bool,
) -> Result<Option<QueueRow>, StoreError> {
    let mut stmt = conn.prepare_cached(SEEK_SQL)?;
    let ready = seek_state(&mut stmt, req, QueueState::Ready, priority, after)?;
    if !has_deferred {
        return Ok(ready);
    }
    let deferred = seek_state(&mut stmt, req, QueueState::Deferred, priority, after)?;
    Ok(match (ready, deferred) {
        (Some(ready), Some(deferred)) => {
            if owner_order(&deferred) < owner_order(&ready) {
                Some(deferred)
            } else {
                Some(ready)
            }
        }
        (ready, None) => ready,
        (None, deferred) => deferred,
    })
}

fn lease_row(
    conn: &Connection,
    req: &DequeueRequest,
    mut row: QueueRow,
) -> Result<Option<(QueueRow, LeaseRow)>, StoreError> {
    let flipped = conn
        .prepare_cached(LEASE_FLIP_SQL)?
        .execute(params![row.email_id, req.now_ms])?;
    if flipped != 1 {
        return Ok(None);
    }
    let lease = LeaseRow {
        lease_id: crate::writes::row_id("lse"),
        email_id: row.email_id.clone(),
        workspace_id: row.workspace_id.clone(),
        partition_key: row.partition_key.clone(),
        worker_id: req.worker_id.clone(),
        host_id: req.host_id.clone(),
        slot: req.slot,
        pg_epoch: row.pg_epoch,
        dispatch_version: row.dispatch_version,
        phase: LeasePhase::LocalLeased,
        outcome_json: None,
        provider_id: None,
        acquired_at_ms: req.now_ms,
        expires_at_ms: req.now_ms.saturating_add(req.lease_ttl_ms.max(0)),
        heartbeat_at_ms: req.now_ms,
    };
    conn.prepare_cached(LEASE_INSERT_SQL)?.execute(params![
        lease.lease_id,
        lease.email_id,
        lease.workspace_id,
        lease.partition_key,
        lease.worker_id,
        lease.host_id,
        lease.slot.as_str(),
        lease.pg_epoch,
        lease.dispatch_version,
        lease.acquired_at_ms,
        lease.expires_at_ms,
    ])?;
    row.state = QueueState::Leased;
    row.local_attempts = row.local_attempts.saturating_add(1);
    row.updated_at_ms = req.now_ms;
    Ok(Some((row, lease)))
}

struct Selection<'a> {
    conn: &'a Connection,
    req: &'a DequeueRequest,
    limit: usize,
    has_deferred: bool,
    pacer: Option<Pacer>,
    rows: Vec<(QueueRow, LeaseRow)>,
    recipients: usize,
    stop: bool,
}

impl Selection<'_> {
    /// True once pacing can admit nothing more; says when to look again if mail is waiting.
    fn paced_out(&mut self) -> Result<bool, StoreError> {
        let Some(pacer) = self.pacer.as_mut() else {
            return Ok(false);
        };
        if !pacer.tx_closed || !pacer.mkt_closed {
            return Ok(false);
        }
        if pacer.retry_at_ms.is_none()
            && query_exists(
                self.conn,
                PENDING_DUE_SQL,
                params![self.req.partition_key, self.req.now_ms, self.req.pg_epoch],
            )?
        {
            let at_ms = pacer.tx_retry_ms.min(pacer.mkt_retry_ms);
            pacer.note_retry(at_ms);
        }
        Ok(true)
    }

    /// Takes due rows of one priority, one per workspace in turn, starting after `cursor`.
    fn take_priority(&mut self, priority: u8, cursor: &mut String) -> Result<(), StoreError> {
        let mut excluded: HashSet<String> = HashSet::new();
        let mut pass_from_start = cursor.is_empty();
        let mut took_in_pass = false;
        while self.rows.len() < self.limit && !self.stop {
            if self.paced_out()? {
                break;
            }
            let found = seek_next(self.conn, self.req, priority, cursor, self.has_deferred)?;
            let Some(row) = found else {
                // The owners after the cursor are done: go round again unless a whole round
                // from the first owner released nothing.
                if pass_from_start && !took_in_pass {
                    break;
                }
                cursor.clear();
                pass_from_start = true;
                took_in_pass = false;
                continue;
            };
            cursor.clone_from(&row.workspace_id);
            if excluded.contains(&row.workspace_id) {
                continue;
            }
            let owner = row.workspace_id.clone();
            let recipients = usize::try_from(row.recipient_count.max(1)).unwrap_or(usize::MAX);
            if !self.rows.is_empty()
                && self.recipients.saturating_add(recipients) > self.req.max_recipients
            {
                self.stop = true;
                break;
            }
            if let Some(pacer) = self.pacer.as_mut()
                && !pacer.admit(&row)
            {
                excluded.insert(owner);
                continue;
            }
            match lease_row(self.conn, self.req, row)? {
                Some(pair) => {
                    self.rows.push(pair);
                    self.recipients = self.recipients.saturating_add(recipients);
                    took_in_pass = true;
                }
                None => {
                    excluded.insert(owner);
                }
            }
        }
        Ok(())
    }
}

fn op_dequeue(ctx: &mut WriteCtx<'_>, req: &DequeueRequest) -> Result<DequeueBatch, StoreError> {
    let conn = ctx.conn;
    let now = req.now_ms;
    let mut batch = DequeueBatch::default();
    if req.limit == 0 {
        return Ok(batch);
    }
    let bucket = if req.bypass_bucket {
        None
    } else {
        let Some(bucket) = load_partition_bucket(conn, &req.partition_key)? else {
            // No quota sample yet: nothing leaves unpaced.
            batch.next_ready_at_ms = Some(now.saturating_add(QUOTA_RETRY_MS));
            return Ok(batch);
        };
        Some(bucket)
    };
    let mut limit = req.limit;
    let mut pacer = None;
    if let Some(bucket) = &bucket {
        match Pacer::open(bucket, req) {
            Ok(open) => pacer = Some(open),
            Err(until_ms) => {
                batch.next_ready_at_ms = Some(until_ms);
                return Ok(batch);
            }
        }
        // After the provider stopped answering, one email at a time finds out whether it is back.
        let probing =
            bucket.outage_streak > 0 && now.saturating_sub(bucket.outage_until_ms) < PROBE_MAX_MS;
        if probing {
            if query_exists(conn, PARTITION_HAS_LEASES_SQL, params![req.partition_key])? {
                batch.next_ready_at_ms = Some(now.saturating_add(PROBE_RETRY_MS));
                return Ok(batch);
            }
            limit = 1;
        }
    }

    let has_deferred = query_exists(conn, HAS_DEFERRED_SQL, params![req.partition_key])?;
    let (mut tx_cursor, memory_cursor) = ctx.cursors.remove(&req.partition_key).unwrap_or_default();
    let mut mkt_cursor = match &bucket {
        Some(bucket) => bucket.owner_cursor.clone().unwrap_or_default(),
        None => memory_cursor,
    };
    let mut selection = Selection {
        conn,
        req,
        limit,
        has_deferred,
        pacer,
        rows: Vec::new(),
        recipients: 0,
        stop: false,
    };
    // Transactional mail first, always; marketing takes what the batch and the pace still allow.
    selection.take_priority(0, &mut tx_cursor)?;
    selection.take_priority(1, &mut mkt_cursor)?;
    let Selection { pacer, rows, .. } = selection;

    if let (Some(bucket), Some(pacer)) = (&bucket, &pacer)
        && !rows.is_empty()
    {
        let recent_tx_until_ms = if pacer.took_transactional {
            now.saturating_add(RECENT_TX_MS)
        } else {
            0
        };
        let owner_cursor = (!mkt_cursor.is_empty()).then_some(mkt_cursor.as_str());
        conn.prepare_cached(BUCKET_AFTER_DEQUEUE_SQL)?
            .execute(params![
                bucket.scope_kind.as_str(),
                bucket.scope_key,
                finite_or_zero(pacer.tokens),
                now,
                recent_tx_until_ms,
                pacer.taken_recipients,
                owner_cursor,
            ])?;
    }
    ctx.cursors
        .insert(req.partition_key.clone(), (tx_cursor, mkt_cursor));

    if rows.len() < limit {
        let mut wake = pacer.as_ref().and_then(|pacer| pacer.retry_at_ms);
        let next_due: Option<i64> = conn
            .prepare_cached(NEXT_AVAILABLE_SQL)?
            .query_row(params![req.partition_key, now, req.pg_epoch], |row| {
                row.get(0)
            })?;
        if let Some(at_ms) = next_due {
            wake = Some(wake.map_or(at_ms, |known| known.min(at_ms)));
        }
        batch.next_ready_at_ms = wake;
    }
    batch.rows = rows;
    Ok(batch)
}

fn op_set_lease_phase(
    conn: &Connection,
    lease_ids: &[String],
    phase: LeasePhase,
    now_ms: i64,
) -> Result<usize, StoreError> {
    let mut update = conn.prepare_cached(SET_PHASE_SQL)?;
    let mut recording = conn.prepare_cached(MARK_RECORDING_SQL)?;
    let mut changed = 0;
    for lease_id in lease_ids {
        let email_id: Option<String> = update
            .query_row(
                params![lease_id, phase.as_str(), now_ms, lease_phase_rank(phase)],
                |row| row.get(0),
            )
            .optional()?;
        let Some(email_id) = email_id else {
            continue;
        };
        changed += 1;
        if phase == LeasePhase::PgRecording {
            recording.execute(params![email_id, now_ms])?;
        }
    }
    Ok(changed)
}

fn op_stage_outcome(
    conn: &Connection,
    lease_id: &str,
    outcome_json: &[u8],
    provider_id: Option<&str>,
    now_ms: i64,
) -> Result<(), StoreError> {
    let email_id: Option<String> = conn
        .prepare_cached(STAGE_OUTCOME_SQL)?
        .query_row(
            params![lease_id, outcome_json, provider_id, now_ms],
            |row| row.get(0),
        )
        .optional()?;
    // Without its lease the outcome was not stored: the caller must not count on a replay.
    let email_id = email_id.ok_or(StoreError::Sqlite {
        code: Some(rusqlite::ffi::SQLITE_NOTFOUND),
    })?;
    conn.prepare_cached(MARK_RECORDING_SQL)?
        .execute(params![email_id, now_ms])?;
    Ok(())
}

fn op_complete(conn: &Connection, email_ids: &[String]) -> Result<usize, StoreError> {
    let mut leases = conn.prepare_cached(DELETE_LEASE_SQL)?;
    let mut queue = conn.prepare_cached(DELETE_QUEUE_SQL)?;
    let mut settled = 0;
    for email_id in email_ids {
        let removed = leases.execute(params![email_id])? + queue.execute(params![email_id])?;
        if removed > 0 {
            settled += 1;
        }
    }
    Ok(settled)
}

fn op_requeue(
    conn: &Connection,
    email_ids: &[String],
    available_at_ms: i64,
    now_ms: i64,
) -> Result<usize, StoreError> {
    let mut leases = conn.prepare_cached(REQUEUE_LEASE_SQL)?;
    let mut queue = conn.prepare_cached(REQUEUE_QUEUE_SQL)?;
    let mut requeued = 0;
    for email_id in email_ids {
        // Only a lease that never reached the provider may give its email back.
        if leases.execute(params![email_id])? == 1 {
            requeued += queue.execute(params![email_id, available_at_ms, now_ms])?;
        }
    }
    Ok(requeued)
}

fn op_move_to_dlq(
    conn: &Connection,
    entries: &[NewDlqEntry],
    now_ms: i64,
) -> Result<usize, StoreError> {
    let mut park = conn.prepare_cached(DLQ_UPSERT_SQL)?;
    let mut leases = conn.prepare_cached(DELETE_LEASE_SQL)?;
    let mut queue = conn.prepare_cached(DELETE_QUEUE_SQL)?;
    for entry in entries {
        park.execute(params![
            entry.email_id,
            entry.workspace_id,
            entry.partition_key,
            entry.dispatch_version,
            entry.reason.as_str(),
            entry.outcome_json,
            entry.provider_id,
            entry.error_code,
            now_ms,
        ])?;
        leases.execute(params![entry.email_id])?;
        queue.execute(params![entry.email_id])?;
    }
    Ok(entries.len())
}

fn read_open_dlq(conn: &Connection, limit: usize) -> Result<Vec<DlqRow>, StoreError> {
    let mut stmt = conn.prepare_cached(DLQ_OPEN_SQL)?;
    let mut rows = stmt.query(params![to_i64(limit)])?;
    let mut open = Vec::new();
    while let Some(row) = rows.next()? {
        open.push(dlq_row_from(row)?);
    }
    Ok(open)
}

fn op_resolve_dlq(conn: &Connection, id: i64, now_ms: i64) -> Result<(), StoreError> {
    conn.prepare_cached(DLQ_RESOLVE_SQL)?
        .execute(params![id, now_ms])?;
    conn.prepare_cached(DLQ_PRUNE_SQL)?
        .execute(params![now_ms.saturating_sub(DLQ_RESOLVED_RETENTION_MS)])?;
    Ok(())
}

fn op_evict_expired(conn: &Connection, now_ms: i64) -> Result<usize, StoreError> {
    let unleased = conn
        .prepare_cached(EVICT_EXPIRED_SQL)?
        .execute(params![now_ms])?;
    let abandoned = conn
        .prepare_cached(REAP_QUEUE_SQL)?
        .execute(params![now_ms])?;
    conn.prepare_cached(REAP_LEASES_SQL)?
        .execute(params![now_ms])?;
    Ok(unleased + abandoned)
}

fn op_recover(conn: &Connection, now_ms: i64) -> Result<RecoveryReport, StoreError> {
    let expired = conn
        .prepare_cached(EVICT_EXPIRED_SQL)?
        .execute(params![now_ms])?;
    // A leased or recording row whose lease is gone has nothing left to replay.
    let orphaned = conn.prepare_cached(ORPHANED_QUEUE_SQL)?.execute(())?;
    conn.prepare_cached(DLQ_PRUNE_SQL)?
        .execute(params![now_ms.saturating_sub(DLQ_RESOLVED_RETENTION_MS)])?;

    let mut report = RecoveryReport {
        stale_evicted: expired + orphaned,
        ..RecoveryReport::default()
    };
    let mut stmt = conn.prepare_cached(LEASES_ALL_SQL)?;
    let mut rows = stmt.query(())?;
    while let Some(row) = rows.next()? {
        let lease = lease_row_from(row)?;
        match lease.phase {
            LeasePhase::LocalLeased | LeasePhase::PgClaiming => {
                report.pending_pg_check.push(lease);
            }
            LeasePhase::SesInflight => report.inflight_abandoned.push(lease),
            LeasePhase::PgRecording => report.pending_recording.push(lease),
        }
    }
    report.open_dlq = read_open_dlq(conn, usize::MAX)?;
    Ok(report)
}

fn read_stats(conn: &Connection) -> Result<StoreStats, StoreError> {
    let mut stats = StoreStats::default();
    {
        let mut stmt = conn.prepare_cached(STATS_STATES_SQL)?;
        let mut rows = stmt.query(())?;
        while let Some(row) = rows.next()? {
            let state: String = row.get(0)?;
            let count = u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0);
            match queue_state_from(&state) {
                Some(QueueState::Ready) => stats.ready_count = count,
                Some(QueueState::Leased) => stats.leased_count = count,
                Some(QueueState::Deferred) => stats.deferred_count = count,
                Some(QueueState::Recording) => stats.recording_count = count,
                None => {}
            }
        }
    }
    stats.open_dlq_count = query_count(conn, STATS_DLQ_SQL, params![])?;
    stats.active_leases_count = query_count(conn, STATS_LEASES_SQL, params![])?;
    let version: Option<String> = conn
        .prepare_cached(SYNC_GET_SQL)?
        .query_row(params![SYNC_KEY_SCHEMA_VERSION], |row| row.get(0))
        .optional()?;
    stats.schema_version = version
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0);
    Ok(stats)
}

// ---------------------------------------------------------------------------------------------
// Writer thread
// ---------------------------------------------------------------------------------------------

/// One queued write: runs inside the writer's transaction, answers only after its commit.
trait Job: Send {
    /// Runs the operation and keeps its result; `false` when it failed and must be rolled back.
    fn run(&mut self, ctx: &mut WriteCtx<'_>) -> bool;
    /// Sends the kept result, or `batch_error` when the transaction around it did not commit.
    fn finish(self: Box<Self>, batch_error: Option<StoreError>);
}

struct TypedJob<T, F> {
    op: Option<F>,
    result: Option<Result<T, StoreError>>,
    reply: oneshot::Sender<Result<T, StoreError>>,
}

impl<T, F> Job for TypedJob<T, F>
where
    T: Send + 'static,
    F: FnOnce(&mut WriteCtx<'_>) -> Result<T, StoreError> + Send + 'static,
{
    fn run(&mut self, ctx: &mut WriteCtx<'_>) -> bool {
        let Some(op) = self.op.take() else {
            return false;
        };
        let result = op(ctx);
        let ok = result.is_ok();
        self.result = Some(result);
        ok
    }

    fn finish(self: Box<Self>, batch_error: Option<StoreError>) {
        let job = *self;
        let outcome = match (batch_error, job.result) {
            (Some(err), _) => Err(err),
            (None, Some(result)) => result,
            (None, None) => Err(StoreError::Closed),
        };
        // The caller may have stopped waiting; the write stands either way.
        job.reply.send(outcome).ok();
    }
}

type CloseReply = oneshot::Sender<Result<(), StoreError>>;

enum Control {
    Checkpoint {
        truncate: bool,
        reply: oneshot::Sender<Result<CheckpointReport, StoreError>>,
    },
    Close {
        reply: CloseReply,
    },
}

enum Command {
    Write(Box<dyn Job>),
    Control(Control),
}

#[derive(Default)]
struct WriterCounters {
    commits: AtomicU64,
    max_batch: AtomicUsize,
}

struct WriterSettings {
    wal_path: PathBuf,
    group_commit_max_cmds: usize,
    group_commit_max_wait: Duration,
    checkpoint_interval: Duration,
    checkpoint_wal_bytes: u64,
    idle_truncate_after: Duration,
    incremental_vacuum_pages: i64,
}

fn wal_path_of(db_path: &Path) -> PathBuf {
    let mut raw = db_path.as_os_str().to_os_string();
    raw.push("-wal");
    PathBuf::from(raw)
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |meta| meta.len())
}

fn deadline_after(now: Instant, delay: Duration) -> Instant {
    now.checked_add(delay.min(MAX_TIMER)).unwrap_or(now)
}

fn is_busy(err: StoreError) -> bool {
    match err {
        StoreError::Sqlite { code: Some(code) } => {
            let primary = code & 0xff;
            primary == rusqlite::ffi::SQLITE_BUSY || primary == rusqlite::ffi::SQLITE_LOCKED
        }
        _ => false,
    }
}

fn savepoint(conn: &Connection, sql: &str) -> Result<(), StoreError> {
    conn.prepare_cached(sql)?.execute(())?;
    Ok(())
}

/// Runs every job inside one `BEGIN IMMEDIATE ... COMMIT`. A job that fails is undone alone (its
/// savepoint, or the whole transaction when it is the only job) and reports its own error; `Err`
/// means the transaction itself failed and nothing in it was committed.
fn run_jobs(
    conn: &mut Connection,
    cursors: &mut Cursors,
    jobs: &mut [Box<dyn Job>],
) -> Result<(), StoreError> {
    let single = jobs.len() == 1;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut ctx = WriteCtx { conn: &tx, cursors };
    for job in jobs.iter_mut() {
        if single {
            if !job.run(&mut ctx) {
                tx.rollback()?;
                return Ok(());
            }
        } else {
            savepoint(&tx, SAVEPOINT_SQL)?;
            if !job.run(&mut ctx) {
                savepoint(&tx, SAVEPOINT_ROLLBACK_SQL)?;
            }
            savepoint(&tx, SAVEPOINT_RELEASE_SQL)?;
        }
    }
    tx.commit()?;
    Ok(())
}

struct Writer {
    conn: Connection,
    rx: Receiver<Command>,
    settings: WriterSettings,
    depth: Arc<AtomicUsize>,
    counters: Arc<WriterCounters>,
    cursors: Cursors,
    /// Frames were written since the last checkpoint that reached the end of the WAL.
    wal_dirty: bool,
    /// Something was written since the WAL was last truncated.
    needs_truncate: bool,
    last_checkpoint: Instant,
    truncate_check_at: Instant,
    last_failure_log: Option<Instant>,
}

impl Writer {
    fn run(mut self) {
        loop {
            match self.rx.recv_timeout(self.next_wait()) {
                Ok(command) => {
                    self.depth.fetch_sub(1, Ordering::Relaxed);
                    if let Some(reply) = self.handle(command) {
                        reply.send(self.finalize()).ok();
                        return;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    // Every handle is gone without a close: leave the file checkpointed anyway.
                    self.finalize().ok();
                    return;
                }
            }
            self.maintain();
        }
    }

    fn next_wait(&self) -> Duration {
        let now = Instant::now();
        let mut wait = IDLE_WAIT;
        if self.wal_dirty {
            let due = deadline_after(self.last_checkpoint, self.settings.checkpoint_interval);
            wait = wait.min(due.saturating_duration_since(now));
        }
        if self.needs_truncate {
            wait = wait.min(self.truncate_check_at.saturating_duration_since(now));
        }
        wait
    }

    /// Runs `first` together with whatever else is already queued (greedy group commit), up to
    /// the batch limits. A checkpoint or close request ends the batch and runs after its commit.
    /// Returns the close reply when the writer has to stop.
    fn handle(&mut self, first: Command) -> Option<CloseReply> {
        let mut jobs: Vec<Box<dyn Job>> = Vec::new();
        let mut control = None;
        match first {
            Command::Write(job) => jobs.push(job),
            Command::Control(request) => control = Some(request),
        }
        if control.is_none() {
            let deadline = deadline_after(Instant::now(), self.settings.group_commit_max_wait);
            while jobs.len() < self.settings.group_commit_max_cmds {
                match self.rx.try_recv() {
                    Ok(Command::Write(job)) => {
                        self.depth.fetch_sub(1, Ordering::Relaxed);
                        jobs.push(job);
                    }
                    Ok(Command::Control(request)) => {
                        self.depth.fetch_sub(1, Ordering::Relaxed);
                        control = Some(request);
                        break;
                    }
                    Err(_) => break,
                }
                if Instant::now() >= deadline {
                    break;
                }
            }
        }
        if !jobs.is_empty() {
            self.execute(jobs);
        }
        match control? {
            Control::Checkpoint { truncate, reply } => {
                reply.send(self.checkpoint(truncate)).ok();
                None
            }
            Control::Close { reply } => Some(reply),
        }
    }

    fn execute(&mut self, mut jobs: Vec<Box<dyn Job>>) {
        let size = jobs.len();
        let before = self.conn.total_changes();
        let batch_error = run_jobs(&mut self.conn, &mut self.cursors, &mut jobs).err();
        for job in jobs {
            job.finish(batch_error);
        }
        self.counters.commits.fetch_add(1, Ordering::Relaxed);
        self.counters.max_batch.fetch_max(size, Ordering::Relaxed);
        if let Some(err) = batch_error {
            self.log_failure("DISPATCH_SQLITE_WRITE_FAILED", err);
        }
        if self.conn.total_changes() != before {
            self.wal_dirty = true;
            self.needs_truncate = true;
            self.truncate_check_at =
                deadline_after(Instant::now(), self.settings.idle_truncate_after);
        }
    }

    /// Bounded checkpointing: `PASSIVE` once per interval while frames are pending, and a
    /// `TRUNCATE` (with an incremental vacuum) when the WAL is oversized or the queue sat idle.
    fn maintain(&mut self) {
        let now = Instant::now();
        let interval = self.settings.checkpoint_interval;
        if self.wal_dirty && now.saturating_duration_since(self.last_checkpoint) >= interval {
            let oversized = file_len(&self.settings.wal_path) >= self.settings.checkpoint_wal_bytes;
            self.background_checkpoint(oversized);
            return;
        }
        if self.needs_truncate && now >= self.truncate_check_at {
            // Work in flight is about to write again; truncating under it would be wasted.
            let in_flight = query_exists(&self.conn, ANY_LEASES_SQL, params![]).unwrap_or(true);
            if in_flight {
                self.truncate_check_at = deadline_after(now, self.settings.idle_truncate_after);
            } else {
                self.background_checkpoint(true);
            }
        }
    }

    fn background_checkpoint(&mut self, truncate: bool) {
        let Err(err) = self.checkpoint(truncate) else {
            return;
        };
        if is_busy(err) {
            // A reader still holds a snapshot: the next tick tries again.
            crate::log::write(
                "debug",
                vec![("code", "DISPATCH_SQLITE_CHECKPOINT_BUSY".into())],
            );
        } else {
            self.log_failure("DISPATCH_SQLITE_CHECKPOINT_FAILED", err);
        }
    }

    fn checkpoint(&mut self, truncate: bool) -> Result<CheckpointReport, StoreError> {
        let now = Instant::now();
        self.last_checkpoint = now;
        let mut vacuumed = false;
        if truncate {
            self.truncate_check_at = deadline_after(now, self.settings.idle_truncate_after);
            vacuumed = self.vacuum()?;
            // Do not stall queued writes behind a reader for the whole busy timeout.
            self.conn.busy_timeout(TRUNCATE_BUSY_TIMEOUT)?;
        }
        let mode = if truncate {
            CheckpointMode::TRUNCATE
        } else {
            CheckpointMode::PASSIVE
        };
        let outcome = self.conn.wal_checkpoint_v2(Some("main"), mode);
        if truncate {
            self.conn
                .busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))?;
        }
        let (log_frames, checkpointed_frames) = outcome?;
        if truncate {
            self.wal_dirty = false;
            // A vacuum frees a bounded number of pages: come back for the rest while idle.
            self.needs_truncate = vacuumed;
        } else if checkpointed_frames >= log_frames {
            self.wal_dirty = false;
        }
        Ok(CheckpointReport {
            mode: if truncate { "truncate" } else { "passive" },
            log_frames,
            checkpointed_frames,
            wal_bytes: file_len(&self.settings.wal_path),
            vacuumed,
        })
    }

    fn vacuum(&mut self) -> Result<bool, StoreError> {
        let pages = self.settings.incremental_vacuum_pages;
        if pages <= 0 {
            return Ok(false);
        }
        let free: i64 = self
            .conn
            .pragma_query_value(None, "freelist_count", |row| row.get(0))?;
        if free <= 0 {
            return Ok(false);
        }
        self.conn
            .pragma(None, "incremental_vacuum", pages, |_| Ok(()))?;
        self.wal_dirty = true;
        Ok(true)
    }

    /// Only the numeric result code is logged, and at most once per interval.
    fn log_failure(&mut self, code: &'static str, err: StoreError) {
        let now = Instant::now();
        if self
            .last_failure_log
            .is_some_and(|at| now.saturating_duration_since(at) < FAILURE_LOG_INTERVAL)
        {
            return;
        }
        self.last_failure_log = Some(now);
        let sqlite_code = match err {
            StoreError::Sqlite { code: Some(code) } => serde_json::Value::from(code),
            _ => serde_json::Value::Null,
        };
        crate::log::write(
            "warn",
            vec![("code", code.into()), ("sqliteCode", sqlite_code)],
        );
    }

    /// Leaves the database file checkpointed and closes the writer connection.
    fn finalize(mut self) -> Result<(), StoreError> {
        let checkpointed = match self.checkpoint(false) {
            Ok(_) => Ok(()),
            Err(err) if is_busy(err) => Ok(()),
            Err(err) => Err(err),
        };
        let Self { conn, .. } = self;
        match conn.close() {
            Ok(()) => checkpointed,
            Err((conn, err)) => {
                drop(conn);
                checkpointed.and(Err(StoreError::from(err)))
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Read-only pool
// ---------------------------------------------------------------------------------------------

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct ReaderPool {
    slots: Vec<Mutex<Option<Connection>>>,
    next: AtomicUsize,
}

impl ReaderPool {
    /// Runs `read` on an idle connection, or waits for one when all are busy.
    fn with<T>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let len = self.slots.len();
        if len == 0 {
            return Err(StoreError::Closed);
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % len;
        let idle = (0..len).find_map(|offset| self.slots[(start + offset) % len].try_lock().ok());
        let guard = idle.unwrap_or_else(|| lock(&self.slots[start]));
        match guard.as_ref() {
            Some(conn) => read(conn),
            None => Err(StoreError::Closed),
        }
    }

    fn close(&self) {
        for slot in &self.slots {
            *lock(slot) = None;
        }
    }
}

async fn read_within_deadline<T, F>(read: F) -> Result<T, StoreError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, StoreError> + Send + 'static,
{
    let reading = tokio::task::spawn_blocking(read);
    match tokio::time::timeout(DEFAULT_READ_DEADLINE, reading).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(StoreError::Closed),
        Err(_) => Err(StoreError::Timeout),
    }
}

// ---------------------------------------------------------------------------------------------
// Opening
// ---------------------------------------------------------------------------------------------

fn valid_db_path(path: &Path) -> bool {
    path.is_absolute()
        && path.file_name().is_some()
        && !path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
}

fn open_writer(config: &StoreConfig) -> Result<Connection, StoreError> {
    // No SQLITE_OPEN_URI: a `?` in the path is part of the file name.
    let conn = Connection::open_with_flags(
        config.db_path.as_path(),
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))?;
    // These three only take effect while the file is still empty, in this order: the page size
    // and auto-vacuum mode are fixed once WAL mode writes the first page.
    conn.pragma_update(None, "page_size", 4096_i64)?;
    conn.pragma_update(None, "auto_vacuum", 2_i64)?;
    let mode: String =
        conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::Sqlite { code: None });
    }
    conn.pragma_update(None, "synchronous", 1_i64)?;
    conn.pragma_update(None, "mmap_size", config.mmap_size_bytes)?;
    conn.pragma_update(None, "cache_size", config.writer_cache_kib)?;
    conn.pragma_update(None, "temp_store", 2_i64)?;
    conn.pragma_update(None, "wal_autocheckpoint", 0_i64)?;
    conn.pragma_update(None, "journal_size_limit", config.journal_size_limit_bytes)?;
    conn.pragma_update(None, "foreign_keys", 1_i64)?;
    conn.pragma_update(None, "trusted_schema", 0_i64)?;
    conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE_CAPACITY);

    conn.execute_batch(SCHEMA_SQL)?;
    let found: Option<String> = conn
        .query_row(SYNC_GET_SQL, params![SYNC_KEY_SCHEMA_VERSION], |row| {
            row.get(0)
        })
        .optional()?;
    match found {
        // A new (or wiped and recreated) file: Postgres still holds everything that was queued.
        None => {
            conn.execute(
                SYNC_SET_SQL,
                params![
                    SYNC_KEY_SCHEMA_VERSION,
                    SCHEMA_VERSION.to_string(),
                    crate::clock::unix_ms(),
                ],
            )?;
        }
        Some(text) => {
            let found = text.trim().parse::<u32>().unwrap_or(0);
            if found != SCHEMA_VERSION {
                return Err(StoreError::SchemaMismatch {
                    found,
                    expected: SCHEMA_VERSION,
                });
            }
        }
    }
    Ok(conn)
}

fn open_reader(config: &StoreConfig) -> Result<Connection, StoreError> {
    let conn = Connection::open_with_flags(
        config.db_path.as_path(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))?;
    conn.pragma_update(None, "query_only", 1_i64)?;
    conn.pragma_update(None, "mmap_size", config.mmap_size_bytes)?;
    conn.pragma_update(None, "cache_size", config.reader_cache_kib)?;
    conn.pragma_update(None, "temp_store", 2_i64)?;
    conn.pragma_update(None, "trusted_schema", 0_i64)?;
    Ok(conn)
}

fn open_blocking(config: &StoreConfig) -> Result<StoreInner, StoreError> {
    let parent = config.db_path.parent().ok_or(StoreError::InvalidPath)?;
    std::fs::create_dir_all(parent).map_err(|_| StoreError::Io)?;
    let conn = open_writer(config)?;
    let mut slots = Vec::new();
    for _ in 0..config.read_conns.clamp(1, 4) {
        slots.push(Mutex::new(Some(open_reader(config)?)));
    }

    let (tx, rx) = mpsc::sync_channel(config.writer_queue_cap.max(1));
    let depth = Arc::new(AtomicUsize::new(0));
    let counters = Arc::new(WriterCounters::default());
    let wal_path = wal_path_of(&config.db_path);
    let now = Instant::now();
    let writer = Writer {
        conn,
        rx,
        settings: WriterSettings {
            wal_path: wal_path.clone(),
            group_commit_max_cmds: config.group_commit_max_cmds.max(1),
            group_commit_max_wait: config.group_commit_max_wait,
            checkpoint_interval: config.checkpoint_interval.max(MIN_CHECKPOINT_INTERVAL),
            checkpoint_wal_bytes: config.checkpoint_wal_bytes,
            idle_truncate_after: config.idle_truncate_after,
            incremental_vacuum_pages: config.incremental_vacuum_pages,
        },
        depth: Arc::clone(&depth),
        counters: Arc::clone(&counters),
        cursors: Cursors::new(),
        // Opening wrote the schema (and possibly recovered a WAL left by a crash).
        wal_dirty: true,
        needs_truncate: true,
        last_checkpoint: now,
        truncate_check_at: deadline_after(now, config.idle_truncate_after),
        last_failure_log: None,
    };
    let handle = std::thread::Builder::new()
        .name("sqlite-writer".into())
        .spawn(move || writer.run())
        .map_err(|_| StoreError::Io)?;

    Ok(StoreInner {
        tx,
        depth,
        counters,
        closed: AtomicBool::new(false),
        writer: Mutex::new(Some(handle)),
        readers: Arc::new(ReaderPool {
            slots,
            next: AtomicUsize::new(0),
        }),
        wal_path,
    })
}

// ---------------------------------------------------------------------------------------------
// Store handle
// ---------------------------------------------------------------------------------------------

struct StoreInner {
    tx: SyncSender<Command>,
    /// Commands queued for the writer and not yet picked up.
    depth: Arc<AtomicUsize>,
    /// Group-commit counters, read by the tests.
    #[cfg_attr(not(test), allow(dead_code))]
    counters: Arc<WriterCounters>,
    closed: AtomicBool,
    writer: Mutex<Option<JoinHandle<()>>>,
    readers: Arc<ReaderPool>,
    wal_path: PathBuf,
}

/// Handle to the local NVMe SQLite WAL store. Cheap to share behind `Arc`.
pub(crate) struct DispatchStore {
    inner: StoreInner,
}

#[allow(dead_code)]
impl DispatchStore {
    /// Opens or creates the SQLite WAL database, applies pragmas, initializes tables, verifies
    /// `schema_version`, spawns the dedicated OS writer thread, and opens the read-only pool.
    pub(crate) async fn open(config: StoreConfig) -> Result<Self, StoreError> {
        if !valid_db_path(&config.db_path) {
            return Err(StoreError::InvalidPath);
        }
        let inner = tokio::task::spawn_blocking(move || open_blocking(&config))
            .await
            .map_err(|_| StoreError::Io)??;
        Ok(Self { inner })
    }

    /// Queues `command` for the writer without blocking the caller.
    fn send(&self, command: Command) -> Result<(), StoreError> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(StoreError::Closed);
        }
        self.inner.depth.fetch_add(1, Ordering::Relaxed);
        self.inner.tx.try_send(command).map_err(|err| {
            self.inner.depth.fetch_sub(1, Ordering::Relaxed);
            match err {
                TrySendError::Full(_) => StoreError::Overloaded,
                TrySendError::Disconnected(_) => StoreError::Closed,
            }
        })
    }

    /// Runs `op` on the writer thread inside its next group commit and returns its result once
    /// that commit succeeded.
    async fn submit<T, F>(&self, op: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut WriteCtx<'_>) -> Result<T, StoreError> + Send + 'static,
    {
        let (reply, response) = oneshot::channel();
        let job: Box<dyn Job> = Box::new(TypedJob {
            op: Some(op),
            result: None,
            reply,
        });
        self.send(Command::Write(job))?;
        response.await.unwrap_or(Err(StoreError::Closed))
    }

    /// Inserts or refreshes a batch of staged rows in a single writer transaction.
    ///
    /// A row is written when it is new, or when the local copy is still unleased and the staged
    /// one has a newer `dispatch_version`, `pg_epoch` or `pg_lease_until_ms`; a `leased` or
    /// `recording` row is never touched. The local `state` is `ready`, or `deferred` while
    /// `available_at_ms` is ahead of `now_ms`. Returns how many rows were written.
    pub(crate) async fn enqueue_batch(
        &self,
        rows: Vec<QueueRow>,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        if rows.is_empty() {
            return Ok(0);
        }
        self.submit(move |ctx| op_enqueue(ctx.conn, &rows, now_ms))
            .await
    }

    /// Atomically applies token-bucket pacing + priority/fair-share selection, marks rows `leased`,
    /// and inserts matching `leases` rows in `local_leased` phase.
    pub(crate) async fn dequeue_batch(
        &self,
        req: DequeueRequest,
    ) -> Result<DequeueBatch, StoreError> {
        self.submit(move |ctx| op_dequeue(ctx, &req)).await
    }

    /// Returns the number of `ready` rows staged for `partition_key`.
    pub(crate) async fn ready_depth(&self, partition_key: &str) -> Result<usize, StoreError> {
        let partition_key = partition_key.to_owned();
        self.submit(move |ctx| {
            let depth = query_count(ctx.conn, READY_DEPTH_SQL, params![partition_key])?;
            Ok(usize::try_from(depth).unwrap_or(usize::MAX))
        })
        .await
    }

    /// Advances active local `leases` rows to `phase` and updates their heartbeat timestamp.
    ///
    /// Phases only move forward; a lease already past `phase` is left alone and not counted.
    pub(crate) async fn set_lease_phase(
        &self,
        lease_ids: Vec<String>,
        phase: LeasePhase,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        if lease_ids.is_empty() {
            return Ok(0);
        }
        self.submit(move |ctx| op_set_lease_phase(ctx.conn, &lease_ids, phase, now_ms))
            .await
    }

    /// Persists `outcome_json` + `provider_id` on the lease (`phase = 'pg_recording'`) and flips
    /// `dispatch_queue.state = 'recording'` **before** sending `recordOutcomes` to Postgres.
    ///
    /// Fails with `Sqlite { code: Some(SQLITE_NOTFOUND) }` when the lease no longer exists: the
    /// outcome was not stored locally, and the caller still has to record it.
    pub(crate) async fn stage_outcome(
        &self,
        lease_id: String,
        outcome_json: Vec<u8>,
        provider_id: Option<String>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.submit(move |ctx| {
            op_stage_outcome(
                ctx.conn,
                &lease_id,
                &outcome_json,
                provider_id.as_deref(),
                now_ms,
            )
        })
        .await
    }

    /// Deletes settled emails from `dispatch_queue` and `leases`.
    pub(crate) async fn complete_emails(
        &self,
        email_ids: Vec<String>,
    ) -> Result<usize, StoreError> {
        if email_ids.is_empty() {
            return Ok(0);
        }
        self.submit(move |ctx| op_complete(ctx.conn, &email_ids))
            .await
    }

    /// Returns unattempted rows (`local_leased`/`pg_claiming`) back to `ready` or `deferred` and
    /// drops their local lease row.
    pub(crate) async fn requeue_local(
        &self,
        email_ids: Vec<String>,
        available_at_ms: i64,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        if email_ids.is_empty() {
            return Ok(0);
        }
        self.submit(move |ctx| op_requeue(ctx.conn, &email_ids, available_at_ms, now_ms))
            .await
    }

    /// Inserts (or deduplicates via `idx_dlq_dedupe`) durable retry records in `dlq` and removes the
    /// corresponding `dispatch_queue` and `leases` rows.
    pub(crate) async fn move_to_dlq(
        &self,
        entries: Vec<NewDlqEntry>,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        if entries.is_empty() {
            return Ok(0);
        }
        self.submit(move |ctx| op_move_to_dlq(ctx.conn, &entries, now_ms))
            .await
    }

    /// Reads up to `limit` unresolved `dlq` rows ordered by `last_seen_at_ms ASC, id ASC`.
    ///
    /// Served from the read-only pool, bounded by `DEFAULT_READ_DEADLINE`.
    pub(crate) async fn list_open_dlq(&self, limit: usize) -> Result<Vec<DlqRow>, StoreError> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(StoreError::Closed);
        }
        let readers = Arc::clone(&self.inner.readers);
        read_within_deadline(move || readers.with(|conn| read_open_dlq(conn, limit))).await
    }

    /// Increments `attempts` and updates `last_seen_at_ms` / `error_code` after a failed DLQ replay.
    pub(crate) async fn record_dlq_attempt(
        &self,
        id: i64,
        now_ms: i64,
        error_code: Option<String>,
    ) -> Result<(), StoreError> {
        self.submit(move |ctx| {
            ctx.conn
                .prepare_cached(DLQ_ATTEMPT_SQL)?
                .execute(params![id, now_ms, error_code])?;
            Ok(())
        })
        .await
    }

    /// Marks a `dlq` row resolved once Postgres accepted its idempotent `recordOutcomes`.
    pub(crate) async fn resolve_dlq(&self, id: i64, now_ms: i64) -> Result<(), StoreError> {
        self.submit(move |ctx| op_resolve_dlq(ctx.conn, id, now_ms))
            .await
    }

    /// Stores `bucket`, folded into the row already there (see `merge_bucket`): gates and brakes
    /// only move forward, `tokens` only down, an older quota sample never replaces a newer one,
    /// and `owner_cursor` / `generation` stay the store's.
    pub(crate) async fn upsert_token_bucket(&self, bucket: TokenBucket) -> Result<(), StoreError> {
        self.submit(move |ctx| op_upsert_bucket(ctx.conn, bucket))
            .await
    }

    pub(crate) async fn get_token_bucket(
        &self,
        scope_kind: TokenBucketScope,
        scope_key: String,
    ) -> Result<Option<TokenBucket>, StoreError> {
        self.submit(move |ctx| load_bucket(ctx.conn, scope_kind, &scope_key))
            .await
    }

    /// Evicts `ready`/`deferred` rows for `partition_key` whose `pg_epoch < min_epoch`.
    /// Never removes `recording` rows or `dlq` entries.
    pub(crate) async fn evict_stale_epoch(
        &self,
        partition_key: &str,
        min_epoch: i64,
    ) -> Result<usize, StoreError> {
        let partition_key = partition_key.to_owned();
        self.submit(move |ctx| {
            let evicted = ctx
                .conn
                .prepare_cached(EVICT_EPOCH_SQL)?
                .execute(params![partition_key, min_epoch])?;
            Ok(evicted)
        })
        .await
    }

    /// Evicts `ready`/`deferred` rows whose Postgres staging lease already expired (`<= now_ms`).
    ///
    /// Also gives up rows a wave leased and then abandoned before any provider call: a
    /// `local_leased`/`pg_claiming` lease past its own expiry whose staging lease has run out too.
    pub(crate) async fn evict_expired_leases(&self, now_ms: i64) -> Result<usize, StoreError> {
        self.submit(move |ctx| op_evict_expired(ctx.conn, now_ms))
            .await
    }

    pub(crate) async fn heartbeat_local_leases(
        &self,
        lease_ids: Vec<String>,
        extend_until_ms: i64,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        if lease_ids.is_empty() {
            return Ok(0);
        }
        self.submit(move |ctx| {
            let mut stmt = ctx.conn.prepare_cached(HEARTBEAT_SQL)?;
            let mut extended = 0;
            for lease_id in &lease_ids {
                extended += stmt.execute(params![lease_id, extend_until_ms, now_ms])?;
            }
            Ok(extended)
        })
        .await
    }

    /// Classifies leftover local state on startup before dequeue opens.
    pub(crate) async fn recover_on_startup(
        &self,
        now_ms: i64,
    ) -> Result<RecoveryReport, StoreError> {
        self.submit(move |ctx| op_recover(ctx.conn, now_ms)).await
    }

    pub(crate) async fn get_sync_state(&self, key: &str) -> Result<Option<String>, StoreError> {
        let key = key.to_owned();
        self.submit(move |ctx| {
            let value: Option<String> = ctx
                .conn
                .prepare_cached(SYNC_GET_SQL)?
                .query_row(params![key], |row| row.get(0))
                .optional()?;
            Ok(value)
        })
        .await
    }

    pub(crate) async fn set_sync_state(
        &self,
        key: String,
        value: String,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.submit(move |ctx| {
            ctx.conn
                .prepare_cached(SYNC_SET_SQL)?
                .execute(params![key, value, now_ms])?;
            Ok(())
        })
        .await
    }

    /// Triggers an explicit `PASSIVE` or `TRUNCATE` WAL checkpoint on the writer thread.
    pub(crate) async fn checkpoint(&self, truncate: bool) -> Result<CheckpointReport, StoreError> {
        let (reply, response) = oneshot::channel();
        self.send(Command::Control(Control::Checkpoint { truncate, reply }))?;
        response.await.unwrap_or(Err(StoreError::Closed))
    }

    /// Short read-only snapshot served from the RO pool (bounded by `DEFAULT_READ_DEADLINE`).
    pub(crate) async fn stats(&self) -> Result<StoreStats, StoreError> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(StoreError::Closed);
        }
        let readers = Arc::clone(&self.inner.readers);
        let wal_path = self.inner.wal_path.clone();
        let mut stats = read_within_deadline(move || {
            let mut stats = readers.with(read_stats)?;
            stats.wal_bytes = file_len(&wal_path);
            Ok(stats)
        })
        .await?;
        stats.writer_queue_depth = self.inner.depth.load(Ordering::Relaxed);
        Ok(stats)
    }

    /// Idempotently flushes queued writes, runs a `PASSIVE` checkpoint, closes the writer channel,
    /// and joins the dedicated OS writer thread.
    pub(crate) async fn close(&self) -> Result<(), StoreError> {
        self.inner.closed.store(true, Ordering::Release);
        let Some(handle) = lock(&self.inner.writer).take() else {
            return Ok(());
        };
        let readers = Arc::clone(&self.inner.readers);
        let depth = Arc::clone(&self.inner.depth);
        let tx = self.inner.tx.clone();
        let (reply, response) = oneshot::channel();
        let joined = tokio::task::spawn_blocking(move || {
            // Readers go first so the writer is the last connection and leaves no WAL behind.
            readers.close();
            // A blocking send: the close request waits its turn behind the writes already queued.
            depth.fetch_add(1, Ordering::Relaxed);
            if tx.send(Command::Control(Control::Close { reply })).is_err() {
                depth.fetch_sub(1, Ordering::Relaxed);
            }
            handle.join().is_ok()
        })
        .await;
        if !matches!(joined, Ok(true)) {
            return Err(StoreError::Closed);
        }
        response.await.unwrap_or(Ok(()))
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    const PARTITION: &str = "123456789012:us-east-1";
    const NOW: i64 = 1_800_000_000_000;

    /// A directory of its own under the system temp dir, removed again when the test ends.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let name = format!("nm-dispatch-store-{}", uuid::Uuid::new_v4());
            Self(std::env::temp_dir().join(name))
        }

        fn db(&self) -> PathBuf {
            self.0.join("queue.db")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(self.0.as_path()).ok();
        }
    }

    fn config(dir: &TempDir) -> StoreConfig {
        StoreConfig::from_dispatch(&DispatchConfig::default_for_test(dir.db()))
    }

    async fn open(dir: &TempDir) -> DispatchStore {
        DispatchStore::open(config(dir)).await.unwrap()
    }

    fn mail(email_id: &str, workspace_id: &str, kind: EmailKind, created_at_ms: i64) -> QueueRow {
        let marketing = kind == EmailKind::Marketing;
        QueueRow {
            email_id: email_id.to_owned(),
            workspace_id: workspace_id.to_owned(),
            partition_key: PARTITION.to_owned(),
            region: "us-east-1".to_owned(),
            account_id: Some("123456789012".to_owned()),
            actor_key_id: "key_test".to_owned(),
            sender_id: None,
            from_address: "sender@example.com".to_owned(),
            from_domain: "example.com".to_owned(),
            kind,
            is_bulk: marketing,
            priority: u8::from(marketing),
            campaign_id: None,
            review_id: None,
            review_ordinal: None,
            recipient_count: 1,
            simulated: false,
            dispatch_version: 0,
            rate_retries: 0,
            snapshot_json: br#"{"kind":"test","attachments":[]}"#.to_vec(),
            snapshot_truncated: false,
            available_at_ms: NOW - 1_000,
            created_at_ms,
            pg_lease_until_ms: NOW + 120_000,
            pg_epoch: 1,
            state: QueueState::Ready,
            local_attempts: 0,
            enqueued_at_ms: NOW,
            updated_at_ms: NOW,
        }
    }

    /// A dequeue that skips the account bucket.
    fn request(limit: usize, now_ms: i64) -> DequeueRequest {
        DequeueRequest {
            partition_key: PARTITION.to_owned(),
            limit,
            max_recipients: 1_000,
            now_ms,
            worker_id: "worker-test".to_owned(),
            host_id: "host-test".to_owned(),
            slot: DispatchSlot::Blue,
            pg_epoch: 1,
            lease_ttl_ms: 120_000,
            rate_factor: 1.0,
            target_rate: None,
            tx_reserve_percent: 15.0,
            daily_headroom_percent: 10.0,
            shard: None,
            bypass_bucket: true,
        }
    }

    /// A dequeue paced by the account bucket, as production runs it.
    fn paced(limit: usize, now_ms: i64) -> DequeueRequest {
        DequeueRequest {
            bypass_bucket: false,
            ..request(limit, now_ms)
        }
    }

    fn bucket(rate: f64, capacity: f64, tokens: f64) -> TokenBucket {
        TokenBucket {
            scope_kind: TokenBucketScope::Account,
            scope_key: PARTITION.to_owned(),
            capacity,
            tokens,
            refill_per_sec: rate,
            last_refill_ms: NOW,
            max_24h: None,
            sent_24h: None,
            customer_sent_24h: None,
            sent_since_refresh: 0,
            quota_checked_at_ms: None,
            refresh_after_ms: None,
            next_allowed_at_ms: 0,
            tx_allowed_at_ms: 0,
            mkt_allowed_at_ms: 0,
            recent_tx_until_ms: 0,
            brake_until_ms: 0,
            mkt_brake_until_ms: 0,
            outage_until_ms: 0,
            outage_streak: 0,
            storage_until_ms: 0,
            storage_streak: 0,
            daily_blocked_until_ms: 0,
            account_pause_at_ms: None,
            bulk_refused_until_ms: 0,
            owner_cursor: None,
            generation: 0,
            updated_at_ms: NOW,
        }
    }

    fn parked(email_id: &str, reason: DlqReason) -> NewDlqEntry {
        NewDlqEntry {
            email_id: email_id.to_owned(),
            workspace_id: "ws_a".to_owned(),
            partition_key: PARTITION.to_owned(),
            dispatch_version: 0,
            reason,
            outcome_json: Some(br#"{"kind":"accepted"}"#.to_vec()),
            provider_id: Some("provider-1".to_owned()),
            error_code: Some("PG_DOWN".to_owned()),
        }
    }

    fn ids(batch: &DequeueBatch) -> Vec<&str> {
        batch
            .rows
            .iter()
            .map(|(row, _)| row.email_id.as_str())
            .collect()
    }

    fn lease_of(batch: &DequeueBatch, email_id: &str) -> String {
        batch
            .rows
            .iter()
            .find(|(row, _)| row.email_id == email_id)
            .map(|(_, lease)| lease.lease_id.clone())
            .unwrap()
    }

    fn emails(leases: &[LeaseRow]) -> Vec<String> {
        let mut emails: Vec<String> = leases.iter().map(|lease| lease.email_id.clone()).collect();
        emails.sort();
        emails
    }

    /// The pool's read deadline is short by design; a loaded test machine may miss it.
    async fn stats(store: &DispatchStore) -> StoreStats {
        loop {
            match store.stats().await {
                Err(StoreError::Timeout) => {}
                other => return other.unwrap(),
            }
        }
    }

    async fn open_dlq(store: &DispatchStore) -> Vec<DlqRow> {
        loop {
            match store.list_open_dlq(64).await {
                Err(StoreError::Timeout) => {}
                other => return other.unwrap(),
            }
        }
    }

    /// One transactional and one marketing email staged behind `bucket`.
    async fn paced_store(dir: &TempDir, bucket: TokenBucket) -> DispatchStore {
        let store = open(dir).await;
        let rows = vec![
            mail("t1", "ws_a", EmailKind::Transactional, NOW + 1),
            mail("m1", "ws_b", EmailKind::Marketing, NOW + 2),
        ];
        assert_eq!(store.enqueue_batch(rows, NOW).await.unwrap(), 2);
        store.upsert_token_bucket(bucket).await.unwrap();
        store
    }

    #[tokio::test]
    async fn open_applies_pragmas_schema_and_version() {
        let dir = TempDir::new();
        let store = open(&dir).await;

        let pragmas = store
            .submit(|ctx| {
                let conn = ctx.conn;
                let number =
                    |name: &str| conn.pragma_query_value(None, name, |row| row.get::<_, i64>(0));
                let journal: String =
                    conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
                Ok((
                    journal,
                    number("page_size")?,
                    number("synchronous")?,
                    number("foreign_keys")?,
                    number("wal_autocheckpoint")?,
                    number("auto_vacuum")?,
                    number("busy_timeout")?,
                    number("temp_store")?,
                ))
            })
            .await
            .unwrap();
        assert_eq!(pragmas, ("wal".to_owned(), 4096, 1, 1, 0, 2, 5000, 2));

        let tables = store
            .submit(|ctx| {
                let count: i64 = ctx.conn.query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name IN \
                     ('dispatch_queue', 'token_buckets', 'leases', 'dlq', 'sync_state')",
                    (),
                    |row| row.get(0),
                )?;
                Ok(count)
            })
            .await
            .unwrap();
        assert_eq!(tables, 5);

        let query_only = store
            .inner
            .readers
            .with(|conn| {
                let value: i64 = conn.pragma_query_value(None, "query_only", |row| row.get(0))?;
                Ok(value)
            })
            .unwrap();
        assert_eq!(query_only, 1);

        let version = store.get_sync_state(SYNC_KEY_SCHEMA_VERSION).await.unwrap();
        assert_eq!(version.as_deref(), Some("1"));
        let snapshot = stats(&store).await;
        assert_eq!(snapshot.schema_version, SCHEMA_VERSION);
        assert_eq!(snapshot.ready_count, 0);
        assert_eq!(snapshot.open_dlq_count, 0);
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn reopen_rejects_another_schema_version() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        store
            .set_sync_state(SYNC_KEY_SCHEMA_VERSION.to_owned(), "99".to_owned(), NOW)
            .await
            .unwrap();
        store.close().await.unwrap();

        let err = DispatchStore::open(config(&dir)).await.err().unwrap();
        assert_eq!(
            err,
            StoreError::SchemaMismatch {
                found: 99,
                expected: SCHEMA_VERSION,
            }
        );
    }

    #[tokio::test]
    async fn open_rejects_unusable_paths() {
        let dir = TempDir::new();
        for path in [
            "relative/queue.db",
            "/tmp/nightmail-dispatch/../queue.db",
            "/",
        ] {
            let unusable = StoreConfig {
                db_path: PathBuf::from(path),
                ..config(&dir)
            };
            let err = DispatchStore::open(unusable).await.err().unwrap();
            assert_eq!(err, StoreError::InvalidPath, "{path}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_enqueues_share_group_commits() {
        let dir = TempDir::new();
        let store = Arc::new(open(&dir).await);
        let commits_before = store.inner.counters.commits.load(Ordering::Relaxed);

        // Hold the writer inside one command so the enqueues below pile up behind it.
        let (started, running) = oneshot::channel();
        let blocker = {
            let store = Arc::clone(&store);
            tokio::spawn(async move {
                store
                    .submit(move |_| {
                        started.send(()).ok();
                        std::thread::sleep(Duration::from_millis(300));
                        Ok(())
                    })
                    .await
            })
        };
        running.await.unwrap();

        let mut tasks = Vec::new();
        for task in 0..64 {
            let store = Arc::clone(&store);
            tasks.push(tokio::spawn(async move {
                let rows = (0..4)
                    .map(|n| {
                        mail(
                            &format!("em_{task}_{n}"),
                            &format!("ws_{}", task % 8),
                            EmailKind::Marketing,
                            NOW + n,
                        )
                    })
                    .collect();
                store.enqueue_batch(rows, NOW).await
            }));
        }
        let mut written = 0;
        for task in tasks {
            written += task.await.unwrap().unwrap();
        }
        blocker.await.unwrap().unwrap();

        assert_eq!(written, 256);
        assert_eq!(store.ready_depth(PARTITION).await.unwrap(), 256);
        let commits = store.inner.counters.commits.load(Ordering::Relaxed) - commits_before;
        assert!(commits < 65, "{commits} commits for 65 commands");
        assert!(store.inner.counters.max_batch.load(Ordering::Relaxed) >= 2);
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn dequeue_puts_transactional_first_and_rotates_workspaces() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        let mut rows = Vec::new();
        for n in 1..=3 {
            rows.push(mail(
                &format!("a{n}"),
                "ws_a",
                EmailKind::Marketing,
                NOW + n,
            ));
            rows.push(mail(
                &format!("b{n}"),
                "ws_b",
                EmailKind::Marketing,
                NOW + n,
            ));
        }
        rows.push(mail("t1", "ws_c", EmailKind::Transactional, NOW + 50));
        assert_eq!(store.enqueue_batch(rows, NOW).await.unwrap(), 7);

        let first = store.dequeue_batch(request(5, NOW)).await.unwrap();
        assert_eq!(ids(&first), ["t1", "a1", "b1", "a2", "b2"]);
        assert_eq!(first.next_ready_at_ms, None);
        for (row, lease) in &first.rows {
            assert_eq!(row.state, QueueState::Leased);
            assert_eq!(row.local_attempts, 1);
            assert_eq!(lease.email_id, row.email_id);
            assert_eq!(lease.phase, LeasePhase::LocalLeased);
            assert_eq!(lease.expires_at_ms, NOW + 120_000);
            assert!(lease.lease_id.starts_with("lse_"));
        }

        // The next batch carries on after the last workspace served.
        let second = store.dequeue_batch(request(5, NOW)).await.unwrap();
        assert_eq!(ids(&second), ["a3", "b3"]);
        assert_eq!(second.next_ready_at_ms, None);

        let snapshot = stats(&store).await;
        assert_eq!(snapshot.leased_count, 7);
        assert_eq!(snapshot.active_leases_count, 7);
        assert_eq!(snapshot.ready_count, 0);
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn dequeue_stops_at_the_recipient_budget() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        let rows = (1..=3)
            .map(|n| QueueRow {
                recipient_count: 30,
                ..mail(&format!("r{n}"), "ws_a", EmailKind::Marketing, NOW + n)
            })
            .collect();
        store.enqueue_batch(rows, NOW).await.unwrap();

        let budget = DequeueRequest {
            max_recipients: 50,
            ..request(8, NOW)
        };
        let first = store.dequeue_batch(budget.clone()).await.unwrap();
        assert_eq!(ids(&first), ["r1"]);
        let second = store.dequeue_batch(budget).await.unwrap();
        assert_eq!(ids(&second), ["r2"]);
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn dequeue_paces_recipients_with_the_account_bucket() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        let rows = (1..=8)
            .map(|n| mail(&format!("m{n}"), "ws_a", EmailKind::Marketing, NOW + n))
            .collect();
        store.enqueue_batch(rows, NOW).await.unwrap();

        // No quota sample yet: nothing leaves unpaced.
        let unpaced = store.dequeue_batch(paced(8, NOW)).await.unwrap();
        assert!(unpaced.rows.is_empty());
        assert_eq!(unpaced.next_ready_at_ms, Some(NOW + 1_000));

        // 10 recipients a second with a burst of 5.
        store
            .upsert_token_bucket(bucket(10.0, 5.0, 5.0))
            .await
            .unwrap();
        let burst = store.dequeue_batch(paced(8, NOW)).await.unwrap();
        assert_eq!(ids(&burst), ["m1", "m2", "m3", "m4", "m5"]);
        assert_eq!(burst.next_ready_at_ms, Some(NOW + 100));

        let after = store
            .get_token_bucket(TokenBucketScope::Account, PARTITION.to_owned())
            .await
            .unwrap()
            .unwrap();
        assert!(after.tokens.abs() < 1e-6);
        assert_eq!(after.last_refill_ms, NOW);
        assert_eq!(after.sent_since_refresh, 5);
        assert_eq!(after.owner_cursor.as_deref(), Some("ws_a"));
        assert_eq!(after.generation, 1);

        // Half a slot later nothing is due yet, and nothing is written.
        let early = store.dequeue_batch(paced(8, NOW + 50)).await.unwrap();
        assert!(early.rows.is_empty());
        assert_eq!(early.next_ready_at_ms, Some(NOW + 100));

        let next = store.dequeue_batch(paced(8, NOW + 100)).await.unwrap();
        assert_eq!(ids(&next), ["m6"]);
        assert_eq!(next.next_ready_at_ms, Some(NOW + 200));
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn dequeue_honors_holds_brakes_and_daily_quota() {
        // An outage window holds every stream until it ends.
        let dir = TempDir::new();
        let outage = TokenBucket {
            outage_until_ms: NOW + 5_000,
            ..bucket(10.0, 5.0, 5.0)
        };
        let store = paced_store(&dir, outage).await;
        let held = store.dequeue_batch(paced(8, NOW)).await.unwrap();
        assert!(held.rows.is_empty());
        assert_eq!(held.next_ready_at_ms, Some(NOW + 5_000));
        store.close().await.unwrap();

        // An account pause holds for five minutes from when it was seen.
        let dir = TempDir::new();
        let pause = TokenBucket {
            account_pause_at_ms: Some(NOW - 1_000),
            ..bucket(10.0, 5.0, 5.0)
        };
        let store = paced_store(&dir, pause).await;
        let held = store.dequeue_batch(paced(8, NOW)).await.unwrap();
        assert!(held.rows.is_empty());
        assert_eq!(held.next_ready_at_ms, Some(NOW + 299_000));
        store.close().await.unwrap();

        // A marketing throttle gates marketing only; transactional mail still leaves.
        let dir = TempDir::new();
        let throttled = TokenBucket {
            mkt_brake_until_ms: NOW + 10_000,
            mkt_allowed_at_ms: NOW + 1_000,
            ..bucket(10.0, 5.0, 5.0)
        };
        let store = paced_store(&dir, throttled).await;
        let batch = store.dequeue_batch(paced(8, NOW)).await.unwrap();
        assert_eq!(ids(&batch), ["t1"]);
        assert_eq!(batch.next_ready_at_ms, Some(NOW + 1_000));
        let after = store
            .get_token_bucket(TokenBucketScope::Account, PARTITION.to_owned())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.recent_tx_until_ms, NOW + RECENT_TX_MS);
        store.close().await.unwrap();

        // One send left today, and none for marketing behind the daily headroom.
        let dir = TempDir::new();
        let nearly_spent = TokenBucket {
            max_24h: Some(100.0),
            sent_24h: Some(99.0),
            quota_checked_at_ms: Some(NOW),
            ..bucket(10.0, 5.0, 5.0)
        };
        let store = paced_store(&dir, nearly_spent).await;
        let batch = store.dequeue_batch(paced(8, NOW)).await.unwrap();
        assert_eq!(ids(&batch), ["t1"]);
        assert_eq!(batch.next_ready_at_ms, Some(NOW + 1_000));
        let spent = store.dequeue_batch(paced(8, NOW)).await.unwrap();
        assert!(spent.rows.is_empty());
        assert_eq!(spent.next_ready_at_ms, Some(NOW + 1_000));
        store.close().await.unwrap();

        // While object storage is down, only mail with attachments waits.
        let dir = TempDir::new();
        let storage_down = TokenBucket {
            storage_until_ms: NOW + 15_000,
            ..bucket(10.0, 5.0, 5.0)
        };
        let store = paced_store(&dir, storage_down).await;
        let attached = QueueRow {
            snapshot_json: br#"{"kind":"test","attachments":[{"id":"att_1"}]}"#.to_vec(),
            ..mail("t2", "ws_c", EmailKind::Transactional, NOW + 3)
        };
        store.enqueue_batch(vec![attached], NOW).await.unwrap();
        let batch = store.dequeue_batch(paced(8, NOW)).await.unwrap();
        assert_eq!(ids(&batch), ["t1", "m1"]);
        assert_eq!(batch.next_ready_at_ms, Some(NOW + 15_000));
        store.close().await.unwrap();

        // After an outage one email at a time probes the provider.
        let dir = TempDir::new();
        let recovering = TokenBucket {
            outage_until_ms: NOW - 1_000,
            outage_streak: 1,
            ..bucket(10.0, 5.0, 5.0)
        };
        let store = paced_store(&dir, recovering).await;
        let probe = store.dequeue_batch(paced(8, NOW)).await.unwrap();
        assert_eq!(ids(&probe), ["t1"]);
        let waiting = store.dequeue_batch(paced(8, NOW)).await.unwrap();
        assert!(waiting.rows.is_empty());
        assert_eq!(waiting.next_ready_at_ms, Some(NOW + PROBE_RETRY_MS));
        store.close().await.unwrap();
    }

    #[test]
    fn pacer_derives_rates_like_shard_rate() {
        let shard = Some(ShardSpec { index: 0, count: 4 });
        let sample = TokenBucket {
            max_24h: Some(1_000.0),
            sent_24h: Some(0.0),
            ..bucket(100.0, 100.0, 0.0)
        };

        // The rate factor aims above the quota; each of four shards paces a quarter of it.
        let aimed = DequeueRequest {
            rate_factor: 1.2,
            shard,
            ..paced(1, NOW)
        };
        let pacer = Pacer::open(&sample, &aimed).unwrap();
        assert!((pacer.rate - 30.0).abs() < 1e-9);
        assert!((pacer.mkt_cost - 1.0).abs() < 1e-9);
        assert!((pacer.tx_left - 1_000.0).abs() < 1e-9);
        // 10% headroom leaves 900 for marketing, a quarter of it here.
        assert!((pacer.mkt_left - 225.0).abs() < 1e-9);

        // An absolute target replaces the factor.
        let absolute = DequeueRequest {
            target_rate: Some(80),
            ..aimed.clone()
        };
        let pacer = Pacer::open(&sample, &absolute).unwrap();
        assert!((pacer.rate - 20.0).abs() < 1e-9);

        // A throttle falls back to the raw quota and holds marketing to its 85% share.
        let braked = TokenBucket {
            brake_until_ms: NOW + 10_000,
            ..sample.clone()
        };
        let pacer = Pacer::open(&braked, &absolute).unwrap();
        assert!((pacer.rate - 25.0).abs() < 1e-9);
        assert!((pacer.mkt_cost - 1.0 / 0.85).abs() < 1e-9);

        // Without a usable rate the account waits for a sample.
        let unknown = bucket(0.0, 0.0, 0.0);
        assert_eq!(Pacer::open(&unknown, &aimed).err(), Some(NOW + 1_000));
    }

    #[test]
    fn bucket_merge_never_speeds_pacing_up() {
        let stored = TokenBucket {
            next_allowed_at_ms: NOW + 500,
            brake_until_ms: NOW + 10_000,
            sent_since_refresh: 40,
            quota_checked_at_ms: Some(NOW),
            max_24h: Some(1_000.0),
            sent_24h: Some(100.0),
            owner_cursor: Some("ws_m".to_owned()),
            generation: 7,
            ..bucket(10.0, 5.0, 1.0)
        };

        // A caller that read the bucket before those sends writes an outage window back.
        let late = TokenBucket {
            tokens: 5.0,
            next_allowed_at_ms: 0,
            brake_until_ms: 0,
            sent_since_refresh: 3,
            outage_until_ms: NOW + 15_000,
            outage_streak: 1,
            owner_cursor: None,
            generation: 0,
            ..stored.clone()
        };
        let merged = merge_bucket(&stored, late);
        assert!((merged.tokens - 1.0).abs() < 1e-9);
        assert_eq!(merged.next_allowed_at_ms, NOW + 500);
        assert_eq!(merged.brake_until_ms, NOW + 10_000);
        assert_eq!(merged.sent_since_refresh, 40);
        assert_eq!(merged.outage_until_ms, NOW + 15_000);
        assert_eq!(merged.outage_streak, 1);
        assert_eq!(merged.owner_cursor.as_deref(), Some("ws_m"));
        assert_eq!(merged.generation, 8);

        // A newer sample replaces the old one and restarts its count.
        let fresh = TokenBucket {
            quota_checked_at_ms: Some(NOW + 60_000),
            max_24h: Some(2_000.0),
            sent_24h: Some(150.0),
            sent_since_refresh: 0,
            refill_per_sec: 20.0,
            ..stored.clone()
        };
        let merged = merge_bucket(&stored, fresh);
        assert_eq!(merged.quota_checked_at_ms, Some(NOW + 60_000));
        assert_eq!(merged.max_24h, Some(2_000.0));
        assert_eq!(merged.sent_since_refresh, 0);
        assert!((merged.refill_per_sec - 20.0).abs() < 1e-9);

        // An older sample never does.
        let outdated = TokenBucket {
            quota_checked_at_ms: Some(NOW - 60_000),
            max_24h: Some(50.0),
            sent_since_refresh: 0,
            refill_per_sec: 1.0,
            ..stored.clone()
        };
        let merged = merge_bucket(&stored, outdated);
        assert_eq!(merged.quota_checked_at_ms, Some(NOW));
        assert_eq!(merged.max_24h, Some(1_000.0));
        assert_eq!(merged.sent_since_refresh, 40);
        assert!((merged.refill_per_sec - 10.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn enqueue_refreshes_only_unleased_rows_and_requeue_defers() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        let row = mail("e1", "ws_a", EmailKind::Transactional, NOW);
        assert_eq!(
            store.enqueue_batch(vec![row.clone()], NOW).await.unwrap(),
            1
        );
        // The same staging lease again changes nothing; a newer one refreshes the row.
        assert_eq!(
            store.enqueue_batch(vec![row.clone()], NOW).await.unwrap(),
            0
        );
        let renewed = QueueRow {
            pg_lease_until_ms: row.pg_lease_until_ms + 1,
            ..row.clone()
        };
        assert_eq!(store.enqueue_batch(vec![renewed], NOW).await.unwrap(), 1);

        let leased = store.dequeue_batch(request(4, NOW)).await.unwrap();
        assert_eq!(ids(&leased), ["e1"]);
        // A leased row is never overwritten, whatever was staged since.
        let newer = QueueRow {
            dispatch_version: 5,
            pg_epoch: 9,
            ..row.clone()
        };
        assert_eq!(store.enqueue_batch(vec![newer], NOW).await.unwrap(), 0);
        assert_eq!(stats(&store).await.leased_count, 1);

        let back = store
            .requeue_local(vec!["e1".to_owned()], NOW + 5_000, NOW)
            .await
            .unwrap();
        assert_eq!(back, 1);
        let snapshot = stats(&store).await;
        assert_eq!(snapshot.deferred_count, 1);
        assert_eq!(snapshot.leased_count, 0);
        assert_eq!(snapshot.active_leases_count, 0);
        assert_eq!(store.ready_depth(PARTITION).await.unwrap(), 0);

        let waiting = store.dequeue_batch(request(4, NOW)).await.unwrap();
        assert!(waiting.rows.is_empty());
        assert_eq!(waiting.next_ready_at_ms, Some(NOW + 5_000));
        let due = store.dequeue_batch(request(4, NOW + 5_000)).await.unwrap();
        assert_eq!(ids(&due), ["e1"]);
        assert_eq!(due.rows[0].0.local_attempts, 2);

        // Once the provider may have been called, the email cannot go back.
        let lease_id = lease_of(&due, "e1");
        let advanced = store
            .set_lease_phase(vec![lease_id.clone()], LeasePhase::SesInflight, NOW + 5_000)
            .await
            .unwrap();
        assert_eq!(advanced, 1);
        let regressed = store
            .set_lease_phase(vec![lease_id], LeasePhase::PgClaiming, NOW + 5_000)
            .await
            .unwrap();
        assert_eq!(regressed, 0);
        let refused = store
            .requeue_local(vec!["e1".to_owned()], NOW + 5_000, NOW + 5_000)
            .await
            .unwrap();
        assert_eq!(refused, 0);
        assert_eq!(stats(&store).await.leased_count, 1);
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn eviction_spares_attempted_rows_and_the_dlq() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        let attempted = vec![
            mail("sent", "ws_a", EmailKind::Marketing, NOW + 1),
            mail("parked", "ws_a", EmailKind::Marketing, NOW + 2),
        ];
        store.enqueue_batch(attempted, NOW).await.unwrap();
        let batch = store.dequeue_batch(request(2, NOW)).await.unwrap();
        assert_eq!(ids(&batch), ["sent", "parked"]);
        store
            .stage_outcome(
                lease_of(&batch, "sent"),
                br#"{"kind":"accepted"}"#.to_vec(),
                Some("provider-1".to_owned()),
                NOW,
            )
            .await
            .unwrap();
        let moved = store
            .move_to_dlq(vec![parked("parked", DlqReason::PgRecordFailed)], NOW)
            .await
            .unwrap();
        assert_eq!(moved, 1);

        let staged = vec![
            mail("stale", "ws_a", EmailKind::Marketing, NOW + 3),
            QueueRow {
                pg_lease_until_ms: NOW - 1,
                ..mail("expired", "ws_a", EmailKind::Marketing, NOW + 4)
            },
        ];
        store.enqueue_batch(staged, NOW).await.unwrap();

        assert_eq!(store.evict_expired_leases(NOW).await.unwrap(), 1);
        // Rows of the current epoch stay; an older epoch goes.
        assert_eq!(store.evict_stale_epoch(PARTITION, 1).await.unwrap(), 0);
        assert_eq!(store.evict_stale_epoch(PARTITION, 2).await.unwrap(), 1);

        let snapshot = stats(&store).await;
        assert_eq!(snapshot.ready_count, 0);
        assert_eq!(snapshot.recording_count, 1);
        assert_eq!(snapshot.active_leases_count, 1);
        assert_eq!(snapshot.open_dlq_count, 1);

        // A lease that no longer exists cannot take an outcome.
        let missing = store
            .stage_outcome("lse_missing".to_owned(), b"{}".to_vec(), None, NOW)
            .await;
        assert_eq!(
            missing,
            Err(StoreError::Sqlite {
                code: Some(rusqlite::ffi::SQLITE_NOTFOUND),
            })
        );
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn abandoned_local_leases_are_given_back() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        let rows = vec![
            QueueRow {
                pg_lease_until_ms: NOW + 2_000,
                ..mail("idle", "ws_a", EmailKind::Marketing, NOW + 1)
            },
            QueueRow {
                pg_lease_until_ms: NOW + 2_000,
                ..mail("inflight", "ws_a", EmailKind::Marketing, NOW + 2)
            },
        ];
        store.enqueue_batch(rows, NOW).await.unwrap();
        let short = DequeueRequest {
            lease_ttl_ms: 1_000,
            ..request(2, NOW)
        };
        let batch = store.dequeue_batch(short).await.unwrap();
        store
            .set_lease_phase(
                vec![lease_of(&batch, "inflight")],
                LeasePhase::SesInflight,
                NOW,
            )
            .await
            .unwrap();

        // The local lease ran out, but Postgres still holds the row for this host.
        assert_eq!(store.evict_expired_leases(NOW + 1_500).await.unwrap(), 0);
        // Both ran out: the unattempted row goes back, the attempted one stays for its outcome.
        assert_eq!(store.evict_expired_leases(NOW + 2_000).await.unwrap(), 1);
        let snapshot = stats(&store).await;
        assert_eq!(snapshot.leased_count, 1);
        assert_eq!(snapshot.active_leases_count, 1);
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn dlq_dedupes_counts_attempts_and_resolves() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        let rows = vec![mail("d1", "ws_a", EmailKind::Marketing, NOW)];
        store.enqueue_batch(rows, NOW).await.unwrap();
        let batch = store.dequeue_batch(request(1, NOW)).await.unwrap();
        let outcome = br#"{"kind":"accepted","id":"d1"}"#.to_vec();
        store
            .stage_outcome(
                lease_of(&batch, "d1"),
                outcome.clone(),
                Some("provider-9".to_owned()),
                NOW,
            )
            .await
            .unwrap();

        // Parked without an outcome of its own: the one staged on the lease is kept.
        let bare = NewDlqEntry {
            outcome_json: None,
            provider_id: None,
            ..parked("d1", DlqReason::PgRecordFailed)
        };
        assert_eq!(store.move_to_dlq(vec![bare.clone()], NOW).await.unwrap(), 1);
        let snapshot = stats(&store).await;
        assert_eq!(snapshot.recording_count, 0);
        assert_eq!(snapshot.active_leases_count, 0);
        assert_eq!(snapshot.open_dlq_count, 1);
        let open = open_dlq(&store).await;
        assert_eq!(open.len(), 1);
        let id = open[0].id;
        assert_eq!(open[0].attempts, 1);
        assert_eq!(open[0].first_seen_at_ms, NOW);
        assert_eq!(open[0].outcome_json.as_deref(), Some(outcome.as_slice()));
        assert_eq!(open[0].provider_id.as_deref(), Some("provider-9"));

        // The same email, attempt and reason again is one record with one more attempt.
        let again = NewDlqEntry {
            error_code: Some("PG_TIMEOUT".to_owned()),
            ..bare.clone()
        };
        store.move_to_dlq(vec![again], NOW + 10).await.unwrap();
        let open = open_dlq(&store).await;
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].id, id);
        assert_eq!(open[0].attempts, 2);
        assert_eq!(open[0].last_seen_at_ms, NOW + 10);
        assert_eq!(open[0].error_code.as_deref(), Some("PG_TIMEOUT"));
        assert_eq!(open[0].outcome_json.as_deref(), Some(outcome.as_slice()));

        store
            .record_dlq_attempt(id, NOW + 20, Some("40001".to_owned()))
            .await
            .unwrap();
        let open = open_dlq(&store).await;
        assert_eq!(open[0].attempts, 3);
        assert_eq!(open[0].last_seen_at_ms, NOW + 20);
        assert_eq!(open[0].error_code.as_deref(), Some("40001"));

        store.resolve_dlq(id, NOW + 30).await.unwrap();
        assert!(open_dlq(&store).await.is_empty());
        assert_eq!(stats(&store).await.open_dlq_count, 0);

        // A later failure of the same attempt opens a new record.
        store.move_to_dlq(vec![bare], NOW + 40).await.unwrap();
        let open = open_dlq(&store).await;
        assert_eq!(open.len(), 1);
        assert_ne!(open[0].id, id);
        assert_eq!(open[0].attempts, 1);
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn recovery_classifies_every_lease_phase_after_restart() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        let mut rows: Vec<QueueRow> = (1..=5)
            .map(|n| mail(&format!("r{n}"), "ws_a", EmailKind::Marketing, NOW + n))
            .collect();
        rows.push(QueueRow {
            pg_lease_until_ms: NOW - 1,
            ..mail("r6", "ws_a", EmailKind::Marketing, NOW + 6)
        });
        rows.push(mail("r7", "ws_a", EmailKind::Marketing, NOW + 7));
        assert_eq!(store.enqueue_batch(rows, NOW).await.unwrap(), 7);

        let batch = store.dequeue_batch(request(4, NOW)).await.unwrap();
        assert_eq!(ids(&batch), ["r1", "r2", "r3", "r4"]);
        store
            .set_lease_phase(vec![lease_of(&batch, "r2")], LeasePhase::PgClaiming, NOW)
            .await
            .unwrap();
        store
            .set_lease_phase(vec![lease_of(&batch, "r3")], LeasePhase::SesInflight, NOW)
            .await
            .unwrap();
        let outcome = br#"{"kind":"accepted","id":"r4"}"#.to_vec();
        store
            .stage_outcome(
                lease_of(&batch, "r4"),
                outcome.clone(),
                Some("provider-4".to_owned()),
                NOW,
            )
            .await
            .unwrap();
        store
            .move_to_dlq(vec![parked("r7", DlqReason::EpochLostPostSend)], NOW)
            .await
            .unwrap();
        store.close().await.unwrap();
        drop(store);

        // The process restarts on the same file.
        let store = open(&dir).await;
        let report = store.recover_on_startup(NOW).await.unwrap();
        assert_eq!(report.stale_evicted, 1);
        assert_eq!(emails(&report.pending_pg_check), ["r1", "r2"]);
        assert_eq!(emails(&report.inflight_abandoned), ["r3"]);
        assert_eq!(emails(&report.pending_recording), ["r4"]);
        let recording = &report.pending_recording[0];
        assert_eq!(recording.outcome_json.as_deref(), Some(outcome.as_slice()));
        assert_eq!(recording.provider_id.as_deref(), Some("provider-4"));
        assert_eq!(report.open_dlq.len(), 1);
        assert_eq!(report.open_dlq[0].email_id, "r7");
        assert_eq!(report.open_dlq[0].reason, DlqReason::EpochLostPostSend);

        // r5 is still staged under its unexpired lease; the rest waits for the worker.
        let snapshot = stats(&store).await;
        assert_eq!(snapshot.ready_count, 1);
        assert_eq!(snapshot.leased_count, 3);
        assert_eq!(snapshot.recording_count, 1);
        let settled = store
            .complete_emails(vec!["r1".to_owned(), "r2".to_owned(), "r3".to_owned()])
            .await
            .unwrap();
        assert_eq!(settled, 3);
        assert_eq!(stats(&store).await.active_leases_count, 1);
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn checkpoint_truncates_the_wal() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        let rows = (0..32)
            .map(|n| mail(&format!("c{n}"), "ws_a", EmailKind::Marketing, NOW + n))
            .collect();
        store.enqueue_batch(rows, NOW).await.unwrap();
        assert!(stats(&store).await.wal_bytes > 0);

        let passive = store.checkpoint(false).await.unwrap();
        assert_eq!(passive.mode, "passive");
        assert!(passive.log_frames > 0);
        assert_eq!(passive.checkpointed_frames, passive.log_frames);

        let settled = (0..16).map(|n| format!("c{n}")).collect();
        assert_eq!(store.complete_emails(settled).await.unwrap(), 16);
        let truncated = store.checkpoint(true).await.unwrap();
        assert_eq!(truncated.mode, "truncate");
        assert_eq!(truncated.wal_bytes, 0);
        assert_eq!(stats(&store).await.wal_bytes, 0);
        assert_eq!(store.ready_depth(PARTITION).await.unwrap(), 16);
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn close_is_idempotent_and_a_wiped_file_recovers_empty() {
        let dir = TempDir::new();
        let store = open(&dir).await;
        let rows = vec![mail("k1", "ws_a", EmailKind::Marketing, NOW)];
        store.enqueue_batch(rows.clone(), NOW).await.unwrap();
        store.close().await.unwrap();
        store.close().await.unwrap();
        assert_eq!(
            store.enqueue_batch(rows, NOW).await.err(),
            Some(StoreError::Closed)
        );
        assert_eq!(store.stats().await.err(), Some(StoreError::Closed));
        assert_eq!(
            store.checkpoint(false).await.err(),
            Some(StoreError::Closed)
        );
        drop(store);

        // Reopening the same file keeps what was staged.
        let store = open(&dir).await;
        assert_eq!(store.ready_depth(PARTITION).await.unwrap(), 1);
        store.close().await.unwrap();
        drop(store);

        // The volume was wiped: the store starts clean and has nothing to recover.
        std::fs::remove_dir_all(dir.0.as_path()).unwrap();
        let store = open(&dir).await;
        let report = store.recover_on_startup(NOW).await.unwrap();
        assert_eq!(report.stale_evicted, 0);
        assert!(report.pending_pg_check.is_empty());
        assert!(report.inflight_abandoned.is_empty());
        assert!(report.pending_recording.is_empty());
        assert!(report.open_dlq.is_empty());
        assert_eq!(store.ready_depth(PARTITION).await.unwrap(), 0);
        store.close().await.unwrap();
        drop(store);

        // An empty file left where the database was is a new database too.
        std::fs::remove_dir_all(dir.0.as_path()).unwrap();
        std::fs::create_dir_all(dir.0.as_path()).unwrap();
        std::fs::write(dir.db(), b"").unwrap();
        let store = open(&dir).await;
        assert_eq!(stats(&store).await.schema_version, SCHEMA_VERSION);
        assert_eq!(store.ready_depth(PARTITION).await.unwrap(), 0);
        store.close().await.unwrap();
    }
}
