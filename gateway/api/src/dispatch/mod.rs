//! Local SQLite WAL dispatch queue backed by PostgreSQL as the durable source of truth
//! (strictly default-off behind `NIGHTMAIL_RS_DISPATCH=off|shadow|on`).
//!
//! Architecture overview:
//! - PostgreSQL (`sending_emails`) is the sole durable source of truth. Commits land in Postgres
//!   first; wiping or losing the local SQLite file recovers cleanly from Postgres once
//!   `sending_emails.lease_until` expires, with zero lost queued rows and zero double-sends.
//! - `store.rs`: bundled `rusqlite` WAL store (1 dedicated OS writer thread with greedy
//!   group-commit + 1–4 read-only connections for metrics/inspection). Zero Postgres I/O.
//! - `leases.rs` (SQL prefix `disp_r9_lease_`): Postgres partition lease fencing
//!   (`dispatch_partition_leases`, monotonic `epoch`, `blue|green` slots) and fail-closed
//!   `dispatch.owner` runtime-override check (`worker` default).
//! - `puller.rs` (SQL prefix `disp_r9_pull_`): direct-session `LISTEN bane_priority` with
//!   jittered reconnect backoff + periodic sweep + batched `lease_until` staging into `store.rs`
//!   (and read-only `SELECT` in `shadow` mode).
//! - `worker.rs` (SQL prefix `disp_r9_work_`): token-bucket pacing, epoch-fenced
//!   `claimGroup`, pooled `sends::sesv2::{send_email, send_bulk_email, get_account}` (routing
//!   groups of 1 to `send_email`), strict single-attempt `SES_ACCEPTANCE_UNKNOWN` no-replay,
//!   idempotent `recordOutcomes` with local SQLite `dlq` retry, and zero-mutation/no-SES `shadow`.
//!
//! When `NIGHTMAIL_RS_DISPATCH=off` (default), [`DispatchRuntime::start`] is never invoked from
//! `main.rs` (and refuses to start if called directly): zero SQLite file is opened, zero
//! background tasks are spawned, and zero Postgres statements execute.

pub(crate) mod leases;
pub(crate) mod puller;
pub(crate) mod store;
pub(crate) mod worker;

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use crate::config::{DispatchConfig, DispatchMode, DispatchSlot};
use crate::db::Statement;
use crate::routes::Owned;
use crate::sends;

/// Local SQLite schema version recorded in `sync_state` (`key = 'schema_version'`).
pub(crate) const SCHEMA_VERSION: u32 = 1;

/// PostgreSQL `LISTEN` / `NOTIFY` wake channel shared with `api/src/runner.ts` and `db::SEND_WAKE`.
pub(crate) const NOTIFY_CHANNEL: &str = "bane_priority";

/// Stop dequeuing locally this many milliseconds before a partition lease expires so in-flight
/// `claimGroup` calls do not race a failover peer.
pub(crate) const DEFAULT_LEASE_SAFETY_MARGIN_MS: u64 = 3_000;

/// Maximum distinct partition wake keys buffered in [`WakeHub`] before collapsing to `All`.
const WAKE_MAX_KEYS: usize = 256;

/// Poll interval while waiting for [`sends::ses_in_flight`] to reach zero during graceful drain.
const SES_DRAIN_POLL: Duration = Duration::from_millis(25);

/// Upper bound on waiting for Postgres lease release during graceful shutdown.
const LEASE_RELEASE_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound on waiting for the SQLite writer thread to checkpoint and exit during shutdown.
const STORE_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Minimum drain grace when dispatch is enabled: `SES_TIMEOUT` (15 s) + 4 `recordOutcomes` attempts
/// (`1 + RECORD_MAX_RETRIES`, 15 s each) + max backoff (1.4 s) + lease release (5 s) + store close
/// (5 s) = 86.4 s, rounded to 90 s (inside the 180 s `stop_grace_period` and 150 s drain cap).
pub(crate) const DRAIN_BUDGET: Duration = Duration::from_secs(90);

/// Optional active-active shard suffix (`<index>/<count>`) on a [`PartitionKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ShardSpec {
    pub(crate) index: u16,
    pub(crate) count: u16,
}

/// Validated canonical dispatch partition key: `<12-digit-account>:<region>` or
/// `<12-digit-account>:<region>:<index>/<count>` (`1 <= count <= 256`, `index < count`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct PartitionKey {
    raw: String,
    base_len: usize,
    shard: Option<ShardSpec>,
}

impl PartitionKey {
    /// Parses a canonical hosted partition key. Rejects empty values, whitespace, non-12-digit
    /// AWS account IDs, invalid region names, leading zeros in shard indices/counts, and `index >= count`.
    #[must_use]
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.len() > 128 || !raw.is_ascii() {
            return None;
        }
        let mut parts = raw.split(':');
        let account = parts.next()?;
        let region = parts.next()?;
        let shard_raw = parts.next();
        if parts.next().is_some() {
            return None;
        }
        if account.len() != 12 || !account.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if !crate::writes::is_region_name(region) {
            return None;
        }
        let shard = match shard_raw {
            None => None,
            Some(text) => Some(parse_shard(text)?),
        };
        let base_len = account.len() + 1 + region.len();
        Some(Self {
            raw: raw.to_owned(),
            base_len,
            shard,
        })
    }

    /// Constructs an unsharded hosted partition key from an AWS account ID and region name.
    #[must_use]
    pub(crate) fn from_account_region(account_id: &str, region: &str) -> Option<Self> {
        Self::parse(&format!("{account_id}:{region}"))
    }

    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.raw
    }

    #[must_use]
    pub(crate) fn account_id(&self) -> &str {
        &self.raw[..12]
    }

    #[must_use]
    pub(crate) fn region(&self) -> &str {
        &self.raw[13..self.base_len]
    }

    /// The unsharded `<account>:<region>` key used for `pg_notify('bane_priority', ...)` and
    /// `dispatch.owner` runtime-override scopes.
    #[must_use]
    pub(crate) fn base_key(&self) -> &str {
        &self.raw[..self.base_len]
    }

    #[must_use]
    pub(crate) fn shard(&self) -> Option<ShardSpec> {
        self.shard
    }
}

impl fmt::Display for PartitionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl AsRef<str> for PartitionKey {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

fn parse_shard(text: &str) -> Option<ShardSpec> {
    let (idx_str, count_str) = text.split_once('/')?;
    let canonical_u16 = |s: &str| -> Option<u16> {
        if s.is_empty()
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return None;
        }
        s.parse::<u16>().ok()
    };
    let index = canonical_u16(idx_str)?;
    let count = canonical_u16(count_str)?;
    if !(1..=256).contains(&count) || index >= count {
        return None;
    }
    Some(ShardSpec { index, count })
}

/// Drained pending wake hints from [`WakeHub`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WakeBatch {
    None,
    Keys(Vec<String>),
    All,
}

#[derive(Default)]
struct WakeInner {
    all: bool,
    keys: HashSet<String>,
}

/// Bounded, lock-short in-process wake bridge fed by `LISTEN bane_priority` notifications and
/// (when wired) same-process Rust send commits. Never hold its mutex across `.await`.
///
/// Callers waiting in a loop should construct and enable `notified()` before calling
/// [`WakeHub::take_pending`] (or re-check [`WakeHub::take_pending`] after `notified().await`) so
/// wakes arriving between drain and await are never missed.
#[derive(Default)]
pub(crate) struct WakeHub {
    inner: Mutex<WakeInner>,
    notify: Notify,
}

impl WakeHub {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn notify(&self, key: &str) {
        if key.is_empty() || key.len() > 128 {
            return;
        }
        {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if !guard.all {
                if guard.keys.len() >= WAKE_MAX_KEYS && !guard.keys.contains(key) {
                    guard.keys.clear();
                    guard.all = true;
                } else {
                    guard.keys.insert(key.to_owned());
                }
            }
        }
        self.notify.notify_one();
    }

    pub(crate) fn notify_all(&self) {
        {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.keys.clear();
            guard.all = true;
        }
        self.notify.notify_one();
    }

    pub(crate) fn take_pending(&self) -> WakeBatch {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.all {
            guard.all = false;
            guard.keys.clear();
            WakeBatch::All
        } else if guard.keys.is_empty() {
            WakeBatch::None
        } else {
            WakeBatch::Keys(std::mem::take(&mut guard.keys).into_iter().collect())
        }
    }

    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

/// Cancel-safe, latching shutdown signal combining `main.rs`'s `SIGTERM`/`SIGINT` watch channel
/// with [`DispatchRuntime`]'s own stop handle (for explicit shutdown or `Drop`).
#[derive(Clone, Debug)]
pub(crate) struct ShutdownSignal {
    external: watch::Receiver<()>,
    local: watch::Receiver<bool>,
    triggered: bool,
}

impl ShutdownSignal {
    pub(crate) fn new(external: watch::Receiver<()>, local: watch::Receiver<bool>) -> Self {
        Self {
            external,
            local,
            triggered: false,
        }
    }

    pub(crate) fn is_triggered(&self) -> bool {
        self.triggered
            || self.external.has_changed().unwrap_or(true)
            || *self.local.borrow()
            || self.local.has_changed().is_err()
    }

    pub(crate) async fn wait(&mut self) {
        while !self.triggered {
            if self.is_triggered() {
                self.triggered = true;
                return;
            }
            tokio::select! {
                _ = self.external.changed() => {
                    self.triggered = true;
                }
                res = self.local.changed() => {
                    if res.is_err() || *self.local.borrow() {
                        self.triggered = true;
                    }
                }
            }
        }
    }
}

/// Redacted startup failure returned by [`DispatchRuntime::start`].
#[derive(Debug)]
pub(crate) enum DispatchStartError {
    Disabled,
    MissingCredentials,
    InvalidPartition,
    Store(store::StoreError),
}

impl From<store::StoreError> for DispatchStartError {
    fn from(err: store::StoreError) -> Self {
        Self::Store(err)
    }
}

impl fmt::Display for DispatchStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("dispatch runtime is disabled"),
            Self::MissingCredentials => f.write_str("dispatch runtime requires AWS credentials"),
            Self::InvalidPartition => f.write_str("dispatch runtime received invalid partition"),
            Self::Store(err) => write!(f, "dispatch store startup failed: {err}"),
        }
    }
}

impl std::error::Error for DispatchStartError {}

/// Running bare-metal dispatcher handle owned by `main.rs`.
///
/// Always call [`DispatchRuntime::shutdown`] before exiting so in-flight SESv2 calls finish,
/// partition leases release cleanly (without resetting `epoch`), and the SQLite writer checkpoints.
/// A synchronous `Drop` fallback signals stop and aborts remaining tasks if dropped early.
pub(crate) struct DispatchRuntime {
    mode: DispatchMode,
    node_id: String,
    slot: DispatchSlot,
    local_stop: Option<watch::Sender<bool>>,
    tasks: Vec<(&'static str, JoinHandle<()>)>,
    active_waves: Arc<AtomicUsize>,
    leases: Arc<leases::LeaseManager>,
    store: Arc<store::DispatchStore>,
    owned: Arc<Owned>,
    #[allow(dead_code)]
    wake: Arc<WakeHub>,
}

impl DispatchRuntime {
    /// Opens the local SQLite WAL store and spawns the managed lease, puller, and worker loops.
    ///
    /// Never opens a file or spawns tasks when `config.mode` is [`DispatchMode::Off`].
    pub(crate) async fn start(
        owned: Arc<Owned>,
        config: DispatchConfig,
        shutdown: watch::Receiver<()>,
    ) -> Result<Self, DispatchStartError> {
        if !config.mode.is_enabled() {
            return Err(DispatchStartError::Disabled);
        }
        if owned.settings.aws_credentials.is_none() {
            return Err(DispatchStartError::MissingCredentials);
        }
        let mut explicit_partitions = Vec::with_capacity(config.partitions.len());
        for raw in &config.partitions {
            let parsed = PartitionKey::parse(raw).ok_or(DispatchStartError::InvalidPartition)?;
            explicit_partitions.push(parsed);
        }
        for raw in &config.rust_partitions {
            PartitionKey::parse(raw).ok_or(DispatchStartError::InvalidPartition)?;
        }
        let node_id = config
            .node_id
            .clone()
            .unwrap_or_else(|| format!("anon-{}", uuid::Uuid::new_v4()));
        let slot = config.slot;
        let mode = config.mode;
        let listen_enabled = config.listen_postgres.is_some();

        let store =
            Arc::new(store::DispatchStore::open(store::StoreConfig::from_dispatch(&config)).await?);
        let wake = Arc::new(WakeHub::new());
        let leases = Arc::new(leases::LeaseManager::new(
            &config,
            node_id.clone(),
            explicit_partitions,
        ));
        let puller = Arc::new(puller::Puller::new(
            &config,
            Arc::clone(&store),
            Arc::clone(&leases),
            Arc::clone(&wake),
        ));
        let worker = Arc::new(worker::WorkerPool::new(
            Arc::clone(&owned),
            &config,
            Arc::clone(&store),
            Arc::clone(&leases),
            node_id.clone(),
        ));
        let active_waves = worker.active_waves();

        let (local_stop, local_rx) = watch::channel(false);
        let signal = ShutdownSignal::new(shutdown, local_rx);

        let lease_task = {
            let owned = Arc::clone(&owned);
            let leases = Arc::clone(&leases);
            let store = Arc::clone(&store);
            let signal = signal.clone();
            tokio::spawn(async move {
                leases.run(&owned.db, signal, &store).await;
            })
        };
        let puller_task = {
            let owned = Arc::clone(&owned);
            let puller = Arc::clone(&puller);
            let signal = signal.clone();
            tokio::spawn(async move {
                puller.run(&owned.db, signal).await;
            })
        };
        let worker_task = {
            let worker = Arc::clone(&worker);
            tokio::spawn(async move {
                worker.run(signal).await;
            })
        };

        crate::log::write(
            "info",
            vec![
                ("code", "DISPATCH_STARTED".into()),
                ("mode", mode.as_str().into()),
                ("slot", slot.as_str().into()),
                ("nodeId", node_id.clone().into()),
                ("pullBatch", config.pull_batch.into()),
                ("claimBatch", config.claim_batch.into()),
                ("concurrency", config.concurrency.into()),
                ("listenEnabled", listen_enabled.into()),
            ],
        );

        Ok(Self {
            mode,
            node_id,
            slot,
            local_stop: Some(local_stop),
            tasks: vec![
                ("leases", lease_task),
                ("puller", puller_task),
                ("worker", worker_task),
            ],
            active_waves,
            leases,
            store,
            owned,
            wake,
        })
    }

    /// Graceful drain up to `deadline`: signals stop, joins worker/puller/lease loops, waits for
    /// [`sends::ses_in_flight`] to hit zero, expires held partition leases (preserving monotonic
    /// `epoch`), and closes the SQLite writer thread cleanly.
    pub(crate) async fn shutdown(mut self, deadline: Instant) {
        if let Some(stop) = self.local_stop.take() {
            stop.send_replace(true);
            drop(stop);
        }

        let mut timed_out = false;
        let mut aborted_waves = 0usize;
        let tasks = std::mem::take(&mut self.tasks);
        for (name, mut handle) in tasks {
            if timed_out {
                if name == "worker" {
                    aborted_waves = self.active_waves.load(Ordering::Acquire);
                }
                handle.abort();
                continue;
            }
            match timeout_at(deadline, &mut handle).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) if !err.is_cancelled() => {
                    crate::log::write(
                        "warn",
                        vec![
                            ("code", "DISPATCH_TASK_FAILED".into()),
                            ("task", name.into()),
                        ],
                    );
                }
                Ok(Err(_)) => {}
                Err(_) => {
                    timed_out = true;
                    if name == "worker" {
                        aborted_waves = self.active_waves.load(Ordering::Acquire);
                    }
                    handle.abort();
                    crate::log::write(
                        "warn",
                        vec![
                            ("code", "DISPATCH_TASK_DRAIN_EXPIRED".into()),
                            ("task", name.into()),
                        ],
                    );
                }
            }
        }

        let wait_ses = async {
            while sends::ses_in_flight() > 0 {
                sleep(SES_DRAIN_POLL).await;
            }
        };
        if timeout_at(deadline, wait_ses).await.is_err() {
            timed_out = true;
        }
        let remaining_ses = sends::ses_in_flight();

        let mut released_leases = 0usize;
        if self.mode.is_on() {
            let budget = deadline
                .saturating_duration_since(Instant::now())
                .min(LEASE_RELEASE_TIMEOUT);
            if !budget.is_zero() {
                match timeout(budget, self.leases.release_all(&self.owned.db)).await {
                    Ok(count) => released_leases = count,
                    Err(_) => timed_out = true,
                }
            } else {
                timed_out = true;
            }
        }

        let close_budget = deadline
            .saturating_duration_since(Instant::now())
            .min(STORE_CLOSE_TIMEOUT);
        if !close_budget.is_zero() {
            if timeout(close_budget, self.store.close()).await.is_err() {
                timed_out = true;
            }
        } else {
            timed_out = true;
        }

        if timed_out || remaining_ses > 0 {
            tracing::warn!(
                code = "DISPATCH_DRAIN_EXPIRED",
                mode = self.mode.as_str(),
                slot = self.slot.as_str(),
                nodeId = self.node_id.as_str(),
                releasedLeases = u64::try_from(released_leases).unwrap_or(u64::MAX),
                aborted_waves = u64::try_from(aborted_waves).unwrap_or(u64::MAX),
                ses_in_flight = u64::try_from(remaining_ses).unwrap_or(u64::MAX),
                "dispatch shutdown drain deadline expired"
            );
        } else {
            crate::log::write(
                "info",
                vec![
                    ("code", "DISPATCH_STOPPED".into()),
                    ("mode", self.mode.as_str().into()),
                    ("slot", self.slot.as_str().into()),
                    ("nodeId", self.node_id.clone().into()),
                    ("releasedLeases", released_leases.into()),
                    ("sesInFlight", remaining_ses.into()),
                ],
            );
        }
    }
}

impl Drop for DispatchRuntime {
    fn drop(&mut self) {
        if let Some(stop) = self.local_stop.take() {
            stop.send_replace(true);
        }
        for (_, handle) in self.tasks.drain(..) {
            handle.abort();
        }
    }
}

/// Every Postgres statement registered by `dispatch/`, appended to `db::statements()` for
/// `--check-statements`. `store.rs` is SQLite-only and contributes zero Postgres statements.
pub(crate) fn statements() -> Vec<&'static Statement> {
    let mut all = Vec::new();
    all.extend(leases::statements());
    all.extend(puller::statements());
    all.extend(worker::statements());
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::path::PathBuf;

    use crate::config::Config;

    #[test]
    fn partition_key_parse_valid_and_invalid() {
        let base = PartitionKey::parse("123456789012:us-east-1").unwrap();
        assert_eq!(base.as_str(), "123456789012:us-east-1");
        assert_eq!(base.account_id(), "123456789012");
        assert_eq!(base.region(), "us-east-1");
        assert_eq!(base.base_key(), "123456789012:us-east-1");
        assert_eq!(base.shard(), None);

        let sharded = PartitionKey::parse("123456789012:eu-central-1:0/4").unwrap();
        assert_eq!(sharded.account_id(), "123456789012");
        assert_eq!(sharded.region(), "eu-central-1");
        assert_eq!(sharded.base_key(), "123456789012:eu-central-1");
        assert_eq!(sharded.shard(), Some(ShardSpec { index: 0, count: 4 }));

        let max = PartitionKey::parse("000000000000:ap-southeast-2:255/256").unwrap();
        assert_eq!(
            max.shard(),
            Some(ShardSpec {
                index: 255,
                count: 256,
            })
        );

        for bad in [
            "",
            ":us-east-1",
            "12345678901:us-east-1",
            "1234567890123:us-east-1",
            "12345678901a:us-east-1",
            "123456789012:US-EAST-1",
            "123456789012:invalid",
            "123456789012:us-east-1:",
            "123456789012:us-east-1:0/0",
            "123456789012:us-east-1:2/2",
            "123456789012:us-east-1:01/2",
            "123456789012:us-east-1:0/02",
            "123456789012:us-east-1:0/257",
            "123456789012:us-east-1:0/2:extra",
            " 123456789012:us-east-1",
        ] {
            assert_eq!(PartitionKey::parse(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn wake_hub_dedups_and_collapses_on_overflow() {
        let hub = WakeHub::new();
        assert_eq!(hub.take_pending(), WakeBatch::None);

        hub.notify("123456789012:us-east-1");
        hub.notify("123456789012:us-east-1");
        hub.notify("");
        let batch = hub.take_pending();
        assert_eq!(
            batch,
            WakeBatch::Keys(vec!["123456789012:us-east-1".to_owned()])
        );
        assert_eq!(hub.take_pending(), WakeBatch::None);

        for i in 0..=WAKE_MAX_KEYS {
            hub.notify(&format!("{i:012}:us-east-1"));
        }
        assert_eq!(hub.take_pending(), WakeBatch::All);
        assert_eq!(hub.take_pending(), WakeBatch::None);
    }

    #[tokio::test]
    async fn shutdown_signal_latches_on_external_or_local_stop() {
        let (ext_tx, ext_rx) = watch::channel(());
        let (_loc_tx, loc_rx) = watch::channel(false);
        let mut sig = ShutdownSignal::new(ext_rx, loc_rx);
        assert!(!sig.is_triggered());
        drop(ext_tx);
        sig.wait().await;
        assert!(sig.is_triggered());
        sig.wait().await;

        let (_ext_tx2, ext_rx2) = watch::channel(());
        let (loc_tx2, loc_rx2) = watch::channel(false);
        let mut sig2 = ShutdownSignal::new(ext_rx2, loc_rx2);
        loc_tx2.send_replace(true);
        drop(loc_tx2);
        sig2.wait().await;
        assert!(sig2.is_triggered());
    }

    #[tokio::test]
    async fn start_refuses_off_mode_without_touching_filesystem() {
        tokio_rustls::rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let cfg = Config::load(|name| match name {
            "NIGHTMAIL_TS_UPSTREAM" => Some(OsString::from("http://127.0.0.1:8787")),
            "DATABASE_URL" => Some(OsString::from("postgres://api@127.0.0.1:5432/nightmail")),
            "MULTI_TENANT" => Some(OsString::from("true")),
            "ENABLE_LIVE_SES" => Some(OsString::from("true")),
            "AWS_ACCESS_KEY_ID" => Some(OsString::from("AKIAIOSFODNN7EXAMPLE")),
            "AWS_SECRET_ACCESS_KEY" => Some(OsString::from("secret")),
            _ => None,
        })
        .unwrap();
        let owned = Arc::new(Owned::new(cfg.owned.unwrap()).unwrap());
        let bogus_dir = PathBuf::from(format!("/nonexistent-nm-dispatch-{}", uuid::Uuid::new_v4()))
            .join("q.db");
        let mut dispatch_cfg = DispatchConfig::default_for_test(bogus_dir.clone());
        dispatch_cfg.mode = DispatchMode::Off;
        let (_tx, rx) = watch::channel(());
        let err = DispatchRuntime::start(owned, dispatch_cfg, rx)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, DispatchStartError::Disabled));
        assert!(!bogus_dir.exists());
    }

    #[test]
    fn watermarks_and_lease_freshness_bounds() {
        assert_eq!(puller::Puller::watermarks(0.0), (64, 256));
        assert_eq!(puller::Puller::watermarks(-5.0), (64, 256));
        assert_eq!(puller::Puller::watermarks(f64::NAN), (64, 256));
        assert_eq!(puller::Puller::watermarks(10.0), (64, 256));
        assert_eq!(puller::Puller::watermarks(200.0), (300, 800));
        assert_eq!(puller::Puller::watermarks(1_000.0), (1_500, 4_000));
        assert_eq!(puller::Puller::watermarks(200_000.0), (150_000, 400_000));

        let now = Instant::now();
        let lease = leases::OwnedLease {
            partition: PartitionKey::parse("123456789012:us-east-1").unwrap(),
            owner_host: "dispatch-1".to_owned(),
            owner_slot: DispatchSlot::Blue,
            epoch: 1,
            acquired_at: now,
            ttl: Duration::from_secs(15),
            safety_margin: Duration::from_secs(3),
        };
        assert!(lease.is_fresh_at(now));
        assert!(lease.is_fresh_at(now + Duration::from_millis(11_999)));
        assert!(!lease.is_fresh_at(now + Duration::from_secs(12)));
        assert!(!lease.is_fresh_at(now + Duration::from_secs(20)));
    }

    #[test]
    fn statement_names_use_r9_prefixes_and_are_unique() {
        for s in leases::statements() {
            assert!(s.name.starts_with("disp_r9_lease_"), "{}", s.name);
        }
        for s in puller::statements() {
            assert!(s.name.starts_with("disp_r9_pull_"), "{}", s.name);
        }
        for s in worker::statements() {
            assert!(s.name.starts_with("disp_r9_work_"), "{}", s.name);
        }
        let all = statements();
        let mut names: Vec<_> = all.iter().map(|s| s.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len());
    }

    #[test]
    fn drain_budget_covers_ses_and_record_retries_within_stop_grace() {
        let max_backoff_ms: u64 = (0..worker::RECORD_MAX_RETRIES)
            .map(|attempt| 200_u64 << attempt)
            .sum();
        let required = sends::sesv2::SES_TIMEOUT
            + crate::db::STATEMENT_DEADLINE * (1 + worker::RECORD_MAX_RETRIES)
            + Duration::from_millis(max_backoff_ms)
            + LEASE_RELEASE_TIMEOUT
            + STORE_CLOSE_TIMEOUT;
        assert!(
            DRAIN_BUDGET >= required,
            "DRAIN_BUDGET ({DRAIN_BUDGET:?}) < required ({required:?})"
        );
        assert!(
            DRAIN_BUDGET <= Duration::from_secs(150),
            "DRAIN_BUDGET ({DRAIN_BUDGET:?}) exceeds 150 s drain cap"
        );
    }

    #[tokio::test]
    async fn active_wave_guard_tracks_completion_abort_and_panic() {
        let counter = Arc::new(AtomicUsize::new(0));
        {
            let _a = worker::ActiveWaveGuard::enter(Arc::clone(&counter));
            let _b = worker::ActiveWaveGuard::enter(Arc::clone(&counter));
            assert_eq!(counter.load(Ordering::Acquire), 2);
        }
        assert_eq!(counter.load(Ordering::Acquire), 0);

        let panic_counter = Arc::clone(&counter);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = worker::ActiveWaveGuard::enter(panic_counter);
            assert_eq!(counter.load(Ordering::Acquire), 1);
            panic!("boom");
        }));
        assert!(panicked.is_err());
        assert_eq!(counter.load(Ordering::Acquire), 0);

        // Spawn two waves (one left unpolled, one running) and abort both.
        let mut set = tokio::task::JoinSet::new();
        let started = Arc::new(Notify::new());
        let g1 = worker::ActiveWaveGuard::enter(Arc::clone(&counter));
        let s1 = Arc::clone(&started);
        set.spawn(async move {
            let _g = g1;
            s1.notify_one();
            std::future::pending::<()>().await;
        });
        started.notified().await;
        let g2 = worker::ActiveWaveGuard::enter(Arc::clone(&counter));
        set.spawn(async move {
            let _g = g2;
            std::future::pending::<()>().await;
        });
        assert_eq!(counter.load(Ordering::Acquire), 2);
        set.abort_all();
        while set.join_next().await.is_some() {}
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }
}
