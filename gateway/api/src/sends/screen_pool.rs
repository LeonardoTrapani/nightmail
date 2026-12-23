//! Bounded blocking-pool runner for send-path HTML screening and rendering.
//!
//! Moves synchronous HTML/CSS inspection, URL validation, block rendering, and screening off Tokio
//! async worker threads onto `tokio::task::spawn_blocking` under:
//! - a per-workspace concurrency semaphore ([`SEND_SCREEN_PER_WORKSPACE`]), acquired first with
//!   a bounded wait ([`ACQUIRE_TIMEOUT`]) so bursts drain smoothly while one workspace cannot
//!   starve others (map capped at [`MAX_WORKSPACE_SLOTS`], per-workspace ref count capped at
//!   `MAX_WORKSPACE_WAITERS`, shrinking once empty above `WORKSPACE_SLOTS_SHRINK_THRESHOLD`);
//! - a global concurrency semaphore ([`SEND_SCREEN_CONCURRENCY`]) acquired with a bounded wait
//!   ([`ACQUIRE_TIMEOUT`]);
//! - a single shared per-request cooperative wall-clock deadline installed via
//!   [`crate::html::with_budget`] and wrapped in an outer join timeout with [`CancelOnDrop`].
//!
//! Both RAII concurrency guards move into the blocking closure so a slow or timed-out task keeps
//! holding its slot until the worker thread exits or unwinds.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use tokio::sync::Semaphore;

use crate::respond::Failure;

/// Maximum concurrent send-path HTML screening tasks on Tokio's blocking pool across all workspaces.
pub(crate) const SEND_SCREEN_CONCURRENCY: usize = 16;
/// Maximum concurrent send-path HTML screening tasks allowed per workspace.
pub(crate) const SEND_SCREEN_PER_WORKSPACE: u8 = 8;
/// Hard cap on tracked workspace entries in [`WorkspaceSlots`].
pub(crate) const MAX_WORKSPACE_SLOTS: usize = 4_096;
/// Hard cap on concurrent holders + queued waiters for a single workspace.
const MAX_WORKSPACE_WAITERS: usize = 256;
/// Shrink the workspace slot map back to `WORKSPACE_SLOTS_SHRINK_TO` when empty above this capacity.
const WORKSPACE_SLOTS_SHRINK_THRESHOLD: usize = 256;
const WORKSPACE_SLOTS_SHRINK_TO: usize = 64;
/// Maximum wait for a global blocking-pool permit before shedding with `503 SCREENING_BUSY`.
const ACQUIRE_TIMEOUT: Duration = Duration::from_millis(150);
/// Grace margin added to the remaining cooperative budget for the outer `JoinHandle` timeout.
const OUTER_GRACE: Duration = Duration::from_millis(250);

/// Cooperative wall-clock budget for a single-item send request.
#[cfg(not(test))]
pub(crate) const SINGLE_BUDGET: Duration = Duration::from_millis(500);
#[cfg(test)]
pub(crate) const SINGLE_BUDGET: Duration = Duration::from_millis(5_000);

/// Per-HTML-item batch budget multiplier and overall batch ceiling.
#[cfg(not(test))]
const BATCH_ITEM_BUDGET_MS: u64 = 250;
#[cfg(not(test))]
const BATCH_MAX_BUDGET: Duration = Duration::from_millis(2_000);
#[cfg(test)]
const BATCH_ITEM_BUDGET_MS: u64 = 1_000;
#[cfg(test)]
const BATCH_MAX_BUDGET: Duration = Duration::from_millis(10_000);

static GLOBAL_POOL: LazyLock<ScreenPool> = LazyLock::new(|| {
    ScreenPool::new(
        SEND_SCREEN_PER_WORKSPACE,
        MAX_WORKSPACE_SLOTS,
        SEND_SCREEN_CONCURRENCY,
        ACQUIRE_TIMEOUT,
        OUTER_GRACE,
    )
});

/// Computes the shared cooperative deadline duration for a single send (`500 ms` in prod) or batch
/// send (`min(2_000 ms, max(500 ms, 250 ms * html_items.max(1)))` in prod).
pub(crate) fn request_budget(batch: bool, html_items: usize) -> Duration {
    if !batch {
        return SINGLE_BUDGET;
    }
    let count = u64::try_from(html_items.max(1)).unwrap_or(u64::MAX);
    Duration::from_millis(BATCH_ITEM_BUDGET_MS.saturating_mul(count))
        .max(SINGLE_BUDGET)
        .min(BATCH_MAX_BUDGET)
}

/// Retryable `503 SCREENING_BUSY` returned when a workspace's concurrency cap (or tracked-workspace
/// table cap) is reached.
fn workspace_busy_failure() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "SCREENING_BUSY",
        "Too many HTML screening requests are already running for this workspace. Retry shortly.",
    )
    .retry("1")
}

/// Retryable `503 SCREENING_BUSY` returned when the global screening blocking pool is saturated.
pub(crate) fn pool_busy_failure() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "SCREENING_BUSY",
        "HTML screening is temporarily busy. Retry shortly.",
    )
    .retry("1")
}

/// Returns `true` for transient overload/timeout failures produced by this pool or `html_screen`.
pub(crate) fn is_screening_overload(failure: &Failure) -> bool {
    failure.code == "SCREENING_BUSY" || failure.code == "SCREENING_TIMEOUT"
}

/// Poison-safe per-workspace active-slot tracker with a hard cap on distinct tracked workspaces.
struct WorkspaceEntry {
    sem: Arc<Semaphore>,
    refs: usize,
}

struct WorkspaceSlots {
    active: Arc<Mutex<HashMap<String, WorkspaceEntry>>>,
    per_workspace: u8,
    max_workspaces: usize,
}

/// RAII ref-count guard keeping a workspace's semaphore entry alive while held or awaited.
struct WorkspaceRef {
    active: Arc<Mutex<HashMap<String, WorkspaceEntry>>>,
    workspace: String,
    sem: Arc<Semaphore>,
}

/// RAII guard releasing the workspace semaphore permit before decrementing the map entry ref count.
struct WorkspaceSlot {
    _permit: tokio::sync::OwnedSemaphorePermit,
    _entry: WorkspaceRef,
}

impl WorkspaceSlots {
    fn new(per_workspace: u8, max_workspaces: usize) -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
            per_workspace,
            max_workspaces,
        }
    }

    fn pin(&self, workspace: &str) -> Option<WorkspaceRef> {
        if self.per_workspace == 0 {
            return None;
        }
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let (owned, sem) = if let Some(entry) = active.get_mut(workspace) {
            if entry.refs >= MAX_WORKSPACE_WAITERS {
                return None;
            }
            entry.refs += 1;
            (workspace.to_owned(), Arc::clone(&entry.sem))
        } else {
            if active.len() >= self.max_workspaces {
                return None;
            }
            let owned = workspace.to_owned();
            let sem = Arc::new(Semaphore::new(usize::from(self.per_workspace)));
            active.insert(
                owned.clone(),
                WorkspaceEntry {
                    sem: Arc::clone(&sem),
                    refs: 1,
                },
            );
            (owned, sem)
        };
        Some(WorkspaceRef {
            active: Arc::clone(&self.active),
            workspace: owned,
            sem,
        })
    }

    async fn acquire_timeout(&self, workspace: &str, wait: Duration) -> Option<WorkspaceSlot> {
        let entry = self.pin(workspace)?;
        let permit = match Arc::clone(&entry.sem).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                if wait.is_zero() {
                    return None;
                }
                tokio::time::timeout(wait, Arc::clone(&entry.sem).acquire_owned())
                    .await
                    .ok()?
                    .ok()?
            }
        };
        Some(WorkspaceSlot {
            _permit: permit,
            _entry: entry,
        })
    }

    #[cfg(test)]
    fn try_acquire(&self, workspace: &str) -> Option<WorkspaceSlot> {
        let entry = self.pin(workspace)?;
        let permit = Arc::clone(&entry.sem).try_acquire_owned().ok()?;
        Some(WorkspaceSlot {
            _permit: permit,
            _entry: entry,
        })
    }

    #[cfg(test)]
    fn stats(&self) -> (usize, usize) {
        let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        (active.len(), active.capacity())
    }
}

impl Drop for WorkspaceRef {
    fn drop(&mut self) {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = active.get_mut(&self.workspace) {
            if entry.refs > 1 {
                entry.refs -= 1;
            } else {
                active.remove(&self.workspace);
            }
        }
        if active.is_empty() && active.capacity() > WORKSPACE_SLOTS_SHRINK_THRESHOLD {
            active.shrink_to(WORKSPACE_SLOTS_SHRINK_TO);
        }
    }
}

/// Signals cooperative cancellation and aborts a queued blocking task on timeout or caller drop.
struct CancelOnDrop<T> {
    cancel: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<T>,
}

impl<T> Drop for CancelOnDrop<T> {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.handle.abort();
    }
}

/// Bounded blocking-pool execution gate combining per-workspace slots and a global semaphore.
struct ScreenPool {
    workspaces: WorkspaceSlots,
    global: Arc<Semaphore>,
    acquire_timeout: Duration,
    outer_grace: Duration,
}

impl ScreenPool {
    fn new(
        per_workspace: u8,
        max_workspaces: usize,
        concurrency: usize,
        acquire_timeout: Duration,
        outer_grace: Duration,
    ) -> Self {
        Self {
            workspaces: WorkspaceSlots::new(per_workspace, max_workspaces),
            global: Arc::new(Semaphore::new(concurrency)),
            acquire_timeout,
            outer_grace,
        }
    }

    async fn run_with_deadline<T, F>(
        &self,
        workspace: &str,
        deadline: Instant,
        work: F,
    ) -> Result<T, Failure>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, Failure> + Send + 'static,
    {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(crate::html_screen::timeout_failure());
        };
        if remaining.is_zero() {
            return Err(crate::html_screen::timeout_failure());
        }
        // Acquire the per-workspace slot first (with a bounded wait) so bursts drain smoothly
        // while one workspace cannot starve others or hold a global permit while queued.
        let wait_ws = self.acquire_timeout.min(remaining);
        let Some(workspace_slot) = self.workspaces.acquire_timeout(workspace, wait_ws).await else {
            return Err(
                if remaining < self.acquire_timeout && Instant::now() >= deadline {
                    crate::html_screen::timeout_failure()
                } else {
                    workspace_busy_failure()
                },
            );
        };
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(crate::html_screen::timeout_failure());
        };
        if remaining.is_zero() {
            return Err(crate::html_screen::timeout_failure());
        }
        let wait = self.acquire_timeout.min(remaining);
        let global_permit =
            match tokio::time::timeout(wait, Arc::clone(&self.global).acquire_owned()).await {
                Ok(Ok(permit)) => permit,
                Ok(Err(_closed)) => return Err(pool_busy_failure()),
                Err(_elapsed) => {
                    return Err(
                        if remaining < self.acquire_timeout && Instant::now() >= deadline {
                            crate::html_screen::timeout_failure()
                        } else {
                            pool_busy_failure()
                        },
                    );
                }
            };
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(crate::html_screen::timeout_failure());
        };
        if remaining.is_zero() {
            return Err(crate::html_screen::timeout_failure());
        }
        let outer = remaining.saturating_add(self.outer_grace);
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let handle = tokio::task::spawn_blocking(move || {
            let _workspace_slot = workspace_slot;
            let _global_permit = global_permit;
            crate::html::with_budget(Some(deadline), Some(worker_cancel), work)
        });
        let mut guard = CancelOnDrop { cancel, handle };
        match tokio::time::timeout(outer, &mut guard.handle).await {
            Ok(Ok(result)) => result,
            Ok(Err(err)) => {
                if err.is_panic() {
                    tracing::error!(code = "SCREENING_PANIC", "send screening worker panicked");
                }
                Err(crate::html_screen::timeout_failure())
            }
            Err(_) => Err(crate::html_screen::timeout_failure()),
        }
    }
}

/// Shared per-request blocking-pool screening budget and workspace identity.
///
/// Tracks remaining screening duration rather than a fixed construction-time deadline so async
/// database and classifier round trips between screening phases do not consume the budget, while
/// total time spent waiting on and running inside `run()` across all phases (and clones) stays
/// capped at the configured request budget.
#[derive(Clone, Debug)]
pub(crate) struct SendScreenBudget {
    workspace: String,
    remaining_ns: Arc<AtomicU64>,
}

struct SpendGuard<'a> {
    remaining_ns: &'a AtomicU64,
    started: Instant,
}

impl Drop for SpendGuard<'_> {
    fn drop(&mut self) {
        let spent = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        if spent > 0 {
            let mut cur = self.remaining_ns.load(Ordering::Relaxed);
            while cur > 0 {
                match self.remaining_ns.compare_exchange_weak(
                    cur,
                    cur.saturating_sub(spent),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(next) => cur = next,
                }
            }
        }
    }
}

impl SendScreenBudget {
    /// Creates a budget for a single-item send request (`SINGLE_BUDGET`).
    pub(crate) fn single(workspace: impl Into<String>) -> Self {
        Self::with_duration(workspace, SINGLE_BUDGET)
    }

    /// Creates a budget sized for either a single send or a batch of `html_items` HTML messages.
    pub(crate) fn for_request(
        workspace: impl Into<String>,
        batch: bool,
        html_items: usize,
    ) -> Self {
        Self::with_duration(workspace, request_budget(batch, html_items))
    }

    fn with_duration(workspace: impl Into<String>, budget: Duration) -> Self {
        let ns = u64::try_from(budget.as_nanos()).unwrap_or(u64::MAX);
        Self {
            workspace: workspace.into(),
            remaining_ns: Arc::new(AtomicU64::new(ns)),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_deadline(workspace: impl Into<String>, deadline: Instant) -> Self {
        Self::with_duration(
            workspace,
            deadline.saturating_duration_since(Instant::now()),
        )
    }

    /// Runs synchronous HTML screening/rendering on Tokio's blocking pool under this request's
    /// workspace slot, the global semaphore, and the remaining shared cooperative budget.
    pub(crate) async fn run<T, F>(&self, work: F) -> Result<T, Failure>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, Failure> + Send + 'static,
    {
        self.run_on(&GLOBAL_POOL, work).await
    }

    async fn run_on<T, F>(&self, pool: &ScreenPool, work: F) -> Result<T, Failure>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, Failure> + Send + 'static,
    {
        let rem = Duration::from_nanos(self.remaining_ns.load(Ordering::Relaxed));
        if rem.is_zero() {
            return Err(crate::html_screen::timeout_failure());
        }
        let started = Instant::now();
        let deadline = started.checked_add(rem).unwrap_or(started);
        let _spend = SpendGuard {
            remaining_ns: &self.remaining_ns,
            started,
        };
        pool.run_with_deadline(&self.workspace, deadline, work)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    fn assert_busy(failure: &Failure) {
        assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(failure.code, "SCREENING_BUSY");
        assert!(failure.known);
        assert!(failure.retryable);
        assert_eq!(failure.retry_after, Some("1"));
    }

    fn assert_timeout(failure: &Failure) {
        assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(failure.code, "SCREENING_TIMEOUT");
        assert!(failure.known);
        assert!(failure.retryable);
        assert_eq!(failure.retry_after, Some("1"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn budget_excludes_idle_io_between_phases_and_caps_total_screening_time() {
        let pool = ScreenPool::new(
            4,
            4,
            64,
            Duration::from_millis(50),
            Duration::from_millis(50),
        );
        let budget = SendScreenBudget::with_duration("ws_io", Duration::from_millis(300));
        // Warm up the Tokio blocking pool thread before measuring tight sleeps on macOS.
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        // Long idle wait before/between screening phases (e.g. DB/HTTP I/O) does not consume budget.
        tokio::time::sleep(Duration::from_millis(350)).await;
        let first = budget
            .run_on(&pool, || {
                std::thread::sleep(Duration::from_millis(30));
                Ok(1_u8)
            })
            .await
            .unwrap();
        assert_eq!(first, 1);
        tokio::time::sleep(Duration::from_millis(350)).await;
        let second = budget
            .run_on(&pool, || {
                std::thread::sleep(Duration::from_millis(30));
                Ok(2_u8)
            })
            .await
            .unwrap();
        assert_eq!(second, 2);
        // Combined screening work past 300 ms exhausts the shared budget (including across clones).
        let cloned = budget.clone();
        let third = cloned
            .run_on(&pool, || {
                while crate::html::check_budget_now() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err::<(), _>(crate::html_screen::timeout_failure())
            })
            .await
            .unwrap_err();
        assert_timeout(&third);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn per_workspace_cap_allows_four_rejects_fifth_isolates_others_and_cleans_up() {
        let pool = Arc::new(ScreenPool::new(
            SEND_SCREEN_PER_WORKSPACE,
            MAX_WORKSPACE_SLOTS,
            SEND_SCREEN_CONCURRENCY,
            Duration::from_millis(150),
            Duration::from_millis(250),
        ));
        let deadline = Instant::now() + Duration::from_secs(5);
        let per = usize::from(SEND_SCREEN_PER_WORKSPACE);
        let entered = Arc::new(Barrier::new(per + 1));
        let release = Arc::new(Barrier::new(per + 1));
        let mut handles = Vec::new();
        for _ in 0..per {
            let p = Arc::clone(&pool);
            let e = Arc::clone(&entered);
            let r = Arc::clone(&release);
            handles.push(tokio::spawn(async move {
                p.run_with_deadline("ws_a", deadline, move || {
                    e.wait();
                    r.wait();
                    Ok(())
                })
                .await
            }));
        }
        entered.wait();

        // Extra concurrent task for the same workspace fails with 503 SCREENING_BUSY after waiting.
        let extra = pool
            .run_with_deadline("ws_a", deadline, || Ok(()))
            .await
            .unwrap_err();
        assert_busy(&extra);

        // Waiter succeeds when a slot frees within acquire_timeout.
        let fast_pool = Arc::new(ScreenPool::new(
            1,
            MAX_WORKSPACE_SLOTS,
            4,
            Duration::from_millis(300),
            Duration::from_millis(250),
        ));
        let held = fast_pool.workspaces.try_acquire("ws_burst").unwrap();
        let fp = Arc::clone(&fast_pool);
        let burst = tokio::spawn(async move {
            fp.run_with_deadline("ws_burst", Instant::now() + Duration::from_secs(2), || {
                Ok(99_u8)
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(held);
        assert_eq!(burst.await.unwrap().unwrap(), 99);
        assert_eq!(fast_pool.workspaces.stats().0, 0);

        // Dropping a queued waiter cleans up its map entry when the holder exits.
        let held2 = fast_pool.workspaces.try_acquire("ws_cancel").unwrap();
        let fp2 = Arc::clone(&fast_pool);
        let waiter = tokio::spawn(async move {
            fp2.workspaces
                .acquire_timeout("ws_cancel", Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        waiter.abort();
        assert!(waiter.await.is_err());
        drop(held2);
        assert_eq!(fast_pool.workspaces.stats().0, 0);

        // An independent workspace succeeds while ws_a is saturated.
        let other = pool.run_with_deadline("ws_b", deadline, || Ok(42)).await;
        assert_eq!(other.unwrap(), 42);

        release.wait();
        for h in handles {
            h.await.unwrap().unwrap();
        }
        assert_eq!(pool.workspaces.stats().0, 0);

        // A panic inside the blocking closure releases both guards and maps JoinError to timeout.
        let panicked = pool
            .run_with_deadline("ws_a", deadline, || -> Result<(), Failure> {
                panic!("simulated worker panic");
            })
            .await
            .unwrap_err();
        assert_timeout(&panicked);
        assert_eq!(pool.workspaces.stats().0, 0);
        assert_eq!(pool.global.available_permits(), SEND_SCREEN_CONCURRENCY);
    }

    #[test]
    fn max_workspace_slots_caps_distinct_entries_and_shrinks_when_empty() {
        let slots = WorkspaceSlots::new(2, 2);
        let a1 = slots.try_acquire("ws_1").unwrap();
        let b1 = slots.try_acquire("ws_2").unwrap();
        // Distinct 3rd workspace is rejected while existing workspaces can still take their 2nd slot.
        assert!(slots.try_acquire("ws_3").is_none());
        let a2 = slots.try_acquire("ws_1").unwrap();
        assert!(slots.try_acquire("ws_1").is_none());

        drop(b1);
        let c1 = slots.try_acquire("ws_3").unwrap();
        drop((a1, a2, c1));
        assert_eq!(slots.stats().0, 0);

        let capped = ScreenPool::new(
            2,
            1,
            4,
            Duration::from_millis(50),
            Duration::from_millis(50),
        );
        let held = capped.workspaces.try_acquire("ws_only").unwrap();
        assert!(capped.workspaces.try_acquire("ws_overflow").is_none());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let err = rt
            .block_on(capped.run_with_deadline(
                "ws_overflow",
                Instant::now() + Duration::from_secs(1),
                || Ok(()),
            ))
            .unwrap_err();
        assert_busy(&err);
        drop(held);
        assert_eq!(capped.workspaces.stats().0, 0);

        // Map capacity shrinks once all entries drain after exceeding 256 slots.
        let large = WorkspaceSlots::new(1, 512);
        let held: Vec<WorkspaceSlot> = (0..300)
            .map(|i| large.try_acquire(&format!("ws_{i}")).unwrap())
            .collect();
        let (len, cap_before) = large.stats();
        assert_eq!(len, 300);
        assert!(cap_before > WORKSPACE_SLOTS_SHRINK_THRESHOLD);
        drop(held);
        let (len_after, cap_after) = large.stats();
        assert_eq!(len_after, 0);
        assert!(cap_after < cap_before);
        assert!(cap_after <= WORKSPACE_SLOTS_SHRINK_THRESHOLD);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn global_semaphore_timeout_returns_busy_and_releases_workspace_slot() {
        let pool = Arc::new(ScreenPool::new(
            4,
            16,
            2,
            Duration::from_millis(40),
            Duration::from_millis(100),
        ));
        let deadline = Instant::now() + Duration::from_secs(5);
        let held = Arc::clone(&pool.global)
            .acquire_many_owned(2)
            .await
            .unwrap();

        let err = pool
            .run_with_deadline("ws_wait", deadline, || Ok(()))
            .await
            .unwrap_err();
        assert_busy(&err);
        // Workspace slot must be released when global permit acquisition times out.
        assert_eq!(pool.workspaces.stats().0, 0);

        drop(held);
        assert_eq!(
            pool.run_with_deadline("ws_wait", deadline, || Ok(7))
                .await
                .unwrap(),
            7
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shared_deadline_stops_batch_early_and_is_not_extended_by_default_budget() {
        let pool = ScreenPool::new(
            4,
            16,
            4,
            Duration::from_millis(150),
            Duration::from_millis(250),
        );
        let started = Instant::now();
        let deadline = started + Duration::from_millis(60);
        let processed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let processed_worker = Arc::clone(&processed);

        let err = pool
            .run_with_deadline("ws_batch", deadline, move || -> Result<(), Failure> {
                for _ in 0..100 {
                    if !crate::html::check_budget_now() {
                        return Err(crate::html_screen::timeout_failure());
                    }
                    // `html_screen::inspect_html_supported` wraps in `with_default_budget` (30 s in
                    // tests); the tighter 60 ms batch deadline must still win.
                    match crate::html_screen::inspect_html_supported("<p>Hello</p>") {
                        crate::html_screen::HtmlSupport::TimedOut => {
                            return Err(crate::html_screen::timeout_failure());
                        }
                        crate::html_screen::HtmlSupport::Ok
                        | crate::html_screen::HtmlSupport::OverLimit
                        | crate::html_screen::HtmlSupport::PassThrough => {}
                    }
                    crate::html::with_default_budget(Duration::from_secs(60), || {
                        std::thread::sleep(Duration::from_millis(20));
                    });
                    processed_worker.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            })
            .await
            .unwrap_err();
        assert_timeout(&err);
        let count = processed.load(Ordering::Relaxed);
        assert!(count < 20, "batch did not stop early: processed {count}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "tighter deadline was extended: {:?}",
            started.elapsed()
        );

        // A subsequent phase sharing the same expired deadline fails immediately without running work.
        let ran_second = Arc::new(AtomicBool::new(false));
        let ran_second_worker = Arc::clone(&ran_second);
        let second = pool
            .run_with_deadline("ws_batch", deadline, move || {
                ran_second_worker.store(true, Ordering::Relaxed);
                Ok(())
            })
            .await
            .unwrap_err();
        assert_timeout(&second);
        assert!(!ran_second.load(Ordering::Relaxed));

        // Explicit `SendScreenBudget::with_deadline` in the past also rejects with timeout.
        let expired = SendScreenBudget::with_deadline(
            "ws_expired",
            Instant::now()
                .checked_sub(Duration::from_millis(1))
                .unwrap(),
        );
        assert_timeout(&expired.run(|| Ok(())).await.unwrap_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_on_drop_cancels_running_task_on_drop_and_outer_timeout() {
        let pool = Arc::new(ScreenPool::new(
            4,
            16,
            4,
            Duration::from_millis(150),
            Duration::from_millis(40),
        ));

        // 1. Caller future dropped while blocking worker is running.
        let entered = Arc::new(Barrier::new(2));
        let observed_cancel = Arc::new(AtomicBool::new(false));
        let done = Arc::new(tokio::sync::Notify::new());
        {
            let p = Arc::clone(&pool);
            let e = Arc::clone(&entered);
            let obs = Arc::clone(&observed_cancel);
            let d = Arc::clone(&done);
            let deadline = Instant::now() + Duration::from_secs(10);
            let fut = tokio::spawn(async move {
                drop(
                    p.run_with_deadline("ws_drop", deadline, move || {
                        e.wait();
                        for _ in 0..200 {
                            if !crate::html::check_budget_now() {
                                obs.store(true, Ordering::Relaxed);
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        d.notify_one();
                        Ok(())
                    })
                    .await,
                );
            });
            entered.wait();
            fut.abort();
            drop(fut.await);
        }
        tokio::time::timeout(Duration::from_secs(2), done.notified())
            .await
            .unwrap();
        assert!(observed_cancel.load(Ordering::Relaxed));

        // 2. Outer timeout fires when blocking work ignores the cooperative deadline until woken.
        let observed_outer = Arc::new(AtomicBool::new(false));
        let obs_w = Arc::clone(&observed_outer);
        let done_outer = Arc::new(tokio::sync::Notify::new());
        let done_w = Arc::clone(&done_outer);
        let deadline = Instant::now() + Duration::from_millis(20);
        let err = pool
            .run_with_deadline("ws_outer", deadline, move || {
                std::thread::sleep(Duration::from_millis(100));
                obs_w.store(!crate::html::check_budget_now(), Ordering::Relaxed);
                done_w.notify_one();
                Ok(())
            })
            .await
            .unwrap_err();
        assert_timeout(&err);
        tokio::time::timeout(Duration::from_secs(2), done_outer.notified())
            .await
            .unwrap();
        assert!(observed_outer.load(Ordering::Relaxed));
        // Wait briefly for closure epilogue to drop the RAII guards.
        for _ in 0..50 {
            if pool.workspaces.stats().0 == 0 && pool.global.available_permits() == 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(pool.workspaces.stats().0, 0);
        assert_eq!(pool.global.available_permits(), 4);
    }

    #[test]
    fn request_budget_scales_and_caps_batches() {
        assert_eq!(request_budget(false, 100), SINGLE_BUDGET);
        assert_eq!(request_budget(true, 0), SINGLE_BUDGET);
        assert_eq!(request_budget(true, 1), SINGLE_BUDGET);
        assert_eq!(request_budget(true, 100), BATCH_MAX_BUDGET);
    }
}
