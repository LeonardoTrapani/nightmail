//! Whether the things a message needs are working. A dependency whose real calls have only failed for 30 seconds makes the
//! server not ready: the listener then greets `421` and fails its health check, so senders go to the next MX. No real
//! traffic is left to notice recovery then, so a probe looks every 5 seconds.
use std::time::Duration;
use tokio::{
    sync::watch,
    time::{Instant, sleep_until, timeout},
};

/// How long a dependency may have only failed.
const FAILING: Duration = Duration::from_secs(30);
/// Between probes of a failed dependency, and the most one probe may take.
pub const PROBE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
pub enum Dependency {
    /// The API's host lookups and its commits are judged apart: either may work while the other fails.
    Lookup,
    Commit,
    Store,
    Scanner,
}

#[derive(Default)]
struct State {
    /// The first failure since the last success.
    since: Option<Instant>,
    down: bool,
}

#[derive(Default)]
pub struct Ready {
    lookup: watch::Sender<State>,
    commit: watch::Sender<State>,
    store: watch::Sender<State>,
    scanner: watch::Sender<State>,
}
impl Ready {
    fn state(&self, dependency: Dependency) -> &watch::Sender<State> {
        match dependency {
            Dependency::Lookup => &self.lookup,
            Dependency::Commit => &self.commit,
            Dependency::Store => &self.store,
            Dependency::Scanner => &self.scanner,
        }
    }
    pub fn ready(&self) -> bool {
        [&self.lookup, &self.commit, &self.store, &self.scanner]
            .iter()
            .all(|state| !state.borrow().down)
    }
    /// The names of the dependencies that are down.
    pub fn down(&self) -> Vec<&'static str> {
        let all = [
            ("lookup", &self.lookup),
            ("commit", &self.commit),
            ("store", &self.store),
            ("scanner", &self.scanner),
        ];
        let down = all.into_iter().filter(|(_, state)| state.borrow().down);
        down.map(|(name, _)| name).collect()
    }
    /// One real call's result, however long it took. Only a failure can turn the server not ready, so a single one
    /// followed by a quiet half minute doesn't.
    pub fn report(&self, dependency: Dependency, ok: bool) {
        self.state(dependency).send_if_modified(|state| {
            let was = state.down;
            if ok {
                *state = State::default();
            } else {
                let since = *state.since.get_or_insert_with(Instant::now);
                state.down |= since.elapsed() >= FAILING;
            }
            if state.down != was {
                tracing::warn!(?dependency, working = !state.down, "MX_DEPENDENCY");
            }
            state.down != was
        });
    }
    /// Not working from now until a success: for a dependency that hasn't answered yet when the server starts.
    pub fn fail(&self, dependency: Dependency) {
        self.state(dependency).send_if_modified(|state| {
            let was = state.down;
            state.since.get_or_insert_with(Instant::now);
            state.down = true;
            if !was {
                tracing::warn!(?dependency, working = false, "MX_DEPENDENCY");
            }
            !was
        });
    }
    /// Probes one dependency while it is failed; never returns.
    pub async fn watch<F: Future<Output = bool>>(
        &self,
        dependency: Dependency,
        probe: impl Fn() -> F,
    ) {
        let mut state = self.state(dependency).subscribe();
        while state.wait_for(|state| state.down).await.is_ok() {
            let next = Instant::now() + PROBE;
            if timeout(PROBE, probe()).await == Ok(true) {
                self.report(dependency, true);
            }
            sleep_until(next).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    };
    use tokio::time::{advance, sleep};

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[tokio::test(start_paused = true)]
    async fn scattered_failures_and_slow_successes_stay_ready() {
        let ready = Ready::default();
        for _ in 0..100 {
            ready.report(Dependency::Store, false);
            advance(secs(29)).await;
            ready.report(Dependency::Store, false);
            assert!(ready.ready());
            ready.report(Dependency::Store, true);
        }
        // A call that takes a minute and succeeds, and one failure before a quiet minute.
        for _ in 0..10 {
            advance(secs(60)).await;
            ready.report(Dependency::Scanner, true);
            assert!(ready.ready());
        }
        ready.report(Dependency::Lookup, false);
        advance(secs(60)).await;
        assert!(ready.ready());
    }
    #[tokio::test(start_paused = true)]
    async fn half_a_minute_of_only_failures_turns_it_off_until_a_success() {
        for dependency in [
            Dependency::Lookup,
            Dependency::Commit,
            Dependency::Store,
            Dependency::Scanner,
        ] {
            let ready = Ready::default();
            for _ in 0..30 {
                ready.report(dependency, false);
                assert!(ready.ready());
                advance(secs(1)).await;
            }
            ready.report(dependency, false);
            assert!(!ready.ready());
            // Another dependency's success says nothing about this one.
            for other in [
                Dependency::Lookup,
                Dependency::Commit,
                Dependency::Store,
                Dependency::Scanner,
            ] {
                if other as u8 != dependency as u8 {
                    ready.report(other, true);
                }
            }
            assert!(!ready.ready());
            ready.report(dependency, true);
            assert!(ready.ready());
            // The half minute starts again.
            ready.report(dependency, false);
            assert!(ready.ready());
        }
    }
    #[tokio::test(start_paused = true)]
    async fn a_failed_dependency_is_probed_every_five_seconds_until_it_answers() {
        let ready = Arc::new(Ready::default());
        let (works, probes) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let task = tokio::spawn({
            let (ready, works, probes) = (ready.clone(), works.clone(), probes.clone());
            async move {
                ready
                    .watch(Dependency::Lookup, || async {
                        probes.fetch_add(1, SeqCst);
                        works.load(SeqCst)
                    })
                    .await
            }
        });
        sleep(secs(60)).await;
        assert_eq!(probes.load(SeqCst), 0);
        ready.report(Dependency::Lookup, false);
        sleep(secs(30)).await;
        ready.report(Dependency::Lookup, false);
        assert!(!ready.ready());
        sleep(secs(21)).await;
        assert_eq!(probes.load(SeqCst), 5);
        assert!(!ready.ready());
        works.store(true, SeqCst);
        sleep(secs(5)).await;
        assert!(ready.ready());
        sleep(secs(60)).await;
        assert_eq!(probes.load(SeqCst), 6);
        task.abort();
    }
    #[tokio::test(start_paused = true)]
    async fn a_dependency_that_has_not_answered_is_down_at_once_until_a_success() {
        let ready = Ready::default();
        ready.fail(Dependency::Scanner);
        assert!(!ready.ready());
        ready.report(Dependency::Scanner, false);
        assert!(!ready.ready());
        ready.report(Dependency::Scanner, true);
        assert!(ready.ready());
    }
    #[tokio::test(start_paused = true)]
    async fn a_probe_that_hangs_does_not_stop_the_next() {
        let ready = Arc::new(Ready::default());
        ready.report(Dependency::Store, false);
        advance(secs(30)).await;
        ready.report(Dependency::Store, false);
        let calls = AtomicUsize::new(0);
        let watch = ready.watch(Dependency::Store, || async {
            if calls.fetch_add(1, SeqCst) == 0 {
                std::future::pending::<()>().await
            }
            true
        });
        assert!(timeout(secs(6), watch).await.is_err());
        assert!(ready.ready());
    }
}
