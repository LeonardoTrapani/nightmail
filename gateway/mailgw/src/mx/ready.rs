//! Whether the things a message needs are working. A dependency whose real calls have only failed for 30 seconds makes the
//! server not ready: the listener then greets `421` and fails its health check, so the load balancer sends it no more
//! connections. No real traffic is left to notice recovery then, so a probe looks every 5 seconds. Recording is probed
//! every 5 seconds also while it works, so that a way to record that breaks while no mail arrives is noticed too.
use mailgw_core::reason::Reason;
use std::{
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    sync::watch,
    time::{Instant, sleep, sleep_until, timeout},
};

/// How long a dependency may have only failed.
const FAILING: Duration = Duration::from_secs(30);
/// Between probes, and the most one probe of a failed dependency may take.
pub const PROBE: Duration = Duration::from_secs(5);
/// How much later than its own limit a probe may end and still count. One that ends later measured a stalled runtime or
/// a clock moved on (as tests move it), not the dependency, and tells nothing.
pub const LATE: Duration = Duration::from_secs(1);
/// How old the last evidence about recording may be (a probe that answered, either way, or a real commit that recorded)
/// while recording is probed: older, the server is out of service until fresh evidence. The same half minute as a
/// failure's. Measured in real time, so that only time that really passed ages it.
const EVIDENCE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
pub enum Dependency {
    /// The API's host lookups and its commits are judged apart: either may work while the other fails.
    Lookup,
    /// Recording a stored message: real commits, and the recording probe of the store and the API together.
    Commit,
    Store,
    Scanner,
}

/// A probe's result as keep_probing counts it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Probed {
    Answered(bool),
    /// It ended more than LATE past its limit, so it told nothing: a stalled runtime, or a paused clock moved on (as
    /// tests move it). Only real time ages the evidence, so a stall that goes on leaves the server out of service and a
    /// test's clock does not.
    Late,
}

/// When something started, on Tokio's clock.
#[derive(Clone, Copy)]
pub struct Stopwatch {
    at: Instant,
}
impl Stopwatch {
    pub fn now() -> Self {
        Self { at: Instant::now() }
    }
    pub fn elapsed(&self) -> Duration {
        self.at.elapsed()
    }
    pub fn ms(&self) -> u64 {
        u64::try_from(self.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
    /// Late, when it ended more than LATE past `limit`.
    pub fn late(&self, limit: Duration) -> Option<Probed> {
        (self.elapsed() > limit + LATE).then_some(Probed::Late)
    }
}

/// What turned a dependency working or not, for its line.
#[derive(Clone, Copy)]
enum Cause {
    /// A real call's result.
    Call,
    Probe,
    /// No evidence about recording for EVIDENCE.
    NoEvidence,
    /// No answer when the server started.
    NotAnswered,
}
impl Cause {
    fn reason(self, working: bool) -> Reason {
        match (self, working) {
            (Cause::Call, true) => Reason::CallOk,
            (Cause::Call, false) => Reason::CallsFailed,
            (Cause::Probe, true) => Reason::ProbeOk,
            (Cause::Probe, false) => Reason::ProbeFailed,
            (Cause::NoEvidence, _) => Reason::NoEvidence,
            (Cause::NotAnswered, _) => Reason::NotAnswered,
        }
    }
}

/// What the last recording probe came to: `ok`, or why it didn't record (`probe_late` when it told nothing), when it
/// ended, and how long it and each of its two calls took.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Recording {
    pub state: Reason,
    pub at: Instant,
    pub ms: u64,
    pub store_ms: u64,
    /// Zero when the store's write failed and the API wasn't asked.
    pub record_ms: u64,
}
impl Recording {
    /// Seconds since it ended.
    pub fn age_s(&self) -> u64 {
        self.at.elapsed().as_secs()
    }
}

#[derive(Default)]
struct State {
    /// The first failure since the last success.
    since: Option<Instant>,
    down: bool,
}

/// What is known about recording's last evidence.
#[derive(Default)]
struct Evidence {
    /// When the last evidence about recording came, in real time: none until recording is probed.
    at: Option<std::time::Instant>,
    /// That evidence is older than `window`, and the server out of service for it: said once, and only a success
    /// clears it.
    stale: bool,
}

pub struct Ready {
    lookup: watch::Sender<State>,
    commit: watch::Sender<State>,
    store: watch::Sender<State>,
    scanner: watch::Sender<State>,
    recording: Mutex<Option<Recording>>,
    /// keep_probing's rounds that have ended.
    rounds: AtomicU64,
    /// The last evidence about recording: when it came, and whether it has been seen to age out.
    evidence: Mutex<Evidence>,
    window: Duration,
    /// The last change of a dependency's state, as its line says it: whether it works, and the reason.
    change: Mutex<Option<(bool, Reason)>>,
}
impl Default for Ready {
    fn default() -> Self {
        Self {
            lookup: watch::Sender::default(),
            commit: watch::Sender::default(),
            store: watch::Sender::default(),
            scanner: watch::Sender::default(),
            recording: Mutex::default(),
            rounds: AtomicU64::default(),
            evidence: Mutex::default(),
            window: EVIDENCE,
            change: Mutex::default(),
        }
    }
}
impl Ready {
    #[cfg(test)]
    pub fn with_window(window: Duration) -> Self {
        Self {
            window,
            ..Self::default()
        }
    }
    fn state(&self, dependency: Dependency) -> &watch::Sender<State> {
        match dependency {
            Dependency::Lookup => &self.lookup,
            Dependency::Commit => &self.commit,
            Dependency::Store => &self.store,
            Dependency::Scanner => &self.scanner,
        }
    }
    /// The last recording probe's result, which the health endpoint shows and a change of recording's state logs.
    pub fn recorded(&self, recording: Recording) {
        *self.recording.lock().unwrap_or_else(|e| e.into_inner()) = Some(recording);
    }
    pub fn recording(&self) -> Option<Recording> {
        *self.recording.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// The last change of a dependency's state: whether it works, and the reason its line gave.
    #[cfg(test)]
    pub fn last_change(&self) -> Option<(bool, Reason)> {
        *self.change.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// How many rounds of keep_probing have ended, their results counted.
    #[cfg(test)]
    pub fn probe_rounds(&self) -> u64 {
        self.rounds.load(Relaxed)
    }
    /// The line for a dependency that turns working or not: what turned it (`reason`), and for recording the last
    /// probe's result apart from that.
    fn changed(&self, dependency: Dependency, working: bool, cause: Cause) {
        let probe = match dependency {
            Dependency::Commit => self.recording(),
            _ => None,
        };
        let (probe_state, probe_ms) = (probe.map(|p| p.state.as_str()), probe.map(|p| p.ms));
        let (store_ms, record_ms) = (probe.map(|p| p.store_ms), probe.map(|p| p.record_ms));
        let reason = cause.reason(working);
        *self.change.lock().unwrap_or_else(|e| e.into_inner()) = Some((working, reason));
        tracing::warn!(
            ?dependency,
            working,
            reason = reason.as_str(),
            probe_state,
            probe_ms,
            store_ms,
            record_ms,
            "MX_DEPENDENCY"
        );
    }
    /// Every dependency works, and while recording is probed its last evidence is fresh. Admission and the health
    /// endpoint's refresh ask, so evidence that ages turns the server out of service without anything else happening.
    pub fn ready(&self) -> bool {
        let working = [&self.lookup, &self.commit, &self.store, &self.scanner]
            .iter()
            .all(|state| !state.borrow().down);
        working && self.evidence_is_fresh()
    }
    fn evidence_is_fresh(&self) -> bool {
        // The timestamp and staleness are one lock, and the transition is logged under it, so that the line can't say
        // the evidence aged out after a success has already refreshed it.
        let mut evidence = self.evidence.lock().unwrap_or_else(|e| e.into_inner());
        let stale = evidence.at.is_some_and(|at| at.elapsed() > self.window);
        if stale && !evidence.stale {
            evidence.stale = true;
            self.changed(Dependency::Commit, false, Cause::NoEvidence);
        }
        !stale
    }
    /// Evidence about recording: a probe's answer either way, or a real commit that recorded. While the last evidence
    /// is fresh either counts, a probe that failed included: it answered. Once it has aged out only a success does, so a
    /// failed probe or commit cannot bring recording back, whether or not a health reader has seen it age out.
    fn evidence(&self, ok: bool, cause: Cause) {
        let mut evidence = self.evidence.lock().unwrap_or_else(|e| e.into_inner());
        let Some(at) = evidence.at else {
            return;
        };
        if at.elapsed() > self.window {
            if !evidence.stale {
                evidence.stale = true;
                self.changed(Dependency::Commit, false, Cause::NoEvidence);
            }
            if !ok {
                return;
            }
        }
        evidence.at = Some(std::time::Instant::now());
        if evidence.stale {
            evidence.stale = false;
            if !self.commit.borrow().down {
                self.changed(Dependency::Commit, true, cause);
            }
        }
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
        let mut down: Vec<_> = down.map(|(name, _)| name).collect();
        if !self.evidence_is_fresh() {
            down.push(Reason::NoEvidence.as_str());
        }
        down
    }
    /// One real call's result, however long it took. Only a failure can turn the server not ready, so a single one
    /// followed by a quiet half minute doesn't.
    pub fn report(&self, dependency: Dependency, ok: bool) {
        self.update(dependency, ok, Cause::Call);
    }
    fn update(&self, dependency: Dependency, ok: bool, cause: Cause) {
        // A probe's answer either way, or a real commit that recorded, is evidence about recording.
        if matches!(dependency, Dependency::Commit) && (ok || matches!(cause, Cause::Probe)) {
            self.evidence(ok, cause);
        }
        self.state(dependency).send_if_modified(|state| {
            let was = state.down;
            if ok {
                *state = State::default();
            } else {
                let since = *state.since.get_or_insert_with(Instant::now);
                state.down |= since.elapsed() >= FAILING;
            }
            if state.down != was {
                self.changed(dependency, !state.down, cause);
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
                self.changed(dependency, false, Cause::NotAnswered);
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
                self.update(dependency, true, Cause::Probe);
            }
            sleep_until(next).await;
        }
    }
    /// Probes one dependency every PROBE for as long as the server runs, working or not, the first after `first` (so
    /// that servers don't probe in step), and counts each answer as a real call's: one that breaks while nothing uses it
    /// is not working 30 seconds later, and one that works again is seen within a probe. A probe that hasn't answered
    /// within `limit` is a failure; one cut off more than LATE after that tells nothing (Probed::Late). From its start the
    /// evidence about recording is tracked (see ready). Never returns.
    pub async fn keep_probing<F: Future<Output = Probed>>(
        &self,
        dependency: Dependency,
        limit: Duration,
        first: Duration,
        probe: impl Fn() -> F,
    ) {
        if matches!(dependency, Dependency::Commit) {
            let mut evidence = self.evidence.lock().unwrap_or_else(|e| e.into_inner());
            evidence.at.get_or_insert_with(std::time::Instant::now);
        }
        if !first.is_zero() {
            sleep(first).await;
        }
        loop {
            let start = Stopwatch::now();
            let answered = timeout(limit, probe()).await;
            let late = start.late(limit);
            if answered.is_err() && matches!(dependency, Dependency::Commit) {
                self.recorded(Recording {
                    state: if late.is_some() {
                        Reason::ProbeLate
                    } else {
                        Reason::ProbeCutOff
                    },
                    at: Instant::now(),
                    ms: start.ms(),
                    store_ms: 0,
                    record_ms: 0,
                });
            }
            if let Probed::Answered(ok) =
                late.unwrap_or(answered.unwrap_or(Probed::Answered(false)))
            {
                self.update(dependency, ok, Cause::Probe);
            }
            self.rounds.fetch_add(1, Relaxed);
            sleep_until(start.at + PROBE).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fake::{still, until};
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    };
    use tokio::time::{advance, sleep};

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Recording evidence that came `age` ago, as no health reader has asked about it since.
    fn recording_aged(age: Duration) -> Ready {
        let ready = Ready::default();
        *ready.evidence.lock().unwrap() = Evidence {
            at: Some(std::time::Instant::now() - age),
            stale: false,
        };
        ready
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
    async fn a_dependency_probed_while_it_works_is_not_ready_after_half_a_minute_of_failed_probes()
    {
        let ready = Arc::new(Ready::default());
        let (works, probes) = (
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicUsize::new(0)),
        );
        let task = tokio::spawn({
            let (ready, works, probes) = (ready.clone(), works.clone(), probes.clone());
            async move {
                ready
                    .keep_probing(Dependency::Commit, secs(10), Duration::ZERO, || async {
                        probes.fetch_add(1, SeqCst);
                        Probed::Answered(works.load(SeqCst))
                    })
                    .await
            }
        });
        // Probed every five seconds while it works, with nothing else calling it.
        sleep(secs(61)).await;
        assert_eq!(probes.load(SeqCst), 13);
        assert!(ready.ready());
        // It breaks: the first failed probe (at 65 seconds) starts the half minute, the seventh (at 95) ends it.
        works.store(false, SeqCst);
        sleep(secs(33)).await;
        assert!(ready.ready());
        sleep(secs(2)).await;
        assert!(!ready.ready());
        assert_eq!(probes.load(SeqCst), 20);
        // A real call that works counts too, and so does the next failed probe.
        ready.report(Dependency::Commit, true);
        assert!(ready.ready());
        sleep(secs(60)).await;
        assert!(!ready.ready());
        // It works again: the next probe sees it.
        works.store(true, SeqCst);
        sleep(secs(5)).await;
        assert!(ready.ready());
        task.abort();
    }
    #[tokio::test(start_paused = true)]
    async fn a_probe_that_does_not_answer_in_time_is_a_failure() {
        let ready = Arc::new(Ready::default());
        let task = tokio::spawn({
            let ready = ready.clone();
            async move {
                let hangs = || std::future::pending::<Probed>();
                let first = Duration::ZERO;
                ready
                    .keep_probing(Dependency::Commit, secs(7), first, hangs)
                    .await
            }
        });
        // A failure every 7 seconds from the first at 7: the sixth, at 42, is 35 seconds after it.
        sleep(secs(41)).await;
        assert!(ready.ready());
        assert_eq!(ready.recording().unwrap().state, Reason::ProbeCutOff);
        sleep(secs(2)).await;
        assert!(!ready.ready());
        task.abort();
    }
    #[tokio::test]
    async fn a_probe_cut_off_long_past_its_limit_counts_as_nothing() {
        let ready = Arc::new(Ready::default());
        let probes = Arc::new(AtomicUsize::new(0));
        let _clock = still();
        let task = tokio::spawn({
            let (ready, probes) = (ready.clone(), probes.clone());
            async move {
                let hangs = || {
                    probes.fetch_add(1, SeqCst);
                    std::future::pending::<Probed>()
                };
                let first = Duration::ZERO;
                ready
                    .keep_probing(Dependency::Commit, secs(7), first, hangs)
                    .await
            }
        });
        // The clock moves a minute at a time while a probe waits, with no real time passing: each is cut off 53 seconds
        // late, and however many of them there are, with no real time passing, they tell nothing.
        let jumps = 12;
        for n in 1..=jumps {
            until(|| probes.load(SeqCst) == n).await;
            advance(secs(60)).await;
        }
        until(|| probes.load(SeqCst) == jumps + 1).await;
        assert!(ready.ready());
        assert_eq!(ready.recording().unwrap().state, Reason::ProbeLate);
        // One cut off on time is a failure: half a minute of them is not working. (Timers are rounded up to the
        // millisecond.)
        let on_time = secs(7) + Duration::from_millis(1);
        for n in jumps + 2..=jumps + 6 {
            advance(on_time).await;
            until(|| probes.load(SeqCst) == n).await;
        }
        assert!(ready.ready());
        advance(on_time).await;
        until(|| !ready.ready()).await;
        task.abort();
    }
    #[tokio::test]
    async fn a_probe_that_never_ends_leaves_the_server_out_of_service_once_its_evidence_is_old() {
        let window = Duration::from_millis(500);
        let ready = Arc::new(Ready::with_window(window));
        // Tracked once recording is probed: a real commit's answer alone tracks nothing.
        ready.report(Dependency::Commit, true);
        let start = std::time::Instant::now();
        let task = tokio::spawn({
            let ready = ready.clone();
            async move {
                // Nothing cuts it off in the test's time: it never ends.
                let hangs = || std::future::pending::<Probed>();
                let first = Duration::ZERO;
                ready
                    .keep_probing(Dependency::Commit, secs(3600), first, hangs)
                    .await
            }
        });
        until(|| !ready.ready()).await;
        assert!(start.elapsed() >= window);
        assert_eq!(ready.last_change(), Some((false, Reason::NoEvidence)));
        assert_eq!(ready.down(), ["no_evidence"]);
        // A real commit that recorded is fresh evidence: in service again, until that ages too.
        ready.report(Dependency::Commit, true);
        assert!(ready.ready());
        assert_eq!(ready.last_change(), Some((true, Reason::CallOk)));
        until(|| !ready.ready()).await;
        // A failed real commit is no evidence; a failed probe would be.
        ready.report(Dependency::Commit, false);
        assert!(!ready.ready());
        task.abort();
    }
    #[tokio::test(start_paused = true)]
    async fn a_failed_probe_cannot_bring_recording_back_once_its_evidence_has_aged_out() {
        // Evidence from a probe that answered half a minute ago, which no health reader has asked about since.
        let ready = recording_aged(secs(31));
        // Repeated failed probes over half a minute: each answers, and none is evidence that recording works again.
        for _ in 0..6 {
            ready.update(Dependency::Commit, false, Cause::Probe);
            assert!(!ready.ready());
            assert_eq!(ready.last_change(), Some((false, Reason::NoEvidence)));
            advance(secs(5)).await;
        }
        // The seventh is half a minute after the first: recording has failed for as long as a real call may, and the
        // line says that rather than no evidence.
        ready.update(Dependency::Commit, false, Cause::Probe);
        assert_eq!(ready.last_change(), Some((false, Reason::ProbeFailed)));
        assert_eq!(ready.down(), ["commit", "no_evidence"]);
        // A real commit that failed is no evidence either.
        ready.report(Dependency::Commit, false);
        assert!(!ready.ready());
        assert_eq!(ready.last_change(), Some((false, Reason::ProbeFailed)));
        // Only a success gets recording back, and the line says what did.
        ready.update(Dependency::Commit, true, Cause::Probe);
        assert!(ready.ready());
        assert_eq!(ready.last_change(), Some((true, Reason::ProbeOk)));
        assert!(ready.down().is_empty());
    }
    #[tokio::test(start_paused = true)]
    async fn a_failed_probe_after_a_reader_saw_the_evidence_age_out_is_no_probe_ok() {
        let ready = recording_aged(secs(31));
        // The health endpoint asked: out of service for no evidence, and the line says so.
        assert!(!ready.ready());
        assert_eq!(ready.last_change(), Some((false, Reason::NoEvidence)));
        // A failed probe answers that recording doesn't work, not that it does: the line keeps no evidence rather than
        // saying probe_ok, and recording stays out of service.
        ready.update(Dependency::Commit, false, Cause::Probe);
        assert!(!ready.ready());
        assert_eq!(ready.last_change(), Some((false, Reason::NoEvidence)));
        // A successful lookup says nothing about recording, and neither does a failed commit.
        ready.report(Dependency::Lookup, true);
        ready.report(Dependency::Commit, false);
        assert!(!ready.ready());
        assert_eq!(ready.last_change(), Some((false, Reason::NoEvidence)));
        assert_eq!(ready.down(), ["no_evidence"]);
    }
    #[tokio::test(start_paused = true)]
    async fn a_real_recording_brings_recording_back_once_its_evidence_has_aged_out() {
        let ready = recording_aged(secs(31));
        ready.update(Dependency::Commit, false, Cause::Probe);
        assert!(!ready.ready());
        assert_eq!(ready.last_change(), Some((false, Reason::NoEvidence)));
        // A commit that recorded is fresh evidence at once: in service again, and the line says what brought it back.
        ready.report(Dependency::Commit, true);
        assert!(ready.ready());
        assert_eq!(ready.last_change(), Some((true, Reason::CallOk)));
        assert!(ready.down().is_empty());
    }
    #[tokio::test(start_paused = true)]
    async fn probing_starts_after_its_offset_and_goes_on_every_five_seconds() {
        let ready = Arc::new(Ready::default());
        let probes = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn({
            let (ready, probes) = (ready.clone(), probes.clone());
            async move {
                let probe = || async {
                    probes.fetch_add(1, SeqCst);
                    Probed::Answered(true)
                };
                ready
                    .keep_probing(Dependency::Commit, secs(7), secs(3), probe)
                    .await
            }
        });
        sleep(Duration::from_millis(2_999)).await;
        assert_eq!(probes.load(SeqCst), 0);
        sleep(Duration::from_millis(2)).await;
        assert_eq!(probes.load(SeqCst), 1);
        sleep(secs(5)).await;
        assert_eq!(probes.load(SeqCst), 2);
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
