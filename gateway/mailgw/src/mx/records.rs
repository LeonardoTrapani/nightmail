//! The MX's records, one JSON line each, for the operator: `MX_SESSION` for every accepted connection,
//! `MX_MESSAGE` for every DATA decision, and `MX_HOST` every 30 seconds and when readiness changes.
//!
//! A record never holds a message ID, an address, a host name, an IP address, a hash, a scanner's words or an error's text:
//! only counts, stable reason codes (`mailgw_core::reason`), states and timings. A reply still tells its sender
//! the message's ID; a record is found again by its `boot_id` and per-boot `seq`.
//!
//! A record is written once its reply was written or failed. One that never gets that far (the drain's time ran out, the
//! task was cancelled or panicked) is written when it is dropped, with why it ended and the stage it was in. A process that
//! is killed writes nothing: a missing record is uncertainty, not a known reply.
//!
//! Every reply is counted at once in the minute counters `MX_HOST` carries, exactly, whatever becomes of its
//! session or its line. Alarms read those. Only a message whose body started (its 354 was written) has a line of its own,
//! always. Everything before a body is counted and sampled: a session with no message body is counted under every reason it
//! was refused for (an unknown host, a limit, a 421, a refusal before the greeting, a 452 at DATA), or under
//! `no_transaction` when it wasn't refused at all, and its line is written when one of those reasons is within its first
//! `SAMPLE_FIRST` of the minute or comes to its one in `SAMPLE_EVERY`, with its refusals and how many sessions it stands
//! for. A 452 at DATA has no line of its own: each is counted in the minute's replies and its session's line.
//!
//! In the MX mode nothing waits for the log: lines go to one writer thread through a bounded queue ([`Sink`]), with
//! room kept for `MX_HOST`, and what doesn't fit is dropped and counted in `MX_HOST`.
use chrono::{DateTime, SecondsFormat, Utc};
use mailgw_core::reason::{Answer, Reason, Stage};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::Write,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    time::Duration,
};
use tokio::time::Instant;
use tracing::field::{Field, Visit};
use tracing_subscriber::{
    fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter, format::Writer},
    registry::LookupSpan,
};

/// The records' schema.
pub const VERSION: u32 = 1;
/// Between two `MX_HOST` records when nothing changes.
pub const HOST_EVERY: Duration = Duration::from_secs(30);
/// Lines of a reason refused before DATA that are written whole in a minute: one a second. A host's own refusals stay far
/// below that in ordinary traffic, so nothing is sampled then.
pub const SAMPLE_FIRST: u64 = 60;
/// After those, one line in this many. A flood of R refusals a minute of one reason writes 60 + R/1000 lines: at 10,000
/// connections a second, under 700 lines a minute instead of 600,000, still with an example a second.
pub const SAMPLE_EVERY: u64 = 1000;
/// The tracing target of `MX_HOST` lines, which have room of their own in the queue.
pub const HOST_TARGET: &str = "mx_host";
/// Lines waiting for the writer, and the room kept for `MX_HOST` beyond them.
const QUEUE: usize = 8192;
const BEATS: usize = 64;
/// Closed minutes kept for `MX_HOST` while none is written.
const PENDING: usize = 8;

/// Whether a reply went out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Written {
    /// Written and flushed.
    Yes,
    Failed,
    /// Never tried: the connection was closed without it.
    No,
}
impl Written {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yes => "written",
            Self::Failed => "failed",
            Self::No => "none",
        }
    }
    pub fn of<T, E>(result: &Result<T, E>) -> Self {
        if result.is_ok() {
            Self::Yes
        } else {
            Self::Failed
        }
    }
}

/// The time fields, in milliseconds on the monotonic clock: null when the stage wasn't reached.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Took {
    /// From the accepted socket to the session's start.
    Connect,
    /// Writing the greeting.
    Greeting,
    /// Waiting for a place to do the TLS handshake.
    TlsWait,
    Tls,
    /// MAIL's service, and the sum of RCPT's.
    Mail,
    Rcpt,
    /// From the 354 to the end of the message.
    Data,
    /// Finishing the message on disk.
    Eod,
    Slot,
    Checks,
    Spf,
    Dkim,
    Dmarc,
    Rspamd,
    Clamd,
    Ask,
    Store,
    Commit,
    /// Writing the final reply.
    Reply,
    MailTo250,
    DotTo250,
    /// Only for a connection's first message.
    ConnectTo250,
}
const TOOK: [&str; 22] = [
    "connect_ms",
    "greeting_ms",
    "tls_wait_ms",
    "tls_ms",
    "mail_ms",
    "rcpt_ms",
    "data_ms",
    "eod_ms",
    "slot_ms",
    "checks_ms",
    "spf_ms",
    "dkim_ms",
    "dmarc_ms",
    "rspamd_ms",
    "clamd_ms",
    "ask_ms",
    "store_ms",
    "commit_ms",
    "reply_ms",
    "mail_to_250_ms",
    "dot_to_250_ms",
    "connect_to_250_ms",
];
#[derive(Clone, Copy, Default)]
struct Times([Option<u64>; 22]);
impl Times {
    fn set(&mut self, took: Took, ms: u64) {
        self.0[took as usize] = Some(ms);
    }
    fn write(&self, into: &mut Map<String, Value>, which: &[Took]) {
        for took in which {
            into.insert(TOOK[*took as usize].into(), json!(self.0[*took as usize]));
        }
    }
}
const SESSION_TIMES: [Took; 4] = [Took::Connect, Took::Greeting, Took::TlsWait, Took::Tls];
const MESSAGE_TIMES: [Took; 22] = [
    Took::Connect,
    Took::Greeting,
    Took::TlsWait,
    Took::Tls,
    Took::Mail,
    Took::Rcpt,
    Took::Data,
    Took::Eod,
    Took::Slot,
    Took::Checks,
    Took::Spf,
    Took::Dkim,
    Took::Dmarc,
    Took::Rspamd,
    Took::Clamd,
    Took::Ask,
    Took::Store,
    Took::Commit,
    Took::Reply,
    Took::MailTo250,
    Took::DotTo250,
    Took::ConnectTo250,
];

pub fn ms(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}
/// The name of a stage that was cut off, as incomplete_stages has it.
fn stage_name(took: Took) -> &'static str {
    TOOK[took as usize].trim_end_matches("_ms")
}

/// A reply in the sparse counts: stage, code, reason and whether it was written. Formatted only when a record is.
type Key = (Stage, u16, Reason, Written);
fn key((stage, code, reason, written): Key) -> String {
    format!(
        "{}/{code}:{}:{}",
        stage.as_str(),
        reason.as_str(),
        written.as_str()
    )
}
fn counts(map: &BTreeMap<Key, u64>) -> Value {
    Value::Object(map.iter().map(|(k, n)| (key(*k), json!(n))).collect())
}
fn by_reason(map: &BTreeMap<Reason, u64>) -> Value {
    Value::Object(
        map.iter()
            .map(|(r, n)| (r.as_str().to_owned(), json!(n)))
            .collect(),
    )
}

/// The budgets the server has, for `MX_HOST`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Budgets {
    pub connections: u32,
    pub spool_bytes: usize,
    pub check_slots: usize,
    pub handshakes: usize,
    pub arriving_bytes: usize,
}

/// Work in progress, counted up and down by the guards it holds.
#[derive(Default)]
pub struct Gauge(AtomicU64);
impl Gauge {
    pub fn hold(self: &Arc<Self>) -> Held {
        self.0.fetch_add(1, Relaxed);
        Held(self.clone())
    }
    pub fn now(&self) -> u64 {
        self.0.load(Relaxed)
    }
}
pub struct Held(Arc<Gauge>);
impl Drop for Held {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Relaxed);
    }
}
#[derive(Default)]
pub struct Flight {
    pub sessions: Arc<Gauge>,
    /// Messages between their 354 and their end.
    pub data: Arc<Gauge>,
    pub checks: Arc<Gauge>,
    pub commits: Arc<Gauge>,
}

/// What happened in one minute of the wall clock.
#[derive(Clone, Default)]
struct Minute {
    at: i64,
    /// Minutes before this one that nothing was counted in because nothing ran (a stall), not because nothing happened.
    gap: i64,
    sessions_started: u64,
    sessions_ended: u64,
    messages_started: u64,
    messages_ended: u64,
    accept_errors: u64,
    lookup_hits: u64,
    lookup_misses: u64,
    replies: BTreeMap<Key, u64>,
    /// Sessions without a message body, once under each reason they are sampled by (so the counts can add up to more than
    /// the sessions), and the lines of them not written.
    refused: BTreeMap<Reason, u64>,
    sampled_out: BTreeMap<Reason, u64>,
    /// Messages whose body started and whose checks gave verdicts, by check (CHECKS), and of them those whose check could
    /// not decide (PROCESSING_FAILED). An ordinary GRAY is a decision.
    checks: [Check; 5],
    /// Messages whose bytes may be in staging (stored, already there, or a write whose answer was lost) and whose recording
    /// did not confirm that it recorded any recipient.
    staged_unconfirmed: u64,
}
/// The checks of a message's verdicts, in their order.
const CHECKS: [&str; 5] = ["spf", "dkim", "dmarc", "spam", "virus"];
#[derive(Clone, Copy, Default)]
struct Check {
    reached: u64,
    not_evaluated: u64,
}
/// Whether a message's stored bytes were left without a confirmed record, by its store and commit states.
fn staged_unconfirmed(store: Option<&str>, commit: Option<&str>) -> bool {
    matches!(store, Some("stored" | "exists" | "unknown")) && commit != Some("recorded")
}
impl Minute {
    fn json(&self, closed: bool) -> Value {
        json!({
            "at": DateTime::from_timestamp(self.at * 60, 0).map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true)),
            "closed": closed,
            "gap_minutes": self.gap,
            "sessions_started": self.sessions_started,
            "sessions_ended": self.sessions_ended,
            "messages_started": self.messages_started,
            "messages_ended": self.messages_ended,
            "accept_errors": self.accept_errors,
            "lookup_hits": self.lookup_hits,
            "lookup_misses": self.lookup_misses,
            "replies": counts(&self.replies),
            "sessions_without_body": by_reason(&self.refused),
            "sampled_out": by_reason(&self.sampled_out),
            "checks": Value::Object(
                CHECKS
                    .iter()
                    .zip(self.checks)
                    .map(|(name, check)| {
                        let counts = json!({"reached": check.reached, "not_evaluated": check.not_evaluated});
                        ((*name).to_owned(), counts)
                    })
                    .collect()
            ),
            "staged_unconfirmed": self.staged_unconfirmed,
        })
    }
}
#[derive(Default)]
struct Minutes {
    current: Minute,
    /// Minutes that ended and haven't been in an MX_HOST yet.
    closed: VecDeque<Minute>,
    /// Closed minutes that were dropped before any MX_HOST had them.
    lost: u64,
    /// Times the clock was seen to go back; what happens meanwhile is counted in the latest minute.
    steps_back: u64,
    behind: bool,
}
impl Minutes {
    /// Only forward: a clock that steps back neither restarts a minute nor replaces one.
    fn roll(&mut self, now: i64) {
        if now < self.current.at {
            self.steps_back += u64::from(!self.behind);
            self.behind = true;
            return;
        }
        self.behind = false;
        if now == self.current.at {
            return;
        }
        let gap = if self.current.at == 0 {
            0
        } else {
            now - self.current.at - 1
        };
        let next = Minute {
            at: now,
            gap,
            ..Minute::default()
        };
        let ended = std::mem::replace(&mut self.current, next);
        if ended.at != 0 {
            self.closed.push_back(ended);
            if self.closed.len() > PENDING {
                self.closed.pop_front();
                self.lost += 1;
            }
        }
    }
}

#[derive(Clone, Copy)]
pub enum Count {
    AcceptError,
    LookupHit,
    LookupMiss,
}

fn minute_now() -> i64 {
    Utc::now().timestamp().div_euclid(60)
}

/// What every record of one process shares.
pub struct Records {
    /// A or B, from the configuration.
    pub slot: Option<String>,
    boot: String,
    booted: Instant,
    seq: AtomicU64,
    /// The drain's time is up: what is still open now is cut off.
    cut_off: AtomicBool,
    minutes: Mutex<Minutes>,
    pub flight: Flight,
    pub budgets: Budgets,
    /// When the certificate STARTTLS offers stops being valid.
    pub cert_expires: Option<DateTime<Utc>>,
    /// The writer the log goes to, for what it dropped.
    sink: Option<&'static Sink>,
    /// The minute of the wall clock now.
    clock: fn() -> i64,
    #[cfg(test)]
    pub kept: Mutex<Vec<Value>>,
}
impl Default for Records {
    fn default() -> Self {
        Self::new(None, Budgets::default(), None, None)
    }
}
impl Records {
    pub fn new(
        slot: Option<String>,
        budgets: Budgets,
        cert_expires: Option<DateTime<Utc>>,
        sink: Option<&'static Sink>,
    ) -> Self {
        let mut boot = [0; 16];
        // A boot ID only tells this process's records from another's; time is as good if there is no randomness.
        if getrandom::fill(&mut boot).is_err() {
            let now = Utc::now().timestamp_nanos_opt().unwrap_or_default();
            boot[..8].copy_from_slice(&now.to_be_bytes());
        }
        Self {
            slot,
            boot: hex::encode(boot),
            booted: Instant::now(),
            seq: AtomicU64::new(0),
            cut_off: AtomicBool::new(false),
            minutes: Mutex::default(),
            flight: Flight::default(),
            budgets,
            cert_expires,
            sink,
            clock: minute_now,
            #[cfg(test)]
            kept: Mutex::default(),
        }
    }
    /// Waits, for at most `within`, for the records handed to the writer so far to be written.
    pub async fn flush(&self, within: Duration) -> bool {
        match self.sink {
            Some(sink) => sink.flush(within).await,
            None => true,
        }
    }
    /// From now on, a record that is dropped unfinished was cut off by the end of the drain.
    pub fn cut_off(&self) {
        self.cut_off.store(true, Relaxed);
    }
    /// Why a record that is dropped unfinished ended.
    fn interrupted(&self) -> Reason {
        if std::thread::panicking() {
            Reason::TaskPanic
        } else if self.cut_off.load(Relaxed) {
            Reason::DrainCutoff
        } else {
            Reason::TaskCancelled
        }
    }
    /// A change of this minute's counters. The clock is read under the lock, so that two threads crossing a minute can't
    /// roll it out of order.
    fn minute<T>(&self, change: impl FnOnce(&mut Minute) -> T) -> T {
        let mut minutes = self.minutes.lock().unwrap_or_else(|e| e.into_inner());
        minutes.roll((self.clock)());
        change(&mut minutes.current)
    }
    pub fn count(&self, what: Count) {
        self.minute(|minute| match what {
            Count::AcceptError => minute.accept_errors += 1,
            Count::LookupHit => minute.lookup_hits += 1,
            Count::LookupMiss => minute.lookup_misses += 1,
        });
    }
    /// One reply, counted the moment it was written or failed.
    fn reply(&self, key: Key) {
        self.minute(|minute| *minute.replies.entry(key).or_default() += 1);
    }
    /// A session without a message body, for each of these reasons, counted once under every one of them (so the counts of
    /// several reasons can add up to more than the sessions); and whether its line is written, standing for how many
    /// sessions. It is written when any of its reasons is within that reason's first lines of the minute (weight 1) or
    /// comes to its one in many (weight SAMPLE_EVERY); a line left out is counted as sampled out under every reason, so
    /// for each reason its written lines and its sampled-out count add up to its refused sessions.
    fn refused(&self, reasons: &BTreeSet<Reason>) -> Option<u64> {
        self.minute(|minute| {
            let mut weight: Option<u64> = None;
            for reason in reasons {
                let seen = minute.refused.entry(*reason).or_default();
                *seen += 1;
                let seen = *seen;
                let this = if seen <= SAMPLE_FIRST {
                    Some(1)
                } else if (seen - SAMPLE_FIRST).is_multiple_of(SAMPLE_EVERY) {
                    Some(SAMPLE_EVERY)
                } else {
                    None
                };
                weight = match (weight, this) {
                    (Some(was), Some(this)) => Some(was.min(this)),
                    (was, this) => was.or(this),
                };
            }
            if weight.is_none() {
                for reason in reasons {
                    *minute.sampled_out.entry(*reason).or_default() += 1;
                }
            }
            weight
        })
    }
    /// Writes one record; whether it was handed to the writer. The fields every record has are added here.
    pub fn emit(&self, code: &'static str, mut fields: Map<String, Value>) -> bool {
        let mut line = Map::new();
        line.insert(
            "timestamp".into(),
            json!(Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)),
        );
        line.insert("level".into(), json!("INFO"));
        line.insert("code".into(), json!(code));
        line.insert("v".into(), json!(VERSION));
        line.insert("slot".into(), json!(self.slot));
        line.insert("boot_id".into(), json!(self.boot));
        line.insert("seq".into(), json!(self.next_seq()));
        line.append(&mut fields);
        let line = Value::Object(line);
        let text = line.to_string();
        #[cfg(test)]
        tests::shape(&line);
        #[cfg(test)]
        self.kept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(line);
        match self.sink {
            // Straight to the writer's queue: a record needs no other formatting.
            Some(sink) => sink.send(code == "MX_HOST", format!("{text}\n").into_bytes()),
            None if code == "MX_HOST" => {
                tracing::info!(target: HOST_TARGET, record = text.as_str(), "MX_RECORD");
                true
            }
            None => {
                tracing::info!(record = text.as_str(), "MX_RECORD");
                true
            }
        }
    }
    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Relaxed) + 1
    }

    /// The record of a connection accepted at `accepted`, made at once so that nothing that follows can lose it.
    pub fn session(self: &Arc<Self>, accepted: Instant) -> SessionLog {
        self.minute(|minute| minute.sessions_started += 1);
        let mut times = Times::default();
        times.set(Took::Connect, ms(accepted));
        SessionLog {
            records: self.clone(),
            id: self.next_seq(),
            accepted,
            start: Instant::now(),
            times,
            doing: None,
            stage: Stage::Connect,
            last: None,
            refusals: BTreeSet::new(),
            bodied: false,
            commands: 0,
            mail_n: 0,
            rcpt_n: 0,
            data_n: 0,
            accepted_n: 0,
            first: true,
            open: false,
            counts: BTreeMap::new(),
            ended: false,
            _held: self.flight.sessions.hold(),
        }
    }

    /// `MX_HOST`: what the server has, uses and is doing. `last` for the one after the drain, with every
    /// session ended.
    pub fn host(&self, now: Host, last: bool) {
        // The closed minutes stay where they are until their record has been handed to the writer.
        let (closed, current, lost, steps_back) = {
            let mut minutes = self.minutes.lock().unwrap_or_else(|e| e.into_inner());
            minutes.roll((self.clock)());
            let closed: Vec<_> = minutes.closed.iter().cloned().collect();
            (
                closed,
                minutes.current.clone(),
                minutes.lost,
                minutes.steps_back,
            )
        };
        let mut all: Vec<_> = closed.iter().map(|m| m.json(true)).collect();
        all.push(current.json(last));
        let cert_days = self.cert_expires.map(|at| (at - Utc::now()).num_days());
        let budget = |used: Option<u64>, limit: Option<u64>| json!({"used": used, "limit": limit});
        let log = self.sink.map(|sink| {
            json!({
                "queued": sink.queued.load(Relaxed),
                "dropped_lines": sink.dropped_lines.load(Relaxed),
                "dropped_heartbeats": sink.dropped_beats.load(Relaxed),
                "write_errors": sink.write_errors.load(Relaxed),
            })
        });
        let fields = json!({
            "ready": now.ready,
            "reasons": now.reasons,
            "final": last,
            // The last recording probe's, once there is one.
            "probe_state": now.probe.map(|p| p.state.as_str()),
            "probe_age_s": now.probe.map(|p| p.age_s()),
            "probe_ms": now.probe.map(|p| p.ms),
            "budgets": {
                "connections": budget(Some(now.connections), Some(u64::from(self.budgets.connections))),
                "spool_bytes": budget(Some(now.spool_bytes), Some(self.budgets.spool_bytes as u64)),
                "check_slots": budget(Some(now.check_slots), Some(self.budgets.check_slots as u64)),
                "auth_bytes": budget(now.auth_bytes.map(|a| a.0), now.auth_bytes.map(|a| a.1)),
                "handshakes": budget(Some(now.handshakes), Some(self.budgets.handshakes as u64)),
                "rss_bytes": budget(rss(), None),
                "filesystem_bytes": budget(None, None),
                "filesystem_inodes": budget(None, None),
                "arriving_bytes": budget(Some(now.arriving_bytes), Some(self.budgets.arriving_bytes as u64)),
            },
            "in_flight": {
                "sessions": self.flight.sessions.now(),
                "data": self.flight.data.now(),
                "checks": self.flight.checks.now(),
                "commits": self.flight.commits.now(),
            },
            "minutes": all,
            "minutes_lost": lost,
            "clock_steps_back": steps_back,
            "sampling": {"first": SAMPLE_FIRST, "every": SAMPLE_EVERY},
            "log": log,
            "uptime_s": self.booted.elapsed().as_secs(),
            "clock_error_ms": null,
            "config_version": now.config.version,
            "config_age_s": now.config.age_s,
            "config_ms": now.config.ms,
            "config_reason": now.config.reason.map(Reason::as_str),
            "config_stale": now.config.stale,
            "levers": {
                "drain": now.config.drain,
                "networks": now.config.networks,
                "domains": now.config.domains,
            },
            "cert_days": cert_days,
        });
        let Value::Object(fields) = fields else {
            return;
        };
        if self.emit("MX_HOST", fields) {
            // Handed over: those minutes are told. Only they go; any that closed meanwhile wait for the next record.
            let mut minutes = self.minutes.lock().unwrap_or_else(|e| e.into_inner());
            let told = closed.len().min(minutes.closed.len());
            minutes.closed.drain(..told);
        }
    }
}

/// What `MX_HOST` reads off the server.
pub struct Host {
    pub ready: bool,
    /// Why it isn't: the dependencies that are down, and draining.
    pub reasons: Vec<&'static str>,
    pub connections: u64,
    pub spool_bytes: u64,
    pub check_slots: u64,
    pub handshakes: u64,
    pub arriving_bytes: u64,
    /// Used and the limit.
    pub auth_bytes: Option<(u64, u64)>,
    /// What the last recording probe came to.
    pub probe: Option<super::ready::Recording>,
    pub config: Applied,
}

/// The levers' rules in force (levers.rs): counts only, never what a rule names.
#[derive(Clone, Copy, Debug, Default)]
pub struct Applied {
    /// The API's version of them; none before the first answer.
    pub version: Option<u64>,
    /// Since the last pull that was applied started.
    pub age_s: Option<u64>,
    /// How long the last pull took.
    pub ms: Option<u64>,
    /// Why the last pull wasn't applied, while none since was.
    pub reason: Option<Reason>,
    /// No pull was applied for half a minute.
    pub stale: bool,
    pub drain: bool,
    pub networks: usize,
    pub domains: usize,
}

/// The resident memory of this process, where the system says.
fn rss() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    kib.checked_mul(1024)
}

/// One connection's record, written by `end` or, unfinished, when it is dropped.
pub struct SessionLog {
    records: Arc<Records>,
    /// Its seq, which its messages name.
    id: u64,
    accepted: Instant,
    start: Instant,
    times: Times,
    /// A stage of its own in progress (greeting, TLS wait, handshake) and its start.
    doing: Option<(Took, Instant)>,
    stage: Stage,
    last: Option<(Answer, Written)>,
    /// Every reason it was refused for, a bounded set: one more refusal can neither hide nor replace another.
    refusals: BTreeSet<Reason>,
    /// A message's body started (its 354 was written): the session's line is never sampled.
    bodied: bool,
    commands: u64,
    mail_n: u64,
    rcpt_n: u64,
    data_n: u64,
    accepted_n: u64,
    /// No transaction has finished yet, and whether one is open.
    first: bool,
    open: bool,
    counts: BTreeMap<Key, u64>,
    ended: bool,
    _held: Held,
}
impl SessionLog {
    pub fn begin(&mut self, took: Took) {
        self.doing = Some((took, Instant::now()));
    }
    pub fn done(&mut self) {
        if let Some((took, since)) = self.doing.take() {
            self.times.set(took, ms(since));
        }
    }
    /// The answer to a command, written or not: counted at once, here and in the minute.
    pub fn answered(&mut self, answer: Answer, written: Written) {
        self.count(answer, written);
        match answer.stage {
            Stage::Connect | Stage::Body | Stage::Eod => (),
            Stage::Command | Stage::Tls => self.commands += 1,
            Stage::Mail => (self.commands, self.mail_n) = (self.commands + 1, self.mail_n + 1),
            Stage::Rcpt => (self.commands, self.rcpt_n) = (self.commands + 1, self.rcpt_n + 1),
            Stage::Data => (self.commands, self.data_n) = (self.commands + 1, self.data_n + 1),
        }
        if answer.stage == Stage::Eod && answer.code == 250 {
            self.accepted_n += 1;
        }
        if answer.stage == Stage::Mail && answer.code == 250 {
            self.open = true;
        }
        // A transaction ends with its message's reply, RSET or another EHLO.
        let ends = matches!(answer.stage, Stage::Eod | Stage::Body)
            || matches!(answer.reason, Reason::Reset | Reason::Rehello);
        if ends {
            self.finished();
        }
    }
    /// A reply nobody asked for: the close of a connection that timed out, is drained or has had its messages.
    pub fn closed(&mut self, answer: Answer, written: Written) {
        self.count(answer, written);
    }
    fn count(&mut self, answer: Answer, written: Written) {
        let key = (answer.stage, answer.code, answer.reason, written);
        self.records.reply(key);
        *self.counts.entry(key).or_default() += 1;
        self.stage = answer.stage;
        self.last = Some((answer, written));
        if answer.code >= 400 {
            self.refusals.insert(answer.reason);
        }
    }
    /// The handshake made the session start over.
    pub fn tls(&mut self) {
        self.finished();
    }
    fn finished(&mut self) {
        if self.open {
            (self.first, self.open) = (false, false);
        }
    }
    /// Where it is, for an end without a reply.
    pub fn at(&mut self, stage: Stage) {
        self.stage = stage;
    }
    /// A message's 354 was written: its body has started, and the session's line is kept whole.
    pub fn body(&mut self) {
        self.bodied = true;
        self.stage = Stage::Body;
    }
    /// A message's record, for the DATA command about to be answered: a DATA decision.
    pub fn message(&mut self, envelope: &Envelope, recipients: usize) -> MessageLog {
        let mut times = Times::default();
        for took in SESSION_TIMES {
            times.0[took as usize] = self.times.0[took as usize];
        }
        times.0[Took::Mail as usize] = envelope.mail_ms;
        times.0[Took::Rcpt as usize] = envelope.rcpt_ms;
        MessageLog {
            records: self.records.clone(),
            session: self.id,
            first: self.first,
            accepted: self.accepted,
            mail: envelope.mail_at,
            go: Instant::now(),
            going: false,
            dot: None,
            doing: None,
            times,
            body_bytes: 0,
            rcpt_n: recipients,
            rcpt_kept: None,
            store_tries: 0,
            commit_tries: 0,
            store_state: None,
            commit_state: None,
            last_rpc_reason: None,
            verdicts: None,
            official_virus_spam_undecided: None,
            check_causes: vec![],
            spool_reason: None,
            ended: false,
        }
    }
    /// Writes the record: the session ended for this reason.
    pub fn end(mut self, close: Reason) {
        self.write(close);
    }
    fn write(&mut self, close: Reason) {
        if self.ended {
            return;
        }
        self.ended = true;
        let doing = self.doing.take();
        if let Some((took, since)) = doing {
            self.times.set(took, ms(since));
        }
        self.records.minute(|minute| minute.sessions_ended += 1);
        // Refused before any DATA: counted exactly, and its line sampled.
        // No message body: counted under its refusals, or as no transaction at all, and its line sampled.
        let weight = if self.bodied {
            1
        } else {
            let mut reasons = self.refusals.clone();
            if reasons.is_empty() {
                reasons.insert(Reason::NoTransaction);
            }
            match self.records.refused(&reasons) {
                Some(weight) => weight,
                None => return,
            }
        };
        let (answer, written) = match self.last {
            Some((answer, written)) => (Some(answer), written),
            None => (None, Written::No),
        };
        let mut fields = Map::new();
        fields.insert("session".into(), json!(self.id));
        fields.insert("weight".into(), json!(weight));
        let refusals: Vec<_> = self.refusals.iter().map(|r| r.as_str()).collect();
        fields.insert("refusals".into(), json!(refusals));
        fields.insert("stage".into(), json!(self.stage.as_str()));
        answer_fields(&mut fields, answer, written);
        fields.insert("close_reason".into(), json!(close.as_str()));
        fields.insert("commands".into(), json!(self.commands));
        fields.insert("mail_n".into(), json!(self.mail_n));
        fields.insert("rcpt_n".into(), json!(self.rcpt_n));
        fields.insert("data_n".into(), json!(self.data_n));
        fields.insert("accepted_n".into(), json!(self.accepted_n));
        fields.insert("reply_counts".into(), counts(&self.counts));
        fields.insert("session_ms".into(), json!(ms(self.start)));
        let incomplete: Vec<_> = doing
            .map(|(took, _)| stage_name(took))
            .into_iter()
            .collect();
        fields.insert("incomplete_stages".into(), json!(incomplete));
        self.times.write(&mut fields, &SESSION_TIMES);
        self.records.emit("MX_SESSION", fields);
    }
}
impl Drop for SessionLog {
    fn drop(&mut self) {
        let close = self.records.interrupted();
        self.write(close);
    }
}

fn answer_fields(fields: &mut Map<String, Value>, answer: Option<Answer>, written: Written) {
    fields.insert("reply_code".into(), json!(answer.map(|a| a.code)));
    fields.insert("reply_class".into(), json!(answer.map(|a| a.code / 100)));
    fields.insert("reason".into(), json!(answer.map(|a| a.reason.as_str())));
    fields.insert("write_state".into(), json!(written.as_str()));
}

/// The open transaction, from its accepted MAIL.
#[derive(Clone, Copy, Default)]
pub struct Envelope {
    pub mail_at: Option<Instant>,
    pub mail_ms: Option<u64>,
    pub rcpt_ms: Option<u64>,
}
impl Envelope {
    /// After a command of the transaction was answered, `since` it was read.
    pub fn answered(&mut self, answer: Answer, since: Instant) {
        match answer.stage {
            Stage::Mail if answer.code == 250 => {
                *self = Self {
                    mail_at: Some(since),
                    mail_ms: Some(ms(since)),
                    rcpt_ms: None,
                }
            }
            Stage::Rcpt => self.rcpt_ms = Some(self.rcpt_ms.unwrap_or(0).saturating_add(ms(since))),
            _ => (),
        }
    }
}

/// The five verdicts of a message, as the commit has them.
pub type Verdicts = [&'static str; 5];

/// One DATA decision's record, written by `end` or `interrupt` or, unfinished, when it is dropped.
pub struct MessageLog {
    records: Arc<Records>,
    session: u64,
    /// The connection's first transaction.
    first: bool,
    accepted: Instant,
    mail: Option<Instant>,
    go: Instant,
    /// Its 354 was written: it has a body.
    going: bool,
    dot: Option<Instant>,
    /// The stage in progress and its start.
    doing: Option<(Took, Instant)>,
    times: Times,
    pub body_bytes: u64,
    rcpt_n: usize,
    pub rcpt_kept: Option<u64>,
    /// Counted as each call is made, so that one cut off after it was sent still shows.
    pub store_tries: u32,
    pub commit_tries: u32,
    pub store_state: Option<&'static str>,
    pub commit_state: Option<&'static str>,
    pub last_rpc_reason: Option<Reason>,
    pub verdicts: Option<Verdicts>,
    // Both scanners completed; the authentication half can be cancelled on this branch.
    pub official_virus_spam_undecided: Option<bool>,
    pub check_causes: Vec<Reason>,
    /// The spool failed for this reason, whatever the reply says.
    pub spool_reason: Option<Reason>,
    ended: bool,
}
impl MessageLog {
    /// The 354 is out: the message's time starts.
    pub fn going(&mut self) {
        self.records.minute(|minute| minute.messages_started += 1);
        // The 354's write is no stage of the message's own.
        self.doing = None;
        self.go = Instant::now();
        self.going = true;
    }
    /// Its end arrived.
    pub fn dot(&mut self) {
        if self.dot.is_none() {
            self.times.set(Took::Data, ms(self.go));
            self.dot = Some(Instant::now());
        }
    }
    /// A stage starts; one still in progress (such as a wait for a slot that ran out) is done now.
    pub fn begin(&mut self, took: Took) {
        self.done();
        self.doing = Some((took, Instant::now()));
    }
    /// The stage begun last is done.
    pub fn done(&mut self) {
        if let Some((took, since)) = self.doing.take() {
            self.times.set(took, ms(since));
        }
    }
    pub fn took(&mut self, took: Took, ms: u64) {
        self.times.set(took, ms);
    }
    /// The reply was written, or failed for this reason, `since` it was decided.
    pub fn end(mut self, answer: Answer, failed: Option<Reason>, since: Instant) {
        // A stage that ended the message without finishing, such as the wait for a slot; then the reply's own time.
        if self.doing.is_some_and(|(took, _)| took != Took::Reply) {
            self.done();
        }
        self.doing = None;
        self.times.set(Took::Reply, ms(since));
        // Only a 250 that went out has a latency to it.
        if answer.code == 250 && failed.is_none() {
            if let Some(mail) = self.mail {
                self.times.set(Took::MailTo250, ms(mail));
            }
            if let Some(dot) = self.dot {
                self.times.set(Took::DotTo250, ms(dot));
            }
            if self.first {
                self.times.set(Took::ConnectTo250, ms(self.accepted));
            }
        }
        let written = if failed.is_some() {
            Written::Failed
        } else {
            Written::Yes
        };
        self.write(Some(answer), written, failed, &[]);
    }
    /// It ended without a reply, for this reason.
    pub fn interrupt(mut self, close: Reason) {
        self.stop(close);
    }
    fn stop(&mut self, close: Reason) {
        // The elapsed time of the stage it was in, and which one that was.
        let doing = self.doing.take();
        if let Some((took, since)) = doing {
            self.times.set(took, ms(since));
        }
        // A body's time only for a message that had its 354.
        if self.going && self.dot.is_none() {
            self.times.set(Took::Data, ms(self.go));
        }
        let incomplete = doing.map(|(took, _)| stage_name(took));
        let incomplete = incomplete.unwrap_or(if self.dot.is_none() { "data" } else { "eod" });
        self.write(None, Written::No, Some(close), &[incomplete]);
    }
    fn write(
        &mut self,
        answer: Option<Answer>,
        written: Written,
        close: Option<Reason>,
        incomplete: &[&str],
    ) {
        if self.ended {
            return;
        }
        self.ended = true;
        // Only a message whose body started has a line; a DATA answered otherwise is counted with its session.
        if !self.going {
            return;
        }
        // A virus decision can end checks before a verdict vector is returned. A terminal rspamd
        // cause still represents one unevaluated spam check, even when a verdict also records it.
        let spam_skipped = self.check_causes.iter().any(|reason| {
            matches!(
                reason,
                Reason::RspamdSkipped
                    | Reason::RspamdError
                    | Reason::RspamdOversize
                    | Reason::RspamdUnreadable
                    | Reason::RspamdSoftReject
                    | Reason::RspamdAction
            )
        });
        let verdicts = self.verdicts;
        let staged = staged_unconfirmed(self.store_state, self.commit_state);
        self.records.minute(|minute| {
            minute.messages_ended += 1;
            if let Some(verdicts) = verdicts {
                for ((name, check), verdict) in CHECKS.iter().zip(&mut minute.checks).zip(verdicts)
                {
                    check.reached += 1;
                    check.not_evaluated += u64::from(
                        verdict == "PROCESSING_FAILED" || (*name == "spam" && spam_skipped),
                    );
                }
            }
            if let Some(undecided) = self.official_virus_spam_undecided {
                minute.checks[3].reached += 1;
                minute.checks[3].not_evaluated += u64::from(undecided || spam_skipped);
                minute.checks[4].reached += 1;
            } else if verdicts.is_none() && spam_skipped {
                let spam = &mut minute.checks[3];
                spam.reached += 1;
                spam.not_evaluated += 1;
            }
            minute.staged_unconfirmed += u64::from(staged);
        });
        let mut fields = Map::new();
        fields.insert("session".into(), json!(self.session));
        let stage = match (answer, self.dot) {
            (Some(answer), _) => answer.stage,
            (None, Some(_)) => Stage::Eod,
            (None, None) if self.going => Stage::Body,
            (None, None) => Stage::Data,
        };
        fields.insert("stage".into(), json!(stage.as_str()));
        answer_fields(&mut fields, answer, written);
        fields.insert("close_reason".into(), json!(close.map(Reason::as_str)));
        fields.insert("body_bytes".into(), json!(self.body_bytes));
        fields.insert("rcpt_n".into(), json!(self.rcpt_n));
        fields.insert("rcpt_kept".into(), json!(self.rcpt_kept));
        fields.insert("store_tries".into(), json!(self.store_tries));
        fields.insert("commit_tries".into(), json!(self.commit_tries));
        fields.insert("store_state".into(), json!(self.store_state));
        fields.insert("commit_state".into(), json!(self.commit_state));
        fields.insert(
            "last_rpc_reason".into(),
            json!(self.last_rpc_reason.map(Reason::as_str)),
        );
        let verdicts = self.verdicts.map(|[spf, dkim, dmarc, spam, virus]| {
            json!({"spf": spf, "dkim": dkim, "dmarc": dmarc, "spam": spam, "virus": virus})
        });
        fields.insert("verdicts".into(), json!(verdicts));
        let causes: Vec<_> = self.check_causes.iter().map(|c| c.as_str()).collect();
        fields.insert("check_causes".into(), json!(causes));
        fields.insert(
            "spool_reason".into(),
            json!(self.spool_reason.map(Reason::as_str)),
        );
        fields.insert("incomplete_stages".into(), json!(incomplete));
        self.times.write(&mut fields, &MESSAGE_TIMES);
        self.records.emit("MX_MESSAGE", fields);
    }
}
impl Drop for MessageLog {
    fn drop(&mut self) {
        if !self.ended {
            let close = self.records.interrupted();
            self.stop(close);
        }
    }
}

/// The log's one writer: a thread that writes what it is handed, through a queue that never makes anyone wait. A line that
/// doesn't fit is dropped and counted; `MX_HOST` lines have room of their own beyond the others'.
pub struct Sink {
    /// Each line and whether it is MX_HOST's.
    queue: SyncSender<(bool, Vec<u8>)>,
    /// Lines other than MX_HOST's in the queue now.
    queued: AtomicUsize,
    lines: usize,
    /// Lines handed to the writer, and those it has done with, written or not.
    handed: AtomicU64,
    done: AtomicU64,
    dropped_lines: AtomicU64,
    dropped_beats: AtomicU64,
    /// Lines the output refused, or didn't take whole.
    write_errors: AtomicU64,
}
impl Sink {
    /// The process's, writing to standard error.
    pub fn global() -> &'static Sink {
        static SINK: OnceLock<&'static Sink> = OnceLock::new();
        SINK.get_or_init(|| Self::start(QUEUE, BEATS, std::io::stderr()))
    }
    /// A writer thread on `out`, with room for this many lines and this many more for MX_HOST.
    pub fn start(lines: usize, beats: usize, out: impl Write + Send + 'static) -> &'static Sink {
        let (queue, taken) = sync_channel(lines + beats);
        let sink: &'static Sink = Box::leak(Box::new(Sink {
            queue,
            queued: AtomicUsize::new(0),
            lines,
            handed: AtomicU64::new(0),
            done: AtomicU64::new(0),
            dropped_lines: AtomicU64::new(0),
            dropped_beats: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
        }));
        let spawned = std::thread::Builder::new()
            .name("log".into())
            .spawn(move || sink.write(taken, out));
        if spawned.is_err() {
            // No writer: everything is dropped, and counted.
            sink.dropped_lines.fetch_add(1, Relaxed);
        }
        sink
    }
    fn write(&self, taken: Receiver<(bool, Vec<u8>)>, mut out: impl Write) {
        while let Ok((beat, line)) = taken.recv() {
            if !beat {
                self.queued.fetch_sub(1, Relaxed);
            }
            if out.write_all(&line).and_then(|()| out.flush()).is_err() {
                self.write_errors.fetch_add(1, Relaxed);
            }
            self.done.fetch_add(1, Relaxed);
        }
    }
    /// Hands a line over, or drops and counts it: never waits. Whether it was handed over.
    fn send(&self, beat: bool, line: Vec<u8>) -> bool {
        if !beat && self.queued.fetch_add(1, Relaxed) >= self.lines {
            self.queued.fetch_sub(1, Relaxed);
            self.dropped_lines.fetch_add(1, Relaxed);
            return false;
        }
        self.handed.fetch_add(1, Relaxed);
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
            self.queue.try_send((beat, line))
        {
            self.handed.fetch_sub(1, Relaxed);
            if beat {
                self.dropped_beats.fetch_add(1, Relaxed);
            } else {
                self.queued.fetch_sub(1, Relaxed);
                self.dropped_lines.fetch_add(1, Relaxed);
            }
            return false;
        }
        true
    }
    /// Waits for every line handed over so far to be written, for at most `within`, so that the last records reach
    /// the log before the process exits and a stuck output can't hold it. Whether they all were.
    pub async fn flush(&self, within: Duration) -> bool {
        let (handed, until) = (self.handed.load(Relaxed), Instant::now() + within);
        while self.done.load(Relaxed) < handed {
            if Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        true
    }
}
/// One event's line, handed to the sink when the formatter is done with it.
pub struct Line {
    sink: &'static Sink,
    beat: bool,
    bytes: Vec<u8>,
}
impl Write for Line {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Drop for Line {
    fn drop(&mut self) {
        if !self.bytes.is_empty() {
            self.sink.send(self.beat, std::mem::take(&mut self.bytes));
        }
    }
}
impl<'a> MakeWriter<'a> for &'static Sink {
    type Writer = Line;
    fn make_writer(&'a self) -> Line {
        Line {
            sink: self,
            beat: false,
            bytes: Vec::new(),
        }
    }
    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Line {
        Line {
            sink: self,
            beat: meta.target() == HOST_TARGET,
            bytes: Vec::new(),
        }
    }
}

/// The log's format: a record (an event with a `record` field) is written as the JSON object it is, so its nulls,
/// lists and objects stay what they are; any other event as the format it wraps writes it.
pub struct Lines<F>(pub F);
impl<S, N, F> FormatEvent<S, N> for Lines<F>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut record = Record(None);
        event.record(&mut record);
        match record.0 {
            Some(line) => writeln!(writer, "{line}"),
            None => self.0.format_event(ctx, writer, event),
        }
    }
}
struct Record(Option<String>);
impl Visit for Record {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "record" {
            self.0 = Some(value.to_owned());
        }
    }
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record shape, in the one file infra's checks read too.
    const SCHEMA: &str = include_str!("records.schema.json");
    #[test]
    fn gateway_schema_matches_the_private_intake() {
        type Shape = std::collections::BTreeMap<String, Vec<String>>;
        let mut schema: Value = serde_json::from_str(SCHEMA).unwrap();
        schema.as_object_mut().unwrap().remove("_");
        let mut gateway: Shape = serde_json::from_value(schema).unwrap();
        for fields in gateway.values_mut() {
            fields.sort();
        }
        let intake: Shape =
            serde_json::from_str(include_str!("../../../../mx-infra/intake-shape.json")).unwrap();
        for path in gateway.keys().chain(intake.keys()) {
            assert_eq!(gateway.get(path), intake.get(path), "intake shape: {path}");
        }
    }

    fn fields(path: &str) -> Vec<String> {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        let fields = schema[path]
            .as_array()
            .unwrap_or_else(|| panic!("{path} is not in the schema"));
        let mut fields: Vec<_> = fields
            .iter()
            .map(|f| f.as_str().unwrap().to_owned())
            .collect();
        fields.sort();
        fields
    }
    fn keys(object: &Value, path: &str) -> Vec<String> {
        let object = object
            .as_object()
            .unwrap_or_else(|| panic!("{path} is not an object: {object}"));
        let mut keys: Vec<_> = object.keys().cloned().collect();
        keys.sort();
        keys
    }
    /// Every record the tests see has exactly the schema's fields, nested objects too: called for each one written.
    pub fn shape(record: &Value) {
        let code = record["code"].as_str().unwrap();
        assert_eq!(keys(record, code), fields(code), "{code}");
        let nested = |name: &str| (format!("{code}.{name}"), &record[name]);
        match code {
            "MX_MESSAGE" => {
                let (path, verdicts) = nested("verdicts");
                if !verdicts.is_null() {
                    assert_eq!(keys(verdicts, &path), fields(&path));
                }
            }
            "MX_HOST" => {
                for name in ["budgets", "in_flight", "sampling", "levers"] {
                    let (path, object) = nested(name);
                    assert_eq!(keys(object, &path), fields(&path));
                }
                for budget in record["budgets"].as_object().unwrap().values() {
                    assert_eq!(keys(budget, "budget"), fields("MX_HOST.budgets.*"));
                }
                for minute in record["minutes"].as_array().unwrap() {
                    assert_eq!(keys(minute, "minute"), fields("MX_HOST.minutes[]"));
                    let checks = &minute["checks"];
                    assert_eq!(keys(checks, "checks"), fields("MX_HOST.minutes[].checks"));
                    for check in checks.as_object().unwrap().values() {
                        assert_eq!(keys(check, "check"), fields("MX_HOST.minutes[].checks.*"));
                    }
                }
                let (path, log) = nested("log");
                if !log.is_null() {
                    assert_eq!(keys(log, &path), fields(&path));
                }
            }
            _ => (),
        }
    }
    #[test]
    fn the_schema_names_each_record_and_object_once() {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        for (path, fields) in schema
            .as_object()
            .unwrap()
            .iter()
            .filter(|(path, _)| *path != "_")
        {
            let fields = fields.as_array().unwrap();
            let unique: std::collections::HashSet<_> = fields.iter().collect();
            assert_eq!(unique.len(), fields.len(), "{path}");
        }
        // A record of each kind, as written, has exactly its shape.
        let records = Arc::new(Records::new(
            None,
            Budgets::default(),
            None,
            Some(Sink::start(64, 8, std::io::sink())),
        ));
        let mut log = records.session(Instant::now());
        let mut message = log.message(&Envelope::default(), 1);
        message.going();
        log.body();
        message.verdicts = Some(["PASS"; 5]);
        message.end(
            Answer::of(Stage::Eod, Reason::Accepted, b"250 x"),
            None,
            Instant::now(),
        );
        log.end(Reason::Quit);
        records.host(host(), true);
        let kept = records.kept.lock().unwrap();
        let codes: Vec<_> = kept.iter().map(|r| r["code"].as_str().unwrap()).collect();
        assert_eq!(codes, ["MX_MESSAGE", "MX_SESSION", "MX_HOST"]);
    }
    #[test]
    fn a_failed_recording_heartbeat_keeps_the_probe_and_readiness_reasons() {
        let records = Records::default();
        records.host(
            Host {
                ready: false,
                reasons: vec!["commit", Reason::NoEvidence.as_str(), "drain_probes"],
                config: Applied {
                    version: Some(37),
                    age_s: Some(45),
                    ms: Some(123),
                    stale: true,
                    reason: Some(Reason::ConfigTimeout),
                    drain: false,
                    networks: 2,
                    domains: 1,
                },
                probe: Some(super::super::ready::Recording {
                    state: Reason::ProbeServerError,
                    at: Instant::now(),
                    ms: 23,
                    store_ms: 7,
                    record_ms: 16,
                }),
                ..host()
            },
            false,
        );
        let kept = records.kept.lock().unwrap();
        let beat = kept.last().unwrap();
        assert_eq!(beat["probe_state"], "probe_server_error");
        assert_eq!(
            beat["reasons"],
            json!(["commit", "no_evidence", "drain_probes"])
        );
        assert_eq!(beat["probe_ms"], 23);
        // With --nocapture this wire row can be piped to verify_records.ts --heartbeat-stdin.
        println!("{beat}");
    }

    #[test]
    fn only_the_final_host_closes_the_current_minute() {
        let records = Arc::new(Records::default());
        let session = records.session(Instant::now());
        records.host(host(), false);
        drop(session);
        records.host(host(), false); // If this boot crashes now, there is no closure.
        records.host(host(), true); // Called after shutdown joins all sessions.
        let kept = records.kept.lock().unwrap();
        let hosts: Vec<_> = kept.iter().filter(|r| r["code"] == "MX_HOST").collect();
        let closed: Vec<_> = hosts
            .iter()
            .map(|h| {
                h["minutes"].as_array().unwrap().last().unwrap()["closed"]
                    .as_bool()
                    .unwrap()
            })
            .collect();
        assert_eq!(
            closed,
            [false, false, true],
            "only the final host closes the current minute"
        );
        assert_eq!(hosts[2]["in_flight"]["sessions"], 0);
    }
    fn host() -> Host {
        Host {
            ready: true,
            reasons: vec![],
            connections: 0,
            spool_bytes: 0,
            check_slots: 0,
            handshakes: 0,
            arriving_bytes: 0,
            auth_bytes: None,
            config: Applied::default(),
            probe: None,
        }
    }

    /// Two threads crossing a minute can't count a step back: the clock is read under the lock, so the one that read the
    /// earlier minute has rolled before the other reads the later one.
    #[test]
    fn a_minute_is_read_under_the_lock() {
        use std::sync::atomic::AtomicBool;
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        static LATER_DONE: AtomicBool = AtomicBool::new(false);
        // The first reader waits a while for another to have counted in the next minute first.
        fn clock() -> i64 {
            if CALLS.fetch_add(1, Relaxed) == 0 {
                let start = std::time::Instant::now();
                while !LATER_DONE.load(Relaxed) && start.elapsed() < Duration::from_millis(300) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                return 100;
            }
            101
        }
        let records = Records {
            clock,
            ..Records::default()
        };
        let records = Arc::new(records);
        let early = std::thread::spawn({
            let records = records.clone();
            move || records.count(Count::AcceptError)
        });
        while CALLS.load(Relaxed) == 0 {
            std::thread::yield_now();
        }
        records.count(Count::LookupHit);
        LATER_DONE.store(true, Relaxed);
        early.join().unwrap();
        let minutes = records.minutes.lock().unwrap();
        assert_eq!(minutes.steps_back, 0);
        assert_eq!((minutes.current.at, minutes.current.lookup_hits), (101, 1));
    }
    /// A DATA refused before any recipient is no DATA decision: the session is refused before DATA, counted and sampled.
    #[test]
    fn data_before_rcpt_is_a_refusal_before_data() {
        let records = Arc::new(Records::default());
        let early = Answer::of(Stage::Data, Reason::NeedRcpt, b"503 x");
        for _ in 0..SAMPLE_FIRST + 5 {
            let mut log = records.session(Instant::now());
            log.answered(early, Written::Yes);
            log.end(Reason::PeerEof);
        }
        let minutes = records.minutes.lock().unwrap();
        assert_eq!(
            minutes.current.refused.get(&Reason::NeedRcpt),
            Some(&(SAMPLE_FIRST + 5))
        );
        assert_eq!(minutes.current.sampled_out.get(&Reason::NeedRcpt), Some(&5));
    }
    /// Each message whose body started counts once in its minute under every check that gave a verdict, and as undecided
    /// where that verdict is PROCESSING_FAILED (a GRAY is a decision); and once as stored without a confirmed record when its
    /// bytes may be in staging and its commit did not confirm a recording.
    #[test]
    fn checks_and_unconfirmed_stores_are_counted_by_minute() {
        let records = Arc::new(Records::default());
        let end = |verdicts: Option<Verdicts>,
                   store: Option<&'static str>,
                   commit: Option<&'static str>| {
            let mut log = records.session(Instant::now());
            let mut message = log.message(&Envelope::default(), 1);
            message.going();
            log.body();
            message.check_causes = vec![Reason::RspamdSkipped, Reason::RspamdSkipped];
            if verdicts.is_some_and(|v| v[3] != "PROCESSING_FAILED") {
                message.check_causes.clear();
            }
            message.verdicts = verdicts;
            message.store_state = store;
            message.commit_state = commit;
            message.end(
                Answer::of(Stage::Eod, Reason::Accepted, b"250 x"),
                None,
                Instant::now(),
            );
            log.end(Reason::Quit);
        };
        let failed = "PROCESSING_FAILED";
        end(
            Some(["PASS", "GRAY", "FAIL", failed, "PASS"]),
            Some("stored"),
            Some("recorded"),
        );
        end(
            Some([failed, "PASS", "PASS", failed, "PASS"]),
            Some("stored"),
            Some("unknown"),
        );
        end(None, Some("unknown"), None);
        end(Some(["PASS"; 5]), Some("exists"), Some("refused"));
        end(Some(["PASS"; 5]), Some("stored"), Some("zero"));
        end(Some(["PASS"; 5]), Some("refused"), None);
        // A DATA answered before its 354 has no body: it counts in neither, whatever its states say.
        let mut log = records.session(Instant::now());
        let mut message = log.message(&Envelope::default(), 1);
        message.verdicts = Some([failed; 5]);
        message.store_state = Some("stored");
        message.end(
            Answer::of(Stage::Data, Reason::NeedRcpt, b"503 x"),
            None,
            Instant::now(),
        );
        log.end(Reason::Quit);
        let minutes = records.minutes.lock().unwrap();
        let json = minutes.current.json(false);
        for (name, reached, undecided) in [
            ("spf", 5, 1),
            ("dkim", 5, 0),
            ("dmarc", 5, 0),
            ("spam", 6, 3),
            ("virus", 5, 0),
        ] {
            assert_eq!(
                json["checks"][name],
                json!({"reached":reached,"not_evaluated":undecided}),
                "{name}"
            );
        }
        assert_eq!(json["staged_unconfirmed"], 4);
    }
    /// A session is counted and kept under every reason it was refused for: a cheap refusal after (or before) a real one
    /// can't hide the real one among the cheap one's sampled-out lines.
    #[test]
    fn a_session_is_counted_under_every_refusal_and_cannot_hide_one() {
        let records = Arc::new(Records::default());
        let cheap = Answer::of(Stage::Data, Reason::NeedRcpt, b"503 x");
        // need_rcpt's allowance of whole lines is used up.
        for _ in 0..SAMPLE_FIRST + 5 {
            let mut log = records.session(Instant::now());
            log.answered(cheap, Written::Yes);
            log.end(Reason::PeerEof);
        }
        // A real refusal, then the cheap one, either way round.
        let real = Answer::of(Stage::Rcpt, Reason::Unclaimed, b"550 x");
        for answers in [[real, cheap], [cheap, real]] {
            let mut log = records.session(Instant::now());
            for answer in answers {
                log.answered(answer, Written::Yes);
            }
            log.end(Reason::Quit);
        }
        let kept = records.kept.lock().unwrap();
        let both: Vec<_> = kept
            .iter()
            .filter(|r| r["refusals"] == json!(["need_rcpt", "unclaimed"]))
            .collect();
        assert_eq!(both.len(), 2);
        assert!(both.iter().all(|r| r["weight"] == 1));
        drop(kept);
        let minutes = records.minutes.lock().unwrap();
        let count = |reason| minutes.current.refused.get(&reason).copied();
        assert_eq!(
            (count(Reason::Unclaimed), count(Reason::NeedRcpt)),
            (Some(2), Some(SAMPLE_FIRST + 7))
        );
        // Each reason's lines and its sampled-out count add up to its refused sessions.
        assert_eq!(minutes.current.sampled_out.get(&Reason::NeedRcpt), Some(&5));
        assert_eq!(minutes.current.sampled_out.get(&Reason::Unclaimed), None);
    }
    /// The last lines are written before the process goes on, for a while: a writer that is slow is waited for, one that
    /// is stuck isn't for long; and what the output refuses is counted.
    #[tokio::test]
    async fn a_flush_waits_for_the_lines_handed_over_but_not_forever() {
        #[derive(Clone, Default)]
        struct Slow(Arc<Mutex<Vec<u8>>>);
        impl Write for Slow {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(10));
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let out = Slow::default();
        let sink = Sink::start(64, 8, out.clone());
        for _ in 0..20 {
            assert!(sink.send(false, b"line\n".to_vec()));
        }
        assert!(sink.flush(Duration::from_secs(10)).await);
        assert_eq!(out.0.lock().unwrap().len(), 20 * 5);
        struct Refusing;
        impl Write for Refusing {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = Sink::start(64, 8, Refusing);
        sink.send(false, b"line\n".to_vec());
        sink.send(true, b"beat\n".to_vec());
        assert!(sink.flush(Duration::from_secs(10)).await);
        assert_eq!(sink.write_errors.load(Relaxed), 2);
        let (_never, stuck) = std::sync::mpsc::channel();
        let sink = Sink::start(64, 8, Stuck(stuck));
        sink.send(false, b"line\n".to_vec());
        let start = std::time::Instant::now();
        assert!(!sink.flush(Duration::from_millis(200)).await);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    /// A writer that never takes a line, until the sender is dropped.
    struct Stuck(std::sync::mpsc::Receiver<()>);
    impl Write for Stuck {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            self.0.recv().ok();
            Ok(0)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    /// A closed minute stays until an MX_HOST that has it is handed to the writer: one that doesn't fit loses nothing.
    #[tokio::test]
    async fn closed_minutes_wait_for_a_host_record_that_is_handed_over() {
        let (never, stuck) = std::sync::mpsc::channel();
        let sink = Sink::start(1, 0, Stuck(stuck));
        let records = Records::new(None, Budgets::default(), None, Some(sink));
        records.minutes.lock().unwrap().closed.push_back(Minute {
            at: 7,
            sessions_started: 3,
            ..Minute::default()
        });
        // The writer holds one line and the queue another: no room for MX_HOST.
        sink.send(false, b"first\n".to_vec());
        while sink.queued.load(Relaxed) != 0 {
            std::thread::yield_now();
        }
        sink.send(false, b"second\n".to_vec());
        records.host(host(), false);
        assert_eq!(sink.dropped_beats.load(Relaxed), 1);
        assert_eq!(records.minutes.lock().unwrap().closed.len(), 1);
        // The writer goes on: the next MX_HOST has the minute, and only then is it gone.
        drop(never);
        assert!(sink.flush(Duration::from_secs(10)).await);
        records.host(host(), false);
        assert!(records.minutes.lock().unwrap().closed.is_empty());
        let kept = records.kept.lock().unwrap();
        let told = kept.last().unwrap()["minutes"][0].clone();
        assert_eq!(
            (&told["closed"], &told["sessions_started"]),
            (&json!(true), &json!(3))
        );
    }
    /// A message whose 354 wasn't written has no line: cut off before it, while it was being written, or answered otherwise.
    /// Its session's line stands for it.
    #[tokio::test]
    async fn a_message_without_a_body_has_no_line() {
        let records = Arc::new(Records::default());
        let mut log = records.session(Instant::now());
        drop(log.message(&Envelope::default(), 1));
        let mut writing = log.message(&Envelope::default(), 1);
        writing.begin(Took::Reply);
        drop(writing);
        let go = Answer::of(Stage::Data, Reason::Ok, b"354 x");
        log.message(&Envelope::default(), 1)
            .end(go, Some(Reason::SocketWrite), Instant::now());
        let busy = Answer::of(Stage::Data, Reason::UploadIp, b"452 x");
        log.message(&Envelope::default(), 1)
            .end(busy, None, Instant::now());
        assert!(records.kept.lock().unwrap().is_empty());
        // One that had its 354 keeps its line, also cut off.
        let mut going = log.message(&Envelope::default(), 1);
        going.going();
        drop(going);
        let kept = records.kept.lock().unwrap();
        let told: Vec<_> = kept
            .iter()
            .map(|r| {
                (
                    r["code"].clone(),
                    r["stage"].clone(),
                    r["incomplete_stages"].clone(),
                )
            })
            .collect();
        assert_eq!(
            told,
            [(json!("MX_MESSAGE"), json!("body"), json!(["data"]))]
        );
    }
    #[test]
    fn a_minute_rolls_only_forward_and_a_gap_shows() {
        let mut minutes = Minutes::default();
        minutes.roll(100);
        assert!(minutes.closed.is_empty());
        minutes.current.sessions_started = 3;
        // The clock steps back: the minute is neither restarted nor replaced, and the step is counted once.
        minutes.roll(99);
        minutes.roll(98);
        assert_eq!(
            (minutes.current.at, minutes.current.sessions_started),
            (100, 3)
        );
        assert_eq!(minutes.steps_back, 1);
        minutes.roll(101);
        assert_eq!(
            minutes
                .closed
                .iter()
                .map(|m| (m.at, m.sessions_started))
                .collect::<Vec<_>>(),
            [(100, 3)]
        );
        // A stall of three minutes is a gap, not three minutes of nothing.
        minutes.roll(105);
        assert_eq!((minutes.current.at, minutes.current.gap), (105, 3));
        assert_eq!(minutes.closed.len(), 2);
        // Closed minutes wait for an MX_HOST; past room for them, the oldest are lost and counted.
        for at in 106..120 {
            minutes.roll(at);
        }
        assert_eq!(minutes.closed.len(), PENDING);
        assert_eq!(minutes.lost, 8);
    }
    #[tokio::test]
    async fn a_record_dropped_unfinished_says_why() {
        let records = Arc::new(Records::default());
        drop(records.session(Instant::now()));
        records.cut_off();
        let mut log = records.session(Instant::now());
        log.begin(Took::TlsWait);
        let mut message = log.message(&Envelope::default(), 1);
        message.going();
        drop(message);
        drop(log);
        let kept = records.kept.lock().unwrap();
        let closes: Vec<_> = kept
            .iter()
            .map(|r| (r["code"].clone(), r["close_reason"].clone()))
            .collect();
        assert_eq!(
            closes,
            [
                (json!("MX_SESSION"), json!("task_cancelled")),
                (json!("MX_MESSAGE"), json!("drain_cutoff")),
                (json!("MX_SESSION"), json!("drain_cutoff")),
            ]
        );
        assert_eq!(kept[1]["incomplete_stages"], json!(["data"]));
        assert_eq!(kept[2]["incomplete_stages"], json!(["tls_wait"]));
        assert!(kept[2]["tls_wait_ms"].is_u64());
    }
    /// A 250 that couldn't be written has no latency to it, and the record says why it failed.
    #[tokio::test]
    async fn a_reply_that_failed_is_recorded_as_failed_with_its_cause() {
        let records = Arc::new(Records::default());
        let mut log = records.session(Instant::now());
        let mail = Answer::of(Stage::Mail, Reason::Ok, b"250 x");
        log.answered(mail, Written::Yes);
        let mut envelope = Envelope::default();
        envelope.answered(mail, Instant::now());
        let accepted = Answer::of(Stage::Eod, Reason::Accepted, b"250 x");
        for (failed, close) in [
            (None, None),
            (
                Some(Reason::SocketWriteTimeout),
                Some("socket_write_timeout"),
            ),
        ] {
            let mut message = log.message(&envelope, 1);
            message.going();
            message.dot();
            message.end(accepted, failed, Instant::now());
            let kept = records.kept.lock().unwrap();
            let record = kept.last().unwrap();
            assert_eq!(record["close_reason"], json!(close));
            for field in ["mail_to_250_ms", "dot_to_250_ms", "connect_to_250_ms"] {
                assert_eq!(
                    record[field].is_u64(),
                    failed.is_none(),
                    "{field} {failed:?}"
                );
            }
        }
    }
    /// Refusals before DATA are counted exactly and their lines sampled: the first of a minute whole, then one in many,
    /// each standing for as many sessions. Other sessions are never sampled.
    #[test]
    fn refusals_before_data_are_counted_and_their_lines_sampled() {
        let records = Arc::new(Records::default());
        let refused = Answer::of(Stage::Connect, Reason::ConnIp, b"421 x");
        let total = SAMPLE_FIRST + 2 * SAMPLE_EVERY + 5;
        for _ in 0..total {
            let mut log = records.session(Instant::now());
            log.answered(refused, Written::Yes);
            log.end(Reason::ConnIp);
        }
        // A session with a message body is never sampled, whatever it was refused.
        let refused_rcpt = Answer::of(Stage::Rcpt, Reason::Unclaimed, b"550 x");
        for _ in 0..SAMPLE_FIRST + 10 {
            let mut log = records.session(Instant::now());
            log.answered(refused_rcpt, Written::Yes);
            let mut message = log.message(&Envelope::default(), 1);
            let go = Answer::of(Stage::Data, Reason::Ok, b"354 x");
            log.answered(go, Written::Yes);
            message.going();
            log.body();
            message.end(
                Answer::of(Stage::Eod, Reason::Accepted, b"250 x"),
                None,
                Instant::now(),
            );
            log.end(Reason::Quit);
        }
        let kept = records.kept.lock().unwrap();
        let lines: Vec<_> = kept.iter().filter(|r| r["reason"] == "conn_ip").collect();
        let weights: u64 = lines.iter().map(|r| r["weight"].as_u64().unwrap()).sum();
        let written = lines.len() as u64;
        // Within one minute exactly this; a minute that ends meanwhile starts its own first lines again.
        assert!(
            (SAMPLE_FIRST + 2..=2 * SAMPLE_FIRST + 4).contains(&written),
            "{written}"
        );
        assert!(
            weights <= total && weights >= SAMPLE_FIRST + SAMPLE_EVERY,
            "{weights}"
        );
        assert_eq!(
            kept.iter().filter(|r| r["data_n"] == 1).count() as u64,
            SAMPLE_FIRST + 10
        );
        drop(kept);
        records.host(host(), false);
        let kept = records.kept.lock().unwrap();
        let host = kept.last().unwrap();
        let (mut refused, mut out) = (0, 0);
        for minute in host["minutes"].as_array().unwrap() {
            refused += minute["sessions_without_body"]["conn_ip"]
                .as_u64()
                .unwrap_or(0);
            out += minute["sampled_out"]["conn_ip"].as_u64().unwrap_or(0);
            assert!(minute["sessions_without_body"]["unclaimed"].is_null());
        }
        // Exact, and what was left out plus what was written is all of it.
        assert_eq!(refused, total);
        assert_eq!(out + written, total);
    }
    /// A log whose writer never takes a line makes nobody wait: what doesn't fit is dropped and counted, and MX_HOST has
    /// room of its own.
    #[test]
    fn a_writer_that_never_drains_drops_and_counts() {
        let (_never, stuck) = std::sync::mpsc::channel();
        let sink = Sink::start(4, 2, Stuck(stuck));
        let start = std::time::Instant::now();
        for _ in 0..1000 {
            sink.send(false, b"line\n".to_vec());
        }
        for _ in 0..3 {
            sink.send(true, b"beat\n".to_vec());
        }
        assert!(start.elapsed() < Duration::from_secs(1));
        // The writer holds one of each kind at most; the rest were dropped.
        let dropped = sink.dropped_lines.load(Relaxed);
        assert!((995..=996).contains(&dropped), "{dropped}");
        assert!(sink.dropped_beats.load(Relaxed) <= 1);
    }
}
