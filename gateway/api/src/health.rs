//! The request counters of api/src/operator/health/counters.ts for the requests this server answers: counted in memory as
//! countRequest counts them, and written to health_minutes every 20 seconds as the Node server writes them, so the Health page
//! and its alerts see these requests too. Keys are a route template, status classes, workspace IDs and codes: never a path,
//! an address or anything a request carried.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::db::Database;
use crate::log;
use crate::respond::Failure;
use crate::routes::Owned;

/// counters.ts LATENCY_BUCKETS: upper bounds in ms; one more bucket holds everything slower.
pub const LATENCY_BUCKETS: [u64; 12] = [
    5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 30_000,
];
/// counters.ts KEYS: what one process counts between writes; past it, new keys share one row per kind.
const KEYS: usize = 500;
/// thresholds.ts REQUESTS.clientFlush: a workspace with fewer reads in one write is not written.
const CLIENT_FLUSH: u64 = 20;
/// api/src/server.ts writes every 20 seconds.
const FLUSH: Duration = Duration::from_secs(20);
/// After a dropped write the next one waits a minute (flushCounters): three ticks.
const RESTING_TICKS: u64 = 3;
/// The whole write, the connection included. Postgres itself gives up after a second for a lock and three for the statement.
const DEADLINE: Duration = Duration::from_secs(5);
const FINAL_DEADLINE: Duration = Duration::from_secs(2);

/// One row of the batch, with the keys in the order flushCounters writes them.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Row {
    kind: String,
    key: String,
    n: u64,
    errors: u64,
    ms: u64,
    slowest: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    hist: Option<Vec<u64>>,
}

/// The counts since the last write, in the order they were first made, as a JavaScript Map keeps them.
#[derive(Default)]
struct Pending {
    ids: HashMap<String, usize>,
    rows: Vec<Row>,
}

impl Pending {
    /// counters.ts add.
    fn add(&mut self, kind: &str, key: &str, errors: u64, ms: Option<u64>) {
        let mut id = format!("{kind}\n{key}");
        if self.rows.len() >= KEYS && !self.ids.contains_key(&id) {
            id = format!("{kind}\nother");
        }
        let at = match self.ids.get(&id) {
            Some(at) => *at,
            None => {
                // flushCounters reads the kind and key back with id.split('\n').
                let key = id.split('\n').nth(1).unwrap_or_default().to_owned();
                self.rows.push(Row {
                    kind: kind.to_owned(),
                    key,
                    n: 0,
                    errors: 0,
                    ms: 0,
                    slowest: 0,
                    hist: ms.map(|_| vec![0; LATENCY_BUCKETS.len() + 1]),
                });
                self.ids.insert(id, self.rows.len() - 1);
                self.rows.len() - 1
            }
        };
        let Some(row) = self.rows.get_mut(at) else {
            return;
        };
        row.n += 1;
        row.errors += errors;
        let (Some(ms), Some(hist)) = (ms, row.hist.as_mut()) else {
            return;
        };
        row.ms = row.ms.saturating_add(ms);
        row.slowest = row.slowest.max(ms);
        if let Some(bucket) = hist.get_mut(bucket(ms)) {
            *bucket += 1;
        }
    }

    /// countRequest for an answer this server made, `route` its method and route template. A 5xx that is not one of
    /// TypeScript's own ApiErrors is an unexpected failure, for which app.ts onError writes an error line first; the
    /// counters count that line by its code (log.ts onErrorLine) before the request.
    fn count(
        &mut self,
        route: &str,
        status: u16,
        took: Duration,
        workspace: Option<&str>,
        failure: Option<&Failure>,
    ) {
        let ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
        let failed = status >= 500;
        let code = failure.map_or("UNKNOWN_ERROR", |failure| failure.code);
        if failed && !failure.is_some_and(|failure| failure.known) {
            self.add("error", code, 0, None);
        }
        self.add("route", route, u64::from(failed), Some(ms));
        let class = (status / 100).clamp(1, 5);
        self.add("status", &format!("{class}xx"), u64::from(failed), Some(ms));
        let read = route.starts_with("GET ") || route.starts_with("HEAD ");
        if let Some(workspace) = workspace.filter(|workspace| read && !workspace.is_empty()) {
            self.add("read", workspace, 0, None);
        }
        if failed {
            self.add("code", code, 0, None);
        }
        let sqlstate = failure.and_then(|failure| failure.database_code.as_deref());
        if let Some(sqlstate) = sqlstate.filter(|sqlstate| !sqlstate.is_empty()) {
            self.add("sqlstate", sqlstate, 0, None);
        }
    }

    /// What flushCounters writes of a batch: a workspace that read less than once a second is not a storm.
    fn into_rows(self) -> Vec<Row> {
        let written = |row: &Row| row.kind != "read" || row.n >= CLIENT_FLUSH;
        self.rows.into_iter().filter(written).collect()
    }
}

/// The latency bucket of a request that took `ms`.
fn bucket(ms: u64) -> usize {
    LATENCY_BUCKETS
        .iter()
        .position(|bound| ms <= *bound)
        .unwrap_or(LATENCY_BUCKETS.len())
}

#[derive(Default)]
struct State {
    pending: Pending,
    /// The first tick that may write.
    next_tick: u64,
}

/// This process's counters, shared by every request and the one task that writes them.
#[derive(Default)]
pub struct Counters {
    state: Mutex<State>,
}

impl Counters {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One request this server answered, as its request line describes it.
    pub fn count(
        &self,
        route: &str,
        status: u16,
        took: Duration,
        workspace: Option<&str>,
        failure: Option<&Failure>,
    ) {
        let mut state = self.lock();
        state.pending.count(route, status, took, workspace, failure);
    }

    /// The batch of tick `tick`, if one is due: taken out at once, so no request waits for the write.
    fn take(&self, tick: u64) -> Option<Vec<Row>> {
        let mut state = self.lock();
        if tick < state.next_tick || state.pending.rows.is_empty() {
            return None;
        }
        state.next_tick = tick.saturating_add(1);
        Some(std::mem::take(&mut state.pending).into_rows())
    }

    /// flushCounters at tick `tick`: one transaction, never retried. A write that is refused, locked out or too slow
    /// is dropped with one line, and the next one waits a minute. The number of rows written.
    pub async fn flush(&self, db: &Database, tick: u64, deadline: Duration) -> usize {
        let Some(rows) = self.take(tick) else {
            return 0;
        };
        if rows.is_empty() || db.write_health(&rows, deadline).await {
            return rows.len();
        }
        self.lock().next_tick = tick.saturating_add(RESTING_TICKS);
        let fields = vec![
            ("code", "HEALTH_COUNTERS_DROPPED".into()),
            ("rows", rows.len().into()),
        ];
        log::write("warn", fields);
        0
    }

    /// Once, after the last request and any periodic write. Skip backoff for this new batch;
    /// a previously dropped batch is never put back or retried.
    pub async fn flush_final(&self, db: &Database) {
        self.flush(db, u64::MAX, FINAL_DEADLINE).await;
    }

    /// Kind, key and count of each row not written yet.
    #[cfg(test)]
    pub fn counted(&self) -> Vec<(String, String, u64)> {
        let rows = self.lock().pending.rows.clone();
        rows.into_iter()
            .map(|row| (row.kind, row.key, row.n))
            .collect()
    }
}

/// On shutdown finish the current write, leaving the requests still draining for flush_final.
pub async fn flush_every(owned: &Owned, mut shutdown: watch::Receiver<()>) {
    let mut ticks = interval_at(Instant::now() + FLUSH, FLUSH);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // One tick every 20 seconds: u64 outlasts any process.
    for tick in 0..=u64::MAX {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = ticks.tick() => {}
        }
        owned.health.flush(&owned.db, tick, DEADLINE).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::{Reply, Seen, database, stand_in};
    use crate::db::{HEALTH_LIMITS, HEALTH_MINUTES};
    use axum::http::StatusCode;
    use tokio::sync::{mpsc, oneshot};

    const ROUTE: &str = "GET /v1/emails/:id";

    #[test]
    fn a_send_counts_no_read_and_no_error_line_for_typescripts_own_refusals() {
        let mut pending = Pending::default();
        let refused = Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "REGION_SETTINGS_NOT_INITIALIZED",
            "x",
        );
        let route = "POST /v1/emails/send";
        pending.count(route, 202, Duration::ZERO, Some("ws_1"), None);
        pending.count(route, 503, Duration::ZERO, Some("ws_1"), Some(&refused));
        pending.count(route, 500, Duration::ZERO, None, Some(&Failure::internal()));
        let rows: Vec<_> = pending
            .rows
            .iter()
            .map(|row| (row.kind.as_str(), row.key.as_str(), row.n))
            .collect();
        assert_eq!(
            rows,
            [
                ("route", route, 3),
                ("status", "2xx", 1),
                ("status", "5xx", 2),
                ("code", "REGION_SETTINGS_NOT_INITIALIZED", 1),
                ("error", "INTERNAL_ERROR", 1),
                ("code", "INTERNAL_ERROR", 1),
            ]
        );
    }

    fn failure(status: u16, code: &'static str, sqlstate: Option<&str>) -> Failure {
        let status = StatusCode::from_u16(status).unwrap();
        let mut failure = Failure::new(status, code, "never counted");
        failure.database_code = sqlstate.map(str::to_owned);
        failure
    }

    /// One request: status, ms, workspace, code, SQLSTATE.
    type Request = (
        u16,
        u64,
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
    );

    fn count(pending: &mut Pending, (status, ms, workspace, code, sqlstate): Request) {
        let failure = code.map(|code| failure(status, code, sqlstate));
        pending.count(
            ROUTE,
            status,
            Duration::from_millis(ms),
            workspace,
            failure.as_ref(),
        );
    }

    /// Each row of one request as kind, key, n and errors.
    fn counted(request: Request) -> Vec<(String, String, u64, u64)> {
        let mut pending = Pending::default();
        count(&mut pending, request);
        let rows = pending.rows.into_iter();
        rows.map(|row| (row.kind, row.key, row.n, row.errors))
            .collect()
    }

    fn once(expected: &[(&str, &str, u64)]) -> Vec<(String, String, u64, u64)> {
        let row = |(kind, key, errors): &(&str, &str, u64)| {
            ((*kind).to_owned(), (*key).to_owned(), 1, *errors)
        };
        expected.iter().map(row).collect()
    }

    #[test]
    fn each_answer_is_counted_as_count_request_counts_it() {
        let route = ("route", ROUTE, 0);
        let ok = once(&[route, ("status", "2xx", 0), ("read", "ws_1", 0)]);
        assert_eq!(counted((200, 3, Some("ws_1"), None, None)), ok);
        for (status, code) in [(403, "PERMISSION_DENIED"), (404, "NOT_FOUND")] {
            let expected = once(&[route, ("status", "4xx", 0), ("read", "ws_1", 0)]);
            let request = (status, 3, Some("ws_1"), Some(code), None);
            assert_eq!(counted(request), expected, "{code}");
        }
        // Refused before the key was accepted: no workspace.
        for (status, code) in [
            (401, "AUTH_INVALID"),
            (401, "KEY_REVOKED"),
            (429, "REQUEST_RATE_LIMITED"),
        ] {
            let expected = once(&[route, ("status", "4xx", 0)]);
            assert_eq!(
                counted((status, 3, None, Some(code), None)),
                expected,
                "{code}"
            );
        }
        let route = ("route", ROUTE, 1);
        let unavailable = once(&[
            ("error", "DATABASE_UNAVAILABLE", 0),
            route,
            ("status", "5xx", 1),
            ("code", "DATABASE_UNAVAILABLE", 0),
            ("sqlstate", "57014", 0),
        ]);
        let request = (503, 3, None, Some("DATABASE_UNAVAILABLE"), Some("57014"));
        assert_eq!(counted(request), unavailable);
        // A pool that gave no connection in time: no SQLSTATE.
        let request = (503, 3, None, Some("DATABASE_UNAVAILABLE"), None);
        assert_eq!(counted(request), unavailable[..4]);
        let conflict = (503, 3, None, Some("DATABASE_CONFLICT"), Some("40P01"));
        assert_eq!(counted(conflict)[4].1, "40P01");
        // A row outside the schema, after the key was accepted.
        let internal = once(&[
            ("error", "INTERNAL_ERROR", 0),
            route,
            ("status", "5xx", 1),
            ("read", "ws_1", 0),
            ("code", "INTERNAL_ERROR", 0),
        ]);
        let request = (500, 3, Some("ws_1"), Some("INTERNAL_ERROR"), None);
        assert_eq!(counted(request), internal);
        // A 5xx without a failure (none this route gives) has the code countRequest falls back to.
        assert_eq!(counted((500, 3, None, None, None))[0].1, "UNKNOWN_ERROR");
        assert_eq!(
            counted((200, 3, Some(""), None, None)).len(),
            2,
            "no workspace"
        );
    }

    #[test]
    fn latencies_fall_in_the_typescript_buckets() {
        for (ms, expected) in [
            (0, 0),
            (5, 0),
            (6, 1),
            (10, 1),
            (11, 2),
            (25, 2),
            (26, 3),
            (100, 4),
            (101, 5),
            (1_000, 7),
            (1_001, 8),
            (10_000, 10),
            (10_001, 11),
            (30_000, 11),
            (30_001, 12),
            (u64::MAX, 12),
        ] {
            assert_eq!(bucket(ms), expected, "{ms}");
        }
        let mut pending = Pending::default();
        // Whole milliseconds, cut as the request line cuts them.
        pending.count(ROUTE, 200, Duration::from_micros(5_999), None, None);
        let route = &pending.rows[0];
        assert_eq!((route.ms, route.slowest), (5, 5));
        assert_eq!(route.hist.as_ref().unwrap()[0], 1);
    }

    #[test]
    fn past_500_keys_a_kind_shares_one_row() {
        let mut pending = Pending::default();
        for n in 0..600 {
            pending.count(ROUTE, 200, Duration::ZERO, Some(&format!("ws_{n}")), None);
        }
        assert_eq!(pending.rows.len(), 501);
        assert_eq!(pending.rows[499].key, "ws_497");
        let other = &pending.rows[500];
        let other = (other.kind.as_str(), other.key.as_str(), other.n);
        assert_eq!(other, ("read", "other", 102));
        // A key counted before the cap keeps its row.
        pending.count(ROUTE, 200, Duration::ZERO, Some("ws_0"), None);
        assert_eq!((pending.rows[2].n, pending.rows.len()), (2, 501));
    }

    #[test]
    fn a_workspace_that_read_less_than_once_a_second_is_not_written() {
        let mut pending = Pending::default();
        for _ in 0..19 {
            pending.count(ROUTE, 200, Duration::ZERO, Some("ws_1"), None);
        }
        let missing = failure(404, "NOT_FOUND", None);
        for _ in 0..20 {
            pending.count(ROUTE, 404, Duration::ZERO, Some("ws_2"), Some(&missing));
        }
        let rows = pending.into_rows().into_iter();
        let kept: Vec<_> = rows.map(|row| (row.kind, row.key)).collect();
        let expected = [
            ("route", ROUTE),
            ("status", "2xx"),
            ("status", "4xx"),
            ("read", "ws_2"),
        ];
        let expected = expected.map(|(kind, key)| (kind.to_owned(), key.to_owned()));
        assert_eq!(kept, expected);
    }

    /// The requests of the Node run below, in its order.
    const SEQUENCE: [Request; 13] = [
        (200, 3, Some("ws_1"), None, None),
        (404, 7, Some("ws_1"), Some("NOT_FOUND"), None),
        (401, 12, None, Some("AUTH_INVALID"), None),
        (401, 0, None, Some("KEY_REVOKED"), None),
        (429, 0, None, Some("REQUEST_RATE_LIMITED"), None),
        (403, 5, Some("ws_2"), Some("PERMISSION_DENIED"), None),
        (503, 3000, None, Some("DATABASE_UNAVAILABLE"), Some("57014")),
        (503, 10_000, None, Some("DATABASE_UNAVAILABLE"), None),
        (503, 50, None, Some("DATABASE_CONFLICT"), Some("40P01")),
        (500, 30_001, None, Some("INTERNAL_ERROR"), Some("42P01")),
        (500, 25, Some("ws_1"), Some("INTERNAL_ERROR"), None),
        (200, 10, Some("ws_1"), None, None),
        (200, 11, Some("ws_1"), None, None),
    ];

    /// What flushCounters bound for SEQUENCE and twenty reads by ws_3, then for one read each by 600 workspaces and a 500:
    /// printed by counters.ts itself under Node 26, with its imports stubbed (drizzle's sql tag recording text and values,
    /// log.ts recording lines) and each 5xx's error line counted before the request, as app.ts counts it.
    const FIRST: &str = r#"[{"kind":"route","key":"GET /v1/emails/:id","n":33,"errors":5,"ms":43144,"slowest":30001,"hist":[24,2,3,1,0,0,0,0,0,1,1,0,1]},{"kind":"status","key":"2xx","n":23,"errors":0,"ms":44,"slowest":11,"hist":[21,1,1,0,0,0,0,0,0,0,0,0,0]},{"kind":"status","key":"4xx","n":5,"errors":0,"ms":24,"slowest":12,"hist":[3,1,1,0,0,0,0,0,0,0,0,0,0]},{"kind":"error","key":"DATABASE_UNAVAILABLE","n":2,"errors":0,"ms":0,"slowest":0},{"kind":"status","key":"5xx","n":5,"errors":5,"ms":43076,"slowest":30001,"hist":[0,0,1,1,0,0,0,0,0,1,1,0,1]},{"kind":"code","key":"DATABASE_UNAVAILABLE","n":2,"errors":0,"ms":0,"slowest":0},{"kind":"sqlstate","key":"57014","n":1,"errors":0,"ms":0,"slowest":0},{"kind":"error","key":"DATABASE_CONFLICT","n":1,"errors":0,"ms":0,"slowest":0},{"kind":"code","key":"DATABASE_CONFLICT","n":1,"errors":0,"ms":0,"slowest":0},{"kind":"sqlstate","key":"40P01","n":1,"errors":0,"ms":0,"slowest":0},{"kind":"error","key":"INTERNAL_ERROR","n":2,"errors":0,"ms":0,"slowest":0},{"kind":"code","key":"INTERNAL_ERROR","n":2,"errors":0,"ms":0,"slowest":0},{"kind":"sqlstate","key":"42P01","n":1,"errors":0,"ms":0,"slowest":0},{"kind":"read","key":"ws_3","n":20,"errors":0,"ms":0,"slowest":0}]"#;
    const CAPPED: &str = r#"[{"kind":"route","key":"GET /v1/emails/:id","n":601,"errors":1,"ms":602,"slowest":2,"hist":[601,0,0,0,0,0,0,0,0,0,0,0,0]},{"kind":"status","key":"2xx","n":600,"errors":0,"ms":600,"slowest":1,"hist":[600,0,0,0,0,0,0,0,0,0,0,0,0]},{"kind":"read","key":"other","n":103,"errors":0,"ms":0,"slowest":0},{"kind":"error","key":"other","n":1,"errors":0,"ms":0,"slowest":0},{"kind":"status","key":"other","n":1,"errors":1,"ms":2,"slowest":2,"hist":[1,0,0,0,0,0,0,0,0,0,0,0,0]},{"kind":"code","key":"other","n":1,"errors":0,"ms":0,"slowest":0},{"kind":"sqlstate","key":"other","n":1,"errors":0,"ms":0,"slowest":0}]"#;

    #[test]
    fn the_batch_is_the_json_typescript_writes() {
        let mut pending = Pending::default();
        for request in SEQUENCE {
            count(&mut pending, request);
        }
        for _ in 0..20 {
            count(&mut pending, (200, 1, Some("ws_3"), None, None));
        }
        assert_eq!(serde_json::to_string(&pending.into_rows()).unwrap(), FIRST);
        let mut pending = Pending::default();
        let names: Vec<_> = (0..600).map(|n| format!("ws_{n}")).collect();
        for name in &names {
            pending.count(ROUTE, 200, Duration::from_millis(1), Some(name), None);
        }
        let last = (500, 2, Some("ws_x"), Some("INTERNAL_ERROR"), Some("42P01"));
        count(&mut pending, last);
        assert_eq!(serde_json::to_string(&pending.into_rows()).unwrap(), CAPPED);
    }

    fn reads(requests: usize) -> Counters {
        let counters = Counters::default();
        for _ in 0..requests {
            counters.count(ROUTE, 200, Duration::ZERO, Some("ws_1"), None);
        }
        counters
    }

    fn drain(seen: &mut mpsc::UnboundedReceiver<Seen>) -> Vec<Seen> {
        let mut all = Vec::new();
        while let Ok(statement) = seen.try_recv() {
            all.push(statement);
        }
        all
    }

    fn tags(seen: &[Seen]) -> Vec<&str> {
        seen.iter().map(|seen| seen.tags.as_str()).collect()
    }

    fn unnamed(statement: &crate::db::Statement, seen: &Seen) -> bool {
        seen.parse
            .starts_with(format!("\0{}\0", statement.sql).as_bytes())
    }

    const SECOND: Duration = Duration::from_secs(1);

    #[tokio::test]
    async fn a_write_is_one_transaction_of_two_unnamed_statements() {
        let ok = || Reply::Rows(vec![], None);
        let (address, mut seen) = stand_in(vec![ok(), ok()]).await;
        let db = database(address);
        let counters = reads(20);
        assert_eq!(counters.flush(&db, 0, SECOND).await, 3);
        let statements = drain(&mut seen);
        assert_eq!(tags(&statements), ["Q", "PBDES", "PBDES", "Q"]);
        assert_eq!(statements[0].parse, b"START TRANSACTION\0");
        assert!(unnamed(&HEALTH_LIMITS, &statements[1]));
        assert!(unnamed(&HEALTH_MINUTES, &statements[2]));
        assert_eq!(statements[3].parse, b"COMMIT\0");
        // The batch is the insert's one parameter: jsonb's version byte, then the JSON.
        let rows = r#"[{"kind":"route","key":"GET /v1/emails/:id","n":20,"errors":0,"ms":0,"slowest":0,"hist":[20,0,0,0,0,0,0,0,0,0,0,0,0]},{"kind":"status","key":"2xx","n":20,"errors":0,"ms":0,"slowest":0,"hist":[20,0,0,0,0,0,0,0,0,0,0,0,0]},{"kind":"read","key":"ws_1","n":20,"errors":0,"ms":0,"slowest":0}]"#;
        let bound = [b"\x01", rows.as_bytes()].concat();
        let bind = &statements[2].bind;
        assert!(bind.windows(bound.len()).any(|window| window == bound));
        // Nothing counted since: no statement.
        assert_eq!(counters.flush(&db, 1, SECOND).await, 0);
        assert!(seen.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_refused_write_drops_its_batch_and_rests_a_minute() {
        let ok = || Reply::Rows(vec![], None);
        let replies = vec![ok(), Reply::Error("55P03", "lock timeout"), ok(), ok()];
        let (address, mut seen) = stand_in(replies).await;
        let db = database(address);
        let counters = reads(1);
        assert_eq!(counters.flush(&db, 0, SECOND).await, 0);
        assert!(counters.counted().is_empty(), "dropped");
        // Its connection is closed: a request must never queue behind the refused transaction's rollback.
        assert_eq!(db.connections(), 0);
        counters.count(ROUTE, 200, Duration::ZERO, None, None);
        for tick in [1, 2] {
            assert_eq!(
                counters.flush(&db, tick, SECOND).await,
                0,
                "resting at {tick}"
            );
        }
        assert_eq!(counters.flush(&db, 3, SECOND).await, 2);
        assert_eq!(counters.flush(&db, 4, SECOND).await, 0);
        // The next write began on a connection of its own; the resting ticks sent nothing. The closed connection's
        // rollback may or may not have left before it closed, so it is not part of what is asserted.
        let statements = drain(&mut seen);
        let rollback = |seen: &&Seen| seen.parse.as_slice() == b"ROLLBACK\0";
        let statements: Vec<_> = statements.iter().filter(|seen| !rollback(seen)).collect();
        let texts: Vec<_> = statements
            .iter()
            .filter(|seen| seen.tags == "Q")
            .map(|seen| seen.parse.as_slice())
            .collect();
        assert_eq!(
            texts,
            [
                &b"START TRANSACTION\0"[..],
                b"START TRANSACTION\0",
                b"COMMIT\0"
            ]
        );
        let sent: Vec<_> = statements.iter().map(|seen| seen.tags.as_str()).collect();
        assert_eq!(sent, ["Q", "PBDES", "PBDES", "Q", "PBDES", "PBDES", "Q"]);
    }

    #[tokio::test]
    async fn a_write_that_outlasts_its_deadline_is_dropped_with_its_connection() {
        let (_release, released) = oneshot::channel();
        let replies = vec![Reply::Rows(vec![], None), Reply::Held(released)];
        let (address, _seen) = stand_in(replies).await;
        let db = database(address);
        let counters = reads(1);
        // The stand-in never answers the insert, so any deadline is reached.
        assert_eq!(counters.flush(&db, 0, Duration::from_millis(50)).await, 0);
        assert_eq!(
            db.connections(),
            0,
            "closed, not handed to a request mid-statement"
        );
        assert_eq!(counters.lock().next_tick, RESTING_TICKS);
    }

    #[tokio::test]
    async fn a_batch_with_nothing_to_write_asks_nothing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let db = database(listener.local_addr().unwrap());
        drop(listener);
        // One read by one workspace: nothing to write, so the database that is away is never asked.
        let counters = Counters::default();
        counters.lock().pending.add("read", "ws_1", 0, None);
        assert_eq!(counters.flush(&db, 0, SECOND).await, 0);
        assert!(counters.counted().is_empty());
        assert_eq!(counters.lock().next_tick, 1, "not a failure");
        // With rows, a database that is away is a dropped write.
        let counters = reads(1);
        assert_eq!(counters.flush(&db, 0, SECOND).await, 0);
        assert_eq!(counters.lock().next_tick, RESTING_TICKS);
    }
}
