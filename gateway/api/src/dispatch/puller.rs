//! PostgreSQL `LISTEN bane_priority` + batched staging lease puller.
//!
//! SQL statement prefix: **`disp_r9_pull_`**.
//!
//! Key contracts:
//!
//! `Puller` is the sole inserter into `dispatch_queue`. Postgres `COMMIT` is the only commit
//! point: a row is staged locally only after the statement that set its `lease_until` returned.
//! Nothing here is needed to recover: an empty or lost SQLite file is refilled by the same sweep,
//! and rows the lost file had staged come back once their `lease_until` (two minutes, matching
//! `api/src/sending/claim.ts`) has passed.
//!
//! `LISTEN bane_priority` runs on a dedicated direct session-mode `tokio_postgres` connection
//! (`config.listen_postgres`, `db::tls_config()`), never on a transaction pooler. Its messages are
//! read with `Connection::poll_message` through `std::future::poll_fn`. A lost connection is
//! reopened with jittered exponential backoff (1 s to 15 s) while the sweep keeps polling. Without
//! `listen_postgres` the puller polls only (`poll_active_ms` / `poll_idle_ms` and `WakeHub`).
//!
//! Snapshots whose logical size is above `INLINE_SNAPSHOT_BYTES` are staged without `text`,
//! `html`, `raw`, `mime` and `template`, with `snapshot_truncated` set for `worker.rs` to hydrate.
//!
//! In `Shadow` mode every statement is a read-only `SELECT` (no `lease_until` write, no row lock)
//! and rows are staged with `pg_epoch = 0`.
//!
//! Only shared-pool partitions are pulled: those this node holds a lease for
//! (`LeaseManager::snapshot_leases()`), or the discovered shared ones in `Shadow` mode. Rows and
//! connections this dispatcher does not yet prepare natively (simulated, `mcp_`-origin,
//! `deferredCampaign`, non-empty `attachments`, raw/MIME, `v5` templates, and mismatched
//! feedback-topic prefixes) are excluded in SQL so their `lease_until` is never churned.
//!
//! Account quota metadata in SQLite `token_buckets` is owned solely by `worker.rs` (raw
//! `MaxSendRate` under `(Account, partition.as_str())`); this module reads only `max_send_rate`
//! into memory to size its staging watermarks.

use std::collections::HashMap;
use std::fmt;
use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tokio_postgres::config::SslMode;
use tokio_postgres::types::{FromSql, ToSql, Type};
use tokio_postgres::{AsyncMessage, Client, Connection, NoTls, Row, Socket};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::clock;
use crate::config::{DispatchConfig, DispatchMode, DispatchTagPrefix};
use crate::db::{Database, Statement};
use crate::dispatch::leases::{LeaseManager, OwnedLease, PartitionKind};
use crate::dispatch::store::{
    DispatchStore, EmailKind, INLINE_SNAPSHOT_BYTES, QueueRow, QueueState, StoreError,
};
use crate::dispatch::{
    NOTIFY_CHANNEL, PartitionKey, ShardSpec, ShutdownSignal, WakeBatch, WakeHub,
};
use crate::respond::Failure;

pub(crate) const STAGING_LEASE_SECONDS: i64 = 120;
pub(crate) const FAST_PATH_WAKE_LIMIT: usize = 64;
pub(crate) const LISTEN_BACKOFF_MIN: Duration = Duration::from_secs(1);
pub(crate) const LISTEN_BACKOFF_MAX: Duration = Duration::from_secs(15);
pub(crate) const MIN_LOW_WATERMARK: usize = 64;
pub(crate) const MIN_HIGH_WATERMARK: usize = 256;

/// The subscription this module keeps open (`NOTIFY_CHANNEL`; a test holds the two together).
const LISTEN_SQL: &str = "LISTEN bane_priority";
/// How long one connection attempt, and one command on the session, may take.
const LISTEN_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const LISTEN_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// An idle session is asked an empty query this often, so a peer that went away without closing
/// the socket is noticed and the session reopened.
const LISTEN_PING_INTERVAL: Duration = Duration::from_secs(30);
/// A notification's payload is a wake key (`<account>:<region>`): nothing longer is one.
const MAX_WAKE_KEY_BYTES: usize = 128;

/// The most rows one statement stages, whatever the caller asks for.
const MAX_PULL_ROWS: usize = 1_000;
/// The most rows one read-only `Shadow` statement observes.
const SHADOW_PULL_LIMIT: usize = 256;
/// How long a `Shadow` row stays dequeuable locally: no Postgres lease stands behind it.
const SHADOW_LOCAL_LEASE_MS: i64 = 30_000;
/// The most observed emails `Shadow` remembers, so one still-queued email is not counted again
/// on every sweep; past it the memory starts over.
const SHADOW_SEEN_MAX: usize = 16_384;
/// Workspaces one statement looks at on each side (transactional owners, and owners after the
/// cursor): each costs the hosted pacing lookups, and the cursor reaches the rest on later pulls.
const MAX_OWNERS_PER_PULL: usize = 128;
/// The fewest candidate rows read for one workspace while fair shares are worked out.
const MIN_OWNER_PAGE: usize = 16;
/// Transactional mail is still pulled ahead of a full local queue until that queue holds this
/// many times the high watermark.
const PRIORITY_CEILING_FACTOR: usize = 2;

/// A partition whose pull failed is left alone this long before the next try.
const DATABASE_FAILURE_PAUSE: Duration = Duration::from_secs(5);
const STORE_FAILURE_PAUSE: Duration = Duration::from_secs(2);
/// How often rows whose Postgres lease ran out are dropped from the local queue.
const EXPIRED_EVICT_INTERVAL: Duration = Duration::from_secs(5);
/// How often the counters are logged, when they changed.
const STATS_LOG_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PullBatchReport {
    pub(crate) partition: PartitionKey,
    pub(crate) pulled: usize,
    pub(crate) inserted: usize,
    pub(crate) truncated_snapshots: usize,
    pub(crate) shadow: bool,
    pub(crate) owner_cursor: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PullerStats {
    pub(crate) listen_connected: bool,
    pub(crate) listen_reconnects: u64,
    pub(crate) notifications_received: u64,
    pub(crate) pulls_succeeded: u64,
    pub(crate) pulls_failed: u64,
    pub(crate) rows_staged: u64,
    pub(crate) shadow_rows_observed: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PullerError {
    /// Retained error variant; no longer returned.
    #[allow(dead_code)]
    Unimplemented,
    Database,
    Store,
    LeaseStale,
    ShadowMode,
}

impl fmt::Display for PullerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unimplemented => f.write_str("dispatch puller is not yet implemented"),
            Self::Database => f.write_str("dispatch puller database error"),
            Self::Store => f.write_str("dispatch puller sqlite error"),
            Self::LeaseStale => f.write_str("dispatch puller skipped stale partition lease"),
            Self::ShadowMode => f.write_str("cannot run write-staging pull in shadow mode"),
        }
    }
}

impl std::error::Error for PullerError {}

/// Which of the three pull statements a text is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PullVariant {
    /// Leases due mail of every kind, transactional first.
    Lease,
    /// Leases due transactional mail only: the wake fast path.
    LeasePriority,
    /// Reads what `Lease` would take, and writes nothing.
    Shadow,
}

/// `$1` region, `$2` AWS account, `$3` rows wanted, `$4` owner cursor (empty: from the first
/// workspace), `$5` shard index, `$6` shard count (1: not sharded), `$7` configured AWS resource
/// tag prefix (`nightmail` or `bane`).
const PULL_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::INT4,
    Type::TEXT,
    Type::INT4,
    Type::INT4,
    Type::TEXT,
];

static STAGE_DUE: LazyLock<Statement> = LazyLock::new(|| {
    Statement::send_write(
        "disp_r9_pull_stage_due",
        PULL_PARAMS,
        leak(pull_sql(PullVariant::Lease)),
    )
});

static STAGE_PRIORITY: LazyLock<Statement> = LazyLock::new(|| {
    Statement::send_write(
        "disp_r9_pull_stage_priority",
        PULL_PARAMS,
        leak(pull_sql(PullVariant::LeasePriority)),
    )
});

static SHADOW_DUE: LazyLock<Statement> = LazyLock::new(|| {
    Statement::read(
        "disp_r9_pull_shadow_due",
        PULL_PARAMS,
        leak(pull_sql(PullVariant::Shadow)),
    )
});

/// Gives leased rows back when they could not be staged (`dispatcher.ts releaseLeases`): only a
/// row still queued at the version it was leased at. Parameters: workspace IDs, email IDs and
/// dispatch versions, position by position.
static RELEASE: Statement = Statement::write(
    "disp_r9_pull_release",
    &[Type::TEXT_ARRAY, Type::TEXT_ARRAY, Type::INT4_ARRAY],
    "UPDATE sending_emails e SET lease_until = NULL
  FROM unnest($1::text[], $2::text[], $3::int4[]) AS x(workspace_id, id, version)
  WHERE e.workspace_id = x.workspace_id AND e.id = x.id AND e.dispatch_version = x.version AND e.status = 'queued'
  RETURNING e.id",
);

/// Made once per process, as `db.rs` keeps its generated statements.
fn leak(sql: String) -> &'static str {
    Box::leak(sql.into_boxed_str())
}

/// The expression `sending_emails_immediate_due` (migration 066) is ordered by.
fn transactional_sql(alias: &str) -> String {
    format!("(({alias}.snapshot->>'kind') = 'transactional')")
}

/// `heldStream` of `api/src/sending/hosted-sending.ts`: what a marketing hold stops.
fn held_sql(alias: &str) -> String {
    format!(
        "({alias}.snapshot->>'kind' <> 'transactional' OR {alias}.campaign_id IS NOT NULL OR {alias}.snapshot ? 'bulk')"
    )
}

fn domain_sql(alias: &str) -> String {
    format!("lower(split_part({alias}.from_address, '@', 2))")
}

fn recipients_sql(alias: &str) -> String {
    format!(
        "jsonb_array_length({alias}.to_addresses || {alias}.cc_addresses || {alias}.bcc_addresses)"
    )
}

fn unleased_sql(alias: &str) -> String {
    format!("({alias}.lease_until IS NULL OR {alias}.lease_until < statement_timestamp())")
}

/// `senderSends` of `api/src/senders/gate.ts`: a paused child sender's mail waits.
fn sender_sql(alias: &str) -> String {
    format!("({alias}.sender_id IS NULL OR sender_active({alias}.workspace_id, {alias}.sender_id))")
}

/// JavaScript falsiness for a JSONB field, matching `worker::truthy` without throwing on
/// unexpected JSON value types.
fn jsonb_falsy_sql(expr: &str) -> String {
    format!(
        "({expr} IS NULL OR {expr} IN ('null'::jsonb, 'false'::jsonb, '0'::jsonb, '\"\"'::jsonb))"
    )
}

/// Row-level pre-filter matching the static exclusions in `worker::prepare_row` so rows this
/// dispatcher does not yet prepare natively are never leased or churned every two minutes.
fn supported_sql(alias: &str) -> String {
    format!(
        "(NOT coalesce({alias}.simulated, true) AND NOT starts_with(coalesce({alias}.actor_key_id, ''), 'mcp_') AND {deferred} AND CASE WHEN jsonb_typeof({alias}.snapshot->'attachments') = 'array' THEN jsonb_array_length({alias}.snapshot->'attachments') = 0 ELSE true END AND {mime} AND {raw})",
        deferred = jsonb_falsy_sql(&format!("{alias}.snapshot->'deferredCampaign'")),
        mime = jsonb_falsy_sql(&format!("{alias}.snapshot->'mime'")),
        raw = jsonb_falsy_sql(&format!("{alias}.snapshot->'raw'")),
    )
}

/// Connection-level pre-filter matching `worker::owner_context` / `configuration_prefix`
/// (`api/src/ses/setup.ts setupResources`) for the configured tag prefix (`$7`).
fn connection_supported_sql() -> &'static str {
    "pc.template_version IS DISTINCT FROM 'v5' AND pc.feedback_topic_arn = 'arn:aws:sns:' || $1 || ':' || $2 || ':' || $7 || CASE WHEN pc.legacy_names = false AND coalesce(pc.pool_tier, '') <> '' THEN '-' || pc.pool_tier ELSE '' END || '-feedback'"
}

/// Whether a workspace belongs to this shard. The hash is widened first: `abs` of the smallest
/// `int4` is out of range.
fn shard_sql(column: &str) -> String {
    format!("($6::int <= 1 OR mod(abs(hashtext({column})::bigint), $6::bigint) = $5::bigint)")
}

/// The next workspace after `after` with queued, supported mail in the region, immediate or
/// scheduled.
fn seek_sql(after: &str) -> String {
    let supported = supported_sql("s");
    format!(
        "SELECT heads.workspace_id FROM (
        (SELECT s.workspace_id FROM sending_emails s WHERE s.region = $1 AND s.status = 'queued' AND s.screened
          AND {supported} AND s.scheduled_at IS NULL AND s.workspace_id > {after} ORDER BY s.workspace_id LIMIT 1)
        UNION ALL
        (SELECT s.workspace_id FROM sending_emails s WHERE s.region = $1 AND s.status = 'queued' AND s.screened
          AND {supported} AND s.scheduled_at <= statement_timestamp() AND s.workspace_id > {after} ORDER BY s.workspace_id LIMIT 1)
      ) heads ORDER BY heads.workspace_id LIMIT 1"
    )
}

/// One owner's (`o`) due, supported mail, oldest first with transactional ahead: the immediate and
/// the scheduled stream are read through their own partial indexes and only bounded pages merged.
fn page_sql(variant: PullVariant, size: &str, lock: bool, exclude: &str) -> String {
    let transactional = transactional_sql("e");
    let supported = supported_sql("e");
    let priority = if variant == PullVariant::LeasePriority {
        // A range on the indexed expression stays an index condition; equality to true does not.
        format!(" AND {transactional} > false")
    } else {
        String::new()
    };
    let lock = if lock { " FOR UPDATE SKIP LOCKED" } else { "" };
    let arm = |schedule: &str| {
        format!(
            "SELECT * FROM (SELECT e.id, {transactional} AS transactional, e.created_at FROM sending_emails e
          WHERE e.region = $1 AND e.status = 'queued' AND e.screened AND e.workspace_id = o.workspace_id
            AND {supported} AND {unleased} AND (NOT o.marketing_held OR NOT {held}){priority}
            AND {sender} AND {schedule}{exclude}
          ORDER BY {transactional} DESC, e.created_at, e.id LIMIT {size}{lock}) arm",
            unleased = unleased_sql("e"),
            held = held_sql("e"),
            sender = sender_sql("e"),
        )
    };
    format!(
        "SELECT * FROM ({immediate}
        UNION ALL
        {scheduled}) streams ORDER BY transactional DESC, created_at, id LIMIT {size}",
        immediate = arm("e.scheduled_at IS NULL"),
        scheduled = arm("e.scheduled_at <= statement_timestamp()"),
    )
}

/// `leaseDue` of `api/src/sending/claim.ts` for a hosted, live, shared-pool partition, as one
/// fixed statement.
///
/// What it keeps: transactional owners found first through `sending_emails_tx_due`, the other
/// owners in rotation after the cursor, an owner dropped when its connection is not this
/// partition's shared, ready and unpaused one or its sponsor is paused, the hosted minute and
/// growth allowances (so a capped workspace is staged no faster than it may send), fair shares
/// between owners, a paused child sender's mail left alone, and a two-minute `lease_until`.
///
/// What differs: it stages hundreds of rows where a shard leases a few dozen, so the owners one
/// statement looks at are bounded (`MAX_OWNERS_PER_PULL`) and so is each owner's candidate page;
/// the fallback then fills what fair shares left free. The review, settings and attachment
/// columns are not read here: `worker.rs` reads them when it claims.
fn pull_sql(variant: PullVariant) -> String {
    let priority = variant == PullVariant::LeasePriority;
    let lock = variant != PullVariant::Shadow;
    let owners = MAX_OWNERS_PER_PULL;
    let tick = "date_trunc('minute', statement_timestamp())";
    let transactional = transactional_sql("e");
    let domain = domain_sql("e");
    let split = format!("(o.split_tx AND NOT {})", held_sql("e"));

    let tx_owners = format!(
        "SELECT t.workspace_id FROM (
        SELECT s.workspace_id, s.created_at, s.id FROM sending_emails s
        WHERE s.region = $1 AND s.status = 'queued' AND s.screened AND (s.snapshot->>'kind') = 'transactional'
          AND {supported} AND (s.scheduled_at IS NULL OR s.scheduled_at <= statement_timestamp()) AND {unleased}
          AND {shard} AND {sender}
        ORDER BY s.created_at, s.id LIMIT $3::int
      ) t GROUP BY t.workspace_id ORDER BY min(t.created_at), min(t.id) LIMIT {owners}",
        supported = supported_sql("s"),
        unleased = unleased_sql("s"),
        shard = shard_sql("s.workspace_id"),
        sender = sender_sql("s"),
    );
    let discovered = if priority {
        format!(
            "WITH tx_owners AS ({tx_owners}),
    all_owners AS (SELECT workspace_id FROM tx_owners)"
        )
    } else {
        format!(
            "WITH RECURSIVE queued_owners(workspace_id, step) AS (
      SELECT n.workspace_id, 1 FROM ({first}) n
      UNION ALL
      SELECT n.workspace_id, o.step + 1 FROM queued_owners o CROSS JOIN LATERAL ({next}) n WHERE o.step < {owners}
    ), tx_owners AS ({tx_owners}),
    all_owners AS (SELECT workspace_id FROM tx_owners UNION SELECT workspace_id FROM queued_owners)",
            first = seek_sql("$4"),
            next = seek_sql("o.workspace_id"),
        )
    };
    // Keep the cursor only while an owner has queued mail after it, so the next pull starts from
    // the first owner instead of finding nothing past the last one.
    let cursor = if priority {
        "SELECT nullif($4, '') AS cursor".to_owned()
    } else {
        format!(
            "SELECT CASE WHEN EXISTS ({after}) THEN m.cursor END AS cursor
        FROM (SELECT max(workspace_id) FILTER (WHERE step = {owners}) AS cursor FROM queued_owners) m",
            after = seek_sql("m.cursor"),
        )
    };
    let selected = if lock {
        format!(
            "UPDATE sending_emails e SET lease_until = clock_timestamp() + interval '{STAGING_LEASE_SECONDS} seconds'
      FROM due WHERE e.workspace_id = due.workspace_id AND e.id = due.id RETURNING e.*"
        )
    } else {
        "SELECT e.* FROM sending_emails e JOIN due ON e.workspace_id = due.workspace_id AND e.id = due.id"
            .to_owned()
    };

    format!(
        "{discovered},
    owners AS MATERIALIZED (
      SELECT q.workspace_id, hosted_marketing_held(q.workspace_id) AS marketing_held,
        p.cap, p.tx_cap, coalesce(p.pool_paced AND g.key IS NULL, false) AS split_tx,
        p.cap - coalesce(bm.used, 0) AS mkt_remaining, p.tx_cap - coalesce(bt.used, 0) AS tx_remaining,
        g.cap - g.used AS growth_left
      FROM all_owners q JOIN regional_sending_connections pc USING (workspace_id)
      LEFT JOIN workspaces w ON w.id = q.workspace_id
      LEFT JOIN hosted_burst_windows bm ON bm.workspace_id = q.workspace_id AND bm.scope = '' AND bm.minute = {tick}
      LEFT JOIN hosted_burst_windows bt ON bt.workspace_id = q.workspace_id AND bt.scope = '#tx' AND bt.minute = {tick}
      CROSS JOIN LATERAL (SELECT
        CASE WHEN pc.kind = 'shared' AND NOT w.exempt_hosted_quotas THEN hosted_minute_cap(q.workspace_id) END AS cap,
        CASE WHEN pc.kind = 'shared' AND NOT w.exempt_hosted_quotas THEN hosted_tx_minute_cap(q.workspace_id) END AS tx_cap,
        coalesce(pc.kind = 'shared' AND NOT w.exempt_hosted_quotas AND hosted_pool_paced(q.workspace_id), false) AS pool_paced) p
      LEFT JOIN LATERAL hosted_growth(q.workspace_id) g ON pc.kind = 'shared'
      WHERE pc.region = $1 AND pc.aws_account_id = $2 AND pc.kind = 'shared' AND pc.tenant_state = 'ready'
        AND pc.paused_at IS NULL AND {connection_supported}
        AND hosted_sponsor_hold(q.workspace_id) IS DISTINCT FROM 'pause'
        AND {shard}
        AND (p.cap IS NULL OR p.cap - coalesce(bm.used, 0) > 0
          OR (p.pool_paced AND g.key IS NULL AND p.tx_cap - coalesce(bt.used, 0) > 0))
        AND (g.key IS NULL OR g.cap - g.used > 0)
    ), bounds AS MATERIALIZED (
      SELECT least($3::bigint, greatest({min_page}::bigint,
        2 * $3::bigint / greatest(1::bigint, (SELECT count(*) FROM owners)))) AS page
    ), candidates AS (
      SELECT o.workspace_id, row_number() OVER (ORDER BY q.transactional DESC, q.turn, q.created_at, q.id) AS place
      FROM owners o CROSS JOIN LATERAL (
        SELECT p.*, row_number() OVER (ORDER BY transactional DESC, created_at, id) AS turn FROM ({candidate_page}) p
      ) q
    ), shares AS MATERIALIZED (
      SELECT workspace_id, count(*) AS candidates, count(*) FILTER (WHERE place <= $3::int) AS slots, min(place) AS first_place
      FROM candidates GROUP BY workspace_id ORDER BY min(place)
    ), allocated AS MATERIALIZED (
      SELECT o.workspace_id, e.id
      FROM (SELECT o.*, sh.slots FROM owners o JOIN shares sh USING (workspace_id) WHERE sh.slots > 0 ORDER BY sh.first_place) o
      CROSS JOIN LATERAL ({allocated_page}) e LIMIT $3::int
    ), picks AS (
      SELECT workspace_id, id FROM allocated
      UNION ALL
      SELECT o.workspace_id, e.id
      FROM (SELECT o.* FROM owners o JOIN shares sh USING (workspace_id)
        WHERE sh.candidates > sh.slots OR sh.candidates >= (SELECT b.page FROM bounds b) ORDER BY sh.first_place) o
      CROSS JOIN LATERAL ({fallback_page}) e LIMIT $3::int
    ), fit AS MATERIALIZED (
      SELECT p.workspace_id, p.id,
        CASE WHEN {split} THEN o.tx_cap ELSE o.cap END AS eff_cap,
        CASE WHEN {split} THEN o.tx_remaining ELSE o.mkt_remaining END AS eff_remaining,
        o.growth_left, d.used, c.n,
        sum(c.n) OVER (PARTITION BY p.workspace_id, {split} ORDER BY {transactional} DESC, e.created_at, p.id) AS total,
        sum(c.n) OVER (PARTITION BY p.workspace_id, {split}, {domain} ORDER BY {transactional} DESC, e.created_at, p.id) AS subtotal,
        sum(c.n) OVER (PARTITION BY p.workspace_id ORDER BY {transactional} DESC, e.created_at, p.id) AS growth_total
      FROM picks p JOIN owners o USING (workspace_id) JOIN sending_emails e USING (workspace_id, id)
      CROSS JOIN LATERAL (SELECT {recipients} AS n) c
      LEFT JOIN hosted_burst_windows d ON d.workspace_id = p.workspace_id
        AND d.scope = CASE WHEN {split} THEN '#tx:' || {domain} ELSE {domain} END AND d.minute = {tick}
    ), due AS MATERIALIZED (
      SELECT workspace_id, id FROM fit
      WHERE (growth_left IS NULL OR growth_total <= growth_left)
        AND (eff_cap IS NULL OR n = 0 OR (total <= eff_remaining AND subtotal <= greatest(50, eff_cap / 2) - coalesce(used, 0)))
    ), selected AS MATERIALIZED (
      {selected}
    )
    SELECT meta.cursor, meta.quota_rate,
      leased.id, leased.workspace_id, leased.actor_key_id, leased.sender_id, leased.from_address,
      {leased_domain} AS from_domain, leased.snapshot->>'kind' AS kind, {leased_held} AS held,
      leased.campaign_id, leased.review_id, leased.review_ordinal, {leased_recipients} AS recipient_count,
      leased.simulated, leased.dispatch_version,
      CASE WHEN leased.dispatch_version > 0 THEN (SELECT count(*)::int FROM sending_email_events v
        WHERE v.workspace_id = leased.workspace_id AND v.email_id = leased.id AND v.type = 'provider_throttled'
          AND v.data->>'code' = 'SES_THROTTLED') ELSE 0 END AS rate_retries,
      (CASE WHEN measured.bytes > {inline} THEN leased.snapshot - ARRAY['text','html','raw','mime','template']
        ELSE leased.snapshot END)::text AS snapshot,
      measured.bytes > {inline} AS snapshot_truncated,
      (extract(epoch FROM leased.created_at) * 1000)::bigint AS created_at_ms,
      (extract(epoch FROM coalesce(leased.scheduled_at, leased.created_at)) * 1000)::bigint AS available_at_ms,
      (extract(epoch FROM leased.lease_until) * 1000)::bigint AS lease_until_ms
    FROM selected leased
    CROSS JOIN LATERAL (SELECT octet_length(leased.snapshot::text) AS bytes OFFSET 0) measured
    RIGHT JOIN (
      SELECT c.cursor, q.quota_rate
      FROM ({cursor}) c
      LEFT JOIN (SELECT l.max_send_rate::float8 AS quota_rate
        FROM provider_account_limits l
        WHERE l.aws_account_id = $2 AND l.region = $1 AND l.max_send_rate > 0 AND isfinite(l.checked_at)) q ON true
    ) meta ON true
    ORDER BY (leased.snapshot->>'kind' = 'transactional') DESC, leased.created_at, leased.id",
        connection_supported = connection_supported_sql(),
        shard = shard_sql("q.workspace_id"),
        min_page = MIN_OWNER_PAGE,
        candidate_page = page_sql(variant, "(SELECT b.page FROM bounds b)", false, ""),
        allocated_page = page_sql(variant, "o.slots", lock, ""),
        fallback_page = page_sql(
            variant,
            "$3::int",
            lock,
            " AND e.id NOT IN (SELECT id FROM allocated)"
        ),
        recipients = recipients_sql("e"),
        leased_domain = domain_sql("leased"),
        leased_held = held_sql("leased"),
        leased_recipients = recipients_sql("leased"),
        inline = INLINE_SNAPSHOT_BYTES,
    )
}

/// One leased row as Postgres returned it.
struct LeasedRow {
    email_id: String,
    workspace_id: String,
    actor_key_id: String,
    sender_id: Option<String>,
    from_address: String,
    from_domain: String,
    kind: Option<String>,
    held: Option<bool>,
    campaign_id: Option<String>,
    review_id: Option<String>,
    review_ordinal: Option<i32>,
    recipient_count: i32,
    simulated: bool,
    dispatch_version: i32,
    rate_retries: i32,
    snapshot: String,
    snapshot_truncated: bool,
    created_at_ms: i64,
    available_at_ms: i64,
    lease_until_ms: Option<i64>,
}

/// What every row of one pull is staged with.
struct StageContext<'a> {
    partition: &'a PartitionKey,
    pg_epoch: i64,
    now_ms: i64,
    /// The latest moment, on this host's clock, the rows may be used until.
    lease_until_ms: i64,
}

struct PullPage {
    cursor: Option<String>,
    quota_rate: Option<f64>,
    rows: Vec<QueueRow>,
}

/// What identifies a leased row to `RELEASE`.
struct ReleaseKey {
    workspace_id: String,
    email_id: String,
    dispatch_version: i32,
}

fn release_keys(rows: &[QueueRow]) -> Vec<ReleaseKey> {
    rows.iter()
        .map(|row| ReleaseKey {
            workspace_id: row.workspace_id.clone(),
            email_id: row.email_id.clone(),
            dispatch_version: row.dispatch_version,
        })
        .collect()
}

fn col<'a, T: FromSql<'a>>(row: &'a Row, name: &str) -> Result<T, PullerError> {
    row.try_get(name).map_err(|_| PullerError::Database)
}

fn quota_rate(row: &Row) -> Result<Option<f64>, PullerError> {
    let rate: Option<f64> = col(row, "quota_rate")?;
    Ok(rate.filter(|rate| rate.is_finite() && *rate > 0.0))
}

fn leased_row(row: &Row, email_id: String) -> Result<LeasedRow, PullerError> {
    let truncated: Option<bool> = col(row, "snapshot_truncated")?;
    Ok(LeasedRow {
        email_id,
        workspace_id: col(row, "workspace_id")?,
        actor_key_id: col(row, "actor_key_id")?,
        sender_id: col(row, "sender_id")?,
        from_address: col(row, "from_address")?,
        from_domain: col(row, "from_domain")?,
        kind: col(row, "kind")?,
        held: col(row, "held")?,
        campaign_id: col(row, "campaign_id")?,
        review_id: col(row, "review_id")?,
        review_ordinal: col(row, "review_ordinal")?,
        recipient_count: col(row, "recipient_count")?,
        simulated: col(row, "simulated")?,
        dispatch_version: col(row, "dispatch_version")?,
        rate_retries: col(row, "rate_retries")?,
        snapshot: col(row, "snapshot")?,
        snapshot_truncated: truncated.unwrap_or(false),
        created_at_ms: col(row, "created_at_ms")?,
        available_at_ms: col(row, "available_at_ms")?,
        lease_until_ms: col(row, "lease_until_ms")?,
    })
}

/// The local queue row for one leased email.
///
/// The row is due by the database's clock, so it is never made to wait for this host's. Its lease
/// ends no later than this host's own bound (`StageContext::lease_until_ms`), whichever clock is
/// ahead.
fn queue_row(leased: LeasedRow, ctx: &StageContext<'_>) -> QueueRow {
    let transactional = leased.kind.as_deref() == Some("transactional");
    // Anything not known to be unheld transactional mail goes with the bulk stream.
    let held = leased.held.unwrap_or(true) || !transactional;
    let lease_until_ms = leased
        .lease_until_ms
        .map_or(ctx.lease_until_ms, |until| until.min(ctx.lease_until_ms));
    QueueRow {
        email_id: leased.email_id,
        workspace_id: leased.workspace_id,
        partition_key: ctx.partition.as_str().to_owned(),
        region: ctx.partition.region().to_owned(),
        account_id: Some(ctx.partition.account_id().to_owned()),
        actor_key_id: leased.actor_key_id,
        sender_id: leased.sender_id,
        from_address: leased.from_address,
        from_domain: leased.from_domain,
        kind: if transactional {
            EmailKind::Transactional
        } else {
            EmailKind::Marketing
        },
        is_bulk: held,
        priority: u8::from(held),
        campaign_id: leased.campaign_id,
        review_id: leased.review_id,
        review_ordinal: leased.review_ordinal.map(i64::from),
        recipient_count: u32::try_from(leased.recipient_count).unwrap_or(1).max(1),
        simulated: leased.simulated,
        dispatch_version: leased.dispatch_version,
        rate_retries: u32::try_from(leased.rate_retries).unwrap_or(0),
        snapshot_json: leased.snapshot.into_bytes(),
        snapshot_truncated: leased.snapshot_truncated,
        available_at_ms: leased.available_at_ms.min(ctx.now_ms),
        created_at_ms: leased.created_at_ms,
        pg_lease_until_ms: lease_until_ms,
        pg_epoch: ctx.pg_epoch,
        state: QueueState::Ready,
        local_attempts: 0,
        enqueued_at_ms: ctx.now_ms,
        updated_at_ms: ctx.now_ms,
    }
}

/// The statement always answers one row at least: the cursor and the quota sample, with no email
/// when nothing was due.
fn parse_page(rows: &[Row], ctx: &StageContext<'_>) -> Result<PullPage, PullerError> {
    let mut page = PullPage {
        cursor: None,
        quota_rate: None,
        rows: Vec::with_capacity(rows.len()),
    };
    if let Some(first) = rows.first() {
        let cursor: Option<String> = col(first, "cursor")?;
        page.cursor = cursor.filter(|cursor| !cursor.is_empty());
        page.quota_rate = quota_rate(first)?;
    }
    for row in rows {
        let id: Option<String> = col(row, "id")?;
        if let Some(email_id) = id {
            page.rows.push(queue_row(leased_row(row, email_id)?, ctx));
        }
    }
    Ok(page)
}

/// Rows asked of one statement: at least one, at most the configured batch and `MAX_PULL_ROWS`.
fn pull_limit(max_rows: usize, pull_batch: usize) -> i32 {
    let ceiling = pull_batch.clamp(1, MAX_PULL_ROWS);
    i32::try_from(max_rows.clamp(1, ceiling)).unwrap_or(1)
}

/// `$5` and `$6` of the pull statements.
fn shard_params(shard: Option<ShardSpec>) -> (i32, i32) {
    match shard {
        Some(spec) => (i32::from(spec.index), i32::from(spec.count)),
        None => (0, 1),
    }
}

/// `shardRate` of `api/src/sending/quota.ts`, unbraked: used only to size local staging
/// watermarks. SQLite `token_buckets.refill_per_sec` always stores raw `MaxSendRate` and is
/// written solely by `worker.rs`.
fn watermark_rate(
    max_send_rate: f64,
    rate_factor: f64,
    target_rate: Option<u32>,
    shard: Option<ShardSpec>,
) -> f64 {
    let target = match target_rate {
        Some(rate) => f64::from(rate),
        None => max_send_rate * rate_factor,
    };
    match shard {
        Some(spec) if spec.count > 1 => (target / f64::from(spec.count)).max(0.01),
        _ => target,
    }
}

/// The wait before reconnect number `attempt` (from zero), before jitter: 1, 2, 4, 8, then 15 s.
fn backoff_base(attempt: u32) -> Duration {
    let seconds = 1u64.checked_shl(attempt.min(16)).unwrap_or(u64::MAX);
    Duration::from_secs(seconds).clamp(LISTEN_BACKOFF_MIN, LISTEN_BACKOFF_MAX)
}

/// `backoff_base` spread by a quarter either way (`unit` in `0..=1`), never outside 1 s to 15 s.
fn jittered_backoff(attempt: u32, unit: f64) -> Duration {
    let unit = if unit.is_finite() {
        unit.clamp(0.0, 1.0)
    } else {
        0.5
    };
    backoff_base(attempt)
        .mul_f64(0.75 + 0.5 * unit)
        .clamp(LISTEN_BACKOFF_MIN, LISTEN_BACKOFF_MAX)
}

/// A number in `0..=1` from the system's generator; the middle when it has none to give.
fn random_unit() -> f64 {
    let mut raw = [0u8; 4];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw).is_err() {
        return 0.5;
    }
    f64::from(u32::from_le_bytes(raw)) / f64::from(u32::MAX)
}

/// Whether a notification is a wake this module passes on.
fn wake_key(channel: &str, payload: &str) -> bool {
    channel == NOTIFY_CHANNEL && !payload.is_empty() && payload.len() <= MAX_WAKE_KEY_BYTES
}

fn sqlstate(error: &tokio_postgres::Error) -> Option<String> {
    error.code().map(|code| code.code().to_owned())
}

/// A store error as a word for the log, and SQLite's numeric code when it has one.
fn store_error_fields(error: StoreError) -> (&'static str, Option<i32>) {
    match error {
        StoreError::Unimplemented => ("unimplemented", None),
        StoreError::InvalidPath => ("invalid_path", None),
        StoreError::SchemaMismatch { .. } => ("schema_mismatch", None),
        StoreError::Io => ("io", None),
        StoreError::Sqlite { code } => ("sqlite", code),
        StoreError::Closed => ("closed", None),
        StoreError::Overloaded => ("overloaded", None),
        StoreError::Timeout => ("timeout", None),
    }
}

fn as_count(rows: usize) -> u64 {
    u64::try_from(rows).unwrap_or(u64::MAX)
}

/// Why a `LISTEN` session ended.
enum ListenEnd {
    Shutdown,
    Lost {
        reason: &'static str,
        sqlstate: Option<String>,
    },
}

impl ListenEnd {
    fn lost(reason: &'static str) -> Self {
        Self::Lost {
            reason,
            sqlstate: None,
        }
    }

    fn failed(reason: &'static str, error: &tokio_postgres::Error) -> Self {
        Self::Lost {
            reason,
            sqlstate: sqlstate(error),
        }
    }
}

#[derive(Default)]
struct Counters {
    listen_connected: AtomicBool,
    listen_reconnects: AtomicU64,
    notifications_received: AtomicU64,
    pulls_succeeded: AtomicU64,
    pulls_failed: AtomicU64,
    rows_staged: AtomicU64,
    shadow_rows_observed: AtomicU64,
}

/// An email `Shadow` has already observed: the version it had, and until when it is not counted
/// again.
#[derive(Clone, Copy)]
struct ShadowSeen {
    dispatch_version: i32,
    until_ms: i64,
}

/// The rows `Shadow` has not observed at their version within the last staging-lease period.
fn unseen(seen: &HashMap<String, ShadowSeen>, rows: Vec<QueueRow>, now_ms: i64) -> Vec<QueueRow> {
    rows.into_iter()
        .filter(|row| {
            seen.get(&row.email_id).is_none_or(|entry| {
                entry.dispatch_version != row.dispatch_version || entry.until_ms <= now_ms
            })
        })
        .collect()
}

/// Notes what `Shadow` observed, forgetting what ran out, and everything when it would hold too
/// much.
fn remember(seen: &mut HashMap<String, ShadowSeen>, observed: Vec<(String, i32)>, now_ms: i64) {
    if observed.is_empty() {
        return;
    }
    seen.retain(|_, entry| entry.until_ms > now_ms);
    if seen.len().saturating_add(observed.len()) > SHADOW_SEEN_MAX {
        seen.clear();
    }
    let until_ms = now_ms.saturating_add(STAGING_LEASE_SECONDS * 1_000);
    for (email_id, dispatch_version) in observed {
        seen.insert(
            email_id,
            ShadowSeen {
                dispatch_version,
                until_ms,
            },
        );
    }
}

/// The sweep loop's own state: nothing outside the loop reads it.
struct SweepState {
    next_sweep: Instant,
    next_evict: Instant,
    next_stats: Instant,
    /// Partitions whose last pull failed, and when each may be tried again.
    paused: HashMap<String, Instant>,
    logged: PullerStats,
}

impl SweepState {
    fn new(now: Instant) -> Self {
        Self {
            next_sweep: now,
            next_evict: now + EXPIRED_EVICT_INTERVAL,
            next_stats: now + STATS_LOG_INTERVAL,
            paused: HashMap::new(),
            logged: PullerStats::default(),
        }
    }

    fn is_paused(&mut self, key: &str, now: Instant) -> bool {
        let paused = self.paused.get(key).is_some_and(|until| *until > now);
        if !paused {
            self.paused.remove(key);
        }
        paused
    }

    /// A stale lease or a refused mode is no failure of the partition: the next sweep reads the
    /// leases again.
    fn pause_after(&mut self, key: &str, error: PullerError, now: Instant) {
        let pause = match error {
            PullerError::Database => DATABASE_FAILURE_PAUSE,
            PullerError::Store => STORE_FAILURE_PAUSE,
            PullerError::Unimplemented | PullerError::LeaseStale | PullerError::ShadowMode => {
                return;
            }
        };
        self.paused.insert(key.to_owned(), now + pause);
    }
}

struct PullerInner {
    mode: DispatchMode,
    tag_prefix: DispatchTagPrefix,
    pull_batch: usize,
    poll_active: Duration,
    poll_idle: Duration,
    rate_factor: f64,
    target_rate: Option<u32>,
    listen_postgres: Option<tokio_postgres::Config>,
    store: Arc<DispatchStore>,
    leases: Arc<LeaseManager>,
    wake: Arc<WakeHub>,
    /// Where the owner rotation of each partition's next pull starts. Never held across an await.
    cursors: Mutex<HashMap<String, String>>,
    /// Last-seen raw `MaxSendRate` per partition, used only to size staging watermarks.
    rates: Mutex<HashMap<String, f64>>,
    shadow_seen: Mutex<HashMap<String, ShadowSeen>>,
    counters: Counters,
}

/// Manages `LISTEN bane_priority` and batched staging pulls from Postgres into [`DispatchStore`].
pub(crate) struct Puller {
    inner: PullerInner,
}

impl Puller {
    pub(crate) fn new(
        config: &DispatchConfig,
        store: Arc<DispatchStore>,
        leases: Arc<LeaseManager>,
        wake: Arc<WakeHub>,
    ) -> Self {
        Self {
            inner: PullerInner {
                mode: config.mode,
                tag_prefix: config.tag_prefix,
                pull_batch: config.pull_batch.clamp(1, MAX_PULL_ROWS),
                poll_active: Duration::from_millis(config.poll_active_ms),
                poll_idle: Duration::from_millis(config.poll_idle_ms),
                rate_factor: config.rate_factor,
                target_rate: config.target_rate,
                listen_postgres: config.listen_postgres.clone(),
                store,
                leases,
                wake,
                cursors: Mutex::new(HashMap::new()),
                rates: Mutex::new(HashMap::new()),
                shadow_seen: Mutex::new(HashMap::new()),
                counters: Counters::default(),
            },
        }
    }

    /// Computes `(low_watermark, high_watermark)` for a partition's `MaxSendRate`:
    /// `low = max(64, ceil(rate * 1.5))`, `high = max(256, ceil(rate * 4.0))`.
    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub(crate) fn watermarks(max_send_rate: f64) -> (usize, usize) {
        if !max_send_rate.is_finite() || max_send_rate <= 0.0 {
            return (MIN_LOW_WATERMARK, MIN_HIGH_WATERMARK);
        }
        let capped = max_send_rate.min(100_000.0);
        let low = ((capped * 1.5).ceil() as usize).max(MIN_LOW_WATERMARK);
        let high = ((capped * 4.0).ceil() as usize)
            .max(MIN_HIGH_WATERMARK)
            .max(low);
        (low, high)
    }

    /// Runs the `LISTEN bane_priority` loop (when direct session URL is configured) and the
    /// periodic watermark sweep loop until `shutdown` triggers.
    pub(crate) async fn run(&self, db: &Database, shutdown: ShutdownSignal) {
        match &self.inner.listen_postgres {
            Some(config) => {
                let listening = self.listen_loop(config, shutdown.clone());
                let sweeping = self.sweep_loop(db, shutdown);
                tokio::join!(listening, sweeping);
            }
            None => {
                crate::log::write(
                    "info",
                    vec![
                        ("code", "DISPATCH_LISTEN_DISABLED_POLL_ONLY".into()),
                        ("mode", self.inner.mode.as_str().into()),
                    ],
                );
                self.sweep_loop(db, shutdown).await;
            }
        }
    }

    /// Leases up to `max_rows` due `sending_emails` rows for `lease` (`UPDATE ... FOR UPDATE SKIP
    /// LOCKED`, `lease_until = clock_timestamp() + interval '2 minutes'`) and stages them in SQLite.
    pub(crate) async fn pull_partition(
        &self,
        db: &Database,
        lease: &OwnedLease,
        priority_only: bool,
        max_rows: usize,
    ) -> Result<PullBatchReport, PullerError> {
        let inner = &self.inner;
        if !inner.mode.is_on() {
            return Err(PullerError::ShadowMode);
        }
        if !lease.is_fresh_at(Instant::now()) {
            return Err(PullerError::LeaseStale);
        }
        let partition = &lease.partition;
        let key = partition.as_str();
        let statement = if priority_only {
            LazyLock::force(&STAGE_PRIORITY)
        } else {
            LazyLock::force(&STAGE_DUE)
        };
        // Taken before the statement is sent: Postgres sets `lease_until` later than this, so the
        // bound below ends first whichever clock is ahead.
        let started_ms = clock::unix_ms();
        let rows = match self
            .query_due(db, statement, partition, max_rows, self.cursor_for(key))
            .await
        {
            Ok(rows) => rows,
            Err(failure) => {
                self.pull_failed(key, "stage", Some(&failure));
                return Err(PullerError::Database);
            }
        };
        let now_ms = clock::unix_ms();
        let ctx = StageContext {
            partition,
            pg_epoch: lease.epoch,
            now_ms,
            lease_until_ms: started_ms.saturating_add(STAGING_LEASE_SECONDS * 1_000),
        };
        let page = match parse_page(&rows, &ctx) {
            Ok(page) => page,
            Err(error) => {
                self.pull_failed(key, "parse", None);
                return Err(error);
            }
        };
        let keys = release_keys(&page.rows);
        // The partition may have changed hands while the statement ran. Rows staged at a lost
        // epoch could never be dequeued, so they go back to Postgres for the new owner instead.
        let owned = lease.is_fresh_at(Instant::now())
            && inner
                .leases
                .current_lease(partition)
                .is_some_and(|current| current.epoch == lease.epoch);
        if !owned {
            self.release(db, key, &keys).await;
            return Err(PullerError::LeaseStale);
        }
        if !priority_only {
            self.set_cursor(key, page.cursor.clone());
        }
        if let Some(rate) = page.quota_rate {
            self.remember_rate(key, rate);
        }
        let pulled = page.rows.len();
        let truncated_snapshots = page
            .rows
            .iter()
            .filter(|row| row.snapshot_truncated)
            .count();
        let inserted = if pulled == 0 {
            0
        } else {
            match inner.store.enqueue_batch(page.rows, now_ms).await {
                Ok(inserted) => inserted,
                Err(error) => {
                    self.store_failed(key, "enqueue", error);
                    inner.counters.pulls_failed.fetch_add(1, Ordering::Relaxed);
                    self.release(db, key, &keys).await;
                    return Err(PullerError::Store);
                }
            }
        };
        inner
            .counters
            .pulls_succeeded
            .fetch_add(1, Ordering::Relaxed);
        inner
            .counters
            .rows_staged
            .fetch_add(as_count(inserted), Ordering::Relaxed);
        Ok(PullBatchReport {
            partition: partition.clone(),
            pulled,
            inserted,
            truncated_snapshots,
            shadow: false,
            owner_cursor: if priority_only {
                self.cursor_for(key).filter(|cursor| !cursor.is_empty())
            } else {
                page.cursor
            },
        })
    }

    /// Read-only `Shadow` pull: executes zero Postgres writes and stages observed due rows into
    /// local SQLite with `pg_epoch = 0` for local pacing/WAL telemetry.
    pub(crate) async fn pull_shadow(
        &self,
        db: &Database,
        partition: &PartitionKey,
        max_rows: usize,
    ) -> Result<PullBatchReport, PullerError> {
        let inner = &self.inner;
        let key = partition.as_str();
        let statement = LazyLock::force(&SHADOW_DUE);
        let rows = match self
            .query_due(
                db,
                statement,
                partition,
                max_rows.min(SHADOW_PULL_LIMIT),
                self.cursor_for(key),
            )
            .await
        {
            Ok(rows) => rows,
            Err(failure) => {
                self.pull_failed(key, "shadow", Some(&failure));
                return Err(PullerError::Database);
            }
        };
        let now_ms = clock::unix_ms();
        let ctx = StageContext {
            partition,
            pg_epoch: 0,
            now_ms,
            lease_until_ms: now_ms.saturating_add(SHADOW_LOCAL_LEASE_MS),
        };
        let mut page = match parse_page(&rows, &ctx) {
            Ok(page) => page,
            Err(error) => {
                self.pull_failed(key, "parse", None);
                return Err(error);
            }
        };
        // Nothing was leased, so Postgres's own lease time says nothing about these rows.
        for row in &mut page.rows {
            row.pg_lease_until_ms = ctx.lease_until_ms;
        }
        self.set_cursor(key, page.cursor.clone());
        if let Some(rate) = page.quota_rate {
            self.remember_rate(key, rate);
        }
        let pulled = page.rows.len();
        // The same email stays queued in Postgres until the live dispatcher sends it: observe it
        // once per staging-lease period, as a real lease would have held it.
        let fresh = self.shadow_unseen(page.rows, now_ms);
        let seen: Vec<(String, i32)> = fresh
            .iter()
            .map(|row| (row.email_id.clone(), row.dispatch_version))
            .collect();
        let truncated_snapshots = fresh.iter().filter(|row| row.snapshot_truncated).count();
        let inserted = if fresh.is_empty() {
            0
        } else {
            match inner.store.enqueue_batch(fresh, now_ms).await {
                Ok(inserted) => inserted,
                Err(error) => {
                    self.store_failed(key, "enqueue", error);
                    inner.counters.pulls_failed.fetch_add(1, Ordering::Relaxed);
                    return Err(PullerError::Store);
                }
            }
        };
        let observed = seen.len();
        self.shadow_remember(seen, now_ms);
        inner
            .counters
            .pulls_succeeded
            .fetch_add(1, Ordering::Relaxed);
        inner
            .counters
            .shadow_rows_observed
            .fetch_add(as_count(observed), Ordering::Relaxed);
        Ok(PullBatchReport {
            partition: partition.clone(),
            pulled,
            inserted,
            truncated_snapshots,
            shadow: true,
            owner_cursor: page.cursor,
        })
    }

    #[must_use]
    pub(crate) fn stats(&self) -> PullerStats {
        let counters = &self.inner.counters;
        PullerStats {
            listen_connected: counters.listen_connected.load(Ordering::Relaxed),
            listen_reconnects: counters.listen_reconnects.load(Ordering::Relaxed),
            notifications_received: counters.notifications_received.load(Ordering::Relaxed),
            pulls_succeeded: counters.pulls_succeeded.load(Ordering::Relaxed),
            pulls_failed: counters.pulls_failed.load(Ordering::Relaxed),
            rows_staged: counters.rows_staged.load(Ordering::Relaxed),
            shadow_rows_observed: counters.shadow_rows_observed.load(Ordering::Relaxed),
        }
    }

    /// One pull statement for `partition`, sent once.
    async fn query_due(
        &self,
        db: &Database,
        statement: &Statement,
        partition: &PartitionKey,
        max_rows: usize,
        cursor: Option<String>,
    ) -> Result<Vec<Row>, Failure> {
        let region = partition.region();
        let account = partition.account_id();
        let limit = pull_limit(max_rows, self.inner.pull_batch);
        let cursor = cursor.unwrap_or_default();
        let (shard_index, shard_count) = shard_params(partition.shard());
        let tag_prefix = self.inner.tag_prefix.as_str();
        let values: [&(dyn ToSql + Sync); 7] = [
            &region,
            &account,
            &limit,
            &cursor,
            &shard_index,
            &shard_count,
            &tag_prefix,
        ];
        db.query(statement, &values).await
    }

    /// Clears the staging lease of rows that were leased and then not staged, so they are due
    /// again at once instead of after two minutes. A failure here only costs that wait.
    async fn release(&self, db: &Database, key: &str, keys: &[ReleaseKey]) {
        if keys.is_empty() {
            return;
        }
        let workspaces: Vec<&str> = keys.iter().map(|k| k.workspace_id.as_str()).collect();
        let ids: Vec<&str> = keys.iter().map(|k| k.email_id.as_str()).collect();
        let versions: Vec<i32> = keys.iter().map(|k| k.dispatch_version).collect();
        let values: [&(dyn ToSql + Sync); 3] = [&workspaces, &ids, &versions];
        match db.query(&RELEASE, &values).await {
            Ok(released) => crate::log::write(
                "info",
                vec![
                    ("code", "DISPATCH_PULL_RELEASED".into()),
                    ("partition", key.into()),
                    ("leased", keys.len().into()),
                    ("released", released.len().into()),
                ],
            ),
            Err(failure) => crate::log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_PULL_RELEASE_FAILED".into()),
                    ("partition", key.into()),
                    ("leased", keys.len().into()),
                    ("errorCode", failure.code.into()),
                    ("sqlstate", failure.database_code.into()),
                ],
            ),
        }
    }

    fn pull_failed(&self, key: &str, stage: &'static str, failure: Option<&Failure>) {
        self.inner
            .counters
            .pulls_failed
            .fetch_add(1, Ordering::Relaxed);
        crate::log::write(
            "warn",
            vec![
                ("code", "DISPATCH_PULL_FAILED".into()),
                ("partition", key.into()),
                ("stage", stage.into()),
                ("errorCode", failure.map(|failure| failure.code).into()),
                (
                    "sqlstate",
                    failure
                        .and_then(|failure| failure.database_code.clone())
                        .into(),
                ),
            ],
        );
    }

    fn store_failed(&self, key: &str, stage: &'static str, error: StoreError) {
        let (kind, sqlite_code) = store_error_fields(error);
        crate::log::write(
            "warn",
            vec![
                ("code", "DISPATCH_PULL_STORE_FAILED".into()),
                ("partition", key.into()),
                ("stage", stage.into()),
                ("error", kind.into()),
                ("sqliteCode", sqlite_code.into()),
            ],
        );
    }

    fn cursor_for(&self, key: &str) -> Option<String> {
        self.inner
            .cursors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned()
    }

    fn set_cursor(&self, key: &str, cursor: Option<String>) {
        let mut cursors = self
            .inner
            .cursors
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match cursor {
            Some(cursor) => {
                cursors.insert(key.to_owned(), cursor);
            }
            None => {
                cursors.remove(key);
            }
        }
    }

    /// The account's raw `MaxSendRate` as last seen, for sizing staging watermarks only.
    fn remember_rate(&self, key: &str, rate: f64) {
        if !rate.is_finite() || rate <= 0.0 {
            return;
        }
        self.inner
            .rates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), rate);
    }

    /// The rate this partition's watermarks follow: its share of the account's rate, or nothing
    /// known yet.
    fn partition_rate(&self, partition: &PartitionKey) -> f64 {
        let rate = self
            .inner
            .rates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(partition.as_str())
            .copied();
        match rate {
            Some(rate) => watermark_rate(
                rate,
                self.inner.rate_factor,
                self.inner.target_rate,
                partition.shard(),
            ),
            None => 0.0,
        }
    }

    fn shadow_unseen(&self, rows: Vec<QueueRow>, now_ms: i64) -> Vec<QueueRow> {
        let seen = self
            .inner
            .shadow_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        unseen(&seen, rows, now_ms)
    }

    fn shadow_remember(&self, observed: Vec<(String, i32)>, now_ms: i64) {
        let mut seen = self
            .inner
            .shadow_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        remember(&mut seen, observed, now_ms);
    }

    /// Sweeps until shutdown: at once for a wake, otherwise every `poll_active_ms` while the last
    /// sweep staged something and every `poll_idle_ms` while it did not.
    async fn sweep_loop(&self, db: &Database, mut shutdown: ShutdownSignal) {
        let mut state = SweepState::new(Instant::now());
        loop {
            if shutdown.is_triggered() {
                return;
            }
            // Armed before the pending wakes are taken, so one that arrives while this pass runs
            // ends the wait below at once.
            let notified = self.inner.wake.notified();
            tokio::pin!(notified);
            let _armed: bool = notified.as_mut().enable();
            let batch = self.inner.wake.take_pending();
            let sweep_due = Instant::now() >= state.next_sweep || batch == WakeBatch::All;
            let staged = self
                .pass(db, &batch, sweep_due, &mut state, &shutdown)
                .await;
            if sweep_due {
                let pause = if staged > 0 {
                    self.inner.poll_active
                } else {
                    self.inner.poll_idle
                };
                state.next_sweep = Instant::now() + pause;
            }
            self.housekeeping(&mut state).await;
            let next = state.next_sweep.min(state.next_evict).min(state.next_stats);
            tokio::select! {
                biased;
                () = shutdown.wait() => return,
                () = &mut notified => {}
                () = sleep_until(next) => {}
            }
        }
    }

    /// One pass: the wake fast path, and the watermark sweep when it is due. Returns rows staged.
    async fn pass(
        &self,
        db: &Database,
        batch: &WakeBatch,
        sweep_due: bool,
        state: &mut SweepState,
        shutdown: &ShutdownSignal,
    ) -> usize {
        if !self.inner.mode.is_on() {
            return if sweep_due {
                self.sweep_shadow(db, state, shutdown).await
            } else {
                0
            };
        }
        let leases = self.inner.leases.snapshot_leases();
        let mut staged = 0usize;
        if let WakeBatch::Keys(keys) = batch {
            for lease in &leases {
                if shutdown.is_triggered() {
                    return staged;
                }
                if keys.iter().any(|key| key == lease.partition.base_key()) {
                    staged += self.pull_priority(db, lease, None, state).await;
                }
            }
        }
        if !sweep_due {
            return staged;
        }
        for lease in &leases {
            if shutdown.is_triggered() {
                return staged;
            }
            let key = lease.partition.as_str();
            let depth = match self.inner.store.ready_depth(key).await {
                Ok(depth) => depth,
                Err(error) => {
                    self.store_failed(key, "depth", error);
                    continue;
                }
            };
            let (low, high) = Self::watermarks(self.partition_rate(&lease.partition));
            staged += if depth < low {
                let want = high.saturating_sub(depth).max(1);
                self.pull(db, lease, false, want, state).await
            } else {
                // The queue is full enough, but transactional mail queued since must not wait
                // behind it: a notification may have been lost, or never sent.
                self.pull_priority(db, lease, Some(depth), state).await
            };
        }
        staged
    }

    /// Transactional mail only, unless the local queue is already far past its high watermark.
    async fn pull_priority(
        &self,
        db: &Database,
        lease: &OwnedLease,
        depth: Option<usize>,
        state: &mut SweepState,
    ) -> usize {
        let key = lease.partition.as_str();
        let depth = match depth {
            Some(depth) => depth,
            None => match self.inner.store.ready_depth(key).await {
                Ok(depth) => depth,
                Err(error) => {
                    self.store_failed(key, "depth", error);
                    return 0;
                }
            },
        };
        let (_, high) = Self::watermarks(self.partition_rate(&lease.partition));
        if depth >= high.saturating_mul(PRIORITY_CEILING_FACTOR) {
            return 0;
        }
        self.pull(db, lease, true, FAST_PATH_WAKE_LIMIT, state)
            .await
    }

    /// One staging pull for the sweep: rows staged, with a failing partition left alone a while.
    async fn pull(
        &self,
        db: &Database,
        lease: &OwnedLease,
        priority_only: bool,
        max_rows: usize,
        state: &mut SweepState,
    ) -> usize {
        let key = lease.partition.as_str();
        if state.is_paused(key, Instant::now()) {
            return 0;
        }
        match self
            .pull_partition(db, lease, priority_only, max_rows)
            .await
        {
            Ok(report) => report.pulled,
            Err(error) => {
                state.pause_after(key, error, Instant::now());
                0
            }
        }
    }

    /// The `Shadow` sweep: read-only pulls for the discovered shared partitions whose local queue
    /// is below its low watermark. Returns the rows newly observed.
    async fn sweep_shadow(
        &self,
        db: &Database,
        state: &mut SweepState,
        shutdown: &ShutdownSignal,
    ) -> usize {
        let limit = self.inner.pull_batch.min(SHADOW_PULL_LIMIT);
        let mut observed = 0usize;
        for discovered in self.inner.leases.snapshot_shadow_partitions() {
            if shutdown.is_triggered() {
                return observed;
            }
            if discovered.kind != PartitionKind::Shared {
                continue;
            }
            let key = discovered.partition.as_str();
            if let Some(rate) = discovered.max_send_rate {
                self.remember_rate(key, rate);
            }
            if state.is_paused(key, Instant::now()) {
                continue;
            }
            let depth = match self.inner.store.ready_depth(key).await {
                Ok(depth) => depth,
                Err(error) => {
                    self.store_failed(key, "depth", error);
                    continue;
                }
            };
            let (low, _) = Self::watermarks(self.partition_rate(&discovered.partition));
            if depth >= low {
                continue;
            }
            match self.pull_shadow(db, &discovered.partition, limit).await {
                Ok(report) => observed += report.inserted,
                Err(error) => state.pause_after(key, error, Instant::now()),
            }
        }
        observed
    }

    /// Drops local rows whose Postgres lease ran out, and logs the counters when they changed.
    async fn housekeeping(&self, state: &mut SweepState) {
        let now = Instant::now();
        if now >= state.next_evict {
            state.next_evict = now + EXPIRED_EVICT_INTERVAL;
            match self
                .inner
                .store
                .evict_expired_leases(clock::unix_ms())
                .await
            {
                Ok(0) => {}
                Ok(evicted) => crate::log::write(
                    "info",
                    vec![
                        ("code", "DISPATCH_PULL_EXPIRED_EVICTED".into()),
                        ("rows", evicted.into()),
                    ],
                ),
                Err(error) => self.store_failed("*", "evict_expired", error),
            }
        }
        if now >= state.next_stats {
            state.next_stats = now + STATS_LOG_INTERVAL;
            let stats = self.stats();
            if stats != state.logged {
                state.logged = stats;
                crate::log::write(
                    "info",
                    vec![
                        ("code", "DISPATCH_PULL_STATS".into()),
                        ("mode", self.inner.mode.as_str().into()),
                        ("listenConnected", stats.listen_connected.into()),
                        ("listenReconnects", stats.listen_reconnects.into()),
                        ("notifications", stats.notifications_received.into()),
                        ("pullsSucceeded", stats.pulls_succeeded.into()),
                        ("pullsFailed", stats.pulls_failed.into()),
                        ("rowsStaged", stats.rows_staged.into()),
                        ("shadowRowsObserved", stats.shadow_rows_observed.into()),
                    ],
                );
            }
        }
    }

    /// Keeps one `LISTEN` session open until shutdown, reopening a lost one after a backoff that
    /// doubles from 1 s to 15 s and starts over once a session has subscribed.
    async fn listen_loop(&self, config: &tokio_postgres::Config, mut shutdown: ShutdownSignal) {
        let mut attempt: u32 = 0;
        loop {
            if shutdown.is_triggered() {
                return;
            }
            let ended = self.listen_once(config, &mut shutdown, &mut attempt).await;
            self.inner
                .counters
                .listen_connected
                .store(false, Ordering::Relaxed);
            let ListenEnd::Lost { reason, sqlstate } = ended else {
                return;
            };
            self.inner
                .counters
                .listen_reconnects
                .fetch_add(1, Ordering::Relaxed);
            let delay = jittered_backoff(attempt, random_unit());
            attempt = attempt.saturating_add(1);
            crate::log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_LISTEN_DISCONNECTED".into()),
                    ("reason", reason.into()),
                    ("sqlstate", sqlstate.into()),
                    ("attempt", attempt.into()),
                    (
                        "backoffMs",
                        u64::try_from(delay.as_millis()).unwrap_or(u64::MAX).into(),
                    ),
                ],
            );
            tokio::select! {
                biased;
                () = shutdown.wait() => return,
                () = sleep(delay) => {}
            }
        }
    }

    /// One connection and its session. TLS exactly as the pool has it: `Disable` is clear text,
    /// anything else is verified against the built-in roots.
    async fn listen_once(
        &self,
        config: &tokio_postgres::Config,
        shutdown: &mut ShutdownSignal,
        attempt: &mut u32,
    ) -> ListenEnd {
        if config.get_ssl_mode() == SslMode::Disable {
            match Self::connected(config.connect(NoTls), shutdown).await {
                Ok((client, connection)) => {
                    self.listen_session(&client, connection, shutdown, attempt)
                        .await
                }
                Err(ended) => ended,
            }
        } else {
            let Some(tls) = crate::db::tls_config() else {
                return ListenEnd::lost("tls_unavailable");
            };
            match Self::connected(config.connect(MakeRustlsConnect::new(tls)), shutdown).await {
                Ok((client, connection)) => {
                    self.listen_session(&client, connection, shutdown, attempt)
                        .await
                }
                Err(ended) => ended,
            }
        }
    }

    /// A connection attempt, given up at shutdown or after `LISTEN_CONNECT_TIMEOUT`.
    async fn connected<C>(
        connecting: impl Future<Output = Result<C, tokio_postgres::Error>>,
        shutdown: &mut ShutdownSignal,
    ) -> Result<C, ListenEnd> {
        tokio::select! {
            biased;
            () = shutdown.wait() => Err(ListenEnd::Shutdown),
            connected = timeout(LISTEN_CONNECT_TIMEOUT, connecting) => match connected {
                Ok(Ok(parts)) => Ok(parts),
                Ok(Err(error)) => Err(ListenEnd::failed("connect_failed", &error)),
                Err(_) => Err(ListenEnd::lost("connect_timeout")),
            },
        }
    }

    /// Subscribes, then passes notifications on until the session ends. `client` stays alive for
    /// as long as the session does: dropping it closes the connection.
    async fn listen_session<T>(
        &self,
        client: &Client,
        mut connection: Connection<Socket, T>,
        shutdown: &mut ShutdownSignal,
        attempt: &mut u32,
    ) -> ListenEnd
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let subscribing = timeout(LISTEN_COMMAND_TIMEOUT, client.batch_execute(LISTEN_SQL));
        match self.drive(&mut connection, subscribing, shutdown).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => return ListenEnd::failed("listen_failed", &error),
            Ok(Err(_)) => return ListenEnd::lost("listen_timeout"),
            Err(ended) => return ended,
        }
        *attempt = 0;
        self.inner
            .counters
            .listen_connected
            .store(true, Ordering::Relaxed);
        // Whatever was notified while no session was open is gone: look at every partition once.
        self.inner.wake.notify_all();
        crate::log::write(
            "info",
            vec![
                ("code", "DISPATCH_LISTEN_CONNECTED".into()),
                ("channel", NOTIFY_CHANNEL.into()),
            ],
        );
        loop {
            if let Err(ended) = self
                .drive(&mut connection, sleep(LISTEN_PING_INTERVAL), shutdown)
                .await
            {
                return ended;
            }
            let pinging = timeout(LISTEN_COMMAND_TIMEOUT, client.simple_query(""));
            match self.drive(&mut connection, pinging, shutdown).await {
                Ok(Ok(Ok(_))) => {}
                Ok(Ok(Err(error))) => return ListenEnd::failed("ping_failed", &error),
                Ok(Err(_)) => return ListenEnd::lost("ping_timeout"),
                Err(ended) => return ended,
            }
        }
    }

    /// Runs `work` to its end while reading the session's messages, which is what moves the
    /// connection at all. Notices are dropped unread: their text is the server's, not for the log.
    async fn drive<T, F>(
        &self,
        connection: &mut Connection<Socket, T>,
        work: F,
        shutdown: &mut ShutdownSignal,
    ) -> Result<F::Output, ListenEnd>
    where
        T: AsyncRead + AsyncWrite + Unpin,
        F: Future,
    {
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                () = shutdown.wait() => return Err(ListenEnd::Shutdown),
                output = &mut work => return Ok(output),
                message = poll_fn(|cx| connection.poll_message(cx)) => match message {
                    Some(Ok(AsyncMessage::Notification(note))) => {
                        self.on_notification(note.channel(), note.payload());
                    }
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(ListenEnd::failed("connection_error", &error)),
                    None => return Err(ListenEnd::lost("connection_closed")),
                },
            }
        }
    }

    fn on_notification(&self, channel: &str, payload: &str) {
        if wake_key(channel, payload) {
            self.inner
                .counters
                .notifications_received
                .fetch_add(1, Ordering::Relaxed);
            self.inner.wake.notify(payload);
        }
    }
}

/// Every Postgres statement owned by `puller.rs` (prefix `disp_r9_pull_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        LazyLock::force(&STAGE_DUE),
        LazyLock::force(&STAGE_PRIORITY),
        LazyLock::force(&SHADOW_DUE),
        &RELEASE,
    ]
}
#[cfg(test)]
mod tests {
    use super::*;

    use std::path::PathBuf;

    use tokio::sync::watch;

    use crate::config::DispatchSlot;
    use crate::dispatch::store::StoreConfig;

    fn partition() -> PartitionKey {
        PartitionKey::parse("123456789012:us-east-1").unwrap()
    }

    fn leased(id: &str) -> LeasedRow {
        LeasedRow {
            email_id: id.to_owned(),
            workspace_id: "ws_1".to_owned(),
            actor_key_id: "key_1".to_owned(),
            sender_id: None,
            from_address: "Sender@Example.com".to_owned(),
            from_domain: "example.com".to_owned(),
            kind: Some("transactional".to_owned()),
            held: Some(false),
            campaign_id: None,
            review_id: None,
            review_ordinal: None,
            recipient_count: 1,
            simulated: false,
            dispatch_version: 0,
            rate_retries: 0,
            snapshot: "{\"kind\":\"transactional\"}".to_owned(),
            snapshot_truncated: false,
            created_at_ms: 1_000,
            available_at_ms: 1_000,
            lease_until_ms: Some(130_000),
        }
    }

    fn staged(id: &str, dispatch_version: i32) -> QueueRow {
        let key = partition();
        let ctx = StageContext {
            partition: &key,
            pg_epoch: 0,
            now_ms: 10_000,
            lease_until_ms: 40_000,
        };
        let mut row = leased(id);
        row.dispatch_version = dispatch_version;
        queue_row(row, &ctx)
    }

    async fn puller(mode: DispatchMode) -> (Puller, PathBuf) {
        let dir = std::env::temp_dir().join(format!("nm-dispatch-puller-{}", uuid::Uuid::new_v4()));
        let mut config = DispatchConfig::default_for_test(dir.join("queue.db"));
        config.mode = mode;
        let store = DispatchStore::open(StoreConfig::from_dispatch(&config))
            .await
            .unwrap();
        let leases = LeaseManager::new(&config, "test-node".to_owned(), Vec::new());
        let puller = Puller::new(
            &config,
            Arc::new(store),
            Arc::new(leases),
            Arc::new(WakeHub::new()),
        );
        (puller, dir)
    }

    async fn discard(puller: Puller, dir: PathBuf) {
        puller.inner.store.close().await.unwrap();
        drop(puller);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A pool that is never asked for a connection: the pulls under test refuse first.
    fn unreachable_database() -> Database {
        crate::db::tests::database("127.0.0.1:9".parse().unwrap())
    }

    fn lease(ttl: Duration) -> OwnedLease {
        OwnedLease {
            partition: partition(),
            owner_host: "test-node".to_owned(),
            owner_slot: DispatchSlot::Blue,
            epoch: 1,
            acquired_at: Instant::now(),
            ttl,
            safety_margin: Duration::from_secs(3),
        }
    }

    #[test]
    fn watermarks_follow_the_rate_above_their_floors() {
        for rate in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(Puller::watermarks(rate), (64, 256), "{rate}");
        }
        assert_eq!(Puller::watermarks(10.0), (64, 256));
        assert_eq!(Puller::watermarks(42.7), (65, 256));
        assert_eq!(Puller::watermarks(200.0), (300, 800));
        assert_eq!(Puller::watermarks(5_000.0), (7_500, 20_000));
        assert_eq!(Puller::watermarks(100_000.0), (150_000, 400_000));
        assert_eq!(Puller::watermarks(250_000.0), (150_000, 400_000));
        for rate in [0.5, 1.0, 63.9, 64.0, 170.7, 999.9] {
            let (low, high) = Puller::watermarks(rate);
            assert!(low >= MIN_LOW_WATERMARK && high >= MIN_HIGH_WATERMARK && high >= low);
        }
    }

    #[test]
    fn backoff_doubles_to_its_ceiling_and_jitter_stays_inside_the_bounds() {
        let bases: Vec<u64> = (0..7).map(|n| backoff_base(n).as_secs()).collect();
        assert_eq!(bases, [1, 2, 4, 8, 15, 15, 15]);
        assert_eq!(backoff_base(u32::MAX), LISTEN_BACKOFF_MAX);

        assert_eq!(jittered_backoff(0, 0.0), Duration::from_secs(1));
        assert_eq!(jittered_backoff(1, 0.0), Duration::from_millis(1_500));
        assert_eq!(jittered_backoff(1, 1.0), Duration::from_millis(2_500));
        assert_eq!(jittered_backoff(2, 0.5), Duration::from_secs(4));
        assert_eq!(jittered_backoff(4, 1.0), LISTEN_BACKOFF_MAX);
        assert_eq!(jittered_backoff(2, f64::NAN), Duration::from_secs(4));
        assert_eq!(jittered_backoff(1, -3.0), Duration::from_millis(1_500));
        assert_eq!(jittered_backoff(1, 9.0), Duration::from_millis(2_500));
        for attempt in 0..40 {
            for unit in [0.0, 0.25, 0.5, 0.75, 1.0] {
                let delay = jittered_backoff(attempt, unit);
                assert!(delay >= LISTEN_BACKOFF_MIN && delay <= LISTEN_BACKOFF_MAX);
            }
        }
        for _ in 0..32 {
            let unit = random_unit();
            assert!((0.0..=1.0).contains(&unit));
        }
    }

    #[test]
    fn only_a_wake_on_the_shared_channel_is_passed_on() {
        assert_eq!(LISTEN_SQL, format!("LISTEN {NOTIFY_CHANNEL}"));
        assert!(wake_key(NOTIFY_CHANNEL, "123456789012:us-east-1"));
        assert!(wake_key(NOTIFY_CHANNEL, ":us-east-1"));
        assert!(!wake_key("other_channel", "123456789012:us-east-1"));
        assert!(!wake_key(NOTIFY_CHANNEL, ""));
        assert!(wake_key(NOTIFY_CHANNEL, &"k".repeat(128)));
        assert!(!wake_key(NOTIFY_CHANNEL, &"k".repeat(129)));
    }

    #[test]
    fn a_pull_asks_for_a_bounded_number_of_rows() {
        assert_eq!(pull_limit(0, 500), 1);
        assert_eq!(pull_limit(300, 500), 300);
        assert_eq!(pull_limit(5_000, 500), 500);
        assert_eq!(pull_limit(5_000, 10_000), 1_000);
        assert_eq!(pull_limit(usize::MAX, usize::MAX), 1_000);
        assert_eq!(pull_limit(10, 0), 1);

        assert_eq!(shard_params(None), (0, 1));
        assert_eq!(shard_params(Some(ShardSpec { index: 3, count: 8 })), (3, 8));
    }

    #[test]
    fn statements_are_registered_under_the_puller_prefix_with_every_parameter() {
        let all = statements();
        assert_eq!(all.len(), 4);
        let mut names: Vec<&str> = all.iter().map(|statement| statement.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 4);
        for statement in all {
            assert!(
                statement.name.starts_with("disp_r9_pull_"),
                "{}",
                statement.name
            );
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
    }

    #[test]
    fn the_shadow_statement_reads_and_never_writes_or_locks() {
        let shadow = pull_sql(PullVariant::Shadow);
        for written in [
            "UPDATE",
            "INSERT",
            "DELETE",
            "SKIP LOCKED",
            "FOR SHARE",
            "set_config",
            "pg_notify",
            "hosted_burst_ok",
            "nextval",
        ] {
            assert!(!shadow.contains(written), "{written}");
        }
        assert!(shadow.contains("regional_sending_connections"));
        assert!(shadow.contains("pc.kind = 'shared'"));
        assert!(shadow.contains("pc.tenant_state = 'ready'"));
        assert_eq!(SHADOW_DUE.sql, shadow);

        // The same selection as the leasing statement, lock and lease apart.
        let lease = pull_sql(PullVariant::Lease);
        let unlocked = lease.replace(" FOR UPDATE SKIP LOCKED", "");
        let (head, tail) = unlocked.split_once("UPDATE sending_emails e SET").unwrap();
        let (_, tail) = tail.split_once("RETURNING e.*").unwrap();
        let (shadow_head, shadow_tail) = shadow
            .split_once("SELECT e.* FROM sending_emails e JOIN due ON e.workspace_id = due.workspace_id AND e.id = due.id")
            .unwrap();
        assert_eq!(head, shadow_head);
        assert_eq!(tail, shadow_tail);
    }

    #[test]
    fn the_leasing_statements_lock_what_they_lease_for_two_minutes() {
        for variant in [PullVariant::Lease, PullVariant::LeasePriority] {
            let sql = pull_sql(variant);
            assert_eq!(
                sql.matches("UPDATE sending_emails e SET lease_until")
                    .count(),
                1
            );
            assert!(sql.contains("clock_timestamp() + interval '120 seconds'"));
            // Each locking page reads the immediate and the scheduled stream.
            assert_eq!(sql.matches(" FOR UPDATE SKIP LOCKED").count(), 4);
            assert!(sql.contains("e.status = 'queued' AND e.screened"));
            assert!(sql.contains("sender_active(e.workspace_id, e.sender_id)"));
            assert!(sql.contains("pc.kind = 'shared'"));
            assert!(sql.contains("pc.tenant_state = 'ready'"));
            assert!(sql.contains("pc.paused_at IS NULL"));
            assert!(sql.contains("pc.template_version IS DISTINCT FROM 'v5'"));
            assert!(sql.contains(
                "pc.feedback_topic_arn = 'arn:aws:sns:' || $1 || ':' || $2 || ':' || $7 || "
            ));
            assert!(!sql.contains("pc.feedback_topic_arn IN ("));
            assert!(!sql.contains(":bane"));
            assert!(!sql.contains(":nightmail"));
            assert!(sql.contains("NOT coalesce(e.simulated, true)"));
            assert!(sql.contains("NOT starts_with(coalesce(e.actor_key_id, ''), 'mcp_')"));
            assert!(sql.contains("e.snapshot->'deferredCampaign'"));
            assert!(sql.contains("jsonb_typeof(e.snapshot->'attachments') = 'array'"));
            assert!(sql.contains("e.snapshot->'mime'"));
            assert!(sql.contains("e.snapshot->'raw'"));
            assert!(sql.contains("leased.snapshot - ARRAY['text','html','raw','mime','template']"));
            assert!(sql.contains("measured.bytes > 65536"));
            assert!(
                sql.contains("mod(abs(hashtext(q.workspace_id)::bigint), $6::bigint) = $5::bigint")
            );
        }
        let all = pull_sql(PullVariant::Lease);
        assert!(all.starts_with("WITH RECURSIVE queued_owners"));
        assert!(!all.contains("> false"));
        let priority = pull_sql(PullVariant::LeasePriority);
        assert!(priority.starts_with("WITH tx_owners"));
        assert!(!priority.contains("queued_owners"));
        assert_eq!(priority.matches("> false").count(), 6);
        assert!(priority.contains("nullif($4, '')"));
        assert_eq!(STAGE_DUE.sql, all);
        assert_eq!(STAGE_PRIORITY.sql, priority);
        assert!(RELEASE.sql.contains("lease_until = NULL"));
        assert!(
            RELEASE
                .sql
                .contains("e.dispatch_version = x.version AND e.status = 'queued'")
        );
    }

    #[test]
    fn a_leased_row_is_staged_ready_with_a_lease_no_longer_than_this_hosts_bound() {
        let key = PartitionKey::parse("123456789012:eu-central-1:1/4").unwrap();
        let ctx = StageContext {
            partition: &key,
            pg_epoch: 7,
            now_ms: 10_000,
            lease_until_ms: 125_000,
        };
        let mut row = leased("em_1");
        row.available_at_ms = 60_000;
        row.review_ordinal = Some(3);
        let staged = queue_row(row, &ctx);
        assert_eq!(staged.email_id, "em_1");
        assert_eq!(staged.partition_key, "123456789012:eu-central-1:1/4");
        assert_eq!(staged.region, "eu-central-1");
        assert_eq!(staged.account_id.as_deref(), Some("123456789012"));
        assert_eq!(staged.kind, EmailKind::Transactional);
        assert_eq!((staged.priority, staged.is_bulk), (0, false));
        assert_eq!(staged.review_ordinal, Some(3));
        assert_eq!(staged.state, QueueState::Ready);
        assert_eq!(staged.pg_epoch, 7);
        assert_eq!(staged.local_attempts, 0);
        // Due by the database's clock: never held back by this host's.
        assert_eq!(staged.available_at_ms, 10_000);
        assert_eq!(staged.pg_lease_until_ms, 125_000);
        assert_eq!(
            (staged.enqueued_at_ms, staged.updated_at_ms),
            (10_000, 10_000)
        );
        assert_eq!(staged.snapshot_json, b"{\"kind\":\"transactional\"}");

        let mut early = leased("em_2");
        early.lease_until_ms = Some(90_000);
        assert_eq!(queue_row(early, &ctx).pg_lease_until_ms, 90_000);
        let mut unknown = leased("em_3");
        unknown.lease_until_ms = None;
        assert_eq!(queue_row(unknown, &ctx).pg_lease_until_ms, 125_000);
    }

    #[test]
    fn mail_not_known_to_be_unheld_transactional_goes_with_the_bulk_stream() {
        let key = partition();
        let ctx = StageContext {
            partition: &key,
            pg_epoch: 1,
            now_ms: 10_000,
            lease_until_ms: 125_000,
        };
        let mut marketing = leased("em_1");
        marketing.kind = Some("marketing".to_owned());
        marketing.held = Some(true);
        marketing.recipient_count = 0;
        marketing.rate_retries = -1;
        let staged = queue_row(marketing, &ctx);
        assert_eq!(staged.kind, EmailKind::Marketing);
        assert_eq!((staged.priority, staged.is_bulk), (1, true));
        assert_eq!((staged.recipient_count, staged.rate_retries), (1, 0));

        let mut campaign_test = leased("em_2");
        campaign_test.held = Some(true);
        let staged = queue_row(campaign_test, &ctx);
        assert_eq!(staged.kind, EmailKind::Transactional);
        assert_eq!((staged.priority, staged.is_bulk), (1, true));

        let mut undecided = leased("em_3");
        undecided.held = None;
        assert_eq!(queue_row(undecided, &ctx).priority, 1);
        let mut kindless = leased("em_4");
        kindless.kind = None;
        let staged = queue_row(kindless, &ctx);
        assert_eq!((staged.kind, staged.priority), (EmailKind::Marketing, 1));
    }

    #[test]
    fn a_partitions_rate_is_its_share_of_the_accounts() {
        assert_eq!(watermark_rate(200.0, 1.0, None, None), 200.0);
        assert_eq!(watermark_rate(200.0, 1.5, None, None), 300.0);
        assert_eq!(watermark_rate(200.0, 1.5, Some(50), None), 50.0);
        let shard = Some(ShardSpec { index: 1, count: 4 });
        assert_eq!(watermark_rate(200.0, 1.0, None, shard), 50.0);
        assert_eq!(watermark_rate(0.0, 1.0, None, shard), 0.01);
        let whole = Some(ShardSpec { index: 0, count: 1 });
        assert_eq!(watermark_rate(200.0, 1.0, None, whole), 200.0);
    }

    #[test]
    fn shadow_observes_an_email_once_per_lease_period_and_again_at_a_new_version() {
        let mut seen = HashMap::new();
        let rows = vec![staged("em_1", 0), staged("em_2", 0)];
        assert_eq!(unseen(&seen, rows, 10_000).len(), 2);
        let observed = vec![("em_1".to_owned(), 0), ("em_2".to_owned(), 0)];
        remember(&mut seen, observed, 10_000);

        let again = vec![staged("em_1", 0), staged("em_2", 1), staged("em_3", 0)];
        let ids: Vec<String> = unseen(&seen, again, 20_000)
            .into_iter()
            .map(|row| row.email_id)
            .collect();
        assert_eq!(ids, ["em_2", "em_3"]);

        // The period over, it is observed again; and what ran out is forgotten on the next note.
        assert_eq!(unseen(&seen, vec![staged("em_1", 0)], 130_000).len(), 1);
        remember(&mut seen, vec![("em_9".to_owned(), 0)], 130_000);
        assert_eq!(seen.len(), 1);

        let flood: Vec<(String, i32)> = (0..SHADOW_SEEN_MAX)
            .map(|n| (format!("flood_{n}"), 0))
            .collect();
        remember(&mut seen, flood, 130_001);
        assert_eq!(seen.len(), SHADOW_SEEN_MAX);
        remember(&mut seen, vec![("late".to_owned(), 0)], 130_002);
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn a_failed_partition_is_left_alone_for_a_while_and_a_stale_lease_is_not_a_failure() {
        let start = Instant::now();
        let mut state = SweepState::new(start);
        assert!(!state.is_paused("a", start));
        state.pause_after("a", PullerError::Database, start);
        state.pause_after("b", PullerError::Store, start);
        state.pause_after("c", PullerError::LeaseStale, start);
        state.pause_after("d", PullerError::ShadowMode, start);
        assert!(state.is_paused("a", start + Duration::from_secs(4)));
        assert!(state.is_paused("b", start + Duration::from_secs(1)));
        assert!(!state.is_paused("b", start + STORE_FAILURE_PAUSE));
        assert!(!state.is_paused("c", start));
        assert!(!state.is_paused("d", start));
        assert!(!state.is_paused("a", start + DATABASE_FAILURE_PAUSE));
        assert!(state.paused.is_empty());
    }

    #[test]
    fn store_errors_are_logged_as_a_word_and_a_numeric_code_only() {
        assert_eq!(
            store_error_fields(StoreError::Overloaded),
            ("overloaded", None)
        );
        assert_eq!(store_error_fields(StoreError::Closed), ("closed", None));
        assert_eq!(
            store_error_fields(StoreError::Sqlite { code: Some(5) }),
            ("sqlite", Some(5))
        );
        let mismatch = StoreError::SchemaMismatch {
            found: 2,
            expected: 1,
        };
        assert_eq!(store_error_fields(mismatch), ("schema_mismatch", None));
    }

    #[tokio::test]
    async fn shadow_mode_refuses_a_staging_pull_before_any_statement() {
        let (puller, dir) = puller(DispatchMode::Shadow).await;
        let database = unreachable_database();
        let held = lease(Duration::from_secs(15));
        let refused = puller.pull_partition(&database, &held, false, 100).await;
        assert_eq!(refused, Err(PullerError::ShadowMode));
        let refused = puller.pull_partition(&database, &held, true, 64).await;
        assert_eq!(refused, Err(PullerError::ShadowMode));
        assert_eq!(puller.stats(), PullerStats::default());
        discard(puller, dir).await;
    }

    #[tokio::test]
    async fn a_stale_partition_lease_is_refused_before_any_statement() {
        let (puller, dir) = puller(DispatchMode::On).await;
        let database = unreachable_database();
        // Shorter than the safety margin: never usable.
        let stale = lease(Duration::from_secs(1));
        assert!(!stale.is_fresh_at(Instant::now()));
        let refused = puller.pull_partition(&database, &stale, false, 100).await;
        assert_eq!(refused, Err(PullerError::LeaseStale));
        let refused = puller.pull_partition(&database, &stale, true, 64).await;
        assert_eq!(refused, Err(PullerError::LeaseStale));
        assert_eq!(puller.stats(), PullerStats::default());
        discard(puller, dir).await;
    }

    #[tokio::test]
    async fn without_a_direct_session_the_puller_polls_until_shutdown() {
        let (puller, dir) = puller(DispatchMode::On).await;
        assert!(puller.inner.listen_postgres.is_none());
        let database = unreachable_database();
        let (_external, external) = watch::channel(());
        let (stop, local) = watch::channel(false);
        let signal = ShutdownSignal::new(external, local);
        let stopping = async {
            sleep(Duration::from_millis(50)).await;
            stop.send_replace(true);
        };
        let ran = timeout(Duration::from_secs(5), async {
            tokio::join!(puller.run(&database, signal), stopping);
        })
        .await;
        assert!(ran.is_ok());
        // No partition is leased, so nothing was asked of the database.
        assert_eq!(puller.stats(), PullerStats::default());
        discard(puller, dir).await;
    }

    #[tokio::test]
    async fn a_notification_wakes_its_partition_and_is_counted() {
        let (puller, dir) = puller(DispatchMode::Shadow).await;
        puller.on_notification(NOTIFY_CHANNEL, "123456789012:us-east-1");
        puller.on_notification("other_channel", "123456789012:us-east-2");
        puller.on_notification(NOTIFY_CHANNEL, "");
        assert_eq!(puller.stats().notifications_received, 1);
        assert_eq!(
            puller.inner.wake.take_pending(),
            WakeBatch::Keys(vec!["123456789012:us-east-1".to_owned()])
        );
        discard(puller, dir).await;
    }

    #[tokio::test]
    async fn the_owner_cursor_and_rate_are_kept_per_partition() {
        let (puller, dir) = puller(DispatchMode::On).await;
        let key = partition();
        assert_eq!(puller.cursor_for(key.as_str()), None);
        puller.set_cursor(key.as_str(), Some("ws_5".to_owned()));
        assert_eq!(puller.cursor_for(key.as_str()).as_deref(), Some("ws_5"));
        puller.set_cursor(key.as_str(), None);
        assert_eq!(puller.cursor_for(key.as_str()), None);

        assert_eq!(puller.partition_rate(&key), 0.0);
        puller.remember_rate(key.as_str(), f64::NAN);
        puller.remember_rate(key.as_str(), -4.0);
        assert_eq!(puller.partition_rate(&key), 0.0);
        puller.remember_rate(key.as_str(), 200.0);
        assert_eq!(puller.partition_rate(&key), 200.0);
        assert_eq!(Puller::watermarks(puller.partition_rate(&key)), (300, 800));
        // Watermark rate tracking never writes `token_buckets` (owned by `worker.rs`).
        assert_eq!(
            puller
                .inner
                .store
                .get_token_bucket(
                    crate::dispatch::store::TokenBucketScope::Account,
                    key.as_str().to_owned(),
                )
                .await
                .unwrap(),
            None
        );
        discard(puller, dir).await;
    }
}
