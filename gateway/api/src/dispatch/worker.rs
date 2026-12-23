//! Token-bucket pacing, epoch-fenced `claimGroup`, pooled SESv2 dispatch, and idempotent
//! `recordOutcomes` + local SQLite `dlq` replay.
//!
//! SQL statement prefix: **`disp_r9_work_`**.
//!
//! Key contracts:
//! - Reuses `crate::sends::sesv2::{send_email, send_bulk_email, get_account}` directly (pooled
//!   HTTP/1.1, `retry_canceled_requests(false)`, `crate::sends::ses_in_flight()` accounting).
//! - Routes groups of 1 live entry to `send_email` (via [`choose_send_route`]). Never calls
//!   `send_bulk_email` with 0, 1, or more than 50 entries.
//! - **Strict single attempt:** no code path here calls SES twice for one claimed attempt.
//!   `SesOutcome::AcceptanceUnknown` (`SES_ACCEPTANCE_UNKNOWN`) is recorded, never replayed and
//!   never reset to `queued`. A send task that ends without an answer is recorded the same way.
//! - **Epoch-fenced `claimGroup`:** `lease_ok` checks `dispatch_partition_leases`
//!   `(partition_key, owner_host, owner_slot, epoch, lease_until > clock_timestamp())` before the
//!   input rows exist, so a host that lost its lease takes no row lock, spends no
//!   `hosted_burst_ok` allowance and updates nothing. When lost, the wave makes 0 SES calls,
//!   demotes the partition and evicts stale-epoch rows from SQLite.
//! - **Outcome writeback:** `outcome_json` + `provider_id` are staged in SQLite `leases`
//!   (`phase = 'pg_recording'`) before Postgres `recordOutcomes`, which omits the `epoch` check
//!   (an already-sent outcome must still record), deduplicates on
//!   `external_id = 'attempt-result:<email_id>:<dispatch_version>'`, stamps `created_at` with
//!   `clock_timestamp()`, retries 3 times with backoff and bisects on conflict. What still fails
//!   is parked in SQLite `dlq` and replayed every 10 s: an outcome is never discarded.
//! - **`Shadow` mode:** zero Postgres writes and zero SESv2 calls. It dequeues local shadow rows
//!   through the same token bucket, counts them and deletes them locally.
//! - **Shared pool only:** sends only through `'shared'` pool connections with the
//!   platform credentials. A row this module cannot prepare exactly as the TypeScript dispatcher
//!   would (see [`Unsupported`]) is never claimed, rejected or changed in Postgres: it is dropped
//!   from SQLite and its staging lease runs out.
//!
//! Never logged: credentials, addresses, subjects, bodies, snapshot JSON, raw database error text.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};
use tokio_postgres::types::{Json, Type};
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

use crate::clock;
use crate::config::{
    AwsCredentials, DispatchConfig, DispatchMode, DispatchSlot, DispatchTagPrefix,
};
use crate::db::{Statement, column};
use crate::dispatch::leases::{LeaseManager, OwnedLease};
use crate::dispatch::store::{
    DequeueRequest, DispatchStore, DlqReason, DlqRow, LeasePhase, LeaseRow, NewDlqEntry, QueueRow,
    TokenBucket, TokenBucketScope,
};
use crate::dispatch::{PartitionKey, ShardSpec, ShutdownSignal};
use crate::respond::Failure;
use crate::routes::Owned;
use crate::sends::overrides::{
    self, ContentRules, HostedContentPolicy, OverrideExec, PolicyConfig, PolicyInput,
};
use crate::sends::sesv2::{
    self, BULK_MAX_ENTRIES, SendBulkEmailRequest, SendBulkEntry, SendEmailRequest, SesContent,
    SesDestination, SesDiagnostics, SesEmailKind, SesEndpoint, SesHeader, SesOutcome,
    SesSimpleContent, SesTrackingOverrides,
};
use crate::writes::row_id;

pub(crate) const DLQ_RETRY_INTERVAL: Duration = Duration::from_secs(10);
pub(crate) const DLQ_REPLAY_BATCH: usize = 64;
pub(crate) const LOCAL_LEASE_TTL_MS: i64 = 120_000;
pub(crate) const LOCAL_LEASE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
#[allow(dead_code)]
pub(crate) const CLAIM_LOCK_MS: i64 = 1_000;
const CLAIM_SLOW_MS: u64 = 1_000;
pub(crate) const CLAIM_BUSY_MS: i64 = 5_000;
pub(crate) const QUOTA_REFRESH_MS: i64 = 60_000;
#[allow(dead_code)]
pub(crate) const QUOTA_ELECTION_MS: i64 = 10_000;
pub(crate) const TX_RESERVE_PERCENT: f64 = 15.0;
#[allow(dead_code)]
pub(crate) const RECENT_TX_MS: i64 = 2_000;
pub(crate) const BRAKE_MS: i64 = 10_000;
pub(crate) const OUTAGE_MS: i64 = 15_000;
pub(crate) const OUTAGE_MAX_MS: i64 = 300_000;
pub(crate) const RECORD_MAX_RETRIES: u32 = 3;

/// `quota.ts QUOTA_STALE_MS` / `QUOTA_RETRY_MS`: a refresh that fails keeps pacing on the previous
/// sample while it is this young, and tries again this soon.
const QUOTA_STALE_MS: i64 = 300_000;
const QUOTA_RETRY: Duration = Duration::from_secs(5);
/// `bulk.ts BULK_REFUSED_MS`: after SES refused a whole bulk call, send one by one this long.
const BULK_REFUSED_MS: i64 = 3_600_000;
/// `bulk.ts` ceilings: the inline template, one entry's variable values and the whole request.
const BULK_TEMPLATE_BYTES: usize = 400 * 1024;
const BULK_ENTRY_BYTES: usize = 64 * 1024;
const BULK_REQUEST_BYTES: usize = 768 * 1024;
/// `claim.ts MAX_ENVELOPE`: recipients one envelope may have.
const MAX_ENVELOPE: usize = 50;
/// `dispatcher.ts accountPaused`: how long a reported account pause holds the partition.
const ACCOUNT_PAUSE_HOLD_MS: i64 = 300_000;
/// How long marketing that does not fit the customer share waits locally before it is looked at
/// again (one quota sample).
const SHARE_WAIT_MS: i64 = 60_000;
/// How long a wave whose first statement failed keeps its rows out of the local queue.
const WAVE_RETRY_MS: i64 = 5_000;
/// Local SQLite polling: after a wave was started, and while nothing is ready.
const LOCAL_POLL_ACTIVE: Duration = Duration::from_millis(10);
const LOCAL_POLL_IDLE: Duration = Duration::from_millis(50);
/// How often the worker writes its counters to the log.
const STATS_INTERVAL: Duration = Duration::from_secs(60);
/// The rate a shadow partition is paced at when no quota sample can be read.
const SHADOW_DEFAULT_RATE: f64 = 14.0;
/// How old a quota sample shadow mode still reads (read-only), and how often it reads it.
const SHADOW_QUOTA_MAX_AGE_MS: i32 = 86_400_000;
const SHADOW_QUOTA_INTERVAL: Duration = Duration::from_secs(60);

/// `domains/claims.ts platformLabel` / `fixtureLabel`: the sender policy `regional_sender` applies.
const PLATFORM_RESERVED: &str = "^(?:dev|e2e(?:-[a-z0-9-]+)?|in|domainconnect|imap|smtp|tracker)$";
const PLATFORM_FIXTURES: &str = "^e2e(?:-[a-z0-9-]+)?$";

/// Transport route for a same-review batch after filtering out expired/ineligible entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendRoute {
    /// Send each entry individually via `sends::sesv2::send_email`.
    Single,
    /// Send as one `sends::sesv2::send_bulk_email` request (2..=50 live entries).
    Bulk,
}

/// Pure routing helper enforcing `sends/sesv2.rs:1782-1786`: groups of 1 always go through
/// `send_email`, and `send_bulk_email` is chosen only for `2..=BULK_MAX_ENTRIES` live entries when
/// `DISPATCH_BULK_SEND=on`, the owner allows bulk (shared pool only, never BYO), and no bulk
/// refusal cooldown is active.
#[must_use]
pub(crate) fn choose_send_route(
    bulk_enabled: bool,
    owner_allows_bulk: bool,
    bulk_refused_active: bool,
    live_entry_count: usize,
) -> SendRoute {
    if bulk_enabled
        && owner_allows_bulk
        && !bulk_refused_active
        && (2..=BULK_MAX_ENTRIES).contains(&live_entry_count)
    {
        SendRoute::Bulk
    } else {
        SendRoute::Single
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WorkerOutcomeKind {
    Accepted,
    Reject,
    AcceptanceUnknown,
    ProviderThrottled,
    DispatchDeferred,
}

impl WorkerOutcomeKind {
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Reject => "reject",
            Self::AcceptanceUnknown => "acceptance_unknown",
            Self::ProviderThrottled => "provider_throttled",
            Self::DispatchDeferred => "dispatch_deferred",
        }
    }

    #[must_use]
    pub(crate) fn is_requeued(self) -> bool {
        matches!(self, Self::ProviderThrottled | Self::DispatchDeferred)
    }
}

/// Crash-safe outcome payload persisted to SQLite `leases.outcome_json` / `dlq.outcome_json`
/// before calling Postgres `recordOutcomes`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StagedOutcome {
    pub(crate) email_id: String,
    pub(crate) workspace_id: String,
    pub(crate) region: String,
    pub(crate) dispatch_version: i32,
    pub(crate) kind: WorkerOutcomeKind,
    pub(crate) provider_id: Option<String>,
    pub(crate) error_code: Option<String>,
    pub(crate) data: Value,
    pub(crate) requeue_wait_ms: Option<u64>,
    pub(crate) simulated: bool,
    pub(crate) campaign_id: Option<String>,
}

impl fmt::Debug for StagedOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedOutcome")
            .field("email_id", &self.email_id)
            .field("dispatch_version", &self.dispatch_version)
            .field("kind", &self.kind)
            .field("provider_id", &self.provider_id)
            .field("error_code", &self.error_code)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaimedStatus {
    Attempting,
    Suppressed,
    Canceled,
    RequeuedBusy,
    RequeuedBurst,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClaimGroupResult {
    pub(crate) statuses: Vec<(String, ClaimedStatus)>,
    pub(crate) webhooks_queued: i32,
    pub(crate) lease_lost: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RecordResult {
    pub(crate) events_inserted: i32,
    pub(crate) rows_updated: i32,
    pub(crate) webhooks_queued: i32,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WorkerStats {
    pub(crate) dequeued: u64,
    pub(crate) claimed_attempting: u64,
    pub(crate) claim_lost: u64,
    pub(crate) sent_single: u64,
    pub(crate) sent_bulk_calls: u64,
    pub(crate) sent_bulk_entries: u64,
    pub(crate) accepted: u64,
    pub(crate) rejected: u64,
    pub(crate) throttled: u64,
    pub(crate) deferred: u64,
    pub(crate) acceptance_unknown: u64,
    pub(crate) recorded: u64,
    pub(crate) dlq_enqueued: u64,
    pub(crate) dlq_resolved: u64,
    pub(crate) shadow_simulated: u64,
    pub(crate) in_flight_ses: usize,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerError {
    Unimplemented,
    Database,
    DatabaseConflict,
    Store,
    ShadowMode,
    MissingCredentials,
    QuotaUnavailable,
    Serialize,
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unimplemented => f.write_str("dispatch worker pool is not yet implemented"),
            Self::Database => f.write_str("dispatch worker database error"),
            Self::DatabaseConflict => f.write_str("dispatch worker database conflict"),
            Self::Store => f.write_str("dispatch worker sqlite error"),
            Self::ShadowMode => f.write_str("blocked mutation or SES call in shadow mode"),
            Self::MissingCredentials => f.write_str("dispatch worker missing AWS credentials"),
            Self::QuotaUnavailable => f.write_str("dispatch quota sample unavailable"),
            Self::Serialize => f.write_str("dispatch outcome serialization error"),
        }
    }
}

impl std::error::Error for WorkerError {}

impl WorkerError {
    /// What a `dlq` row's `error_code` says about the write that failed (never database text).
    fn code(self) -> &'static str {
        match self {
            Self::Unimplemented => "UNIMPLEMENTED",
            Self::Database => "DATABASE",
            Self::DatabaseConflict => "DATABASE_CONFLICT",
            Self::Store => "SQLITE",
            Self::ShadowMode => "SHADOW_MODE",
            Self::MissingCredentials => "MISSING_CREDENTIALS",
            Self::QuotaUnavailable => "QUOTA_UNAVAILABLE",
            Self::Serialize => "SERIALIZE",
        }
    }
}

// ── Postgres statements ──────────────────────────────────────────────────────────────────────

const CLAIM_GROUP_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::INT8,
    Type::JSONB,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
];

/// `claim.ts claimGroup` + `claimCtes` for a hosted, live installation, fenced by the partition
/// lease. `$1..$4`: partition key, owner host, owner slot, epoch. `$5`: the input rows. `$6`:
/// region. `$7`: `receivingPolicy`. `$8`: `platformPolicy`. `$9`: the platform domain workspace
/// (or null). `$10`: the account issuer.
///
/// `lock_cfg` sets transaction-local `lock_timeout = 1000` before `lease_ok` takes `FOR SHARE` on
/// the matching lease row, and leaves it in place through `AFTER` triggers (the statement runs
/// autocommit on its connection). `lease_ok` runs before `input` is built so a peer's
/// `ON CONFLICT DO UPDATE` waits for this statement to commit instead of taking over mid-claim.
/// `conn_rows` waits for a locked connection rather than skipping it (skipped rows count as claimed
/// elsewhere and are dropped), and reads the connection's own marketing hold from the row it locked:
/// one committed during that wait is newer than the snapshot `hosted_marketing_held` reads.
/// The `app_` branch locks the app password, and only the key of its mailbox: a mail app's next
/// submission holds that row `FOR NO KEY UPDATE`, and a burst of them outlasts `lock_timeout`. What
/// stops a mailbox sending still waits or is seen: `inbox_end` revokes its passwords in the same
/// transaction (`protocol_stop_on_end`), and deleting an address takes `FOR UPDATE`. A new way to
/// stop a mailbox must do one of those, or remove the address row: this lock doesn't see the rest.
/// When the lease is not this host's at this epoch, `input` has no rows, so nothing is locked,
/// `hosted_burst_ok` is never called and the update matches nothing. The update repeats the check.
const CLAIM_GROUP_SQL: &str = r##"WITH lock_cfg AS MATERIALIZED (
  SELECT set_config('lock_timeout','1000',true) AS timeout
), lease_ok AS MATERIALIZED (
  SELECT EXISTS (
    SELECT 1 FROM dispatch_partition_leases dpl
    WHERE lock_cfg.timeout IS NOT NULL
      AND dpl.partition_key = $1 AND dpl.owner_host = $2 AND dpl.owner_slot = $3 AND dpl.epoch = $4
      AND dpl.lease_until > clock_timestamp()
    FOR SHARE
  ) AS ok
  FROM lock_cfg
), input AS MATERIALIZED (
  SELECT x.* FROM (SELECT * FROM jsonb_to_recordset($5::jsonb)
    AS x(id text, workspace_id text, dispatch_version int, status text, campaign_id text, actor_key_id text, sender text, mcp_allowed boolean, hosted boolean, feedback_topic text, binding jsonb, destinations jsonb, marketing boolean, notice boolean, topic_id text, held_stream boolean, reply_authors jsonb, snapshot jsonb, token_hash text, token_email text, token_page text, event_id text, external_id text, attempt int)) x
  WHERE (SELECT ok FROM lease_ok)
), key_state AS MATERIALIZED (
  SELECT id, workspace_id, permissions, domains FROM api_keys WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
    AND (workspace_id, id) IN (SELECT workspace_id, actor_key_id FROM input)
    AND mail_key_grant_allows(workspace_id, id, 'api_key', $7::text::jsonb) FOR SHARE
), campaign_state AS MATERIALIZED (
  SELECT id, workspace_id, state FROM sending_campaigns WHERE (workspace_id, id) IN (SELECT workspace_id, campaign_id FROM input WHERE campaign_id IS NOT NULL) FOR SHARE
), dest AS (
  SELECT x.id AS email_id, x.workspace_id, d.value AS email, d.n FROM input x, jsonb_array_elements_text(x.destinations) WITH ORDINALITY d(value,n)
), consent AS MATERIALIZED (
  SELECT workspace_id, email, id, suppressed, suppression_reason, deleted_at, marketing_consent FROM audience_contacts
  WHERE (workspace_id, email) IN (SELECT workspace_id, email FROM dest)
  ORDER BY workspace_id,email FOR SHARE SKIP LOCKED
), busy AS MATERIALIZED (
  SELECT DISTINCT d.email_id FROM dest d WHERE NOT EXISTS (SELECT FROM consent c WHERE c.workspace_id=d.workspace_id AND c.email=d.email)
    AND EXISTS (SELECT FROM audience_contacts a WHERE a.workspace_id=d.workspace_id AND a.email=d.email)
), sponsor_state AS MATERIALIZED (
  SELECT me.id AS workspace_id,sp.paused_at IS NOT NULL AND sp.resume_pending_at IS NULL AS paused
  FROM workspaces me JOIN workspaces o ON o.quota_sponsor=me.quota_sponsor AND o.id<>me.id AND NOT o.exempt_hosted_quotas
  JOIN provider_connections sp ON sp.workspace_id=o.id AND sp.kind='shared'
  WHERE me.id IN (SELECT workspace_id FROM input) AND me.quota_sponsor IS NOT NULL AND NOT me.exempt_hosted_quotas ORDER BY sp.id FOR SHARE OF sp
), conn_rows AS MATERIALIZED (
  SELECT pc.workspace_id, pc.kind='shared' AND pc.marketing_held_at IS NOT NULL AS marketing_held
  FROM provider_connections pc
  WHERE pc.workspace_id IN (SELECT DISTINCT workspace_id FROM input) AND pc.paused_at IS NULL
  ORDER BY pc.id FOR SHARE
), conn_state AS MATERIALIZED (
  SELECT cw.workspace_id,
    CASE WHEN cw.any_held THEN c.marketing_held OR hosted_marketing_held(cw.workspace_id) ELSE false END AS marketing_held
  FROM (SELECT workspace_id, bool_or(held_stream) AS any_held FROM input GROUP BY workspace_id) cw
  JOIN (SELECT workspace_id, bool_or(marketing_held) AS marketing_held FROM conn_rows GROUP BY workspace_id) c ON c.workspace_id = cw.workspace_id
), pinned_routes AS MATERIALIZED (
  SELECT keys.*,r.* FROM (SELECT DISTINCT workspace_id,split_part(sender,'@',2) AS host FROM input WHERE binding IS NOT NULL) keys
    CROSS JOIN LATERAL regional_sender(keys.workspace_id,keys.host,false,$8::text::jsonb) r
), claim_hosts AS MATERIALIZED (
  SELECT DISTINCT x.workspace_id, split_part(x.sender, '@', 2) AS host,
    ARRAY(SELECT array_to_string(a[i:cardinality(a)], '.') FROM generate_subscripts(a, 1) i) AS names
  FROM input x, LATERAL string_to_array(split_part(x.sender, '@', 2), '.') a
), claim_rows AS MATERIALIZED (
  SELECT dc.workspace_id, dc.name, dc.sender_id FROM domain_claims dc
  WHERE (dc.workspace_id, dc.name) IN (SELECT ch.workspace_id, u FROM claim_hosts ch, unnest(ch.names) u)
  ORDER BY dc.workspace_id, dc.name FOR SHARE SKIP LOCKED
), claim_busy AS MATERIALIZED (
  SELECT DISTINCT ch.workspace_id, ch.host FROM claim_hosts ch, unnest(ch.names) u
  WHERE NOT EXISTS (SELECT FROM claim_rows cr WHERE cr.workspace_id = ch.workspace_id AND cr.name = u)
    AND EXISTS (SELECT FROM domain_claims dc WHERE dc.workspace_id = ch.workspace_id AND dc.name = u)
), eligibility AS MATERIALIZED (
  SELECT x.id, (x.id IN (SELECT email_id FROM busy) OR (x.workspace_id, ch.host) IN (SELECT workspace_id, host FROM claim_busy)) AS busy,
    CASE WHEN starts_with(x.actor_key_id, 'mcp_') THEN x.mcp_allowed
      WHEN starts_with(x.actor_key_id,'forward:') THEN EXISTS (
        SELECT FROM mail_forward_once f JOIN mailbox_webhooks h ON h.workspace_id=f.workspace_id AND h.id=f.endpoint
        JOIN mail_messages m ON m.workspace_id=f.workspace_id AND m.id=f.message_id AND m.direction='inbound'
        WHERE f.email_id=x.id AND f.workspace_id=x.workspace_id AND x.actor_key_id='forward:'||f.endpoint AND h.type='forward'
        AND coalesce(m.verdicts->>'dmarc', '') <> ALL(CASE WHEN m.ses_message_id COLLATE "C" ~ '^mx-[0-9A-HJKMNP-TV-Z]{26}$'
          THEN ARRAY['FAIL','PROCESSING_FAILED']::text[] ELSE ARRAY['FAIL']::text[] END)
        AND h.verified AND h.declined_at IS NULL AND NOT h.paused AND NOT EXISTS(SELECT FROM jsonb_array_elements_text(f.grants) gid WHERE NOT mail_receiving_grant(f.workspace_id,gid,$7::text::jsonb))
        FOR SHARE OF f, h, m)
      WHEN starts_with(x.actor_key_id,'relay:') THEN x.campaign_id IS NULL AND EXISTS (SELECT FROM mailbox_webhooks h JOIN workspaces ws ON ws.id=h.workspace_id
        WHERE h.workspace_id=x.workspace_id AND h.id=substr(x.actor_key_id,7) AND h.type='forward' AND h.verified AND h.declined_at IS NULL AND NOT h.paused
          AND ws.relay_replies_enabled AND h.relay_replies_enabled AND h.relay_replies_status='on' FOR SHARE OF h)
      WHEN starts_with(x.actor_key_id,'relay-note:') THEN x.campaign_id IS NULL AND EXISTS (SELECT FROM mailbox_webhooks h
        WHERE h.workspace_id=x.workspace_id AND h.id=substr(x.actor_key_id,12) AND h.type='forward' AND h.verified AND h.declined_at IS NULL FOR SHARE OF h)
      WHEN starts_with(x.actor_key_id, 'standing:') THEN x.campaign_id IS NULL AND x.workspace_id=$9::text
        AND EXISTS (SELECT FROM standing_events s WHERE s.id=substr(x.actor_key_id,10))
      WHEN starts_with(x.actor_key_id, 'billing:') THEN x.campaign_id IS NULL AND x.workspace_id=$9::text
        AND EXISTS (SELECT FROM billing_notices n WHERE n.id=substr(x.actor_key_id,9))
      WHEN starts_with(x.actor_key_id, 'notice:') THEN x.campaign_id IS NULL AND x.workspace_id=$9::text
        AND EXISTS (SELECT FROM account_notices n WHERE n.id=substr(x.actor_key_id,8))
      WHEN starts_with(x.actor_key_id, 'user_') THEN EXISTS (SELECT 1 FROM workspace_members m JOIN nightmail_users u ON u.id=m.user_id
        JOIN nightmail_oidc_identities i ON i.user_id=u.id AND i.issuer=$10
        WHERE m.workspace_id=x.workspace_id AND m.user_id=substr(x.actor_key_id, 6)
        AND (m.role IN ('owner','admin') OR (m.role='member' AND x.campaign_id IS NULL)) LIMIT 1 FOR SHARE OF m,u,i)
      WHEN starts_with(x.actor_key_id, 'app_') THEN EXISTS (
        SELECT FROM (SELECT b.workspace_id AS w,b.id AS b,p.id AS k FROM inbox_app_passwords p JOIN mailboxes b ON b.id=p.inbox_id
          WHERE p.id=x.actor_key_id AND b.workspace_id=x.workspace_id AND p.revoked_at IS NULL AND 'smtp'=ANY(p.protocols) AND b.retention_mode='forever' AND b.expires_at IS NULL AND b.delete_after IS NULL
          AND NOT EXISTS(SELECT FROM mail_grant_objects g WHERE g.kind='protocol' AND g.workspace_id=b.workspace_id AND g.resource=p.id AND NOT mail_receiving_grant(b.workspace_id,g.grant_id,$7::text::jsonb)) FOR SHARE OF p FOR KEY SHARE OF b) a
        JOIN mailbox_addresses addr ON addr.workspace_id=a.w AND addr.mailbox_id=a.b AND addr.address=x.sender FOR SHARE OF addr)
      WHEN starts_with(x.actor_key_id, 'mbk_') THEN EXISTS (
        SELECT 1 FROM mailbox_keys k JOIN mailbox_addresses b ON b.workspace_id = k.workspace_id AND b.address = x.sender
        WHERE k.workspace_id = x.workspace_id AND k.id = x.actor_key_id AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now()) AND k.permissions ? 'send'
          AND mail_key_grant_allows(k.workspace_id,k.id,'key',$7::text::jsonb)
          AND (k.mailbox_ids IS NULL OR k.mailbox_ids ? b.mailbox_id) FOR SHARE OF k, b)
      ELSE EXISTS (SELECT 1 FROM key_state k WHERE k.workspace_id = x.workspace_id AND k.id = x.actor_key_id
        AND (k.permissions ? 'manage' OR k.permissions ? 'send') AND (k.domains = '[]'::jsonb OR EXISTS (
          SELECT 1 FROM jsonb_array_elements_text(k.domains) d WHERE split_part(x.sender, '@', 2) = lower(d.value)
            OR right(split_part(x.sender, '@', 2), length(d.value) + 1) = '.' || lower(d.value)))) END
      AS origin_ok,
    CASE WHEN x.binding IS NULL THEN EXISTS (SELECT FROM verified_sending_domains v WHERE v.workspace_id=x.workspace_id AND v.region=$6
        AND right('.' || split_part(x.sender, '@', 2), length(v.name) + 1) = '.' || v.name) ELSE EXISTS (
      SELECT 1 FROM pinned_routes r WHERE r.workspace_id=x.workspace_id AND r.host=split_part(x.sender,'@',2) AND r.region=$6 AND r.verified AND r.binding=x.binding
        AND r.connection IS NOT NULL AND r.connection->>'paused_at' IS NULL AND (r.connection->>'kind'='byo' OR r.connection->>'tenant_state'='ready')
        AND r.connection->>'feedback_topic_arn' IS NOT DISTINCT FROM x.feedback_topic) END AS binding_ok,
    ((SELECT cr.sender_id FROM claim_rows cr WHERE cr.workspace_id = x.workspace_id AND cr.name = ANY(ch.names) ORDER BY length(cr.name) DESC LIMIT 1)
      IS NOT DISTINCT FROM (SELECT se.sender_id FROM sending_emails se WHERE se.workspace_id = x.workspace_id AND se.id = x.id)) AS sender_domain_ok,
    (x.campaign_id IS NULL OR EXISTS (SELECT 1 FROM campaign_state c WHERE c.workspace_id = x.workspace_id AND c.id = x.campaign_id AND c.state <> 'canceled')) AS campaign_allowed,
    (SELECT cause.reason FROM dest d LEFT JOIN consent c USING (workspace_id,email)
      CROSS JOIN LATERAL (SELECT CASE
        WHEN x.marketing AND NOT x.notice AND c.marketing_consent = 'unsubscribed' THEN 'unsubscribed'
        WHEN c.suppressed AND NOT coalesce(NOT x.marketing AND c.suppression_reason = 'email_validation'
          AND c.marketing_consent <> 'unsubscribed' AND x.reply_authors ? d.email, false) THEN coalesce(c.suppression_reason, 'suppressed')
        WHEN x.marketing AND (c.deleted_at IS NOT NULL OR (x.notice AND c.email IS NULL)) THEN 'contact_deleted'
        WHEN x.marketing AND NOT x.notice AND c.marketing_consent IS DISTINCT FROM 'subscribed' THEN 'consent_missing'
        WHEN x.marketing AND NOT x.notice AND NOT (x.topic_id IS NULL OR coalesce(
          (SELECT ct.subscribed FROM audience_contact_topics ct WHERE ct.workspace_id = c.workspace_id AND ct.topic_id = x.topic_id AND ct.contact_id = c.id),
          (SELECT t.subscribed_by_default FROM audience_topics t WHERE t.workspace_id = c.workspace_id AND t.id = x.topic_id), false)) THEN 'topic_unsubscribed'
      END AS reason) cause
      WHERE d.email_id=x.id AND cause.reason IS NOT NULL ORDER BY d.n LIMIT 1) AS suppression_reason
  FROM input x JOIN claim_hosts ch ON ch.workspace_id = x.workspace_id AND ch.host = split_part(x.sender, '@', 2)
), budget AS MATERIALIZED (SELECT x.id,CASE WHEN x.hosted AND NOT el.busy AND el.origin_ok AND el.binding_ok AND el.sender_domain_ok AND el.campaign_allowed AND el.suppression_reason IS NULL
    AND (SELECT (se.sender_id IS NULL OR sender_active(se.workspace_id, se.sender_id)) FROM sending_emails se WHERE se.workspace_id=x.workspace_id AND se.id=x.id)
    THEN hosted_burst_ok(x.workspace_id,split_part(x.sender,'@',2),jsonb_array_length(x.destinations),NOT x.held_stream) ELSE true END AS allowed
  FROM input x JOIN eligibility el USING(id) ORDER BY x.workspace_id,x.sender,x.id), claimed AS (
  UPDATE sending_emails e SET simulated = false,
    status = CASE WHEN el.busy OR NOT b.allowed THEN 'queued' WHEN NOT el.origin_ok OR NOT el.binding_ok OR NOT el.sender_domain_ok OR NOT el.campaign_allowed THEN 'canceled' WHEN el.suppression_reason IS NULL THEN 'attempting' ELSE 'suppressed' END,
    scheduled_at=CASE WHEN el.busy THEN clock_timestamp()+5000*interval '1 millisecond' WHEN NOT b.allowed THEN date_trunc('minute',statement_timestamp())+interval '1 minute' ELSE e.scheduled_at END,
    attempt_started_at = CASE WHEN NOT el.busy AND b.allowed AND el.origin_ok AND el.binding_ok AND el.sender_domain_ok AND el.campaign_allowed AND el.suppression_reason IS NULL THEN clock_timestamp() ELSE e.attempt_started_at END,
    error_code = CASE WHEN el.busy THEN 'RECIPIENT_BUSY' WHEN NOT b.allowed THEN 'HOSTED_BURST_LIMIT' WHEN NOT el.binding_ok AND x.binding IS NOT NULL THEN 'SENDER_BINDING_CHANGED' WHEN NOT el.origin_ok OR NOT el.binding_ok THEN 'ORIGIN_KEY_REVOKED' WHEN NOT el.sender_domain_ok THEN 'SENDER_DOMAIN_NOT_ASSIGNED' WHEN NOT el.campaign_allowed THEN 'CAMPAIGN_CANCELED' WHEN el.suppression_reason IS NULL THEN CASE WHEN e.error_code IN ('HOSTED_BURST_LIMIT','RECIPIENT_BUSY') THEN NULL ELSE e.error_code END ELSE 'RECIPIENT_INELIGIBLE' END,
    suppression_reason = CASE WHEN el.busy THEN e.suppression_reason WHEN el.origin_ok AND el.binding_ok AND el.sender_domain_ok AND el.campaign_allowed THEN el.suppression_reason END,
    feedback_topic_arn=x.feedback_topic, snapshot = CASE WHEN b.allowed AND NOT el.busy THEN coalesce(x.snapshot, e.snapshot) ELSE e.snapshot END, lease_until = NULL, updated_at = clock_timestamp()
  FROM input x JOIN eligibility el ON el.id = x.id JOIN budget b ON b.id=x.id
  WHERE e.workspace_id = x.workspace_id AND e.id = x.id AND e.status = x.status AND e.dispatch_version = x.dispatch_version
    AND (SELECT ok FROM lease_ok)
    AND EXISTS (SELECT 1 FROM conn_state cs WHERE cs.workspace_id = x.workspace_id AND NOT (x.held_stream AND cs.marketing_held))
    AND NOT EXISTS (SELECT 1 FROM sponsor_state ss WHERE ss.workspace_id=x.workspace_id AND ss.paused)
    AND (e.sender_id IS NULL OR EXISTS (SELECT 1 FROM senders sp WHERE sp.workspace_id=e.workspace_id AND sp.id=e.sender_id AND sp.status='active' FOR SHARE SKIP LOCKED))
  RETURNING e.id,e.workspace_id,e.status,e.region,e.simulated,e.error_code,e.suppression_reason,e.dispatch_version
), token AS (
  INSERT INTO operation_unsubscribe_tokens(token_hash, workspace_id, email, page_url, topic_id)
  SELECT x.token_hash, c.workspace_id, x.token_email, x.token_page, x.topic_id FROM claimed c JOIN input x ON x.id = c.id WHERE x.token_hash IS NOT NULL AND c.status = 'attempting'
  ON CONFLICT DO NOTHING
), attempt AS (
  INSERT INTO sending_email_events(id, workspace_id, email_id, type, external_id, simulated, data, created_at)
  SELECT x.event_id, c.workspace_id, c.id, 'dispatch_attempt', x.external_id, false,
    jsonb_build_object('attempt', x.attempt, 'providerCallPlanned', true, 'providerCallSimulated', false), clock_timestamp()
  FROM claimed c JOIN input x ON x.id = c.id WHERE c.status = 'attempting' ON CONFLICT DO NOTHING
), terminal AS (SELECT * FROM claimed WHERE status IN ('suppressed','canceled')), emitted AS (
  INSERT INTO sending_email_events(id,workspace_id,email_id,type,external_id,simulated,data) /* premerge-accepted: never (a terminal status or reject) */
  SELECT public.row_id('event'),workspace_id,id,CASE WHEN status='rejected' THEN 'reject' ELSE status END,
    CASE status WHEN 'acceptance_unknown' THEN 'interrupted:'||id||':'||dispatch_version WHEN 'rejected' THEN 'preflight-failed:'||id ELSE status||':'||id END,simulated,
    jsonb_strip_nulls(jsonb_build_object('status',status,'code',error_code,'suppressionReason',suppression_reason)) || '{}'::jsonb
  FROM terminal ON CONFLICT DO NOTHING RETURNING *
), published AS (
  INSERT INTO operation_events(id,workspace_id,type,region,created_at,data)
  SELECT v.id,v.workspace_id,'email.rejected',t.region,v.created_at,(v.data-'screen'::text)||jsonb_build_object('emailId',t.id,'simulated',t.simulated)
  FROM emitted v JOIN terminal t ON t.id=v.email_id ON CONFLICT DO NOTHING RETURNING *
), deliveries AS (
  INSERT INTO operation_deliveries(id,workspace_id,webhook_id,event_id,payload)
  SELECT public.row_id('whd'),p.workspace_id,w.id,p.id,
    jsonb_build_object('id',p.id,'workspaceId',p.workspace_id,'type',p.type,'region',p.region,'createdAt',p.created_at,'data',p.data)
  FROM published p JOIN operation_webhooks w ON w.workspace_id=p.workspace_id
  WHERE NOT w.paused AND w.event_types ? p.type AND (w.regions IS NULL OR p.region IS NULL OR w.regions ? p.region)
  ON CONFLICT DO NOTHING RETURNING id,workspace_id
), webhook_jobs AS (
  INSERT INTO jobs(id,workspace_id,type,payload) SELECT public.row_id('job'),workspace_id,'operation.webhook',jsonb_build_object('deliveryId',id,'generation',0) FROM deliveries RETURNING id
)
SELECT c.id, c.status::text AS status, c.error_code, (SELECT count(*)::int FROM webhook_jobs) AS webhooks, lease_ok.ok AS lease_ok
FROM lease_ok LEFT JOIN claimed c ON true"##;

static CLAIM_GROUP: Statement = Statement::send_write(
    "disp_r9_work_claim_group",
    CLAIM_GROUP_PARAMS,
    CLAIM_GROUP_SQL,
);

const RECORD_OUTCOMES_PARAMS: &[Type] = &[Type::JSONB, Type::TEXT];

/// `claim.ts recordOutcomes` for a live installation. `$1`: the outcome rows. `$2`: the status
/// ranks ([`rank_json`]). Deliberately **not** fenced by the partition lease or its epoch: an
/// attempt SES already answered must be recorded whoever holds the partition now. It is fenced by
/// `external_id` (one result per attempt), `dispatch_version` and the monotonic status rank.
const RECORD_OUTCOMES_SQL: &str = r##"WITH input AS (
  SELECT * FROM jsonb_to_recordset($1::jsonb)
    AS x(email_id text, workspace_id text, dispatch_version int, type text, provider_id text, event_id text, external_id text, data jsonb, error_code text, next_status text, next_rank int, public_type text, outcome_bit int, wait_ms float8)
), mail AS MATERIALIZED (
  SELECT e.id, e.workspace_id, e.status, e.error_code, e.region, e.dispatch_version FROM sending_emails e JOIN input x ON e.workspace_id = x.workspace_id AND e.id = x.email_id
  ORDER BY e.id FOR UPDATE
), inserted AS (
  INSERT INTO sending_email_events(id, workspace_id, email_id, type, provider_id, external_id, data, simulated, created_at)
  SELECT x.event_id, m.workspace_id, m.id, x.type, x.provider_id, x.external_id, x.data, false, clock_timestamp()
  FROM input x JOIN mail m ON m.id = x.email_id ORDER BY m.workspace_id,m.id ON CONFLICT DO NOTHING RETURNING *
), copies AS (
  UPDATE mail_forward_copies c SET ses_message_id = x.provider_id FROM input x
  WHERE x.type = 'accepted' AND x.provider_id IS NOT NULL AND c.workspace_id = x.workspace_id AND c.email_id = x.email_id AND c.ses_message_id IS NULL
), updated AS (
  UPDATE sending_emails e SET
    status = x.next_status, provider_id = coalesce(x.provider_id, e.provider_id),
    event_outcomes = e.event_outcomes | x.outcome_bit::smallint,
    error_code = CASE WHEN x.next_status='queued' THEN x.error_code WHEN x.type = 'accepted' THEN NULL ELSE coalesce(x.error_code, e.error_code) END,
    account_pause_started_at = CASE WHEN x.error_code='SES_ACCOUNT_SENDING_PAUSED' THEN coalesce(e.account_pause_started_at,clock_timestamp()) END,
    dispatch_version = CASE WHEN x.next_status = 'queued' THEN e.dispatch_version + 1 ELSE e.dispatch_version END,
    scheduled_at = CASE WHEN x.next_status = 'queued' THEN clock_timestamp() + x.wait_ms * interval '1 millisecond' ELSE e.scheduled_at END,
    attempt_started_at = CASE WHEN x.next_status = 'queued' THEN NULL ELSE e.attempt_started_at END,
    lease_until = NULL, updated_at = clock_timestamp()
  FROM input x JOIN inserted i ON i.email_id = x.email_id JOIN mail m ON m.id = x.email_id
  WHERE e.workspace_id = x.workspace_id AND e.id = x.email_id AND e.dispatch_version = x.dispatch_version
    AND ((x.next_status = 'queued' AND (m.status IN ('queued','attempting') OR (m.status='acceptance_unknown' AND m.error_code='INTERRUPTED_PROVIDER_ATTEMPT')))
      OR (x.next_status <> 'queued' AND x.next_rank >= ($2::text::jsonb ->> m.status)::int))
  RETURNING e.id, e.workspace_id, e.campaign_id, (m.status='acceptance_unknown' AND e.status='queued') AS recovered
), reopened AS (
  UPDATE sending_campaigns c SET state='sending',updated_at=clock_timestamp()
  FROM (SELECT workspace_id,campaign_id FROM updated WHERE recovered AND campaign_id IS NOT NULL) x WHERE c.workspace_id=x.workspace_id AND c.id=x.campaign_id AND c.state='done'
), published AS (
  INSERT INTO operation_events(id, workspace_id, type, region, created_at, data)
  SELECT i.id, i.workspace_id, x.public_type, m.region, i.created_at,
    x.data || jsonb_build_object('emailId', m.id, 'simulated', false) || CASE WHEN x.provider_id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('providerId', x.provider_id) END
  FROM inserted i JOIN input x ON x.event_id = i.id JOIN mail m ON m.id = i.email_id WHERE x.public_type IS NOT NULL ON CONFLICT DO NOTHING RETURNING *
), deliveries AS (
  INSERT INTO operation_deliveries(id,workspace_id,webhook_id,event_id,payload)
  SELECT public.row_id('whd'),p.workspace_id,w.id,p.id,
    jsonb_build_object('id',p.id,'workspaceId',p.workspace_id,'type',p.type,'region',p.region,'createdAt',p.created_at,'data',p.data)
  FROM published p JOIN operation_webhooks w ON w.workspace_id=p.workspace_id
  WHERE NOT w.paused AND w.event_types ? p.type AND (w.regions IS NULL OR p.region IS NULL OR w.regions ? p.region)
  ON CONFLICT DO NOTHING RETURNING id,workspace_id
), webhook_jobs AS (
  INSERT INTO jobs(id,workspace_id,type,payload) SELECT public.row_id('job'),workspace_id,'operation.webhook',jsonb_build_object('deliveryId',id,'generation',0) FROM deliveries RETURNING id
)
SELECT (SELECT count(*) FROM inserted)::int AS events, (SELECT count(*) FROM updated)::int AS updated, (SELECT count(*) FROM webhook_jobs)::int AS webhooks"##;

static RECORD_OUTCOMES: Statement = Statement::send_write(
    "disp_r9_work_record_outcomes",
    RECORD_OUTCOMES_PARAMS,
    RECORD_OUTCOMES_SQL,
);

const QUOTA_ELECT_PARAMS: &[Type] = &[Type::TEXT, Type::TEXT, Type::INT4];

/// `quota.ts ensureQuota`, first statement: elects this caller the refresher (a short fence in
/// `refresh_after`) or returns the sample another refresher published. `$3`: the refresh period.
static QUOTA_ELECT: Statement = Statement::write(
    "disp_r9_work_quota_elect",
    QUOTA_ELECT_PARAMS,
    r#"WITH elected AS (
  INSERT INTO provider_account_limits(aws_account_id,region,refresh_after) VALUES ($1,$2,clock_timestamp()+(least($3::int,10000) * interval '1 millisecond'))
  ON CONFLICT (aws_account_id,region) DO UPDATE SET refresh_after=clock_timestamp()+(least($3::int,10000) * interval '1 millisecond')
    WHERE (provider_account_limits.refresh_after IS NULL OR provider_account_limits.refresh_after <= clock_timestamp())
      AND (provider_account_limits.checked_at IS NULL OR provider_account_limits.max_send_rate <= 0 OR provider_account_limits.checked_at <= clock_timestamp()-($3::int * interval '1 millisecond'))
  RETURNING refresh_after::text AS fence)
SELECT fence,NULL::float8 AS checked_ms,NULL::float8 AS rate,NULL::float8 AS max,NULL::float8 AS sent,NULL::float8 AS customer,NULL::float8 AS age_ms FROM elected
UNION ALL
SELECT NULL::text AS fence,(extract(epoch FROM checked_at)*1000)::float8 AS checked_ms,max_send_rate::float8 AS rate,max_24_hour_send::float8 AS max,sent_last_24_hours::float8 AS sent,
  customer_sent_24_hours::float8 AS customer,(extract(epoch FROM clock_timestamp()-checked_at)*1000)::float8 AS age_ms
FROM provider_account_limits WHERE aws_account_id=$1 AND region=$2 AND max_send_rate > 0 AND isfinite(checked_at) AND checked_at > clock_timestamp()-($3::int * interval '1 millisecond')
LIMIT 1"#,
);

const QUOTA_SAVE_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::FLOAT8,
    Type::FLOAT8,
    Type::FLOAT8,
    Type::INT4,
];

/// `quota.ts ensureQuota`, second statement: publishes the sample, only while the election's
/// fence (`$3`) is still this caller's. `pricing_plan` is left as it is: `GetAccount`'s pricing
/// attributes are not read here.
static QUOTA_SAVE: Statement = Statement::write(
    "disp_r9_work_quota_save",
    QUOTA_SAVE_PARAMS,
    r#"UPDATE provider_account_limits SET checked_at=clock_timestamp(), refresh_after=clock_timestamp()+($7::int * interval '1 millisecond'),
  max_send_rate=$4,max_24_hour_send=$5,sent_last_24_hours=$6,customer_sent_24_hours=hosted_customer_day($1,$2,$6)
WHERE aws_account_id=$1 AND region=$2 AND refresh_after=$3::text::timestamptz
RETURNING (extract(epoch FROM checked_at)*1000)::float8 AS checked_ms, customer_sent_24_hours::float8 AS customer"#,
);

const READ_QUOTA_PARAMS: &[Type] = &[Type::TEXT, Type::TEXT, Type::INT4];

/// The published sample no older than `$3` milliseconds. Read-only: shadow mode and a caller that
/// lost a cold election use it.
static READ_QUOTA: Statement = Statement::read(
    "disp_r9_work_read_quota",
    READ_QUOTA_PARAMS,
    r#"SELECT (extract(epoch FROM checked_at)*1000)::float8 AS checked_ms,max_send_rate::float8 AS rate,max_24_hour_send::float8 AS max,sent_last_24_hours::float8 AS sent,
  customer_sent_24_hours::float8 AS customer,(extract(epoch FROM clock_timestamp()-checked_at)*1000)::float8 AS age_ms
FROM provider_account_limits WHERE aws_account_id=$1 AND region=$2 AND max_send_rate > 0 AND isfinite(checked_at) AND checked_at > clock_timestamp()-($3::int * interval '1 millisecond')
LIMIT 1"#,
);

const HYDRATE_SNAPSHOTS_PARAMS: &[Type] = &[Type::JSONB, Type::TEXT, Type::TEXT];

/// What a wave needs that the local queue row does not carry, for rows still `queued` at the
/// leased `dispatch_version`: the full snapshot of a row staged without its content (`hydrate`),
/// the account-pause mark, an earlier bulk refusal, the frozen review's claim inputs and the
/// workspace's sending connection for this account and region (`claim.ts leaseDue` `settings`).
/// `$1`: the rows. `$2`: region. `$3`: AWS account ID.
static HYDRATE_SNAPSHOTS: Statement = Statement::read(
    "disp_r9_work_hydrate_snapshots",
    HYDRATE_SNAPSHOTS_PARAMS,
    r#"SELECT e.id, CASE WHEN x.hydrate THEN e.snapshot END AS snapshot, e.error_code,
  (extract(epoch FROM e.account_pause_started_at)*1000)::float8 AS pause_started_ms,
  CASE WHEN e.dispatch_version > 0 THEN EXISTS (SELECT FROM sending_email_events v
    WHERE v.workspace_id=e.workspace_id AND v.email_id=e.id AND v.type='dispatch_deferred' AND v.data->>'code'='SES_BULK_REFUSED') ELSE false END AS bulk_refused,
  CASE WHEN e.review_id IS NOT NULL THEN (SELECT jsonb_build_object('binding',r.draft->'binding','requiredNotice',r.draft->'requiredNotice','topicId',r.draft->'topicId')
    FROM sending_campaign_reviews r WHERE r.workspace_id=e.workspace_id AND r.campaign_id=e.campaign_id AND r.id=e.review_id AND r.draft IS NOT NULL AND r.rendered IS NOT NULL
      AND EXISTS (SELECT FROM sending_review_recipients q WHERE q.review_id=e.review_id AND q.ordinal=e.review_ordinal AND NOT q.screen_rejected)) END AS review,
  CASE WHEN pc.workspace_id IS NOT NULL THEN to_jsonb(pc) END AS connection,
  nullif(coalesce((SELECT CASE WHEN s.phase<>'graded' THEN 'evaluation'
    WHEN s.growth_until>now() THEN 'growth' WHEN s.daily_limit IS NOT NULL OR s.step NOT IN ('ok','notice') THEN 'standing' ELSE '' END
    FROM sender_standing s WHERE s.workspace_id=e.workspace_id),'evaluation'),'') IS NOT NULL AS probation,
  coalesce(pc.kind='shared' AND NOT w.exempt_hosted_quotas,false) AS customer
FROM jsonb_to_recordset($1::jsonb) AS x(workspace_id text, id text, dispatch_version int, status text, hydrate boolean)
JOIN sending_emails e ON e.workspace_id=x.workspace_id AND e.id=x.id AND e.dispatch_version=x.dispatch_version AND e.status=x.status
LEFT JOIN regional_sending_connections pc ON pc.workspace_id=e.workspace_id AND pc.region=$2 AND pc.aws_account_id=$3
LEFT JOIN workspaces w ON w.id=e.workspace_id"#,
);

const CHECK_STATUS_PARAMS: &[Type] = &[Type::JSONB];

/// Where Postgres has each email a prior process left in `local_leased` / `pg_claiming`.
static CHECK_STATUS: Statement = Statement::read(
    "disp_r9_work_check_status",
    CHECK_STATUS_PARAMS,
    r#"SELECT e.id, e.status::text AS status, e.dispatch_version
FROM jsonb_to_recordset($1::jsonb) AS x(workspace_id text, id text)
JOIN sending_emails e ON e.workspace_id=x.workspace_id AND e.id=x.id"#,
);

const HOLD_UNSCREENED_PARAMS: &[Type] =
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8, Type::JSONB];

/// `dispatcher.ts dispatchReady`: mail queued without a usable screen verdict leaves the queue for
/// the screen sweep (`screened = false`). Fenced by the partition lease like the claim.
static HOLD_UNSCREENED: Statement = Statement::write(
    "disp_r9_work_hold_unscreened",
    HOLD_UNSCREENED_PARAMS,
    r#"WITH lease_ok AS MATERIALIZED (
  SELECT EXISTS (
    SELECT 1 FROM dispatch_partition_leases dpl
    WHERE dpl.partition_key = $1 AND dpl.owner_host = $2 AND dpl.owner_slot = $3 AND dpl.epoch = $4
      AND dpl.lease_until > clock_timestamp()
  ) AS ok
)
UPDATE sending_emails e SET screened = false, lease_until = NULL
FROM jsonb_to_recordset($5::jsonb) x(workspace_id text, id text, version int, status text)
WHERE (SELECT ok FROM lease_ok) AND e.workspace_id = x.workspace_id AND e.id = x.id AND e.dispatch_version = x.version AND e.status = x.status
RETURNING e.id"#,
);

const FINISH_CAMPAIGNS_PARAMS: &[Type] = &[Type::JSONB];

/// `core/states.ts finishCampaigns`: a campaign whose last row left the queue becomes `done`. It
/// takes only campaign rows, after the statement that moved the email rows.
static FINISH_CAMPAIGNS: Statement = Statement::write(
    "disp_r9_work_finish_campaigns",
    FINISH_CAMPAIGNS_PARAMS,
    r#"UPDATE sending_campaigns c SET state='done',updated_at=clock_timestamp()
FROM (SELECT workspace_id, campaign_id FROM jsonb_to_recordset($1::jsonb) AS r(workspace_id text, campaign_id text)) x
WHERE c.workspace_id=x.workspace_id AND c.id=x.campaign_id AND c.state='sending' AND c.expanded=c.total
  AND NOT EXISTS (SELECT 1 FROM sending_emails e WHERE e.workspace_id=c.workspace_id AND e.campaign_id=c.id AND e.status IN ('queued','attempting'))
RETURNING c.id"#,
);

/// Every Postgres statement owned by `worker.rs` (prefix `disp_r9_work_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &CLAIM_GROUP,
        &RECORD_OUTCOMES,
        &QUOTA_ELECT,
        &QUOTA_SAVE,
        &READ_QUOTA,
        &HYDRATE_SNAPSHOTS,
        &CHECK_STATUS,
        &HOLD_UNSCREENED,
        &FINISH_CAMPAIGNS,
    ]
}
// ── Runtime state ────────────────────────────────────────────────────────────────────────────

#[derive(Default)]
struct Counters {
    dequeued: AtomicU64,
    claimed_attempting: AtomicU64,
    claim_lost: AtomicU64,
    sent_single: AtomicU64,
    sent_bulk_calls: AtomicU64,
    sent_bulk_entries: AtomicU64,
    accepted: AtomicU64,
    rejected: AtomicU64,
    throttled: AtomicU64,
    deferred: AtomicU64,
    acceptance_unknown: AtomicU64,
    recorded: AtomicU64,
    dlq_enqueued: AtomicU64,
    dlq_resolved: AtomicU64,
    shadow_simulated: AtomicU64,
    unsupported: AtomicU64,
}

fn add(counter: &AtomicU64, count: usize) {
    counter.fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
}

fn read(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

/// What a wave's provider answers ask of the partition's pacing (`dispatcher.ts pacedSender`),
/// applied to the SQLite token bucket by the main loop before its next dequeue so that only one
/// task ever rewrites a partition's bucket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GateFeedback {
    brake_transactional: bool,
    brake_marketing: bool,
    accepted: bool,
    acceptance_unknown: bool,
    account_paused: bool,
    provider_answered: bool,
    daily_exhausted: bool,
    bulk_refused: bool,
}

impl GateFeedback {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn merge(&mut self, other: &Self) {
        self.brake_transactional |= other.brake_transactional;
        self.brake_marketing |= other.brake_marketing;
        self.accepted |= other.accepted;
        self.acceptance_unknown |= other.acceptance_unknown;
        self.account_paused |= other.account_paused;
        self.provider_answered |= other.provider_answered;
        self.daily_exhausted |= other.daily_exhausted;
        self.bulk_refused |= other.bulk_refused;
    }
}

#[derive(Default)]
struct PartitionGate {
    feedback: GateFeedback,
    /// Nothing is dequeued for the partition before this.
    not_before: Option<Instant>,
    /// No quota refresh is tried before this.
    quota_retry_at: Option<Instant>,
    /// Shadow mode reads the published quota sample again after this.
    shadow_quota_at: Option<Instant>,
    refusal_logged: bool,
}

/// The claim's configuration-driven parameters (`claim.ts claimCtes`).
struct ClaimPolicy {
    receiving: String,
    platform: String,
    platform_workspace: Option<String>,
    /// The hosted settings these were built from were all read. When false, a row whose claim
    /// depends on the platform sender policy or the platform workspace is left to TypeScript.
    exact: bool,
}

struct WorkerInner {
    owned: Arc<Owned>,
    store: Arc<DispatchStore>,
    leases: Arc<LeaseManager>,
    node_id: String,
    worker_id: String,
    mode: DispatchMode,
    slot: DispatchSlot,
    tag_prefix: DispatchTagPrefix,
    claim_batch: usize,
    poll_active: Duration,
    poll_idle: Duration,
    rate_factor: f64,
    target_rate: Option<u32>,
    bulk_send: bool,
    customer_share_percent: f64,
    daily_headroom_percent: f64,
    policy: Option<ClaimPolicy>,
    permits: Arc<Semaphore>,
    counters: Counters,
    gates: Mutex<HashMap<String, PartitionGate>>,
    /// Outcomes Postgres did not take and SQLite's `dlq` did not take either; tried again at
    /// every replay.
    unparked: Mutex<Vec<NewDlqEntry>>,
    dlq_running: AtomicBool,
    active_waves: Arc<AtomicUsize>,
}

/// RAII counter guard for one dispatched wave spawned into the worker's `JoinSet`.
/// Incrementing before `spawn` ensures a wave aborted before its first poll is still counted
/// while queued and decremented on completion, abort, or panic.
pub(crate) struct ActiveWaveGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveWaveGuard {
    pub(crate) fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for ActiveWaveGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Concurrent paced dispatch worker pool consuming [`DispatchStore`].
pub(crate) struct WorkerPool {
    inner: Arc<WorkerInner>,
}

impl WorkerPool {
    pub(crate) fn new(
        owned: Arc<Owned>,
        config: &DispatchConfig,
        store: Arc<DispatchStore>,
        leases: Arc<LeaseManager>,
        node_id: String,
    ) -> Self {
        let policy = claim_policy(&owned.settings);
        let worker_id = format!("{node_id}:{}", config.slot.as_str());
        let concurrency = config.concurrency.clamp(1, Semaphore::MAX_PERMITS);
        Self {
            inner: Arc::new(WorkerInner {
                owned,
                store,
                leases,
                node_id,
                worker_id,
                mode: config.mode,
                slot: config.slot,
                tag_prefix: config.tag_prefix,
                claim_batch: config.claim_batch.max(1),
                poll_active: Duration::from_millis(config.poll_active_ms.max(10)),
                poll_idle: Duration::from_millis(config.poll_idle_ms.max(10)),
                rate_factor: config.rate_factor,
                target_rate: config.target_rate,
                bulk_send: config.bulk_send,
                customer_share_percent: config.customer_share_percent,
                daily_headroom_percent: config.daily_headroom_percent,
                policy,
                permits: Arc::new(Semaphore::new(concurrency)),
                counters: Counters::default(),
                gates: Mutex::new(HashMap::new()),
                unparked: Mutex::new(Vec::new()),
                dlq_running: AtomicBool::new(false),
                active_waves: Arc::new(AtomicUsize::new(0)),
            }),
        }
    }

    /// Shared counter of currently active dispatch waves in `run_on`.
    #[must_use]
    pub(crate) fn active_waves(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.inner.active_waves)
    }

    /// Runs startup recovery/replay (in `On` mode) and then drives paced dispatch waves, local
    /// lease heartbeats, and DLQ replay until `shutdown` triggers; drains all in-flight SESv2
    /// waves before returning. In `Shadow` mode runs strictly zero PG writes and zero SES calls.
    pub(crate) async fn run(&self, mut shutdown: ShutdownSignal) {
        match self.inner.mode {
            DispatchMode::Off => shutdown.wait().await,
            DispatchMode::Shadow => self.inner.run_shadow(shutdown).await,
            DispatchMode::On => Arc::clone(&self.inner).run_on(shutdown).await,
        }
    }

    /// Replays leftover `pg_recording` leases and open `dlq` entries from a prior crash before
    /// starting dequeue.
    #[allow(dead_code)]
    pub(crate) async fn recover_and_replay(&self) -> Result<(), WorkerError> {
        self.inner.recover_and_replay().await
    }

    /// Epoch-fenced `claimGroup` (`queued -> attempting`) in Postgres.
    #[allow(dead_code)]
    pub(crate) async fn claim_group(
        &self,
        lease: &OwnedLease,
        region: &str,
        inputs_json: &Value,
    ) -> Result<ClaimGroupResult, WorkerError> {
        self.inner
            .claim_group(lease, region, inputs_json)
            .await
            .map(|(result, _)| result)
            .map_err(ClaimFailure::error)
    }

    /// Idempotent, external-ID-deduplicated `recordOutcomes` writeback (no `epoch` check; retries
    /// 3× with backoff + bisection on conflict).
    #[allow(dead_code)]
    pub(crate) async fn record_outcomes(
        &self,
        outcomes: &[StagedOutcome],
    ) -> Result<RecordResult, WorkerError> {
        guard_live(self.inner.mode)?;
        let report = self.inner.record_detailed(outcomes).await;
        match report.error {
            Some(error) => Err(error),
            None => Ok(report.result),
        }
    }

    /// Refreshes `provider_account_limits` via the existing `refresh_after` election fence using
    /// `sends::sesv2::get_account` and syncs the updated account [`TokenBucket`] into SQLite.
    #[allow(dead_code)]
    pub(crate) async fn ensure_quota(
        &self,
        partition: &PartitionKey,
        creds: &AwsCredentials,
        endpoint: SesEndpoint<'_>,
    ) -> Result<Option<TokenBucket>, WorkerError> {
        self.inner.ensure_quota(partition, creds, endpoint).await
    }

    /// Attempts to replay up to `limit` unresolved `dlq` rows back to Postgres.
    #[allow(dead_code)]
    pub(crate) async fn flush_dlq_once(&self, limit: usize) -> Result<usize, WorkerError> {
        self.inner.flush_dlq_once(limit).await
    }

    #[allow(dead_code)]
    #[must_use]
    pub(crate) fn stats(&self) -> WorkerStats {
        self.inner.stats()
    }
}

/// Shadow mode makes no Postgres write and no SES call: every entry point that could refuses.
fn guard_live(mode: DispatchMode) -> Result<(), WorkerError> {
    if mode.is_on() {
        Ok(())
    } else {
        Err(WorkerError::ShadowMode)
    }
}

/// Why a claim statement gave no result.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ClaimFailure {
    /// Shadow mode, or a configuration the claim's parameters cannot be built from.
    Refused(WorkerError),
    /// Postgres answered with an error: the statement changed nothing.
    RolledBack {
        error: WorkerError,
        ms: u64,
        database_code: Option<String>,
    },
    /// No answer came back: the claim may have committed.
    Unknown {
        ms: u64,
        database_code: Option<String>,
    },
}

impl ClaimFailure {
    fn error(self) -> WorkerError {
        match self {
            Self::Refused(error) | Self::RolledBack { error, .. } => error,
            Self::Unknown { .. } => WorkerError::Database,
        }
    }
}

fn is_conflict(failure: &Failure) -> bool {
    matches!(failure.database_code.as_deref(), Some("40P01" | "40001"))
}

/// A failure that says nothing about the statement: the database was briefly unavailable, or the
/// answer was lost. Safe to retry only for an idempotent statement.
fn is_transient(failure: &Failure) -> bool {
    matches!(failure.code, "DATABASE_UNAVAILABLE" | "SEND_RESULT_UNKNOWN")
}

fn db_error(failure: Failure) -> WorkerError {
    if is_conflict(&failure) {
        WorkerError::DatabaseConflict
    } else {
        WorkerError::Database
    }
}

/// The SQLSTATE of a failure, for a log line. Never the database's message.
fn sqlstate(failure: &Failure) -> Value {
    failure
        .database_code
        .as_deref()
        .map_or(Value::Null, Value::from)
}

fn log_store(action: &'static str, error: crate::dispatch::store::StoreError) {
    let code = match error {
        crate::dispatch::store::StoreError::Sqlite { code } => {
            code.map_or(Value::Null, Value::from)
        }
        _ => Value::Null,
    };
    crate::log::write(
        "warn",
        vec![
            ("code", "DISPATCH_STORE_FAILED".into()),
            ("action", action.into()),
            ("error", error.to_string().into()),
            ("sqliteCode", code),
        ],
    );
}

/// What a wave decided about its outcomes, by position in the batch it was given.
struct RecordReport {
    result: RecordResult,
    failed: Vec<usize>,
    error: Option<WorkerError>,
}

/// The provider's answers for one wave, in the order of the emails sent.
struct SendReport {
    outcomes: Vec<StagedOutcome>,
    /// SES refused a whole bulk call (`dispatcher.ts`: every entry `SES_BULK_REFUSED`).
    bulk_refused: bool,
}

impl WorkerInner {
    fn stats(&self) -> WorkerStats {
        let c = &self.counters;
        WorkerStats {
            dequeued: read(&c.dequeued),
            claimed_attempting: read(&c.claimed_attempting),
            claim_lost: read(&c.claim_lost),
            sent_single: read(&c.sent_single),
            sent_bulk_calls: read(&c.sent_bulk_calls),
            sent_bulk_entries: read(&c.sent_bulk_entries),
            accepted: read(&c.accepted),
            rejected: read(&c.rejected),
            throttled: read(&c.throttled),
            deferred: read(&c.deferred),
            acceptance_unknown: read(&c.acceptance_unknown),
            recorded: read(&c.recorded),
            dlq_enqueued: read(&c.dlq_enqueued),
            dlq_resolved: read(&c.dlq_resolved),
            shadow_simulated: read(&c.shadow_simulated),
            in_flight_ses: crate::sends::ses_in_flight(),
        }
    }

    fn log_stats(&self) {
        let c = &self.counters;
        crate::log::write(
            "info",
            vec![
                ("code", "DISPATCH_WORKER_STATS".into()),
                ("mode", self.mode.as_str().into()),
                ("dequeued", read(&c.dequeued).into()),
                ("attempting", read(&c.claimed_attempting).into()),
                ("claimLost", read(&c.claim_lost).into()),
                ("sentSingle", read(&c.sent_single).into()),
                ("sentBulkCalls", read(&c.sent_bulk_calls).into()),
                ("sentBulkEntries", read(&c.sent_bulk_entries).into()),
                ("accepted", read(&c.accepted).into()),
                ("rejected", read(&c.rejected).into()),
                ("throttled", read(&c.throttled).into()),
                ("deferred", read(&c.deferred).into()),
                ("acceptanceUnknown", read(&c.acceptance_unknown).into()),
                ("recorded", read(&c.recorded).into()),
                ("dlqEnqueued", read(&c.dlq_enqueued).into()),
                ("dlqResolved", read(&c.dlq_resolved).into()),
                ("unsupported", read(&c.unsupported).into()),
                ("shadowSimulated", read(&c.shadow_simulated).into()),
                ("sesInFlight", crate::sends::ses_in_flight().into()),
            ],
        );
    }

    fn with_gate<T>(&self, key: &str, change: impl FnOnce(&mut PartitionGate) -> T) -> T {
        let mut gates = self.gates.lock().unwrap_or_else(PoisonError::into_inner);
        change(gates.entry(key.to_owned()).or_default())
    }

    fn defer_partition(&self, key: &str, wait: Duration) {
        let until = Instant::now() + wait;
        self.with_gate(key, |gate| gate.not_before = Some(until));
    }

    fn push_feedback(&self, key: &str, feedback: &GateFeedback) {
        if !feedback.is_empty() {
            self.with_gate(key, |gate| gate.feedback.merge(feedback));
        }
    }

    // ── Main loops ───────────────────────────────────────────────────────────────────────────

    async fn run_on(self: Arc<Self>, mut shutdown: ShutdownSignal) {
        // Outcomes a prior process staged are replayed before anything new is dequeued.
        loop {
            if shutdown.is_triggered() {
                return;
            }
            match self.recover_and_replay().await {
                Ok(()) => break,
                Err(error) => {
                    crate::log::write(
                        "warn",
                        vec![
                            ("code", "DISPATCH_RECOVERY_RETRY".into()),
                            ("error", error.code().into()),
                        ],
                    );
                    tokio::select! {
                        () = shutdown.wait() => return,
                        () = sleep(QUOTA_RETRY) => {}
                    }
                }
            }
        }
        if self.policy.is_none() {
            // Without PUBLIC_URL the claim's sender and approval policies cannot be built: nothing
            // is dequeued, and what was already sent is still recorded and replayed.
            crate::log::write(
                "error",
                vec![("code", "DISPATCH_PUBLIC_URL_REQUIRED".into())],
            );
        }

        let mut waves: JoinSet<()> = JoinSet::new();
        let mut next_dlq = Instant::now() + DLQ_RETRY_INTERVAL;
        let mut next_stats = Instant::now() + STATS_INTERVAL;
        while !shutdown.is_triggered() {
            while let Some(done) = waves.try_join_next() {
                note_task(&done);
            }
            let now = Instant::now();
            if now >= next_dlq {
                next_dlq = now + DLQ_RETRY_INTERVAL;
                self.spawn_dlq_flush(&mut waves);
            }
            if now >= next_stats {
                next_stats = now + STATS_INTERVAL;
                self.log_stats();
            }
            let held = if self.policy.is_some() {
                self.leases.snapshot_leases()
            } else {
                Vec::new()
            };
            let mut progressed = false;
            for lease in &held {
                if shutdown.is_triggered() {
                    break;
                }
                if lease.is_fresh_at(Instant::now()) && self.step_partition(lease, &mut waves).await
                {
                    progressed = true;
                }
            }
            let delay = if progressed {
                LOCAL_POLL_ACTIVE
            } else if held.is_empty() {
                self.poll_idle
            } else {
                LOCAL_POLL_IDLE
            };
            tokio::select! {
                () = shutdown.wait() => {}
                () = sleep(delay) => {}
                Some(done) = waves.join_next(), if !waves.is_empty() => note_task(&done),
            }
        }

        // In-flight waves finish: their SES calls are answered and their outcomes recorded.
        while let Some(done) = waves.join_next().await {
            note_task(&done);
        }
        if let Err(error) = self.flush_dlq_once(DLQ_REPLAY_BATCH).await {
            crate::log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_DLQ_FLUSH_FAILED".into()),
                    ("error", error.code().into()),
                ],
            );
        }
        self.log_stats();
    }

    fn spawn_dlq_flush(self: &Arc<Self>, waves: &mut JoinSet<()>) {
        if self.dlq_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let inner = Arc::clone(self);
        waves.spawn(async move {
            let flushed = inner.flush_dlq_once(DLQ_REPLAY_BATCH).await;
            inner.dlq_running.store(false, Ordering::Release);
            if let Err(error) = flushed {
                crate::log::write(
                    "warn",
                    vec![
                        ("code", "DISPATCH_DLQ_FLUSH_FAILED".into()),
                        ("error", error.code().into()),
                    ],
                );
            }
        });
    }

    /// One pass over a held partition: refresh its pacing state, dequeue what its token bucket
    /// allows now and start a wave for it. True when a wave was started.
    async fn step_partition(self: &Arc<Self>, lease: &OwnedLease, waves: &mut JoinSet<()>) -> bool {
        let partition = &lease.partition;
        let key = partition.as_str();
        let now = Instant::now();
        if self.with_gate(key, |gate| gate.not_before.is_some_and(|until| until > now)) {
            return false;
        }
        // The platform credentials send for the platform's own account only (or an explicit
        // partition when no platform account is configured; config validation also rejects that
        // combination on discovery at startup).
        let settings = &self.owned.settings;
        let account_refused = match settings.platform_aws_account.as_deref() {
            Some(account) => account != partition.account_id(),
            None => !self.leases.is_explicit(partition),
        };
        if account_refused {
            let logged = self.with_gate(key, |gate| {
                std::mem::replace(&mut gate.refusal_logged, true)
            });
            if !logged {
                crate::log::write(
                    "warn",
                    vec![
                        ("code", "DISPATCH_PARTITION_ACCOUNT_REFUSED".into()),
                        ("partition", key.into()),
                    ],
                );
            }
            self.defer_partition(key, self.poll_idle);
            return false;
        }
        let Some(creds) = settings.aws_credentials.clone() else {
            self.defer_partition(key, self.poll_idle);
            return false;
        };
        let Some(bucket) = self.partition_bucket(partition, &creds).await else {
            self.defer_partition(key, QUOTA_RETRY);
            return false;
        };
        let available = self.permits.available_permits();
        if available == 0 {
            return false;
        }
        let now_ms = clock::unix_ms();
        let rate = target_rate(
            &bucket,
            now_ms,
            partition.shard(),
            self.rate_factor,
            self.target_rate,
        );
        let limit = wave_limit(self.claim_batch, rate).min(available);
        let wanted = u32::try_from(limit).unwrap_or(u32::MAX);
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_many_owned(wanted) else {
            return false;
        };
        let request =
            self.dequeue_request(key, lease.epoch, partition.shard(), limit, rate, now_ms);
        let batch = match self.store.dequeue_batch(request).await {
            Ok(batch) => batch,
            Err(error) => {
                log_store("dequeue", error);
                self.defer_partition(key, self.poll_active);
                return false;
            }
        };
        if batch.rows.is_empty() {
            if let Some(ready_at) = batch.next_ready_at_ms {
                let wait = ready_at.saturating_sub(now_ms).clamp(1, 1_000);
                self.defer_partition(key, Duration::from_millis(wait.unsigned_abs()));
            }
            return false;
        }
        add(&self.counters.dequeued, batch.rows.len());
        let inner = Arc::clone(self);
        let lease = lease.clone();
        let rows = batch.rows;
        let wave_guard = ActiveWaveGuard::enter(Arc::clone(&self.active_waves));
        waves.spawn(async move {
            let _wave_guard = wave_guard;
            inner.dispatch_wave(&lease, &creds, &bucket, rows).await;
            drop(permit);
        });
        true
    }

    fn dequeue_request(
        &self,
        key: &str,
        epoch: i64,
        shard: Option<ShardSpec>,
        limit: usize,
        rate: f64,
        now_ms: i64,
    ) -> DequeueRequest {
        DequeueRequest {
            partition_key: key.to_owned(),
            limit,
            max_recipients: wave_recipients(rate),
            now_ms,
            worker_id: self.worker_id.clone(),
            host_id: self.node_id.clone(),
            slot: self.slot,
            pg_epoch: epoch,
            lease_ttl_ms: LOCAL_LEASE_TTL_MS,
            rate_factor: self.rate_factor,
            target_rate: self.target_rate,
            tx_reserve_percent: TX_RESERVE_PERCENT,
            daily_headroom_percent: self.daily_headroom_percent,
            shard,
            bypass_bucket: false,
        }
    }

    /// The partition's token bucket with this pass's provider feedback applied and its quota
    /// sample refreshed when due. Nothing while there is no sample recent enough to pace on.
    async fn partition_bucket(
        &self,
        partition: &PartitionKey,
        creds: &AwsCredentials,
    ) -> Option<TokenBucket> {
        let key = partition.as_str();
        let scope = bucket_scope_key(partition);
        let mut bucket = match self
            .store
            .get_token_bucket(TokenBucketScope::Account, scope)
            .await
        {
            Ok(bucket) => bucket,
            Err(error) => {
                log_store("get_token_bucket", error);
                return None;
            }
        };
        let feedback = self.with_gate(key, |gate| std::mem::take(&mut gate.feedback));
        if !feedback.is_empty() {
            match bucket.as_mut() {
                Some(existing) => {
                    apply_feedback(existing, &feedback, clock::unix_ms());
                    if let Err(error) = self.store.upsert_token_bucket(existing.clone()).await {
                        log_store("upsert_token_bucket", error);
                    }
                }
                // No bucket to brake yet: keep the feedback for the one the first sample makes.
                None => self.push_feedback(key, &feedback),
            }
        }
        let now_ms = clock::unix_ms();
        let due = bucket
            .as_ref()
            .is_none_or(|bucket| quota_due(bucket, now_ms));
        let now = Instant::now();
        let backing_off = self.with_gate(key, |gate| {
            gate.quota_retry_at.is_some_and(|until| until > now)
        });
        if due && !backing_off {
            let endpoint = SesEndpoint::Aws {
                region: partition.region(),
            };
            match self.ensure_quota(partition, creds, endpoint).await {
                Ok(Some(fresh)) => bucket = Some(fresh),
                Ok(None) | Err(_) => {
                    // The previous sample keeps pacing while it is recent (quota.ts QUOTA_STALE_MS).
                    self.with_gate(key, |gate| gate.quota_retry_at = Some(now + QUOTA_RETRY));
                    crate::log::write(
                        "warn",
                        vec![
                            ("code", "SES_QUOTA_REFRESH_FAILED".into()),
                            ("partition", key.into()),
                        ],
                    );
                }
            }
        }
        bucket.filter(|bucket| sample_usable(bucket, clock::unix_ms()))
    }

    async fn run_shadow(&self, mut shutdown: ShutdownSignal) {
        let mut next_stats = Instant::now() + STATS_INTERVAL;
        while !shutdown.is_triggered() {
            let mut progressed = false;
            for found in self.leases.snapshot_shadow_partitions() {
                if shutdown.is_triggered() {
                    break;
                }
                if self
                    .shadow_step(&found.partition, found.max_send_rate)
                    .await
                {
                    progressed = true;
                }
            }
            if Instant::now() >= next_stats {
                next_stats = Instant::now() + STATS_INTERVAL;
                self.log_stats();
            }
            let delay = if progressed {
                LOCAL_POLL_ACTIVE
            } else {
                self.poll_active
            };
            tokio::select! {
                () = shutdown.wait() => {}
                () = sleep(delay) => {}
            }
        }
        self.log_stats();
    }

    /// Shadow mode's whole effect on one partition: read the published quota sample (read-only),
    /// pace local shadow rows through the same token bucket, count them and delete them locally.
    async fn shadow_step(&self, partition: &PartitionKey, discovered_rate: Option<f64>) -> bool {
        let key = partition.as_str();
        let now = Instant::now();
        if self.with_gate(key, |gate| gate.not_before.is_some_and(|until| until > now)) {
            return false;
        }
        let fallback = discovered_rate
            .filter(|rate| rate.is_finite() && *rate > 0.0)
            .unwrap_or(SHADOW_DEFAULT_RATE);
        let rate = self
            .shadow_bucket(partition, fallback)
            .await
            .unwrap_or(fallback);
        let now_ms = clock::unix_ms();
        let limit = wave_limit(self.claim_batch, rate);
        let request = self.dequeue_request(key, 0, partition.shard(), limit, rate, now_ms);
        let batch = match self.store.dequeue_batch(request).await {
            Ok(batch) => batch,
            Err(error) => {
                log_store("dequeue", error);
                self.defer_partition(key, self.poll_idle);
                return false;
            }
        };
        if batch.rows.is_empty() {
            return false;
        }
        let ids: Vec<String> = batch
            .rows
            .into_iter()
            .map(|(queue, _)| queue.email_id)
            .collect();
        add(&self.counters.shadow_simulated, ids.len());
        self.drop_local(ids).await;
        true
    }

    /// Seeds or refreshes the local shadow bucket from the published sample, at most once a
    /// minute. Returns the rate it paces at. Reads Postgres, never writes it, never calls SES.
    async fn shadow_bucket(&self, partition: &PartitionKey, fallback: f64) -> Option<f64> {
        let key = partition.as_str();
        let scope = bucket_scope_key(partition);
        let existing = self
            .store
            .get_token_bucket(TokenBucketScope::Account, scope.clone())
            .await
            .ok()
            .flatten();
        let now = Instant::now();
        let due = self.with_gate(key, |gate| {
            let due = gate.shadow_quota_at.is_none_or(|at| at <= now);
            if due {
                gate.shadow_quota_at = Some(now + SHADOW_QUOTA_INTERVAL);
            }
            due
        });
        if !due && let Some(bucket) = existing.as_ref() {
            return Some(bucket.refill_per_sec).filter(|rate| *rate > 0.0);
        }
        let (account, region) = (partition.account_id(), partition.region());
        let now_ms = clock::unix_ms();
        let published = match self
            .owned
            .db
            .query(&READ_QUOTA, &[&account, &region, &SHADOW_QUOTA_MAX_AGE_MS])
            .await
        {
            Ok(rows) => rows.first().and_then(|row| read_sample(row).ok()),
            Err(_) => None,
        };
        let sample = match (published, existing.as_ref()) {
            (Some(sample), _) => sample,
            (None, Some(bucket)) => {
                return Some(bucket.refill_per_sec).filter(|rate| *rate > 0.0);
            }
            // Nothing published yet: pace at the discovered rate until a sample can be read.
            (None, None) => QuotaSample {
                rate: fallback,
                max_24h: None,
                sent_24h: 0.0,
                customer_sent: 0.0,
                checked_ms: 0,
                age_ms: 0,
                from_provider: false,
            },
        };
        let bucket = observe_quota(existing, &scope, &sample, now_ms, QUOTA_REFRESH_MS);
        let rate = bucket.refill_per_sec;
        if let Err(error) = self.store.upsert_token_bucket(bucket).await {
            log_store("upsert_token_bucket", error);
        }
        Some(rate).filter(|rate| *rate > 0.0)
    }

    // ── Local store helpers ──────────────────────────────────────────────────────────────────

    /// Deletes settled or handed-back emails from the local queue. Postgres decides what happens
    /// to them next: a row still `queued` there is staged again once its staging lease ends.
    async fn drop_local(&self, ids: Vec<String>) {
        if ids.is_empty() {
            return;
        }
        if let Err(error) = self.store.complete_emails(ids).await {
            log_store("complete_emails", error);
        }
    }

    async fn requeue_local(&self, ids: Vec<String>, wait_ms: i64) {
        if ids.is_empty() {
            return;
        }
        let now_ms = clock::unix_ms();
        let available_at = now_ms.saturating_add(wait_ms);
        if let Err(error) = self.store.requeue_local(ids, available_at, now_ms).await {
            log_store("requeue_local", error);
        }
    }

    async fn set_phase(&self, lease_ids: Vec<String>, phase: LeasePhase) {
        if lease_ids.is_empty() {
            return;
        }
        if let Err(error) = self
            .store
            .set_lease_phase(lease_ids, phase, clock::unix_ms())
            .await
        {
            // Postgres stays the source of truth: a phase that was not written only changes what
            // a restart finds, and every phase short of `pg_recording` is never resent.
            log_store("set_lease_phase", error);
        }
    }

    /// Parks outcomes Postgres did not take. What SQLite does not take either stays in memory
    /// for the next replay; its staged copy in `leases` also survives a restart.
    async fn park(&self, entries: Vec<NewDlqEntry>) {
        if entries.is_empty() {
            return;
        }
        let count = entries.len();
        match self
            .store
            .move_to_dlq(entries.clone(), clock::unix_ms())
            .await
        {
            Ok(_) => add(&self.counters.dlq_enqueued, count),
            Err(error) => {
                log_store("move_to_dlq", error);
                crate::log::write(
                    "error",
                    vec![
                        ("code", "DISPATCH_OUTCOME_PARK_FAILED".into()),
                        ("count", count.into()),
                    ],
                );
                self.unparked
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend(entries);
            }
        }
    }

    // ── Wave ─────────────────────────────────────────────────────────────────────────────────

    /// One wave: hydrate and prepare the dequeued rows, claim them in one fenced statement, send
    /// each claimed email once, stage the answers locally, record them in one statement.
    async fn dispatch_wave(
        &self,
        lease: &OwnedLease,
        creds: &AwsCredentials,
        bucket: &TokenBucket,
        rows: Vec<(QueueRow, LeaseRow)>,
    ) {
        let started = Instant::now();
        let partition = &lease.partition;
        let key = partition.as_str();
        let all_ids: Vec<String> = rows
            .iter()
            .map(|(queue, _)| queue.email_id.clone())
            .collect();
        let Some(policy) = self.policy.as_ref() else {
            self.drop_local(all_ids).await;
            return;
        };

        let mut hydrated = match self.hydrate(partition, &rows).await {
            Ok(hydrated) => hydrated,
            Err(failure) => {
                crate::log::write(
                    "warn",
                    vec![
                        ("code", "DISPATCH_HYDRATE_FAILED".into()),
                        ("partition", key.into()),
                        ("count", all_ids.len().into()),
                        ("sqlstate", sqlstate(&failure)),
                    ],
                );
                self.requeue_local(all_ids, WAVE_RETRY_MS).await;
                return;
            }
        };
        let settings = &self.owned.settings;
        let override_rows = self
            .owned
            .shared
            .overrides
            .load(OverrideExec::Pool(&self.owned.db), true)
            .await;
        let hosted = settings.hosted_send.as_ref();
        let context = PrepareContext {
            partition,
            tag_prefix: self.tag_prefix,
            policy_config: PolicyConfig {
                // Without the hosted send settings the strictest policy is assumed: content rules
                // on and no trusted tier, so only mail whose stored verdict already covers it goes.
                hosted_screen: hosted.is_none_or(|hosted| hosted.hosted_screen),
                trusted_pool: hosted.is_some_and(|hosted| hosted.trusted_pool),
                builtin_domain: settings.builtin_domain.as_deref(),
            },
            screen_exact: hosted.is_some(),
            claim_exact: policy.exact,
            override_rows: &override_rows,
            bulk_send: self.bulk_send,
        };

        let mut sendable: Vec<Prepared> = Vec::new();
        let mut dropped: Vec<String> = Vec::new();
        let mut unsupported: HashMap<&'static str, usize> = HashMap::new();
        let mut unscreened: Vec<Value> = Vec::new();
        let mut corrupt: Vec<NewDlqEntry> = Vec::new();
        let mut share_wait: Vec<String> = Vec::new();
        let mut share_left = customer_share_left(bucket, self.customer_share_percent);
        for (queue, local) in &rows {
            let Some(meta) = hydrated.remove(&queue.email_id) else {
                // No longer queued at this dispatch version: canceled, or taken by another host.
                dropped.push(queue.email_id.clone());
                continue;
            };
            match prepare_row(&context, queue, local, meta) {
                Verdict::Send(prepared) => {
                    if prepared.kind == SesEmailKind::Marketing
                        && prepared.customer
                        && let Some(left) = share_left.as_mut()
                    {
                        let cost = prepared.recipients as f64;
                        if cost > *left {
                            share_wait.push(prepared.email_id);
                            continue;
                        }
                        *left -= cost;
                    }
                    sendable.push(*prepared);
                }
                Verdict::Unsupported(why) => {
                    *unsupported.entry(why.as_str()).or_default() += 1;
                    dropped.push(queue.email_id.clone());
                }
                Verdict::HoldUnscreened => {
                    unscreened.push(json!({
                        "workspace_id": queue.workspace_id,
                        "id": queue.email_id,
                        "version": queue.dispatch_version,
                        "status": "queued",
                    }));
                    dropped.push(queue.email_id.clone());
                }
                Verdict::Corrupt(code) => corrupt.push(NewDlqEntry {
                    email_id: queue.email_id.clone(),
                    workspace_id: queue.workspace_id.clone(),
                    partition_key: queue.partition_key.clone(),
                    dispatch_version: queue.dispatch_version,
                    reason: DlqReason::PayloadCorrupt,
                    outcome_json: None,
                    provider_id: None,
                    error_code: Some(code.to_owned()),
                }),
            }
        }
        if !unsupported.is_empty() {
            let total: usize = unsupported.values().sum();
            add(&self.counters.unsupported, total);
            let reasons: Map<String, Value> = unsupported
                .iter()
                .map(|(why, count)| ((*why).to_owned(), Value::from(*count)))
                .collect();
            crate::log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_ROW_UNSUPPORTED".into()),
                    ("partition", key.into()),
                    ("count", total.into()),
                    ("reasons", Value::Object(reasons)),
                ],
            );
        }
        if !unscreened.is_empty() {
            self.hold_unscreened(lease, unscreened).await;
        }
        self.park(corrupt).await;
        self.drop_local(dropped).await;
        self.requeue_local(share_wait, SHARE_WAIT_MS).await;
        if sendable.is_empty() {
            return;
        }

        // A lease this close to its end claims nothing: the fence would refuse it anyway.
        if !lease.is_fresh_at(Instant::now()) {
            let ids = sendable.into_iter().map(|item| item.email_id).collect();
            self.drop_local(ids).await;
            return;
        }
        let lease_ids = sendable.iter().map(|item| item.lease_id.clone()).collect();
        self.set_phase(lease_ids, LeasePhase::PgClaiming).await;

        let inputs = Value::Array(
            sendable
                .iter()
                .map(|item| item.claim_input.clone())
                .collect(),
        );
        let (claimed, claim_ms) = match self.claim_group(lease, partition.region(), &inputs).await {
            Ok(claimed) => claimed,
            Err(failure) => {
                self.claim_failed(key, failure, sendable).await;
                return;
            }
        };
        if claim_ms >= CLAIM_SLOW_MS {
            let held_stream = sendable
                .iter()
                .filter(|item| {
                    item.claim_input.get("held_stream").and_then(Value::as_bool) == Some(true)
                })
                .count();
            let (workspaces, app_password) = group_shape(&sendable);
            crate::log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_CLAIM_SLOW".into()),
                    ("partition", key.into()),
                    ("count", sendable.len().into()),
                    ("ms", claim_ms.into()),
                    ("heldStream", held_stream.into()),
                    ("workspaces", workspaces.into()),
                    ("appPassword", app_password.into()),
                ],
            );
        }
        if claimed.lease_lost {
            // Another host owns the partition now: nothing was claimed, so nothing is sent.
            add(&self.counters.claim_lost, sendable.len());
            crate::log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_CLAIM_EPOCH_LOST".into()),
                    ("partition", key.into()),
                    ("epoch", lease.epoch.into()),
                    ("count", sendable.len().into()),
                ],
            );
            self.leases
                .demote(partition, lease.epoch, "claim_group_epoch_lost");
            let ids = sendable.into_iter().map(|item| item.email_id).collect();
            self.drop_local(ids).await;
            if let Err(error) = self
                .store
                .evict_stale_epoch(key, lease.epoch.saturating_add(1))
                .await
            {
                log_store("evict_stale_epoch", error);
            }
            return;
        }

        let statuses: HashMap<&str, ClaimedStatus> = claimed
            .statuses
            .iter()
            .map(|(id, status)| (id.as_str(), *status))
            .collect();
        let mut attempting: Vec<Arc<Prepared>> = Vec::new();
        let mut settled: Vec<String> = Vec::new();
        let mut finishing: Vec<(String, String)> = Vec::new();
        let mut lost = 0usize;
        for item in sendable {
            match statuses.get(item.email_id.as_str()) {
                Some(ClaimedStatus::Attempting) => attempting.push(Arc::new(item)),
                status => {
                    if matches!(
                        status,
                        Some(ClaimedStatus::Suppressed | ClaimedStatus::Canceled)
                    ) {
                        if let Some(campaign) = item.campaign_id {
                            finishing.push((item.workspace_id, campaign));
                        }
                    } else if status.is_none() {
                        lost += 1;
                    }
                    settled.push(item.email_id);
                }
            }
        }
        if lost > 0 {
            // Rows that changed between lease and claim (or a paused connection or sender): left
            // as they are, reconsidered once their staging lease ends.
            add(&self.counters.claim_lost, lost);
            crate::log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_CLAIM_LOST".into()),
                    ("partition", key.into()),
                    ("count", lost.into()),
                ],
            );
        }
        self.drop_local(settled).await;
        if attempting.is_empty() {
            self.finish_campaigns(finishing).await;
            return;
        }
        add(&self.counters.claimed_attempting, attempting.len());
        let lease_ids: Vec<String> = attempting
            .iter()
            .map(|item| item.lease_id.clone())
            .collect();
        self.set_phase(lease_ids.clone(), LeasePhase::SesInflight)
            .await;

        // Each claimed email is sent exactly once from here; nothing below calls SES again.
        let report = self
            .send_all(creds, bucket, partition.shard(), &attempting)
            .await;
        let outcomes = report.outcomes;
        self.push_feedback(
            key,
            &feedback_from(&attempting, &outcomes, report.bulk_refused),
        );

        if started.elapsed() >= LOCAL_LEASE_HEARTBEAT_INTERVAL {
            let now_ms = clock::unix_ms();
            let until = now_ms.saturating_add(LOCAL_LEASE_TTL_MS);
            if let Err(error) = self
                .store
                .heartbeat_local_leases(lease_ids, until, now_ms)
                .await
            {
                log_store("heartbeat_local_leases", error);
            }
        }
        // The answers are on local disk before Postgres is asked to take them.
        self.stage_all(&attempting, &outcomes).await;

        let recorded = self.record_detailed(&outcomes).await;
        let failed: HashSet<usize> = recorded.failed.iter().copied().collect();
        let ours = self
            .leases
            .current_lease(partition)
            .is_some_and(|current| current.epoch == lease.epoch);
        let code = recorded.error.map_or("DATABASE", WorkerError::code);
        let mut done: Vec<String> = Vec::new();
        let mut parked: Vec<NewDlqEntry> = Vec::new();
        let mut tally = OutcomeTally::default();
        for (index, outcome) in outcomes.iter().enumerate() {
            tally.count(outcome.kind);
            if failed.contains(&index) {
                if let Some(entry) = dlq_entry(key, outcome, dlq_reason(outcome.kind, ours), code) {
                    parked.push(entry);
                }
                continue;
            }
            done.push(outcome.email_id.clone());
            if !outcome.kind.is_requeued()
                && let Some(campaign) = outcome.campaign_id.clone()
            {
                finishing.push((outcome.workspace_id.clone(), campaign));
            }
        }
        add(&self.counters.accepted, tally.accepted);
        add(&self.counters.rejected, tally.rejected);
        add(&self.counters.throttled, tally.throttled);
        add(&self.counters.deferred, tally.deferred);
        add(&self.counters.acceptance_unknown, tally.acceptance_unknown);
        add(&self.counters.recorded, done.len());
        let parked_count = parked.len();
        self.drop_local(done).await;
        self.park(parked).await;
        self.finish_campaigns(finishing).await;
        if tally.accepted != outcomes.len() || parked_count > 0 {
            crate::log::write(
                if tally.acceptance_unknown > 0 || parked_count > 0 {
                    "error"
                } else {
                    "warn"
                },
                vec![
                    ("code", "DISPATCH_WAVE_OUTCOMES".into()),
                    ("partition", key.into()),
                    ("accepted", tally.accepted.into()),
                    ("rejected", tally.rejected.into()),
                    ("throttled", tally.throttled.into()),
                    ("deferred", tally.deferred.into()),
                    ("acceptanceUnknown", tally.acceptance_unknown.into()),
                    ("parked", parked_count.into()),
                    ("webhooks", recorded.result.webhooks_queued.into()),
                    (
                        "ms",
                        u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX)
                            .into(),
                    ),
                ],
            );
        }
    }

    /// A claim that gave no result sends nothing. One Postgres rolled back goes back to the local
    /// queue for `CLAIM_BUSY_MS`; one with no answer may have committed, so its rows are dropped
    /// locally and Postgres (the staging lease, or the interrupted-attempt sweep) decides.
    async fn claim_failed(&self, key: &str, failure: ClaimFailure, sendable: Vec<Prepared>) {
        let count = sendable.len();
        let (workspaces, app_password) = group_shape(&sendable);
        let ids: Vec<String> = sendable.into_iter().map(|item| item.email_id).collect();
        let (outcome, error, ms, database_code) = match failure {
            ClaimFailure::RolledBack {
                error,
                ms,
                database_code,
            } => {
                self.requeue_local(ids, CLAIM_BUSY_MS).await;
                ("requeued", error.code(), ms, database_code)
            }
            ClaimFailure::Refused(error) => {
                self.drop_local(ids).await;
                ("dropped", error.code(), 0, None)
            }
            ClaimFailure::Unknown { ms, database_code } => {
                self.drop_local(ids).await;
                ("unknown", "SEND_RESULT_UNKNOWN", ms, database_code)
            }
        };
        let mut fields = vec![
            ("code", Value::from("DISPATCH_CLAIM_FAILED")),
            ("partition", key.into()),
            ("count", count.into()),
            ("outcome", outcome.into()),
            ("error", error.into()),
            ("ms", ms.into()),
            ("workspaces", workspaces.into()),
            ("appPassword", app_password.into()),
        ];
        if let Some(database_code) = database_code {
            fields.push(("databaseCode", Value::from(database_code)));
        }
        crate::log::write("warn", fields);
    }

    async fn hydrate(
        &self,
        partition: &PartitionKey,
        rows: &[(QueueRow, LeaseRow)],
    ) -> Result<HashMap<String, Hydrated>, Failure> {
        let wanted: Vec<Value> = rows
            .iter()
            .map(|(queue, _)| {
                json!({
                    "workspace_id": queue.workspace_id,
                    "id": queue.email_id,
                    "dispatch_version": queue.dispatch_version,
                    "status": "queued",
                    "hydrate": queue.snapshot_truncated,
                })
            })
            .collect();
        let input = Json(Value::Array(wanted));
        let (region, account) = (partition.region(), partition.account_id());
        let found = self
            .owned
            .db
            .query(&HYDRATE_SNAPSHOTS, &[&input, &region, &account])
            .await?;
        let mut hydrated = HashMap::with_capacity(found.len());
        for row in &found {
            let id: String = column(row, "id")?;
            hydrated.insert(
                id,
                Hydrated {
                    snapshot: column(row, "snapshot")?,
                    error_code: column(row, "error_code")?,
                    pause_started_ms: column(row, "pause_started_ms")?,
                    bulk_refused: column(row, "bulk_refused")?,
                    review: column(row, "review")?,
                    connection: column(row, "connection")?,
                    probation: column(row, "probation")?,
                    customer: column(row, "customer")?,
                },
            );
        }
        Ok(hydrated)
    }

    /// `dispatcher.ts`: mail without a usable screen verdict goes to the screen sweep.
    async fn hold_unscreened(&self, lease: &OwnedLease, rows: Vec<Value>) {
        let count = rows.len();
        let input = Json(Value::Array(rows));
        let (key, host, slot) = (
            lease.partition.as_str(),
            lease.owner_host.as_str(),
            lease.owner_slot.as_str(),
        );
        let held = self
            .owned
            .db
            .query(
                &HOLD_UNSCREENED,
                &[&key, &host, &slot, &lease.epoch, &input],
            )
            .await;
        crate::log::write(
            "warn",
            vec![
                ("code", "DISPATCH_SCREEN_REQUIRED".into()),
                ("partition", key.into()),
                ("count", count.into()),
                (
                    "held",
                    held.as_ref().map_or(Value::Null, |rows| rows.len().into()),
                ),
            ],
        );
    }

    /// `claim.ts finishSettledCampaigns`: best effort; the minute sweep finishes what this misses.
    async fn finish_campaigns(&self, mut refs: Vec<(String, String)>) {
        if refs.is_empty() {
            return;
        }
        refs.sort_unstable();
        refs.dedup();
        let rows: Vec<Value> = refs
            .iter()
            .map(|(workspace, campaign)| json!({ "workspace_id": workspace, "campaign_id": campaign }))
            .collect();
        let input = Json(Value::Array(rows));
        if let Err(failure) = self.owned.db.query(&FINISH_CAMPAIGNS, &[&input]).await {
            crate::log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_CAMPAIGN_FINISH_FAILED".into()),
                    ("count", refs.len().into()),
                    ("sqlstate", sqlstate(&failure)),
                ],
            );
        }
    }

    // ── Claim ────────────────────────────────────────────────────────────────────────────────

    async fn claim_group(
        &self,
        lease: &OwnedLease,
        region: &str,
        inputs_json: &Value,
    ) -> Result<(ClaimGroupResult, u64), ClaimFailure> {
        guard_live(self.mode).map_err(ClaimFailure::Refused)?;
        let policy = self
            .policy
            .as_ref()
            .ok_or(ClaimFailure::Refused(WorkerError::Unimplemented))?;
        let input = Json(inputs_json);
        let (key, host, slot) = (
            lease.partition.as_str(),
            lease.owner_host.as_str(),
            lease.owner_slot.as_str(),
        );
        let issuer = self.owned.settings.account_issuer.as_str();
        let (rows, ms) = {
            let _gate = self.leases.claim_guard().await;
            let started = Instant::now();
            let result = self
                .owned
                .db
                .query(
                    &CLAIM_GROUP,
                    &[
                        &key,
                        &host,
                        &slot,
                        &lease.epoch,
                        &input,
                        &region,
                        &policy.receiving,
                        &policy.platform,
                        &policy.platform_workspace,
                        &issuer,
                    ],
                )
                .await;
            let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            match result {
                Ok(rows) => (rows, ms),
                Err(failure) => {
                    let database_code = failure.database_code.clone();
                    return Err(if failure.code == "SEND_RESULT_UNKNOWN" {
                        ClaimFailure::Unknown { ms, database_code }
                    } else {
                        ClaimFailure::RolledBack {
                            error: db_error(failure),
                            ms,
                            database_code,
                        }
                    });
                }
            }
        };
        // The statement answered, so it committed: a row this cannot read is still claimed.
        let decode_unknown = || ClaimFailure::Unknown {
            ms,
            database_code: None,
        };
        let Some(first) = rows.first() else {
            return Err(decode_unknown());
        };
        let lease_ok: bool = column(first, "lease_ok").map_err(|_| decode_unknown())?;
        let webhooks_queued: i32 = column(first, "webhooks").map_err(|_| decode_unknown())?;
        let mut statuses = Vec::with_capacity(rows.len());
        for row in &rows {
            let id: Option<String> = column(row, "id").map_err(|_| decode_unknown())?;
            let Some(id) = id else { continue };
            let status: Option<String> = column(row, "status").map_err(|_| decode_unknown())?;
            let error_code: Option<String> =
                column(row, "error_code").map_err(|_| decode_unknown())?;
            if let Some(status) = claimed_status(status.as_deref(), error_code.as_deref()) {
                statuses.push((id, status));
            }
        }
        Ok((
            ClaimGroupResult {
                statuses,
                webhooks_queued,
                lease_lost: !lease_ok,
            },
            ms,
        ))
    }

    // ── Send ─────────────────────────────────────────────────────────────────────────────────

    /// Sends every claimed email once and returns an outcome for each, in order. A call that
    /// ends without an answer is `SES_ACCEPTANCE_UNKNOWN`: SES may have been reached.
    async fn send_all(
        &self,
        creds: &AwsCredentials,
        bucket: &TokenBucket,
        shard: Option<ShardSpec>,
        items: &[Arc<Prepared>],
    ) -> SendReport {
        let now_ms = clock::unix_ms();
        let bulk_refused_active = bucket.bulk_refused_until_ms > now_ms;
        let limit = bulk_recipient_limit(bucket, now_ms, shard, self.rate_factor, self.target_rate);
        let refs: Vec<&Prepared> = items.iter().map(Arc::as_ref).collect();
        let units = plan_units(&refs, self.bulk_send, bulk_refused_active, limit, now_ms);
        let mut calls: JoinSet<(Vec<usize>, Vec<SesOutcome>, bool)> = JoinSet::new();
        for unit in units {
            match unit {
                SendUnit::Single(index) => {
                    let Some(item) = items.get(index).cloned() else {
                        continue;
                    };
                    add(&self.counters.sent_single, 1);
                    let creds = creds.clone();
                    calls.spawn(async move {
                        let outcome = send_single(&creds, &item, clock::unix_ms()).await;
                        (vec![index], vec![outcome], false)
                    });
                }
                SendUnit::Bulk { indices, plan } => {
                    let group: Vec<Arc<Prepared>> = indices
                        .iter()
                        .filter_map(|index| items.get(*index).cloned())
                        .collect();
                    if group.len() != indices.len() {
                        continue;
                    }
                    add(&self.counters.sent_bulk_calls, 1);
                    add(&self.counters.sent_bulk_entries, group.len());
                    let creds = creds.clone();
                    calls.spawn(async move {
                        let outcomes = send_bulk(&creds, &group, &plan, clock::unix_ms()).await;
                        (indices, outcomes, true)
                    });
                }
            }
        }
        let mut answers: Vec<Option<SesOutcome>> = items.iter().map(|_| None).collect();
        let mut bulk_refused = false;
        while let Some(done) = calls.join_next().await {
            let Ok((indices, outcomes, bulk)) = done else {
                continue;
            };
            if indices.len() != outcomes.len() {
                continue;
            }
            let all_refused = outcomes.iter().all(|outcome| {
                matches!(
                    outcome,
                    SesOutcome::DispatchDeferred {
                        error_code: "SES_BULK_REFUSED",
                        ..
                    }
                )
            });
            if bulk && all_refused {
                bulk_refused = true;
            }
            for (index, outcome) in indices.into_iter().zip(outcomes) {
                if let Some(slot) = answers.get_mut(index) {
                    *slot = Some(outcome);
                }
            }
        }
        let now_ms = clock::unix_ms();
        let outcomes = items
            .iter()
            .zip(answers)
            .map(|(item, answer)| staged_from(item, answer.unwrap_or_else(lost_outcome), now_ms))
            .collect();
        SendReport {
            outcomes,
            bulk_refused,
        }
    }

    async fn stage_all(&self, items: &[Arc<Prepared>], outcomes: &[StagedOutcome]) {
        let now_ms = clock::unix_ms();
        let mut writes: JoinSet<bool> = JoinSet::new();
        let mut failed = 0usize;
        for (item, outcome) in items.iter().zip(outcomes) {
            let Ok(bytes) = serde_json::to_vec(outcome) else {
                failed += 1;
                continue;
            };
            let store = Arc::clone(&self.store);
            let lease_id = item.lease_id.clone();
            let provider_id = outcome.provider_id.clone();
            writes.spawn(async move {
                store
                    .stage_outcome(lease_id, bytes, provider_id, now_ms)
                    .await
                    .is_ok()
            });
        }
        while let Some(done) = writes.join_next().await {
            if !matches!(done, Ok(true)) {
                failed += 1;
            }
        }
        if failed > 0 {
            // Recording goes on: Postgres is asked next, and SQLite is only the crash copy.
            crate::log::write(
                "warn",
                vec![
                    ("code", "DISPATCH_STAGE_FAILED".into()),
                    ("count", failed.into()),
                ],
            );
        }
    }

    // ── Record ───────────────────────────────────────────────────────────────────────────────

    /// One `recordOutcomes` statement with its retries (`claim.ts:617-630`): a conflict waits
    /// from 10 ms doubling, a transient failure from 100 ms doubling, each with as much jitter
    /// again. This is the only statement retried here; it never touches SES.
    async fn record_once(&self, outcomes: &[StagedOutcome]) -> Result<RecordResult, WorkerError> {
        let input = Json(Value::Array(outcomes.iter().map(record_input).collect()));
        let ranks = rank_json();
        let mut attempt = 0u32;
        loop {
            match self
                .owned
                .db
                .query(&RECORD_OUTCOMES, &[&input, &ranks])
                .await
            {
                Ok(rows) => {
                    let Some(row) = rows.first() else {
                        return Ok(RecordResult::default());
                    };
                    return Ok(RecordResult {
                        events_inserted: column(row, "events").unwrap_or(0),
                        rows_updated: column(row, "updated").unwrap_or(0),
                        webhooks_queued: column(row, "webhooks").unwrap_or(0),
                    });
                }
                Err(failure) => {
                    let conflict = is_conflict(&failure);
                    let transient = !conflict && is_transient(&failure);
                    if !conflict && !transient {
                        return Err(WorkerError::Database);
                    }
                    if attempt >= RECORD_MAX_RETRIES {
                        return Err(if conflict {
                            WorkerError::DatabaseConflict
                        } else {
                            WorkerError::Database
                        });
                    }
                    let base = if transient { 100.0 } else { 10.0 };
                    sleep(retry_delay(base, attempt, random_unit())).await;
                    attempt += 1;
                }
            }
        }
    }

    /// Records a batch, bisecting one that keeps conflicting so a contended row cannot strand
    /// its neighbors (`claim.ts:624-627`): both halves are always tried. Returns which outcomes
    /// (by position) Postgres did not take.
    async fn record_detailed(&self, outcomes: &[StagedOutcome]) -> RecordReport {
        let mut report = RecordReport {
            result: RecordResult::default(),
            failed: Vec::new(),
            error: None,
        };
        if outcomes.is_empty() {
            return report;
        }
        let mut pending: Vec<(usize, usize)> = vec![(0, outcomes.len())];
        while let Some((start, end)) = pending.pop() {
            let Some(part) = outcomes.get(start..end) else {
                continue;
            };
            match self.record_once(part).await {
                Ok(result) => {
                    report.result.events_inserted += result.events_inserted;
                    report.result.rows_updated += result.rows_updated;
                    report.result.webhooks_queued += result.webhooks_queued;
                }
                Err(WorkerError::DatabaseConflict) if part.len() > 1 => {
                    let middle = start + bisect_point(part.len());
                    pending.push((middle, end));
                    pending.push((start, middle));
                }
                Err(error) => {
                    report.failed.extend(start..end);
                    if report.error.is_none() {
                        report.error = Some(error);
                    }
                }
            }
        }
        report.failed.sort_unstable();
        report
    }

    // ── Quota ────────────────────────────────────────────────────────────────────────────────

    /// `quota.ts ensureQuota` for a hosted account: one elected refresher per account and region
    /// calls `GetAccount` (never while a database lock is held) and publishes the sample; every
    /// other caller reads what it published. The result is synced into the SQLite token bucket.
    async fn ensure_quota(
        &self,
        partition: &PartitionKey,
        creds: &AwsCredentials,
        endpoint: SesEndpoint<'_>,
    ) -> Result<Option<TokenBucket>, WorkerError> {
        guard_live(self.mode)?;
        let scope = bucket_scope_key(partition);
        let existing = self
            .store
            .get_token_bucket(TokenBucketScope::Account, scope.clone())
            .await
            .map_err(|_| WorkerError::Store)?;
        if let Some(bucket) = existing
            .as_ref()
            .filter(|bucket| !quota_due(bucket, clock::unix_ms()))
        {
            return Ok(Some(bucket.clone()));
        }
        let (account, region) = (partition.account_id(), partition.region());
        let refresh_ms = i32::try_from(QUOTA_REFRESH_MS).unwrap_or(i32::MAX);
        let db = &self.owned.db;
        let elected = db
            .query(&QUOTA_ELECT, &[&account, &region, &refresh_ms])
            .await
            .map_err(db_error)?;
        let mut sample: Option<QuotaSample> = None;
        if let Some(row) = elected.first() {
            let fence: Option<String> = column(row, "fence").map_err(db_error)?;
            match fence {
                Some(fence) => {
                    let info = sesv2::get_account(creds, endpoint)
                        .await
                        .map_err(|_| WorkerError::QuotaUnavailable)?;
                    if !info.sending_enabled || info.max_send_rate <= 0.0 {
                        return Err(WorkerError::QuotaUnavailable);
                    }
                    let saved = db
                        .query(
                            &QUOTA_SAVE,
                            &[
                                &account,
                                &region,
                                &fence,
                                &info.max_send_rate,
                                &info.max_24_hour_send,
                                &info.sent_last_24_hours,
                                &refresh_ms,
                            ],
                        )
                        .await
                        .map_err(db_error)?;
                    // Another refresher took the fence meanwhile: its sample is the one to read.
                    let Some(saved) = saved.first() else {
                        return Ok(None);
                    };
                    let checked: f64 = column(saved, "checked_ms").map_err(db_error)?;
                    let customer: Option<f64> = column(saved, "customer").map_err(db_error)?;
                    let customer = customer.unwrap_or(0.0);
                    if share_full(info.max_24_hour_send, customer, self.customer_share_percent) {
                        crate::log::write(
                            "error",
                            vec![
                                ("code", "HOSTED_CUSTOMER_SHARE_FULL".into()),
                                ("accountId", account.into()),
                                ("region", region.into()),
                                ("used", customer.into()),
                                ("percent", self.customer_share_percent.into()),
                            ],
                        );
                    }
                    sample = Some(QuotaSample {
                        rate: info.max_send_rate,
                        max_24h: Some(info.max_24_hour_send),
                        sent_24h: info.sent_last_24_hours,
                        customer_sent: customer,
                        checked_ms: checked as i64,
                        age_ms: 0,
                        from_provider: true,
                    });
                }
                None => sample = Some(read_sample(row).map_err(db_error)?),
            }
        } else {
            // A sibling won a cold refresh: give its one GetAccount time to publish.
            for delay in [100u64, 400, 1_000] {
                sleep(Duration::from_millis(delay)).await;
                let cached = db
                    .query(&READ_QUOTA, &[&account, &region, &refresh_ms])
                    .await
                    .map_err(db_error)?;
                if let Some(row) = cached.first() {
                    sample = Some(read_sample(row).map_err(db_error)?);
                    break;
                }
            }
        }
        let Some(sample) = sample else {
            return Ok(None);
        };
        // The bucket is read again: the dequeue path advanced its clocks while SES was asked.
        let latest = self
            .store
            .get_token_bucket(TokenBucketScope::Account, scope.clone())
            .await
            .map_err(|_| WorkerError::Store)?;
        let bucket = observe_quota(latest, &scope, &sample, clock::unix_ms(), QUOTA_REFRESH_MS);
        self.store
            .upsert_token_bucket(bucket.clone())
            .await
            .map_err(|_| WorkerError::Store)?;
        Ok(Some(bucket))
    }

    // ── Recovery and DLQ replay ──────────────────────────────────────────────────────────────

    async fn recover_and_replay(&self) -> Result<(), WorkerError> {
        guard_live(self.mode)?;
        let found = self
            .store
            .recover_on_startup(clock::unix_ms())
            .await
            .map_err(|_| WorkerError::Store)?;

        // Answers SES gave a prior process: recorded now, or parked for replay.
        let mut staged: Vec<(String, StagedOutcome)> = Vec::new();
        let mut corrupt: Vec<NewDlqEntry> = Vec::new();
        for local in &found.pending_recording {
            match local
                .outcome_json
                .as_deref()
                .and_then(|bytes| serde_json::from_slice::<StagedOutcome>(bytes).ok())
            {
                Some(outcome) => staged.push((local.partition_key.clone(), outcome)),
                None => corrupt.push(NewDlqEntry {
                    email_id: local.email_id.clone(),
                    workspace_id: local.workspace_id.clone(),
                    partition_key: local.partition_key.clone(),
                    dispatch_version: local.dispatch_version,
                    reason: DlqReason::PayloadCorrupt,
                    outcome_json: local.outcome_json.clone(),
                    provider_id: local.provider_id.clone(),
                    error_code: Some("OUTCOME_UNPARSEABLE".to_owned()),
                }),
            }
        }
        let outcomes: Vec<StagedOutcome> =
            staged.iter().map(|(_, outcome)| outcome.clone()).collect();
        let recorded = self.record_detailed(&outcomes).await;
        let failed: HashSet<usize> = recorded.failed.iter().copied().collect();
        let code = recorded.error.map_or("DATABASE", WorkerError::code);
        let mut done: Vec<String> = Vec::new();
        let mut parked = corrupt;
        for (index, (partition, outcome)) in staged.iter().enumerate() {
            if failed.contains(&index) {
                // The lease belonged to a prior process; park as a writeback failure (or unknown acceptance) rather than mid-wave epoch loss.
                if let Some(entry) =
                    dlq_entry(partition, outcome, dlq_reason(outcome.kind, true), code)
                {
                    parked.push(entry);
                }
            } else {
                done.push(outcome.email_id.clone());
            }
        }
        add(&self.counters.recorded, done.len());
        let (replayed, parked_count) = (done.len(), parked.len());
        self.drop_local(done).await;
        self.park(parked).await;

        if !found.open_dlq.is_empty() {
            // A replay that fails leaves its rows open for the periodic one.
            if let Err(error) = self.flush_dlq_once(DLQ_REPLAY_BATCH).await {
                crate::log::write(
                    "warn",
                    vec![
                        ("code", "DISPATCH_DLQ_FLUSH_FAILED".into()),
                        ("error", error.code().into()),
                    ],
                );
            }
        }

        // Never attempted, or attempted with no staged answer: neither is ever sent from here.
        // A row still queued in Postgres is staged again under the current epoch; one already
        // `attempting` is settled by the interrupted-attempt sweep and SES's own feedback.
        let attempting = self.count_attempting(&found.pending_pg_check).await;
        let mut abandoned: Vec<String> = Vec::new();
        abandoned.extend(
            found
                .pending_pg_check
                .iter()
                .map(|local| local.email_id.clone()),
        );
        abandoned.extend(
            found
                .inflight_abandoned
                .iter()
                .map(|local| local.email_id.clone()),
        );
        self.drop_local(abandoned).await;

        crate::log::write(
            if found.inflight_abandoned.is_empty() && parked_count == 0 {
                "info"
            } else {
                "warn"
            },
            vec![
                ("code", "DISPATCH_RECOVERED".into()),
                ("staleEvicted", found.stale_evicted.into()),
                ("replayed", replayed.into()),
                ("parked", parked_count.into()),
                ("openDlq", found.open_dlq.len().into()),
                ("unclaimed", found.pending_pg_check.len().into()),
                (
                    "unclaimedAttempting",
                    attempting.map_or(Value::Null, Value::from),
                ),
                ("interrupted", found.inflight_abandoned.len().into()),
            ],
        );
        Ok(())
    }

    /// How many of the emails a prior process left before its claim answered are `attempting` in
    /// Postgres. For the log only: none of them is sent again either way.
    async fn count_attempting(&self, locals: &[LeaseRow]) -> Option<usize> {
        if locals.is_empty() {
            return Some(0);
        }
        let wanted: Vec<Value> = locals
            .iter()
            .map(|local| json!({ "workspace_id": local.workspace_id, "id": local.email_id }))
            .collect();
        let input = Json(Value::Array(wanted));
        let rows = self.owned.db.query(&CHECK_STATUS, &[&input]).await.ok()?;
        let versions: HashMap<&str, i32> = locals
            .iter()
            .map(|local| (local.email_id.as_str(), local.dispatch_version))
            .collect();
        let mut attempting = 0usize;
        for row in &rows {
            let id: String = column(row, "id").ok()?;
            let status: String = column(row, "status").ok()?;
            let version: i32 = column(row, "dispatch_version").ok()?;
            if status == "attempting" && versions.get(id.as_str()) == Some(&version) {
                attempting += 1;
            }
        }
        Some(attempting)
    }

    async fn flush_dlq_once(&self, limit: usize) -> Result<usize, WorkerError> {
        guard_live(self.mode)?;
        let unparked =
            std::mem::take(&mut *self.unparked.lock().unwrap_or_else(PoisonError::into_inner));
        self.park(unparked).await;

        let open = self
            .store
            .list_open_dlq(limit)
            .await
            .map_err(|_| WorkerError::Store)?;
        if open.is_empty() {
            return Ok(0);
        }
        let mut replayable: Vec<(i64, StagedOutcome)> = Vec::new();
        let mut unreadable: Vec<i64> = Vec::new();
        for row in &open {
            match dlq_outcome(row) {
                Some(outcome) => replayable.push((row.id, outcome)),
                None => unreadable.push(row.id),
            }
        }
        let now_ms = clock::unix_ms();
        // A row with no readable outcome cannot be replayed: it stays open for an operator, at
        // the back of the list so it never holds up the rows behind it.
        for id in unreadable {
            if let Err(error) = self
                .store
                .record_dlq_attempt(id, now_ms, Some("PAYLOAD_CORRUPT".to_owned()))
                .await
            {
                log_store("record_dlq_attempt", error);
            }
        }
        let outcomes: Vec<StagedOutcome> = replayable
            .iter()
            .map(|(_, outcome)| outcome.clone())
            .collect();
        let recorded = self.record_detailed(&outcomes).await;
        let failed: HashSet<usize> = recorded.failed.iter().copied().collect();
        let code = recorded.error.map_or("DATABASE", WorkerError::code);
        let now_ms = clock::unix_ms();
        let mut resolved = 0usize;
        for (index, (id, _)) in replayable.iter().enumerate() {
            let written = if failed.contains(&index) {
                self.store
                    .record_dlq_attempt(*id, now_ms, Some(code.to_owned()))
                    .await
            } else {
                resolved += 1;
                self.store.resolve_dlq(*id, now_ms).await
            };
            if let Err(error) = written {
                log_store("dlq", error);
            }
        }
        add(&self.counters.dlq_resolved, resolved);
        add(&self.counters.recorded, resolved);
        if resolved > 0 || !failed.is_empty() {
            crate::log::write(
                if failed.is_empty() { "info" } else { "warn" },
                vec![
                    ("code", "DISPATCH_DLQ_REPLAYED".into()),
                    ("resolved", resolved.into()),
                    ("failed", failed.len().into()),
                ],
            );
        }
        Ok(resolved)
    }
}

fn note_task(done: &Result<(), tokio::task::JoinError>) {
    if let Err(error) = done
        && error.is_panic()
    {
        crate::log::write("error", vec![("code", "DISPATCH_WAVE_FAILED".into())]);
    }
}

// ── Claim policy and statuses ────────────────────────────────────────────────────────────────

/// `platformHost`: PUBLIC_URL's host, lower-cased, without a trailing dot.
fn platform_host(public_url: &str) -> String {
    let rest = public_url
        .split_once("://")
        .map_or(public_url, |(_, rest)| rest);
    let host = match rest.strip_prefix('[') {
        Some(_) => rest.split_inclusive(']').next().unwrap_or(rest),
        None => rest.split([':', '/', '?', '#']).next().unwrap_or(rest),
    };
    host.to_ascii_lowercase().trim_end_matches('.').to_owned()
}

/// The parameters `claimCtes` takes from the running configuration: `receivingPolicy` (approval
/// ties) and `platformPolicy` (`regional_sender`). Nothing without PUBLIC_URL.
fn claim_policy(settings: &crate::config::Owned) -> Option<ClaimPolicy> {
    let public_url = settings.public_url.as_deref()?;
    let hosted = settings.hosted_send.as_ref();
    let platform_workspace = hosted.and_then(|hosted| hosted.platform_domain_workspace.clone());
    let owner = platform_workspace
        .as_deref()
        .filter(|_| settings.regional_sending == Some(true));
    let platform = json!({
        "host": platform_host(public_url),
        "owner": owner,
        "reserved": PLATFORM_RESERVED,
        "fixtures": PLATFORM_FIXTURES,
    })
    .to_string();
    Some(ClaimPolicy {
        receiving: crate::reads::workspace_identity::receiving_policy(settings, public_url),
        platform,
        platform_workspace,
        exact: hosted.is_some() && settings.regional_sending.is_some(),
    })
}

/// How many workspaces a claim group spans, and how many of its emails a mail app submitted.
fn group_shape(group: &[Prepared]) -> (usize, usize) {
    let workspaces: HashSet<&str> = group
        .iter()
        .map(|item| item.workspace_id.as_str())
        .collect();
    let app_password = group
        .iter()
        .filter(|item| {
            item.claim_input
                .get("actor_key_id")
                .and_then(Value::as_str)
                .is_some_and(|key| key.starts_with("app_"))
        })
        .count();
    (workspaces.len(), app_password)
}

/// What the claim made of one row (`claim.ts claimGroup` `statuses` and `busy`).
fn claimed_status(status: Option<&str>, error_code: Option<&str>) -> Option<ClaimedStatus> {
    match status? {
        "attempting" => Some(ClaimedStatus::Attempting),
        "suppressed" => Some(ClaimedStatus::Suppressed),
        "canceled" => Some(ClaimedStatus::Canceled),
        "queued" if error_code == Some("RECIPIENT_BUSY") => Some(ClaimedStatus::RequeuedBusy),
        "queued" => Some(ClaimedStatus::RequeuedBurst),
        _ => None,
    }
}

// ── Event tables (`api/src/sending/events.ts:49-52`) ─────────────────────────────────────────

const STATUS_RANKS: [(&str, i32); 15] = [
    ("scheduled", 0),
    ("queued", 0),
    ("attempting", 10),
    ("acceptance_unknown", 20),
    ("accepted", 30),
    ("sent", 40),
    ("delayed", 45),
    ("suppressed", 50),
    ("delivered", 60),
    ("bounced", 70),
    ("complained", 80),
    ("rejected", 70),
    ("rendering_failed", 70),
    ("canceled", 70),
    ("simulated", 70),
];

/// `events.ts rank`: an email's status only ever moves to one of at least its rank.
fn status_rank(status: &str) -> Option<i32> {
    STATUS_RANKS
        .iter()
        .find(|(name, _)| *name == status)
        .map(|(_, rank)| *rank)
}

/// `quota.ts rankJson`: the ranks as the record statement reads them.
fn rank_json() -> String {
    let ranks: Map<String, Value> = STATUS_RANKS
        .iter()
        .map(|(name, rank)| ((*name).to_owned(), Value::from(*rank)))
        .collect();
    Value::Object(ranks).to_string()
}

/// `events.ts statusForEvent`.
fn status_for_event(event: &str) -> Option<&'static str> {
    Some(match event {
        "send" => "sent",
        "delivery" => "delivered",
        "bounce" => "bounced",
        "non_permanent_bounce" | "delivery_delay" => "delayed",
        "validation_suppressed" | "suppressed" => "suppressed",
        "complaint" => "complained",
        "complaint_feedback" | "accepted" => "accepted",
        "reject" => "rejected",
        "rendering_failure" => "rendering_failed",
        "acceptance_unknown" => "acceptance_unknown",
        "simulated" => "simulated",
        _ => return None,
    })
}

/// `events.ts publicEventType`.
fn public_event_type(event: &str) -> Option<&'static str> {
    Some(match event {
        "accepted" => "email.sent",
        "delivery" => "email.delivered",
        "bounce" | "non_permanent_bounce" | "validation_suppressed" => "email.bounced",
        "complaint" => "email.complained",
        "reject" | "acceptance_unknown" => "email.rejected",
        "rendering_failure" => "email.rendering_failed",
        "delivery_delay" => "email.delivery_delayed",
        "open" => "email.opened",
        "click" => "email.clicked",
        _ => return None,
    })
}

/// One `recordOutcomes` input row (`claim.ts:571-579`).
fn record_input(outcome: &StagedOutcome) -> Value {
    let event = outcome.kind.as_str();
    let requeued = outcome.kind.is_requeued();
    let next_status = if requeued {
        Some("queued")
    } else {
        status_for_event(event)
    };
    let next_rank = if requeued {
        Some(0)
    } else {
        next_status.and_then(status_rank)
    };
    let data = match (&outcome.data, outcome.kind) {
        (Value::Object(fields), WorkerOutcomeKind::AcceptanceUnknown) => {
            let mut fields = fields.clone();
            fields.insert("status".to_owned(), Value::from(event));
            Value::Object(fields)
        }
        (Value::Object(_), _) => outcome.data.clone(),
        _ => json!({}),
    };
    let outcome_bit = match outcome.kind {
        WorkerOutcomeKind::Accepted => 1,
        WorkerOutcomeKind::Reject => 64,
        _ => 0,
    };
    json!({
        "email_id": outcome.email_id,
        "workspace_id": outcome.workspace_id,
        "dispatch_version": outcome.dispatch_version,
        "type": event,
        "provider_id": outcome.provider_id,
        "event_id": row_id("event"),
        "external_id": format!("attempt-result:{}:{}", outcome.email_id, outcome.dispatch_version),
        "data": data,
        "error_code": outcome.error_code,
        "next_status": next_status,
        "next_rank": next_rank,
        "public_type": public_event_type(event),
        "outcome_bit": outcome_bit,
        "wait_ms": outcome.requeue_wait_ms.filter(|_| requeued),
    })
}

/// Where a batch that keeps conflicting is cut (`claim.ts:625`): the first half is the larger.
fn bisect_point(len: usize) -> usize {
    len.div_ceil(2)
}

/// `(base + random * base) * 2 ^ attempt` milliseconds.
fn retry_delay(base_ms: f64, attempt: u32, unit: f64) -> Duration {
    let unit = if unit.is_finite() {
        unit.clamp(0.0, 1.0)
    } else {
        0.5
    };
    let factor = f64::from(1u32 << attempt.min(16));
    Duration::from_secs_f64((base_ms + unit * base_ms) * factor / 1_000.0)
}

/// 53 random bits as a value in `[0, 1)`, as `Math.random` gives.
fn random_unit() -> f64 {
    const BITS: u128 = (1 << 53) - 1;
    (uuid::Uuid::new_v4().as_u128() & BITS) as f64 / 9_007_199_254_740_992.0
}

// ── Dead-letter entries ──────────────────────────────────────────────────────────────────────

/// Why an outcome Postgres did not take is parked. An unknown acceptance keeps its own reason
/// whatever else is true; `lease_ours` is false once the partition went to another host.
fn dlq_reason(kind: WorkerOutcomeKind, lease_ours: bool) -> DlqReason {
    if kind == WorkerOutcomeKind::AcceptanceUnknown {
        DlqReason::SesAcceptanceUnknownUnflushed
    } else if lease_ours {
        DlqReason::PgRecordFailed
    } else {
        DlqReason::EpochLostPostSend
    }
}

fn dlq_entry(
    partition_key: &str,
    outcome: &StagedOutcome,
    reason: DlqReason,
    code: &str,
) -> Option<NewDlqEntry> {
    let bytes = serde_json::to_vec(outcome).ok()?;
    Some(NewDlqEntry {
        email_id: outcome.email_id.clone(),
        workspace_id: outcome.workspace_id.clone(),
        partition_key: partition_key.to_owned(),
        dispatch_version: outcome.dispatch_version,
        reason,
        outcome_json: Some(bytes),
        provider_id: outcome.provider_id.clone(),
        error_code: Some(code.to_owned()),
    })
}

/// The outcome a `dlq` row replays: its payload, only when it is this row's email and attempt.
fn dlq_outcome(row: &DlqRow) -> Option<StagedOutcome> {
    let outcome: StagedOutcome = serde_json::from_slice(row.outcome_json.as_deref()?).ok()?;
    (outcome.email_id == row.email_id && outcome.dispatch_version == row.dispatch_version)
        .then_some(outcome)
}

// ── Pacing state (`api/src/sending/quota.ts`) ────────────────────────────────────────────────

/// One `provider_account_limits` sample.
#[derive(Clone, Copy, Debug, PartialEq)]
struct QuotaSample {
    rate: f64,
    max_24h: Option<f64>,
    sent_24h: f64,
    customer_sent: f64,
    /// When the sample was taken, on the database's clock.
    checked_ms: i64,
    age_ms: i64,
    /// This process just read it from `GetAccount`, which said sending is enabled.
    from_provider: bool,
}

fn read_sample(row: &tokio_postgres::Row) -> Result<QuotaSample, Failure> {
    let rate: Option<f64> = column(row, "rate")?;
    let checked: Option<f64> = column(row, "checked_ms")?;
    let max: Option<f64> = column(row, "max")?;
    let sent: Option<f64> = column(row, "sent")?;
    let customer: Option<f64> = column(row, "customer")?;
    let age: Option<f64> = column(row, "age_ms")?;
    let (Some(rate), Some(checked)) = (rate, checked) else {
        return Err(Failure::internal());
    };
    Ok(QuotaSample {
        rate,
        max_24h: max,
        sent_24h: sent.unwrap_or(0.0),
        customer_sent: customer.unwrap_or(0.0),
        checked_ms: checked as i64,
        age_ms: age.unwrap_or(0.0).max(0.0) as i64,
        from_provider: false,
    })
}

/// The SQLite `token_buckets` key a partition is paced under: one bucket per held partition
/// lease (a shard paces its own share; the store divides the rate by the shard count).
fn bucket_scope_key(partition: &PartitionKey) -> String {
    partition.as_str().to_owned()
}

fn empty_bucket(scope_key: &str, now_ms: i64) -> TokenBucket {
    TokenBucket {
        scope_kind: TokenBucketScope::Account,
        scope_key: scope_key.to_owned(),
        capacity: 0.0,
        tokens: 0.0,
        refill_per_sec: 0.0,
        last_refill_ms: now_ms,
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
        updated_at_ms: now_ms,
    }
}

/// `quota.ts observeQuota`. The bucket holds the provider's raw `MaxSendRate`; the store applies
/// `DISPATCH_RATE_FACTOR`, `DISPATCH_TARGET_RATE` and the shard share from the dequeue request.
/// A sample identifies itself by `checked_ms`: reading the same one again mints no capacity.
fn observe_quota(
    existing: Option<TokenBucket>,
    scope_key: &str,
    sample: &QuotaSample,
    now_ms: i64,
    refresh_ms: i64,
) -> TokenBucket {
    let fresh = existing.is_none();
    let mut bucket = existing.unwrap_or_else(|| empty_bucket(scope_key, now_ms));
    if bucket
        .quota_checked_at_ms
        .is_none_or(|seen| sample.checked_ms > seen)
    {
        bucket.capacity = sample.rate;
        bucket.refill_per_sec = sample.rate;
        bucket.tokens = if fresh {
            sample.rate
        } else {
            bucket.tokens.min(sample.rate)
        };
        bucket.max_24h = sample.max_24h;
        bucket.sent_24h = Some(sample.sent_24h);
        bucket.customer_sent_24h = Some(sample.customer_sent);
        bucket.sent_since_refresh = 0;
        bucket.quota_checked_at_ms = Some(sample.checked_ms);
        // A sibling's successful GetAccount is evidence too, but not a sample predating the pause.
        if bucket
            .account_pause_at_ms
            .is_some_and(|paused| now_ms.saturating_sub(sample.age_ms) > paused)
        {
            bucket.account_pause_at_ms = None;
        }
        bucket.daily_blocked_until_ms = 0;
    }
    if sample.from_provider {
        bucket.account_pause_at_ms = None;
    }
    let mut refresh_at = now_ms.saturating_add(
        refresh_ms
            .min(1_000)
            .max(refresh_ms.saturating_sub(sample.age_ms.max(0))),
    );
    if bucket.daily_blocked_until_ms != 0 {
        refresh_at = refresh_at.max(bucket.daily_blocked_until_ms);
        bucket.daily_blocked_until_ms = refresh_at;
    }
    bucket.refresh_after_ms = Some(refresh_at);
    bucket.generation = bucket.generation.saturating_add(1);
    bucket.updated_at_ms = now_ms;
    bucket
}

fn quota_due(bucket: &TokenBucket, now_ms: i64) -> bool {
    bucket.quota_checked_at_ms.is_none()
        || bucket.refill_per_sec <= 0.0
        || bucket.refresh_after_ms.is_none_or(|at| now_ms >= at)
}

/// A bucket whose sample may still pace sends: one not yet due, or one a failed refresh left
/// behind that is younger than `QUOTA_STALE_MS`.
fn sample_usable(bucket: &TokenBucket, now_ms: i64) -> bool {
    !quota_due(bucket, now_ms)
        || (bucket.refill_per_sec > 0.0
            && bucket
                .quota_checked_at_ms
                .is_some_and(|checked| now_ms.saturating_sub(checked) < QUOTA_STALE_MS))
}

/// `dispatcher.ts pacedSender`: what a wave's answers do to the partition's clocks and brakes.
fn apply_feedback(bucket: &mut TokenBucket, feedback: &GateFeedback, now_ms: i64) {
    // `quota.ts brake`: a marketing throttle brakes marketing alone; a transactional one brakes
    // both streams and gives transactional a short retry.
    if feedback.brake_marketing {
        bucket.mkt_brake_until_ms = bucket.mkt_brake_until_ms.max(now_ms + BRAKE_MS);
        bucket.mkt_allowed_at_ms = bucket.mkt_allowed_at_ms.max(now_ms + 1_000);
    }
    if feedback.brake_transactional {
        bucket.brake_until_ms = bucket.brake_until_ms.max(now_ms + BRAKE_MS);
        bucket.mkt_brake_until_ms = bucket.mkt_brake_until_ms.max(now_ms + BRAKE_MS);
        bucket.next_allowed_at_ms = bucket.next_allowed_at_ms.max(now_ms + 250);
        bucket.tx_allowed_at_ms = bucket.tx_allowed_at_ms.max(now_ms + 250);
        bucket.mkt_allowed_at_ms = bucket.mkt_allowed_at_ms.max(now_ms + 1_000);
    }
    // Acceptances first: an ambiguous answer in the same wave is the one the gate keeps.
    if feedback.accepted {
        bucket.outage_streak = 0;
    }
    // SES gave no usable answer: stop starting calls, for longer each time it stays silent.
    if feedback.acceptance_unknown && bucket.outage_until_ms <= now_ms {
        let doubled = OUTAGE_MS.saturating_mul(1i64 << bucket.outage_streak.clamp(0, 16));
        bucket.outage_until_ms = now_ms + doubled.min(OUTAGE_MAX_MS);
        bucket.outage_streak = bucket.outage_streak.saturating_add(1);
        bucket.next_allowed_at_ms = bucket.next_allowed_at_ms.max(bucket.outage_until_ms);
        bucket.brake_until_ms = bucket.brake_until_ms.max(bucket.next_allowed_at_ms);
    }
    if feedback.account_paused {
        bucket.account_pause_at_ms = Some(now_ms);
        bucket.next_allowed_at_ms = bucket
            .next_allowed_at_ms
            .max(now_ms + ACCOUNT_PAUSE_HOLD_MS);
        bucket.brake_until_ms = bucket.brake_until_ms.max(bucket.next_allowed_at_ms);
    } else if feedback.provider_answered {
        bucket.account_pause_at_ms = None;
    }
    // A provider daily denial is released by a fresh account sample, not by a timer.
    if feedback.daily_exhausted {
        let until = (now_ms + QUOTA_REFRESH_MS)
            .max(bucket.refresh_after_ms.unwrap_or(0))
            .max(bucket.daily_blocked_until_ms);
        bucket.daily_blocked_until_ms = until;
        bucket.refresh_after_ms = Some(until);
    }
    if feedback.bulk_refused {
        bucket.bulk_refused_until_ms = now_ms + BULK_REFUSED_MS;
    }
    bucket.generation = bucket.generation.saturating_add(1);
    bucket.updated_at_ms = now_ms;
}

fn shard_share(rate: f64, shard: Option<ShardSpec>) -> f64 {
    match shard {
        Some(shard) if shard.count > 1 => (rate / f64::from(shard.count)).max(0.01),
        _ => rate,
    }
}

/// `quota.ts shardRate`: recipients per second this partition aims at. A recent throttle brakes
/// back to the raw quota.
fn target_rate(
    bucket: &TokenBucket,
    now_ms: i64,
    shard: Option<ShardSpec>,
    rate_factor: f64,
    target: Option<u32>,
) -> f64 {
    let quota = bucket.refill_per_sec;
    let aimed = if bucket.brake_until_ms > now_ms {
        quota
    } else {
        target.map_or(quota * rate_factor, f64::from)
    };
    shard_share(aimed, shard)
}

/// `quota.ts marketingShardRate`: marketing drops to the raw quota less the transactional
/// reserve while braked.
fn marketing_rate(
    bucket: &TokenBucket,
    now_ms: i64,
    shard: Option<ShardSpec>,
    rate_factor: f64,
    target: Option<u32>,
) -> f64 {
    if bucket.mkt_brake_until_ms <= now_ms && bucket.brake_until_ms <= now_ms {
        return target_rate(bucket, now_ms, shard, rate_factor, target);
    }
    let reserve = (TX_RESERVE_PERCENT / 100.0).clamp(0.0, 0.9);
    shard_share(bucket.refill_per_sec * (1.0 - reserve), shard).max(0.01)
}

/// Emails per wave: a quarter second of the rate, at least 8, at most the configured batch.
fn wave_limit(claim_batch: usize, rate: f64) -> usize {
    let paced = if rate.is_finite() && rate > 0.0 {
        (rate * 0.25).ceil() as usize
    } else {
        0
    };
    claim_batch.max(1).min(paced.max(8))
}

/// Recipients per wave: one second of the rate, and always room for one full envelope.
fn wave_recipients(rate: f64) -> usize {
    let second = if rate.is_finite() && rate > 0.0 {
        rate.ceil() as usize
    } else {
        0
    };
    second.clamp(MAX_ENVELOPE, 100_000)
}

/// `dispatcher.ts bulkLimit`: recipients one `SendBulkEmail` call may carry (two seconds of this
/// partition's marketing rate, one second of the account's, at most 50).
fn bulk_recipient_limit(
    bucket: &TokenBucket,
    now_ms: i64,
    shard: Option<ShardSpec>,
    rate_factor: f64,
    target: Option<u32>,
) -> usize {
    if bucket.bulk_refused_until_ms > now_ms {
        return 1;
    }
    let account = marketing_rate(bucket, now_ms, None, rate_factor, target).floor();
    let partition = (marketing_rate(bucket, now_ms, shard, rate_factor, target) * 2.0).floor();
    let limit = account.min(partition).clamp(0.0, BULK_MAX_ENTRIES as f64);
    limit as usize
}

/// `schemas.ts customerCredits`, less what this host sent since the sample: what outside
/// workspaces' marketing may still use of the shared account's daily limit. Nothing to hold
/// against when the account has no daily ceiling in the sample.
fn customer_share_left(bucket: &TokenBucket, percent: f64) -> Option<f64> {
    let max = bucket.max_24h.filter(|max| *max >= 0.0)?;
    let used = bucket.customer_sent_24h.unwrap_or(0.0) + bucket.sent_since_refresh as f64;
    Some(((max * percent / 100.0).floor() - used).max(0.0))
}

fn share_full(max_24h: f64, used: f64, percent: f64) -> bool {
    used > 0.0 && max_24h >= 0.0 && (max_24h * percent / 100.0).floor() - used <= 0.0
}

// ── Preparing a row (`claim.ts prepareMail`) ─────────────────────────────────────────────────

/// Why this module leaves a row to the TypeScript dispatcher. Each is something `prepareMail`
/// or the claim does that is not ported here; sending such a row anyway could send other content
/// than TypeScript would, or cancel mail it would send. The row is dropped from SQLite untouched
/// in Postgres, and is staged again when its staging lease ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Unsupported {
    /// An MCP sign-in's send: its grant is verified outside the claim statement.
    McpOrigin,
    /// A campaign copy rendered at dispatch (`materializeCampaignEmail`).
    DeferredCampaign,
    /// Attachments: object reads, checksum and hosted file checks.
    Attachments,
    /// Raw or sealed MIME content.
    RawContent,
    /// Queued for simulated delivery.
    Simulated,
    /// The hosted content rules that apply now are not the ones its stored copy was made under
    /// (`hostedCopy`).
    ContentRules,
    /// It may need the screen sweep, but the screen settings are not all known here.
    ScreenUnknown,
    /// Its claim depends on platform settings that are not all known here.
    PolicyUnknown,
    /// No ready sending connection for this workspace, account and region.
    NoConnection,
    NotShared,
    NotReady,
    ConnectionTemplate,
    /// The connection's configuration sets cannot be named from its feedback topic.
    ConfigurationSet,
    Tenant,
}

impl Unsupported {
    fn as_str(self) -> &'static str {
        match self {
            Self::McpOrigin => "mcp_origin",
            Self::DeferredCampaign => "deferred_campaign",
            Self::Attachments => "attachments",
            Self::RawContent => "raw_content",
            Self::Simulated => "simulated",
            Self::ContentRules => "content_rules",
            Self::ScreenUnknown => "screen_unknown",
            Self::PolicyUnknown => "policy_unknown",
            Self::NoConnection => "no_connection",
            Self::NotShared => "not_shared",
            Self::NotReady => "not_ready",
            Self::ConnectionTemplate => "connection_template",
            Self::ConfigurationSet => "configuration_set",
            Self::Tenant => "tenant",
        }
    }
}

/// What the hydrate statement read for one email.
struct Hydrated {
    snapshot: Option<Value>,
    error_code: Option<String>,
    pause_started_ms: Option<f64>,
    bulk_refused: bool,
    review: Option<Value>,
    connection: Option<Value>,
    probation: bool,
    customer: bool,
}

struct PrepareContext<'a> {
    partition: &'a PartitionKey,
    tag_prefix: DispatchTagPrefix,
    policy_config: PolicyConfig<'a>,
    /// The screen settings were read: a missing verdict is the screen sweep's to settle.
    screen_exact: bool,
    claim_exact: bool,
    override_rows: &'a [overrides::CachedOverride],
    bulk_send: bool,
}

/// One email ready for its claim and its single provider call. No `Debug`: it holds addresses
/// and content.
#[derive(Clone)]
struct Prepared {
    email_id: String,
    workspace_id: String,
    lease_id: String,
    region: String,
    dispatch_version: i32,
    kind: SesEmailKind,
    campaign_id: Option<String>,
    from: String,
    from_name: Option<String>,
    to: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    reply_to: Vec<String>,
    subject: String,
    html: Option<String>,
    text: Option<String>,
    headers: Vec<(String, String)>,
    tracking: bool,
    tenant_name: String,
    configuration_set: String,
    rate_retries: u32,
    pause_started_ms: Option<i64>,
    /// An outside workspace on the shared account: its marketing waits for the customer share.
    customer: bool,
    recipients: usize,
    /// Copies with the same key may share one `SendBulkEmail` call (`bulk.ts bulkKey`).
    bulk_key: Option<String>,
    claim_input: Value,
}

enum Verdict {
    Send(Box<Prepared>),
    Unsupported(Unsupported),
    /// Queued without a usable screen verdict: it leaves the queue for the screen sweep.
    HoldUnscreened,
    /// The stored snapshot cannot be read as an email: parked for an operator, never rejected.
    Corrupt(&'static str),
}

struct OwnerContext {
    tenant_name: String,
    feedback_topic: String,
    pool_tier: Option<String>,
    legacy_names: Option<bool>,
    /// `setup.ts setupResources` prefix: `<prefix>-transactional`, `<prefix>-marketing`.
    configuration_prefix: String,
}

/// JavaScript truthiness of a JSON value.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0 && !n.is_nan()),
        Some(Value::String(text)) => !text.is_empty(),
        Some(_) => true,
    }
}

fn text<'a>(fields: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    fields.get(key).and_then(Value::as_str)
}

fn present(value: Option<&Value>) -> Option<&Value> {
    value.filter(|value| !value.is_null())
}

/// An address list: missing is empty, anything but an array of strings is unreadable.
fn string_list(fields: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
    match fields.get(key) {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect(),
        Some(_) => None,
    }
}

fn header_list(fields: &Map<String, Value>) -> Option<Vec<(String, String)>> {
    match fields.get("headers") {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                let header = item.as_object()?;
                Some((
                    text(header, "Name")?.to_owned(),
                    text(header, "Value")?.to_owned(),
                ))
            })
            .collect(),
        Some(_) => None,
    }
}

/// The configuration-set prefix of a shared connection, derived from `tag_prefix`
/// (`api/src/ses/setup.ts setupResources` names the sets `<prefix>-transactional` /
/// `<prefix>-marketing` and the topic `<prefix>-feedback`). Returns `None` unless
/// `topic_arn` matches that exact expected topic ARN, leaving mismatched or legacy-prefix
/// connections to the existing dispatcher.
fn configuration_prefix(
    tag_prefix: DispatchTagPrefix,
    topic_arn: &str,
    partition: &PartitionKey,
    pool_tier: Option<&str>,
    legacy_names: Option<bool>,
) -> Option<String> {
    let tag = tag_prefix.as_str();
    let namespace = pool_tier.filter(|tier| legacy_names == Some(false) && !tier.is_empty());
    let expected_prefix = match namespace {
        Some(tier) => format!("{tag}-{tier}"),
        None => tag.to_owned(),
    };
    let expected_topic = format!(
        "arn:aws:sns:{}:{}:{expected_prefix}-feedback",
        partition.region(),
        partition.account_id()
    );
    (topic_arn == expected_topic).then_some(expected_prefix)
}

/// `claim.ts leaseDue` `owner`: how a workspace's shared connection sends. Sends through
/// ready shared-pool connections only, with the platform credentials.
fn owner_context(
    connection: &Map<String, Value>,
    workspace_id: &str,
    partition: &PartitionKey,
    tag_prefix: DispatchTagPrefix,
) -> Result<OwnerContext, Unsupported> {
    if text(connection, "kind") != Some("shared") {
        return Err(Unsupported::NotShared);
    }
    if present(connection.get("paused_at")).is_some()
        || text(connection, "tenant_state") != Some("ready")
    {
        return Err(Unsupported::NotReady);
    }
    if text(connection, "template_version") == Some("v5") {
        return Err(Unsupported::ConnectionTemplate);
    }
    let pool_tier = text(connection, "pool_tier").map(str::to_owned);
    let legacy_names = connection.get("legacy_names").and_then(Value::as_bool);
    let feedback_topic =
        text(connection, "feedback_topic_arn").ok_or(Unsupported::ConfigurationSet)?;
    let configuration_prefix = configuration_prefix(
        tag_prefix,
        feedback_topic,
        partition,
        pool_tier.as_deref(),
        legacy_names,
    )
    .ok_or(Unsupported::ConfigurationSet)?;
    let tenant_name = sesv2::tenant_name(
        text(connection, "pool_tenant_name"),
        truthy(connection.get("managed_tenant")),
        workspace_id,
    )
    .ok_or(Unsupported::Tenant)?;
    Ok(OwnerContext {
        tenant_name,
        feedback_topic: feedback_topic.to_owned(),
        pool_tier,
        legacy_names,
        configuration_prefix,
    })
}

/// `claim.ts prepareMail` and the claim's input row, for the mail this module sends itself.
fn prepare_row(
    context: &PrepareContext<'_>,
    queue: &QueueRow,
    local: &LeaseRow,
    meta: Hydrated,
) -> Verdict {
    let snapshot = if queue.snapshot_truncated {
        match meta.snapshot {
            Some(snapshot) => snapshot,
            None => return Verdict::Corrupt("SNAPSHOT_MISSING"),
        }
    } else {
        match serde_json::from_slice::<Value>(&queue.snapshot_json) {
            Ok(snapshot) => snapshot,
            Err(_) => return Verdict::Corrupt("SNAPSHOT_UNPARSEABLE"),
        }
    };
    let Some(snapshot) = snapshot.as_object() else {
        return Verdict::Corrupt("SNAPSHOT_UNPARSEABLE");
    };
    let actor = queue.actor_key_id.as_str();
    if actor.starts_with("mcp_") {
        return Verdict::Unsupported(Unsupported::McpOrigin);
    }
    if queue.simulated {
        return Verdict::Unsupported(Unsupported::Simulated);
    }
    if truthy(snapshot.get("deferredCampaign")) {
        return Verdict::Unsupported(Unsupported::DeferredCampaign);
    }
    match snapshot.get("attachments") {
        None | Some(Value::Null) => {}
        Some(Value::Array(files)) if files.is_empty() => {}
        Some(Value::Array(_)) => return Verdict::Unsupported(Unsupported::Attachments),
        Some(_) => return Verdict::Corrupt("SNAPSHOT_ATTACHMENTS"),
    }
    if truthy(snapshot.get("mime")) || truthy(snapshot.get("raw")) {
        return Verdict::Unsupported(Unsupported::RawContent);
    }
    let Some(connection) = meta.connection.as_ref().and_then(Value::as_object) else {
        return Verdict::Unsupported(Unsupported::NoConnection);
    };
    let owner = match owner_context(
        connection,
        &queue.workspace_id,
        context.partition,
        context.tag_prefix,
    ) {
        Ok(owner) => owner,
        Err(why) => return Verdict::Unsupported(why),
    };

    let kind = match text(snapshot, "kind") {
        Some("transactional") => SesEmailKind::Transactional,
        Some("marketing") => SesEmailKind::Marketing,
        _ => return Verdict::Corrupt("SNAPSHOT_KIND"),
    };
    let Some(from) = text(snapshot, "from")
        .filter(|from| from.split('@').nth(1).is_some_and(|host| !host.is_empty()))
    else {
        return Verdict::Corrupt("SNAPSHOT_FROM");
    };
    let Some(subject) = text(snapshot, "subject") else {
        return Verdict::Corrupt("SNAPSHOT_SUBJECT");
    };
    let (Some(to), Some(cc), Some(bcc), Some(reply_to)) = (
        string_list(snapshot, "to"),
        string_list(snapshot, "cc"),
        string_list(snapshot, "bcc"),
        string_list(snapshot, "replyTo"),
    ) else {
        return Verdict::Corrupt("SNAPSHOT_RECIPIENTS");
    };
    let recipients = to.len() + cc.len() + bcc.len();
    if recipients == 0 {
        return Verdict::Corrupt("SNAPSHOT_RECIPIENTS");
    }
    let Some(headers) = header_list(snapshot) else {
        return Verdict::Corrupt("SNAPSHOT_HEADERS");
    };

    // The content policy as of now (`mime.ts resolveHostedContentPolicy`), and whether the stored
    // copy and verdict already satisfy it.
    let verdict = snapshot.get("screenVerdict").and_then(Value::as_object);
    let verdict_status = verdict.and_then(|verdict| text(verdict, "status"));
    let verdict_reason = verdict.and_then(|verdict| text(verdict, "reason"));
    let verdict_rules = verdict.and_then(|verdict| text(verdict, "rules"));
    let source = if queue.campaign_id.is_some() {
        "campaign"
    } else {
        overrides::screen_source_of(Some(actor), truthy(snapshot.get("mailApp")))
    };
    let policy_overrides = overrides::screen_policy_overrides_from(
        context.override_rows,
        Some(queue.workspace_id.as_str()),
        Some(source),
    );
    let policy: HostedContentPolicy = overrides::resolve_hosted_content_policy(
        &context.policy_config,
        &PolicyInput {
            shared: true,
            pool_tier: owner.pool_tier.as_deref(),
            legacy_names: owner.legacy_names,
            from: &queue.from_address,
            probation: meta.probation,
            simulated: false,
            kind: kind.as_str(),
            screen: truthy(snapshot.get("screen")),
        },
        &policy_overrides,
    );
    if policy.screened && !overrides::has_usable_screen_verdict(verdict_status, verdict_reason) {
        return if context.screen_exact {
            Verdict::HoldUnscreened
        } else {
            Verdict::Unsupported(Unsupported::ScreenUnknown)
        };
    }
    if policy
        .rules
        .is_some_and(|rules: ContentRules| verdict_rules != Some(rules.as_str()))
    {
        return Verdict::Unsupported(Unsupported::ContentRules);
    }

    // The claim's inputs (`claim.ts claimGroup`). A frozen review speaks for its campaign copy.
    let review = meta.review.as_ref().and_then(Value::as_object);
    let binding = review
        .and_then(|review| present(review.get("binding")))
        .or_else(|| present(snapshot.get("binding")));
    let platform_notice = ["standing:", "billing:", "notice:"]
        .iter()
        .any(|prefix| actor.starts_with(prefix));
    if !context.claim_exact && (binding.is_some() || platform_notice) {
        return Verdict::Unsupported(Unsupported::PolicyUnknown);
    }
    let marketing = kind == SesEmailKind::Marketing;
    let notice =
        review.is_some_and(|review| review.get("requiredNotice") == Some(&Value::Bool(true)));
    let topic_id = if !marketing || notice {
        None
    } else {
        match review {
            Some(review) => text(review, "topicId"),
            None => text(snapshot, "topicId"),
        }
    };
    let held_stream = marketing || queue.campaign_id.is_some() || truthy(snapshot.get("bulk"));
    let destinations: Vec<String> = to
        .iter()
        .chain(&cc)
        .chain(&bcc)
        .map(|address| address.to_lowercase())
        .collect();
    let claim_input = json!({
        "id": queue.email_id,
        "workspace_id": queue.workspace_id,
        "dispatch_version": queue.dispatch_version,
        "status": "queued",
        "campaign_id": queue.campaign_id,
        "actor_key_id": queue.actor_key_id,
        "sender": from.to_lowercase(),
        "mcp_allowed": false,
        "feedback_topic": owner.feedback_topic,
        "binding": binding,
        "destinations": destinations,
        "hosted": true,
        "marketing": marketing,
        "notice": notice,
        "topic_id": topic_id,
        "held_stream": held_stream,
        "reply_authors": present(snapshot.get("replyAuthors")),
        "snapshot": Value::Null,
        "token_hash": Value::Null,
        "token_email": Value::Null,
        "token_page": Value::Null,
        "event_id": row_id("event"),
        "external_id": format!("attempt-start:{}:{}", queue.email_id, queue.dispatch_version),
        "attempt": i64::from(queue.dispatch_version) + 1,
    });

    let paused = meta.error_code.as_deref() == Some("SES_ACCOUNT_SENDING_PAUSED");
    let bulk_refused = meta.bulk_refused || meta.error_code.as_deref() == Some("SES_BULK_REFUSED");
    let mut prepared = Prepared {
        email_id: queue.email_id.clone(),
        workspace_id: queue.workspace_id.clone(),
        lease_id: local.lease_id.clone(),
        region: queue.region.clone(),
        dispatch_version: queue.dispatch_version,
        kind,
        campaign_id: queue.campaign_id.clone(),
        from: from.to_owned(),
        from_name: text(snapshot, "fromName").map(str::to_owned),
        to,
        cc,
        bcc,
        reply_to,
        subject: subject.to_owned(),
        html: text(snapshot, "html")
            .filter(|html| !html.is_empty())
            .map(str::to_owned),
        text: text(snapshot, "text")
            .filter(|text| !text.is_empty())
            .map(str::to_owned),
        headers,
        tracking: truthy(snapshot.get("tracking")),
        tenant_name: owner.tenant_name,
        configuration_set: format!("{}-{}", owner.configuration_prefix, kind.as_str()),
        rate_retries: queue.rate_retries,
        pause_started_ms: meta
            .pause_started_ms
            .filter(|_| paused)
            .map(|started| started as i64),
        customer: meta.customer,
        recipients,
        bulk_key: None,
        claim_input,
    };
    if context.bulk_send && marketing && prepared.campaign_id.is_some() && !bulk_refused {
        prepared.bulk_key = bulk_key(&prepared);
    }
    Verdict::Send(Box::new(prepared))
}

// ── Bulk plans (`api/src/sending/bulk.ts`) ───────────────────────────────────────────────────

/// One call's inline template and each copy's variable values as JSON, in the order of its
/// entries. `defaults` names every variable with an empty value.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BulkPlan {
    subject: Option<String>,
    html: Option<String>,
    text: Option<String>,
    defaults: String,
    data: Vec<String>,
}

enum PlanResult {
    Plan(BulkPlan),
    /// The copies exceed a ceiling together: halve the group.
    Large,
    /// No template renders every copy exactly: send each with `SendEmail`.
    Unshared,
}

/// Mail that goes out in one provider call, by position in the wave.
enum SendUnit {
    Single(usize),
    Bulk { indices: Vec<usize>, plan: BulkPlan },
}

/// A character Handlebars neither escapes nor treats specially (`bulk.ts SEPARATOR`, negated):
/// letters, digits, spaces and plain punctuation.
fn is_template_word(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '_'
            | '.'
            | ','
            | ':'
            | ';'
            | '!'
            | '?'
            | '@'
            | '#'
            | '$'
            | '%'
            | '('
            | ')'
            | '*'
            | '+'
            | '/'
            | '~'
            | '['
            | ']'
            | '|'
            | '^'
            | '-'
    ) || matches!(
        ch.general_category_group(),
        GeneralCategoryGroup::Letter | GeneralCategoryGroup::Number
    )
}

/// `value.split(SEPARATOR)`: words at even positions, the separators between them at odd ones.
/// Always an odd number of pieces; a word may be empty.
fn split_pieces(value: &str) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut in_word = true;
    for (at, ch) in value.char_indices() {
        let word = is_template_word(ch);
        if word != in_word {
            pieces.push(value.get(start..at).unwrap_or(""));
            start = at;
            in_word = word;
        }
    }
    pieces.push(value.get(start..).unwrap_or(""));
    if !in_word {
        pieces.push("");
    }
    pieces
}

/// The parts `SendEmail` would send: subject, HTML and text.
fn template_part(item: &Prepared, slot: usize) -> Option<&str> {
    match slot {
        0 => Some(item.subject.as_str()),
        1 => item.html.as_deref(),
        _ => item.text.as_deref(),
    }
}

/// `bulk.ts bulkKey`: one campaign, sender, reply-to, tracking and tenant, and the same
/// separators in each part. Nothing: this email goes out with `SendEmail`.
fn bulk_key(item: &Prepared) -> Option<String> {
    // Entry headers replace a template's by name, so a repeated name would not survive; none may
    // hold a mustache.
    let mut names = HashSet::new();
    for (name, value) in &item.headers {
        if !names.insert(name.to_lowercase()) || format!("{name}{value}").contains("{{") {
            return None;
        }
    }
    let shapes: Vec<Option<Vec<&str>>> = (0..3)
        .map(|slot| {
            template_part(item, slot)
                .map(|value| split_pieces(value).into_iter().skip(1).step_by(2).collect())
        })
        .collect();
    if shapes
        .iter()
        .flatten()
        .flatten()
        .any(|separator| separator.contains("{{"))
    {
        return None;
    }
    serde_json::to_string(&(
        item.campaign_id.as_deref(),
        &item.workspace_id,
        &item.region,
        &item.from,
        item.from_name.as_deref(),
        &item.reply_to,
        item.tracking,
        &item.tenant_name,
        &shapes,
    ))
    .ok()
}

/// `bulk.ts bulkPlan`: a word that is the same in every copy stays in the template; one that
/// differs becomes a variable. A word holds no character any escaping changes, so the template
/// renders each copy byte for byte.
fn bulk_plan(members: &[&Prepared]) -> PlanResult {
    let mut variables = 0usize;
    let mut data: Vec<Map<String, Value>> = members.iter().map(|_| Map::new()).collect();
    let mut fields: [Option<String>; 3] = [None, None, None];
    for (slot, field) in fields.iter_mut().enumerate() {
        let values: Vec<Option<&str>> = members
            .iter()
            .map(|item| template_part(item, slot))
            .collect();
        if values.iter().all(Option::is_none) {
            continue;
        }
        let Some(values) = values.into_iter().collect::<Option<Vec<&str>>>() else {
            return PlanResult::Unshared;
        };
        let pieces: Vec<Vec<&str>> = values.iter().map(|value| split_pieces(value)).collect();
        let Some(first) = pieces.first() else {
            return PlanResult::Unshared;
        };
        let same_shape = pieces.iter().all(|copy| {
            copy.len() == first.len()
                && copy
                    .iter()
                    .zip(first)
                    .enumerate()
                    .all(|(at, (piece, lead))| at % 2 == 0 || piece == lead)
        });
        if !same_shape {
            return PlanResult::Unshared;
        }
        let mut template = String::new();
        for (at, lead) in first.iter().enumerate() {
            if at % 2 == 1 || pieces.iter().all(|copy| copy.get(at) == Some(lead)) {
                template.push_str(lead);
                continue;
            }
            let before = at
                .checked_sub(1)
                .and_then(|at| first.get(at))
                .copied()
                .unwrap_or("");
            let after = first.get(at + 1).copied().unwrap_or("");
            if before.ends_with('{') || before.ends_with('\\') || after.starts_with('}') {
                return PlanResult::Unshared;
            }
            let name = format!("v{variables}");
            variables += 1;
            template.push_str("{{");
            template.push_str(&name);
            template.push_str("}}");
            for (copy, values) in pieces.iter().zip(data.iter_mut()) {
                let word = copy.get(at).copied().unwrap_or("");
                values.insert(name.clone(), Value::from(word));
            }
        }
        *field = Some(template);
    }
    let data: Vec<String> = data
        .into_iter()
        .map(|values| Value::Object(values).to_string())
        .collect();
    let template_bytes: usize = fields.iter().flatten().map(String::len).sum();
    if template_bytes > BULK_TEMPLATE_BYTES || data.iter().any(|json| json.len() > BULK_ENTRY_BYTES)
    {
        return PlanResult::Large;
    }
    let defaults: Map<String, Value> = (0..variables)
        .map(|number| (format!("v{number}"), Value::from("")))
        .collect();
    let [subject, html, text] = fields;
    let plan = BulkPlan {
        subject,
        html,
        text,
        defaults: Value::Object(defaults).to_string(),
        data,
    };
    match bulk_request_bytes(members, &plan) {
        Some(bytes) if bytes <= BULK_REQUEST_BYTES => PlanResult::Plan(plan),
        _ => PlanResult::Large,
    }
}

fn pause_expired(item: &Prepared, now_ms: i64) -> bool {
    item.pause_started_ms
        .is_some_and(|started| now_ms >= started.saturating_add(sesv2::ACCOUNT_PAUSE_MAX_MS))
}

/// `bulk.ts sendUnits`: groups prepared mail, in order, into provider calls. Copies with the same
/// key share a call of at most `BULK_MAX_ENTRIES` entries and `limit` recipients; everything
/// else, and a group of one, is a call of its own.
fn plan_units(
    items: &[&Prepared],
    bulk_enabled: bool,
    bulk_refused_active: bool,
    limit: usize,
    now_ms: i64,
) -> Vec<SendUnit> {
    if !bulk_enabled || bulk_refused_active || limit < 2 {
        return (0..items.len()).map(SendUnit::Single).collect();
    }
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut open: HashMap<&str, (usize, usize)> = HashMap::new();
    for (index, item) in items.iter().enumerate() {
        let Some(key) = item.bulk_key.as_deref() else {
            groups.push(vec![index]);
            continue;
        };
        let current = open.get(key).copied().filter(|(group, recipients)| {
            groups
                .get(*group)
                .is_some_and(|members| members.len() < BULK_MAX_ENTRIES)
                && recipients + item.recipients <= limit
        });
        let (group, recipients) = current.unwrap_or_else(|| {
            groups.push(Vec::new());
            (groups.len() - 1, 0)
        });
        if let Some(members) = groups.get_mut(group) {
            members.push(index);
        }
        open.insert(key, (group, recipients + item.recipients));
    }
    let mut units = Vec::new();
    for group in groups {
        plan_group(
            items,
            group,
            bulk_enabled,
            bulk_refused_active,
            now_ms,
            &mut units,
        );
    }
    units
}

/// `bulk.ts planned` with `dispatcher.ts sendBulk`'s rule for what is left to send: an entry
/// whose account pause ran out is settled by `send_email` without a call, and the rest share a
/// `SendBulkEmail` only when at least two are left ([`choose_send_route`]).
fn plan_group(
    items: &[&Prepared],
    group: Vec<usize>,
    bulk_enabled: bool,
    bulk_refused_active: bool,
    now_ms: i64,
    units: &mut Vec<SendUnit>,
) {
    let (live, expired): (Vec<usize>, Vec<usize>) = group.into_iter().partition(|index| {
        items
            .get(*index)
            .is_some_and(|item| !pause_expired(item, now_ms))
    });
    units.extend(expired.into_iter().map(SendUnit::Single));
    let mut pending = vec![live];
    while let Some(mut part) = pending.pop() {
        // Every prepared row is a shared-pool connection's, which may use SendBulkEmail.
        let route = choose_send_route(bulk_enabled, true, bulk_refused_active, part.len());
        let members: Vec<&Prepared> = part
            .iter()
            .filter_map(|index| items.get(*index).copied())
            .collect();
        if route == SendRoute::Single || members.len() != part.len() {
            units.extend(part.into_iter().map(SendUnit::Single));
            continue;
        }
        match bulk_plan(&members) {
            PlanResult::Plan(plan) => units.push(SendUnit::Bulk {
                indices: part,
                plan,
            }),
            PlanResult::Unshared => units.extend(part.into_iter().map(SendUnit::Single)),
            PlanResult::Large => {
                let tail = part.split_off(bisect_point(part.len()));
                pending.push(tail);
                pending.push(part);
            }
        }
    }
}

// ── Provider calls ───────────────────────────────────────────────────────────────────────────

fn strs(values: &[String]) -> Vec<&str> {
    values.iter().map(String::as_str).collect()
}

fn ses_headers(headers: &[(String, String)]) -> Vec<SesHeader<'_>> {
    headers
        .iter()
        .map(|(name, value)| SesHeader { name, value })
        .collect()
}

fn tracking(on: bool) -> SesTrackingOverrides {
    SesTrackingOverrides {
        open_tracking_enabled: on,
        click_tracking_enabled: on,
    }
}

fn attempt_number(dispatch_version: i32) -> u32 {
    u32::try_from(dispatch_version).unwrap_or(0)
}

/// One `SendEmail` (`dispatcher.ts sendOne`). Called once per claimed attempt.
async fn send_single(creds: &AwsCredentials, item: &Prepared, now_ms: i64) -> SesOutcome {
    let (to, cc, bcc) = (strs(&item.to), strs(&item.cc), strs(&item.bcc));
    let reply_to = strs(&item.reply_to);
    let headers = ses_headers(&item.headers);
    let request = SendEmailRequest {
        email_id: &item.email_id,
        workspace_id: &item.workspace_id,
        kind: item.kind,
        from: &item.from,
        from_name: item.from_name.as_deref(),
        destination: SesDestination {
            to: &to,
            cc: &cc,
            bcc: &bcc,
        },
        reply_to: &reply_to,
        configuration_set_name: Some(item.configuration_set.as_str()),
        tracking: tracking(item.tracking),
        tenant_name: Some(item.tenant_name.as_str()),
        content: SesContent::Simple(SesSimpleContent {
            subject: &item.subject,
            text: item.text.as_deref(),
            html: item.html.as_deref(),
            headers: &headers,
            attachments: &[],
        }),
        dispatch_version: attempt_number(item.dispatch_version),
        rate_retries: item.rate_retries,
        account_pause_started_at_ms: item.pause_started_ms,
    };
    let endpoint = SesEndpoint::Aws {
        region: &item.region,
    };
    sesv2::send_email(creds, endpoint, &request, now_ms).await
}

/// What a `SendBulkEmail` request borrows from its copies.
struct BulkParts<'a> {
    to: Vec<Vec<&'a str>>,
    cc: Vec<Vec<&'a str>>,
    bcc: Vec<Vec<&'a str>>,
    headers: Vec<Vec<SesHeader<'a>>>,
    reply_to: Vec<&'a str>,
}

impl<'a> BulkParts<'a> {
    fn new(members: &[&'a Prepared]) -> Self {
        Self {
            to: members.iter().map(|item| strs(&item.to)).collect(),
            cc: members.iter().map(|item| strs(&item.cc)).collect(),
            bcc: members.iter().map(|item| strs(&item.bcc)).collect(),
            headers: members
                .iter()
                .map(|item| ses_headers(&item.headers))
                .collect(),
            reply_to: members
                .first()
                .map(|first| strs(&first.reply_to))
                .unwrap_or_default(),
        }
    }

    /// One entry per copy, in order. Fewer than `members` only if the plan is not theirs.
    fn entries<'b>(
        &'b self,
        members: &[&'b Prepared],
        plan: &'b BulkPlan,
    ) -> Vec<SendBulkEntry<'b>> {
        members
            .iter()
            .enumerate()
            .filter_map(|(at, item)| {
                Some(SendBulkEntry {
                    email_id: &item.email_id,
                    workspace_id: &item.workspace_id,
                    destination: SesDestination {
                        to: self.to.get(at)?,
                        cc: self.cc.get(at)?,
                        bcc: self.bcc.get(at)?,
                    },
                    headers: self.headers.get(at)?,
                    replacement_template_data_json: plan.data.get(at)?,
                    dispatch_version: attempt_number(item.dispatch_version),
                    rate_retries: item.rate_retries,
                    account_pause_started_at_ms: item.pause_started_ms,
                })
            })
            .collect()
    }

    /// `bulk.ts bulkRequest`: the first copy speaks for what a key makes them share.
    fn request<'b>(
        &'b self,
        first: &'b Prepared,
        plan: &'b BulkPlan,
        entries: &'b [SendBulkEntry<'b>],
    ) -> SendBulkEmailRequest<'b> {
        SendBulkEmailRequest {
            workspace_id: &first.workspace_id,
            kind: first.kind,
            from: &first.from,
            from_name: first.from_name.as_deref(),
            reply_to: &self.reply_to,
            configuration_set_name: Some(first.configuration_set.as_str()),
            tracking: tracking(first.tracking),
            tenant_name: Some(first.tenant_name.as_str()),
            template_subject: plan.subject.as_deref(),
            template_html: plan.html.as_deref(),
            template_text: plan.text.as_deref(),
            default_template_data_json: &plan.defaults,
            entries,
        }
    }
}

/// The request's size on the wire (`bulk.ts bulkRequestBytes`), or nothing when it cannot be built.
fn bulk_request_bytes(members: &[&Prepared], plan: &BulkPlan) -> Option<usize> {
    let first = members.first().copied()?;
    let parts = BulkParts::new(members);
    let entries = parts.entries(members, plan);
    if entries.len() != members.len() {
        return None;
    }
    let request = parts.request(first, plan, &entries);
    sesv2::build_send_bulk_email_body(&request)
        .ok()
        .map(|body| body.len())
}

/// Local guard refusal when a bulk plan cannot produce one entry per member; SES is not called.
const BULK_PLAN_MISMATCH: &str = "BULK_PLAN_MISMATCH";

/// One `SendBulkEmail` for copies that share a plan (`dispatcher.ts sendBulk`): an outcome per
/// copy, in order. Called once per group; never with fewer than two copies.
async fn send_bulk(
    creds: &AwsCredentials,
    group: &[Arc<Prepared>],
    plan: &BulkPlan,
    now_ms: i64,
) -> Vec<SesOutcome> {
    let members: Vec<&Prepared> = group.iter().map(Arc::as_ref).collect();
    let Some(first) = members.first().copied() else {
        return Vec::new();
    };
    let parts = BulkParts::new(&members);
    let entries = parts.entries(&members, plan);
    if entries.len() != members.len()
        || choose_send_route(true, true, false, entries.len()) != SendRoute::Bulk
    {
        // Not a call this module may make: SES is not reached, and each copy goes again as a
        // SendEmail.
        return members
            .iter()
            .map(|_| SesOutcome::DispatchDeferred {
                error_code: "SES_BULK_REFUSED",
                refusal: BULK_PLAN_MISMATCH.to_owned(),
                requeue_at_ms: now_ms.saturating_add(2_000),
                diagnostics: SesDiagnostics::default(),
            })
            .collect();
    }
    let request = parts.request(first, plan, &entries);
    let endpoint = SesEndpoint::Aws {
        region: &first.region,
    };
    sesv2::send_bulk_email(creds, endpoint, &request, now_ms).await
}

/// A provider call that ended without an answer this process saw: SES may have accepted it.
fn lost_outcome() -> SesOutcome {
    SesOutcome::AcceptanceUnknown {
        error_code: "SES_ACCEPTANCE_UNKNOWN",
        detail_code: "SES_ACCEPTANCE_UNKNOWN",
        bulk_status: None,
        diagnostics: SesDiagnostics::default(),
    }
}

fn put_diagnostics(data: &mut Map<String, Value>, diagnostics: &SesDiagnostics) {
    let known = [
        ("awsRequestId", &diagnostics.aws_request_id),
        ("deniedAction", &diagnostics.denied_action),
        ("deniedResource", &diagnostics.denied_resource),
        ("denialMessage", &diagnostics.denial_message),
    ];
    for (key, value) in known {
        if let Some(value) = value {
            data.insert(key.to_owned(), Value::from(value.as_str()));
        }
    }
}

/// The outcome to record for one provider answer (`dispatcher.ts` `Outcome`). The event data is
/// what TypeScript stores: codes, flags and AWS's own diagnostics, never content or addresses.
fn staged_from(item: &Prepared, outcome: SesOutcome, now_ms: i64) -> StagedOutcome {
    let wait =
        |requeue_at_ms: i64| u64::try_from(requeue_at_ms.saturating_sub(now_ms)).unwrap_or(0);
    let mut data = Map::new();
    let (kind, provider_id, error_code, requeue_wait_ms) = match outcome {
        SesOutcome::Accepted { provider_id } => {
            (WorkerOutcomeKind::Accepted, Some(provider_id), None, None)
        }
        SesOutcome::Reject {
            error_code,
            provider_called,
            diagnostics,
        } => {
            data.insert("code".to_owned(), Value::from(error_code.as_str()));
            if !provider_called || error_code == "SES_ACCOUNT_PAUSE_EXPIRED" {
                data.insert("providerCalled".to_owned(), Value::from(provider_called));
            }
            data.insert("retryable".to_owned(), Value::from(false));
            put_diagnostics(&mut data, &diagnostics);
            (WorkerOutcomeKind::Reject, None, Some(error_code), None)
        }
        SesOutcome::ProviderThrottled {
            error_code,
            requeue_at_ms,
            attempt,
            diagnostics,
        } => {
            data.insert("code".to_owned(), Value::from(error_code));
            data.insert("retryable".to_owned(), Value::from(true));
            if let Some(attempt) = attempt {
                data.insert("attempt".to_owned(), Value::from(attempt));
            }
            put_diagnostics(&mut data, &diagnostics);
            // A daily denial carries no time of its own: it waits for the next account sample.
            let waited = requeue_at_ms.map_or(QUOTA_REFRESH_MS.unsigned_abs(), wait);
            (
                WorkerOutcomeKind::ProviderThrottled,
                None,
                Some(error_code.to_owned()),
                Some(waited),
            )
        }
        SesOutcome::DispatchDeferred {
            error_code,
            refusal,
            requeue_at_ms,
            diagnostics,
        } => {
            data.insert("code".to_owned(), Value::from(error_code));
            data.insert(
                "providerCalled".to_owned(),
                Value::from(refusal != BULK_PLAN_MISMATCH),
            );
            data.insert("retryable".to_owned(), Value::from(true));
            data.insert("refusal".to_owned(), Value::from(refusal));
            put_diagnostics(&mut data, &diagnostics);
            (
                WorkerOutcomeKind::DispatchDeferred,
                None,
                Some(error_code.to_owned()),
                Some(wait(requeue_at_ms)),
            )
        }
        SesOutcome::AcceptanceUnknown {
            error_code,
            detail_code,
            bulk_status,
            diagnostics,
        } => {
            data.insert("code".to_owned(), Value::from(detail_code));
            data.insert("retryable".to_owned(), Value::from(false));
            if let Some(status) = bulk_status {
                data.insert("bulkStatus".to_owned(), Value::from(status));
            }
            put_diagnostics(&mut data, &diagnostics);
            (
                WorkerOutcomeKind::AcceptanceUnknown,
                None,
                Some(error_code.to_owned()),
                None,
            )
        }
    };
    StagedOutcome {
        email_id: item.email_id.clone(),
        workspace_id: item.workspace_id.clone(),
        region: item.region.clone(),
        dispatch_version: item.dispatch_version,
        kind,
        provider_id,
        error_code,
        data: Value::Object(data),
        requeue_wait_ms,
        simulated: false,
        campaign_id: item.campaign_id.clone(),
    }
}

/// What a wave's answers ask of the partition's pacing.
fn feedback_from(
    items: &[Arc<Prepared>],
    outcomes: &[StagedOutcome],
    bulk_refused: bool,
) -> GateFeedback {
    let mut feedback = GateFeedback {
        bulk_refused,
        ..GateFeedback::default()
    };
    for (item, outcome) in items.iter().zip(outcomes) {
        let code = outcome.error_code.as_deref();
        let called = outcome.data.get("providerCalled");
        match outcome.kind {
            WorkerOutcomeKind::Accepted => feedback.accepted = true,
            WorkerOutcomeKind::AcceptanceUnknown => feedback.acceptance_unknown = true,
            WorkerOutcomeKind::ProviderThrottled if code != Some("SES_DAILY_QUOTA_EXHAUSTED") => {
                match item.kind {
                    SesEmailKind::Marketing => feedback.brake_marketing = true,
                    SesEmailKind::Transactional => feedback.brake_transactional = true,
                }
            }
            _ => {}
        }
        if code == Some("SES_DAILY_QUOTA_EXHAUSTED") {
            feedback.daily_exhausted = true;
        }
        if code == Some("SES_ACCOUNT_SENDING_PAUSED")
            || (code == Some("SES_ACCOUNT_PAUSE_EXPIRED") && called == Some(&Value::Bool(true)))
        {
            feedback.account_paused = true;
        } else if called != Some(&Value::Bool(false)) {
            feedback.provider_answered = true;
        }
    }
    feedback
}

#[derive(Default)]
struct OutcomeTally {
    accepted: usize,
    rejected: usize,
    throttled: usize,
    deferred: usize,
    acceptance_unknown: usize,
}

impl OutcomeTally {
    fn count(&mut self, kind: WorkerOutcomeKind) {
        match kind {
            WorkerOutcomeKind::Accepted => self.accepted += 1,
            WorkerOutcomeKind::Reject => self.rejected += 1,
            WorkerOutcomeKind::ProviderThrottled => self.throttled += 1,
            WorkerOutcomeKind::DispatchDeferred => self.deferred += 1,
            WorkerOutcomeKind::AcceptanceUnknown => self.acceptance_unknown += 1,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    use crate::config::Config;
    use crate::dispatch::store::{QueueState, StoreConfig};

    fn partition() -> PartitionKey {
        PartitionKey::parse("123456789012:us-east-1").unwrap()
    }

    fn prepared(id: &str) -> Prepared {
        Prepared {
            email_id: id.to_owned(),
            workspace_id: "ws_1".to_owned(),
            lease_id: format!("lse_{id}"),
            region: "us-east-1".to_owned(),
            dispatch_version: 0,
            kind: SesEmailKind::Marketing,
            campaign_id: Some("cmp_1".to_owned()),
            from: "news@example.com".to_owned(),
            from_name: None,
            to: vec![format!("{id}@example.net")],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            subject: "Hello".to_owned(),
            html: Some(format!("<p>Hi {id}</p>")),
            text: Some(format!("Hi {id}")),
            headers: Vec::new(),
            tracking: true,
            tenant_name: "bane-ws_1".to_owned(),
            configuration_set: "bane-marketing".to_owned(),
            rate_retries: 0,
            pause_started_ms: None,
            customer: false,
            recipients: 1,
            bulk_key: None,
            claim_input: json!({}),
        }
    }

    fn keyed(id: &str) -> Prepared {
        let mut item = prepared(id);
        item.bulk_key = bulk_key(&item);
        item
    }

    fn outcome(kind: WorkerOutcomeKind) -> StagedOutcome {
        StagedOutcome {
            email_id: "eml_1".to_owned(),
            workspace_id: "ws_1".to_owned(),
            region: "us-east-1".to_owned(),
            dispatch_version: 2,
            kind,
            provider_id: Some("0100-abc".to_owned()),
            error_code: None,
            data: json!({ "code": "X" }),
            requeue_wait_ms: Some(1_500),
            simulated: false,
            campaign_id: Some("cmp_1".to_owned()),
        }
    }

    fn queue_row(snapshot: &Value) -> QueueRow {
        QueueRow {
            email_id: "eml_1".to_owned(),
            workspace_id: "ws_1".to_owned(),
            partition_key: "123456789012:us-east-1".to_owned(),
            region: "us-east-1".to_owned(),
            account_id: Some("123456789012".to_owned()),
            actor_key_id: "key_1".to_owned(),
            sender_id: None,
            from_address: "sender@example.com".to_owned(),
            from_domain: "example.com".to_owned(),
            kind: crate::dispatch::store::EmailKind::Transactional,
            is_bulk: false,
            priority: 0,
            campaign_id: None,
            review_id: None,
            review_ordinal: None,
            recipient_count: 2,
            simulated: false,
            dispatch_version: 3,
            rate_retries: 1,
            snapshot_json: serde_json::to_vec(snapshot).unwrap(),
            snapshot_truncated: false,
            available_at_ms: 0,
            created_at_ms: 0,
            pg_lease_until_ms: 0,
            pg_epoch: 7,
            state: QueueState::Leased,
            local_attempts: 1,
            enqueued_at_ms: 0,
            updated_at_ms: 0,
        }
    }

    fn lease_row() -> LeaseRow {
        LeaseRow {
            lease_id: "lse_1".to_owned(),
            email_id: "eml_1".to_owned(),
            workspace_id: "ws_1".to_owned(),
            partition_key: "123456789012:us-east-1".to_owned(),
            worker_id: "test-node:blue".to_owned(),
            host_id: "test-node".to_owned(),
            slot: DispatchSlot::Blue,
            pg_epoch: 7,
            dispatch_version: 3,
            phase: LeasePhase::LocalLeased,
            outcome_json: None,
            provider_id: None,
            acquired_at_ms: 0,
            expires_at_ms: 0,
            heartbeat_at_ms: 0,
        }
    }

    fn snapshot() -> Value {
        json!({
            "from": "Sender@Example.com",
            "to": ["One@Example.net"],
            "cc": ["two@example.net"],
            "bcc": [],
            "replyTo": [],
            "region": "us-east-1",
            "kind": "transactional",
            "subject": "Receipt",
            "html": "<p>Thanks</p>",
            "text": "",
            "attachments": [],
            "tracking": false,
            "headers": [{ "Name": "X-Order", "Value": "42" }],
            "screenVerdict": { "status": "passed", "rules": "standard" },
        })
    }

    fn connection() -> Value {
        json!({
            "id": "pc_1",
            "kind": "shared",
            "paused_at": null,
            "tenant_state": "ready",
            "template_version": null,
            "pool_tier": "probation",
            "legacy_names": false,
            "pool_tenant_name": "nightmail-probation-ws_1",
            "managed_tenant": true,
            "feedback_topic_arn": "arn:aws:sns:us-east-1:123456789012:nightmail-probation-feedback",
        })
    }

    fn hydrated() -> Hydrated {
        Hydrated {
            snapshot: None,
            error_code: None,
            pause_started_ms: None,
            bulk_refused: false,
            review: None,
            connection: Some(connection()),
            probation: false,
            customer: true,
        }
    }

    fn context(partition: &PartitionKey) -> PrepareContext<'_> {
        PrepareContext {
            partition,
            tag_prefix: DispatchTagPrefix::Nightmail,
            policy_config: PolicyConfig {
                hosted_screen: true,
                trusted_pool: false,
                builtin_domain: None,
            },
            screen_exact: true,
            claim_exact: true,
            override_rows: &[],
            bulk_send: true,
        }
    }

    fn sent(verdict: Verdict) -> Prepared {
        match verdict {
            Verdict::Send(prepared) => *prepared,
            Verdict::Unsupported(why) => panic!("unsupported: {}", why.as_str()),
            Verdict::HoldUnscreened => panic!("held for screening"),
            Verdict::Corrupt(code) => panic!("corrupt: {code}"),
        }
    }

    fn refused(verdict: Verdict) -> Unsupported {
        match verdict {
            Verdict::Unsupported(why) => why,
            _ => panic!("expected an unsupported row"),
        }
    }

    fn bucket(rate: f64) -> TokenBucket {
        let sample = QuotaSample {
            rate,
            max_24h: Some(1_000.0),
            sent_24h: 100.0,
            customer_sent: 40.0,
            checked_ms: 1_000,
            age_ms: 0,
            from_provider: true,
        };
        observe_quota(
            None,
            "123456789012:us-east-1",
            &sample,
            1_000,
            QUOTA_REFRESH_MS,
        )
    }

    #[test]
    fn choose_send_route_sends_singletons_via_send_email() {
        assert_eq!(choose_send_route(true, true, false, 0), SendRoute::Single);
        assert_eq!(choose_send_route(true, true, false, 1), SendRoute::Single);
        assert_eq!(choose_send_route(true, true, false, 2), SendRoute::Bulk);
        assert_eq!(
            choose_send_route(true, true, false, BULK_MAX_ENTRIES),
            SendRoute::Bulk
        );
        assert_eq!(
            choose_send_route(true, true, false, BULK_MAX_ENTRIES + 1),
            SendRoute::Single
        );
        assert_eq!(choose_send_route(false, true, false, 10), SendRoute::Single);
        assert_eq!(choose_send_route(true, false, false, 10), SendRoute::Single);
        assert_eq!(choose_send_route(true, true, true, 10), SendRoute::Single);
    }

    #[test]
    fn staged_outcome_round_trips_and_debug_is_redacted() {
        let mut staged = outcome(WorkerOutcomeKind::Reject);
        staged.error_code = Some("MessageRejected".to_owned());
        staged.data = json!({ "code": "MessageRejected", "denialMessage": "secret detail" });
        let bytes = serde_json::to_vec(&staged).unwrap();
        let back: StagedOutcome = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back, staged);
        assert!(
            String::from_utf8(bytes)
                .unwrap()
                .contains("\"kind\":\"reject\"")
        );

        let shown = format!("{staged:?}");
        assert!(shown.contains("eml_1"));
        assert!(shown.contains("MessageRejected"));
        assert!(!shown.contains("secret detail"));
        assert!(!shown.contains("ws_1"));
        assert!(!shown.contains("cmp_1"));
    }

    #[test]
    fn only_on_mode_may_write_postgres_or_call_ses() {
        assert_eq!(guard_live(DispatchMode::On), Ok(()));
        assert_eq!(
            guard_live(DispatchMode::Shadow),
            Err(WorkerError::ShadowMode)
        );
        assert_eq!(guard_live(DispatchMode::Off), Err(WorkerError::ShadowMode));
    }

    #[tokio::test]
    async fn shadow_mode_refuses_every_mutation_without_touching_postgres_or_ses() {
        tokio_rustls::rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let config = Config::load(|name| match name {
            "NIGHTMAIL_TS_UPSTREAM" => Some(OsString::from("http://127.0.0.1:8787")),
            "DATABASE_URL" => Some(OsString::from("postgres://api@127.0.0.1:5432/nightmail")),
            "MULTI_TENANT" => Some(OsString::from("true")),
            "ENABLE_LIVE_SES" => Some(OsString::from("true")),
            "AWS_ACCESS_KEY_ID" => Some(OsString::from("AKIAIOSFODNN7EXAMPLE")),
            "AWS_SECRET_ACCESS_KEY" => Some(OsString::from("secret")),
            _ => None,
        })
        .unwrap();
        let owned = Arc::new(Owned::new(config.owned.unwrap()).unwrap());
        let dir = std::env::temp_dir().join(format!("nm-dispatch-worker-{}", uuid::Uuid::new_v4()));
        let mut dispatch = DispatchConfig::default_for_test(dir.join("queue.db"));
        dispatch.mode = DispatchMode::Shadow;
        let store = Arc::new(
            DispatchStore::open(StoreConfig::from_dispatch(&dispatch))
                .await
                .unwrap(),
        );
        let leases = Arc::new(LeaseManager::new(
            &dispatch,
            "test-node".to_owned(),
            Vec::new(),
        ));
        let pool = WorkerPool::new(
            Arc::clone(&owned),
            &dispatch,
            Arc::clone(&store),
            leases,
            "test-node".to_owned(),
        );
        let lease = OwnedLease {
            partition: partition(),
            owner_host: "test-node".to_owned(),
            owner_slot: DispatchSlot::Blue,
            epoch: 1,
            acquired_at: Instant::now(),
            ttl: Duration::from_secs(15),
            safety_margin: Duration::from_secs(3),
        };

        assert_eq!(
            pool.claim_group(&lease, "us-east-1", &json!([])).await,
            Err(WorkerError::ShadowMode)
        );
        assert_eq!(
            pool.record_outcomes(&[outcome(WorkerOutcomeKind::Accepted)])
                .await,
            Err(WorkerError::ShadowMode)
        );
        let creds = owned.settings.aws_credentials.clone().unwrap();
        let endpoint = SesEndpoint::Aws {
            region: "us-east-1",
        };
        assert_eq!(
            pool.ensure_quota(&lease.partition, &creds, endpoint).await,
            Err(WorkerError::ShadowMode)
        );
        assert_eq!(pool.flush_dlq_once(8).await, Err(WorkerError::ShadowMode));
        assert_eq!(
            pool.recover_and_replay().await,
            Err(WorkerError::ShadowMode)
        );

        let stats = pool.stats();
        assert_eq!(stats.in_flight_ses, 0);
        assert_eq!(
            stats.recorded + stats.claimed_attempting + stats.accepted,
            0
        );
        assert_eq!(owned.db.connections(), 0);

        store.close().await.ok();
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn shadow_step_seeds_raw_bucket_and_dequeues_without_ses() {
        use crate::dispatch::store::{EmailKind, QueueState};
        tokio_rustls::rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let config = Config::load(|name| match name {
            "NIGHTMAIL_TS_UPSTREAM" => Some(OsString::from("http://127.0.0.1:8787")),
            "DATABASE_URL" => Some(OsString::from("postgres://api@127.0.0.1:9/nightmail")),
            "MULTI_TENANT" => Some(OsString::from("true")),
            "ENABLE_LIVE_SES" => Some(OsString::from("true")),
            "AWS_ACCESS_KEY_ID" => Some(OsString::from("AKIAIOSFODNN7EXAMPLE")),
            "AWS_SECRET_ACCESS_KEY" => Some(OsString::from("secret")),
            _ => None,
        })
        .unwrap();
        let owned = Arc::new(Owned::new(config.owned.unwrap()).unwrap());
        let dir = std::env::temp_dir().join(format!("nm-dispatch-shadow-{}", uuid::Uuid::new_v4()));
        let mut dispatch = DispatchConfig::default_for_test(dir.join("queue.db"));
        dispatch.mode = DispatchMode::Shadow;
        dispatch.rate_factor = 0.5;
        let sharded = PartitionKey::parse("123456789012:us-east-1:0/2").unwrap();
        let store = Arc::new(
            DispatchStore::open(StoreConfig::from_dispatch(&dispatch))
                .await
                .unwrap(),
        );
        let leases = Arc::new(LeaseManager::new(
            &dispatch,
            "test-node".to_owned(),
            vec![sharded.clone()],
        ));
        let pool = WorkerPool::new(
            Arc::clone(&owned),
            &dispatch,
            Arc::clone(&store),
            leases,
            "test-node".to_owned(),
        );
        let now_ms = clock::unix_ms();
        let row = QueueRow {
            email_id: "eml_shadow_1".to_owned(),
            workspace_id: "ws_1".to_owned(),
            partition_key: sharded.as_str().to_owned(),
            region: "us-east-1".to_owned(),
            account_id: Some("123456789012".to_owned()),
            actor_key_id: "key_1".to_owned(),
            sender_id: None,
            from_address: "a@example.com".to_owned(),
            from_domain: "example.com".to_owned(),
            kind: EmailKind::Transactional,
            is_bulk: false,
            priority: 0,
            campaign_id: None,
            review_id: None,
            review_ordinal: None,
            recipient_count: 1,
            simulated: false,
            dispatch_version: 0,
            rate_retries: 0,
            snapshot_json: br#"{"kind":"transactional"}"#.to_vec(),
            snapshot_truncated: false,
            available_at_ms: now_ms - 1_000,
            created_at_ms: now_ms - 1_000,
            pg_lease_until_ms: now_ms + 30_000,
            pg_epoch: 0,
            state: QueueState::Ready,
            local_attempts: 0,
            enqueued_at_ms: now_ms - 1_000,
            updated_at_ms: now_ms - 1_000,
        };
        assert_eq!(store.enqueue_batch(vec![row], now_ms).await.unwrap(), 1);

        assert!(pool.inner.shadow_step(&sharded, Some(40.0)).await);
        let stats = pool.stats();
        assert_eq!(stats.shadow_simulated, 1);
        assert_eq!(stats.in_flight_ses, 0);
        assert_eq!(stats.recorded + stats.claimed_attempting, 0);
        assert_eq!(store.ready_depth(sharded.as_str()).await.unwrap(), 0);
        let saved = store
            .get_token_bucket(TokenBucketScope::Account, sharded.as_str().to_owned())
            .await
            .unwrap()
            .expect("shadow_step should seed a token bucket");
        // Stored refill_per_sec must stay raw (40.0), not pre-multiplied by rate_factor/shard.
        assert_eq!(saved.refill_per_sec, 40.0);

        store.close().await.ok();
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn acceptance_unknown_is_recorded_once_and_never_requeued() {
        let item = prepared("eml_1");
        for answer in [
            lost_outcome(),
            SesOutcome::AcceptanceUnknown {
                error_code: "SES_ACCEPTANCE_UNKNOWN",
                detail_code: "SES_MESSAGE_ID_MISSING",
                bulk_status: Some("FAILED".to_owned()),
                diagnostics: SesDiagnostics::default(),
            },
        ] {
            let staged = staged_from(&item, answer, 10_000);
            assert_eq!(staged.kind, WorkerOutcomeKind::AcceptanceUnknown);
            assert!(!staged.kind.is_requeued());
            assert_eq!(staged.error_code.as_deref(), Some("SES_ACCEPTANCE_UNKNOWN"));
            assert_eq!(staged.requeue_wait_ms, None);

            let row = record_input(&staged);
            assert_eq!(row["type"], "acceptance_unknown");
            assert_eq!(row["next_status"], "acceptance_unknown");
            assert_eq!(row["next_rank"], 20);
            assert_eq!(row["public_type"], "email.rejected");
            assert_eq!(row["data"]["status"], "acceptance_unknown");
            assert_eq!(row["data"]["retryable"], false);
            assert_eq!(row["wait_ms"], Value::Null);
            assert_eq!(row["outcome_bit"], 0);
        }
        assert!(WorkerOutcomeKind::ProviderThrottled.is_requeued());
        assert!(WorkerOutcomeKind::DispatchDeferred.is_requeued());
        assert!(!WorkerOutcomeKind::Accepted.is_requeued());
        assert!(!WorkerOutcomeKind::Reject.is_requeued());
        assert_eq!(
            dlq_reason(WorkerOutcomeKind::AcceptanceUnknown, true),
            DlqReason::SesAcceptanceUnknownUnflushed
        );
        assert_eq!(
            dlq_reason(WorkerOutcomeKind::AcceptanceUnknown, false),
            DlqReason::SesAcceptanceUnknownUnflushed
        );
        assert_eq!(
            dlq_reason(WorkerOutcomeKind::Accepted, true),
            DlqReason::PgRecordFailed
        );
        assert_eq!(
            dlq_reason(WorkerOutcomeKind::Accepted, false),
            DlqReason::EpochLostPostSend
        );
    }

    #[test]
    fn provider_answers_map_to_the_events_typescript_records() {
        let item = prepared("eml_1");
        let accepted = staged_from(
            &item,
            SesOutcome::Accepted {
                provider_id: "0100-abc".to_owned(),
            },
            10_000,
        );
        let row = record_input(&accepted);
        assert_eq!(row["external_id"], "attempt-result:eml_1:0");
        assert_eq!(row["next_status"], "accepted");
        assert_eq!(row["next_rank"], 30);
        assert_eq!(row["public_type"], "email.sent");
        assert_eq!(row["outcome_bit"], 1);
        assert_eq!(row["provider_id"], "0100-abc");
        assert_eq!(row["data"], json!({}));
        assert!(row["event_id"].as_str().unwrap().starts_with("event_"));

        let throttled = staged_from(
            &item,
            SesOutcome::ProviderThrottled {
                error_code: "SES_THROTTLED",
                requeue_at_ms: Some(12_500),
                attempt: Some(2),
                diagnostics: SesDiagnostics::default(),
            },
            10_000,
        );
        assert_eq!(throttled.requeue_wait_ms, Some(2_500));
        let row = record_input(&throttled);
        assert_eq!(row["next_status"], "queued");
        assert_eq!(row["next_rank"], 0);
        assert_eq!(row["public_type"], Value::Null);
        assert_eq!(row["wait_ms"], 2_500);
        assert_eq!(row["error_code"], "SES_THROTTLED");
        assert_eq!(
            row["data"],
            json!({ "code": "SES_THROTTLED", "retryable": true, "attempt": 2 })
        );

        let daily = staged_from(
            &item,
            SesOutcome::ProviderThrottled {
                error_code: "SES_DAILY_QUOTA_EXHAUSTED",
                requeue_at_ms: None,
                attempt: None,
                diagnostics: SesDiagnostics::default(),
            },
            10_000,
        );
        assert_eq!(daily.requeue_wait_ms, Some(60_000));

        let rejected = staged_from(
            &item,
            SesOutcome::Reject {
                error_code: "SES_REQUEST_UNBUILT".to_owned(),
                provider_called: false,
                diagnostics: SesDiagnostics::default(),
            },
            10_000,
        );
        let row = record_input(&rejected);
        assert_eq!(row["next_status"], "rejected");
        assert_eq!(row["next_rank"], 70);
        assert_eq!(row["outcome_bit"], 64);
        assert_eq!(row["data"]["providerCalled"], false);
        assert_eq!(row["wait_ms"], Value::Null);

        let local_bulk = staged_from(
            &item,
            SesOutcome::DispatchDeferred {
                error_code: "SES_BULK_REFUSED",
                refusal: BULK_PLAN_MISMATCH.to_owned(),
                requeue_at_ms: 12_000,
                diagnostics: SesDiagnostics::default(),
            },
            10_000,
        );
        assert_eq!(record_input(&local_bulk)["data"]["providerCalled"], false);
        let remote_bulk = staged_from(
            &item,
            SesOutcome::DispatchDeferred {
                error_code: "SES_BULK_REFUSED",
                refusal: "TEMPLATE_NOT_FOUND".to_owned(),
                requeue_at_ms: 12_000,
                diagnostics: SesDiagnostics::default(),
            },
            10_000,
        );
        assert_eq!(record_input(&remote_bulk)["data"]["providerCalled"], true);
    }

    #[test]
    fn status_tables_match_events_ts() {
        let ranks = [
            ("scheduled", 0),
            ("queued", 0),
            ("attempting", 10),
            ("acceptance_unknown", 20),
            ("accepted", 30),
            ("sent", 40),
            ("delayed", 45),
            ("suppressed", 50),
            ("delivered", 60),
            ("bounced", 70),
            ("complained", 80),
            ("rejected", 70),
            ("rendering_failed", 70),
            ("canceled", 70),
            ("simulated", 70),
        ];
        for (status, rank) in ranks {
            assert_eq!(status_rank(status), Some(rank), "{status}");
        }
        assert_eq!(status_rank("unknown"), None);
        let json: Value = serde_json::from_str(&rank_json()).unwrap();
        assert_eq!(json.as_object().unwrap().len(), ranks.len());
        assert_eq!(json["complained"], 80);
        assert_eq!(json["acceptance_unknown"], 20);

        let public = [
            ("accepted", "email.sent"),
            ("delivery", "email.delivered"),
            ("bounce", "email.bounced"),
            ("non_permanent_bounce", "email.bounced"),
            ("validation_suppressed", "email.bounced"),
            ("complaint", "email.complained"),
            ("reject", "email.rejected"),
            ("acceptance_unknown", "email.rejected"),
            ("rendering_failure", "email.rendering_failed"),
            ("delivery_delay", "email.delivery_delayed"),
            ("open", "email.opened"),
            ("click", "email.clicked"),
        ];
        for (event, published) in public {
            assert_eq!(public_event_type(event), Some(published), "{event}");
        }
        for event in [
            "provider_throttled",
            "dispatch_deferred",
            "send",
            "suppressed",
        ] {
            assert_eq!(public_event_type(event), None, "{event}");
        }

        let statuses = [
            ("send", "sent"),
            ("delivery", "delivered"),
            ("bounce", "bounced"),
            ("non_permanent_bounce", "delayed"),
            ("validation_suppressed", "suppressed"),
            ("complaint", "complained"),
            ("complaint_feedback", "accepted"),
            ("reject", "rejected"),
            ("rendering_failure", "rendering_failed"),
            ("delivery_delay", "delayed"),
            ("accepted", "accepted"),
            ("suppressed", "suppressed"),
            ("acceptance_unknown", "acceptance_unknown"),
            ("simulated", "simulated"),
        ];
        for (event, status) in statuses {
            assert_eq!(status_for_event(event), Some(status), "{event}");
            assert!(status_rank(status).is_some(), "{status}");
        }
        assert_eq!(status_for_event("provider_throttled"), None);
    }

    #[test]
    fn a_conflicting_batch_is_cut_with_the_larger_half_first() {
        assert_eq!(bisect_point(2), 1);
        assert_eq!(bisect_point(3), 2);
        assert_eq!(bisect_point(4), 2);
        assert_eq!(bisect_point(5), 3);
        assert_eq!(bisect_point(50), 25);
        // Halving always ends in batches of one, each of which is tried.
        let mut pending = vec![(0usize, 7usize)];
        let mut singles = Vec::new();
        while let Some((start, end)) = pending.pop() {
            if end - start == 1 {
                singles.push(start);
                continue;
            }
            let middle = start + bisect_point(end - start);
            pending.push((middle, end));
            pending.push((start, middle));
        }
        assert_eq!(singles, vec![0, 1, 2, 3, 4, 5, 6]);

        let first = retry_delay(10.0, 0, 0.0);
        let last = retry_delay(100.0, 3, 1.0);
        assert_eq!(first, Duration::from_millis(10));
        assert_eq!(last, Duration::from_millis(1_600));
        assert_eq!(retry_delay(10.0, 1, f64::NAN), Duration::from_millis(30));
        let unit = random_unit();
        assert!((0.0..1.0).contains(&unit));
    }

    #[test]
    fn claim_is_fenced_by_the_lease_before_it_spends_or_updates_anything() {
        let sql = CLAIM_GROUP.sql;
        let lock_cfg = sql.find("lock_cfg AS MATERIALIZED").unwrap();
        let lease = sql.find("lease_ok AS MATERIALIZED").unwrap();
        let input = sql.find("input AS MATERIALIZED").unwrap();
        let gate = sql.find("WHERE (SELECT ok FROM lease_ok)").unwrap();
        let conn = sql.find("conn_state AS MATERIALIZED").unwrap();
        let burst = sql.find("hosted_burst_ok(").unwrap();
        let update = sql.find("UPDATE sending_emails").unwrap();
        assert!(
            lock_cfg < lease
                && lease < input
                && input < gate
                && gate < conn
                && conn < burst
                && burst < update
        );
        assert!(sql[lock_cfg..lease].contains("set_config('lock_timeout','1000',true)"));
        assert!(!sql.contains("current_setting('lock_timeout')"));
        assert!(sql.contains("dpl.partition_key = $1 AND dpl.owner_host = $2 AND dpl.owner_slot = $3 AND dpl.epoch = $4"));
        assert!(sql.contains("dpl.lease_until > clock_timestamp()"));
        assert!(sql[lease..input].contains("FOR SHARE"));
        assert!(sql[lease..input].contains("FROM lock_cfg"));
        // The election itself: only a row still queued at the leased version, under the lease.
        let election = &sql[update..];
        assert!(
            election.contains("e.status = x.status AND e.dispatch_version = x.dispatch_version")
        );
        assert!(election.contains("AND (SELECT ok FROM lease_ok)"));
        assert!(election.contains("FROM conn_state cs"));
        assert!(!election.contains("hosted_marketing_held("));
        assert!(!sql.contains("e.status = 'queued'"));
        assert!(sql.contains("clock_timestamp()\n  FROM claimed c JOIN input x"));
        assert!(sql.ends_with("LEFT JOIN claimed c ON true"));
    }

    #[test]
    fn recording_an_outcome_never_depends_on_the_partition_lease() {
        let sql = RECORD_OUTCOMES.sql;
        assert!(!sql.contains("dispatch_partition_leases"));
        assert!(!sql.contains("epoch"));
        assert!(!sql.contains("lease_ok"));
        assert!(sql.contains("e.dispatch_version = x.dispatch_version"));
        assert!(sql.contains("ON CONFLICT DO NOTHING RETURNING *"));
        assert!(sql.contains("x.data, false, clock_timestamp()"));
        assert!(sql.contains("ORDER BY e.id FOR UPDATE"));
    }

    #[test]
    fn statements_are_prefixed_unique_and_declare_every_parameter() {
        let all = statements();
        assert_eq!(all.len(), 9);
        let mut names: Vec<&str> = all.iter().map(|statement| statement.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len());
        for statement in all {
            assert!(
                statement.name.starts_with("disp_r9_work_"),
                "{}",
                statement.name
            );
            let bytes = statement.sql.as_bytes();
            let mut used = HashSet::new();
            for (at, byte) in bytes.iter().enumerate() {
                if *byte != b'$' {
                    continue;
                }
                let digits: String = bytes[at + 1..]
                    .iter()
                    .take_while(|byte| byte.is_ascii_digit())
                    .map(|byte| char::from(*byte))
                    .collect();
                if let Ok(number) = digits.parse::<usize>() {
                    used.insert(number);
                }
            }
            let expected: HashSet<usize> = (1..=statement.params.len()).collect();
            assert_eq!(used, expected, "{}", statement.name);
        }
    }

    #[test]
    fn shadow_and_cold_readers_use_a_read_only_quota_statement() {
        let sql = READ_QUOTA.sql.to_ascii_uppercase();
        for word in ["INSERT", "UPDATE", "DELETE", "FOR UPDATE", "FOR SHARE"] {
            assert!(!sql.contains(word), "{word}");
        }
    }

    #[test]
    fn claim_statuses_follow_the_claim_statement() {
        assert_eq!(
            claimed_status(Some("attempting"), None),
            Some(ClaimedStatus::Attempting)
        );
        assert_eq!(
            claimed_status(Some("suppressed"), Some("RECIPIENT_INELIGIBLE")),
            Some(ClaimedStatus::Suppressed)
        );
        assert_eq!(
            claimed_status(Some("canceled"), Some("ORIGIN_KEY_REVOKED")),
            Some(ClaimedStatus::Canceled)
        );
        assert_eq!(
            claimed_status(Some("queued"), Some("RECIPIENT_BUSY")),
            Some(ClaimedStatus::RequeuedBusy)
        );
        assert_eq!(
            claimed_status(Some("queued"), Some("HOSTED_BURST_LIMIT")),
            Some(ClaimedStatus::RequeuedBurst)
        );
        assert_eq!(claimed_status(Some("accepted"), None), None);
        assert_eq!(claimed_status(None, None), None);
    }

    #[test]
    fn a_supported_row_is_prepared_with_typescripts_claim_input() {
        let partition = partition();
        let context = context(&partition);
        let item = sent(prepare_row(
            &context,
            &queue_row(&snapshot()),
            &lease_row(),
            hydrated(),
        ));
        assert_eq!(item.lease_id, "lse_1");
        assert_eq!(item.kind, SesEmailKind::Transactional);
        assert_eq!(item.from, "Sender@Example.com");
        assert_eq!(item.recipients, 2);
        assert_eq!(item.html.as_deref(), Some("<p>Thanks</p>"));
        assert_eq!(item.text, None);
        assert_eq!(item.headers, vec![("X-Order".to_owned(), "42".to_owned())]);
        assert_eq!(item.tenant_name, "nightmail-probation-ws_1");
        assert_eq!(item.configuration_set, "nightmail-probation-transactional");
        assert_eq!(item.rate_retries, 1);
        assert_eq!(item.pause_started_ms, None);
        assert!(item.customer);
        assert_eq!(item.bulk_key, None);

        let input = &item.claim_input;
        assert_eq!(input["id"], "eml_1");
        assert_eq!(input["status"], "queued");
        assert_eq!(input["dispatch_version"], 3);
        assert_eq!(input["attempt"], 4);
        assert_eq!(input["external_id"], "attempt-start:eml_1:3");
        assert_eq!(input["sender"], "sender@example.com");
        assert_eq!(
            input["destinations"],
            json!(["one@example.net", "two@example.net"])
        );
        assert_eq!(input["hosted"], true);
        assert_eq!(input["marketing"], false);
        assert_eq!(input["held_stream"], false);
        assert_eq!(input["mcp_allowed"], false);
        assert_eq!(input["binding"], Value::Null);
        assert_eq!(input["snapshot"], Value::Null);
        assert_eq!(
            input["feedback_topic"],
            "arn:aws:sns:us-east-1:123456789012:nightmail-probation-feedback"
        );
        // The claim's input never names the lease: the statement's own parameters do.
        assert!(input.get("epoch").is_none());
    }

    #[test]
    fn an_account_pause_mark_is_kept_only_for_a_paused_email() {
        let partition = partition();
        let context = context(&partition);
        let mut meta = hydrated();
        meta.pause_started_ms = Some(5_000.0);
        let item = sent(prepare_row(
            &context,
            &queue_row(&snapshot()),
            &lease_row(),
            meta,
        ));
        assert_eq!(item.pause_started_ms, None);

        let mut meta = hydrated();
        meta.pause_started_ms = Some(5_000.0);
        meta.error_code = Some("SES_ACCOUNT_SENDING_PAUSED".to_owned());
        let item = sent(prepare_row(
            &context,
            &queue_row(&snapshot()),
            &lease_row(),
            meta,
        ));
        assert_eq!(item.pause_started_ms, Some(5_000));
    }

    fn prepare_with(
        context: &PrepareContext<'_>,
        snapshot: &Value,
        change: impl FnOnce(&mut QueueRow, &mut Hydrated),
    ) -> Verdict {
        let mut queue = queue_row(snapshot);
        let mut meta = hydrated();
        change(&mut queue, &mut meta);
        prepare_row(context, &queue, &lease_row(), meta)
    }

    fn snapshot_with(key: &str, value: Value) -> Value {
        let mut changed = snapshot();
        changed[key] = value;
        changed
    }

    #[test]
    fn rows_typescript_would_prepare_differently_are_left_alone() {
        let partition = partition();
        let exact = context(&partition);
        let plain = snapshot();

        assert_eq!(
            refused(prepare_with(&exact, &plain, |queue, _| {
                queue.actor_key_id = "mcp_1".to_owned();
            })),
            Unsupported::McpOrigin
        );
        assert_eq!(
            refused(prepare_with(&exact, &plain, |queue, _| {
                queue.simulated = true;
            })),
            Unsupported::Simulated
        );
        let deferred = snapshot_with("deferredCampaign", json!(true));
        assert_eq!(
            refused(prepare_with(&exact, &deferred, |_, _| {})),
            Unsupported::DeferredCampaign
        );
        let attached = snapshot_with("attachments", json!(["att_1"]));
        assert_eq!(
            refused(prepare_with(&exact, &attached, |_, _| {})),
            Unsupported::Attachments
        );
        for key in ["raw", "mime"] {
            let raw = snapshot_with(key, json!("From: a"));
            assert_eq!(
                refused(prepare_with(&exact, &raw, |_, _| {})),
                Unsupported::RawContent,
                "{key}"
            );
        }
        assert_eq!(
            refused(prepare_with(&exact, &plain, |_, meta| {
                meta.connection = None;
            })),
            Unsupported::NoConnection
        );
        assert_eq!(
            refused(prepare_with(&exact, &plain, |_, meta| {
                meta.connection.as_mut().unwrap()["kind"] = json!("byo");
            })),
            Unsupported::NotShared
        );
        assert_eq!(
            refused(prepare_with(&exact, &plain, |_, meta| {
                meta.connection.as_mut().unwrap()["tenant_state"] = json!("pending");
            })),
            Unsupported::NotReady
        );
        for topic in [
            "arn:aws:sns:us-east-1:123456789012:other-feedback",
            "arn:aws:sns:us-east-1:123456789012:bane-probation-feedback",
        ] {
            assert_eq!(
                refused(prepare_with(&exact, &plain, |_, meta| {
                    meta.connection.as_mut().unwrap()["feedback_topic_arn"] = json!(topic);
                })),
                Unsupported::ConfigurationSet,
                "{topic}"
            );
        }
        let mut bane_ctx = context(&partition);
        bane_ctx.tag_prefix = DispatchTagPrefix::Bane;
        assert_eq!(
            refused(prepare_with(&bane_ctx, &plain, |_, _| {})),
            Unsupported::ConfigurationSet
        );
        // Probation rules apply now, but the stored copy was made under the standard ones.
        assert_eq!(
            refused(prepare_with(&exact, &plain, |_, meta| {
                meta.probation = true;
            })),
            Unsupported::ContentRules
        );

        // No usable verdict: the screen sweep's, when the screen settings are known.
        let unscreened = snapshot_with("screenVerdict", Value::Null);
        assert!(matches!(
            prepare_with(&exact, &unscreened, |_, _| {}),
            Verdict::HoldUnscreened
        ));
        let mut unsure = context(&partition);
        unsure.screen_exact = false;
        assert_eq!(
            refused(prepare_with(&unsure, &unscreened, |_, _| {})),
            Unsupported::ScreenUnknown
        );

        // A pinned binding or a platform notice needs the platform settings to be known.
        let mut partial = context(&partition);
        partial.claim_exact = false;
        let bound = snapshot_with("binding", json!({ "domain": "dom_1" }));
        assert_eq!(
            refused(prepare_with(&partial, &bound, |_, _| {})),
            Unsupported::PolicyUnknown
        );
        assert_eq!(
            refused(prepare_with(&partial, &plain, |queue, _| {
                queue.actor_key_id = "billing:bn_1".to_owned();
            })),
            Unsupported::PolicyUnknown
        );
        // With them known, the same rows are prepared.
        let pinned = sent(prepare_with(&exact, &bound, |_, _| {}));
        assert_eq!(pinned.claim_input["binding"], json!({ "domain": "dom_1" }));

        // An unreadable snapshot is parked, never rejected.
        let odd = snapshot_with("kind", json!("other"));
        assert!(matches!(
            prepare_with(&exact, &odd, |_, _| {}),
            Verdict::Corrupt("SNAPSHOT_KIND")
        ));
        let listless = snapshot_with("to", json!("one@example.net"));
        assert!(matches!(
            prepare_with(&exact, &listless, |_, _| {}),
            Verdict::Corrupt("SNAPSHOT_RECIPIENTS")
        ));
        assert!(matches!(
            prepare_with(&exact, &plain, |queue, _| {
                queue.snapshot_json = b"{".to_vec();
            }),
            Verdict::Corrupt("SNAPSHOT_UNPARSEABLE")
        ));
        assert!(matches!(
            prepare_with(&exact, &plain, |queue, _| {
                queue.snapshot_truncated = true;
            }),
            Verdict::Corrupt("SNAPSHOT_MISSING")
        ));
    }
    #[test]
    fn configuration_sets_follow_tag_prefix_and_reject_mismatched_topics() {
        let partition = partition();
        let arn = |name: &str| format!("arn:aws:sns:us-east-1:123456789012:{name}");
        assert_eq!(
            configuration_prefix(
                DispatchTagPrefix::Bane,
                &arn("bane-feedback"),
                &partition,
                None,
                None
            )
            .as_deref(),
            Some("bane")
        );
        assert_eq!(
            configuration_prefix(
                DispatchTagPrefix::Nightmail,
                &arn("nightmail-feedback"),
                &partition,
                Some("trusted"),
                Some(true)
            )
            .as_deref(),
            Some("nightmail")
        );
        assert_eq!(
            configuration_prefix(
                DispatchTagPrefix::Nightmail,
                &arn("nightmail-trusted-feedback"),
                &partition,
                Some("trusted"),
                Some(false)
            )
            .as_deref(),
            Some("nightmail-trusted")
        );
        assert_eq!(
            configuration_prefix(
                DispatchTagPrefix::Bane,
                &arn("bane-probation-feedback"),
                &partition,
                Some("probation"),
                Some(false)
            )
            .as_deref(),
            Some("bane-probation")
        );
        // Empty or missing tier with legacy_names = false falls back to the bare tag prefix.
        assert_eq!(
            configuration_prefix(
                DispatchTagPrefix::Nightmail,
                &arn("nightmail-feedback"),
                &partition,
                Some(""),
                Some(false)
            )
            .as_deref(),
            Some("nightmail")
        );
        // Cross-prefix topics must be rejected so the existing dispatcher keeps legacy pools.
        for (prefix, topic, tier, legacy) in [
            (
                DispatchTagPrefix::Nightmail,
                arn("bane-feedback"),
                None,
                None,
            ),
            (
                DispatchTagPrefix::Nightmail,
                arn("bane-trusted-feedback"),
                Some("trusted"),
                Some(false),
            ),
            (
                DispatchTagPrefix::Bane,
                arn("nightmail-feedback"),
                Some("trusted"),
                Some(true),
            ),
            (
                DispatchTagPrefix::Bane,
                arn("nightmail-trusted-feedback"),
                Some("trusted"),
                Some(false),
            ),
        ] {
            assert_eq!(
                configuration_prefix(prefix, &topic, &partition, tier, legacy),
                None,
                "{prefix:?}/{topic}"
            );
        }
        // Another tier's topic, another account's, or a name setupResources never gives.
        assert_eq!(
            configuration_prefix(
                DispatchTagPrefix::Nightmail,
                &arn("nightmail-probation-feedback"),
                &partition,
                Some("trusted"),
                Some(false)
            ),
            None
        );
        assert_eq!(
            configuration_prefix(
                DispatchTagPrefix::Bane,
                "arn:aws:sns:us-east-1:999999999999:bane-feedback",
                &partition,
                None,
                None
            ),
            None
        );
        assert_eq!(
            configuration_prefix(
                DispatchTagPrefix::Bane,
                &arn("bane-inbound"),
                &partition,
                None,
                None
            ),
            None
        );
    }

    #[test]
    fn copies_of_one_campaign_share_a_template_only_where_it_renders_them_exactly() {
        assert_eq!(split_pieces(""), vec![""]);
        assert_eq!(split_pieces("a<b"), vec!["a", "<", "b"]);
        assert_eq!(split_pieces("<a"), vec!["", "<", "a"]);
        assert_eq!(split_pieces("a<"), vec!["a", "<", ""]);
        assert_eq!(split_pieces("Jos\u{e9} 42"), vec!["Jos\u{e9} 42"]);

        let (one, two) = (keyed("alice"), keyed("bob"));
        assert!(one.bulk_key.is_some());
        assert_eq!(one.bulk_key, two.bulk_key);
        let plan = match bulk_plan(&[&one, &two]) {
            PlanResult::Plan(plan) => plan,
            _ => panic!("expected a shared plan"),
        };
        assert_eq!(plan.subject.as_deref(), Some("Hello"));
        assert_eq!(plan.html.as_deref(), Some("<p>{{v0}}</p>"));
        assert_eq!(plan.text.as_deref(), Some("{{v1}}"));
        assert_eq!(plan.data.len(), 2);
        let first: Value = serde_json::from_str(&plan.data[0]).unwrap();
        let second: Value = serde_json::from_str(&plan.data[1]).unwrap();
        assert_eq!(first, json!({ "v0": "Hi alice", "v1": "Hi alice" }));
        assert_eq!(second, json!({ "v0": "Hi bob", "v1": "Hi bob" }));
        let defaults: Value = serde_json::from_str(&plan.defaults).unwrap();
        assert_eq!(defaults, json!({ "v0": "", "v1": "" }));

        // A separator that differs, or a variable against a brace, has no exact template.
        let mut other = keyed("carol");
        other.html = Some("<p>Hi <b>carol</b></p>".to_owned());
        assert!(matches!(bulk_plan(&[&one, &other]), PlanResult::Unshared));
        let (mut left, mut right) = (prepared("a"), prepared("b"));
        left.text = Some("{x}".to_owned());
        right.text = Some("{y}".to_owned());
        assert!(matches!(bulk_plan(&[&left, &right]), PlanResult::Unshared));

        // A mustache of its own, or a repeated header, keeps an email out of bulk calls.
        let mut mustache = prepared("dave");
        mustache.html = Some("<p>{{name}}</p>".to_owned());
        assert_eq!(bulk_key(&mustache), None);
        let mut repeated = prepared("erin");
        repeated.headers = vec![
            ("X-A".to_owned(), "1".to_owned()),
            ("x-a".to_owned(), "2".to_owned()),
        ];
        assert_eq!(bulk_key(&repeated), None);
    }

    #[test]
    fn a_group_of_one_is_always_a_send_email() {
        let items = [keyed("alice"), keyed("bob"), keyed("carol")];
        let all: Vec<&Prepared> = items.iter().collect();
        let shape = |units: &[SendUnit]| -> Vec<usize> {
            units
                .iter()
                .map(|unit| match unit {
                    SendUnit::Single(_) => 1,
                    SendUnit::Bulk { indices, .. } => indices.len(),
                })
                .collect()
        };

        assert_eq!(shape(&plan_units(&all, true, false, 50, 0)), vec![3]);
        assert_eq!(shape(&plan_units(&all[..1], true, false, 50, 0)), vec![1]);
        // Off, refused, or a limit below two recipients: every email is its own call.
        assert_eq!(shape(&plan_units(&all, false, false, 50, 0)), vec![1, 1, 1]);
        assert_eq!(shape(&plan_units(&all, true, true, 50, 0)), vec![1, 1, 1]);
        assert_eq!(shape(&plan_units(&all, true, false, 1, 0)), vec![1, 1, 1]);
        // Two recipients per call: the third copy is left alone, and goes as a SendEmail.
        let mut sizes = shape(&plan_units(&all, true, false, 2, 0));
        sizes.sort_unstable();
        assert_eq!(sizes, vec![1, 2]);

        // An expired account pause is settled without a call, leaving one live copy: no bulk call.
        let mut expired = keyed("dave");
        expired.pause_started_ms = Some(0);
        let pair = [&items[0], &expired];
        let now = sesv2::ACCOUNT_PAUSE_MAX_MS + 1;
        assert_eq!(shape(&plan_units(&pair, true, false, 50, now)), vec![1, 1]);

        // Mail without a key never joins a call.
        let plain = prepared("frank");
        let mixed = [&items[0], &plain, &items[1]];
        let mut sizes = shape(&plan_units(&mixed, true, false, 50, 0));
        sizes.sort_unstable();
        assert_eq!(sizes, vec![1, 2]);

        // More than 50 copies never share one call.
        let many: Vec<Prepared> = (0..BULK_MAX_ENTRIES + 1)
            .map(|number| keyed(&format!("user{number}")))
            .collect();
        let refs: Vec<&Prepared> = many.iter().collect();
        let mut sizes = shape(&plan_units(&refs, true, false, 1_000, 0));
        sizes.sort_unstable();
        assert_eq!(sizes, vec![1, BULK_MAX_ENTRIES]);
    }

    #[test]
    fn a_quota_sample_is_observed_once_and_feedback_brakes_the_bucket() {
        let mut bucket = bucket(100.0);
        assert_eq!(bucket.scope_kind, TokenBucketScope::Account);
        assert_eq!(bucket.refill_per_sec, 100.0);
        assert_eq!(bucket.tokens, 100.0);
        assert_eq!(bucket.quota_checked_at_ms, Some(1_000));
        assert_eq!(bucket.refresh_after_ms, Some(61_000));
        assert!(!quota_due(&bucket, 60_999));
        assert!(quota_due(&bucket, 61_000));
        assert!(sample_usable(&bucket, 200_000));
        assert!(!sample_usable(&bucket, 1_000 + QUOTA_STALE_MS));

        // The same sample read again mints no capacity.
        bucket.sent_since_refresh = 30;
        bucket.tokens = 5.0;
        let again = QuotaSample {
            rate: 100.0,
            max_24h: Some(1_000.0),
            sent_24h: 100.0,
            customer_sent: 40.0,
            checked_ms: 1_000,
            age_ms: 20_000,
            from_provider: false,
        };
        let same = observe_quota(Some(bucket.clone()), "k", &again, 21_000, QUOTA_REFRESH_MS);
        assert_eq!(same.sent_since_refresh, 30);
        assert_eq!(same.tokens, 5.0);
        assert_eq!(same.refresh_after_ms, Some(61_000));
        let newer = QuotaSample {
            checked_ms: 30_000,
            age_ms: 0,
            ..again
        };
        let next = observe_quota(Some(bucket.clone()), "k", &newer, 30_000, QUOTA_REFRESH_MS);
        assert_eq!(next.sent_since_refresh, 0);
        assert_eq!(next.quota_checked_at_ms, Some(30_000));

        assert_eq!(customer_share_left(&bucket, 50.0), Some(430.0));
        assert!(share_full(1_000.0, 500.0, 50.0));
        assert!(!share_full(1_000.0, 499.0, 50.0));
        assert!(!share_full(1_000.0, 0.0, 0.0));

        // A marketing throttle brakes marketing alone.
        let mut braked = bucket.clone();
        let marketing = GateFeedback {
            brake_marketing: true,
            ..GateFeedback::default()
        };
        apply_feedback(&mut braked, &marketing, 5_000);
        assert_eq!(braked.mkt_brake_until_ms, 5_000 + BRAKE_MS);
        assert_eq!(braked.brake_until_ms, 0);
        assert_eq!(target_rate(&braked, 6_000, None, 2.0, None), 200.0);
        assert_eq!(marketing_rate(&braked, 6_000, None, 2.0, None), 85.0);

        // An ambiguous answer opens the outage window, doubling while SES stays silent.
        let mut silent = bucket.clone();
        let unknown = GateFeedback {
            acceptance_unknown: true,
            ..GateFeedback::default()
        };
        apply_feedback(&mut silent, &unknown, 5_000);
        assert_eq!(silent.outage_until_ms, 5_000 + OUTAGE_MS);
        assert_eq!(silent.outage_streak, 1);
        assert_eq!(silent.next_allowed_at_ms, 5_000 + OUTAGE_MS);
        apply_feedback(&mut silent, &unknown, 6_000);
        assert_eq!(silent.outage_streak, 1);
        apply_feedback(&mut silent, &unknown, 30_000);
        assert_eq!(silent.outage_until_ms, 30_000 + 2 * OUTAGE_MS);
        let accepted = GateFeedback {
            accepted: true,
            provider_answered: true,
            ..GateFeedback::default()
        };
        assert!(!accepted.is_empty());
        apply_feedback(&mut silent, &accepted, 70_000);
        assert_eq!(silent.outage_streak, 0);

        // A refused bulk call keeps the partition on SendEmail for an hour.
        let mut refused = bucket.clone();
        assert_eq!(bulk_recipient_limit(&refused, 5_000, None, 1.0, None), 50);
        let bulk = GateFeedback {
            bulk_refused: true,
            ..GateFeedback::default()
        };
        apply_feedback(&mut refused, &bulk, 5_000);
        assert_eq!(refused.bulk_refused_until_ms, 5_000 + BULK_REFUSED_MS);
        assert_eq!(bulk_recipient_limit(&refused, 6_000, None, 1.0, None), 1);

        assert_eq!(wave_limit(32, 100.0), 25);
        assert_eq!(wave_limit(32, 1.0), 8);
        assert_eq!(wave_limit(4, 1_000.0), 4);
        assert_eq!(wave_limit(32, f64::NAN), 8);
        assert_eq!(wave_recipients(1.0), MAX_ENVELOPE);
        assert_eq!(wave_recipients(400.0), 400);
    }

    #[test]
    fn a_waves_answers_become_pacing_feedback() {
        let marketing = Arc::new(prepared("eml_1"));
        let mut transactional = prepared("eml_2");
        transactional.kind = SesEmailKind::Transactional;
        let items = [marketing, Arc::new(transactional)];
        let throttled = |error_code: &'static str| SesOutcome::ProviderThrottled {
            error_code,
            requeue_at_ms: None,
            attempt: None,
            diagnostics: SesDiagnostics::default(),
        };
        let stage = |answers: [SesOutcome; 2]| -> Vec<StagedOutcome> {
            items
                .iter()
                .zip(answers)
                .map(|(item, answer)| staged_from(item, answer, 0))
                .collect()
        };

        let outcomes = stage([throttled("SES_THROTTLED"), lost_outcome()]);
        let feedback = feedback_from(&items, &outcomes, false);
        assert!(feedback.brake_marketing && !feedback.brake_transactional);
        assert!(feedback.acceptance_unknown && !feedback.accepted);
        assert!(!feedback.daily_exhausted && !feedback.account_paused);

        let outcomes = stage([
            throttled("SES_DAILY_QUOTA_EXHAUSTED"),
            throttled("SES_ACCOUNT_SENDING_PAUSED"),
        ]);
        let feedback = feedback_from(&items, &outcomes, true);
        assert!(feedback.daily_exhausted && feedback.account_paused && feedback.bulk_refused);
        assert!(!feedback.brake_marketing && feedback.brake_transactional);

        let deferred = |refusal: &str| SesOutcome::DispatchDeferred {
            error_code: "SES_BULK_REFUSED",
            refusal: refusal.to_owned(),
            requeue_at_ms: 2_000,
            diagnostics: SesDiagnostics::default(),
        };
        let local_fb = feedback_from(
            &items[..1],
            &[staged_from(&items[0], deferred(BULK_PLAN_MISMATCH), 0)],
            true,
        );
        assert!(!local_fb.provider_answered);
        let remote_fb = feedback_from(
            &items[..1],
            &[staged_from(&items[0], deferred("TEMPLATE_NOT_FOUND"), 0)],
            true,
        );
        assert!(remote_fb.provider_answered);

        assert!(GateFeedback::default().is_empty());
        let mut merged = GateFeedback::default();
        merged.merge(&feedback);
        assert_eq!(merged, feedback);
    }

    #[test]
    fn a_dlq_row_replays_only_its_own_outcome() {
        let staged = outcome(WorkerOutcomeKind::Accepted);
        let entry = dlq_entry(
            "123456789012:us-east-1",
            &staged,
            DlqReason::PgRecordFailed,
            "DATABASE",
        )
        .unwrap();
        assert_eq!(entry.email_id, "eml_1");
        assert_eq!(entry.dispatch_version, 2);
        assert_eq!(entry.provider_id.as_deref(), Some("0100-abc"));
        assert_eq!(entry.error_code.as_deref(), Some("DATABASE"));
        let row = |email_id: &str, outcome_json: Option<Vec<u8>>| DlqRow {
            id: 1,
            email_id: email_id.to_owned(),
            workspace_id: "ws_1".to_owned(),
            partition_key: "123456789012:us-east-1".to_owned(),
            dispatch_version: 2,
            reason: DlqReason::PgRecordFailed,
            outcome_json,
            provider_id: None,
            error_code: None,
            attempts: 1,
            first_seen_at_ms: 0,
            last_seen_at_ms: 0,
            resolved_at_ms: None,
        };
        assert_eq!(
            dlq_outcome(&row("eml_1", entry.outcome_json.clone())),
            Some(staged)
        );
        assert_eq!(dlq_outcome(&row("eml_2", entry.outcome_json.clone())), None);
        assert_eq!(dlq_outcome(&row("eml_1", Some(b"{".to_vec()))), None);
        assert_eq!(dlq_outcome(&row("eml_1", None)), None);
    }
}
