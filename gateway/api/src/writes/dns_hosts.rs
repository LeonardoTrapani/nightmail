//! R6a `w1`: receiving hosts and their DNS checks (5 operations).
//!
//! - `checkInboundDomain` (`POST /v1/inbound/domains/{id}/check`, api/src/mailbox/routes.ts): reads public MX
//!   records over DNS-over-HTTPS (api/src/mailbox/dns.ts checkMx) and answers the domain's view with the fresh
//!   report and its hosts'. Self-hosted, the report is saved (api/src/mailbox/setup.ts saveMailboxMx); hosted, the
//!   domain's `domain.mx` check is queued (api/src/domains/hosted.ts followMxJob) and `domain_claims.mx_host` is
//!   never written here.
//! - `enableInboundDomain` (`POST /v1/inbound/domains/{id}/enable`): self-hosted, the SES identity must be verified
//!   (SESv2 GetEmailIdentity) and the MX must not take another provider's mail; hosted,
//!   api/src/domains/receiving/hosts.ts enableHosted.
//! - `addReceivingHost` (`POST /v1/inbound/domains/{id}/hosts`): hosts.ts addHost (addSelfHosted, addHosted with
//!   api/src/domains/receiving/host.ts inspectReceivingHost).
//! - `chooseReceivingHost` (`POST /v1/domains/{id}/receiving-host`, api/src/domains/routes.ts; hosted only).
//! - `createInboundSubdomain` (`POST /v1/inbound/domains/{id}/subdomains`): addHost beside the domain's own row,
//!   under api/src/core/idempotency.ts idempotentCreates.
//!
//! No transaction is open while DNS or SES is asked: every lookup finishes first, and the write that follows is
//! fenced on the claim's token (hosted) or re-reads the row it locks (self-hosted). Every statement is scoped to
//! the key's workspace but the two of host.ts hostOwners, which ask whether any workspace already routes or
//! claimed a host and answer with nothing of another workspace's but that fact. The jobs these queue are durable
//! rows: no worker is woken here. A body outside the shape answered here is TypeScript's (`prepare` returns
//! nothing for it).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::http::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, DbError, Statement, WriteTx, column};
use crate::emails::Read;
use crate::outbound::{self, AwsAuth, DohRecord, DohResponse};
use crate::reads::audience_campaigns::{Object, js_json};
use crate::reads::domains_campaigns::read_hosted_domain_json;
use crate::reads::inbound_domains::{
    RawClaim, RawDomain, RawHost, RawParentDomain, RawSubdomain, ReceivingParent, domain_view,
    host_view, receiving_not_enabled, removed, subdomain_view,
};
use crate::reads::not_found;
use crate::respond::{
    CONFIGURATION_WRITE, Failure, RECEIVING_RULES_WRITE, RECEIVING_RULES_WRITE_WORKSPACE,
};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, ClaimOutcome, DnsHostsTarget, IdempotencyScope,
    WriteOk, authenticate, aws_ses_domains, begin_tx, canonical_json, claim_idempotency,
    complete_create_idempotency, create_middleware_hash, finish_write, js_len, js_trim,
    map_db_error, new_id, parse_metadata_json, record_audit, row_id, unwrap_create_replay,
    value_has_nul,
};

/// api/src/brand.ts productName.
const PRODUCT: &str = "Nightmail";
/// api/src/core/errors.ts RESTRICTED_AREAS.
const DOMAINS_AREA: &str = "Inbound domains need";
/// hosts.ts MAX_HOSTS: hosts a domain may receive on at once, removed ones not counted.
const MAX_HOSTS: usize = 20;
/// dns.ts resolve's own timeout and host.ts DNS_BUDGET_MS, the budget every lookup of one inspection shares.
const DNS_BUDGET: Duration = Duration::from_secs(5);
/// api/src/core/ses.ts abortingFetchHandler(FetchHttpHandler, 15000).
const SES_TIMEOUT: Duration = Duration::from_secs(15);
/// host.ts receivingLabels.
const CANDIDATE_LABELS: [&str; 6] = ["reply", "inbound", "mail", "inbox", "incoming", "replies"];
/// api/src/core/states.ts PROOF_LABELS.
const PROOF_LABELS: [&str; 3] = ["nightmail", "bane", "opensend"];
/// api/src/mailbox/routes.ts Metadata: at most 4096 characters as JavaScript writes it.
const METADATA_MAX: usize = 4096;
/// hosts.ts planHost's closing sentence, which enableHosted rewrites for its own `force`.
const CONFIRM_HINT: &str = " Send confirm: true to choose it anyway.";
const FORCE_HINT: &str = " Send force: true to choose it anyway.";
const CHANGED_WHILE_CHECKED: &str = "The domain changed while its DNS was checked. Try again.";
const CHANGED_WHILE_ENABLED: &str = "The domain changed while receiving was enabled. Try again.";

// ---------- SQL shared by statements ----------

/// api/src/core/states.ts hostRemovedSql for a `mailbox_domains` alias.
macro_rules! w1e_removed {
    ($m:literal) => {
        concat!($m, ".status IN ('disabled','disabling')")
    };
}

/// api/src/core/states.ts primaryHostOrder for a `mailbox_domains` alias.
macro_rules! w1e_shown_order {
    ($m:literal) => {
        concat!(
            "(",
            w1e_removed!($m),
            "), (",
            $m,
            ".parent_id IS NOT NULL), ",
            $m,
            ".created_at, ",
            $m,
            ".id"
        )
    };
}

/// api/src/db/mailbox.ts catchAll.fromDriver for a `mailbox_domains` alias: only the database spells it create_mailbox.
macro_rules! w1e_catch_all {
    ($m:literal) => {
        concat!(
            "CASE WHEN ",
            $m,
            ".catch_all = 'store' THEN 'store' ELSE 'create_address' END"
        )
    };
}

/// How many of the workspace's addresses are on the host whose ID the expression names.
macro_rules! w1e_address_count {
    ($host_id:literal) => {
        concat!(
            "(SELECT count(*)::int FROM mailboxes counted WHERE counted.workspace_id = $1::text AND counted.domain_id = ",
            $host_id,
            ")"
        )
    };
}

/// api/src/core/states.ts receivingSetup for a `domain_claims` alias.
macro_rules! w1e_setup {
    ($dc:literal) => {
        concat!(
            "(SELECT CASE WHEN j.status IN ('pending','running') THEN jsonb_build_object('status','provisioning') WHEN j.status = 'failed' THEN jsonb_build_object('status','failed','error',j.last_error) END FROM jobs j WHERE ",
            $dc,
            ".identity->>'receivingRequested' IS NOT NULL AND j.id = (CASE WHEN ",
            $dc,
            ".mx_host IS NULL THEN 'domain.verify:' ELSE 'domain.mx:' END) || ",
            $dc,
            ".token::text)"
        )
    };
}

/// Whether JavaScript reads the jsonb value as true: anything but nothing, null, false, 0 and the empty string.
macro_rules! w1e_truthy {
    ($value:literal) => {
        concat!(
            "(",
            $value,
            " IS NOT NULL AND ",
            $value,
            " NOT IN ('null'::jsonb, 'false'::jsonb, '0'::jsonb, '\"\"'::jsonb))"
        )
    };
}

/// hosts.ts hostRows' rows for the domain `$2`: its own and those an earlier life of it left below its own row.
macro_rules! w1e_host_rows {
    () => {
        "m.workspace_id = $1 AND (m.domain_id = $2 OR m.parent_id IN (\
         SELECT o.id FROM mailbox_domains o WHERE o.workspace_id = $1 AND o.domain_id = $2 AND o.parent_id IS NULL))"
    };
}

/// api/src/domains/hosted.ts hostedDomainSelect for the domain `$2`, as `Hosted` reads it: the claim on a ready
/// connection, with what the receiving writes read of its identity, and its hosts (states.ts domainHosts).
macro_rules! w1e_hosted_domain {
    ($lock:literal) => {
        concat!(
            "SELECT jsonb_build_object('id', d.id, 'name', d.name, 'region', d.region, 'kind', pc.kind, 'legacy', pc.legacy, \
             'token', dc.token::text, 'claimScope', dc.claim_scope, 'receivingState', dc.receiving_state, \
             'receivingHost', dc.receiving_host, 'receivingLostSince', dc.receiving_lost_since::text, 'mxHost', dc.mx_host, \
             'hasIdentity', ",
            w1e_truthy!("dc.identity"),
            ", 'builtin', ",
            w1e_truthy!("dc.identity->'builtin'"),
            ", 'mailFrom', CASE WHEN jsonb_typeof(dc.identity->'ses'->'MailFromAttributes'->'MailFromDomain') = 'string' \
             THEN dc.identity->'ses'->'MailFromAttributes'->>'MailFromDomain' END, \
             'receivingChoice', CASE WHEN jsonb_typeof(dc.identity->'receivingChoice') = 'string' \
             THEN dc.identity->>'receivingChoice' END, \
             'setupStatus', ",
            w1e_setup!("dc"),
            "->>'status', \
             'hosts', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', m.id, 'host', coalesce(m.receiving_host, m.name), \
             'own', m.parent_id IS NULL, 'status', m.status, 'lostSince', m.lost_since::text) \
             ORDER BY m.parent_id IS NOT NULL, m.created_at, m.id), '[]'::jsonb) \
             FROM mailbox_domains m WHERE m.workspace_id = d.workspace_id AND m.domain_id = d.id)) AS item \
             FROM operation_domains d \
             JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id \
             JOIN domain_sending_bindings b ON b.domain_id = d.id AND b.connection_id = dc.connection_id AND b.region = d.region \
             JOIN regional_connections pc ON pc.id = b.connection_id AND pc.workspace_id = dc.workspace_id \
             AND pc.region = b.region AND pc.state = 'ready' \
             WHERE d.workspace_id = $1 AND d.id = $2",
            $lock
        )
    };
}

/// api/src/core/states.ts replacedReceivingHost (removedHosts): the own row `$prior` names, when a hosted write
/// moves it off the host it held, is remembered as removed. `$host` is the host it moves to, `$domain` its domain.
macro_rules! w1e_replaced_host {
    ($prior:literal, $host:literal, $domain:literal) => {
        concat!(
            "INSERT INTO mx_removed_hosts(host, workspace_id, domain_id, removed_at) \
             SELECT h.host, $1::text, h.domain_id, clock_timestamp() FROM (\
             SELECT DISTINCT candidates.host, candidates.domain_id FROM (\
             SELECT m.receiving_host AS host, m.domain_id FROM mailbox_domains m \
             WHERE m.workspace_id = $1::text AND ",
            $prior,
            " AND m.parent_id IS NULL AND m.region <> 'sandbox' AND NOT ",
            w1e_removed!("m"),
            " AND m.receiving_host IS NOT NULL AND (m.receiving_host <> ",
            $host,
            " OR m.domain_id <> ",
            $domain,
            ")) candidates) h \
             ORDER BY h.host, h.domain_id \
             ON CONFLICT (host, workspace_id, domain_id) DO UPDATE SET \
             removed_at = greatest(mx_removed_hosts.removed_at, excluded.removed_at)"
        )
    };
}

/// hosted.ts followMxJob over `$source` (rows of `id`, `token`): the domain's `domain.mx` check, now. A run under
/// way is left to finish.
macro_rules! w1e_follow_mx {
    ($source:literal) => {
        concat!(
            "INSERT INTO jobs(id, type, workspace_id, payload) \
             SELECT 'domain.mx:' || r.token, 'domain.mx', $1::text, \
             jsonb_build_object('domainId', r.id, 'token', r.token, 'follow', 0) FROM (",
            $source,
            ") r ON CONFLICT (id) DO UPDATE SET status = 'pending', available_at = now(), attempts = 0, \
             payload = excluded.payload, lease_until = NULL, last_error = NULL, created_at = now() \
             WHERE jobs.status <> 'running' RETURNING id"
        )
    };
}

// ---------- statements ----------

/// `operationDomain`.
static OPERATION_DOMAIN: Statement = Statement::write(
    "write_w1e_operation_domain",
    &[Type::TEXT, Type::TEXT],
    "SELECT d.name, d.region::text AS region FROM operation_domains d \
     WHERE d.workspace_id = $1 AND d.id = $2 LIMIT 1",
);

/// `domainViews` for one domain as `reads::inbound_domains::RawDomain` reads it: `$3` whether the installation is
/// hosted, `$4` whether it sends regionally, `$5` the own MX hostname's receiving region (config.mxInbound), which
/// a domain on that hostname shows before it has a host.
static DOMAIN_VIEW: Statement = Statement::write(
    "write_w1e_domain_view",
    &[Type::TEXT, Type::TEXT, Type::BOOL, Type::BOOL, Type::TEXT],
    concat!(
        "SELECT jsonb_build_object('id', d.id, 'name', d.name,
  'fallbackRegion', CASE WHEN claim.mx_host IS NOT NULL AND claim.mx_host <> '' AND $5::text IS NOT NULL THEN $5::text
    WHEN $4::bool AND EXISTS (SELECT 1 FROM provider_connections shared WHERE shared.workspace_id = $1::text AND shared.kind = 'shared') THEN 'us-east-2'
    ELSE d.region END,
  'host', CASE WHEN host.id IS NOT NULL THEN jsonb_build_object('name', host.name, 'receivingHost', host.receiving_host, 'region', host.region,
    'status', host.status, 'catchAll', ",
        w1e_catch_all!("host"),
        ", 'mx', host.mx::text, 'lastError', host.last_error,
    'enabledAt', host.enabled_at::text, 'checkedAt', host.checked_at::text, 'own', host.parent_id IS NULL) END,
  'acceptSubdomains', own.accept_subdomains, 'setup', claim.setup, 'mxHost', claim.mx_host,
  'others', (SELECT count(*)::int FROM mailbox_domains other
    WHERE other.workspace_id = $1::text AND other.domain_id = d.id AND other.id IS DISTINCT FROM host.id
      AND ($3::bool OR other.parent_id = own.id) AND NOT ",
        w1e_removed!("other"),
        "),
  'addressCount', ",
        w1e_address_count!("host.id"),
        ") AS item
FROM operation_domains d
LEFT JOIN LATERAL (
  SELECT m.id, m.name, m.receiving_host, m.region, m.status, m.catch_all, m.mx, m.last_error, m.enabled_at, m.checked_at, m.parent_id
  FROM mailbox_domains m
  WHERE m.workspace_id = $1::text AND m.domain_id = d.id AND ($3::bool OR m.parent_id IS NULL)
  ORDER BY ",
        w1e_shown_order!("m"),
        "
  LIMIT 1
) host ON true
LEFT JOIN LATERAL (
  SELECT o.id, o.accept_subdomains
  FROM mailbox_domains o
  WHERE o.workspace_id = $1::text AND o.domain_id = d.id AND o.parent_id IS NULL
  ORDER BY ",
        w1e_shown_order!("o"),
        "
  LIMIT 1
) own ON true
LEFT JOIN LATERAL (
  SELECT ",
        w1e_setup!("dc"),
        " AS setup, dc.mx_host
  FROM domain_claims dc
  WHERE $3::bool AND dc.workspace_id = d.workspace_id AND dc.name = d.name
  LIMIT 1
) claim ON true
WHERE d.workspace_id = $1::text AND d.id = $2::text
LIMIT 1"
    ),
);

/// checkInboundDomain's `listHosts(c, row).slice(0, 20)`: the domain's hosts, its own row first, with what
/// hosts.ts hostView reads for a host's status.
static HOSTS_LIST: Statement = Statement::write(
    "write_w1e_hosts_list",
    &[Type::TEXT, Type::TEXT],
    concat!(
        "SELECT m.id, coalesce(m.receiving_host, m.name) AS host, (m.parent_id IS NULL) AS own, \
         m.status::text AS status, m.mx::text AS mx, \
         CASE WHEN jsonb_typeof(m.mx->'state') = 'string' THEN m.mx->>'state' END AS mx_state, \
         m.lost_since::text AS lost_since \
         FROM mailbox_domains m WHERE ",
        w1e_host_rows!(),
        " ORDER BY (m.parent_id IS NOT NULL), m.created_at, m.id LIMIT 20"
    ),
);

/// api/src/mailbox/setup.ts saveMailboxMx: `$3` the report, `$4` when it was read, `$5` whether it is active,
/// `$6` whether it is mixed. An active host keeps its report through a mixed answer and two misses.
static SAVE_MX: Statement = Statement::write(
    "write_w1e_save_mx",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::BOOL,
    ],
    "UPDATE mailbox_domains SET \
     mx = CASE WHEN (status = 'active' AND NOT $5::bool AND ($6::bool OR mx_misses < 2)) THEN mx ELSE $3::jsonb END, \
     checked_at = $4::timestamptz, updated_at = now(), \
     mx_misses = CASE WHEN (status = 'active' AND NOT $5::bool AND ($6::bool OR mx_misses < 2)) AND NOT $6::bool \
       THEN mx_misses + 1 ELSE 0 END, \
     status = CASE WHEN status NOT IN ('waiting_for_mx','active') \
       OR (status = 'active' AND NOT $5::bool AND ($6::bool OR mx_misses < 2)) THEN status \
       WHEN $5::bool THEN 'active' ELSE 'waiting_for_mx' END \
     WHERE workspace_id = $1 AND domain_id = $2 AND parent_id IS NULL",
);

/// checkInboundDomain, hosted: followMxJob for the domain `$2`'s claim.
static FOLLOW_MX_DOMAIN: Statement = Statement::write(
    "write_w1e_follow_mx_domain",
    &[Type::TEXT, Type::TEXT],
    w1e_follow_mx!(
        "SELECT d.id, dc.token FROM operation_domains d \
         JOIN domain_claims dc ON dc.workspace_id = d.workspace_id AND dc.name = d.name \
         WHERE d.workspace_id = $1::text AND d.id = $2::text"
    ),
);

/// followMxJob for the domain `$2` under the claim token `$3`.
static FOLLOW_MX: Statement = Statement::write(
    "write_w1e_follow_mx",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    w1e_follow_mx!("SELECT $2::text AS id, $3::uuid AS token"),
);

/// hosted.ts recheckJob(..., 'manual') for the domain `$2` under the claim token `$3`: its `domain.verify` check,
/// now; a waiting job keeps when AWS first denied it.
static RECHECK: Statement = Statement::write(
    "write_w1e_recheck",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO jobs(id, type, workspace_id, payload) \
     SELECT 'domain.verify:' || r.token, 'domain.verify', $1::text, \
     jsonb_build_object('domainId', r.id, 'token', r.token) \
     FROM (SELECT $2::text AS id, $3::uuid AS token) r \
     ON CONFLICT (id) DO UPDATE SET status = 'pending', available_at = now(), lease_until = NULL, last_error = NULL, \
     payload = excluded.payload || CASE WHEN jobs.status = 'pending' THEN jsonb_strip_nulls(jsonb_build_object(\
     'deniedSince', jobs.payload->'deniedSince', 'deniedRestart', jobs.payload->'deniedRestart')) ELSE '{}'::jsonb END, \
     created_at = clock_timestamp() WHERE jobs.status <> 'running' RETURNING id",
);

/// hosted.ts claimMxHosts: the claim's own MX hostname and what transitionMxHost reads.
static CLAIM_MX: Statement = Statement::write(
    "write_w1e_claim_mx",
    &[Type::TEXT, Type::TEXT],
    concat!(
        "SELECT dc.mx_host, d.region::text AS region, dc.claim_scope::text AS claim_scope, ",
        w1e_truthy!("dc.identity->'builtin'"),
        " AS builtin, (pc.id IS NOT NULL) AS connected, pc.kind::text AS kind, pc.legacy AS legacy \
         FROM operation_domains d \
         JOIN domain_claims dc ON dc.workspace_id = d.workspace_id AND dc.name = d.name \
         LEFT JOIN regional_connections pc ON pc.id = dc.connection_id AND pc.workspace_id = dc.workspace_id \
         AND pc.region = d.region \
         WHERE d.workspace_id = $1 AND d.id = $2 LIMIT 1"
    ),
);

/// `hostedDomain(db, wid, domainId)`.
static HOSTED_DOMAIN: Statement = Statement::write(
    "write_w1e_hosted_domain",
    &[Type::TEXT, Type::TEXT],
    w1e_hosted_domain!(" LIMIT 1"),
);

/// `hostedDomain(db, wid, domainId, true)`: the claim, locked until the transaction ends.
static HOSTED_DOMAIN_LOCK: Statement = Statement::write(
    "write_w1e_hosted_domain_lock",
    &[Type::TEXT, Type::TEXT],
    w1e_hosted_domain!(" FOR UPDATE OF dc"),
);

/// host.ts hostOwners' `routed`: who already routes one of the hosts `$3` (a JSON list), in any workspace, but the
/// domain `$2` itself: `mailbox_domains_routing_host` keeps routing hosts unique across workspaces. Only whether
/// the owner is this workspace leaves the statement, and its domain's name is used only then.
static HOSTS_ROUTED: Statement = Statement::write(
    "write_w1e_hosts_routed",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT m.receiving_host AS host, (m.workspace_id = $1) AS own, \
     CASE WHEN m.workspace_id = $1 THEN d.name END AS name \
     FROM mailbox_domains m JOIN operation_domains d ON d.id = m.domain_id AND d.workspace_id = m.workspace_id \
     WHERE m.receiving_host IN (SELECT jsonb_array_elements_text($3::jsonb)) AND m.status IN ('active','provisioning') \
     AND NOT (m.workspace_id = $1 AND d.name = $2) \
     UNION ALL \
     SELECT c.receiving_host, (c.workspace_id = $1), CASE WHEN c.workspace_id = $1 THEN c.name END \
     FROM domain_claims c \
     WHERE c.receiving_host IN (SELECT jsonb_array_elements_text($3::jsonb)) \
     AND NOT (c.workspace_id = $1 AND c.name = $2)",
);

/// host.ts hostOwners' `claims`: the names `$2` (a JSON list) another workspace claimed, in any scope.
static NAMES_CLAIMED: Statement = Statement::write(
    "write_w1e_names_claimed",
    &[Type::TEXT, Type::TEXT],
    "SELECT DISTINCT c.name FROM domain_claims c \
     WHERE c.name IN (SELECT jsonb_array_elements_text($2::jsonb)) AND c.workspace_id <> $1 \
     AND (c.ever_proven OR c.claim_scope = 'account')",
);

/// hosted.ts receivingRegion: whether a retained host of the domain `$2` (or of its name `$3`) receives outside
/// the region `$4`.
static RECEIVING_ELSEWHERE: Statement = Statement::write(
    "write_w1e_receiving_elsewhere",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT 1 AS found FROM mailbox_domains m \
     WHERE m.workspace_id = $1 AND (m.domain_id = $2 OR m.name = $3) AND m.region <> $4 LIMIT 1",
);

/// `hostRows(db, wid, domainId, true)`: the domain's hosts, locked, its own row first.
static HOST_ROWS_LOCK: Statement = Statement::write(
    "write_w1e_host_rows_lock",
    &[Type::TEXT, Type::TEXT],
    concat!(
        "SELECT m.id, m.parent_id, coalesce(m.receiving_host, m.name) AS host, m.status::text AS status, \
         m.lost_since::text AS lost_since, m.region::text AS region \
         FROM mailbox_domains m WHERE ",
        w1e_host_rows!(),
        " ORDER BY (m.parent_id IS NOT NULL), m.created_at, m.id FOR UPDATE OF m"
    ),
);

/// hosts.ts writeHost: the owner's choice `$4` on the claim `$2` under the token `$3`, which keeps the suggestion
/// from moving the domain's own row again.
static CLAIM_CHOICE: Statement = Statement::write(
    "write_w1e_claim_choice",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE domain_claims SET identity = jsonb_set(coalesce(identity, '{\"ses\":{}}'::jsonb), \
     '{receivingChoice}', to_jsonb($4::text)) \
     WHERE workspace_id = $1 AND name = $2 AND token = $3::uuid",
);

/// writeHost: a removed host `$2` comes back on the domain `$3` with its addresses. `$4` the MX report, `$5` when
/// it was read, `$6` the DNS issue, `$7` `new Date().toISOString()`, `$8` and `$9` the catch-all and metadata when
/// the caller sent them.
static HOST_RESTORE: Statement = Statement::write(
    "write_w1e_host_restore",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE mailbox_domains SET mx = $4::jsonb, checked_at = $5::timestamptz, issue = $6::jsonb, lost_since = NULL, \
     last_error = NULL, updated_at = $7::timestamptz, domain_id = $3, status = 'waiting_for_mx', enabled_at = NULL, \
     catch_all = coalesce($8::text, catch_all), metadata = coalesce($9::jsonb, metadata) \
     WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// writeHost: the own row `$2` an automatic suggestion held is remembered when the host `$3` of the domain `$4`
/// replaces it.
static OWN_REPLACED: Statement = Statement::write(
    "write_w1e_own_replaced",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    w1e_replaced_host!("m.id = $2::text", "$3::text", "$4::text"),
);

/// writeHost: the domain's own row `$2` moves to the host `$3`. The rest as `HOST_RESTORE`.
static HOST_MOVE_OWN: Statement = Statement::write(
    "write_w1e_host_move_own",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE mailbox_domains SET mx = $4::jsonb, checked_at = $5::timestamptz, issue = $6::jsonb, lost_since = NULL, \
     last_error = NULL, updated_at = $7::timestamptz, receiving_host = $3, status = 'waiting_for_mx', enabled_at = NULL, \
     catch_all = coalesce($8::text, catch_all), metadata = coalesce($9::jsonb, metadata) \
     WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// writeHost's upsertOwnHost: the domain's first host. `$2` the new row, `$3` the domain, `$4` its name, `$5` the
/// region, `$6` the host, `$7` the MX report, `$8` when it was read, `$9` the DNS issue, `$10` the catch-all and
/// `$11` the metadata. A domain added again takes back its old row (and that row's addresses) by name, and the
/// host that row held is remembered.
static OWN_UPSERT: Statement = Statement::write(
    "write_w1e_own_upsert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        "WITH saved AS (INSERT INTO mailbox_domains AS m(id, workspace_id, domain_id, name, region, receiving_host, \
         status, mx, checked_at, issue, catch_all, metadata) \
         VALUES ($2::text, $1::text, $3::text, $4::text, $5::text, $6::text, 'waiting_for_mx', $7::jsonb, \
         $8::timestamptz, $9::jsonb, $10::text, $11::jsonb) \
         ON CONFLICT ON CONSTRAINT mailbox_domains_name DO UPDATE SET domain_id = excluded.domain_id, parent_id = NULL, \
         region = excluded.region, receiving_host = excluded.receiving_host, status = excluded.status, mx = excluded.mx, \
         checked_at = excluded.checked_at, issue = excluded.issue, lost_since = NULL, last_error = NULL, \
         enabled_at = NULL, updated_at = now() RETURNING id), replaced AS (",
        w1e_replaced_host!("m.id IN (SELECT id FROM saved)", "$6::text", "$3::text"),
        ") SELECT id FROM saved"
    ),
);

/// enableHosted's upsertOwnHost: the domain's own host as its first check would create it. Parameters as the
/// first six of `OWN_UPSERT`.
static OWN_UPSERT_ENABLE: Statement = Statement::write(
    "write_w1e_own_upsert_enable",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        "WITH saved AS (INSERT INTO mailbox_domains AS m(id, workspace_id, domain_id, name, region, receiving_host, status) \
         VALUES ($2::text, $1::text, $3::text, $4::text, $5::text, $6::text, 'waiting_for_mx') \
         ON CONFLICT ON CONSTRAINT mailbox_domains_name DO UPDATE SET domain_id = excluded.domain_id, parent_id = NULL, \
         region = excluded.region, receiving_host = excluded.receiving_host, status = excluded.status, \
         lost_since = NULL, last_error = NULL, enabled_at = NULL, issue = NULL, mx = NULL, checked_at = NULL, \
         updated_at = now() RETURNING id), replaced AS (",
        w1e_replaced_host!("m.id IN (SELECT id FROM saved)", "$6::text", "$3::text"),
        ") SELECT id FROM saved"
    ),
);

/// writeHost: another host beside the domain's own row `$4`, named by its ID `$2`. `$3` the domain, `$5` the own
/// row's region, `$6` the host, `$7` the catch-all, `$8` the MX report, `$9` when it was read, `$10` the DNS
/// issue, `$11` `new Date().toISOString()`, `$12` the metadata when the caller sent it.
static HOST_INSERT_BESIDE: Statement = Statement::write(
    "write_w1e_host_insert_beside",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO mailbox_domains(id, workspace_id, domain_id, parent_id, name, region, receiving_host, status, \
     catch_all, mx, checked_at, issue, lost_since, last_error, updated_at, metadata, created_at) \
     VALUES ($2::text, $1::text, $3::text, $4::text, $2::text, $5::text, $6::text, 'waiting_for_mx', $7::text, \
     $8::jsonb, $9::timestamptz, $10::jsonb, NULL, NULL, $11::timestamptz, coalesce($12::jsonb, '{}'::jsonb), \
     clock_timestamp()) RETURNING id",
);

/// writeHost: whether the own row `$2` has an address.
static HOST_HAS_ADDRESS: Statement = Statement::write(
    "write_w1e_host_has_address",
    &[Type::TEXT, Type::TEXT],
    "SELECT 1 AS found FROM mailboxes b WHERE b.workspace_id = $1 AND b.domain_id = $2 LIMIT 1",
);

/// The catch-all of the host `$2`, as the API spells it.
static HOST_CATCH_ALL: Statement = Statement::write(
    "write_w1e_host_catch_all",
    &[Type::TEXT, Type::TEXT],
    concat!(
        "SELECT ",
        w1e_catch_all!("m"),
        " AS catch_all FROM mailbox_domains m WHERE m.workspace_id = $1 AND m.id = $2 LIMIT 1"
    ),
);

/// hosts.ts saveProjection: the claim `$2` under the token `$3` mirrors its hosts (states.ts claimProjection).
static SAVE_PROJECTION: Statement = Statement::write(
    "write_w1e_save_projection",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE domain_claims SET receiving_state = $4, receiving_host = $5, receiving_lost_since = $6::timestamptz \
     WHERE workspace_id = $1 AND name = $2 AND token = $3::uuid",
);

/// enableHosted: the request is stamped on the claim `$2` under the token `$3`.
static RECEIVING_REQUESTED: Statement = Statement::write(
    "write_w1e_receiving_requested",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE domain_claims SET identity = coalesce(identity, '{\"ses\":{},\"proven\":false,\"mx\":null,\"note\":null}'::jsonb) \
     || jsonb_build_object('receivingRequested', now()) \
     WHERE workspace_id = $1 AND name = $2 AND token = $3::uuid",
);

/// chooseReceivingHost: `$4` the facts (the choice, its MX report and DNS issue) over the claim's identity, or
/// over states.ts identityOnly({ VerificationStatus: 'PENDING' }) when it has none.
static CLAIM_FACTS: Statement = Statement::write(
    "write_w1e_claim_facts",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE domain_claims SET identity = (CASE WHEN jsonb_typeof(identity) = 'object' THEN identity \
     ELSE '{\"ses\":{\"VerificationStatus\":\"PENDING\"},\"proven\":false,\"mx\":null,\"note\":null}'::jsonb END) \
     || $4::jsonb WHERE workspace_id = $1 AND name = $2 AND token = $3::uuid",
);

/// api/src/ses/region-state.ts withRegionSettings: the workspace's settings, and whether the region `$2` is its
/// default or one it enabled.
static REGION_SETTINGS: Statement = Statement::write(
    "write_w1e_region_settings",
    &[Type::TEXT, Type::TEXT],
    "SELECT coalesce(s.default_region = $2::text OR s.enabled_regions ? $2::text, false) AS enabled \
     FROM ses_installation_settings s WHERE s.workspace_id = $1 LIMIT 1",
);

/// enableInboundDomain, self-hosted: the domain's own row, locked.
static OWN_LOCK: Statement = Statement::write(
    "write_w1e_own_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT m.id, m.status::text AS status FROM mailbox_domains m \
     WHERE m.workspace_id = $1 AND m.domain_id = $2 AND m.parent_id IS NULL FOR UPDATE OF m",
);

/// enableInboundDomain, self-hosted: the domain's own row `$2` starts provisioning. `$3` the domain, `$4` its
/// name, `$5` its region, `$6` the catch-all when the caller sent one, `$7` the MX report, `$8` when it was read.
static OWN_INSERT: Statement = Statement::write(
    "write_w1e_own_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO mailbox_domains(id, workspace_id, domain_id, name, region, status, catch_all, mx, checked_at) \
     VALUES ($2::text, $1::text, $3::text, $4::text, $5::text, 'provisioning', coalesce($6::text, 'store'), \
     $7::jsonb, $8::timestamptz)",
);

/// enableInboundDomain, self-hosted: the own row `$2` provisions again from the statuses that may move there
/// (states.ts selfHostedFrom('provisioning')). `$3` the catch-all when sent, `$4` the MX report, `$5` when it was
/// read, `$6` `new Date().toISOString()`.
static OWN_ENABLE: Statement = Statement::write(
    "write_w1e_own_enable",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE mailbox_domains SET \
     last_error = CASE WHEN status IN ('disabling','disabled','failed') THEN NULL ELSE last_error END, \
     status = CASE WHEN status IN ('disabling','disabled','failed') THEN 'provisioning' ELSE status END, \
     catch_all = coalesce($3::text, catch_all), mx = $4::jsonb, checked_at = $5::timestamptz, \
     updated_at = $6::timestamptz WHERE workspace_id = $1 AND id = $2",
);

/// api/src/mailbox/setup.ts queueReconcile: one reconcile of the region `$2` (job `$3`) unless one is waiting.
static RECONCILE_QUEUE: Statement = Statement::write(
    "write_w1e_reconcile_queue",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO jobs(id, type, workspace_id, payload) \
     SELECT $3::text, 'mailbox.reconcile', $1::text, jsonb_build_object('region', $2::text) \
     WHERE NOT EXISTS (SELECT FROM jobs j WHERE j.workspace_id = $1::text AND j.type = 'mailbox.reconcile' \
     AND j.status = 'pending' AND j.payload->>'region' = $2::text)",
);

/// addSelfHosted: the domain's own row, the first of hostRows.
static OWN_ROW: Statement = Statement::write(
    "write_w1e_own_row",
    &[Type::TEXT, Type::TEXT],
    "SELECT m.id, m.domain_id, m.status::text AS status, m.region::text AS region FROM mailbox_domains m \
     WHERE m.workspace_id = $1 AND m.domain_id = $2 AND m.parent_id IS NULL \
     ORDER BY m.created_at, m.id LIMIT 1",
);

/// addSelfHosted: the own row `$2` of the domain `$3`, locked: one lock per domain keeps accept_subdomains
/// consistent with its hosts.
static OWN_FRESH_LOCK: Statement = Statement::write(
    "write_w1e_own_fresh_lock",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT m.status::text AS status, m.accept_subdomains FROM mailbox_domains m \
     WHERE m.workspace_id = $1 AND m.id = $2 AND m.domain_id = $3 FOR NO KEY UPDATE OF m",
);

/// addSelfHosted: the workspace's row named `$2`.
static HOST_NAMED: Statement = Statement::write(
    "write_w1e_host_named",
    &[Type::TEXT, Type::TEXT],
    "SELECT m.id, m.parent_id, m.status::text AS status FROM mailbox_domains m \
     WHERE m.workspace_id = $1 AND m.name = $2 LIMIT 1",
);

/// addSelfHosted: the removed host `$2` receives again. `$3` and `$4` the catch-all and metadata when the caller
/// sent them, `$5` the MX report, `$6` when it was read, `$7` `new Date().toISOString()`.
static SUB_RESTORE: Statement = Statement::write(
    "write_w1e_sub_restore",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE mailbox_domains SET status = 'active', catch_all = coalesce($3::text, catch_all), \
     metadata = coalesce($4::jsonb, metadata), mx = $5::jsonb, checked_at = $6::timestamptz, last_error = NULL, \
     enabled_at = $7::timestamptz, updated_at = $7::timestamptz WHERE workspace_id = $1 AND id = $2",
);

/// addSelfHosted: the host `$5` below the own row `$4` receives as soon as its MX points here. `$2` the new row,
/// `$3` the own row's domain, `$6` its region, `$7` the catch-all, `$8` the metadata, `$9` the MX report, `$10`
/// when it was read, `$11` `new Date().toISOString()`.
static SUB_INSERT: Statement = Statement::write(
    "write_w1e_sub_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO mailbox_domains(id, workspace_id, domain_id, parent_id, name, region, status, catch_all, metadata, \
     mx, checked_at, last_error, enabled_at, updated_at, created_at) \
     VALUES ($2::text, $1::text, $3::text, $4::text, $5::text, $6::text, 'active', $7::text, $8::jsonb, $9::jsonb, \
     $10::timestamptz, NULL, $11::timestamptz, $11::timestamptz, clock_timestamp())",
);

/// addSelfHosted: the first host below the own row `$2` makes its receipt rule match every subdomain.
static ACCEPT_SUBDOMAINS: Statement = Statement::write(
    "write_w1e_accept_subdomains",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE mailbox_domains SET accept_subdomains = true, updated_at = $3::timestamptz \
     WHERE workspace_id = $1 AND id = $2",
);

/// `hosts.ts views` for the host `$2` as `reads::inbound_domains::RawHost` reads it and, hosted (`$4`), what
/// `RawClaim` reads of the claim of the domain `$3` on a ready connection.
static HOST_VIEW: Statement = Statement::write(
    "write_w1e_host_view",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    concat!(
        "SELECT jsonb_build_object('id', m.id, 'domainId', m.domain_id, 'name', coalesce(m.receiving_host, m.name),
  'own', m.parent_id IS NULL, 'status', m.status, 'catchAll', ",
        w1e_catch_all!("m"),
        ", 'region', m.region, 'mx', m.mx::text,
  'mxState', CASE WHEN jsonb_typeof(m.mx->'state') = 'string' THEN m.mx->>'state' END,
  'issue', m.issue::text, 'lostSince', m.lost_since::text, 'addressCount', ",
        w1e_address_count!("m.id"),
        ",
  'metadata', m.metadata::text, 'createdAt', m.created_at::text, 'updatedAt', m.updated_at::text) AS item,
  (SELECT jsonb_build_object('receivingState', dc.receiving_state, 'receivingHost', dc.receiving_host,
      'receivingLostSince', dc.receiving_lost_since::text, 'issue', (dc.identity->'issue')::text,
      'issueHost', CASE WHEN jsonb_typeof(dc.identity->'issue'->'host') = 'string' THEN dc.identity->'issue'->>'host' END,
      'mxHost', dc.mx_host, 'setupStatus', ",
        w1e_setup!("dc"),
        "->>'status')
    FROM operation_domains d
    JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id
    JOIN domain_sending_bindings b ON b.domain_id = d.id AND b.connection_id = dc.connection_id AND b.region = d.region
    JOIN regional_connections pc ON pc.id = b.connection_id AND pc.workspace_id = dc.workspace_id AND pc.region = b.region AND pc.state = 'ready'
    WHERE $4::bool AND d.workspace_id = $1::text AND d.id = $3::text
    LIMIT 1) AS claim
FROM mailbox_domains m
WHERE m.workspace_id = $1::text AND m.id = $2::text
LIMIT 1"
    ),
);

/// `receivingParent`: the own receiving row of the domain `$2`.
static RECEIVING_PARENT: Statement = Statement::write(
    "write_w1e_receiving_parent",
    &[Type::TEXT, Type::TEXT],
    "SELECT p.id, p.region::text AS region, p.status::text AS status FROM mailbox_domains p \
     WHERE p.workspace_id = $1 AND p.domain_id = $2 AND p.parent_id IS NULL LIMIT 1",
);

/// `subdomainRow`: the host `$3` below the own row `$2`, as `reads::inbound_domains::RawSubdomain` reads it.
static SUBDOMAIN_VIEW: Statement = Statement::write(
    "write_w1e_subdomain_view",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "SELECT jsonb_build_object('id', m.id, 'name', coalesce(m.receiving_host, m.name), 'cursor', m.name, 'removed', ",
        w1e_removed!("m"),
        ", 'metadata', m.metadata::text, 'mx', m.mx::text, 'catchAll', ",
        w1e_catch_all!("m"),
        ", 'addressCount', ",
        w1e_address_count!("m.id"),
        ", 'createdAt', m.created_at::text, 'updatedAt', m.updated_at::text) AS item \
         FROM mailbox_domains m WHERE m.workspace_id = $1::text AND m.parent_id = $2::text AND m.id = $3::text LIMIT 1"
    ),
);

/// api/src/core/idempotency.ts release: a refused create's claim is freed for a retry.
static IDEMPOTENCY_RELEASE: Statement = Statement::write(
    "write_w1e_idempotency_release",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 \
     AND request_key = $4 AND result IS NULL",
);

/// idempotentCreates' `complete(db, identity, { status, unknown: true })`: a create that failed after it began
/// to write keeps an unknown outcome under its key.
static IDEMPOTENCY_UNKNOWN: Statement = Statement::write(
    "write_w1e_idempotency_unknown",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::INT4],
    "UPDATE sending_idempotency SET result = jsonb_build_object('status', $5::int, 'unknown', true) \
     WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 AND request_key = $4",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &OPERATION_DOMAIN,
        &DOMAIN_VIEW,
        &HOSTS_LIST,
        &SAVE_MX,
        &FOLLOW_MX_DOMAIN,
        &FOLLOW_MX,
        &RECHECK,
        &CLAIM_MX,
        &HOSTED_DOMAIN,
        &HOSTED_DOMAIN_LOCK,
        &HOSTS_ROUTED,
        &NAMES_CLAIMED,
        &RECEIVING_ELSEWHERE,
        &HOST_ROWS_LOCK,
        &CLAIM_CHOICE,
        &HOST_RESTORE,
        &OWN_REPLACED,
        &HOST_MOVE_OWN,
        &OWN_UPSERT,
        &OWN_UPSERT_ENABLE,
        &HOST_INSERT_BESIDE,
        &HOST_HAS_ADDRESS,
        &HOST_CATCH_ALL,
        &SAVE_PROJECTION,
        &RECEIVING_REQUESTED,
        &CLAIM_FACTS,
        &REGION_SETTINGS,
        &OWN_LOCK,
        &OWN_INSERT,
        &OWN_ENABLE,
        &RECONCILE_QUEUE,
        &OWN_ROW,
        &OWN_FRESH_LOCK,
        &HOST_NAMED,
        &SUB_RESTORE,
        &SUB_INSERT,
        &ACCEPT_SUBDOMAINS,
        &HOST_VIEW,
        &RECEIVING_PARENT,
        &SUBDOMAIN_VIEW,
        &IDEMPOTENCY_RELEASE,
        &IDEMPOTENCY_UNKNOWN,
    ]
}

// ---------- commands ----------

/// api/src/mailbox/routes.ts InboundCatchAll.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum CatchAll {
    Store,
    CreateAddress,
}

impl CatchAll {
    fn parse(value: &Value) -> Option<Self> {
        match value.as_str()? {
            "store" => Some(Self::Store),
            "create_address" => Some(Self::CreateAddress),
            _ => None,
        }
    }

    /// As the API spells it.
    fn api(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::CreateAddress => "create_address",
        }
    }

    /// api/src/db/mailbox.ts catchAll.toDriver: only the database spells it create_mailbox.
    fn stored(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::CreateAddress => "create_mailbox",
        }
    }
}

/// A create's Idempotency-Key and the body `mailboxCreates` hashes: the JSON as sent, before any schema.
#[derive(Debug)]
pub(crate) struct Idempotency {
    key: String,
    raw_body: Value,
}

impl Idempotency {
    /// Nothing without a key. A body whose canonical form JavaScript might write differently is TypeScript's.
    fn of(key: Option<&str>, raw_body: Value) -> Option<Option<Self>> {
        let Some(key) = key else {
            return Some(None);
        };
        canonical_json(&raw_body)?;
        Some(Some(Self {
            key: key.to_owned(),
            raw_body,
        }))
    }
}

/// hosts.ts AddInput. `name` is trimmed and in lower case; `metadata` is the object as JSON; `beside` keeps the
/// host a row of its own (the subdomain operations), never the domain's own row taking it over.
#[derive(Debug)]
pub(crate) struct HostInput {
    name: String,
    catch_all: Option<CatchAll>,
    metadata: Option<String>,
    confirm: bool,
    beside: bool,
}

#[derive(Debug)]
pub(crate) enum Command {
    Check(String),
    Enable {
        domain_id: String,
        catch_all: Option<CatchAll>,
        force: bool,
    },
    AddHost {
        domain_id: String,
        input: HostInput,
    },
    Choose {
        domain_id: String,
        host: Option<String>,
        confirm: bool,
    },
    /// `input.name` is the name as sent (a label or the full host), with the schema's defaults filled in.
    Subdomain {
        domain_id: String,
        input: HostInput,
        idempotency: Option<Idempotency>,
    },
}

/// The body as `JSON.parse` reads it, when it is an object. Text holding U+0000 is TypeScript's to refuse
/// (Postgres does, 22021 or 22P05).
fn json_body(body: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(body).ok()?;
    (value.is_object() && !value_has_nul(&value)).then_some(value)
}

/// A strict object's members: nothing for a name the schema doesn't list.
fn members<'a>(value: &'a Value, allowed: &[&str]) -> Option<&'a Map<String, Value>> {
    let members = value.as_object()?;
    members
        .keys()
        .all(|name| allowed.contains(&name.as_str()))
        .then_some(members)
}

/// `z.boolean().default(false)`.
fn flag(members: &Map<String, Value>, name: &str) -> Option<bool> {
    match members.get(name) {
        None => Some(false),
        Some(Value::Bool(set)) => Some(*set),
        Some(_) => None,
    }
}

/// `InboundCatchAll.optional()`.
fn optional_catch_all(members: &Map<String, Value>) -> Option<Option<CatchAll>> {
    match members.get("catchAll") {
        None => Some(None),
        Some(value) => CatchAll::parse(value).map(Some),
    }
}

/// `Metadata.optional()`: an object of at most 4096 characters as JavaScript writes it.
fn optional_metadata(members: &Map<String, Value>) -> Option<Option<String>> {
    match members.get("metadata") {
        None => Some(None),
        Some(value) => parse_metadata_json(value, METADATA_MAX).map(Some),
    }
}

/// `z.string().trim().toLowerCase()` with `min` to 253 characters. A name with anything outside ASCII is left to
/// TypeScript, whose `toLowerCase` and length count it differently.
fn name_text(value: &Value, min: usize) -> Option<String> {
    let text = value.as_str()?;
    if !text.is_ascii() {
        return None;
    }
    let name = js_trim(text).to_ascii_lowercase();
    (min..=253).contains(&name.len()).then_some(name)
}

/// hosts.ts LABEL: `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`.
fn is_label(label: &str) -> bool {
    let plain = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let bytes = label.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes.first().is_some_and(plain)
        && bytes.last().is_some_and(plain)
        && bytes.iter().all(|byte| plain(byte) || *byte == b'-')
}

/// api/src/domains/claims.ts domainName's pattern: `^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`.
fn is_domain_name(name: &str) -> bool {
    let Some((labels, top)) = name.rsplit_once('.') else {
        return false;
    };
    labels.split('.').all(is_label)
        && (2..=63).contains(&top.len())
        && top.bytes().all(|byte| byte.is_ascii_lowercase())
}

fn enable_input(domain_id: String, body: &[u8]) -> Option<Command> {
    let value = json_body(body)?;
    let members = members(&value, &["catchAll", "force"])?;
    Some(Command::Enable {
        domain_id,
        catch_all: optional_catch_all(members)?,
        force: flag(members, "force")?,
    })
}

fn host_input(domain_id: String, body: &[u8]) -> Option<Command> {
    let value = json_body(body)?;
    let members = members(&value, &["name", "catchAll", "metadata", "confirm"])?;
    Some(Command::AddHost {
        domain_id,
        input: HostInput {
            name: name_text(members.get("name")?, 1)?,
            catch_all: optional_catch_all(members)?,
            metadata: optional_metadata(members)?,
            confirm: flag(members, "confirm")?,
            beside: false,
        },
    })
}

fn choice_input(domain_id: String, body: &[u8]) -> Option<Command> {
    let value = json_body(body)?;
    let members = members(&value, &["host", "confirm"])?;
    // A host outside domainName's pattern is TypeScript's to refuse.
    let host = match members.get("host")? {
        Value::Null => None,
        chosen => Some(name_text(chosen, 0).filter(|name| is_domain_name(name))?),
    };
    Some(Command::Choose {
        domain_id,
        host,
        confirm: flag(members, "confirm")?,
    })
}

fn subdomain_input(
    domain_id: String,
    body: &[u8],
    idempotency_key: Option<&str>,
) -> Option<Command> {
    let value = json_body(body)?;
    let members = members(&value, &["name", "catchAll", "metadata", "confirm"])?;
    let input = HostInput {
        name: name_text(members.get("name")?, 0)?,
        catch_all: Some(optional_catch_all(members)?.unwrap_or(CatchAll::Store)),
        metadata: Some(optional_metadata(members)?.unwrap_or_else(|| "{}".to_owned())),
        confirm: flag(members, "confirm")?,
        beside: true,
    };
    Some(Command::Subdomain {
        domain_id,
        input,
        idempotency: Idempotency::of(idempotency_key, value)?,
    })
}

fn parse(target: DnsHostsTarget, body: &[u8], idempotency_key: Option<&str>) -> Option<Command> {
    match target {
        DnsHostsTarget::CheckInboundDomain(id) => Some(Command::Check(id)),
        DnsHostsTarget::EnableInboundDomain(id) => enable_input(id, body),
        DnsHostsTarget::AddReceivingHost(id) => host_input(id, body),
        DnsHostsTarget::ChooseReceivingHost(id) => choice_input(id, body),
        DnsHostsTarget::CreateInboundSubdomain(id) => subdomain_input(id, body, idempotency_key),
    }
}

/// The command for a body inside the shape answered here; nothing for any other, which TypeScript answers.
pub(crate) fn prepare(
    target: DnsHostsTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    _settings: &Owned,
) -> Option<Command> {
    parse(target, body, idempotency_key)
}

// ---------- public DNS (api/src/mailbox/dns.ts) ----------

/// dns.ts expectedMx: the one MX record a receiving host publishes.
#[derive(Clone, Debug, Serialize)]
struct Expected {
    #[serde(rename = "type")]
    kind: &'static str,
    name: String,
    value: String,
    priority: u8,
}

#[derive(Clone, Debug, Serialize)]
struct MxRecord {
    priority: u64,
    host: String,
    provider: Option<String>,
}

/// api/src/db/mailbox.ts MxReport, its members in the order checkMx writes them.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct MxReport {
    expected: Expected,
    checked_at: String,
    state: &'static str,
    records: Vec<MxRecord>,
    providers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    split: Option<bool>,
    message: String,
}

impl MxReport {
    fn json(&self) -> Result<String, Failure> {
        serde_json::to_string(self).map_err(|_| Failure::internal())
    }
}

/// dns.ts inboundHost.
fn inbound_host(region: &str) -> String {
    format!("inbound-smtp.{region}.amazonaws.com")
}

/// `(?:^|\.)base$`.
fn under(host: &str, base: &str) -> bool {
    host.strip_suffix(base)
        .is_some_and(|head| head.is_empty() || head.ends_with('.'))
}

/// `^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$`.
fn is_ses_inbound(host: &str) -> bool {
    host.strip_prefix("inbound-smtp.")
        .and_then(|rest| rest.strip_suffix(".amazonaws.com"))
        .is_some_and(|region| {
            !region.is_empty()
                && region
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

/// `(?:^|\.)zoho(?:mail)?\.(?:com|eu|in|com\.au|jp|com\.cn)$`.
fn is_zoho(host: &str) -> bool {
    ["com", "eu", "in", "com.au", "jp", "com.cn"]
        .iter()
        .any(|top| {
            host.strip_suffix(top)
                .and_then(|head| head.strip_suffix('.'))
                .is_some_and(|head| under(head, "zoho") || under(head, "zohomail"))
        })
}

/// dns.ts PROVIDERS: known inbound mail hosts, used only to name what currently receives a domain's mail.
const PROVIDERS: [(&[&str], &str); 18] = [
    (
        &[
            "aspmx.l.google.com",
            "googlemail.com",
            "google.com",
            "smtp.google.com",
        ],
        "Google Workspace",
    ),
    (&["protonmail.ch", "proton.me"], "Proton Mail"),
    (&["messagingengine.com"], "Fastmail"),
    (&["mail.icloud.com"], "iCloud Mail"),
    (&["mx.cloudflare.net"], "Cloudflare Email Routing"),
    (&["mailgun.org"], "Mailgun"),
    (&["sendgrid.net"], "SendGrid"),
    (&["postmarkapp.com"], "Postmark"),
    (&["improvmx.com"], "ImprovMX"),
    (&["forwardemail.net"], "Forward Email"),
    (&["secureserver.net"], "GoDaddy"),
    (&["privateemail.com", "registrar-servers.com"], "Namecheap"),
    (&["mimecast.com"], "Mimecast"),
    (&["pphosted.com", "ppe-hosted.com"], "Proofpoint"),
    (&["barracudanetworks.com"], "Barracuda"),
    (&["yahoodns.net"], "Yahoo"),
    (&["migadu.com"], "Migadu"),
    (&["mxrouting.net"], "MXroute"),
];

/// The provider dns.ts PROVIDERS names for a host. No host matches two of its patterns, so their order is free.
fn known_provider(host: &str) -> Option<&'static str> {
    if host.ends_with(".mail.protection.outlook.com") {
        return Some("Microsoft 365");
    }
    if is_zoho(host) {
        return Some("Zoho Mail");
    }
    if is_ses_inbound(host) {
        return Some("Amazon SES");
    }
    PROVIDERS
        .iter()
        .find(|(bases, _)| bases.iter().any(|base| under(host, base)))
        .map(|(_, name)| *name)
}

/// dns.ts provider: our own MX hostname is the product's.
fn provider_name(host: &str, own: Option<&str>) -> Option<&'static str> {
    if own == Some(host) {
        Some(PRODUCT)
    } else {
        known_provider(host)
    }
}

/// dns.ts expectedProvider.
fn expected_provider(report: &MxReport) -> &'static str {
    known_provider(&report.expected.value).unwrap_or(PRODUCT)
}

/// JavaScript's `\s`.
fn js_space(character: char) -> bool {
    (character.is_whitespace() && character != '\u{0085}') || character == '\u{feff}'
}

/// `Number(priority) || 0` for the decimal preference a resolver writes; any other text counts as 0.
fn priority_of(text: &str) -> u64 {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return 0;
    }
    text.parse().unwrap_or(0)
}

/// dns.ts resolve's answer: the status (-1 for a truncated one) and the records at the name asked for.
struct Lookup {
    status: i32,
    answers: Vec<DohRecord>,
}

fn lookup_of(name: &str, response: DohResponse) -> Lookup {
    Lookup {
        status: if response.truncated {
            -1
        } else {
            response.status
        },
        answers: response
            .answer
            .into_iter()
            .filter(|record| {
                let owner = record.name.to_lowercase();
                owner.strip_suffix('.').unwrap_or(&owner) == name
            })
            .collect(),
    }
}

/// dns.ts resolve, until `deadline`. Nothing for a resolver that didn't answer with a DNS JSON document.
async fn resolve(endpoint: &str, name: &str, rtype: &str, deadline: Instant) -> Option<Lookup> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())?;
    let asked = tokio::time::timeout_at(
        deadline,
        outbound::doh_query(endpoint, name, rtype, remaining),
    )
    .await;
    match asked {
        Ok(Ok(response)) => Some(lookup_of(name, response)),
        _ => None,
    }
}

/// dns.ts delegatedZone: whether `name` has NS records of its own; nothing when DNS failed.
async fn delegated_zone(endpoint: &str, name: &str, deadline: Instant) -> Option<bool> {
    let ns = resolve(endpoint, name, "NS", deadline).await?;
    match ns.status {
        0 => Some(ns.answers.iter().any(|answer| answer.rtype == 2)),
        3 => Some(false),
        _ => None,
    }
}

/// The names a list of records goes by, each once: the provider, or the host of one nobody is known for.
fn named(records: &[&MxRecord]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for record in records {
        let name = record.provider.as_deref().unwrap_or(&record.host);
        if !names.iter().any(|known| known == name) {
            names.push(name.to_owned());
        }
    }
    names
}

/// dns.ts mixedMessage.
fn mixed_message(others: &[&MxRecord], best: u64) -> String {
    let ahead: Vec<&MxRecord> = others
        .iter()
        .copied()
        .filter(|record| record.priority < best)
        .collect();
    let tied: Vec<&MxRecord> = others
        .iter()
        .copied()
        .filter(|record| record.priority == best)
        .collect();
    let (ahead, tied) = (named(&ahead), named(&tied));
    if !ahead.is_empty() {
        return format!(
            "Mail goes to {} first. Remove {} MX records to finish the move.",
            ahead.join(", "),
            if ahead.len() > 1 { "their" } else { "its" }
        );
    }
    if !tied.is_empty() {
        return format!("Mail is split with {}.", tied.join(", "));
    }
    let behind = named(others);
    if behind.len() > 1 {
        format!("{} are the backups.", behind.join(", "))
    } else {
        format!(
            "{} is the backup.",
            behind.first().map_or("", String::as_str)
        )
    }
}

/// dns.ts checkMx once the resolver answered (`looked`; nothing when it didn't): who receives the domain's mail.
/// `mx_host` is the claim's own MX hostname; `transition` the one a domain on Amazon SES may move to.
fn classify(
    domain: &str,
    region: &str,
    mx_host: Option<&str>,
    transition: Option<&str>,
    looked: Option<Lookup>,
    checked_at: String,
) -> MxReport {
    let own = mx_host.filter(|host| !host.is_empty());
    let moving = if own.is_some() { None } else { transition };
    let value = mx_host.map_or_else(|| inbound_host(region), str::to_owned);
    let base = MxReport {
        expected: Expected {
            kind: "MX",
            name: domain.to_owned(),
            value: value.clone(),
            priority: 10,
        },
        checked_at,
        state: "error",
        records: Vec::new(),
        providers: Vec::new(),
        target: None,
        split: None,
        message: String::new(),
    };
    let Some(mx) = looked else {
        return MxReport {
            message: "DNS lookup failed. Retry the check.".to_owned(),
            ..base
        };
    };
    if mx.status != 0 && mx.status != 3 {
        return MxReport {
            message: format!("DNS lookup returned status {}. Retry the check.", mx.status),
            ..base
        };
    }
    // DoH follows a CNAME at the name and reports it in the answer; an MX cannot coexist with it.
    if let Some(cname) = mx.answers.iter().find(|answer| answer.rtype == 5) {
        let data = js_trim(&cname.data);
        let target = data.strip_suffix('.').unwrap_or(data).to_lowercase();
        return MxReport {
            state: "cname",
            message: format!(
                "{domain} is a CNAME to {target}, so it can\u{2019}t also have an MX record (RFC 1034). Use a different subdomain for inbound mail."
            ),
            target: Some(target),
            ..base
        };
    }
    let ours_name = mx_host.or(moving);
    let mut records: Vec<MxRecord> = mx
        .answers
        .iter()
        .filter(|answer| mx.status == 0 && answer.rtype == 15)
        .map(|answer| {
            let mut parts = js_trim(&answer.data)
                .split(js_space)
                .filter(|part| !part.is_empty());
            let priority = parts.next().map_or(0, priority_of);
            let host = parts.next().unwrap_or("");
            let host = host.strip_suffix('.').unwrap_or(host).to_lowercase();
            let provider = provider_name(&host, ours_name).map(str::to_owned);
            MxRecord {
                priority,
                host,
                provider,
            }
        })
        .collect();
    records.sort_by_key(|record| record.priority);
    let providers = named(&records.iter().collect::<Vec<_>>());
    if records.is_empty() {
        return MxReport {
            state: "missing",
            message: format!("No MX record yet. Add {value} (priority 10) to start receiving."),
            records,
            providers,
            ..base
        };
    }
    if records.len() == 1 && records.first().is_some_and(|record| record.host.is_empty()) {
        return MxReport {
            state: "null_mx",
            message: format!(
                "{domain} publishes a null MX, which tells senders it accepts no mail. Replace it with {value}."
            ),
            records,
            providers,
            ..base
        };
    }
    let is_ours = |record: &MxRecord| record.host == value || moving == Some(record.host.as_str());
    let ours = records.iter().filter(|record| is_ours(record)).count();
    // On our own hostname, setup is complete with the one record it asks for; more of ours still take the mail.
    if ours == records.len() && own.is_some() && records.len() > 1 {
        return MxReport {
            state: "mixed",
            message: format!(
                "Keep one MX record, {value} (priority 10), and remove the other {}.",
                records.len() - 1
            ),
            records,
            providers,
            ..base
        };
    }
    if ours == records.len() {
        let message = match moving {
            _ if own.is_some() => format!("MX matches {value}."),
            Some(moving) if records.iter().all(|record| record.host == moving) => {
                format!("MX points to {moving}. Mail is being received.")
            }
            Some(moving) if records.iter().any(|record| record.host == moving) => format!(
                "MX points to Amazon SES in this region and to {moving}. Mail is being received."
            ),
            _ => "MX points to Amazon SES in this region. Mail is being received.".to_owned(),
        };
        return MxReport {
            state: "active",
            message,
            records,
            providers,
            ..base
        };
    }
    if ours > 0 {
        // Senders try the lowest preference first: another host at the same or a lower value takes part of the
        // mail; a higher one is a backup.
        let best = records
            .iter()
            .filter(|record| is_ours(record))
            .map(|record| record.priority)
            .min()
            .unwrap_or(0);
        let others: Vec<&MxRecord> = records.iter().filter(|record| !is_ours(record)).collect();
        let split = others
            .iter()
            .any(|record| record.priority <= best)
            .then_some(true);
        let message = mixed_message(&others, best);
        return MxReport {
            state: "mixed",
            split,
            message,
            records,
            providers,
            ..base
        };
    }
    if own.is_none() && records.iter().all(|record| is_ses_inbound(&record.host)) {
        return MxReport {
            state: "wrong_region",
            message: format!("MX points to Amazon SES in another region. Change it to {value}."),
            records,
            providers,
            ..base
        };
    }
    let split = records.len() > 1;
    let through = if split {
        format!(" through {} MX records", records.len())
    } else {
        String::new()
    };
    MxReport {
        state: "conflict",
        split: split.then_some(true),
        message: format!(
            "{} currently receives mail for {domain}{through}. Changing the MX record moves all of its mail to {PRODUCT}; use a subdomain to keep the existing mailboxes.",
            providers.join(", ")
        ),
        records,
        providers,
        ..base
    }
}

/// dns.ts checkMx under a budget its caller shares between lookups. Read-only.
async fn check_mx_until(
    endpoint: &str,
    domain: &str,
    region: &str,
    mx_host: Option<&str>,
    transition: Option<&str>,
    deadline: Instant,
) -> MxReport {
    let checked_at = clock::now_iso();
    let looked = resolve(endpoint, domain, "MX", deadline).await;
    classify(domain, region, mx_host, transition, looked, checked_at)
}

/// dns.ts checkMx with its own five seconds.
async fn check_mx(
    endpoint: &str,
    domain: &str,
    region: &str,
    mx_host: Option<&str>,
    transition: Option<&str>,
) -> MxReport {
    let deadline = Instant::now() + DNS_BUDGET;
    check_mx_until(endpoint, domain, region, mx_host, transition, deadline).await
}

/// dns.ts mxBlocksEnable.
fn mx_blocks_enable(report: &MxReport) -> bool {
    matches!(
        report.state,
        "conflict" | "mixed" | "wrong_region" | "null_mx" | "cname"
    )
}

// ---------- receiving hosts (api/src/domains/receiving/host.ts) ----------

/// host.ts ReceivingIssue: why receiving at a host needs the owner's attention. `json` is the whole issue as
/// TypeScript stores it.
#[derive(Clone, Debug)]
struct Issue {
    code: &'static str,
    message: String,
    json: Value,
}

impl Issue {
    fn new(
        code: &'static str,
        host: &str,
        blocking: bool,
        message: String,
        more: &[(&str, Option<&str>)],
    ) -> Self {
        let mut json = Map::new();
        json.insert("code".to_owned(), Value::String(code.to_owned()));
        json.insert("host".to_owned(), Value::String(host.to_owned()));
        json.insert("blocking".to_owned(), Value::Bool(blocking));
        json.insert("message".to_owned(), Value::String(message.clone()));
        for (name, value) in more {
            let value = value.map_or(Value::Null, |text| Value::String(text.to_owned()));
            json.insert((*name).to_owned(), value);
        }
        Self {
            code,
            message,
            json: Value::Object(json),
        }
    }

    fn text(&self) -> String {
        self.json.to_string()
    }
}

/// ` Use ${suggestion} for receiving instead.` when there is one.
fn instead(suggestion: Option<&str>) -> String {
    match suggestion {
        Some(suggestion) if !suggestion.is_empty() => {
            format!(" Use {suggestion} for receiving instead.")
        }
        _ => String::new(),
    }
}

/// host.ts baneRecordUse: the record the product itself publishes at the name, which a receiving MX may never
/// share. `mail_from` is the claim's custom MAIL FROM domain. A DKIM token's name ends in `._domainkey.<domain>`,
/// so the stored tokens add nothing to that test.
fn bane_record_use(host: &str, domain: &str, mail_from: Option<&str>) -> Option<&'static str> {
    let lowered = host.to_lowercase();
    let name = lowered.strip_suffix('.').unwrap_or(&lowered);
    if mail_from.is_some_and(|mail_from| mail_from.to_lowercase() == name) {
        return Some("custom MAIL FROM subdomain");
    }
    if PROOF_LABELS
        .iter()
        .any(|label| name == format!("_{label}.{domain}"))
    {
        return Some("ownership TXT record");
    }
    if name == format!("_dmarc.{domain}") {
        return Some("DMARC record");
    }
    if name.ends_with(&format!("._domainkey.{domain}")) {
        return Some("DKIM CNAME");
    }
    None
}

/// host.ts baneRecordIssue.
fn bane_record_issue(
    host: &str,
    domain: &str,
    mail_from: Option<&str>,
    region: &str,
    suggestion: Option<&str>,
) -> Option<Issue> {
    let held = bane_record_use(host, domain, mail_from)?;
    let why = if held == "custom MAIL FROM subdomain" {
        format!(
            "{host} is {domain}\u{2019}s custom MAIL FROM subdomain, so its MX must point to feedback-smtp.{region}.amazonses.com for bounces"
        )
    } else {
        format!("{host} holds {PRODUCT}\u{2019}s {held} for {domain}")
    };
    Some(Issue::new(
        "bane_record",
        host,
        true,
        format!(
            "{why}; it can\u{2019}t also receive mail.{}",
            instead(suggestion)
        ),
        &[("suggestion", suggestion)],
    ))
}

/// host.ts providerOf: the providers a report names besides the one its expected record is and our own.
fn provider_of(report: &MxReport) -> Option<String> {
    let expected = expected_provider(report);
    let names: Vec<&str> = report
        .providers
        .iter()
        .map(String::as_str)
        .filter(|name| *name != expected && *name != PRODUCT)
        .collect();
    (!names.is_empty())
        .then(|| names.join(", "))
        .filter(|joined| !joined.is_empty())
}

/// host.ts issueFor: what an observed MX state means for receiving at `host`; nothing when nothing needs attention.
fn issue_for(
    host: &str,
    report: &MxReport,
    suggestion: Option<&str>,
    established: bool,
) -> Option<Issue> {
    let other = instead(suggestion.filter(|suggestion| *suggestion != host));
    match report.state {
        "cname" => {
            let to = report
                .target
                .as_deref()
                .filter(|target| !target.is_empty())
                .map(|target| format!(" to {target}"))
                .unwrap_or_default();
            Some(Issue::new(
                "cname",
                host,
                true,
                format!(
                    "{host} is a CNAME{to}, so it can\u{2019}t also have an MX record (RFC 1034).{other}"
                ),
                &[
                    ("target", report.target.as_deref()),
                    ("suggestion", suggestion),
                ],
            ))
        }
        "conflict" => {
            let provider = provider_of(report);
            let through = if report.split == Some(true) {
                format!(" through {} MX records", report.records.len())
            } else {
                String::new()
            };
            Some(Issue::new(
                "foreign_mx",
                host,
                false,
                format!(
                    "{} receives mail for {host}{through}. Publishing {PRODUCT}\u{2019}s MX there moves that mail to {PRODUCT}; remove the other MX records only if that\u{2019}s what you want.{other}",
                    provider.as_deref().unwrap_or("Another mail server")
                ),
                &[
                    ("provider", provider.as_deref()),
                    ("suggestion", suggestion),
                ],
            ))
        }
        "mixed" => {
            let provider = provider_of(report);
            Some(Issue::new(
                "split",
                host,
                false,
                report.message.clone(),
                &[("provider", provider.as_deref()), ("suggestion", None)],
            ))
        }
        "wrong_region" => Some(Issue::new(
            "wrong_region",
            host,
            false,
            report.message.clone(),
            &[("suggestion", None)],
        )),
        "null_mx" => {
            let replace = if other.is_empty() {
                format!(" Replace it with {}.", report.expected.value)
            } else {
                other
            };
            Some(Issue::new(
                "null_mx",
                host,
                false,
                format!(
                    "{host} publishes a null MX, which tells senders it accepts no mail.{replace}"
                ),
                &[("suggestion", suggestion)],
            ))
        }
        "missing" if established => Some(Issue::new(
            "mx_missing",
            host,
            false,
            format!(
                "The MX record on {host} is gone, so mail to it isn\u{2019}t reaching {PRODUCT}. Publish it again: {}, priority {}.",
                report.expected.value, report.expected.priority
            ),
            &[("suggestion", None)],
        )),
        _ => None,
    }
}

/// host.ts wildcardIssue: a wildcard (`*.domain`) CNAME or MX answers for the host, which has no records of its own.
fn wildcard_issue(host: &str, domain: &str, wildcard: &MxReport) -> Issue {
    let cname = wildcard.state == "cname";
    let provider = if cname { None } else { provider_of(wildcard) };
    let what = if cname {
        format!(
            "a wildcard CNAME (*.{domain} to {})",
            wildcard.target.as_deref().unwrap_or("")
        )
    } else {
        let answers = provider.clone().unwrap_or_else(|| {
            wildcard
                .records
                .iter()
                .map(|record| record.host.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        });
        format!("a wildcard MX (*.{domain}, {answers})")
    };
    let moves = if cname {
        String::new()
    } else {
        format!(" and mail for it moves to {PRODUCT}")
    };
    Issue::new(
        "wildcard",
        host,
        false,
        format!(
            "{host} has no records of its own, but {what} answers for it. Publishing {PRODUCT}\u{2019}s MX on {host} gives it its own records, so the wildcard no longer applies to it{moves}."
        ),
        &[
            ("provider", provider.as_deref()),
            ("target", wildcard.target.as_deref()),
            ("suggestion", None),
        ],
    )
}

/// host.ts caughtByWildcard: the host's answer is the wildcard's, not its own.
fn caught_by_wildcard(report: &MxReport, wildcard: Option<&MxReport>) -> bool {
    let Some(wildcard) = wildcard else {
        return false;
    };
    if report.state == "cname" {
        return wildcard.state == "cname" && wildcard.target == report.target;
    }
    let hosts = |report: &MxReport| {
        let mut hosts: Vec<String> = report
            .records
            .iter()
            .map(|record| record.host.clone())
            .collect();
        hosts.sort();
        hosts
    };
    wildcard.state != "cname" && !report.records.is_empty() && hosts(report) == hosts(wildcard)
}

/// host.ts takenIssue. `owner` is whether this workspace routes the host, and through which of its domains.
fn taken_issue(host: &str, own: bool, name: Option<&str>, suggestion: Option<&str>) -> Issue {
    let whose = if own {
        format!("through {} in this workspace", name.unwrap_or(""))
    } else {
        format!("in another {PRODUCT} workspace")
    };
    Issue::new(
        "host_taken",
        host,
        true,
        format!(
            "{host} already receives mail {whose}.{}",
            instead(suggestion)
        ),
        &[("suggestion", suggestion)],
    )
}

/// host.ts claimedIssue.
fn claimed_issue(host: &str, claimed: &str, suggestion: Option<&str>) -> Issue {
    let whose = if claimed == host {
        host.to_owned()
    } else {
        format!("{claimed}, which contains {host},")
    };
    Issue::new(
        "claimed",
        host,
        true,
        format!(
            "{whose} is claimed by another {PRODUCT} workspace, so its mail can\u{2019}t be received here.{}",
            instead(suggestion)
        ),
        &[("suggestion", suggestion)],
    )
}

/// host.ts delegatedIssue.
fn delegated_issue(host: &str, suggestion: Option<&str>) -> Issue {
    Issue::new(
        "delegated",
        host,
        true,
        format!(
            "{host} is a delegated zone with its own name servers, so it\u{2019}s managed separately and its mail can\u{2019}t be received through this domain.{}",
            instead(suggestion)
        ),
        &[("suggestion", suggestion)],
    )
}

/// host.ts namesUnder: the names from `host` up to, but not including, the claim's own name.
fn names_under(host: &str, domain: &str) -> Vec<String> {
    let below = format!(".{domain}");
    let mut names = Vec::new();
    let mut name = host;
    while name != domain && name.ends_with(&below) {
        names.push(name.to_owned());
        match name.split_once('.') {
            Some((_, parent)) => name = parent,
            None => break,
        }
    }
    names
}

/// host.ts hostOwners' answer. `taken`: who already routes a host (whether it is this workspace, and through
/// which of its domains). `claimed`: the name another workspace claimed at or above a host.
struct Owners {
    taken: HashMap<String, (bool, Option<String>)>,
    claimed: HashMap<String, String>,
}

// ---------- hosted domains (api/src/domains/hosted.ts, api/src/core/states.ts) ----------

/// states.ts domainHosts: one receiving host of a hosted domain.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostedHost {
    id: String,
    host: String,
    own: bool,
    status: String,
}

/// hosted.ts HostedDomain, as `w1e_hosted_domain!` writes what the receiving writes read of it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Hosted {
    id: String,
    name: String,
    region: String,
    kind: Option<String>,
    legacy: Option<bool>,
    token: String,
    claim_scope: Option<String>,
    receiving_state: String,
    receiving_host: Option<String>,
    receiving_lost_since: Option<String>,
    mx_host: Option<String>,
    has_identity: bool,
    builtin: bool,
    mail_from: Option<String>,
    receiving_choice: Option<String>,
    setup_status: Option<String>,
    hosts: Vec<HostedHost>,
}

impl Hosted {
    /// Whether the claim receives on our own MX hostname rather than Amazon SES's.
    fn on_own_mx(&self) -> bool {
        self.mx_host.as_deref().is_some_and(|host| !host.is_empty())
    }
}

/// states.ts hostRoutes.
fn host_routes(status: &str) -> bool {
    matches!(status, "active" | "provisioning")
}

/// states.ts hostEnabled.
fn host_enabled(status: &str) -> bool {
    matches!(status, "provisioning" | "waiting_for_mx" | "active")
}

/// hosts.ts receivable: a connected AWS account is never received for, nor is a domain added for sending only.
fn receivable(row: &Hosted) -> Result<(), Failure> {
    let name = &row.name;
    if row.kind.as_deref() == Some("byo") && row.legacy == Some(false) {
        return Err(conflict(
            "RECEIVING_UNAVAILABLE",
            format!(
                "{name} sends through your own AWS account, which {PRODUCT} doesn\u{2019}t receive for: it never changes an account\u{2019}s receipt rules."
            ),
        ));
    }
    if row.claim_scope.as_deref() == Some("account")
        || (row.legacy == Some(false) && !row.on_own_mx())
    {
        return Err(conflict(
            "RECEIVING_UNAVAILABLE",
            format!(
                "{name} can\u{2019}t receive mail through {PRODUCT}: it was added for sending only."
            ),
        ));
    }
    Ok(())
}

/// host.ts establishedHost: the host the domain's own row routes or waits on a BYO rule for.
fn established_host(row: &Hosted) -> Option<&str> {
    match row.hosts.iter().find(|host| host.own) {
        Some(own) => host_routes(&own.status).then_some(own.host.as_str()),
        None => row.receiving_host.as_deref(),
    }
}

/// host.ts refusal: the product's own names first, then other claims and delegation; the reason a host can
/// never receive here, or nothing.
fn refusal(
    host: &str,
    row: &Hosted,
    owners: &Owners,
    delegated: bool,
    suggestion: Option<&str>,
) -> Option<Issue> {
    if let Some(issue) = bane_record_issue(
        host,
        &row.name,
        row.mail_from.as_deref(),
        &row.region,
        suggestion,
    ) {
        return Some(issue);
    }
    if let Some((own, name)) = owners.taken.get(host) {
        return Some(taken_issue(host, *own, name.as_deref(), suggestion));
    }
    if let Some(claimed) = owners.claimed.get(host) {
        return Some(claimed_issue(host, claimed, suggestion));
    }
    delegated.then(|| delegated_issue(host, suggestion))
}

/// One host as states.ts claimProjection reads it.
struct Projected {
    host: String,
    status: String,
    lost_since: Option<String>,
}

/// The claim's receiving fields.
#[derive(Debug, PartialEq)]
struct Receiving {
    state: &'static str,
    host: Option<String>,
    lost_since: Option<String>,
}

/// states.ts claimProjection: the claim's receiving fields after hosts were added outside a check. Eligibility
/// doesn't change: a claim that may not receive stays off, and an ownership grace holds until the next check.
fn claim_projection(claim: &Hosted, hosts: &[Projected]) -> Receiving {
    if claim.receiving_state == "off" {
        return Receiving {
            state: "off",
            host: None,
            lost_since: None,
        };
    }
    // states.ts hostGraceStart: the primary host keeps its MX grace on the claim, every other host on its row.
    let graced: Vec<(&Projected, Option<&str>)> = hosts
        .iter()
        .map(|host| {
            let grace = if host.status != "active" {
                None
            } else if claim.receiving_host.as_deref() == Some(host.host.as_str()) {
                if claim.receiving_state == "lost" {
                    claim.receiving_lost_since.as_deref()
                } else {
                    None
                }
            } else {
                host.lost_since.as_deref()
            };
            (host, grace.filter(|since| !since.is_empty()))
        })
        .collect();
    // states.ts projectedHost.
    let primary = graced
        .iter()
        .find(|(host, grace)| host.status == "active" && grace.is_none())
        .or_else(|| graced.iter().find(|(host, _)| host.status == "active"))
        .or_else(|| {
            graced
                .iter()
                .find(|(host, _)| host.status == "provisioning")
        });
    let next = match primary {
        Some((host, grace)) if host.status == "active" => Receiving {
            state: if grace.is_some() { "lost" } else { "active" },
            host: Some(host.host.clone()),
            lost_since: grace.map(str::to_owned),
        },
        other => Receiving {
            state: "pending",
            host: other.map(|(host, _)| host.host.clone()),
            lost_since: None,
        },
    };
    if claim.receiving_state == "lost" && next.state == "active" {
        return Receiving {
            state: "lost",
            lost_since: claim.receiving_lost_since.clone(),
            ..next
        };
    }
    next
}

/// What hosted.ts claimMxHosts reads of a claim, for transitionMxHost.
struct ClaimMx {
    mx_host: Option<String>,
    region: String,
    claim_scope: Option<String>,
    builtin: bool,
    connected: bool,
    kind: Option<String>,
    legacy: Option<bool>,
}

/// hosted.ts transitionMxHost: the own MX hostname (`receiving_mx`) a domain on Amazon SES may move its receiving
/// MX to. Only a shared-pool claim that receives through SES in our mail server's region (`inbound_region`).
fn transition_mx_host(
    receiving_mx: Option<&str>,
    inbound_region: Option<&str>,
    claim: &ClaimMx,
) -> Option<String> {
    let receiving_mx = receiving_mx.filter(|host| !host.is_empty())?;
    let stays = claim
        .mx_host
        .as_deref()
        .is_some_and(|host| !host.is_empty())
        || !claim.connected
        || inbound_region != Some(claim.region.as_str())
        || claim.kind.as_deref() != Some("shared")
        || claim.legacy == Some(false)
        || claim.claim_scope.as_deref() == Some("account")
        || claim.builtin;
    (!stays).then(|| receiving_mx.to_owned())
}

/// hosts.ts hostName: the full host for a name given as a label (acme), a host below the domain
/// (acme.example.com) or the domain itself (also `@`).
fn host_name(name: &str, domain: &str, field: &'static str) -> Result<String, Failure> {
    let lowered = js_trim(name).to_lowercase();
    let value = lowered.strip_suffix('.').unwrap_or(&lowered);
    let host = if value == "@" {
        domain.to_owned()
    } else if value == domain || value.ends_with(&format!(".{domain}")) {
        value.to_owned()
    } else {
        format!("{value}.{domain}")
    };
    let labels = match host
        .strip_suffix(domain)
        .and_then(|above| above.strip_suffix('.'))
    {
        Some(above) => above.split('.').all(is_label),
        None => host == domain,
    };
    if js_len(&host) > 253 || !labels {
        return Err(fielded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "RECEIVING_HOST_INVALID",
            format!("Use {domain} or one of its subdomains, such as acme or acme.{domain}."),
            field,
        ));
    }
    Ok(host)
}

/// `new URL(origin).hostname` for an origin written as scheme, host and an optional port.
fn origin_host(origin: &str) -> &str {
    let rest = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.starts_with('[') {
        authority.split_inclusive(']').next().unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or(authority)
    }
}

/// api/src/domains/claims.ts platformHosts: PUBLIC_URL's host, then the hosts the installation served before.
fn platform_hosts(settings: &Owned) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    let current = settings.public_url.as_deref().map(origin_host);
    let previous = settings.previous_public_hosts.iter().map(String::as_str);
    for host in current.into_iter().chain(previous) {
        let host = host.strip_suffix('.').unwrap_or(host).to_lowercase();
        if !host.is_empty() && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

/// claims.ts platformLabel: `^(?:dev|e2e(?:-[a-z0-9-]+)?|in|domainconnect|imap|smtp|tracker)$`.
fn platform_label(label: &str) -> bool {
    matches!(
        label,
        "dev" | "e2e" | "in" | "domainconnect" | "imap" | "smtp" | "tracker"
    ) || label.strip_prefix("e2e-").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

/// claims.ts reservedPlatformName: an operator host under one of the installation's own domains, with
/// everything below it.
fn reserved_under(name: &str, hosts: &[String]) -> bool {
    hosts.iter().any(|host| {
        name.strip_suffix(host.as_str())
            .and_then(|above| above.strip_suffix('.'))
            .and_then(|above| above.rsplit('.').next())
            .is_some_and(platform_label)
    })
}

// ---------- shared pieces ----------

/// Runs `$work` in one write transaction: committed when it succeeds, rolled back when it refuses. The
/// connection returns to the pool only after a clean commit or rollback.
macro_rules! within_tx {
    ($db:expr, |$tx:ident| $work:expr) => {{
        let (mut conn, deadline) = begin_tx($db).await?;
        let mut $tx = conn.transaction(deadline).await?;
        let ran: Result<_, Failure> = $work.await;
        match ran {
            Ok(done) => {
                $tx.commit().await?;
                conn.recycle();
                Ok(done)
            }
            Err(failure) => {
                if $tx.rollback().await {
                    conn.recycle();
                }
                Err(failure)
            }
        }
    }};
}

/// What every operation here works with.
struct Cx<'a> {
    db: &'a Database,
    settings: &'a Owned,
    key: &'a AuthenticatedKey,
    audit: &'a AuditMeta,
    /// api/src/core/idempotency.ts attemptedWrites: whether the handler reached a call that may have written
    /// (raw SQL or a transaction), after which a failed create keeps an unknown outcome under its key.
    wrote: AtomicBool,
}

impl Cx<'_> {
    fn workspace(&self) -> &str {
        &self.key.row.workspace_id
    }

    fn hosted(&self) -> bool {
        self.settings.multi_tenant
    }

    /// The DNS-over-HTTPS resolver. The route is answered here only when one is configured.
    fn doh(&self) -> Result<&str, Failure> {
        self.settings
            .doh_url
            .as_deref()
            .ok_or_else(Failure::internal)
    }
}

/// `hostAdmin` (and `admin`) for a workspace API key: `mailboxAuth`'s administrator. `lasting` only refuses
/// agent tokens.
fn host_admin(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_mailbox_admin(
        &key.row,
        &key.id,
        DOMAINS_AREA,
        &RECEIVING_RULES_WRITE,
        &RECEIVING_RULES_WRITE_WORKSPACE,
    )
}

fn conflict(code: &'static str, message: impl Into<String>) -> Failure {
    Failure::new(StatusCode::CONFLICT, code, message)
}

fn fielded(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: &'static str,
) -> Failure {
    let mut failure = Failure::new(status, code, message);
    failure.field = Some(field);
    failure
}

/// An ApiError TypeScript marks retryable without a Retry-After of its own.
fn retryable(status: StatusCode, code: &'static str, message: &str) -> Failure {
    let mut failure = Failure::known(status, code, message);
    failure.retryable = true;
    failure
}

/// hosted.ts dnsUnavailable.
fn dns_unavailable() -> Failure {
    retryable(
        StatusCode::SERVICE_UNAVAILABLE,
        "DOMAIN_DNS_UNAVAILABLE",
        "DNS did not return a definitive answer. Verification will retry.",
    )
}

/// The claim moved on while DNS was read: the write is fenced on its token.
fn changed(message: &str) -> Failure {
    let mut failure = conflict("DOMAIN_CHANGED", message);
    failure.retryable = true;
    failure
}

/// A row this request had read is gone when it is read again: the caller retries, as after any conflicting
/// change (core/errors.ts DATABASE_CONFLICT).
fn raced() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
    .retry("1")
}

fn host_limit(field: &'static str) -> Failure {
    fielded(
        StatusCode::CONFLICT,
        "RECEIVING_HOST_LIMIT",
        format!("A domain receives on at most {MAX_HOSTS} hosts. Remove one first."),
        field,
    )
}

/// hosts.ts taken: `mailbox_domains_routing_host` refused the host.
fn taken(host: &str, name: &str, field: &'static str) -> Failure {
    fielded(
        StatusCode::CONFLICT,
        "RECEIVING_HOST_TAKEN",
        format!(
            "{host} already receives mail for another domain, so it can\u{2019}t also receive for {name}."
        ),
        field,
    )
}

fn not_enabled(message: String) -> Failure {
    conflict("MAILBOX_DOMAIN_NOT_ENABLED", message)
}

fn put<T: Serialize + ?Sized>(object: &mut Object, name: &str, value: &T) -> Result<(), Failure> {
    object.member(name, value).ok_or_else(Failure::internal)
}

/// A column that holds one JSON object, or nothing when its row was not found.
fn found<T: DeserializeOwned>(row: &Row, name: &str) -> Result<Option<T>, Failure> {
    column::<Option<Value>>(row, name)?
        .map(|value| serde_json::from_value(value).map_err(|_| Failure::internal()))
        .transpose()
}

/// A stored JSON value as TypeScript answers with it after its driver parsed the column; null for none.
fn stored(text: Option<&str>) -> Result<String, Failure> {
    match text {
        Some(text) => js_json(text).ok_or_else(Failure::internal),
        None => Ok("null".to_owned()),
    }
}

/// `operationDomain`: one of the workspace's domains.
struct Domain {
    id: String,
    name: String,
    region: String,
}

async fn operation_domain(cx: &Cx<'_>, id: &str) -> Result<Domain, Failure> {
    let workspace = cx.workspace();
    let rows = cx.db.query(&OPERATION_DOMAIN, &[&workspace, &id]).await?;
    match rows.first() {
        Some(row) => Ok(Domain {
            id: id.to_owned(),
            name: column(row, "name")?,
            region: column(row, "region")?,
        }),
        None => Err(not_found("Domain")),
    }
}

/// `domainViews` for one domain, as `RawDomain` reads it.
async fn domain_item(cx: &Cx<'_>, id: &str) -> Result<Value, Failure> {
    let workspace = cx.workspace();
    let hosted = cx.hosted();
    let regional = cx.settings.regional_sending == Some(true);
    let inbound = cx.settings.mx_inbound_region.as_deref();
    let rows = cx
        .db
        .query(
            &DOMAIN_VIEW,
            &[&workspace, &id, &hosted, &regional, &inbound],
        )
        .await?;
    let item = match rows.first() {
        Some(row) => column::<Option<Value>>(row, "item")?,
        None => None,
    };
    item.ok_or_else(raced)
}

async fn domain_body(cx: &Cx<'_>, id: &str) -> Result<String, Failure> {
    let item = domain_item(cx, id).await?;
    let raw: RawDomain = serde_json::from_value(item).map_err(|_| Failure::internal())?;
    domain_view(&raw)
}

/// `hostedDomain(db, wid, domainId)`: the domain's claim on a ready connection.
async fn hosted_domain(cx: &Cx<'_>, id: &str) -> Result<Option<Hosted>, Failure> {
    // Raw SQL in TypeScript, which its create middleware counts as a write attempt.
    cx.wrote.store(true, Ordering::Relaxed);
    let workspace = cx.workspace();
    let rows = cx.db.query(&HOSTED_DOMAIN, &[&workspace, &id]).await?;
    match rows.first() {
        Some(row) => found(row, "item"),
        None => Ok(None),
    }
}

/// `hostedDomain(db, wid, domainId, true)`: the claim, locked first, as every receiving write takes it.
async fn locked_hosted(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
) -> Result<Option<Hosted>, Failure> {
    let rows = tx
        .query(&HOSTED_DOMAIN_LOCK, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    match rows.first() {
        Some(row) => found(row, "item"),
        None => Ok(None),
    }
}

/// hosted.ts claimMxHosts: the claim's own MX hostname and the one it may move to.
async fn claim_mx_hosts(
    cx: &Cx<'_>,
    id: &str,
) -> Result<(Option<String>, Option<String>), Failure> {
    if !cx.hosted() {
        return Ok((None, None));
    }
    let workspace = cx.workspace();
    let rows = cx.db.query(&CLAIM_MX, &[&workspace, &id]).await?;
    let Some(row) = rows.first() else {
        return Ok((None, None));
    };
    let claim = ClaimMx {
        mx_host: column(row, "mx_host")?,
        region: column(row, "region")?,
        claim_scope: column(row, "claim_scope")?,
        builtin: column::<Option<bool>>(row, "builtin")?.unwrap_or(false),
        connected: column(row, "connected")?,
        kind: column(row, "kind")?,
        legacy: column(row, "legacy")?,
    };
    let transition = transition_mx_host(
        cx.settings.receiving_mx_host.as_deref(),
        cx.settings.mx_inbound_region.as_deref(),
        &claim,
    );
    Ok((claim.mx_host, transition))
}

/// hosted.ts receivingRegion, under the claim's lock: a new host of a domain on our own MX hostname receives in
/// that hostname's region, and never while a retained host of the domain receives elsewhere.
async fn receiving_region(
    tx: &mut WriteTx<'_>,
    cx: &Cx<'_>,
    current: &Hosted,
) -> Result<String, Failure> {
    if !current.on_own_mx() {
        return Ok(current.region.clone());
    }
    let Some(region) = cx.settings.mx_inbound_region.as_deref() else {
        return Err(retryable(
            StatusCode::SERVICE_UNAVAILABLE,
            "MX_REGION_UNAVAILABLE",
            "The own MX receiving region is not configured.",
        ));
    };
    let workspace = cx.workspace();
    let elsewhere = tx
        .query(
            &RECEIVING_ELSEWHERE,
            &[&workspace, &current.id, &current.name, &region],
        )
        .await
        .map_err(map_db_error)?;
    if !elsewhere.is_empty() {
        return Err(retryable(
            StatusCode::SERVICE_UNAVAILABLE,
            "MX_REGION_TRANSITION",
            "Retained receiving hosts must stay in their original ingress region.",
        ));
    }
    Ok(region.to_owned())
}

/// `queueReconcile`: one reconcile per region unless one is already waiting.
async fn queue_reconcile(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    region: &str,
) -> Result<(), Failure> {
    let job = row_id("job");
    tx.query(&RECONCILE_QUEUE, &[&workspace, &region, &job])
        .await
        .map_err(map_db_error)?;
    Ok(())
}

/// The catch-all of a host just written, as the API spells it.
async fn host_catch_all(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    host_id: &str,
) -> Result<String, Failure> {
    let rows = tx
        .query(&HOST_CATCH_ALL, &[&workspace, &host_id])
        .await
        .map_err(map_db_error)?;
    column(rows.first().ok_or_else(Failure::internal)?, "catch_all")
}

/// hosts.ts views for one host: hosted, with what hostView reads of the domain's claim.
async fn host_body(cx: &Cx<'_>, domain_id: &str, host_id: &str) -> Result<String, Failure> {
    let workspace = cx.workspace();
    let hosted = cx.hosted();
    let rows = cx
        .db
        .query(&HOST_VIEW, &[&workspace, &host_id, &domain_id, &hosted])
        .await?;
    let Some(row) = rows.first() else {
        return Err(raced());
    };
    let raw: RawHost = found(row, "item")?.ok_or_else(Failure::internal)?;
    let claim: Option<RawClaim> = found(row, "claim")?;
    host_view(&raw, claim.as_ref())
}

// ---------- DNS under one budget (host.ts dnsBudget) ----------

/// One host as a check reads it: its MX report and whether it is a delegated zone.
#[derive(Clone)]
struct Probe {
    mx: MxReport,
    delegated: bool,
}

/// One host's lookups: MX (or the CNAME in its way) and, below the claim's own name, NS. Nothing when either
/// had no definitive answer.
async fn probe_host(
    endpoint: String,
    host: String,
    zone_apex: bool,
    region: String,
    mx_host: Option<String>,
    deadline: Instant,
) -> Option<Probe> {
    let report = check_mx_until(
        &endpoint,
        &host,
        &region,
        mx_host.as_deref(),
        None,
        deadline,
    );
    let delegation = async {
        if zone_apex {
            Some(false)
        } else {
            delegated_zone(&endpoint, &host, deadline).await
        }
    };
    let (mx, delegated) = tokio::join!(report, delegation);
    if mx.state == "error" {
        return None;
    }
    Some(Probe {
        mx,
        delegated: delegated?,
    })
}

/// host.ts dnsBudget: every DNS lookup of one inspection shares one time budget, lookups for several hosts run
/// at once, and each host is looked up once. Lookups nobody waits for any more end with it.
struct Dns {
    endpoint: String,
    domain: String,
    region: String,
    mx_host: Option<String>,
    deadline: Instant,
    pending: HashMap<String, JoinHandle<Option<Probe>>>,
    seen: HashMap<String, Option<Probe>>,
}

impl Dns {
    fn open(endpoint: &str, row: &Hosted) -> Self {
        Self {
            endpoint: endpoint.to_owned(),
            domain: row.name.clone(),
            region: row.region.clone(),
            mx_host: row.mx_host.clone(),
            deadline: Instant::now() + DNS_BUDGET,
            pending: HashMap::new(),
            seen: HashMap::new(),
        }
    }

    /// Starts the host's lookups unless they already ran or are running.
    fn start(&mut self, host: &str) {
        if self.seen.contains_key(host) || self.pending.contains_key(host) {
            return;
        }
        let zone_apex = host == self.domain || host.starts_with("*.");
        let lookups = tokio::spawn(probe_host(
            self.endpoint.clone(),
            host.to_owned(),
            zone_apex,
            self.region.clone(),
            self.mx_host.clone(),
            self.deadline,
        ));
        self.pending.insert(host.to_owned(), lookups);
    }

    /// The host's answer; `503 DOMAIN_DNS_UNAVAILABLE` when DNS gave none.
    async fn probe(&mut self, host: &str) -> Result<Probe, Failure> {
        self.start(host);
        if let Some(lookups) = self.pending.get_mut(host) {
            let answered = lookups.await.ok().flatten();
            self.pending.remove(host);
            self.seen.insert(host.to_owned(), answered);
        }
        self.seen
            .get(host)
            .cloned()
            .flatten()
            .ok_or_else(dns_unavailable)
    }
}

impl Drop for Dns {
    fn drop(&mut self) {
        for lookups in self.pending.values() {
            lookups.abort();
        }
    }
}

/// host.ts hostOwners: who else holds each host. Routing hosts are unique across workspaces
/// (`mailbox_domains_routing_host`), so both reads look beyond this one; only whether a holder is this
/// workspace, and then through which of its domains, comes back.
async fn host_owners(cx: &Cx<'_>, hosts: &[String], domain: &str) -> Result<Owners, Failure> {
    let workspace = cx.workspace();
    let list = serde_json::to_string(hosts).map_err(|_| Failure::internal())?;
    let mut names: Vec<String> = Vec::new();
    for host in hosts {
        for name in names_under(host, domain) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    let routed = cx
        .db
        .query(&HOSTS_ROUTED, &[&workspace, &domain, &list])
        .await?;
    let mut taken = HashMap::new();
    for row in &routed {
        let Some(host) = column::<Option<String>>(row, "host")? else {
            continue;
        };
        let own = column::<Option<bool>>(row, "own")?.unwrap_or(false);
        taken.insert(host, (own, column::<Option<String>>(row, "name")?));
    }
    let mut held: Vec<String> = Vec::new();
    if !names.is_empty() {
        let listed = serde_json::to_string(&names).map_err(|_| Failure::internal())?;
        let rows = cx.db.query(&NAMES_CLAIMED, &[&workspace, &listed]).await?;
        for row in &rows {
            held.push(column(row, "name")?);
        }
    }
    let mut claimed = HashMap::new();
    for host in hosts {
        let above = names_under(host, domain)
            .into_iter()
            .find(|name| held.contains(name));
        if let Some(name) = above {
            claimed.insert(host.clone(), name);
        }
    }
    Ok(Owners { taken, claimed })
}

/// host.ts freeReceivingHost: the first candidate with no MX, no CNAME, no delegation and no other use.
async fn free_host(
    cx: &Cx<'_>,
    row: &Hosted,
    except: &str,
    dns: &mut Dns,
) -> Result<Option<String>, Failure> {
    let domain = row.name.as_str();
    let mail_from = row.mail_from.as_deref();
    let candidates: Vec<String> = CANDIDATE_LABELS
        .iter()
        .map(|label| format!("{label}.{domain}"))
        .filter(|host| {
            host != except
                && bane_record_use(host, domain, mail_from).is_none()
                && !row
                    .hosts
                    .iter()
                    .any(|other| !other.own && other.host == *host && other.status != "disabled")
        })
        .collect();
    for host in &candidates {
        dns.start(host);
    }
    let owners = host_owners(cx, &candidates, domain).await?;
    for host in candidates {
        if owners.taken.contains_key(&host) || owners.claimed.contains_key(&host) {
            continue;
        }
        let probe = dns.probe(&host).await?;
        if probe.mx.state == "missing" && !probe.delegated {
            return Ok(Some(host));
        }
    }
    Ok(None)
}

/// host.ts inspectReceivingHost: the checks for a host the owner names. The product's own names, another claim
/// or a name another workspace claimed, delegation, then public DNS; a synthesized wildcard answer is not the
/// host's own record, so it only flags. TypeScript builds this budget without the transition hostname.
async fn inspect_host(
    cx: &Cx<'_>,
    row: &Hosted,
    host: &str,
) -> Result<(MxReport, Option<Issue>), Failure> {
    let domain = row.name.as_str();
    let mut dns = Dns::open(cx.doh()?, row);
    let wildcard = format!("*.{domain}");
    if host != domain {
        dns.start(&wildcard);
    }
    dns.start(host);
    let owners = host_owners(cx, &[host.to_owned()], domain).await?;
    let Probe { mx, delegated } = dns.probe(host).await?;
    if refusal(host, row, &owners, delegated, None).is_some() {
        let suggestion = free_host(cx, row, host, &mut dns).await?;
        let issue = refusal(host, row, &owners, delegated, suggestion.as_deref());
        return Ok((mx, issue));
    }
    if matches!(mx.state, "missing" | "active") {
        return Ok((mx, None));
    }
    let answered = matches!(mx.state, "cname" | "conflict");
    if host != domain && answered {
        let any = dns.probe(&wildcard).await?.mx;
        if caught_by_wildcard(&mx, (any.state != "missing").then_some(&any)) {
            let issue = wildcard_issue(host, domain, &any);
            return Ok((mx, Some(issue)));
        }
    }
    let suggestion = if answered {
        free_host(cx, row, host, &mut dns).await?
    } else {
        None
    };
    let issue = issue_for(host, &mx, suggestion.as_deref(), false);
    Ok((mx, issue))
}

// ---------- hosts.ts addHost ----------

/// What adding a host answers: the host's row, and whether this request added it.
struct Saved {
    id: String,
    created: bool,
}

struct HostAdd {
    host: String,
    mx: MxReport,
    issue: Option<Issue>,
}

/// hosts.ts HostPlan: the host already there, or what its write records.
enum Plan {
    Existing(String),
    Add(Box<HostAdd>),
}

/// What a DNS issue refuses: a host that can never receive here, or one whose mail another provider receives
/// until the caller confirms.
fn refuse_issue(
    host: &str,
    issue: Option<&Issue>,
    confirm: bool,
    field: &'static str,
) -> Result<(), Failure> {
    let Some(issue) = issue else {
        return Ok(());
    };
    let code = match issue.code {
        "cname" => "RECEIVING_HOST_CNAME",
        "bane_record" => "RECEIVING_HOST_RESERVED",
        "host_taken" => "RECEIVING_HOST_TAKEN",
        "claimed" => "RECEIVING_HOST_CLAIMED",
        "delegated" => "RECEIVING_HOST_DELEGATED",
        "foreign_mx" | "split" | "wrong_region" | "null_mx" if !confirm => {
            return Err(fielded(
                StatusCode::CONFLICT,
                "RECEIVING_HOST_IN_USE",
                format!("Move mail for {host}? {}{CONFIRM_HINT}", issue.message),
                field,
            ));
        }
        _ => return Ok(()),
    };
    Err(fielded(
        StatusCode::CONFLICT,
        code,
        issue.message.clone(),
        field,
    ))
}

/// hosts.ts planHost: addHosted's checks and its DNS read, before anything is written.
async fn plan_host(
    cx: &Cx<'_>,
    row: &Hosted,
    input: &HostInput,
    field: &'static str,
) -> Result<Plan, Failure> {
    let host = host_name(&input.name, &row.name, field)?;
    if reserved_under(&host, &platform_hosts(cx.settings)) {
        return Err(fielded(
            StatusCode::CONFLICT,
            "RECEIVING_HOST_RESERVED",
            format!(
                "{host} is one of {PRODUCT}\u{2019}s own hosts, so it can\u{2019}t receive mail for {}.",
                row.name
            ),
            field,
        ));
    }
    let existing = row
        .hosts
        .iter()
        .find(|known| known.host == host && !removed(&known.status));
    if let Some(existing) = existing {
        return Ok(Plan::Existing(existing.id.clone()));
    }
    receivable(row)?;
    let receiving = row
        .hosts
        .iter()
        .filter(|known| !removed(&known.status))
        .count();
    if receiving >= MAX_HOSTS {
        return Err(host_limit(field));
    }
    let (mx, issue) = inspect_host(cx, row, &host).await?;
    refuse_issue(&host, issue.as_ref(), input.confirm, field)?;
    Ok(Plan::Add(Box::new(HostAdd { host, mx, issue })))
}

/// One of hosts.ts hostRows' rows, locked.
struct LockedHost {
    id: String,
    parent_id: Option<String>,
    host: String,
    status: String,
    lost_since: Option<String>,
    region: String,
}

/// hosts.ts writeHost: addHosted's write. The claim first, then its hosts: the order every receiving write
/// takes. DNS was read before; the write is fenced on the claim's token.
#[allow(clippy::too_many_arguments)]
async fn write_host(
    tx: &mut WriteTx<'_>,
    cx: &Cx<'_>,
    row: &Hosted,
    input: &HostInput,
    host: &str,
    mx: &MxReport,
    issue: Option<&Issue>,
    field: &'static str,
) -> Result<Saved, Failure> {
    let workspace = cx.workspace();
    let refused = |err: DbError| {
        if err.is_unique(Some("mailbox_domains_routing_host")) {
            taken(host, &row.name, field)
        } else {
            map_db_error(err)
        }
    };
    let current = locked_hosted(tx, workspace, &row.id).await?;
    let Some(current) = current.filter(|current| current.token == row.token) else {
        return Err(changed(CHANGED_WHILE_CHECKED));
    };
    receivable(&current)?;
    let rows = tx
        .query(&HOST_ROWS_LOCK, &[&workspace, &row.id])
        .await
        .map_err(map_db_error)?;
    let mut hosts: Vec<LockedHost> = Vec::with_capacity(rows.len());
    for found in &rows {
        hosts.push(LockedHost {
            id: column(found, "id")?,
            parent_id: column(found, "parent_id")?,
            host: column(found, "host")?,
            status: column(found, "status")?,
            lost_since: column(found, "lost_since")?,
            region: column(found, "region")?,
        });
    }
    let own = hosts.iter().find(|known| known.parent_id.is_none());
    let same = hosts.iter().find(|known| known.host == host);
    if let Some(same) = same
        && !removed(&same.status)
    {
        return Ok(Saved {
            id: same.id.clone(),
            created: false,
        });
    }
    let receiving = hosts.iter().filter(|known| !removed(&known.status)).count();
    if receiving >= MAX_HOSTS {
        return Err(host_limit(field));
    }
    let region = receiving_region(tx, cx, &current).await?;
    let now = clock::now_iso();
    let report = mx.json()?;
    let noted = issue.map(Issue::text);
    let catch_all = input.catch_all.map(CatchAll::stored);
    let metadata = input.metadata.as_deref();
    // The domain's own row: created by its first host, or an automatic suggestion nothing uses yet, which the
    // added host replaces.
    let takes_own = match own {
        None => true,
        Some(own) => {
            !input.beside
                && established_host(&current).is_none_or(str::is_empty)
                && !removed(&own.status)
                && current
                    .receiving_choice
                    .as_deref()
                    .is_none_or(str::is_empty)
                && tx
                    .query(&HOST_HAS_ADDRESS, &[&workspace, &own.id])
                    .await
                    .map_err(map_db_error)?
                    .is_empty()
        }
    };
    let saved: String = if let Some(same) = same {
        // A removed host comes back with its addresses. The domain's own row then stays where the owner put it.
        if same.parent_id.is_none() {
            tx.query(
                &CLAIM_CHOICE,
                &[&workspace, &current.name, &current.token, &host],
            )
            .await
            .map_err(map_db_error)?;
        }
        tx.query(
            &HOST_RESTORE,
            &[
                &workspace,
                &same.id,
                &row.id,
                &report,
                &mx.checked_at,
                &noted,
                &now,
                &catch_all,
                &metadata,
            ],
        )
        .await
        .map_err(refused)?;
        same.id.clone()
    } else if takes_own {
        // The choice keeps the suggestion from moving the row again.
        tx.query(
            &CLAIM_CHOICE,
            &[&workspace, &current.name, &current.token, &host],
        )
        .await
        .map_err(map_db_error)?;
        match own {
            Some(own) => {
                tx.query(&OWN_REPLACED, &[&workspace, &own.id, &host, &current.id])
                    .await
                    .map_err(map_db_error)?;
                tx.query(
                    &HOST_MOVE_OWN,
                    &[
                        &workspace,
                        &own.id,
                        &host,
                        &report,
                        &mx.checked_at,
                        &noted,
                        &now,
                        &catch_all,
                        &metadata,
                    ],
                )
                .await
                .map_err(refused)?;
                own.id.clone()
            }
            None => {
                // A domain added again takes back its old row (and that row's addresses) by name.
                let id = new_id("mdom");
                let first_catch_all = if input.catch_all == Some(CatchAll::CreateAddress) {
                    "create_mailbox"
                } else {
                    "store"
                };
                let first_metadata = metadata.unwrap_or("{}");
                let created = tx
                    .query(
                        &OWN_UPSERT,
                        &[
                            &workspace,
                            &id,
                            &row.id,
                            &current.name,
                            &region,
                            &host,
                            &report,
                            &mx.checked_at,
                            &noted,
                            &first_catch_all,
                            &first_metadata,
                        ],
                    )
                    .await
                    .map_err(refused)?;
                column(created.first().ok_or_else(Failure::internal)?, "id")?
            }
        }
    } else {
        // Another host beside the domain's own row, named by its ID: a domain's name stays free for that
        // domain's own row.
        let own = own.ok_or_else(Failure::internal)?;
        let id = new_id("mdom");
        let beside_catch_all = catch_all.unwrap_or("store");
        tx.query(
            &HOST_INSERT_BESIDE,
            &[
                &workspace,
                &id,
                &row.id,
                &own.id,
                &own.region,
                &host,
                &beside_catch_all,
                &report,
                &mx.checked_at,
                &noted,
                &now,
                &metadata,
            ],
        )
        .await
        .map_err(refused)?;
        id
    };
    // hosts.ts saveProjection: the claim mirrors its hosts, the saved one as it now is.
    let waiting = || Projected {
        host: host.to_owned(),
        status: "waiting_for_mx".to_owned(),
        lost_since: None,
    };
    let mut projected: Vec<Projected> = hosts
        .iter()
        .map(|known| {
            if known.id == saved {
                waiting()
            } else {
                Projected {
                    host: known.host.clone(),
                    status: known.status.clone(),
                    lost_since: known.lost_since.clone(),
                }
            }
        })
        .collect();
    if !hosts.iter().any(|known| known.id == saved) {
        projected.push(waiting());
    }
    let next = claim_projection(&current, &projected);
    tx.query(
        &SAVE_PROJECTION,
        &[
            &workspace,
            &current.name,
            &current.token,
            &next.state,
            &next.host,
            &next.lost_since,
        ],
    )
    .await
    .map_err(map_db_error)?;
    // Check it now rather than at the next hourly check: it routes as soon as its MX answers.
    if !current.on_own_mx() {
        tx.query(&RECHECK, &[&workspace, &row.id, &current.token])
            .await
            .map_err(map_db_error)?;
    }
    tx.query(&FOLLOW_MX, &[&workspace, &row.id, &current.token])
        .await
        .map_err(map_db_error)?;
    let saved_catch_all = host_catch_all(tx, workspace, &saved).await?;
    let summary = json!({
        "after": {
            "domainId": row.id,
            "name": host,
            "catchAll": saved_catch_all,
            "confirm": input.confirm,
            "restored": same.is_some(),
        },
    });
    record_audit(
        tx,
        workspace,
        &cx.key.id,
        cx.audit,
        "inbound_host.create",
        Some("inbound_host"),
        Some(&saved),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    Ok(Saved {
        id: saved,
        created: true,
    })
}

/// hosts.ts addHosted: adds the host after the same DNS checks as choosing one. Never moves or stops another
/// host. No transaction is open while DNS is read.
async fn add_hosted(
    cx: &Cx<'_>,
    row: &Hosted,
    input: &HostInput,
    field: &'static str,
) -> Result<Saved, Failure> {
    match plan_host(cx, row, input, field).await? {
        Plan::Existing(id) => Ok(Saved { id, created: false }),
        Plan::Add(add) => {
            let HostAdd { host, mx, issue } = *add;
            let saved: Result<Saved, Failure> = within_tx!(cx.db, |tx| write_host(
                &mut tx,
                cx,
                row,
                input,
                &host,
                &mx,
                issue.as_ref(),
                field
            ));
            saved
        }
    }
}

/// hosts.ts addSelfHosted's write: one lock per domain row keeps accept_subdomains consistent with its hosts.
#[allow(clippy::too_many_arguments)]
async fn write_self_hosted(
    tx: &mut WriteTx<'_>,
    cx: &Cx<'_>,
    domain: &Domain,
    own: &LockedHost,
    own_domain: &str,
    input: &HostInput,
    host: &str,
    mx: &MxReport,
) -> Result<Saved, Failure> {
    let workspace = cx.workspace();
    let fresh = tx
        .query(&OWN_FRESH_LOCK, &[&workspace, &own.id, &domain.id])
        .await
        .map_err(map_db_error)?;
    let accepts = match fresh.first() {
        Some(row) if host_enabled(&column::<String>(row, "status")?) => {
            column::<Option<bool>>(row, "accept_subdomains")?.unwrap_or(false)
        }
        _ => {
            return Err(not_enabled(format!(
                "Enable receiving for {} before adding hosts.",
                domain.name
            )));
        }
    };
    let named = tx
        .query(&HOST_NAMED, &[&workspace, &host])
        .await
        .map_err(map_db_error)?;
    let existing = match named.first() {
        Some(row) => Some((
            column::<String>(row, "id")?,
            column::<Option<String>>(row, "parent_id")?,
            column::<String>(row, "status")?,
        )),
        None => None,
    };
    if let Some((id, parent_id, status)) = &existing {
        let below = parent_id.as_deref() == Some(own.id.as_str());
        if below && status == "active" {
            return Ok(Saved {
                id: id.clone(),
                created: false,
            });
        }
        if !below || status == "active" {
            return Err(fielded(
                StatusCode::CONFLICT,
                "SUBDOMAIN_EXISTS",
                format!("{host} already receives mail."),
                "name",
            ));
        }
    }
    let now = clock::now_iso();
    let report = mx.json()?;
    let catch_all = input.catch_all.map(CatchAll::stored);
    let metadata = input.metadata.as_deref();
    let saved = match &existing {
        Some((id, _, _)) => {
            tx.query(
                &SUB_RESTORE,
                &[
                    &workspace,
                    id,
                    &catch_all,
                    &metadata,
                    &report,
                    &mx.checked_at,
                    &now,
                ],
            )
            .await
            .map_err(map_db_error)?;
            id.clone()
        }
        None => {
            let id = new_id("mdom");
            let new_catch_all = catch_all.unwrap_or("store");
            let new_metadata = metadata.unwrap_or("{}");
            tx.query(
                &SUB_INSERT,
                &[
                    &workspace,
                    &id,
                    &own_domain,
                    &own.id,
                    &host,
                    &own.region,
                    &new_catch_all,
                    &new_metadata,
                    &report,
                    &mx.checked_at,
                    &now,
                ],
            )
            .await
            .map_err(map_db_error)?;
            id
        }
    };
    if !accepts {
        tx.query(&ACCEPT_SUBDOMAINS, &[&workspace, &own.id, &now])
            .await
            .map_err(map_db_error)?;
        queue_reconcile(tx, workspace, &own.region).await?;
    }
    let saved_catch_all = host_catch_all(tx, workspace, &saved).await?;
    let summary = json!({
        "after": {
            "domainId": domain.id,
            "name": host,
            "catchAll": saved_catch_all,
            "restored": existing.is_some(),
        },
    });
    record_audit(
        tx,
        workspace,
        &cx.key.id,
        cx.audit,
        "inbound_host.create",
        Some("inbound_host"),
        Some(&saved),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    Ok(Saved {
        id: saved,
        created: true,
    })
}

/// hosts.ts addSelfHosted: a host below a receiving domain shares its SES identity and receipt rule, so it
/// receives as soon as its MX points here. The domain itself is its own row, turned on with enableInboundDomain.
async fn add_self_hosted(
    cx: &Cx<'_>,
    domain: &Domain,
    input: &HostInput,
) -> Result<Saved, Failure> {
    let workspace = cx.workspace();
    let host = host_name(&input.name, &domain.name, "name")?;
    let rows = cx.db.query(&OWN_ROW, &[&workspace, &domain.id]).await?;
    let own = match rows.first() {
        Some(row) => Some((
            LockedHost {
                id: column(row, "id")?,
                parent_id: None,
                host: domain.name.clone(),
                status: column(row, "status")?,
                lost_since: None,
                region: column(row, "region")?,
            },
            column::<String>(row, "domain_id")?,
        )),
        None => None,
    };
    let Some((own, own_domain)) = own.filter(|(own, _)| host_enabled(&own.status)) else {
        return Err(not_enabled(format!(
            "Enable receiving for {} before adding hosts.",
            domain.name
        )));
    };
    if host == domain.name {
        return Ok(Saved {
            id: own.id,
            created: false,
        });
    }
    let mx = check_mx(cx.doh()?, &host, &own.region, None, None).await;
    // A transaction in TypeScript, which its create middleware counts as a write attempt.
    cx.wrote.store(true, Ordering::Relaxed);
    let saved: Result<Saved, Failure> = within_tx!(cx.db, |tx| write_self_hosted(
        &mut tx,
        cx,
        domain,
        &own,
        &own_domain,
        input,
        &host,
        &mx
    ));
    saved
}

/// hosts.ts addHost.
async fn add_host(
    cx: &Cx<'_>,
    domain: &Domain,
    input: &HostInput,
    field: &'static str,
) -> Result<Saved, Failure> {
    if !cx.hosted() {
        return add_self_hosted(cx, domain, input).await;
    }
    let Some(row) = hosted_domain(cx, &domain.id).await? else {
        return Err(not_enabled(format!(
            "Connect {} to a sending connection before adding receiving hosts.",
            domain.name
        )));
    };
    add_hosted(cx, &row, input, field).await
}

// ---------- checkInboundDomain ----------

/// One of `HOSTS_LIST`'s rows.
struct Listed {
    id: String,
    host: String,
    own: bool,
    status: String,
    mx: Option<String>,
    mx_state: Option<String>,
    lost_since: Option<String>,
}

/// hosts.ts hostView's status. Hosted, the claim keeps the primary host's MX grace (states.ts hostGraceStart) and
/// the setup enableInboundDomain asked for.
fn host_status(row: &Listed, claim: Option<&Hosted>) -> &'static str {
    if removed(&row.status) {
        return "removed";
    }
    let failed = row.status == "failed"
        || (row.own
            && row.status == "waiting_for_mx"
            && claim.is_some_and(|claim| claim.setup_status.as_deref() == Some("failed")));
    if failed {
        return "failed";
    }
    if row.status != "active" {
        return "pending";
    }
    let grace = match claim {
        Some(claim) if claim.receiving_host.as_deref() == Some(row.host.as_str()) => {
            if claim.receiving_state == "lost" {
                claim.receiving_lost_since.as_deref()
            } else {
                None
            }
        }
        _ => row.lost_since.as_deref(),
    };
    if grace.is_some_and(|since| !since.is_empty()) {
        "lost"
    } else if row.mx_state.as_deref() == Some("mixed") {
        "mixed"
    } else {
        "active"
    }
}

/// `listHosts(c, row).slice(0, 20)`: the domain's hosts, its own row first.
async fn listed_hosts(cx: &Cx<'_>, id: &str) -> Result<Vec<Listed>, Failure> {
    let workspace = cx.workspace();
    let rows = cx.db.query(&HOSTS_LIST, &[&workspace, &id]).await?;
    let mut hosts = Vec::with_capacity(rows.len());
    for row in &rows {
        hosts.push(Listed {
            id: column(row, "id")?,
            host: column(row, "host")?,
            own: column(row, "own")?,
            status: column(row, "status")?,
            mx: column(row, "mx")?,
            mx_state: column(row, "mx_state")?,
            lost_since: column(row, "lost_since")?,
        });
    }
    Ok(hosts)
}

/// routes.ts domainViews' `host` and `region` for one of `DOMAIN_VIEW`'s items: the host the view shows and the
/// region it receives in.
fn shown(item: &Value) -> Result<(String, String), Failure> {
    let text = |value: Option<&Value>| value.and_then(Value::as_str).map(str::to_owned);
    let host = item.get("host").filter(|host| host.is_object());
    let name = host
        .and_then(|host| text(host.get("receivingHost")).or_else(|| text(host.get("name"))))
        .or_else(|| text(item.get("name")));
    let region = host
        .and_then(|host| text(host.get("region")))
        .or_else(|| text(item.get("fallbackRegion")));
    name.zip(region).ok_or_else(Failure::internal)
}

/// How `domain_view` writes the report of a domain no host of which is shown.
const NO_MX: &str = ",\"mx\":null,\"lastError\":";

/// `{ ...view, mx, hosts }`: the domain's view with the report just read in place of the stored one, then its
/// hosts.
fn check_body(mut item: Value, mx: &MxReport, hosts: &[String]) -> Result<String, Failure> {
    let report = mx.json()?;
    let row = item.get_mut("host").and_then(Value::as_object_mut);
    let has_row = row.is_some();
    if let Some(row) = row {
        row.insert("mx".to_owned(), Value::String(report.clone()));
    }
    let raw: RawDomain = serde_json::from_value(item).map_err(|_| Failure::internal())?;
    let view = domain_view(&raw)?;
    let view = if has_row {
        view
    } else {
        let (before, after) = view.split_once(NO_MX).ok_or_else(Failure::internal)?;
        format!("{before},\"mx\":{report},\"lastError\":{after}")
    };
    let open = view.strip_suffix('}').ok_or_else(Failure::internal)?;
    Ok(format!("{open},\"hosts\":[{}]}}", hosts.join(",")))
}

/// One of the check's `hosts`: `report` is its MX report as JSON.
fn host_entry(host: &Listed, status: &str, report: &str) -> Result<String, Failure> {
    let mut entry = Object::open();
    put(&mut entry, "id", &host.id)?;
    put(&mut entry, "name", &host.host)?;
    put(&mut entry, "status", status)?;
    entry.raw("mx", report);
    Ok(entry.close())
}

/// routes.ts checkInboundDomain. Never changes DNS or AWS, and never the claim's own MX hostname.
async fn check_domain(cx: &Cx<'_>, id: &str) -> Result<WriteOk, Failure> {
    host_admin(cx.key)?;
    let domain = operation_domain(cx, id).await?;
    let endpoint = cx.doh()?;
    let workspace = cx.workspace();
    if !cx.hosted() {
        let mx = check_mx(endpoint, &domain.name, &domain.region, None, None).await;
        // setup.ts saveMailboxMx keeps the last good observation through an outage.
        if mx.state != "error" {
            let report = mx.json()?;
            let (active, mixed) = (mx.state == "active", mx.state == "mixed");
            cx.db
                .query(
                    &SAVE_MX,
                    &[
                        &workspace,
                        &domain.id,
                        &report,
                        &mx.checked_at,
                        &active,
                        &mixed,
                    ],
                )
                .await?;
        }
        let item = domain_item(cx, &domain.id).await?;
        let (name, _) = shown(&item)?;
        let listed = listed_hosts(cx, &domain.id).await?;
        let mut hosts = Vec::with_capacity(listed.len());
        for host in &listed {
            let report = if host.host == name {
                mx.json()?
            } else {
                stored(host.mx.as_deref())?
            };
            hosts.push(host_entry(host, host_status(host, None), &report)?);
        }
        return check_body(item, &mx, &hosts).map(WriteOk::json);
    }
    // Every host of the domain, not only the one this answer's mx reads: the check the hourly sweep runs, now.
    cx.db
        .query(&FOLLOW_MX_DOMAIN, &[&workspace, &domain.id])
        .await?;
    let item = domain_item(cx, &domain.id).await?;
    let (name, region) = shown(&item)?;
    // A domain moving off Amazon SES is checked as domain.mx checks it: our own hostname is accepted beside SES's.
    let (mx_host, transition) = claim_mx_hosts(cx, &domain.id).await?;
    let mx = check_mx(
        endpoint,
        &name,
        &region,
        mx_host.as_deref(),
        transition.as_deref(),
    )
    .await;
    let claim = hosted_domain(cx, &domain.id).await?;
    let listed = listed_hosts(cx, &domain.id).await?;
    let statuses: Vec<&'static str> = listed
        .iter()
        .map(|host| host_status(host, claim.as_ref()))
        .collect();
    let mut checks: JoinSet<(usize, MxReport)> = JoinSet::new();
    for (at, (host, status)) in listed.iter().zip(&statuses).enumerate() {
        if *status == "removed" || host.host == name {
            continue;
        }
        let (resolver, host, region) = (endpoint.to_owned(), host.host.clone(), region.clone());
        let (mx_host, transition) = (mx_host.clone(), transition.clone());
        checks.spawn(async move {
            let report = check_mx(
                &resolver,
                &host,
                &region,
                mx_host.as_deref(),
                transition.as_deref(),
            )
            .await;
            (at, report)
        });
    }
    let mut fresh: HashMap<usize, MxReport> = HashMap::new();
    while let Some(checked) = checks.join_next().await {
        let (at, report) = checked.map_err(|_| Failure::internal())?;
        fresh.insert(at, report);
    }
    let mut hosts = Vec::with_capacity(listed.len());
    for (at, (host, status)) in listed.iter().zip(&statuses).enumerate() {
        let report = if *status == "removed" {
            stored(host.mx.as_deref())?
        } else if host.host == name {
            mx.json()?
        } else {
            fresh.get(&at).ok_or_else(Failure::internal)?.json()?
        };
        hosts.push(host_entry(host, status, &report)?);
    }
    check_body(item, &mx, &hosts).map(WriteOk::json)
}

// ---------- enableInboundDomain ----------

/// The name of the receiving record the domain's document shows (hosted.ts derivedReadiness), which its own
/// host is created on.
async fn receiving_record_name(
    tx: &mut WriteTx<'_>,
    cx: &Cx<'_>,
    current: &Hosted,
) -> Result<String, Failure> {
    let document = read_hosted_domain_json(tx, cx.workspace(), &current.id, cx.settings)
        .await?
        .ok_or_else(raced)?;
    let document: Value = serde_json::from_str(&document).map_err(|_| Failure::internal())?;
    let name = document
        .get("dns")
        .and_then(Value::as_array)
        .and_then(|records| {
            records
                .iter()
                .find(|record| record.get("purpose").and_then(Value::as_str) == Some("receiving"))
        })
        .and_then(|record| record.get("name"))
        .and_then(Value::as_str);
    Ok(name.unwrap_or(&current.name).to_owned())
}

/// hosts.ts enableHosted's write: the request is stamped on the claim in the transaction that queues its check.
/// A domain that already receives, or whose setup is already running, is left as it is.
async fn request_receiving(tx: &mut WriteTx<'_>, cx: &Cx<'_>, row: &Hosted) -> Result<(), Failure> {
    let workspace = cx.workspace();
    // The claim first, then its hosts: the order every receiving write takes.
    let current = locked_hosted(tx, workspace, &row.id).await?;
    let Some(current) = current.filter(|current| current.token == row.token) else {
        return Err(changed(CHANGED_WHILE_ENABLED));
    };
    receivable(&current)?;
    // A domain on our own MX hostname turns receiving on without an SES identity; every other needs one.
    if (!current.has_identity && !current.on_own_mx())
        || current.setup_status.as_deref() == Some("provisioning")
        || current
            .hosts
            .iter()
            .any(|host| host_routes(&host.status) || (host.own && removed(&host.status)))
    {
        return Ok(());
    }
    if !current.hosts.iter().any(|host| host.own) {
        let host = receiving_record_name(tx, cx, &current).await?;
        let region = receiving_region(tx, cx, &current).await?;
        let id = new_id("mdom");
        tx.query(
            &OWN_UPSERT_ENABLE,
            &[&workspace, &id, &current.id, &current.name, &region, &host],
        )
        .await
        .map_err(map_db_error)?;
    }
    tx.query(
        &RECEIVING_REQUESTED,
        &[&workspace, &current.name, &current.token],
    )
    .await
    .map_err(map_db_error)?;
    let check = if current.on_own_mx() {
        &FOLLOW_MX
    } else {
        &RECHECK
    };
    tx.query(check, &[&workspace, &current.id, &current.token])
        .await
        .map_err(map_db_error)?;
    let summary = json!({
        "before": { "status": current.receiving_state },
        "after": { "name": current.name },
    });
    record_audit(
        tx,
        workspace,
        &cx.key.id,
        cx.audit,
        "inbound_domain.enable",
        Some("domain"),
        Some(&row.id),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// hosts.ts enableHosted: receiving follows verified DNS, so enabling it asks for the domain's check now. When
/// the owner removed every host, its own host comes back as adding it again brings it back, `force` as its
/// confirm.
async fn enable_hosted(cx: &Cx<'_>, domain: &Domain, force: bool) -> Result<(), Failure> {
    let Some(row) = hosted_domain(cx, &domain.id).await? else {
        return Ok(());
    };
    receivable(&row)?;
    let gone =
        row.hosts.iter().find(|host| host.own).filter(|own| {
            removed(&own.status) && row.hosts.iter().all(|host| removed(&host.status))
        });
    if let Some(own) = gone {
        let input = HostInput {
            name: own.host.clone(),
            catch_all: None,
            metadata: None,
            confirm: force,
            beside: false,
        };
        return match add_hosted(cx, &row, &input, "name").await {
            Ok(_) => Ok(()),
            // Enabling names its confirmation force, not addReceivingHost's confirm.
            Err(failure) if failure.code == "RECEIVING_HOST_IN_USE" => {
                let message = failure.message.strip_suffix(CONFIRM_HINT).map_or_else(
                    || failure.message.clone(),
                    |question| format!("{question}{FORCE_HINT}"),
                );
                Err(fielded(
                    StatusCode::CONFLICT,
                    "RECEIVING_HOST_IN_USE",
                    message,
                    "force",
                ))
            }
            Err(failure) => Err(failure),
        };
    }
    let queued: Result<(), Failure> = within_tx!(cx.db, |tx| request_receiving(&mut tx, cx, &row));
    queued
}

fn identity_url(region: &str, name: &str) -> Option<String> {
    let path = aws_ses_domains::identity_path(name);
    aws_ses_domains::ses_url(region, &path)
}

/// SESv2 GetEmailIdentity: the domain must be verified in the installation's own account. One attempt, as
/// api/src/core/ses.ts builds its client (maxAttempts 1, fifteen seconds). Target::supported_by passes
/// self-hosted requests through when an AWS endpoint URL or FIPS/dual-stack variant is configured.
async fn identity_verified(cx: &Cx<'_>, domain: &Domain) -> Result<(), Failure> {
    let unavailable = || {
        retryable(
            StatusCode::SERVICE_UNAVAILABLE,
            "SES_UNAVAILABLE",
            "Could not read the domain\u{2019}s SES verification status.",
        )
    };
    let Some(credentials) = cx.settings.aws_credentials.as_ref() else {
        return Err(unavailable());
    };
    let Some(url) = identity_url(&domain.region, &domain.name) else {
        return Err(unavailable());
    };
    let auth = AwsAuth::from_creds(credentials, &domain.region, "ses");
    let answered = outbound::aws_signed_request(
        &auth,
        Method::GET,
        &url,
        &[],
        Vec::new(),
        SES_TIMEOUT,
        outbound::DEFAULT_MAX_RESPONSE_BYTES,
    )
    .await;
    let Some(response) = answered
        .ok()
        .filter(|response| (200..300).contains(&response.status))
    else {
        return Err(unavailable());
    };
    let identity: Value = serde_json::from_slice(&response.body).map_err(|_| unavailable())?;
    if identity.get("VerificationStatus").and_then(Value::as_str) != Some("SUCCESS") {
        return Err(conflict(
            "DOMAIN_NOT_VERIFIED",
            "Verify the domain in SES before enabling mailboxes.",
        ));
    }
    Ok(())
}

/// enableInboundDomain's write, self-hosted: the domain's own row starts (or resumes) provisioning and its
/// region's reconcile is queued.
async fn enable_self_hosted(
    tx: &mut WriteTx<'_>,
    cx: &Cx<'_>,
    domain: &Domain,
    catch_all: Option<CatchAll>,
    force: bool,
    mx: &MxReport,
) -> Result<(), Failure> {
    let workspace = cx.workspace();
    let rows = tx
        .query(&OWN_LOCK, &[&workspace, &domain.id])
        .await
        .map_err(map_db_error)?;
    let current = match rows.first() {
        Some(row) => Some((
            column::<String>(row, "id")?,
            column::<String>(row, "status")?,
        )),
        None => None,
    };
    let now = clock::now_iso();
    let report = mx.json()?;
    let stored_catch_all = catch_all.map(CatchAll::stored);
    match &current {
        None => {
            let id = new_id("mdom");
            tx.query(
                &OWN_INSERT,
                &[
                    &workspace,
                    &id,
                    &domain.id,
                    &domain.name,
                    &domain.region,
                    &stored_catch_all,
                    &report,
                    &mx.checked_at,
                ],
            )
            .await
            .map_err(map_db_error)?;
        }
        Some((id, _)) => {
            tx.query(
                &OWN_ENABLE,
                &[
                    &workspace,
                    id,
                    &stored_catch_all,
                    &report,
                    &mx.checked_at,
                    &now,
                ],
            )
            .await
            .map_err(map_db_error)?;
        }
    }
    queue_reconcile(tx, workspace, &domain.region).await?;
    let mut after = Map::new();
    after.insert("name".to_owned(), Value::String(domain.name.clone()));
    if let Some(catch_all) = catch_all {
        after.insert(
            "catchAll".to_owned(),
            Value::String(catch_all.api().to_owned()),
        );
    }
    after.insert("force".to_owned(), Value::Bool(force));
    after.insert("mx".to_owned(), Value::String(mx.state.to_owned()));
    let mut summary = Map::new();
    if let Some((_, status)) = &current {
        summary.insert("before".to_owned(), json!({ "status": status }));
    }
    summary.insert("after".to_owned(), Value::Object(after));
    record_audit(
        tx,
        workspace,
        &cx.key.id,
        cx.audit,
        "inbound_domain.enable",
        Some("domain"),
        Some(&domain.id),
        &Value::Object(summary),
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// routes.ts enableInboundDomain. No transaction is open while SES or DNS is asked.
async fn enable_domain(
    cx: &Cx<'_>,
    id: &str,
    catch_all: Option<CatchAll>,
    force: bool,
) -> Result<WriteOk, Failure> {
    host_admin(cx.key)?;
    let domain = operation_domain(cx, id).await?;
    let workspace = cx.workspace();
    // api/src/ses/region-state.ts withRegionSettings.
    let settings = cx
        .db
        .query(&REGION_SETTINGS, &[&workspace, &domain.region])
        .await?;
    let Some(settings) = settings.first() else {
        return Err(Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "REGION_SETTINGS_NOT_INITIALIZED",
            "Run database migrations to initialize SES region settings.",
        ));
    };
    if cx.hosted() {
        enable_hosted(cx, &domain, force).await?;
    } else {
        if !column::<bool>(settings, "enabled")? {
            return Err(Failure::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "REGION_NOT_CONFIGURED",
                "Enable the domain\u{2019}s SES region first.",
            ));
        }
        identity_verified(cx, &domain).await?;
        let mx = check_mx(cx.doh()?, &domain.name, &domain.region, None, None).await;
        if mx.state == "error" && !force {
            return Err(retryable(
                StatusCode::SERVICE_UNAVAILABLE,
                "MX_LOOKUP_FAILED",
                "Could not verify the current MX records. Retry before enabling receiving.",
            ));
        }
        if mx_blocks_enable(&mx) && !force {
            return Err(conflict(
                "MX_CONFLICT",
                format!("{} Retry with force=true to continue anyway.", mx.message),
            ));
        }
        let enabled: Result<(), Failure> = within_tx!(cx.db, |tx| enable_self_hosted(
            &mut tx, cx, &domain, catch_all, force, &mx
        ));
        enabled?;
    }
    let body = domain_body(cx, &domain.id).await?;
    Ok(WriteOk::json(body).with_status(StatusCode::ACCEPTED))
}

// ---------- chooseReceivingHost ----------

/// chooseReceivingHost's write before the domain receives anywhere: the choice replaces the automatic
/// suggestion. `facts` is what joins the claim's identity. Answers with the domain as it now reads.
async fn save_choice(
    tx: &mut WriteTx<'_>,
    cx: &Cx<'_>,
    row: &Hosted,
    host: Option<&str>,
    facts: &str,
) -> Result<String, Failure> {
    let workspace = cx.workspace();
    let current = locked_hosted(tx, workspace, &row.id).await?;
    let Some(current) =
        current.filter(|current| current.token == row.token && established_host(current).is_none())
    else {
        return Err(changed(CHANGED_WHILE_CHECKED));
    };
    tx.query(
        &CLAIM_FACTS,
        &[&workspace, &current.name, &current.token, &facts],
    )
    .await
    .map_err(map_db_error)?;
    let summary = json!({
        "before": { "receivingChoice": current.receiving_choice },
        "after": { "name": current.name, "receivingChoice": host },
    });
    record_audit(
        tx,
        workspace,
        &cx.key.id,
        cx.audit,
        "domain.receiving_host",
        Some("domain"),
        Some(&row.id),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    read_hosted_domain_json(tx, workspace, &row.id, cx.settings)
        .await?
        .ok_or_else(raced)
}

/// api/src/domains/routes.ts chooseReceivingHost (hosted only). DNS is read before the row lock; the locked
/// write is fenced on the claim's token.
async fn choose_host(
    cx: &Cx<'_>,
    id: &str,
    host: Option<&str>,
    confirm: bool,
) -> Result<WriteOk, Failure> {
    auth::require_manage(&cx.key.row, &CONFIGURATION_WRITE)?;
    let Some(row) = hosted_domain(cx, id).await? else {
        return Err(not_found("Domain"));
    };
    if !auth::sender_domain_allowed(&cx.key.row.domains, &row.name) {
        return Err(auth::domain_not_allowed());
    }
    if row.builtin {
        return Err(conflict(
            "BUILTIN_DOMAIN",
            format!(
                "This is the workspace\u{2019}s built-in domain. {PRODUCT} manages it, so it can\u{2019}t be deleted or changed; add a domain of your own instead."
            ),
        ));
    }
    if let Some(host) = host {
        if host != row.name && !host.ends_with(&format!(".{}", row.name)) {
            return Err(fielded(
                StatusCode::UNPROCESSABLE_ENTITY,
                "RECEIVING_HOST_INVALID",
                format!("Use {} or one of its subdomains.", row.name),
                "host",
            ));
        }
        if reserved_under(host, &platform_hosts(cx.settings)) {
            return Err(fielded(
                StatusCode::CONFLICT,
                "RECEIVING_HOST_RESERVED",
                format!(
                    "{host} is one of {PRODUCT}\u{2019}s own hosts, so it can\u{2019}t receive mail for {}.",
                    row.name
                ),
                "host",
            ));
        }
    }
    // Once the domain receives somewhere (or the owner removed its own host), a chosen host goes beside the others.
    let established = established_host(&row).filter(|host| !host.is_empty());
    let own_disabled = row
        .hosts
        .iter()
        .find(|known| known.own)
        .is_some_and(|own| own.status == "disabled");
    let known = host.is_some_and(|host| {
        row.hosts
            .iter()
            .any(|known| known.host == host && known.status != "disabled")
    });
    if established.is_some() || own_disabled || known {
        if let Some(host) = host.filter(|host| Some(*host) != established) {
            let input = HostInput {
                name: host.to_owned(),
                catch_all: None,
                metadata: None,
                confirm,
                beside: false,
            };
            add_hosted(cx, &row, &input, "host").await?;
        }
        let document: Result<Option<String>, Failure> =
            within_tx!(cx.db, |tx| read_hosted_domain_json(
                &mut tx,
                cx.workspace(),
                id,
                cx.settings
            ));
        return match document? {
            Some(body) => Ok(WriteOk::json(body)),
            None => Err(not_found("Domain")),
        };
    }
    let mut facts = Map::new();
    match host {
        Some(host) => {
            let (mx, issue) = inspect_host(cx, &row, host).await?;
            refuse_issue(host, issue.as_ref(), confirm, "host")?;
            let report = serde_json::to_value(&mx).map_err(|_| Failure::internal())?;
            facts.insert("receivingChoice".to_owned(), Value::String(host.to_owned()));
            facts.insert("mx".to_owned(), report);
            facts.insert(
                "issue".to_owned(),
                issue.map_or(Value::Null, |issue| issue.json),
            );
        }
        None => {
            facts.insert("receivingChoice".to_owned(), Value::Null);
            facts.insert("issue".to_owned(), Value::Null);
            facts.insert("mx".to_owned(), Value::Null);
        }
    }
    let facts = Value::Object(facts).to_string();
    let saved: Result<String, Failure> =
        within_tx!(cx.db, |tx| save_choice(&mut tx, cx, &row, host, &facts));
    Ok(WriteOk::json(saved?))
}

// ---------- createInboundSubdomain ----------

fn scope_of<'a>(
    key: &'a AuthenticatedKey,
    path: &'a str,
    idempotency: &'a Idempotency,
) -> IdempotencyScope<'a> {
    IdempotencyScope {
        workspace_id: &key.row.workspace_id,
        actor_key_id: &key.id,
        path,
        key: &idempotency.key,
    }
}

/// routes.ts createInboundSubdomain's handler: `name.example.com` as a receiving host beside the domain's
/// others. Answers with the subdomain's view.
async fn add_subdomain(cx: &Cx<'_>, id: &str, input: &HostInput) -> Result<String, Failure> {
    host_admin(cx.key)?;
    // routes.ts receivingParent: the domain and its own receiving row. Self-hosted, that row must be receiving.
    let domain = operation_domain(cx, id).await?;
    let workspace = cx.workspace();
    let rows = cx
        .db
        .query(&RECEIVING_PARENT, &[&workspace, &domain.id])
        .await?;
    let parent = match rows.first() {
        Some(row) => Some((
            column::<String>(row, "id")?,
            column::<String>(row, "region")?,
            column::<String>(row, "status")?,
        )),
        None => None,
    };
    let named = RawParentDomain {
        id: domain.id.clone(),
        name: domain.name.clone(),
    };
    let Some((parent_id, region, _)) =
        parent.filter(|(_, _, status)| cx.hosted() || host_enabled(status))
    else {
        return Err(receiving_not_enabled(&named, cx.hosted()));
    };
    let below = format!(".{}", domain.name);
    let label = input
        .name
        .strip_suffix(below.as_str())
        .unwrap_or(&input.name);
    if !is_label(label) {
        return Err(fielded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_SUBDOMAIN",
            format!(
                "Use one DNS label of letters, digits and hyphens, e.g. acme for acme.{}.",
                domain.name
            ),
            "name",
        ));
    }
    let host = format!("{label}.{}", domain.name);
    let beside = HostInput {
        name: host.clone(),
        catch_all: input.catch_all,
        metadata: input.metadata.clone(),
        confirm: input.confirm,
        beside: true,
    };
    let saved = add_host(cx, &domain, &beside, "name").await?;
    if !saved.created {
        return Err(fielded(
            StatusCode::CONFLICT,
            "SUBDOMAIN_EXISTS",
            format!("{host} already receives mail."),
            "name",
        ));
    }
    // routes.ts subdomainRow: the host as a row below the domain's own.
    let rows = cx
        .db
        .query(&SUBDOMAIN_VIEW, &[&workspace, &parent_id, &saved.id])
        .await?;
    let raw: Option<RawSubdomain> = match rows.first() {
        Some(row) => found(row, "item")?,
        None => None,
    };
    let Some(raw) = raw else {
        return Err(not_found("Subdomain"));
    };
    let (mx_host, _) = claim_mx_hosts(cx, &domain.id).await?;
    subdomain_view(
        &raw,
        &ReceivingParent {
            domain: named,
            region,
            mx_host,
        },
    )
}

/// routes.ts createInboundSubdomain under api/src/core/idempotency.ts idempotentCreates: the key is claimed in
/// its own transaction before the handler runs (so before its permission check), and settled after it. A
/// refusal, or a failure before anything may have been written, frees the key; a failure after that keeps an
/// unknown outcome under it, so a retry never creates twice.
async fn create_subdomain(
    cx: &Cx<'_>,
    path: &str,
    id: &str,
    input: &HostInput,
    idempotency: Option<&Idempotency>,
) -> Result<WriteOk, Failure> {
    let created = |body: String| WriteOk::json(body).with_status(StatusCode::CREATED);
    let Some(idempotency) = idempotency else {
        return add_subdomain(cx, id, input).await.map(created);
    };
    let scope = scope_of(cx.key, path, idempotency);
    let hash =
        create_middleware_hash(&idempotency.raw_body, &cx.key.row).ok_or_else(Failure::internal)?;
    let claimed: Result<ClaimOutcome, Failure> =
        within_tx!(cx.db, |tx| claim_idempotency(&mut tx, &scope, &hash));
    if let ClaimOutcome::Replayed(kept) = claimed? {
        return unwrap_create_replay(kept, path, StatusCode::CREATED);
    }
    match add_subdomain(cx, id, input).await {
        Ok(body) => {
            // Once the handler succeeded, a failure recording its result must not permit another.
            let kept: Result<(), Failure> = within_tx!(cx.db, |tx| complete_create_idempotency(
                &mut tx,
                &scope,
                StatusCode::CREATED,
                &body
            ));
            kept?;
            Ok(created(body))
        }
        Err(failure) => {
            let workspace = cx.workspace();
            if failure.status.is_server_error() && cx.wrote.load(Ordering::Relaxed) {
                let status = i32::from(failure.status.as_u16());
                cx.db
                    .query(
                        &IDEMPOTENCY_UNKNOWN,
                        &[&workspace, &cx.key.id, &path, &idempotency.key, &status],
                    )
                    .await?;
            } else {
                cx.db
                    .query(
                        &IDEMPOTENCY_RELEASE,
                        &[&workspace, &cx.key.id, &path, &idempotency.key],
                    )
                    .await?;
            }
            Err(failure)
        }
    }
}

// ---------- dispatch ----------

async fn run(cx: &Cx<'_>, path: &str, cmd: Command) -> Result<WriteOk, Failure> {
    match cmd {
        Command::Check(id) => check_domain(cx, &id).await,
        Command::Enable {
            domain_id,
            catch_all,
            force,
        } => enable_domain(cx, &domain_id, catch_all, force).await,
        Command::AddHost { domain_id, input } => {
            host_admin(cx.key)?;
            let domain = operation_domain(cx, &domain_id).await?;
            let saved = add_host(cx, &domain, &input, "name").await?;
            let body = host_body(cx, &domain.id, &saved.id).await?;
            let status = if saved.created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            Ok(WriteOk::json(body).with_status(status))
        }
        Command::Choose {
            domain_id,
            host,
            confirm,
        } => choose_host(cx, &domain_id, host.as_deref(), confirm).await,
        Command::Subdomain {
            domain_id,
            input,
            idempotency,
        } => create_subdomain(cx, path, &domain_id, &input, idempotency.as_ref()).await,
    }
}

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let key = match authenticate(db, settings, key_hash).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    let workspace = key.row.workspace_id.clone();
    let cx = Cx {
        db,
        settings,
        key: &key,
        audit,
        wrote: AtomicBool::new(false),
    };
    let ran = run(&cx, path, cmd).await;
    finish_write(
        Some(workspace),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const CHECKED: &str = "2026-01-02T03:04:05.678Z";

    fn answer(name: &str, rtype: u16, data: &str) -> DohRecord {
        DohRecord {
            name: name.to_owned(),
            rtype,
            data: data.to_owned(),
        }
    }

    /// checkMx for acme.io in us-east-1 over the MX answers `data`.
    fn report(mx_host: Option<&str>, transition: Option<&str>, data: &[&str]) -> MxReport {
        let answers = data
            .iter()
            .map(|data| answer("acme.io", 15, data))
            .collect();
        let looked = Some(Lookup { status: 0, answers });
        classify(
            "acme.io",
            "us-east-1",
            mx_host,
            transition,
            looked,
            CHECKED.to_owned(),
        )
    }

    fn hosted(claim: Value) -> Hosted {
        let mut base = json!({
            "id": "dom_1", "name": "acme.io", "region": "us-east-1", "kind": "shared", "legacy": null,
            "token": "0d9c2d0e-8a55-4f0b-9c58-2f1f4b1f6a11", "claimScope": "domain", "receivingState": "pending",
            "receivingHost": null, "receivingLostSince": null, "mxHost": null, "hasIdentity": true,
            "builtin": false, "mailFrom": null, "receivingChoice": null, "setupStatus": null, "hosts": [],
        });
        if let (Some(base), Some(claim)) = (base.as_object_mut(), claim.as_object()) {
            for (name, value) in claim {
                base.insert(name.clone(), value.clone());
            }
        }
        serde_json::from_value(base).expect("a hosted domain")
    }

    #[test]
    fn statements_are_this_modules_own_and_name_their_parameters() {
        let all = statements();
        assert_eq!(all.len(), 42);
        let mut names = BTreeSet::new();
        for statement in &all {
            assert!(
                statement.name.starts_with("write_w1e_"),
                "{}",
                statement.name
            );
            assert!(names.insert(statement.name), "{}", statement.name);
            for n in 1..=statement.params.len() {
                assert!(
                    statement.sql.contains(&format!("${n}")),
                    "{} ${n}",
                    statement.name
                );
            }
            let beyond = format!("${}", statement.params.len() + 1);
            assert!(!statement.sql.contains(&beyond), "{}", statement.name);
        }
    }

    #[test]
    fn enabling_takes_a_strict_body_with_its_defaults() {
        let target = || DnsHostsTarget::EnableInboundDomain("dom_1".to_owned());
        let Some(Command::Enable {
            domain_id,
            catch_all,
            force,
        }) = parse(target(), b"{}", None)
        else {
            panic!("the empty body");
        };
        assert_eq!(domain_id, "dom_1");
        assert_eq!(catch_all, None);
        assert!(!force);
        let Some(Command::Enable {
            catch_all, force, ..
        }) = parse(
            target(),
            br#"{"catchAll":"create_address","force":true}"#,
            None,
        )
        else {
            panic!("every member");
        };
        assert_eq!(catch_all, Some(CatchAll::CreateAddress));
        assert!(force);
        for body in [
            &br#"{"force":"yes"}"#[..],
            br#"{"catchAll":"create_mailbox"}"#,
            br#"{"confirm":true}"#,
            b"[]",
            b"",
            b"{",
        ] {
            assert!(parse(target(), body, None).is_none(), "{body:?}");
        }
        assert_eq!(
            identity_url("us-east-1", "acme.io").as_deref(),
            Some("https://email.us-east-1.amazonaws.com/v2/email/identities/acme.io")
        );
        assert_eq!(
            identity_url("cn-north-1", "acme.io").as_deref(),
            Some("https://email.cn-north-1.amazonaws.com.cn/v2/email/identities/acme.io")
        );
        assert_eq!(
            identity_url("us-isob-east-1", "acme.io").as_deref(),
            Some("https://email.us-isob-east-1.sc2s.sgov.gov/v2/email/identities/acme.io")
        );
        assert_eq!(identity_url("us-east-1/evil", "acme.io"), None);
    }

    #[test]
    fn a_host_to_add_is_trimmed_and_lowered_and_left_to_typescript_when_odd() {
        let target = || DnsHostsTarget::AddReceivingHost("dom_1".to_owned());
        let Some(Command::AddHost { input, .. }) = parse(
            target(),
            br#"{"name":" Reply.Acme.IO ","metadata":{"team":"ops"},"confirm":true}"#,
            None,
        ) else {
            panic!("a host");
        };
        assert_eq!(input.name, "reply.acme.io");
        assert_eq!(input.catch_all, None);
        assert_eq!(input.metadata.as_deref(), Some(r#"{"team":"ops"}"#));
        assert!(input.confirm && !input.beside);
        for body in [
            &br#"{}"#[..],
            br#"{"name":"  "}"#,
            br#"{"name":7}"#,
            br#"{"name":"acme","metadata":[]}"#,
            br#"{"name":"acme","beside":true}"#,
            "{\"name\":\"b\u{fc}cher\"}".as_bytes(),
            br#"{"name":"a\u0000b"}"#,
        ] {
            assert!(parse(target(), body, None).is_none(), "{body:?}");
        }
        let long = format!(r#"{{"name":"{}"}}"#, "a".repeat(254));
        assert!(parse(target(), long.as_bytes(), None).is_none());
    }

    #[test]
    fn a_chosen_host_is_null_or_a_domain_name() {
        let target = || DnsHostsTarget::ChooseReceivingHost("dom_1".to_owned());
        let Some(Command::Choose { host, confirm, .. }) =
            parse(target(), br#"{"host":null}"#, None)
        else {
            panic!("no host");
        };
        assert_eq!(host, None);
        assert!(!confirm);
        let Some(Command::Choose { host, confirm, .. }) = parse(
            target(),
            br#"{"host":" Reply.Acme.io","confirm":true}"#,
            None,
        ) else {
            panic!("a host");
        };
        assert_eq!(host.as_deref(), Some("reply.acme.io"));
        assert!(confirm);
        for body in [
            &br#"{}"#[..],
            br#"{"confirm":true}"#,
            br#"{"host":"acme"}"#,
            br#"{"host":"-a.acme.io"}"#,
            br#"{"host":"reply.acme.i0"}"#,
            br#"{"host":""}"#,
            br#"{"host":false}"#,
        ] {
            assert!(parse(target(), body, None).is_none(), "{body:?}");
        }
    }

    #[test]
    fn a_subdomain_fills_its_defaults_and_keeps_the_body_its_key_is_hashed_with() {
        let target = || DnsHostsTarget::CreateInboundSubdomain("dom_1".to_owned());
        let Some(Command::Subdomain {
            input, idempotency, ..
        }) = parse(target(), br#"{"name":"Acme"}"#, None)
        else {
            panic!("a label");
        };
        assert_eq!(input.name, "acme");
        assert_eq!(input.catch_all, Some(CatchAll::Store));
        assert_eq!(input.metadata.as_deref(), Some("{}"));
        assert!(input.beside && !input.confirm);
        assert!(idempotency.is_none());
        let Some(Command::Subdomain {
            input, idempotency, ..
        }) = parse(
            target(),
            br#"{"name":"","catchAll":"create_address"}"#,
            Some("key-1"),
        )
        else {
            panic!("an empty name is the handler's to refuse");
        };
        assert_eq!(input.name, "");
        assert_eq!(input.catch_all, Some(CatchAll::CreateAddress));
        let idempotency = idempotency.expect("a key");
        assert_eq!(idempotency.key, "key-1");
        assert_eq!(
            idempotency.raw_body,
            json!({ "name": "", "catchAll": "create_address" })
        );
        assert!(parse(target(), br#"{"catchAll":"store"}"#, None).is_none());
        assert!(parse(target(), br#"{"name":"a","force":true}"#, None).is_none());
    }

    #[test]
    fn catch_all_is_create_mailbox_only_in_the_database() {
        assert_eq!(CatchAll::Store.stored(), "store");
        assert_eq!(CatchAll::CreateAddress.stored(), "create_mailbox");
        assert_eq!(CatchAll::CreateAddress.api(), "create_address");
    }

    #[test]
    fn a_resolver_answer_keeps_only_the_records_at_the_name_asked_for() {
        let looked = lookup_of(
            "acme.io",
            DohResponse {
                status: 0,
                truncated: false,
                answer: vec![
                    answer("Acme.IO.", 15, "10 mx.acme.io."),
                    answer("other.io", 15, "10 mx.other.io."),
                ],
                authority: Vec::new(),
            },
        );
        assert_eq!(looked.status, 0);
        assert_eq!(looked.answers.len(), 1);
        let cut = lookup_of(
            "acme.io",
            DohResponse {
                status: 0,
                truncated: true,
                answer: Vec::new(),
                authority: Vec::new(),
            },
        );
        assert_eq!(cut.status, -1);
    }

    #[test]
    fn a_report_names_who_receives_the_mail() {
        let none = report(None, None, &[]);
        assert_eq!(none.state, "missing");
        assert_eq!(
            none.message,
            "No MX record yet. Add inbound-smtp.us-east-1.amazonaws.com (priority 10) to start receiving."
        );
        let ours = report(None, None, &["10 inbound-smtp.us-east-1.amazonaws.com."]);
        assert_eq!(ours.state, "active");
        assert_eq!(
            ours.message,
            "MX points to Amazon SES in this region. Mail is being received."
        );
        assert_eq!(ours.providers, ["Amazon SES"]);
        let elsewhere = report(None, None, &["10 inbound-smtp.eu-west-1.amazonaws.com"]);
        assert_eq!(elsewhere.state, "wrong_region");
        let null = report(None, None, &["0 ."]);
        assert_eq!(null.state, "null_mx");
        let other = report(
            None,
            None,
            &["5 ALT1.ASPMX.L.GOOGLE.COM.", "1 aspmx.l.google.com."],
        );
        assert_eq!(other.state, "conflict");
        assert_eq!(other.split, Some(true));
        assert_eq!(other.records.first().map(|record| record.priority), Some(1));
        assert_eq!(
            other.message,
            "Google Workspace currently receives mail for acme.io through 2 MX records. Changing the MX record moves all of its mail to Nightmail; use a subdomain to keep the existing mailboxes."
        );
        assert!(mx_blocks_enable(&other) && !mx_blocks_enable(&ours) && !mx_blocks_enable(&none));
    }

    #[test]
    fn a_mixed_report_says_who_takes_the_mail_first() {
        let staged = report(
            None,
            None,
            &[
                "10 inbound-smtp.us-east-1.amazonaws.com",
                "5 mx1.unknown.example",
            ],
        );
        assert_eq!(staged.state, "mixed");
        assert_eq!(staged.split, Some(true));
        assert_eq!(
            staged.message,
            "Mail goes to mx1.unknown.example first. Remove its MX records to finish the move."
        );
        let backup = report(
            None,
            None,
            &[
                "10 inbound-smtp.us-east-1.amazonaws.com",
                "20 mx.mailgun.org",
            ],
        );
        assert_eq!(backup.split, None);
        assert_eq!(backup.message, "Mailgun is the backup.");
        let tied = report(
            None,
            None,
            &["10 inbound-smtp.us-east-1.amazonaws.com", "10 mx.zoho.com"],
        );
        assert_eq!(tied.message, "Mail is split with Zoho Mail.");
    }

    #[test]
    fn our_own_mx_hostname_is_the_products_and_wants_one_record() {
        let ours = report(Some("mx.nightmail.dev"), None, &["10 mx.nightmail.dev."]);
        assert_eq!(ours.state, "active");
        assert_eq!(ours.message, "MX matches mx.nightmail.dev.");
        assert_eq!(ours.providers, ["Nightmail"]);
        assert_eq!(expected_provider(&ours), "Nightmail");
        let twice = report(
            Some("mx.nightmail.dev"),
            None,
            &["10 mx.nightmail.dev", "20 mx.nightmail.dev"],
        );
        assert_eq!(twice.state, "mixed");
        assert_eq!(
            twice.message,
            "Keep one MX record, mx.nightmail.dev (priority 10), and remove the other 1."
        );
        // A domain on Amazon SES that may move: the hostname is accepted beside or instead of SES's.
        let moving = report(None, Some("mx.nightmail.dev"), &["10 mx.nightmail.dev"]);
        assert_eq!(moving.state, "active");
        assert_eq!(
            moving.message,
            "MX points to mx.nightmail.dev. Mail is being received."
        );
        assert_eq!(
            moving.expected.value,
            "inbound-smtp.us-east-1.amazonaws.com"
        );
    }

    #[test]
    fn a_cname_or_a_failed_lookup_is_reported_without_records() {
        let looked = Some(Lookup {
            status: 0,
            answers: vec![answer("acme.io", 5, " Target.Example. ")],
        });
        let cname = classify(
            "acme.io",
            "us-east-1",
            None,
            None,
            looked,
            CHECKED.to_owned(),
        );
        assert_eq!(cname.state, "cname");
        assert_eq!(cname.target.as_deref(), Some("target.example"));
        assert_eq!(
            cname.json().expect("a report"),
            "{\"expected\":{\"type\":\"MX\",\"name\":\"acme.io\",\"value\":\"inbound-smtp.us-east-1.amazonaws.com\",\"priority\":10},\"checkedAt\":\"2026-01-02T03:04:05.678Z\",\"state\":\"cname\",\"records\":[],\"providers\":[],\"target\":\"target.example\",\"message\":\"acme.io is a CNAME to target.example, so it can\u{2019}t also have an MX record (RFC 1034). Use a different subdomain for inbound mail.\"}"
        );
        let failed = classify("acme.io", "us-east-1", None, None, None, CHECKED.to_owned());
        assert_eq!(failed.state, "error");
        assert_eq!(failed.message, "DNS lookup failed. Retry the check.");
        let refused = Some(Lookup {
            status: 2,
            answers: Vec::new(),
        });
        let refused = classify(
            "acme.io",
            "us-east-1",
            None,
            None,
            refused,
            CHECKED.to_owned(),
        );
        assert_eq!(
            refused.message,
            "DNS lookup returned status 2. Retry the check."
        );
        // NXDOMAIN is an answer: nothing is published.
        let absent = Some(Lookup {
            status: 3,
            answers: Vec::new(),
        });
        let absent = classify(
            "acme.io",
            "us-east-1",
            None,
            None,
            absent,
            CHECKED.to_owned(),
        );
        assert_eq!(absent.state, "missing");
    }

    #[test]
    fn a_priority_is_the_decimal_preference_or_zero() {
        assert_eq!(priority_of("10"), 10);
        assert_eq!(priority_of("0"), 0);
        assert_eq!(priority_of(""), 0);
        assert_eq!(priority_of("ten"), 0);
        assert_eq!(priority_of("99999999999999999999999"), 0);
    }

    #[test]
    fn a_host_is_the_domain_or_below_it() {
        let host = |name: &str| host_name(name, "acme.io", "name");
        assert_eq!(host("@").expect("the domain"), "acme.io");
        assert_eq!(host(" Acme.io. ").expect("the domain"), "acme.io");
        assert_eq!(host("reply").expect("a label"), "reply.acme.io");
        assert_eq!(host("a.b").expect("two labels"), "a.b.acme.io");
        assert_eq!(host("reply.acme.io").expect("a host"), "reply.acme.io");
        assert_eq!(host("other.io").expect("a label"), "other.io.acme.io");
        for name in ["-a", "a_b", "a..b", "*.acme.io", &"a".repeat(64)] {
            let refused = host(name).expect_err("an invalid host");
            assert_eq!(refused.code, "RECEIVING_HOST_INVALID");
            assert_eq!(refused.field, Some("name"));
            assert_eq!(
                refused.message,
                "Use acme.io or one of its subdomains, such as acme or acme.acme.io."
            );
        }
    }

    #[test]
    fn the_installations_own_hosts_are_reserved() {
        let hosts = ["nightmail.dev".to_owned(), "bane.mx".to_owned()];
        for name in [
            "in.nightmail.dev",
            "x.imap.nightmail.dev",
            "e2e.bane.mx",
            "e2e-pr-12.bane.mx",
            "tracker.nightmail.dev",
        ] {
            assert!(reserved_under(name, &hosts), "{name}");
        }
        for name in [
            "nightmail.dev",
            "app.nightmail.dev",
            "e2e-.bane.mx",
            "in.nightmail.dev.acme.io",
            "innightmail.dev",
        ] {
            assert!(!reserved_under(name, &hosts), "{name}");
        }
        assert_eq!(origin_host("https://Nightmail.dev:8443/x"), "Nightmail.dev");
        assert_eq!(origin_host("http://[::1]:3000"), "[::1]");
    }

    #[test]
    fn the_products_own_records_never_receive() {
        let held = |host: &str| bane_record_use(host, "acme.io", Some("Bounce.acme.io"));
        assert_eq!(held("bounce.acme.io"), Some("custom MAIL FROM subdomain"));
        assert_eq!(held("_nightmail.acme.io"), Some("ownership TXT record"));
        assert_eq!(held("_bane.acme.io."), Some("ownership TXT record"));
        assert_eq!(held("_dmarc.acme.io"), Some("DMARC record"));
        assert_eq!(held("abc._domainkey.acme.io"), Some("DKIM CNAME"));
        assert_eq!(held("reply.acme.io"), None);
        let issue = bane_record_issue(
            "_dmarc.acme.io",
            "acme.io",
            None,
            "us-east-1",
            Some("reply.acme.io"),
        )
        .expect("an issue");
        assert_eq!(
            issue.message,
            "_dmarc.acme.io holds Nightmail\u{2019}s DMARC record for acme.io; it can\u{2019}t also receive mail. Use reply.acme.io for receiving instead."
        );
        assert_eq!(issue.json["blocking"], json!(true));
        assert_eq!(issue.json["suggestion"], json!("reply.acme.io"));
    }

    #[test]
    fn names_under_a_host_stop_below_the_claim() {
        assert_eq!(
            names_under("a.b.acme.io", "acme.io"),
            ["a.b.acme.io", "b.acme.io"]
        );
        assert!(names_under("acme.io", "acme.io").is_empty());
        assert!(names_under("other.io", "acme.io").is_empty());
    }

    #[test]
    fn a_dns_issue_refuses_or_asks_for_confirmation() {
        let other = report(None, None, &["1 aspmx.l.google.com."]);
        let issue = issue_for("acme.io", &other, Some("reply.acme.io"), false).expect("an issue");
        assert_eq!(issue.code, "foreign_mx");
        assert_eq!(issue.json["provider"], json!("Google Workspace"));
        let asked = refuse_issue("acme.io", Some(&issue), false, "host").expect_err("unconfirmed");
        assert_eq!(asked.code, "RECEIVING_HOST_IN_USE");
        assert_eq!(asked.field, Some("host"));
        assert_eq!(
            asked.message,
            "Move mail for acme.io? Google Workspace receives mail for acme.io. Publishing Nightmail\u{2019}s MX there moves that mail to Nightmail; remove the other MX records only if that\u{2019}s what you want. Use reply.acme.io for receiving instead. Send confirm: true to choose it anyway."
        );
        assert!(refuse_issue("acme.io", Some(&issue), true, "host").is_ok());
        assert!(refuse_issue("acme.io", None, false, "name").is_ok());
        let delegated = delegated_issue("zone.acme.io", None);
        let refused =
            refuse_issue("zone.acme.io", Some(&delegated), true, "name").expect_err("delegated");
        assert_eq!(refused.code, "RECEIVING_HOST_DELEGATED");
        assert_eq!(refused.status, StatusCode::CONFLICT);
        assert!(issue_for("acme.io", &report(None, None, &[]), None, false).is_none());
        let gone = issue_for("acme.io", &report(None, None, &[]), None, true).expect("an issue");
        assert_eq!(gone.code, "mx_missing");
        assert!(refuse_issue("acme.io", Some(&gone), false, "name").is_ok());
    }

    #[test]
    fn a_wildcard_answer_is_not_the_hosts_own() {
        let host = report(None, None, &["1 aspmx.l.google.com."]);
        let wildcard = report(None, None, &["1 aspmx.l.google.com"]);
        assert!(caught_by_wildcard(&host, Some(&wildcard)));
        assert!(!caught_by_wildcard(&host, None));
        let different = report(None, None, &["1 mx.mailgun.org"]);
        assert!(!caught_by_wildcard(&host, Some(&different)));
        let issue = wildcard_issue("a.acme.io", "acme.io", &wildcard);
        assert_eq!(issue.code, "wildcard");
        assert_eq!(
            issue.message,
            "a.acme.io has no records of its own, but a wildcard MX (*.acme.io, Google Workspace) answers for it. Publishing Nightmail\u{2019}s MX on a.acme.io gives it its own records, so the wildcard no longer applies to it and mail for it moves to Nightmail."
        );
    }

    #[test]
    fn a_claim_mirrors_its_hosts() {
        let host = |name: &str, status: &str, lost_since: Option<&str>| Projected {
            host: name.to_owned(),
            status: status.to_owned(),
            lost_since: lost_since.map(str::to_owned),
        };
        let off = hosted(json!({ "receivingState": "off" }));
        assert_eq!(
            claim_projection(&off, &[host("acme.io", "active", None)]).state,
            "off"
        );
        let pending = hosted(json!({}));
        let next = claim_projection(&pending, &[host("reply.acme.io", "waiting_for_mx", None)]);
        assert_eq!(
            next,
            Receiving {
                state: "pending",
                host: None,
                lost_since: None
            }
        );
        let next = claim_projection(
            &pending,
            &[
                host("a.acme.io", "provisioning", None),
                host("b.acme.io", "active", Some("2026-01-01T00:00:00Z")),
                host("c.acme.io", "active", None),
            ],
        );
        assert_eq!(next.state, "active");
        assert_eq!(next.host.as_deref(), Some("c.acme.io"));
        let lost = hosted(json!({
            "receivingState": "lost", "receivingHost": "acme.io",
            "receivingLostSince": "2026-01-01T00:00:00Z",
        }));
        let next = claim_projection(
            &lost,
            &[
                host("acme.io", "active", None),
                host("b.acme.io", "waiting_for_mx", None),
            ],
        );
        assert_eq!(next.state, "lost");
        assert_eq!(next.host.as_deref(), Some("acme.io"));
        assert_eq!(next.lost_since.as_deref(), Some("2026-01-01T00:00:00Z"));
    }

    #[test]
    fn a_domain_added_for_sending_only_does_not_receive() {
        assert!(receivable(&hosted(json!({}))).is_ok());
        let byo = receivable(&hosted(json!({ "kind": "byo", "legacy": false }))).expect_err("byo");
        assert_eq!(byo.code, "RECEIVING_UNAVAILABLE");
        assert!(
            byo.message
                .starts_with("acme.io sends through your own AWS account")
        );
        let account = receivable(&hosted(json!({ "claimScope": "account" }))).expect_err("account");
        assert_eq!(
            account.message,
            "acme.io can\u{2019}t receive mail through Nightmail: it was added for sending only."
        );
        assert!(
            receivable(&hosted(
                json!({ "legacy": false, "mxHost": "mx.nightmail.dev" })
            ))
            .is_ok()
        );
    }

    #[test]
    fn the_established_host_is_the_own_rows_once_it_routes() {
        let floating = hosted(json!({
            "receivingHost": "reply.acme.io",
            "hosts": [{ "id": "mdom_1", "host": "reply.acme.io", "own": true, "status": "waiting_for_mx" }],
        }));
        assert_eq!(established_host(&floating), None);
        let routing = hosted(json!({
            "hosts": [{ "id": "mdom_1", "host": "reply.acme.io", "own": true, "status": "active" }],
        }));
        assert_eq!(established_host(&routing), Some("reply.acme.io"));
        let legacy = hosted(json!({ "receivingHost": "acme.io" }));
        assert_eq!(established_host(&legacy), Some("acme.io"));
    }

    #[test]
    fn only_a_shared_claim_on_ses_in_our_region_may_move_to_our_own_mx() {
        let claim = |mx_host: Option<&str>, kind: &str, connected: bool| ClaimMx {
            mx_host: mx_host.map(str::to_owned),
            region: "us-east-1".to_owned(),
            claim_scope: Some("domain".to_owned()),
            builtin: false,
            connected,
            kind: Some(kind.to_owned()),
            legacy: None,
        };
        let moves = |claim: &ClaimMx| {
            transition_mx_host(Some("mx.nightmail.dev"), Some("us-east-1"), claim)
        };
        assert_eq!(
            moves(&claim(None, "shared", true)).as_deref(),
            Some("mx.nightmail.dev")
        );
        assert_eq!(
            moves(&claim(Some("mx.nightmail.dev"), "shared", true)),
            None
        );
        assert_eq!(moves(&claim(None, "byo", true)), None);
        assert_eq!(moves(&claim(None, "shared", false)), None);
        let shared = claim(None, "shared", true);
        assert_eq!(
            transition_mx_host(Some("mx.nightmail.dev"), Some("eu-west-1"), &shared),
            None
        );
        assert_eq!(transition_mx_host(None, Some("us-east-1"), &shared), None);
    }

    #[test]
    fn a_listed_host_reads_as_its_view_does() {
        let listed = |status: &str, mx_state: Option<&str>, lost_since: Option<&str>| Listed {
            id: "mdom_1".to_owned(),
            host: "acme.io".to_owned(),
            own: true,
            status: status.to_owned(),
            mx: None,
            mx_state: mx_state.map(str::to_owned),
            lost_since: lost_since.map(str::to_owned),
        };
        assert_eq!(
            host_status(&listed("disabling", None, None), None),
            "removed"
        );
        assert_eq!(host_status(&listed("failed", None, None), None), "failed");
        assert_eq!(
            host_status(&listed("waiting_for_mx", None, None), None),
            "pending"
        );
        assert_eq!(host_status(&listed("active", None, None), None), "active");
        assert_eq!(
            host_status(&listed("active", Some("mixed"), None), None),
            "mixed"
        );
        assert_eq!(
            host_status(&listed("active", None, Some("2026-01-01T00:00:00Z")), None),
            "lost"
        );
        // Hosted, the primary host's grace is the claim's.
        let claim = hosted(json!({ "receivingHost": "acme.io", "receivingState": "active" }));
        assert_eq!(
            host_status(
                &listed("active", None, Some("2026-01-01T00:00:00Z")),
                Some(&claim)
            ),
            "active"
        );
        let failed = hosted(json!({ "setupStatus": "failed" }));
        assert_eq!(
            host_status(&listed("waiting_for_mx", None, None), Some(&failed)),
            "failed"
        );
    }

    #[test]
    fn a_check_answers_the_view_with_the_fresh_report_and_the_hosts() {
        let mx = report(None, None, &[]);
        let fresh = mx.json().expect("a report");
        let item = json!({
            "id": "dom_1", "name": "acme.io", "fallbackRegion": "us-east-1", "host": null,
            "acceptSubdomains": null, "setup": null, "mxHost": null, "others": 0, "addressCount": 0,
        });
        assert_eq!(
            shown(&item).expect("a view"),
            ("acme.io".to_owned(), "us-east-1".to_owned())
        );
        let body = check_body(item, &mx, &[]).expect("a body");
        assert!(
            body.starts_with(
                r#"{"id":"dom_1","name":"acme.io","region":"us-east-1","status":"off","#
            )
        );
        assert!(body.contains(&format!(",\"mx\":{fresh},\"lastError\":null,")));
        assert!(body.ends_with(",\"hosts\":[]}"));

        let item = json!({
            "id": "dom_1", "name": "acme.io", "fallbackRegion": "us-east-1",
            "host": {
                "name": "acme.io", "receivingHost": "reply.acme.io", "region": "eu-west-1", "status": "waiting_for_mx",
                "catchAll": "store", "mx": null, "lastError": null, "enabledAt": null, "checkedAt": null, "own": true,
            },
            "acceptSubdomains": false, "setup": null, "mxHost": null, "others": 1, "addressCount": 2,
        });
        assert_eq!(
            shown(&item).expect("a view"),
            ("reply.acme.io".to_owned(), "eu-west-1".to_owned())
        );
        let listed = Listed {
            id: "mdom_1".to_owned(),
            host: "reply.acme.io".to_owned(),
            own: true,
            status: "waiting_for_mx".to_owned(),
            mx: None,
            mx_state: None,
            lost_since: None,
        };
        let entry = host_entry(&listed, host_status(&listed, None), &fresh).expect("a host");
        assert_eq!(
            entry,
            format!(r#"{{"id":"mdom_1","name":"reply.acme.io","status":"pending","mx":{fresh}}}"#)
        );
        let body = check_body(item, &mx, std::slice::from_ref(&entry)).expect("a body");
        assert!(body.contains(&format!(",\"mx\":{fresh},\"lastError\":null,")));
        assert!(body.ends_with(&format!(",\"hosts\":[{entry}]}}")));
    }

    #[test]
    fn failures_carry_what_typescript_answers() {
        let unavailable = dns_unavailable();
        assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(unavailable.code, "DOMAIN_DNS_UNAVAILABLE");
        assert!(unavailable.retryable && unavailable.retry_after.is_none());
        let moved = changed(CHANGED_WHILE_CHECKED);
        assert_eq!(moved.status, StatusCode::CONFLICT);
        assert!(moved.retryable && moved.retry_after.is_none());
        let limit = host_limit("host");
        assert_eq!(
            limit.message,
            "A domain receives on at most 20 hosts. Remove one first."
        );
        assert_eq!(limit.field, Some("host"));
        let held = taken("reply.acme.io", "acme.io", "name");
        assert_eq!(
            held.message,
            "reply.acme.io already receives mail for another domain, so it can\u{2019}t also receive for acme.io."
        );
        assert_eq!(raced().retry_after, Some("1"));
    }
}
