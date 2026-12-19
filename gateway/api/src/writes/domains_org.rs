//! R5b `w4`: region settings, receiving hosts and addresses, workspace invitations and agent setup (11 operations).
//!
//! - `configureRegion` (`api/src/ses/regions.ts`, `api/src/ses/region-state.ts configureRegion`).
//! - `updateInboundDomain`, `updateReceivingHost`, `updateInboundSubdomain`, `removeInboundSubdomain` and
//!   `updateInboundAddress` (`api/src/mailbox/routes.ts`, `api/src/domains/receiving/hosts.ts`), all behind
//!   `mailboxAuth`: an ordinary API key reaches them only as the workspace's administrator (unrestricted manage).
//! - `createWorkspaceInvitation` and `revokeWorkspaceInvitation` (`api/src/auth/workspaces.ts`): an API key is always
//!   refused, after `authenticatedCreates` claimed a create's Idempotency-Key.
//! - `startAgentDeviceAuthorization`, `pollAgentDeviceToken` and `exchangeAgentSetupToken`
//!   (`api/src/agent/setup.ts`): public, charged per client network.
//!
//! Every statement of an authenticated operation is scoped to the key's workspace and runs in one transaction; a
//! refusal rolls it back. A public operation's charges are committed on their own, as TypeScript's are, and what a
//! poll records is committed before its refusal is answered. What TypeScript leaves to other machinery stays
//! TypeScript's: `acceptSubdomains` on a self-hosted domain (it queues a reconcile), removing a subdomain on a hosted
//! installation (the claim's projection is rewritten) and an address's `aliases` and `rules` (unrouted mail is
//! claimed).

use std::collections::BTreeSet;

use axum::http::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::{Json, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, WriteTx, column};
use crate::reads::audience_campaigns::Object;
use crate::reads::client_label::client_label;
use crate::reads::inbound_domains::{
    RawClaim, RawDomain, RawHost, RawMailbox, RawSubdomain, ReceivingParent, domain_view,
    host_view, mailbox_view, receiving_parent, removed, subdomain_view,
};
use crate::reads::webhook_crypto::{constant_time_eq_hex, encode_hex, random_bytes, random_secret};
use crate::reads::workspace_identity::{discovery_target, region_catalog, region_settings_missing};
use crate::reads::{iso_any_opt, not_found};
use crate::respond::{
    CONFIGURATION_WRITE, CONFIGURATION_WRITE_WORKSPACE, Details, Failure, INBOXES_WRITE,
    INBOXES_WRITE_WORKSPACE, RECEIVING_RULES_WRITE, RECEIVING_RULES_WRITE_WORKSPACE,
};
use crate::writes::{
    AuditMeta, AuthenticatedKey, ClaimOutcome, DomainsOrgTarget, IdempotencyScope, McpAuth,
    WriteOk, begin_tx, canonical_json, claim_idempotency, create_middleware_hash, is_region_name,
    is_routing_key, is_valid_mail_address, js_len, js_trim, map_db_error, mcp_client_config_json,
    new_id, parse_metadata_json, record_audit, redact_summary, shown_prefix, unwrap_create_replay,
    value_has_nul,
};

/// `restrictedArea` of `/v1/regions`, `/v1/inbound/domains` and `/v1/inbound/addresses`.
const REGIONS_AREA: &str = "Region settings need";
const DOMAINS_AREA: &str = "Inbound domains need";
const ADDRESSES_AREA: &str = "Inbound addresses need";

/// `Number.MAX_SAFE_INTEGER`: the most `z.number().int()` takes.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// `api/src/agent/setup.ts`: `AGENT_PERMISSIONS`, `DEVICE_MINUTES`, `POLL_SECONDS`, `LIMITS`, `DEVICES_PER_MINUTE`
/// and `BUDGET`, and `api/src/brand.ts`' prefixes and `apiKeyEnv`.
const AGENT_PERMISSIONS: [&str; 3] = ["read", "send", "manage"];
const DEVICE_MINUTES: i64 = 15;
const POLL_SECONDS: u32 = 5;
const EXCHANGES_PER_MINUTE: i32 = 30;
const DEVICE_STARTS_PER_MINUTE: i32 = 30;
const POLLS_PER_MINUTE: i32 = 120;
const DEVICES_PER_MINUTE: i32 = 600;
const BUDGET: &str = "agent-setup";
const ALL_DEVICES: &str = "device:all";
const SETUP_PREFIX: &str = "nm_setup_";
const DEVICE_PREFIX: &str = "nm_device_";
const API_KEY_PREFIX: &str = "nm_";
const API_KEY_ENV: &str = "NIGHTMAIL_API_KEY";
/// `api/src/auth/user-code.ts USER_CODE_LETTERS`.
const USER_CODE_LETTERS: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";

/// api/src/core/states.ts hostRemovedSql for a `mailbox_domains` alias.
macro_rules! removed_sql {
    ($m:literal) => {
        concat!($m, ".status IN ('disabled','disabling')")
    };
}

/// api/src/core/states.ts primaryHostOrder for a `mailbox_domains` alias.
macro_rules! shown_host_order_sql {
    ($m:literal) => {
        concat!(
            "(",
            removed_sql!($m),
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
macro_rules! catch_all_sql {
    ($m:literal) => {
        concat!(
            "CASE WHEN ",
            $m,
            ".catch_all = 'store' THEN 'store' ELSE 'create_address' END"
        )
    };
}

/// How many of the workspace's addresses are on the host whose ID the expression names.
macro_rules! address_count_sql {
    ($host_id:literal) => {
        concat!(
            "(SELECT count(*)::int FROM mailboxes counted WHERE counted.workspace_id = $1::text AND counted.domain_id = ",
            $host_id,
            ")"
        )
    };
}

/// `api/src/core/states.ts receivingSetup` for a `domain_claims` alias.
macro_rules! setup_sql {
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

/// The public routes' `chargeBudget` (`api/src/core/http.ts`): `$1` the budget's workspace, `$2` its key, `$3` the
/// limit a minute. The count stops one past the limit.
static BUDGET_CHARGE: Statement = Statement::write(
    "write_w4b_budget_charge",
    &[Type::TEXT, Type::TEXT, Type::INT4],
    "INSERT INTO api_request_budgets(workspace_id, key_id, window_start, used) \
     VALUES ($1, $2, date_trunc('minute', now()), 1) \
     ON CONFLICT (workspace_id, key_id) DO UPDATE SET \
     used = CASE WHEN excluded.window_start > api_request_budgets.window_start THEN 1 \
     ELSE least(api_request_budgets.used + 1, $3::int + 1) END, \
     window_start = greatest(api_request_budgets.window_start, excluded.window_start) \
     RETURNING used",
);

/// configureRegion: `getRegionSettings(tx, workspaceId, 'update')`.
static REGION_SETTINGS_LOCK: Statement = Statement::write(
    "write_w4b_region_settings_lock",
    &[Type::TEXT],
    "SELECT default_region, enabled_regions FROM ses_installation_settings \
     WHERE workspace_id = $1 LIMIT 1 FOR UPDATE",
);

/// configureRegion disabling `$2`: queued, in-flight or uncertain mail, an active campaign, or provisioning there.
static REGION_IN_USE: Statement = Statement::write(
    "write_w4b_region_in_use",
    &[Type::TEXT, Type::TEXT],
    "SELECT (EXISTS (SELECT 1 FROM sending_emails e WHERE e.workspace_id = $1 AND e.region = $2 \
     AND e.status IN ('queued', 'attempting', 'acceptance_unknown')) \
     OR EXISTS (SELECT 1 FROM sending_campaigns c WHERE c.workspace_id = $1 AND c.draft->>'region' = $2 \
     AND c.state IN ('preparing', 'scheduled', 'sending', 'paused')) \
     OR EXISTS (SELECT 1 FROM jobs j WHERE j.workspace_id = $1 AND j.type = 'ses.provision' \
     AND j.payload->>'region' = $2 AND j.status IN ('pending', 'running'))) AS in_use",
);

/// configureRegion: the regions a discovery row exists for.
static REGION_KNOWN: Statement = Statement::write(
    "write_w4b_region_known",
    &[Type::TEXT],
    "SELECT region FROM ses_region_discovery WHERE workspace_id = $1",
);

static REGION_REMEMBER: Statement = Statement::write(
    "write_w4b_region_remember",
    &[Type::TEXT, Type::TEXT],
    "INSERT INTO ses_region_discovery(workspace_id, region) VALUES ($1, $2) ON CONFLICT DO NOTHING",
);

/// configureRegion: `$2` the enabled regions, `$3` the default.
static REGION_SETTINGS_UPDATE: Statement = Statement::write(
    "write_w4b_region_settings_update",
    &[Type::TEXT, Type::JSONB, Type::TEXT],
    "UPDATE ses_installation_settings SET enabled_regions = $2::jsonb, default_region = $3 \
     WHERE workspace_id = $1",
);

/// `regionCatalog`'s read as `reads::workspace_identity` has it: `$2` credentialFingerprint, `$3` discoveryTarget.
static REGION_CATALOG: Statement = Statement::write(
    "write_w4b_region_catalog",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    r#"SELECT s.default_region, s.enabled_regions,
  coalesce((SELECT jsonb_agg(jsonb_build_object('region', r.region, 'status', r.report->>'status',
      'lastDiscoveredAt', r.last_discovered_at::text, 'fingerprint', r.credentials_fingerprint, 'publicUrl', r.public_url,
      'provisionJobId', r.provision_job_id, 'provisionStatus', j.status, 'provisionError', j.last_error))
    FROM ses_region_discovery r
    LEFT JOIN jobs j ON j.id = r.provision_job_id AND j.workspace_id = r.workspace_id
    WHERE r.workspace_id = s.workspace_id), '[]'::jsonb) AS discoveries,
  to_jsonb(ARRAY(SELECT dj.payload->>'region' FROM jobs dj
    WHERE dj.workspace_id = s.workspace_id AND dj.type = 'ses.discover' AND dj.status IN ('pending', 'running')
      AND dj.payload->>'credentialsFingerprint' = $2::text AND dj.payload->>'publicUrl' = $3::text)) AS discovering
FROM ses_installation_settings s
WHERE s.workspace_id = $1::text
LIMIT 1"#,
);

/// `operationDomain`.
static OPERATION_DOMAIN: Statement = Statement::write(
    "write_w4b_operation_domain",
    &[Type::TEXT, Type::TEXT],
    "SELECT d.id, d.name FROM operation_domains d WHERE d.workspace_id = $1 AND d.id = $2 LIMIT 1",
);

/// updateInboundDomain: the domain's hosts, locked, in the handler's own order (its own row first).
static DOMAIN_HOSTS_LOCK: Statement = Statement::write(
    "write_w4b_domain_hosts_lock",
    &[Type::TEXT, Type::TEXT],
    concat!(
        "SELECT m.id, m.parent_id, ",
        catch_all_sql!("m"),
        " AS catch_all FROM mailbox_domains m WHERE m.workspace_id = $1 AND m.domain_id = $2 \
         ORDER BY (m.parent_id IS NOT NULL), m.created_at, m.id FOR UPDATE OF m"
    ),
);

/// updateInboundDomain: `$3` the catch-all as the database spells it, `$4` `new Date().toISOString()`.
static DOMAIN_CATCH_ALL: Statement = Statement::write(
    "write_w4b_domain_catch_all",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE mailbox_domains SET catch_all = $3, updated_at = $4::timestamptz \
     WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// `domainViews` for one domain as `reads::inbound_domains::RawDomain` reads it: `$3` whether the installation is
/// hosted, `$4` whether it sends regionally.
static DOMAIN_VIEW: Statement = Statement::write(
    "write_w4b_domain_view",
    &[Type::TEXT, Type::TEXT, Type::BOOL, Type::BOOL],
    concat!(
        "SELECT jsonb_build_object('id', d.id, 'name', d.name,
  'fallbackRegion', CASE WHEN $4::bool AND EXISTS (SELECT 1 FROM provider_connections shared WHERE shared.workspace_id = $1::text AND shared.kind = 'shared') THEN 'us-east-2' ELSE d.region END,
  'host', CASE WHEN host.id IS NOT NULL THEN jsonb_build_object('name', host.name, 'receivingHost', host.receiving_host, 'region', host.region,
    'status', host.status, 'catchAll', ",
        catch_all_sql!("host"),
        ", 'mx', host.mx::text, 'lastError', host.last_error,
    'enabledAt', host.enabled_at::text, 'checkedAt', host.checked_at::text, 'own', host.parent_id IS NULL) END,
  'acceptSubdomains', own.accept_subdomains, 'setup', claim.setup, 'mxHost', claim.mx_host,
  'others', (SELECT count(*)::int FROM mailbox_domains other
    WHERE other.workspace_id = $1::text AND other.domain_id = d.id AND other.id IS DISTINCT FROM host.id
      AND ($3::bool OR other.parent_id = own.id) AND NOT ",
        removed_sql!("other"),
        "),
  'addressCount', ",
        address_count_sql!("host.id"),
        ") AS item
FROM operation_domains d
LEFT JOIN LATERAL (
  SELECT m.id, m.name, m.receiving_host, m.region, m.status, m.catch_all, m.mx, m.last_error, m.enabled_at, m.checked_at, m.parent_id
  FROM mailbox_domains m
  WHERE m.workspace_id = $1::text AND m.domain_id = d.id AND ($3::bool OR m.parent_id IS NULL)
  ORDER BY ",
        shown_host_order_sql!("m"),
        "
  LIMIT 1
) host ON true
LEFT JOIN LATERAL (
  SELECT o.id, o.accept_subdomains
  FROM mailbox_domains o
  WHERE o.workspace_id = $1::text AND o.domain_id = d.id AND o.parent_id IS NULL
  ORDER BY ",
        shown_host_order_sql!("o"),
        "
  LIMIT 1
) own ON true
LEFT JOIN LATERAL (
  SELECT ",
        setup_sql!("dc"),
        " AS setup, dc.mx_host
  FROM domain_claims dc
  WHERE $3::bool AND dc.workspace_id = d.workspace_id AND dc.name = d.name
  LIMIT 1
) claim ON true
WHERE d.workspace_id = $1::text AND d.id = $2::text
LIMIT 1"
    ),
);

/// `updateHost`'s read: the host `$3` of the domain `$2`.
static HOST_LOCK: Statement = Statement::write(
    "write_w4b_host_lock",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "SELECT m.id, coalesce(m.receiving_host, m.name) AS host, ",
        catch_all_sql!("m"),
        " AS catch_all FROM mailbox_domains m \
         WHERE m.workspace_id = $1 AND m.domain_id = $2 AND m.id = $3 FOR NO KEY UPDATE OF m"
    ),
);

/// `updateHost`'s write: `$3` the catch-all as the database spells it, `$4` metadata, `$5` `new Date().toISOString()`.
/// Only supplied fields change.
static HOST_UPDATE: Statement = Statement::write(
    "write_w4b_host_update",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE mailbox_domains SET catch_all = coalesce($3::text, catch_all), \
     metadata = coalesce($4::jsonb, metadata), updated_at = $5::timestamptz \
     WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// `hosts.ts views` for the host `$3` as `reads::inbound_domains::RawHost` reads it and, hosted (`$4`), the claim of
/// its domain `$2` as `RawClaim` does (api/src/domains/hosted.ts hostedDomainSelect).
static HOST_VIEW: Statement = Statement::write(
    "write_w4b_host_view",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    concat!(
        "WITH target_domain AS MATERIALIZED (
  SELECT d.id, d.workspace_id, d.name, d.region
  FROM operation_domains d
  WHERE d.workspace_id = $1::text AND d.id = $2::text
  LIMIT 1
)
SELECT (SELECT jsonb_build_object('receivingState', dc.receiving_state, 'receivingHost', dc.receiving_host,
      'receivingLostSince', dc.receiving_lost_since::text, 'issue', (dc.identity->'issue')::text,
      'issueHost', CASE WHEN jsonb_typeof(dc.identity->'issue'->'host') = 'string' THEN dc.identity->'issue'->>'host' END,
      'mxHost', dc.mx_host, 'setupStatus', ",
        setup_sql!("dc"),
        "->>'status')
    FROM target_domain d
    JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id
    JOIN domain_sending_bindings b ON b.domain_id = d.id AND b.connection_id = dc.connection_id AND b.region = d.region
    JOIN regional_connections pc ON pc.id = b.connection_id AND pc.workspace_id = dc.workspace_id AND pc.region = b.region AND pc.state = 'ready'
    WHERE $4::bool
    LIMIT 1) AS claim,
  (SELECT jsonb_build_object('id', m.id, 'domainId', m.domain_id, 'name', coalesce(m.receiving_host, m.name),
      'own', m.parent_id IS NULL, 'status', m.status, 'catchAll', ",
        catch_all_sql!("m"),
        ", 'region', m.region, 'mx', m.mx::text,
      'mxState', CASE WHEN jsonb_typeof(m.mx->'state') = 'string' THEN m.mx->>'state' END,
      'issue', m.issue::text, 'lostSince', m.lost_since::text, 'addressCount', ",
        address_count_sql!("m.id"),
        ",
      'metadata', m.metadata::text, 'createdAt', m.created_at::text, 'updatedAt', m.updated_at::text)
    FROM mailbox_domains m
    WHERE m.workspace_id = $1::text AND m.id = $3::text
    LIMIT 1) AS item"
    ),
);

/// `receivingParent` and `subdomainRow` as `reads::inbound_domains` reads them: the domain `$2`, its own receiving
/// row (usable when the installation is hosted, `$4`, or the row is enabled) and the host `$3` below that row.
static SUBDOMAIN_VIEW: Statement = Statement::write(
    "write_w4b_subdomain_view",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    concat!(
        "WITH target_domain AS MATERIALIZED (
  SELECT d.id, d.workspace_id, d.name
  FROM operation_domains d
  WHERE d.workspace_id = $1::text AND d.id = $2::text
  LIMIT 1
), parent AS MATERIALIZED (
  SELECT p.id, p.region, ($4::bool OR p.status IN ('provisioning','waiting_for_mx','active')) AS usable
  FROM target_domain d
  JOIN mailbox_domains p ON p.workspace_id = d.workspace_id AND p.domain_id = d.id AND p.parent_id IS NULL
  LIMIT 1
)
SELECT (SELECT jsonb_build_object('id', d.id, 'name', d.name) FROM target_domain d) AS parent_domain,
  coalesce((SELECT p.usable FROM parent p), false) AS parent_usable,
  (SELECT p.region FROM parent p WHERE p.usable) AS parent_region,
  (SELECT dc.mx_host FROM target_domain d JOIN domain_claims dc ON dc.workspace_id = d.workspace_id AND dc.name = d.name WHERE $4::bool) AS mx_host,
  (SELECT jsonb_build_object('id', m.id, 'name', coalesce(m.receiving_host, m.name), 'cursor', m.name, 'removed', ",
        removed_sql!("m"),
        ",
      'metadata', m.metadata::text, 'mx', m.mx::text, 'catchAll', ",
        catch_all_sql!("m"),
        ", 'addressCount', ",
        address_count_sql!("m.id"),
        ",
      'createdAt', m.created_at::text, 'updatedAt', m.updated_at::text)
    FROM parent p
    JOIN mailbox_domains m ON m.workspace_id = $1::text AND m.parent_id = p.id
    WHERE p.usable AND m.id = $3::text
    LIMIT 1) AS item"
    ),
);

/// `removeHost`'s `hostRows(db, wid, domain.id, true)`: the domain's hosts and those an earlier life of it left below
/// its own row, locked, that row first.
static HOSTS_LOCK: Statement = Statement::write(
    "write_w4b_hosts_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT m.id, m.domain_id, m.name, m.receiving_host, m.parent_id, m.region::text AS region, \
     m.status::text AS status \
     FROM mailbox_domains m WHERE m.workspace_id = $1 AND (m.domain_id = $2 OR m.parent_id IN (\
     SELECT o.id FROM mailbox_domains o WHERE o.workspace_id = $1 AND o.domain_id = $2 AND o.parent_id IS NULL)) \
     ORDER BY (m.parent_id IS NOT NULL), m.created_at, m.id FOR UPDATE OF m",
);

/// `removeHost` for a host below a self-hosted domain's own row: disabled, its last MX check gone with it.
static HOST_REMOVE: Statement = Statement::write(
    "write_w4b_host_remove",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE mailbox_domains SET status = 'disabled', mx = NULL, checked_at = NULL, lost_since = NULL, \
     issue = NULL, enabled_at = NULL, updated_at = $3::timestamptz \
     WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// `rememberHostRemoval` without children (api/src/domains/claims.ts): `$2` the host, `$3` its row's domain and `$4`
/// the row it hangs off when it has no receiving host of its own, which must be enabled for the removal to count.
static HOST_REMOVAL: Statement = Statement::write(
    "write_w4b_host_removal",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO mx_removed_hosts(host, workspace_id, domain_id, removed_at) \
     SELECT h.host, $1::text, h.domain_id, clock_timestamp() FROM (\
     SELECT DISTINCT candidates.host, candidates.domain_id FROM (\
     SELECT $2::text AS host, $3::text AS domain_id \
     WHERE $4::text IS NULL OR EXISTS (SELECT FROM mailbox_domains parent WHERE parent.workspace_id = $1::text \
     AND parent.id = $4::text AND parent.status IN ('provisioning','waiting_for_mx','active'))) candidates) h \
     ORDER BY h.host, h.domain_id \
     ON CONFLICT (host, workspace_id, domain_id) DO UPDATE SET \
     removed_at = greatest(mx_removed_hosts.removed_at, excluded.removed_at)",
);

/// `mailboxFor`: the address unless its inbox is being deleted.
static ADDRESS_READ: Statement = Statement::write(
    "write_w4b_address_read",
    &[Type::TEXT, Type::TEXT],
    "SELECT b.address, b.kind::text AS kind, b.retention_mode::text AS retention_mode, \
     (b.expires_at IS NULL) AS unexpiring, \
     (b.delete_after IS NULL) AS unending FROM mailboxes b \
     WHERE b.workspace_id = $1 AND b.id = $2 \
     AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp()) LIMIT 1",
);

/// updateInboundAddress without aliases or rules: `$3` whether `key` was sent and `$4` its value, `$5` and `$6` the
/// same for `displayName`, `$7` metadata, `$8` the send limits to merge, `$9` requireDmarc, `$10`
/// `new Date().toISOString()`. Only supplied fields change.
static ADDRESS_UPDATE: Statement = Statement::write(
    "write_w4b_address_update",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
    ],
    "UPDATE mailboxes SET key = CASE WHEN $3::bool THEN $4::text ELSE key END, \
     display_name = CASE WHEN $5::bool THEN $6::text ELSE display_name END, \
     metadata = coalesce($7::jsonb, metadata), \
     send_limits = CASE WHEN $8::jsonb IS NULL THEN send_limits \
     ELSE coalesce(send_limits, '{}'::jsonb) || $8::jsonb END, \
     require_dmarc = coalesce($9::bool, require_dmarc), updated_at = $10::timestamptz \
     WHERE workspace_id = $1 AND id = $2 \
     AND (delete_after IS NULL OR delete_after > statement_timestamp()) RETURNING id",
);

/// `mailboxViews` for one address as `reads::inbound_domains::RawMailbox` reads it.
static ADDRESS_VIEW: Statement = Statement::write(
    "write_w4b_address_view",
    &[Type::TEXT, Type::TEXT],
    "SELECT jsonb_build_object('id', b.id, 'key', b.key, 'address', b.address, 'displayName', b.display_name,
  'publicAddress', (SELECT a.address FROM mailbox_addresses a WHERE a.workspace_id = $1::text AND a.mailbox_id = b.id AND a.kind = 'public' LIMIT 1),
  'aliases', coalesce((SELECT jsonb_agg(a.address) FROM mailbox_addresses a WHERE a.workspace_id = $1::text AND a.mailbox_id = b.id AND a.kind = 'alias'), '[]'::jsonb),
  'rules', b.rules::text, 'metadata', b.metadata::text, 'origin', b.origin,
  'createdAt', b.created_at::text, 'updatedAt', b.updated_at::text, 'expiresAt', b.expires_at::text,
  'threads', stats.threads, 'unread', stats.unread, 'last', stats.last,
  'perHour', (b.send_limits->'perHour')::text, 'perDay', (b.send_limits->'perDay')::text,
  'perRecipientPerHour', (b.send_limits->'perRecipientPerHour')::text, 'perThreadPer10Minutes', (b.send_limits->'perThreadPer10Minutes')::text,
  'otherLimits', CASE WHEN jsonb_typeof(b.send_limits) = 'object'
    THEN nullif((b.send_limits - 'perHour' - 'perDay' - 'perRecipientPerHour' - 'perThreadPer10Minutes')::text, '{}') END,
  'requireDmarc', b.require_dmarc, 'kind', b.kind) AS item
FROM mailboxes b
LEFT JOIN LATERAL (
  SELECT count(*)::int AS threads, (count(*) FILTER (WHERE t.unread_count > 0))::int AS unread, max(t.last_message_at)::text AS last
  FROM mailbox_threads t
  WHERE t.workspace_id = $1::text AND t.mailbox_id = b.id AND t.trashed_at IS NULL
) stats ON true
WHERE b.workspace_id = $1::text AND b.id = $2::text
LIMIT 1",
);

/// startAgentDeviceAuthorization: the prompt's setup token an agent says it held.
static SETUP_READ: Statement = Statement::write(
    "write_w4b_setup_read",
    &[Type::TEXT],
    "SELECT secret_hash, status, workspace_id, user_id, created_at::text AS created_at \
     FROM agent_setups WHERE id = $1 AND kind = 'prompt'",
);

/// exchangeAgentSetupToken: the setup token's row, locked.
static SETUP_LOCK: Statement = Statement::write(
    "write_w4b_setup_lock",
    &[Type::TEXT],
    "SELECT secret_hash, status, workspace_id, user_id, expires_at <= now() AS expired, \
     created_at::text AS created_at FROM agent_setups WHERE id = $1 AND kind = 'prompt' FOR UPDATE",
);

/// pollAgentDeviceToken: the device code's row, locked.
static DEVICE_LOCK: Statement = Statement::write(
    "write_w4b_device_lock",
    &[Type::TEXT],
    "SELECT secret_hash, status, workspace_id, user_id, client_name, poll_interval, \
     expires_at <= now() AS expired, \
     coalesce(last_polled_at > now() - make_interval(secs => poll_interval), false) AS too_soon, \
     user_code, for_workspace_id, for_user_id, for_prompt_copied_at::text AS for_prompt_copied_at, renewed_from, \
     greatest(1, round(extract(epoch FROM expires_at - now()) / 60))::int AS minutes_left \
     FROM agent_setups WHERE id = $1 AND kind = 'device' FOR UPDATE",
);

/// `startDevice`: `$2` the verifier's hash, `$3` the user code, `$4` the client's claim, `$5` when it expires, `$6`
/// to `$8` whom it asks, `$9` the expired code it replaces. No row when the user code is taken.
static DEVICE_INSERT: Statement = Statement::write(
    "write_w4b_device_insert",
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
    "INSERT INTO agent_setups(id, kind, secret_hash, user_code, client_name, poll_interval, expires_at, \
     for_workspace_id, for_user_id, for_prompt_copied_at, renewed_from) \
     VALUES ($1, 'device', $2, $3, $4, 5, $5::timestamptz, $6, $7, $8::timestamptz, $9) \
     ON CONFLICT (user_code) DO NOTHING RETURNING id",
);

/// pollAgentDeviceToken, polled too soon (RFC 8628 slow_down).
static DEVICE_SLOWER: Statement = Statement::write(
    "write_w4b_device_slower",
    &[Type::TEXT],
    "UPDATE agent_setups SET poll_interval = least(poll_interval + 5, 120), last_polled_at = now() \
     WHERE id = $1 RETURNING poll_interval",
);

static DEVICE_POLLED: Statement = Statement::write(
    "write_w4b_device_polled",
    &[Type::TEXT],
    "UPDATE agent_setups SET last_polled_at = now() WHERE id = $1",
);

/// pollAgentDeviceToken: an expired code a new one replaced.
static DEVICE_REPLACE: Statement = Statement::write(
    "write_w4b_device_replace",
    &[Type::TEXT],
    "UPDATE agent_setups SET status = 'replaced', decided_at = now() WHERE id = $1",
);

/// `issueKey`: the person behind the setup, still a member of its workspace.
static SETUP_MEMBER: Statement = Statement::write(
    "write_w4b_setup_member",
    &[Type::TEXT, Type::TEXT],
    "SELECT m.role::text AS role, w.name FROM workspace_members m JOIN workspaces w ON w.id = m.workspace_id \
     WHERE m.workspace_id = $1 AND m.user_id = $2 FOR SHARE OF m",
);

/// `issueKey`'s statement whole: the key (`$1` its ID, `$2` the workspace, `$3` its name, `$4` its hash, `$5` its
/// shown prefix), the setup's end (`$6` its ID, `$7` the client's claim) and the audit row `auditInsert` writes for
/// the person who set it up (`$8`), labelled `$9`, with the summary `$10`, the request ID `$11`, the client's network
/// `$12` and its user agent family `$13`.
static KEY_ISSUE: Statement = Statement::write(
    "write_w4b_key_issue",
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
        Type::JSONB,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "WITH issued AS (INSERT INTO api_keys(id, workspace_id, name, hash, prefix, permissions, domains, agent_setup_id, agent_client) \
     VALUES ($1, $2, $3, $4, $5, '[\"read\",\"send\",\"manage\"]'::jsonb, '[]'::jsonb, $6, $7) RETURNING id), \
     spent AS (UPDATE agent_setups SET status = 'used', used_at = now(), key_id = $1, client_name = $7 WHERE id = $6) \
     INSERT INTO audit_events(workspace_id, user_id, actor_type, actor_id, actor_label, via, action, \
     target_type, target_id, summary, reason, ticket_ref, request_id, ip_network, user_agent, internal, retain_until) \
     SELECT left($2::text, 200), left($8::text, 200), 'member', left($8::text, 200), left($9::text, 120), 'api', \
     'api_key.create', 'api_key', left($1::text, 200), \
     (SELECT CASE WHEN octet_length(s::text) > 8000 THEN jsonb_build_object('truncated', true, 'keys', \
     (SELECT jsonb_agg(k) FROM jsonb_object_keys(s) k)) ELSE s END FROM jsonb_strip_nulls($10::jsonb) s), \
     NULL, NULL, left($11::text, 64), $12::text, $13::text, false, now() + '1 year'::interval FROM issued",
);

/// `alreadyIssued`: the key a used setup token or device code gave.
static ISSUED_KEY: Statement = Statement::write(
    "write_w4b_issued_key",
    &[Type::TEXT],
    "SELECT k.id, k.name, k.prefix, s.used_at::text AS used_at, k.revoked_at::text AS revoked_at \
     FROM agent_setups s JOIN api_keys k ON k.workspace_id = s.workspace_id AND k.id = s.key_id \
     WHERE s.id = $1",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &BUDGET_CHARGE,
        &REGION_SETTINGS_LOCK,
        &REGION_IN_USE,
        &REGION_KNOWN,
        &REGION_REMEMBER,
        &REGION_SETTINGS_UPDATE,
        &REGION_CATALOG,
        &OPERATION_DOMAIN,
        &DOMAIN_HOSTS_LOCK,
        &DOMAIN_CATCH_ALL,
        &DOMAIN_VIEW,
        &HOST_LOCK,
        &HOST_UPDATE,
        &HOST_VIEW,
        &SUBDOMAIN_VIEW,
        &HOSTS_LOCK,
        &HOST_REMOVE,
        &HOST_REMOVAL,
        &ADDRESS_READ,
        &ADDRESS_UPDATE,
        &ADDRESS_VIEW,
        &SETUP_READ,
        &SETUP_LOCK,
        &DEVICE_LOCK,
        &DEVICE_INSERT,
        &DEVICE_SLOWER,
        &DEVICE_POLLED,
        &DEVICE_REPLACE,
        &SETUP_MEMBER,
        &KEY_ISSUE,
        &ISSUED_KEY,
    ]
}
/// A create's Idempotency-Key and the body `authenticatedCreates` hashes: the JSON as sent, before any schema.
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

/// `InboundCatchAll`. Only the database spells the first create_mailbox (api/src/db/mailbox.ts catchAll).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum CatchAll {
    CreateAddress,
    Store,
}

impl CatchAll {
    fn parse(value: &Value) -> Option<Self> {
        match value.as_str()? {
            "create_address" => Some(Self::CreateAddress),
            "store" => Some(Self::Store),
            _ => None,
        }
    }

    fn shown(self) -> &'static str {
        match self {
            Self::CreateAddress => "create_address",
            Self::Store => "store",
        }
    }

    fn stored(self) -> &'static str {
        match self {
            Self::CreateAddress => "create_mailbox",
            Self::Store => "store",
        }
    }
}

/// What `regionCatalog` compares a discovery with: `credentialFingerprint` and `discoveryTarget`.
pub(crate) struct Discovery {
    fingerprint: String,
    target: String,
}

/// `HostInput`: only supplied fields change.
pub(crate) struct HostPatch {
    catch_all: Option<CatchAll>,
    /// `JSON.stringify(input.metadata)`.
    metadata: Option<String>,
    /// `Object.keys(input)`, in the schema's order.
    fields: Vec<&'static str>,
}

/// updateInboundAddress's body without `aliases` and `rules`: only supplied fields change.
pub(crate) struct AddressPatch {
    /// Sent null, the key is cleared.
    key: Option<Option<String>>,
    display_name: Option<Option<String>>,
    /// `JSON.stringify(input.metadata)`.
    metadata: Option<String>,
    /// The limits to merge into the stored ones, as JSON.
    send_limits: Option<String>,
    require_dmarc: Option<bool>,
    /// `Object.keys(input)`, in the schema's order.
    fields: Vec<&'static str>,
}

pub(crate) enum Command {
    ConfigureRegion {
        region: String,
        enabled: Option<bool>,
        make_default: Option<bool>,
        discovery: Discovery,
    },
    UpdateDomain {
        id: String,
        catch_all: Option<CatchAll>,
        /// Whether `acceptSubdomains` was sent: hosted only, where it is refused.
        accept_subdomains: bool,
    },
    UpdateHost {
        domain_id: String,
        host_id: String,
        patch: HostPatch,
    },
    UpdateSubdomain {
        domain_id: String,
        subdomain_id: String,
        patch: HostPatch,
    },
    RemoveSubdomain {
        domain_id: String,
        subdomain_id: String,
    },
    UpdateAddress {
        id: String,
        patch: Box<AddressPatch>,
    },
    CreateInvitation {
        idempotency: Option<Idempotency>,
    },
    RevokeInvitation,
    StartDevice {
        /// `config.publicUrl`'s origin.
        origin: String,
        client_name: Option<String>,
        setup_token: Option<String>,
    },
    PollDevice {
        origin: String,
        device_code: String,
    },
    ExchangeSetup {
        origin: String,
        token: String,
        client_name: Option<String>,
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

/// `z.string().trim()`. Text holding U+0085, which JavaScript's `trim` keeps, is left to TypeScript.
fn zod_trim(text: &str) -> Option<&str> {
    (!text.contains('\u{85}')).then(|| js_trim(text))
}

/// A member that must be a boolean when it is sent.
fn flag(members: &Map<String, Value>, name: &str) -> Option<Option<bool>> {
    match members.get(name) {
        Some(value) => Some(Some(value.as_bool()?)),
        None => Some(None),
    }
}

/// `ConfigureRegion`: `enabled` and `makeDefault`, one of which must say something.
fn region_input(body: &[u8]) -> Option<(Option<bool>, Option<bool>)> {
    let raw = json_body(body)?;
    let supplied = members(&raw, &["enabled", "makeDefault"])?;
    let enabled = flag(supplied, "enabled")?;
    let make_default = flag(supplied, "makeDefault")?;
    (enabled.is_some() || make_default == Some(true)).then_some((enabled, make_default))
}

/// `UpdateInboundDomain`: the catch-all, and whether `acceptSubdomains` was sent.
fn domain_input(body: &[u8]) -> Option<(Option<CatchAll>, bool)> {
    let raw = json_body(body)?;
    let supplied = members(&raw, &["catchAll", "acceptSubdomains"])?;
    let catch_all = match supplied.get("catchAll") {
        Some(value) => Some(CatchAll::parse(value)?),
        None => None,
    };
    let accept_subdomains = flag(supplied, "acceptSubdomains")?.is_some();
    (catch_all.is_some() || accept_subdomains).then_some((catch_all, accept_subdomains))
}

/// `HostInput.strict()`: `catchAll` and `metadata` (an object of at most 4096 characters as JavaScript writes it).
/// updateReceivingHost needs one of them; updateInboundSubdomain takes neither too.
fn host_patch(body: &[u8], needs_one: bool) -> Option<HostPatch> {
    let raw = json_body(body)?;
    let supplied = members(&raw, &["catchAll", "metadata"])?;
    let mut fields = Vec::new();
    let catch_all = match supplied.get("catchAll") {
        Some(value) => {
            fields.push("catchAll");
            Some(CatchAll::parse(value)?)
        }
        None => None,
    };
    let metadata = match supplied.get("metadata") {
        Some(value) => {
            fields.push("metadata");
            Some(parse_metadata_json(value, 4096)?)
        }
        None => None,
    };
    (!needs_one || !fields.is_empty()).then_some(HostPatch {
        catch_all,
        metadata,
        fields,
    })
}

/// `sendLimits`: a strict partial of whole numbers from 0, the two loop guards at most 1000.
fn send_limits(value: &Value) -> Option<String> {
    let supplied = members(
        value,
        &[
            "perHour",
            "perDay",
            "perRecipientPerHour",
            "perThreadPer10Minutes",
        ],
    )?;
    let mut patch = Map::new();
    for (name, most) in [
        ("perHour", MAX_SAFE_INTEGER),
        ("perDay", MAX_SAFE_INTEGER),
        ("perRecipientPerHour", 1000),
        ("perThreadPer10Minutes", 1000),
    ] {
        if let Some(limit) = supplied.get(name) {
            let limit = limit.as_u64().filter(|limit| *limit <= most)?;
            patch.insert(name.to_owned(), Value::from(limit));
        }
    }
    serde_json::to_string(&patch).ok()
}

/// `UpdateInboundAddress`. `aliases` and `rules` claim unrouted mail and take the address lane: a body with either
/// is TypeScript's.
fn address_patch(body: &[u8]) -> Option<AddressPatch> {
    let raw = json_body(body)?;
    let supplied = members(
        &raw,
        &[
            "key",
            "displayName",
            "metadata",
            "sendLimits",
            "requireDmarc",
        ],
    )?;
    let mut fields = Vec::new();
    let key = match supplied.get("key") {
        Some(value) => {
            fields.push("key");
            Some(match value {
                Value::Null => None,
                value => {
                    let key = value.as_str()?;
                    if !is_routing_key(key) {
                        return None;
                    }
                    Some(key.to_owned())
                }
            })
        }
        None => None,
    };
    let display_name = match supplied.get("displayName") {
        Some(value) => {
            fields.push("displayName");
            Some(match value {
                Value::Null => None,
                value => {
                    let name = zod_trim(value.as_str()?)?;
                    if js_len(name) > 200 {
                        return None;
                    }
                    Some(name.to_owned())
                }
            })
        }
        None => None,
    };
    let metadata = match supplied.get("metadata") {
        Some(value) => {
            fields.push("metadata");
            Some(parse_metadata_json(value, 16_384)?)
        }
        None => None,
    };
    let send_limits = match supplied.get("sendLimits") {
        Some(value) => {
            fields.push("sendLimits");
            Some(send_limits(value)?)
        }
        None => None,
    };
    let require_dmarc = flag(supplied, "requireDmarc")?;
    if require_dmarc.is_some() {
        fields.push("requireDmarc");
    }
    Some(AddressPatch {
        key,
        display_name,
        metadata,
        send_limits,
        require_dmarc,
        fields,
    })
}

/// What `z.email()` takes: dot-separated words that end in a letter, digit, `_`, `+` or `-`, then a domain of
/// labels and a TLD of two letters or more.
fn zod_email(text: &str) -> bool {
    let Some((local, domain)) = text.rsplit_once('@') else {
        return false;
    };
    let word =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'\'' | b'+' | b'-');
    let ends_well = local
        .as_bytes()
        .last()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-'));
    if !ends_well
        || local.starts_with('.')
        || local.contains("..")
        || !local.bytes().all(|byte| word(byte) || byte == b'.')
    {
        return false;
    }
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(tld) = labels.pop() else {
        return false;
    };
    !labels.is_empty()
        && tld.len() >= 2
        && tld.bytes().all(|byte| byte.is_ascii_alphabetic())
        && labels.iter().all(|label| {
            label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// `Invite`: an email address, untrimmed, and a role. Only what both `z.email()` and the gateway's own address
/// test take is answered here.
fn invitation(body: &[u8], idempotency_key: Option<&str>) -> Option<Command> {
    let raw = json_body(body)?;
    {
        let supplied = members(&raw, &["email", "role"])?;
        let email = supplied.get("email")?.as_str()?;
        if !zod_email(email) || !is_valid_mail_address(email) {
            return None;
        }
        if !matches!(
            supplied.get("role")?.as_str()?,
            "owner" | "admin" | "member"
        ) {
            return None;
        }
    }
    Some(Command::CreateInvitation {
        idempotency: Idempotency::of(idempotency_key, raw)?,
    })
}

/// `Token`: `z.string().min(1).max(300)`, untrimmed.
fn token(value: &Value) -> Option<String> {
    let token = value.as_str()?;
    (1..=300).contains(&js_len(token)).then(|| token.to_owned())
}

/// `ClientName`: `z.string().trim().max(100).optional()`.
fn client_name(value: Option<&Value>) -> Option<Option<String>> {
    let Some(value) = value else {
        return Some(None);
    };
    let name = zod_trim(value.as_str()?)?;
    (js_len(name) <= 100).then(|| Some(name.to_owned()))
}

/// startAgentDeviceAuthorization's optional body: `client_name` and `setup_token`.
fn device_start(body: &[u8]) -> Option<(Option<String>, Option<String>)> {
    if body.is_empty() {
        return Some((None, None));
    }
    let raw = json_body(body)?;
    let supplied = members(&raw, &["client_name", "setup_token"])?;
    let setup_token = match supplied.get("setup_token") {
        Some(value) => Some(token(value)?),
        None => None,
    };
    Some((client_name(supplied.get("client_name"))?, setup_token))
}

/// pollAgentDeviceToken's body: `device_code` and, as RFC 8628 clients send it, `grant_type`.
fn device_poll(body: &[u8]) -> Option<String> {
    let raw = json_body(body)?;
    let supplied = members(&raw, &["device_code", "grant_type"])?;
    if let Some(grant) = supplied.get("grant_type")
        && grant.as_str()? != "urn:ietf:params:oauth:grant-type:device_code"
    {
        return None;
    }
    token(supplied.get("device_code")?)
}

/// exchangeAgentSetupToken's body: `token` and `client_name`.
fn setup_exchange(body: &[u8]) -> Option<(String, Option<String>)> {
    let raw = json_body(body)?;
    let supplied = members(&raw, &["token", "client_name"])?;
    Some((
        token(supplied.get("token")?)?,
        client_name(supplied.get("client_name"))?,
    ))
}

/// What the region catalog compares discoveries with. Nothing when the configuration doesn't say.
fn discovery(settings: &Owned) -> Option<Discovery> {
    if settings.ses_feedback_url_invalid {
        return None;
    }
    let public_url = settings.public_url.as_deref()?;
    Some(Discovery {
        fingerprint: settings.aws_fingerprint.clone()?,
        target: discovery_target(public_url, settings.ses_feedback_url.as_deref())?,
    })
}

/// Validates the body before authentication or any statement. Nothing for a body the schema refuses or one
/// whose answer could differ from TypeScript's: the request passes through with its bytes.
pub(crate) fn prepare(
    target: DomainsOrgTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    settings: &Owned,
) -> Option<Command> {
    match target {
        DomainsOrgTarget::ConfigureRegion(region) => {
            if !is_region_name(&region) {
                return None;
            }
            let (enabled, make_default) = region_input(body)?;
            Some(Command::ConfigureRegion {
                region,
                enabled,
                make_default,
                discovery: discovery(settings)?,
            })
        }
        DomainsOrgTarget::UpdateInboundDomain(id) => {
            // The domain's view needs to know where a hosted workspace receives.
            settings.regional_sending?;
            if settings.multi_tenant && settings.has_mx_inbound_region {
                return None;
            }
            let (catch_all, accept_subdomains) = domain_input(body)?;
            // Self-hosted, acceptSubdomains changes the receipt rule (a reconcile is queued): TypeScript's.
            if accept_subdomains && !settings.multi_tenant {
                return None;
            }
            Some(Command::UpdateDomain {
                id,
                catch_all,
                accept_subdomains,
            })
        }
        DomainsOrgTarget::UpdateReceivingHost { domain_id, host_id } => Some(Command::UpdateHost {
            domain_id,
            host_id,
            patch: host_patch(body, true)?,
        }),
        DomainsOrgTarget::UpdateInboundSubdomain {
            domain_id,
            subdomain_id,
        } => Some(Command::UpdateSubdomain {
            domain_id,
            subdomain_id,
            patch: host_patch(body, false)?,
        }),
        // Hosted, removing a host rewrites its claim's projection: TypeScript's.
        DomainsOrgTarget::RemoveInboundSubdomain {
            domain_id,
            subdomain_id,
        } => (body.is_empty() && !settings.multi_tenant).then_some(Command::RemoveSubdomain {
            domain_id,
            subdomain_id,
        }),
        DomainsOrgTarget::UpdateInboundAddress(id) => Some(Command::UpdateAddress {
            id,
            patch: Box::new(address_patch(body)?),
        }),
        DomainsOrgTarget::CreateWorkspaceInvitation => invitation(body, idempotency_key),
        DomainsOrgTarget::RevokeWorkspaceInvitation(_) => {
            body.is_empty().then_some(Command::RevokeInvitation)
        }
        DomainsOrgTarget::StartAgentDeviceAuthorization => {
            let origin = settings.public_url.clone()?;
            let (client_name, setup_token) = device_start(body)?;
            Some(Command::StartDevice {
                origin,
                client_name,
                setup_token,
            })
        }
        DomainsOrgTarget::PollAgentDeviceToken => Some(Command::PollDevice {
            origin: settings.public_url.clone()?,
            device_code: device_poll(body)?,
        }),
        DomainsOrgTarget::ExchangeAgentSetupToken => {
            let origin = settings.public_url.clone()?;
            let (token, client_name) = setup_exchange(body)?;
            Some(Command::ExchangeSetup {
                origin,
                token,
                client_name,
            })
        }
    }
}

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

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key: Option<&AuthenticatedKey>,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    match cmd {
        Command::ConfigureRegion {
            region,
            enabled,
            make_default,
            discovery,
        } => {
            let key = bearer(key)?;
            // app.ts refuses a key limited to sender domains first (unrestrictedRoute), then regions.ts access a key
            // that does not manage, then every key on a hosted installation.
            auth::require_unrestricted(&key.row, REGIONS_AREA, &CONFIGURATION_WRITE_WORKSPACE)?;
            auth::require_manage(&key.row, &CONFIGURATION_WRITE)?;
            if settings.multi_tenant {
                return Err(Failure::new(
                    StatusCode::CONFLICT,
                    "CONNECTION_MANAGED_REGION",
                    "Use the workspace sending connection to manage its AWS region.",
                ));
            }
            let read = within_tx!(db, |tx| configure_region(
                &mut tx,
                key,
                audit,
                &region,
                enabled,
                make_default,
                &discovery
            ))?;
            // As TypeScript: the change is committed before `Catalog.parse` reads the catalog.
            region_catalog(
                &read.default_region,
                read.enabled,
                read.discoveries,
                read.discovering,
                &discovery.fingerprint,
                &discovery.target,
                clock::unix_ms(),
            )
            .map(WriteOk::json)
        }
        Command::UpdateDomain {
            id,
            catch_all,
            accept_subdomains,
        } => {
            let key = bearer(key)?;
            host_admin(key)?;
            let domain = within_tx!(db, |tx| update_domain(
                &mut tx,
                settings,
                key,
                audit,
                &id,
                catch_all,
                accept_subdomains
            ))?;
            // As TypeScript: the change is committed before `domainViews` reads it.
            domain_view(&domain).map(WriteOk::json)
        }
        Command::UpdateHost {
            domain_id,
            host_id,
            patch,
        } => {
            let key = bearer(key)?;
            host_admin(key)?;
            let (host, claim) = within_tx!(db, |tx| update_receiving_host(
                &mut tx, settings, key, audit, &domain_id, &host_id, &patch
            ))?;
            host_view(&host, claim.as_ref()).map(WriteOk::json)
        }
        Command::UpdateSubdomain {
            domain_id,
            subdomain_id,
            patch,
        } => {
            let key = bearer(key)?;
            host_admin(key)?;
            let (parent, host) = within_tx!(db, |tx| update_subdomain(
                &mut tx,
                settings,
                key,
                audit,
                &domain_id,
                &subdomain_id,
                &patch
            ))?;
            subdomain_view(&host, &parent).map(WriteOk::json)
        }
        Command::RemoveSubdomain {
            domain_id,
            subdomain_id,
        } => {
            let key = bearer(key)?;
            host_admin(key)?;
            let (parent, host) = within_tx!(db, |tx| remove_subdomain(
                &mut tx,
                settings,
                key,
                audit,
                &domain_id,
                &subdomain_id
            ))?;
            subdomain_view(&host, &parent).map(WriteOk::json)
        }
        Command::UpdateAddress { id, patch } => {
            let key = bearer(key)?;
            auth::require_mailbox_admin(
                &key.row,
                &key.id,
                ADDRESSES_AREA,
                &INBOXES_WRITE,
                &INBOXES_WRITE_WORKSPACE,
            )?;
            let address = within_tx!(db, |tx| update_address(&mut tx, key, audit, &id, &patch))?;
            mailbox_view(&address).map(WriteOk::json)
        }
        Command::CreateInvitation { idempotency } => {
            let key = bearer(key)?;
            let refusal = member_admin_refusal(settings);
            // With a key, authenticatedCreates claims it before the handler refuses; the refusal releases it.
            let Some(idempotency) = idempotency else {
                return Err(refusal);
            };
            within_tx!(db, |tx| refuse_claimed(
                &mut tx,
                key,
                path,
                &idempotency,
                refusal
            ))
        }
        Command::RevokeInvitation => {
            bearer(key)?;
            Err(member_admin_refusal(settings))
        }
        Command::StartDevice {
            origin,
            client_name,
            setup_token,
        } => {
            from_network(db, audit, "device", DEVICE_STARTS_PER_MINUTE).await?;
            limited(
                db,
                ALL_DEVICES,
                DEVICES_PER_MINUTE,
                "Too many agents are starting the device flow right now. Retry in a minute.",
            )
            .await?;
            let client = client_claim(client_name.as_deref());
            let device = within_tx!(db, |tx| start_asked_device(
                &mut tx,
                &origin,
                client.as_deref(),
                setup_token.as_deref()
            ))?;
            written(&device).map(WriteOk::json)
        }
        Command::PollDevice {
            origin,
            device_code,
        } => {
            from_network(db, audit, "poll", POLLS_PER_MINUTE).await?;
            let Some((row_id, hash)) = read_secret(DEVICE_PREFIX, &device_code) else {
                return Err(device_invalid());
            };
            // The poll is recorded even when it is refused (slow_down), so the transaction says what to answer.
            let polled = within_tx!(db, |tx| poll_device(
                &mut tx, audit, &origin, &row_id, &hash
            ))?;
            issued_view(&origin, &polled?).map(WriteOk::json)
        }
        Command::ExchangeSetup {
            origin,
            token,
            client_name,
        } => {
            from_network(db, audit, "exchange", EXCHANGES_PER_MINUTE).await?;
            let Some((row_id, hash)) = read_secret(SETUP_PREFIX, &token) else {
                return Err(setup_invalid());
            };
            let client = client_claim(client_name.as_deref());
            let exchanged = within_tx!(db, |tx| exchange_setup(
                &mut tx,
                audit,
                &row_id,
                &hash,
                client.as_deref()
            ))?;
            match exchanged {
                Exchanged::Issued(issued) => issued_view(&origin, &issued).map(WriteOk::json),
                Exchanged::Spent { replaced, asker } => {
                    Err(spent_setup(db, &origin, client.as_deref(), replaced, &asker).await?)
                }
            }
        }
    }
}

/// The authenticated routes' key: `writes::execute` hands one over for every operation that is not public.
fn bearer(key: Option<&AuthenticatedKey>) -> Result<&AuthenticatedKey, Failure> {
    key.ok_or_else(Failure::internal)
}

/// `hostAdmin` for a workspace API key: `mailboxAuth`'s administrator. `lasting` only refuses agent tokens.
fn host_admin(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_mailbox_admin(
        &key.row,
        &key.id,
        DOMAINS_AREA,
        &RECEIVING_RULES_WRITE,
        &RECEIVING_RULES_WRITE_WORKSPACE,
    )
}

fn fielded(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: Option<&'static str>,
) -> Failure {
    let mut failure = Failure::new(status, code, message);
    failure.field = field;
    failure
}

fn put<T: Serialize + ?Sized>(object: &mut Object, name: &str, value: &T) -> Result<(), Failure> {
    object.member(name, value).ok_or_else(Failure::internal)
}

fn written<T: Serialize>(value: &T) -> Result<String, Failure> {
    serde_json::to_string(value).map_err(|_| Failure::internal())
}

/// A column that holds one JSON object, or nothing when its row was not found.
fn found<T: DeserializeOwned>(row: &Row, name: &str) -> Result<Option<T>, Failure> {
    column::<Option<Value>>(row, name)?
        .map(|value| serde_json::from_value(value).map_err(|_| Failure::internal()))
        .transpose()
}

// ---------- PUT /v1/regions/{region} ----------

/// What `regionCatalog` read inside the transaction.
struct CatalogRead {
    default_region: String,
    enabled: Value,
    discoveries: Value,
    discovering: Value,
}

/// `configureRegion` and its `region.configure` audit row.
async fn configure_region(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    region: &str,
    enabled: Option<bool>,
    make_default: Option<bool>,
    discovery: &Discovery,
) -> Result<CatalogRead, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&REGION_SETTINGS_LOCK, &[&workspace])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(region_settings_missing());
    };
    let default_region: String = column(row, "default_region")?;
    let Json(stored): Json<Vec<String>> = column(row, "enabled_regions")?;
    let makes_default = make_default == Some(true);
    let regions = if enabled == Some(false) {
        if default_region == region || makes_default {
            return Err(Failure::new(
                StatusCode::CONFLICT,
                "REGION_DEFAULT_REQUIRED",
                "Choose another default region before disabling this one.",
            ));
        }
        let used = tx
            .query(&REGION_IN_USE, &[&workspace, &region])
            .await
            .map_err(map_db_error)?;
        let in_use = match used.first() {
            Some(row) => column::<bool>(row, "in_use")?,
            None => return Err(Failure::internal()),
        };
        if in_use {
            return Err(Failure::new(
                StatusCode::CONFLICT,
                "REGION_IN_USE",
                "This region has queued, in-flight, or uncertain work. Resolve it before disabling the region.",
            ));
        }
        stored
            .into_iter()
            .filter(|value| value != region)
            .collect::<Vec<String>>()
    } else if enabled == Some(true) || makes_default {
        // [...new Set([...enabled, region])]
        let mut unique: Vec<String> = Vec::with_capacity(stored.len() + 1);
        for value in stored.into_iter().chain([region.to_owned()]) {
            if !unique.contains(&value) {
                unique.push(value);
            }
        }
        unique
    } else {
        stored
    };
    let known = tx
        .query(&REGION_KNOWN, &[&workspace])
        .await
        .map_err(map_db_error)?;
    let mut configured: BTreeSet<String> = regions.iter().cloned().collect();
    for row in &known {
        configured.insert(column(row, "region")?);
    }
    configured.insert(region.to_owned());
    if configured.len() > 40 {
        return Err(Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "REGION_LIMIT_EXCEEDED",
            "At most 40 SES regions may be configured.",
        ));
    }
    tx.query(&REGION_REMEMBER, &[&workspace, &region])
        .await
        .map_err(map_db_error)?;
    let next_default = if makes_default {
        region
    } else {
        default_region.as_str()
    };
    tx.query(
        &REGION_SETTINGS_UPDATE,
        &[&workspace, &Json(&regions), &next_default],
    )
    .await
    .map_err(map_db_error)?;
    let rows = tx
        .query(
            &REGION_CATALOG,
            &[&workspace, &discovery.fingerprint, &discovery.target],
        )
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(region_settings_missing());
    };
    let read = CatalogRead {
        default_region: column(row, "default_region")?,
        enabled: column(row, "enabled_regions")?,
        discoveries: column(row, "discoveries")?,
        discovering: column(row, "discovering")?,
    };
    let mut after = Map::new();
    if let Some(enabled) = enabled {
        after.insert("enabled".to_owned(), Value::Bool(enabled));
    }
    if let Some(make_default) = make_default {
        after.insert("makeDefault".to_owned(), Value::Bool(make_default));
    }
    after.insert(
        "defaultRegion".to_owned(),
        Value::String(read.default_region.clone()),
    );
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "region.configure",
        Some("region"),
        Some(region),
        &json!({ "after": after }),
    )
    .await
    .map_err(map_db_error)?;
    Ok(read)
}

// ---------- /v1/inbound/domains ----------

/// `operationDomain`: the workspace's domain's name.
async fn operation_domain(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
) -> Result<String, Failure> {
    let rows = tx
        .query(&OPERATION_DOMAIN, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    match rows.first() {
        Some(row) => column(row, "name"),
        None => Err(not_found("Domain")),
    }
}

/// updateInboundDomain: the catch-all of the host the handler's `primaryHost` picks (hosted, the first row in its own
/// order; self-hosted, the domain's own row), with an `inbound_domain.update` audit row.
async fn update_domain(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
    catch_all: Option<CatchAll>,
    accept_subdomains: bool,
) -> Result<RawDomain, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let name = operation_domain(tx, workspace, id).await?;
    if settings.multi_tenant && accept_subdomains {
        return Err(fielded(
            StatusCode::CONFLICT,
            "HOSTED_RECEIVING_MANAGED",
            format!(
                "Hosted, each receiving host is added on its own rather than every subdomain at once: add one with POST /v1/inbound/domains/{id}/hosts and {{\"name\":\"<subdomain>\"}}, and leave acceptSubdomains out."
            ),
            Some("acceptSubdomains"),
        ));
    }
    let Some(catch_all) = catch_all else {
        return Err(Failure::internal());
    };
    let rows = tx
        .query(&DOMAIN_HOSTS_LOCK, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let mut shown = None;
    for row in &rows {
        let parent: Option<String> = column(row, "parent_id")?;
        if settings.multi_tenant || parent.is_none() {
            shown = Some(row);
            break;
        }
    }
    // The domain has never received (no receiving host of its own): there is no catch-all to change yet.
    let Some(host) = shown else {
        let message = if settings.multi_tenant {
            format!(
                "{name} doesn\u{2019}t receive mail yet, so it has no catch-all to change. Turn receiving on with POST /v1/inbound/domains/{id}/enable (or create an address on it), then send this again."
            )
        } else {
            format!(
                "{name} doesn\u{2019}t receive mail yet, so it has no catch-all to change. Enable receiving with POST /v1/inbound/domains/{id}/enable, then send this again."
            )
        };
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "MAILBOX_DOMAIN_NOT_ENABLED",
            message,
        ));
    };
    let host_id: String = column(host, "id")?;
    let before: String = column(host, "catch_all")?;
    let now = clock::now_iso();
    tx.query(
        &DOMAIN_CATCH_ALL,
        &[&workspace, &host_id, &catch_all.stored(), &now],
    )
    .await
    .map_err(map_db_error)?;
    let summary = json!({
        "fields": ["catchAll"],
        "before": { "catchAll": before },
        "after": { "catchAll": catch_all.shown() },
    });
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "inbound_domain.update",
        Some("domain"),
        Some(id),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    let regional = settings.regional_sending == Some(true);
    let rows = tx
        .query(
            &DOMAIN_VIEW,
            &[&workspace, &id, &settings.multi_tenant, &regional],
        )
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    found::<RawDomain>(row, "item")?.ok_or_else(Failure::internal)
}

/// `updateHost`'s transaction: the supplied fields and an `inbound_host.update` audit row.
async fn update_host(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    domain_id: &str,
    host_id: &str,
    patch: &HostPatch,
) -> Result<(), Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&HOST_LOCK, &[&workspace, &domain_id, &host_id])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("Receiving host"));
    };
    let name: String = column(row, "host")?;
    let before: String = column(row, "catch_all")?;
    let stored = patch.catch_all.map(CatchAll::stored);
    let now = clock::now_iso();
    tx.query(
        &HOST_UPDATE,
        &[&workspace, &host_id, &stored, &patch.metadata, &now],
    )
    .await
    .map_err(map_db_error)?;
    let mut after = Map::new();
    after.insert("name".to_owned(), Value::String(name));
    if let Some(catch_all) = patch.catch_all {
        after.insert(
            "catchAll".to_owned(),
            Value::String(catch_all.shown().to_owned()),
        );
    }
    let summary = json!({
        "fields": patch.fields,
        "before": { "catchAll": before },
        "after": after,
    });
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "inbound_host.update",
        Some("inbound_host"),
        Some(host_id),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// updateReceivingHost: the host as `hostView` shows it and, hosted, its domain's claim.
async fn update_receiving_host(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    domain_id: &str,
    host_id: &str,
    patch: &HostPatch,
) -> Result<(RawHost, Option<RawClaim>), Failure> {
    let workspace = key.row.workspace_id.as_str();
    operation_domain(tx, workspace, domain_id).await?;
    update_host(tx, key, audit, domain_id, host_id, patch).await?;
    let rows = tx
        .query(
            &HOST_VIEW,
            &[&workspace, &domain_id, &host_id, &settings.multi_tenant],
        )
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let host = found::<RawHost>(row, "item")?.ok_or_else(Failure::internal)?;
    Ok((host, found::<RawClaim>(row, "claim")?))
}

/// `receivingParent` and `subdomainRow`: no such domain, a domain whose own row doesn't receive, or no such host
/// below that row.
async fn subdomain(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    workspace: &str,
    domain_id: &str,
    subdomain_id: &str,
) -> Result<(ReceivingParent, RawSubdomain), Failure> {
    let rows = tx
        .query(
            &SUBDOMAIN_VIEW,
            &[
                &workspace,
                &domain_id,
                &subdomain_id,
                &settings.multi_tenant,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let parent = receiving_parent(row, settings.multi_tenant)?;
    let host = found::<RawSubdomain>(row, "item")?.ok_or_else(|| not_found("Subdomain"))?;
    Ok((parent, host))
}

/// updateInboundSubdomain: `updateHost` on a host below the domain's own row.
async fn update_subdomain(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    domain_id: &str,
    subdomain_id: &str,
    patch: &HostPatch,
) -> Result<(ReceivingParent, RawSubdomain), Failure> {
    let workspace = key.row.workspace_id.as_str();
    let (parent, _) = subdomain(tx, settings, workspace, domain_id, subdomain_id).await?;
    update_host(tx, key, audit, &parent.domain.id, subdomain_id, patch).await?;
    subdomain(tx, settings, workspace, domain_id, subdomain_id).await
}

/// removeInboundSubdomain on a self-hosted installation: `removeHost` for a host below the domain's own row. It is
/// disabled with its last MX check, the removal is remembered and an `inbound_host.delete` audit row is written;
/// a host removed already is left as it is.
async fn remove_subdomain(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    domain_id: &str,
    subdomain_id: &str,
) -> Result<(ReceivingParent, RawSubdomain), Failure> {
    let workspace = key.row.workspace_id.as_str();
    let (parent, _) = subdomain(tx, settings, workspace, domain_id, subdomain_id).await?;
    let domain = parent.domain.id.as_str();
    let rows = tx
        .query(&HOSTS_LOCK, &[&workspace, &domain])
        .await
        .map_err(map_db_error)?;
    let mut target = None;
    for row in &rows {
        if column::<String>(row, "id")? == subdomain_id {
            target = Some(row);
            break;
        }
    }
    let Some(row) = target else {
        return Err(not_found("Receiving host"));
    };
    let status: String = column(row, "status")?;
    if !removed(&status) {
        let receiving_host: Option<String> = column(row, "receiving_host")?;
        let parent_id: Option<String> = column(row, "parent_id")?;
        let region: String = column(row, "region")?;
        let row_domain: String = column(row, "domain_id")?;
        let name: String = column(row, "name")?;
        // rememberHostRemoval: a host without a receiving host of its own counts only while the row above it is enabled.
        let inherits = receiving_host.as_deref().is_none_or(str::is_empty);
        let above = parent_id.filter(|id| inherits && !id.is_empty());
        let host = receiving_host.unwrap_or(name);
        let now = clock::now_iso();
        tx.query(&HOST_REMOVE, &[&workspace, &subdomain_id, &now])
            .await
            .map_err(map_db_error)?;
        if region != "sandbox" {
            tx.query(&HOST_REMOVAL, &[&workspace, &host, &row_domain, &above])
                .await
                .map_err(map_db_error)?;
        }
        let summary = json!({
            "before": { "domainId": domain, "name": host, "status": status },
        });
        record_audit(
            tx,
            workspace,
            &key.id,
            audit,
            "inbound_host.delete",
            Some("inbound_host"),
            Some(subdomain_id),
            &summary,
        )
        .await
        .map_err(map_db_error)?;
    }
    subdomain(tx, settings, workspace, domain_id, subdomain_id).await
}

// ---------- PATCH /v1/inbound/addresses/{addressId} ----------

/// updateInboundAddress without aliases or rules. A persistent inbox takes an address's edits except `sendLimits`,
/// and only from the workspace itself (never an agent's key); an address with no expiry gets an `address.update`
/// audit row.
async fn update_address(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
    patch: &AddressPatch,
) -> Result<RawMailbox, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let absent = || not_found("Receiving address");
    let rows = tx
        .query(&ADDRESS_READ, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(absent());
    };
    let address: String = column(row, "address")?;
    let unexpiring: bool = column(row, "unexpiring")?;
    if column::<String>(row, "kind")? == "inbox" {
        let persistent = unexpiring
            && column::<bool>(row, "unending")?
            && column::<String>(row, "retention_mode")? == "forever";
        if !persistent || key.row.agent_setup {
            return Err(Failure::new(
                StatusCode::CONFLICT,
                "MANAGED_INBOX",
                "Use the inbox endpoint to edit a managed inbox.",
            ));
        }
        if patch.send_limits.is_some() {
            return Err(fielded(
                StatusCode::CONFLICT,
                "MANAGED_INBOX",
                "An inbox\u{2019}s sending is set when it is created (send.enabled) and can\u{2019}t be changed here.",
                Some("sendLimits"),
            ));
        }
    }
    let key_sent = patch.key.is_some();
    let new_key = patch.key.as_ref().and_then(|key| key.as_deref());
    let name_sent = patch.display_name.is_some();
    let new_name = patch.display_name.as_ref().and_then(|name| name.as_deref());
    let now = clock::now_iso();
    let updated = tx
        .query(
            &ADDRESS_UPDATE,
            &[
                &workspace,
                &id,
                &key_sent,
                &new_key,
                &name_sent,
                &new_name,
                &patch.metadata,
                &patch.send_limits,
                &patch.require_dmarc,
                &now,
            ],
        )
        .await
        .map_err(map_db_error)?;
    // An inbox ended since it was read keeps its row until it is erased: nothing is attached to it.
    if updated.is_empty() {
        return Err(absent());
    }
    if unexpiring {
        let mut after = Map::new();
        after.insert("address".to_owned(), Value::String(address));
        if let Some(Some(key)) = &patch.key {
            after.insert("key".to_owned(), Value::String(key.clone()));
        }
        if let Some(require_dmarc) = patch.require_dmarc {
            after.insert("requireDmarc".to_owned(), Value::Bool(require_dmarc));
        }
        record_audit(
            tx,
            workspace,
            &key.id,
            audit,
            "address.update",
            Some("address"),
            Some(id),
            &json!({ "fields": patch.fields, "after": after }),
        )
        .await
        .map_err(map_db_error)?;
    }
    let rows = tx
        .query(&ADDRESS_VIEW, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    found::<RawMailbox>(row, "item")?.ok_or_else(Failure::internal)
}

// ---------- /v1/workspaces/current/invitations ----------

/// `memberAdmin` for an API key: no such endpoint on a self-hosted installation, and hosted only a person.
fn member_admin_refusal(settings: &Owned) -> Failure {
    if settings.multi_tenant {
        auth::dashboard_auth_required()
    } else {
        not_found("Endpoint")
    }
}

/// `authenticatedCreates` around a handler that refuses: the claim (a key in use or used for another body is its
/// own refusal, a finished request's answer is replayed), then the refusal, which releases it.
async fn refuse_claimed(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    route: &str,
    idempotency: &Idempotency,
    refusal: Failure,
) -> Result<WriteOk, Failure> {
    let scope = IdempotencyScope {
        workspace_id: &key.row.workspace_id,
        actor_key_id: &key.id,
        path: route,
        key: &idempotency.key,
    };
    let hash =
        create_middleware_hash(&idempotency.raw_body, &key.row).ok_or_else(Failure::internal)?;
    match claim_idempotency(tx, &scope, &hash).await? {
        ClaimOutcome::Owned => Err(refusal),
        ClaimOutcome::Replayed(stored) => unwrap_create_replay(stored, route, StatusCode::CREATED),
    }
}

// ---------- /v1/agent ----------

/// `chargeBudget`: whether the budget's key is within its limit this minute.
async fn charge(tx: &mut WriteTx<'_>, key: &str, limit: i32) -> Result<bool, Failure> {
    let rows = tx
        .query(&BUDGET_CHARGE, &[&BUDGET, &key, &limit])
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    Ok(column::<i32>(row, "used")? <= limit)
}

/// `limited`: one charge, committed on its own, or 429 with Retry-After.
async fn limited(
    db: &Database,
    key: &str,
    limit: i32,
    message: &'static str,
) -> Result<(), Failure> {
    let allowed: Result<bool, Failure> = within_tx!(db, |tx| charge(&mut tx, key, limit));
    if allowed? {
        return Ok(());
    }
    Err(Failure::new(
        StatusCode::TOO_MANY_REQUESTS,
        "AGENT_SETUP_RATE_LIMITED",
        message,
    )
    .retry("60"))
}

/// `fromNetwork`: charges the caller's client network (IPv4 /24, IPv6 /48) for one public agent setup request.
async fn from_network(
    db: &Database,
    audit: &AuditMeta,
    lane: &str,
    limit: i32,
) -> Result<(), Failure> {
    let network = audit.ip_network.as_deref().unwrap_or("unknown");
    limited(
        db,
        &format!("{lane}:{network}"),
        limit,
        "Too many agent setup requests from this network. Retry in a minute.",
    )
    .await
}

/// `clientClaim`: what the agent says it is, as one short line of at most 100 characters, or nothing.
fn client_claim(name: Option<&str>) -> Option<String> {
    let claim: String = client_label(name).chars().take(100).collect();
    (!claim.is_empty()).then_some(claim)
}

fn lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// `readSecret`: the row a presented secret names and its verifier's hash, or nothing for anything not shaped like
/// one of ours. U+0085 is not white space to JavaScript's `trim`, so text holding it never is.
fn read_secret(prefix: &str, value: &str) -> Option<(String, String)> {
    if value.contains('\u{85}') {
        return None;
    }
    let (selector, verifier) = js_trim(value).strip_prefix(prefix)?.split_once('.')?;
    (lower_hex(selector, 32) && lower_hex(verifier, 64))
        .then(|| (format!("ags_{selector}"), auth::digest(verifier)))
}

/// `newSecret`: a new row's ID, the secret that names it and its verifier's hash.
fn new_secret(prefix: &str) -> Result<(String, String, String), Failure> {
    let row_id = new_id("ags");
    let verifier = encode_hex(&random_bytes::<32>()?);
    let selector = row_id.strip_prefix("ags_").ok_or_else(Failure::internal)?;
    let secret = format!("{prefix}{selector}.{verifier}");
    let hash = auth::digest(&verifier);
    Ok((row_id, secret, hash))
}

/// `newUserCode`: eight of twenty consonants, each from a byte below 240 so none is likelier than another.
fn new_user_code() -> Result<String, Failure> {
    let mut code = String::with_capacity(8);
    while code.len() < 8 {
        for byte in random_bytes::<16>()? {
            if byte < 240
                && code.len() < 8
                && let Some(letter) = USER_CODE_LETTERS.get(usize::from(byte % 20))
            {
                code.push(char::from(*letter));
            }
        }
    }
    Ok(code)
}

/// `shownCode`: BCDF-GHJK.
fn shown_code(code: &str) -> String {
    match code.split_at_checked(4) {
        Some((head, tail)) => format!("{head}-{tail}"),
        None => format!("{code}-"),
    }
}

/// `approvalLink`: the /connect link with the user code filled in.
fn approval_link(origin: &str, code: &str) -> String {
    format!(
        "{origin}/connect?code={}",
        shown_code(&code.replacen('-', "", 1))
    )
}

/// `freshPrompt`.
fn fresh_prompt(origin: &str) -> String {
    format!(
        "a fresh copy of the agent prompt (Copy agent prompt, in Nightmail at {origin}/docs#agent-prompt), whose setup token connects you in seconds"
    )
}

/// `askToOpen`: the link alone on its line.
fn ask_to_open(origin: &str, code: &str) -> String {
    format!(
        "show the person this link, on its own line, and ask them to open it and approve you:\n{}\n",
        approval_link(origin, code)
    )
}

/// `agentKeyName`: the client the agent named, cut to fit a key name's 100 characters, or "Agent", and the day.
fn agent_key_name(client: Option<&str>, day: &str) -> String {
    let chars: Vec<char> = client.unwrap_or("Agent").chars().collect();
    let named: String = if chars.len() > 81 {
        chars.iter().take(80).chain([&'\u{2026}']).collect()
    } else {
        chars.iter().collect()
    };
    format!("{named}, set up {day}")
}

/// startAgentDeviceAuthorization's answer (RFC 8628 section 3.2), members in TypeScript's order.
#[derive(Serialize)]
struct Device {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: String,
    expires_in: i64,
    interval: u32,
    #[serde(rename = "nextStep")]
    next_step: String,
}

/// Whom a device code asks: the person and workspace of the setup token the agent held.
struct Asker {
    workspace_id: Option<String>,
    user_id: Option<String>,
    copied_at: Option<String>,
}

/// `startDevice`: a new device code, its user code drawn again while one is taken.
async fn start_device(
    tx: &mut WriteTx<'_>,
    origin: &str,
    client: Option<&str>,
    asker: Option<&Asker>,
    renewed_from: Option<&str>,
) -> Result<Device, Failure> {
    let (row_id, secret, hash) = new_secret(DEVICE_PREFIX)?;
    let expires_at =
        clock::iso(clock::unix_ms() + DEVICE_MINUTES * 60_000).ok_or_else(Failure::internal)?;
    let for_workspace = asker.and_then(|asker| asker.workspace_id.as_deref());
    let for_user = asker.and_then(|asker| asker.user_id.as_deref());
    let copied_at = asker.and_then(|asker| asker.copied_at.as_deref());
    for _attempt in 0..5 {
        let code = new_user_code()?;
        let made = tx
            .query(
                &DEVICE_INSERT,
                &[
                    &row_id,
                    &hash,
                    &code,
                    &client,
                    &expires_at,
                    &for_workspace,
                    &for_user,
                    &copied_at,
                    &renewed_from,
                ],
            )
            .await
            .map_err(map_db_error)?;
        if made.is_empty() {
            continue;
        }
        let link = approval_link(origin, &code);
        let shown = shown_code(&code);
        let waiting = if asker.is_some() {
            ", and their dashboard shows you waiting"
        } else {
            ""
        };
        let next_step = format!(
            "Now {}They sign in, check that the code {shown} matches and approve. It works for {DEVICE_MINUTES} minutes{waiting}. Meanwhile poll POST /v1/agent/device/token with this device_code every {POLL_SECONDS} seconds until it returns your key. If they'd rather, they can give you {}.",
            ask_to_open(origin, &code),
            fresh_prompt(origin)
        );
        return Ok(Device {
            device_code: secret,
            user_code: shown,
            verification_uri: link.split('?').next().unwrap_or_default().to_owned(),
            verification_uri_complete: link,
            expires_in: DEVICE_MINUTES * 60,
            interval: POLL_SECONDS,
            next_step,
        });
    }
    let mut busy = Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "AGENT_SETUP_BUSY",
        "Couldn\u{2019}t issue a code. Retry.",
    );
    busy.retryable = true;
    Err(busy)
}

/// startAgentDeviceAuthorization after its charges: a setup token that never gave a key names whom the code asks.
async fn start_asked_device(
    tx: &mut WriteTx<'_>,
    origin: &str,
    client: Option<&str>,
    setup_token: Option<&str>,
) -> Result<Device, Failure> {
    let mut asker = None;
    if let Some(setup_token) = setup_token {
        let invalid = || {
            fielded(
                StatusCode::BAD_REQUEST,
                "SETUP_TOKEN_INVALID",
                "This setup token is not valid. Leave setup_token out to start a device code without it.",
                Some("setup_token"),
            )
        };
        let Some((row_id, hash)) = read_secret(SETUP_PREFIX, setup_token) else {
            return Err(invalid());
        };
        let rows = tx
            .query(&SETUP_READ, &[&row_id])
            .await
            .map_err(map_db_error)?;
        let row = rows.first();
        let stored: Option<String> = match row {
            Some(row) => Some(column(row, "secret_hash")?),
            None => None,
        };
        // Compared in constant time, against a stand-in when there is no row.
        let (true, Some(row)) = (constant_time_eq_hex(stored.as_deref(), &hash), row) else {
            return Err(invalid());
        };
        if column::<String>(row, "status")? != "used" {
            asker = Some(Asker {
                workspace_id: column(row, "workspace_id")?,
                user_id: column(row, "user_id")?,
                copied_at: column(row, "created_at")?,
            });
        }
    }
    start_device(tx, origin, client, asker.as_ref(), None).await
}

/// The setup a key is issued for.
struct Setup<'a> {
    id: &'a str,
    workspace_id: Option<&'a str>,
    user_id: Option<&'a str>,
    client: Option<&'a str>,
    device: bool,
}

struct Issued {
    key: String,
    key_id: String,
    name: String,
    workspace_id: String,
    workspace_name: String,
}

/// `issueKey`: the agent's key, for a setup the person behind it still may make (an owner or admin of its
/// workspace, checked now), written with the setup's end and an audit row naming that person. Nothing when they
/// no longer may.
async fn issue_key(
    tx: &mut WriteTx<'_>,
    audit: &AuditMeta,
    setup: &Setup<'_>,
) -> Result<Option<Issued>, Failure> {
    let rows = tx
        .query(&SETUP_MEMBER, &[&setup.workspace_id, &setup.user_id])
        .await
        .map_err(map_db_error)?;
    let Some(member) = rows.first() else {
        return Ok(None);
    };
    let role: String = column(member, "role")?;
    let (true, Some(workspace_id), Some(user_id)) = (
        role == "owner" || role == "admin",
        setup.workspace_id,
        setup.user_id,
    ) else {
        return Ok(None);
    };
    let workspace_name: String = column(member, "name")?;
    let key = random_secret(API_KEY_PREFIX)?;
    let key_id = new_id("key");
    let key_hash = auth::digest(&key);
    let prefix = shown_prefix(&key);
    let today = clock::now_iso();
    let name = agent_key_name(setup.client, today.get(..10).ok_or_else(Failure::internal)?);
    let (flow, label) = if setup.device {
        ("device", "Agent setup (device code)")
    } else {
        ("prompt", "Agent setup (prompt)")
    };
    let mut after = Map::new();
    after.insert("name".to_owned(), Value::String(name.clone()));
    after.insert("permissions".to_owned(), json!(AGENT_PERMISSIONS));
    after.insert("domains".to_owned(), json!([]));
    after.insert(
        "prefix".to_owned(),
        Value::String(prefix.chars().take(9).collect()),
    );
    after.insert("agentSetup".to_owned(), Value::String(setup.id.to_owned()));
    after.insert("flow".to_owned(), Value::String(flow.to_owned()));
    if let Some(client) = setup.client {
        after.insert("client".to_owned(), Value::String(client.to_owned()));
    }
    let summary = redact_summary(&json!({ "after": after }), 0);
    let request_id = audit.request_id.to_string();
    let ip_network = audit.ip_network.as_deref();
    let user_agent = audit.user_agent.as_deref();
    tx.query(
        &KEY_ISSUE,
        &[
            &key_id,
            &workspace_id,
            &name,
            &key_hash,
            &prefix,
            &setup.id,
            &setup.client,
            &user_id,
            &label,
            &Json(&summary),
            &request_id,
            &ip_network,
            &user_agent,
        ],
    )
    .await
    .map_err(map_db_error)?;
    Ok(Some(Issued {
        key,
        key_id,
        name,
        workspace_id: workspace_id.to_owned(),
        workspace_name,
    }))
}

/// `issuedView`: the key, shown once, and how to use it, members in TypeScript's order.
fn issued_view(origin: &str, issued: &Issued) -> Result<String, Failure> {
    let url = format!("{origin}/mcp");
    let config = mcp_client_config_json(
        "generic",
        &url,
        McpAuth::KeyEnv {
            key: &issued.key,
            env: API_KEY_ENV,
        },
    )?;
    let next_step = format!(
        "Tell the person the key is for the workspace \"{}\", so they can confirm it's theirs. Save key as {API_KEY_ENV} in the project's environment (a gitignored .env, or the host's secrets), never in code or a commit: it is shown once. Send it as Authorization: Bearer on every request. A person revokes it under API keys.",
        issued.workspace_name
    );
    let mut mcp = Object::open();
    put(&mut mcp, "url", &url)?;
    mcp.raw("config", &config);
    let mut view = Object::open();
    put(&mut view, "key", &issued.key)?;
    put(&mut view, "keyId", &issued.key_id)?;
    put(&mut view, "name", &issued.name)?;
    put(&mut view, "workspaceId", &issued.workspace_id)?;
    put(&mut view, "workspaceName", &issued.workspace_name)?;
    put(&mut view, "permissions", &AGENT_PERMISSIONS)?;
    put(&mut view, "baseUrl", origin)?;
    view.raw("mcp", &mcp.close());
    put(&mut view, "nextStep", &next_step)?;
    Ok(view.close())
}

/// `isoTime` of a time read as text: nothing for none or an empty one.
fn iso_time(text: Option<&str>) -> Result<Option<String>, Failure> {
    iso_any_opt(text.filter(|text| !text.is_empty()))
}

/// `alreadyIssued`: a setup token or device code that already gave its key, presented again. Which key it was
/// (never the key itself, never its workspace), so an agent that kept it goes on with it.
async fn already_issued(
    tx: &mut WriteTx<'_>,
    setup_id: &str,
    device: bool,
) -> Result<Failure, Failure> {
    let (what, code, field, again, again_sentence) = if device {
        (
            "This device code",
            "DEVICE_CODE_USED",
            "device_code",
            "start again with POST /v1/agent/device.",
            "Start again with POST /v1/agent/device.",
        )
    } else {
        (
            "This setup token",
            "SETUP_TOKEN_USED",
            "token",
            "ask them to copy the prompt again, or connect with a device code (POST /v1/agent/device).",
            "Ask them to copy the prompt again, or connect with a device code (POST /v1/agent/device).",
        )
    };
    let rows = tx
        .query(&ISSUED_KEY, &[&setup_id])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Ok(fielded(
            StatusCode::CONFLICT,
            code,
            format!(
                "{what} already gave its key; it works once. If you lost the key, ask the person to revoke it under API keys, then {again}"
            ),
            Some(field),
        ));
    };
    let key_id: String = column(row, "id")?;
    let name: String = column(row, "name")?;
    let prefix: Option<String> = column(row, "prefix")?;
    let used_at: Option<String> = column(row, "used_at")?;
    let revoked_at: Option<String> = column(row, "revoked_at")?;
    let issued_at = iso_time(used_at.as_deref())?;
    let revoked = iso_time(revoked_at.as_deref())?;
    let at = issued_at.as_deref().unwrap_or("null");
    let starts = prefix.as_deref().unwrap_or("null");
    let named = format!("\"{name}\" ({starts}\u{2026})");
    let message = if revoked_at.as_deref().is_some_and(|text| !text.is_empty()) {
        format!(
            "{what} already gave its key, {named}, at {at}, and it has since been revoked. {again_sentence}"
        )
    } else {
        format!(
            "{what} already gave its key at {at}: {named}, ID in error.details. It is shown once, so it isn't sent again and no second key is made: use the key you saved from that response (it starts with {starts}). If you didn't save it, ask the person to revoke {named} under API keys, then {again}"
        )
    };
    let mut refusal = fielded(StatusCode::CONFLICT, code, message, Some(field));
    refusal.details = Some(Box::new(Details::Json(json!([{
        "keyId": key_id,
        "name": name,
        "prefix": prefix,
        "issuedAt": issued_at,
        "revokedAt": revoked,
    }]))));
    Ok(refusal)
}

/// `notAllowed`.
fn not_allowed() -> Failure {
    Failure::new(
        StatusCode::FORBIDDEN,
        "AGENT_SETUP_FORBIDDEN",
        "The person who set this up is no longer an owner or admin of the workspace, so no key was made. Ask an owner or admin to set up the agent again.",
    )
}

fn setup_invalid() -> Failure {
    fielded(
        StatusCode::BAD_REQUEST,
        "SETUP_TOKEN_INVALID",
        "This setup token is not valid. Copy the prompt from the dashboard again, or connect with a device code (POST /v1/agent/device).",
        Some("token"),
    )
}

fn device_invalid() -> Failure {
    fielded(
        StatusCode::BAD_REQUEST,
        "DEVICE_CODE_INVALID",
        "This device code is not valid. Start again with POST /v1/agent/device.",
        Some("device_code"),
    )
}

/// A refusal that carries a device code in `error.details[0]`.
fn with_device(mut refusal: Failure, device: &Device) -> Result<Failure, Failure> {
    let device = serde_json::to_value(device).map_err(|_| Failure::internal())?;
    refusal.details = Some(Box::new(Details::Json(Value::Array(vec![device]))));
    Ok(refusal)
}

/// What exchangeAgentSetupToken's transaction found.
enum Exchanged {
    Issued(Issued),
    /// Expired, or replaced by a newer copy of the prompt: the person who copied it is asked again.
    Spent {
        replaced: bool,
        asker: Asker,
    },
}

/// exchangeAgentSetupToken's transaction: the token's row, locked, and the key it gives once.
async fn exchange_setup(
    tx: &mut WriteTx<'_>,
    audit: &AuditMeta,
    row_id: &str,
    hash: &str,
    client: Option<&str>,
) -> Result<Exchanged, Failure> {
    let rows = tx
        .query(&SETUP_LOCK, &[&row_id])
        .await
        .map_err(map_db_error)?;
    let row = rows.first();
    let stored: Option<String> = match row {
        Some(row) => Some(column(row, "secret_hash")?),
        None => None,
    };
    let (true, Some(row)) = (constant_time_eq_hex(stored.as_deref(), hash), row) else {
        return Err(setup_invalid());
    };
    let status: String = column(row, "status")?;
    if status == "used" {
        return Err(already_issued(tx, row_id, false).await?);
    }
    let workspace_id: Option<String> = column(row, "workspace_id")?;
    let user_id: Option<String> = column(row, "user_id")?;
    let replaced = status == "replaced";
    if replaced || column::<bool>(row, "expired")? {
        return Ok(Exchanged::Spent {
            replaced,
            asker: Asker {
                workspace_id,
                user_id,
                copied_at: column(row, "created_at")?,
            },
        });
    }
    let setup = Setup {
        id: row_id,
        workspace_id: workspace_id.as_deref(),
        user_id: user_id.as_deref(),
        client,
        device: false,
    };
    match issue_key(tx, audit, &setup).await? {
        Some(issued) => Ok(Exchanged::Issued(issued)),
        None => Err(not_allowed()),
    }
}

/// The 410 for a spent setup token: the agent has no key and the person who gave it this token is known, so they
/// are asked where they'll see it, unless every network together has started too many device codes this minute.
async fn spent_setup(
    db: &Database,
    origin: &str,
    client: Option<&str>,
    replaced: bool,
    asker: &Asker,
) -> Result<Failure, Failure> {
    let allowed: Result<bool, Failure> =
        within_tx!(db, |tx| charge(&mut tx, ALL_DEVICES, DEVICES_PER_MINUTE));
    let device = if allowed? {
        let started: Result<Device, Failure> = within_tx!(db, |tx| start_device(
            &mut tx,
            origin,
            client,
            Some(asker),
            None
        ));
        Some(started?)
    } else {
        None
    };
    let (code, why, ask) = if replaced {
        (
            "SETUP_TOKEN_REPLACED",
            "A newer copy of the prompt replaced this setup token. If you have the newest copy, use its token.",
            "Otherwise ask",
        )
    } else {
        (
            "SETUP_TOKEN_EXPIRED",
            "This setup token expired: it works for 15 minutes after the prompt is copied.",
            "Ask",
        )
    };
    match device {
        Some(device) => {
            let message = format!(
                "{why} {ask} the person for {}. Or {}Their dashboard shows you waiting. Then poll POST /v1/agent/device/token with error.details[0].device_code every {} seconds until it returns your key.",
                fresh_prompt(origin),
                ask_to_open(origin, &device.user_code),
                device.interval
            );
            with_device(
                fielded(StatusCode::GONE, code, message, Some("token")),
                &device,
            )
        }
        None => Ok(fielded(
            StatusCode::GONE,
            code,
            format!(
                "{why} Ask the person to copy it again, or connect with a device code (POST /v1/agent/device)."
            ),
            Some("token"),
        )),
    }
}

/// An RFC 8628 answer that says when to poll again.
fn wait(code: &'static str, message: String, seconds: i32) -> Failure {
    Failure::new(StatusCode::BAD_REQUEST, code, message)
        .retry_seconds(u32::try_from(seconds).unwrap_or(POLL_SECONDS))
}

fn expired_token(message: impl Into<String>) -> Failure {
    fielded(
        StatusCode::BAD_REQUEST,
        "EXPIRED_TOKEN",
        message,
        Some("device_code"),
    )
}

/// pollAgentDeviceToken's transaction: the device code's row, locked. The outer refusal rolls back; the inner one
/// is answered after what the poll wrote is committed.
async fn poll_device(
    tx: &mut WriteTx<'_>,
    audit: &AuditMeta,
    origin: &str,
    row_id: &str,
    hash: &str,
) -> Result<Result<Issued, Failure>, Failure> {
    let rows = tx
        .query(&DEVICE_LOCK, &[&row_id])
        .await
        .map_err(map_db_error)?;
    let row = rows.first();
    let stored: Option<String> = match row {
        Some(row) => Some(column(row, "secret_hash")?),
        None => None,
    };
    let (true, Some(row)) = (constant_time_eq_hex(stored.as_deref(), hash), row) else {
        return Err(device_invalid());
    };
    let status: String = column(row, "status")?;
    if status == "used" {
        return Err(already_issued(tx, row_id, true).await?);
    }
    if status == "replaced" {
        return Ok(Err(expired_token(
            "This device code expired and was renewed: poll the device code that answer gave you, or start again with POST /v1/agent/device and show the person its new link.",
        )));
    }
    let expired: bool = column(row, "expired")?;
    let client: Option<String> = column(row, "client_name")?;
    let renewed_from: Option<String> = column(row, "renewed_from")?;
    // Nobody approved it in time: one new code, with the link, so the agent can ask again at once. A renewed
    // code that expires too is not renewed again.
    if expired && status == "pending" && renewed_from.is_none_or(|from| from.is_empty()) {
        let present = |value: Option<String>| value.filter(|value| !value.is_empty());
        let asker = match (
            present(column(row, "for_workspace_id")?),
            present(column(row, "for_user_id")?),
            present(column(row, "for_prompt_copied_at")?),
        ) {
            (Some(workspace_id), Some(user_id), Some(copied_at)) => Some(Asker {
                workspace_id: Some(workspace_id),
                user_id: Some(user_id),
                copied_at: Some(copied_at),
            }),
            _ => None,
        };
        // The charge goes through the transaction too.
        if !charge(tx, ALL_DEVICES, DEVICES_PER_MINUTE).await? {
            return Ok(Err(expired_token(
                "This device code expired (15 minutes). Start again with POST /v1/agent/device and show the person its new link.",
            )));
        }
        let renewed =
            start_device(tx, origin, client.as_deref(), asker.as_ref(), Some(row_id)).await?;
        tx.query(&DEVICE_REPLACE, &[&row_id])
            .await
            .map_err(map_db_error)?;
        let message = format!(
            "Nobody approved this code within 15 minutes, so it expired: the person may not have seen the link. Ask them for {}. Or here is a new code: {}Then poll with error.details[0].device_code every {} seconds.",
            fresh_prompt(origin),
            ask_to_open(origin, &renewed.user_code),
            renewed.interval
        );
        return Ok(Err(with_device(expired_token(message), &renewed)?));
    }
    if expired {
        return Ok(Err(expired_token(
            "This device code expired (15 minutes). Start again with POST /v1/agent/device and show the person its new link.",
        )));
    }
    if status == "denied" {
        return Ok(Err(fielded(
            StatusCode::BAD_REQUEST,
            "ACCESS_DENIED",
            "The person denied this agent. Stop polling.",
            Some("device_code"),
        )));
    }
    if column::<bool>(row, "too_soon")? {
        let slower = tx
            .query(&DEVICE_SLOWER, &[&row_id])
            .await
            .map_err(map_db_error)?;
        let interval: i32 = match slower.first() {
            Some(row) => column(row, "poll_interval")?,
            None => return Err(Failure::internal()),
        };
        return Ok(Err(wait(
            "SLOW_DOWN",
            format!("Polled too soon. Wait {interval} seconds between polls from now on."),
            interval,
        )));
    }
    tx.query(&DEVICE_POLLED, &[&row_id])
        .await
        .map_err(map_db_error)?;
    if status != "approved" {
        let interval: i32 = column(row, "poll_interval")?;
        let minutes_left: i32 = column(row, "minutes_left")?;
        let code: Option<String> = column(row, "user_code")?;
        return Ok(Err(wait(
            "AUTHORIZATION_PENDING",
            format!(
                "Waiting for the person to approve ({minutes_left} min left). If they haven't opened it yet, {}Poll again in {interval} seconds.",
                ask_to_open(origin, code.as_deref().unwrap_or_default())
            ),
            interval,
        )));
    }
    let workspace_id: Option<String> = column(row, "workspace_id")?;
    let user_id: Option<String> = column(row, "user_id")?;
    let setup = Setup {
        id: row_id,
        workspace_id: workspace_id.as_deref(),
        user_id: user_id.as_deref(),
        client: client.as_deref(),
        device: true,
    };
    Ok(issue_key(tx, audit, &setup).await?.ok_or_else(not_allowed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements_are_this_modules_own_and_name_their_parameters() {
        let all = statements();
        assert_eq!(all.len(), 31);
        let mut names = BTreeSet::new();
        for statement in &all {
            assert!(
                statement.name.starts_with("write_w4b_"),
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
    fn a_region_change_says_something() {
        assert_eq!(
            region_input(br#"{"enabled":false}"#),
            Some((Some(false), None))
        );
        assert_eq!(
            region_input(br#"{"enabled":true,"makeDefault":false}"#),
            Some((Some(true), Some(false)))
        );
        assert_eq!(
            region_input(br#"{"makeDefault":true}"#),
            Some((None, Some(true)))
        );
        for refused in [
            &br#"{}"#[..],
            br#"{"makeDefault":false}"#,
            br#"{"enabled":null}"#,
            br#"{"enabled":"true"}"#,
            br#"{"enabled":true,"region":"eu-west-1"}"#,
            br#"[]"#,
            b"",
        ] {
            assert_eq!(region_input(refused), None);
        }
    }

    #[test]
    fn a_domain_change_names_the_catch_all_or_subdomains() {
        assert_eq!(
            domain_input(br#"{"catchAll":"create_address"}"#),
            Some((Some(CatchAll::CreateAddress), false))
        );
        assert_eq!(
            domain_input(br#"{"catchAll":"store","acceptSubdomains":false}"#),
            Some((Some(CatchAll::Store), true))
        );
        assert_eq!(
            domain_input(br#"{"acceptSubdomains":true}"#),
            Some((None, true))
        );
        for refused in [
            &br#"{}"#[..],
            br#"{"catchAll":"create_mailbox"}"#,
            br#"{"catchAll":null}"#,
            br#"{"acceptSubdomains":"yes"}"#,
            br#"{"catchAll":"store","name":"a"}"#,
        ] {
            assert_eq!(domain_input(refused), None);
        }
        assert_eq!(CatchAll::CreateAddress.stored(), "create_mailbox");
        assert_eq!(CatchAll::CreateAddress.shown(), "create_address");
        assert_eq!(CatchAll::Store.stored(), "store");
    }

    #[test]
    fn a_host_patch_keeps_the_schemas_order() {
        let patch = host_patch(br#"{"metadata":{"team":"a"},"catchAll":"store"}"#, true).unwrap();
        assert_eq!(patch.fields, ["catchAll", "metadata"]);
        assert_eq!(patch.catch_all, Some(CatchAll::Store));
        assert_eq!(patch.metadata.as_deref(), Some(r#"{"team":"a"}"#));
        assert!(host_patch(b"{}", true).is_none());
        assert!(host_patch(b"{}", false).is_some_and(|patch| patch.fields.is_empty()));
        for refused in [
            &br#"{"metadata":[]}"#[..],
            br#"{"metadata":null}"#,
            br#"{"catchAll":"drop"}"#,
            br#"{"catchAll":"store","confirm":true}"#,
            br#"{"metadata":{"a":"\u0000"}}"#,
        ] {
            assert!(host_patch(refused, false).is_none());
        }
        let long = format!(r#"{{"metadata":{{"a":"{}"}}}}"#, "x".repeat(4096));
        assert!(host_patch(long.as_bytes(), false).is_none());
    }

    #[test]
    fn an_address_patch_changes_only_what_is_sent() {
        let patch = address_patch(
            br#"{"requireDmarc":true,"sendLimits":{"perDay":0,"perRecipientPerHour":1000},"displayName":"  Support ","key":null}"#,
        )
        .unwrap();
        assert_eq!(
            patch.fields,
            ["key", "displayName", "sendLimits", "requireDmarc"]
        );
        assert_eq!(patch.key, Some(None));
        assert_eq!(patch.display_name, Some(Some("Support".to_owned())));
        assert_eq!(patch.require_dmarc, Some(true));
        let limits: Value = serde_json::from_str(patch.send_limits.as_deref().unwrap()).unwrap();
        assert_eq!(limits, json!({ "perDay": 0, "perRecipientPerHour": 1000 }));
        assert!(patch.metadata.is_none());

        let empty = address_patch(b"{}").unwrap();
        assert!(empty.fields.is_empty() && empty.key.is_none() && empty.send_limits.is_none());
        let keyed = address_patch(br#"{"key":"support-1","displayName":null}"#).unwrap();
        assert_eq!(keyed.key, Some(Some("support-1".to_owned())));
        assert_eq!(keyed.display_name, Some(None));
        assert_eq!(
            address_patch(br#"{"sendLimits":{}}"#)
                .unwrap()
                .send_limits
                .as_deref(),
            Some("{}")
        );

        for refused in [
            &br#"{"aliases":[]}"#[..],
            br#"{"rules":[]}"#,
            br#"{"address":"a@example.com"}"#,
            br#"{"key":"Support"}"#,
            br#"{"key":" support"}"#,
            br#"{"sendLimits":null}"#,
            br#"{"sendLimits":{"perRecipientPerHour":1001}}"#,
            br#"{"sendLimits":{"perHour":-1}}"#,
            br#"{"sendLimits":{"perHour":1.5}}"#,
            br#"{"sendLimits":{"perMinute":1}}"#,
            br#"{"requireDmarc":"no"}"#,
            br#"{"metadata":"x"}"#,
        ] {
            assert!(address_patch(refused).is_none());
        }
        let long = format!(r#"{{"displayName":"{}"}}"#, "x".repeat(201));
        assert!(address_patch(long.as_bytes()).is_none());
        assert!(address_patch("{\"displayName\":\"a\u{85}\"}".as_bytes()).is_none());
    }

    #[test]
    fn an_invitation_is_an_address_and_a_role() {
        assert!(matches!(
            invitation(br#"{"email":"Ada@Example.com","role":"admin"}"#, None),
            Some(Command::CreateInvitation { idempotency: None })
        ));
        assert!(matches!(
            invitation(
                br#"{"email":"ada@example.com","role":"owner"}"#,
                Some("key-1")
            ),
            Some(Command::CreateInvitation {
                idempotency: Some(_)
            })
        ));
        for refused in [
            &br#"{"email":"ada@example.com"}"#[..],
            br#"{"email":"ada@example.com","role":"viewer"}"#,
            br#"{"email":" ada@example.com","role":"member"}"#,
            br#"{"email":"ada@example","role":"member"}"#,
            br#"{"email":"ada.@example.com","role":"member"}"#,
            br#"{"email":"ada@example.c0m","role":"member"}"#,
            br#"{"email":"ada@example.com","role":"member","name":"Ada"}"#,
        ] {
            assert!(invitation(refused, None).is_none());
        }
        assert!(zod_email("a.b+c@mail.example.co"));
        assert!(!zod_email(".a@example.com"));
        assert!(!zod_email("a..b@example.com"));
        assert!(!zod_email("a'@example.com"));
        assert!(!zod_email("a@-example.com"));
        assert!(!zod_email("a@b@example.com"));
    }

    #[test]
    fn agent_bodies_are_the_strict_schemas() {
        assert_eq!(device_start(b""), Some((None, None)));
        assert_eq!(device_start(b"{}"), Some((None, None)));
        assert_eq!(
            device_start(br#"{"client_name":"  OpenCode ","setup_token":"nm_setup_x"}"#),
            Some((Some("OpenCode".to_owned()), Some("nm_setup_x".to_owned())))
        );
        assert_eq!(device_start(br#"{"setup_token":""}"#), None);
        assert_eq!(device_start(br#"{"client_name":7}"#), None);
        assert_eq!(device_start(br#"{"token":"x"}"#), None);
        let long = format!(r#"{{"client_name":"{}"}}"#, "x".repeat(101));
        assert_eq!(device_start(long.as_bytes()), None);

        assert_eq!(
            device_poll(br#"{"device_code":"nm_device_x"}"#).as_deref(),
            Some("nm_device_x")
        );
        assert!(
            device_poll(
                br#"{"device_code":"x","grant_type":"urn:ietf:params:oauth:grant-type:device_code"}"#
            )
            .is_some()
        );
        assert_eq!(
            device_poll(br#"{"device_code":"x","grant_type":"password"}"#),
            None
        );
        assert_eq!(
            device_poll(br#"{"grant_type":"urn:ietf:params:oauth:grant-type:device_code"}"#),
            None
        );
        let long = format!(r#"{{"device_code":"{}"}}"#, "x".repeat(301));
        assert_eq!(device_poll(long.as_bytes()), None);

        assert_eq!(
            setup_exchange(br#"{"token":"t","client_name":"Cursor"}"#),
            Some(("t".to_owned(), Some("Cursor".to_owned())))
        );
        assert_eq!(
            setup_exchange(br#"{"token":"t"}"#),
            Some(("t".to_owned(), None))
        );
        assert_eq!(setup_exchange(br#"{"client_name":"Cursor"}"#), None);
        assert_eq!(setup_exchange(br#"{"token":"t","setup_token":"t"}"#), None);
    }

    #[test]
    fn a_secret_names_its_row_and_hashes_its_verifier() {
        let selector = "0123456789abcdef0123456789abcdef";
        let verifier = "a".repeat(64);
        let secret = format!("nm_setup_{selector}.{verifier}");
        assert_eq!(
            read_secret(SETUP_PREFIX, &format!("  {secret}\n")),
            Some((format!("ags_{selector}"), auth::digest(&verifier)))
        );
        assert_eq!(read_secret(DEVICE_PREFIX, &secret), None);
        assert_eq!(read_secret(SETUP_PREFIX, &secret.to_uppercase()), None);
        assert_eq!(read_secret(SETUP_PREFIX, &format!("{secret}0")), None);
        assert_eq!(read_secret(SETUP_PREFIX, &format!("{secret}\u{85}")), None);
        assert_eq!(read_secret(SETUP_PREFIX, "nm_setup_"), None);

        let (row_id, made, hash) = new_secret(DEVICE_PREFIX).unwrap();
        assert_eq!(read_secret(DEVICE_PREFIX, &made), Some((row_id, hash)));
    }

    #[test]
    fn a_user_code_is_eight_consonants_shown_in_two_halves() {
        let code = new_user_code().unwrap();
        assert_eq!(code.len(), 8);
        assert!(code.bytes().all(|byte| USER_CODE_LETTERS.contains(&byte)));
        assert_eq!(shown_code("BCDFGHJK"), "BCDF-GHJK");
        assert_eq!(
            approval_link("https://mail.example.com", "BCDF-GHJK"),
            "https://mail.example.com/connect?code=BCDF-GHJK"
        );
        assert_eq!(
            ask_to_open("https://mail.example.com", "BCDFGHJK"),
            "show the person this link, on its own line, and ask them to open it and approve you:\nhttps://mail.example.com/connect?code=BCDF-GHJK\n"
        );
    }

    #[test]
    fn a_key_is_named_after_its_client_and_day() {
        assert_eq!(
            agent_key_name(Some("OpenCode"), "2026-12-18"),
            "OpenCode, set up 2026-12-18"
        );
        assert_eq!(
            agent_key_name(None, "2026-12-18"),
            "Agent, set up 2026-12-18"
        );
        let exact = "x".repeat(81);
        assert_eq!(
            agent_key_name(Some(&exact), "2026-12-18"),
            format!("{exact}, set up 2026-12-18")
        );
        let long = agent_key_name(Some(&"\u{e9}".repeat(100)), "2026-12-18");
        assert_eq!(long.chars().count(), 100);
        assert!(long.starts_with(&"\u{e9}".repeat(80)) && long.contains("\u{2026}, set up "));
        assert_eq!(client_claim(Some("  ")), None);
        assert_eq!(client_claim(None), None);
        assert_eq!(client_claim(Some("OpenCode")).as_deref(), Some("OpenCode"));
    }

    #[test]
    fn an_issued_key_is_shown_in_typescripts_order() {
        let issued = Issued {
            key: format!("nm_{}", "0".repeat(64)),
            key_id: "key_1".to_owned(),
            name: "OpenCode, set up 2026-12-18".to_owned(),
            workspace_id: "ws_1".to_owned(),
            workspace_name: "Acme \"Labs\"".to_owned(),
        };
        let view = issued_view("https://mail.example.com", &issued).unwrap();
        let order: Vec<usize> = [
            "\"key\":",
            "\"keyId\":",
            "\"name\":",
            "\"workspaceId\":",
            "\"workspaceName\":",
            "\"permissions\":[\"read\",\"send\",\"manage\"]",
            "\"baseUrl\":\"https://mail.example.com\"",
            "\"mcp\":{\"url\":\"https://mail.example.com/mcp\",\"config\":",
            "\"nextStep\":",
        ]
        .iter()
        .map(|member| view.find(member).unwrap())
        .collect();
        assert!(order.is_sorted());
        let parsed: Value = serde_json::from_str(&view).unwrap();
        assert_eq!(parsed["workspaceName"], "Acme \"Labs\"");
        assert!(
            parsed["nextStep"]
                .as_str()
                .unwrap()
                .starts_with("Tell the person the key is for the workspace \"Acme \"Labs\"\", so")
        );
    }
}
