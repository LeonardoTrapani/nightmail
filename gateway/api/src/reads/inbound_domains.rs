//! R3 single-round-trip read handlers for receiving: the scan policy, an inbound webhook's deliveries, receiving
//! domains, their hosts and subdomains, and receiving addresses.
//! - `GET /v1/inbound/policy` (`getInboundScanPolicy`, api/src/mailbox/routes.ts)
//! - `GET /v1/inbound/webhooks/{id}/deliveries` (`listInboundWebhookDeliveries`, api/src/webhooks/endpoints.ts)
//! - `GET /v1/inbound/domains` (`listInboundDomains`, api/src/mailbox/routes.ts domainViews)
//! - `GET /v1/inbound/domains/{id}` (`getInboundDomain`)
//! - `GET /v1/inbound/domains/{id}/hosts` (`listReceivingHosts`, api/src/domains/receiving/hosts.ts hostView)
//! - `GET /v1/inbound/domains/{id}/subdomains` (`listInboundSubdomains`, api/src/mailbox/routes.ts subdomainViews)
//! - `GET /v1/inbound/domains/{id}/subdomains/{subdomainId}` (`getInboundSubdomain`)
//! - `GET /v1/inbound/addresses` (`listInboundAddresses`, api/src/mailbox/routes.ts mailboxView)
//! - `GET /v1/inbound/addresses/{addressId}` (`getInboundAddress`)
//!
//! All nine are behind `mailboxAuth` and answer an ordinary API key only when it is full access on every domain
//! (`mailbox_admin_ok!`); every statement gates its data tables on that, so a key that is refused reads nothing.
//!
//! Stored JSON (`metadata`, `mx`, `issue`, `rules`, `send_limits`) is read as Postgres's text of it and rewritten token
//! by token (`js_json`), never through `serde_json::Value`, whose map re-sorts keys.

use std::borrow::Cow;

use axum::http::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth::{self, KeyRow};
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::reads::audience_campaigns::{Object, js_json};
use crate::reads::{
    BoundPageQuery, InboundAddressesQuery, InboundSubdomainsQuery, PAGE_MAX_BYTES,
    build_bounded_page_json, encode_bound_cursor, iso_any, iso_any_opt, iso_req, not_found,
    page_json, row_key_id, run, with_read_limit,
};
use crate::respond::{
    CONFIGURATION_READ, CONFIGURATION_READ_WORKSPACE, Failure, INBOXES_READ,
    INBOXES_READ_WORKSPACE, RECEIVING_RULES_READ, RECEIVING_RULES_READ_WORKSPACE, Required,
};

/// api/src/core/errors.ts RESTRICTED_AREAS, for the three areas read here.
const MAIL_AREA: &str = "Received mail and inboxes need";
const DOMAINS_AREA: &str = "Inbound domains need";
const ADDRESSES_AREA: &str = "Inbound addresses need";

/// listInboundAddresses' `readLimit(5)`.
const ADDRESSES_READ_SECONDS: u32 = 5;

/// api/src/core/states.ts hostRemovedSql for a `mailbox_domains` alias.
macro_rules! host_removed {
    ($m:literal) => {
        concat!($m, ".status IN ('disabled','disabling')")
    };
}

/// api/src/core/states.ts primaryHostOrder for a `mailbox_domains` alias.
macro_rules! primary_host_order {
    ($m:literal) => {
        concat!(
            "(",
            host_removed!($m),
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
macro_rules! catch_all {
    ($m:literal) => {
        concat!(
            "CASE WHEN ",
            $m,
            ".catch_all = 'store' THEN 'store' ELSE 'create_address' END"
        )
    };
}

/// How many of the workspace's addresses are on the host whose ID the expression names (none for a null ID).
macro_rules! address_count {
    ($host_id:literal) => {
        concat!(
            "(SELECT count(*)::int FROM mailboxes counted WHERE counted.workspace_id = credential.workspace_id AND counted.domain_id = ",
            $host_id,
            ")"
        )
    };
}

/// api/src/mailbox/routes.ts domainViews' reads for one `operation_domains d`: the host it shows (`host`: hosted, its
/// first in primaryHostOrder; self-hosted, its own row), its own row (`own`) and, hosted, its claim's setup and MX
/// hostname (`claim`). `$mt` is whether the installation is hosted.
macro_rules! domain_view_joins {
    ($mt:literal) => {
        concat!(
            "
LEFT JOIN LATERAL (
  SELECT m.id, m.name, m.receiving_host, m.region, m.status, m.catch_all, m.mx, m.last_error, m.enabled_at, m.checked_at, m.parent_id
  FROM mailbox_domains m
  WHERE m.workspace_id = credential.workspace_id AND m.domain_id = d.id AND (",
            $mt,
            " OR m.parent_id IS NULL)
  ORDER BY ",
            primary_host_order!("m"),
            "
  LIMIT 1
) host ON true
LEFT JOIN LATERAL (
  SELECT o.id, o.accept_subdomains
  FROM mailbox_domains o
  WHERE o.workspace_id = credential.workspace_id AND o.domain_id = d.id AND o.parent_id IS NULL
  ORDER BY ",
            primary_host_order!("o"),
            "
  LIMIT 1
) own ON true
LEFT JOIN LATERAL (
  SELECT ",
            receiving_setup_sql!("dc"),
            " AS setup, dc.mx_host
  FROM domain_claims dc
  WHERE ",
            $mt,
            " AND dc.workspace_id = d.workspace_id AND dc.name = d.name
  LIMIT 1
) claim ON true"
        )
    };
}

/// One domain as `RawDomain` reads it, over `domain_view_joins!`. `$mt` is whether the installation is hosted,
/// `$regional` whether it sends regionally: there a workspace on the shared connection receives in us-east-2.
macro_rules! domain_view_json {
    ($mt:literal, $regional:literal) => {
        concat!(
            "jsonb_build_object('id', d.id, 'name', d.name,
  'fallbackRegion', CASE WHEN ",
            $regional,
            " AND EXISTS (SELECT 1 FROM provider_connections shared WHERE shared.workspace_id = credential.workspace_id AND shared.kind = 'shared') THEN 'us-east-2' ELSE d.region END,
  'host', CASE WHEN host.id IS NOT NULL THEN jsonb_build_object('name', host.name, 'receivingHost', host.receiving_host, 'region', host.region,
    'status', host.status, 'catchAll', ",
            catch_all!("host"),
            ", 'mx', host.mx::text, 'lastError', host.last_error,
    'enabledAt', host.enabled_at::text, 'checkedAt', host.checked_at::text, 'own', host.parent_id IS NULL) END,
  'acceptSubdomains', own.accept_subdomains, 'setup', claim.setup, 'mxHost', claim.mx_host,
  'others', (SELECT count(*)::int FROM mailbox_domains other
    WHERE other.workspace_id = credential.workspace_id AND other.domain_id = d.id AND other.id IS DISTINCT FROM host.id
      AND (",
            $mt,
            " OR other.parent_id = own.id) AND NOT ",
            host_removed!("other"),
            "),
  'addressCount', ",
            address_count!("host.id"),
            ")"
        )
    };
}

/// api/src/mailbox/routes.ts receivingParent: the workspace's domain `$id` (`target_domain`) and its own receiving row
/// (`parent`), usable when the installation is hosted (`$mt`) or the row is enabled (states.ts hostEnabled).
macro_rules! receiving_parent {
    ($id:literal, $mt:literal) => {
        concat!(
            "WITH target_domain AS MATERIALIZED (
  SELECT d.id, d.workspace_id, d.name
  FROM operation_domains d
  WHERE ",
            mailbox_admin_ok!(),
            " AND d.workspace_id = credential.workspace_id AND d.id = ",
            $id,
            "
  LIMIT 1
), parent AS MATERIALIZED (
  SELECT p.id, p.region, (",
            $mt,
            " OR p.status IN ('provisioning','waiting_for_mx','active')) AS usable
  FROM target_domain d
  JOIN mailbox_domains p ON p.workspace_id = d.workspace_id AND p.domain_id = d.id AND p.parent_id IS NULL
  LIMIT 1
)"
        )
    };
}

/// What every subdomain read answers beside its rows, over `receiving_parent!`: the domain, whether its own row is
/// usable, that row's region and, hosted (`$mt`), the claim's MX hostname (api/src/domains/hosted.ts claimMxHost).
macro_rules! receiving_parent_columns {
    ($mt:literal) => {
        concat!(
            "(SELECT jsonb_build_object('id', d.id, 'name', d.name) FROM target_domain d) AS parent_domain,
  coalesce((SELECT p.usable FROM parent p), false) AS parent_usable,
  (SELECT p.region FROM parent p WHERE p.usable) AS parent_region,
  (SELECT dc.mx_host FROM target_domain d JOIN domain_claims dc ON dc.workspace_id = d.workspace_id AND dc.name = d.name WHERE ",
            $mt,
            ") AS mx_host"
        )
    };
}

/// One host below a domain's own row as `RawSubdomain` reads it, for `mailbox_domains m`. `cursor` is the stored name,
/// which pages are ordered by.
macro_rules! subdomain_json {
    () => {
        concat!(
            "jsonb_build_object('id', m.id, 'name', coalesce(m.receiving_host, m.name), 'cursor', m.name, 'removed', ",
            host_removed!("m"),
            ",
      'metadata', m.metadata::text, 'mx', m.mx::text, 'catchAll', ",
            catch_all!("m"),
            ", 'addressCount', ",
            address_count!("m.id"),
            ",
      'createdAt', m.created_at::text, 'updatedAt', m.updated_at::text)"
        )
    };
}

/// api/src/mailbox/routes.ts mailboxViews' thread stats for a `mailboxes b`: always one row.
macro_rules! mailbox_stats_join {
    () => {
        "
LEFT JOIN LATERAL (
  SELECT count(*)::int AS threads, (count(*) FILTER (WHERE t.unread_count > 0))::int AS unread, max(t.last_message_at)::text AS last
  FROM mailbox_threads t
  WHERE t.workspace_id = credential.workspace_id AND t.mailbox_id = b.id AND t.trashed_at IS NULL
) stats ON true"
    };
}

/// One address as `RawMailbox` reads it, for a `mailboxes b` (or a page of them) over `mailbox_stats_join!`.
macro_rules! mailbox_json {
    () => {
        "jsonb_build_object('id', b.id, 'key', b.key, 'address', b.address, 'displayName', b.display_name,
  'publicAddress', (SELECT a.address FROM mailbox_addresses a WHERE a.workspace_id = credential.workspace_id AND a.mailbox_id = b.id AND a.kind = 'public' LIMIT 1),
  'aliases', coalesce((SELECT jsonb_agg(a.address) FROM mailbox_addresses a WHERE a.workspace_id = credential.workspace_id AND a.mailbox_id = b.id AND a.kind = 'alias'), '[]'::jsonb),
  'rules', b.rules::text, 'metadata', b.metadata::text, 'origin', b.origin,
  'createdAt', b.created_at::text, 'updatedAt', b.updated_at::text, 'expiresAt', b.expires_at::text,
  'threads', stats.threads, 'unread', stats.unread, 'last', stats.last,
  'perHour', (b.send_limits->'perHour')::text, 'perDay', (b.send_limits->'perDay')::text,
  'perRecipientPerHour', (b.send_limits->'perRecipientPerHour')::text, 'perThreadPer10Minutes', (b.send_limits->'perThreadPer10Minutes')::text,
  'otherLimits', CASE WHEN jsonb_typeof(b.send_limits) = 'object'
    THEN nullif((b.send_limits - 'perHour' - 'perDay' - 'perRecipientPerHour' - 'perThreadPer10Minutes')::text, '{}') END,
  'requireDmarc', b.require_dmarc, 'kind', b.kind)"
    };
}

// Each statement's parameter types are a constant of their own, as db.rs has SEND_KEY_PARAMS: a constant's borrow lasts.
const NO_PARAMS: &[Type] = auth_params!();
const ID_PARAM: &[Type] = auth_params!(Type::TEXT);
const DELIVERIES_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8);
const LIST_DOMAINS_PARAMS: &[Type] = auth_params!(Type::BOOL, Type::BOOL);
const GET_DOMAIN_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::BOOL, Type::BOOL);
const HOSTS_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::BOOL);
const LIST_SUBDOMAINS_PARAMS: &[Type] =
    auth_params!(Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8, Type::BOOL);
const GET_SUBDOMAIN_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::TEXT, Type::BOOL);
const LIST_ADDRESSES_PARAMS: &[Type] = auth_params!(
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::BOOL,
    Type::TEXT,
    Type::INT8
);

/// The workspace's spam policy, null when it never set one.
static READ_GET_INBOUND_SCAN_POLICY: Statement = read_statement!(
    "read_get_inbound_scan_policy",
    NO_PARAMS,
    "SELECT (SELECT l.spam_policy FROM mail_receive_limits l WHERE l.workspace_id = credential.workspace_id) AS spam
WHERE ",
    mailbox_admin_ok!()
);

/// Parameters: `$4` the webhook's ID, `$5` and `$6` the cursor's time and delivery ID, `$7` the limit and one to spare.
/// Newest first by creation time. A delivery's event ID is read three ways, for `event_id` to write as JavaScript's
/// `String(payload.id)` does.
static READ_LIST_INBOUND_WEBHOOK_DELIVERIES: Statement = read_statement!(
    "read_list_inbound_webhook_deliveries",
    DELIVERIES_PARAMS,
    "WITH parent AS MATERIALIZED (
  SELECT 1 AS ok FROM mailbox_webhooks h
  WHERE ",
    mailbox_admin_ok!(),
    " AND h.workspace_id = credential.workspace_id AND h.id = $4::text AND h.type = 'webhook'
  LIMIT 1
)
SELECT EXISTS (SELECT 1 FROM parent) AS parent_found,
  coalesce((SELECT jsonb_agg(t.obj ORDER BY t.rn) FROM (
    SELECT row_number() OVER (ORDER BY d.created_at DESC, d.id DESC) AS rn,
      jsonb_build_object('id', d.id, 'webhookId', d.webhook_id, 'eventType', jsonb_typeof(d.payload->'id'),
        'eventText', d.payload->>'id', 'eventJson', (d.payload->'id')::text, 'status', d.status,
        'attemptCount', d.attempt_count, 'lastStatusCode', d.last_status_code, 'lastError', d.last_error,
        'createdAt', d.created_at::text, 'updatedAt', d.updated_at::text) AS obj
    FROM parent, mailbox_webhook_deliveries d
    WHERE d.workspace_id = credential.workspace_id AND d.webhook_id = $4::text
      AND ($5::text IS NULL OR (d.created_at, d.id) < ($5::timestamptz, $6::text))
    ORDER BY d.created_at DESC, d.id DESC
    LIMIT $7::bigint
  ) t), '[]'::jsonb) AS items"
);

/// Parameters: `$4` whether the installation is hosted, `$5` whether it sends regionally. The regions are
/// api/src/ses/region-state.ts withRegionSettings': the workspace's default and enabled ones and, hosted with regional
/// sending, those its connections send or sent in.
static READ_LIST_INBOUND_DOMAINS: Statement = read_statement!(
    "read_list_inbound_domains",
    LIST_DOMAINS_PARAMS,
    "WITH region_settings AS MATERIALIZED (
  SELECT s.workspace_id, s.default_region, s.enabled_regions
  FROM ses_installation_settings s
  WHERE ",
    mailbox_admin_ok!(),
    " AND s.workspace_id = credential.workspace_id
  LIMIT 1
), regions AS MATERIALIZED (
  SELECT s.default_region AS region FROM region_settings s
  UNION
  SELECT enabled.region FROM region_settings s, jsonb_array_elements_text(s.enabled_regions) enabled(region)
  UNION
  SELECT r.region FROM region_settings s
  JOIN provider_connections c ON c.workspace_id = s.workspace_id
  JOIN provider_connection_regions r ON r.connection_id = c.id
  WHERE $4::bool AND $5::bool AND r.sending_state IN ('ready','disabled')
)
SELECT EXISTS (SELECT 1 FROM region_settings) AS settings_found,
  coalesce((SELECT jsonb_agg(",
    domain_view_json!("$4::bool", "$5::bool"),
    " ORDER BY d.name ASC)
    FROM operation_domains d",
    domain_view_joins!("$4::bool"),
    "
    WHERE ",
    mailbox_admin_ok!(),
    " AND d.workspace_id = credential.workspace_id AND d.region IN (SELECT regions.region FROM regions)), '[]'::jsonb) AS items"
);

/// Parameters: `$4` the domain's ID, `$5` whether the installation is hosted, `$6` whether it sends regionally.
static READ_GET_INBOUND_DOMAIN: Statement = read_statement!(
    "read_get_inbound_domain",
    GET_DOMAIN_PARAMS,
    "SELECT ",
    domain_view_json!("$5::bool", "$6::bool"),
    " AS item
FROM operation_domains d",
    domain_view_joins!("$5::bool"),
    "
WHERE ",
    mailbox_admin_ok!(),
    " AND d.workspace_id = credential.workspace_id AND d.id = $4::text
LIMIT 1"
);

/// Parameters: `$4` the domain's ID, `$5` whether the installation is hosted. The hosts are hosts.ts hostRows: the
/// domain's rows and those an earlier life of it left below its own row, that row first. Hosted, `claim` is what
/// api/src/domains/hosted.ts hostedDomainSelect reads of the domain's claim on a ready connection.
static READ_LIST_RECEIVING_HOSTS: Statement = read_statement!(
    "read_list_receiving_hosts",
    HOSTS_PARAMS,
    "WITH target_domain AS MATERIALIZED (
  SELECT d.id, d.workspace_id, d.name, d.region
  FROM operation_domains d
  WHERE ",
    mailbox_admin_ok!(),
    " AND d.workspace_id = credential.workspace_id AND d.id = $4::text
  LIMIT 1
)
SELECT EXISTS (SELECT 1 FROM target_domain) AS domain_found,
  (SELECT jsonb_build_object('receivingState', dc.receiving_state, 'receivingHost', dc.receiving_host,
      'receivingLostSince', dc.receiving_lost_since::text, 'issue', (dc.identity->'issue')::text,
      'issueHost', CASE WHEN jsonb_typeof(dc.identity->'issue'->'host') = 'string' THEN dc.identity->'issue'->>'host' END,
      'mxHost', dc.mx_host, 'setupStatus', ",
    receiving_setup_sql!("dc"),
    "->>'status')
    FROM target_domain d
    JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id
    JOIN domain_sending_bindings b ON b.domain_id = d.id AND b.connection_id = dc.connection_id AND b.region = d.region
    JOIN regional_connections pc ON pc.id = b.connection_id AND pc.workspace_id = dc.workspace_id AND pc.region = b.region AND pc.state = 'ready'
    WHERE $5::bool
    LIMIT 1) AS claim,
  coalesce((SELECT jsonb_agg(jsonb_build_object('id', m.id, 'domainId', m.domain_id, 'name', coalesce(m.receiving_host, m.name),
      'own', m.parent_id IS NULL, 'status', m.status, 'catchAll', ",
    catch_all!("m"),
    ", 'region', m.region, 'mx', m.mx::text,
      'mxState', CASE WHEN jsonb_typeof(m.mx->'state') = 'string' THEN m.mx->>'state' END,
      'issue', m.issue::text, 'lostSince', m.lost_since::text, 'addressCount', ",
    address_count!("m.id"),
    ",
      'metadata', m.metadata::text, 'createdAt', m.created_at::text, 'updatedAt', m.updated_at::text)
      ORDER BY (m.parent_id IS NOT NULL), m.created_at ASC, m.id ASC)
    FROM target_domain d
    JOIN mailbox_domains m ON m.workspace_id = credential.workspace_id AND (m.domain_id = d.id OR m.parent_id IN (
      SELECT o.id FROM mailbox_domains o WHERE o.workspace_id = credential.workspace_id AND o.domain_id = d.id AND o.parent_id IS NULL))),
    '[]'::jsonb) AS items"
);

/// Parameters: `$4` the domain's ID, `$5` the status to list (active, disabled or all), `$6` the name to read after,
/// `$7` the limit and one to spare, `$8` whether the installation is hosted.
static READ_LIST_INBOUND_SUBDOMAINS: Statement = read_statement!(
    "read_list_inbound_subdomains",
    LIST_SUBDOMAINS_PARAMS,
    receiving_parent!("$4::text", "$8::bool"),
    "
SELECT ",
    receiving_parent_columns!("$8::bool"),
    ",
  coalesce((SELECT jsonb_agg(t.obj ORDER BY t.rn) FROM (
    SELECT row_number() OVER (ORDER BY m.name ASC) AS rn,
      ",
    subdomain_json!(),
    " AS obj
    FROM parent p
    JOIN mailbox_domains m ON m.workspace_id = credential.workspace_id AND m.parent_id = p.id
    WHERE p.usable
      AND ($5::text = 'all' OR ($5::text = 'active' AND NOT ",
    host_removed!("m"),
    ") OR ($5::text = 'disabled' AND ",
    host_removed!("m"),
    "))
      AND ($6::text IS NULL OR m.name > $6::text)
    ORDER BY m.name ASC
    LIMIT $7::bigint
  ) t), '[]'::jsonb) AS items"
);

/// Parameters: `$4` the domain's ID, `$5` the subdomain's, `$6` whether the installation is hosted.
static READ_GET_INBOUND_SUBDOMAIN: Statement = read_statement!(
    "read_get_inbound_subdomain",
    GET_SUBDOMAIN_PARAMS,
    receiving_parent!("$4::text", "$6::bool"),
    "
SELECT ",
    receiving_parent_columns!("$6::bool"),
    ",
  (SELECT ",
    subdomain_json!(),
    "
    FROM parent p
    JOIN mailbox_domains m ON m.workspace_id = credential.workspace_id AND m.parent_id = p.id
    WHERE p.usable AND m.id = $5::text
    LIMIT 1) AS item"
);

/// Parameters: `$4` the host to list (lowercase), `$5` the origin, `$6` the kind, `$7` permanent ones only, `$8` the ID
/// to read below, `$9` the limit and one to spare. listInboundAddresses' candidates, newest ID first, cut where their
/// rows' size passes `PAGE_MAX_BYTES` (always at least one), and how many candidates there were.
static READ_LIST_INBOUND_ADDRESSES: Statement = read_statement!(
    "read_list_inbound_addresses",
    LIST_ADDRESSES_PARAMS,
    "WITH candidate AS (
  SELECT b.id, b.key, b.address, b.display_name, b.rules, b.metadata, b.origin, b.send_limits, b.require_dmarc,
    b.expires_at, b.kind, b.created_at, b.updated_at,
    (octet_length(b.metadata::text) + octet_length(b.rules::text) + octet_length(b.address) + coalesce(octet_length(b.display_name), 0) +
      coalesce((SELECT sum(octet_length(a.address) + 8)::int FROM mailbox_addresses a WHERE a.workspace_id = credential.workspace_id AND a.mailbox_id = b.id), 0) + 512) AS row_bytes
  FROM mailboxes b
  WHERE ",
    mailbox_admin_ok!(),
    " AND b.workspace_id = credential.workspace_id AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp())
    AND ($4::text IS NULL OR split_part(b.address, '@', 2) = $4::text)
    AND ($5::text IS NULL OR b.origin = $5::text)
    AND ($6::text IS NULL OR b.kind = $6::text)
    AND (NOT $7::bool OR (b.expires_at IS NULL AND b.delete_after IS NULL AND (b.kind = 'address' OR b.retention_mode = 'forever')))
    AND ($8::text IS NULL OR b.id < $8::text)
  ORDER BY b.id DESC
  LIMIT $9::bigint
), sized AS (
  SELECT *, row_number() OVER (ORDER BY id DESC) AS rn, sum(row_bytes) OVER (ORDER BY id DESC ROWS UNBOUNDED PRECEDING) AS cum_bytes
  FROM candidate
), page AS (
  SELECT * FROM sized WHERE rn = 1 OR cum_bytes <= 524288
)
SELECT (SELECT count(*)::int FROM candidate) AS candidate_count,
  coalesce((SELECT jsonb_agg(",
    mailbox_json!(),
    " ORDER BY b.rn)
    FROM page b",
    mailbox_stats_join!(),
    "), '[]'::jsonb) AS items"
);

/// Parameter: `$4` the address's ID. An inbox being deleted is gone, as in mailboxFor.
static READ_GET_INBOUND_ADDRESS: Statement = read_statement!(
    "read_get_inbound_address",
    ID_PARAM,
    "SELECT ",
    mailbox_json!(),
    " AS item
FROM mailboxes b",
    mailbox_stats_join!(),
    "
WHERE ",
    mailbox_admin_ok!(),
    " AND b.workspace_id = credential.workspace_id AND b.id = $4::text
  AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp())
LIMIT 1"
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &READ_GET_INBOUND_SCAN_POLICY,
        &READ_LIST_INBOUND_WEBHOOK_DELIVERIES,
        &READ_LIST_INBOUND_DOMAINS,
        &READ_GET_INBOUND_DOMAIN,
        &READ_LIST_RECEIVING_HOSTS,
        &READ_LIST_INBOUND_SUBDOMAINS,
        &READ_GET_INBOUND_SUBDOMAIN,
        &READ_LIST_INBOUND_ADDRESSES,
        &READ_GET_INBOUND_ADDRESS,
    ]
}

/// api/src/mailbox/routes.ts mailboxAuth and admin for an ordinary API key: full access on every domain.
fn mailbox_admin(
    key: &KeyRow,
    row: &Row,
    area: &str,
    required: &'static Required,
    required_workspace: &'static Required,
) -> Result<(), Failure> {
    let key_id = row_key_id(row)?;
    auth::require_mailbox_admin(key, &key_id, area, required, required_workspace)
}

fn parsed<T: DeserializeOwned>(value: Value) -> Result<T, Failure> {
    serde_json::from_value(value).map_err(|_| Failure::internal())
}

/// A column that holds one JSON object, or nothing when its row was not found.
fn found<T: DeserializeOwned>(row: &Row, name: &str) -> Result<Option<T>, Failure> {
    column::<Option<Value>>(row, name)?.map(parsed).transpose()
}

/// A column that holds the JSON array a statement aggregated.
fn listed<T: DeserializeOwned>(row: &Row, name: &str) -> Result<Vec<T>, Failure> {
    found(row, name)?.ok_or_else(Failure::internal)
}

/// `rows.slice(0, limit)` of a page read with one row to spare, and whether that row was there.
fn shown<T>(mut rows: Vec<T>, limit: i64) -> Result<(Vec<T>, bool), Failure> {
    let limit = usize::try_from(limit).map_err(|_| Failure::internal())?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    Ok((rows, more))
}

fn member<T: Serialize + ?Sized>(
    object: &mut Object,
    name: &str,
    value: &T,
) -> Result<(), Failure> {
    object.member(name, value).ok_or_else(Failure::internal)
}

/// A stored JSON value as TypeScript answers with it after its driver parsed the column; null for none.
fn stored(text: Option<&str>) -> Result<Cow<'static, str>, Failure> {
    match text {
        Some(text) => js_json(text).map(Cow::Owned).ok_or_else(Failure::internal),
        None => Ok(Cow::Borrowed("null")),
    }
}

/// api/src/mailbox/dns.ts expectedMx: the one MX record a receiving host publishes.
#[derive(Serialize)]
struct MxRecord<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    name: &'a str,
    value: Cow<'a, str>,
    priority: u8,
}

/// `[expectedMx(name, region, mxHost)]`: the claim's own MX hostname, or Amazon SES's inbound host in the region.
fn expected_mx<'a>(name: &'a str, region: &str, mx_host: Option<&'a str>) -> [MxRecord<'a>; 1] {
    [MxRecord {
        kind: "MX",
        name,
        value: mx_host.map_or_else(
            || Cow::Owned(format!("inbound-smtp.{region}.amazonaws.com")),
            Cow::Borrowed,
        ),
        priority: 10,
    }]
}

pub(crate) fn removed(status: &str) -> bool {
    matches!(status, "disabled" | "disabling")
}

pub(crate) async fn get_inbound_scan_policy(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_GET_INBOUND_SCAN_POLICY,
        &[],
        |key, row| {
            mailbox_admin(
                key,
                row,
                MAIL_AREA,
                &RECEIVING_RULES_READ,
                &RECEIVING_RULES_READ_WORKSPACE,
            )?;
            let spam: Option<String> = column(row, "spam")?;
            scan_policy(spam.as_deref())
        },
    )
    .await
}

fn scan_policy(spam: Option<&str>) -> Result<String, Failure> {
    #[derive(Serialize)]
    struct Policy<'a> {
        spam: &'a str,
    }
    serde_json::to_string(&Policy {
        spam: spam.unwrap_or("store"),
    })
    .map_err(|_| Failure::internal())
}

/// One delivery as the statement reads it: its timestamps Postgres's text, its event ID still JSON.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDelivery {
    id: String,
    webhook_id: String,
    event_type: Option<String>,
    event_text: Option<String>,
    event_json: Option<String>,
    status: String,
    attempt_count: i64,
    last_status_code: Option<i64>,
    last_error: Option<String>,
    created_at: String,
    updated_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Delivery<'a> {
    id: &'a str,
    webhook_id: &'a str,
    event_id: String,
    status: &'a str,
    attempt_count: i64,
    last_status_code: Option<i64>,
    last_error: Option<&'a str>,
    created_at: String,
    updated_at: String,
}

/// JavaScript's `String(value)` for a parsed JSON value.
fn js_string(value: &Value) -> Option<String> {
    Some(match value {
        Value::Null => "null".to_owned(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => js_json(&number.to_string())?,
        Value::String(text) => text.clone(),
        // Array.prototype.join writes nothing for null.
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Null => Some(String::new()),
                other => js_string(other),
            })
            .collect::<Option<Vec<_>>>()?
            .join(","),
        Value::Object(_) => "[object Object]".to_owned(),
    })
}

/// `String(item.payload.id)`: every delivery's payload names its event, and anything else reads as JavaScript reads it.
fn event_id(raw: &RawDelivery) -> Result<String, Failure> {
    let json = || raw.event_json.as_deref().ok_or_else(Failure::internal);
    match raw.event_type.as_deref() {
        None => Ok("undefined".to_owned()),
        Some("null") => Ok("null".to_owned()),
        Some("string" | "boolean") => raw.event_text.clone().ok_or_else(Failure::internal),
        Some("number") => js_json(json()?).ok_or_else(Failure::internal),
        Some("object") => Ok("[object Object]".to_owned()),
        Some("array") => {
            let value: Value = serde_json::from_str(json()?).map_err(|_| Failure::internal())?;
            js_string(&value).ok_or_else(Failure::internal)
        }
        Some(_) => Err(Failure::internal()),
    }
}

fn inbound_deliveries_binding(webhook_id: &str) -> String {
    format!("inbound-webhook-deliveries:{webhook_id}")
}

fn inbound_deliveries_page(
    rows: Vec<RawDelivery>,
    limit: i64,
    binding: &str,
) -> Result<String, Failure> {
    let (rows, more) = shown(rows, limit)?;
    let mut data = Vec::with_capacity(rows.len());
    for raw in &rows {
        data.push(Delivery {
            id: &raw.id,
            webhook_id: &raw.webhook_id,
            event_id: event_id(raw)?,
            status: &raw.status,
            attempt_count: raw.attempt_count,
            last_status_code: raw.last_status_code,
            last_error: raw.last_error.as_deref(),
            created_at: iso_req(&raw.created_at)?,
            updated_at: iso_req(&raw.updated_at)?,
        });
    }
    let next = match rows.last() {
        Some(last) if more => Some(
            encode_bound_cursor(&last.created_at, &last.id, binding)
                .ok_or_else(Failure::internal)?,
        ),
        _ => None,
    };
    page_json(&data, next.as_deref()).ok_or_else(Failure::internal)
}

pub(crate) async fn list_inbound_webhook_deliveries(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    query: &BoundPageQuery,
) -> Read {
    let cursor_at = query.cursor.as_ref().map(|cursor| cursor.at.as_str());
    let cursor_id = query.cursor.as_ref().map(|cursor| cursor.id.as_str());
    let take = query.limit + 1;
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_INBOUND_WEBHOOK_DELIVERIES,
        &[&id, &cursor_at, &cursor_id, &take],
        |key, row| {
            mailbox_admin(
                key,
                row,
                MAIL_AREA,
                &CONFIGURATION_READ,
                &CONFIGURATION_READ_WORKSPACE,
            )?;
            if !column::<bool>(row, "parent_found")? {
                return Err(not_found("Webhook"));
            }
            // The route matcher hands over only a cursor bound to this webhook.
            inbound_deliveries_page(
                listed(row, "items")?,
                query.limit,
                &inbound_deliveries_binding(id),
            )
        },
    )
    .await
}

/// api/src/core/states.ts ReceivingSetup: the setup enableInboundDomain asked for, while it runs or once it gave up.
#[derive(Deserialize)]
struct RawSetup {
    status: String,
    #[serde(default)]
    error: Option<String>,
}

/// api/src/core/states.ts setupError.
fn setup_error(setup: &RawSetup) -> String {
    match setup.error.as_deref() {
        Some(error) if !error.is_empty() => {
            format!("Receiving setup failed ({error}). Enable receiving again to retry.")
        }
        _ => "Receiving setup failed. Enable receiving again to retry.".to_owned(),
    }
}

/// The host a domain-level view shows (api/src/mailbox/routes.ts primaryHost), as `domain_view_json!` writes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDomainHost {
    name: String,
    receiving_host: Option<String>,
    region: String,
    status: String,
    catch_all: String,
    mx: Option<String>,
    last_error: Option<String>,
    enabled_at: Option<String>,
    checked_at: Option<String>,
    own: bool,
}

/// What domainViews reads for one domain, as `domain_view_json!` writes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawDomain {
    id: String,
    name: String,
    fallback_region: String,
    host: Option<RawDomainHost>,
    accept_subdomains: Option<bool>,
    setup: Option<RawSetup>,
    mx_host: Option<String>,
    others: i64,
    address_count: i64,
}

#[derive(Serialize)]
struct SubdomainsView<'a> {
    enabled: bool,
    count: i64,
    dns: [MxRecord<'a>; 1],
}

/// api/src/mailbox/routes.ts domainViews for one domain.
pub(crate) fn domain_view(raw: &RawDomain) -> Result<String, Failure> {
    let host = raw.host.as_ref();
    // Until its own host routes, a domain whose setup was asked for shows that setup.
    let setup = match host {
        Some(host) if !(host.own && host.status == "waiting_for_mx") => None,
        _ => raw.setup.as_ref(),
    };
    let name = host.map_or(raw.name.as_str(), |host| {
        host.receiving_host.as_deref().unwrap_or(&host.name)
    });
    let region = host.map_or(raw.fallback_region.as_str(), |host| host.region.as_str());
    let status = setup
        .map(|setup| setup.status.as_str())
        .or(host.map(|host| host.status.as_str()))
        .unwrap_or("off");
    let last_error: Option<Cow<'_, str>> = match (host, setup) {
        (Some(host), None) => host.last_error.as_deref().map(Cow::Borrowed),
        (_, Some(setup)) if setup.status == "failed" => Some(Cow::Owned(setup_error(setup))),
        _ => None,
    };
    let mx_host = raw.mx_host.as_deref();
    let wildcard = format!("*.{}", raw.name);

    let mut view = Object::open();
    member(&mut view, "id", &raw.id)?;
    member(&mut view, "name", name)?;
    member(&mut view, "region", region)?;
    member(&mut view, "status", status)?;
    member(&mut view, "dns", &expected_mx(name, region, mx_host))?;
    view.raw("mx", &stored(host.and_then(|host| host.mx.as_deref()))?);
    member(&mut view, "lastError", &last_error)?;
    member(
        &mut view,
        "enabledAt",
        &iso_any_opt(host.and_then(|host| host.enabled_at.as_deref()))?,
    )?;
    member(
        &mut view,
        "checkedAt",
        &iso_any_opt(host.and_then(|host| host.checked_at.as_deref()))?,
    )?;
    member(
        &mut view,
        "catchAll",
        host.map_or("store", |host| host.catch_all.as_str()),
    )?;
    member(&mut view, "addressCount", &raw.address_count)?;
    member(
        &mut view,
        "subdomains",
        &SubdomainsView {
            enabled: raw.accept_subdomains.unwrap_or(false),
            count: raw.others,
            dns: expected_mx(&wildcard, region, mx_host),
        },
    )?;
    Ok(view.close())
}

fn region_settings_missing() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "REGION_SETTINGS_NOT_INITIALIZED",
        "Run database migrations to initialize SES region settings.",
    )
}

fn domains_admin(key: &KeyRow, row: &Row) -> Result<(), Failure> {
    mailbox_admin(
        key,
        row,
        DOMAINS_AREA,
        &RECEIVING_RULES_READ,
        &RECEIVING_RULES_READ_WORKSPACE,
    )
}

fn domains_list(rows: &[RawDomain]) -> Result<String, Failure> {
    let mut out = String::from(r#"{"data":["#);
    for (at, raw) in rows.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        out.push_str(&domain_view(raw)?);
    }
    out.push_str("]}");
    Ok(out)
}

pub(crate) async fn list_inbound_domains(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    let regional = settings.regional_sending == Some(true);
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_INBOUND_DOMAINS,
        &[&settings.multi_tenant, &regional],
        |key, row| {
            domains_admin(key, row)?;
            if !column::<bool>(row, "settings_found")? {
                return Err(region_settings_missing());
            }
            domains_list(&listed::<RawDomain>(row, "items")?)
        },
    )
    .await
}

pub(crate) async fn get_inbound_domain(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    let regional = settings.regional_sending == Some(true);
    run(
        db,
        settings,
        key_hash,
        &READ_GET_INBOUND_DOMAIN,
        &[&id, &settings.multi_tenant, &regional],
        |key, row| {
            domains_admin(key, row)?;
            let Some(raw) = found::<RawDomain>(row, "item")? else {
                return Err(not_found("Domain"));
            };
            domain_view(&raw)
        },
    )
    .await
}

/// What api/src/domains/hosted.ts hostedDomain reads of a hosted domain's claim, for hostView.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawClaim {
    receiving_state: String,
    receiving_host: Option<String>,
    receiving_lost_since: Option<String>,
    /// `identity.issue` as stored, and the host it names when that is a string.
    issue: Option<String>,
    issue_host: Option<String>,
    mx_host: Option<String>,
    setup_status: Option<String>,
}

/// One receiving host's row, as READ_LIST_RECEIVING_HOSTS writes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawHost {
    id: String,
    domain_id: String,
    name: String,
    own: bool,
    status: String,
    catch_all: String,
    region: String,
    mx: Option<String>,
    mx_state: Option<String>,
    issue: Option<String>,
    lost_since: Option<String>,
    address_count: i64,
    metadata: String,
    created_at: String,
    updated_at: String,
}

/// api/src/domains/receiving/hosts.ts hostView. Hosted, the claim keeps the domain's own row's issue and the primary
/// host's MX grace (states.ts hostGraceStart).
pub(crate) fn host_view(raw: &RawHost, claim: Option<&RawClaim>) -> Result<String, Failure> {
    let gone = removed(&raw.status);
    let issue = if gone {
        None
    } else {
        match claim {
            Some(claim) if raw.own => claim
                .issue
                .as_deref()
                .filter(|_| claim.issue_host.as_deref() == Some(raw.name.as_str())),
            _ => raw.issue.as_deref(),
        }
    };
    let grace = match claim {
        Some(claim) if claim.receiving_host.as_deref() == Some(raw.name.as_str()) => {
            if claim.receiving_state == "lost" {
                claim.receiving_lost_since.as_deref()
            } else {
                None
            }
        }
        _ => raw.lost_since.as_deref(),
    };
    let lost = raw.status == "active" && grace.is_some_and(|since| !since.is_empty());
    let failed = raw.status == "failed"
        || (raw.own
            && raw.status == "waiting_for_mx"
            && claim.is_some_and(|claim| claim.setup_status.as_deref() == Some("failed")));
    let status = if gone {
        "removed"
    } else if failed {
        "failed"
    } else if raw.status != "active" {
        "pending"
    } else if lost {
        "lost"
    } else if raw.mx_state.as_deref() == Some("mixed") {
        "mixed"
    } else {
        "active"
    };
    let mx_host = claim.and_then(|claim| claim.mx_host.as_deref());

    let mut view = Object::open();
    member(&mut view, "id", &raw.id)?;
    member(&mut view, "domainId", &raw.domain_id)?;
    member(&mut view, "name", &raw.name)?;
    member(&mut view, "status", status)?;
    member(&mut view, "catchAll", &raw.catch_all)?;
    member(
        &mut view,
        "dns",
        &expected_mx(&raw.name, &raw.region, mx_host),
    )?;
    view.raw("mx", &stored(raw.mx.as_deref())?);
    view.raw("issue", &stored(issue)?);
    member(&mut view, "addressCount", &raw.address_count)?;
    view.raw("metadata", &stored(Some(&raw.metadata))?);
    member(&mut view, "createdAt", &iso_any(&raw.created_at)?)?;
    member(&mut view, "updatedAt", &iso_any(&raw.updated_at)?)?;
    Ok(view.close())
}

fn hosts_list(rows: &[RawHost], claim: Option<&RawClaim>) -> Result<String, Failure> {
    let mut out = String::from(r#"{"data":["#);
    for (at, raw) in rows.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        out.push_str(&host_view(raw, claim)?);
    }
    out.push_str("]}");
    Ok(out)
}

pub(crate) async fn list_receiving_hosts(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_RECEIVING_HOSTS,
        &[&id, &settings.multi_tenant],
        |key, row| {
            domains_admin(key, row)?;
            if !column::<bool>(row, "domain_found")? {
                return Err(not_found("Domain"));
            }
            let claim = found::<RawClaim>(row, "claim")?;
            hosts_list(&listed::<RawHost>(row, "items")?, claim.as_ref())
        },
    )
    .await
}

/// The domain a subdomain read is about.
#[derive(Deserialize)]
pub(crate) struct RawParentDomain {
    pub(crate) id: String,
    pub(crate) name: String,
}

/// One host below a domain's own row, as `subdomain_json!` writes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawSubdomain {
    id: String,
    name: String,
    cursor: String,
    removed: bool,
    metadata: String,
    mx: Option<String>,
    catch_all: String,
    address_count: i64,
    created_at: String,
    updated_at: String,
}

/// What receivingParent found: the domain, its own row's region and, hosted, the claim's MX hostname.
pub(crate) struct ReceivingParent {
    pub(crate) domain: RawParentDomain,
    pub(crate) region: String,
    pub(crate) mx_host: Option<String>,
}

/// api/src/mailbox/routes.ts receivingParent's answers: no such domain, or a domain whose own row doesn't receive.
pub(crate) fn receiving_parent(row: &Row, multi_tenant: bool) -> Result<ReceivingParent, Failure> {
    let Some(domain) = found::<RawParentDomain>(row, "parent_domain")? else {
        return Err(not_found("Domain"));
    };
    if !column::<bool>(row, "parent_usable")? {
        return Err(receiving_not_enabled(&domain, multi_tenant));
    }
    let region: Option<String> = column(row, "parent_region")?;
    Ok(ReceivingParent {
        domain,
        region: region.ok_or_else(Failure::internal)?,
        mx_host: column(row, "mx_host")?,
    })
}

pub(crate) fn receiving_not_enabled(domain: &RawParentDomain, multi_tenant: bool) -> Failure {
    let (name, id) = (&domain.name, &domain.id);
    let message = if multi_tenant {
        format!(
            "{name} doesn\u{2019}t receive mail yet. Add a receiving host with POST /v1/inbound/domains/{id}/hosts and {{\"name\":\"<subdomain>\"}} (or turn receiving on with POST /v1/inbound/domains/{id}/enable), then add subdomains."
        )
    } else {
        format!(
            "Enable receiving for {name} first: POST /v1/inbound/domains/{id}/enable, then add subdomains."
        )
    };
    Failure::known(StatusCode::CONFLICT, "MAILBOX_DOMAIN_NOT_ENABLED", message)
}

/// api/src/mailbox/routes.ts subdomainViews for one host: active until it is removed, on the parent's MX record.
pub(crate) fn subdomain_view(
    raw: &RawSubdomain,
    parent: &ReceivingParent,
) -> Result<String, Failure> {
    let mut view = Object::open();
    member(&mut view, "id", &raw.id)?;
    member(&mut view, "name", &raw.name)?;
    member(&mut view, "parentDomainId", &parent.domain.id)?;
    member(&mut view, "parentName", &parent.domain.name)?;
    member(
        &mut view,
        "status",
        if raw.removed { "disabled" } else { "active" },
    )?;
    view.raw("metadata", &stored(Some(&raw.metadata))?);
    member(
        &mut view,
        "dns",
        &expected_mx(&raw.name, &parent.region, parent.mx_host.as_deref()),
    )?;
    view.raw("mx", &stored(raw.mx.as_deref())?);
    member(&mut view, "catchAll", &raw.catch_all)?;
    member(&mut view, "addressCount", &raw.address_count)?;
    member(&mut view, "createdAt", &iso_any(&raw.created_at)?)?;
    member(&mut view, "updatedAt", &iso_any(&raw.updated_at)?)?;
    Ok(view.close())
}

/// A page of subdomains in name order; the next one starts after the last shown row's stored name.
fn subdomains_page(
    rows: Vec<RawSubdomain>,
    limit: i64,
    parent: &ReceivingParent,
) -> Result<String, Failure> {
    let (rows, more) = shown(rows, limit)?;
    let next = rows
        .last()
        .filter(|_| more)
        .map(|last| last.cursor.as_str());
    let next = serde_json::to_string(&next).map_err(|_| Failure::internal())?;
    let mut out = String::from(r#"{"data":["#);
    for (at, raw) in rows.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        out.push_str(&subdomain_view(raw, parent)?);
    }
    out.push_str(r#"],"nextCursor":"#);
    out.push_str(&next);
    out.push('}');
    Ok(out)
}

pub(crate) async fn list_inbound_subdomains(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    query: &InboundSubdomainsQuery,
) -> Read {
    let take = query.limit + 1;
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_INBOUND_SUBDOMAINS,
        &[
            &id,
            &query.status,
            &query.cursor,
            &take,
            &settings.multi_tenant,
        ],
        |key, row| {
            domains_admin(key, row)?;
            let parent = receiving_parent(row, settings.multi_tenant)?;
            subdomains_page(listed(row, "items")?, query.limit, &parent)
        },
    )
    .await
}

pub(crate) async fn get_inbound_subdomain(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    subdomain_id: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_GET_INBOUND_SUBDOMAIN,
        &[&id, &subdomain_id, &settings.multi_tenant],
        |key, row| {
            domains_admin(key, row)?;
            let parent = receiving_parent(row, settings.multi_tenant)?;
            let Some(raw) = found::<RawSubdomain>(row, "item")? else {
                return Err(not_found("Subdomain"));
            };
            subdomain_view(&raw, &parent)
        },
    )
    .await
}

/// One address's row with its address rows and thread stats, as `mailbox_json!` writes it. `rules`, `metadata` and
/// each stored send limit stay Postgres's text of the JSON.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawMailbox {
    id: String,
    key: Option<String>,
    address: String,
    display_name: Option<String>,
    public_address: Option<String>,
    aliases: Vec<String>,
    rules: String,
    metadata: String,
    origin: String,
    created_at: String,
    updated_at: String,
    expires_at: Option<String>,
    threads: Option<i64>,
    unread: Option<i64>,
    last: Option<String>,
    per_hour: Option<String>,
    per_day: Option<String>,
    per_recipient_per_hour: Option<String>,
    #[serde(rename = "perThreadPer10Minutes")]
    per_thread_per_10_minutes: Option<String>,
    other_limits: Option<String>,
    require_dmarc: bool,
    kind: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MailboxStats {
    threads: i64,
    unread_threads: i64,
    last_message_at: Option<String>,
}

/// api/src/mailbox/send.ts sendLimitsFor: DEFAULT_SEND_LIMITS with the stored limits over them. A stored member of
/// another name (none is written) follows the four.
fn send_limits(raw: &RawMailbox) -> Result<String, Failure> {
    let limits = [
        ("perHour", raw.per_hour.as_deref(), "100"),
        ("perDay", raw.per_day.as_deref(), "1000"),
        (
            "perRecipientPerHour",
            raw.per_recipient_per_hour.as_deref(),
            "20",
        ),
        (
            "perThreadPer10Minutes",
            raw.per_thread_per_10_minutes.as_deref(),
            "10",
        ),
    ];
    let mut view = Object::open();
    for (name, value, default) in limits {
        match value {
            Some(value) => view.raw(name, &stored(Some(value))?),
            None => view.raw(name, default),
        }
    }
    let mut out = view.close();
    if let Some(other) = raw.other_limits.as_deref() {
        let other = stored(Some(other))?;
        let members = other
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .ok_or_else(Failure::internal)?;
        if !members.is_empty() {
            out.pop();
            out.push(',');
            out.push_str(members);
            out.push('}');
        }
    }
    Ok(out)
}

/// api/src/mailbox/routes.ts mailboxView.
pub(crate) fn mailbox_view(raw: &RawMailbox) -> Result<String, Failure> {
    // Array.prototype.sort's default order: by UTF-16 code unit.
    let mut aliases: Vec<&str> = raw.aliases.iter().map(String::as_str).collect();
    aliases.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));

    let mut view = Object::open();
    member(&mut view, "id", &raw.id)?;
    member(&mut view, "key", &raw.key)?;
    member(&mut view, "address", &raw.address)?;
    member(&mut view, "displayName", &raw.display_name)?;
    // `address.split('@')[1]`: JSON.stringify leaves out what an address without @ has there.
    if let Some(domain) = raw.address.split('@').nth(1) {
        member(&mut view, "domain", domain)?;
    }
    member(&mut view, "publicAddress", &raw.public_address)?;
    member(&mut view, "aliases", &aliases)?;
    view.raw("rules", &stored(Some(&raw.rules))?);
    view.raw("metadata", &stored(Some(&raw.metadata))?);
    member(&mut view, "origin", &raw.origin)?;
    member(&mut view, "createdAt", &iso_any(&raw.created_at)?)?;
    member(&mut view, "updatedAt", &iso_any(&raw.updated_at)?)?;
    member(
        &mut view,
        "expiresAt",
        &iso_any_opt(raw.expires_at.as_deref())?,
    )?;
    member(
        &mut view,
        "stats",
        &MailboxStats {
            threads: raw.threads.unwrap_or(0),
            unread_threads: raw.unread.unwrap_or(0),
            last_message_at: iso_any_opt(raw.last.as_deref())?,
        },
    )?;
    view.raw("sendLimits", &send_limits(raw)?);
    member(&mut view, "requireDmarc", &raw.require_dmarc)?;
    member(&mut view, "kind", &raw.kind)?;
    Ok(view.close())
}

fn addresses_admin(key: &KeyRow, row: &Row) -> Result<(), Failure> {
    mailbox_admin(
        key,
        row,
        ADDRESSES_AREA,
        &INBOXES_READ,
        &INBOXES_READ_WORKSPACE,
    )
}

/// `rows.slice(0, limit)` as buildBoundedPageJson writes them: more follow when there were more candidates than shown.
fn addresses_page(rows: Vec<RawMailbox>, candidates: i32, limit: i64) -> Result<String, Failure> {
    let (rows, _) = shown(rows, limit)?;
    let mut items = Vec::with_capacity(rows.len());
    for raw in &rows {
        items.push((raw.id.clone(), mailbox_view(raw)?));
    }
    let more = usize::try_from(candidates).map_err(|_| Failure::internal())? > items.len();
    build_bounded_page_json(&items, more, PAGE_MAX_BYTES, |last| Some(last.to_owned()))
        .ok_or_else(Failure::internal)
}

pub(crate) async fn list_inbound_addresses(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &InboundAddressesQuery,
) -> Read {
    let take = query.limit + 1;
    let read = run(
        db,
        settings,
        key_hash,
        &READ_LIST_INBOUND_ADDRESSES,
        &[
            &query.domain,
            &query.origin,
            &query.kind,
            &query.permanent,
            &query.cursor,
            &take,
        ],
        |key, row| {
            addresses_admin(key, row)?;
            let candidates: Option<i32> = column(row, "candidate_count")?;
            addresses_page(listed(row, "items")?, candidates.unwrap_or(0), query.limit)
        },
    )
    .await;
    with_read_limit(read, ADDRESSES_READ_SECONDS)
}

pub(crate) async fn get_inbound_address(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    address_id: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_GET_INBOUND_ADDRESS,
        &[&address_id],
        |key, row| {
            addresses_admin(key, row)?;
            let Some(raw) = found::<RawMailbox>(row, "item")? else {
                return Err(not_found("Receiving address"));
            };
            mailbox_view(&raw)
        },
    )
    .await
}
