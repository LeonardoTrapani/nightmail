//! R5d `w4`: remaining pure-Postgres GET reads (4 operations; all `reads_slot_eligible() == false`).
//!
//! - `getInboundOverview` (`GET /v1/inbound/overview`, `api/src/mailbox/inbound/overview.ts:158`)
//! - `getEmailContent` (`GET /v1/emails/{id}/content`, `api/src/sending/routes.ts:208`)
//! - `getInboundMessage` (`GET /v1/inbound/messages/{messageId}`, `api/src/mailbox/inbound/threads.ts:490`)
//! - `getInboxMessage` (`GET /v1/inboxes/{id}/messages/{messageId}`, `api/src/mailbox/inboxes/routes.ts:418`)
//!
//! Each is one `read_statement_gated!`: the key, its charge, what decides whether the request is this server's and
//! everything the answer reads come from one snapshot. What TypeScript must answer (a body stored as HTML, a campaign
//! email, a rule without its compiled form) is handed back before the key is charged.

use std::collections::HashMap;

use axum::http::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::Row;
use tokio_postgres::types::{ToSql, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::reads::audience_campaigns::{Object, js_json};
use crate::reads::display_text::display_text;
use crate::reads::inbound_domains::{RawMailbox, mailbox_view};
use crate::reads::webhook_crypto::{WebhookKeys, webhook_url_hint};
use crate::reads::webhooks_endpoints::{RawEndpoint, endpoint_view};
use crate::reads::workspace_identity::region_settings_missing;
use crate::reads::{
    base64url_decode_strict, base64url_encode, encode_uri_component, not_found, row_key_id,
    run_gated, sort_js_jsonb_keys, with_read_limit,
};
use crate::respond::{
    Failure, RECEIVING_RULES_READ, RECEIVING_RULES_READ_WORKSPACE, SENT_MAIL_READ,
};

use super::remaining_pg::{
    INBOUND_READ_SECONDS, InboxRow, ListedEndpoint, MAILBOX_AREA, ThreadMessage, array_of,
    endpoint_entry, inbox_message, inbox_visible, js_trimmed, json_of, put, reply_text,
    rituals_compiled, thread_message,
};
use super::{InboundMessageQuery, InboundOverviewQuery, InboxMessageQuery};

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GET_INBOUND_OVERVIEW,
        &GET_EMAIL_CONTENT,
        &GET_INBOUND_MESSAGE,
        &GET_INBOX_MESSAGE,
    ]
}

/// A JSON array column, each item read as `T`.
fn items<T: DeserializeOwned>(row: &Row, name: &str) -> Result<Vec<T>, Failure> {
    let listed = column::<Option<Value>>(row, name)?.ok_or_else(Failure::internal)?;
    serde_json::from_value(listed).map_err(|_| Failure::internal())
}

/// What a gate left to TypeScript and this statement read all the same (core/errors.ts DATABASE_CONFLICT): the
/// caller retries.
fn raced() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
    .retry("1")
}

// ---------- GET /v1/inbound/overview ----------

/// overview.ts KINDS, what `kind` lists when it is left out.
const KINDS: [&str; 5] = ["address", "inbox", "route", "pattern", "catch_all"];
/// overview.ts OVERVIEW_ENDPOINTS.
const OVERVIEW_ENDPOINTS: usize = 100;

/// api/src/webhooks/endpoints.ts endpointColumns over `mailbox_webhooks h`.
macro_rules! endpoint_columns {
    () => {
        "h.id, h.key, h.type, h.url, h.name, h.description, h.event_types, h.mailbox_ids, h.verified, h.expires_at, h.declined_at,
      h.created_at, h.paused, h.reconfirm, h.encrypted_target, h.per_minute, h.retry_on_timeout, h.idempotent, h.request_from"
    };
}

/// An endpoint row `x` as `RawEndpoint`, `ListedEndpoint` and `EndpointMeta` read it (the members
/// `remaining_pg::LIST_INBOUND_ENDPOINTS` writes, and the addresses it is subscribed to).
macro_rules! endpoint_members {
    () => {
        "'id', x.id, 'key', x.key, 'type', x.type, 'url', x.url, 'verified', x.verified,
      'expiresAt', x.expires_at::text, 'declinedAt', x.declined_at::text, 'createdAt', x.created_at::text,
      'paused', x.paused, 'reconfirm', x.reconfirm, 'encryptedTarget', x.encrypted_target, 'perMinute', x.per_minute,
      'retryOnTimeout', x.retry_on_timeout, 'idempotent', x.idempotent, 'requestFrom', x.request_from, 'lastError', NULL::text,
      'name', x.name, 'description', x.description, 'eventTypes', x.event_types, 'mailboxIds', x.mailbox_ids"
    };
}

/// A webhook row `c` as `Hook` reads it (overview.ts Hook).
macro_rules! hook_members {
    () => {
        "'id', c.id, 'name', c.name, 'description', c.description, 'url', c.url, 'eventTypes', c.event_types, 'mailboxIds', c.mailbox_ids, 'paused', c.paused"
    };
}

/// `$4` the kinds listed, `$5` origin, `$6` the receiving host, `$7` whether the page is the first, `$8` to `$11` the
/// cursor (host, rank, match, id), `$12` the limit and one to spare, `$13` whether the installation is hosted, `$14`
/// whether it sends regionally.
const INBOUND_OVERVIEW_PARAMS: &[Type] = auth_params!(
    Type::TEXT_ARRAY,
    Type::TEXT,
    Type::TEXT,
    Type::BOOL,
    Type::TEXT,
    Type::INT4,
    Type::TEXT,
    Type::TEXT,
    Type::INT8,
    Type::BOOL,
    Type::BOOL
);

/// getInboundOverview in one statement, for a key that manages every address (overview.ts with `manage` true, no
/// `scope` and no `q`): its routes statement (counts, one page and what each page row refers to), withRegionSettings'
/// regions (as `inbound_domains::READ_LIST_INBOUND_DOMAINS` reads them) and its workspace statement (the rules, the
/// first endpoints and inbound webhooks with their route counts, and the domains). TypeScript reads these one after
/// the other; here they share a snapshot, so the rules the gate judged are the rules the answer shows.
///
/// Each address is written as `inbound_domains::RawMailbox` reads one and each endpoint as `RawEndpoint` does. What
/// is echoed as stored (`domains`, each rule's recipe) is Postgres's text of the JSON, so its members keep their order.
///
/// TypeScript's to answer, uncharged: a workspace with a rule the plan holds no compiled form of (ritualCalls
/// compiles it there).
static GET_INBOUND_OVERVIEW: Statement = read_statement_gated!(
    "read_r5d_get_inbound_overview",
    INBOUND_OVERVIEW_PARAMS,
    rituals_compiled!(),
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
  WHERE $13::bool AND $14::bool AND r.sending_state IN ('ready','disabled')
), e AS (
  SELECT m.id, CASE WHEN m.kind='inbox' THEN 'inbox' ELSE 'address' END AS kind, m.origin, m.address AS match, split_part(m.address,'@',2) AS host,
    CASE WHEN m.kind='inbox' THEN 3 WHEN m.origin='auto' THEN 4 ELSE 0 END AS rank, m.id AS address_id, NULL::text AS route_id, NULL::text AS domain_id, NULL::text AS catch_all
  FROM mailboxes m WHERE m.workspace_id=credential.workspace_id AND (m.delete_after IS NULL OR m.delete_after>statement_timestamp())
  UNION ALL
  SELECT m.id||':'||r, 'pattern', 'api', r, split_part(r,'@',2), 2, m.id, NULL::text, NULL::text, NULL::text
  FROM mailboxes m CROSS JOIN LATERAL jsonb_array_elements_text(m.rules) r
  WHERE m.workspace_id=credential.workspace_id AND (m.delete_after IS NULL OR m.delete_after>statement_timestamp())
  UNION ALL
  SELECT r.id, CASE WHEN starts_with(r.match,'*@') THEN 'catch_all' WHEN position('*' IN r.match)>0 THEN 'pattern' ELSE 'route' END, 'api', r.match, split_part(r.match,'@',2),
    CASE WHEN starts_with(r.match,'*@') THEN 5 WHEN position('*' IN r.match)>0 THEN 2 ELSE 1 END, NULL::text, r.id, NULL::text, NULL::text
  FROM mail_routes r WHERE r.workspace_id=credential.workspace_id
    AND NOT EXISTS (SELECT FROM mailbox_addresses a WHERE a.workspace_id=credential.workspace_id AND a.address=r.match AND a.kind<>'public')
  UNION ALL
  SELECT 'default:'||CASE WHEN d.parent_id IS NULL THEN d.domain_id ELSE d.id END, 'catch_all', 'api', '*@'||coalesce(d.receiving_host,d.name), coalesce(d.receiving_host,d.name), 5, NULL::text, NULL::text, d.domain_id, d.catch_all
  FROM mailbox_domains d WHERE d.workspace_id=credential.workspace_id AND d.status='active'
    AND NOT EXISTS (SELECT FROM mail_routes r WHERE r.workspace_id=credential.workspace_id AND r.match='*@'||coalesce(d.receiving_host,d.name))
), f AS (
  SELECT * FROM e WHERE ($6::text IS NULL OR e.host=$6::text)
), p AS (
  SELECT f.* FROM f WHERE f.kind = ANY($4::text[]) AND ($5::text IS NULL OR f.kind<>'address' OR f.origin=$5::text)
    AND ($7::boolean OR (f.host, f.rank, f.match, f.id) > ($8::text, $9::int, $10::text, $11::text))
  ORDER BY f.host, f.rank, f.match, f.id LIMIT $12::bigint
), pr AS (
  SELECT p.*, r.id AS rid, r.destinations AS rto, r.enabled AS ren FROM p LEFT JOIN LATERAL (
    SELECT r.id, r.destinations, r.enabled FROM mail_routes r WHERE r.workspace_id=credential.workspace_id
      AND (r.id=p.route_id OR (p.kind IN ('address','inbox') AND r.match=p.match)) LIMIT 1) r ON true
), dest AS (
  SELECT DISTINCT d FROM pr CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN jsonb_typeof(pr.rto)='array' THEN pr.rto ELSE '[]'::jsonb END) d
), ids AS (SELECT DISTINCT address_id AS id FROM p WHERE address_id IS NOT NULL
), cand AS (
  SELECT h.id,h.name,h.description,h.url,h.event_types,h.mailbox_ids,h.paused FROM mailbox_webhooks h
  WHERE h.workspace_id=credential.workspace_id AND h.type='webhook'
    AND h.event_types ? 'message.received' AND (h.mailbox_ids IS NULL OR h.mailbox_ids ?| ARRAY(SELECT id FROM ids))
), cfg AS (SELECT c.config, c.programs FROM mail_ritual_configs c WHERE c.workspace_id=credential.workspace_id
), refs AS (SELECT DISTINCT ref FROM cfg CROSS JOIN LATERAL jsonb_each(coalesce(cfg.programs->'rituals','{}'::jsonb)) r(k, ir)
  CROSS JOIN LATERAL jsonb_array_elements_text(coalesce(r.ir->'refs','[]'::jsonb)) ref
), first AS (SELECT ",
    endpoint_columns!(),
    " FROM mailbox_webhooks h WHERE h.workspace_id=credential.workspace_id AND h.key IS NOT NULL ORDER BY h.key LIMIT 101
), named AS (SELECT ",
    endpoint_columns!(),
    " FROM mailbox_webhooks h WHERE h.workspace_id=credential.workspace_id AND h.key IN (SELECT substr(ref,10) FROM refs WHERE starts_with(ref,'endpoint:'))
), eps AS (SELECT * FROM first UNION SELECT * FROM named
), hk AS (SELECT h.id,h.name,h.description,h.url,h.event_types,h.mailbox_ids,h.paused FROM mailbox_webhooks h
  WHERE h.workspace_id=credential.workspace_id AND h.type='webhook' AND h.key IS NULL ORDER BY h.paused, h.id DESC LIMIT 101
), listed AS (SELECT id FROM eps UNION SELECT id FROM hk
), usage AS (SELECT d AS id, count(*)::int AS n FROM mail_routes r CROSS JOIN LATERAL jsonb_array_elements_text(r.destinations) d
  WHERE r.workspace_id=credential.workspace_id AND jsonb_typeof(r.destinations)='array' AND r.destinations ?| ARRAY(SELECT id FROM listed) AND d IN (SELECT id FROM listed) GROUP BY d
), recent AS (SELECT m.verdicts->'ritualsActed' AS keys, m.received_at FROM mail_messages m WHERE m.workspace_id=credential.workspace_id AND m.direction='inbound'
  ORDER BY m.received_at DESC, m.id DESC LIMIT 1000
), acted AS (SELECT k, max(recent.received_at) AS last FROM recent CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN jsonb_typeof(recent.keys)='array' THEN recent.keys ELSE '[]'::jsonb END) k GROUP BY k
), names AS (SELECT a.mailbox_id AS id, a.address FROM mailbox_addresses a WHERE a.workspace_id=credential.workspace_id AND a.kind='primary'
  AND a.mailbox_id IN (SELECT b->>'target' FROM cfg CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(cfg.config->'attachments')='array' THEN cfg.config->'attachments' ELSE '[]'::jsonb END) b)
)
SELECT EXISTS (SELECT 1 FROM region_settings) AS settings_found,
  coalesce((SELECT version FROM mail_routing_state WHERE workspace_id=credential.workspace_id),0) AS version,
  (SELECT coalesce(jsonb_object_agg(k, n),'{}'::jsonb) FROM (SELECT CASE WHEN kind='address' AND origin='auto' THEN 'auto' ELSE kind END AS k, count(*)::int AS n FROM f GROUP BY 1) x) AS counts,
  (SELECT coalesce(jsonb_agg(jsonb_build_object('id',pr.id,'kind',pr.kind,'match',pr.match,'host',pr.host,'rank',pr.rank,'address_id',pr.address_id,'domain_id',pr.domain_id,'catch_all',pr.catch_all,
    'route',CASE WHEN pr.rid IS NULL THEN NULL ELSE jsonb_build_object('id',pr.rid,'to',pr.rto,'enabled',pr.ren) END) ORDER BY pr.host,pr.rank,pr.match,pr.id),'[]'::jsonb) FROM pr) AS page,
  (SELECT coalesce(jsonb_agg(jsonb_build_object('id', b.id, 'key', b.key, 'address', b.address, 'displayName', b.display_name,
      'publicAddress', (SELECT a.address FROM mailbox_addresses a WHERE a.workspace_id = credential.workspace_id AND a.mailbox_id = b.id AND a.kind = 'public' LIMIT 1),
      'aliases', coalesce((SELECT jsonb_agg(a.address) FROM mailbox_addresses a WHERE a.workspace_id = credential.workspace_id AND a.mailbox_id = b.id AND a.kind = 'alias'), '[]'::jsonb),
      'rules', b.rules::text, 'metadata', b.metadata::text, 'origin', b.origin,
      'createdAt', b.created_at::text, 'updatedAt', b.updated_at::text, 'expiresAt', b.expires_at::text,
      'threads', stats.threads, 'unread', stats.unread, 'last', stats.last,
      'perHour', (b.send_limits->'perHour')::text, 'perDay', (b.send_limits->'perDay')::text,
      'perRecipientPerHour', (b.send_limits->'perRecipientPerHour')::text, 'perThreadPer10Minutes', (b.send_limits->'perThreadPer10Minutes')::text,
      'otherLimits', CASE WHEN jsonb_typeof(b.send_limits) = 'object'
        THEN nullif((b.send_limits - 'perHour' - 'perDay' - 'perRecipientPerHour' - 'perThreadPer10Minutes')::text, '{}') END,
      'requireDmarc', b.require_dmarc, 'kind', b.kind)),'[]'::jsonb)
    FROM mailboxes b LEFT JOIN LATERAL (
      SELECT count(*)::int AS threads, (count(*) FILTER (WHERE t.unread_count > 0))::int AS unread, max(t.last_message_at)::text AS last
      FROM mailbox_threads t WHERE t.workspace_id = credential.workspace_id AND t.mailbox_id = b.id AND t.trashed_at IS NULL) stats ON true
    WHERE b.workspace_id=credential.workspace_id AND b.id IN (SELECT id FROM ids)) AS boxes,
  (SELECT coalesce(jsonb_agg(jsonb_build_object('id',m.id,'address',m.address,'displayName',m.display_name)),'[]'::jsonb)
    FROM mailboxes m WHERE m.workspace_id=credential.workspace_id AND m.id IN (SELECT d FROM dest) AND m.id NOT IN (SELECT id FROM ids)) AS dest_boxes,
  (SELECT coalesce(jsonb_agg(jsonb_build_object(",
    endpoint_members!(),
    ")),'[]'::jsonb) FROM (SELECT ",
    endpoint_columns!(),
    " FROM mailbox_webhooks h WHERE h.workspace_id=credential.workspace_id AND h.key IS NOT NULL AND h.id IN (SELECT d FROM dest)) x) AS dest_endpoints,
  (SELECT coalesce(jsonb_agg(jsonb_build_object(",
    hook_members!(),
    ")),'[]'::jsonb) FROM (
    SELECT h.id,h.name,h.description,h.url,h.event_types,h.mailbox_ids,h.paused FROM mailbox_webhooks h
    WHERE h.workspace_id=credential.workspace_id AND h.type='webhook' AND h.id IN (SELECT d FROM dest)) c) AS dest_hooks,
  (SELECT coalesce(jsonb_object_agg(i.id, jsonb_build_object('list', s.list, 'total', n.total, 'active', n.active)),'{}'::jsonb) FROM ids i
    CROSS JOIN LATERAL (SELECT coalesce(jsonb_agg(jsonb_build_object(",
    hook_members!(),
    ") ORDER BY c.paused, c.id),'[]'::jsonb) AS list FROM (
      SELECT * FROM cand c WHERE c.mailbox_ids IS NULL OR c.mailbox_ids ? i.id ORDER BY c.paused, c.id LIMIT 50) c) s
    CROSS JOIN LATERAL (SELECT count(*)::int AS total, (count(*) FILTER (WHERE NOT c.paused))::int AS active FROM cand c WHERE c.mailbox_ids IS NULL OR c.mailbox_ids ? i.id) n) AS subscribers,
  (SELECT config FROM cfg) AS config, (SELECT programs FROM cfg) AS programs,
  (SELECT coalesce(jsonb_agg((r.item->'recipe')::text ORDER BY r.ord),'[]'::jsonb) FROM cfg
    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(cfg.config->'rituals')='array' THEN cfg.config->'rituals' ELSE '[]'::jsonb END) WITH ORDINALITY r(item, ord)) AS recipes,
  ",
    r#"(SELECT coalesce(jsonb_object_agg(k, to_char(last AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),'{}'::jsonb) FROM acted) AS acted,
  (SELECT coalesce(jsonb_object_agg(id, address),'{}'::jsonb) FROM names) AS names,
  (SELECT coalesce(jsonb_agg(jsonb_build_object("#,
    endpoint_members!(),
    ", 'listed', x.id IN (SELECT id FROM first),
    'routes', coalesce((SELECT n FROM usage WHERE usage.id=x.id),0))),'[]'::jsonb) FROM eps x) AS endpoints,
  (SELECT count(*) > 100 FROM first) AS endpoints_more,
  (SELECT relay_replies_enabled FROM workspaces WHERE id=credential.workspace_id) AS relay,
  (SELECT coalesce(jsonb_agg(jsonb_build_object(",
    hook_members!(),
    ", 'routes', coalesce((SELECT n FROM usage WHERE usage.id=c.id),0)) ORDER BY c.paused, c.id DESC),'[]'::jsonb) FROM hk c) AS hooks,
  (SELECT count(*) > 100 FROM hk) AS hooks_more,
  (SELECT coalesce(jsonb_agg(jsonb_build_object('id',m.id,'key',m.key,'address',m.address,'displayName',m.display_name)),'[]'::jsonb)
    FROM mailboxes m WHERE m.workspace_id=credential.workspace_id AND m.key IN (SELECT substr(ref,7) FROM refs WHERE starts_with(ref,'inbox:'))) AS keyed,
  (SELECT coalesce(jsonb_agg(jsonb_build_object('id',d.id,'name',coalesce(md.receiving_host,d.name),'domain',d.name,
      'hosts',(SELECT coalesce(jsonb_agg(coalesce(h.receiving_host,h.name) ORDER BY h.parent_id NULLS FIRST, h.created_at),'[]'::jsonb) FROM mailbox_domains h
        WHERE h.workspace_id=credential.workspace_id AND h.domain_id=d.id AND NOT h.status IN ('disabled','disabling')),
      'status',coalesce(md.status,'off'),
      'catchAll',CASE WHEN md.catch_all IN ('create_mailbox','create_address') THEN 'create_address' ELSE 'store' END) ORDER BY d.name),'[]'::jsonb)::text
    FROM operation_domains d LEFT JOIN LATERAL (SELECT * FROM mailbox_domains m WHERE m.workspace_id=credential.workspace_id AND m.domain_id=d.id AND ($13::bool OR m.parent_id IS NULL)
      ORDER BY m.status IN ('disabled','disabling'), m.parent_id IS NOT NULL, m.created_at, m.id LIMIT 1) md ON true
    WHERE d.workspace_id=credential.workspace_id AND d.region IN (SELECT regions.region FROM regions)) AS domain_views
WHERE ",
    mailbox_admin_ok!()
);

/// overview.ts decode's value.
struct RouteCursor {
    host: String,
    rank: i32,
    matched: String,
    id: String,
}

/// overview.ts encode.
fn encode_route_cursor(host: &str, rank: i32, matched: &str, id: &str) -> Result<String, Failure> {
    Ok(base64url_encode(
        json_of(&(host, rank, matched, id))?.as_bytes(),
    ))
}

/// A cursor exactly as encode writes one. Node's decoder also takes other spellings of the same bytes and other JSON
/// for the same tuple, and answers 422 for what is no cursor at all: what this does not read back byte for byte is
/// left to TypeScript.
fn route_cursor(raw: &str) -> Option<RouteCursor> {
    let bytes = base64url_decode_strict(raw)?;
    let (host, rank, matched, id): (String, i32, String, String) =
        serde_json::from_slice(&bytes).ok()?;
    if !(0..=9).contains(&rank) {
        return None;
    }
    let written = encode_route_cursor(&host, rank, &matched, &id).ok()?;
    let plain = [&host, &matched, &id]
        .iter()
        .all(|text| !text.contains('\0'));
    (written == raw && plain).then_some(RouteCursor {
        host,
        rank,
        matched,
        id,
    })
}

/// overview.ts PageRow.
#[derive(Deserialize)]
struct PageRow {
    id: String,
    kind: String,
    #[serde(rename = "match")]
    matched: String,
    host: String,
    rank: i32,
    address_id: Option<String>,
    domain_id: Option<String>,
    catch_all: Option<String>,
    route: Option<PageRoute>,
}

/// A page row's explicit route: `to` is the stored destinations, a list of IDs or `"drop"`.
#[derive(Deserialize)]
struct PageRoute {
    id: String,
    to: Value,
    enabled: bool,
}

/// overview.ts Slim, what a target reads of an address: of a page address also its aliases, of one a rule names its key.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Slim {
    id: String,
    address: String,
    display_name: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
}

/// A page address: what targets read of it, and the address as mailboxView shows it.
struct Boxed {
    slim: Slim,
    view: String,
}

/// overview.ts Hook.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Hook {
    id: String,
    name: Option<String>,
    description: Option<String>,
    url: Option<String>,
    event_types: Value,
    mailbox_ids: Value,
    paused: bool,
}

/// overview.ts Subscribers.
#[derive(Default, Deserialize)]
struct Subscribers {
    list: Vec<Hook>,
    total: i64,
}

/// What the overview reads of an endpoint row beside `RawEndpoint` and `ListedEndpoint`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EndpointMeta {
    id: String,
    key: Option<String>,
    #[serde(default)]
    listed: bool,
    event_types: Value,
    mailbox_ids: Value,
}

/// What a target reads of endpointView's answer.
#[derive(Deserialize)]
struct Shown {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    status: String,
    target: String,
}

/// overview.ts Target, in the order its makers write one.
#[derive(Clone, Serialize)]
struct Target {
    #[serde(rename = "type")]
    kind: String,
    id: Option<String>,
    name: String,
    detail: Option<String>,
    via: Option<String>,
    status: Option<String>,
}

/// A rule's attachment to an address (rituals/pipeline.ts Config.attachments).
struct Attachment {
    ritual: String,
    target: String,
}

/// destinations' and complete's answer: a route's targets and whether they are all of them.
struct Reach {
    to: Vec<Target>,
    total: i64,
    truncated: bool,
    more: Option<String>,
}

/// overview.ts inboxTarget.
fn inbox_target(slim: &Slim, via: Option<&str>) -> Target {
    let name = slim
        .display_name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(&slim.address);
    Target {
        kind: "inbox".to_owned(),
        id: Some(slim.id.clone()),
        name: name.to_owned(),
        detail: Some(slim.address.clone()),
        via: via.map(str::to_owned),
        status: None,
    }
}

/// overview.ts endpointTarget.
fn endpoint_target(id: &str, shown: &Shown, via: Option<&str>) -> Target {
    Target {
        kind: shown.kind.clone(),
        id: Some(id.to_owned()),
        name: shown.name.clone(),
        detail: Some(shown.target.clone()),
        via: via.map(str::to_owned),
        status: Some(shown.status.clone()),
    }
}

/// overview.ts hookTarget.
fn hook_target(hook: &Hook) -> Result<Target, Failure> {
    let hint = webhook_url_hint(hook.url.as_deref().ok_or_else(Failure::internal)?);
    let name = [hook.description.as_deref(), hook.name.as_deref()]
        .into_iter()
        .flatten()
        .find(|text| !text.is_empty())
        .unwrap_or(&hint)
        .to_owned();
    Ok(Target {
        kind: "webhook".to_owned(),
        id: Some(hook.id.clone()),
        name,
        detail: Some(hint),
        via: None,
        status: hook.paused.then(|| "paused".to_owned()),
    })
}

/// A target that is no endpoint or inbox: where mail goes when nothing is named.
fn outcome(kind: &str, name: &str) -> Target {
    Target {
        kind: kind.to_owned(),
        id: None,
        name: name.to_owned(),
        detail: None,
        via: None,
        status: None,
    }
}

/// overview.ts merge: both lists, each `(type, id)` once, where it came first.
fn merge(base: Vec<Target>, extra: Vec<Target>) -> Vec<Target> {
    let mut out: Vec<Target> = Vec::with_capacity(base.len() + extra.len());
    for target in base.into_iter().chain(extra) {
        if !out
            .iter()
            .any(|kept| kept.kind == target.kind && kept.id == target.id)
        {
            out.push(target);
        }
    }
    out
}

/// `n` as the JSON number a length is.
fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// overview.ts complete.
fn complete(to: Vec<Target>) -> Reach {
    Reach {
        total: count(to.len()),
        to,
        truncated: false,
        more: None,
    }
}

/// `text.slice(units)` in UTF-16 code units, or nothing where that would begin inside a surrogate pair (no stored
/// key reads that way).
fn js_slice_from(text: &str, units: usize) -> Option<&str> {
    let mut used = 0usize;
    for (at, ch) in text.char_indices() {
        if used == units {
            return text.get(at..);
        }
        if used > units {
            return None;
        }
        used += ch.len_utf16();
    }
    (used <= units).then_some("")
}

/// What the overview's assembly looks targets up in (overview.ts, from `views` to `hookInfo`).
struct Wiring {
    /// The page's addresses, by ID.
    views: HashMap<String, Boxed>,
    /// The inboxes a route or a rule names that are not on the page, by ID.
    slim: HashMap<String, Slim>,
    /// The inboxes a rule names, by key.
    by_key: HashMap<String, Slim>,
    /// endpointViews, by ID.
    shown: HashMap<String, Shown>,
    /// endpointByName: an endpoint's ID by its name.
    named: HashMap<String, String>,
    /// hookById.
    hooks: HashMap<String, Hook>,
    /// hookInfo: the events and addresses a webhook a route or rule names is subscribed to.
    hook_info: HashMap<String, (Value, Value)>,
    subscribers: HashMap<String, Subscribers>,
    attachments: Vec<Attachment>,
    /// Each compiled rule's refs (`programs[key].refs`).
    refs: HashMap<String, Vec<String>>,
}

impl Wiring {
    /// overview.ts resolve: a destination ID as an inbox, an endpoint or an inbound webhook.
    fn resolve(&self, id: &str) -> Result<Option<Target>, Failure> {
        let inbox = self
            .views
            .get(id)
            .map(|boxed| &boxed.slim)
            .or_else(|| self.slim.get(id));
        if let Some(slim) = inbox {
            return Ok(Some(inbox_target(slim, None)));
        }
        if let Some(shown) = self.shown.get(id) {
            return Ok(Some(endpoint_target(id, shown, None)));
        }
        self.hooks.get(id).map(hook_target).transpose()
    }

    /// overview.ts routed: where an explicit route sends mail.
    fn routed(&self, route: &PageRoute) -> Result<Vec<Target>, Failure> {
        let listed = match &route.to {
            Value::String(to) if to == "drop" => return Ok(vec![outcome("drop", "Dropped")]),
            Value::Array(listed) => listed,
            _ => return Err(Failure::internal()),
        };
        if listed.is_empty() {
            return Ok(vec![outcome("store", "Stored 30 days, no inbox")]);
        }
        let mut out = Vec::with_capacity(listed.len());
        for id in listed.iter().filter_map(Value::as_str) {
            if let Some(target) = self.resolve(id)? {
                out.push(target);
            }
        }
        Ok(out)
    }

    /// overview.ts ritualsFor: the rules attached to any of `targets`, each once, in the attachments' order.
    fn rituals_for(&self, targets: &[&str]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for attachment in &self.attachments {
            if targets.contains(&attachment.target.as_str()) && !out.contains(&attachment.ritual) {
                out.push(attachment.ritual.clone());
            }
        }
        out
    }

    /// overview.ts viaRituals: the endpoints and inboxes those rules can send mail to.
    fn via_rituals(&self, rules: &[String]) -> Vec<Target> {
        let mut out = Vec::new();
        for rule in rules {
            for reference in self.refs.get(rule).into_iter().flatten() {
                let target = match reference.strip_prefix("endpoint:") {
                    Some(name) => self.named.get(name).and_then(|id| {
                        self.shown
                            .get(id)
                            .map(|shown| endpoint_target(id, shown, Some(rule.as_str())))
                    }),
                    None => js_slice_from(reference, 6)
                        .and_then(|key| self.by_key.get(key))
                        .map(|slim| inbox_target(slim, Some(rule.as_str()))),
                };
                out.extend(target);
            }
        }
        out
    }

    /// overview.ts subscribes.
    fn subscribes(&self, id: &str, address: &str) -> bool {
        let Some((events, addresses)) = self.hook_info.get(id) else {
            return false;
        };
        let holds = |list: &Value, wanted: &str| {
            list.as_array()
                .is_some_and(|list| list.iter().any(|item| item.as_str() == Some(wanted)))
        };
        holds(events, "message.received") && (addresses.is_null() || holds(addresses, address))
    }

    /// overview.ts subscriberTarget.
    fn subscriber_target(&self, hook: &Hook) -> Result<Target, Failure> {
        match self.shown.get(&hook.id) {
            Some(shown) => Ok(endpoint_target(&hook.id, shown, None)),
            None => hook_target(hook),
        }
    }

    /// overview.ts destinations: an address's complete list (routing, active subscribers, rule targets, paused
    /// subscribers), and whether it is all here.
    fn destinations(
        &self,
        address: &str,
        routing: Vec<Target>,
        via: Vec<Target>,
    ) -> Result<Reach, Failure> {
        let none = Subscribers::default();
        let subscribers = self.subscribers.get(address).unwrap_or(&none);
        let mut active = Vec::new();
        let mut paused = Vec::new();
        for hook in &subscribers.list {
            let target = self.subscriber_target(hook)?;
            if hook.paused {
                paused.push(target);
            } else {
                active.push(target);
            }
        }
        let named = merge(routing.clone(), via.clone());
        let to = merge(merge(merge(routing, active), via), paused);
        let overlap = named
            .iter()
            .filter(|target| {
                target.kind != "inbox"
                    && target
                        .id
                        .as_deref()
                        .is_some_and(|id| !id.is_empty() && self.subscribes(id, address))
            })
            .count();
        let total = count(named.len()) + subscribers.total - count(overlap);
        let truncated = total > count(to.len());
        let more = truncated.then(|| {
            format!(
                "/v1/inbound/webhooks?addressId={}&eventType=message.received",
                encode_uri_component(address)
            )
        });
        Ok(Reach {
            to,
            total,
            truncated,
            more,
        })
    }

    /// One page row as the overview lists it.
    fn route(&self, row: &PageRow) -> Result<String, Failure> {
        let boxed = row
            .address_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .and_then(|id| self.views.get(id));
        let route = match &row.route {
            Some(route) => {
                let mut out = Object::open();
                put(&mut out, "id", &route.id)?;
                put(&mut out, "enabled", &route.enabled)?;
                put(&mut out, "to", &route.to)?;
                out.close()
            }
            None => "null".to_owned(),
        };
        if row.kind == "address" || row.kind == "inbox" {
            // Every page address is among the addresses the same statement read.
            let boxed = boxed.ok_or_else(Failure::internal)?;
            let rules = self.rituals_for(&targets_of(&boxed.slim));
            let routing = match &row.route {
                Some(route) if route.enabled => self.routed(route)?,
                _ => vec![inbox_target(&boxed.slim, None)],
            };
            let reach = self.destinations(&boxed.slim.id, routing, self.via_rituals(&rules))?;
            return route_entry(row, Some(boxed.view.as_str()), &route, None, &rules, &reach);
        }
        if row.kind == "pattern"
            && let Some(boxed) = boxed
        {
            let rules = self.rituals_for(&targets_of(&boxed.slim));
            let routing = vec![inbox_target(&boxed.slim, None)];
            let reach = self.destinations(&boxed.slim.id, routing, self.via_rituals(&rules))?;
            return route_entry(row, Some(boxed.view.as_str()), "null", None, &rules, &reach);
        }
        if row.domain_id.as_deref().is_some_and(|id| !id.is_empty()) {
            let creates = matches!(
                row.catch_all.as_deref(),
                Some("create_mailbox" | "create_address")
            );
            let (catch_all, target) = if creates {
                (
                    "create_address",
                    outcome("create_address", "New address per recipient"),
                )
            } else {
                ("store", outcome("store", "Stored 30 days, no inbox"))
            };
            let reach = complete(vec![target]);
            return route_entry(row, None, "null", Some(catch_all), &[], &reach);
        }
        let rules = self.rituals_for(&[row.matched.as_str()]);
        let routing = match &row.route {
            Some(route) => self.routed(route)?,
            None => Vec::new(),
        };
        let reach = complete(merge(routing, self.via_rituals(&rules)));
        route_entry(row, None, &route, None, &rules, &reach)
    }
}

/// What a rule attaches to of an address: its ID, its address and its aliases.
fn targets_of(slim: &Slim) -> Vec<&str> {
    let mut out = vec![slim.id.as_str(), slim.address.as_str()];
    out.extend(slim.aliases.iter().map(String::as_str));
    out
}

/// overview.ts RouteEntry, in the order the page's rows are written.
fn route_entry(
    row: &PageRow,
    address: Option<&str>,
    route: &str,
    catch_all: Option<&str>,
    rules: &[String],
    reach: &Reach,
) -> Result<String, Failure> {
    let mut entry = Object::open();
    put(&mut entry, "id", &row.id)?;
    put(&mut entry, "kind", &row.kind)?;
    put(&mut entry, "match", &row.matched)?;
    put(&mut entry, "host", &row.host)?;
    entry.raw("address", address.unwrap_or("null"));
    entry.raw("route", route);
    put(&mut entry, "catchAll", &catch_all)?;
    put(&mut entry, "rules", rules)?;
    put(&mut entry, "rituals", rules)?;
    put(&mut entry, "to", &reach.to)?;
    put(&mut entry, "toTotal", &reach.total)?;
    put(&mut entry, "toTruncated", &reach.truncated)?;
    put(&mut entry, "toMore", &reach.more)?;
    Ok(entry.close())
}

/// One rule as the overview lists it (overview.ts overviewRule).
struct Rule {
    key: String,
    calls: Vec<String>,
    delivers: Vec<String>,
    decisions: Vec<String>,
    questions: Vec<Value>,
    attached_to: Vec<String>,
    addresses: Vec<String>,
    /// The stored recipe as JavaScript writes it, or `null`.
    recipe: String,
    enabled: bool,
    last_matched: Option<Value>,
}

/// A rule under `rules`, or under the deprecated `rituals` with its decisions last, as `omens`.
fn rule_json(rule: &Rule, deprecated: bool) -> Result<String, Failure> {
    let mut out = Object::open();
    put(&mut out, "key", &rule.key)?;
    put(&mut out, "calls", &rule.calls)?;
    put(&mut out, "delivers", &rule.delivers)?;
    if !deprecated {
        put(&mut out, "decisions", &rule.decisions)?;
    }
    put(&mut out, "questions", &rule.questions)?;
    put(&mut out, "attachedTo", &rule.attached_to)?;
    put(&mut out, "addresses", &rule.addresses)?;
    out.raw("recipe", &rule.recipe);
    put(&mut out, "enabled", &rule.enabled)?;
    match &rule.last_matched {
        Some(at) => put(&mut out, "lastMatchedAt", at)?,
        // `acted[key] ?? null` of a rule named `constructor` that never acted is Object's own constructor, which
        // JSON.stringify leaves out.
        None if rule.key == "constructor" => {}
        None => out.raw("lastMatchedAt", "null"),
    }
    if deprecated {
        put(&mut out, "omens", &rule.decisions)?;
    }
    Ok(out.close())
}

/// overview.ts ritualCalls and the `rules` it is mapped to: every rule of the configuration, in its order, with what
/// its compiled form calls, delivers to and asks.
fn overview_rules(
    config: Option<&Value>,
    programs: Option<&Value>,
    recipes: &[Option<String>],
    attachments: &[Attachment],
    acted: &Value,
    names: &Value,
) -> Result<Vec<Rule>, Failure> {
    let rituals = config
        .and_then(|config| config.get("rituals"))
        .and_then(Value::as_array);
    let compiled = programs.and_then(|programs| programs.get("rituals"));
    let mut rules = Vec::new();
    for (index, ritual) in rituals.into_iter().flatten().enumerate() {
        let Some(key) = ritual.get("key").and_then(Value::as_str) else {
            continue;
        };
        // The gate passed only a configuration whose every rule is compiled, and this is the snapshot it judged.
        let ir = compiled
            .and_then(|compiled| compiled.get(key))
            .filter(|ir| ir.is_object())
            .ok_or_else(raced)?;
        let refs: Vec<&str> = ir
            .get("refs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let after = |prefix: &str| -> Vec<String> {
            refs.iter()
                .filter_map(|reference| reference.strip_prefix(prefix))
                .map(str::to_owned)
                .collect()
        };
        // `Object.keys(ir.omens)`, in the order JavaScript lists what Postgres stored.
        let omens = ir.get("omens").and_then(Value::as_object);
        let mut decisions: Vec<String> = omens
            .map(|omens| omens.keys().cloned().collect())
            .unwrap_or_default();
        sort_js_jsonb_keys(&mut decisions);
        let questions = decisions
            .iter()
            .map(|name| {
                omens
                    .and_then(|omens| omens.get(name))
                    .and_then(|omen| omen.get("prompt"))
                    .cloned()
                    .unwrap_or(Value::Null)
            })
            .collect();
        let attached: Vec<&Attachment> = attachments
            .iter()
            .filter(|attachment| attachment.ritual == key)
            .collect();
        let recipe = match recipes.get(index) {
            Some(Some(stored)) => js_json(stored).ok_or_else(Failure::internal)?,
            _ => "null".to_owned(),
        };
        rules.push(Rule {
            key: key.to_owned(),
            calls: after("endpoint:"),
            delivers: after("inbox:"),
            decisions,
            questions,
            attached_to: attached
                .iter()
                .map(|attachment| attachment.target.clone())
                .collect(),
            addresses: attached
                .iter()
                .map(|attachment| {
                    names
                        .get(&attachment.target)
                        .and_then(Value::as_str)
                        .unwrap_or(&attachment.target)
                        .to_owned()
                })
                .collect(),
            recipe,
            enabled: ritual.get("enabled") != Some(&Value::Bool(false)),
            last_matched: acted.get(key).filter(|at| !at.is_null()).cloned(),
        });
    }
    Ok(rules)
}

/// `config.attachments`: which rule runs on which address.
fn attachments_of(config: Option<&Value>) -> Result<Vec<Attachment>, Failure> {
    let listed = config
        .and_then(|config| config.get("attachments"))
        .and_then(Value::as_array);
    let mut out = Vec::new();
    for attachment in listed.into_iter().flatten() {
        let member = |name: &str| {
            attachment
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(Failure::internal)
        };
        out.push(Attachment {
            ritual: member("ritual")?,
            target: member("target")?,
        });
    }
    Ok(out)
}

/// `value` read as `T`.
fn read_as<T: DeserializeOwned>(value: &Value) -> Result<T, Failure> {
    T::deserialize(value).map_err(|_| Failure::internal())
}

/// getInboundOverview after its statement (overview.ts from `page` on): assembly only.
fn overview(
    keys: &WebhookKeys,
    workspace: &str,
    row: &Row,
    query: &InboundOverviewQuery,
) -> Result<String, Failure> {
    let json = |name: &str| -> Result<Value, Failure> {
        column::<Option<Value>>(row, name)?.ok_or_else(Failure::internal)
    };
    let version = column::<Option<i32>>(row, "version")?.ok_or_else(Failure::internal)?;
    let counted = json("counts")?;
    let page: Vec<PageRow> = items(row, "page")?;
    let config: Option<Value> = column(row, "config")?;
    let programs: Option<Value> = column(row, "programs")?;
    let recipes: Vec<Option<String>> = items(row, "recipes")?;
    let acted = json("acted")?;
    let names = json("names")?;
    let endpoints: Vec<Value> = items(row, "endpoints")?;
    let endpoints_more = column::<Option<bool>>(row, "endpoints_more")?.unwrap_or(false);
    let hooks_more = column::<Option<bool>>(row, "hooks_more")?.unwrap_or(false);
    let relay = column::<Option<bool>>(row, "relay")? == Some(true);
    let hooks: Vec<Value> = items(row, "hooks")?;
    // `domains` is the key's own column: the overview's are `domain_views`.
    let domains = column::<Option<String>>(row, "domain_views")?
        .and_then(|stored| js_json(&stored))
        .ok_or_else(Failure::internal)?;
    let now_ms = clock::unix_ms();

    let mut views = HashMap::new();
    for item in items::<Value>(row, "boxes")? {
        let slim: Slim = read_as(&item)?;
        let raw: RawMailbox = read_as(&item)?;
        let view = mailbox_view(&raw)?;
        views.insert(slim.id.clone(), Boxed { slim, view });
    }
    let mut slim: HashMap<String, Slim> = HashMap::new();
    for found in items::<Slim>(row, "dest_boxes")? {
        slim.insert(found.id.clone(), found);
    }
    let mut by_key = HashMap::new();
    for found in items::<Slim>(row, "keyed")? {
        if let Some(key) = found.key.clone() {
            by_key.insert(key, found.clone());
        }
        slim.insert(found.id.clone(), found);
    }

    // endpointViews: each endpoint a route names or the workspace lists, once, as endpointView shows it.
    let mut metas: Vec<EndpointMeta> = Vec::with_capacity(endpoints.len());
    for item in &endpoints {
        metas.push(read_as(item)?);
    }
    let dest_endpoints: Vec<Value> = items(row, "dest_endpoints")?;
    let mut shown: HashMap<String, Shown> = HashMap::new();
    let mut named = HashMap::new();
    for item in dest_endpoints.iter().chain(&endpoints) {
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            return Err(Failure::internal());
        };
        if shown.contains_key(id) {
            continue;
        }
        let raw: RawEndpoint = read_as(item)?;
        let view: Shown = serde_json::from_str(&endpoint_view(keys, workspace, &raw, now_ms)?)
            .map_err(|_| Failure::internal())?;
        named.insert(view.name.clone(), id.to_owned());
        shown.insert(id.to_owned(), view);
    }

    let mut hook_info = HashMap::new();
    let mut hook_by_id = HashMap::new();
    for hook in items::<Hook>(row, "dest_hooks")? {
        hook_info.insert(
            hook.id.clone(),
            (hook.event_types.clone(), hook.mailbox_ids.clone()),
        );
        hook_by_id.insert(hook.id.clone(), hook);
    }
    for meta in &metas {
        hook_info.insert(
            meta.id.clone(),
            (meta.event_types.clone(), meta.mailbox_ids.clone()),
        );
    }
    for item in &hooks {
        let hook: Hook = read_as(item)?;
        hook_by_id.insert(hook.id.clone(), hook);
    }

    let attachments = attachments_of(config.as_ref())?;
    let rules = overview_rules(
        config.as_ref(),
        programs.as_ref(),
        &recipes,
        &attachments,
        &acted,
        &names,
    )?;
    let mut refs = HashMap::new();
    let compiled = programs
        .as_ref()
        .and_then(|programs| programs.get("rituals"))
        .and_then(Value::as_object);
    for (key, ir) in compiled.into_iter().flatten() {
        let listed: Vec<String> = ir
            .get("refs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        refs.insert(key.clone(), listed);
    }
    let wiring = Wiring {
        views,
        slim,
        by_key,
        shown,
        named,
        hooks: hook_by_id,
        hook_info,
        subscribers: read_as(&json("subscribers")?)?,
        attachments,
        refs,
    };

    // The page: `limit` rows, and the cursor of the last when the statement read one more.
    let limit = usize::try_from(query.limit).unwrap_or(0);
    let mut data = Vec::with_capacity(page.len().min(limit));
    for found in page.iter().take(limit) {
        data.push(wiring.route(found)?);
    }
    let next = match page.iter().take(limit).next_back() {
        Some(last) if page.len() > limit => Some(encode_route_cursor(
            &last.host,
            last.rank,
            &last.matched,
            &last.id,
        )?),
        _ => None,
    };

    // Named endpoints by name, then webhooks without one: at most OVERVIEW_ENDPOINTS of each.
    let calls: Vec<(String, Vec<String>)> = rules
        .iter()
        .map(|rule| (rule.key.clone(), rule.calls.clone()))
        .collect();
    let mut listed: Vec<(&str, &Value)> = Vec::new();
    for (meta, item) in metas.iter().zip(&endpoints) {
        if meta.listed {
            listed.push((meta.key.as_deref().ok_or_else(Failure::internal)?, item));
        }
    }
    // `a.key < b.key`: by UTF-16 code unit.
    listed.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    let mut entries = Vec::new();
    for item in listed
        .into_iter()
        .map(|(_, item)| item)
        .take(OVERVIEW_ENDPOINTS)
        .chain(hooks.iter().take(OVERVIEW_ENDPOINTS))
    {
        let entry: ListedEndpoint = read_as(item)?;
        entries.push(endpoint_entry(
            keys,
            workspace,
            &entry,
            item.clone(),
            &calls,
            now_ms,
        )?);
    }

    let mut counts = Object::open();
    for kind in ["address", "auto", "route", "pattern", "catch_all", "inbox"] {
        match counted.get(kind) {
            Some(counted) => put(&mut counts, kind, counted)?,
            None => counts.raw(kind, "0"),
        }
    }
    let mut routes = Object::open();
    routes.raw("data", &array_of(&data));
    put(&mut routes, "nextCursor", &next)?;
    let mut shown_rules = Vec::with_capacity(rules.len());
    let mut shown_rituals = Vec::with_capacity(rules.len());
    for rule in &rules {
        shown_rules.push(rule_json(rule, false)?);
        shown_rituals.push(rule_json(rule, true)?);
    }

    let mut body = Object::open();
    body.raw("counts", &counts.close());
    body.raw("routes", &routes.close());
    body.raw("rules", &array_of(&shown_rules));
    body.raw("rituals", &array_of(&shown_rituals));
    body.raw("endpoints", &array_of(&entries));
    put(
        &mut body,
        "endpointsTruncated",
        &(endpoints_more || hooks_more),
    )?;
    body.raw("domains", &domains);
    // Only a key that manages every address is answered here.
    put(&mut body, "manage", &true)?;
    put(&mut body, "replyForwarding", &relay)?;
    put(&mut body, "version", &version)?;
    Ok(body.close())
}

pub(crate) async fn get_inbound_overview(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &InboundOverviewQuery,
) -> Read {
    // routes.rs hands this over only with the encryption keys and the regional switch set. Nothing was charged or
    // read yet.
    let Some(keys) = settings.webhook_keys.as_ref() else {
        return Read::Unowned;
    };
    let Some(regional) = settings.regional_sending else {
        return Read::Unowned;
    };
    let after = match query.cursor.as_deref() {
        None | Some("") => None,
        Some(raw) => match route_cursor(raw) {
            Some(cursor) => Some(cursor),
            None => return Read::Unowned,
        },
    };
    let kinds: Vec<&str> = match query.kinds.as_deref() {
        Some(kinds) => kinds.iter().map(String::as_str).collect(),
        None => KINDS.to_vec(),
    };
    let origin = query.origin.as_deref();
    let host = query.domain.as_deref();
    let first = after.is_none();
    let after_host = after.as_ref().map_or("", |cursor| cursor.host.as_str());
    let after_rank = after.as_ref().map_or(0, |cursor| cursor.rank);
    let after_match = after.as_ref().map_or("", |cursor| cursor.matched.as_str());
    let after_id = after.as_ref().map_or("", |cursor| cursor.id.as_str());
    let take = query.limit + 1;
    let extra: [&(dyn ToSql + Sync); 11] = [
        &kinds,
        &origin,
        &host,
        &first,
        &after_host,
        &after_rank,
        &after_match,
        &after_id,
        &take,
        &settings.multi_tenant,
        &regional,
    ];
    let statement = &GET_INBOUND_OVERVIEW;
    run_gated(db, settings, key_hash, statement, &extra, |key, row| {
        let key_id = row_key_id(row)?;
        auth::require_mailbox_admin(
            key,
            &key_id,
            MAILBOX_AREA,
            &RECEIVING_RULES_READ,
            &RECEIVING_RULES_READ_WORKSPACE,
        )?;
        // withRegionSettings: a workspace without its region settings is refused.
        match column::<Option<bool>>(row, "settings_found")? {
            Some(true) => overview(keys, &key.workspace_id, row, query),
            Some(false) => Err(region_settings_missing()),
            None => Err(Failure::internal()),
        }
    })
    .await
}

// ---------- GET /v1/emails/{id}/content ----------

/// `$4` the email.
const EMAIL_CONTENT_PARAMS: &[Type] = auth_params!(Type::TEXT);

/// getEmailContent in one statement: the email (findEmail's mailWhere) and what visibleEmailContent reads of its
/// snapshot. `content_raw` is read only for a key that manages.
///
/// TypeScript's to answer, uncharged, as for `remaining_pg::GET_EMAIL_DETAIL`: a snapshot past
/// LARGE_READ_RESERVE_THRESHOLD (withBoundedRead), a sealed notice (sealCapabilities), a campaign email (its content
/// is rebuilt from its review) and a snapshot EmailContent.parse would refuse. No email of that ID for this key
/// passes, and answers 404.
static GET_EMAIL_CONTENT: Statement = read_statement_gated!(
    "read_r5d_get_email_content",
    EMAIL_CONTENT_PARAMS,
    concat!(
        r#"NOT EXISTS (
    SELECT 1 FROM sending_emails e
    WHERE e.id = $4::text AND "#,
        mail_where!("e"),
        r#"
      AND (
        coalesce(octet_length(e.snapshot::text), 0) > 65536
        OR coalesce(e.snapshot->'sealed', 'false'::jsonb) NOT IN ('false'::jsonb, 'null'::jsonb)
        OR coalesce(e.snapshot->'deferredCampaign', 'false'::jsonb) NOT IN ('false'::jsonb, 'null'::jsonb)
        OR coalesce(jsonb_typeof(e.snapshot->'subject'), '') <> 'string'
        OR coalesce(jsonb_typeof(e.snapshot->'html'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'text'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'raw'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'mime'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'attachments'), '') <> 'array'
        OR EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.snapshot->'attachments') = 'array' THEN e.snapshot->'attachments' ELSE '[]'::jsonb END) AS a(item)
          WHERE jsonb_typeof(a.item) <> 'string')
        OR (jsonb_typeof(e.snapshot->'template') = 'object' AND (
          (coalesce(jsonb_typeof(e.snapshot->'template'->'render'), 'null') <> 'null' AND coalesce(e.snapshot->'template'->'render' IN ('"direct"'::jsonb, '"ses"'::jsonb, '"simulated"'::jsonb), false) IS NOT TRUE)
          OR coalesce(jsonb_typeof(e.snapshot->'template'->'name'), 'null') NOT IN ('string', 'null')))
      )
  )"#
    ),
    r#"SELECT e.id AS email_id,
  e.campaign_id IS NULL AND e.snapshot->'untrustedContent' IS DISTINCT FROM 'false'::jsonb AS untrusted_content,
  e.snapshot->>'subject' AS content_subject, e.snapshot->>'html' AS content_html, e.snapshot->>'text' AS content_text,
  CASE WHEN credential.permissions ? 'manage' THEN coalesce(e.snapshot->>'raw', e.snapshot->>'mime') END AS content_raw,
  (e.snapshot->'attachments')::text AS content_attachments,
  CASE WHEN jsonb_typeof(e.snapshot->'template') = 'object' THEN e.snapshot->'template'->>'render' END AS template_render,
  CASE WHEN jsonb_typeof(e.snapshot->'template') = 'object' THEN e.snapshot->'template'->>'name' END AS template_name,
  e.simulated
FROM sending_emails e
WHERE "#,
    auth_ok!(),
    "\n  AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')\n  AND ",
    mail_where!("e"),
    " AND e.id = $4::text\nLIMIT 1"
);

pub(crate) async fn get_email_content(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    let statement = &GET_EMAIL_CONTENT;
    run_gated(db, settings, key_hash, statement, &[&id], |key, row| {
        auth::require_read(key, &SENT_MAIL_READ)?;
        if column::<Option<String>>(row, "email_id")?.is_none() {
            return Err(not_found("Email"));
        }
        let manages = key.manages();
        // materialize.ts visibleParts for a snapshot that is not sealed: capabilities redacted for a reader without manage.
        let visible = |part: Option<String>| {
            part.map(|part| {
                if manages {
                    part
                } else {
                    crate::emails::redact(&part)
                }
            })
        };
        let untrusted =
            column::<Option<bool>>(row, "untrusted_content")?.ok_or_else(Failure::internal)?;
        let subject = visible(column(row, "content_subject")?).ok_or_else(Failure::internal)?;
        let html = visible(column(row, "content_html")?);
        let text = visible(column(row, "content_text")?);
        // Raw MIME goes to a key that manages only (`s.raw ?? s.mime ?? null`).
        let raw: Option<String> = if manages {
            column(row, "content_raw")?
        } else {
            None
        };
        let attachments = column::<Option<String>>(row, "content_attachments")?
            .and_then(|stored| js_json(&stored))
            .ok_or_else(Failure::internal)?;
        let render: Option<String> = column(row, "template_render")?;
        let template_name: Option<String> = column(row, "template_name")?;
        let simulated = column::<Option<bool>>(row, "simulated")?.ok_or_else(Failure::internal)?;

        let mut body = Object::open();
        put(&mut body, "untrustedContent", &untrusted)?;
        put(&mut body, "subject", &subject)?;
        put(&mut body, "html", &html)?;
        put(&mut body, "text", &text)?;
        put(&mut body, "raw", &raw)?;
        body.raw("attachments", &attachments);
        put(&mut body, "render", render.as_deref().unwrap_or("direct"))?;
        put(&mut body, "templateName", &template_name)?;
        put(&mut body, "simulated", &simulated)?;
        Ok(body.close())
    })
    .await
}

// ---------- GET /v1/inbound/messages/{messageId} ----------

/// thread-view.ts visibleLinks for a key on every address, over `mailbox_messages l`: `$5` addressId.
macro_rules! message_links {
    () => {
        concat!(
            live_box!("l.mailbox_id"),
            " AND l.held_reason IS NULL AND l.workspace_id = credential.workspace_id AND ($5::text IS NULL OR l.mailbox_id = $5::text)"
        )
    };
}

/// thread-view.ts accessibleMessages for a key on every address, over `mail_messages m`: without an addressId any
/// retained message (db/mailbox.ts retainedMail), with one a message delivered to that address.
macro_rules! message_accessible {
    () => {
        concat!(
            "(($5::text IS NULL AND (m.lifecycle = 'default' OR EXISTS (SELECT FROM mailbox_messages l JOIN mailboxes b ON b.id = l.mailbox_id
        WHERE l.message_id = m.id AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp()))))
      OR ($5::text IS NOT NULL AND EXISTS (SELECT 1 FROM mailbox_messages l WHERE ",
            message_links!(),
            " AND l.message_id = m.id)))"
        )
    };
}

/// `$4` the message, `$5` addressId.
const INBOUND_MESSAGE_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::TEXT);

/// getInboundMessage without delivery details, stored HTML or its conversation, in one statement: the message as
/// `remaining_pg::ThreadMessage` reads one (up to 100 stored addresses per field and its whole text), the addresses
/// that hold it and whether each read it, its verdicts and its attachments' metadata.
///
/// TypeScript's to answer, uncharged: a key limited to sender domains (it reads the messages addressed to its
/// domains), a message stored as HTML only (safeMailText reads it through htmlToPlain and parse5) and one whose text
/// passes 256 KiB. No such message passes, and answers 404.
static GET_INBOUND_MESSAGE: Statement = read_statement_gated!(
    "read_r5d_get_inbound_message",
    INBOUND_MESSAGE_PARAMS,
    concat!(
        "jsonb_array_length(credential.domains) = 0 AND (NOT credential.permissions ? 'manage' OR NOT EXISTS (
    SELECT 1 FROM mail_messages m
    WHERE m.workspace_id = credential.workspace_id AND m.id = $4::text AND ",
        message_accessible!(),
        "
      AND ((m.text IS NULL AND m.html IS NOT NULL) OR coalesce(octet_length(m.text), 0) > 262144)))"
    ),
    "SELECT jsonb_build_object('simulated', coalesce((m.verdicts->>'simulated')::boolean, false),
    'id', m.id, 'threadId', m.thread_id, 'direction', m.direction, 'status', m.status,
    'suppressionReason', m.suppression_reason, 'errorCode', m.error_code, 'fromName', m.from_name, 'fromAddress', m.from_address,
    'to', ",
    slice_jsonb_array!(r#"m."to""#, "100"),
    ", 'toCount', ",
    message_field_count!(r#"m."to""#, "m.verdicts", "toCount"),
    ",
    'cc', ",
    slice_jsonb_array!("m.cc", "100"),
    ", 'ccCount', ",
    message_field_count!("m.cc", "m.verdicts", "ccCount"),
    ",
    'replyTo', ",
    slice_jsonb_array!("m.reply_to", "100"),
    ", 'replyToCount', ",
    message_field_count!("m.reply_to", "m.verdicts", "replyToCount"),
    ",
    'references', ",
    slice_jsonb_array!(r#"m."references""#, "100"),
    ", 'referencesCount', ",
    message_field_count!(r#"m."references""#, "m.verdicts", "referencesCount"),
    ",
    'subject', m.subject, 'snippet', m.snippet, 'text', m.text, 'html', CASE WHEN m.text IS NULL THEN m.html END,
    'bodyTruncated', m.body_truncated, 'receivedAt', m.received_at::text, 'attachmentCount', m.attachment_count,
    'sendingEmailId', m.sending_email_id, 'messageId', m.message_id, 'inReplyTo', m.in_reply_to,
    'addressIds', to_jsonb(ARRAY(SELECT l.mailbox_id FROM mailbox_messages l WHERE ",
    message_links!(),
    " AND l.message_id = m.id ORDER BY l.mailbox_id)),
    'isRead', coalesce((SELECT bool_and(l.read) FROM mailbox_messages l WHERE ",
    message_links!(),
    " AND l.message_id = m.id), false),
    'at', m.received_at::text) AS message,
  (m.verdicts->'spf')::text AS spf, (m.verdicts->'dkim')::text AS dkim, (m.verdicts->'dmarc')::text AS dmarc, m.automated,
  coalesce((SELECT jsonb_agg(jsonb_build_object('id', a.id, 'filename', a.filename, 'contentType', a.content_type,
      'sizeBytes', a.size_bytes, 'disposition', a.disposition, 'contentId', a.content_id) ORDER BY a.id)
    FROM mail_attachments a WHERE a.workspace_id = m.workspace_id AND a.message_id = m.id), '[]'::jsonb) AS files
FROM mail_messages m
WHERE ",
    mailbox_admin_ok!(),
    " AND m.workspace_id = credential.workspace_id AND m.id = $4::text AND ",
    message_accessible!(),
    "
LIMIT 1"
);

/// threads.ts AttachmentMetadata, as attachmentRows writes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredFile {
    id: Value,
    filename: Value,
    content_type: Value,
    size_bytes: Value,
    disposition: Value,
    content_id: Value,
}

/// threads.ts attachmentView.
fn attachment_view(file: &StoredFile) -> Result<String, Failure> {
    let mut out = Object::open();
    put(&mut out, "id", &file.id)?;
    put(&mut out, "filename", &file.filename)?;
    put(&mut out, "contentType", &file.content_type)?;
    put(&mut out, "size", &file.size_bytes)?;
    put(&mut out, "disposition", &file.disposition)?;
    put(&mut out, "contentId", &file.content_id)?;
    Ok(out.close())
}

pub(crate) async fn get_inbound_message(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    message_id: &str,
    query: &InboundMessageQuery,
) -> Read {
    // receivedMailRefusal links the docs on this origin. Nothing was charged or read yet.
    let Some(origin) = settings.public_url.as_deref() else {
        return Read::Unowned;
    };
    // `v.admin && !f.addressId`: an empty addressId is none.
    let address = query
        .address_id
        .as_deref()
        .filter(|address| !address.is_empty());
    let extra: [&(dyn ToSql + Sync); 2] = [&message_id, &address];
    let statement = &GET_INBOUND_MESSAGE;
    let read = run_gated(db, settings, key_hash, statement, &extra, |key, row| {
        let key_id = row_key_id(row)?;
        if !auth::require_domain_mail_read(key, &key_id, origin)? {
            // The statement hands a key limited to sender domains back before it is charged.
            return Err(Failure::internal());
        }
        let Some(message) =
            column::<Option<Value>>(row, "message")?.filter(|message| !message.is_null())
        else {
            return Err(Failure::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "Message was not found.",
            ));
        };
        let message: ThreadMessage = read_as(&message)?;
        let mut files = Vec::new();
        for file in items::<StoredFile>(row, "files")? {
            files.push(attachment_view(&file)?);
        }

        // `{...messageView(row), ...body(row.html), ...auth(row), attachments}` with includeHtml off.
        let mut body = thread_message(&message)?;
        if body.pop() != Some('}') {
            return Err(Failure::internal());
        }
        body.push_str(r#","html":null,"htmlTooComplex":false"#);
        if query.include_authentication {
            // authenticationView: `verdicts?.spf ?? null`, as stored.
            let verdict = |name: &str| -> Result<String, Failure> {
                match column::<Option<String>>(row, name)? {
                    Some(stored) => js_json(&stored).ok_or_else(Failure::internal),
                    None => Ok("null".to_owned()),
                }
            };
            let mut authentication = Object::open();
            authentication.raw("spf", &verdict("spf")?);
            authentication.raw("dkim", &verdict("dkim")?);
            authentication.raw("dmarc", &verdict("dmarc")?);
            let automated =
                column::<Option<bool>>(row, "automated")?.ok_or_else(Failure::internal)?;
            body.push_str(r#","authentication":"#);
            body.push_str(&authentication.close());
            body.push_str(r#","automated":"#);
            body.push_str(&json_of(&automated)?);
        }
        body.push_str(r#","attachments":"#);
        body.push_str(&array_of(&files));
        body.push('}');
        Ok(body)
    })
    .await;
    with_read_limit(read, INBOUND_READ_SECONDS)
}

// ---------- GET /v1/inboxes/{id}/messages/{messageId} ----------

/// `$4` the inbox, `$5` the message.
const INBOX_MESSAGE_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::TEXT);

/// getInboxMessage in one statement: the message in this inbox as `remaining_pg::InboxRow` reads one (routes.ts Row),
/// with up to 100 To addresses and its whole text. A single message has no folder position of its own (`uid`).
///
/// TypeScript's to answer, uncharged: a key limited to sender domains, a message stored with HTML (visibleMail reads
/// it through parse5), one with attachments (their links are signed for the storage that holds them) and one whose
/// text passes 256 KiB. No such inbox or message passes, and answers 404.
static GET_INBOX_MESSAGE: Statement = read_statement_gated!(
    "read_r5d_get_inbox_message",
    INBOX_MESSAGE_PARAMS,
    concat!(
        "jsonb_array_length(credential.domains) = 0 AND (NOT credential.permissions ? 'manage' OR NOT EXISTS (
    SELECT 1 FROM mailboxes b JOIN mailbox_messages l ON l.mailbox_id = b.id
      JOIN mail_messages m ON m.id = l.message_id AND m.workspace_id = b.workspace_id
    WHERE ",
        inbox_visible!(),
        " AND b.id = $4::text AND m.id = $5::text
      AND (m.html IS NOT NULL OR m.attachment_count <> 0 OR coalesce(octet_length(m.text), 0) > 262144
        OR EXISTS (SELECT 1 FROM mail_attachments a WHERE a.workspace_id = b.workspace_id AND a.message_id = m.id))))"
    ),
    "SELECT jsonb_build_object('id', m.id, 'threadId', m.thread_id, 'fromName', m.from_name, 'fromAddress', m.from_address,
    'to', ",
    slice_jsonb_array!(r#"m."to""#, "100"),
    ", 'toCount', ",
    message_field_count!(r#"m."to""#, "m.verdicts", "toCount"),
    ",
    'subject', m.subject, 'receivedAt', m.received_at::text,
    'storedAt', coalesce((SELECT r.committed_at FROM mail_receipts r WHERE r.workspace_id=m.workspace_id AND r.ses_message_id=m.ses_message_id AND m.direction='inbound'), m.created_at)::text,
    'processingMs', (SELECT round(extract(epoch FROM coalesce(r.committed_at, r.processed_at) - r.created_at) * 1000)::int FROM mail_receipts r WHERE r.workspace_id=m.workspace_id AND r.ses_message_id=m.ses_message_id AND m.direction='inbound'),
    'spam', ((m.spam AND NOT 'guard-allowed'=ANY(l.labels)) OR 'spam'=ANY(l.labels)), 'attachmentCount', m.attachment_count,
    'verdicts', jsonb_strip_nulls(jsonb_build_object('spf', m.verdicts->'spf', 'dkim', m.verdicts->'dkim', 'dmarc', m.verdicts->'dmarc', 'simulated', m.verdicts->'simulated')),
    'text', m.text, 'html', m.html IS NOT NULL, 'inboxSeq', l.inbox_seq::text, 'read', l.read, 'heldReason', l.held_reason,
    'modseq', l.modseq::text, 'flags', l.flags, 'labels', to_jsonb(l.labels),
    'folders', coalesce((SELECT jsonb_agg(jsonb_build_object('folder',e.role,'uid',e.uid,'uidValidity',f.uid_validity,'modseq',e.modseq::text,'deleted',e.deleted) ORDER BY e.role,e.uid)
      FILTER (WHERE e.role IN ('inbox','sent','junk','archive','trash')) FROM inbox_entries e JOIN inbox_folders f USING(inbox_id,role) WHERE e.inbox_id=l.mailbox_id AND e.message_id=l.message_id),'[]'::jsonb)::text,
    'additionalFolders', coalesce((SELECT jsonb_agg(jsonb_build_object('folder',e.role,'uid',e.uid,'uidValidity',f.uid_validity,'modseq',e.modseq::text,'deleted',e.deleted) ORDER BY e.role,e.uid)
      FILTER (WHERE e.role NOT IN ('inbox','sent','junk','archive','trash')) FROM inbox_entries e JOIN inbox_folders f USING(inbox_id,role) WHERE e.inbox_id=l.mailbox_id AND e.message_id=l.message_id),'[]'::jsonb)::text,
    'uid', NULL::int8, 'uidValidity', NULL::int8) AS message
FROM mailboxes b JOIN mailbox_messages l ON l.mailbox_id = b.id
  JOIN mail_messages m ON m.id = l.message_id AND m.workspace_id = b.workspace_id
WHERE ",
    mailbox_admin_ok!(),
    " AND ",
    inbox_visible!(),
    " AND b.id = $4::text AND m.id = $5::text
LIMIT 1"
);

pub(crate) async fn get_inbox_message(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    message_id: &str,
    _query: &InboxMessageQuery,
) -> Read {
    // receivedMailRefusal links the docs on this origin. Nothing was charged or read yet.
    let Some(origin) = settings.public_url.as_deref() else {
        return Read::Unowned;
    };
    let extra: [&(dyn ToSql + Sync); 2] = [&id, &message_id];
    let statement = &GET_INBOX_MESSAGE;
    run_gated(db, settings, key_hash, statement, &extra, |key, row| {
        let key_id = row_key_id(row)?;
        if !auth::require_domain_mail_read(key, &key_id, origin)? {
            // The statement hands a key limited to sender domains back before it is charged.
            return Err(Failure::internal());
        }
        let Some(message) =
            column::<Option<Value>>(row, "message")?.filter(|message| !message.is_null())
        else {
            return Err(Failure::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "No such inbox or message for this credential.",
            ));
        };
        let message: InboxRow = read_as(&message)?;

        // `{...project(row).message, text, replyText: replyText(text), html: null, attachments}`: the statement
        // hands a message with HTML or attachments back before the key is charged.
        let mut body = inbox_message(&message)?;
        if body.pop() != Some('}') {
            return Err(Failure::internal());
        }
        let visible = display_text(message.text.as_deref().unwrap_or(""));
        let text = js_trimmed(&visible);
        body.push_str(r#","text":"#);
        body.push_str(&json_of(text)?);
        body.push_str(r#","replyText":"#);
        body.push_str(&json_of(&reply_text(text))?);
        body.push_str(r#","html":null,"attachments":[]}"#);
        Ok(body)
    })
    .await
}
