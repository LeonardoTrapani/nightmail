//! R4 single-round-trip read handlers for sending webhooks, inbound webhooks and named endpoints:
//! - `GET /v1/webhooks` (`listWebhooks`, api/src/webhooks/deliveries.ts with crypto.ts metadata)
//! - `GET /v1/webhooks/{id}` (`getWebhook`, api/src/webhooks/deliveries.ts)
//! - `GET /v1/inbound/webhooks` (`listInboundWebhooks`, api/src/webhooks/endpoints.ts webhookView)
//! - `GET /v1/inbound/webhooks/{id}` (`getInboundWebhook`, api/src/webhooks/endpoints.ts)
//! - `GET /v1/endpoints` (`listEndpoints`, api/src/webhooks/endpoints.ts endpointView)
//! - `GET /v1/endpoints/{name}` (`getEndpoint`, api/src/webhooks/endpoints.ts)
//! - `GET /v1/endpoints/{name}/reply-forwarding` (`getEndpointReplyForwarding`, api/src/mailbox/relay/routes.ts)
//!
//! Every statement gates its data tables on the same checks the handler makes afterwards, so a key that is refused reads
//! nothing. None of them selects a signing secret (`encrypted_secret`) or a forward's proof (`proof_hash`); the encrypted
//! headers and targets they do select are read only for the rows shown and decrypted here (webhook_crypto.rs).

use axum::http::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::reads::audience_campaigns::Object;
use crate::reads::webhook_crypto::{WebhookKeys, webhook_header_views_json, webhook_url_hint};
use crate::reads::workspace_identity::{Approval, approval, receiving_policy};
use crate::reads::{
    EndpointsQuery, IdPageQuery, InboundWebhooksQuery, iso_any, iso_any_opt, not_found, row_key_id,
    run,
};
use crate::respond::{CONFIGURATION_READ, CONFIGURATION_READ_WORKSPACE, Failure};

/// api/src/core/errors.ts RESTRICTED_AREAS, for `/v1/webhooks`.
const WEBHOOKS_AREA: &str = "Webhooks need";

/// A sending webhook `x` (api/src/db/operations.ts webhooks) as `RawWebhook` reads it, with its approval tie
/// (api/src/mcp/approval-ties.ts). `$policy` is the parameter holding receivingPolicy.
macro_rules! sending_webhook_json {
    ($policy:literal) => {
        concat!(
            "jsonb_build_object('id', x.id, 'url', x.url, 'description', x.description, 'eventTypes', x.event_types,
      'regions', x.regions, 'paused', x.paused, 'encryptedHeaders', x.encrypted_headers,
      'createdAt', x.created_at::text, 'updatedAt', x.updated_at::text, 'approval', ",
            approval_tie_sql!("webhook", "x.id", $policy),
            ")"
        )
    };
}

/// An inbound webhook `x` (api/src/db/mailbox.ts endpoints, type webhook) as `RawInboundWebhook` reads it, with its
/// approval tie. `$policy` is the parameter holding receivingPolicy.
macro_rules! inbound_webhook_json {
    ($policy:literal) => {
        concat!(
            "jsonb_build_object('key', x.key, 'name', x.name, 'format', x.format, 'junk', x.junk, 'include', x.include,
      'timeoutSeconds', x.timeout_seconds, 'retryAttempts', x.retry_attempts, 'id', x.id, 'url', x.url,
      'description', x.description, 'eventTypes', x.event_types, 'mailboxIds', x.mailbox_ids, 'paused', x.paused,
      'encryptedHeaders', x.encrypted_headers, 'createdAt', x.created_at::text, 'updatedAt', x.updated_at::text,
      'approval', ",
            approval_tie_sql!("endpoint", "x.id", $policy),
            ")"
        )
    };
}

/// A named endpoint `x` as `RawEndpoint` reads it: api/src/webhooks/endpoints.ts endpointColumns, less what no view
/// answers with. `$last_error` is the SQL of its last forward's failure, which only getEndpoint reads.
macro_rules! endpoint_json {
    ($last_error:literal) => {
        concat!(
            "jsonb_build_object('id', x.id, 'key', x.key, 'type', x.type, 'url', x.url, 'verified', x.verified,
      'expiresAt', x.expires_at::text, 'declinedAt', x.declined_at::text, 'createdAt', x.created_at::text,
      'paused', x.paused, 'reconfirm', x.reconfirm, 'encryptedTarget', x.encrypted_target, 'perMinute', x.per_minute,
      'retryOnTimeout', x.retry_on_timeout, 'idempotent', x.idempotent, 'requestFrom', x.request_from,
      'lastError', ",
            $last_error,
            ")"
        )
    };
}

// Each statement's parameter types are a constant of their own, as db.rs has SEND_KEY_PARAMS: a constant's borrow lasts.
const LIST_WEBHOOKS_PARAMS: &[Type] = auth_params!(Type::INT8, Type::TEXT, Type::TEXT);
const GET_WEBHOOK_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::TEXT);
const LIST_INBOUND_WEBHOOKS_PARAMS: &[Type] =
    auth_params!(Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT);
const LIST_ENDPOINTS_PARAMS: &[Type] = auth_params!(Type::INT8, Type::TEXT, Type::TEXT);
const NAME_PARAM: &[Type] = auth_params!(Type::TEXT);

/// Parameters: `$4` the limit and one to spare, `$5` the last ID of the page before, `$6`
/// api/src/mailbox/ingest/input.ts receivingPolicy. Newest ID first. The row to spare only says whether there is more:
/// its headers and its approval are not read.
static READ_LIST_WEBHOOKS: Statement = read_statement!(
    "read_list_webhooks",
    LIST_WEBHOOKS_PARAMS,
    "WITH listed AS MATERIALIZED (
  SELECT w.id, w.url, w.description, w.event_types, w.regions, w.paused, w.encrypted_headers, w.created_at, w.updated_at
  FROM operation_webhooks w
  WHERE ",
    inbound_webhook_read_ok!(),
    " AND w.workspace_id = credential.workspace_id AND ($5::text IS NULL OR w.id < $5::text)
  ORDER BY w.id DESC
  LIMIT $4::bigint
)
SELECT (SELECT count(*) FROM listed) >= $4::bigint AS has_more,
  coalesce((SELECT jsonb_agg(t.obj ORDER BY t.rn) FROM (
    SELECT x.rn, ",
    sending_webhook_json!("$6"),
    " AS obj
    FROM (SELECT row_number() OVER (ORDER BY l.id DESC) AS rn, l.* FROM listed l) x
    WHERE x.rn < $4::bigint
  ) t), '[]'::jsonb) AS items"
);

/// Parameters: `$4` the webhook's ID, `$5` receivingPolicy.
static READ_GET_WEBHOOK: Statement = read_statement!(
    "read_get_webhook",
    GET_WEBHOOK_PARAMS,
    "SELECT ",
    sending_webhook_json!("$5"),
    " AS item
FROM operation_webhooks x
WHERE ",
    inbound_webhook_read_ok!(),
    " AND x.workspace_id = credential.workspace_id AND x.id = $4::text
LIMIT 1"
);

/// Parameters: `$4` the limit and one to spare, `$5` the last ID of the page before, `$6` an address the webhook gets
/// events for, `$7` an event type it subscribes to, `$8` receivingPolicy. Newest ID first; the row to spare is counted only.
static READ_LIST_INBOUND_WEBHOOKS: Statement = read_statement!(
    "read_list_inbound_webhooks",
    LIST_INBOUND_WEBHOOKS_PARAMS,
    "WITH listed AS MATERIALIZED (
  SELECT h.key, h.name, h.format, h.junk, h.include, h.timeout_seconds, h.retry_attempts, h.id, h.url, h.description,
    h.event_types, h.mailbox_ids, h.paused, h.encrypted_headers, h.created_at, h.updated_at
  FROM mailbox_webhooks h
  WHERE ",
    inbound_webhook_read_ok!(),
    " AND h.workspace_id = credential.workspace_id AND h.type = 'webhook'
    AND ($6::text IS NULL OR h.mailbox_ids IS NULL OR h.mailbox_ids ? $6::text)
    AND ($7::text IS NULL OR h.event_types ? $7::text)
    AND ($5::text IS NULL OR h.id < $5::text)
  ORDER BY h.id DESC
  LIMIT $4::bigint
)
SELECT (SELECT count(*) FROM listed) >= $4::bigint AS has_more,
  coalesce((SELECT jsonb_agg(t.obj ORDER BY t.rn) FROM (
    SELECT x.rn, ",
    inbound_webhook_json!("$8"),
    " AS obj
    FROM (SELECT row_number() OVER (ORDER BY l.id DESC) AS rn, l.* FROM listed l) x
    WHERE x.rn < $4::bigint
  ) t), '[]'::jsonb) AS items"
);

/// Parameters: `$4` the webhook's ID, `$5` receivingPolicy.
static READ_GET_INBOUND_WEBHOOK: Statement = read_statement!(
    "read_get_inbound_webhook",
    GET_WEBHOOK_PARAMS,
    "SELECT ",
    inbound_webhook_json!("$5"),
    " AS item
FROM mailbox_webhooks x
WHERE ",
    inbound_webhook_read_ok!(),
    " AND x.workspace_id = credential.workspace_id AND x.id = $4::text AND x.type = 'webhook'
LIMIT 1"
);

/// Parameters: `$4` the limit and one to spare, `$5` a type to keep, `$6` the last name of the page before. Named
/// endpoints of every type, by name (endpoints.ts endpointRows); the row to spare is counted only, so its target is not read.
static READ_LIST_ENDPOINTS: Statement = read_statement!(
    "read_list_endpoints",
    LIST_ENDPOINTS_PARAMS,
    "WITH listed AS MATERIALIZED (
  SELECT h.id, h.key, h.type, h.url, h.verified, h.expires_at, h.declined_at, h.created_at, h.paused, h.reconfirm,
    h.encrypted_target, h.per_minute, h.retry_on_timeout, h.idempotent, h.request_from
  FROM mailbox_webhooks h
  WHERE ",
    mailbox_admin_ok!(),
    " AND h.workspace_id = credential.workspace_id AND h.key IS NOT NULL
    AND ($5::text IS NULL OR h.type = $5::text) AND ($6::text IS NULL OR h.key > $6::text)
  ORDER BY h.key
  LIMIT $4::bigint
)
SELECT (SELECT count(*) FROM listed) >= $4::bigint AS has_more,
  coalesce((SELECT jsonb_agg(t.obj ORDER BY t.rn) FROM (
    SELECT x.rn, ",
    endpoint_json!("NULL::text"),
    " AS obj
    FROM (SELECT row_number() OVER (ORDER BY l.key) AS rn, l.* FROM listed l) x
    WHERE x.rn < $4::bigint
  ) t), '[]'::jsonb) AS items"
);

/// Parameter: `$4` the endpoint's name. A forward also reads the error of its last finished delivery, when that one failed.
static READ_GET_ENDPOINT: Statement = read_statement!(
    "read_get_endpoint",
    NAME_PARAM,
    "SELECT ",
    endpoint_json!(
        "(SELECT CASE WHEN d.status = 'failed' THEN d.last_error END FROM mailbox_webhook_deliveries d
        WHERE x.type = 'forward' AND d.webhook_id = x.id AND d.workspace_id = x.workspace_id AND d.status IN ('delivered', 'failed')
        ORDER BY d.created_at DESC, d.id DESC LIMIT 1)"
    ),
    " AS item
FROM mailbox_webhooks x
WHERE ",
    mailbox_admin_ok!(),
    " AND x.workspace_id = credential.workspace_id AND x.key = $4::text
LIMIT 1"
);

/// Parameter: `$4` the endpoint's name. Whether an operator turned reply forwarding on for the workspace
/// (relay/replies.ts relayWorkspace) and, only then, the endpoint of that name with the address its last setup test was
/// sent from (relay/routes.ts select).
static READ_GET_ENDPOINT_REPLY_FORWARDING: Statement = read_statement!(
    "read_get_endpoint_reply_forwarding",
    NAME_PARAM,
    "SELECT r.enabled AS relay_enabled,
  CASE WHEN r.enabled THEN (
    SELECT jsonb_build_object('id', h.id, 'type', h.type, 'encryptedTarget', h.encrypted_target,
      'status', h.relay_replies_status, 'testAt', h.relay_replies_test_at::text, 'failure', h.relay_replies_failure,
      'testFrom', (SELECT c.business_address FROM mail_forward_copies c
        WHERE c.workspace_id = h.workspace_id AND c.endpoint_id = h.id AND c.is_setup_test
        ORDER BY c.created_at DESC LIMIT 1))
    FROM mailbox_webhooks h
    WHERE h.workspace_id = credential.workspace_id AND h.key = $4::text
    LIMIT 1) END AS ep
FROM (SELECT coalesce((SELECT ws.relay_replies_enabled FROM workspaces ws WHERE ws.id = credential.workspace_id), false) AS enabled) r
WHERE ",
    mailbox_admin_ok!()
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &READ_LIST_WEBHOOKS,
        &READ_GET_WEBHOOK,
        &READ_LIST_INBOUND_WEBHOOKS,
        &READ_GET_INBOUND_WEBHOOK,
        &READ_LIST_ENDPOINTS,
        &READ_GET_ENDPOINT,
        &READ_GET_ENDPOINT_REPLY_FORWARDING,
    ]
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

/// Whether the statement found a row past the page.
fn has_more(row: &Row) -> Result<bool, Failure> {
    Ok(column::<Option<bool>>(row, "has_more")?.unwrap_or(false))
}

fn member<T: Serialize + ?Sized>(
    object: &mut Object,
    name: &str,
    value: &T,
) -> Result<(), Failure> {
    object.member(name, value).ok_or_else(Failure::internal)
}

/// `{"data":[…],"nextCursor":…}` over views that are JSON already.
fn page(items: &[String], next: Option<&str>) -> Result<String, Failure> {
    let next = serde_json::to_string(&next).map_err(|_| Failure::internal())?;
    let mut out = String::from(r#"{"data":["#);
    for (at, item) in items.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        out.push_str(item);
    }
    out.push_str(r#"],"nextCursor":"#);
    out.push_str(&next);
    out.push('}');
    Ok(out)
}

// ---------- GET /v1/webhooks and /v1/webhooks/{id} ----------

/// api/src/webhooks/crypto.ts workspaceActor for a read, behind app.ts's unrestrictedRoute guard: a key on no sender
/// domain that reads.
fn sending_webhook_access(key: &KeyRow) -> Result<(), Failure> {
    auth::require_unrestricted(key, WEBHOOKS_AREA, &CONFIGURATION_READ_WORKSPACE)?;
    auth::require_read(key, &CONFIGURATION_READ)
}

/// A sending webhook's row without its signing secret. Its times stay Postgres's text, as drizzle returns them.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawWebhook {
    id: String,
    url: String,
    description: String,
    event_types: Value,
    regions: Value,
    paused: bool,
    encrypted_headers: Option<String>,
    created_at: String,
    updated_at: String,
    approval: Option<Approval>,
}

/// api/src/webhooks/crypto.ts metadata: the row in its columns' order (the URL as its hint), then the header views and
/// the approval tie. `manage` is whether the key manages: only then do the views carry hints.
pub(crate) fn webhook_view(
    keys: &WebhookKeys,
    workspace_id: &str,
    manage: bool,
    raw: RawWebhook,
) -> Result<String, Failure> {
    let hint = webhook_url_hint(&raw.url);
    let binding = format!("{workspace_id}:live:{}", raw.id);
    let headers =
        webhook_header_views_json(keys, raw.encrypted_headers.as_deref(), &binding, manage)?;
    let tie = raw.approval.map(approval).transpose()?;
    let mut view = Object::open();
    member(&mut view, "id", &raw.id)?;
    member(&mut view, "url", &hint)?;
    member(&mut view, "description", &raw.description)?;
    member(&mut view, "eventTypes", &raw.event_types)?;
    member(&mut view, "regions", &raw.regions)?;
    member(&mut view, "paused", &raw.paused)?;
    member(&mut view, "createdAt", &raw.created_at)?;
    member(&mut view, "updatedAt", &raw.updated_at)?;
    view.raw("headers", &headers);
    member(&mut view, "approval", &tie)?;
    Ok(view.close())
}

pub(crate) async fn list_webhooks(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &IdPageQuery,
) -> Read {
    // routes.rs hands this over only with the encryption keys and PUBLIC_URL set (Target::supported_by). Nothing was
    // charged or read yet.
    let (Some(keys), Some(public_url)) = (
        settings.webhook_keys.as_ref(),
        settings.public_url.as_deref(),
    ) else {
        return Read::Unowned;
    };
    let policy = receiving_policy(settings, public_url);
    let take = query.limit + 1;
    let cursor = query.cursor.as_deref();
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_WEBHOOKS,
        &[&take, &cursor, &policy],
        |key, row| {
            sending_webhook_access(key)?;
            let rows: Vec<RawWebhook> = listed(row, "items")?;
            let next = match rows.last() {
                Some(last) if has_more(row)? => Some(last.id.clone()),
                _ => None,
            };
            let manage = key.manages();
            let mut data = Vec::with_capacity(rows.len());
            for raw in rows {
                data.push(webhook_view(keys, &key.workspace_id, manage, raw)?);
            }
            page(&data, next.as_deref())
        },
    )
    .await
}

pub(crate) async fn get_webhook(db: &Database, settings: &Owned, key_hash: &str, id: &str) -> Read {
    let (Some(keys), Some(public_url)) = (
        settings.webhook_keys.as_ref(),
        settings.public_url.as_deref(),
    ) else {
        return Read::Unowned;
    };
    let policy = receiving_policy(settings, public_url);
    run(
        db,
        settings,
        key_hash,
        &READ_GET_WEBHOOK,
        &[&id, &policy],
        |key, row| {
            sending_webhook_access(key)?;
            let Some(raw) = found::<RawWebhook>(row, "item")? else {
                return Err(not_found("Webhook"));
            };
            webhook_view(keys, &key.workspace_id, key.manages(), raw)
        },
    )
    .await
}

// ---------- GET /v1/inbound/webhooks and /v1/inbound/webhooks/{id} ----------

/// An inbound webhook's row without its signing secret.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawInboundWebhook {
    key: Option<String>,
    name: Option<String>,
    format: String,
    junk: String,
    include: Value,
    timeout_seconds: i64,
    retry_attempts: i64,
    id: String,
    url: Option<String>,
    description: String,
    event_types: Value,
    mailbox_ids: Value,
    paused: bool,
    encrypted_headers: Option<String>,
    created_at: String,
    updated_at: String,
    approval: Option<Approval>,
}

/// api/src/webhooks/endpoints.ts webhookView. `admin` is mailboxAuth's access for the key (full access on every
/// domain): only then do the header views carry hints.
pub(crate) fn inbound_webhook_view(
    keys: &WebhookKeys,
    workspace_id: &str,
    admin: bool,
    raw: RawInboundWebhook,
) -> Result<String, Failure> {
    // shownFormat: the stored earlier name reads as brand.ts webhookFormat.
    let format = if raw.format == "inbound" {
        "inbound"
    } else {
        "nightmail"
    };
    let hint = webhook_url_hint(raw.url.as_deref().ok_or_else(Failure::internal)?);
    // api/src/mailbox/events.ts webhookSecretBinding.
    let binding = format!("{workspace_id}:live:mailbox:{}", raw.id);
    let headers =
        webhook_header_views_json(keys, raw.encrypted_headers.as_deref(), &binding, admin)?;
    let created_at = iso_any(&raw.created_at)?;
    let updated_at = iso_any(&raw.updated_at)?;
    let tie = raw.approval.map(approval).transpose()?;
    let mut view = Object::open();
    member(&mut view, "key", &raw.key)?;
    member(&mut view, "name", &raw.name)?;
    member(&mut view, "format", format)?;
    member(&mut view, "junk", &raw.junk)?;
    member(&mut view, "include", &raw.include)?;
    member(&mut view, "timeoutSeconds", &raw.timeout_seconds)?;
    member(&mut view, "retryAttempts", &raw.retry_attempts)?;
    member(&mut view, "id", &raw.id)?;
    member(&mut view, "url", &hint)?;
    member(&mut view, "description", &raw.description)?;
    member(&mut view, "eventTypes", &raw.event_types)?;
    member(&mut view, "addressIds", &raw.mailbox_ids)?;
    member(&mut view, "paused", &raw.paused)?;
    view.raw("headers", &headers);
    member(&mut view, "createdAt", &created_at)?;
    member(&mut view, "updatedAt", &updated_at)?;
    member(&mut view, "approval", &tie)?;
    Ok(view.close())
}

pub(crate) async fn list_inbound_webhooks(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &InboundWebhooksQuery,
) -> Read {
    let (Some(keys), Some(public_url)) = (
        settings.webhook_keys.as_ref(),
        settings.public_url.as_deref(),
    ) else {
        return Read::Unowned;
    };
    let policy = receiving_policy(settings, public_url);
    let take = query.limit + 1;
    let cursor = query.cursor.as_deref();
    let address_id = query.address_id.as_deref();
    let event_type = query.event_type.as_deref();
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_INBOUND_WEBHOOKS,
        &[&take, &cursor, &address_id, &event_type, &policy],
        |key, row| {
            let admin = auth::require_inbound_webhook_read(key, &row_key_id(row)?)?;
            let rows: Vec<RawInboundWebhook> = listed(row, "items")?;
            let next = match rows.last() {
                Some(last) if has_more(row)? => Some(last.id.clone()),
                _ => None,
            };
            let mut data = Vec::with_capacity(rows.len());
            for raw in rows {
                data.push(inbound_webhook_view(keys, &key.workspace_id, admin, raw)?);
            }
            page(&data, next.as_deref())
        },
    )
    .await
}

pub(crate) async fn get_inbound_webhook(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    let (Some(keys), Some(public_url)) = (
        settings.webhook_keys.as_ref(),
        settings.public_url.as_deref(),
    ) else {
        return Read::Unowned;
    };
    let policy = receiving_policy(settings, public_url);
    run(
        db,
        settings,
        key_hash,
        &READ_GET_INBOUND_WEBHOOK,
        &[&id, &policy],
        |key, row| {
            let admin = auth::require_inbound_webhook_read(key, &row_key_id(row)?)?;
            let Some(raw) = found::<RawInboundWebhook>(row, "item")? else {
                return Err(not_found("Webhook"));
            };
            inbound_webhook_view(keys, &key.workspace_id, admin, raw)
        },
    )
    .await
}

// ---------- GET /v1/endpoints and /v1/endpoints/{name} ----------

/// api/src/webhooks/endpoints.ts EndpointRow, for what endpointView reads of it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawEndpoint {
    id: String,
    key: Option<String>,
    #[serde(rename = "type")]
    kind: String,
    url: Option<String>,
    verified: bool,
    expires_at: Option<String>,
    declined_at: Option<String>,
    created_at: String,
    paused: bool,
    reconfirm: bool,
    encrypted_target: Option<String>,
    per_minute: Option<i64>,
    retry_on_timeout: Option<bool>,
    idempotent: Option<bool>,
    request_from: Option<String>,
    #[serde(default)]
    last_error: Option<String>,
}

/// api/src/rituals/retry.ts EndpointPolicy.
#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Policy {
    per_minute: i64,
    retry_on_timeout: bool,
    idempotent: bool,
}

/// api/src/webhooks/endpoints.ts Endpoint, in endpointView's order.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EndpointView<'a> {
    id: &'a str,
    name: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
    status: &'a str,
    call: &'a str,
    target: &'a str,
    policy: Policy,
    expires_at: Option<&'a str>,
    request_from: Option<&'a str>,
    next_step: &'a str,
    created_at: &'a str,
}

/// api/src/webhooks/endpoints.ts EndpointStatus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Ready,
    Pending,
    Expired,
    Declined,
    Paused,
}

impl Status {
    fn name(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Pending => "pending",
            Self::Expired => "expired",
            Self::Declined => "declined",
            Self::Paused => "paused",
        }
    }
}

/// api/src/rituals/retry.ts endpointPolicy over DEFAULT_POLICY: the endpoint's own numbers, else its type's; a forward
/// always replays. Nothing for a type that is none of the four.
fn endpoint_policy(
    kind: &str,
    per_minute: Option<i64>,
    retry_on_timeout: Option<bool>,
    idempotent: Option<bool>,
) -> Option<Policy> {
    let (base_per_minute, base_retry, base_idempotent) = match kind {
        "slack" => (60, false, false),
        "discord" => (30, false, false),
        "webhook" => (600, false, false),
        "forward" => (60, true, true),
        _ => return None,
    };
    let forward = kind == "forward";
    Some(Policy {
        per_minute: per_minute.unwrap_or(base_per_minute),
        retry_on_timeout: forward || retry_on_timeout.unwrap_or(base_retry),
        idempotent: forward || idempotent.unwrap_or(base_idempotent),
    })
}

/// api/src/ritual-schema.ts endpointCall: `endpoints.<name>` for a JavaScript identifier (`/^[A-Za-z_$][\w$]*$/`), else
/// `endpoints["<name>"]`.
fn endpoint_call(name: &str) -> Result<String, Failure> {
    let mut bytes = name.bytes();
    let ident = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$');
    if ident {
        return Ok(format!("endpoints.{name}"));
    }
    let quoted = serde_json::to_string(name).map_err(|_| Failure::internal())?;
    Ok(format!("endpoints[{quoted}]"))
}

/// api/src/ritual-schema.ts endpointPayloads' signature for the type, called as `call`. A name is lowercase letters,
/// digits and hyphens (endpoints.ts Name), so endpointView's replace of `endpoints.<name>` by the call is this.
fn endpoint_payload(kind: &str, call: &str) -> Option<String> {
    let arguments = match kind {
        "slack" => "({ text })",
        "discord" => "({ content })",
        "webhook" => "(payload?)",
        "forward" => "()",
        _ => return None,
    };
    Some(format!("{call}{arguments}"))
}

/// api/src/webhooks/endpoints.ts endpointStatus. Only a forward waiting for its recipient can have expired.
fn endpoint_status(raw: &RawEndpoint, now_ms: i64) -> Result<Status, Failure> {
    if raw.paused {
        return Ok(Status::Paused);
    }
    if raw.declined_at.is_some() {
        return Ok(Status::Declined);
    }
    if raw.verified {
        return Ok(Status::Ready);
    }
    let expired = match raw.expires_at.as_deref() {
        Some(expires_at) if raw.kind == "forward" => {
            clock::ms_from_iso(expires_at).ok_or_else(Failure::internal)? <= now_ms
        }
        _ => false,
    };
    Ok(if expired {
        Status::Expired
    } else {
        Status::Pending
    })
}

/// api/src/webhooks/endpoints.ts endpointTarget: a webhook's URL as its hint, a forward's address, and a Slack or
/// Discord URL as its hint. The target is bound to `<workspace>:endpoint:<id>` (targetBinding).
fn endpoint_target(
    keys: &WebhookKeys,
    workspace_id: &str,
    raw: &RawEndpoint,
) -> Result<String, Failure> {
    if raw.kind == "webhook" {
        return Ok(webhook_url_hint(
            raw.url.as_deref().ok_or_else(Failure::internal)?,
        ));
    }
    let label = match raw.kind.as_str() {
        "forward" => None,
        "slack" => Some("Slack incoming webhook"),
        "discord" => Some("Discord webhook"),
        _ => return Err(Failure::internal()),
    };
    let encrypted = raw
        .encrypted_target
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let value = keys.decrypt(encrypted, &format!("{workspace_id}:endpoint:{}", raw.id))?;
    Ok(match label {
        Some(label) => format!("{label} {}", webhook_url_hint(&value)),
        None => value,
    })
}

/// api/src/webhooks/endpoints.ts endpointView's nextStep. The two times are isoTime's, read as `null` when unset, as a
/// JavaScript template writes them.
fn endpoint_next_step(
    raw: &RawEndpoint,
    name: &str,
    status: Status,
    target: &str,
    payload: &str,
    expires_at: Option<&str>,
    declined_at: Option<&str>,
) -> String {
    match status {
        Status::Ready => {
            if raw.kind != "forward" {
                return format!("Call it from a rule: {payload}.");
            }
            let ready_forward = format!(
                "Call it from a rule: {payload}. Or forward a route's mail to it: add forward:{name} to the route's to."
            );
            match raw.last_error.as_deref() {
                None | Some("") => ready_forward,
                Some("FORWARD_SENDER_REQUIRED") => format!(
                    "Last forward failed (FORWARD_SENDER_REQUIRED): no usable sending address was available. Create a permanent address on a verified domain (POST /v1/inbound/addresses), or route mail on a verified domain, then redeliver failed messages with POST /v1/inbound/messages/{{id}}/redeliver. {ready_forward}"
                ),
                Some(code) => format!(
                    "Last forward failed ({code}). Fix the cause and redeliver failed messages with POST /v1/inbound/messages/{{id}}/redeliver. {ready_forward}"
                ),
            }
        }
        Status::Pending => format!(
            "Waiting for {target} to open the confirmation link (expires {}). Only the recipient can confirm. A route or rule may name it meanwhile: mail received from the moment they choose Allow is forwarded, never mail received before. Resend with sendEndpointVerification if it was lost.",
            expires_at.unwrap_or("null")
        ),
        Status::Expired => {
            "The confirmation link expired. Send a new one with sendEndpointVerification."
                .to_owned()
        }
        Status::Declined => format!(
            "{target} declined or stopped forwards. A new request is possible 30 days after {}.",
            declined_at.unwrap_or("null")
        ),
        // needsUrl: held when the approval that created or changed it was removed, and its URL is write-only.
        Status::Paused if raw.reconfirm && raw.kind != "forward" => {
            "Deliveries were held when the approval that created or changed this endpoint was removed. Resume by sending its URL again: updateEndpoint { \"url\": \"…\", \"paused\": false }."
                .to_owned()
        }
        Status::Paused => {
            "Deliveries are held. Resume with updateEndpoint { \"paused\": false }.".to_owned()
        }
    }
}

/// api/src/webhooks/endpoints.ts endpointView, at `now_ms`.
pub(crate) fn endpoint_view(
    keys: &WebhookKeys,
    workspace_id: &str,
    raw: &RawEndpoint,
    now_ms: i64,
) -> Result<String, Failure> {
    let name = raw.key.as_deref().ok_or_else(Failure::internal)?;
    let policy = endpoint_policy(
        &raw.kind,
        raw.per_minute,
        raw.retry_on_timeout,
        raw.idempotent,
    )
    .ok_or_else(Failure::internal)?;
    let call = endpoint_call(name)?;
    let target = endpoint_target(keys, workspace_id, raw)?;
    let status = endpoint_status(raw, now_ms)?;
    let payload = endpoint_payload(&raw.kind, &call).ok_or_else(Failure::internal)?;
    let expires_at = iso_any_opt(raw.expires_at.as_deref())?;
    let declined_at = iso_any_opt(raw.declined_at.as_deref())?;
    let next_step = endpoint_next_step(
        raw,
        name,
        status,
        &target,
        &payload,
        expires_at.as_deref(),
        declined_at.as_deref(),
    );
    let created_at = iso_any(&raw.created_at)?;
    let view = EndpointView {
        id: &raw.id,
        name,
        kind: &raw.kind,
        status: status.name(),
        call: &call,
        target: &target,
        policy,
        expires_at: match status {
            Status::Pending | Status::Expired => expires_at.as_deref(),
            _ => None,
        },
        request_from: if raw.kind == "forward" {
            raw.request_from.as_deref()
        } else {
            None
        },
        next_step: &next_step,
        created_at: &created_at,
    };
    serde_json::to_string(&view).map_err(|_| Failure::internal())
}

/// api/src/webhooks/endpoints.ts missingEndpoint.
pub(crate) fn missing_endpoint(name: &str) -> Failure {
    Failure::new(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        format!("No endpoint named {name}. List them with listEndpoints."),
    )
}

pub(crate) async fn list_endpoints(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &EndpointsQuery,
) -> Read {
    // routes.rs hands this over only with the encryption keys set (Target::supported_by). Nothing was charged or read yet.
    let Some(keys) = settings.webhook_keys.as_ref() else {
        return Read::Unowned;
    };
    let take = query.limit + 1;
    let kind = query.kind.as_deref();
    let cursor = query.cursor.as_deref();
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_ENDPOINTS,
        &[&take, &kind, &cursor],
        |key, row| {
            auth::require_receiving_admin(key)?;
            let rows: Vec<RawEndpoint> = listed(row, "items")?;
            let now_ms = clock::unix_ms();
            let mut data = Vec::with_capacity(rows.len());
            for raw in &rows {
                data.push(endpoint_view(keys, &key.workspace_id, raw, now_ms)?);
            }
            // The cursor is the last name shown.
            let next = match rows.last() {
                Some(last) if has_more(row)? => last.key.as_deref(),
                _ => None,
            };
            page(&data, next)
        },
    )
    .await
}

pub(crate) async fn get_endpoint(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    name: &str,
) -> Read {
    let Some(keys) = settings.webhook_keys.as_ref() else {
        return Read::Unowned;
    };
    run(
        db,
        settings,
        key_hash,
        &READ_GET_ENDPOINT,
        &[&name],
        |key, row| {
            auth::require_receiving_admin(key)?;
            let Some(raw) = found::<RawEndpoint>(row, "item")? else {
                return Err(missing_endpoint(name));
            };
            endpoint_view(keys, &key.workspace_id, &raw, clock::unix_ms())
        },
    )
    .await
}

// ---------- GET /v1/endpoints/{name}/reply-forwarding ----------

/// api/src/mailbox/relay/routes.ts Row, for what find and view read of it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawForwarding {
    pub(crate) id: String,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) encrypted_target: Option<String>,
    status: String,
    test_at: Option<String>,
    failure: Option<RawFailure>,
    test_from: Option<String>,
}

/// Why the last reply to a test was refused, as relay/replies.ts stores it: its code and when.
#[derive(Deserialize)]
struct RawFailure {
    code: String,
    at: String,
}

#[derive(Serialize)]
struct ForwardingFailure<'a> {
    code: &'a str,
    message: String,
    at: String,
}

/// api/src/mailbox/relay/routes.ts ReplyForwarding, in view's order.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ForwardingView<'a> {
    status: &'a str,
    address: Option<&'a str>,
    recipient: &'a str,
    test_sent_at: Option<String>,
    failure: Option<ForwardingFailure<'a>>,
    next_step: String,
}

/// api/src/mailbox/relay/routes.ts failureMessage: what to fix, by the reason the reply to a test was refused.
fn failure_message(code: &str, recipient: &str) -> String {
    let domain = recipient.split('@').nth(1).unwrap_or("");
    match code {
        "OTHER_ADDRESS" | "FROM_MISMATCH" => format!(
            "The reply came from another address. Reply from {recipient}. If your mail app sends as the business address, remove it from the app’s “Send mail as” or alias list."
        ),
        "DKIM_MISSING" | "SPF_FALLBACK_REFUSED" => format!(
            "Mail from {domain} isn’t signed with DKIM for {domain}. Turn on DKIM signing for {domain} with your mail provider, then send the test again."
        ),
        "DKIM_COVERAGE" => format!(
            "The DKIM signature on mail from {domain} doesn’t cover the headers that say which email is being answered, so Nightmail can’t tell a real reply from a copied one. Reply forwarding can’t be used with this mail provider yet."
        ),
        "CONFLICT" => {
            "Another forward for the same address already has replies on. Only one forward per address can."
                .to_owned()
        }
        "FORWARD_OFF" => "The forward was stopped or paused before the reply arrived.".to_owned(),
        _ => format!(
            "Nightmail couldn’t confirm the reply came from {recipient}. Check that {domain} publishes DMARC and signs mail with DKIM, then send the test again."
        ),
    }
}

/// api/src/mailbox/relay/routes.ts view, for a forward whose recipient was decrypted.
pub(crate) fn forwarding_view(raw: &RawForwarding, recipient: &str) -> Result<String, Failure> {
    let failure = match &raw.failure {
        Some(failure) if raw.status != "on" => Some(ForwardingFailure {
            code: &failure.code,
            message: failure_message(&failure.code, recipient),
            at: iso_any(&failure.at)?,
        }),
        _ => None,
    };
    let next_step = match (raw.status.as_str(), &failure) {
        ("on", _) => format!(
            "Replies are on. Mail forwarded to {recipient} comes from the address it was sent to; their Reply or Reply all goes out from that address to everyone on the email. Turn it off with setEndpointReplyForwarding {{ \"enabled\": false }}."
        ),
        ("testing", Some(failure)) => format!(
            "{} Send a new test with setEndpointReplyForwarding {{ \"enabled\": true }}.",
            failure.message
        ),
        ("testing", None) => format!(
            "A test email was sent to {recipient}. They reply to it with anything, from {recipient}; the switch turns on when the reply arrives. If they replied and nothing changed, the reply did not reach Nightmail: the business address may be saved as an alias in their mail app, or its domain's mail may still be handled by Microsoft 365 or Google Workspace."
        ),
        _ => format!(
            "Off. Turn it on with setEndpointReplyForwarding {{ \"enabled\": true }}: {recipient} gets one test email to reply to."
        ),
    };
    let view = ForwardingView {
        status: &raw.status,
        address: if raw.status == "off" {
            None
        } else {
            raw.test_from.as_deref()
        },
        recipient,
        test_sent_at: iso_any_opt(raw.test_at.as_deref())?,
        failure,
        next_step,
    };
    serde_json::to_string(&view).map_err(|_| Failure::internal())
}

pub(crate) async fn get_endpoint_reply_forwarding(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    name: &str,
) -> Read {
    let Some(keys) = settings.webhook_keys.as_ref() else {
        return Read::Unowned;
    };
    run(
        db,
        settings,
        key_hash,
        &READ_GET_ENDPOINT_REPLY_FORWARDING,
        &[&name],
        |key, row| {
            auth::require_receiving_admin(key)?;
            // relay/routes.ts find: the workspace's switch, then the endpoint, then its type.
            if !column::<Option<bool>>(row, "relay_enabled")?.unwrap_or(false) {
                return Err(Failure::new(
                    StatusCode::NOT_FOUND,
                    "REPLY_FORWARDING_UNAVAILABLE",
                    "Reply forwarding isn't turned on for this workspace.",
                ));
            }
            let Some(raw) = found::<RawForwarding>(row, "ep")? else {
                return Err(missing_endpoint(name));
            };
            if raw.kind != "forward" {
                return Err(Failure::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "NOT_A_FORWARD",
                    "Only a forward endpoint has reply forwarding.",
                ));
            }
            let encrypted = raw
                .encrypted_target
                .as_deref()
                .ok_or_else(Failure::internal)?;
            let binding = format!("{}:endpoint:{}", key.workspace_id, raw.id);
            let recipient = keys.decrypt(encrypted, &binding)?;
            forwarding_view(&raw, &recipient)
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn keys() -> WebhookKeys {
        WebhookKeys::from_raw([7u8; 32], None).unwrap()
    }

    fn endpoint(value: Value) -> RawEndpoint {
        serde_json::from_value(value).unwrap()
    }

    fn webhook_endpoint() -> Value {
        json!({
            "id": "mwh_1", "key": "crm", "type": "webhook", "url": "https://example.com/hook", "verified": true,
            "expiresAt": null, "declinedAt": null, "createdAt": "2026-12-01 09:00:00+00", "paused": false,
            "reconfirm": false, "encryptedTarget": null, "perMinute": null, "retryOnTimeout": null, "idempotent": null,
            "requestFrom": "ops@example.com", "lastError": null
        })
    }

    fn forward_endpoint() -> Value {
        json!({
            "id": "con_1", "key": "team", "type": "forward", "url": null, "verified": false,
            "expiresAt": "2026-12-02 09:00:00+00", "declinedAt": null, "createdAt": "2026-12-01 09:00:00+00",
            "paused": false, "reconfirm": false, "encryptedTarget": "unread", "perMinute": null,
            "retryOnTimeout": null, "idempotent": null, "requestFrom": "ops@example.com"
        })
    }

    #[test]
    fn pages_join_views_and_name_the_cursor() {
        assert_eq!(page(&[], None).unwrap(), r#"{"data":[],"nextCursor":null}"#);
        let views = [r#"{"id":"a"}"#.to_owned(), r#"{"id":"b"}"#.to_owned()];
        assert_eq!(
            page(&views, Some("b")).unwrap(),
            r#"{"data":[{"id":"a"},{"id":"b"}],"nextCursor":"b"}"#
        );
    }

    #[test]
    fn sending_webhook_follows_metadata_order() {
        let raw: RawWebhook = serde_json::from_value(json!({
            "id": "wh_1", "url": "https://example.com/hooks/abcd", "description": "Orders",
            "eventTypes": ["email.sent", "email.bounced"], "regions": null, "paused": false, "encryptedHeaders": null,
            "createdAt": "2026-12-01 09:00:00+00", "updatedAt": "2026-12-02 09:00:00.5+00", "approval": null
        }))
        .unwrap();
        assert_eq!(
            webhook_view(&keys(), "ws_1", true, raw).unwrap(),
            r#"{"id":"wh_1","url":"••••abcd","description":"Orders","eventTypes":["email.sent","email.bounced"],"regions":null,"paused":false,"createdAt":"2026-12-01 09:00:00+00","updatedAt":"2026-12-02 09:00:00.5+00","headers":[],"approval":null}"#
        );
    }

    #[test]
    fn inbound_webhook_follows_webhook_view_order() {
        let raw: RawInboundWebhook = serde_json::from_value(json!({
            "key": null, "name": "CRM", "format": "bane", "junk": "skip", "include": ["message"],
            "timeoutSeconds": 5, "retryAttempts": 9, "id": "mwh_1", "url": "https://example.com/in/wxyz",
            "description": "", "eventTypes": ["message.received"], "mailboxIds": ["mbx_1"], "paused": true,
            "encryptedHeaders": null, "createdAt": "2026-12-01 09:00:00+00", "updatedAt": "2026-12-02 09:00:00.25+00",
            "approval": {
                "active": true, "endsAt": "2027-01-01T00:00:00+00:00",
                "owners": [{"id": "mcp_1", "endsAt": "2027-01-01T00:00:00+00:00", "active": true}]
            }
        }))
        .unwrap();
        assert_eq!(
            inbound_webhook_view(&keys(), "ws_1", false, raw).unwrap(),
            r#"{"key":null,"name":"CRM","format":"nightmail","junk":"skip","include":["message"],"timeoutSeconds":5,"retryAttempts":9,"id":"mwh_1","url":"••••wxyz","description":"","eventTypes":["message.received"],"addressIds":["mbx_1"],"paused":true,"headers":[],"createdAt":"2026-12-01T09:00:00.000Z","updatedAt":"2026-12-02T09:00:00.250Z","approval":{"active":true,"endsAt":"2027-01-01T00:00:00.000Z","owners":[{"id":"mcp_1","endsAt":"2027-01-01T00:00:00.000Z","active":true}]}}"#
        );
    }

    #[test]
    fn inbound_webhook_without_a_url_fails() {
        let raw: RawInboundWebhook = serde_json::from_value(json!({
            "key": null, "name": null, "format": "inbound", "junk": "include", "include": [], "timeoutSeconds": 5,
            "retryAttempts": 9, "id": "mwh_1", "url": null, "description": "", "eventTypes": [], "mailboxIds": null,
            "paused": false, "encryptedHeaders": null, "createdAt": "2026-12-01 09:00:00+00",
            "updatedAt": "2026-12-01 09:00:00+00", "approval": null
        }))
        .unwrap();
        let failure = inbound_webhook_view(&keys(), "ws_1", true, raw).unwrap_err();
        assert_eq!(failure.status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn policies_default_by_type() {
        let policy = |per_minute, retry_on_timeout, idempotent| Policy {
            per_minute,
            retry_on_timeout,
            idempotent,
        };
        assert_eq!(
            endpoint_policy("slack", None, None, None),
            Some(policy(60, false, false))
        );
        assert_eq!(
            endpoint_policy("discord", None, None, None),
            Some(policy(30, false, false))
        );
        assert_eq!(
            endpoint_policy("webhook", Some(1200), Some(true), Some(false)),
            Some(policy(1200, true, false))
        );
        assert_eq!(
            endpoint_policy("forward", Some(5), Some(false), Some(false)),
            Some(policy(5, true, true))
        );
        assert_eq!(endpoint_policy("fax", None, None, None), None);
    }

    #[test]
    fn calls_quote_names_that_are_not_identifiers() {
        assert_eq!(endpoint_call("alerts").unwrap(), "endpoints.alerts");
        assert_eq!(endpoint_call("my-hook").unwrap(), r#"endpoints["my-hook"]"#);
        assert_eq!(endpoint_call("9lives").unwrap(), r#"endpoints["9lives"]"#);
        assert_eq!(
            endpoint_payload("slack", "endpoints.alerts").as_deref(),
            Some("endpoints.alerts({ text })")
        );
        assert_eq!(
            endpoint_payload("discord", r#"endpoints["my-hook"]"#).as_deref(),
            Some(r#"endpoints["my-hook"]({ content })"#)
        );
        assert_eq!(endpoint_payload("fax", "endpoints.fax"), None);
    }

    #[test]
    fn webhook_endpoint_is_viewed_without_decrypting() {
        let raw = endpoint(webhook_endpoint());
        assert_eq!(
            endpoint_view(&keys(), "ws_1", &raw, 0).unwrap(),
            r#"{"id":"mwh_1","name":"crm","type":"webhook","status":"ready","call":"endpoints.crm","target":"••••hook","policy":{"perMinute":600,"retryOnTimeout":false,"idempotent":false},"expiresAt":null,"requestFrom":null,"nextStep":"Call it from a rule: endpoints.crm(payload?).","createdAt":"2026-12-01T09:00:00.000Z"}"#
        );
    }

    #[test]
    fn held_endpoints_say_how_to_resume() {
        let mut value = webhook_endpoint();
        value["paused"] = json!(true);
        let raw = endpoint(value.clone());
        assert_eq!(endpoint_status(&raw, 0).unwrap(), Status::Paused);
        assert_eq!(
            endpoint_next_step(&raw, "crm", Status::Paused, "", "", None, None),
            "Deliveries are held. Resume with updateEndpoint { \"paused\": false }."
        );
        value["reconfirm"] = json!(true);
        let raw = endpoint(value);
        assert_eq!(
            endpoint_next_step(&raw, "crm", Status::Paused, "", "", None, None),
            "Deliveries were held when the approval that created or changed this endpoint was removed. Resume by sending its URL again: updateEndpoint { \"url\": \"…\", \"paused\": false }."
        );
    }

    #[test]
    fn forwards_wait_expire_and_decline() {
        let at = clock::ms_from_iso("2026-12-02 09:00:00+00").unwrap();
        let raw = endpoint(forward_endpoint());
        assert_eq!(endpoint_status(&raw, at - 1).unwrap(), Status::Pending);
        assert_eq!(endpoint_status(&raw, at).unwrap(), Status::Expired);
        assert_eq!(
            endpoint_next_step(
                &raw,
                "team",
                Status::Pending,
                "ada@example.com",
                "endpoints.team()",
                Some("2026-12-02T09:00:00.000Z"),
                None
            ),
            "Waiting for ada@example.com to open the confirmation link (expires 2026-12-02T09:00:00.000Z). Only the recipient can confirm. A route or rule may name it meanwhile: mail received from the moment they choose Allow is forwarded, never mail received before. Resend with sendEndpointVerification if it was lost."
        );

        let mut declined = forward_endpoint();
        declined["declinedAt"] = json!("2026-12-01 12:00:00+00");
        let raw = endpoint(declined);
        assert_eq!(endpoint_status(&raw, at).unwrap(), Status::Declined);
        assert_eq!(
            endpoint_next_step(
                &raw,
                "team",
                Status::Declined,
                "ada@example.com",
                "endpoints.team()",
                None,
                Some("2026-12-01T12:00:00.000Z")
            ),
            "ada@example.com declined or stopped forwards. A new request is possible 30 days after 2026-12-01T12:00:00.000Z."
        );
    }

    #[test]
    fn ready_forwards_report_their_last_failure() {
        let mut value = forward_endpoint();
        value["verified"] = json!(true);
        let step = |last_error: Value| {
            let mut value = value.clone();
            value["lastError"] = last_error;
            let raw = endpoint(value);
            assert_eq!(endpoint_status(&raw, 0).unwrap(), Status::Ready);
            endpoint_next_step(
                &raw,
                "team",
                Status::Ready,
                "ada@example.com",
                "endpoints.team()",
                None,
                None,
            )
        };
        let ready = "Call it from a rule: endpoints.team(). Or forward a route's mail to it: add forward:team to the route's to.";
        assert_eq!(step(Value::Null), ready);
        assert_eq!(step(json!("")), ready);
        assert_eq!(
            step(json!("FORWARD_SENDER_REQUIRED")),
            format!(
                "Last forward failed (FORWARD_SENDER_REQUIRED): no usable sending address was available. Create a permanent address on a verified domain (POST /v1/inbound/addresses), or route mail on a verified domain, then redeliver failed messages with POST /v1/inbound/messages/{{id}}/redeliver. {ready}"
            )
        );
        assert_eq!(
            step(json!("SEND_REFUSED")),
            format!(
                "Last forward failed (SEND_REFUSED). Fix the cause and redeliver failed messages with POST /v1/inbound/messages/{{id}}/redeliver. {ready}"
            )
        );
    }

    #[test]
    fn reply_forwarding_views_each_state() {
        let forwarding = |status: &str, failure: Value| -> RawForwarding {
            serde_json::from_value(json!({
                "id": "con_1", "type": "forward", "encryptedTarget": "unread", "status": status,
                "testAt": "2026-12-01 09:00:00+00", "failure": failure, "testFrom": "hello@acme.com"
            }))
            .unwrap()
        };
        let refused = json!({"code": "DKIM_MISSING", "at": "2026-12-01T10:00:00.123456+00:00"});
        assert_eq!(
            forwarding_view(&forwarding("off", refused.clone()), "ada@example.com").unwrap(),
            r#"{"status":"off","address":null,"recipient":"ada@example.com","testSentAt":"2026-12-01T09:00:00.000Z","failure":{"code":"DKIM_MISSING","message":"Mail from example.com isn’t signed with DKIM for example.com. Turn on DKIM signing for example.com with your mail provider, then send the test again.","at":"2026-12-01T10:00:00.123Z"},"nextStep":"Off. Turn it on with setEndpointReplyForwarding { \"enabled\": true }: ada@example.com gets one test email to reply to."}"#
        );
        assert_eq!(
            forwarding_view(&forwarding("testing", refused.clone()), "ada@example.com").unwrap(),
            r#"{"status":"testing","address":"hello@acme.com","recipient":"ada@example.com","testSentAt":"2026-12-01T09:00:00.000Z","failure":{"code":"DKIM_MISSING","message":"Mail from example.com isn’t signed with DKIM for example.com. Turn on DKIM signing for example.com with your mail provider, then send the test again.","at":"2026-12-01T10:00:00.123Z"},"nextStep":"Mail from example.com isn’t signed with DKIM for example.com. Turn on DKIM signing for example.com with your mail provider, then send the test again. Send a new test with setEndpointReplyForwarding { \"enabled\": true }."}"#
        );
        assert_eq!(
            forwarding_view(&forwarding("testing", Value::Null), "ada@example.com").unwrap(),
            r#"{"status":"testing","address":"hello@acme.com","recipient":"ada@example.com","testSentAt":"2026-12-01T09:00:00.000Z","failure":null,"nextStep":"A test email was sent to ada@example.com. They reply to it with anything, from ada@example.com; the switch turns on when the reply arrives. If they replied and nothing changed, the reply did not reach Nightmail: the business address may be saved as an alias in their mail app, or its domain's mail may still be handled by Microsoft 365 or Google Workspace."}"#
        );
        assert_eq!(
            forwarding_view(&forwarding("on", refused), "ada@example.com").unwrap(),
            r#"{"status":"on","address":"hello@acme.com","recipient":"ada@example.com","testSentAt":"2026-12-01T09:00:00.000Z","failure":null,"nextStep":"Replies are on. Mail forwarded to ada@example.com comes from the address it was sent to; their Reply or Reply all goes out from that address to everyone on the email. Turn it off with setEndpointReplyForwarding { \"enabled\": false }."}"#
        );
    }

    #[test]
    fn failure_messages_name_what_to_fix() {
        assert_eq!(
            failure_message("FROM_MISMATCH", "ada@example.com"),
            "The reply came from another address. Reply from ada@example.com. If your mail app sends as the business address, remove it from the app’s “Send mail as” or alias list."
        );
        assert_eq!(
            failure_message("DKIM_COVERAGE", "ada@example.com"),
            "The DKIM signature on mail from example.com doesn’t cover the headers that say which email is being answered, so Nightmail can’t tell a real reply from a copied one. Reply forwarding can’t be used with this mail provider yet."
        );
        assert_eq!(
            failure_message("CONFLICT", "ada@example.com"),
            "Another forward for the same address already has replies on. Only one forward per address can."
        );
        assert_eq!(
            failure_message("FORWARD_OFF", "ada@example.com"),
            "The forward was stopped or paused before the reply arrived."
        );
        assert_eq!(
            failure_message("DKIM_FAILED", "nobody"),
            "Nightmail couldn’t confirm the reply came from nobody. Check that  publishes DMARC and signs mail with DKIM, then send the test again."
        );
    }
}
