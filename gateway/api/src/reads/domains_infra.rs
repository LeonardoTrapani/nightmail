//! R1 single-round-trip read handlers for Settings, Auth/Keys & Webhook Deliveries:
//! - `GET /v1/settings/workspace` (`getWorkspaceSettings`, api/src/domains/routes.ts)
//! - `GET /v1/agent-tokens` (`listAgentTokens`, api/src/auth/keys.ts)
//! - `GET /v1/api-keys/{id}/changes` (`listApiKeyChanges`, api/src/auth/keys.ts and audit.ts keyTrail)
//! - `GET /v1/webhooks/{id}/deliveries` (`listWebhookDeliveries`, api/src/webhooks/deliveries.ts)
//! - `GET /v1/webhooks/{id}/deliveries/{deliveryId}` (`getWebhookDelivery`, api/src/webhooks/deliveries.ts)
//!
//! Every statement gates its data tables on the same checks the handler makes afterwards, so a key that is refused reads
//! nothing, and none of them selects a webhook's encrypted secret or headers, a key's hash or a delivery's generation.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use tokio_postgres::types::Type;

use crate::auth::{self, KeyRow};
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::reads::{
    AgentTokensQuery, ApiKeyChangesQuery, BoundPageQuery, audit_summary, encode_audit_cursor,
    encode_bound_cursor, invalid_cursor, iso_req, not_found, page_json, redact_data, run,
    valid_event_data, without_sender_id, without_verdict,
};
use crate::respond::{CONFIGURATION_READ, CONFIGURATION_READ_WORKSPACE, Failure};

/// api/src/webhooks/crypto.ts workspaceActor for a read, behind app.ts's unrestrictedRoute guard: a working key on no
/// sender domain that reads.
macro_rules! configuration_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND jsonb_array_length(credential.domains) = 0 AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')"
        )
    };
}

/// api/src/core/access.ts keyAdminRefusal for an API key: full access on every domain, and not an agent's setup key.
macro_rules! key_admin_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND credential.permissions ? 'manage' AND jsonb_array_length(credential.domains) = 0 AND NOT credential.agent_setup"
        )
    };
}

/// api/src/webhooks/deliveries.ts deliverySchema over `operation_deliveries d`: never its workspace or generation.
macro_rules! delivery_fields {
    () => {
        "'id', d.id, 'webhookId', d.webhook_id, 'eventId', d.event_id, 'payload', d.payload, 'synthetic', d.synthetic, 'status', d.status, 'attemptCount', d.attempt_count, 'lastStatusCode', d.last_status_code, 'lastError', d.last_error, 'createdAt', d.created_at::text, 'updatedAt', d.updated_at::text"
    };
}

// Each statement's parameter types are a constant of their own, as db.rs has SEND_KEY_PARAMS: a constant's borrow lasts.
const SETTINGS_PARAMS: &[Type] = auth_params!(Type::BOOL);
const AGENT_TOKENS_PARAMS: &[Type] = auth_params!(Type::INT8, Type::TEXT, Type::BOOL);
const KEY_CHANGES_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT);
const DELIVERIES_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT);
const DELIVERY_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::TEXT);

/// Parameters: `$4` whether the installation is hosted (multi-tenant). Hosted reads `workspaces`, self-hosted
/// `operation_settings`; requiredNotices is the workspace's own in both.
static READ_GET_WORKSPACE_SETTINGS: Statement = read_statement!(
    "read_get_workspace_settings",
    SETTINGS_PARAMS,
    r#"SELECT CASE WHEN $4::bool THEN w.name ELSE s.name END AS ws_name,
  CASE WHEN $4::bool THEN w.postal_address ELSE s.postal_address END AS postal_address,
  coalesce((SELECT n.required_notices FROM workspaces n WHERE n.id = credential.workspace_id), false) AS required_notices,
  CASE WHEN $4::bool THEN w.focus ELSE s.focus END AS focus
FROM (SELECT) one
LEFT JOIN workspaces w ON $4::bool AND w.id = credential.workspace_id
LEFT JOIN operation_settings s ON NOT $4::bool AND s.workspace_id = credential.workspace_id
WHERE "#,
    configuration_gate!()
);

/// Parameters: `$4` limit, `$5` the last ID of the page before, `$6` includeInactive. The clock (`$3`) stands for
/// TypeScript's `new Date().toISOString()`.
static READ_LIST_AGENT_TOKENS: Statement = read_statement!(
    "read_list_agent_tokens",
    AGENT_TOKENS_PARAMS,
    r#"SELECT coalesce(jsonb_agg(listed.obj ORDER BY listed.rn), '[]'::jsonb) AS items
FROM (
  SELECT row_number() OVER (ORDER BY t.id ASC) AS rn,
    jsonb_build_object('id', t.id, 'grantId', t.grant_id, 'permissions', t.permissions, 'domains', t.domains,
      'purpose', t.purpose, 'expiresAt', t.expires_at::text, 'revokedAt', t.revoked_at::text,
      'createdAt', t.created_at::text, 'lastUsedAt', t.last_used_at::text) AS obj
  FROM agent_tokens t
  WHERE "#,
    key_admin_gate!(),
    r#" AND t.workspace_id = credential.workspace_id
    AND ($6::bool OR (t.revoked_at IS NULL AND t.expires_at > $3::timestamptz))
    AND ($5::text IS NULL OR t.id > $5::text)
  ORDER BY t.id ASC
  LIMIT ($4::bigint + 1)
) listed"#
);

/// Parameters: `$4` the key's ID, `$5` limit, `$6` and `$7` the cursor's time and entry ID. The entries are
/// api/src/auth/audit.ts entrySelect over keyRows, newest first with the entry ID compared as text, as keyTrail orders them.
static READ_LIST_API_KEY_CHANGES: Statement = read_statement!(
    "read_list_api_key_changes",
    KEY_CHANGES_PARAMS,
    r#"WITH parent AS MATERIALIZED (
  SELECT 1 AS ok WHERE "#,
    key_admin_gate!(),
    r#"
    AND ((left($4::text, 4) = 'mbk_' AND EXISTS (SELECT 1 FROM mailbox_keys mk WHERE mk.workspace_id = credential.workspace_id AND mk.id = $4::text))
      OR (left($4::text, 4) <> 'mbk_' AND EXISTS (SELECT 1 FROM api_keys ak WHERE ak.workspace_id = credential.workspace_id AND ak.id = $4::text)))
)
SELECT EXISTS (SELECT 1 FROM parent) AS parent_found,
  coalesce((SELECT jsonb_agg(t.obj ORDER BY t.rn) FROM (
    SELECT row_number() OVER (ORDER BY e.at DESC, ('aud_' || e.id) DESC) AS rn,
      jsonb_build_object('uid', 'aud_' || e.id, 'atText', e.at::text, 'action', e.action, 'actorType', e.actor_type,
        'actorId', e.actor_id, 'actorLabel', e.actor_label, 'via', e.via, 'targetType', e.target_type, 'targetId', e.target_id,
        'summary', e.summary, 'reason', e.reason, 'requestId', e.request_id, 'ipNetwork', e.ip_network, 'userAgent', e.user_agent,
        'actorEmail', CASE WHEN e.actor_type = 'member' THEN (SELECT u.email FROM nightmail_users u WHERE u.id = e.actor_id) END,
        'subjectId', CASE WHEN e.user_id IS DISTINCT FROM e.actor_id OR e.actor_type <> 'member' THEN e.user_id END,
        'subjectEmail', CASE WHEN e.user_id IS DISTINCT FROM e.actor_id OR e.actor_type <> 'member' THEN (SELECT u.email FROM nightmail_users u WHERE u.id = e.user_id) END) AS obj
    FROM parent, audit_events e
    WHERE e.workspace_id = credential.workspace_id AND e.target_type IN ('api_key', 'inbox_key') AND e.target_id = $4::text AND NOT e.internal
      AND ($6::text IS NULL OR (e.at, ('aud_' || e.id)) < ($6::timestamptz, $7::text))
    ORDER BY e.at DESC, ('aud_' || e.id) DESC
    LIMIT ($5::bigint + 1)
  ) t), '[]'::jsonb) AS items"#
);

/// Parameters: `$4` the webhook's ID, `$5` limit, `$6` and `$7` the cursor's time and delivery ID. Newest first.
static READ_LIST_WEBHOOK_DELIVERIES: Statement = read_statement!(
    "read_list_webhook_deliveries",
    DELIVERIES_PARAMS,
    r#"WITH parent AS MATERIALIZED (
  SELECT 1 AS ok FROM operation_webhooks w
  WHERE "#,
    configuration_gate!(),
    r#" AND w.workspace_id = credential.workspace_id AND w.id = $4::text
  LIMIT 1
)
SELECT EXISTS (SELECT 1 FROM parent) AS parent_found,
  coalesce((SELECT jsonb_agg(t.obj ORDER BY t.rn) FROM (
    SELECT row_number() OVER (ORDER BY d.created_at DESC, d.id DESC) AS rn,
      jsonb_build_object("#,
    delivery_fields!(),
    r#") AS obj
    FROM parent, operation_deliveries d
    WHERE d.workspace_id = credential.workspace_id AND d.webhook_id = $4::text
      AND ($6::text IS NULL OR (d.created_at, d.id) < ($6::timestamptz, $7::text))
    ORDER BY d.created_at DESC, d.id DESC
    LIMIT ($5::bigint + 1)
  ) t), '[]'::jsonb) AS items"#
);

/// Parameters: `$4` the webhook's ID, `$5` the delivery's. As in TypeScript the webhook itself is not looked up: the
/// delivery names it.
static READ_GET_WEBHOOK_DELIVERY: Statement = read_statement!(
    "read_get_webhook_delivery",
    DELIVERY_PARAMS,
    "SELECT jsonb_build_object(",
    delivery_fields!(),
    r#", 'attempts', coalesce((SELECT jsonb_agg(a.obj ORDER BY a.rn) FROM (
    SELECT row_number() OVER (ORDER BY da.created_at ASC) AS rn,
      jsonb_build_object('id', da.id, 'deliveryId', da.delivery_id, 'statusCode', da.status_code, 'error', da.error,
        'durationMs', da.duration_ms, 'createdAt', da.created_at::text) AS obj
    FROM operation_delivery_attempts da
    WHERE da.workspace_id = credential.workspace_id AND da.delivery_id = d.id
    ORDER BY da.created_at ASC
  ) a), '[]'::jsonb)) AS item
FROM operation_deliveries d
WHERE "#,
    configuration_gate!(),
    r#" AND d.workspace_id = credential.workspace_id AND d.webhook_id = $4::text AND d.id = $5::text
LIMIT 1"#
);

static STATEMENTS: [&Statement; 5] = [
    &READ_GET_WORKSPACE_SETTINGS,
    &READ_LIST_AGENT_TOKENS,
    &READ_LIST_API_KEY_CHANGES,
    &READ_LIST_WEBHOOK_DELIVERIES,
    &READ_GET_WEBHOOK_DELIVERY,
];

pub(crate) fn statements() -> &'static [&'static Statement] {
    &STATEMENTS
}

/// api/src/brand.ts productName: the name of a workspace that has none stored.
const PRODUCT_NAME: &str = "Nightmail";
/// api/src/core/errors.ts RESTRICTED_AREAS, for the two areas read here.
const SETTINGS_AREA: &str = "Workspace settings need";
const WEBHOOKS_AREA: &str = "Webhooks need";
/// api/src/webhooks/deliveries.ts deliverySchema status.
const DELIVERY_STATUSES: [&str; 4] = ["pending", "delivered", "failed", "paused"];
/// api/src/db/operations.ts eventTypes.
const EVENT_TYPES: [&str; 11] = [
    "email.sent",
    "email.delivered",
    "email.bounced",
    "email.complained",
    "email.rejected",
    "email.rendering_failed",
    "email.delivery_delayed",
    "email.opened",
    "email.clicked",
    "contact.subscription_changed",
    "account.standing.changed",
];

/// A read of workspace-wide configuration: app.ts refuses a key limited to sender domains first (unrestrictedRoute), then
/// workspaceActor a key that does not read.
fn configuration_reader(key: &KeyRow, area: &str) -> Result<(), Failure> {
    auth::require_unrestricted(key, area, &CONFIGURATION_READ_WORKSPACE)?;
    auth::require_read(key, &CONFIGURATION_READ)
}

/// `rows.slice(0, limit)` of a page read with one row to spare, and whether that row was there. The spare row is never
/// looked into, as in TypeScript.
fn shown(items: Value, limit: i64) -> Result<(Vec<Value>, bool), Failure> {
    let Value::Array(mut rows) = items else {
        return Err(Failure::internal());
    };
    let limit = usize::try_from(limit).map_err(|_| Failure::internal())?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    Ok((rows, more))
}

/// A stored row outside the published schema is this server's failure, as a ZodError is TypeScript's.
fn parsed<T: DeserializeOwned>(row: Value) -> Result<T, Failure> {
    serde_json::from_value(row).map_err(|_| Failure::internal())
}

/// A key that must be there and may be null (zod's `.nullable()`): on its own serde reads a missing `Option` as null.
fn nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

// ---------- GET /v1/settings/workspace ----------

/// api/src/domains/routes.ts settingsSchema.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceSettings {
    name: String,
    postal_address: Option<String>,
    required_notices: bool,
    focus: Option<Vec<Option<String>>>,
}

fn workspace_settings(
    name: Option<String>,
    postal_address: Option<String>,
    required_notices: bool,
    focus: Option<Vec<Option<String>>>,
) -> Result<String, Failure> {
    let settings = WorkspaceSettings {
        name: name.unwrap_or_else(|| PRODUCT_NAME.to_owned()),
        postal_address,
        required_notices,
        focus,
    };
    serde_json::to_string(&settings).map_err(|_| Failure::internal())
}

pub(crate) async fn get_workspace_settings(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_GET_WORKSPACE_SETTINGS,
        &[&settings.multi_tenant],
        |key, row| {
            configuration_reader(key, SETTINGS_AREA)?;
            // The statement answers every key these checks let through with one row, whose requiredNotices is never
            // null. Without it nothing was read, and the defaults of a workspace with no settings would be a guess.
            let Some(required_notices) = column::<Option<bool>>(row, "required_notices")? else {
                return Err(Failure::internal());
            };
            workspace_settings(
                column(row, "ws_name")?,
                column(row, "postal_address")?,
                required_notices,
                column(row, "focus")?,
            )
        },
    )
    .await
}

// ---------- GET /v1/agent-tokens ----------

/// api/src/auth/keys.ts AgentTokenRecord, in the order TypeScript writes the row (api/src/db/core.ts agentTokens without
/// its workspace). Timestamps are as Postgres wrote them.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentToken {
    id: String,
    grant_id: String,
    permissions: Value,
    domains: Value,
    purpose: String,
    expires_at: String,
    revoked_at: Option<String>,
    created_at: String,
    last_used_at: Option<String>,
}

fn agent_tokens_page(items: Value, limit: i64) -> Result<String, Failure> {
    let (rows, more) = shown(items, limit)?;
    let data = rows
        .into_iter()
        .map(parsed::<AgentToken>)
        .collect::<Result<Vec<_>, _>>()?;
    let next = if more {
        data.last().map(|token| token.id.as_str())
    } else {
        None
    };
    page_json(&data, next).ok_or_else(Failure::internal)
}

pub(crate) async fn list_agent_tokens(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &AgentTokensQuery,
) -> Read {
    let cursor = query.cursor.as_deref();
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_AGENT_TOKENS,
        &[&query.limit, &cursor, &query.include_inactive],
        |key, row| {
            auth::require_key_admin(key)?;
            agent_tokens_page(column(row, "items")?, query.limit)
        },
    )
    .await
}

// ---------- GET /v1/api-keys/{id}/changes ----------

/// api/src/auth/audit.ts Row: one audit entry as the statement read it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredChange {
    uid: String,
    at_text: String,
    action: String,
    actor_type: String,
    actor_id: Option<String>,
    actor_label: Option<String>,
    via: String,
    target_type: Option<String>,
    target_id: Option<String>,
    summary: Option<Value>,
    reason: Option<String>,
    request_id: Option<String>,
    ip_network: Option<String>,
    user_agent: Option<String>,
    actor_email: Option<String>,
    subject_id: Option<String>,
    subject_email: Option<String>,
}

/// api/src/auth/audit.ts AuditEntry.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Change {
    id: String,
    at: String,
    action: String,
    actor: Actor,
    via: String,
    target: Option<Target>,
    subject: Option<Subject>,
    summary: Value,
    reason: Option<String>,
    request_id: Option<String>,
    network: Option<String>,
    client: Option<String>,
}

#[derive(Debug, Serialize)]
struct Actor {
    #[serde(rename = "type")]
    kind: String,
    id: Option<String>,
    label: Option<String>,
    email: Option<String>,
}

#[derive(Debug, Serialize)]
struct Target {
    #[serde(rename = "type")]
    kind: String,
    id: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Subject {
    user_id: String,
    email: Option<String>,
}

/// api/src/auth/audit.ts entries, for one row: the time in ISO 8601 UTC, and no target or subject for one without a type
/// or a user ID (an empty one included, as JavaScript reads it).
fn change(row: StoredChange, senders: bool) -> Result<Change, Failure> {
    Ok(Change {
        at: iso_req(&row.at_text)?,
        id: row.uid,
        action: row.action,
        actor: Actor {
            kind: row.actor_type,
            id: row.actor_id,
            label: row.actor_label,
            email: row.actor_email,
        },
        via: row.via,
        target: row
            .target_type
            .filter(|kind| !kind.is_empty())
            .map(|kind| Target {
                kind,
                id: row.target_id,
            }),
        subject: row
            .subject_id
            .filter(|user_id| !user_id.is_empty())
            .map(|user_id| Subject {
                user_id,
                email: row.subject_email,
            }),
        summary: audit_summary(row.summary, senders),
        reason: row.reason,
        request_id: row.request_id,
        network: row.ip_network,
        client: row.user_agent,
    })
}

/// The cursor is of the last entry shown, with its time as Postgres wrote it (audit.ts cursorOf), not the ISO time answered.
fn key_changes_page(items: Value, limit: i64, senders: bool) -> Result<String, Failure> {
    let (rows, more) = shown(items, limit)?;
    let rows = rows
        .into_iter()
        .map(parsed::<StoredChange>)
        .collect::<Result<Vec<_>, _>>()?;
    let next = if more {
        rows.last()
            .map(|last| encode_audit_cursor(&last.at_text, &last.uid))
    } else {
        None
    };
    let data = rows
        .into_iter()
        .map(|row| change(row, senders))
        .collect::<Result<Vec<_>, _>>()?;
    page_json(&data, next.as_deref()).ok_or_else(Failure::internal)
}

pub(crate) async fn list_api_key_changes(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    query: &ApiKeyChangesQuery,
) -> Read {
    let cursor_at = query.cursor.as_ref().map(|cursor| cursor.at.as_str());
    let cursor_uid = query.cursor.as_ref().map(|cursor| cursor.uid.as_str());
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_API_KEY_CHANGES,
        &[&id, &query.limit, &cursor_at, &cursor_uid],
        |key, row| {
            auth::require_key_admin(key)?;
            if !column::<bool>(row, "parent_found")? {
                return Err(not_found("API key"));
            }
            key_changes_page(column(row, "items")?, query.limit, settings.senders)
        },
    )
    .await
}

// ---------- GET /v1/webhooks/{id}/deliveries and /v1/webhooks/{id}/deliveries/{deliveryId} ----------

/// api/src/webhooks/deliveries.ts deliverySchema. Timestamps are as Postgres wrote them.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Delivery {
    id: String,
    webhook_id: String,
    event_id: String,
    payload: Event,
    synthetic: bool,
    status: String,
    attempt_count: i32,
    last_status_code: Option<i32>,
    last_error: Option<String>,
    created_at: String,
    updated_at: String,
}

/// api/src/ses/feedback.ts eventSchema: the stored payload's own keys and no others; `data` keeps every key it has.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    created_at: String,
    workspace_id: String,
    #[serde(deserialize_with = "nullable")]
    region: Option<String>,
    data: Value,
}

/// api/src/webhooks/deliveries.ts attemptSchema.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Attempt {
    id: String,
    delivery_id: String,
    status_code: Option<i32>,
    error: Option<String>,
    duration_ms: i32,
    created_at: String,
}

/// WebhookDeliveryDetail: the delivery, then its attempts.
#[derive(Debug, Serialize)]
struct DeliveryDetail {
    #[serde(flatten)]
    delivery: Delivery,
    attempts: Vec<Attempt>,
}

/// api/src/webhooks/deliveries.ts visibleDelivery: capabilities redacted in the event's data for a key that does not
/// manage, then crypto.ts outwardEvent (no content-screen verdict, and no senderId while senders are off), then the schema.
fn visible_delivery(
    mut delivery: Delivery,
    manages: bool,
    senders: bool,
) -> Result<Delivery, Failure> {
    if !DELIVERY_STATUSES.contains(&delivery.status.as_str())
        || !EVENT_TYPES.contains(&delivery.payload.kind.as_str())
    {
        return Err(Failure::internal());
    }
    let mut data = if manages {
        std::mem::take(&mut delivery.payload.data)
    } else {
        redact_data(&delivery.payload.data)
    };
    without_verdict(&mut data);
    if !senders {
        without_sender_id(&mut data);
    }
    if !valid_event_data(&data) {
        return Err(Failure::internal());
    }
    delivery.payload.data = data;
    Ok(delivery)
}

/// api/src/webhooks/deliveries.ts: what a page's cursor is bound to.
fn deliveries_binding(webhook_id: &str) -> String {
    format!("webhook-deliveries:{webhook_id}")
}

fn deliveries_page(
    items: Value,
    limit: i64,
    binding: &str,
    manages: bool,
    senders: bool,
) -> Result<String, Failure> {
    let (rows, more) = shown(items, limit)?;
    let data = rows
        .into_iter()
        .map(|row| visible_delivery(parsed(row)?, manages, senders))
        .collect::<Result<Vec<_>, _>>()?;
    let next = match data.last() {
        Some(last) if more => Some(
            encode_bound_cursor(&last.created_at, &last.id, binding)
                .ok_or_else(Failure::internal)?,
        ),
        _ => None,
    };
    page_json(&data, next.as_deref()).ok_or_else(Failure::internal)
}

fn delivery_detail(item: Value, manages: bool, senders: bool) -> Result<String, Failure> {
    let Value::Object(mut fields) = item else {
        return Err(Failure::internal());
    };
    let attempts = fields.remove("attempts").ok_or_else(Failure::internal)?;
    let detail = DeliveryDetail {
        delivery: visible_delivery(parsed(Value::Object(fields))?, manages, senders)?,
        attempts: parsed(attempts)?,
    };
    serde_json::to_string(&detail).map_err(|_| Failure::internal())
}

pub(crate) async fn list_webhook_deliveries(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    query: &BoundPageQuery,
) -> Read {
    let cursor_at = query.cursor.as_ref().map(|cursor| cursor.at.as_str());
    let cursor_id = query.cursor.as_ref().map(|cursor| cursor.id.as_str());
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_WEBHOOK_DELIVERIES,
        &[&id, &query.limit, &cursor_at, &cursor_id],
        |key, row| {
            configuration_reader(key, WEBHOOKS_AREA)?;
            if !column::<bool>(row, "parent_found")? {
                return Err(not_found("Webhook"));
            }
            // The route matcher hands over only a cursor bound to this webhook; one that is not gets readCursor's answer.
            let binding = deliveries_binding(id);
            if query
                .cursor
                .as_ref()
                .is_some_and(|cursor| cursor.binding != binding)
            {
                return Err(invalid_cursor(
                    "Use the returned cursor with the same filters.",
                ));
            }
            deliveries_page(
                column(row, "items")?,
                query.limit,
                &binding,
                key.manages(),
                settings.senders,
            )
        },
    )
    .await
}

pub(crate) async fn get_webhook_delivery(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    delivery_id: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_GET_WEBHOOK_DELIVERY,
        &[&id, &delivery_id],
        |key, row| {
            configuration_reader(key, WEBHOOKS_AREA)?;
            let Some(item) = column::<Option<Value>>(row, "item")? else {
                return Err(not_found("Delivery"));
            };
            delivery_detail(item, key.manages(), settings.senders)
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use axum::http::StatusCode;
    use serde_json::json;

    use super::*;
    use crate::auth::tests::key;
    use crate::reads::{AuditCursor, BoundCursor, decode_audit_cursor, decode_bound_cursor};

    const FULL_ACCESS_KEY: &str = "create one in the dashboard under API keys → Create key → Full access, or with a full-access key via POST /v1/api-keys";

    /// Every `$n` a statement names.
    fn placeholders(sql: &str) -> BTreeSet<usize> {
        let mut found = BTreeSet::new();
        let mut rest = sql;
        while let Some(at) = rest.find('$') {
            rest = &rest[at + 1..];
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(number) = digits.parse() {
                found.insert(number);
            }
        }
        found
    }

    /// What this module adds to the shared statement: the LATERAL payload.
    fn payload(statement: &Statement) -> &str {
        statement
            .sql
            .split_once("LEFT JOIN LATERAL (")
            .map(|(_, payload)| payload)
            .unwrap()
    }

    fn next_cursor(body: &str) -> Option<String> {
        let page: Value = serde_json::from_str(body).unwrap();
        page["nextCursor"].as_str().map(str::to_owned)
    }

    #[test]
    fn every_statement_is_registered_once_and_binds_each_parameter() {
        let names: Vec<_> = statements()
            .iter()
            .map(|statement| statement.name)
            .collect();
        assert_eq!(
            names,
            [
                "read_get_workspace_settings",
                "read_list_agent_tokens",
                "read_list_api_key_changes",
                "read_list_webhook_deliveries",
                "read_get_webhook_delivery",
            ]
        );
        for statement in statements() {
            let expected: BTreeSet<usize> = (1..=statement.params.len()).collect();
            assert_eq!(placeholders(statement.sql), expected, "{}", statement.name);
            let own: BTreeSet<usize> = (4..=statement.params.len()).collect();
            assert!(
                placeholders(payload(statement)).is_superset(&own),
                "{}",
                statement.name
            );
            assert_eq!(
                statement.params[..3],
                [Type::INT4, Type::TEXT, Type::TEXT],
                "{}",
                statement.name
            );
        }
        assert_eq!(READ_GET_WORKSPACE_SETTINGS.params[3..], [Type::BOOL]);
        assert_eq!(
            READ_LIST_AGENT_TOKENS.params[3..],
            [Type::INT8, Type::TEXT, Type::BOOL]
        );
        for paged in [&READ_LIST_API_KEY_CHANGES, &READ_LIST_WEBHOOK_DELIVERIES] {
            assert_eq!(
                paged.params[3..],
                [Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT]
            );
        }
        assert_eq!(
            READ_GET_WEBHOOK_DELIVERY.params[3..],
            [Type::TEXT, Type::TEXT]
        );
    }

    #[test]
    fn every_payload_is_gated_and_reads_no_secret_or_internal_column() {
        for statement in statements() {
            let payload = payload(statement);
            assert!(payload.contains(auth_ok!()), "{}", statement.name);
            assert!(
                payload.contains("jsonb_array_length(credential.domains) = 0"),
                "{}",
                statement.name
            );
            for never in [
                "touched",
                "encrypted_secret",
                "encrypted_headers",
                "hash",
                "generation",
                "'workspaceId'",
            ] {
                assert!(!payload.contains(never), "{} names {never}", statement.name);
            }
            // The credential's and the budget's own columns keep their names.
            for taken in [
                " AS key_id",
                " AS workspace_id",
                " AS permissions",
                " AS domains",
                " AS grant_id",
                " AS sender_id",
                " AS agent_setup",
                " AS expires_at",
                " AS revoked_at",
                " AS revoked_via",
                " AS ended",
                " AS max_requests",
                " AS used",
            ] {
                assert!(!payload.contains(taken), "{} names{taken}", statement.name);
            }
        }
        for reader in [
            &READ_GET_WORKSPACE_SETTINGS,
            &READ_LIST_WEBHOOK_DELIVERIES,
            &READ_GET_WEBHOOK_DELIVERY,
        ] {
            assert!(payload(reader).contains(
                "(credential.permissions ? 'manage' OR credential.permissions ? 'read')"
            ));
        }
        for admin in [&READ_LIST_AGENT_TOKENS, &READ_LIST_API_KEY_CHANGES] {
            let payload = payload(admin);
            assert!(payload.contains("credential.permissions ? 'manage' AND"));
            assert!(payload.contains("NOT credential.agent_setup"));
        }
        // Every table is read within the key's workspace.
        for (statement, scoped) in [
            (
                &READ_LIST_AGENT_TOKENS,
                "t.workspace_id = credential.workspace_id",
            ),
            (
                &READ_LIST_API_KEY_CHANGES,
                "mk.workspace_id = credential.workspace_id",
            ),
            (
                &READ_LIST_API_KEY_CHANGES,
                "ak.workspace_id = credential.workspace_id",
            ),
            (
                &READ_LIST_API_KEY_CHANGES,
                "e.workspace_id = credential.workspace_id",
            ),
            (
                &READ_LIST_WEBHOOK_DELIVERIES,
                "w.workspace_id = credential.workspace_id",
            ),
            (
                &READ_LIST_WEBHOOK_DELIVERIES,
                "d.workspace_id = credential.workspace_id",
            ),
            (
                &READ_GET_WEBHOOK_DELIVERY,
                "d.workspace_id = credential.workspace_id",
            ),
            (
                &READ_GET_WEBHOOK_DELIVERY,
                "da.workspace_id = credential.workspace_id",
            ),
        ] {
            assert!(payload(statement).contains(scoped), "{scoped}");
        }
    }

    #[test]
    fn pages_order_as_typescript_does() {
        let tokens = payload(&READ_LIST_AGENT_TOKENS);
        assert!(tokens.contains("t.id > $5::text"));
        assert!(tokens.contains("ORDER BY t.id ASC\n  LIMIT ($4::bigint + 1)"));
        assert!(
            tokens.contains(
                "($6::bool OR (t.revoked_at IS NULL AND t.expires_at > $3::timestamptz))"
            )
        );
        let changes = payload(&READ_LIST_API_KEY_CHANGES);
        assert!(changes.contains("(e.at, ('aud_' || e.id)) < ($6::timestamptz, $7::text)"));
        assert!(
            changes
                .contains("ORDER BY e.at DESC, ('aud_' || e.id) DESC\n    LIMIT ($5::bigint + 1)")
        );
        assert!(changes.contains("e.target_type IN ('api_key', 'inbox_key')"));
        assert!(changes.contains("NOT e.internal"));
        let deliveries = payload(&READ_LIST_WEBHOOK_DELIVERIES);
        assert!(deliveries.contains("(d.created_at, d.id) < ($6::timestamptz, $7::text)"));
        assert!(
            deliveries
                .contains("ORDER BY d.created_at DESC, d.id DESC\n    LIMIT ($5::bigint + 1)")
        );
        let delivery = payload(&READ_GET_WEBHOOK_DELIVERY);
        assert!(delivery.contains("d.webhook_id = $4::text AND d.id = $5::text"));
        assert!(delivery.contains("ORDER BY da.created_at ASC"));
    }

    #[test]
    fn configuration_reads_refuse_a_domain_key_before_a_key_that_cannot_read() {
        for (area, words) in [
            (SETTINGS_AREA, "Workspace settings need"),
            (WEBHOOKS_AREA, "Webhooks need"),
        ] {
            let refused =
                configuration_reader(&key(&["send"], &["example.com"]), area).unwrap_err();
            assert_eq!(refused.status, StatusCode::FORBIDDEN);
            assert_eq!(refused.code, "UNRESTRICTED_KEY_REQUIRED");
            assert_eq!(
                refused.message,
                format!(
                    "This key can only send from example.com. {words} a full-access key: {FULL_ACCESS_KEY}. Needs Configuration: read on the whole workspace."
                )
            );
            assert_eq!(
                refused.required.unwrap().header,
                r#"configuration=read; scope="workspace""#
            );
            // A domain key that reads is refused the same way: the area is the whole workspace's.
            let reader = configuration_reader(&key(&["read"], &["example.com"]), area).unwrap_err();
            assert_eq!(reader.code, "UNRESTRICTED_KEY_REQUIRED");

            let refused = configuration_reader(&key(&["send"], &[]), area).unwrap_err();
            assert_eq!(refused.status, StatusCode::FORBIDDEN);
            assert_eq!(refused.code, "PERMISSION_DENIED");
            assert_eq!(
                refused.message,
                format!(
                    "This key can only send. Add Read to it in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: {FULL_ACCESS_KEY}. Needs Configuration: read."
                )
            );
            assert_eq!(refused.required.unwrap().header, "configuration=read");

            for permissions in [&["read"][..], &["manage"], &["send", "read"]] {
                assert_eq!(configuration_reader(&key(permissions, &[]), area), Ok(()));
            }
        }
    }

    #[test]
    fn workspace_settings_default_the_name_and_keep_nulls() {
        assert_eq!(
            workspace_settings(None, None, false, None).as_deref(),
            Ok(r#"{"name":"Nightmail","postalAddress":null,"requiredNotices":false,"focus":null}"#)
        );
        let focus = vec![Some("newsletter".to_owned()), Some("agents".to_owned())];
        assert_eq!(
            workspace_settings(
                Some("Acme".into()),
                Some("Acme Inc.\n1 Main Street".into()),
                true,
                Some(focus),
            )
            .as_deref(),
            Ok(
                r#"{"name":"Acme","postalAddress":"Acme Inc.\n1 Main Street","requiredNotices":true,"focus":["newsletter","agents"]}"#
            )
        );
        // An empty name is a name, and a skipped focus is an empty list.
        assert_eq!(
            workspace_settings(Some(String::new()), None, false, Some(Vec::new())).as_deref(),
            Ok(r#"{"name":"","postalAddress":null,"requiredNotices":false,"focus":[]}"#)
        );
    }

    fn token(id: &str) -> Value {
        json!({
            "id": id,
            "grantId": "mcp_1",
            "permissions": ["read", "send"],
            "domains": ["acme.com"],
            "purpose": "Nightly report",
            "expiresAt": "2026-12-19 14:30:00+00",
            "revokedAt": null,
            "createdAt": "2026-12-18 14:30:00.123456+00",
            "lastUsedAt": "2026-12-18 15:00:00.5+00",
        })
    }

    const TOKEN_1: &str = r#"{"id":"agt_1","grantId":"mcp_1","permissions":["read","send"],"domains":["acme.com"],"purpose":"Nightly report","expiresAt":"2026-12-19 14:30:00+00","revokedAt":null,"createdAt":"2026-12-18 14:30:00.123456+00","lastUsedAt":"2026-12-18 15:00:00.5+00"}"#;

    #[test]
    fn agent_tokens_keep_postgres_times_and_page_by_id() {
        let both = json!([token("agt_1"), token("agt_2")]);
        assert_eq!(
            agent_tokens_page(both.clone(), 1),
            Ok(format!(r#"{{"data":[{TOKEN_1}],"nextCursor":"agt_1"}}"#))
        );
        let second = TOKEN_1.replace("agt_1", "agt_2");
        assert_eq!(
            agent_tokens_page(both, 2),
            Ok(format!(
                r#"{{"data":[{TOKEN_1},{second}],"nextCursor":null}}"#
            ))
        );
        assert_eq!(
            agent_tokens_page(json!([]), 25).as_deref(),
            Ok(r#"{"data":[],"nextCursor":null}"#)
        );
        // The row read to see whether more follow is never looked into.
        assert_eq!(
            agent_tokens_page(json!([token("agt_1"), "spare"]), 1),
            Ok(format!(r#"{{"data":[{TOKEN_1}],"nextCursor":"agt_1"}}"#))
        );
        // A workspace ID in a row would not be answered.
        let mut scoped = token("agt_1");
        scoped["workspaceId"] = json!("ws_0");
        assert_eq!(
            agent_tokens_page(json!([scoped]), 1),
            Ok(format!(r#"{{"data":[{TOKEN_1}],"nextCursor":null}}"#))
        );
        for broken in [
            json!({}),
            json!(null),
            json!([{ "id": "agt_1" }]),
            json!(["x"]),
        ] {
            assert_eq!(agent_tokens_page(broken, 25), Err(Failure::internal()));
        }
        assert_eq!(agent_tokens_page(json!([]), -1), Err(Failure::internal()));
    }

    fn stored_change(uid: &str, at: &str) -> Value {
        json!({
            "uid": uid,
            "atText": at,
            "action": "api_key.update",
            "actorType": "member",
            "actorId": "usr_1",
            "actorLabel": null,
            "via": "dashboard",
            "targetType": "api_key",
            "targetId": "key_1",
            "summary": { "after": { "name": "b", "senderId": "snd_2" }, "before": { "name": "a", "senderId": "snd_1" } },
            "reason": null,
            "requestId": "req_6f1c0d7e8a9b4c2d8e3f405162738495",
            "ipNetwork": "203.0.113.0/24",
            "userAgent": "Chrome 131 on macOS",
            "actorEmail": "owner@example.com",
            "subjectId": null,
            "subjectEmail": null,
        })
    }

    #[test]
    fn key_changes_answer_iso_times_and_page_by_the_stored_time() {
        let rows = json!([
            stored_change("aud_42", "2026-12-18 14:30:00.123456+00"),
            stored_change("aud_41", "2026-12-18 09:00:00-05"),
        ]);
        let body = key_changes_page(rows.clone(), 1, false).unwrap();
        let entry = r#"{"id":"aud_42","at":"2026-12-18T14:30:00.123Z","action":"api_key.update","actor":{"type":"member","id":"usr_1","label":null,"email":"owner@example.com"},"via":"dashboard","target":{"type":"api_key","id":"key_1"},"subject":null,"summary":{"after":{"name":"b"},"before":{"name":"a"}},"reason":null,"requestId":"req_6f1c0d7e8a9b4c2d8e3f405162738495","network":"203.0.113.0/24","client":"Chrome 131 on macOS"}"#;
        let cursor = next_cursor(&body).unwrap();
        assert_eq!(
            body,
            format!(r#"{{"data":[{entry}],"nextCursor":"{cursor}"}}"#)
        );
        assert_eq!(
            decode_audit_cursor(&cursor),
            Some(AuditCursor {
                at: "2026-12-18 14:30:00.123456+00".into(),
                uid: "aud_42".into(),
            })
        );

        // With senders on the stored summary is answered whole, and the last page has no cursor.
        let body = key_changes_page(rows, 2, true).unwrap();
        let page: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["nextCursor"], Value::Null);
        assert_eq!(page["data"][0]["summary"]["before"]["senderId"], "snd_1");
        assert_eq!(page["data"][1]["id"], "aud_41");
        assert_eq!(page["data"][1]["at"], "2026-12-18T14:00:00.000Z");
    }

    #[test]
    fn key_changes_name_a_subject_and_no_empty_target() {
        let mut row = stored_change("aud_7", "2026-12-18 14:30:00+00");
        row["actorType"] = json!("operator");
        row["actorEmail"] = json!(null);
        row["subjectId"] = json!("usr_2");
        row["subjectEmail"] = json!("member@example.com");
        row["targetType"] = json!(null);
        row["summary"] = json!(null);
        let entry = change(parsed(row.clone()).unwrap(), false).unwrap();
        assert_eq!(
            serde_json::to_string(&entry).unwrap(),
            r#"{"id":"aud_7","at":"2026-12-18T14:30:00.000Z","action":"api_key.update","actor":{"type":"operator","id":"usr_1","label":null,"email":null},"via":"dashboard","target":null,"subject":{"userId":"usr_2","email":"member@example.com"},"summary":{},"reason":null,"requestId":"req_6f1c0d7e8a9b4c2d8e3f405162738495","network":"203.0.113.0/24","client":"Chrome 131 on macOS"}"#
        );
        row["targetType"] = json!("");
        row["subjectId"] = json!("");
        let entry = change(parsed(row.clone()).unwrap(), true).unwrap();
        assert!(entry.target.is_none() && entry.subject.is_none());

        row["atText"] = json!("infinity");
        assert_eq!(
            key_changes_page(json!([row]), 50, true),
            Err(Failure::internal())
        );
        let mut nameless = stored_change("aud_8", "2026-12-18 14:30:00+00");
        nameless.as_object_mut().unwrap().remove("action");
        assert_eq!(
            key_changes_page(json!([nameless]), 50, true),
            Err(Failure::internal())
        );
    }

    fn capability() -> String {
        format!("u_{}", "0123456789abcdef".repeat(4))
    }

    fn stored_delivery(id: &str, created_at: &str) -> Value {
        json!({
            "id": id,
            "webhookId": "wh_1",
            "eventId": "evt_1",
            "payload": {
                "id": "evt_1",
                "type": "email.bounced",
                "createdAt": "2026-12-18T14:30:00.000Z",
                "workspaceId": "ws_0",
                "region": null,
                "data": {
                    "bounceType": "Permanent",
                    "emailId": "em_1",
                    "note": format!("unsubscribe {}", capability()),
                    "screen": { "model": "classifier", "threshold": 1 },
                    "senderId": "snd_1",
                },
                "generation": 4,
            },
            "synthetic": false,
            "status": "failed",
            "attemptCount": 3,
            "lastStatusCode": 500,
            "lastError": "HTTP 500",
            "createdAt": created_at,
            "updatedAt": "2026-12-18 14:31:00+00",
        })
    }

    fn delivery_json(data: &str) -> String {
        format!(
            r#"{{"id":"whd_1","webhookId":"wh_1","eventId":"evt_1","payload":{{"id":"evt_1","type":"email.bounced","createdAt":"2026-12-18T14:30:00.000Z","workspaceId":"ws_0","region":null,"data":{data}}},"synthetic":false,"status":"failed","attemptCount":3,"lastStatusCode":500,"lastError":"HTTP 500","createdAt":"2026-12-18 14:30:01.5+00","updatedAt":"2026-12-18 14:31:00+00"}}"#
        )
    }

    #[test]
    fn a_delivery_is_redacted_for_a_reader_and_never_carries_the_verdict() {
        let stored = || parsed::<Delivery>(stored_delivery("whd_1", "2026-12-18 14:30:01.5+00"));
        let shown = |manages, senders| {
            serde_json::to_string(&visible_delivery(stored().unwrap(), manages, senders).unwrap())
                .unwrap()
        };
        let token = capability();
        assert_eq!(
            shown(false, false),
            delivery_json(
                r#"{"bounceType":"Permanent","emailId":"em_1","note":"unsubscribe [redacted]"}"#
            )
        );
        assert_eq!(
            shown(false, true),
            delivery_json(
                r#"{"bounceType":"Permanent","emailId":"em_1","note":"unsubscribe [redacted]","senderId":"snd_1"}"#
            )
        );
        assert_eq!(
            shown(true, false),
            delivery_json(&format!(
                r#"{{"bounceType":"Permanent","emailId":"em_1","note":"unsubscribe {token}"}}"#
            ))
        );
        assert_eq!(
            shown(true, true),
            delivery_json(&format!(
                r#"{{"bounceType":"Permanent","emailId":"em_1","note":"unsubscribe {token}","senderId":"snd_1"}}"#
            ))
        );
    }

    #[test]
    fn a_stored_delivery_outside_the_schema_is_a_failure() {
        let visible = |row: Value| {
            parsed::<Delivery>(row)
                .and_then(|delivery| visible_delivery(delivery, true, true))
                .map(|_| ())
        };
        assert_eq!(
            visible(stored_delivery("whd_1", "2026-12-18 14:30:01.5+00")),
            Ok(())
        );
        for status in DELIVERY_STATUSES {
            let mut row = stored_delivery("whd_1", "2026-12-18 14:30:01.5+00");
            row["status"] = json!(status);
            assert_eq!(visible(row), Ok(()), "{status}");
        }
        for kind in EVENT_TYPES {
            let mut row = stored_delivery("whd_1", "2026-12-18 14:30:01.5+00");
            row["payload"]["type"] = json!(kind);
            assert_eq!(visible(row), Ok(()), "{kind}");
        }
        let broken: [fn(&mut Value); 9] = [
            |row| row["status"] = json!("queued"),
            |row| row["payload"]["type"] = json!("email.unknown"),
            |row| row["payload"]["data"] = json!(null),
            |row| row["payload"]["data"] = json!(["emailId"]),
            |row| row["payload"]["data"]["bounceType"] = json!(5),
            |row| row["payload"]["data"]["diagnosticCode"] = json!(null),
            |row| row["payload"] = json!(null),
            |row| row["attemptCount"] = json!("3"),
            |row| {
                row["payload"].as_object_mut().unwrap().remove("region");
            },
        ];
        for breaking in broken {
            let mut row = stored_delivery("whd_1", "2026-12-18 14:30:01.5+00");
            breaking(&mut row);
            assert_eq!(visible(row.clone()), Err(Failure::internal()), "{row}");
        }
        // A region is a string or null, and a payload's other keys are dropped.
        let mut row = stored_delivery("whd_1", "2026-12-18 14:30:01.5+00");
        row["payload"]["region"] = json!("us-east-2");
        let delivery = parsed::<Delivery>(row).unwrap();
        assert_eq!(delivery.payload.region.as_deref(), Some("us-east-2"));
        assert!(
            !serde_json::to_string(&delivery)
                .unwrap()
                .contains("generation")
        );
    }

    #[test]
    fn deliveries_page_by_creation_time_bound_to_the_webhook() {
        let binding = deliveries_binding("wh_1");
        assert_eq!(binding, "webhook-deliveries:wh_1");
        let rows = json!([
            stored_delivery("whd_1", "2026-12-18 14:30:01.5+00"),
            "the spare row is not looked into",
        ]);
        let body = deliveries_page(rows.clone(), 1, &binding, false, false).unwrap();
        let cursor = next_cursor(&body).unwrap();
        let delivery = delivery_json(
            r#"{"bounceType":"Permanent","emailId":"em_1","note":"unsubscribe [redacted]"}"#,
        );
        assert_eq!(
            body,
            format!(r#"{{"data":[{delivery}],"nextCursor":"{cursor}"}}"#)
        );
        assert_eq!(
            decode_bound_cursor(&cursor),
            Some(BoundCursor {
                at: "2026-12-18T14:30:01.5+00:00".into(),
                id: "whd_1".into(),
                binding,
            })
        );
        // Every row shown is read: a broken one fails the page.
        assert_eq!(
            deliveries_page(rows, 2, "webhook-deliveries:wh_1", false, false),
            Err(Failure::internal())
        );
        assert_eq!(
            deliveries_page(json!([]), 25, "webhook-deliveries:wh_1", true, true).as_deref(),
            Ok(r#"{"data":[],"nextCursor":null}"#)
        );
    }

    #[test]
    fn a_delivery_detail_lists_its_attempts_after_the_delivery() {
        let mut item = stored_delivery("whd_1", "2026-12-18 14:30:01.5+00");
        item["attempts"] = json!([
            { "id": "wha_1", "deliveryId": "whd_1", "statusCode": null, "error": "timeout", "durationMs": 10000, "createdAt": "2026-12-18 14:30:02+00", "workspaceId": "ws_0" },
            { "id": "wha_2", "deliveryId": "whd_1", "statusCode": 500, "error": null, "durationMs": 12, "createdAt": "2026-12-18 14:30:20.25+00" },
        ]);
        let delivery = delivery_json(
            r#"{"bounceType":"Permanent","emailId":"em_1","note":"unsubscribe [redacted]"}"#,
        );
        let prefix = delivery.strip_suffix('}').unwrap();
        assert_eq!(
            delivery_detail(item.clone(), false, false),
            Ok(format!(
                r#"{prefix},"attempts":[{{"id":"wha_1","deliveryId":"whd_1","statusCode":null,"error":"timeout","durationMs":10000,"createdAt":"2026-12-18 14:30:02+00"}},{{"id":"wha_2","deliveryId":"whd_1","statusCode":500,"error":null,"durationMs":12,"createdAt":"2026-12-18 14:30:20.25+00"}}]}}"#
            ))
        );
        let mut none = item.clone();
        none["attempts"] = json!([]);
        assert_eq!(
            delivery_detail(none, false, false),
            Ok(format!(r#"{prefix},"attempts":[]}}"#))
        );

        let mut unlisted = item.clone();
        unlisted.as_object_mut().unwrap().remove("attempts");
        let mut untimed = item.clone();
        untimed["attempts"][0]["durationMs"] = json!(null);
        let mut unknown = item;
        unknown["status"] = json!("sent");
        for broken in [unlisted, untimed, unknown, json!(null), json!([])] {
            assert_eq!(
                delivery_detail(broken, true, true),
                Err(Failure::internal())
            );
        }
    }
}
