//! R5a write handlers for sending webhooks, inbound webhooks and named endpoints (`w3`, 7 operations):
//! - `POST /v1/webhooks` (`createWebhook`, api/src/webhooks/deliveries.ts)
//! - `PATCH /v1/webhooks/{id}` (`updateWebhook`)
//! - `DELETE /v1/webhooks/{id}` (`deleteWebhook`)
//! - `POST /v1/webhooks/{id}/rotate-secret` (`rotateWebhookSecret`)
//! - `DELETE /v1/inbound/webhooks/{id}` (`deleteInboundWebhook`, api/src/webhooks/endpoints.ts; never `detach=true`)
//! - `POST /v1/inbound/webhooks/{id}/rotate-secret` (`rotateInboundWebhookSecret`)
//! - `DELETE /v1/endpoints/{name}` (`deleteEndpoint`)
//!
//! Each runs in one transaction with its `audit_events` row. A body outside the shape stated in PARITY.md (an unknown
//! key, a URL `new URL()` would rewrite, `regions` other than null, `paused: false` on an update) is TypeScript's to answer:
//! `prepare` returns nothing for it. None of these enqueues a job, wakes a queue or calls out.

use axum::http::StatusCode;
use serde_json::{Map, Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::{Json, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, WriteTx, column};
use crate::reads::audience_campaigns::Object;
use crate::reads::not_found;
use crate::reads::webhook_crypto::{hmac_sha256_b64, webhook_secret, webhook_url_hint};
use crate::reads::webhooks_endpoints::{RawWebhook, missing_endpoint, webhook_view};
use crate::reads::workspace_identity::receiving_policy;
use crate::respond::{CONFIGURATION_WRITE, CONFIGURATION_WRITE_WORKSPACE, Failure};
use crate::writes::{
    AuditMeta, AuthenticatedKey, ClaimOutcome, IdempotencyScope, WebhooksEndpointsTarget, WriteOk,
    begin_tx, canonical_json, canonical_webhook_url, claim_idempotency,
    complete_create_idempotency, create_middleware_hash, is_own_webhook_host, js_len, map_db_error,
    new_id, parse_webhook_headers, record_audit, unwrap_create_replay, webhook_self_url_refusal,
};

/// api/src/core/errors.ts RESTRICTED_AREAS, for `/v1/webhooks` and for `/v1/inbound/*`.
const WEBHOOKS_AREA: &str = "Webhooks need";
const MAILBOX_AREA: &str = "Received mail and inboxes need";

/// api/src/db/operations.ts eventTypes. createWebhook's default is the first seven.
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
const DEFAULT_EVENT_TYPES: usize = 7;

// ---------- statements: sending webhooks (operation_webhooks) ----------

/// Parameter: `$1` the workspace. One createWebhook at a time per workspace, so its cap holds.
static CREATE_LOCK: Statement = Statement::write(
    "write_w3_webhook_create_lock",
    &[Type::TEXT],
    "SELECT pg_advisory_xact_lock(140913, hashtext($1::text))",
);

/// Parameter: `$1` the workspace. A row when it already has ten webhooks.
static CREATE_LIMIT: Statement = Statement::write(
    "write_w3_webhook_create_limit",
    &[Type::TEXT],
    "SELECT 1 AS present FROM operation_webhooks WHERE workspace_id = $1 OFFSET 9 LIMIT 1",
);

/// Parameters: `$1` the new ID, `$2` the workspace, `$3` the URL, `$4` the description, `$5` the event types, `$6`
/// paused, `$7` the encrypted signing secret, `$8` the encrypted headers. The row as `RawWebhook` reads it: a webhook
/// an ordinary key creates is tied to no approval.
static CREATE_INSERT: Statement = Statement::write(
    "write_w3_webhook_create_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO operation_webhooks (id, workspace_id, url, description, event_types, regions, paused, encrypted_secret, encrypted_headers) \
     VALUES ($1, $2, $3, $4, $5::jsonb, NULL, $6, $7, $8) \
     RETURNING jsonb_build_object('id', id, 'url', url, 'description', description, 'eventTypes', event_types, \
       'regions', regions, 'paused', paused, 'encryptedHeaders', encrypted_headers, \
       'createdAt', created_at::text, 'updatedAt', updated_at::text, 'approval', NULL::jsonb) AS item",
);

/// Parameters: `$1` the workspace, `$2` the row's ID, `$3` the webhook, `$4` created or rotated, `$5` the key.
/// api/src/webhooks/deliveries.ts recordSecret, for an API key.
static SECRET_AUDIT: Statement = Statement::write(
    "write_w3_webhook_secret_audit",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO webhook_secret_audit (workspace_id, id, webhook_id, action, actor_key_id, credential, actor_email) \
     VALUES ($1, $2, $3, $4, $5, 'apiKey', NULL)",
);

/// Parameters: `$1` the workspace, `$2` the webhook. The row, locked until the transaction ends.
static WEBHOOK_LOCK: Statement = Statement::write(
    "write_w3_webhook_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT url, event_types, regions, paused, reconfirm FROM operation_webhooks \
     WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
);

/// Parameters: `$1` the workspace, `$2` the webhook, `$3` a new URL, `$4` a new description, `$5` new event types,
/// `$6` whether regions are cleared, `$7` paused, `$8` whether a held webhook is taken over, `$9` its new encrypted
/// secret, `$10` whether the headers are replaced, `$11` by what, `$12` now, `$13` receivingPolicy. The row as
/// `RawWebhook` reads it, with its approval tie (api/src/mcp/approval-ties.ts).
static WEBHOOK_UPDATE: Statement = Statement::write(
    "write_w3_webhook_update",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::BOOL,
        Type::BOOL,
        Type::BOOL,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE operation_webhooks AS x SET \
       url = coalesce($3::text, x.url), \
       description = coalesce($4::text, x.description), \
       event_types = coalesce($5::jsonb, x.event_types), \
       regions = CASE WHEN $6::bool THEN NULL ELSE x.regions END, \
       paused = coalesce($7::bool, x.paused), \
       reconfirm = CASE WHEN $8::bool THEN false ELSE x.reconfirm END, \
       encrypted_secret = coalesce($9::text, x.encrypted_secret), \
       encrypted_headers = CASE WHEN $10::bool THEN $11::text ELSE x.encrypted_headers END, \
       updated_at = $12::timestamptz \
     WHERE x.workspace_id = $1 AND x.id = $2 \
     RETURNING jsonb_build_object('id', x.id, 'url', x.url, 'description', x.description, 'eventTypes', x.event_types, \
       'regions', x.regions, 'paused', x.paused, 'encryptedHeaders', x.encrypted_headers, \
       'createdAt', x.created_at::text, 'updatedAt', x.updated_at::text, 'approval', \
       (SELECT jsonb_build_object('active', mail_key_grant_allows(o.workspace_id, o.resource, o.kind, $13::text::jsonb), \
          'endsAt', to_jsonb(min(nightmail_approval_ends(g))) #>> '{}', \
          'owners', jsonb_agg(jsonb_build_object('id', g.id, 'endsAt', nightmail_approval_ends(g), \
            'active', mail_management_grant(o.workspace_id, o.grant_id, $13::text::jsonb, false)) ORDER BY g.id)) \
        FROM mail_grant_objects o JOIN nightmail_resource_grants g ON g.grant_key = o.grant_id \
        WHERE o.workspace_id = x.workspace_id AND o.kind = 'webhook' AND o.resource = x.id \
        GROUP BY o.workspace_id, o.kind, o.resource LIMIT 1)) AS item",
);

/// Parameters: `$1` the workspace, `$2` the webhook. What its audit row says of it.
static WEBHOOK_DELETE: Statement = Statement::write(
    "write_w3_webhook_delete",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM operation_webhooks WHERE workspace_id = $1 AND id = $2 RETURNING url, event_types, paused",
);

/// Parameters: `$1` the workspace, `$2` the webhook, `$3` the new encrypted secret, `$4` now.
static WEBHOOK_ROTATE: Statement = Statement::write(
    "write_w3_webhook_rotate",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE operation_webhooks SET encrypted_secret = $3, updated_at = $4::timestamptz \
     WHERE workspace_id = $1 AND id = $2",
);

// ---------- statements: endpoints (mailbox_webhooks) ----------

/// Parameter: `$1` the workspace. api/src/mailbox/store.ts lockMailboxLane, for the address lane.
static ENDPOINT_LANE: Statement = Statement::write(
    "write_w3_endpoint_lane",
    &[Type::TEXT],
    "INSERT INTO mailbox_write_lanes (workspace_id, lane) VALUES ($1, 'address') \
     ON CONFLICT (workspace_id, lane) DO UPDATE SET lane = excluded.lane WHERE false",
);

/// Parameters: `$1` the workspace, `$2` the endpoint's ID.
static ENDPOINT_BY_ID: Statement = Statement::write(
    "write_w3_endpoint_by_id",
    &[Type::TEXT, Type::TEXT],
    "SELECT h.id, h.type FROM mailbox_webhooks h WHERE h.workspace_id = $1 AND h.id = $2 LIMIT 1",
);

/// Parameters: `$1` the workspace, `$2` the endpoint's name.
static ENDPOINT_BY_NAME: Statement = Statement::write(
    "write_w3_endpoint_by_name",
    &[Type::TEXT, Type::TEXT],
    "SELECT h.id, h.type FROM mailbox_webhooks h WHERE h.workspace_id = $1 AND h.key = $2 LIMIT 1",
);

/// The transaction's lock wait as it was, and one second from here on (endpoints.ts lockEndpoint).
static ENDPOINT_SHORT_WAIT: Statement = Statement::write(
    "write_w3_endpoint_short_wait",
    &[],
    "SELECT current_setting('lock_timeout') AS prior, set_config('lock_timeout', '1s', true) AS applied",
);

/// Parameters: `$1` the workspace, `$2` the endpoint's ID. The row, locked until the transaction ends.
static ENDPOINT_LOCK: Statement = Statement::write(
    "write_w3_endpoint_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT h.type, h.key, h.url, h.name, h.event_types, h.format FROM mailbox_webhooks h \
     WHERE h.workspace_id = $1 AND h.id = $2 FOR UPDATE",
);

/// Parameter: `$1` the lock wait to put back.
static ENDPOINT_RESTORE_WAIT: Statement = Statement::write(
    "write_w3_endpoint_restore_wait",
    &[Type::TEXT],
    "SELECT set_config('lock_timeout', $1, true) AS applied",
);

/// Parameters: `$1` the workspace, `$2` the endpoint's ID. Up to three routes that deliver to it
/// (api/src/mailbox/routing.ts detachDestination; endpoints.ts assertEndpointUnused asks only whether there is one).
static ENDPOINT_ROUTES: Statement = Statement::write(
    "write_w3_endpoint_routes",
    &[Type::TEXT, Type::TEXT],
    "SELECT r.match AS matched FROM mail_routes r \
     WHERE r.workspace_id = $1 AND r.destinations ? $2 ORDER BY r.match LIMIT 3",
);

/// Parameters: `$1` the workspace, `$2` `endpoint:<name>`. The attached rules that call it (assertEndpointUnused).
static ENDPOINT_CALLERS: Statement = Statement::write(
    "write_w3_endpoint_callers",
    &[Type::TEXT, Type::TEXT],
    "SELECT r.key AS caller FROM mail_ritual_configs c, jsonb_each(c.programs->'rituals') r \
     WHERE c.workspace_id = $1 AND r.value->'refs' ? $2 ORDER BY r.key",
);

/// Parameters: `$1` the workspace, `$2` the endpoint's ID.
static ENDPOINT_DELETE: Statement = Statement::write(
    "write_w3_endpoint_delete",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM mailbox_webhooks WHERE workspace_id = $1 AND id = $2",
);

/// Parameters: `$1` the workspace, `$2` the endpoint's ID, `$3` the new encrypted secret, `$4` now.
static ENDPOINT_ROTATE: Statement = Statement::write(
    "write_w3_endpoint_rotate",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE mailbox_webhooks SET encrypted_secret = $3, updated_at = $4::timestamptz \
     WHERE workspace_id = $1 AND id = $2",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &CREATE_LOCK,
        &CREATE_LIMIT,
        &CREATE_INSERT,
        &SECRET_AUDIT,
        &WEBHOOK_LOCK,
        &WEBHOOK_UPDATE,
        &WEBHOOK_DELETE,
        &WEBHOOK_ROTATE,
        &ENDPOINT_LANE,
        &ENDPOINT_BY_ID,
        &ENDPOINT_BY_NAME,
        &ENDPOINT_SHORT_WAIT,
        &ENDPOINT_LOCK,
        &ENDPOINT_RESTORE_WAIT,
        &ENDPOINT_ROUTES,
        &ENDPOINT_CALLERS,
        &ENDPOINT_DELETE,
        &ENDPOINT_ROTATE,
    ]
}

// ---------- commands ----------

/// What a createWebhook or updateWebhook body supplied (deliveries.ts webhookInput and webhookPatch), each field
/// already as TypeScript would store it.
#[derive(Debug, Default)]
pub(crate) struct WebhookFields {
    /// `new URL(url).toString()` and its host.
    url: Option<(String, String)>,
    description: Option<String>,
    event_types: Option<Vec<String>>,
    /// `regions: null` was sent; a list of regions is TypeScript's.
    regions_null: bool,
    paused: Option<bool>,
    headers: Option<Vec<(String, String)>>,
}

/// A valid createWebhook body with webhookInput's defaults applied.
#[derive(Debug)]
pub(crate) struct NewWebhook {
    url: String,
    host: String,
    description: String,
    event_types: Vec<String>,
    paused: bool,
    headers: Option<Vec<(String, String)>>,
    /// The Idempotency-Key and the body as parsed, which the create middleware hashes.
    idempotency: Option<(String, Value)>,
}

#[derive(Debug)]
pub(crate) enum Command {
    CreateWebhook(Box<NewWebhook>),
    UpdateWebhook(String, Box<WebhookFields>),
    DeleteWebhook(String),
    RotateWebhookSecret(String),
    DeleteInboundWebhook(String),
    RotateInboundWebhookSecret(String),
    DeleteEndpoint(String),
}

/// The fields of a webhook body, or nothing when any key or value is outside what is answered here. webhookInput is
/// not strict, but a body with a key it would drop is left to TypeScript all the same.
fn webhook_fields(body: &Map<String, Value>) -> Option<WebhookFields> {
    let mut fields = WebhookFields::default();
    for (name, value) in body {
        match name.as_str() {
            "url" => fields.url = Some(canonical_webhook_url(value.as_str()?)?),
            "description" => {
                let text = value.as_str()?;
                if js_len(text) > 500 || text.contains('\0') {
                    return None;
                }
                fields.description = Some(text.to_owned());
            }
            "eventTypes" => {
                let items = value.as_array()?;
                if !(1..=EVENT_TYPES.len()).contains(&items.len()) {
                    return None;
                }
                let mut types = Vec::with_capacity(items.len());
                for item in items {
                    let kind = item.as_str()?;
                    if !EVENT_TYPES.contains(&kind) {
                        return None;
                    }
                    types.push(kind.to_owned());
                }
                fields.event_types = Some(types);
            }
            "regions" => {
                if !value.is_null() {
                    return None;
                }
                fields.regions_null = true;
            }
            "paused" => fields.paused = Some(value.as_bool()?),
            "headers" => fields.headers = Some(parse_webhook_headers(value)?),
            _ => return None,
        }
    }
    Some(fields)
}

fn default_event_types() -> Vec<String> {
    EVENT_TYPES
        .iter()
        .take(DEFAULT_EVENT_TYPES)
        .map(|kind| (*kind).to_owned())
        .collect()
}

pub(crate) fn prepare(
    target: WebhooksEndpointsTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    _settings: &Owned,
) -> Option<Command> {
    parse(target, body, idempotency_key)
}

fn parse(
    target: WebhooksEndpointsTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
) -> Option<Command> {
    match target {
        WebhooksEndpointsTarget::CreateWebhook => {
            let value: Value = serde_json::from_slice(body).ok()?;
            let fields = webhook_fields(value.as_object()?)?;
            let (url, host) = fields.url?;
            let idempotency = match idempotency_key {
                Some(key) => {
                    // A body whose hash could differ from TypeScript's is TypeScript's to claim.
                    canonical_json(&value)?;
                    Some((key.to_owned(), value))
                }
                None => None,
            };
            Some(Command::CreateWebhook(Box::new(NewWebhook {
                url,
                host,
                description: fields.description.unwrap_or_default(),
                event_types: fields.event_types.unwrap_or_else(default_event_types),
                paused: fields.paused.unwrap_or(false),
                headers: fields.headers,
                idempotency,
            })))
        }
        WebhooksEndpointsTarget::UpdateWebhook(id) => {
            let value: Value = serde_json::from_slice(body).ok()?;
            let fields = webhook_fields(value.as_object()?)?;
            // Unpausing resumes parked deliveries and may enqueue operation.resumeDeliveries: TypeScript's.
            if fields.paused == Some(false) {
                return None;
            }
            Some(Command::UpdateWebhook(id, Box::new(fields)))
        }
        WebhooksEndpointsTarget::DeleteWebhook(id) => Some(Command::DeleteWebhook(id)),
        WebhooksEndpointsTarget::RotateWebhookSecret(id) => Some(Command::RotateWebhookSecret(id)),
        WebhooksEndpointsTarget::DeleteInboundWebhook(id) => {
            Some(Command::DeleteInboundWebhook(id))
        }
        WebhooksEndpointsTarget::RotateInboundWebhookSecret(id) => {
            Some(Command::RotateInboundWebhookSecret(id))
        }
        WebhooksEndpointsTarget::DeleteEndpoint(name) => Some(Command::DeleteEndpoint(name)),
    }
}

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    match cmd {
        Command::CreateWebhook(new) => create_webhook(db, settings, key, path, &new, audit).await,
        Command::UpdateWebhook(id, patch) => {
            update_webhook(db, settings, key, &id, &patch, audit).await
        }
        Command::DeleteWebhook(id) => delete_webhook(db, key, &id, audit).await,
        Command::RotateWebhookSecret(id) => {
            rotate_webhook_secret(db, settings, key, &id, audit).await
        }
        Command::DeleteInboundWebhook(id) => delete_inbound_webhook(db, key, &id, audit).await,
        Command::RotateInboundWebhookSecret(id) => {
            rotate_inbound_webhook_secret(db, settings, key, &id, audit).await
        }
        Command::DeleteEndpoint(name) => delete_endpoint(db, key, &name, audit).await,
    }
}

/// Ends a write: commits what `$ran` did and hands the connection back, or rolls it back (which also releases an
/// Idempotency-Key claimed inside it). A connection whose rollback did not finish is closed, not reused.
macro_rules! settled {
    ($conn:ident, $tx:ident, $ran:expr) => {
        match $ran {
            Ok(done) => {
                $tx.commit().await?;
                $conn.recycle();
                Ok(done)
            }
            Err(failure) => {
                if $tx.rollback().await {
                    $conn.recycle();
                }
                Err(failure)
            }
        }
    };
}

// ---------- shared pieces ----------

/// api/src/webhooks/crypto.ts webhookManager for an API key, behind app.ts's unrestrictedRoute guard: a key on no
/// sender domain, then one that manages.
fn webhook_manager(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_unrestricted(&key.row, WEBHOOKS_AREA, &CONFIGURATION_WRITE_WORKSPACE)?;
    auth::require_manage(&key.row, &CONFIGURATION_WRITE)
}

/// api/src/webhooks/endpoints.ts manageHook for an API key (mailbox/routes.ts mailboxAuth, then admin).
fn inbound_webhook_manager(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_mailbox_admin(
        &key.row,
        &key.id,
        MAILBOX_AREA,
        &CONFIGURATION_WRITE,
        &CONFIGURATION_WRITE_WORKSPACE,
    )
}

/// The `item` a webhook statement returned.
fn webhook_item(rows: &[Row]) -> Result<RawWebhook, Failure> {
    let row = rows.first().ok_or_else(Failure::internal)?;
    let item: Value = column(row, "item")?;
    serde_json::from_value(item).map_err(|_| Failure::internal())
}

fn header_names(headers: &[(String, String)]) -> Value {
    Value::Array(
        headers
            .iter()
            .map(|(name, _)| Value::String(name.clone()))
            .collect(),
    )
}

/// createWebhook's answer: the view, then its signing secret.
fn with_secret(view: &str, secret: &str) -> Result<String, Failure> {
    let open = view.strip_suffix('}').ok_or_else(Failure::internal)?;
    let secret = serde_json::to_string(secret).map_err(|_| Failure::internal())?;
    Ok(format!("{open},\"secret\":{secret}}}"))
}

/// `{"secret":…}` and, for an inbound-format webhook, its verification token.
fn secret_body(secret: &str, token: Option<&str>) -> Result<String, Failure> {
    let mut body = Object::open();
    body.member("secret", secret)
        .ok_or_else(Failure::internal)?;
    if let Some(token) = token {
        body.member("verificationToken", token)
            .ok_or_else(Failure::internal)?;
    }
    Ok(body.close())
}

fn conflict(code: &'static str, message: String) -> Failure {
    Failure::new(StatusCode::CONFLICT, code, message)
}

// ---------- POST /v1/webhooks ----------

async fn create_webhook(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    new: &NewWebhook,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    auth::require_unrestricted(&key.row, WEBHOOKS_AREA, &CONFIGURATION_WRITE_WORKSPACE)?;
    // routes.rs hands this over only with the encryption keys set (Target::supported_by).
    let keys = settings
        .webhook_keys
        .as_ref()
        .ok_or_else(Failure::internal)?;
    let workspace = key.row.workspace_id.as_str();
    // What the handler refuses before it writes: webhookManager, then crypto.ts webhookUrl's own-installation rule.
    let allowed = || -> Result<(), Failure> {
        auth::require_manage(&key.row, &CONFIGURATION_WRITE)?;
        if is_own_webhook_host(settings, &new.host) {
            return Err(webhook_self_url_refusal());
        }
        Ok(())
    };
    // With an Idempotency-Key the create middleware claims it (and replays) before the handler runs.
    if new.idempotency.is_none() {
        allowed()?;
    }
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        let scope = new
            .idempotency
            .as_ref()
            .map(|(idempotency_key, _)| IdempotencyScope {
                workspace_id: workspace,
                actor_key_id: &key.id,
                path,
                key: idempotency_key,
            });
        if let (Some(scope), Some((_, raw))) = (&scope, &new.idempotency) {
            let hash = create_middleware_hash(raw, &key.row).ok_or_else(Failure::internal)?;
            if let ClaimOutcome::Replayed(stored) = claim_idempotency(&mut tx, scope, &hash).await?
            {
                return unwrap_create_replay(stored, path, StatusCode::CREATED);
            }
            allowed()?;
        }
        tx.query(&CREATE_LOCK, &[&workspace])
            .await
            .map_err(map_db_error)?;
        let full = tx
            .query(&CREATE_LIMIT, &[&workspace])
            .await
            .map_err(map_db_error)?;
        if !full.is_empty() {
            return Err(conflict(
                "WEBHOOK_LIMIT_REACHED",
                "A workspace can have at most 10 operation webhook endpoints (including paused endpoints)."
                    .to_owned(),
            ));
        }
        let webhook_id = new_id("wh");
        let binding = format!("{workspace}:live:{webhook_id}");
        let secret = webhook_secret()?;
        let sealed_secret = keys.encrypt(&secret, &binding)?;
        let sealed_headers = match &new.headers {
            Some(headers) => keys.encrypt_headers(headers, &binding, &clock::now_iso())?,
            None => None,
        };
        let event_types = Json(&new.event_types);
        let rows = tx
            .query(
                &CREATE_INSERT,
                &[
                    &webhook_id,
                    &workspace,
                    &new.url,
                    &new.description,
                    &event_types,
                    &new.paused,
                    &sealed_secret,
                    &sealed_headers,
                ],
            )
            .await
            .map_err(map_db_error)?;
        let raw = webhook_item(&rows)?;
        let handed_out = new_id("wsa");
        tx.query(
            &SECRET_AUDIT,
            &[&workspace, &handed_out, &webhook_id, &"created", &key.id],
        )
        .await
        .map_err(map_db_error)?;
        // regions is null here, which the summary drops.
        let mut after = Map::new();
        after.insert(
            "url".to_owned(),
            Value::String(webhook_url_hint(&new.url)),
        );
        after.insert("eventTypes".to_owned(), json!(new.event_types));
        after.insert("paused".to_owned(), Value::Bool(new.paused));
        if let Some(headers) = &new.headers {
            after.insert("headerNames".to_owned(), header_names(headers));
        }
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "webhook.create",
            Some("webhook"),
            Some(webhook_id.as_str()),
            &json!({ "after": after }),
        )
        .await
        .map_err(map_db_error)?;
        let view = webhook_view(keys, workspace, true, raw)?;
        let body = with_secret(&view, &secret)?;
        if let Some(scope) = &scope {
            // The answer carries the secret, so the receipt withholds it: a replay is 409 IDEMPOTENT_SECRET_WITHHELD.
            complete_create_idempotency(&mut tx, scope, StatusCode::CREATED, &body).await?;
        }
        Ok(WriteOk::json(body))
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- PATCH /v1/webhooks/{id} ----------

/// A sending webhook's row as its writes read it under their lock.
struct LockedWebhook {
    url: String,
    event_types: Value,
    regions: Option<Value>,
    paused: bool,
    reconfirm: bool,
}

async fn lock_webhook(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
) -> Result<LockedWebhook, Failure> {
    let rows = tx
        .query(&WEBHOOK_LOCK, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("Webhook"));
    };
    Ok(LockedWebhook {
        url: column(row, "url")?,
        event_types: column(row, "event_types")?,
        regions: column(row, "regions")?,
        paused: column(row, "paused")?,
        reconfirm: column(row, "reconfirm")?,
    })
}

/// updateWebhook's audit summary: the body's fields in webhookPatch's order (as Zod returns them) and then headers,
/// with the earlier and new values of those that are not secret. A URL is its hint; header values never appear.
fn update_summary(patch: &WebhookFields, locked: &LockedWebhook) -> Value {
    let mut fields: Vec<&str> = Vec::new();
    let mut before = Map::new();
    let mut after = Map::new();
    if let Some((url, _)) = &patch.url {
        fields.push("url");
        before.insert(
            "url".to_owned(),
            Value::String(webhook_url_hint(&locked.url)),
        );
        after.insert("url".to_owned(), Value::String(webhook_url_hint(url)));
    }
    if patch.description.is_some() {
        fields.push("description");
    }
    if let Some(event_types) = &patch.event_types {
        fields.push("eventTypes");
        before.insert("eventTypes".to_owned(), locked.event_types.clone());
        after.insert("eventTypes".to_owned(), json!(event_types));
    }
    if patch.regions_null {
        // The new value is null, which the summary drops.
        fields.push("regions");
        if let Some(regions) = &locked.regions {
            before.insert("regions".to_owned(), regions.clone());
        }
    }
    if let Some(paused) = patch.paused {
        fields.push("paused");
        before.insert("paused".to_owned(), Value::Bool(locked.paused));
        after.insert("paused".to_owned(), Value::Bool(paused));
    }
    if let Some(headers) = &patch.headers {
        fields.push("headers");
        after.insert("headerNames".to_owned(), header_names(headers));
    }
    json!({ "before": before, "after": after, "fields": fields })
}

async fn update_webhook(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    patch: &WebhookFields,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    webhook_manager(key)?;
    // routes.rs hands this over only with the encryption keys and PUBLIC_URL set (Target::supported_by).
    let keys = settings
        .webhook_keys
        .as_ref()
        .ok_or_else(Failure::internal)?;
    let public_url = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let policy = receiving_policy(settings, public_url);
    let workspace = key.row.workspace_id.as_str();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        // The handler looks the webhook up (404) before it judges the URL.
        let locked = lock_webhook(&mut tx, workspace, id).await?;
        let url = patch.url.as_ref().map(|(url, _)| url.as_str());
        if let Some((_, host)) = &patch.url
            && is_own_webhook_host(settings, host)
        {
            return Err(webhook_self_url_refusal());
        }
        let binding = format!("{workspace}:live:{id}");
        let now = clock::now_iso();
        // Sending the URL of a held webhook takes it over: the mark goes, and so does the secret its approval knew.
        let takeover = locked.reconfirm && url.is_some();
        let sealed_secret = if takeover {
            Some(keys.encrypt(&webhook_secret()?, &binding)?)
        } else {
            None
        };
        // Headers that were sent replace the list; a URL that moved drops the ones the earlier URL was given.
        let (set_headers, sealed_headers) = match (&patch.headers, url) {
            (Some(headers), _) => (true, keys.encrypt_headers(headers, &binding, &now)?),
            (None, Some(url)) if url != locked.url => (true, None),
            _ => (false, None),
        };
        let description = patch.description.as_deref();
        let event_types = patch.event_types.as_ref().map(Json);
        let rows = tx
            .query(
                &WEBHOOK_UPDATE,
                &[
                    &workspace,
                    &id,
                    &url,
                    &description,
                    &event_types,
                    &patch.regions_null,
                    &patch.paused,
                    &takeover,
                    &sealed_secret,
                    &set_headers,
                    &sealed_headers,
                    &now,
                    &policy,
                ],
            )
            .await
            .map_err(map_db_error)?;
        let raw = webhook_item(&rows)?;
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "webhook.update",
            Some("webhook"),
            Some(id),
            &update_summary(patch, &locked),
        )
        .await
        .map_err(map_db_error)?;
        Ok(WriteOk::json(webhook_view(keys, workspace, true, raw)?))
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- DELETE /v1/webhooks/{id} ----------

async fn delete_webhook(
    db: &Database,
    key: &AuthenticatedKey,
    id: &str,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    webhook_manager(key)?;
    let workspace = key.row.workspace_id.as_str();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        let rows = tx
            .query(&WEBHOOK_DELETE, &[&workspace, &id])
            .await
            .map_err(map_db_error)?;
        let Some(row) = rows.first() else {
            return Err(not_found("Webhook"));
        };
        let url: String = column(row, "url")?;
        let event_types: Value = column(row, "event_types")?;
        let paused: bool = column(row, "paused")?;
        let summary = json!({
            "before": { "url": webhook_url_hint(&url), "eventTypes": event_types, "paused": paused }
        });
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "webhook.delete",
            Some("webhook"),
            Some(id),
            &summary,
        )
        .await
        .map_err(map_db_error)?;
        Ok(WriteOk::json(r#"{"deleted":true}"#.to_owned()))
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- POST /v1/webhooks/{id}/rotate-secret ----------

async fn rotate_webhook_secret(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    webhook_manager(key)?;
    let keys = settings
        .webhook_keys
        .as_ref()
        .ok_or_else(Failure::internal)?;
    let workspace = key.row.workspace_id.as_str();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        let locked = lock_webhook(&mut tx, workspace, id).await?;
        let secret = webhook_secret()?;
        let sealed = keys.encrypt(&secret, &format!("{workspace}:live:{id}"))?;
        let now = clock::now_iso();
        tx.query(&WEBHOOK_ROTATE, &[&workspace, &id, &sealed, &now])
            .await
            .map_err(map_db_error)?;
        let handed_out = new_id("wsa");
        tx.query(
            &SECRET_AUDIT,
            &[&workspace, &handed_out, &id, &"rotated", &key.id],
        )
        .await
        .map_err(map_db_error)?;
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "webhook.secret_rotate",
            Some("webhook"),
            Some(id),
            &json!({ "url": webhook_url_hint(&locked.url) }),
        )
        .await
        .map_err(map_db_error)?;
        Ok(WriteOk::json(secret_body(&secret, None)?))
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- endpoints: the lock every write takes ----------

/// How a write names the endpoint it changes: an inbound webhook by ID, a named endpoint by name.
enum Wanted<'a> {
    Id(&'a str),
    Name(&'a str),
}

/// An endpoint's row (api/src/db/mailbox.ts endpoints) as its writes read it under their lock.
struct Endpoint {
    id: String,
    kind: String,
    key: Option<String>,
    url: Option<String>,
    name: Option<String>,
    event_types: Value,
    format: String,
}

/// api/src/webhooks/endpoints.ts lockEndpoint for a key no approval stands behind: the address lane, then the row,
/// waiting at most a second for it (409 ENDPOINT_BUSY past that) before the transaction's own lock wait applies again.
/// Nothing when the workspace has no such endpoint.
async fn lock_endpoint(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    wanted: Wanted<'_>,
) -> Result<Option<Endpoint>, Failure> {
    tx.query(&ENDPOINT_LANE, &[&workspace])
        .await
        .map_err(map_db_error)?;
    let found = match wanted {
        Wanted::Id(id) => tx.query(&ENDPOINT_BY_ID, &[&workspace, &id]).await,
        Wanted::Name(name) => tx.query(&ENDPOINT_BY_NAME, &[&workspace, &name]).await,
    }
    .map_err(map_db_error)?;
    let Some(found) = found.first() else {
        return Ok(None);
    };
    let id: String = column(found, "id")?;
    let kind: String = column(found, "type")?;
    let waited = tx
        .query(&ENDPOINT_SHORT_WAIT, &[])
        .await
        .map_err(map_db_error)?;
    let prior: String = column(waited.first().ok_or_else(Failure::internal)?, "prior")?;
    let locked = match tx.query(&ENDPOINT_LOCK, &[&workspace, &id]).await {
        Ok(rows) => rows,
        Err(error) if error.is_lock_timeout() => {
            let what = if kind == "forward" {
                "This forward"
            } else {
                "This endpoint"
            };
            let mut busy = conflict(
                "ENDPOINT_BUSY",
                format!(
                    "{what} is busy: a message to it is being sent or it is being changed. Try again in a moment."
                ),
            );
            // Retryable, with no Retry-After (app.ts onError adds one only to database failures).
            busy.retryable = true;
            return Err(busy);
        }
        Err(error) => return Err(map_db_error(error)),
    };
    tx.query(&ENDPOINT_RESTORE_WAIT, &[&prior])
        .await
        .map_err(map_db_error)?;
    let Some(row) = locked.first() else {
        return Ok(None);
    };
    Ok(Some(Endpoint {
        id,
        kind: column(row, "type")?,
        key: column(row, "key")?,
        url: column(row, "url")?,
        name: column(row, "name")?,
        event_types: column(row, "event_types")?,
        format: column(row, "format")?,
    }))
}

/// endpoints.ts lockWebhook: the endpoint of that ID, locked, when it is a webhook.
async fn lock_inbound_webhook(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
) -> Result<Endpoint, Failure> {
    match lock_endpoint(tx, workspace, Wanted::Id(id)).await? {
        Some(endpoint) if endpoint.kind == "webhook" => Ok(endpoint),
        _ => Err(not_found("Webhook")),
    }
}

/// The routes that deliver to the endpoint, three at most.
async fn routes_to(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    endpoint_id: &str,
) -> Result<Vec<String>, Failure> {
    let rows = tx
        .query(&ENDPOINT_ROUTES, &[&workspace, &endpoint_id])
        .await
        .map_err(map_db_error)?;
    rows.iter().map(|row| column(row, "matched")).collect()
}

/// endpoints.ts assertEndpointUnused for a delete, its first half: no attached rule may call `endpoints.<name>`.
async fn assert_no_callers(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    name: &str,
) -> Result<(), Failure> {
    let reference = format!("endpoint:{name}");
    let rows = tx
        .query(&ENDPOINT_CALLERS, &[&workspace, &reference])
        .await
        .map_err(map_db_error)?;
    let callers = rows
        .iter()
        .map(|row| column::<String>(row, "caller"))
        .collect::<Result<Vec<_>, _>>()?;
    if callers.is_empty() {
        return Ok(());
    }
    let (them, verb) = if callers.len() == 1 {
        ("rule", "calls")
    } else {
        ("rules", "call")
    };
    Err(conflict(
        "ENDPOINT_IN_USE",
        format!(
            "Attached {them} {} {verb} endpoints.{name}. Remove the call or detach the {them}, then delete.",
            callers.join(", ")
        ),
    ))
}

// ---------- DELETE /v1/inbound/webhooks/{id} ----------

async fn delete_inbound_webhook(
    db: &Database,
    key: &AuthenticatedKey,
    id: &str,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    inbound_webhook_manager(key)?;
    let workspace = key.row.workspace_id.as_str();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        let endpoint = lock_inbound_webhook(&mut tx, workspace, id).await?;
        // api/src/mailbox/routing.ts detachDestination without ?detach=true (routes.rs passes detach=true on): a
        // webhook a route delivers to is not deleted. With none, assertEndpointUnused's own route check finds none.
        let using = routes_to(&mut tx, workspace, &endpoint.id).await?;
        if !using.is_empty() {
            return Err(conflict(
                "REFERENCED",
                format!(
                    "Routes for {}{} deliver to {}. Delete with ?detach=true to remove it from those routes too, or change the routes first.",
                    using.join(", "),
                    if using.len() == 3 { " and more" } else { "" },
                    endpoint.id
                ),
            ));
        }
        if let Some(name) = endpoint.key.as_deref() {
            assert_no_callers(&mut tx, workspace, name).await?;
        }
        tx.query(&ENDPOINT_DELETE, &[&workspace, &endpoint.id])
            .await
            .map_err(map_db_error)?;
        // A webhook always has its URL.
        let url = endpoint.url.as_deref().ok_or_else(Failure::internal)?;
        let mut before = Map::new();
        before.insert("url".to_owned(), Value::String(webhook_url_hint(url)));
        if let Some(routing_key) = endpoint.key {
            before.insert("key".to_owned(), Value::String(routing_key));
        }
        if let Some(name) = endpoint.name {
            before.insert("name".to_owned(), Value::String(name));
        }
        before.insert("eventTypes".to_owned(), endpoint.event_types);
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "inbound_webhook.delete",
            Some("inbound_webhook"),
            Some(endpoint.id.as_str()),
            &json!({ "before": before }),
        )
        .await
        .map_err(map_db_error)?;
        Ok(WriteOk::json(r#"{"ok":true}"#.to_owned()))
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- POST /v1/inbound/webhooks/{id}/rotate-secret ----------

async fn rotate_inbound_webhook_secret(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    inbound_webhook_manager(key)?;
    let keys = settings
        .webhook_keys
        .as_ref()
        .ok_or_else(Failure::internal)?;
    let workspace = key.row.workspace_id.as_str();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        let endpoint = lock_inbound_webhook(&mut tx, workspace, id).await?;
        let secret = webhook_secret()?;
        // api/src/mailbox/events.ts webhookSecretBinding.
        let binding = format!("{workspace}:live:mailbox:{}", endpoint.id);
        let sealed = keys.encrypt(&secret, &binding)?;
        let now = clock::now_iso();
        tx.query(&ENDPOINT_ROTATE, &[&workspace, &endpoint.id, &sealed, &now])
            .await
            .map_err(map_db_error)?;
        let url = endpoint.url.as_deref().ok_or_else(Failure::internal)?;
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "inbound_webhook.secret_rotate",
            Some("inbound_webhook"),
            Some(endpoint.id.as_str()),
            &json!({ "url": webhook_url_hint(url) }),
        )
        .await
        .map_err(map_db_error)?;
        // api/src/mailbox/inbound/webhook.ts verificationToken: the inbound format's static token changes with the secret.
        let token = if endpoint.format == "inbound" {
            Some(hmac_sha256_b64(&secret, "inbound-verification-token")?)
        } else {
            None
        };
        Ok(WriteOk::json(secret_body(&secret, token.as_deref())?))
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- DELETE /v1/endpoints/{name} ----------

async fn delete_endpoint(
    db: &Database,
    key: &AuthenticatedKey,
    name: &str,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    auth::require_receiving_admin_write(&key.row)?;
    let workspace = key.row.workspace_id.as_str();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        let Some(endpoint) = lock_endpoint(&mut tx, workspace, Wanted::Name(name)).await? else {
            return Err(missing_endpoint(name));
        };
        // endpoints.ts assertEndpointUnused: the rules that call it, then the routes that deliver to it.
        if let Some(called) = endpoint.key.as_deref() {
            assert_no_callers(&mut tx, workspace, called).await?;
        }
        if !routes_to(&mut tx, workspace, &endpoint.id).await?.is_empty() {
            let named = endpoint.key.as_deref().unwrap_or(&endpoint.id);
            return Err(conflict(
                "ENDPOINT_IN_USE",
                format!(
                    "A route delivers to {named}. Remove it from routes first with updateRoute (for a webhook, deleteInboundWebhook with detach=true does both)."
                ),
            ));
        }
        tx.query(&ENDPOINT_DELETE, &[&workspace, &endpoint.id])
            .await
            .map_err(map_db_error)?;
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "endpoint.delete",
            Some("endpoint"),
            Some(endpoint.id.as_str()),
            &json!({ "before": { "name": name, "type": endpoint.kind } }),
        )
        .await
        .map_err(map_db_error)?;
        let mut body = Object::open();
        body.member("name", name).ok_or_else(Failure::internal)?;
        body.raw("deleted", "true");
        Ok(WriteOk::json(body.close()))
    }
    .await;
    settled!(conn, tx, ran)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create(body: &str, idempotency_key: Option<&str>) -> Option<NewWebhook> {
        match parse(
            WebhooksEndpointsTarget::CreateWebhook,
            body.as_bytes(),
            idempotency_key,
        ) {
            Some(Command::CreateWebhook(new)) => Some(*new),
            _ => None,
        }
    }

    fn update(body: &str) -> Option<WebhookFields> {
        match parse(
            WebhooksEndpointsTarget::UpdateWebhook("wh_1".to_owned()),
            body.as_bytes(),
            None,
        ) {
            Some(Command::UpdateWebhook(_, patch)) => Some(*patch),
            _ => None,
        }
    }

    #[test]
    fn create_webhook_applies_the_schema_defaults() {
        let new = create(r#"{"url":"https://hooks.example.com"}"#, None);
        assert!(new.is_some());
        let Some(new) = new else { return };
        assert_eq!(new.url, "https://hooks.example.com/");
        assert_eq!(new.host, "hooks.example.com");
        assert_eq!(new.description, "");
        assert_eq!(new.event_types, EVENT_TYPES[..7]);
        assert!(!new.paused);
        assert!(new.headers.is_none());
        assert!(new.idempotency.is_none());

        let full = create(
            r#"{"url":"https://hooks.example.com/cb","description":"d","eventTypes":["email.opened","email.opened"],
              "regions":null,"paused":true,"headers":[{"name":"Authorization","value":"Bearer x"}]}"#,
            Some("key-1"),
        );
        assert!(full.is_some());
        let Some(full) = full else { return };
        assert_eq!(full.event_types, ["email.opened", "email.opened"]);
        assert!(full.paused);
        assert_eq!(
            full.headers,
            Some(vec![("Authorization".to_owned(), "Bearer x".to_owned())])
        );
        assert_eq!(
            full.idempotency.as_ref().map(|(key, _)| key.as_str()),
            Some("key-1")
        );
    }

    #[test]
    fn create_webhook_leaves_other_bodies_to_typescript() {
        for body in [
            r#"[]"#,
            r#"{}"#,
            r#"{"url":"https://HOOKS.example.com/cb"}"#,
            r#"{"url":"http://hooks.example.com/cb"}"#,
            r#"{"url":"https://hooks.example.com/cb","extra":1}"#,
            r#"{"url":"https://hooks.example.com/cb","regions":["us-east-1"]}"#,
            r#"{"url":"https://hooks.example.com/cb","eventTypes":[]}"#,
            r#"{"url":"https://hooks.example.com/cb","eventTypes":["email.unknown"]}"#,
            r#"{"url":"https://hooks.example.com/cb","description":null}"#,
            r#"{"url":"https://hooks.example.com/cb","description":"a\u0000b"}"#,
            r#"{"url":"https://hooks.example.com/cb","paused":"no"}"#,
            r#"{"url":"https://hooks.example.com/cb","headers":[{"name":"Cookie","value":"x"}]}"#,
            r#"{"url":"https://hooks.example.com/cb""#,
        ] {
            assert!(create(body, None).is_none(), "{body}");
        }
        let long = format!(
            r#"{{"url":"https://hooks.example.com/cb","description":"{}"}}"#,
            "a".repeat(501)
        );
        assert!(create(&long, None).is_none());
        let twelve = format!(
            r#"{{"url":"https://hooks.example.com/cb","eventTypes":[{}]}}"#,
            [r#""email.sent""#; 12].join(",")
        );
        assert!(create(&twelve, None).is_none());
    }

    #[test]
    fn update_webhook_takes_a_partial_body_but_never_an_unpause() {
        let empty = update("{}");
        assert!(empty.is_some());
        let Some(empty) = empty else { return };
        assert!(empty.url.is_none() && empty.paused.is_none() && !empty.regions_null);

        let patch = update(
            r#"{"paused":true,"headers":[],"regions":null,"eventTypes":["email.sent"],"description":"x","url":"https://hooks.example.com/cb"}"#,
        );
        assert!(patch.is_some());
        let Some(patch) = patch else { return };
        assert_eq!(patch.paused, Some(true));
        assert_eq!(patch.headers, Some(Vec::new()));
        assert!(patch.regions_null);

        // Zod returns the body in its schema's order, whatever order it was sent in.
        let locked = LockedWebhook {
            url: "https://old.example.com/hook".to_owned(),
            event_types: json!(["email.clicked"]),
            regions: Some(json!(["us-east-1"])),
            paused: false,
            reconfirm: false,
        };
        let summary = update_summary(&patch, &locked);
        assert_eq!(
            summary["fields"],
            json!([
                "url",
                "description",
                "eventTypes",
                "regions",
                "paused",
                "headers"
            ])
        );
        assert_eq!(
            summary["before"],
            json!({ "url": "••••hook", "eventTypes": ["email.clicked"], "regions": ["us-east-1"], "paused": false })
        );
        assert_eq!(
            summary["after"],
            json!({ "url": "••••m/cb", "eventTypes": ["email.sent"], "paused": true, "headerNames": [] })
        );
        assert_eq!(
            update_summary(&empty, &locked),
            json!({ "before": {}, "after": {}, "fields": [] })
        );

        for body in [
            r#"{"paused":false}"#,
            r#"{"url":null}"#,
            r#"{"regions":[]}"#,
            r#"{"headers":null}"#,
            r#"{"name":"x"}"#,
        ] {
            assert!(update(body).is_none(), "{body}");
        }
    }

    #[test]
    fn bodiless_routes_carry_their_path_parameter() {
        assert!(matches!(
            parse(WebhooksEndpointsTarget::DeleteWebhook("wh_1".to_owned()), b"", None),
            Some(Command::DeleteWebhook(id)) if id == "wh_1"
        ));
        assert!(matches!(
            parse(WebhooksEndpointsTarget::DeleteEndpoint("my-hook".to_owned()), b"", None),
            Some(Command::DeleteEndpoint(name)) if name == "my-hook"
        ));
    }

    #[test]
    fn answers_are_written_as_typescript_writes_them() {
        assert_eq!(
            with_secret(r#"{"id":"wh_1","approval":null}"#, "whsec_a/b+c=").ok(),
            Some(r#"{"id":"wh_1","approval":null,"secret":"whsec_a/b+c="}"#.to_owned())
        );
        assert_eq!(
            secret_body("whsec_x", None).ok().as_deref(),
            Some(r#"{"secret":"whsec_x"}"#)
        );
        assert_eq!(
            secret_body("whsec_x", Some("tok")).ok().as_deref(),
            Some(r#"{"secret":"whsec_x","verificationToken":"tok"}"#)
        );
    }

    #[test]
    fn statement_names_are_this_modules_own() {
        let all = statements();
        assert_eq!(all.len(), 18);
        assert!(
            all.iter()
                .all(|statement| statement.name.starts_with("write_w3_"))
        );
    }
}
