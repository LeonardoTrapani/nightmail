//! R2 single-round-trip read handlers for Workspace, Identity, Keys & Regions:
//! - `GET /v1/activity` (`listActivity`, api/src/auth/audit.ts)
//! - `GET /v1/workspaces/current/invitations` (`listWorkspaceInvitations`, api/src/auth/workspaces.ts)
//! - `GET /v1/workspaces/current/members` (`listWorkspaceMembers`, api/src/auth/workspaces.ts)
//! - `GET /v1/api-keys` (`listApiKeys`, api/src/auth/keys.ts with mcp/approval-ties.ts approvalTies and audit.ts lastChanges)
//! - `GET /v1/app-passwords` (`listAppPasswords`, api/src/mailbox/inboxes/passwords.ts; without `inboxId`)
//! - `GET /v1/regions` (`listRegions`, api/src/ses/regions.ts and region-state.ts regionCatalog)
//! - `GET /v1/me` (`getCurrentIdentity`, api/src/auth/dashboard-session.ts and ses/byo/connections.ts)
//!
//! Every statement gates its data tables on the same checks the handler makes afterwards, so a key that is refused reads
//! nothing, and none of them selects a key's or a password's hash, or a connection's role or external ID.

use axum::http::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio_postgres::types::Type;

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::reads::{ApiKeysQuery, iso_any_opt, iso_opt, iso_req, not_found, page_json, run};
use crate::respond::{CONFIGURATION_READ, CONFIGURATION_READ_WORKSPACE, Failure};

/// api/src/core/access.ts keyAdminRefusal for an API key: full access on every domain, and not an agent's setup key.
macro_rules! key_admin_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND credential.permissions ? 'manage' AND jsonb_array_length(credential.domains) = 0 AND NOT credential.agent_setup"
        )
    };
}

/// api/src/mailbox/inboxes/passwords.ts listAppPasswords, behind app.ts's unrestrictedRoute guard: a working key on no
/// sender domain that manages (core/access.ts actorMailAccess admin).
macro_rules! app_password_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage'"
        )
    };
}

/// api/src/ses/regions.ts access for a read, behind app.ts's unrestrictedRoute guard: a working key on no sender domain
/// that reads.
macro_rules! configuration_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND jsonb_array_length(credential.domains) = 0 AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')"
        )
    };
}

// Each statement's parameter types are a constant of their own, as db.rs has SEND_KEY_PARAMS: a constant's borrow lasts.
const AUTH_ONLY_PARAMS: &[Type] = auth_params!();
const API_KEYS_PARAMS: &[Type] = auth_params!(Type::INT8, Type::TEXT, Type::BOOL, Type::TEXT);
const APP_PASSWORDS_PARAMS: &[Type] = auth_params!();
const REGIONS_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::TEXT);
const IDENTITY_PARAMS: &[Type] = auth_params!(Type::BOOL, Type::TEXT);

/// The key, its minute budget and its last use, and nothing else: Activity, members and invitations are never an API
/// key's to read (core/access.ts memberAdminRefusal), so no table of theirs is named.
pub(crate) static READ_AUTH_ONLY: Statement = read_statement!(
    "read_auth_only",
    AUTH_ONLY_PARAMS,
    "SELECT true AS ok WHERE false"
);

/// Parameters: `$4` limit, `$5` the last ID of the page before, `$6` whether revoked and expired keys are left out,
/// `$7` api/src/mailbox/ingest/input.ts receivingPolicy. One cursor over workspace keys and keys limited to addresses or
/// an inbox, as TypeScript's UNION ALL; then, for the keys shown only, approvalTies (the tie of the key's own kind) and
/// lastChanges (its newest customer-visible audit entry).
static READ_LIST_API_KEYS: Statement = read_statement!(
    "read_list_api_keys",
    API_KEYS_PARAMS,
    r#"WITH listed AS MATERIALIZED (
  SELECT u.* FROM (
    SELECT ak.id, ak.name, ak.prefix, ak.permissions, ak.domains, ak.created_at::text, ak.last_used_at::text, ak.revoked_at::text, ak.expires_at::text,
      NULL::jsonb AS address_ids, NULL::text AS inbox_id, '[]'::jsonb AS mail, '[]'::jsonb AS created_inbox_ids, false AS limited,
      CASE WHEN ak.agent_setup_id IS NULL THEN NULL ELSE jsonb_build_object('client', ak.agent_client) END AS agent, ak.sender_id
    FROM api_keys ak
    WHERE "#,
    key_admin_gate!(),
    r#" AND ak.workspace_id = credential.workspace_id
      AND (NOT $6::bool OR (ak.revoked_at IS NULL AND (ak.expires_at IS NULL OR ak.expires_at > now())))
      AND ($5::text IS NULL OR ak.id > $5::text)
    UNION ALL
    SELECT mk.id, mk.name, mk.prefix, '[]'::jsonb, '[]'::jsonb, mk.created_at::text, mk.last_used_at::text, mk.revoked_at::text, mk.expires_at::text,
      mk.mailbox_ids, mk.inbox_id, mk.permissions,
      CASE WHEN mk.permissions ? 'create' THEN to_jsonb(ARRAY(SELECT b.id FROM mailboxes b WHERE b.workspace_id = mk.workspace_id AND b.created_by = mk.id
        AND b.kind = 'inbox' AND b.delete_after > now() ORDER BY b.id LIMIT 1000)) ELSE '[]'::jsonb END,
      true, NULL::jsonb, NULL::text
    FROM mailbox_keys mk
    WHERE "#,
    key_admin_gate!(),
    r#" AND mk.workspace_id = credential.workspace_id
      AND (NOT $6::bool OR (mk.revoked_at IS NULL AND (mk.expires_at IS NULL OR mk.expires_at > now())))
      AND ($5::text IS NULL OR mk.id > $5::text)
  ) u
  ORDER BY u.id ASC
  LIMIT ($4::bigint + 1)
), shown AS MATERIALIZED (
  SELECT row_number() OVER (ORDER BY l.id ASC) AS rn, l.* FROM listed l
)
SELECT (SELECT count(*) FROM listed) > $4::bigint AS has_more,
  coalesce((SELECT jsonb_agg(t.obj ORDER BY t.rn) FROM (
    SELECT p.rn,
      jsonb_build_object('id', p.id, 'name', p.name, 'prefix', p.prefix, 'permissions', p.permissions, 'domains', p.domains,
        'createdAt', p.created_at, 'lastUsedAt', p.last_used_at, 'revokedAt', p.revoked_at, 'expiresAt', p.expires_at,
        'addressIds', p.address_ids, 'inboxId', p.inbox_id, 'mail', p.mail, 'createdInboxIds', p.created_inbox_ids, 'limited', p.limited,
        'agent', p.agent, 'senderId', p.sender_id,
        'approval', (SELECT jsonb_build_object('active', mail_key_grant_allows(o.workspace_id, o.resource, o.kind, $7::text::jsonb),
            'endsAt', to_jsonb(min(nightmail_approval_ends(g))) #>> '{}',
            'owners', jsonb_agg(jsonb_build_object('id', g.id, 'endsAt', nightmail_approval_ends(g),
              'active', mail_management_grant(o.workspace_id, o.grant_id, $7::text::jsonb, false)) ORDER BY g.id))
          FROM mail_grant_objects o JOIN nightmail_resource_grants g ON g.grant_key = o.grant_id
          WHERE o.workspace_id = credential.workspace_id AND o.kind IN ('api_key', 'key') AND o.resource = p.id
          GROUP BY o.workspace_id, o.kind, o.resource
          LIMIT 1),
        'lastChange', (SELECT jsonb_build_object('atText', e.at::text, 'action', e.action, 'actorType', e.actor_type, 'actorId', e.actor_id,
            'actorLabel', e.actor_label,
            'actorEmail', CASE WHEN e.actor_type = 'member' THEN (SELECT nu.email FROM nightmail_users nu WHERE nu.id = e.actor_id) END)
          FROM audit_events e
          WHERE e.workspace_id = credential.workspace_id AND e.target_type IN ('api_key', 'inbox_key') AND e.target_id = p.id AND NOT e.internal
          ORDER BY e.at DESC, e.id DESC
          LIMIT 1)) AS obj
    FROM shown p
    WHERE p.rn <= $4::bigint
  ) t), '[]'::jsonb) AS items"#
);

/// The newest 500 active mail client passwords of the workspace's inboxes, without their hashes.
static READ_LIST_APP_PASSWORDS: Statement = read_statement!(
    "read_list_app_passwords",
    APP_PASSWORDS_PARAMS,
    r#"SELECT coalesce(jsonb_agg(t.obj ORDER BY t.rn), '[]'::jsonb) AS items
FROM (
  SELECT row_number() OVER (ORDER BY p.created_at DESC, p.id ASC) AS rn,
    jsonb_build_object('id', p.id, 'name', p.name, 'protocols', to_jsonb(p.protocols), 'createdAt', p.created_at::text,
      'inboxId', s.inbox_id, 'inboxAddress', b.address) AS obj
  FROM inbox_app_passwords p
  JOIN inbox_state s USING (inbox_id)
  JOIN mailboxes b ON b.workspace_id = s.workspace_id AND b.id = s.inbox_id
  WHERE "#,
    app_password_gate!(),
    r#" AND s.workspace_id = credential.workspace_id AND p.revoked_at IS NULL
  ORDER BY p.created_at DESC, p.id ASC
  LIMIT 500
) t"#
);

/// Parameters: `$4` api/src/ses/region-state.ts credentialFingerprint, `$5` its discoveryTarget. The settings row, every
/// region's cached discovery with its provisioning job, and the regions a discovery for these credentials and this
/// origin is queued or running for. No AWS call.
static READ_LIST_REGIONS: Statement = read_statement!(
    "read_list_regions",
    REGIONS_PARAMS,
    r#"SELECT s.default_region, s.enabled_regions,
  coalesce((SELECT jsonb_agg(jsonb_build_object('region', r.region, 'status', r.report->>'status',
      'lastDiscoveredAt', r.last_discovered_at::text, 'fingerprint', r.credentials_fingerprint, 'publicUrl', r.public_url,
      'provisionJobId', r.provision_job_id, 'provisionStatus', j.status, 'provisionError', j.last_error))
    FROM ses_region_discovery r
    LEFT JOIN jobs j ON j.id = r.provision_job_id AND j.workspace_id = r.workspace_id
    WHERE r.workspace_id = s.workspace_id), '[]'::jsonb) AS discoveries,
  to_jsonb(ARRAY(SELECT dj.payload->>'region' FROM jobs dj
    WHERE dj.workspace_id = s.workspace_id AND dj.type = 'ses.discover' AND dj.status IN ('pending', 'running')
      AND dj.payload->>'credentialsFingerprint' = $4::text AND dj.payload->>'publicUrl' = $5::text)) AS discovering
FROM ses_installation_settings s
WHERE "#,
    configuration_gate!(),
    r#" AND s.workspace_id = credential.workspace_id
LIMIT 1"#
);

/// Parameters: `$4` whether the installation is hosted (multi-tenant), `$5` DISPATCH_DAILY_HEADROOM_PERCENT. Hosted, the
/// workspace's connection as api/src/ses/byo/connections.ts connectionSummaryQuery reads it without a built-in domain
/// (hosted_allowance_read's 500 is standing-model.ts EVALUATION.limit); and the oldest four newsletters for a key that
/// reads lists.
static READ_GET_CURRENT_IDENTITY: Statement = read_statement!(
    "read_get_current_identity",
    IDENTITY_PARAMS,
    r#"SELECT CASE WHEN $4::bool THEN (
    SELECT jsonb_build_object('kind', c.kind, 'region', c.region, 'state', c.state, 'tenantState', c.tenant_state,
      'pausedAt', c.paused_at::text, 'pauseReason', c.pause_reason, 'attention', c.health->'issues'->0->>'message',
      'domains', (SELECT count(*)::int FROM domain_claims dc WHERE dc.workspace_id = c.workspace_id AND NOT coalesce(dc.identity ? 'builtin', false)),
      'verifiedDomains', (SELECT count(*)::int FROM domain_claims dc WHERE dc.workspace_id = c.workspace_id
        AND dc.sending_state IN ('verified', 'lost') AND NOT coalesce(dc.identity ? 'builtin', false)),
      'sent', coalesce((SELECT true FROM sending_emails e WHERE e.workspace_id = credential.workspace_id ORDER BY e.created_at DESC, e.id DESC LIMIT 1), false),
      'received', coalesce((SELECT true FROM mail_messages m WHERE m.workspace_id = credential.workspace_id AND m.direction = 'inbound'
        ORDER BY m.received_at DESC, m.id DESC LIMIT 1), false),
      'allowance', CASE WHEN c.kind = 'shared' THEN
        (SELECT h.allowance FROM hosted_allowance_read(credential.workspace_id, 1, 0, 500, NULL, NULL, $5::text::numeric) h) END)
    FROM provider_connections c
    WHERE c.workspace_id = credential.workspace_id
  ) END AS connection,
  CASE WHEN jsonb_array_length(credential.domains) = 0 AND (credential.permissions ? 'read' OR credential.permissions ? 'manage') THEN
    to_jsonb(ARRAY(SELECT jsonb_build_object('id', al.id, 'name', al.name) FROM audience_lists al
      WHERE al.workspace_id = credential.workspace_id AND al.newsletter_from IS NOT NULL
      ORDER BY al.created_at ASC, al.id ASC LIMIT 4))
  END AS newsletters
WHERE "#,
    auth_ok!()
);

static STATEMENTS: [&Statement; 5] = [
    &READ_AUTH_ONLY,
    &READ_LIST_API_KEYS,
    &READ_LIST_APP_PASSWORDS,
    &READ_LIST_REGIONS,
    &READ_GET_CURRENT_IDENTITY,
];

pub(crate) fn statements() -> &'static [&'static Statement] {
    &STATEMENTS
}

/// api/src/core/errors.ts RESTRICTED_AREAS, for the two areas read here.
const APP_PASSWORDS_AREA: &str = "Mail client passwords need";
const REGIONS_AREA: &str = "Region settings need";
/// api/src/ses/region-state.ts DISCOVERY_TTL.
const DISCOVERY_TTL_MS: i64 = 15 * 60 * 1000;
/// api/src/ses/regions.ts Catalog discoveryStatus and provisionStatus.
const DISCOVERY_STATUSES: [&str; 6] = [
    "not_discovered",
    "discovering",
    "stale",
    "ready",
    "needs_provisioning",
    "blocked",
];
const PROVISION_STATUSES: [&str; 4] = ["pending", "running", "completed", "failed"];

/// A stored row outside what TypeScript reads is this server's failure, as a ZodError or a TypeError is TypeScript's.
fn parsed<T: DeserializeOwned>(row: Value) -> Result<T, Failure> {
    serde_json::from_value(row).map_err(|_| Failure::internal())
}

/// api/src/core/http.ts isoTime of a time read as text: null for none or an empty one.
fn iso_time(text: Option<&str>) -> Result<Option<String>, Failure> {
    iso_any_opt(text.filter(|text| !text.is_empty()))
}

// ---------- GET /v1/activity, /v1/workspaces/current/members and /v1/workspaces/current/invitations ----------

/// api/src/auth/workspaces.ts memberAdmin and audit.ts listActivity for an API key: not found when self-hosted, and
/// otherwise core/access.ts memberAdminRefusal's first answer, which no API key gets past.
async fn member_admin(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_AUTH_ONLY,
        &[],
        |_key, _row| {
            if !settings.multi_tenant {
                return Err(not_found("Endpoint"));
            }
            Err(auth::dashboard_auth_required())
        },
    )
    .await
}

pub(crate) async fn list_activity(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    member_admin(db, settings, key_hash).await
}

pub(crate) async fn list_workspace_invitations(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
) -> Read {
    member_admin(db, settings, key_hash).await
}

pub(crate) async fn list_workspace_members(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
) -> Read {
    member_admin(db, settings, key_hash).await
}

// ---------- GET /v1/api-keys ----------

/// One key as the statement read it: a workspace key, or (`limited`) a key for addresses or an inbox. Timestamps are as
/// Postgres wrote them.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredKey {
    id: String,
    name: String,
    prefix: String,
    permissions: Value,
    domains: Value,
    created_at: String,
    last_used_at: Option<String>,
    revoked_at: Option<String>,
    expires_at: Option<String>,
    address_ids: Value,
    inbox_id: Option<String>,
    mail: Value,
    created_inbox_ids: Value,
    limited: bool,
    agent: Value,
    sender_id: Option<String>,
    approval: Option<Approval>,
    last_change: Option<StoredLastChange>,
}

/// api/src/mcp/approval-ties.ts ApprovalTie. Read with its times as jsonb writes them, answered with them in ISO 8601 UTC.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Approval {
    pub active: bool,
    pub ends_at: Option<String>,
    pub owners: Vec<ApprovalOwner>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ApprovalOwner {
    id: String,
    ends_at: Option<String>,
    active: bool,
}

/// api/src/auth/audit.ts Row, for what lastChanges answers of it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StoredLastChange {
    at_text: String,
    action: String,
    actor_type: String,
    actor_id: Option<String>,
    actor_label: Option<String>,
    actor_email: Option<String>,
}

/// api/src/auth/keys.ts KeySchema, in the order listApiKeys writes it. senderId is there only while senders are on.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyView {
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_id: Option<String>,
    id: String,
    name: String,
    permissions: Value,
    domains: Value,
    prefix: String,
    created_at: String,
    last_used_at: Option<String>,
    revoked_at: Option<String>,
    expires_at: Option<String>,
    access: Access,
    approval: Option<Approval>,
    last_change: Option<LastChange>,
    agent: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Access {
    #[serde(rename = "type")]
    kind: &'static str,
    address_ids: Value,
    inbox_id: Option<String>,
    mail: Value,
    created_inbox_ids: Value,
}

/// api/src/auth/audit.ts LastChange.
#[derive(Debug, Serialize)]
pub(crate) struct LastChange {
    at: String,
    action: String,
    actor: Actor,
}

#[derive(Debug, Serialize)]
struct Actor {
    #[serde(rename = "type")]
    kind: String,
    id: Option<String>,
    label: Option<String>,
    email: Option<String>,
}

/// api/src/mcp/approval-ties.ts approvalTies, for one tie: each end through isoTime.
pub(crate) fn approval(tie: Approval) -> Result<Approval, Failure> {
    let mut owners = Vec::with_capacity(tie.owners.len());
    for owner in tie.owners {
        owners.push(ApprovalOwner {
            id: owner.id,
            ends_at: iso_time(owner.ends_at.as_deref())?,
            active: owner.active,
        });
    }
    Ok(Approval {
        active: tie.active,
        ends_at: iso_time(tie.ends_at.as_deref())?,
        owners,
    })
}

/// api/src/auth/audit.ts entries, for what lastChanges keeps of one: its time in ISO 8601 UTC, its action and its actor.
pub(crate) fn last_change(change: StoredLastChange) -> Result<LastChange, Failure> {
    Ok(LastChange {
        at: iso_req(&change.at_text)?,
        action: change.action,
        actor: Actor {
            kind: change.actor_type,
            id: change.actor_id,
            label: change.actor_label,
            email: change.actor_email,
        },
    })
}

/// api/src/auth/keys.ts listApiKeys, for one row. A workspace key's access is workspaceAccess; a limited key's is an
/// inbox's when it names one (an empty ID is none, as JavaScript reads it).
fn key_view(row: StoredKey, senders: bool) -> Result<KeyView, Failure> {
    let access = if row.limited {
        let inbox = row.inbox_id.as_deref().is_some_and(|id| !id.is_empty());
        Access {
            kind: if inbox { "inbox" } else { "addresses" },
            address_ids: row.address_ids,
            inbox_id: row.inbox_id,
            mail: row.mail,
            created_inbox_ids: row.created_inbox_ids,
        }
    } else {
        Access {
            kind: "workspace",
            address_ids: Value::Null,
            inbox_id: None,
            mail: Value::Array(Vec::new()),
            created_inbox_ids: Value::Array(Vec::new()),
        }
    };
    Ok(KeyView {
        sender_id: row.sender_id.filter(|sender| senders && !sender.is_empty()),
        created_at: iso_req(&row.created_at)?,
        last_used_at: iso_opt(row.last_used_at.as_deref())?,
        revoked_at: iso_opt(row.revoked_at.as_deref())?,
        expires_at: iso_opt(row.expires_at.as_deref())?,
        id: row.id,
        name: row.name,
        permissions: row.permissions,
        domains: row.domains,
        prefix: row.prefix,
        access,
        approval: row.approval.map(approval).transpose()?,
        last_change: row.last_change.map(last_change).transpose()?,
        agent: row.agent,
    })
}

/// The statement read one row past the page to say whether there is more; the cursor is the last key shown.
fn api_keys_page(items: Value, more: bool, senders: bool) -> Result<String, Failure> {
    let Value::Array(rows) = items else {
        return Err(Failure::internal());
    };
    let data = rows
        .into_iter()
        .map(|row| key_view(parsed(row)?, senders))
        .collect::<Result<Vec<_>, _>>()?;
    let next = if more {
        data.last().map(|key| key.id.as_str())
    } else {
        None
    };
    page_json(&data, next).ok_or_else(Failure::internal)
}

/// api/src/mailbox/ingest/input.ts receivingPolicy: what mail_key_grant_allows and mail_management_grant judge an
/// approval by. Read as jsonb, so its text need not be JavaScript's.
pub(crate) fn receiving_policy(settings: &Owned, public_url: &str) -> String {
    serde_json::json!({
        "resource": format!("{public_url}/mcp"),
        "issuer": settings.account_issuer,
        "hosted": settings.multi_tenant,
        "subjects": settings.allowed_subjects,
    })
    .to_string()
}

pub(crate) async fn list_api_keys(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &ApiKeysQuery,
) -> Read {
    // routes.rs hands this over only with PUBLIC_URL set (Target::supported_by). Nothing was charged or read yet.
    let Some(public_url) = settings.public_url.as_deref() else {
        return Read::Unowned;
    };
    let policy = receiving_policy(settings, public_url);
    let cursor = query.cursor.as_deref();
    let active_only = !query.include_revoked;
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_API_KEYS,
        &[&query.limit, &cursor, &active_only, &policy],
        |key, row| {
            auth::require_key_admin(key)?;
            api_keys_page(
                column(row, "items")?,
                column(row, "has_more")?,
                settings.senders,
            )
        },
    )
    .await
}

// ---------- GET /v1/app-passwords ----------

/// api/src/mailbox/inboxes/passwords.ts listAppPasswords' item, in the order its statement selects.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct AppPassword {
    id: String,
    name: String,
    protocols: Value,
    created_at: String,
    inbox_id: String,
    inbox_address: String,
}

#[derive(Debug, Serialize)]
struct AppPasswords {
    data: Vec<AppPassword>,
}

/// Each row with its createdAt through isoTime; the list has no cursor.
fn app_passwords(items: Value) -> Result<String, Failure> {
    let Value::Array(rows) = items else {
        return Err(Failure::internal());
    };
    let mut data = Vec::with_capacity(rows.len());
    for row in rows {
        let mut password: AppPassword = parsed(row)?;
        password.created_at = iso_req(&password.created_at)?;
        data.push(password);
    }
    serde_json::to_string(&AppPasswords { data }).map_err(|_| Failure::internal())
}

pub(crate) async fn list_app_passwords(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_APP_PASSWORDS,
        &[],
        |key, row| {
            // app.ts refuses a key limited to sender domains first (unrestrictedRoute), then the handler one that does
            // not manage (managerRequired), naming the key.
            auth::require_unrestricted(key, APP_PASSWORDS_AREA, &CONFIGURATION_READ_WORKSPACE)?;
            let key_id: String = column(row, "key_id")?;
            auth::require_app_password_manager(key, &key_id)?;
            app_passwords(column(row, "items")?)
        },
    )
    .await
}

// ---------- GET /v1/regions ----------

/// One region's cached discovery and its provisioning job, as api/src/ses/region-state.ts regionCatalog selects them.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Discovery {
    region: String,
    status: Option<String>,
    last_discovered_at: Option<String>,
    fingerprint: Option<String>,
    public_url: Option<String>,
    provision_job_id: Option<String>,
    provision_status: Option<String>,
    provision_error: Option<String>,
}

/// api/src/ses/regions.ts Catalog.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Catalog<'a> {
    default_region: &'a str,
    data: Vec<RegionView<'a>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RegionView<'a> {
    region: &'a str,
    enabled: bool,
    is_default: bool,
    discovery_status: &'a str,
    last_discovered_at: Option<&'a str>,
    provision_job_id: Option<&'a str>,
    provision_status: Option<&'a str>,
    provision_error: Option<&'a str>,
}

/// api/src/ses/region-state.ts discoveryTarget: `JSON.stringify([publicUrl, feedbackUrl])`, compared as text with what a
/// discovery stored.
pub(crate) fn discovery_target(public_url: &str, feedback_url: Option<&str>) -> Option<String> {
    let default = format!("{public_url}/v1/events/ses");
    let feedback_url = feedback_url.unwrap_or(default.as_str());
    serde_json::to_string(&[public_url, feedback_url]).ok()
}

pub(crate) fn region_settings_missing() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "REGION_SETTINGS_NOT_INITIALIZED",
        "Run database migrations to initialize SES region settings.",
    )
}

/// api/src/ses/region-state.ts regionCatalog over what the statement read: the enabled regions and those with a
/// discovery, in JavaScript's sort order. lastDiscoveredAt stays as Postgres wrote it. A status outside Catalog's is the
/// ZodError its parse throws.
pub(crate) fn region_catalog(
    default_region: &str,
    enabled: Value,
    discoveries: Value,
    discovering: Value,
    fingerprint: &str,
    target: &str,
    now_ms: i64,
) -> Result<String, Failure> {
    let enabled: Vec<String> = parsed(enabled)?;
    let discoveries: Vec<Discovery> = parsed(discoveries)?;
    let discovering: Vec<Option<String>> = parsed(discovering)?;
    let mut regions: Vec<&str> = enabled
        .iter()
        .map(String::as_str)
        .chain(
            discoveries
                .iter()
                .map(|row| row.region.as_str())
                .filter(|region| !region.is_empty()),
        )
        .collect();
    regions.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    regions.dedup();
    let mut data = Vec::with_capacity(regions.len());
    for region in regions {
        let row = discoveries.iter().find(|row| row.region == region);
        let last = row
            .and_then(|row| row.last_discovered_at.as_deref())
            .filter(|at| !at.is_empty());
        let queued = discovering
            .iter()
            .any(|name| name.as_deref() == Some(region));
        let discovery_status = match (row, last) {
            _ if queued => "discovering",
            (Some(row), Some(at)) => {
                // Date.parse of a time it cannot read is NaN, which is never at or past the TTL.
                let stale = row.fingerprint.as_deref() != Some(fingerprint)
                    || row.public_url.as_deref() != Some(target)
                    || clock::ms_from_iso(at).is_some_and(|ms| now_ms - ms >= DISCOVERY_TTL_MS);
                if stale {
                    "stale"
                } else {
                    row.status.as_deref().unwrap_or("not_discovered")
                }
            }
            _ => "not_discovered",
        };
        let provision_status = row.and_then(|row| row.provision_status.as_deref());
        if !DISCOVERY_STATUSES.contains(&discovery_status)
            || provision_status.is_some_and(|status| !PROVISION_STATUSES.contains(&status))
        {
            return Err(Failure::internal());
        }
        data.push(RegionView {
            region,
            enabled: enabled.iter().any(|name| name.as_str() == region),
            is_default: region == default_region,
            discovery_status,
            last_discovered_at: row.and_then(|row| row.last_discovered_at.as_deref()),
            provision_job_id: row.and_then(|row| row.provision_job_id.as_deref()),
            provision_status,
            provision_error: row.and_then(|row| row.provision_error.as_deref()),
        });
    }
    let catalog = Catalog {
        default_region,
        data,
    };
    serde_json::to_string(&catalog).map_err(|_| Failure::internal())
}

pub(crate) async fn list_regions(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    // routes.rs hands this over only with PUBLIC_URL and a credential fingerprint (Target::supported_by). Nothing was
    // charged or read yet.
    let (Some(public_url), Some(fingerprint)) = (
        settings.public_url.as_deref(),
        settings.aws_fingerprint.as_deref(),
    ) else {
        return Read::Unowned;
    };
    let Some(target) = discovery_target(public_url, settings.ses_feedback_url.as_deref()) else {
        return Read::Unowned;
    };
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_REGIONS,
        &[&fingerprint, &target],
        |key, row| {
            // app.ts refuses a key limited to sender domains first (unrestrictedRoute), then regions.ts access a key
            // that does not read.
            auth::require_unrestricted(key, REGIONS_AREA, &CONFIGURATION_READ_WORKSPACE)?;
            auth::require_read(key, &CONFIGURATION_READ)?;
            // The statement answers every key these checks let through with the workspace's settings row, if it has one.
            let Some(default_region) = column::<Option<String>>(row, "default_region")? else {
                return Err(region_settings_missing());
            };
            region_catalog(
                &default_region,
                column(row, "enabled_regions")?,
                column(row, "discoveries")?,
                column(row, "discovering")?,
                fingerprint,
                &target,
                clock::unix_ms(),
            )
        },
    )
    .await
}

// ---------- GET /v1/me ----------

/// api/src/ses/byo/connections.ts ConnectionSummaryRow as the statement read it, without a built-in domain.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredConnection {
    kind: String,
    region: String,
    state: String,
    tenant_state: String,
    paused_at: Option<String>,
    pause_reason: Option<String>,
    attention: Option<String>,
    domains: i64,
    verified_domains: i64,
    sent: bool,
    received: bool,
    allowance: Value,
}

/// api/src/ses/byo/connections.ts ConnectionSummary, in the order connectionSummaryOf writes it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Connection {
    kind: String,
    region: String,
    state: String,
    tenant: String,
    sending_pause: Option<SendingPause>,
    sending_limit: Option<SendingLimit>,
    standing: Option<Standing>,
    domains: DomainCounts,
    sent: bool,
    received: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    attention: Option<String>,
}

#[derive(Debug, Serialize)]
struct SendingPause {
    at: String,
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SendingLimit {
    cap: Value,
    used: Value,
    reset_at: Option<String>,
    next_cap: Value,
    next_cap_at: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Standing {
    step: Value,
    marketing_held: bool,
}

#[derive(Debug, Serialize)]
struct DomainCounts {
    total: i64,
    verified: i64,
}

/// JavaScript's `Number(value)` as JSON writes it: NaN is null.
fn js_number(value: Option<&Value>) -> Value {
    match value {
        Some(Value::Number(number)) => Value::Number(number.clone()),
        Some(Value::Null) => Value::from(0),
        Some(Value::Bool(flag)) => Value::from(u8::from(*flag)),
        Some(Value::String(text)) => match text.trim() {
            "" => Value::from(0),
            digits => digits
                .parse::<i64>()
                .map(Value::from)
                .or_else(|_| digits.parse::<f64>().map(Value::from))
                .unwrap_or(Value::Null),
        },
        _ => Value::Null,
    }
}

/// JavaScript's `!!value`.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|number| number != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

/// A member of hosted_allowance_read's allowance that is a time (jsonb's ISO 8601) or null, through isoTime.
fn allowance_time(allowance: &Map<String, Value>, name: &str) -> Result<Option<String>, Failure> {
    match allowance.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => iso_time(Some(text.as_str())),
        Some(_) => Err(Failure::internal()),
    }
}

/// api/src/ses/byo/connections.ts connectionSummaryOf, where the installation has no built-in domain: the daily limit and
/// the standing step are of a shared connection's allowance, and attention is there only when something needs it.
fn connection_view(stored: StoredConnection) -> Result<Connection, Failure> {
    let sending_pause = match stored.paused_at.as_deref().filter(|at| !at.is_empty()) {
        Some(at) => Some(SendingPause {
            at: iso_req(at)?,
            reason: stored.pause_reason,
        }),
        None => None,
    };
    let (sending_limit, standing) = match &stored.allowance {
        Value::Null => (None, None),
        Value::Object(allowance) => (
            Some(SendingLimit {
                cap: allowance.get("cap").cloned().unwrap_or(Value::Null),
                used: js_number(allowance.get("used")),
                reset_at: allowance_time(allowance, "resetAt")?,
                next_cap: allowance.get("nextCap").cloned().unwrap_or(Value::Null),
                next_cap_at: allowance_time(allowance, "nextCapAt")?,
            }),
            Some(Standing {
                step: match allowance.get("step") {
                    None | Some(Value::Null) => Value::from("ok"),
                    Some(step) => step.clone(),
                },
                marketing_held: truthy(allowance.get("marketingHeld")),
            }),
        ),
        _ => return Err(Failure::internal()),
    };
    Ok(Connection {
        kind: stored.kind,
        region: stored.region,
        state: stored.state,
        tenant: stored.tenant_state,
        sending_pause,
        sending_limit,
        standing,
        domains: DomainCounts {
            total: stored.domains,
            verified: stored.verified_domains,
        },
        sent: stored.sent,
        received: stored.received,
        attention: stored.attention.filter(|attention| !attention.is_empty()),
    })
}

/// What `/v1/me` says of the installation (api/src/config.ts), the same for every key.
#[derive(Clone, Copy, Debug)]
struct Installation<'a> {
    /// PUBLIC_URL's origin.
    origin: &'a str,
    multi_tenant: bool,
    /// api/src/core/ses.ts isSimulatedSes.
    simulated: bool,
    /// OAUTH_SCOPE_PREFIX (api/src/brand.ts requestedScopes).
    scope_prefix: &'a str,
    analytics: bool,
    flows: bool,
    senders: bool,
}

#[derive(Debug, Deserialize, Serialize)]
struct Newsletter {
    id: String,
    name: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// api/src/auth/dashboard-session.ts getCurrentIdentity's answer for an API key, in the order it is written. A key is no
/// person and no dashboard session: every member that is a session's is null or false, and flows and senders are there
/// only while they are on.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Identity<'a> {
    id: &'a str,
    workspace_id: &'a str,
    role: (),
    multi_tenant: bool,
    simulated: bool,
    email: (),
    name: (),
    permissions: &'a [String],
    domains: &'a [String],
    origin: &'a str,
    host: &'a str,
    mcp_scopes: [String; 3],
    connection: Option<Connection>,
    hosted_setup: (),
    focus: (),
    workspaces: (),
    operator: (),
    staff_sign_in: bool,
    ui_notes: bool,
    can_create_workspace: bool,
    byo: bool,
    presence: bool,
    analytics: bool,
    billing: (),
    newsletters: Option<Vec<Newsletter>>,
    mail_servers: (),
    #[serde(skip_serializing_if = "is_false")]
    flows: bool,
    #[serde(skip_serializing_if = "is_false")]
    senders: bool,
}

/// The oldest four newsletters for a key that reads lists (on no sender domain, with read or manage), and null for any
/// other; the connection is null when self-hosted or when the workspace has none.
fn identity(
    installation: Installation<'_>,
    key: &KeyRow,
    key_id: &str,
    connection: Option<Value>,
    newsletters: Option<Value>,
) -> Result<String, Failure> {
    let reads_lists = key.domains.is_empty() && (key.may("read") || key.manages());
    let newsletters: Option<Vec<Newsletter>> = if reads_lists {
        Some(parsed(newsletters.ok_or_else(Failure::internal)?)?)
    } else {
        None
    };
    let connection = match connection {
        Some(stored) => Some(connection_view(parsed(stored)?)?),
        None => None,
    };
    let origin = installation.origin;
    let prefix = installation.scope_prefix;
    let view = Identity {
        // A dashboard session's ID is its user's; a key's is its own.
        id: key_id.strip_prefix("user_").unwrap_or(key_id),
        workspace_id: &key.workspace_id,
        role: (),
        multi_tenant: installation.multi_tenant,
        simulated: installation.simulated,
        email: (),
        name: (),
        permissions: &key.permissions,
        domains: &key.domains,
        origin,
        host: origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .unwrap_or(origin),
        mcp_scopes: [
            format!("{prefix}:read"),
            format!("{prefix}:send"),
            format!("{prefix}:manage"),
        ],
        connection,
        hosted_setup: (),
        focus: (),
        workspaces: (),
        operator: (),
        staff_sign_in: false,
        ui_notes: false,
        can_create_workspace: false,
        byo: false,
        // Campaign rooms run on the Cloudflare deployment, never behind this server.
        presence: false,
        analytics: installation.analytics,
        billing: (),
        newsletters,
        mail_servers: (),
        flows: installation.flows,
        senders: installation.senders,
    };
    serde_json::to_string(&view).map_err(|_| Failure::internal())
}

pub(crate) async fn get_current_identity(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    // routes.rs hands this over only with PUBLIC_URL set (Target::supported_by). Nothing was charged or read yet.
    let Some(origin) = settings.public_url.as_deref() else {
        return Read::Unowned;
    };
    let installation = Installation {
        origin,
        multi_tenant: settings.multi_tenant,
        simulated: !settings.live_enabled.unwrap_or(false) || !settings.aws_configured,
        scope_prefix: settings.oauth_scope_prefix.unwrap_or("bane"),
        analytics: settings.dashboard_analytics,
        flows: settings.flows,
        senders: settings.senders,
    };
    let headroom = settings.daily_headroom_percent.as_deref().unwrap_or("10");
    run(
        db,
        settings,
        key_hash,
        &READ_GET_CURRENT_IDENTITY,
        &[&settings.multi_tenant, &headroom],
        |key, row| {
            // Any working key reads who it is: one that only sends, or is limited to sender domains, too.
            let key_id: String = column(row, "key_id")?;
            identity(
                installation,
                key,
                &key_id,
                column(row, "connection")?,
                column(row, "newsletters")?,
            )
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::auth::tests::key;

    /// What this module adds to the shared statement: the LATERAL payload.
    fn payload(statement: &Statement) -> &str {
        statement
            .sql
            .split_once("LEFT JOIN LATERAL (")
            .map(|(_, payload)| payload)
            .unwrap()
    }

    fn installation() -> Installation<'static> {
        Installation {
            origin: "https://mail.example",
            multi_tenant: false,
            simulated: true,
            scope_prefix: "nightmail",
            analytics: false,
            flows: false,
            senders: false,
        }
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
                "read_auth_only",
                "read_list_api_keys",
                "read_list_app_passwords",
                "read_list_regions",
                "read_get_current_identity",
            ]
        );
        for statement in statements() {
            assert_eq!(
                statement.params[..3],
                [Type::INT4, Type::TEXT, Type::TEXT],
                "{}",
                statement.name
            );
            for n in 4..=statement.params.len() {
                assert!(
                    payload(statement).contains(&format!("${n}")),
                    "{} ${n}",
                    statement.name
                );
            }
            let past = format!("${}", statement.params.len() + 1);
            assert!(!statement.sql.contains(&past), "{}", statement.name);
        }
        assert_eq!(
            READ_LIST_API_KEYS.params[3..],
            [Type::INT8, Type::TEXT, Type::BOOL, Type::TEXT]
        );
        assert_eq!(READ_LIST_REGIONS.params[3..], [Type::TEXT, Type::TEXT]);
        assert_eq!(
            READ_GET_CURRENT_IDENTITY.params[3..],
            [Type::BOOL, Type::TEXT]
        );
    }

    #[test]
    fn every_payload_is_gated_and_reads_no_secret() {
        // Activity, members and invitations read nothing at all.
        assert!(
            payload(&READ_AUTH_ONLY)
                .trim_start()
                .starts_with("SELECT true AS ok WHERE false\n)")
        );
        for statement in &STATEMENTS[1..] {
            let payload = payload(statement);
            assert!(payload.contains(auth_ok!()), "{}", statement.name);
            for never in ["touched", "hash", "role_arn", "external_id", "stripe"] {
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
        for admin in [&READ_LIST_API_KEYS, &READ_LIST_APP_PASSWORDS] {
            assert!(payload(admin).contains("credential.permissions ? 'manage' AND"));
        }
        assert_eq!(
            payload(&READ_LIST_API_KEYS)
                .matches(key_admin_gate!())
                .count(),
            2
        );
        assert!(payload(&READ_LIST_REGIONS).contains(configuration_gate!()));
        // Every table is read within the key's workspace.
        for (statement, scoped) in [
            (
                &READ_LIST_API_KEYS,
                "ak.workspace_id = credential.workspace_id",
            ),
            (
                &READ_LIST_API_KEYS,
                "mk.workspace_id = credential.workspace_id",
            ),
            (
                &READ_LIST_API_KEYS,
                "o.workspace_id = credential.workspace_id",
            ),
            (
                &READ_LIST_API_KEYS,
                "e.workspace_id = credential.workspace_id",
            ),
            (
                &READ_LIST_APP_PASSWORDS,
                "s.workspace_id = credential.workspace_id",
            ),
            (
                &READ_LIST_REGIONS,
                "s.workspace_id = credential.workspace_id",
            ),
            (
                &READ_GET_CURRENT_IDENTITY,
                "c.workspace_id = credential.workspace_id",
            ),
            (
                &READ_GET_CURRENT_IDENTITY,
                "al.workspace_id = credential.workspace_id",
            ),
        ] {
            assert!(payload(statement).contains(scoped), "{}", statement.name);
        }
    }

    #[test]
    fn api_keys_are_listed_as_typescript_writes_them() {
        let workspace_key = json!({
            "id": "key_1", "name": "Server", "prefix": "nm_abc", "permissions": ["read", "send"], "domains": ["acme.com"],
            "createdAt": "2026-12-01 09:00:00.123456+00", "lastUsedAt": null, "revokedAt": null,
            "expiresAt": "2027-01-01 00:00:00+00", "addressIds": null, "inboxId": null, "mail": [], "createdInboxIds": [],
            "limited": false, "agent": {"client": "codex"}, "senderId": "snd_1",
            "approval": {"active": true, "endsAt": "2026-12-31T09:00:00.5+00:00",
                "owners": [{"id": "mcp_1", "endsAt": "2026-12-31T09:00:00.5+00:00", "active": true}]},
            "lastChange": {"atText": "2026-12-02 10:00:00+00", "action": "api_key.create", "actorType": "member",
                "actorId": "usr_1", "actorLabel": null, "actorEmail": "ada@example.com"}
        });
        let shown = r#""id":"key_1","name":"Server","permissions":["read","send"],"domains":["acme.com"],"prefix":"nm_abc","createdAt":"2026-12-01T09:00:00.123Z","lastUsedAt":null,"revokedAt":null,"expiresAt":"2027-01-01T00:00:00.000Z","access":{"type":"workspace","addressIds":null,"inboxId":null,"mail":[],"createdInboxIds":[]},"approval":{"active":true,"endsAt":"2026-12-31T09:00:00.500Z","owners":[{"id":"mcp_1","endsAt":"2026-12-31T09:00:00.500Z","active":true}]},"lastChange":{"at":"2026-12-02T10:00:00.000Z","action":"api_key.create","actor":{"type":"member","id":"usr_1","label":null,"email":"ada@example.com"}},"agent":{"client":"codex"}"#;
        assert_eq!(
            api_keys_page(json!([workspace_key.clone()]), true, false).unwrap(),
            format!(r#"{{"data":[{{{shown}}}],"nextCursor":"key_1"}}"#)
        );
        // senderId leads, and only while senders are on.
        assert_eq!(
            api_keys_page(json!([workspace_key]), false, true).unwrap(),
            format!(r#"{{"data":[{{"senderId":"snd_1",{shown}}}],"nextCursor":null}}"#)
        );

        let limited = |inbox: Value| {
            json!({
                "id": "mbk_1", "name": "Replies", "prefix": "nm_mbx_ab", "permissions": [], "domains": [],
                "createdAt": "2026-12-01 09:00:00+00", "lastUsedAt": "2026-12-03 09:00:00+00", "revokedAt": null,
                "expiresAt": null, "addressIds": ["mbx_1"], "inboxId": inbox, "mail": ["read", "create"],
                "createdInboxIds": ["mbx_9"], "limited": true, "agent": null, "senderId": null, "approval": null,
                "lastChange": null
            })
        };
        assert_eq!(
            api_keys_page(json!([limited(Value::Null)]), false, true).unwrap(),
            r#"{"data":[{"id":"mbk_1","name":"Replies","permissions":[],"domains":[],"prefix":"nm_mbx_ab","createdAt":"2026-12-01T09:00:00.000Z","lastUsedAt":"2026-12-03T09:00:00.000Z","revokedAt":null,"expiresAt":null,"access":{"type":"addresses","addressIds":["mbx_1"],"inboxId":null,"mail":["read","create"],"createdInboxIds":["mbx_9"]},"approval":null,"lastChange":null,"agent":null}],"nextCursor":null}"#
        );
        let inbox = api_keys_page(json!([limited(json!("mbx_2"))]), false, false).unwrap();
        assert!(
            inbox.contains(r#""access":{"type":"inbox","addressIds":["mbx_1"],"inboxId":"mbx_2","#)
        );

        assert_eq!(
            api_keys_page(json!([]), false, false).unwrap(),
            r#"{"data":[],"nextCursor":null}"#
        );
        assert_eq!(
            api_keys_page(json!({}), false, false).unwrap_err(),
            Failure::internal()
        );
    }

    #[test]
    fn app_passwords_are_listed_without_a_cursor() {
        let items = json!([{
            "id": "app_1", "name": "Mail.app", "protocols": ["imap", "smtp"], "createdAt": "2026-12-01 09:00:00.5+00",
            "inboxId": "mbx_1", "inboxAddress": "ada@acme.com"
        }]);
        assert_eq!(
            app_passwords(items).unwrap(),
            r#"{"data":[{"id":"app_1","name":"Mail.app","protocols":["imap","smtp"],"createdAt":"2026-12-01T09:00:00.500Z","inboxId":"mbx_1","inboxAddress":"ada@acme.com"}]}"#
        );
        assert_eq!(app_passwords(json!([])).unwrap(), r#"{"data":[]}"#);
    }

    #[test]
    fn regions_are_listed_from_settings_and_cached_discoveries() {
        let target = discovery_target("https://mail.example", None).unwrap();
        assert_eq!(
            target,
            r#"["https://mail.example","https://mail.example/v1/events/ses"]"#
        );
        assert_eq!(
            discovery_target("https://mail.example", Some("https://hooks.example/ses")).unwrap(),
            r#"["https://mail.example","https://hooks.example/ses"]"#
        );
        let discoveries = |fingerprint: &str| {
            json!([
                {"region": "us-east-1", "status": "ready", "lastDiscoveredAt": "2026-12-18 14:00:00+00",
                    "fingerprint": fingerprint, "publicUrl": target, "provisionJobId": "job_1",
                    "provisionStatus": "completed", "provisionError": null},
                {"region": "eu-west-1", "status": null, "lastDiscoveredAt": null, "fingerprint": null, "publicUrl": null,
                    "provisionJobId": null, "provisionStatus": null, "provisionError": null}
            ])
        };
        let catalog = |fingerprint: &str, now: &str| {
            region_catalog(
                "us-east-1",
                json!(["us-west-2", "us-east-1"]),
                discoveries(fingerprint),
                json!(["us-west-2", null]),
                "fp",
                &target,
                clock::ms_from_iso(now).unwrap(),
            )
            .unwrap()
        };
        let none = r#""lastDiscoveredAt":null,"provisionJobId":null,"provisionStatus":null,"provisionError":null"#;
        let fresh = format!(
            r#"{{"defaultRegion":"us-east-1","data":[{{"region":"eu-west-1","enabled":false,"isDefault":false,"discoveryStatus":"not_discovered",{none}}},{{"region":"us-east-1","enabled":true,"isDefault":true,"discoveryStatus":"ready","lastDiscoveredAt":"2026-12-18 14:00:00+00","provisionJobId":"job_1","provisionStatus":"completed","provisionError":null}},{{"region":"us-west-2","enabled":true,"isDefault":false,"discoveryStatus":"discovering",{none}}}]}}"#
        );
        assert_eq!(catalog("fp", "2026-12-18 14:14:59+00"), fresh);
        // Stale at the TTL, or once the credentials changed.
        let stale = fresh.replace(
            r#""discoveryStatus":"ready""#,
            r#""discoveryStatus":"stale""#,
        );
        assert_eq!(catalog("fp", "2026-12-18 14:15:00+00"), stale);
        assert_eq!(catalog("other", "2026-12-18 14:00:01+00"), stale);

        // A status outside the catalog's is a failure, as its parse is TypeScript's.
        let unknown = region_catalog(
            "us-east-1",
            json!(["us-east-1"]),
            json!([{"region": "us-east-1", "status": "odd", "lastDiscoveredAt": "2026-12-18 14:00:00+00",
                "fingerprint": "fp", "publicUrl": target, "provisionJobId": null, "provisionStatus": null,
                "provisionError": null}]),
            json!([]),
            "fp",
            &target,
            clock::ms_from_iso("2026-12-18 14:00:01+00").unwrap(),
        );
        assert_eq!(unknown.unwrap_err(), Failure::internal());

        let missing = region_settings_missing();
        assert_eq!(missing.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(missing.code, "REGION_SETTINGS_NOT_INITIALIZED");
        assert!(!missing.retryable);
    }

    #[test]
    fn a_key_reads_who_it_is() {
        let reader = key(&["read", "send"], &[]);
        assert_eq!(
            identity(
                installation(),
                &reader,
                "key_1",
                None,
                Some(json!([{"id": "lst_1", "name": "Weekly"}])),
            )
            .unwrap(),
            r#"{"id":"key_1","workspaceId":"ws_0","role":null,"multiTenant":false,"simulated":true,"email":null,"name":null,"permissions":["read","send"],"domains":[],"origin":"https://mail.example","host":"mail.example","mcpScopes":["nightmail:read","nightmail:send","nightmail:manage"],"connection":null,"hostedSetup":null,"focus":null,"workspaces":null,"operator":null,"staffSignIn":false,"uiNotes":false,"canCreateWorkspace":false,"byo":false,"presence":false,"analytics":false,"billing":null,"newsletters":[{"id":"lst_1","name":"Weekly"}],"mailServers":null}"#
        );

        // A key that only sends, or is limited to sender domains, reads no lists; flows and senders are named while on.
        let sender = key(&["send"], &["acme.com"]);
        let on = Installation {
            origin: "http://localhost:8787",
            flows: true,
            senders: true,
            ..installation()
        };
        let body = identity(on, &sender, "key_2", None, None).unwrap();
        assert!(body.contains(r#""origin":"http://localhost:8787","host":"localhost:8787","#));
        assert!(
            body.ends_with(r#""newsletters":null,"mailServers":null,"flows":true,"senders":true}"#)
        );
        // A key that reads lists always gets a list from the statement.
        assert_eq!(
            identity(installation(), &reader, "key_1", None, None).unwrap_err(),
            Failure::internal()
        );
    }

    #[test]
    fn a_hosted_connection_is_summarized() {
        let stored = |allowance: Value, attention: Value| -> StoredConnection {
            parsed(json!({
                "kind": "shared", "region": "us-east-2", "state": "ready", "tenantState": "ready",
                "pausedAt": "2026-12-10 08:00:00+00", "pauseReason": "Complaints", "attention": attention,
                "domains": 2, "verifiedDomains": 1, "sent": true, "received": false, "allowance": allowance
            }))
            .unwrap()
        };
        let allowance = json!({
            "cap": 500, "used": 12, "resetAt": "2026-12-18T15:00:00+00:00", "nextCap": null, "nextCapAt": null,
            "marketingCap": 400, "marketingHeld": false, "step": "notice"
        });
        let view = connection_view(stored(allowance, Value::Null)).unwrap();
        assert_eq!(
            serde_json::to_string(&view).unwrap(),
            r#"{"kind":"shared","region":"us-east-2","state":"ready","tenant":"ready","sendingPause":{"at":"2026-12-10T08:00:00.000Z","reason":"Complaints"},"sendingLimit":{"cap":500,"used":12,"resetAt":"2026-12-18T15:00:00.000Z","nextCap":null,"nextCapAt":null},"standing":{"step":"notice","marketingHeld":false},"domains":{"total":2,"verified":1},"sent":true,"received":false}"#
        );
        // A connection of the workspace's own AWS account has no allowance; attention is named when there is some.
        let own = connection_view(stored(Value::Null, json!("Role missing"))).unwrap();
        let body = serde_json::to_string(&own).unwrap();
        assert!(body.contains(r#""sendingLimit":null,"standing":null,"#));
        assert!(body.ends_with(r#""received":false,"attention":"Role missing"}"#));

        assert_eq!(js_number(Some(&json!("12"))), json!(12));
        assert_eq!(js_number(Some(&Value::Null)), json!(0));
        assert_eq!(js_number(None), Value::Null);
        assert!(truthy(Some(&json!(true))));
        assert!(!truthy(Some(&json!(0))));
        assert!(!truthy(None));
    }
}
