//! Pure-Postgres writes for API keys, agent tokens, newsletters and workspace settings (R5a, w2):
//! `createApiKey`, `updateApiKey`, `revokeApiKey`, `createAgentToken`, `revokeAgentToken`,
//! `createNewsletter`, `updateNewsletter`, `deleteNewsletter` and `updateWorkspaceSettings`.
//!
//! `prepare` accepts only bodies TypeScript's schemas accept and that this module answers itself;
//! anything else (a key limited to addresses or an inbox, a sender's key, an invalid body) returns
//! `None` and goes to TypeScript untouched. `execute` runs every command in one transaction.

use axum::http::StatusCode;
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::{Json, Type};

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, WriteTx, column, list};
use crate::reads::audience_campaigns::js_number;
use crate::reads::webhook_crypto::random_secret;
use crate::reads::workspace_identity::{
    Approval, StoredLastChange, approval, last_change, receiving_policy,
};
use crate::reads::{encode_uri_component, iso_opt, iso_req, not_found, sort_js_jsonb_keys};
use crate::respond::{
    AUDIENCE_WRITE, AUDIENCE_WRITE_WORKSPACE, CONFIGURATION_READ, CONFIGURATION_WRITE,
    CONFIGURATION_WRITE_ADMIN, CONFIGURATION_WRITE_WORKSPACE, Failure,
};
use crate::writes::{
    AuditMeta, AuthenticatedKey, ClaimOutcome, IdempotencyScope, KeysSettingsTarget, WriteOk,
    begin_tx, canonical_json, claim_idempotency, complete_create_idempotency,
    complete_direct_idempotency, create_middleware_hash, is_ascii_sender_display_name,
    is_iso_datetime_z, is_sender_domain, is_valid_mail_address, js_len, map_db_error, new_id,
    record_audit, redact_summary, request_hash, unwrap_create_replay,
};

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

/// api/src/auth/keys.ts holdKeyAdmin: the calling key as it is now, held (shared) until commit.
static W2_LOCK_CALLER_KEY: Statement = Statement::write(
    "write_w2_lock_caller_key",
    &[Type::TEXT, Type::TEXT],
    "SELECT permissions, domains FROM api_keys \
     WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()) FOR SHARE",
);

/// createApiKey's row. `$4` permissions, `$5` domains, `$6` expiry (ISO 8601 or null), `$7` hash, `$8` shown prefix.
static W2_INSERT_API_KEY: Statement = Statement::write(
    "write_w2_insert_api_key",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::JSONB,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO api_keys(id, workspace_id, name, permissions, domains, expires_at, hash, prefix, sender_id) \
     VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6::timestamptz, $7, $8, NULL) \
     RETURNING id, name, permissions, domains, prefix, created_at::text AS created_at, last_used_at::text AS last_used_at, \
       revoked_at::text AS revoked_at, expires_at::text AS expires_at, agent_setup_id, agent_client, sender_id",
);

/// updateWorkspaceKey's lock of the key being changed.
static W2_LOCK_TARGET_KEY: Statement = Statement::write(
    "write_w2_lock_target_key",
    &[Type::TEXT, Type::TEXT],
    "SELECT id, name, permissions, domains, prefix, created_at::text AS created_at, last_used_at::text AS last_used_at, \
       revoked_at::text AS revoked_at, expires_at::text AS expires_at, agent_setup_id, agent_client, sender_id \
     FROM api_keys WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
);

/// updateWorkspaceKey's write: the four fields keySummary names, on the row W2_LOCK_TARGET_KEY holds.
static W2_UPDATE_API_KEY: Statement = Statement::write(
    "write_w2_update_api_key",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::JSONB,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE api_keys SET name = $2, permissions = $3::jsonb, domains = $4::jsonb, expires_at = $5::timestamptz \
     WHERE id = $1 AND workspace_id = $6 \
     RETURNING id, name, permissions, domains, prefix, created_at::text AS created_at, last_used_at::text AS last_used_at, \
       revoked_at::text AS revoked_at, expires_at::text AS expires_at, agent_setup_id, agent_client, sender_id",
);

/// approvalTie and lastChange of one key (api/src/mcp/approval-ties.ts, api/src/auth/audit.ts lastChanges), as
/// reads/workspace_identity.rs reads them for the key list. `$3` is the receiving policy.
static W2_KEY_TRAIL: Statement = Statement::write(
    "write_w2_key_trail",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT (SELECT jsonb_build_object('active', mail_key_grant_allows(o.workspace_id, o.resource, o.kind, $3::text::jsonb), \
         'endsAt', to_jsonb(min(nightmail_approval_ends(g))) #>> '{}', \
         'owners', jsonb_agg(jsonb_build_object('id', g.id, 'endsAt', nightmail_approval_ends(g), \
           'active', mail_management_grant(o.workspace_id, o.grant_id, $3::text::jsonb, false)) ORDER BY g.id)) \
       FROM mail_grant_objects o JOIN nightmail_resource_grants g ON g.grant_key = o.grant_id \
       WHERE o.workspace_id = $1 AND o.kind IN ('api_key', 'key') AND o.resource = $2 \
       GROUP BY o.workspace_id, o.kind, o.resource \
       LIMIT 1) AS approval, \
     (SELECT jsonb_build_object('atText', e.at::text, 'action', e.action, 'actorType', e.actor_type, 'actorId', e.actor_id, \
         'actorLabel', e.actor_label, \
         'actorEmail', CASE WHEN e.actor_type = 'member' THEN (SELECT nu.email FROM nightmail_users nu WHERE nu.id = e.actor_id) END) \
       FROM audit_events e \
       WHERE e.workspace_id = $1 AND e.target_type IN ('api_key', 'inbox_key') AND e.target_id = $2 AND NOT e.internal \
       ORDER BY e.at DESC, e.id DESC \
       LIMIT 1) AS last_change",
);

/// revokeApiKey for a workspace key, TypeScript's one statement: a repeated revoke skips the UPDATE and writes no
/// second audit row. The audit row's `before` is the stored name and prefix, as SQL writes them (not redacted).
/// `$3` the calling key, `$4` request ID, `$5` client network, `$6` client family.
static W2_REVOKE_API_KEY: Statement = Statement::write(
    "write_w2_revoke_api_key",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "WITH prior AS (SELECT id, revoked_at IS NULL AS fresh FROM api_keys WHERE id = $1 AND workspace_id = $2 FOR UPDATE), \
     k AS (UPDATE api_keys SET revoked_at = now() FROM prior \
       WHERE api_keys.id = prior.id AND api_keys.workspace_id = $2 AND prior.fresh \
       RETURNING api_keys.id, api_keys.name, left(api_keys.prefix, 9) AS prefix), \
     a AS (INSERT INTO audit_events(workspace_id, user_id, actor_type, actor_id, actor_label, via, action, target_type, target_id, summary, reason, ticket_ref, request_id, ip_network, user_agent, internal, retain_until) \
       SELECT left($2::text, 200), NULL, 'api_key', left($3::text, 200), NULL, 'api', 'api_key.revoke', 'api_key', left(k.id, 200), \
         (SELECT CASE WHEN octet_length(s::text) > 8000 THEN jsonb_build_object('truncated', true, 'keys', (SELECT jsonb_agg(part) FROM jsonb_object_keys(s) part)) ELSE s END \
          FROM jsonb_strip_nulls(jsonb_build_object('before', jsonb_build_object('name', k.name, 'prefix', k.prefix))) s), \
         NULL, NULL, left($4::text, 64), $5::text, $6::text, false, now() + '1 year'::interval \
       FROM k) \
     SELECT prior.id FROM prior LEFT JOIN k ON true",
);

/// api/src/mailbox/inboxes/address-keys.ts revokeLimitedKey: the limited key, held for update.
static W2_LOCK_LIMITED_KEY: Statement = Statement::write(
    "write_w2_lock_limited_key",
    &[Type::TEXT, Type::TEXT],
    "SELECT id, name, inbox_id, mailbox_ids, permissions, revoked_at IS NOT NULL AS revoked \
     FROM mailbox_keys WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
);

/// revokeLimitedKey's write, on the row W2_LOCK_LIMITED_KEY holds. `$2` is `new Date().toISOString()`.
static W2_REVOKE_LIMITED_KEY: Statement = Statement::write(
    "write_w2_revoke_limited_key",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE mailbox_keys SET revoked_at = $2::timestamptz WHERE id = $1 AND workspace_id = $3",
);

/// revokeAgentToken, TypeScript's one statement. `$3` the calling key, `$4` request ID, `$5` client network,
/// `$6` client family.
static W2_REVOKE_AGENT_TOKEN: Statement = Statement::write(
    "write_w2_revoke_agent_token",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "WITH prior AS (SELECT id, revoked_at IS NULL AS fresh FROM agent_tokens WHERE workspace_id = $1 AND id = $2 FOR UPDATE), \
     t AS (UPDATE agent_tokens SET revoked_at = now() FROM prior \
       WHERE agent_tokens.workspace_id = $1 AND agent_tokens.id = prior.id AND prior.fresh \
       RETURNING agent_tokens.id, agent_tokens.purpose), \
     a AS (INSERT INTO audit_events(workspace_id, user_id, actor_type, actor_id, actor_label, via, action, target_type, target_id, summary, reason, ticket_ref, request_id, ip_network, user_agent, internal, retain_until) \
       SELECT left($1::text, 200), NULL, 'api_key', left($3::text, 200), NULL, 'api', 'agent_token.revoke', 'agent_token', left(t.id, 200), \
         (SELECT CASE WHEN octet_length(s::text) > 8000 THEN jsonb_build_object('truncated', true, 'keys', (SELECT jsonb_agg(part) FROM jsonb_object_keys(s) part)) ELSE s END \
          FROM jsonb_strip_nulls(jsonb_build_object('before', jsonb_build_object('purpose', left(t.purpose, 200)))) s), \
         NULL, NULL, left($4::text, 64), $5::text, $6::text, false, now() + '1 year'::interval \
       FROM t) \
     SELECT prior.id FROM prior LEFT JOIN t ON true",
);

/// createNewsletter with a name: a new list that is a newsletter.
static W2_INSERT_NEWSLETTER: Statement = Statement::write(
    "write_w2_insert_newsletter",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO audience_lists(id, workspace_id, name, newsletter_from, newsletter_from_name) VALUES ($1, $2, $3, $4, $5) \
     RETURNING id, name, newsletter_from, newsletter_from_name, created_at::text AS created_at",
);

/// createNewsletter with a listId, TypeScript's one statement: the list becomes a newsletter and, only then, its
/// reader count is queued (queueReaders). `$5` is `new Date().toISOString()`.
static W2_CONVERT_NEWSLETTER: Statement = Statement::write(
    "write_w2_convert_newsletter",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "WITH converted AS (UPDATE audience_lists SET newsletter_from = $3, newsletter_from_name = $4, updated_at = $5::timestamptz \
       WHERE workspace_id = $1 AND id = $2 AND newsletter_from IS NULL \
       RETURNING id, name, newsletter_from, newsletter_from_name, created_at::text AS created_at), \
     queued AS (INSERT INTO jobs(id, type, workspace_id, payload, available_at) \
       SELECT 'newsletter-readers:' || $2::text, 'audience.newsletterReaders', $1, jsonb_build_object('listId', $2::text), now() \
       WHERE EXISTS (SELECT 1 FROM converted) \
       ON CONFLICT(id) DO UPDATE SET status = 'pending', attempts = 0, payload = excluded.payload, available_at = excluded.available_at, lease_until = NULL, last_error = NULL \
       WHERE jobs.status IN ('completed', 'failed')) \
     SELECT id, name, newsletter_from, newsletter_from_name, created_at FROM converted",
);

/// Whether the workspace has the list createNewsletter could not convert: it is a newsletter already, or missing.
static W2_FIND_LIST: Statement = Statement::write(
    "write_w2_find_list",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM audience_lists WHERE workspace_id = $1 AND id = $2 LIMIT 1",
);

/// updateNewsletter. `$3` name or null, `$4` From or null, `$5` whether fromName is set, `$6` fromName,
/// `$7` `new Date().toISOString()`.
static W2_UPDATE_NEWSLETTER: Statement = Statement::write(
    "write_w2_update_newsletter",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE audience_lists SET name = coalesce($3::text, name), newsletter_from = coalesce($4::text, newsletter_from), \
       newsletter_from_name = CASE WHEN $5::boolean THEN $6::text ELSE newsletter_from_name END, updated_at = $7::timestamptz \
     WHERE workspace_id = $1 AND id = $2 AND newsletter_from IS NOT NULL \
     RETURNING id, name, newsletter_from, newsletter_from_name, created_at::text AS created_at",
);

/// deleteNewsletter: the list stays. `$3` is `new Date().toISOString()`.
static W2_DELETE_NEWSLETTER: Statement = Statement::write(
    "write_w2_delete_newsletter",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE audience_lists SET newsletter_from = NULL, newsletter_from_name = NULL, newsletter_readers = NULL, updated_at = $3::timestamptz \
     WHERE workspace_id = $1 AND id = $2 AND newsletter_from IS NOT NULL RETURNING id",
);

const SETTINGS_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::BOOL,
    Type::TEXT,
    Type::BOOL,
    Type::TEXT_ARRAY,
    Type::TEXT,
    Type::JSONB,
    Type::JSONB,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
];

/// updateWorkspaceSettings on a hosted installation, TypeScript's one statement. `$2` name or null, `$3` whether the
/// postal address is set and `$4` it, `$5` whether focus is set and `$6` it, `$7` the calling key, `$8` the audit row's
/// `after` (redacted), `$9` its `fields`, `$10` request ID, `$11` client network, `$12` client family. `before` is
/// what the row held, as SQL writes it (not redacted).
static W2_SETTINGS_HOSTED: Statement = Statement::write(
    "write_w2_settings_hosted",
    SETTINGS_PARAMS,
    "WITH old AS (SELECT name, postal_address, focus FROM workspaces WHERE id = $1), \
     changed AS (UPDATE workspaces SET name = coalesce($2::text, name), \
         postal_address = CASE WHEN $3::boolean THEN $4::text ELSE postal_address END, \
         focus = CASE WHEN $5::boolean THEN $6::text[] ELSE focus END \
       WHERE id = $1 RETURNING name, postal_address, required_notices, focus), \
     audit AS (INSERT INTO audit_events(workspace_id, user_id, actor_type, actor_id, actor_label, via, action, target_type, target_id, summary, reason, ticket_ref, request_id, ip_network, user_agent, internal, retain_until) \
       SELECT left($1::text, 200), NULL, 'api_key', left($7::text, 200), NULL, 'api', 'settings.update', 'workspace', left($1::text, 200), \
         (SELECT CASE WHEN octet_length(s::text) > 8000 THEN jsonb_build_object('truncated', true, 'keys', (SELECT jsonb_agg(part) FROM jsonb_object_keys(s) part)) ELSE s END \
          FROM jsonb_strip_nulls(jsonb_build_object( \
            'before', (SELECT jsonb_strip_nulls(jsonb_build_object('name', CASE WHEN $2::text IS NOT NULL THEN name END, \
              'postalAddress', CASE WHEN $3::boolean THEN coalesce(postal_address, '') END, \
              'focus', CASE WHEN $5::boolean THEN to_jsonb(focus) END)) FROM old), \
            'after', $8::jsonb, 'fields', $9::jsonb)) s), \
         NULL, NULL, left($10::text, 64), $11::text, $12::text, false, now() + '1 year'::interval \
       FROM changed) \
     SELECT name, postal_address, required_notices, focus FROM changed",
);

/// updateWorkspaceSettings on a self-hosted installation: the settings row, made when it is missing. Parameters as
/// W2_SETTINGS_HOSTED.
static W2_SETTINGS_SELF_HOSTED: Statement = Statement::write(
    "write_w2_settings_self_hosted",
    SETTINGS_PARAMS,
    "WITH old AS (SELECT name, postal_address, focus FROM operation_settings WHERE workspace_id = $1), \
     changed AS (INSERT INTO operation_settings(workspace_id, name, postal_address, focus) \
       VALUES ($1, coalesce($2::text, 'Nightmail'), $4::text, $6::text[]) \
       ON CONFLICT ON CONSTRAINT operation_settings_pkey DO UPDATE SET name = coalesce($2::text, operation_settings.name), \
         postal_address = CASE WHEN $3::boolean THEN excluded.postal_address ELSE operation_settings.postal_address END, \
         focus = CASE WHEN $5::boolean THEN excluded.focus ELSE operation_settings.focus END, updated_at = now() \
       RETURNING name, postal_address, focus), \
     audit AS (INSERT INTO audit_events(workspace_id, user_id, actor_type, actor_id, actor_label, via, action, target_type, target_id, summary, reason, ticket_ref, request_id, ip_network, user_agent, internal, retain_until) \
       SELECT left($1::text, 200), NULL, 'api_key', left($7::text, 200), NULL, 'api', 'settings.update', 'workspace', left($1::text, 200), \
         (SELECT CASE WHEN octet_length(s::text) > 8000 THEN jsonb_build_object('truncated', true, 'keys', (SELECT jsonb_agg(part) FROM jsonb_object_keys(s) part)) ELSE s END \
          FROM jsonb_strip_nulls(jsonb_build_object( \
            'before', (SELECT jsonb_strip_nulls(jsonb_build_object('name', CASE WHEN $2::text IS NOT NULL THEN name END, \
              'postalAddress', CASE WHEN $3::boolean THEN coalesce(postal_address, '') END, \
              'focus', CASE WHEN $5::boolean THEN to_jsonb(focus) END)) FROM old), \
            'after', $8::jsonb, 'fields', $9::jsonb)) s), \
         NULL, NULL, left($10::text, 64), $11::text, $12::text, false, now() + '1 year'::interval \
       FROM changed) \
     SELECT name, postal_address, coalesce((SELECT required_notices FROM workspaces WHERE id = $1), false) AS required_notices, focus FROM changed",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &W2_LOCK_CALLER_KEY,
        &W2_INSERT_API_KEY,
        &W2_LOCK_TARGET_KEY,
        &W2_UPDATE_API_KEY,
        &W2_KEY_TRAIL,
        &W2_REVOKE_API_KEY,
        &W2_LOCK_LIMITED_KEY,
        &W2_REVOKE_LIMITED_KEY,
        &W2_REVOKE_AGENT_TOKEN,
        &W2_INSERT_NEWSLETTER,
        &W2_CONVERT_NEWSLETTER,
        &W2_FIND_LIST,
        &W2_UPDATE_NEWSLETTER,
        &W2_DELETE_NEWSLETTER,
        &W2_SETTINGS_HOSTED,
        &W2_SETTINGS_SELF_HOSTED,
    ]
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// What a request asks of a field it may leave out: nothing, null, or a value.
pub(crate) enum Change<T> {
    Keep,
    Clear,
    Set(T),
}

impl<T> Change<T> {
    fn asked(&self) -> bool {
        !matches!(self, Self::Keep)
    }

    fn value(&self) -> Option<&T> {
        match self {
            Self::Set(value) => Some(value),
            Self::Keep | Self::Clear => None,
        }
    }
}

/// An `Idempotency-Key` on a create the middleware covers (core/idempotency.ts idempotentCreates): the key and the
/// parsed body its hash is taken over.
pub(crate) struct CreateClaim {
    key: String,
    raw: Value,
}

/// An `Idempotency-Key` on updateApiKey (core/idempotency.ts idempotent): the key and the hash of the validated input.
pub(crate) struct DirectClaim {
    key: String,
    hash: String,
}

pub(crate) struct CreateKey {
    name: String,
    permissions: Vec<String>,
    domains: Vec<String>,
    /// As asked, a time `z.iso.datetime()` accepts; none for a key that never expires.
    expires_at: Option<String>,
    claim: Option<CreateClaim>,
}

pub(crate) struct UpdateKey {
    id: String,
    name: Option<String>,
    permissions: Option<Vec<String>>,
    domains: Option<Vec<String>>,
    add_domains: Option<Vec<String>>,
    remove_domains: Option<Vec<String>>,
    expires_at: Change<String>,
    claim: Option<DirectClaim>,
}

/// The permission createAgentToken's handler asks of its caller: the highest one the token would carry.
#[derive(Clone, Copy)]
pub(crate) enum Need {
    Read,
    Send,
    Manage,
}

pub(crate) struct AgentToken {
    need: Need,
    claim: Option<CreateClaim>,
}

pub(crate) enum NewsletterList {
    /// A new list with this name.
    New(String),
    /// An existing list, by ID.
    Existing(String),
}

pub(crate) struct CreateNewsletter {
    list: NewsletterList,
    from: String,
    from_name: Option<String>,
    claim: Option<CreateClaim>,
}

pub(crate) struct UpdateNewsletter {
    id: String,
    name: Option<String>,
    from: Option<String>,
    from_name: Change<String>,
}

pub(crate) struct WorkspaceSettings {
    name: Option<String>,
    /// postalAddressText of the address asked for.
    postal_address: Change<String>,
    focus: Change<Vec<String>>,
}

pub(crate) enum Command {
    CreateApiKey(Box<CreateKey>),
    UpdateApiKey(Box<UpdateKey>),
    RevokeApiKey(String),
    CreateAgentToken(Box<AgentToken>),
    RevokeAgentToken(String),
    CreateNewsletter(Box<CreateNewsletter>),
    UpdateNewsletter(Box<UpdateNewsletter>),
    DeleteNewsletter(String),
    UpdateWorkspaceSettings(Box<WorkspaceSettings>),
}

impl Command {
    fn create_claim(&self) -> Option<&CreateClaim> {
        match self {
            Self::CreateApiKey(cmd) => cmd.claim.as_ref(),
            Self::CreateAgentToken(cmd) => cmd.claim.as_ref(),
            Self::CreateNewsletter(cmd) => cmd.claim.as_ref(),
            Self::UpdateApiKey(_)
            | Self::RevokeApiKey(_)
            | Self::RevokeAgentToken(_)
            | Self::UpdateNewsletter(_)
            | Self::DeleteNewsletter(_)
            | Self::UpdateWorkspaceSettings(_) => None,
        }
    }

    /// api/src/app.ts unrestrictedRoute: what a key limited to sender domains is refused before anything else,
    /// an Idempotency-Key's claim included.
    fn gate(&self, key: &KeyRow) -> Result<(), Failure> {
        match self {
            Self::CreateNewsletter(_) | Self::UpdateNewsletter(_) | Self::DeleteNewsletter(_) => {
                auth::require_unrestricted(key, "Newsletters need", &AUDIENCE_WRITE_WORKSPACE)
            }
            Self::UpdateWorkspaceSettings(_) => auth::require_unrestricted(
                key,
                "Workspace settings need",
                &CONFIGURATION_WRITE_WORKSPACE,
            ),
            Self::CreateApiKey(_)
            | Self::UpdateApiKey(_)
            | Self::RevokeApiKey(_)
            | Self::CreateAgentToken(_)
            | Self::RevokeAgentToken(_) => Ok(()),
        }
    }

    /// The handler's own refusals that read nothing: manageKeys, actor(c, 'manage'), and for createAgentToken the
    /// refusal every API key ends at.
    fn authorize(&self, key: &AuthenticatedKey) -> Result<(), Failure> {
        match self {
            Self::CreateApiKey(_) | Self::RevokeApiKey(_) | Self::RevokeAgentToken(_) => {
                auth::require_key_admin(&key.row)
            }
            Self::UpdateApiKey(cmd) => {
                auth::require_key_admin(&key.row)?;
                if key.id == cmd.id {
                    let mut failure = Failure::new(
                        StatusCode::FORBIDDEN,
                        "PERMISSION_DENIED",
                        "A key can't change itself. Change it in the dashboard or with another key that has manage permission. Needs Configuration: write.",
                    );
                    failure.required = Some(&CONFIGURATION_WRITE_ADMIN);
                    return Err(failure);
                }
                Ok(())
            }
            Self::CreateAgentToken(cmd) => {
                match cmd.need {
                    Need::Manage => auth::require_manage(&key.row, &CONFIGURATION_WRITE)?,
                    Need::Send => auth::require_send(&key.row, &CONFIGURATION_WRITE)?,
                    Need::Read => auth::require_read(&key.row, &CONFIGURATION_READ)?,
                }
                Err(auth::agent_token_mint_refusal())
            }
            Self::CreateNewsletter(_) | Self::UpdateNewsletter(_) | Self::DeleteNewsletter(_) => {
                auth::require_manage(&key.row, &AUDIENCE_WRITE)
            }
            Self::UpdateWorkspaceSettings(_) => {
                auth::require_manage(&key.row, &CONFIGURATION_WRITE)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// prepare
// ---------------------------------------------------------------------------

pub(crate) fn prepare(
    target: KeysSettingsTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
) -> Option<Command> {
    match target {
        KeysSettingsTarget::CreateApiKey => create_key_command(body, idempotency_key),
        KeysSettingsTarget::UpdateApiKey(id) => update_key_command(id, body, idempotency_key),
        KeysSettingsTarget::RevokeApiKey(id) => Some(Command::RevokeApiKey(id)),
        KeysSettingsTarget::CreateAgentToken => agent_token_command(body, idempotency_key),
        KeysSettingsTarget::RevokeAgentToken(id) => Some(Command::RevokeAgentToken(id)),
        KeysSettingsTarget::CreateNewsletter => create_newsletter_command(body, idempotency_key),
        KeysSettingsTarget::UpdateNewsletter(id) => update_newsletter_command(id, body),
        KeysSettingsTarget::DeleteNewsletter(id) => Some(Command::DeleteNewsletter(id)),
        KeysSettingsTarget::UpdateWorkspaceSettings => settings_command(body),
    }
}

/// ECMAScript WhiteSpace and LineTerminator, what `String.prototype.trim` removes. Not `char::is_whitespace`: that
/// also holds U+0085, which JavaScript keeps, and not U+FEFF, which JavaScript removes.
fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\u{9}'..='\u{d}'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

/// `String.prototype.trim`.
fn trim_js(text: &str) -> &str {
    text.trim_matches(is_js_space)
}

fn known_keys(map: &Map<String, Value>, allowed: &[&str]) -> bool {
    map.keys().all(|key| allowed.contains(&key.as_str()))
}

/// A key zod reads as `.optional()`: missing is none, and a value the schema refuses refuses the body.
fn optional<T>(
    map: &Map<String, Value>,
    name: &str,
    read: impl FnOnce(&Value) -> Option<T>,
) -> Option<Option<T>> {
    match map.get(name) {
        None => Some(None),
        Some(value) => read(value).map(Some),
    }
}

/// `z.string().trim().min(1).max(max)`: the trimmed text, counted in UTF-16 code units.
fn read_text(value: &Value, max: usize) -> Option<String> {
    let text = trim_js(value.as_str()?);
    (1..=max).contains(&js_len(text)).then(|| text.to_owned())
}

/// api/src/auth/keys.ts KeyPermissions, as written (repeats included).
fn read_permissions(value: &Value) -> Option<Vec<String>> {
    let items = value.as_array()?;
    if !(1..=3).contains(&items.len()) {
        return None;
    }
    items
        .iter()
        .map(|item| {
            let permission = item.as_str()?;
            matches!(permission, "read" | "send" | "manage").then(|| permission.to_owned())
        })
        .collect()
}

/// api/src/auth/keys.ts SenderDomains with at least `min` of them: each trimmed and lowercased. A domain with a
/// letter outside ASCII is TypeScript's to judge (its toLowerCase folds some to ASCII).
fn read_domains(value: &Value, min: usize) -> Option<Vec<String>> {
    let items = value.as_array()?;
    if !(min..=50).contains(&items.len()) {
        return None;
    }
    items
        .iter()
        .map(|item| {
            let domain = trim_js(item.as_str()?).to_ascii_lowercase();
            is_sender_domain(&domain).then_some(domain)
        })
        .collect()
}

/// api/src/auth/keys.ts KeyExpiry, optional: left out, null, or a UTC time as written.
fn read_expiry(value: Option<&Value>) -> Option<Change<String>> {
    match value {
        None => Some(Change::Keep),
        Some(Value::Null) => Some(Change::Clear),
        Some(Value::String(at)) if is_iso_datetime_z(at) => Some(Change::Set(at.clone())),
        Some(_) => None,
    }
}

fn read_address(value: &Value) -> Option<String> {
    let address = value.as_str()?;
    is_valid_mail_address(address).then(|| address.to_owned())
}

fn read_sender_name(value: &Value) -> Option<String> {
    let name = value.as_str()?;
    is_ascii_sender_display_name(name).then(|| name.to_owned())
}

/// `[...new Set(items)]`.
fn unique(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

/// The create middleware hashes the body as parsed. With a key, a body whose canonical form this server can't
/// promise equals JavaScript's is TypeScript's.
fn create_claim(raw: Value, idempotency_key: Option<&str>) -> Option<Option<CreateClaim>> {
    let Some(key) = idempotency_key else {
        return Some(None);
    };
    canonical_json(&raw)?;
    Some(Some(CreateClaim {
        key: key.to_owned(),
        raw,
    }))
}

/// api/src/auth/keys.ts KeyInput, for a workspace key: no senderId, and access left out or `{"type":"workspace"}`.
fn create_key_command(body: &[u8], idempotency_key: Option<&str>) -> Option<Command> {
    let raw: Value = serde_json::from_slice(body).ok()?;
    let map = raw.as_object()?;
    if !known_keys(
        map,
        &["name", "permissions", "domains", "access", "expiresAt"],
    ) {
        return None;
    }
    let name = read_text(map.get("name")?, 100)?;
    let permissions =
        optional(map, "permissions", read_permissions)?.unwrap_or_else(|| vec!["send".to_owned()]);
    let domains = optional(map, "domains", |value| read_domains(value, 0))?.unwrap_or_default();
    if let Some(access) = map.get("access") {
        let access = access.as_object()?;
        if access.len() != 1 || access.get("type").and_then(Value::as_str) != Some("workspace") {
            return None;
        }
    }
    let expires_at = match read_expiry(map.get("expiresAt"))? {
        Change::Set(at) => Some(at),
        Change::Keep | Change::Clear => None,
    };
    let claim = create_claim(raw, idempotency_key)?;
    Some(Command::CreateApiKey(Box::new(CreateKey {
        name,
        permissions,
        domains,
        expires_at,
        claim,
    })))
}

/// api/src/auth/keys.ts KeyUpdate, for a workspace key: no access, and at least one field.
fn update_key_command(id: String, body: &[u8], idempotency_key: Option<&str>) -> Option<Command> {
    let raw: Value = serde_json::from_slice(body).ok()?;
    let map = raw.as_object()?;
    if map.is_empty()
        || !known_keys(
            map,
            &[
                "name",
                "permissions",
                "domains",
                "addDomains",
                "removeDomains",
                "expiresAt",
            ],
        )
    {
        return None;
    }
    let name = optional(map, "name", |value| read_text(value, 100))?;
    let permissions = optional(map, "permissions", read_permissions)?;
    let domains = optional(map, "domains", |value| read_domains(value, 0))?;
    let add_domains = optional(map, "addDomains", |value| read_domains(value, 1))?;
    let remove_domains = optional(map, "removeDomains", |value| read_domains(value, 1))?;
    let expires_at = read_expiry(map.get("expiresAt"))?;
    let claim = match idempotency_key {
        None => None,
        Some(key) => {
            // idempotent() hashes the input as zod returned it: the fields sent, each as validated.
            let mut input = Map::new();
            if let Some(name) = &name {
                input.insert("name".to_owned(), json!(name));
            }
            if let Some(permissions) = &permissions {
                input.insert("permissions".to_owned(), json!(permissions));
            }
            if let Some(domains) = &domains {
                input.insert("domains".to_owned(), json!(domains));
            }
            if let Some(add) = &add_domains {
                input.insert("addDomains".to_owned(), json!(add));
            }
            if let Some(remove) = &remove_domains {
                input.insert("removeDomains".to_owned(), json!(remove));
            }
            match &expires_at {
                Change::Keep => {}
                Change::Clear => {
                    input.insert("expiresAt".to_owned(), Value::Null);
                }
                Change::Set(at) => {
                    input.insert("expiresAt".to_owned(), json!(at));
                }
            }
            Some(DirectClaim {
                key: key.to_owned(),
                hash: request_hash(&Value::Object(input))?,
            })
        }
    };
    Some(Command::UpdateApiKey(Box::new(UpdateKey {
        id,
        name,
        permissions,
        domains,
        add_domains,
        remove_domains,
        expires_at,
        claim,
    })))
}

/// createAgentToken's body (strict). An API key is refused whatever it asks for; the body decides only which
/// permission the refusal names first.
fn agent_token_command(body: &[u8], idempotency_key: Option<&str>) -> Option<Command> {
    let raw: Value = serde_json::from_slice(body).ok()?;
    let map = raw.as_object()?;
    if !known_keys(
        map,
        &["permissions", "expiresInSeconds", "domains", "purpose"],
    ) {
        return None;
    }
    let permissions = read_permissions(map.get("permissions")?)?;
    if permissions.first().map(String::as_str) != Some("read")
        || unique(&permissions).len() != permissions.len()
    {
        return None;
    }
    // A whole number written with a fraction or an exponent (30.0, 3e2) is TypeScript's to read.
    let seconds = map.get("expiresInSeconds")?.as_i64()?;
    if !(30..=86_400).contains(&seconds) {
        return None;
    }
    optional(map, "domains", |value| read_domains(value, 0))?;
    read_text(map.get("purpose")?, 200)?;
    let held = |permission: &str| permissions.iter().any(|asked| asked == permission);
    let need = if held("manage") {
        Need::Manage
    } else if held("send") {
        Need::Send
    } else {
        Need::Read
    };
    let claim = create_claim(raw, idempotency_key)?;
    Some(Command::CreateAgentToken(Box::new(AgentToken {
        need,
        claim,
    })))
}

/// api/src/campaigns/newsletters.ts CreateInput: exactly one of name (a new list) or listId (an existing one).
fn create_newsletter_command(body: &[u8], idempotency_key: Option<&str>) -> Option<Command> {
    let raw: Value = serde_json::from_slice(body).ok()?;
    let map = raw.as_object()?;
    let list = match (map.get("name"), map.get("listId")) {
        (Some(name), None) => {
            if !known_keys(map, &["name", "from", "fromName"]) {
                return None;
            }
            NewsletterList::New(read_text(name, 200)?)
        }
        (None, Some(list_id)) => {
            if !known_keys(map, &["listId", "from", "fromName"]) {
                return None;
            }
            let list_id = list_id.as_str()?;
            if !(1..=120).contains(&js_len(list_id)) {
                return None;
            }
            NewsletterList::Existing(list_id.to_owned())
        }
        _ => return None,
    };
    let from = read_address(map.get("from")?)?;
    let from_name = optional(map, "fromName", read_sender_name)?;
    let claim = create_claim(raw, idempotency_key)?;
    Some(Command::CreateNewsletter(Box::new(CreateNewsletter {
        list,
        from,
        from_name,
        claim,
    })))
}

/// api/src/campaigns/newsletters.ts UpdateInput (strict; every field optional, fromName nullable).
fn update_newsletter_command(id: String, body: &[u8]) -> Option<Command> {
    let raw: Value = serde_json::from_slice(body).ok()?;
    let map = raw.as_object()?;
    if !known_keys(map, &["name", "from", "fromName"]) {
        return None;
    }
    let name = optional(map, "name", |value| read_text(value, 200))?;
    let from = optional(map, "from", read_address)?;
    let from_name = match map.get("fromName") {
        None => Change::Keep,
        Some(Value::Null) => Change::Clear,
        Some(value) => Change::Set(read_sender_name(value)?),
    };
    Some(Command::UpdateNewsletter(Box::new(UpdateNewsletter {
        id,
        name,
        from,
        from_name,
    })))
}

/// api/src/sending/outbound-content.ts POSTAL_CONTROL.
fn is_postal_control(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{8}'
            | '\u{b}'
            | '\u{c}'
            | '\u{e}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// api/src/sending/outbound-content.ts PostalAddress, then postalAddressText: each line trimmed, empty ones dropped.
/// A line break of any kind only ever separates lines, so `\r\n` needs no reading of its own.
fn read_postal_address(value: &str) -> Option<String> {
    let trimmed = trim_js(value);
    if !(1..=300).contains(&js_len(trimmed)) {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '<' | '>') || is_postal_control(c))
    {
        return None;
    }
    let lines: Vec<&str> = trimmed
        .split(['\r', '\n'])
        .map(trim_js)
        .filter(|line| !line.is_empty())
        .collect();
    (lines.len() <= 6).then(|| lines.join("\n"))
}

/// api/src/auth/workspace-focus.ts WORKSPACE_FOCUS, each at most once.
fn read_focus(value: &Value) -> Option<Vec<String>> {
    let items = value.as_array()?;
    if items.len() > 5 {
        return None;
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let focus = item.as_str()?;
        if !matches!(
            focus,
            "marketing" | "newsletter" | "developer" | "agents" | "personal"
        ) || out.iter().any(|seen| seen == focus)
        {
            return None;
        }
        out.push(focus.to_owned());
    }
    Some(out)
}

/// api/src/domains/routes.ts UpdateWorkspaceSettings. TypeScript drops a key it doesn't know; here such a body is
/// TypeScript's.
fn settings_command(body: &[u8]) -> Option<Command> {
    let raw: Value = serde_json::from_slice(body).ok()?;
    let map = raw.as_object()?;
    if map.is_empty() || !known_keys(map, &["name", "postalAddress", "focus"]) {
        return None;
    }
    let name = optional(map, "name", |value| read_text(value, 120))?;
    let postal_address = match map.get("postalAddress") {
        None => Change::Keep,
        Some(Value::Null) => Change::Clear,
        Some(value) => Change::Set(read_postal_address(value.as_str()?)?),
    };
    let focus = match map.get("focus") {
        None => Change::Keep,
        Some(Value::Null) => Change::Clear,
        Some(value) => Change::Set(read_focus(value)?),
    };
    Some(Command::UpdateWorkspaceSettings(Box::new(
        WorkspaceSettings {
            name,
            postal_address,
            focus,
        },
    )))
}

// ---------------------------------------------------------------------------
// execute
// ---------------------------------------------------------------------------

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    cmd.gate(&key.row)?;
    // The create middleware claims an Idempotency-Key before the handler judges its caller; without one the
    // handler's refusals come first and nothing is opened for them.
    if cmd.create_claim().is_none() {
        cmd.authorize(key)?;
    }
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran = run(&mut tx, settings, key, path, cmd, audit).await;
    match ran {
        Ok(ok) => {
            tx.commit().await?;
            conn.recycle();
            Ok(ok)
        }
        Err(err) => {
            if tx.rollback().await {
                conn.recycle();
            }
            Err(err)
        }
    }
}

async fn run(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let mut claimed: Option<IdempotencyScope<'_>> = None;
    if let Some(claim) = cmd.create_claim() {
        let scope = IdempotencyScope {
            workspace_id: workspace,
            actor_key_id: &key.id,
            path,
            key: &claim.key,
        };
        let hash = create_middleware_hash(&claim.raw, &key.row).ok_or_else(Failure::internal)?;
        if let ClaimOutcome::Replayed(stored) = claim_idempotency(tx, &scope, &hash).await? {
            return replayed_create(stored, path);
        }
        cmd.authorize(key)?;
        claimed = Some(scope);
    }
    let body = match &cmd {
        Command::CreateApiKey(cmd) => create_api_key(tx, settings, key, audit, cmd).await?,
        Command::UpdateApiKey(cmd) => update_api_key(tx, settings, key, path, audit, cmd).await?,
        Command::RevokeApiKey(id) => revoke_api_key(tx, key, audit, id).await?,
        // authorize refuses every key that reaches here.
        Command::CreateAgentToken(_) => return Err(auth::agent_token_mint_refusal()),
        Command::RevokeAgentToken(id) => revoke_agent_token(tx, key, audit, id).await?,
        Command::CreateNewsletter(cmd) => create_newsletter(tx, settings, key, cmd).await?,
        Command::UpdateNewsletter(cmd) => update_newsletter(tx, settings, key, cmd).await?,
        Command::DeleteNewsletter(id) => delete_newsletter(tx, key, id).await?,
        Command::UpdateWorkspaceSettings(cmd) => {
            update_workspace_settings(tx, settings, key, audit, cmd).await?
        }
    };
    if let Some(scope) = &claimed {
        complete_create_idempotency(tx, scope, StatusCode::CREATED, &body).await?;
    }
    Ok(WriteOk::json(body))
}

// ---------------------------------------------------------------------------
// JSON as TypeScript writes it
// ---------------------------------------------------------------------------

fn to_json<T: Serialize>(value: &T) -> Result<String, Failure> {
    serde_json::to_string(value).map_err(|_| Failure::internal())
}

/// `{ ...object, name: value, … }`: the fields after an object's own, each value already JSON.
fn extend_object(mut object: String, fields: &[(&str, &str)]) -> Result<String, Failure> {
    if !object.starts_with('{') || object.pop() != Some('}') {
        return Err(Failure::internal());
    }
    for (name, value) in fields {
        if object.len() > 1 {
            object.push(',');
        }
        object.push('"');
        object.push_str(name);
        object.push_str("\":");
        object.push_str(value);
    }
    object.push('}');
    Ok(object)
}

/// `JSON.stringify` of a value read back from jsonb: an object's keys in the order Postgres keeps them (shorter
/// first, then bytewise; array indexes first, as JavaScript orders them), not the order serde_json holds them in.
fn write_stored(value: &Value, out: &mut String) -> Result<(), Failure> {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<String> = map.keys().cloned().collect();
            sort_js_jsonb_keys(&mut keys);
            out.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&to_json(key)?);
                out.push(':');
                write_stored(map.get(key).ok_or_else(Failure::internal)?, out)?;
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_stored(item, out)?;
            }
            out.push(']');
        }
        Value::Number(number) if number.is_f64() => {
            let text = number.as_f64().and_then(js_number);
            out.push_str(&text.ok_or_else(Failure::internal)?);
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            out.push_str(&to_json(value)?);
        }
    }
    Ok(())
}

fn stored_json(value: &Value) -> Result<String, Failure> {
    let mut out = String::new();
    write_stored(value, &mut out)?;
    Ok(out)
}

/// The create middleware's answer to a repeated Idempotency-Key: the stored body as `c.json` writes it.
fn replayed_create(stored: Value, path: &str) -> Result<WriteOk, Failure> {
    let ok = unwrap_create_replay(stored, path, StatusCode::CREATED)?;
    let body: Value = serde_json::from_str(&ok.body).map_err(|_| Failure::internal())?;
    Ok(WriteOk {
        body: stored_json(&body)?,
        headers: ok.headers,
    })
}

// ---------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------

/// A row of api_keys, as createApiKey and updateApiKey read it back.
struct StoredKey {
    id: String,
    name: String,
    permissions: Vec<String>,
    domains: Vec<String>,
    prefix: String,
    created_at: String,
    last_used_at: Option<String>,
    revoked_at: Option<String>,
    expires_at: Option<String>,
    agent_setup_id: Option<String>,
    agent_client: Option<String>,
    sender_id: Option<String>,
}

fn stored_key(row: &Row) -> Result<StoredKey, Failure> {
    Ok(StoredKey {
        id: column(row, "id")?,
        name: column(row, "name")?,
        permissions: list(row, "permissions")?,
        domains: list(row, "domains")?,
        prefix: column(row, "prefix")?,
        created_at: column(row, "created_at")?,
        last_used_at: column(row, "last_used_at")?,
        revoked_at: column(row, "revoked_at")?,
        expires_at: column(row, "expires_at")?,
        agent_setup_id: column(row, "agent_setup_id")?,
        agent_client: column(row, "agent_client")?,
        sender_id: column(row, "sender_id")?,
    })
}

/// api/src/auth/keys.ts workspaceAccess.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceAccess {
    #[serde(rename = "type")]
    kind: &'static str,
    address_ids: Option<Vec<String>>,
    inbox_id: Option<String>,
    mail: Vec<String>,
    created_inbox_ids: Vec<String>,
}

#[derive(Serialize)]
struct Agent {
    client: Option<String>,
}

/// api/src/auth/keys.ts keyView, in the order it writes a key. approval, lastChange and a new key's secret follow.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyView {
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_id: Option<String>,
    id: String,
    name: String,
    permissions: Vec<String>,
    domains: Vec<String>,
    prefix: String,
    created_at: String,
    last_used_at: Option<String>,
    revoked_at: Option<String>,
    access: WorkspaceAccess,
    expires_at: Option<String>,
    agent: Option<Agent>,
}

fn key_view(key: StoredKey, senders: bool) -> Result<KeyView, Failure> {
    let agent = key
        .agent_setup_id
        .filter(|setup| !setup.is_empty())
        .map(|_| Agent {
            client: key.agent_client,
        });
    Ok(KeyView {
        sender_id: key.sender_id.filter(|sender| senders && !sender.is_empty()),
        created_at: iso_req(&key.created_at)?,
        last_used_at: iso_opt(key.last_used_at.as_deref())?,
        revoked_at: iso_opt(key.revoked_at.as_deref())?,
        expires_at: iso_opt(key.expires_at.as_deref())?,
        id: key.id,
        name: key.name,
        permissions: key.permissions,
        domains: key.domains,
        prefix: key.prefix,
        access: WorkspaceAccess {
            kind: "workspace",
            address_ids: None,
            inbox_id: None,
            mail: Vec::new(),
            created_inbox_ids: Vec::new(),
        },
        agent,
    })
}

/// api/src/auth/keys.ts askedExpiry, for a time asked for: refused unless it is to come, then as toISOString writes it.
fn asked_expiry(at: &str) -> Result<String, Failure> {
    let ms = clock::ms_from_iso(at).ok_or_else(Failure::internal)?;
    if ms <= clock::unix_ms() {
        let mut failure = Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
            "Choose a time to come, or null so the key never expires. To end a key now, revoke it.",
        );
        failure.field = Some("expiresAt");
        return Err(failure);
    }
    clock::iso(ms).ok_or_else(Failure::internal)
}

/// api/src/auth/keys.ts holdKeyAdmin, for the calling API key: key administration judged again on the key as it is
/// now, which stays so until commit.
async fn hold_caller(tx: &mut WriteTx<'_>, key: &AuthenticatedKey) -> Result<(), Failure> {
    let rows = tx
        .query(&W2_LOCK_CALLER_KEY, &[&key.id, &key.row.workspace_id])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(Failure::unauthorized(
            "The API key behind this request was revoked or changed while this request ran. Nothing was changed.",
        ));
    };
    let now = KeyRow {
        workspace_id: key.row.workspace_id.clone(),
        permissions: list(row, "permissions")?,
        domains: list(row, "domains")?,
        grant_id: None,
        sender_id: None,
        agent_setup: key.row.agent_setup,
        expires_at: None,
        revoked_at: None,
        revoked_via: None,
        ended: false,
        max_requests: key.row.max_requests,
        used: key.row.used,
        mail: Ok(None),
    };
    auth::require_key_admin(&now)
}

/// api/src/auth/keys.ts createApiKey, for a workspace key: the key and its audit row in one transaction. The secret
/// is answered once and never stored.
async fn create_api_key(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    cmd: &CreateKey,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let expires_at = cmd.expires_at.as_deref().map(asked_expiry).transpose()?;
    let secret = random_secret("nm_")?;
    // brand.ts shownPrefix: the kind's prefix and the first 8 characters after it; the audit row keeps 9 in all.
    let prefix = secret.get(..11).ok_or_else(Failure::internal)?;
    let audit_prefix = prefix.get(..9).ok_or_else(Failure::internal)?;
    hold_caller(tx, key).await?;
    let id = new_id("key");
    let hash = auth::digest(&secret);
    let rows = tx
        .query(
            &W2_INSERT_API_KEY,
            &[
                &id,
                &workspace,
                &cmd.name,
                &Json(&cmd.permissions),
                &Json(&cmd.domains),
                &expires_at,
                &hash,
                &prefix,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let stored = stored_key(rows.first().ok_or_else(Failure::internal)?)?;
    let mut after = Map::new();
    after.insert("name".to_owned(), json!(cmd.name));
    after.insert("permissions".to_owned(), json!(cmd.permissions));
    after.insert("domains".to_owned(), json!(cmd.domains));
    if let Some(at) = &expires_at {
        after.insert("expiresAt".to_owned(), json!(at));
    }
    after.insert("prefix".to_owned(), json!(audit_prefix));
    let at_text = record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "api_key.create",
        Some("api_key"),
        Some(id.as_str()),
        &json!({ "after": after }),
    )
    .await
    .map_err(map_db_error)?;
    // lastChanges reads the key's newest audit row, which is the one just written. No approval stands behind a key
    // this module answers, so the new key is tied to none.
    let change: StoredLastChange = serde_json::from_value(json!({
        "atText": at_text,
        "action": "api_key.create",
        "actorType": "api_key",
        "actorId": key.id,
        "actorLabel": null,
        "actorEmail": null,
    }))
    .map_err(|_| Failure::internal())?;
    let view = to_json(&key_view(stored, settings.senders)?)?;
    let change = to_json(&last_change(change)?)?;
    let secret = to_json(&secret)?;
    extend_object(
        view,
        &[
            ("approval", "null"),
            ("lastChange", change.as_str()),
            ("secret", secret.as_str()),
        ],
    )
}

/// api/src/auth/keys.ts nextDomains: the sender domains an update leaves a workspace key.
fn next_domains(current: &[String], cmd: &UpdateKey) -> Result<Vec<String>, Failure> {
    let refusal = |code: &'static str, message: &'static str, field: &'static str| {
        let mut failure = Failure::new(StatusCode::UNPROCESSABLE_ENTITY, code, message);
        failure.field = Some(field);
        failure
    };
    let add = cmd.add_domains.as_deref().unwrap_or_default();
    let remove = cmd.remove_domains.as_deref().unwrap_or_default();
    if cmd.domains.is_some() && (!add.is_empty() || !remove.is_empty()) {
        return Err(refusal(
            "VALIDATION_FAILED",
            "Replace the domains with domains, or add and remove some; not both.",
            "domains",
        ));
    }
    if add.iter().any(|domain| remove.contains(domain)) {
        return Err(refusal(
            "VALIDATION_FAILED",
            "A domain can't be both added and removed.",
            "removeDomains",
        ));
    }
    if let Some(domains) = &cmd.domains {
        return Ok(unique(domains));
    }
    if current.is_empty() {
        if !remove.is_empty() {
            return Err(refusal(
                "DOMAIN_SCOPE_REQUIRED",
                "This key sends from every domain. Set domains to the ones it keeps.",
                "removeDomains",
            ));
        }
        return Ok(Vec::new());
    }
    let mut joined = current.to_vec();
    joined.extend_from_slice(add);
    let next: Vec<String> = unique(&joined)
        .into_iter()
        .filter(|domain| !remove.contains(domain))
        .collect();
    if next.is_empty() {
        return Err(refusal(
            "DOMAIN_SCOPE_REQUIRED",
            "Removing its last domain would let this key send from every domain. Keep one, or set domains: [] for all of them.",
            "removeDomains",
        ));
    }
    if next.len() > 50 {
        return Err(refusal(
            "VALIDATION_FAILED",
            "A key is limited to at most 50 domains. Use a key for all domains instead.",
            "addDomains",
        ));
    }
    Ok(next)
}

async fn lock_target_key(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
) -> Result<Option<StoredKey>, Failure> {
    let rows = tx
        .query(&W2_LOCK_TARGET_KEY, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    rows.first().map(stored_key).transpose()
}

/// api/src/auth/keys.ts updateWorkspaceKey: a workspace key's name, permissions, sender domains and expiry, in
/// place, with its audit row. A change that changes nothing writes nothing.
async fn change_workspace_key(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    cmd: &UpdateKey,
) -> Result<KeyView, Failure> {
    let workspace = key.row.workspace_id.as_str();
    // holdKeyAdmin's one lock order for every key write: the calling key and the key being changed, by ascending ID.
    let target = if key.id.as_str() < cmd.id.as_str() {
        hold_caller(tx, key).await?;
        lock_target_key(tx, workspace, &cmd.id).await?
    } else {
        let target = lock_target_key(tx, workspace, &cmd.id).await?;
        hold_caller(tx, key).await?;
        target
    };
    let Some(row) = target else {
        return Err(not_found("API key"));
    };
    if row.revoked_at.as_deref().is_some_and(|at| !at.is_empty()) {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "KEY_INACTIVE",
            "This key was revoked or has ended, so it can't be changed. Create a new key instead.",
        ));
    }
    let scoped = cmd.permissions.is_some()
        || cmd.domains.is_some()
        || cmd.add_domains.is_some()
        || cmd.remove_domains.is_some();
    if let Some(sender) = row.sender_id.as_deref().filter(|sender| !sender.is_empty())
        && scoped
    {
        let mut failure = Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "SENDER_KEY_FIXED",
            format!(
                "This key is made for sender {sender}: it only sends, from that sender\u{2019}s domains (updateSender domains). Its name and expiry can change."
            ),
        );
        failure.field = Some(if cmd.permissions.is_some() {
            "permissions"
        } else {
            "domains"
        });
        return Err(failure);
    }
    let before_expiry = iso_opt(row.expires_at.as_deref())?;
    let expires_at = match &cmd.expires_at {
        Change::Keep => before_expiry.clone(),
        Change::Clear => None,
        Change::Set(at) => Some(asked_expiry(at)?),
    };
    let name = cmd.name.clone().unwrap_or_else(|| row.name.clone());
    let permissions = match &cmd.permissions {
        Some(asked) => unique(asked),
        None => row.permissions.clone(),
    };
    let domains = next_domains(&row.domains, cmd)?;
    if name == row.name
        && permissions == row.permissions
        && domains == row.domains
        && expires_at == before_expiry
    {
        return key_view(row, settings.senders);
    }
    let rows = tx
        .query(
            &W2_UPDATE_API_KEY,
            &[
                &row.id,
                &name,
                &Json(&permissions),
                &Json(&domains),
                &expires_at,
                &workspace,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let updated = stored_key(rows.first().ok_or_else(Failure::internal)?)?;
    // keySummary of the row before and after; an expiry of null is left out of the stored summary.
    let summary = json!({
        "before": { "name": row.name, "permissions": row.permissions, "domains": row.domains, "expiresAt": before_expiry },
        "after": { "name": name, "permissions": permissions, "domains": domains, "expiresAt": expires_at },
    });
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "api_key.update",
        Some("api_key"),
        Some(row.id.as_str()),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    key_view(updated, settings.senders)
}

/// api/src/auth/keys.ts updateApiKey, for a workspace key. An Idempotency-Key is idempotent()'s own: claimed in
/// the transaction that writes, the view stored as it is, and a repeat answered with the stored view and the
/// key's approval and last change as they are now (no Idempotent-Replayed header).
async fn update_api_key(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    audit: &AuditMeta,
    cmd: &UpdateKey,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    // routes.rs hands this over only with PUBLIC_URL set (Target::supported_by).
    let public_url = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let scope = cmd.claim.as_ref().map(|claim| IdempotencyScope {
        workspace_id: workspace,
        actor_key_id: &key.id,
        path,
        key: &claim.key,
    });
    let mut replayed = None;
    if let (Some(scope), Some(claim)) = (&scope, &cmd.claim)
        && let ClaimOutcome::Replayed(stored) = claim_idempotency(tx, scope, &claim.hash).await?
    {
        replayed = Some(stored);
    }
    let view = match replayed {
        Some(stored) => stored_json(&stored)?,
        None => {
            let view = change_workspace_key(tx, settings, key, audit, cmd).await?;
            if let Some(scope) = &scope {
                let stored = serde_json::to_value(&view).map_err(|_| Failure::internal())?;
                complete_direct_idempotency(tx, scope, &stored).await?;
            }
            to_json(&view)?
        }
    };
    let policy = receiving_policy(settings, public_url);
    let rows = tx
        .query(&W2_KEY_TRAIL, &[&workspace, &cmd.id, &policy])
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let tie: Option<Json<Approval>> = column(row, "approval")?;
    let tie = match tie {
        Some(Json(tie)) => to_json(&approval(tie)?)?,
        None => "null".to_owned(),
    };
    let change: Option<Json<StoredLastChange>> = column(row, "last_change")?;
    let change = match change {
        Some(Json(change)) => to_json(&last_change(change)?)?,
        None => "null".to_owned(),
    };
    extend_object(
        view,
        &[("approval", tie.as_str()), ("lastChange", change.as_str())],
    )
}

#[derive(Serialize)]
struct Revoked<'a> {
    id: &'a str,
    revoked: bool,
}

/// api/src/auth/keys.ts revokeApiKey: a workspace key, or a key limited to addresses or an inbox (`mbk_`). A repeated
/// revoke keeps the first time and writes no second audit row.
async fn revoke_api_key(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    if id.starts_with("mbk_") {
        return revoke_limited_key(tx, key, audit, id).await;
    }
    let request_id = audit.request_id.to_string();
    let rows = tx
        .query(
            &W2_REVOKE_API_KEY,
            &[
                &id,
                &workspace,
                &key.id,
                &request_id,
                &audit.ip_network,
                &audit.user_agent,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("API key"));
    };
    let revoked: String = column(row, "id")?;
    to_json(&Revoked {
        id: &revoked,
        revoked: true,
    })
}

/// api/src/mailbox/inboxes/address-keys.ts revokeLimitedKey.
async fn revoke_limited_key(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&W2_LOCK_LIMITED_KEY, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("API key"));
    };
    let stored: String = column(row, "id")?;
    if !column::<bool>(row, "revoked")? {
        let name: String = column(row, "name")?;
        let inbox_id: Option<String> = column(row, "inbox_id")?;
        let address_ids: Option<Value> = column(row, "mailbox_ids")?;
        let mail: Value = column(row, "permissions")?;
        let now = clock::now_iso();
        tx.query(&W2_REVOKE_LIMITED_KEY, &[&stored, &now, &workspace])
            .await
            .map_err(map_db_error)?;
        // limitedAccess of the row: an inbox key when it names one (an empty ID is none, as JavaScript reads it).
        let kind = if inbox_id.as_deref().is_some_and(|inbox| !inbox.is_empty()) {
            "inbox"
        } else {
            "addresses"
        };
        let summary = json!({
            "before": { "name": name, "access": { "type": kind, "addressIds": address_ids, "inboxId": inbox_id, "mail": mail } },
        });
        record_audit(
            tx,
            workspace,
            &key.id,
            audit,
            "api_key.revoke",
            Some("api_key"),
            Some(stored.as_str()),
            &summary,
        )
        .await
        .map_err(map_db_error)?;
    }
    to_json(&Revoked {
        id: &stored,
        revoked: true,
    })
}

// ---------------------------------------------------------------------------
// Agent tokens
// ---------------------------------------------------------------------------

/// api/src/auth/keys.ts revokeAgentToken.
async fn revoke_agent_token(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let request_id = audit.request_id.to_string();
    let rows = tx
        .query(
            &W2_REVOKE_AGENT_TOKEN,
            &[
                &workspace,
                &id,
                &key.id,
                &request_id,
                &audit.ip_network,
                &audit.user_agent,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("Agent token"));
    };
    let revoked: String = column(row, "id")?;
    to_json(&Revoked {
        id: &revoked,
        revoked: true,
    })
}

// ---------------------------------------------------------------------------
// Newsletters
// ---------------------------------------------------------------------------

/// api/src/campaigns/newsletters.ts Newsletter, in the order view writes it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NewsletterView {
    id: String,
    name: String,
    from: String,
    from_name: Option<String>,
    url: String,
    created_at: String,
}

/// `new URL('/newsletters/' + encodeURIComponent(id), publicUrl).href`. The URL parser resolves an ID that is one
/// or two dots as a path segment (reads/content_analytics.rs dashboard_url).
fn newsletter_url(settings: &Owned, id: &str) -> Result<String, Failure> {
    let origin = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    Ok(match id {
        "." => format!("{origin}/newsletters/"),
        ".." => format!("{origin}/"),
        _ => format!("{origin}/newsletters/{}", encode_uri_component(id)),
    })
}

fn newsletter_view(settings: &Owned, row: &Row) -> Result<String, Failure> {
    let id: String = column(row, "id")?;
    let from: Option<String> = column(row, "newsletter_from")?;
    let created_at: String = column(row, "created_at")?;
    to_json(&NewsletterView {
        url: newsletter_url(settings, &id)?,
        id,
        name: column(row, "name")?,
        from: from.ok_or_else(Failure::internal)?,
        from_name: column(row, "newsletter_from_name")?,
        created_at: iso_req(&created_at)?,
    })
}

/// api/src/campaigns/newsletters.ts createNewsletter: a new list that is a newsletter, or an existing list made one
/// (its reader count is queued only when this request converted it).
async fn create_newsletter(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    cmd: &CreateNewsletter,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let list_id = match &cmd.list {
        NewsletterList::New(name) => {
            let id = new_id("lst");
            let rows = tx
                .query(
                    &W2_INSERT_NEWSLETTER,
                    &[&id, &workspace, name, &cmd.from, &cmd.from_name],
                )
                .await
                .map_err(map_db_error)?;
            return newsletter_view(settings, rows.first().ok_or_else(Failure::internal)?);
        }
        NewsletterList::Existing(list_id) => list_id,
    };
    let now = clock::now_iso();
    let rows = tx
        .query(
            &W2_CONVERT_NEWSLETTER,
            &[&workspace, list_id, &cmd.from, &cmd.from_name, &now],
        )
        .await
        .map_err(map_db_error)?;
    if let Some(row) = rows.first() {
        return newsletter_view(settings, row);
    }
    let found = tx
        .query(&W2_FIND_LIST, &[&workspace, list_id])
        .await
        .map_err(map_db_error)?;
    if found.is_empty() {
        return Err(not_found("List"));
    }
    let mut failure = Failure::new(
        StatusCode::CONFLICT,
        "NEWSLETTER_EXISTS",
        "This list is already a newsletter. Change its sender with updateNewsletter.",
    );
    failure.field = Some("listId");
    Err(failure)
}

/// api/src/campaigns/newsletters.ts updateNewsletter: the fields sent, and the list's updated_at.
async fn update_newsletter(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    cmd: &UpdateNewsletter,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let now = clock::now_iso();
    let rows = tx
        .query(
            &W2_UPDATE_NEWSLETTER,
            &[
                &workspace,
                &cmd.id,
                &cmd.name,
                &cmd.from,
                &cmd.from_name.asked(),
                &cmd.from_name.value(),
                &now,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("Newsletter"));
    };
    newsletter_view(settings, row)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NewsletterDeleted<'a> {
    id: &'a str,
    deleted: bool,
    list_id: &'a str,
}

/// api/src/campaigns/newsletters.ts deleteNewsletter: the list stops being a newsletter and stays.
async fn delete_newsletter(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let now = clock::now_iso();
    let rows = tx
        .query(&W2_DELETE_NEWSLETTER, &[&workspace, &id, &now])
        .await
        .map_err(map_db_error)?;
    if rows.is_empty() {
        return Err(not_found("Newsletter"));
    }
    to_json(&NewsletterDeleted {
        id,
        deleted: true,
        list_id: id,
    })
}

// ---------------------------------------------------------------------------
// Workspace settings
// ---------------------------------------------------------------------------

/// api/src/domains/routes.ts settingsSchema, in the order the handler writes it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SettingsView {
    name: String,
    postal_address: Option<String>,
    required_notices: bool,
    focus: Option<Vec<String>>,
}

/// api/src/domains/routes.ts updateWorkspaceSettings: the change and its audit row in one statement, as TypeScript
/// writes them. `before` is read by the statement; `after` and `fields` are redacted here as auditInsert redacts them.
async fn update_workspace_settings(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    cmd: &WorkspaceSettings,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let set_address = cmd.postal_address.asked();
    let address = cmd.postal_address.value();
    let set_focus = cmd.focus.asked();
    let focus = cmd.focus.value();
    let mut fields: Vec<&str> = Vec::new();
    let mut after = Map::new();
    if let Some(name) = &cmd.name {
        fields.push("name");
        after.insert("name".to_owned(), json!(name));
    }
    if set_address {
        fields.push("postalAddress");
        let text = address.map_or("", String::as_str);
        after.insert("postalAddress".to_owned(), json!(text));
    }
    if set_focus {
        fields.push("focus");
        after.insert("focus".to_owned(), json!(focus));
    }
    let after = redact_summary(&Value::Object(after), 0);
    let statement = if settings.multi_tenant {
        &W2_SETTINGS_HOSTED
    } else {
        &W2_SETTINGS_SELF_HOSTED
    };
    let request_id = audit.request_id.to_string();
    let rows = tx
        .query(
            statement,
            &[
                &workspace,
                &cmd.name,
                &set_address,
                &address,
                &set_focus,
                &focus,
                &key.id,
                &Json(&after),
                &Json(&fields),
                &request_id,
                &audit.ip_network,
                &audit.user_agent,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let view = match rows.first() {
        Some(row) => {
            let name: Option<String> = column(row, "name")?;
            let required_notices: Option<bool> = column(row, "required_notices")?;
            SettingsView {
                name: name
                    .or_else(|| cmd.name.clone())
                    .unwrap_or_else(|| "Nightmail".to_owned()),
                postal_address: column(row, "postal_address")?,
                required_notices: required_notices.unwrap_or(false),
                focus: column(row, "focus")?,
            }
        }
        // A hosted workspace whose row is gone: nothing was changed or recorded, and the defaults are answered.
        None => SettingsView {
            name: cmd.name.clone().unwrap_or_else(|| "Nightmail".to_owned()),
            postal_address: None,
            required_notices: false,
            focus: None,
        },
    };
    to_json(&view)
}
