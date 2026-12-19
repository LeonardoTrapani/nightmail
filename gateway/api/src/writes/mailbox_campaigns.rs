//! R5a `w4`: campaign templates, agent inboxes and inbox folders (8 operations).
//!
//! - `createCampaignTemplate`, `setCampaignTemplateArchived`, `deleteCampaignTemplate`
//!   (`api/src/sending/templates.ts`, `manageTemplates`: manage first, then no sender-domain limit).
//! - `updateInbox`, `deleteInbox` (`api/src/mailbox/inboxes/routes.ts`) and `createInboxFolder`,
//!   `updateInboxFolder`, `deleteInboxFolder` (`api/src/mailbox/inboxes/folders.ts`), all behind
//!   `mailboxAuth` (`api/src/mailbox/routes.ts`): an ordinary API key reaches them only as the workspace's
//!   administrator (unrestricted manage), so `inboxVisible` is the workspace and the live-inbox test alone.
//!
//! Every statement is scoped to the key's workspace and runs in one transaction; a refusal rolls it back,
//! which also releases an Idempotency-Key the request claimed (TypeScript releases a refused create's key).

use axum::http::StatusCode;
use serde_json::{Map, Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::{Json, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, WriteTx, column};
use crate::reads::audience_campaigns::js_json;
use crate::reads::content_analytics::{StoredTemplate, template_view};
use crate::reads::{iso_req, not_found};
use crate::respond::{
    AUDIENCE_WRITE, AUDIENCE_WRITE_WORKSPACE, Failure, INBOXES_WRITE, INBOXES_WRITE_WORKSPACE,
    RECEIVED_MAIL_WRITE, RECEIVED_MAIL_WRITE_WORKSPACE,
};
use crate::writes::{
    AuditMeta, AuthenticatedKey, ClaimOutcome, IdempotencyScope, MailboxCampaignsTarget, WriteOk,
    begin_tx, canonical_json, claim_idempotency, complete_create_idempotency,
    create_middleware_hash, is_iso_datetime_z, js_len, js_trim, map_db_error, new_id, record_audit,
    unwrap_create_replay, value_has_nul,
};

/// `restrictedArea` of every `/v1/inboxes` path.
const MAIL_AREA: &str = "Received mail and inboxes need";

/// `metadata`'s bound: `Buffer.byteLength(JSON.stringify(x)) <= 16384`.
const MAX_METADATA_BYTES: usize = 16_384;

/// How deep owned `metadata` nests. TypeScript has no such bound; `reads::js_json` answers the inbox's view
/// down to 64 levels, so anything near that is left to TypeScript.
const MAX_METADATA_DEPTH: usize = 32;

/// A `campaign_templates` row as `reads::content_analytics::StoredTemplate` reads it.
macro_rules! template_item {
    () => {
        "jsonb_build_object('id', id, 'revision', revision, 'draft', draft, 'published', published, \
         'publishedRevision', published_revision, 'archivedAt', archived_at::text, \
         'createdAt', created_at::text, 'updatedAt', updated_at::text) AS item"
    };
}

/// `agentInbox(v)` for a workspace administrator: `inboxVisible` without `mailboxIds`, and `kind='inbox'`.
macro_rules! agent_inbox {
    () => {
        "b.workspace_id = $1 AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp()) \
         AND b.kind = 'inbox' AND b.id = $2"
    };
}

/// createCampaignTemplate: `$1` the new ID, `$2` the workspace, `$3` the draft.
static TEMPLATE_INSERT: Statement = Statement::write(
    "write_w4_template_insert",
    &[Type::TEXT, Type::TEXT, Type::JSONB],
    concat!(
        "INSERT INTO campaign_templates (id, workspace_id, draft) VALUES ($1, $2, $3::jsonb) RETURNING ",
        template_item!()
    ),
);

/// setCampaignTemplateArchived: `$3` archived, `$4` `new Date().toISOString()`.
static TEMPLATE_ARCHIVE: Statement = Statement::write(
    "write_w4_template_archive",
    &[Type::TEXT, Type::TEXT, Type::BOOL, Type::TEXT],
    concat!(
        "UPDATE campaign_templates SET archived_at = CASE WHEN $3::bool THEN $4::timestamptz ELSE NULL END, \
         updated_at = $4::timestamptz WHERE workspace_id = $1 AND id = $2 RETURNING ",
        template_item!()
    ),
);

/// deleteCampaignTemplate, first: `findTemplate(db, workspaceId, id, true)`.
static TEMPLATE_LOCK: Statement = Statement::write(
    "write_w4_template_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM campaign_templates WHERE workspace_id = $1 AND id = $2 LIMIT 1 FOR UPDATE",
);

/// deleteCampaignTemplate, second: the template's draft and published asset links.
static TEMPLATE_LINKS_DELETE: Statement = Statement::write(
    "write_w4_template_links_delete",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM template_asset_links WHERE workspace_id = $1 AND template_id = $2",
);

/// deleteCampaignTemplate, third.
static TEMPLATE_DELETE: Statement = Statement::write(
    "write_w4_template_delete",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM campaign_templates WHERE workspace_id = $1 AND id = $2",
);

/// updateInbox's statement without its audit CTE (`record_audit` writes that row in the same transaction):
/// `$3` name, `$4` metadata as JavaScript's `JSON.stringify` writes it, `$5` expiresAt. A new expiry moves
/// `delete_after` with it and the keys made with the inbox follow.
static INBOX_UPDATE: Statement = Statement::write(
    "write_w4_inbox_update",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "WITH before AS (SELECT b.id, b.delete_after FROM mailboxes b WHERE ",
        agent_inbox!(),
        "), changed AS (UPDATE mailboxes b SET display_name = coalesce($3::text, display_name), \
         metadata = coalesce($4::jsonb, metadata), \
         delete_after = delete_after - expires_at + coalesce($5::timestamptz, expires_at), \
         expires_at = coalesce($5::timestamptz, expires_at) WHERE ",
        agent_inbox!(),
        " AND ($5::timestamptz IS NULL OR b.retention_mode = 'ephemeral') \
         AND ($5::timestamptz IS NULL OR $5::timestamptz BETWEEN now() AND b.created_at + interval '30 days') \
         RETURNING b.*), \
         keys AS (UPDATE mailbox_keys k SET expires_at = CASE WHEN k.expires_at = o.delete_after THEN b.delete_after \
         ELSE least(k.expires_at, b.delete_after) END FROM changed b JOIN before o ON o.id = b.id \
         WHERE k.workspace_id = b.workspace_id AND k.inbox_id = b.id AND k.expires_at IS NOT NULL \
         AND b.delete_after IS DISTINCT FROM o.delete_after) \
         SELECT inbox_view(b::mailboxes)::text AS box FROM changed b"
    ),
);

/// deleteInbox: `endInbox`'s statement whole, its audit row included. `record_audit` would cut the address at 200
/// characters (`redactSummary`); TypeScript builds this `before` in SQL, unredacted, so the row is written here as
/// `auditInsert` writes it for an ordinary API key. Only a persistent inbox's first end is audited: the row read
/// is the one before `inbox_end` made it ephemeral.
/// `$3` the key, `$4` the request ID, `$5` the client's network, `$6` its user agent family.
static INBOX_END: Statement = Statement::write(
    "write_w4_inbox_end",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        "WITH ended AS (SELECT b.id, b.workspace_id, b.address, b.retention_mode, \
         inbox_end(b.workspace_id, b.id)::text AS ended_at FROM mailboxes b WHERE ",
        agent_inbox!(),
        "), audit AS (INSERT INTO audit_events(workspace_id, user_id, actor_type, actor_id, actor_label, via, action, \
         target_type, target_id, summary, reason, ticket_ref, request_id, ip_network, user_agent, internal, retain_until) \
         SELECT left(ended.workspace_id, 200), NULL, 'api_key', left($3::text, 200), NULL, 'api', 'inbox.delete', \
         'inbox', left(ended.id, 200), \
         (SELECT CASE WHEN octet_length(s::text) > 8000 THEN jsonb_build_object('truncated', true, 'keys', \
         (SELECT jsonb_agg(k) FROM jsonb_object_keys(s) k)) ELSE s END \
         FROM jsonb_strip_nulls(jsonb_build_object('before'::text, \
         jsonb_build_object('address', ended.address, 'type', 'persistent'))) s), \
         NULL, NULL, left($4::text, 64), $5::text, $6::text, false, now() + '1 year'::interval \
         FROM ended WHERE ended.retention_mode = 'forever' AND ended.ended_at IS NOT NULL) \
         SELECT ended_at FROM ended"
    ),
);

/// The folder routes' `edit`: `$3` the operation, `$4` the folder, `$5` the path, `$6` subscribed.
static FOLDER_EDIT: Statement = Statement::write(
    "write_w4_folder_edit",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
    ],
    "SELECT inbox_edit_folder($1::text, $2::text, $3::text, $4::text, $5::text, $6::bool)::text AS r",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &TEMPLATE_INSERT,
        &TEMPLATE_ARCHIVE,
        &TEMPLATE_LOCK,
        &TEMPLATE_LINKS_DELETE,
        &TEMPLATE_DELETE,
        &INBOX_UPDATE,
        &INBOX_END,
        &FOLDER_EDIT,
    ]
}

/// A create's Idempotency-Key and the body `idempotentCreates` hashes: the JSON as sent, before any schema.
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

/// updateInbox's body: only supplied fields change.
pub(crate) struct InboxPatch {
    name: Option<String>,
    /// `JSON.stringify(q.metadata)`.
    metadata: Option<String>,
    expires_at: Option<String>,
    /// `Object.keys(q)`, in the schema's order.
    fields: Vec<&'static str>,
}

pub(crate) enum Command {
    CreateTemplate {
        name: String,
        description: String,
        idempotency: Option<Idempotency>,
    },
    ArchiveTemplate {
        id: String,
        archived: bool,
    },
    DeleteTemplate {
        id: String,
    },
    UpdateInbox {
        id: String,
        patch: InboxPatch,
    },
    DeleteInbox {
        id: String,
    },
    CreateFolder {
        inbox_id: String,
        path: String,
        idempotency: Option<Idempotency>,
    },
    RenameFolder {
        inbox_id: String,
        folder: String,
        path: String,
    },
    SubscribeFolder {
        inbox_id: String,
        folder: String,
        subscribed: bool,
    },
    DeleteFolder {
        inbox_id: String,
        folder: String,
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

/// `z.string().trim()`. `writes::js_trim` also cuts U+0085, which JavaScript's `trim` keeps, so text holding
/// one is left to TypeScript.
fn zod_trim(text: &str) -> Option<&str> {
    (!text.contains('\u{85}')).then(|| js_trim(text))
}

/// The folder routes' `path`: `z.string().min(1).max(255)`, untrimmed.
fn folder_path(value: &Value) -> Option<String> {
    let path = value.as_str()?;
    (1..=255).contains(&js_len(path)).then(|| path.to_owned())
}

/// Arrays and objects nested at most `limit` deep.
fn nests_within(value: &Value, limit: usize) -> bool {
    match value {
        Value::Array(items) => limit > 0 && items.iter().all(|item| nests_within(item, limit - 1)),
        Value::Object(members) => {
            limit > 0
                && members
                    .values()
                    .all(|member| nests_within(member, limit - 1))
        }
        _ => true,
    }
}

fn bodiless(body: &[u8], command: Command) -> Option<Command> {
    body.is_empty().then_some(command)
}

/// `TemplateCreate`: a trimmed name of 1 to 200 characters and an optional trimmed description of at most 500.
fn template_create(body: &[u8], idempotency_key: Option<&str>) -> Option<Command> {
    let raw = json_body(body)?;
    let (name, description) = {
        let fields = members(&raw, &["name", "description"])?;
        let name = zod_trim(fields.get("name")?.as_str()?)?;
        if !(1..=200).contains(&js_len(name)) {
            return None;
        }
        let description = match fields.get("description") {
            Some(value) => zod_trim(value.as_str()?)?,
            None => "",
        };
        if js_len(description) > 500 {
            return None;
        }
        (name.to_owned(), description.to_owned())
    };
    Some(Command::CreateTemplate {
        name,
        description,
        idempotency: Idempotency::of(idempotency_key, raw)?,
    })
}

/// updateInbox's body: `name` of at most 200 characters, `metadata` an object of at most 16 KiB as JavaScript
/// writes it, `expiresAt` a UTC `Z` time.
fn inbox_patch(body: &[u8]) -> Option<InboxPatch> {
    let raw = json_body(body)?;
    let supplied = members(&raw, &["name", "metadata", "expiresAt"])?;
    let mut fields = Vec::new();
    let name = match supplied.get("name") {
        Some(value) => {
            let name = value.as_str()?;
            if js_len(name) > 200 {
                return None;
            }
            fields.push("name");
            Some(name.to_owned())
        }
        None => None,
    };
    let metadata = match supplied.get("metadata") {
        Some(value) => {
            // z.record leaves a __proto__ member out of what it returns: TypeScript's to store.
            if value.as_object()?.contains_key("__proto__")
                || !nests_within(value, MAX_METADATA_DEPTH)
            {
                return None;
            }
            // Its length is JSON.stringify's (the member order differs, the bytes don't), and jsonb reads its
            // numbers as JavaScript wrote them (1.0 is stored as 1).
            let text = canonical_json(value)?;
            if text.len() > MAX_METADATA_BYTES {
                return None;
            }
            fields.push("metadata");
            Some(text)
        }
        None => None,
    };
    let expires_at = match supplied.get("expiresAt") {
        Some(value) => {
            let at = value.as_str()?;
            if !is_iso_datetime_z(at) {
                return None;
            }
            fields.push("expiresAt");
            Some(at.to_owned())
        }
        None => None,
    };
    Some(InboxPatch {
        name,
        metadata,
        expires_at,
        fields,
    })
}

/// Validates the body before authentication or any statement. Nothing for a body the schema refuses or one
/// whose answer could differ from TypeScript's: the request passes through with its bytes.
pub(crate) fn prepare(
    target: MailboxCampaignsTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
) -> Option<Command> {
    match target {
        MailboxCampaignsTarget::CreateCampaignTemplate => template_create(body, idempotency_key),
        MailboxCampaignsTarget::SetCampaignTemplateArchived(id) => {
            let raw = json_body(body)?;
            let archived = members(&raw, &["archived"])?.get("archived")?.as_bool()?;
            Some(Command::ArchiveTemplate { id, archived })
        }
        MailboxCampaignsTarget::DeleteCampaignTemplate(id) => {
            bodiless(body, Command::DeleteTemplate { id })
        }
        MailboxCampaignsTarget::UpdateInbox(id) => Some(Command::UpdateInbox {
            id,
            patch: inbox_patch(body)?,
        }),
        MailboxCampaignsTarget::DeleteInbox(id) => bodiless(body, Command::DeleteInbox { id }),
        MailboxCampaignsTarget::CreateInboxFolder(inbox_id) => {
            let raw = json_body(body)?;
            let path = folder_path(members(&raw, &["path"])?.get("path")?)?;
            Some(Command::CreateFolder {
                inbox_id,
                path,
                idempotency: Idempotency::of(idempotency_key, raw)?,
            })
        }
        MailboxCampaignsTarget::UpdateInboxFolder { inbox_id, folder } => {
            // A union of two strict one-member objects: a body with both members matches neither.
            let raw = json_body(body)?;
            let supplied = members(&raw, &["path", "subscribed"])?;
            if supplied.len() != 1 {
                return None;
            }
            match supplied.get("path") {
                Some(path) => Some(Command::RenameFolder {
                    inbox_id,
                    folder,
                    path: folder_path(path)?,
                }),
                None => Some(Command::SubscribeFolder {
                    inbox_id,
                    folder,
                    subscribed: supplied.get("subscribed")?.as_bool()?,
                }),
            }
        }
        MailboxCampaignsTarget::DeleteInboxFolder { inbox_id, folder } => {
            bodiless(body, Command::DeleteFolder { inbox_id, folder })
        }
    }
}

/// Runs `$work` in one write transaction: committed when it succeeds, rolled back when it refuses. The
/// connection returns to the pool only after a clean commit or rollback.
macro_rules! in_tx {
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
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    match cmd {
        Command::CreateTemplate {
            name,
            description,
            idempotency,
        } => {
            // With a key, authenticatedCreates claims it before the handler's manageTemplates.
            if idempotency.is_none() {
                manage_templates(key)?;
            }
            in_tx!(db, |tx| create_template(
                &mut tx,
                settings,
                key,
                path,
                &name,
                &description,
                idempotency.as_ref()
            ))
        }
        Command::ArchiveTemplate { id, archived } => {
            manage_templates(key)?;
            let template = in_tx!(db, |tx| archive_template(&mut tx, workspace, &id, archived))?;
            // As TypeScript: the change is committed before `view` parses the row.
            template_view(settings, &template).map(WriteOk::json)
        }
        Command::DeleteTemplate { id } => {
            manage_templates(key)?;
            in_tx!(db, |tx| delete_template(&mut tx, workspace, &id))?;
            Ok(WriteOk::json(format!(
                r#"{{"id":{},"deleted":true}}"#,
                quoted(&id)?
            )))
        }
        Command::UpdateInbox { id, patch } => {
            mailbox_admin(key, &INBOXES_WRITE, &INBOXES_WRITE_WORKSPACE)?;
            in_tx!(db, |tx| update_inbox(&mut tx, key, audit, &id, &patch))
        }
        Command::DeleteInbox { id } => {
            mailbox_admin(key, &INBOXES_WRITE, &INBOXES_WRITE_WORKSPACE)?;
            in_tx!(db, |tx| end_inbox(&mut tx, key, audit, &id))
        }
        Command::CreateFolder {
            inbox_id,
            path: new_path,
            idempotency,
        } => {
            // mailboxAuth refuses before mailboxCreates claims the key.
            folder_admin(key)?;
            in_tx!(db, |tx| create_folder(
                &mut tx,
                key,
                path,
                &inbox_id,
                &new_path,
                idempotency.as_ref()
            ))
        }
        Command::RenameFolder {
            inbox_id,
            folder,
            path: new_path,
        } => {
            folder_admin(key)?;
            in_tx!(db, |tx| edit_folder(
                &mut tx,
                workspace,
                &inbox_id,
                "rename",
                Some(&folder),
                Some(&new_path),
                None
            ))
            .map(WriteOk::json)
        }
        Command::SubscribeFolder {
            inbox_id,
            folder,
            subscribed,
        } => {
            folder_admin(key)?;
            in_tx!(db, |tx| edit_folder(
                &mut tx,
                workspace,
                &inbox_id,
                "subscribe",
                Some(&folder),
                None,
                Some(subscribed)
            ))
            .map(WriteOk::json)
        }
        Command::DeleteFolder { inbox_id, folder } => {
            folder_admin(key)?;
            in_tx!(db, |tx| edit_folder(
                &mut tx,
                workspace,
                &inbox_id,
                "delete",
                Some(&folder),
                None,
                None
            ))
            .map(WriteOk::json)
        }
    }
}

/// `manageTemplates`: `actor(c, 'editContent')` (manage, for an API key), then no sender-domain limit.
fn manage_templates(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
    auth::require_unrestricted(&key.row, "Templates need", &AUDIENCE_WRITE_WORKSPACE)
}

/// `mailboxAuth` for a workspace API key on a write: no sender-domain limit, then manage.
fn mailbox_admin(
    key: &AuthenticatedKey,
    required: &'static crate::respond::Required,
    required_workspace: &'static crate::respond::Required,
) -> Result<(), Failure> {
    auth::require_mailbox_admin(&key.row, &key.id, MAIL_AREA, required, required_workspace)
}

/// The folder routes are received mail's (`requiredFor`).
fn folder_admin(key: &AuthenticatedKey) -> Result<(), Failure> {
    mailbox_admin(key, &RECEIVED_MAIL_WRITE, &RECEIVED_MAIL_WRITE_WORKSPACE)
}

/// `absent()` of `api/src/mailbox/inboxes/routes.ts`.
fn absent() -> Failure {
    Failure::new(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        "No such inbox or message for this credential.",
    )
}

fn quoted(text: &str) -> Result<String, Failure> {
    serde_json::to_string(text).map_err(|_| Failure::internal())
}

/// What a create does about its Idempotency-Key.
enum Claimed<'a> {
    /// No key, or this request now owns it: the scope to complete before committing.
    Run(Option<IdempotencyScope<'a>>),
    /// A finished request's answer.
    Replayed(WriteOk),
}

/// `idempotentCreates` for an ordinary API key: the claim, and the stored 201 of a finished request.
async fn claim<'a>(
    tx: &mut WriteTx<'_>,
    key: &'a AuthenticatedKey,
    route: &'a str,
    idempotency: Option<&'a Idempotency>,
) -> Result<Claimed<'a>, Failure> {
    let Some(idempotency) = idempotency else {
        return Ok(Claimed::Run(None));
    };
    let scope = IdempotencyScope {
        workspace_id: &key.row.workspace_id,
        actor_key_id: &key.id,
        path: route,
        key: &idempotency.key,
    };
    let hash =
        create_middleware_hash(&idempotency.raw_body, &key.row).ok_or_else(Failure::internal)?;
    match claim_idempotency(tx, &scope, &hash).await? {
        ClaimOutcome::Owned => Ok(Claimed::Run(Some(scope))),
        ClaimOutcome::Replayed(stored) => {
            let replayed = unwrap_create_replay(stored, route, StatusCode::CREATED)?;
            Ok(Claimed::Replayed(stored_order(replayed)))
        }
    }
}

/// A replay is `c.json(stored.body)`: the receipt's body in the order Postgres keeps a jsonb object's members
/// (shorter names first, then by bytes), not the alphabetical order `serde_json` reads it into.
fn stored_order(replayed: WriteOk) -> WriteOk {
    let ordered = serde_json::from_str::<Value>(&replayed.body)
        .ok()
        .and_then(|body| {
            let mut text = String::with_capacity(replayed.body.len());
            write_as_jsonb(&body, &mut text)?;
            js_json(&text)
        });
    match ordered {
        Some(body) => WriteOk {
            body,
            headers: replayed.headers,
        },
        None => replayed,
    }
}

fn write_as_jsonb(value: &Value, out: &mut String) -> Option<()> {
    match value {
        Value::Array(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write_as_jsonb(item, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            names.sort_by(|a, b| {
                a.len()
                    .cmp(&b.len())
                    .then_with(|| a.as_bytes().cmp(b.as_bytes()))
            });
            out.push('{');
            for (at, name) in names.into_iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(name).ok()?);
                out.push(':');
                write_as_jsonb(members.get(name)?, out)?;
            }
            out.push('}');
        }
        scalar => out.push_str(&serde_json::to_string(scalar).ok()?),
    }
    Some(())
}

/// The statement's one `item`, or nothing when it touched no row.
fn stored_template(rows: &[Row]) -> Result<Option<StoredTemplate>, Failure> {
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let Json(template) = column::<Json<StoredTemplate>>(row, "item")?;
    Ok(Some(template))
}

/// createCampaignTemplate: `TemplateDraftSchema.parse({ name, description })` is the five members below.
async fn create_template(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    route: &str,
    name: &str,
    description: &str,
    idempotency: Option<&Idempotency>,
) -> Result<WriteOk, Failure> {
    let scope = match claim(tx, key, route, idempotency).await? {
        Claimed::Run(scope) => scope,
        Claimed::Replayed(answer) => return Ok(answer),
    };
    manage_templates(key)?;
    let workspace = key.row.workspace_id.as_str();
    let id = new_id("tpl");
    let draft = json!({
        "name": name,
        "description": description,
        "subject": "",
        "replyTo": [],
        "attachments": [],
    });
    let rows = tx
        .query(&TEMPLATE_INSERT, &[&id, &workspace, &Json(&draft)])
        .await
        .map_err(map_db_error)?;
    let template = stored_template(&rows)?.ok_or_else(Failure::internal)?;
    let body = template_view(settings, &template)?;
    if let Some(scope) = &scope {
        complete_create_idempotency(tx, scope, StatusCode::CREATED, &body).await?;
    }
    Ok(WriteOk::json(body))
}

async fn archive_template(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
    archived: bool,
) -> Result<StoredTemplate, Failure> {
    let now = clock::now_iso();
    let rows = tx
        .query(&TEMPLATE_ARCHIVE, &[&workspace, &id, &archived, &now])
        .await
        .map_err(map_db_error)?;
    stored_template(&rows)?.ok_or_else(|| not_found("Template"))
}

/// The template's row is locked first, then its asset links go, then the row.
async fn delete_template(tx: &mut WriteTx<'_>, workspace: &str, id: &str) -> Result<(), Failure> {
    let found = tx
        .query(&TEMPLATE_LOCK, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    if found.is_empty() {
        return Err(not_found("Template"));
    }
    tx.query(&TEMPLATE_LINKS_DELETE, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    tx.query(&TEMPLATE_DELETE, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    Ok(())
}

/// updateInbox: no row is no such inbox, an expiry the inbox can't take (not ephemeral, or outside now to 30
/// days after creation) included. The audit row is `inbox.update` with `after` and the supplied `fields`.
async fn update_inbox(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
    patch: &InboxPatch,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(
            &INBOX_UPDATE,
            &[
                &workspace,
                &id,
                &patch.name,
                &patch.metadata,
                &patch.expires_at,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(absent());
    };
    let body = match column::<Option<String>>(row, "box")? {
        Some(view) => js_json(&view).ok_or_else(Failure::internal)?,
        None => "null".to_owned(),
    };
    let mut after = Map::new();
    if let Some(name) = &patch.name {
        after.insert("name".to_owned(), Value::String(name.clone()));
    }
    if let Some(expires_at) = &patch.expires_at {
        after.insert("expiresAt".to_owned(), Value::String(expires_at.clone()));
    }
    let summary = json!({ "after": after, "fields": patch.fields });
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "inbox.update",
        Some("inbox"),
        Some(id),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    Ok(WriteOk::json(body))
}

/// deleteInbox: 202 with when the inbox ended, `new Date(r.at).toISOString()`.
async fn end_inbox(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let request_id = audit.request_id.to_string();
    let rows = tx
        .query(
            &INBOX_END,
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
        return Err(absent());
    };
    let delete_after = match column::<Option<String>>(row, "ended_at")? {
        Some(at) => iso_req(&at)?,
        // inbox_end found no inbox to end (it went between the read and the lock): `new Date(null)`.
        None => "1970-01-01T00:00:00.000Z".to_owned(),
    };
    Ok(WriteOk::json(format!(
        r#"{{"id":{},"status":"deleting","deleteAfter":{}}}"#,
        quoted(id)?,
        quoted(&delete_after)?
    )))
}

/// `edit` of `api/src/mailbox/inboxes/folders.ts`: the function's object as TypeScript answers it, or its refusal.
async fn edit_folder(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    inbox_id: &str,
    op: &str,
    folder: Option<&str>,
    path: Option<&str>,
    subscribed: Option<bool>,
) -> Result<String, Failure> {
    let rows = tx
        .query(
            &FOLDER_EDIT,
            &[&workspace, &inbox_id, &op, &folder, &path, &subscribed],
        )
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let text = column::<Option<String>>(row, "r")?.ok_or_else(Failure::internal)?;
    let result: Value = serde_json::from_str(&text).map_err(|_| Failure::internal())?;
    if let Some(error) = result.get("error").and_then(Value::as_str) {
        return Err(folder_refusal(error));
    }
    js_json(&text).ok_or_else(Failure::internal)
}

/// Every error `inbox_edit_folder` returns (migrations 176 and 356): 404 for NOT_FOUND, 409 for the rest.
fn folder_refusal(error: &str) -> Failure {
    let (status, code) = match error {
        "NOT_FOUND" => (StatusCode::NOT_FOUND, "NOT_FOUND"),
        "INVALID_PATH" => (StatusCode::CONFLICT, "INVALID_PATH"),
        "ALREADYEXISTS" => (StatusCode::CONFLICT, "ALREADYEXISTS"),
        "FOLDER_LIMIT" => (StatusCode::CONFLICT, "FOLDER_LIMIT"),
        "PROTECTED_FOLDER" => (StatusCode::CONFLICT, "PROTECTED_FOLDER"),
        "INVALID_OP" => (StatusCode::CONFLICT, "INVALID_OP"),
        _ => return Failure::internal(),
    };
    Failure::new(status, code, "Folder operation refused.")
}

/// createInboxFolder: the claim, the edit and the stored 201 commit together.
async fn create_folder(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    route: &str,
    inbox_id: &str,
    folder_path: &str,
    idempotency: Option<&Idempotency>,
) -> Result<WriteOk, Failure> {
    let scope = match claim(tx, key, route, idempotency).await? {
        Claimed::Run(scope) => scope,
        Claimed::Replayed(answer) => return Ok(answer),
    };
    let workspace = key.row.workspace_id.as_str();
    let body = edit_folder(
        tx,
        workspace,
        inbox_id,
        "create",
        None,
        Some(folder_path),
        None,
    )
    .await?;
    if let Some(scope) = &scope {
        complete_create_idempotency(tx, scope, StatusCode::CREATED, &body).await?;
    }
    Ok(WriteOk::json(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writes::MailboxCampaignsTarget as Target;

    fn folder(role: &str) -> Target {
        Target::UpdateInboxFolder {
            inbox_id: "mbx_1".to_owned(),
            folder: role.to_owned(),
        }
    }

    #[test]
    fn template_bodies_are_the_strict_schemas() {
        assert!(matches!(
            prepare(
                Target::CreateCampaignTemplate,
                br#"{"name":"  Welcome ","description":" First mail "}"#,
                None
            ),
            Some(Command::CreateTemplate { name, description, idempotency: None })
                if name == "Welcome" && description == "First mail"
        ));
        assert!(matches!(
            prepare(Target::CreateCampaignTemplate, br#"{"name":"Welcome"}"#, Some("key-1")),
            Some(Command::CreateTemplate { description, idempotency: Some(_), .. }) if description.is_empty()
        ));
        for refused in [
            &br#"{"name":"   "}"#[..],
            br#"{"name":"a","description":null}"#,
            br#"{"name":"a","subject":"b"}"#,
            br#"{"name":"a\u0000"}"#,
            br#"["name"]"#,
            b"",
        ] {
            assert!(prepare(Target::CreateCampaignTemplate, refused, None).is_none());
        }
        assert!(matches!(
            prepare(
                Target::SetCampaignTemplateArchived("tpl_1".to_owned()),
                br#"{"archived":false}"#,
                None
            ),
            Some(Command::ArchiveTemplate {
                archived: false,
                ..
            })
        ));
        assert!(
            prepare(
                Target::SetCampaignTemplateArchived("tpl_1".to_owned()),
                br#"{"archived":"yes"}"#,
                None
            )
            .is_none()
        );
        assert!(
            prepare(
                Target::DeleteCampaignTemplate("tpl_1".to_owned()),
                b"{}",
                None
            )
            .is_none()
        );
    }

    #[test]
    fn inbox_patch_keeps_schema_order_and_javascript_numbers() {
        let patch = inbox_patch(
            br#"{"expiresAt":"2026-12-18T00:00:00Z","metadata":{"b":1.0,"a":"x"},"name":""}"#,
        );
        assert!(patch.as_ref().is_some_and(|patch| {
            patch.fields == ["name", "metadata", "expiresAt"]
                && patch.name.as_deref() == Some("")
                && patch.metadata.as_deref() == Some(r#"{"a":"x","b":1}"#)
                && patch.expires_at.as_deref() == Some("2026-12-18T00:00:00Z")
        }));
        assert!(inbox_patch(b"{}").is_some_and(|patch| patch.fields.is_empty()));
        let deep = format!(
            r#"{{"metadata":{}1{}}}"#,
            r#"{"a":"#.repeat(MAX_METADATA_DEPTH + 1),
            "}".repeat(MAX_METADATA_DEPTH + 1)
        );
        for refused in [
            &br#"{"expiresAt":"2026-12-18T00:00:00+00:00"}"#[..],
            br#"{"metadata":[]}"#,
            br#"{"metadata":{"__proto__":1}}"#,
            deep.as_bytes(),
            br#"{"metadata":{"n":9007199254740993}}"#,
            br#"{"name":null}"#,
            br#"{"type":"persistent"}"#,
        ] {
            assert!(inbox_patch(refused).is_none());
        }
        let large = format!(
            r#"{{"metadata":{{"k":"{}"}}}}"#,
            "a".repeat(MAX_METADATA_BYTES)
        );
        assert!(inbox_patch(large.as_bytes()).is_none());
    }

    #[test]
    fn folder_bodies_are_one_member() {
        assert!(matches!(
            prepare(Target::CreateInboxFolder("mbx_1".to_owned()), br#"{"path":" Work/2026 "}"#, None),
            Some(Command::CreateFolder { path, idempotency: None, .. }) if path == " Work/2026 "
        ));
        assert!(matches!(
            prepare(folder("fld_0123456789abcdef0123456789abcdef"), br#"{"path":"Work"}"#, None),
            Some(Command::RenameFolder { path, .. }) if path == "Work"
        ));
        assert!(matches!(
            prepare(folder("inbox"), br#"{"subscribed":true}"#, None),
            Some(Command::SubscribeFolder {
                subscribed: true,
                ..
            })
        ));
        for refused in [
            &br#"{"path":"Work","subscribed":true}"#[..],
            br#"{"path":""}"#,
            br#"{"subscribed":1}"#,
            b"{}",
        ] {
            assert!(prepare(folder("inbox"), refused, None).is_none());
        }
    }

    #[test]
    fn replays_answer_in_jsonb_member_order() {
        let replayed = stored_order(WriteOk::replayed(
            r#"{"archivedAt":null,"createdAt":"a","draft":{"attachments":[],"name":"n","replyTo":[]},"id":"tpl_1","revision":1,"url":"u"}"#
                .to_owned(),
        ));
        assert_eq!(
            replayed.body,
            r#"{"id":"tpl_1","url":"u","draft":{"name":"n","replyTo":[],"attachments":[]},"revision":1,"createdAt":"a","archivedAt":null}"#
        );
        assert_eq!(replayed.headers.len(), 1);
    }

    #[test]
    fn folder_refusals_are_the_functions_errors() {
        assert_eq!(folder_refusal("NOT_FOUND").status, StatusCode::NOT_FOUND);
        for code in [
            "INVALID_PATH",
            "ALREADYEXISTS",
            "FOLDER_LIMIT",
            "PROTECTED_FOLDER",
            "INVALID_OP",
        ] {
            let refusal = folder_refusal(code);
            assert_eq!(refusal.status, StatusCode::CONFLICT);
            assert_eq!(refusal.code, code);
            assert_eq!(refusal.message, "Folder operation refused.");
        }
        assert_eq!(
            folder_refusal("OTHER").status,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
