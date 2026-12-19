//! R5b `w1`: inbox messages, folder expunge, inbox creation, mail client passwords, inbox connections, retired
//! addresses and the inbound scan policy (11 operations).
//!
//! - `updateInboxMessage`, `moveInboxMessage`, `copyInboxMessage`, `deleteInboxMessage`, `expungeInboxFolder`
//!   (`api/src/mailbox/inboxes/folders.ts`), `createInbox` (`api/src/mailbox/inboxes/routes.ts`),
//!   `createInboxAppPassword`, `revokeInboxAppPassword` (`api/src/mailbox/inboxes/passwords.ts`),
//!   `releaseRetiredAddress` and `updateInboundScanPolicy` (`api/src/mailbox/routes.ts`), all behind `mailboxAuth`:
//!   an ordinary API key reaches them only as the workspace's administrator (unrestricted manage), so
//!   `inboxVisible` is the workspace and the live-inbox test alone.
//! - `createInboxConnection` (`api/src/mailbox/inboxes/connection.ts`), behind `receivingAdmin`.
//!
//! Every statement is scoped to the key's workspace and runs in one transaction. A refusal rolls it back, which
//! also releases an Idempotency-Key the request claimed (TypeScript releases a refused create's key). The one
//! exception is a refusal `create_managed_inbox` itself answers: TypeScript commits what the function wrote before
//! it refused (the workspace's per-minute create count), so that commits here too, without the key's claim.

use axum::http::StatusCode;
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio_postgres::types::{Json, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, WriteTx, column};
use crate::reads::audience_campaigns::js_json;
use crate::reads::webhook_crypto::{encode_hex, random_bytes, random_secret};
use crate::respond::{
    CONFIGURATION_WRITE, CONFIGURATION_WRITE_WORKSPACE, Failure, INBOXES_WRITE,
    INBOXES_WRITE_WORKSPACE, RECEIVED_MAIL_WRITE, RECEIVED_MAIL_WRITE_WORKSPACE,
    RECEIVING_RULES_WRITE, RECEIVING_RULES_WRITE_WORKSPACE, Required,
};
use crate::writes::{
    AuditMeta, AuthenticatedKey, ClaimOutcome, IdempotencyScope, MailboxExtraTarget, McpAuth,
    WriteOk, begin_tx, canonical_json, claim_idempotency, complete_create_idempotency,
    create_middleware_hash, is_folder_role, is_seq_u64, js_len, js_trim, map_db_error,
    mcp_client_config_json, new_id, parse_metadata_json, record_audit, redact_summary,
    shown_prefix, unwrap_create_replay_any, value_has_nul,
};

/// `restrictedArea` of the `/v1/inboxes` and `/v1/inbound` paths.
const MAIL_AREA: &str = "Received mail and inboxes need";

/// `restrictedArea` of `/v1/inboxes/{id}/app-passwords`.
const PASSWORD_AREA: &str = "Mail client passwords need";

/// A folder entry's UID: `z.number().int().min(1).max(4294967295)`.
const MAX_UID: i64 = 4_294_967_295;

/// `metadata`'s bound: `Buffer.byteLength(JSON.stringify(x)) <= 16384`.
const MAX_METADATA_BYTES: usize = 16_384;

/// createInbox's `MAX_MESSAGES` and `MAX_BYTES`: a temporary inbox's default delivery caps.
const MAX_MESSAGES: i64 = 200;
const MAX_BYTES: i64 = 25 * 1024 * 1024;

/// `randomLocal`'s alphabet.
const LOCAL_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// `inboxVisible(v)` for a workspace administrator (no `mailboxIds`), and the inbox asked for.
macro_rules! visible_inbox {
    () => {
        "b.workspace_id = $1::text AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp()) \
         AND b.id = $2::text"
    };
}

/// `auditInsert`'s columns.
macro_rules! audit_columns {
    () => {
        "INSERT INTO audit_events(workspace_id, user_id, actor_type, actor_id, actor_label, via, action, \
         target_type, target_id, summary, reason, ticket_ref, request_id, ip_network, user_agent, internal, retain_until) "
    };
}

/// `summaryJson` over the parts given: nulls stripped, and a summary past 8000 bytes replaced by its keys.
macro_rules! audit_summary {
    ($parts:literal) => {
        concat!(
            "(SELECT CASE WHEN octet_length(s::text) > 8000 THEN jsonb_build_object('truncated', true, 'keys', \
             (SELECT jsonb_agg(k) FROM jsonb_object_keys(s) k)) ELSE s END \
             FROM jsonb_strip_nulls(jsonb_build_object(",
            $parts,
            ")) s)"
        )
    };
}

/// The message routes' `mutate`: `$3` the message, `$4` the operation, `$5` its input.
static INBOX_MUTATE: Statement = Statement::write(
    "write_w1b_inbox_mutate",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::JSONB],
    concat!(
        "SELECT inbox_mutate(b.workspace_id, b.id, $3::text, $4::text, $5::jsonb)::text AS r \
         FROM mailboxes b WHERE ",
        visible_inbox!()
    ),
);

/// expungeInboxFolder: `$3` the folder, `$4` the UIDs to remove, or NULL for every entry marked deleted.
static FOLDER_EXPUNGE: Statement = Statement::write(
    "write_w1b_folder_expunge",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8_ARRAY],
    concat!(
        "SELECT inbox_expunge_folder(b.workspace_id, b.id, $3::text, $4::bigint[])::text AS r \
         FROM mailboxes b WHERE ",
        visible_inbox!()
    ),
);

/// createInbox: `$1` the function's input, as JavaScript's `JSON.stringify` writes it. The function runs once
/// (`MATERIALIZED`, as TypeScript's persistent form has it) and its answer is read apart.
static INBOX_CREATE: Statement = Statement::write(
    "write_w1b_inbox_create",
    &[Type::TEXT],
    "WITH made AS MATERIALIZED (SELECT create_managed_inbox($1::jsonb) AS r) \
     SELECT r->>'error' AS error, r->>'domain' AS domain, r->>'domainId' AS domain_id, r->>'mx' AS mx, \
     coalesce((r->>'replay')::boolean, false) AS replay, (r->'inbox')::text AS inbox, \
     r->'inbox'->>'id' AS inbox_id, r->'inbox'->>'address' AS address, r->'inbox'->>'name' AS name, \
     r->'inbox'->>'deleteAfter' AS delete_after FROM made",
);

/// createInbox's audit row for a persistent inbox. TypeScript builds `after` in SQL, unredacted (`record_audit`
/// would cut a long address at 200 characters), so the row is written here as `auditInsert` writes it for an
/// ordinary API key: `$3` the inbox, `$4` its address, `$5` its name, `$6` the redacted `inboxKey` detail or NULL,
/// `$7` `send.enabled`, `$8` the request ID, `$9` the client's network, `$10` its user agent family.
static INBOX_CREATE_AUDIT: Statement = Statement::write(
    "write_w1b_inbox_create_audit",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        audit_columns!(),
        "SELECT left($1::text, 200), NULL, 'api_key', left($2::text, 200), NULL, 'api', 'inbox.create', \
         'inbox', left($3::text, 200), ",
        audit_summary!(
            "'after'::text, jsonb_build_object('type','persistent','address',$4::text,'name',$5::text), \
             'inboxKey'::text, $6::jsonb, 'send'::text, to_jsonb($7::bool)"
        ),
        ", NULL, NULL, left($8::text, 64), $9::text, $10::text, false, now() + '1 year'::interval"
    ),
);

/// `release` of `api/src/core/idempotency.ts`: frees a claim that has no result.
static IDEMPOTENCY_RELEASE: Statement = Statement::write(
    "write_w1b_idempotency_release",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 \
     AND request_key = $4 AND result IS NULL",
);

/// `holderOf`: what already holds an address in the workspace.
static ADDRESS_HOLDER: Statement = Statement::write(
    "write_w1b_address_holder",
    &[Type::TEXT, Type::TEXT],
    "SELECT b.id::text AS id, b.kind::text AS kind, b.address::text AS address, a.kind::text AS how \
     FROM mailbox_addresses a JOIN mailboxes b ON b.workspace_id = a.workspace_id AND b.id = a.mailbox_id \
     WHERE a.workspace_id = $1 AND a.address = $2 LIMIT 1",
);

/// createInboxAppPassword, first: a permanent address keeps its mail from its first password on. Never hosted here.
static PASSWORD_KEEP: Statement = Statement::write(
    "write_w1b_password_keep",
    &[Type::TEXT, Type::TEXT],
    "SELECT inbox_keep_for_mail_apps($1::text, $2::text, false) AS state",
);

/// createInboxAppPassword, second: `$3` the password's ID, `$4` its name, `$5` its digest, `$6` its protocols.
/// No row for a mailbox that isn't permanent, or one that has 20 passwords.
static PASSWORD_ISSUE: Statement = Statement::write(
    "write_w1b_password_issue",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
    ],
    "WITH allowed AS (UPDATE inbox_state s SET protocol_passwords = protocol_passwords + 1 FROM mailboxes b \
     WHERE b.id = s.inbox_id AND b.workspace_id = $1::text AND b.id = $2::text AND b.retention_mode = 'forever' \
     AND b.expires_at IS NULL AND b.delete_after IS NULL AND inbox_lock_visible(b.workspace_id, b.id, true) \
     AND protocol_passwords < 20 RETURNING s.inbox_id), \
     issued AS (INSERT INTO inbox_app_passwords(id, inbox_id, name, hash, protocols) \
     SELECT $3::text, inbox_id, $4::text, $5::text, $6::text[] FROM allowed RETURNING id, created_at) \
     SELECT created_at::text AS created FROM issued",
);

/// revokeInboxAppPassword: `$3` the password.
static PASSWORD_REVOKE: Statement = Statement::write(
    "write_w1b_password_revoke",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT inbox_revoke_password($1::text, $2::text, $3::text) AS ok",
);

/// createInboxConnection, first: the live agent inboxes among `$2`, held until the key is made.
static CONNECTION_INBOXES: Statement = Statement::write(
    "write_w1b_connection_inboxes",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT delete_after::text AS expires, coalesce(nullif(display_name, ''), address) AS label FROM mailboxes \
     WHERE workspace_id = $1::text AND id = ANY($2::text[]) AND kind = 'inbox' \
     AND (delete_after IS NULL OR delete_after > now()) ORDER BY delete_after DESC FOR SHARE",
);

/// createInboxConnection, second: the inbox key. `$6` when the first inbox to go is erased, `$7` the inboxes,
/// `$8` the permissions.
static CONNECTION_KEY_INSERT: Statement = Statement::write(
    "write_w1b_connection_key_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::JSONB,
    ],
    "INSERT INTO mailbox_keys(id, workspace_id, name, hash, prefix, expires_at, mailbox_ids, permissions) \
     VALUES ($1::text, $2::text, $3::text, $4::text, $5::text, $6::timestamptz, $7::jsonb, $8::jsonb)",
);

/// releaseRetiredAddress: TypeScript's statement whole, its audit row included (its `before` is built in SQL,
/// unredacted, from the released row). `$2` the address, `$3` the key, `$4` the request ID, `$5` the client's
/// network, `$6` its user agent family.
static RETIRED_RELEASE: Statement = Statement::write(
    "write_w1b_retired_release",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        "WITH released AS (DELETE FROM mail_retired_addresses WHERE workspace_id = $1::text AND address = $2::text \
         RETURNING address), audit AS (",
        audit_columns!(),
        "SELECT left($1::text, 200), NULL, 'api_key', left($3::text, 200), NULL, 'api', 'address.release', \
         'address', left(released.address, 200), ",
        audit_summary!("'before'::text, jsonb_build_object('address', released.address)"),
        ", NULL, NULL, left($4::text, 64), $5::text, $6::text, false, now() + '1 year'::interval FROM released) \
         SELECT 1 AS ok"
    ),
);

/// updateInboundScanPolicy without its audit CTE (`record_audit` writes that row in the same transaction): the
/// policy before, read in the statement that changes it.
static SCAN_POLICY: Statement = Statement::write(
    "write_w1b_scan_policy",
    &[Type::TEXT, Type::TEXT],
    "WITH old AS (SELECT spam_policy FROM mail_receive_limits WHERE workspace_id = $1::text), \
     changed AS (INSERT INTO mail_receive_limits(workspace_id, spam_policy) VALUES ($1::text, $2::text) \
     ON CONFLICT (workspace_id) DO UPDATE SET spam_policy = excluded.spam_policy RETURNING workspace_id) \
     SELECT (SELECT spam_policy FROM old) AS prior FROM changed",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &INBOX_MUTATE,
        &FOLDER_EXPUNGE,
        &INBOX_CREATE,
        &INBOX_CREATE_AUDIT,
        &IDEMPOTENCY_RELEASE,
        &ADDRESS_HOLDER,
        &PASSWORD_KEEP,
        &PASSWORD_ISSUE,
        &PASSWORD_REVOKE,
        &CONNECTION_INBOXES,
        &CONNECTION_KEY_INSERT,
        &RETIRED_RELEASE,
        &SCAN_POLICY,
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

/// createInbox's `credential`: a key that can use only the new inbox.
struct NewCredential {
    name: String,
    permissions: Vec<&'static str>,
}

/// createInbox's body after its schema: every default applied.
pub(crate) struct NewInbox {
    /// `ephemeral`, `sandbox` or `persistent`.
    kind: &'static str,
    ttl_seconds: i64,
    grace_hours: i64,
    domain: Option<String>,
    /// `nullish()`: absent, null or a local part. The function compares a `clientId` retry's input as stored,
    /// so a null sent stays a null.
    local_part: Option<Option<String>>,
    name: Option<String>,
    /// `JSON.stringify(metadata)`.
    metadata: String,
    client_id: Option<String>,
    /// `limits` as supplied: messages, bytes.
    limits: Option<(i64, i64)>,
    send_enabled: bool,
    send_per_day: i64,
    credential: Option<NewCredential>,
    idempotency: Option<Idempotency>,
}

/// createInboxAppPassword's body.
pub(crate) struct NewPassword {
    inbox_id: String,
    name: String,
    protocols: Vec<&'static str>,
    idempotency: Option<Idempotency>,
}

/// createInboxConnection's body with `auth: "key"`.
pub(crate) struct NewConnection {
    inboxes: Vec<String>,
    client: &'static str,
    reply: bool,
    idempotency: Option<Idempotency>,
}

pub(crate) enum Command {
    /// updateInboxMessage, moveInboxMessage, copyInboxMessage and deleteInboxMessage: `inbox_mutate`'s
    /// operation and input.
    Mutate {
        inbox_id: String,
        message_id: String,
        op: &'static str,
        payload: Value,
    },
    ExpungeFolder {
        inbox_id: String,
        folder: String,
        uids: Option<Vec<i64>>,
    },
    CreateInbox(Box<NewInbox>),
    CreatePassword(NewPassword),
    RevokePassword {
        inbox_id: String,
        password_id: String,
    },
    CreateConnection(NewConnection),
    ReleaseRetired {
        address: String,
    },
    ScanPolicy {
        spam: &'static str,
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

/// An optional member: absent, or what `read` makes of it. Nothing when `read` refuses it (a null included).
fn optional<T>(
    fields: &Map<String, Value>,
    name: &str,
    read: impl Fn(&Value) -> Option<T>,
) -> Option<Option<T>> {
    match fields.get(name) {
        Some(value) => read(value).map(Some),
        None => Some(None),
    }
}

/// `z.number().int().min(min).max(max)` for a number written as an integer. One written as a float or with an
/// exponent (`7.0`, `1e2`) is an integer to JavaScript too: TypeScript's to read.
fn int_in(value: &Value, min: i64, max: i64) -> Option<i64> {
    let number = value.as_i64()?;
    (min..=max).contains(&number).then_some(number)
}

/// `z.string().min(min).max(max)`, untrimmed, in JavaScript's length.
fn text_within(value: &Value, min: usize, max: usize) -> Option<String> {
    let text = value.as_str()?;
    (min..=max).contains(&js_len(text)).then(|| text.to_owned())
}

/// `z.string().trim()`. `writes::js_trim` also cuts U+0085, which JavaScript's `trim` keeps, so text holding
/// one is left to TypeScript.
fn zod_trim(text: &str) -> Option<&str> {
    (!text.contains('\u{85}')).then(|| js_trim(text))
}

/// The members of `items` in their first-seen order: `[...new Set(items)]`.
fn distinct<T: PartialEq>(items: Vec<T>) -> Vec<T> {
    let mut seen = Vec::with_capacity(items.len());
    for item in items {
        if !seen.contains(&item) {
            seen.push(item);
        }
    }
    seen
}

fn folder_role(value: &Value) -> Option<String> {
    let role = value.as_str()?;
    is_folder_role(role).then(|| role.to_owned())
}

fn uid(value: &Value) -> Option<i64> {
    int_in(value, 1, MAX_UID)
}

/// `guard` of `folders.ts`: which folder entry of the message, and the state it must not have passed.
fn entry_guard(fields: &Map<String, Value>) -> Option<()> {
    optional(fields, "source", folder_role)?;
    optional(fields, "uid", uid)?;
    optional(fields, "ifModseq", |value| {
        value.as_str().filter(|seq| is_seq_u64(seq)).map(|_| ())
    })?;
    Some(())
}

/// `labels`: at most 20 keywords of 1 to 64 letters, digits, `_` and `-`, none a delivery label.
fn labels(value: &Value) -> Option<()> {
    let items = value.as_array()?;
    let keyword = |item: &Value| {
        item.as_str().is_some_and(|label| {
            (1..=64).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && !matches!(label, "unverified" | "spam" | "guard-allowed")
        })
    };
    (items.len() <= 20 && items.iter().all(keyword)).then_some(())
}

/// The members of updateInboxMessage's `patch` that are neither the entry's guard nor labels: all booleans.
const PATCH_FLAGS: [&str; 9] = [
    "read",
    "deleted",
    "flagged",
    "answered",
    "draft",
    "forwarded",
    "junk",
    "notJunk",
    "mdnSent",
];

/// updateInboxMessage's body, which is `inbox_mutate`'s input as sent: the schema adds and drops nothing. At least
/// one member must be a change.
fn message_patch(body: &[u8]) -> Option<Value> {
    let raw = json_body(body)?;
    let fields = members(
        &raw,
        &[
            "source",
            "uid",
            "ifModseq",
            "read",
            "deleted",
            "addLabels",
            "removeLabels",
            "flagged",
            "answered",
            "draft",
            "forwarded",
            "junk",
            "notJunk",
            "mdnSent",
        ],
    )?;
    entry_guard(fields)?;
    for flag in PATCH_FLAGS {
        optional(fields, flag, Value::as_bool)?;
    }
    optional(fields, "addLabels", labels)?;
    optional(fields, "removeLabels", labels)?;
    let changes = fields
        .keys()
        .any(|name| !matches!(name.as_str(), "source" | "uid" | "ifModseq"));
    changes.then_some(raw)
}

/// moveInboxMessage's and copyInboxMessage's `transfer`: the entry's guard and the folder to file it in.
fn message_transfer(body: &[u8]) -> Option<Value> {
    let raw = json_body(body)?;
    let fields = members(&raw, &["source", "uid", "ifModseq", "folder"])?;
    entry_guard(fields)?;
    folder_role(fields.get("folder")?)?;
    Some(raw)
}

/// deleteInboxMessage's input: `{...query, folder: 'trash'}`. The query's `permanent` stays the text it is.
fn message_removal(
    source: Option<String>,
    uid: Option<u32>,
    permanent: bool,
    if_modseq: Option<String>,
) -> Value {
    let mut input = Map::new();
    if let Some(source) = source {
        input.insert("source".to_owned(), Value::String(source));
    }
    if let Some(uid) = uid {
        input.insert("uid".to_owned(), Value::from(uid));
    }
    let permanent = if permanent { "true" } else { "false" };
    input.insert("permanent".to_owned(), Value::String(permanent.to_owned()));
    if let Some(if_modseq) = if_modseq {
        input.insert("ifModseq".to_owned(), Value::String(if_modseq));
    }
    input.insert("folder".to_owned(), Value::String("trash".to_owned()));
    Value::Object(input)
}

/// expungeInboxFolder's `uids`: 1 to 500 UIDs.
fn uid_list(value: &Value) -> Option<Vec<i64>> {
    let items = value.as_array()?;
    if !(1..=500).contains(&items.len()) {
        return None;
    }
    items.iter().map(uid).collect()
}

/// createInbox's `domain`: at most 253 characters, lowercased. One outside ASCII is TypeScript's to lowercase.
fn receiving_host(value: &Value) -> Option<String> {
    let host = value.as_str()?;
    (host.is_ascii() && host.len() <= 253).then(|| host.to_ascii_lowercase())
}

/// createInbox's `localPart`: `/^[a-z0-9](?:[a-z0-9_-]|\.(?!\.|$))*$/`, at most 64 characters.
fn local_part(value: &Value) -> Option<String> {
    let local = value.as_str()?;
    let bytes = local.as_bytes();
    let first = bytes.first()?;
    if bytes.len() > 64 || !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return None;
    }
    let rest = bytes.iter().enumerate().skip(1).all(|(at, b)| match b {
        b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' => true,
        // A dot is followed by something, and not by another dot.
        b'.' => bytes.get(at + 1).is_some_and(|next| *next != b'.'),
        _ => false,
    });
    rest.then(|| local.to_owned())
}

/// createInbox's `metadata` as `JSON.stringify` writes it (the member order differs, the bytes don't): an object
/// of at most 16 KiB.
fn metadata(value: &Value) -> Option<String> {
    let text = parse_metadata_json(value, MAX_METADATA_BYTES)?;
    (text.len() <= MAX_METADATA_BYTES).then_some(text)
}

/// createInbox's `limits`: messages and bytes, each defaulting to its most.
fn limits(value: &Value) -> Option<(i64, i64)> {
    let fields = members(value, &["messages", "bytes"])?;
    let messages = optional(fields, "messages", |v| int_in(v, 1, MAX_MESSAGES))?;
    let bytes = optional(fields, "bytes", |v| int_in(v, 1, MAX_BYTES))?;
    Some((messages.unwrap_or(MAX_MESSAGES), bytes.unwrap_or(MAX_BYTES)))
}

/// createInbox's `send`: enabled (default false) and the deprecated perDay (default 20).
fn send(value: &Value) -> Option<(bool, i64)> {
    let fields = members(value, &["enabled", "perDay"])?;
    let enabled = optional(fields, "enabled", Value::as_bool)?;
    let per_day = optional(fields, "perDay", |v| int_in(v, 1, 20))?;
    Some((enabled.unwrap_or(false), per_day.unwrap_or(20)))
}

/// createInbox's `credential`: a name of 1 to 100 characters and 1 to 3 permissions, repeats kept.
fn credential(value: &Value) -> Option<NewCredential> {
    let fields = members(value, &["name", "permissions"])?;
    let name = text_within(fields.get("name")?, 1, 100)?;
    let asked = fields.get("permissions")?.as_array()?;
    if !(1..=3).contains(&asked.len()) {
        return None;
    }
    let permissions = asked
        .iter()
        .map(|permission| match permission.as_str()? {
            "read" => Some("read"),
            "modify" => Some("modify"),
            "send" => Some("send"),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    Some(NewCredential { name, permissions })
}

/// createInbox's `create` schema.
fn new_inbox(body: &[u8], idempotency_key: Option<&str>) -> Option<NewInbox> {
    let raw = json_body(body)?;
    let fields = members(
        &raw,
        &[
            "type",
            "ttlSeconds",
            "graceHours",
            "domain",
            "localPart",
            "name",
            "metadata",
            "clientId",
            "limits",
            "send",
            "credential",
        ],
    )?;
    let kind = match fields.get("type") {
        Some(value) => match value.as_str()? {
            "ephemeral" => "ephemeral",
            "sandbox" => "sandbox",
            "persistent" => "persistent",
            _ => return None,
        },
        None => "ephemeral",
    };
    let ttl_seconds = optional(fields, "ttlSeconds", |v| int_in(v, 60, 2_592_000))?;
    let grace_hours = optional(fields, "graceHours", |v| int_in(v, 0, 168))?;
    let domain = optional(fields, "domain", receiving_host)?;
    let local_part = match fields.get("localPart") {
        Some(Value::Null) => Some(None),
        Some(value) => Some(Some(local_part(value)?)),
        None => None,
    };
    let name = optional(fields, "name", |v| text_within(v, 0, 200))?;
    let metadata = match fields.get("metadata") {
        Some(value) => metadata(value)?,
        None => "{}".to_owned(),
    };
    let client_id = optional(fields, "clientId", |v| text_within(v, 1, 200))?;
    let limits = optional(fields, "limits", limits)?;
    let (send_enabled, send_per_day) = optional(fields, "send", send)?.unwrap_or((false, 20));
    let credential = optional(fields, "credential", credential)?;
    Some(NewInbox {
        kind,
        ttl_seconds: ttl_seconds.unwrap_or(86_400),
        grace_hours: grace_hours.unwrap_or(24),
        domain,
        local_part,
        name,
        metadata,
        client_id,
        limits,
        send_enabled,
        send_per_day,
        credential,
        idempotency: Idempotency::of(idempotency_key, raw)?,
    })
}

/// createInboxAppPassword's body: a trimmed name of 1 to 100 characters, one or both protocols, and the two
/// deprecated caps, which are checked and dropped.
fn new_password(
    inbox_id: String,
    body: &[u8],
    idempotency_key: Option<&str>,
) -> Option<NewPassword> {
    let raw = json_body(body)?;
    let fields = members(&raw, &["name", "protocols", "perDay", "perMonth"])?;
    let name = zod_trim(fields.get("name")?.as_str()?)?;
    if !(1..=100).contains(&js_len(name)) {
        return None;
    }
    let name = name.to_owned();
    let asked = fields.get("protocols")?.as_array()?;
    if !(1..=2).contains(&asked.len()) {
        return None;
    }
    let protocols = asked
        .iter()
        .map(|protocol| match protocol.as_str()? {
            "imap" => Some("imap"),
            "smtp" => Some("smtp"),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    optional(fields, "perDay", |v| int_in(v, 1, 2000))?;
    optional(fields, "perMonth", |v| int_in(v, 1, 62_000))?;
    Some(NewPassword {
        inbox_id,
        name,
        protocols: distinct(protocols),
        idempotency: Idempotency::of(idempotency_key, raw)?,
    })
}

/// createInboxConnection's body. `auth: "oauth"` is refused by the handler after `receivingAdmin`: TypeScript's.
fn new_connection(body: &[u8], idempotency_key: Option<&str>) -> Option<NewConnection> {
    let raw = json_body(body)?;
    let fields = members(&raw, &["inboxes", "client", "auth", "reply"])?;
    let asked = fields.get("inboxes")?.as_array()?;
    if !(1..=20).contains(&asked.len()) {
        return None;
    }
    let inboxes = asked
        .iter()
        .map(|inbox| text_within(inbox, 1, 120))
        .collect::<Option<Vec<_>>>()?;
    let client = match fields.get("client")?.as_str()? {
        "opencode" => "opencode",
        "claude" => "claude",
        "cursor" => "cursor",
        "generic" => "generic",
        _ => return None,
    };
    if fields.get("auth")?.as_str()? != "key" {
        return None;
    }
    let reply = optional(fields, "reply", Value::as_bool)?.unwrap_or(false);
    Some(NewConnection {
        inboxes: distinct(inboxes),
        client,
        reply,
        idempotency: Idempotency::of(idempotency_key, raw)?,
    })
}

fn bodiless(body: &[u8], command: Command) -> Option<Command> {
    body.is_empty().then_some(command)
}

/// Validates the body before authentication or any statement. Nothing for a body the schema refuses or one
/// whose answer could differ from TypeScript's: the request passes through with its bytes.
pub(crate) fn prepare(
    target: MailboxExtraTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
) -> Option<Command> {
    match target {
        MailboxExtraTarget::UpdateInboxMessage {
            inbox_id,
            message_id,
        } => Some(Command::Mutate {
            inbox_id,
            message_id,
            op: "flags",
            payload: message_patch(body)?,
        }),
        MailboxExtraTarget::MoveInboxMessage {
            inbox_id,
            message_id,
        } => Some(Command::Mutate {
            inbox_id,
            message_id,
            op: "move",
            payload: message_transfer(body)?,
        }),
        MailboxExtraTarget::CopyInboxMessage {
            inbox_id,
            message_id,
        } => Some(Command::Mutate {
            inbox_id,
            message_id,
            op: "copy",
            payload: message_transfer(body)?,
        }),
        MailboxExtraTarget::DeleteInboxMessage {
            inbox_id,
            message_id,
            source,
            uid,
            permanent,
            if_modseq,
        } => bodiless(
            body,
            Command::Mutate {
                inbox_id,
                message_id,
                op: if permanent { "expunge" } else { "move" },
                payload: message_removal(source, uid, permanent, if_modseq),
            },
        ),
        MailboxExtraTarget::ExpungeInboxFolder { inbox_id, folder } => {
            let raw = json_body(body)?;
            let uids = optional(members(&raw, &["uids"])?, "uids", uid_list)?;
            Some(Command::ExpungeFolder {
                inbox_id,
                folder,
                uids,
            })
        }
        MailboxExtraTarget::CreateInbox => Some(Command::CreateInbox(Box::new(new_inbox(
            body,
            idempotency_key,
        )?))),
        MailboxExtraTarget::CreateInboxAppPassword(inbox_id) => Some(Command::CreatePassword(
            new_password(inbox_id, body, idempotency_key)?,
        )),
        MailboxExtraTarget::RevokeInboxAppPassword {
            inbox_id,
            password_id,
        } => bodiless(
            body,
            Command::RevokePassword {
                inbox_id,
                password_id,
            },
        ),
        MailboxExtraTarget::CreateInboxConnection => Some(Command::CreateConnection(
            new_connection(body, idempotency_key)?,
        )),
        MailboxExtraTarget::ReleaseRetiredAddress(address) => {
            bodiless(body, Command::ReleaseRetired { address })
        }
        MailboxExtraTarget::UpdateInboundScanPolicy => {
            let raw = json_body(body)?;
            let spam = match members(&raw, &["spam"])?.get("spam")?.as_str()? {
                "store" => "store",
                "quarantine" => "quarantine",
                _ => return None,
            };
            Some(Command::ScanPolicy { spam })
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
        Command::Mutate {
            inbox_id,
            message_id,
            op,
            payload,
        } => {
            mail_admin(key)?;
            // As TypeScript's one statement: what the function did is committed before its answer is read.
            let answer = in_tx!(db, |tx| mutate(
                &mut tx,
                workspace,
                &inbox_id,
                &message_id,
                op,
                &payload
            ))?;
            inbox_mutate_unwrap(answer).map(WriteOk::json)
        }
        Command::ExpungeFolder {
            inbox_id,
            folder,
            uids,
        } => {
            mail_admin(key)?;
            let answer = in_tx!(db, |tx| expunge_folder(
                &mut tx, workspace, &inbox_id, &folder, &uids
            ))?;
            inbox_mutate_unwrap(answer).map(WriteOk::json)
        }
        Command::CreateInbox(input) => {
            // mailboxAuth refuses before mailboxCreates claims the key.
            mailbox_admin(key, MAIL_AREA, &INBOXES_WRITE, &INBOXES_WRITE_WORKSPACE)?;
            match in_tx!(db, |tx| create_inbox(&mut tx, key, path, &input, audit))? {
                Settled::Done(answer) => Ok(answer),
                Settled::Refused(refusal) => Err(refusal),
            }
        }
        Command::CreatePassword(input) => {
            password_admin(key)?;
            in_tx!(db, |tx| create_password(
                &mut tx, settings, key, path, audit, &input
            ))
        }
        Command::RevokePassword {
            inbox_id,
            password_id,
        } => {
            password_admin(key)?;
            in_tx!(db, |tx| revoke_password(
                &mut tx,
                key,
                audit,
                &inbox_id,
                &password_id
            ))
        }
        Command::CreateConnection(input) => {
            // agentSetupRefusal (app.ts) comes before authenticatedCreates claims the key and before the handler's
            // receivingAdmin.
            if key.row.agent_setup {
                return Err(auth::agent_credential_refusal());
            }
            if input.idempotency.is_none() {
                auth::require_receiving_admin_write(&key.row)?;
            }
            in_tx!(db, |tx| create_connection(
                &mut tx, settings, key, path, audit, &input
            ))
        }
        Command::ReleaseRetired { address } => {
            mailbox_admin(key, MAIL_AREA, &INBOXES_WRITE, &INBOXES_WRITE_WORKSPACE)?;
            in_tx!(db, |tx| release_retired(&mut tx, key, audit, &address))?;
            Ok(WriteOk::json(r#"{"ok":true}"#.to_owned()))
        }
        Command::ScanPolicy { spam } => {
            mailbox_admin(
                key,
                MAIL_AREA,
                &RECEIVING_RULES_WRITE,
                &RECEIVING_RULES_WRITE_WORKSPACE,
            )?;
            in_tx!(db, |tx| scan_policy(&mut tx, key, audit, spam))
        }
    }
}

/// `mailboxAuth` for a workspace API key on a write: no sender-domain limit, then manage.
fn mailbox_admin(
    key: &AuthenticatedKey,
    area: &str,
    required: &'static Required,
    required_workspace: &'static Required,
) -> Result<(), Failure> {
    auth::require_mailbox_admin(&key.row, &key.id, area, required, required_workspace)
}

/// The message and folder routes are received mail's (`requiredFor`).
fn mail_admin(key: &AuthenticatedKey) -> Result<(), Failure> {
    mailbox_admin(
        key,
        MAIL_AREA,
        &RECEIVED_MAIL_WRITE,
        &RECEIVED_MAIL_WRITE_WORKSPACE,
    )
}

/// The mail client password routes are Configuration's. `manager` then admits every key `mailboxAuth` did.
fn password_admin(key: &AuthenticatedKey) -> Result<(), Failure> {
    mailbox_admin(
        key,
        PASSWORD_AREA,
        &CONFIGURATION_WRITE,
        &CONFIGURATION_WRITE_WORKSPACE,
    )
}

/// `JSON.stringify` of a string or of a list of strings.
fn encoded<T: Serialize + ?Sized>(value: &T) -> Result<String, Failure> {
    serde_json::to_string(value).map_err(|_| Failure::internal())
}

fn refusal(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: Option<&'static str>,
) -> Failure {
    let mut failure = Failure::new(status, code, message);
    failure.field = field;
    failure
}

fn conflict(
    code: &'static str,
    message: impl Into<String>,
    field: Option<&'static str>,
) -> Failure {
    refusal(StatusCode::CONFLICT, code, message, field)
}

/// What a create does about its Idempotency-Key.
enum Claimed<'a> {
    /// No key, or this request now owns it: the scope to complete before committing.
    Run(Option<IdempotencyScope<'a>>),
    /// A finished request's answer.
    Replayed(WriteOk),
}

/// `idempotentCreates` for an ordinary API key: the claim, and the stored answer of a finished request, whose
/// status is one of `stored`.
async fn claim<'a>(
    tx: &mut WriteTx<'_>,
    key: &'a AuthenticatedKey,
    route: &'a str,
    idempotency: Option<&'a Idempotency>,
    stored: &[StatusCode],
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
        ClaimOutcome::Replayed(receipt) => Ok(Claimed::Replayed(unwrap_create_replay_any(
            receipt, route, stored,
        )?)),
    }
}

/// `unwrap` of `folders.ts`: the function's object as TypeScript answers it, or its refusal. No row is an inbox
/// this credential doesn't see.
fn inbox_mutate_unwrap(raw: Option<String>) -> Result<String, Failure> {
    let absent = || {
        Failure::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "No such inbox for this credential.",
        )
    };
    let Some(raw) = raw else {
        return Err(absent());
    };
    let result: Value = serde_json::from_str(&raw).map_err(|_| Failure::internal())?;
    if result.is_null() {
        return Err(absent());
    }
    match result.get("error") {
        Some(Value::String(code)) if !code.is_empty() => Err(match code.as_str() {
            "NOT_FOUND" => absent(),
            "MESSAGE_GONE" => Failure::new(
                StatusCode::NOT_FOUND,
                "MESSAGE_GONE",
                "No such message or folder entry in this inbox.",
            ),
            "AMBIGUOUS_ENTRY" => conflict(
                "AMBIGUOUS_ENTRY",
                "This message has several folder entries. Pass source and uid from the folder listing.",
                None,
            ),
            "LABEL_LIMIT" => Failure::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "LABEL_LIMIT",
                "A message may have at most 64 keywords.",
            ),
            "MODIFIED" => conflict(
                "MODIFIED",
                "Message changed after ifModseq. Read the new state before retrying.",
                None,
            ),
            _ => Failure::internal(),
        }),
        Some(Value::String(_) | Value::Null) | None => Ok(js_json(&raw).unwrap_or(raw)),
        Some(_) => Err(Failure::internal()),
    }
}

/// `mutate` of `folders.ts`: the function's answer as text, or nothing when the inbox isn't one the key sees.
async fn mutate(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    inbox_id: &str,
    message_id: &str,
    op: &str,
    payload: &Value,
) -> Result<Option<String>, Failure> {
    let rows = tx
        .query(
            &INBOX_MUTATE,
            &[&workspace, &inbox_id, &message_id, &op, &Json(payload)],
        )
        .await
        .map_err(map_db_error)?;
    match rows.first() {
        Some(row) => column(row, "r"),
        None => Ok(None),
    }
}

/// expungeInboxFolder's statement, answered as `mutate`'s is.
async fn expunge_folder(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    inbox_id: &str,
    folder: &str,
    uids: &Option<Vec<i64>>,
) -> Result<Option<String>, Failure> {
    let rows = tx
        .query(&FOLDER_EXPUNGE, &[&workspace, &inbox_id, &folder, uids])
        .await
        .map_err(map_db_error)?;
    match rows.first() {
        Some(row) => column(row, "r"),
        None => Ok(None),
    }
}

/// The inbox key createInbox makes with the inbox, or createInboxConnection makes for its inboxes.
struct IssuedKey {
    id: String,
    secret: String,
    hash: String,
    prefix: String,
}

impl IssuedKey {
    fn new() -> Result<Self, Failure> {
        let secret = random_secret("nm_mbx_")?;
        Ok(Self {
            id: new_id("mbk"),
            hash: auth::digest(&secret),
            prefix: shown_prefix(&secret),
            secret,
        })
    }
}

/// `randomLocal`, three times: 10 characters each, 5 bits of a random byte apiece.
fn random_locals() -> Result<Vec<String>, Failure> {
    let bytes = random_bytes::<30>()?;
    Ok(bytes
        .chunks(10)
        .map(|chunk| {
            chunk
                .iter()
                .map(|b| char::from(LOCAL_ALPHABET[usize::from(b & 31)]))
                .collect()
        })
        .collect())
}

impl NewInbox {
    /// `input.localPart` where TypeScript asks whether there is one: a null is none.
    fn local(&self) -> Option<&str> {
        self.local_part.as_ref().and_then(|local| local.as_deref())
    }

    /// `input.domain` where TypeScript asks whether there is one: an empty one is none.
    fn host(&self) -> Option<&str> {
        self.domain.as_deref().filter(|domain| !domain.is_empty())
    }

    /// The handler's own refusals, in its order, for a key `access(c, 'create')` admits as the administrator.
    fn refused(&self, key: &AuthenticatedKey) -> Result<(), Failure> {
        if self.kind == "persistent" && (self.ttl_seconds != 86_400 || self.grace_hours != 24) {
            return Err(refusal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "VALIDATION_FAILED",
                "A persistent inbox has no lease or grace period.",
                None,
            ));
        }
        let Some(credential) = &self.credential else {
            return self.sandbox_only();
        };
        if key.row.agent_setup {
            return Err(auth::agent_credential_refusal());
        }
        if credential.permissions.contains(&"send") && !self.send_enabled {
            return Err(refusal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "VALIDATION_FAILED",
                "A key with send permission needs send.enabled: true.",
                Some("credential.permissions"),
            ));
        }
        self.sandbox_only()
    }

    fn sandbox_only(&self) -> Result<(), Failure> {
        if self.kind == "sandbox"
            && (self.host().is_some() || self.local().is_some() || self.send_enabled)
        {
            return Err(refusal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "SANDBOX_ONLY",
                "Sandbox inboxes get a generated .invalid address and cannot send: omit domain, localPart and send.",
                None,
            ));
        }
        Ok(())
    }

    /// `JSON.stringify({...input, limits})`: what the function stores as the inbox's `create_request` and compares
    /// a `clientId` retry with. A temporary inbox without `limits` gets the defaults; a persistent one none.
    fn request(&self) -> Result<String, Failure> {
        let mut out = format!(
            r#"{{"type":{},"ttlSeconds":{},"graceHours":{},"metadata":{},"send":{{"enabled":{},"perDay":{}}}"#,
            encoded(self.kind)?,
            self.ttl_seconds,
            self.grace_hours,
            self.metadata,
            self.send_enabled,
            self.send_per_day
        );
        if let Some(domain) = &self.domain {
            out.push_str(&format!(r#","domain":{}"#, encoded(domain)?));
        }
        match &self.local_part {
            Some(Some(local)) => out.push_str(&format!(r#","localPart":{}"#, encoded(local)?)),
            Some(None) => out.push_str(r#","localPart":null"#),
            None => {}
        }
        if let Some(name) = &self.name {
            out.push_str(&format!(r#","name":{}"#, encoded(name)?));
        }
        if let Some(client_id) = &self.client_id {
            out.push_str(&format!(r#","clientId":{}"#, encoded(client_id)?));
        }
        let limits = self
            .limits
            .or((self.kind != "persistent").then_some((MAX_MESSAGES, MAX_BYTES)));
        if let Some((messages, bytes)) = limits {
            out.push_str(&format!(
                r#","limits":{{"messages":{messages},"bytes":{bytes}}}"#
            ));
        }
        if let Some(credential) = &self.credential {
            out.push_str(&format!(
                r#","credential":{{"name":{},"permissions":{}}}"#,
                encoded(&credential.name)?,
                encoded(&credential.permissions)?
            ));
        }
        out.push('}');
        Ok(out)
    }

    /// `JSON.stringify(p)`, the function's input, for a key that is the workspace's administrator on a deployment
    /// that isn't hosted. `key` and `sandboxHost` are members only when they have a value (the function asks
    /// `p ? 'key'`), and `mxRegion` matters only when hosted.
    fn payload(
        &self,
        key: &AuthenticatedKey,
        inbox_id: &str,
        issued: Option<&IssuedKey>,
    ) -> Result<String, Failure> {
        let mut out = format!(
            r#"{{"wid":{},"actor":{},"admin":true,"manageAddress":true,"hosted":false,"id":{},"input":{}"#,
            encoded(&key.row.workspace_id)?,
            encoded(&key.id)?,
            encoded(inbox_id)?,
            self.request()?
        );
        if let Some(issued) = issued {
            out.push_str(&format!(
                r#","key":{{"id":{},"hash":{},"prefix":{}}}"#,
                encoded(&issued.id)?,
                encoded(&issued.hash)?,
                encoded(&issued.prefix)?
            ));
        }
        if self.kind == "sandbox" {
            let digest = auth::digest(&key.row.workspace_id);
            let head = digest.get(..24).ok_or_else(Failure::internal)?;
            out.push_str(&format!(
                r#","sandboxHost":{}"#,
                encoded(&format!("{head}.sandbox.invalid"))?
            ));
        }
        let locals = match self.local() {
            Some(local) => vec![local.to_owned()],
            None => random_locals()?,
        };
        out.push_str(&format!(r#","locals":{}}}"#, encoded(&locals)?));
        Ok(out)
    }
}

/// A refusal `create_managed_inbox` answered.
struct Refused {
    error: String,
    domain: Option<String>,
    domain_id: Option<String>,
    mx: Option<String>,
}

/// `Holder` of `routes.ts`: the mailbox that holds an address, and how.
struct Holder {
    id: String,
    kind: String,
    address: String,
    how: String,
}

/// `takenMessage`: what holds the address asked for and the call that frees it.
fn taken_message(address: &str, holder: Option<&Holder>) -> String {
    let random = "Or omit localPart for a random address.";
    let Some(holder) = holder else {
        return format!(
            "{address} is already in use. Omit localPart for a random address, or choose another."
        );
    };
    let id = holder.id.as_str();
    if holder.how != "primary" {
        return format!(
            "{address} belongs to {} ({id}). Remove it there first (PATCH /v1/inbound/addresses/{id}), then create the inbox. {random}",
            holder.address
        );
    }
    if holder.kind == "inbox" {
        return format!(
            "{address} is already the agent inbox {id}: use it (GET /v1/inboxes/{id}). {random}"
        );
    }
    format!(
        "{address} is already the receiving address {id}. A permanent address opens in a mail app as it is: create its app password with POST /v1/inboxes/{id}/app-passwords. To replace it with an inbox, delete it first (DELETE /v1/inbound/addresses/{id}?detach=true also takes it out of the routes that deliver to it), then create the inbox. {random}"
    )
}

/// `createError`: every create refusal names the next step. Self-hosted, a domain has no MX hostname of its own
/// (`claimMxHost` is null), so `mx` is the function's.
fn create_refusal(refused: &Refused, input: &NewInbox, holder: Option<&Holder>) -> Failure {
    // `r.domain ?? input.domain`, and a value JavaScript has none of, as a template literal writes them.
    let host = refused
        .domain
        .as_deref()
        .or(input.domain.as_deref())
        .unwrap_or("undefined");
    let local = input.local();
    match refused.error.as_str() {
        "BYO_KEPT_POLICY_REQUIRED" => conflict(
            "BYO_KEPT_POLICY_REQUIRED",
            "Update the BYO receiving stack to kept-v1 and have the installation operator verify the binding before creating a persistent inbox.",
            None,
        ),
        "ADMIN_REQUIRED" => {
            let mut failure = refusal(
                StatusCode::FORBIDDEN,
                "ADMIN_REQUIRED",
                format!(
                    "{host} automatically creates an address for incoming mail. Creating an inbox here needs an admin using the dashboard or an unrestricted manage key. Choose a receiving domain without an auto-create catch-all, or create a sandbox inbox. Needs Inboxes: write on the whole workspace."
                ),
                Some("domain"),
            );
            failure.required = Some(&INBOXES_WRITE_WORKSPACE);
            failure
        }
        "RECEIVING_DOMAIN_REQUIRED" => match input.host() {
            Some(domain) => conflict(
                "RECEIVING_DOMAIN_REQUIRED",
                format!(
                    "{domain} is not a receiving host of this workspace. Omit domain to use the oldest active one, or pick a host from GET /v1/inbound/domains."
                ),
                Some("domain"),
            ),
            None => conflict(
                "RECEIVING_DOMAIN_REQUIRED",
                r#"This workspace has no receiving domain yet. Add a domain, enable receiving on it and publish its MX record (Domains in the dashboard, or POST /v1/inbound/domains/{id}/enable), then retry once its status is active. To test without DNS, create an inbox with {"type":"sandbox"} and send it mail with POST /v1/inboxes/{id}/simulate."#,
                None,
            ),
        },
        "RECEIVING_NOT_ACTIVE" => conflict(
            "RECEIVING_NOT_ACTIVE",
            format!(
                "Receiving on {host} is waiting for its MX record. Publish {}, then retry; POST /v1/inbound/domains/{}/check rechecks DNS now.",
                refused.mx.as_deref().unwrap_or("undefined"),
                refused.domain_id.as_deref().unwrap_or("undefined")
            ),
            Some("domain"),
        ),
        "ADDRESS_RESERVED" => conflict(
            "ADDRESS_RESERVED",
            "This role address cannot be leased to an inbox.",
            None,
        ),
        "INBOX_GONE" => conflict(
            "INBOX_GONE",
            "This lease has ended. Choose a new clientId.",
            None,
        ),
        "ADDRESS_TAKEN" => match local {
            Some(local) => conflict(
                "ADDRESS_TAKEN",
                taken_message(&format!("{local}@{host}"), holder),
                Some("localPart"),
            ),
            None => {
                let mut failure = conflict(
                    "ADDRESS_TAKEN",
                    "No free random address was found. Retry the request.",
                    None,
                );
                failure.retryable = true;
                failure
            }
        },
        "ADDRESS_RETIRED" => conflict(
            "ADDRESS_RETIRED",
            format!(
                "{}@{host} belonged to a deleted inbox and stays reserved for 30 days. Omit localPart for a random address.",
                local.unwrap_or("undefined")
            ),
            Some("localPart"),
        ),
        "EPHEMERAL_INBOX_LIMIT" => conflict(
            "EPHEMERAL_INBOX_LIMIT",
            "This workspace already has 50,000 retained inboxes (including grace and pending erasure). Delete ones you no longer need with DELETE /v1/inboxes/{id}, then retry.",
            None,
        ),
        "INBOX_CREATE_RATE" => {
            // `60 - new Date().getUTCSeconds()`.
            let second = (clock::unix_ms() / 1000).rem_euclid(60);
            let wait = u32::try_from(60 - second).unwrap_or(60);
            Failure::new(
                StatusCode::TOO_MANY_REQUESTS,
                "INBOX_CREATE_RATE",
                "A workspace can create 60 inboxes per minute. Retry after the Retry-After header’s seconds.",
            )
            .retry_seconds(wait)
        }
        "IDEMPOTENCY_CONFLICT" => {
            let client_id = input
                .client_id
                .as_deref()
                .and_then(|client_id| serde_json::to_string(client_id).ok())
                .unwrap_or_else(|| "undefined".to_owned());
            conflict(
                "IDEMPOTENCY_CONFLICT",
                format!(
                    "clientId {client_id} was already used for a different request. Reuse a clientId only to retry the same create."
                ),
                Some("clientId"),
            )
        }
        _ => conflict(
            "INBOX_CREATE_FAILED",
            "The inbox could not be created.",
            None,
        ),
    }
}

/// `holderOf`.
async fn holder_of(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    address: &str,
) -> Result<Option<Holder>, Failure> {
    let rows = tx
        .query(&ADDRESS_HOLDER, &[&workspace, &address])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    Ok(Some(Holder {
        id: column(row, "id")?,
        kind: column(row, "kind")?,
        address: column(row, "address")?,
        how: column(row, "how")?,
    }))
}

/// Frees the claim a refused create holds, in a transaction that commits.
async fn release(
    tx: &mut WriteTx<'_>,
    scope: Option<&IdempotencyScope<'_>>,
) -> Result<(), Failure> {
    let Some(scope) = scope else {
        return Ok(());
    };
    tx.query(
        &IDEMPOTENCY_RELEASE,
        &[
            &scope.workspace_id,
            &scope.actor_key_id,
            &scope.path,
            &scope.key,
        ],
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// How createInbox's transaction ends. Both commit.
enum Settled {
    Done(WriteOk),
    /// The function refused: what it wrote first stays, as in TypeScript's one statement.
    Refused(Failure),
}

/// `{...r.inbox, credential}`: the inbox with the key made for it, last.
fn with_credential(
    inbox: &str,
    credential: &NewCredential,
    issued: &IssuedKey,
    delete_after: Option<&str>,
) -> Result<String, Failure> {
    let head = inbox
        .strip_suffix('}')
        .filter(|head| head.len() > 1)
        .ok_or_else(Failure::internal)?;
    let expires_at = match delete_after {
        Some(at) => encoded(at)?,
        None => "null".to_owned(),
    };
    Ok(format!(
        r#"{head},"credential":{{"id":{},"secret":{},"permissions":{},"expiresAt":{expires_at}}}}}"#,
        encoded(&issued.id)?,
        encoded(&issued.secret)?,
        encoded(&credential.permissions)?
    ))
}

/// createInbox: the claim, the handler's refusals, then the function. A `clientId` it has seen with the same
/// input answers that inbox again (200, no key made); a new persistent inbox is audited.
async fn create_inbox(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    route: &str,
    input: &NewInbox,
    audit: &AuditMeta,
) -> Result<Settled, Failure> {
    let stored = [StatusCode::CREATED, StatusCode::OK];
    let scope = match claim(tx, key, route, input.idempotency.as_ref(), &stored).await? {
        Claimed::Run(scope) => scope,
        Claimed::Replayed(answer) => return Ok(Settled::Done(answer)),
    };
    input.refused(key)?;
    let workspace = key.row.workspace_id.as_str();
    let issued = match &input.credential {
        Some(_) => Some(IssuedKey::new()?),
        None => None,
    };
    let inbox_id = new_id("mbx");
    let payload = input.payload(key, &inbox_id, issued.as_ref())?;
    let rows = tx
        .query(&INBOX_CREATE, &[&payload])
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let error = column::<Option<String>>(row, "error")?.filter(|error| !error.is_empty());
    if let Some(error) = error {
        let refused = Refused {
            error,
            domain: column(row, "domain")?,
            domain_id: column(row, "domain_id")?,
            mx: column(row, "mx")?,
        };
        let taken = refused
            .domain
            .as_deref()
            .filter(|domain| !domain.is_empty());
        let holder = match (refused.error.as_str(), input.local(), taken) {
            ("ADDRESS_TAKEN", Some(local), Some(domain)) => {
                holder_of(tx, workspace, &format!("{local}@{domain}").to_lowercase()).await?
            }
            _ => None,
        };
        release(tx, scope.as_ref()).await?;
        return Ok(Settled::Refused(create_refusal(
            &refused,
            input,
            holder.as_ref(),
        )));
    }
    let inbox = column::<Option<String>>(row, "inbox")?
        .and_then(|inbox| js_json(&inbox))
        .ok_or_else(Failure::internal)?;
    if column::<bool>(row, "replay")? {
        if let Some(scope) = &scope {
            complete_create_idempotency(tx, scope, StatusCode::OK, &inbox).await?;
        }
        return Ok(Settled::Done(
            WriteOk::json(inbox).with_status(StatusCode::OK),
        ));
    }
    // Ephemeral and sandbox inboxes are agent working state: only a persistent one is audited.
    if input.kind == "persistent" {
        let created: Option<String> = column(row, "inbox_id")?;
        let address: Option<String> = column(row, "address")?;
        let name: Option<String> = column(row, "name")?;
        let inbox_key = input.credential.as_ref().map(|credential| {
            let detail = json!({ "name": credential.name, "permissions": credential.permissions });
            Json(redact_summary(&detail, 0))
        });
        let request_id = audit.request_id.to_string();
        tx.query(
            &INBOX_CREATE_AUDIT,
            &[
                &workspace,
                &key.id,
                &created,
                &address,
                &name,
                &inbox_key,
                &input.send_enabled,
                &request_id,
                &audit.ip_network,
                &audit.user_agent,
            ],
        )
        .await
        .map_err(map_db_error)?;
    }
    let body = match (&input.credential, &issued) {
        (Some(credential), Some(issued)) => {
            let delete_after: Option<String> = column(row, "delete_after")?;
            with_credential(&inbox, credential, issued, delete_after.as_deref())?
        }
        _ => inbox,
    };
    if let Some(scope) = &scope {
        // A body holding the key's secret is withheld from the receipt.
        complete_create_idempotency(tx, scope, StatusCode::CREATED, &body).await?;
    }
    Ok(Settled::Done(WriteOk::json(body)))
}

/// 16 random bytes as eight groups of four hex digits: `hex.match(/.{4}/g).join('-')`.
fn app_password() -> Result<String, Failure> {
    let hex = encode_hex(&random_bytes::<16>()?);
    let groups: Vec<&str> = (0..8)
        .filter_map(|group| hex.get(group * 4..group * 4 + 4))
        .collect();
    if groups.len() != 8 {
        return Err(Failure::internal());
    }
    Ok(groups.join("-"))
}

/// createInboxAppPassword: the claim, the agent key's refusal, then the password, its count and its audit row.
async fn create_password(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    route: &str,
    audit: &AuditMeta,
    input: &NewPassword,
) -> Result<WriteOk, Failure> {
    let scope = match claim(
        tx,
        key,
        route,
        input.idempotency.as_ref(),
        &[StatusCode::CREATED],
    )
    .await?
    {
        Claimed::Run(scope) => scope,
        Claimed::Replayed(answer) => return Ok(answer),
    };
    if key.row.agent_setup {
        return Err(auth::agent_credential_refusal());
    }
    let workspace = key.row.workspace_id.as_str();
    let inbox_id = input.inbox_id.as_str();
    let id = new_id("app");
    let password = app_password()?;
    let hash = settings
        .webhook_keys
        .as_ref()
        .ok_or_else(Failure::internal)?
        .protocol_password_digest(&password)?;
    let kept = tx
        .query(&PASSWORD_KEEP, &[&workspace, &inbox_id])
        .await
        .map_err(map_db_error)?;
    let state = match kept.first() {
        Some(row) => column::<Option<String>>(row, "state")?,
        None => None,
    };
    if state.as_deref() == Some("policy") {
        return Err(conflict(
            "BYO_KEPT_POLICY_REQUIRED",
            "Update the BYO receiving stack to kept-v1 and have the installation operator verify the binding before opening an address in a mail app.",
            None,
        ));
    }
    let issued = tx
        .query(
            &PASSWORD_ISSUE,
            &[
                &workspace,
                &inbox_id,
                &id,
                &input.name,
                &hash,
                &input.protocols,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let Some(row) = issued.first() else {
        return Err(conflict(
            "INBOX_UNAVAILABLE",
            "Choose a permanent address or a persistent inbox with fewer than 20 app passwords. An expiring or sandbox inbox and a temporary address can’t open in a mail app.",
            None,
        ));
    };
    let created: String = column(row, "created")?;
    let summary = json!({
        "after": { "name": input.name, "inboxId": inbox_id, "protocols": input.protocols },
    });
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "app_password.create",
        Some("app_password"),
        Some(&id),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    let body = format!(
        r#"{{"id":{},"name":{},"protocols":{},"password":{},"createdAt":{}}}"#,
        encoded(&id)?,
        encoded(&input.name)?,
        encoded(&input.protocols)?,
        encoded(&password)?,
        encoded(&created)?
    );
    if let Some(scope) = &scope {
        // The password is shown once: the receipt names what was made and withholds the body.
        complete_create_idempotency(tx, scope, StatusCode::CREATED, &body).await?;
    }
    Ok(WriteOk::json(body))
}

/// revokeInboxAppPassword: the function says whether an active password of this inbox was revoked.
async fn revoke_password(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    inbox_id: &str,
    password_id: &str,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&PASSWORD_REVOKE, &[&workspace, &inbox_id, &password_id])
        .await
        .map_err(map_db_error)?;
    let revoked = match rows.first() {
        Some(row) => column::<Option<bool>>(row, "ok")?.unwrap_or(false),
        None => false,
    };
    if !revoked {
        return Err(Failure::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "No such active password.",
        ));
    }
    let summary = json!({ "before": { "inboxId": inbox_id } });
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "app_password.revoke",
        Some("app_password"),
        Some(password_id),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    Ok(WriteOk::json(r#"{"revoked":true}"#.to_owned()))
}

/// `text.slice(0, units)` as Postgres stores it: a cut through a surrogate pair leaves half of one, which the
/// driver writes as U+FFFD.
fn js_slice(text: &str, units: usize) -> String {
    let mut out = String::new();
    let mut taken = 0;
    for ch in text.chars() {
        let width = ch.len_utf16();
        if taken + width > units {
            if taken < units {
                out.push('\u{fffd}');
            }
            break;
        }
        taken += width;
        out.push(ch);
    }
    out
}

/// `mcpClientNames`.
fn client_name(client: &str) -> &'static str {
    match client {
        "opencode" => "OpenCode",
        "claude" => "Claude Code",
        "cursor" => "Cursor",
        _ => "Other MCP client",
    }
}

/// createInboxConnection: the claim, `receivingAdmin`, then a key limited to the inboxes asked for, inside the
/// client's config. The key expires with the first of its inboxes to be erased, unless one of them stays.
async fn create_connection(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    route: &str,
    audit: &AuditMeta,
    input: &NewConnection,
) -> Result<WriteOk, Failure> {
    let scope = match claim(
        tx,
        key,
        route,
        input.idempotency.as_ref(),
        &[StatusCode::CREATED],
    )
    .await?
    {
        Claimed::Run(scope) => scope,
        Claimed::Replayed(answer) => return Ok(answer),
    };
    auth::require_receiving_admin_write(&key.row)?;
    let workspace = key.row.workspace_id.as_str();
    // `mcpServerUrl`: PUBLIC_URL is kept as its origin.
    let origin = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let url = format!("{origin}/mcp");
    let found = tx
        .query(&CONNECTION_INBOXES, &[&workspace, &input.inboxes])
        .await
        .map_err(map_db_error)?;
    let first = match found.first() {
        Some(first) if found.len() == input.inboxes.len() => first,
        _ => {
            return Err(refusal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "UNKNOWN_INBOX",
                "Choose active inboxes in this workspace.",
                Some("inboxes"),
            ));
        }
    };
    let expires: Option<String> = column(first, "expires")?;
    // Named for what it opens and who uses it: "Support triage · OpenCode".
    let what = if found.len() == 1 {
        column::<String>(first, "label")?
    } else {
        format!("{} inboxes", found.len())
    };
    let name = js_slice(&format!("{what} · {}", client_name(input.client)), 100);
    let issued = IssuedKey::new()?;
    let permissions: &[&str] = if input.reply {
        &["read", "send"]
    } else {
        &["read"]
    };
    tx.query(
        &CONNECTION_KEY_INSERT,
        &[
            &issued.id,
            &workspace,
            &name,
            &issued.hash,
            &issued.prefix,
            &expires,
            &Json(&input.inboxes),
            &Json(permissions),
        ],
    )
    .await
    .map_err(map_db_error)?;
    let summary = json!({
        "after": {
            "client": input.client,
            "auth": "key",
            "inboxIds": input.inboxes,
            "permissions": permissions,
        },
    });
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "inbox_connection.create",
        Some("inbox_key"),
        Some(&issued.id),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    let config = mcp_client_config_json(input.client, &url, McpAuth::Bearer(&issued.secret))?;
    let body = format!(
        r#"{{"id":{},"inboxes":{},"config":{config},"nextStep":"Copy the config to your agent. The bearer key is shown only once."}}"#,
        encoded(&issued.id)?,
        encoded(&input.inboxes)?
    );
    if let Some(scope) = &scope {
        // The config holds the bearer key: the receipt names what was made and withholds the body.
        complete_create_idempotency(tx, scope, StatusCode::CREATED, &body).await?;
    }
    Ok(WriteOk::json(body))
}

/// releaseRetiredAddress: an address that wasn't retired is released all the same (200, and no audit row).
async fn release_retired(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    address: &str,
) -> Result<(), Failure> {
    let workspace = key.row.workspace_id.as_str();
    let request_id = audit.request_id.to_string();
    tx.query(
        &RETIRED_RELEASE,
        &[
            &workspace,
            &address,
            &key.id,
            &request_id,
            &audit.ip_network,
            &audit.user_agent,
        ],
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// updateInboundScanPolicy: the policy is set, and audited with the one it replaced.
async fn scan_policy(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    spam: &'static str,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&SCAN_POLICY, &[&workspace, &spam])
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let prior: Option<String> = column(row, "prior")?;
    let summary = json!({ "before": { "spam": prior }, "after": { "spam": spam } });
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "settings.inbound_policy",
        Some("workspace"),
        Some(workspace),
        &summary,
    )
    .await
    .map_err(map_db_error)?;
    Ok(WriteOk::json(format!(r#"{{"spam":{}}}"#, encoded(spam)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writes::MailboxExtraTarget as Target;

    fn message(make: fn(String, String) -> Target) -> Target {
        make("mbx_1".to_owned(), "msg_1".to_owned())
    }

    fn patch() -> Target {
        message(|inbox_id, message_id| Target::UpdateInboxMessage {
            inbox_id,
            message_id,
        })
    }

    fn transfer() -> Target {
        message(|inbox_id, message_id| Target::MoveInboxMessage {
            inbox_id,
            message_id,
        })
    }

    fn inbox(body: &str) -> Option<NewInbox> {
        new_inbox(body.as_bytes(), None)
    }

    #[test]
    fn message_bodies_are_the_strict_schemas() {
        assert!(matches!(
            prepare(patch(), br#"{"read":true,"uid":7,"addLabels":["a_b-1"]}"#, None),
            Some(Command::Mutate { op: "flags", payload, .. })
                if payload == json!({"read": true, "uid": 7, "addLabels": ["a_b-1"]})
        ));
        for refused in [
            &br#"{"source":"inbox","uid":7,"ifModseq":"9"}"#[..],
            br#"{}"#,
            br#"{"read":1}"#,
            br#"{"read":true,"uid":0}"#,
            br#"{"read":true,"uid":7.0}"#,
            br#"{"read":true,"uid":4294967296}"#,
            br#"{"read":true,"ifModseq":"01"}"#,
            br#"{"read":true,"source":"spam"}"#,
            br#"{"addLabels":["spam"]}"#,
            br#"{"addLabels":["two words"]}"#,
            br#"{"read":true,"folder":"trash"}"#,
        ] {
            assert!(prepare(patch(), refused, None).is_none());
        }
        assert!(matches!(
            prepare(
                transfer(),
                br#"{"folder":"fld_0123456789abcdef0123456789abcdef","source":"inbox"}"#,
                None
            ),
            Some(Command::Mutate { op: "move", .. })
        ));
        for refused in [&br#"{"source":"inbox"}"#[..], br#"{"folder":"Work"}"#] {
            assert!(prepare(transfer(), refused, None).is_none());
        }
    }

    #[test]
    fn a_delete_moves_to_trash_or_expunges() {
        let delete = |permanent| Target::DeleteInboxMessage {
            inbox_id: "mbx_1".to_owned(),
            message_id: "msg_1".to_owned(),
            source: Some("inbox".to_owned()),
            uid: Some(42),
            permanent,
            if_modseq: None,
        };
        assert!(matches!(
            prepare(delete(false), b"", None),
            Some(Command::Mutate { op: "move", payload, .. })
                if payload == json!({"source": "inbox", "uid": 42, "permanent": "false", "folder": "trash"})
        ));
        assert!(matches!(
            prepare(delete(true), b"", None),
            Some(Command::Mutate { op: "expunge", payload, .. }) if payload["permanent"] == "true"
        ));
        assert!(prepare(delete(true), b"{}", None).is_none());
    }

    #[test]
    fn expunge_takes_no_uids_or_up_to_500() {
        let folder = || Target::ExpungeInboxFolder {
            inbox_id: "mbx_1".to_owned(),
            folder: "trash".to_owned(),
        };
        assert!(matches!(
            prepare(folder(), b"{}", None),
            Some(Command::ExpungeFolder { uids: None, .. })
        ));
        assert!(matches!(
            prepare(folder(), br#"{"uids":[1,4294967295]}"#, None),
            Some(Command::ExpungeFolder { uids: Some(uids), .. }) if uids == [1, 4_294_967_295]
        ));
        for refused in [
            &br#"{"uids":[]}"#[..],
            br#"{"uids":[0]}"#,
            br#"{"uids":null}"#,
        ] {
            assert!(prepare(folder(), refused, None).is_none());
        }
    }

    #[test]
    fn an_inbox_request_is_the_schema_with_its_defaults() {
        let request = |body: &str| inbox(body).and_then(|input| input.request().ok());
        assert_eq!(
            request("{}").as_deref(),
            Some(
                r#"{"type":"ephemeral","ttlSeconds":86400,"graceHours":24,"metadata":{},"send":{"enabled":false,"perDay":20},"limits":{"messages":200,"bytes":26214400}}"#
            )
        );
        assert_eq!(
            request(
                r#"{"type":"persistent","domain":"Reply.Acme.com","localPart":null,"name":"","metadata":{"b":1.0,"a":"x"},"clientId":"c1","send":{"enabled":true},"credential":{"name":"k","permissions":["read","read"]}}"#
            )
            .as_deref(),
            Some(
                r#"{"type":"persistent","ttlSeconds":86400,"graceHours":24,"metadata":{"a":"x","b":1},"send":{"enabled":true,"perDay":20},"domain":"reply.acme.com","localPart":null,"name":"","clientId":"c1","credential":{"name":"k","permissions":["read","read"]}}"#
            )
        );
        assert_eq!(
            request(r#"{"type":"persistent","limits":{"messages":5}}"#).as_deref(),
            Some(
                r#"{"type":"persistent","ttlSeconds":86400,"graceHours":24,"metadata":{},"send":{"enabled":false,"perDay":20},"limits":{"messages":5,"bytes":26214400}}"#
            )
        );
        for refused in [
            r#"{"type":"permanent"}"#,
            r#"{"ttlSeconds":59}"#,
            r#"{"ttlSeconds":60.0}"#,
            r#"{"graceHours":169}"#,
            r#"{"localPart":"a..b"}"#,
            r#"{"localPart":"a."}"#,
            r#"{"localPart":".a"}"#,
            r#"{"localPart":"A"}"#,
            r#"{"localPart":""}"#,
            r#"{"metadata":[]}"#,
            r#"{"clientId":""}"#,
            r#"{"limits":{"messages":201}}"#,
            r#"{"send":{"perDay":21}}"#,
            r#"{"send":null}"#,
            r#"{"credential":{"name":"k","permissions":[]}}"#,
            r#"{"credential":{"name":"k","permissions":["create"]}}"#,
            r#"{"domain":"münchen.de"}"#,
            r#"{"inboxId":"mbx_1"}"#,
        ] {
            assert!(inbox(refused).is_none(), "{refused}");
        }
        assert!(
            inbox(r#"{"localPart":"a.b_c-9"}"#)
                .is_some_and(|input| input.local() == Some("a.b_c-9"))
        );
    }

    #[test]
    fn the_handlers_refusals_come_in_its_order() {
        let key = AuthenticatedKey {
            id: "key_1".to_owned(),
            row: crate::auth::tests::key(&["read", "send", "manage"], &[]),
        };
        let refused = |body: &str| inbox(body).and_then(|input| input.refused(&key).err());
        assert!(
            refused(r#"{"type":"persistent","ttlSeconds":60}"#).is_some_and(|failure| {
                failure.code == "VALIDATION_FAILED" && failure.field.is_none()
            })
        );
        assert!(
            refused(r#"{"credential":{"name":"k","permissions":["send"]}}"#).is_some_and(
                |failure| {
                    failure.code == "VALIDATION_FAILED"
                        && failure.field == Some("credential.permissions")
                }
            )
        );
        for body in [
            r#"{"type":"sandbox","domain":"acme.com"}"#,
            r#"{"type":"sandbox","localPart":"a"}"#,
            r#"{"type":"sandbox","send":{"enabled":true}}"#,
        ] {
            assert!(refused(body).is_some_and(|failure| failure.code == "SANDBOX_ONLY"));
        }
        for body in [
            r#"{"type":"sandbox","domain":"","localPart":null}"#,
            r#"{"type":"persistent"}"#,
            r#"{"send":{"enabled":true},"credential":{"name":"k","permissions":["send"]}}"#,
        ] {
            assert!(refused(body).is_none(), "{body}");
        }
    }

    #[test]
    fn create_refusals_name_the_next_step() {
        let refused = |error: &str| Refused {
            error: error.to_owned(),
            domain: Some("acme.com".to_owned()),
            domain_id: Some("dom_1".to_owned()),
            mx: Some("acme.com MX 10 inbound-smtp.us-east-1.amazonaws.com".to_owned()),
        };
        let asked = inbox(r#"{"localPart":"hi","clientId":"c\"1"}"#);
        let Some(asked) = asked.as_ref() else {
            panic!("the body is valid");
        };
        let waiting = create_refusal(&refused("RECEIVING_NOT_ACTIVE"), asked, None);
        assert_eq!(waiting.status, StatusCode::CONFLICT);
        assert_eq!(waiting.field, Some("domain"));
        assert_eq!(
            waiting.message,
            "Receiving on acme.com is waiting for its MX record. Publish acme.com MX 10 inbound-smtp.us-east-1.amazonaws.com, then retry; POST /v1/inbound/domains/dom_1/check rechecks DNS now."
        );
        let holder = Holder {
            id: "mbx_9".to_owned(),
            kind: "inbox".to_owned(),
            address: "hi@acme.com".to_owned(),
            how: "primary".to_owned(),
        };
        assert_eq!(
            create_refusal(&refused("ADDRESS_TAKEN"), asked, Some(&holder)).message,
            "hi@acme.com is already the agent inbox mbx_9: use it (GET /v1/inboxes/mbx_9). Or omit localPart for a random address."
        );
        assert_eq!(
            create_refusal(&refused("IDEMPOTENCY_CONFLICT"), asked, None).message,
            r#"clientId "c\"1" was already used for a different request. Reuse a clientId only to retry the same create."#
        );
        let rate = create_refusal(&refused("INBOX_CREATE_RATE"), asked, None);
        assert_eq!(rate.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(rate.retryable && rate.retry_after.is_some());
        let random = inbox("{}");
        assert!(random.as_ref().is_some_and(|input| {
            let taken = create_refusal(&refused("ADDRESS_TAKEN"), input, None);
            taken.retryable && taken.field.is_none()
        }));
        assert_eq!(
            create_refusal(&refused("OTHER"), asked, None).code,
            "INBOX_CREATE_FAILED"
        );
    }

    #[test]
    fn the_key_made_with_an_inbox_is_its_last_member() {
        let credential = NewCredential {
            name: "k".to_owned(),
            permissions: vec!["read", "modify"],
        };
        let issued = IssuedKey {
            id: "mbk_1".to_owned(),
            secret: "nm_mbx_00".to_owned(),
            hash: String::new(),
            prefix: String::new(),
        };
        assert_eq!(
            with_credential(r#"{"id":"mbx_1"}"#, &credential, &issued, None)
                .ok()
                .as_deref(),
            Some(
                r#"{"id":"mbx_1","credential":{"id":"mbk_1","secret":"nm_mbx_00","permissions":["read","modify"],"expiresAt":null}}"#
            )
        );
        assert!(with_credential("{}", &credential, &issued, None).is_err());
    }

    #[test]
    fn mutation_answers_are_the_functions() {
        assert_eq!(
            inbox_mutate_unwrap(Some(
                r#"{"id": "msg_1", "uid": null, "read": true, "modseq": "9", "removed": false}"#
                    .to_owned()
            ))
            .ok()
            .as_deref(),
            Some(r#"{"id":"msg_1","uid":null,"read":true,"modseq":"9","removed":false}"#)
        );
        for (answer, status, code) in [
            (None, StatusCode::NOT_FOUND, "NOT_FOUND"),
            (
                Some(r#"{"error": "NOT_FOUND"}"#),
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
            ),
            (
                Some(r#"{"error": "MESSAGE_GONE"}"#),
                StatusCode::NOT_FOUND,
                "MESSAGE_GONE",
            ),
            (
                Some(r#"{"error": "AMBIGUOUS_ENTRY"}"#),
                StatusCode::CONFLICT,
                "AMBIGUOUS_ENTRY",
            ),
            (
                Some(r#"{"error": "LABEL_LIMIT"}"#),
                StatusCode::UNPROCESSABLE_ENTITY,
                "LABEL_LIMIT",
            ),
            (
                Some(r#"{"error": "MODIFIED"}"#),
                StatusCode::CONFLICT,
                "MODIFIED",
            ),
            (
                Some(r#"{"error": "OTHER"}"#),
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
            ),
        ] {
            let refused = inbox_mutate_unwrap(answer.map(str::to_owned)).err();
            assert!(
                refused.is_some_and(|failure| failure.status == status && failure.code == code)
            );
        }
    }

    #[test]
    fn password_and_connection_bodies_are_the_strict_schemas() {
        let password = |body: &[u8]| {
            prepare(
                Target::CreateInboxAppPassword("mbx_1".to_owned()),
                body,
                None,
            )
        };
        assert!(matches!(
            password(br#"{"name":" Mail ","protocols":["smtp","smtp"],"perDay":5}"#),
            Some(Command::CreatePassword(input)) if input.name == "Mail" && input.protocols == ["smtp"]
        ));
        for refused in [
            &br#"{"name":"  ","protocols":["imap"]}"#[..],
            br#"{"name":"a","protocols":[]}"#,
            br#"{"name":"a","protocols":["pop3"]}"#,
            br#"{"name":"a","protocols":["smtp","imap","smtp"]}"#,
            br#"{"name":"a","protocols":["imap"],"perMonth":0}"#,
        ] {
            assert!(password(refused).is_none());
        }
        let connection = |body: &[u8]| prepare(Target::CreateInboxConnection, body, Some("key-1"));
        assert!(matches!(
            connection(br#"{"inboxes":["mbx_2","mbx_1","mbx_2"],"client":"claude","auth":"key"}"#),
            Some(Command::CreateConnection(input))
                if input.inboxes == ["mbx_2", "mbx_1"] && !input.reply && input.idempotency.is_some()
        ));
        for refused in [
            &br#"{"inboxes":["mbx_1"],"client":"claude","auth":"oauth"}"#[..],
            br#"{"inboxes":[],"client":"claude","auth":"key"}"#,
            br#"{"inboxes":["mbx_1"],"client":"codex","auth":"key"}"#,
            br#"{"inboxes":["mbx_1"],"client":"claude"}"#,
        ] {
            assert!(connection(refused).is_none());
        }
        assert!(matches!(
            prepare(
                Target::UpdateInboundScanPolicy,
                br#"{"spam":"quarantine"}"#,
                None
            ),
            Some(Command::ScanPolicy { spam: "quarantine" })
        ));
        assert!(prepare(Target::UpdateInboundScanPolicy, br#"{"spam":"drop"}"#, None).is_none());
    }

    #[test]
    fn generated_text_has_its_shape() {
        let password = app_password().unwrap_or_default();
        assert_eq!(password.len(), 39);
        assert!(password.split('-').all(|group| {
            group.len() == 4
                && group
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }));
        let locals = random_locals().unwrap_or_default();
        assert_eq!(locals.len(), 3);
        assert!(locals.iter().all(|local| {
            local.len() == 10 && local.bytes().all(|b| LOCAL_ALPHABET.contains(&b))
        }));
        assert_eq!(js_slice("Support · OpenCode", 100), "Support · OpenCode");
        assert_eq!(js_slice("ab😀", 3), "ab\u{fffd}");
        assert_eq!(js_slice("ab😀", 4), "ab😀");
        assert_eq!(client_name("generic"), "Other MCP client");
    }
}
