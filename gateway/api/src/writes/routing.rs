//! R5b pure-Postgres mail routing writes (`w2`, 6 operations), as `api/src/mailbox/routing.ts` answers them for an
//! ordinary API key:
//!
//! - `PUT /v1/routing` (`applyRouting`, required `If-Match`, optional `dryRun`)
//! - `POST /v1/routing/routes` (`createRoute`), `PATCH /v1/routing/routes/{id}` (`updateRoute`),
//!   `DELETE /v1/routing/routes/{id}` (`deleteRoute`)
//! - `POST /v1/routing/versions/{v}/restore` (`restoreRoutingVersion`)
//! - `POST /v1/routing/test` (`testRouting`, without `raw`)
//!
//! The five writes are `edit` (`routing.ts:453-470`): the workspace's `address` lane, the routing version against
//! `If-Match`, every route in `match` order, the change, then `save` (`routing.ts:301-391`), all in one transaction
//! that also holds a create's `Idempotency-Key` claim and the `audit_events` row. The dry run reads what the ingest
//! claim reads (`mail_route_input`) and runs `routing-match.ts matchRouting` and `endpoints.ts warnForwardSenders`;
//! unsaved routes or an earlier version go through `save` in a transaction that is always rolled back
//! (`routing.ts rolledBack`).
//!
//! An ordinary API key has no approval behind it (`grantId`), so `holdReceiving` and `ownReceiving` never run, and
//! `mail_routing_versions` and `mail_routing_audit` name it as `apiKey`.
//!
//! `prepare` owns only bodies the Zod schemas accept. These pass through to TypeScript:
//! - a `match` or an `envelope.to` address with a character outside ASCII (`toLowerCase` folds U+212A to `k`, and
//!   `trim` and Rust disagree on U+0085);
//! - a number that isn't a plain safe integer token (`1.0`, `1e3`), which `JSON.parse` reads as an integer;
//! - a `note` or `messageId` past its limit in UTF-16 units (Zod 4 may count fewer);
//! - more than 1,000 distinct destinations, a dry run's `raw`, its `config` with `version`, a `config` of more than
//!   1,000 routes, and a dry run with neither `messageId` nor `envelope` (each a 422 of TypeScript's own).
//!
//! A historical route (`restoreRoutingVersion`, a dry run's `version`) is read from the audit's before-image or the
//! live row as jsonb: its eight `MailRoute` members are kept, in jsonb's order.

use std::collections::{HashMap, HashSet};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, DbError, Statement, WriteTx, column};
use crate::reads::fit_page_by_bytes;
use crate::reads::webhook_crypto::WebhookKeys;
use crate::reads::workspace_identity::receiving_policy;
use crate::respond::Failure;
use crate::writes::{
    AuditMeta, AuthenticatedKey, ClaimOutcome, IdempotencyScope, RoutingTarget, WriteOk, begin_tx,
    canonical_json, claim_idempotency, complete_create_idempotency, create_middleware_hash,
    is_routing_key, is_valid_mail_address, js_len, js_trim, lock_mailbox_lane, map_db_error,
    new_id, record_audit, unwrap_create_replay, value_has_nul,
};

/// `api/src/mailbox/inbound/bounds.ts ROUTING_CONFIG_MAX_BYTES`.
const ROUTING_CONFIG_MAX_BYTES: usize = 2 * 1024 * 1024;
/// `api/src/core/read-bounds.ts PAGE_MAX_BYTES`, which bounds a change's `diff`.
const DIFF_MAX_BYTES: usize = 512 * 1024;
/// `save`'s `CHUNK`: rows per delete, insert and audit statement.
const CHUNK: usize = 500;
/// `Number.MAX_SAFE_INTEGER`: what `z.number().int()` accepts.
const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
/// `api/src/mailbox/routing-match.ts MESSAGE_INBOX_LIMIT`.
const MESSAGE_INBOX_LIMIT: usize = 10;
/// `api/src/mailbox/routing-match.ts MESSAGE_WEBHOOK_LIMIT`.
const MESSAGE_WEBHOOK_LIMIT: usize = 20;
/// `historical`'s page of `versionPage`.
const VERSION_PAGE_SIZE: i32 = 256;

/// `api/src/mailbox/store.ts workspaceSender` over `b`.
macro_rules! workspace_sender {
    () => {
        "(b.expires_at IS NULL AND b.delete_after IS NULL AND (b.kind <> 'inbox' OR (b.retention_mode = 'forever' AND coalesce((b.send_limits->>'perDay')::numeric, 0) > 0)))"
    };
}

/// `api/src/mailbox/routing.ts currentVersion`.
static ROUTING_VERSION: Statement = Statement::write(
    "write_w2b_routing_version",
    &[Type::TEXT],
    "SELECT coalesce((SELECT version FROM mail_routing_state WHERE workspace_id = $1), 0) AS v",
);

/// `api/src/mailbox/routing.ts listRoutes`: every route in `match` order. `dest` is Postgres's text of the stored
/// destinations.
static ROUTES_LIST: Statement = Statement::write(
    "write_w2b_routes_list",
    &[Type::TEXT],
    "SELECT id, key, match AS pattern, destinations::text AS dest, subaddresses, enabled, note, created_at::text AS created_at \
     FROM mail_routes WHERE workspace_id = $1 ORDER BY match",
);

/// `api/src/mailbox/routing.ts versionPage`'s routes (its diff is not read by `historical`). Parameters: workspace,
/// the version, the last and the first position of the slice of `route_ids`.
static VERSION_PAGE: Statement = Statement::write(
    "write_w2b_routing_version_page",
    &[Type::TEXT, Type::INT4, Type::INT4, Type::INT4],
    "SELECT (cardinality(v.route_ids) > $3::int4 OR cardinality(v.changed_ids) > $3::int4) AS more, \
     coalesce((SELECT jsonb_agg(coalesce(change.before, to_jsonb(live)) ORDER BY ids.ord) \
       FROM unnest(v.route_ids[$4::int4 : $3::int4]) WITH ORDINALITY ids(ref, ord) \
       LEFT JOIN LATERAL (SELECT a.before FROM mail_routing_audit a \
         WHERE a.workspace_id = $1 AND a.resource_id = ids.ref AND a.version > $2::int4 ORDER BY a.version LIMIT 1) change ON true \
       LEFT JOIN LATERAL (SELECT r.id, r.key, r.match, r.destinations AS \"to\", r.subaddresses, r.enabled, r.note, r.created_at::text AS \"createdAt\" \
         FROM mail_routes r WHERE r.workspace_id = $1 AND r.id = ids.ref) live ON change.before IS NULL), '[]'::jsonb)::text AS routes \
     FROM mail_routing_versions v \
     WHERE v.workspace_id = $1 AND v.version = $2::int4 AND v.created_at >= now() - interval '1 year'",
);

/// `api/src/mailbox/routing.ts resolveDestinations`: each reference's inbox, webhook or forward in this workspace,
/// and whether a forward's recipient declined it. Parameters: workspace, the references as a JSON array.
static DESTINATIONS_RESOLVE: Statement = Statement::write(
    "write_w2b_destinations_resolve",
    &[Type::TEXT, Type::TEXT],
    "WITH refs AS MATERIALIZED (SELECT ref, split_part(ref, ':', 2) AS key FROM jsonb_array_elements_text($2::jsonb) ref) \
     SELECT refs.ref, b.id, false AS pending FROM refs JOIN mailboxes b ON b.workspace_id = $1 AND b.id = refs.ref WHERE starts_with(refs.ref, 'mbx_') \
     UNION ALL SELECT refs.ref, b.id, false FROM refs JOIN mailboxes b ON b.workspace_id = $1 AND b.key = refs.key WHERE starts_with(refs.ref, 'inbox:') \
     UNION ALL SELECT refs.ref, h.id, false FROM refs JOIN mailbox_webhooks h ON h.workspace_id = $1 AND h.id = refs.ref AND h.type = 'webhook' WHERE starts_with(refs.ref, 'mwh_') \
     UNION ALL SELECT refs.ref, h.id, false FROM refs JOIN mailbox_webhooks h ON h.workspace_id = $1 AND h.key = refs.key AND h.type = 'webhook' WHERE starts_with(refs.ref, 'webhook:') \
     UNION ALL SELECT refs.ref, h.id, h.declined_at IS NOT NULL FROM refs JOIN mailbox_webhooks h ON h.workspace_id = $1 AND h.id = refs.ref AND h.type = 'forward' WHERE starts_with(refs.ref, 'con_') \
     UNION ALL SELECT refs.ref, h.id, h.declined_at IS NOT NULL FROM refs JOIN mailbox_webhooks h ON h.workspace_id = $1 AND h.key = refs.key AND h.type = 'forward' WHERE starts_with(refs.ref, 'forward:')",
);

/// `save`'s receiving domains of the changed routes' hosts. Parameters: workspace, the hosts as a JSON array.
static ROUTE_DOMAINS: Statement = Statement::write(
    "write_w2b_route_domains",
    &[Type::TEXT, Type::TEXT],
    "SELECT id, coalesce(receiving_host, name) AS host FROM mailbox_domains \
     WHERE workspace_id = $1 AND coalesce(receiving_host, name) IN (SELECT jsonb_array_elements_text($2::jsonb))",
);

/// `save`'s next routing version (the first one runs `mail_first_routing_state`, migration 120).
static VERSION_BUMP: Statement = Statement::write(
    "write_w2b_routing_version_bump",
    &[Type::TEXT],
    "INSERT INTO mail_routing_state(workspace_id, version) VALUES ($1, 1) \
     ON CONFLICT (workspace_id) DO UPDATE SET version = mail_routing_state.version + 1 RETURNING version AS next",
);

/// `save`'s removal of every changed route, before the new rows go in. Parameters: workspace, route IDs.
static ROUTES_DELETE: Statement = Statement::write(
    "write_w2b_routes_delete",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "DELETE FROM mail_routes WHERE workspace_id = $1 AND id = ANY($2::text[])",
);

/// `save`'s new and changed routes. Parameters: workspace, the rows as a JSON array.
static ROUTES_INSERT: Statement = Statement::write(
    "write_w2b_routes_insert",
    &[Type::TEXT, Type::TEXT],
    "INSERT INTO mail_routes(id, workspace_id, key, domain_id, match, destinations, subaddresses, enabled, note, created_at) \
     SELECT x.id, $1, x.key, x.domain, x.match, x.\"to\", x.subaddresses, x.enabled, x.note, x.\"createdAt\" \
     FROM jsonb_to_recordset($2::jsonb) AS x(id text, key text, domain text, match text, \"to\" jsonb, subaddresses boolean, enabled boolean, note text, \"createdAt\" timestamptz)",
);

/// `save`'s manifest of the version. Parameters: workspace, the version, the changed route IDs (sorted), the API
/// key's ID, the note or null.
static VERSION_INSERT: Statement = Statement::write(
    "write_w2b_routing_version_insert",
    &[
        Type::TEXT,
        Type::INT4,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO mail_routing_versions(workspace_id, version, route_ids, changed_ids, actor_type, actor_id, note) \
     VALUES ($1, $2::int4, ARRAY(SELECT id FROM mail_routes WHERE workspace_id = $1 ORDER BY id), $3::text[], 'apiKey', $4, $5)",
);

/// `save`'s retirement of the manifest 256 versions back (its audit rows go with it). Parameters: workspace, the
/// newest version to delete.
static VERSIONS_PRUNE: Statement = Statement::write(
    "write_w2b_routing_versions_prune",
    &[Type::TEXT, Type::INT4],
    "DELETE FROM mail_routing_versions WHERE workspace_id = $1 AND version <= $2::int4",
);

/// `save`'s per-route history. Parameters: workspace, the version, the API key's ID, the request ID, the note or
/// null, the changes as a JSON array of `{ before, after }`.
static ROUTING_AUDIT_INSERT: Statement = Statement::write(
    "write_w2b_routing_audit_insert",
    &[
        Type::TEXT,
        Type::INT4,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO mail_routing_audit(workspace_id, version, resource_id, before, after, actor_type, actor_id, request_id, note) \
     SELECT $1, $2::int4, coalesce(x.before->>'id', x.after->>'id'), x.before, x.after, 'apiKey', $3, $4, $5 \
     FROM jsonb_to_recordset($6::jsonb) x(before jsonb, after jsonb)",
);

/// `save`'s rewrite of a host's pattern plan. Parameters: workspace, the receiving domain's ID.
static ROUTES_COMPILE: Statement = Statement::write(
    "write_w2b_routes_compile",
    &[Type::TEXT, Type::TEXT],
    "SELECT mail_compile_routes($1::text, $2::text)",
);

/// testRouting's stored inbound message (`routing.ts:767-771`, with `api/src/db/mailbox.ts retainedMail`).
static TEST_MESSAGE: Statement = Statement::write(
    "write_w2b_routing_test_message",
    &[Type::TEXT, Type::TEXT],
    "SELECT m.envelope_to::text AS recipients, m.verdicts->>'spam' AS spam, m.verdicts->>'dmarc' AS dmarc, \
     m.received_at::text AS at, m.from_address AS sender, m.subject \
     FROM mail_messages m WHERE m.workspace_id = $1 AND m.id = $2 AND m.direction = 'inbound' \
     AND (m.lifecycle = 'default' OR EXISTS(SELECT FROM mailbox_messages l JOIN mailboxes b ON b.id = l.mailbox_id \
       WHERE l.message_id = m.id AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp())))",
);

/// testRouting's claim input (`routing.ts:789-790`). Parameters: workspace, the recipients as a JSON array, the
/// receiving policy.
static ROUTE_INPUT: Statement = Statement::write(
    "write_w2b_route_input",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT mail_route_input($1::text, $2::jsonb, true, $3::jsonb)::text AS p",
);

/// `api/src/webhooks/endpoints.ts warnForwardSenders`: the forwards among a dry run's endpoints.
static FORWARDS_FIND: Statement = Statement::write(
    "write_w2b_forwards_find",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT id, key, request_from, encrypted_target, declined_at IS NOT NULL AS declined FROM mailbox_webhooks \
     WHERE workspace_id = $1 AND type = 'forward' AND id = ANY($2::text[])",
);

/// `api/src/webhooks/endpoints.ts workspaceForwardDomains` on Hosted (`claims` is Postgres's text).
static FORWARD_DOMAINS_HOSTED: Statement = Statement::write(
    "write_w2b_forward_domains_hosted",
    &[Type::TEXT],
    "SELECT (SELECT lower(b.name) FROM builtin_domains b WHERE b.workspace_id = $1) AS builtin, \
     (SELECT b.revoked_at IS NOT NULL FROM builtin_domains b WHERE b.workspace_id = $1) AS revoked, \
     (SELECT coalesce(jsonb_agg(jsonb_build_object('name', lower(dc.name), 'sends', dc.sending_state IN ('verified','lost'), 'builtin', coalesce(dc.identity ? 'builtin', false)) ORDER BY length(dc.name) DESC, dc.name), '[]'::jsonb) \
       FROM domain_claims dc WHERE dc.workspace_id = $1)::text AS claims, \
     ARRAY(SELECT lower(dc.name) FROM domain_claims dc WHERE dc.workspace_id = $1 AND dc.sending_state IN ('verified','lost') AND NOT coalesce(dc.identity ? 'builtin', false) \
       ORDER BY dc.sending_state <> 'verified', dc.name) AS own",
);

/// `api/src/webhooks/endpoints.ts workspaceForwardDomains` self-hosted.
static FORWARD_DOMAINS_SELF_HOSTED: Statement = Statement::write(
    "write_w2b_forward_domains_self_hosted",
    &[Type::TEXT],
    "SELECT (SELECT lower(b.name) FROM builtin_domains b WHERE b.workspace_id = $1) AS builtin, \
     (SELECT b.revoked_at IS NOT NULL FROM builtin_domains b WHERE b.workspace_id = $1) AS revoked, \
     NULL::text AS claims, \
     ARRAY(SELECT DISTINCT lower(d.name) FROM operation_domains d WHERE d.workspace_id = $1 ORDER BY lower(d.name)) AS own",
);

/// `api/src/webhooks/endpoints.ts resolveForwardSender`: the permanent senders at the candidate addresses, in the
/// candidates' order. Parameters: workspace, the candidates, the address that asked or null.
static FORWARD_MATCHED: Statement = Statement::write(
    "write_w2b_forward_matched",
    &[Type::TEXT, Type::TEXT_ARRAY, Type::TEXT],
    concat!(
        "SELECT b.id, a.address FROM mailbox_addresses a JOIN mailboxes b ON b.id = a.mailbox_id AND b.workspace_id = a.workspace_id \
         WHERE a.workspace_id = $1 AND a.address = ANY($2::text[]) AND ",
        workspace_sender!(),
        " AND (b.kind <> 'inbox' OR a.address = $3::text) ORDER BY array_position($2::text[], a.address)"
    ),
);

/// `resolveForwardSender`'s `loadBox`: the mailbox's own address and kind.
static FORWARD_BOX: Statement = Statement::write(
    "write_w2b_forward_box",
    &[Type::TEXT, Type::TEXT],
    "SELECT address, kind FROM mailboxes WHERE workspace_id = $1 AND id = $2",
);

/// `api/src/webhooks/endpoints.ts permanentSenders`. Parameters: workspace, the host to leave out (with its
/// subdomains) or null, how many.
static PERMANENT_SENDERS: Statement = Statement::write(
    "write_w2b_permanent_senders",
    &[Type::TEXT, Type::TEXT, Type::INT8],
    concat!(
        "SELECT b.address, b.kind FROM mailboxes b WHERE b.workspace_id = $1 AND ",
        workspace_sender!(),
        " AND ($2::text IS NULL OR (lower(split_part(b.address, '@', 2)) <> $2::text \
           AND right(lower(split_part(b.address, '@', 2)), length($2::text) + 1) <> '.' || $2::text)) \
         ORDER BY b.kind = 'inbox', \
           (SELECT md.status = 'active' FROM mailbox_domains md WHERE md.id = b.domain_id AND md.workspace_id = $1) IS NOT TRUE, \
           b.created_at, b.id LIMIT $3::int8"
    ),
);

/// `api/src/domains/builtin-domain.ts assertBuiltinStillSends`. Parameters: workspace, the sender's host.
static BUILTIN_STILL_SENDS: Statement = Statement::write(
    "write_w2b_builtin_still_sends",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT (SELECT b.name FROM builtin_domains b WHERE b.workspace_id = $1 AND b.revoked_at IS NULL AND b.name = ANY($2::text[])) AS builtin, \
     ARRAY(SELECT dc.name FROM domain_claims dc WHERE dc.workspace_id = $1 AND dc.sending_state IN ('verified','lost') AND NOT coalesce(dc.identity ? 'builtin', false) \
       ORDER BY dc.sending_state <> 'verified', dc.name) AS own",
);

/// `api/src/domains/builtin-domain.ts assertBuiltinRecipients`. Parameters: workspace, the recipients, lowercase.
static BUILTIN_MEMBERS: Statement = Statement::write(
    "write_w2b_builtin_members",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT ARRAY(SELECT DISTINCT lower(u.email) FROM workspace_members wm JOIN nightmail_users u ON u.id = wm.user_id \
       WHERE wm.workspace_id = $1 AND u.email_verified AND lower(u.email) = ANY($2::text[])) AS members",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &ROUTING_VERSION,
        &ROUTES_LIST,
        &VERSION_PAGE,
        &DESTINATIONS_RESOLVE,
        &ROUTE_DOMAINS,
        &VERSION_BUMP,
        &ROUTES_DELETE,
        &ROUTES_INSERT,
        &VERSION_INSERT,
        &VERSIONS_PRUNE,
        &ROUTING_AUDIT_INSERT,
        &ROUTES_COMPILE,
        &TEST_MESSAGE,
        &ROUTE_INPUT,
        &FORWARDS_FIND,
        &FORWARD_DOMAINS_HOSTED,
        &FORWARD_DOMAINS_SELF_HOSTED,
        &FORWARD_MATCHED,
        &FORWARD_BOX,
        &PERMANENT_SENDERS,
        &BUILTIN_STILL_SENDS,
        &BUILTIN_MEMBERS,
    ]
}

// ---------- the model ----------

/// A route's `to`: `'drop'`, or its destinations (references in a request, IDs once resolved or stored).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum To {
    Drop,
    List(Vec<String>),
}

impl To {
    /// Stored destinations, or a historical route's `to`.
    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::String(text) if text == "drop" => Some(Self::Drop),
            Value::Array(items) => items
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .map(Self::List),
            _ => None,
        }
    }

    fn value(&self) -> Value {
        match self {
            Self::Drop => Value::String("drop".to_owned()),
            Self::List(list) => json!(list),
        }
    }

    fn write(&self, out: &mut String) -> Result<(), Failure> {
        match self {
            Self::Drop => out.push_str("\"drop\""),
            Self::List(list) => {
                out.push('[');
                for (at, item) in list.iter().enumerate() {
                    if at > 0 {
                        out.push(',');
                    }
                    push_text(out, item)?;
                }
                out.push(']');
            }
        }
        Ok(())
    }
}

/// The order `JSON.stringify` writes a route's members in, which depends on where the object came from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Shape {
    /// `listRoutes`' row, in `columns`' order.
    Stored,
    /// `makeRoute`'s object.
    Made,
    /// A jsonb before-image or `to_jsonb(live)`: jsonb's order (shorter names first, then bytewise).
    Historical,
}

/// `api/src/mailbox/routing.ts Route`.
#[derive(Clone, Debug)]
pub(super) struct Route {
    pub(super) id: String,
    key: Option<String>,
    pub(super) pattern: String,
    pub(super) to: To,
    subaddresses: bool,
    pub(super) enabled: bool,
    note: String,
    created_at: String,
    shape: Shape,
}

impl Route {
    /// `JSON.stringify(route)`.
    fn write(&self, out: &mut String) -> Result<(), Failure> {
        let order: [&str; 8] = match self.shape {
            Shape::Stored => [
                "id",
                "key",
                "match",
                "to",
                "subaddresses",
                "enabled",
                "note",
                "createdAt",
            ],
            Shape::Made => [
                "id",
                "createdAt",
                "key",
                "enabled",
                "subaddresses",
                "note",
                "match",
                "to",
            ],
            Shape::Historical => [
                "id",
                "to",
                "key",
                "note",
                "match",
                "enabled",
                "createdAt",
                "subaddresses",
            ],
        };
        out.push('{');
        for (at, name) in order.iter().enumerate() {
            if at > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(name);
            out.push_str("\":");
            match *name {
                "id" => push_text(out, &self.id)?,
                "key" => match &self.key {
                    Some(key) => push_text(out, key)?,
                    None => out.push_str("null"),
                },
                "match" => push_text(out, &self.pattern)?,
                "to" => self.to.write(out)?,
                "subaddresses" => out.push_str(if self.subaddresses { "true" } else { "false" }),
                "enabled" => out.push_str(if self.enabled { "true" } else { "false" }),
                "note" => push_text(out, &self.note)?,
                _ => push_text(out, &self.created_at)?,
            }
        }
        out.push('}');
        Ok(())
    }

    pub(super) fn json(&self) -> Result<String, Failure> {
        let mut out = String::new();
        self.write(&mut out)?;
        Ok(out)
    }

    /// The route as jsonb reads it (member order is jsonb's own there).
    fn value(&self) -> Value {
        json!({
            "id": self.id,
            "key": self.key,
            "match": self.pattern,
            "to": self.to.value(),
            "subaddresses": self.subaddresses,
            "enabled": self.enabled,
            "note": self.note,
            "createdAt": self.created_at,
        })
    }
}

/// `JSON.stringify` of a string (serde_json escapes what JavaScript escapes, the same way).
fn push_text(out: &mut String, text: &str) -> Result<(), Failure> {
    let encoded = serde_json::to_string(text).map_err(|_| Failure::internal())?;
    out.push_str(&encoded);
    Ok(())
}

/// `api/src/mailbox/routing.ts RouteFields`, validated.
#[derive(Clone, Debug)]
pub(crate) struct Fields {
    /// Absent, `null`, or a key.
    pub(super) key: Option<Option<String>>,
    pub(super) pattern: String,
    pub(super) to: To,
    pub(super) subaddresses: Option<bool>,
    pub(super) enabled: Option<bool>,
    pub(super) note: Option<String>,
}

/// `RouteFields.partial()`, validated, with the members the body named in the schema's order (`Object.keys` of
/// Zod's output).
#[derive(Clone, Debug)]
pub(crate) struct Patch {
    key: Option<Option<String>>,
    pattern: Option<String>,
    to: Option<To>,
    subaddresses: Option<bool>,
    enabled: Option<bool>,
    note: Option<String>,
    fields: Vec<&'static str>,
}

/// A create's `Idempotency-Key` and the body as `JSON.parse` reads it, which the claim's hash covers.
#[derive(Debug)]
pub(crate) struct Idem {
    key: String,
    raw: Value,
}

/// `api/src/mailbox/routing.ts RoutingTest`, validated, without `raw`.
#[derive(Debug)]
pub(crate) struct TestInput {
    message_id: Option<String>,
    to: Option<Vec<String>>,
    spam: Option<&'static str>,
    dmarc: Option<&'static str>,
    config: Option<Vec<Fields>>,
    version: Option<i64>,
}

#[derive(Debug)]
pub(crate) enum Command {
    Apply {
        entries: Vec<Fields>,
        dry_run: bool,
        if_match: String,
    },
    Create {
        fields: Fields,
        if_match: Option<String>,
        idem: Option<Idem>,
    },
    Update {
        reference: String,
        patch: Patch,
        if_match: Option<String>,
    },
    Delete {
        reference: String,
        if_match: Option<String>,
    },
    Restore {
        version: i32,
        if_match: Option<String>,
    },
    Test(Box<TestInput>),
}

// ---------- prepare ----------

/// The body as a JSON object. Text with U+0000 is TypeScript's to refuse (Postgres stores none).
fn parsed(body: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(body).ok()?;
    (value.is_object() && !value_has_nul(&value)).then_some(value)
}

/// A strict object's members: none but `names`.
fn known(fields: &Map<String, Value>, names: &[&str]) -> Option<()> {
    fields
        .keys()
        .all(|name| names.contains(&name.as_str()))
        .then_some(())
}

/// `z.number().int()` of a plain integer token.
fn safe_int(value: &Value) -> Option<i64> {
    let number = value.as_i64()?;
    (-MAX_SAFE_INT..=MAX_SAFE_INT)
        .contains(&number)
        .then_some(number)
}

/// `api/src/mailbox/routing.ts Destination`: an inbox, webhook or forward by ID or by key.
pub(super) fn is_destination(text: &str) -> bool {
    if text.len() > 128 {
        return false;
    }
    let id_tail = |tail: &str| {
        !tail.is_empty()
            && tail
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    };
    for prefix in ["mbx_", "mwh_", "con_"] {
        if let Some(tail) = text.strip_prefix(prefix) {
            return id_tail(tail);
        }
    }
    for prefix in ["inbox:", "webhook:", "forward:"] {
        if let Some(tail) = text.strip_prefix(prefix) {
            return is_routing_key(tail);
        }
    }
    false
}

/// `z.string().trim().toLowerCase().max(254)` of ASCII text. Anything else is TypeScript's.
fn address_text(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    if !text.is_ascii() {
        return None;
    }
    let text = js_trim(text).to_ascii_lowercase();
    (text.len() <= 254).then_some(text)
}

/// `RouteFields.partial()`: every member optional, none unknown, `key` alone nullable.
fn route_patch(fields: &Map<String, Value>) -> Option<Patch> {
    known(
        fields,
        &["key", "match", "to", "subaddresses", "enabled", "note"],
    )?;
    let mut named = Vec::new();
    let key = match fields.get("key") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(value) => {
            let key = value.as_str()?;
            if !is_routing_key(key) {
                return None;
            }
            Some(Some(key.to_owned()))
        }
    };
    if key.is_some() {
        named.push("key");
    }
    let pattern = match fields.get("match") {
        None => None,
        Some(value) => Some(address_text(value)?),
    };
    if pattern.is_some() {
        named.push("match");
    }
    let to = match fields.get("to") {
        None => None,
        Some(Value::String(text)) if text == "drop" => Some(To::Drop),
        Some(Value::Array(items)) if items.len() <= 10 => {
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                let reference = item.as_str()?;
                if !is_destination(reference) {
                    return None;
                }
                list.push(reference.to_owned());
            }
            Some(To::List(list))
        }
        Some(_) => return None,
    };
    if to.is_some() {
        named.push("to");
    }
    let subaddresses = match fields.get("subaddresses") {
        None => None,
        Some(value) => Some(value.as_bool()?),
    };
    if subaddresses.is_some() {
        named.push("subaddresses");
    }
    let enabled = match fields.get("enabled") {
        None => None,
        Some(value) => Some(value.as_bool()?),
    };
    if enabled.is_some() {
        named.push("enabled");
    }
    let note = match fields.get("note") {
        None => None,
        Some(value) => {
            let note = value.as_str()?;
            if js_len(note) > 500 {
                return None;
            }
            Some(note.to_owned())
        }
    };
    if note.is_some() {
        named.push("note");
    }
    Some(Patch {
        key,
        pattern,
        to,
        subaddresses,
        enabled,
        note,
        fields: named,
    })
}

/// `RouteFields`: `match` and `to` are required.
fn route_fields(value: &Value) -> Option<Fields> {
    let patch = route_patch(value.as_object()?)?;
    Some(Fields {
        key: patch.key,
        pattern: patch.pattern?,
        to: patch.to?,
        subaddresses: patch.subaddresses,
        enabled: patch.enabled,
        note: patch.note,
    })
}

/// `api/src/mailbox/routing.ts RoutingConfigFile` with at most `max_routes` entries and at most 1,000 distinct
/// destinations (`checkReferenceBudget`): its routes. `version` is validated and ignored.
fn config_file(value: &Value, max_routes: usize) -> Option<Vec<Fields>> {
    let fields = value.as_object()?;
    known(fields, &["version", "routes"])?;
    if let Some(version) = fields.get("version") {
        safe_int(version)?;
    }
    let items = fields.get("routes")?.as_array()?;
    if items.len() > max_routes {
        return None;
    }
    let entries = items.iter().map(route_fields).collect::<Option<Vec<_>>>()?;
    let mut references: HashSet<&str> = HashSet::new();
    for entry in &entries {
        if let To::List(list) = &entry.to {
            references.extend(list.iter().map(String::as_str));
        }
    }
    (references.len() <= 1000).then_some(entries)
}

/// `api/src/mailbox/routing.ts Verdict`.
fn verdict(value: &Value) -> Option<&'static str> {
    match value.as_str()? {
        "PASS" => Some("PASS"),
        "FAIL" => Some("FAIL"),
        "GRAY" => Some("GRAY"),
        "PROCESSING_FAILED" => Some("PROCESSING_FAILED"),
        _ => None,
    }
}

/// `RoutingTest` without `raw`, and with the recipients a dry run needs.
fn test_input(raw: &Value) -> Option<TestInput> {
    let fields = raw.as_object()?;
    // `raw` is a MIME message for TypeScript's parser.
    known(
        fields,
        &["messageId", "envelope", "verdicts", "config", "version"],
    )?;
    let message_id = match fields.get("messageId") {
        None => None,
        Some(value) => {
            let id = value.as_str()?;
            if js_len(id) > 120 {
                return None;
            }
            // `if (input.messageId)`: an empty one names no message.
            (!id.is_empty()).then(|| id.to_owned())
        }
    };
    let to = match fields.get("envelope") {
        None => None,
        Some(value) => {
            let envelope = value.as_object()?;
            known(envelope, &["to"])?;
            let items = envelope.get("to")?.as_array()?;
            if !(1..=100).contains(&items.len()) {
                return None;
            }
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                let address = address_text(item)?;
                if !address_shape(&address) {
                    return None;
                }
                list.push(address);
            }
            Some(list)
        }
    };
    let (mut spam, mut dmarc) = (None, None);
    if let Some(value) = fields.get("verdicts") {
        let verdicts = value.as_object()?;
        known(verdicts, &["spam", "dmarc"])?;
        if let Some(value) = verdicts.get("spam") {
            spam = Some(verdict(value)?);
        }
        if let Some(value) = verdicts.get("dmarc") {
            dmarc = Some(verdict(value)?);
        }
    }
    let config = match fields.get("config") {
        None => None,
        // More than 1,000 routes is TypeScript's 422 TEST_CONFIG_LIMIT.
        Some(value) => Some(config_file(value, 1000)?),
    };
    let version = match fields.get("version") {
        None => None,
        Some(value) => Some(safe_int(value).filter(|version| *version >= 0)?),
    };
    // Both is TypeScript's 422 INVALID_TEST, neither recipients nor a message its 422 MISSING_RECIPIENTS.
    if (config.is_some() && version.is_some()) || (message_id.is_none() && to.is_none()) {
        return None;
    }
    Some(TestInput {
        message_id,
        to,
        spam,
        dmarc,
        config,
        version,
    })
}

pub(crate) fn prepare(
    target: RoutingTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    if_match: Option<&str>,
) -> Option<Command> {
    let if_match = if_match.map(str::to_owned);
    match target {
        RoutingTarget::ApplyRouting { dry_run } => {
            let raw = parsed(body)?;
            Some(Command::Apply {
                entries: config_file(&raw, 10_000)?,
                dry_run,
                if_match: if_match?,
            })
        }
        RoutingTarget::CreateRoute => {
            let raw = parsed(body)?;
            let fields = route_fields(&raw)?;
            let idem = match idempotency_key {
                None => None,
                Some(key) => {
                    canonical_json(&raw)?;
                    Some(Idem {
                        key: key.to_owned(),
                        raw,
                    })
                }
            };
            Some(Command::Create {
                fields,
                if_match,
                idem,
            })
        }
        RoutingTarget::UpdateRoute(reference) => {
            let raw = parsed(body)?;
            Some(Command::Update {
                reference,
                patch: route_patch(raw.as_object()?)?,
                if_match,
            })
        }
        RoutingTarget::DeleteRoute(reference) => Some(Command::Delete {
            reference,
            if_match,
        }),
        RoutingTarget::RestoreRoutingVersion(version) => {
            Some(Command::Restore { version, if_match })
        }
        RoutingTarget::TestRouting => {
            let raw = parsed(body)?;
            Some(Command::Test(Box::new(test_input(&raw)?)))
        }
    }
}

// ---------- refusals ----------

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

/// `api/src/core/errors.ts describeApiFailure` for a routing statement: `BR001` is `mail_first_routing_state`'s
/// and `mail_compile_routes`' oversize plan (migration 120).
fn routing_error(error: DbError) -> Failure {
    if error.code() == Some("BR001") {
        let mut failure = Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "ROUTING_PLAN_TOO_LARGE",
            "A host routing plan exceeds 256 KiB. Shorten or remove wildcard rules before enabling routing.",
        );
        failure.database_code = error.sqlstate;
        return failure;
    }
    map_db_error(error)
}

fn version_missing(version: i64, field: Option<&'static str>) -> Failure {
    refusal(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        format!(
            "Version {version} does not exist yet. List versions with GET /v1/routing/versions."
        ),
        field,
    )
}

/// `api/src/mailbox/routing.ts checkVersion`: the `If-Match` a write sent against the version it would change.
pub(super) fn check_version(if_match: Option<&str>, version: i32) -> Result<(), Failure> {
    let Some(header) = if_match else {
        return Ok(());
    };
    let weak = header.strip_prefix("W/").unwrap_or(header);
    let expected = weak
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(weak);
    if expected == "*" || expected == version.to_string() {
        return Ok(());
    }
    Err(refusal(
        StatusCode::CONFLICT,
        "VERSION_CONFLICT",
        format!(
            "Routing is at version {version}, not {expected}. Read GET /v1/routing again, reapply your change and send If-Match: \"{version}\"."
        ),
        None,
    ))
}

// ---------- routes ----------

/// `api/src/mailbox/store.ts ADDRESS`, which has no length limit of its own (a `@host` match of 254 characters is
/// 255 as `*@host`).
fn address_shape(text: &str) -> bool {
    let Some((local, domain)) = text.split_once('@') else {
        return false;
    };
    let local_byte = |byte: u8| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(
                byte,
                b'.' | b'!'
                    | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
                    | b'-'
            )
    };
    if local.is_empty() || !local.bytes().all(local_byte) {
        return false;
    }
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(tld) = labels.pop() else {
        return false;
    };
    let plain = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    !labels.is_empty()
        && (2..=63).contains(&tld.len())
        && tld.bytes().all(|byte| byte.is_ascii_lowercase())
        && labels.iter().all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes.first().is_some_and(plain)
                && bytes.last().is_some_and(plain)
                && bytes.iter().all(|byte| plain(byte) || *byte == b'-')
        })
}

/// `/^[*]{2,}@/`.
fn starts_with_stars(pattern: &str) -> bool {
    let stars = pattern.bytes().take_while(|byte| *byte == b'*').count();
    stars >= 2 && pattern.as_bytes().get(stars) == Some(&b'@')
}

/// `hostOf`: what follows the first `@`, up to the next.
fn host_of(pattern: &str) -> Option<&str> {
    pattern.split('@').nth(1)
}

/// `fields.match.replace(/^@/, '*@')`.
fn starred(pattern: String) -> String {
    if pattern.starts_with('@') {
        format!("*{pattern}")
    } else {
        pattern
    }
}

/// `api/src/mailbox/routing.ts makeRoute`: defaults come from the schema, never from the route it replaces.
pub(super) fn make_route(fields: Fields, previous: Option<&Route>, now: &str) -> Route {
    Route {
        id: previous.map_or_else(|| new_id("rte"), |route| route.id.clone()),
        created_at: previous.map_or_else(|| now.to_owned(), |route| route.created_at.clone()),
        key: fields.key.flatten(),
        enabled: fields.enabled.unwrap_or(true),
        subaddresses: fields.subaddresses.unwrap_or(true),
        note: fields.note.unwrap_or_default(),
        pattern: starred(fields.pattern),
        to: fields.to,
        shape: Shape::Made,
    }
}

/// `api/src/mailbox/routing.ts applyEntries`: an entry updates the route with its key, or else the keyless route
/// with its match.
fn apply_entries(routes: &[Route], entries: Vec<Fields>, now: &str) -> Vec<Route> {
    let by_key: HashMap<&str, &Route> = routes
        .iter()
        .filter_map(|route| {
            route
                .key
                .as_deref()
                .filter(|key| !key.is_empty())
                .map(|key| (key, route))
        })
        .collect();
    let by_match: HashMap<&str, &Route> = routes
        .iter()
        .map(|route| (route.pattern.as_str(), route))
        .collect();
    entries
        .into_iter()
        .map(|entry| {
            let pattern = starred(entry.pattern.clone());
            let same_match = by_match.get(pattern.as_str()).copied();
            let key = entry
                .key
                .as_ref()
                .and_then(|key| key.as_deref())
                .filter(|key| !key.is_empty());
            let previous = key.and_then(|key| by_key.get(key).copied()).or({
                if key.is_none()
                    || same_match.is_none_or(|route| route.key.as_deref().is_none_or(str::is_empty))
                {
                    same_match
                } else {
                    None
                }
            });
            make_route(entry, previous, now)
        })
        .collect()
}

/// `api/src/mailbox/routing.ts same`.
fn same(a: Option<&Route>, b: &Route) -> bool {
    a.is_some_and(|a| {
        a.key == b.key
            && a.pattern == b.pattern
            && a.to == b.to
            && a.enabled == b.enabled
            && a.subaddresses == b.subaddresses
            && a.note == b.note
    })
}

/// `api/src/mailbox/routing.ts findRoute`: by ID or by key, the first in `match` order.
fn find_route(routes: &[Route], reference: &str) -> Result<usize, Failure> {
    routes
        .iter()
        .position(|route| route.id == reference || route.key.as_deref() == Some(reference))
        .ok_or_else(|| {
            refusal(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!(
                    "Route {reference} was not found. List routes with GET /v1/routing/routes."
                ),
                None,
            )
        })
}

/// `api/src/mailbox/routing.ts checkRoutes`.
fn check_routes(routes: &[Route]) -> Result<(), Failure> {
    let mut matches: HashMap<&str, &Route> = HashMap::new();
    let mut keys: HashSet<&str> = HashSet::new();
    let mut patterns: HashMap<&str, usize> = HashMap::new();
    let mut ids: HashSet<&str> = HashSet::new();
    let mut exact = 0_usize;
    for route in routes {
        if !ids.insert(route.id.as_str()) {
            return Err(refusal(
                StatusCode::CONFLICT,
                "ROUTE_CONFLICT",
                "Two entries update the same route.",
                None,
            ));
        }
        let pattern = route.pattern.as_str();
        if starts_with_stars(pattern)
            || !address_shape(pattern)
            || host_of(pattern).is_none_or(|host| host.contains('*'))
        {
            return Err(refusal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "INVALID_MATCH",
                format!(
                    "\"{pattern}\" is not a valid match. Use an address (support@acme.com), a local-part pattern (reply+*@acme.com) or a catch-all (*@acme.com)."
                ),
                Some("match"),
            ));
        }
        if let Some(other) = matches.get(pattern) {
            return Err(refusal(
                StatusCode::CONFLICT,
                "ROUTE_CONFLICT",
                format!(
                    "Route {} already matches {pattern}. Add the destinations to that route instead.",
                    other.key.as_deref().unwrap_or(other.id.as_str())
                ),
                Some("match"),
            ));
        }
        let key = route.key.as_deref().filter(|key| !key.is_empty());
        if let Some(key) = key
            && keys.contains(key)
        {
            return Err(refusal(
                StatusCode::CONFLICT,
                "ROUTE_CONFLICT",
                format!("Route key {key} is used twice. Keys must be unique."),
                Some("key"),
            ));
        }
        matches.insert(pattern, route);
        if let Some(key) = key {
            keys.insert(key);
        }
        if !pattern.contains('*') {
            exact += 1;
            if exact > 10_000 {
                return Err(refusal(
                    StatusCode::CONFLICT,
                    "ROUTE_LIMIT",
                    "A workspace has at most 10,000 exact routes. Use a pattern or catch-all route.",
                    None,
                ));
            }
            continue;
        }
        let host = host_of(pattern).unwrap_or_default();
        let count = patterns.get(host).copied().unwrap_or(0) + 1;
        if count > 64 {
            return Err(refusal(
                StatusCode::CONFLICT,
                "ROUTE_LIMIT",
                format!("{host} has more than 64 pattern routes, the limit per host."),
                None,
            ));
        }
        patterns.insert(host, count);
    }
    Ok(())
}

/// A row of `ROUTES_LIST`.
fn stored_route(row: &Row) -> Result<Route, Failure> {
    let dest: String = column(row, "dest")?;
    let to = serde_json::from_str::<Value>(&dest)
        .ok()
        .and_then(|value| To::from_value(&value))
        .ok_or_else(Failure::internal)?;
    Ok(Route {
        id: column(row, "id")?,
        key: column(row, "key")?,
        pattern: column(row, "pattern")?,
        to,
        subaddresses: column(row, "subaddresses")?,
        enabled: column(row, "enabled")?,
        note: column(row, "note")?,
        created_at: column(row, "created_at")?,
        shape: Shape::Stored,
    })
}

/// One of `versionPage`'s routes: a before-image, or the live row as jsonb.
fn historical_route(value: &Value) -> Option<Route> {
    let members = value.as_object()?;
    Some(Route {
        id: members.get("id")?.as_str()?.to_owned(),
        key: match members.get("key") {
            None | Some(Value::Null) => None,
            Some(key) => Some(key.as_str()?.to_owned()),
        },
        pattern: members.get("match")?.as_str()?.to_owned(),
        to: To::from_value(members.get("to")?)?,
        subaddresses: members.get("subaddresses")?.as_bool()?,
        enabled: members.get("enabled")?.as_bool()?,
        note: members.get("note")?.as_str()?.to_owned(),
        created_at: members.get("createdAt")?.as_str()?.to_owned(),
        shape: Shape::Historical,
    })
}

pub(super) async fn current_version(tx: &mut WriteTx<'_>, workspace: &str) -> Result<i32, Failure> {
    let rows = tx
        .query(&ROUTING_VERSION, &[&workspace])
        .await
        .map_err(routing_error)?;
    column(rows.first().ok_or_else(Failure::internal)?, "v")
}

pub(super) async fn list_routes(
    tx: &mut WriteTx<'_>,
    workspace: &str,
) -> Result<Vec<Route>, Failure> {
    let rows = tx
        .query(&ROUTES_LIST, &[&workspace])
        .await
        .map_err(routing_error)?;
    rows.iter().map(stored_route).collect()
}

/// `api/src/mailbox/routing.ts historical`: the routes as they were at `version`, a page of 256 at a time.
async fn historical(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    version: i32,
) -> Result<Vec<Route>, Failure> {
    let mut routes = Vec::new();
    if version == 0 {
        return Ok(routes);
    }
    let mut offset: i32 = 0;
    // A workspace has at most 10,000 routes: the bound only ends a manifest that could not have been written.
    while offset <= 1_000_000 {
        let (first, last) = (offset + 1, offset + VERSION_PAGE_SIZE);
        let rows = tx
            .query(&VERSION_PAGE, &[&workspace, &version, &last, &first])
            .await
            .map_err(routing_error)?;
        let Some(row) = rows.first() else {
            return Err(refusal(
                StatusCode::GONE,
                "VERSION_EXPIRED",
                "This version is no longer retained (one year or 256 versions).",
                None,
            ));
        };
        let text: String = column(row, "routes")?;
        let page: Vec<Value> = serde_json::from_str(&text).map_err(|_| Failure::internal())?;
        for item in &page {
            routes.push(historical_route(item).ok_or_else(Failure::internal)?);
        }
        let more: Option<bool> = column(row, "more")?;
        if more != Some(true) {
            return Ok(routes);
        }
        offset = last;
    }
    Err(Failure::internal())
}

/// `api/src/mailbox/routing.ts resolveDestinations` over the routes at `changed`: keys become IDs in place.
/// Leniently (a restore), destinations that no longer exist are dropped and named in the warnings instead.
async fn resolve_destinations(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    after: &mut [Route],
    changed: &[usize],
    lenient: bool,
    previous: &HashMap<&str, &Route>,
) -> Result<Vec<String>, Failure> {
    let encoded = {
        let mut references: Vec<&str> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for &at in changed {
            if let Some(Route {
                to: To::List(list), ..
            }) = after.get(at)
            {
                for reference in list {
                    if seen.insert(reference.as_str()) {
                        references.push(reference.as_str());
                    }
                }
            }
        }
        if references.is_empty() {
            return Ok(Vec::new());
        }
        serde_json::to_string(&references).map_err(|_| Failure::internal())?
    };
    let rows = tx
        .query(&DESTINATIONS_RESOLVE, &[&workspace, &encoded])
        .await
        .map_err(routing_error)?;
    let mut found: HashMap<String, String> = HashMap::new();
    let mut pending: HashSet<String> = HashSet::new();
    for row in &rows {
        let reference: String = column(row, "ref")?;
        let id: String = column(row, "id")?;
        let declined: bool = column(row, "pending")?;
        if declined {
            pending.insert(reference.clone());
        }
        found.insert(reference, id);
    }
    let mut warnings = Vec::new();
    for &at in changed {
        let Some(route) = after.get_mut(at) else {
            continue;
        };
        let To::List(list) = &route.to else {
            continue;
        };
        let missing: Vec<&String> = list
            .iter()
            .filter(|reference| !found.contains_key(reference.as_str()))
            .collect();
        if !lenient {
            if let Some(first) = missing.first() {
                return Err(refusal(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "UNKNOWN_DESTINATION",
                    format!(
                        "{first} is not an inbox, webhook or forward in this workspace. Use an ID from listInboundAddresses, listInboundWebhooks or listEndpoints, or a key such as inbox:support or forward:team."
                    ),
                    Some("to"),
                ));
            }
            // A forward its recipient declined stays on a route that already named it, and is refused on any other.
            let before = previous
                .get(route.id.as_str())
                .and_then(|route| match &route.to {
                    To::List(list) => Some(list),
                    To::Drop => None,
                });
            let unconfirmed = list.iter().find(|reference| {
                pending.contains(reference.as_str())
                    && !before.is_some_and(|before| {
                        found
                            .get(reference.as_str())
                            .is_some_and(|id| before.contains(id))
                    })
            });
            if let Some(reference) = unconfirmed {
                return Err(refusal(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "FORWARD_NOT_CONFIRMED",
                    format!(
                        "{reference} is a forward its recipient declined or stopped. A new request is possible 30 days after; getEndpoint shows its status."
                    ),
                    Some("to"),
                ));
            }
        }
        for reference in &missing {
            warnings.push(format!(
                "Removed {reference} from {}: it no longer exists.",
                route.pattern
            ));
        }
        let mut resolved: Vec<String> = Vec::new();
        for reference in list {
            if let Some(id) = found.get(reference.as_str())
                && !resolved.contains(id)
            {
                resolved.push(id.clone());
            }
        }
        route.to = To::List(resolved);
    }
    Ok(warnings)
}

// ---------- save ----------

/// `save`'s `audit` option: the account audit row's action and its own details.
pub(super) struct AuditSpec {
    pub(super) action: &'static str,
    pub(super) details: Vec<(&'static str, Value)>,
}

/// `save`'s options.
pub(super) struct SaveOptions {
    pub(super) dry_run: bool,
    pub(super) lenient: bool,
    pub(super) note: String,
    pub(super) audit: Option<AuditSpec>,
}

/// One changed route: `before` nothing for a created one, `after` nothing for a deleted one.
struct Delta<'a> {
    before: Option<&'a Route>,
    after: Option<&'a Route>,
}

impl Delta<'_> {
    fn id(&self) -> &str {
        self.before
            .or(self.after)
            .map_or("", |route| route.id.as_str())
    }

    /// `JSON.stringify({ before, after })`.
    fn json(&self) -> Result<String, Failure> {
        let mut out = String::from("{\"before\":");
        match self.before {
            Some(route) => route.write(&mut out)?,
            None => out.push_str("null"),
        }
        out.push_str(",\"after\":");
        match self.after {
            Some(route) => route.write(&mut out)?,
            None => out.push_str("null"),
        }
        out.push('}');
        Ok(out)
    }

    fn value(&self) -> Value {
        json!({
            "before": self.before.map(Route::value),
            "after": self.after.map(Route::value),
        })
    }
}

/// What `save` answers: the version after it, and `RoutingChange`'s JSON.
pub(super) struct Saved {
    pub(super) version: i32,
    #[allow(dead_code)]
    pub(super) body: String,
}

/// The UTF-8 length of `JSON.stringify(routes)`.
fn list_bytes(routes: &[Route]) -> Result<usize, Failure> {
    let mut bytes = 2 + routes.len().saturating_sub(1);
    let mut scratch = String::new();
    for route in routes {
        scratch.clear();
        route.write(&mut scratch)?;
        bytes += scratch.len();
    }
    Ok(bytes)
}

/// `RoutingChange`: `version`, `boundedDiff()` (the first `kept` of `items`) and `warnings`.
fn change_json(
    version: i32,
    items: &[String],
    kept: usize,
    warnings: &[String],
) -> Result<String, Failure> {
    let mut out = format!("{{\"version\":{version},\"diff\":[");
    for (at, item) in items.iter().take(kept).enumerate() {
        if at > 0 {
            out.push(',');
        }
        out.push_str(item);
    }
    out.push(']');
    if kept < items.len() {
        out.push_str(&format!(
            ",\"diffCount\":{},\"diffTruncated\":true",
            items.len()
        ));
    }
    out.push_str(",\"warnings\":");
    out.push_str(&serde_json::to_string(warnings).map_err(|_| Failure::internal())?);
    out.push('}');
    Ok(out)
}

/// `save`'s `brief`: what the account audit row keeps of a route.
fn brief(route: &Route) -> Value {
    json!({
        "match": route.pattern,
        "key": route.key,
        "enabled": route.enabled,
        "destinations": match &route.to {
            To::List(list) => json!(list.len()),
            To::Drop => json!("drop"),
        },
    })
}

/// `api/src/mailbox/routing.ts save`: validates and writes a whole route set as one version (the rows, one history
/// row per changed route, the account audit row and the affected hosts' plans). `after`'s changed routes come back
/// with their destinations resolved.
pub(super) async fn save(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    meta: &AuditMeta,
    version: i32,
    before: &[Route],
    after: &mut [Route],
    options: &SaveOptions,
) -> Result<Saved, Failure> {
    let workspace = key.row.workspace_id.as_str();
    if after.len() > 10_000 {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "ROUTE_LIMIT",
            "A workspace supports at most 10,000 routes.",
            None,
        ));
    }
    let after_bytes = list_bytes(after)?;
    if after_bytes > ROUTING_CONFIG_MAX_BYTES && after_bytes >= list_bytes(before)? {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "ROUTE_CONFIG_TOO_LARGE",
            "The workspace routing config exceeds 2 MiB. Shorten route notes or consolidate routes with patterns.",
            Some("routes"),
        ));
    }
    check_routes(after)?;
    let previous: HashMap<&str, &Route> = before
        .iter()
        .map(|route| (route.id.as_str(), route))
        .collect();
    let changed: Vec<usize> = after
        .iter()
        .enumerate()
        .filter(|(_, route)| !same(previous.get(route.id.as_str()).copied(), route))
        .map(|(at, _)| at)
        .collect();
    let warnings =
        resolve_destinations(tx, workspace, after, &changed, options.lenient, &previous).await?;
    // Resolved, a route that named its destinations by key may be the route it already was.
    let after: &[Route] = after;
    let kept: HashSet<&str> = after.iter().map(|route| route.id.as_str()).collect();
    let mut diff: Vec<Delta<'_>> = Vec::new();
    for route in before {
        if !kept.contains(route.id.as_str()) {
            diff.push(Delta {
                before: Some(route),
                after: None,
            });
        }
    }
    for route in after {
        let earlier = previous.get(route.id.as_str()).copied();
        if !same(earlier, route) {
            diff.push(Delta {
                before: earlier,
                after: Some(route),
            });
        }
    }
    if diff.is_empty() {
        return Ok(Saved {
            version,
            body: change_json(version, &[], 0, &warnings)?,
        });
    }
    let touched: Vec<&Route> = diff
        .iter()
        .flat_map(|delta| [delta.before, delta.after])
        .flatten()
        .collect();
    let mut hosts: Vec<&str> = Vec::new();
    for route in &touched {
        if let Some(host) = host_of(&route.pattern)
            && !hosts.contains(&host)
        {
            hosts.push(host);
        }
    }
    let encoded = serde_json::to_string(&hosts).map_err(|_| Failure::internal())?;
    let rows = tx
        .query(&ROUTE_DOMAINS, &[&workspace, &encoded])
        .await
        .map_err(routing_error)?;
    let mut domains: HashMap<String, String> = HashMap::new();
    for row in &rows {
        domains.insert(column(row, "host")?, column(row, "id")?);
    }
    let domain_of = |route: &Route| host_of(&route.pattern).and_then(|host| domains.get(host));
    for delta in &diff {
        if let Some(route) = delta.after
            && domain_of(route).is_none()
        {
            return Err(refusal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "UNKNOWN_HOST",
                format!(
                    "{} is not a receiving domain in this workspace. Check the spelling, or enable receiving for it first.",
                    host_of(&route.pattern).unwrap_or_default()
                ),
                Some("match"),
            ));
        }
    }
    let items = diff
        .iter()
        .map(Delta::json)
        .collect::<Result<Vec<_>, _>>()?;
    let sizes: Vec<usize> = items.iter().map(String::len).collect();
    let (fitted, _) = fit_page_by_bytes(&sizes, false, DIFF_MAX_BYTES, 512);
    if options.dry_run {
        return Ok(Saved {
            version,
            body: change_json(version, &items, fitted, &warnings)?,
        });
    }
    let rows = tx
        .query(&VERSION_BUMP, &[&workspace])
        .await
        .map_err(routing_error)?;
    let next: i32 = column(rows.first().ok_or_else(Failure::internal)?, "next")?;
    let changed_ids: Vec<String> = diff.iter().map(|delta| delta.id().to_owned()).collect();
    for chunk in changed_ids.chunks(CHUNK) {
        tx.query(&ROUTES_DELETE, &[&workspace, &chunk])
            .await
            .map_err(routing_error)?;
    }
    let inserted: Vec<Value> = diff
        .iter()
        .filter_map(|delta| delta.after)
        .map(|route| {
            let mut row = route.value();
            if let Some(members) = row.as_object_mut() {
                members.insert("domain".to_owned(), json!(domain_of(route)));
            }
            row
        })
        .collect();
    for chunk in inserted.chunks(CHUNK) {
        let encoded = serde_json::to_string(chunk).map_err(|_| Failure::internal())?;
        tx.query(&ROUTES_INSERT, &[&workspace, &encoded])
            .await
            .map_err(routing_error)?;
    }
    // `[...changedIds].sort()` orders by UTF-16 code units.
    let mut sorted = changed_ids.clone();
    sorted.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    let note = (!options.note.is_empty()).then_some(options.note.as_str());
    tx.query(
        &VERSION_INSERT,
        &[&workspace, &next, &sorted, &key.id, &note],
    )
    .await
    .map_err(routing_error)?;
    // At most one retired manifest on a normal write; its audit rows go with it (migration 124's foreign key).
    let retired = next - 256;
    tx.query(&VERSIONS_PRUNE, &[&workspace, &retired])
        .await
        .map_err(routing_error)?;
    let request_id = meta.request_id.to_string();
    for chunk in diff.chunks(CHUNK) {
        let changes: Vec<Value> = chunk.iter().map(Delta::value).collect();
        let encoded = serde_json::to_string(&changes).map_err(|_| Failure::internal())?;
        tx.query(
            &ROUTING_AUDIT_INSERT,
            &[&workspace, &next, &key.id, &request_id, &note, &encoded],
        )
        .await
        .map_err(routing_error)?;
    }
    if let Some(spec) = &options.audit {
        // A `route.*` change is one route: the row is about it, with what it was and what it is.
        let single = if spec.action.starts_with("route.") {
            diff.first()
        } else {
            None
        };
        let mut summary = Map::new();
        if let Some(delta) = single {
            if let Some(route) = delta.before {
                summary.insert("before".to_owned(), brief(route));
            }
            if let Some(route) = delta.after {
                summary.insert("after".to_owned(), brief(route));
            }
        }
        summary.insert("version".to_owned(), json!(next));
        summary.insert("changes".to_owned(), json!(diff.len()));
        summary.insert(
            "created".to_owned(),
            json!(diff.iter().filter(|delta| delta.before.is_none()).count()),
        );
        summary.insert(
            "deleted".to_owned(),
            json!(diff.iter().filter(|delta| delta.after.is_none()).count()),
        );
        summary.insert("routes".to_owned(), json!(after.len()));
        for (name, value) in &spec.details {
            summary.insert((*name).to_owned(), value.clone());
        }
        let (target_type, target_id) = match single {
            Some(delta) => ("route", delta.id()),
            None => ("routing", workspace),
        };
        record_audit(
            tx,
            workspace,
            &key.id,
            meta,
            spec.action,
            Some(target_type),
            Some(target_id),
            &Value::Object(summary),
        )
        .await
        .map_err(routing_error)?;
    }
    // Exact routes are point lookups; only pattern and catch-all changes rewrite their host's plan.
    let mut compiled: Vec<&str> = Vec::new();
    for route in &touched {
        if route.pattern.contains('*')
            && let Some(domain) = domain_of(route)
            && !domain.is_empty()
            && !compiled.contains(&domain.as_str())
        {
            compiled.push(domain.as_str());
        }
    }
    for domain in compiled {
        tx.query(&ROUTES_COMPILE, &[&workspace, &domain])
            .await
            .map_err(routing_error)?;
    }
    Ok(Saved {
        version: next,
        body: change_json(next, &items, fitted, &warnings)?,
    })
}

// ---------- the five writes ----------

/// What a write does to the routes `edit` read.
enum Plan {
    Apply(Vec<Fields>),
    Create(Fields),
    Update { reference: String, patch: Patch },
    Delete(String),
    Restore(i32),
}

/// What `edit` answers: the version (the `ETag`), `RoutingChange`'s JSON and, for a create or an update, the
/// route's own JSON with its destinations resolved.
struct Edited {
    version: i32,
    change: String,
    route: Option<String>,
}

/// `registerRouting`'s `edit` for an API key: the `address` lane, the version against `If-Match`, the routes, the
/// change, then `save`.
async fn edit(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    meta: &AuditMeta,
    if_match: Option<&str>,
    plan: Plan,
    dry_run: bool,
) -> Result<Edited, Failure> {
    let workspace = key.row.workspace_id.as_str();
    lock_mailbox_lane(tx, workspace, "address")
        .await
        .map_err(routing_error)?;
    let version = current_version(tx, workspace).await?;
    check_version(if_match, version)?;
    let before = list_routes(tx, workspace).await?;
    let now = clock::now_iso();
    let mut options = SaveOptions {
        dry_run,
        lenient: false,
        note: String::new(),
        audit: None,
    };
    let mut focus: Option<usize> = None;
    let mut after: Vec<Route> = match plan {
        Plan::Apply(entries) => {
            options.audit = Some(AuditSpec {
                action: "routing.apply",
                details: Vec::new(),
            });
            apply_entries(&before, entries, &now)
        }
        Plan::Create(fields) => {
            options.audit = Some(AuditSpec {
                action: "route.create",
                details: Vec::new(),
            });
            let mut after = before.clone();
            focus = Some(after.len());
            after.push(make_route(fields, None, &now));
            after
        }
        Plan::Update { reference, patch } => {
            let at = find_route(&before, &reference)?;
            let previous = before.get(at).ok_or_else(Failure::internal)?;
            options.audit = Some(AuditSpec {
                action: "route.update",
                details: vec![("fields", json!(patch.fields))],
            });
            // `makeRoute({ ...previous, ...json }, previous)`: only what the body names changes.
            let fields = Fields {
                key: Some(match patch.key {
                    Some(key) => key,
                    None => previous.key.clone(),
                }),
                pattern: patch.pattern.unwrap_or_else(|| previous.pattern.clone()),
                to: patch.to.unwrap_or_else(|| previous.to.clone()),
                subaddresses: Some(patch.subaddresses.unwrap_or(previous.subaddresses)),
                enabled: Some(patch.enabled.unwrap_or(previous.enabled)),
                note: Some(patch.note.unwrap_or_else(|| previous.note.clone())),
            };
            let updated = make_route(fields, Some(previous), &now);
            let mut after = before.clone();
            if let Some(slot) = after.get_mut(at) {
                *slot = updated;
            }
            focus = Some(at);
            after
        }
        Plan::Delete(reference) => {
            let at = find_route(&before, &reference)?;
            options.audit = Some(AuditSpec {
                action: "route.delete",
                details: Vec::new(),
            });
            before
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != at)
                .map(|(_, route)| route.clone())
                .collect()
        }
        Plan::Restore(restored) => {
            if restored > version {
                return Err(version_missing(i64::from(restored), None));
            }
            options.lenient = true;
            options.note = format!("Restore of v{restored}");
            options.audit = Some(AuditSpec {
                action: "routing.restore",
                details: vec![("restoredVersion", json!(restored))],
            });
            historical(tx, workspace, restored).await?
        }
    };
    let saved = save(tx, key, meta, version, &before, &mut after, &options).await?;
    let route = match focus {
        Some(at) => Some(after.get(at).ok_or_else(Failure::internal)?.json()?),
        None => None,
    };
    Ok(Edited {
        version: saved.version,
        change: saved.body,
        route,
    })
}

fn etag(version: i32) -> String {
    format!("\"{version}\"")
}

/// A write's statements, all in the transaction `execute` commits or rolls back. A create's `Idempotency-Key`
/// claim comes first, as `authenticatedCreates` makes it before the handler's `receivingAdmin`; a refusal after it
/// rolls the claim back with the transaction, as TypeScript releases it.
async fn run(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
    meta: &AuditMeta,
) -> Result<WriteOk, Failure> {
    match cmd {
        Command::Apply {
            entries,
            dry_run,
            if_match,
        } => {
            let edited = edit(
                tx,
                key,
                meta,
                Some(if_match.as_str()),
                Plan::Apply(entries),
                dry_run,
            )
            .await?;
            Ok(WriteOk::json(edited.change).with_etag(etag(edited.version)))
        }
        Command::Create {
            fields,
            if_match,
            idem,
        } => {
            let scope = idem.as_ref().map(|idem| IdempotencyScope {
                workspace_id: &key.row.workspace_id,
                actor_key_id: &key.id,
                path,
                key: &idem.key,
            });
            if let (Some(idem), Some(scope)) = (&idem, &scope) {
                let hash =
                    create_middleware_hash(&idem.raw, &key.row).ok_or_else(Failure::internal)?;
                if let ClaimOutcome::Replayed(stored) = claim_idempotency(tx, scope, &hash).await? {
                    // A replay carries no ETag: the middleware answers it before the handler runs.
                    return unwrap_create_replay(stored, path, StatusCode::CREATED);
                }
                auth::require_receiving_admin_write(&key.row)?;
            }
            let edited = edit(
                tx,
                key,
                meta,
                if_match.as_deref(),
                Plan::Create(fields),
                false,
            )
            .await?;
            let body = edited.route.ok_or_else(Failure::internal)?;
            if let Some(scope) = &scope {
                complete_create_idempotency(tx, scope, StatusCode::CREATED, &body).await?;
            }
            Ok(WriteOk::json(body).with_etag(etag(edited.version)))
        }
        Command::Update {
            reference,
            patch,
            if_match,
        } => {
            let plan = Plan::Update { reference, patch };
            let edited = edit(tx, key, meta, if_match.as_deref(), plan, false).await?;
            let body = edited.route.ok_or_else(Failure::internal)?;
            Ok(WriteOk::json(body).with_etag(etag(edited.version)))
        }
        Command::Delete {
            reference,
            if_match,
        } => {
            let plan = Plan::Delete(reference);
            let edited = edit(tx, key, meta, if_match.as_deref(), plan, false).await?;
            Ok(WriteOk::json(edited.change).with_etag(etag(edited.version)))
        }
        Command::Restore { version, if_match } => {
            let plan = Plan::Restore(version);
            let edited = edit(tx, key, meta, if_match.as_deref(), plan, false).await?;
            Ok(WriteOk::json(edited.change).with_etag(etag(edited.version)))
        }
        Command::Test(_) => Err(Failure::internal()),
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
    let cmd = match cmd {
        Command::Test(input) => return test_routing(db, settings, key, audit, *input).await,
        cmd => cmd,
    };
    // A create with an Idempotency-Key claims it first (`run`): a key that can't change routes needs no
    // transaction otherwise.
    let keyed = matches!(&cmd, Command::Create { idem: Some(_), .. });
    if !keyed {
        auth::require_receiving_admin_write(&key.row)?;
    }
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran = run(&mut tx, key, path, cmd, audit).await;
    match ran {
        Ok(answer) => {
            tx.commit().await?;
            conn.recycle();
            Ok(answer)
        }
        Err(failure) => {
            if tx.rollback().await {
                conn.recycle();
            }
            Err(failure)
        }
    }
}

// ---------- the matcher (api/src/mailbox/routing-match.ts) ----------

/// A plan's or an exact route's `to`.
#[derive(Debug, Deserialize)]
#[serde(from = "Value")]
enum PlanTo {
    Drop,
    List(Vec<String>),
}

impl From<Value> for PlanTo {
    fn from(value: Value) -> Self {
        match value {
            Value::String(text) if text == "drop" => Self::Drop,
            Value::Array(items) => Self::List(
                items
                    .into_iter()
                    .filter_map(|item| match item {
                        Value::String(text) => Some(text),
                        _ => None,
                    })
                    .collect(),
            ),
            _ => Self::List(Vec::new()),
        }
    }
}

/// `routing-match.ts Route`: an exact route, or one of a host's patterns (an address wildcard rule has no ID).
#[derive(Debug, Deserialize)]
struct PlanRoute {
    id: Option<String>,
    #[serde(rename = "match")]
    pattern: String,
    to: PlanTo,
    subaddresses: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct HostPlan {
    default: Option<String>,
    #[serde(default)]
    patterns: Vec<PlanRoute>,
}

#[derive(Debug, Deserialize)]
struct Owner {
    id: String,
    #[serde(default)]
    public: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BoxState {
    dmarc: Option<bool>,
    created: Option<String>,
    expires: Option<String>,
    delete_after: Option<String>,
}

/// `routing-match.ts RoutingInput` as `mail_route_input` writes it (migrations 136 and 163).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoutingInput {
    version: i64,
    #[serde(default)]
    legacy: bool,
    hosts: Option<HashMap<String, HostPlan>>,
    exact: Option<HashMap<String, PlanRoute>>,
    owners: Option<HashMap<String, Owner>>,
    boxes: Option<HashMap<String, BoxState>>,
    hooks: Option<HashMap<String, Option<String>>>,
    route_owners: Option<HashMap<String, Vec<String>>>,
    grants: Option<Vec<String>>,
}

/// `routing-match.ts plusBase`: `address.replace(/\+[^@]*@/, '@')`.
pub(crate) fn plus_base(address: &str) -> String {
    if let Some(plus) = address.find('+')
        && let Some(rest) = address.get(plus + 1..)
        && let Some(at) = rest.find('@')
    {
        let head = address.get(..plus).unwrap_or_default();
        let tail = rest.get(at + 1..).unwrap_or_default();
        return format!("{head}@{tail}");
    }
    address.to_owned()
}

/// `routing-match.ts addressGlob`: literal segments in order, anchored at both ends, no backtracking.
pub(crate) fn address_glob(pattern: &str, address: &str) -> bool {
    let mut parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == address;
    }
    let first = parts.remove(0);
    let Some(last) = parts.pop() else {
        return false;
    };
    if !address.starts_with(first)
        || !address.ends_with(last)
        || first.len() + last.len() > address.len()
    {
        return false;
    }
    let mut offset = first.len();
    for literal in parts {
        let Some(found) = address.get(offset..).and_then(|rest| rest.find(literal)) else {
            return false;
        };
        offset += found + literal.len();
    }
    offset <= address.len() - last.len()
}

/// Where a recipient's mail goes: the destinations, or `'drop'`.
enum Reach<'a> {
    Drop,
    List(Vec<&'a str>),
}

impl<'a> Reach<'a> {
    fn of(to: &'a PlanTo) -> Self {
        match to {
            PlanTo::Drop => Self::Drop,
            PlanTo::List(list) => Self::List(list.iter().map(String::as_str).collect()),
        }
    }
}

struct Resolved<'a> {
    tier: &'static str,
    route: Option<&'a PlanRoute>,
    to: Reach<'a>,
}

/// A route no approval owns, or whose owning approvals all still stand (`resolve`'s `active`).
fn active(input: &RoutingInput, route: &PlanRoute) -> bool {
    let Some(id) = route.id.as_deref().filter(|id| !id.is_empty()) else {
        return true;
    };
    let Some(owners) = input
        .route_owners
        .as_ref()
        .and_then(|owners| owners.get(id))
    else {
        return true;
    };
    !owners.iter().any(|owner| {
        !input
            .grants
            .as_ref()
            .is_some_and(|grants| grants.contains(owner))
    })
}

/// `resolve`'s `at`: the exact route for an address, else the inbox that owns it (a send-only public address never
/// receives).
fn at_address<'a>(input: &'a RoutingInput, address: &str) -> Option<Resolved<'a>> {
    let route = input.exact.as_ref().and_then(|exact| exact.get(address));
    if let Some(route) = route
        && active(input, route)
    {
        return Some(Resolved {
            tier: "exact",
            route: Some(route),
            to: Reach::of(&route.to),
        });
    }
    let owner = input
        .owners
        .as_ref()
        .and_then(|owners| owners.get(address))?;
    Some(Resolved {
        tier: "address",
        route: None,
        to: Reach::List(if owner.public {
            Vec::new()
        } else {
            vec![owner.id.as_str()]
        }),
    })
}

/// `routing-match.ts resolve`: the most specific tier that matches.
fn resolve<'a>(input: &'a RoutingInput, address: &str) -> Resolved<'a> {
    let host = address
        .split('@')
        .nth(1)
        .and_then(|host| input.hosts.as_ref()?.get(host));
    let base = plus_base(address);
    let pattern = |catch_all: bool| -> Option<Resolved<'a>> {
        let route = host?.patterns.iter().find(|route| {
            active(input, route)
                && route.pattern.starts_with("*@") == catch_all
                && address_glob(&route.pattern, address)
        })?;
        Some(Resolved {
            tier: if catch_all { "catchall" } else { "pattern" },
            route: Some(route),
            to: Reach::of(&route.to),
        })
    };
    if let Some(exact) = at_address(input, address) {
        return exact;
    }
    let parent = if address == base {
        None
    } else {
        at_address(input, &base)
    };
    let subaddress = parent
        .filter(|parent| parent.route.and_then(|route| route.subaddresses) != Some(false))
        .map(|parent| Resolved {
            tier: "subaddress",
            ..parent
        });
    // Workspaces whose address patterns predate routing keep the plus base ahead of local patterns.
    if input.legacy
        && let Some(subaddress) = subaddress
    {
        return subaddress;
    }
    if let Some(found) = pattern(false) {
        return found;
    }
    if let Some(subaddress) = subaddress {
        return subaddress;
    }
    pattern(true).unwrap_or(Resolved {
        tier: "default",
        route: None,
        to: Reach::List(Vec::new()),
    })
}

fn is_false(flag: &bool) -> bool {
    !*flag
}

/// `api/src/mailbox/routing.ts RoutedRecipient`, in `matchRouting`'s order.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Routed {
    address: String,
    tier: &'static str,
    route: Option<String>,
    inboxes: Vec<String>,
    webhooks: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    limited: bool,
    #[serde(skip_serializing_if = "is_false")]
    skip_base: bool,
    dropped: bool,
    junk: bool,
    domain_default: &'static str,
    warnings: Vec<String>,
}

/// `routing-match.ts matchRouting` without a ritual's decisions: where each recipient's mail goes and why.
/// `received` is `Date.parse`d (an ISO time, or Postgres's text of one); `now` is `Date.now()`.
fn match_routing(
    input: &RoutingInput,
    addresses: &[String],
    message_junk: bool,
    dmarc: &str,
    received: &str,
    now: i64,
) -> Vec<Routed> {
    let mut extra_inboxes: HashSet<String> = HashSet::new();
    let mut webhooks: HashSet<String> = HashSet::new();
    let at = clock::ms_from_iso(received);
    let time = |text: &Option<String>| {
        text.as_deref()
            .filter(|text| !text.is_empty())
            .map(clock::ms_from_iso)
    };
    let receives = |state: &BoxState| -> bool {
        if let Some(delete_after) = time(&state.delete_after) {
            return delete_after.is_some_and(|delete_after| delete_after > now);
        }
        match time(&state.expires) {
            None => true,
            Some(expires) => {
                let created = state.created.as_deref().and_then(clock::ms_from_iso);
                match (created, at, expires) {
                    (Some(created), Some(at), Some(expires)) => {
                        created <= at && expires > now.max(at)
                    }
                    _ => false,
                }
            }
        }
    };
    let boxes = input.boxes.as_ref();
    let hooks = input.hooks.as_ref();
    let owners = input.owners.as_ref();
    addresses
        .iter()
        .map(|address| {
            let Resolved { tier, route, to } = resolve(input, address);
            let junk = message_junk;
            let (dropped, direct): (bool, &[&str]) = match &to {
                Reach::Drop => (true, &[]),
                Reach::List(list) => (false, list.as_slice()),
            };
            let mut references: Vec<&str> = Vec::new();
            for reference in direct {
                if !references.contains(reference) {
                    references.push(*reference);
                }
            }
            let base = plus_base(address);
            let owner = owners.and_then(|owners| {
                owners
                    .get(address.as_str())
                    .or_else(|| owners.get(base.as_str()))
            });
            let route_id = route
                .and_then(|route| route.id.as_deref())
                .filter(|id| !id.is_empty());
            let mut inboxes: Vec<String> = Vec::new();
            let mut hooked: Vec<String> = Vec::new();
            let mut warnings: Vec<String> = Vec::new();
            // Each message reaches a bounded number of destinations across all of its recipients.
            let mut limited = false;
            // requireDmarc on the addressed inbox, or on any inbox destination, holds this recipient's webhooks.
            let held = dmarc != "PASS"
                && owner
                    .map(|owner| owner.id.as_str())
                    .into_iter()
                    .chain(references.iter().copied())
                    .any(|id| {
                        !id.is_empty()
                            && boxes
                                .and_then(|boxes| boxes.get(id))
                                .is_some_and(|state| state.dmarc == Some(true))
                    });
            for id in references.iter().copied() {
                let state = boxes.and_then(|boxes| boxes.get(id));
                let hook = hooks
                    .and_then(|hooks| hooks.get(id))
                    .and_then(|junk| junk.as_deref())
                    .filter(|junk| !junk.is_empty());
                if state.is_some_and(receives) {
                    // An implicit address (its aliases, wildcard rules and plus base too) is not fan-out.
                    if (route_id.is_none() && direct.contains(&id))
                        || owner.is_some_and(|owner| owner.id == id)
                    {
                        inboxes.push(id.to_owned());
                    } else if !extra_inboxes.contains(id)
                        && extra_inboxes.len() >= MESSAGE_INBOX_LIMIT
                    {
                        limited = true;
                        warnings.push(format!(
                            "{id} skipped: fan-out is limited to {MESSAGE_INBOX_LIMIT} extra inboxes."
                        ));
                    } else {
                        extra_inboxes.insert(id.to_owned());
                        inboxes.push(id.to_owned());
                    }
                } else if hook.is_some() && held {
                    warnings.push(format!(
                        "{id} skipped: an inbox on this route requires DMARC to pass."
                    ));
                } else if let Some(setting) = hook
                    && junk
                    && setting != "include"
                {
                    warnings.push(format!(
                        "{id} skipped: the message is junk and this webhook's junk setting is skip."
                    ));
                } else if hook.is_some() {
                    if !webhooks.contains(id) && webhooks.len() >= MESSAGE_WEBHOOK_LIMIT {
                        limited = true;
                        warnings.push(format!(
                            "{id} skipped: fan-out is limited to {MESSAGE_WEBHOOK_LIMIT} extra webhooks."
                        ));
                    } else {
                        webhooks.insert(id.to_owned());
                        hooked.push(id.to_owned());
                    }
                } else {
                    warnings.push(format!(
                        "{id} is unavailable: it was deleted or has expired."
                    ));
                }
            }
            let skip_base = tier == "default"
                && input
                    .exact
                    .as_ref()
                    .and_then(|exact| exact.get(base.as_str()))
                    .is_some_and(|route| route.subaddresses == Some(false));
            let creates = address
                .split('@')
                .nth(1)
                .and_then(|host| input.hosts.as_ref()?.get(host))
                .is_some_and(|host| host.default.as_deref() == Some("create_mailbox"));
            Routed {
                address: address.clone(),
                tier,
                route: route_id.map(str::to_owned),
                inboxes,
                webhooks: hooked,
                limited,
                skip_base,
                dropped,
                junk,
                domain_default: if creates { "create_address" } else { "store" },
                warnings,
            }
        })
        .collect()
}

// ---------- forward senders (api/src/webhooks/endpoints.ts warnForwardSenders) ----------

/// One of `workspaceForwardDomains`' Hosted claims, closest (longest) first.
#[derive(Debug, Deserialize)]
struct Claim {
    name: String,
    #[serde(default)]
    sends: bool,
    #[serde(default)]
    builtin: bool,
}

/// `api/src/webhooks/endpoints.ts ForwardDomainState`.
struct ForwardState {
    multi_tenant: bool,
    builtin: Option<String>,
    builtin_stopped: bool,
    own: Vec<String>,
    claims: Vec<Claim>,
}

/// `endpoints.ts hostPart`.
fn host_part(address: &str) -> String {
    match address.rfind('@') {
        Some(at) => js_trim(address.get(at + 1..).unwrap_or_default()).to_lowercase(),
        None => String::new(),
    }
}

fn matches_domain(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

impl ForwardState {
    fn is_builtin(&self, address: &str) -> bool {
        let host = host_part(address);
        !host.is_empty()
            && self
                .builtin
                .as_deref()
                .is_some_and(|builtin| !builtin.is_empty() && matches_domain(&host, builtin))
    }

    fn is_own_verified(&self, address: &str) -> bool {
        let host = host_part(address);
        if host.is_empty() || self.is_builtin(address) {
            return false;
        }
        if self.multi_tenant {
            return self
                .claims
                .iter()
                .find(|claim| matches_domain(&host, &claim.name))
                .is_some_and(|closest| !closest.builtin && closest.sends);
        }
        self.own.iter().any(|domain| matches_domain(&host, domain))
    }

    /// `canSendMailbox` (and `canSendAddress`, the same rule).
    fn can_send(&self, address: &str) -> bool {
        let host = host_part(address);
        if host.is_empty() {
            return false;
        }
        if self.is_builtin(address) {
            return !self.builtin_stopped && self.builtin.as_deref() == Some(host.as_str());
        }
        !self.multi_tenant || self.is_own_verified(address)
    }

    /// `endpoints.ts forwardSenderMissing`'s message (422 FORWARD_SENDER_REQUIRED).
    fn missing(&self) -> String {
        let builtin = self.builtin.as_deref().unwrap_or("null");
        if self.builtin_stopped
            && let Some(own) = self.own.first()
        {
            return format!(
                "No usable sending address for this forward: {builtin} stopped sending once {own} was verified. Create a permanent address on {own} (POST /v1/inbound/addresses) or route mail on {own}."
            );
        }
        if self.builtin_stopped {
            return format!(
                "No usable sending address for this forward: {builtin} can no longer send. Verify a domain of your own (POST /v1/domains) and create a permanent address on it."
            );
        }
        "Forwarding sends from one of the workspace\u{2019}s permanent addresses, and it has none now."
            .to_owned()
    }
}

/// `endpoints.ts workspaceForwardDomains`.
async fn forward_state(
    db: &Database,
    settings: &Owned,
    workspace: &str,
) -> Result<ForwardState, Failure> {
    let statement = if settings.multi_tenant {
        &FORWARD_DOMAINS_HOSTED
    } else {
        &FORWARD_DOMAINS_SELF_HOSTED
    };
    let rows = db.query(statement, &[&workspace]).await?;
    let (builtin, revoked, claims, own) = match rows.first() {
        Some(row) => (
            column::<Option<String>>(row, "builtin")?,
            column::<Option<bool>>(row, "revoked")?,
            column::<Option<String>>(row, "claims")?,
            column::<Vec<String>>(row, "own")?,
        ),
        None => (None, None, None, Vec::new()),
    };
    let claims: Vec<Claim> = match claims {
        Some(text) => serde_json::from_str(&text).map_err(|_| Failure::internal())?,
        None => Vec::new(),
    };
    let own: Vec<String> = own
        .into_iter()
        .filter(|domain| builtin.as_deref() != Some(domain.as_str()))
        .collect();
    let builtin_stopped = builtin.as_deref().is_some_and(|name| !name.is_empty())
        && (revoked == Some(true)
            || !own.is_empty()
            || (settings.multi_tenant && settings.builtin_domain.is_none()));
    Ok(ForwardState {
        multi_tenant: settings.multi_tenant,
        builtin,
        builtin_stopped,
        own,
        claims,
    })
}

/// A permanent sender's own address and kind.
struct Sender {
    address: String,
    kind: String,
}

fn sender(row: &Row) -> Result<Sender, Failure> {
    Ok(Sender {
        address: column(row, "address")?,
        kind: column(row, "kind")?,
    })
}

/// `resolveForwardSender`'s `loadBox`.
async fn load_box(db: &Database, workspace: &str, id: &str) -> Result<Option<Sender>, Failure> {
    let rows = db.query(&FORWARD_BOX, &[&workspace, &id]).await?;
    rows.first().map(sender).transpose()
}

/// `endpoints.ts permanentSenders`.
async fn permanent_senders(
    db: &Database,
    workspace: &str,
    limit: i64,
    exclude_host: Option<&str>,
) -> Result<Vec<Sender>, Failure> {
    let exclude_host = exclude_host.filter(|host| !host.is_empty());
    let rows = db
        .query(&PERMANENT_SENDERS, &[&workspace, &exclude_host, &limit])
        .await?;
    rows.iter().map(sender).collect()
}

/// `api/src/sending/outbound-content.ts mailAddress` (`ReplyAddress`): `is_valid_mail_address`, and a local part
/// that doesn't end in an apostrophe.
fn reply_address(address: &str) -> bool {
    is_valid_mail_address(address)
        && address.split('@').next().is_some_and(|local| {
            local.as_bytes().last().is_some_and(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-')
            })
        })
}

/// `endpoints.ts resolveForwardSender`: the address a forward of mail for `recipient` would be sent from, or
/// `forwardSenderMissing`'s message when the workspace has none that can send it.
async fn resolve_forward_sender(
    db: &Database,
    workspace: &str,
    state: &ForwardState,
    recipient: &str,
    request_from: Option<&str>,
) -> Result<Result<String, String>, Failure> {
    let target = js_trim(recipient).to_lowercase();
    let asked = request_from
        .map(|from| js_trim(from).to_lowercase())
        .filter(|from| !from.is_empty());
    let mut candidates: Vec<String> = Vec::new();
    let base = if target.is_empty() {
        String::new()
    } else {
        plus_base(&target)
    };
    for candidate in [target.clone(), base, asked.clone().unwrap_or_default()] {
        if !candidate.is_empty() && !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    let mut matched: Vec<(String, String)> = Vec::new();
    if !candidates.is_empty() {
        let rows = db
            .query(&FORWARD_MATCHED, &[&workspace, &candidates, &asked])
            .await?;
        for row in &rows {
            matched.push((column(row, "id")?, column(row, "address")?));
        }
    }
    // The prior rule's sender, unchanged while it can send.
    let first = match matched.first() {
        Some((id, _)) => load_box(db, workspace, id).await?,
        None => None,
    };
    let chosen = match first {
        Some(found) => Some(found),
        None => permanent_senders(db, workspace, 1, None)
            .await?
            .into_iter()
            .next(),
    };
    if let Some(found) = chosen
        && state.can_send(&found.address)
    {
        return Ok(Ok(found.address));
    }
    // The same rules restricted to domains that can send.
    for (id, address) in &matched {
        if !state.can_send(address) {
            continue;
        }
        if let Some(found) = load_box(db, workspace, id).await?
            && state.can_send(&found.address)
        {
            return Ok(Ok(found.address));
        }
    }
    let exclude = if state.builtin_stopped {
        state.builtin.as_deref()
    } else {
        None
    };
    let senders = permanent_senders(db, workspace, 20, exclude).await?;
    let usable = senders.into_iter().find(|found| {
        (found.kind != "inbox"
            || asked
                .as_deref()
                .is_some_and(|asked| asked == found.address.to_lowercase()))
            && state.can_send(&found.address)
    });
    if let Some(found) = usable {
        return Ok(Ok(found.address));
    }
    // A mailbox-less send from the addressed recipient on a domain of the workspace's own.
    if !target.is_empty() && reply_address(&target) && state.is_own_verified(&target) {
        return Ok(Ok(target));
    }
    Ok(Err(state.missing()))
}

/// `endpoints.ts cannotAsk`: why the built-in domain wouldn't send from `from` to `to`
/// (`assertBuiltinStillSends`, then `assertBuiltinRecipients`), or nothing.
async fn cannot_ask(
    db: &Database,
    settings: &Owned,
    workspace: &str,
    from: &str,
    to: &str,
) -> Result<Option<&'static str>, Failure> {
    let host = from.split('@').nth(1).unwrap_or_default().to_lowercase();
    // `isBuiltinHost`: under the configured parent. Neither check reads anything for another sender.
    let under_parent = settings
        .builtin_domain
        .as_deref()
        .is_some_and(|parent| !parent.is_empty() && host.ends_with(&format!(".{parent}")));
    if !under_parent {
        return Ok(None);
    }
    let hosts = vec![host.clone()];
    let rows = db
        .query(&BUILTIN_STILL_SENDS, &[&workspace, &hosts])
        .await?;
    if let Some(row) = rows.first() {
        let builtin: Option<String> = column(row, "builtin")?;
        let own: Vec<String> = column(row, "own")?;
        if !own.is_empty() && builtin.is_some_and(|builtin| !builtin.is_empty() && builtin == host)
        {
            return Ok(Some("OWN_DOMAIN_VERIFIED"));
        }
    }
    if settings.builtin_scope != "members" {
        return Ok(None);
    }
    let recipient = to.to_lowercase();
    let recipients = vec![recipient.clone()];
    let rows = db
        .query(&BUILTIN_MEMBERS, &[&workspace, &recipients])
        .await?;
    let members: Vec<String> = match rows.first() {
        Some(row) => column(row, "members")?,
        None => Vec::new(),
    };
    if members.contains(&recipient) {
        Ok(None)
    } else {
        Ok(Some("BUILTIN_DOMAIN_RECIPIENT"))
    }
}

/// A forward endpoint among a dry run's destinations.
struct Forward {
    key: Option<String>,
    request_from: Option<String>,
    encrypted_target: Option<String>,
    declined: bool,
}

/// `endpoints.ts warnForwardSenders`: a warning on each recipient whose forward's sender the send would refuse.
/// Reads only, and nothing when no destination is a forward.
/// Runs `warnForwardSenders` for `(address, webhooks)` pairs and returns warnings in the same order.
pub(crate) async fn warn_forward_for_recipients(
    db: &Database,
    settings: &Owned,
    keys: &WebhookKeys,
    workspace: &str,
    items: &[(String, Vec<String>)],
) -> Result<Vec<Vec<String>>, Failure> {
    let mut scratch: Vec<Routed> = items
        .iter()
        .map(|(address, webhooks)| Routed {
            address: address.clone(),
            tier: "default",
            route: None,
            inboxes: Vec::new(),
            webhooks: webhooks.clone(),
            limited: false,
            skip_base: false,
            dropped: false,
            junk: false,
            domain_default: "store",
            warnings: Vec::new(),
        })
        .collect();
    warn_forward_senders(db, settings, keys, workspace, &mut scratch).await?;
    Ok(scratch.into_iter().map(|r| r.warnings).collect())
}

async fn warn_forward_senders(
    db: &Database,
    settings: &Owned,
    keys: &WebhookKeys,
    workspace: &str,
    recipients: &mut [Routed],
) -> Result<(), Failure> {
    let mut ids: Vec<String> = Vec::new();
    for recipient in recipients.iter() {
        for id in &recipient.webhooks {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
    }
    if ids.is_empty() {
        return Ok(());
    }
    let rows = db.query(&FORWARDS_FIND, &[&workspace, &ids]).await?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut forwards: HashMap<String, Forward> = HashMap::new();
    for row in &rows {
        forwards.insert(
            column(row, "id")?,
            Forward {
                key: column(row, "key")?,
                request_from: column(row, "request_from")?,
                encrypted_target: column(row, "encrypted_target")?,
                declined: column(row, "declined")?,
            },
        );
    }
    let state = forward_state(db, settings, workspace).await?;
    for recipient in recipients.iter_mut() {
        for id in recipient.webhooks.clone() {
            let Some(forward) = forwards.get(&id) else {
                continue;
            };
            if forward.declined {
                continue;
            }
            let label = match forward.key.as_deref().filter(|key| !key.is_empty()) {
                Some(key) => format!("forward:{key}"),
                None => id.clone(),
            };
            let chosen = resolve_forward_sender(
                db,
                workspace,
                &state,
                &recipient.address,
                forward.request_from.as_deref(),
            )
            .await?;
            let from = match chosen {
                Ok(from) => from,
                Err(message) => {
                    recipient.warnings.push(format!(
                        "{label} cannot deliver (FORWARD_SENDER_REQUIRED): {message}"
                    ));
                    continue;
                }
            };
            let Some(target) = forward
                .encrypted_target
                .as_deref()
                .filter(|target| !target.is_empty())
            else {
                continue;
            };
            if !state.is_builtin(&from) {
                continue;
            }
            // `targetBinding`. A target no configured key opens is TypeScript's 503 ApiError, a warning here too.
            let to = match keys.decrypt(target, &format!("{workspace}:endpoint:{id}")) {
                Ok(to) => to,
                Err(failure) => {
                    recipient.warnings.push(format!(
                        "{label} cannot deliver ({}): {}",
                        failure.code, failure.message
                    ));
                    continue;
                }
            };
            if let Some(why) = cannot_ask(db, settings, workspace, &from, &to).await? {
                recipient.warnings.push(format!(
                    "{label} cannot deliver ({why}): {from} cannot send to this forward's recipient under the built-in domain's limits."
                ));
            }
        }
    }
    Ok(())
}

// ---------- POST /v1/routing/test ----------

#[derive(Serialize)]
struct TestVerdicts<'a> {
    spam: &'a str,
    dmarc: &'a str,
}

#[derive(Serialize)]
struct TestMessage {
    from: Option<String>,
    subject: Option<String>,
}

/// `api/src/mailbox/routing.ts RoutingTestResult`.
#[derive(Serialize)]
struct TestResult<'a> {
    version: i64,
    unsaved: bool,
    verdicts: TestVerdicts<'a>,
    message: Option<TestMessage>,
    recipients: &'a [Routed],
}

/// `mail_route_input`'s answer.
fn route_input(row: Option<&Row>) -> Result<RoutingInput, Failure> {
    let text: Option<String> = column(row.ok_or_else(Failure::internal)?, "p")?;
    let text = text.ok_or_else(Failure::internal)?;
    serde_json::from_str(&text).map_err(|_| Failure::internal())
}

/// The claim input under unsaved routes or an earlier version: the candidate goes through the real write path in
/// a transaction the caller always rolls back (`routing.ts:795-806`).
async fn candidate_input(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    meta: &AuditMeta,
    config: Option<Vec<Fields>>,
    version: Option<i64>,
    recipients: &str,
    policy: &str,
) -> Result<(RoutingInput, i64), Failure> {
    let workspace = key.row.workspace_id.as_str();
    lock_mailbox_lane(tx, workspace, "address")
        .await
        .map_err(routing_error)?;
    let saved = current_version(tx, workspace).await?;
    let routes = list_routes(tx, workspace).await?;
    if let Some(version) = version
        && version > i64::from(saved)
    {
        return Err(version_missing(version, Some("version")));
    }
    let lenient = config.is_none();
    let mut candidate = match config {
        Some(entries) => apply_entries(&routes, entries, &clock::now_iso()),
        None => {
            let earlier = version
                .and_then(|version| i32::try_from(version).ok())
                .ok_or_else(Failure::internal)?;
            historical(tx, workspace, earlier).await?
        }
    };
    let options = SaveOptions {
        dry_run: false,
        lenient,
        note: String::new(),
        audit: None,
    };
    save(tx, key, meta, saved, &routes, &mut candidate, &options).await?;
    let rows = tx
        .query(&ROUTE_INPUT, &[&workspace, &recipients, &policy])
        .await
        .map_err(routing_error)?;
    Ok((
        route_input(rows.first())?,
        version.unwrap_or(i64::from(saved)),
    ))
}

/// testRouting (`routing.ts:754-815`): nothing is delivered or saved.
async fn test_routing(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    meta: &AuditMeta,
    input: TestInput,
) -> Result<WriteOk, Failure> {
    // `receivingAdmin(c)`: a dry run reads, so it asks for the read level.
    auth::require_receiving_admin(&key.row)?;
    let workspace = key.row.workspace_id.as_str();
    // `Target::supported_by` hands this over only with both set.
    let (Some(public_url), Some(keys)) = (
        settings.public_url.as_deref(),
        settings.webhook_keys.as_ref(),
    ) else {
        return Err(Failure::internal());
    };
    let mut to = input.to.unwrap_or_default();
    let mut spam = input.spam.unwrap_or("PASS").to_owned();
    let mut dmarc = input.dmarc.unwrap_or("PASS").to_owned();
    let mut received = clock::now_iso();
    let mut message = None;
    if let Some(id) = input.message_id.as_deref() {
        // A stored message is tested with its own envelope recipients and verdicts.
        let rows = db.query(&TEST_MESSAGE, &[&workspace, &id]).await?;
        let Some(row) = rows.first() else {
            return Err(refusal(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("Inbound message {id} was not found."),
                Some("messageId"),
            ));
        };
        let recipients: String = column(row, "recipients")?;
        to = serde_json::from_str(&recipients).map_err(|_| Failure::internal())?;
        received = column(row, "at")?;
        spam = column::<Option<String>>(row, "spam")?.unwrap_or_else(|| "MISSING".to_owned());
        dmarc = column::<Option<String>>(row, "dmarc")?.unwrap_or_default();
        message = Some(TestMessage {
            from: column(row, "sender")?,
            subject: column(row, "subject")?,
        });
    }
    if to.is_empty() {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "MISSING_RECIPIENTS",
            "Supply envelope.to, a raw message with To or Cc addresses, or a messageId.",
            Some("envelope"),
        ));
    }
    let recipients = serde_json::to_string(&to).map_err(|_| Failure::internal())?;
    let policy = receiving_policy(settings, public_url);
    let unsaved = input.config.is_some();
    let (routing, version) = if unsaved || input.version.is_some() {
        let (mut conn, deadline) = begin_tx(db).await?;
        let mut tx = conn.transaction(deadline).await?;
        let ran = candidate_input(
            &mut tx,
            key,
            meta,
            input.config,
            input.version,
            &recipients,
            &policy,
        )
        .await;
        // Never committed, whatever it answered.
        if tx.rollback().await {
            conn.recycle();
        }
        ran?
    } else {
        let rows = db
            .query(&ROUTE_INPUT, &[&workspace, &recipients, &policy])
            .await?;
        let routing = route_input(rows.first())?;
        let version = routing.version;
        (routing, version)
    };
    let mut routed = match_routing(
        &routing,
        &to,
        spam != "PASS",
        &dmarc,
        &received,
        clock::unix_ms(),
    );
    warn_forward_senders(db, settings, keys, workspace, &mut routed).await?;
    let result = TestResult {
        version,
        unsaved,
        verdicts: TestVerdicts {
            spam: &spam,
            dmarc: &dmarc,
        },
        message,
        recipients: &routed,
    };
    let body = serde_json::to_string(&result).map_err(|_| Failure::internal())?;
    Ok(WriteOk::json(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(id: &str, key: Option<&str>, pattern: &str, to: To, shape: Shape) -> Route {
        Route {
            id: id.to_owned(),
            key: key.map(str::to_owned),
            pattern: pattern.to_owned(),
            to,
            subaddresses: true,
            enabled: true,
            note: String::new(),
            created_at: "2026-12-18 21:09:00.123456+00".to_owned(),
            shape,
        }
    }

    fn list(items: &[&str]) -> To {
        To::List(items.iter().map(|item| (*item).to_owned()).collect())
    }

    #[test]
    fn statements_are_w2bs_and_distinct() {
        let all = statements();
        let mut names: Vec<&str> = all.iter().map(|statement| statement.name).collect();
        assert!(names.iter().all(|name| name.starts_with("write_w2b_")));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len());
        for statement in all {
            for n in 1..=statement.params.len() {
                assert!(
                    statement.sql.contains(&format!("${n}")),
                    "{}",
                    statement.name
                );
            }
            assert!(
                !statement
                    .sql
                    .contains(&format!("${}", statement.params.len() + 1)),
                "{}",
                statement.name
            );
        }
    }

    #[test]
    fn a_route_is_written_in_the_order_its_object_was_made() {
        let stored = route("rte_1", None, "a@acme.com", To::Drop, Shape::Stored);
        assert_eq!(
            stored.json().unwrap(),
            r#"{"id":"rte_1","key":null,"match":"a@acme.com","to":"drop","subaddresses":true,"enabled":true,"note":"","createdAt":"2026-12-18 21:09:00.123456+00"}"#
        );
        let made = route(
            "rte_1",
            Some("support"),
            "a@acme.com",
            list(&["mbx_1"]),
            Shape::Made,
        );
        assert_eq!(
            made.json().unwrap(),
            r#"{"id":"rte_1","createdAt":"2026-12-18 21:09:00.123456+00","key":"support","enabled":true,"subaddresses":true,"note":"","match":"a@acme.com","to":["mbx_1"]}"#
        );
        let historical = route("rte_1", None, "a@acme.com", list(&[]), Shape::Historical);
        assert_eq!(
            historical.json().unwrap(),
            r#"{"id":"rte_1","to":[],"key":null,"note":"","match":"a@acme.com","enabled":true,"createdAt":"2026-12-18 21:09:00.123456+00","subaddresses":true}"#
        );
        assert_eq!(list_bytes(&[]).unwrap(), 2);
        assert_eq!(
            list_bytes(&[stored.clone(), made.clone()]).unwrap(),
            stored.json().unwrap().len() + made.json().unwrap().len() + 3
        );
    }

    #[test]
    fn a_historical_route_reads_back_from_jsonb() {
        let value: Value = serde_json::from_str(
            r#"{"id":"rte_1","to":["mbx_1"],"key":null,"note":"n","match":"*@acme.com","enabled":false,"createdAt":"2026-12-18T21:09:00.123Z","subaddresses":true}"#,
        )
        .unwrap();
        let read = historical_route(&value).unwrap();
        assert_eq!(read.shape, Shape::Historical);
        assert_eq!(read.to, list(&["mbx_1"]));
        assert!(!read.enabled);
        assert!(historical_route(&Value::Null).is_none());
        assert!(historical_route(&json!({ "id": "rte_1" })).is_none());
    }

    #[test]
    fn if_match_is_the_version_a_star_or_a_conflict() {
        assert!(check_version(None, 3).is_ok());
        assert!(check_version(Some("*"), 3).is_ok());
        assert!(check_version(Some("3"), 3).is_ok());
        assert!(check_version(Some("\"3\""), 3).is_ok());
        assert!(check_version(Some("W/\"3\""), 3).is_ok());
        let stale = check_version(Some("\"2\""), 3).unwrap_err();
        assert_eq!(stale.status, StatusCode::CONFLICT);
        assert_eq!(stale.code, "VERSION_CONFLICT");
        assert_eq!(
            stale.message,
            "Routing is at version 3, not 2. Read GET /v1/routing again, reapply your change and send If-Match: \"3\"."
        );
        assert!(check_version(Some("\""), 3).is_err());
        assert!(check_version(Some(""), 3).is_err());
    }

    #[test]
    fn a_match_is_an_address_a_pattern_or_a_catch_all() {
        assert!(address_shape("support@acme.com"));
        assert!(address_shape("reply+*@acme.com"));
        assert!(address_shape("*@mail.acme.com"));
        assert!(!address_shape("@acme.com"));
        assert!(!address_shape("a@acme"));
        assert!(!address_shape("a@-acme.com"));
        assert!(!address_shape("A@acme.com"));
        assert!(!address_shape("a@b@acme.com"));
        assert!(starts_with_stars("**@acme.com"));
        assert!(!starts_with_stars("*@acme.com"));
        assert!(!starts_with_stars("**a@acme.com"));
        assert_eq!(starred("@acme.com".to_owned()), "*@acme.com");
        assert_eq!(starred("a@acme.com".to_owned()), "a@acme.com");
    }

    #[test]
    fn routes_conflict_by_id_match_and_key() {
        let a = route("rte_1", Some("k"), "a@acme.com", To::Drop, Shape::Made);
        let same_id = route("rte_1", None, "b@acme.com", To::Drop, Shape::Made);
        assert_eq!(
            check_routes(&[a.clone(), same_id]).unwrap_err().message,
            "Two entries update the same route."
        );
        let same_match = route("rte_2", None, "a@acme.com", To::Drop, Shape::Made);
        let refused = check_routes(&[a.clone(), same_match]).unwrap_err();
        assert_eq!(refused.field, Some("match"));
        assert_eq!(
            refused.message,
            "Route k already matches a@acme.com. Add the destinations to that route instead."
        );
        let same_key = route("rte_3", Some("k"), "c@acme.com", To::Drop, Shape::Made);
        assert_eq!(
            check_routes(&[a.clone(), same_key]).unwrap_err().field,
            Some("key")
        );
        let invalid = route("rte_4", None, "**@acme.com", To::Drop, Shape::Made);
        let refused = check_routes(&[invalid]).unwrap_err();
        assert_eq!(refused.code, "INVALID_MATCH");
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(check_routes(&[a]).is_ok());
    }

    #[test]
    fn an_entry_updates_the_route_with_its_key_or_else_the_keyless_route_with_its_match() {
        let routes = [
            route(
                "rte_1",
                Some("support"),
                "a@acme.com",
                To::Drop,
                Shape::Stored,
            ),
            route("rte_2", None, "*@acme.com", To::Drop, Shape::Stored),
        ];
        let entry = |key: Option<&str>, pattern: &str| Fields {
            key: key.map(|key| Some(key.to_owned())),
            pattern: pattern.to_owned(),
            to: To::Drop,
            subaddresses: None,
            enabled: None,
            note: None,
        };
        let applied = apply_entries(
            &routes,
            vec![
                entry(Some("support"), "b@acme.com"),
                entry(None, "@acme.com"),
                entry(Some("other"), "a@acme.com"),
                entry(None, "a@acme.com"),
            ],
            "2026-12-18T21:09:00.000Z",
        );
        assert_eq!(applied[0].id, "rte_1");
        assert_eq!(applied[1].id, "rte_2");
        assert_eq!(applied[1].pattern, "*@acme.com");
        // Another key on a keyed route's match is a new route; no key takes the route with that match.
        assert_ne!(applied[2].id, "rte_1");
        assert_eq!(applied[2].created_at, "2026-12-18T21:09:00.000Z");
        assert_eq!(applied[3].id, "rte_1");
        assert_eq!(applied[3].key, None);
        assert!(same(Some(&routes[1]), &applied[1]));
        assert!(!same(Some(&routes[0]), &applied[0]));
        assert!(!same(None, &applied[0]));
    }

    #[test]
    fn prepare_owns_what_the_schemas_accept() {
        let create = |body: &str| {
            prepare(
                RoutingTarget::CreateRoute,
                body.as_bytes(),
                None,
                Some("\"1\""),
            )
        };
        let Some(Command::Create {
            fields, if_match, ..
        }) = create(r#"{"match":" Support@Acme.com ","to":["inbox:support","mwh_1"]}"#)
        else {
            panic!("a valid create");
        };
        assert_eq!(fields.pattern, "support@acme.com");
        assert_eq!(fields.to, list(&["inbox:support", "mwh_1"]));
        assert_eq!(if_match.as_deref(), Some("\"1\""));
        assert!(create(r#"{"match":"a@acme.com","to":"drop","key":null}"#).is_some());
        assert!(create(r#"{"match":"a@acme.com"}"#).is_none());
        assert!(create(r#"{"match":"a@acme.com","to":"keep"}"#).is_none());
        assert!(create(r#"{"match":"a@acme.com","to":["slack:team"]}"#).is_none());
        assert!(create(r#"{"match":"a@acme.com","to":[],"extra":1}"#).is_none());
        assert!(create(r#"{"match":"\u212a@acme.com","to":[]}"#).is_none());
        assert!(create(r#"{"match":"a@acme.com","to":[],"enabled":null}"#).is_none());

        let apply = |body: &str, if_match: Option<&str>| {
            prepare(
                RoutingTarget::ApplyRouting { dry_run: true },
                body.as_bytes(),
                None,
                if_match,
            )
        };
        assert!(apply(r#"{"routes":[]}"#, None).is_none());
        assert!(apply(r#"{"version":2,"routes":[]}"#, Some("2")).is_some());
        assert!(apply(r#"{"version":2.0,"routes":[]}"#, Some("2")).is_none());

        let Some(Command::Update { patch, .. }) = prepare(
            RoutingTarget::UpdateRoute("support".to_owned()),
            br#"{"note":"n","key":null}"#,
            None,
            None,
        ) else {
            panic!("a valid update");
        };
        assert_eq!(patch.fields, vec!["key", "note"]);
        assert_eq!(patch.key, Some(None));

        let test = |body: &str| prepare(RoutingTarget::TestRouting, body.as_bytes(), None, None);
        assert!(test(r#"{"envelope":{"to":["A@acme.com"]}}"#).is_some());
        assert!(test(r#"{"messageId":"msg_1","version":0}"#).is_some());
        assert!(test(r#"{"messageId":""}"#).is_none());
        assert!(test(r#"{"envelope":{"to":["a@acme.com"]},"raw":"QQ=="}"#).is_none());
        assert!(
            test(r#"{"envelope":{"to":["a@acme.com"]},"config":{"routes":[]},"version":1}"#)
                .is_none()
        );
        assert!(test(r#"{"envelope":{"to":["not an address"]}}"#).is_none());
        assert!(
            test(r#"{"envelope":{"to":["a@acme.com"]},"verdicts":{"spam":"MAYBE"}}"#).is_none()
        );
    }

    #[test]
    fn destinations_are_ids_or_keys_of_inboxes_webhooks_and_forwards() {
        for valid in [
            "mbx_1",
            "mwh_a-B_2",
            "con_1",
            "inbox:support",
            "webhook:help-desk",
            "forward:team",
        ] {
            assert!(is_destination(valid), "{valid}");
        }
        for invalid in [
            "mbx_",
            "inbox:",
            "inbox:Support",
            "slack:team",
            "mbx_1\n",
            "",
        ] {
            assert!(!is_destination(invalid), "{invalid}");
        }
    }

    #[test]
    fn globs_anchor_both_ends() {
        assert!(address_glob("a@acme.com", "a@acme.com"));
        assert!(!address_glob("a@acme.com", "b@acme.com"));
        assert!(address_glob("*@acme.com", "anyone@acme.com"));
        assert!(address_glob("reply+*@acme.com", "reply+1@acme.com"));
        assert!(!address_glob("reply+*@acme.com", "reply@acme.com"));
        assert!(address_glob("a*b*c@acme.com", "a1b2c@acme.com"));
        assert!(!address_glob("a*b*c@acme.com", "a1c2b@acme.com"));
        assert!(!address_glob("ab*b@acme.com", "ab@acme.com"));
        assert_eq!(plus_base("user+tag@acme.com"), "user@acme.com");
        assert_eq!(plus_base("user@acme.com"), "user@acme.com");
        assert_eq!(plus_base("user+tag"), "user+tag");
    }

    fn input(value: Value) -> RoutingInput {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn the_most_specific_route_wins() {
        let routing = input(json!({
            "version": 4,
            "legacy": false,
            "hosts": { "acme.com": { "default": "create_mailbox", "patterns": [
                { "id": "rte_p", "match": "reply+*@acme.com", "to": ["mwh_1"] },
                { "id": "rte_c", "match": "*@acme.com", "to": "drop" },
            ] } },
            "exact": { "support@acme.com": { "id": "rte_e", "match": "support@acme.com", "to": ["mbx_1", "mwh_1", "mwh_gone"], "subaddresses": true } },
            "owners": { "hello@acme.com": { "id": "mbx_2", "public": false } },
            "boxes": {
                "mbx_1": { "kept": true, "dmarc": false, "created": "2026-01-01T00:00:00+00:00", "expires": null, "deleteAfter": null },
                "mbx_2": { "kept": true, "dmarc": true, "created": "2026-01-01T00:00:00+00:00", "expires": null, "deleteAfter": null },
            },
            "hooks": { "mwh_1": "skip" },
        }));
        let addresses: Vec<String> = [
            "support@acme.com",
            "support+x@acme.com",
            "reply+1@acme.com",
            "hello@acme.com",
            "other@acme.com",
            "who@else.com",
        ]
        .iter()
        .map(|address| (*address).to_owned())
        .collect();
        let routed = match_routing(
            &routing,
            &addresses,
            false,
            "PASS",
            "2026-12-18T21:09:00.000Z",
            1_797_627_000_000,
        );
        assert_eq!(routed[0].tier, "exact");
        assert_eq!(routed[0].route.as_deref(), Some("rte_e"));
        assert_eq!(routed[0].inboxes, vec!["mbx_1"]);
        assert_eq!(routed[0].webhooks, vec!["mwh_1"]);
        assert_eq!(
            routed[0].warnings,
            vec!["mwh_gone is unavailable: it was deleted or has expired."]
        );
        assert_eq!(routed[1].tier, "subaddress");
        assert_eq!(routed[2].tier, "pattern");
        assert_eq!(routed[3].tier, "address");
        assert_eq!(routed[3].route, None);
        assert_eq!(routed[3].inboxes, vec!["mbx_2"]);
        assert_eq!(routed[4].tier, "catchall");
        assert!(routed[4].dropped);
        assert_eq!(routed[4].domain_default, "create_address");
        assert_eq!(routed[5].tier, "default");
        assert_eq!(routed[5].domain_default, "store");
        assert_eq!(
            serde_json::to_string(&routed[5]).unwrap(),
            r#"{"address":"who@else.com","tier":"default","route":null,"inboxes":[],"webhooks":[],"dropped":false,"junk":false,"domainDefault":"store","warnings":[]}"#
        );

        // Junk skips a webhook that doesn't include it, and a failed DMARC holds the webhooks of an inbox that requires it.
        let junk = match_routing(
            &routing,
            &addresses[..1],
            true,
            "FAIL",
            "2026-12-18T21:09:00.000Z",
            1_797_627_000_000,
        );
        assert!(junk[0].webhooks.is_empty());
        assert_eq!(
            junk[0].warnings[0],
            "mwh_1 skipped: the message is junk and this webhook's junk setting is skip."
        );
    }

    #[test]
    fn a_stopped_builtin_domain_does_not_send() {
        let state = ForwardState {
            multi_tenant: true,
            builtin: Some("acme-k7.nightmail.email".to_owned()),
            builtin_stopped: true,
            own: vec!["acme.com".to_owned()],
            claims: vec![
                Claim {
                    name: "pending.acme.com".to_owned(),
                    sends: false,
                    builtin: false,
                },
                Claim {
                    name: "acme.com".to_owned(),
                    sends: true,
                    builtin: false,
                },
            ],
        };
        assert!(state.is_builtin("hello@acme-k7.nightmail.email"));
        assert!(!state.can_send("hello@acme-k7.nightmail.email"));
        assert!(state.can_send("support@acme.com"));
        assert!(state.can_send("support@mail.acme.com"));
        // A closer claim that doesn't send shadows its verified parent.
        assert!(!state.can_send("support@pending.acme.com"));
        assert!(!state.can_send("support@else.com"));
        assert_eq!(
            state.missing(),
            "No usable sending address for this forward: acme-k7.nightmail.email stopped sending once acme.com was verified. Create a permanent address on acme.com (POST /v1/inbound/addresses) or route mail on acme.com."
        );
        assert!(reply_address("support@acme.com"));
        assert!(!reply_address("o'@acme.com"));
    }

    #[test]
    fn a_change_lists_its_diff_and_says_when_it_was_shortened() {
        let created = route("rte_1", None, "a@acme.com", list(&["mbx_1"]), Shape::Made);
        let delta = Delta {
            before: None,
            after: Some(&created),
        };
        let item = delta.json().unwrap();
        assert!(item.starts_with(r#"{"before":null,"after":{"id":"rte_1","#));
        assert_eq!(delta.id(), "rte_1");
        let items = vec![item.clone(), item.clone()];
        assert_eq!(
            change_json(7, &[], 0, &[]).unwrap(),
            r#"{"version":7,"diff":[],"warnings":[]}"#
        );
        assert_eq!(
            change_json(7, &items, 1, &["w".to_owned()]).unwrap(),
            format!(
                r#"{{"version":7,"diff":[{item}],"diffCount":2,"diffTruncated":true,"warnings":["w"]}}"#
            )
        );
        assert_eq!(
            brief(&created),
            json!({ "match": "a@acme.com", "key": null, "enabled": true, "destinations": 1 })
        );
    }
}
