//! Milestone R3 — Worker 3: inbound routing (6) and rules (6) pure-Postgres reads, all behind `receivingAdmin`
//! (`api/src/core/access.ts`): a key with `manage` and no sender-domain limit.
//! - `GET /v1/routing` (`getRouting`)
//! - `GET /v1/routing/routes` (`listRoutes`)
//! - `GET /v1/routing/routes/{id}` (`getRoute`)
//! - `GET /v1/routing/audit` (`getRoutingAudit`)
//! - `GET /v1/routing/versions` (`listRoutingVersions`)
//! - `GET /v1/routing/versions/{v}` (`getRoutingVersion`)
//! - `GET /v1/rules` (`getRules`)
//! - `GET /v1/rules/scripts/{key}` (`getRule`)
//! - `GET /v1/rules/history` (`listRuleVersions`)
//! - `GET /v1/rules/recipes` (`listRuleRecipes`)
//! - `GET /v1/rules/templates` (`listRuleTemplates`)
//! - `GET /v1/rules/typings` (`getRuleTypings`)
//!
//! Routing timestamps are Postgres's own text: `api/src/mailbox/routing.ts` selects `created_at::text` and never
//! calls `isoTime`.
//!
//! Member order is TypeScript's. Where it selects columns (`listRoutes`, `getRoute`, `getRoutingAudit`,
//! `listRoutingVersions`) the members are in column order. Where it answers with a jsonb value Postgres built
//! (`getRouting`'s routes, an audit entry's `actor`, `before` and `after`, a version's `routes` and `diff`, a stored
//! rule config) the members are in jsonb's order, shortest name first: that text leaves Postgres as it is and is
//! rewritten token by token (`js_json`), never through `serde_json::Value`, whose map would sort the names again.

use std::sync::LazyLock;

use axum::http::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth;
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::reads::audience_campaigns::{Object, js_json};
use crate::reads::{
    IdPageQuery, IntCursorPageQuery, PAGE_MAX_BYTES, RoutingAuditQuery, RoutingVersionQuery,
    fit_page_by_bytes, run, run_with_etag, sort_js_jsonb_keys, with_read_limit,
};
use crate::respond::Failure;

/// `readLimit(5)` of `getRouting` and `listRoutes` (`api/src/mailbox/routing.ts`).
const ROUTING_READ_SECONDS: u32 = 5;

/// A route `r` as `RawRoute` reads it (`api/src/mailbox/routing.ts columns`). `to` is the text of the stored
/// destinations: see the module comment.
macro_rules! route_json {
    ($r:literal) => {
        concat!(
            "jsonb_build_object('id', ",
            $r,
            ".id, 'key', ",
            $r,
            ".key, 'match', ",
            $r,
            ".match, 'to', ",
            $r,
            ".destinations::text, 'subaddresses', ",
            $r,
            ".subaddresses, 'enabled', ",
            $r,
            ".enabled, 'note', ",
            $r,
            ".note, 'createdAt', ",
            $r,
            ".created_at::text)"
        )
    };
}

/// The workspace's saved rule config as `cfg.config`, or NULL where there is none (`api/src/rituals/routes.ts
/// current`: `r.config ?? RitualConfig.parse({})`, so a stored JSON null reads as none too).
macro_rules! saved_config {
    () => {
        "(SELECT (SELECT nullif(h.config, 'null'::jsonb) FROM mail_ritual_configs h WHERE h.workspace_id = credential.workspace_id) AS config) cfg"
    };
}

/// `api/src/rituals/routes.ts workspaceSymbols`' endpoints: the first thousand named ones, in name order.
macro_rules! endpoints_json {
    () => {
        "coalesce((SELECT jsonb_agg(jsonb_build_object('name', t.name, 'type', t.type, 'status', t.status) ORDER BY t.rn) FROM (
    SELECT h.key AS name, h.type, CASE WHEN h.declined_at IS NOT NULL THEN 'declined' WHEN h.verified THEN 'ready' ELSE 'pending' END AS status,
      row_number() OVER (ORDER BY h.key) AS rn
    FROM mailbox_webhooks h
    WHERE h.workspace_id = credential.workspace_id AND h.key IS NOT NULL
    ORDER BY h.key LIMIT 1000) t), '[]'::jsonb)"
    };
}

const NO_PARAMS: &[Type] = auth_params!();
const TEXT_PARAM: &[Type] = auth_params!(Type::TEXT);
const GET_ROUTING_PARAMS: &[Type] = auth_params!(Type::BOOL);
const LIST_ROUTES_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::INT8);
const ROUTING_AUDIT_PARAMS: &[Type] = auth_params!(
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::INT4,
    Type::TEXT,
    Type::INT8
);
const VERSION_PAGE_PARAMS: &[Type] = auth_params!(Type::INT4, Type::INT8);
const ROUTING_VERSION_PARAMS: &[Type] = auth_params!(Type::INT4, Type::INT4, Type::INT4);
const GET_RULES_PARAMS: &[Type] = auth_params!(Type::INT4);

/// getRouting (`api/src/mailbox/routing.ts`). Parameter: whether `format=config` was asked for.
///
/// Without it, `routes` is TypeScript's `jsonb_agg(r ORDER BY match)` over `columns`. With it, each route is that
/// without `id` and `createdAt`, and each destination that is the ID of a keyed inbox, webhook or forward is its
/// `inbox:<key>`, `webhook:<key>` or `forward:<key>` (`keys.get(d) ?? d`; a later kind wins, as in TypeScript's Map).
static GET_ROUTING: Statement = read_statement!(
    "read_get_routing",
    GET_ROUTING_PARAMS,
    "WITH route AS (
  SELECT r.id, r.key, r.match, r.destinations, r.subaddresses, r.enabled, r.note, r.created_at::text AS created_at
  FROM mail_routes r
  WHERE ",
    mailbox_admin_ok!(),
    " AND r.workspace_id = credential.workspace_id
), dest AS (
  SELECT DISTINCT d.val
  FROM route CROSS JOIN LATERAL jsonb_array_elements_text(
    CASE WHEN jsonb_typeof(route.destinations) = 'array' THEN route.destinations ELSE '[]'::jsonb END) d(val)
  WHERE $4::bool
), refs AS (
  SELECT DISTINCT ON (k.id) k.id, k.ref FROM (
    SELECT b.id, 'inbox:' || b.key AS ref, 1 AS kind FROM mailboxes b
    WHERE b.workspace_id = credential.workspace_id AND b.key IS NOT NULL AND b.id IN (SELECT dest.val FROM dest)
    UNION ALL
    SELECT h.id, 'webhook:' || h.key, 2 FROM mailbox_webhooks h
    WHERE h.workspace_id = credential.workspace_id AND h.key IS NOT NULL AND h.type = 'webhook' AND h.id IN (SELECT dest.val FROM dest)
    UNION ALL
    SELECT h.id, 'forward:' || h.key, 3 FROM mailbox_webhooks h
    WHERE h.workspace_id = credential.workspace_id AND h.key IS NOT NULL AND h.type = 'forward' AND h.id IN (SELECT dest.val FROM dest)
  ) k ORDER BY k.id, k.kind DESC
), mapped AS (
  SELECT route.id, jsonb_agg(CASE WHEN jsonb_typeof(d.val) = 'string' THEN coalesce(to_jsonb(k.ref), d.val) ELSE d.val END ORDER BY d.ord) AS dests
  FROM route CROSS JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(route.destinations) = 'array' THEN route.destinations ELSE '[]'::jsonb END) WITH ORDINALITY d(val, ord)
  LEFT JOIN refs k ON jsonb_typeof(d.val) = 'string' AND k.id = d.val #>> '{}'
  WHERE $4::bool
  GROUP BY route.id
)
SELECT coalesce((SELECT s.version FROM mail_routing_state s WHERE s.workspace_id = credential.workspace_id), 0) AS version,
  (CASE WHEN $4::bool THEN
    coalesce((SELECT jsonb_agg(jsonb_build_object('key', route.key, 'match', route.match,
        'to', CASE WHEN jsonb_typeof(route.destinations) = 'array' THEN coalesce(m.dests, '[]'::jsonb) ELSE route.destinations END,
        'subaddresses', route.subaddresses, 'enabled', route.enabled, 'note', route.note) ORDER BY route.match)
      FROM route LEFT JOIN mapped m ON m.id = route.id), '[]'::jsonb)
  ELSE
    coalesce((SELECT jsonb_agg(jsonb_build_object('id', route.id, 'key', route.key, 'match', route.match, 'to', route.destinations,
        'subaddresses', route.subaddresses, 'enabled', route.enabled, 'note', route.note, 'createdAt', route.created_at) ORDER BY route.match)
      FROM route), '[]'::jsonb)
  END)::text AS routes
WHERE ",
    mailbox_admin_ok!()
);

/// listRoutes: `api/src/mailbox/routing.ts boundedRoutePage`, one page in match order cut where the rows' size passes
/// `PAGE_MAX_BYTES` (always at least one), and how many candidates there were. Parameters: the match to read after,
/// the limit and one. `match > coalesce($4, '')` is `$4 IS NULL OR match > $4` for the matches there are (none is
/// empty) and stays an index bound in a generic plan.
static LIST_ROUTES: Statement = read_statement!(
    "read_list_routes",
    LIST_ROUTES_PARAMS,
    "WITH candidate AS (
  SELECT r.id, r.key, r.match, r.destinations, r.subaddresses, r.enabled, r.note, r.created_at,
    (octet_length(r.match) + octet_length(r.destinations::text) + octet_length(r.note) + coalesce(octet_length(r.key), 0) + 192) AS row_bytes
  FROM mail_routes r
  WHERE ",
    mailbox_admin_ok!(),
    " AND r.workspace_id = credential.workspace_id AND r.match > coalesce($4::text, '')
  ORDER BY r.match LIMIT $5::bigint
), sized AS (
  SELECT *, row_number() OVER (ORDER BY match) AS rn, sum(row_bytes) OVER (ORDER BY match ROWS UNBOUNDED PRECEDING) AS cum_bytes
  FROM candidate
)
SELECT (SELECT count(*)::int FROM candidate) AS candidate_count,
  coalesce((SELECT jsonb_agg(",
    route_json!("s"),
    " ORDER BY s.rn) FROM sized s WHERE s.rn = 1 OR s.cum_bytes <= 524288), '[]'::jsonb) AS items
WHERE ",
    mailbox_admin_ok!()
);

/// getRoute: the route of an ID or a key. Parameter: that reference.
static GET_ROUTE: Statement = read_statement!(
    "read_get_route",
    TEXT_PARAM,
    "SELECT ",
    route_json!("r"),
    " AS item
FROM mail_routes r
WHERE ",
    mailbox_admin_ok!(),
    " AND r.workspace_id = credential.workspace_id AND (r.id = $4::text OR r.key = $4::text)
LIMIT 1"
);

/// getRoutingAudit: one more entry than the limit, newest version first. Parameters: the route, the actor, since
/// when, the cursor's version and route, the limit and one. `before` and `after` are the text of what was stored.
static GET_ROUTING_AUDIT: Statement = read_statement!(
    "read_get_routing_audit",
    ROUTING_AUDIT_PARAMS,
    "SELECT coalesce((SELECT jsonb_agg(jsonb_build_object('version', a.version, 'resourceId', a.resource_id, 'before', a.before::text,
    'after', a.after::text, 'actorType', a.actor_type, 'actorId', a.actor_id, 'requestId', a.request_id, 'note', a.note,
    'createdAt', a.created_at::text) ORDER BY a.version DESC, a.resource_id)
  FROM (
    SELECT x.version, x.resource_id, x.before, x.after, x.actor_type, x.actor_id, x.request_id, x.note, x.created_at
    FROM mail_routing_audit x
    WHERE x.workspace_id = credential.workspace_id
      AND ($4::text IS NULL OR x.resource_id = $4::text)
      AND ($5::text IS NULL OR x.actor_id = $5::text)
      AND ($6::text IS NULL OR x.created_at >= $6::text::timestamptz)
      AND ($7::int4 IS NULL OR x.version < $7::int4 OR (x.version = $7::int4 AND x.resource_id > $8::text))
    ORDER BY x.version DESC, x.resource_id LIMIT $9::bigint
  ) a), '[]'::jsonb) AS items
WHERE ",
    mailbox_admin_ok!()
);

/// listRoutingVersions: one more version than the limit, newest first, of the last year's. Parameters: the version to
/// read before, the limit and one.
static LIST_ROUTING_VERSIONS: Statement = read_statement!(
    "read_list_routing_versions",
    VERSION_PAGE_PARAMS,
    "SELECT coalesce((SELECT jsonb_agg(jsonb_build_object('version', v.version, 'createdAt', v.created_at::text, 'actorType', v.actor_type,
    'actorId', v.actor_id, 'changes', v.changes, 'note', v.note) ORDER BY v.version DESC)
  FROM (
    SELECT x.version, x.created_at, x.actor_type, x.actor_id, cardinality(x.changed_ids) AS changes, x.note
    FROM mail_routing_versions x
    WHERE x.workspace_id = credential.workspace_id AND x.created_at >= now() - interval '1 year'
      AND ($4::int4 IS NULL OR x.version < $4::int4)
    ORDER BY x.version DESC LIMIT $5::bigint
  ) v), '[]'::jsonb) AS items
WHERE ",
    mailbox_admin_ok!()
);

/// getRoutingVersion: the routing version now and, for a version it has reached, `api/src/mailbox/routing.ts
/// versionPage`'s manifest row as TypeScript reads it. Parameters: the version, the offset and the page size.
static GET_ROUTING_VERSION: Statement = read_statement!(
    "read_get_routing_version",
    ROUTING_VERSION_PARAMS,
    "SELECT cv.current_version, m.found, m.more, m.routes, m.diff
FROM (SELECT coalesce((SELECT s.version FROM mail_routing_state s WHERE s.workspace_id = credential.workspace_id), 0) AS current_version) cv
LEFT JOIN LATERAL (
  SELECT true AS found,
    (cardinality(mv.route_ids) > $5::int4 + $6::int4 OR cardinality(mv.changed_ids) > $5::int4 + $6::int4) AS more,
    coalesce((SELECT jsonb_agg(coalesce(change.before, to_jsonb(live)) ORDER BY ids.ord)
      FROM unnest(mv.route_ids[$5::int4 + 1 : $5::int4 + $6::int4]) WITH ORDINALITY ids(ref, ord)
      LEFT JOIN LATERAL (SELECT a.before FROM mail_routing_audit a
        WHERE a.workspace_id = credential.workspace_id AND a.resource_id = ids.ref AND a.version > $4::int4
        ORDER BY a.version LIMIT 1) change ON true
      LEFT JOIN LATERAL (SELECT r.id, r.key, r.match, r.destinations AS \"to\", r.subaddresses, r.enabled, r.note, r.created_at::text AS \"createdAt\"
        FROM mail_routes r WHERE r.workspace_id = credential.workspace_id AND r.id = ids.ref) live ON change.before IS NULL), '[]'::jsonb)::text AS routes,
    coalesce((SELECT jsonb_agg(jsonb_build_object('before', a.before, 'after', a.after) ORDER BY ids.ord)
      FROM unnest(mv.changed_ids[$5::int4 + 1 : $5::int4 + $6::int4]) WITH ORDINALITY ids(ref, ord)
      JOIN mail_routing_audit a ON a.workspace_id = credential.workspace_id AND a.version = $4::int4 AND a.resource_id = ids.ref), '[]'::jsonb)::text AS diff
  FROM mail_routing_versions mv
  WHERE mv.workspace_id = credential.workspace_id AND mv.version = $4::int4 AND mv.created_at >= now() - interval '1 year'
    AND $4::int4 > 0 AND $4::int4 <= cv.current_version
  LIMIT 1
) m ON true
WHERE ",
    mailbox_admin_ok!()
);

/// getRules: a retained version's config, or without a version the saved one beside the routing version
/// (`api/src/rituals/routes.ts current`). Parameter: the version, or NULL. The config's parts leave as text, each
/// attachment's `ritual` already renamed `rule` (`api/src/rituals/pipeline.ts asRules`).
static GET_RULES: Statement = read_statement!(
    "read_get_rules",
    GET_RULES_PARAMS,
    "SELECT src.version, src.config IS NOT NULL AS has_config,
  (src.config -> 'rituals')::text AS rules,
  jsonb_typeof(src.config -> 'attachments') AS attachments_type,
  (SELECT coalesce(jsonb_agg(CASE WHEN jsonb_typeof(a.item) = 'object' AND a.item ? 'ritual'
      THEN (a.item - 'ritual') || jsonb_build_object('rule', a.item -> 'ritual') ELSE a.item END ORDER BY a.ord), '[]'::jsonb)
    FROM jsonb_array_elements(CASE WHEN jsonb_typeof(src.config -> 'attachments') = 'array' THEN src.config -> 'attachments' ELSE '[]'::jsonb END)
      WITH ORDINALITY a(item, ord))::text AS attachments,
  (src.config -> 'senderLists')::text AS sender_lists,
  (src.config -> 'evaluateDomains')::text AS evaluate_domains,
  (src.config -> 'evaluateRoutes')::text AS evaluate_routes
FROM (
  SELECT v.version, v.config FROM mail_ritual_versions v
  WHERE $4::int4 IS NOT NULL AND v.workspace_id = credential.workspace_id AND v.version = $4::int4
  UNION ALL
  SELECT coalesce((SELECT s.version FROM mail_routing_state s WHERE s.workspace_id = credential.workspace_id), 0),
    (SELECT nullif(h.config, 'null'::jsonb) FROM mail_ritual_configs h WHERE h.workspace_id = credential.workspace_id)
  WHERE $4::int4 IS NULL
) src
WHERE ",
    mailbox_admin_ok!(),
    "
LIMIT 1"
);

/// getRule: the first saved rule of a key (`s.config.rituals.find(x => x.key === key)`). Parameter: the key.
static GET_RULE: Statement = read_statement!(
    "read_get_rule",
    TEXT_PARAM,
    "SELECT cfg.config IS NOT NULL AS has_config, jsonb_typeof(cfg.config -> 'rituals') AS rituals_type,
  (SELECT r.item::text
    FROM jsonb_array_elements(CASE WHEN jsonb_typeof(cfg.config -> 'rituals') = 'array' THEN cfg.config -> 'rituals' ELSE '[]'::jsonb END)
      WITH ORDINALITY r(item, ord)
    WHERE r.item -> 'key' = to_jsonb($4::text) ORDER BY r.ord LIMIT 1) AS rule
FROM ",
    saved_config!(),
    "
WHERE ",
    mailbox_admin_ok!()
);

/// listRuleVersions: one more version than the limit, newest first. Parameters: the version to read before, the limit
/// and one.
static LIST_RULE_VERSIONS: Statement = read_statement!(
    "read_list_rule_versions",
    VERSION_PAGE_PARAMS,
    "SELECT coalesce((SELECT jsonb_agg(jsonb_build_object('version', v.version, 'actor', v.actor) ORDER BY v.version DESC)
  FROM (
    SELECT x.version, x.actor FROM mail_ritual_versions x
    WHERE x.workspace_id = credential.workspace_id AND x.version < $4::int4
    ORDER BY x.version DESC LIMIT $5::bigint
  ) v), '[]'::jsonb) AS items
WHERE ",
    mailbox_admin_ok!()
);

/// listRuleRecipes reads nothing of the workspace: the statement is the key's, its charge and its gate.
static LIST_RULE_RECIPES: Statement = read_statement!(
    "read_list_rule_recipes",
    NO_PARAMS,
    "SELECT true AS ok
WHERE ",
    mailbox_admin_ok!()
);

/// listRuleTemplates: the workspace's endpoints.
static LIST_RULE_TEMPLATES: Statement = read_statement!(
    "read_list_rule_templates",
    NO_PARAMS,
    "SELECT ",
    endpoints_json!(),
    " AS endpoints
WHERE ",
    mailbox_admin_ok!()
);

/// getRuleTypings: `workspaceSymbols`, the workspace's endpoints, its first thousand inbox keys and its sender lists'
/// names (in jsonb's order: `typings_json` puts them in JavaScript's).
static GET_RULE_TYPINGS: Statement = read_statement!(
    "read_get_rule_typings",
    NO_PARAMS,
    "SELECT ",
    endpoints_json!(),
    " AS endpoints,
  ARRAY(SELECT b.key FROM mailboxes b WHERE b.workspace_id = credential.workspace_id AND b.key IS NOT NULL ORDER BY b.key LIMIT 1000) AS inboxes,
  cfg.config IS NOT NULL AS has_config, jsonb_typeof(cfg.config -> 'senderLists') AS lists_type,
  ARRAY(SELECT k.name FROM jsonb_object_keys(
    CASE WHEN jsonb_typeof(cfg.config -> 'senderLists') = 'object' THEN cfg.config -> 'senderLists' ELSE '{}'::jsonb END) k(name)) AS lists
FROM ",
    saved_config!(),
    "
WHERE ",
    mailbox_admin_ok!()
);

static STATEMENTS: [&Statement; 12] = [
    &GET_ROUTING,
    &LIST_ROUTES,
    &GET_ROUTE,
    &GET_ROUTING_AUDIT,
    &LIST_ROUTING_VERSIONS,
    &GET_ROUTING_VERSION,
    &GET_RULES,
    &GET_RULE,
    &LIST_RULE_VERSIONS,
    &LIST_RULE_RECIPES,
    &LIST_RULE_TEMPLATES,
    &GET_RULE_TYPINGS,
];

pub(crate) fn statements() -> Vec<&'static Statement> {
    STATEMENTS.to_vec()
}

pub(crate) async fn get_routing(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    config_format: bool,
) -> Read {
    let read = run_with_etag(
        db,
        settings,
        key_hash,
        &GET_ROUTING,
        &[&config_format],
        |key, row| {
            auth::require_receiving_admin(key)?;
            let version: i32 = present(row, "version")?;
            let routes: String = present(row, "routes")?;
            Ok((routing_config(version, &routes)?, Some(etag(version))))
        },
    )
    .await;
    with_read_limit(read, ROUTING_READ_SECONDS)
}

pub(crate) async fn list_routes(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &IdPageQuery,
) -> Read {
    let take = query.limit.saturating_add(1);
    let read = run(
        db,
        settings,
        key_hash,
        &LIST_ROUTES,
        &[&query.cursor, &take],
        |key, row| {
            auth::require_receiving_admin(key)?;
            let candidates: i32 = present(row, "candidate_count")?;
            routes_page(present(row, "items")?, candidates, query.limit)
        },
    )
    .await;
    with_read_limit(read, ROUTING_READ_SECONDS)
}

pub(crate) async fn get_route(db: &Database, settings: &Owned, key_hash: &str, id: &str) -> Read {
    run(db, settings, key_hash, &GET_ROUTE, &[&id], |key, row| {
        auth::require_receiving_admin(key)?;
        let Some(item) = column::<Option<Value>>(row, "item")? else {
            return Err(Failure::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("Route {id} was not found. List routes with GET /v1/routing/routes."),
            ));
        };
        stored::<RawRoute>(item)?
            .json()
            .ok_or_else(Failure::internal)
    })
    .await
}

pub(crate) async fn get_routing_audit(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &RoutingAuditQuery,
) -> Read {
    let take = query.limit.saturating_add(1);
    let cursor_version = query.cursor.as_ref().map(|(version, _)| *version);
    let cursor_resource = query.cursor.as_ref().map(|(_, resource)| resource.as_str());
    run(
        db,
        settings,
        key_hash,
        &GET_ROUTING_AUDIT,
        &[
            &query.resource,
            &query.actor,
            &query.since,
            &cursor_version,
            &cursor_resource,
            &take,
        ],
        |key, row| {
            auth::require_receiving_admin(key)?;
            audit_page(present(row, "items")?, query.limit)
        },
    )
    .await
}

pub(crate) async fn list_routing_versions(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &IntCursorPageQuery,
) -> Read {
    let take = query.limit.saturating_add(1);
    run(
        db,
        settings,
        key_hash,
        &LIST_ROUTING_VERSIONS,
        &[&query.cursor, &take],
        |key, row| {
            auth::require_receiving_admin(key)?;
            routing_versions_page(present(row, "items")?, query.limit)
        },
    )
    .await
}

pub(crate) async fn get_routing_version(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    version: i32,
    query: &RoutingVersionQuery,
) -> Read {
    // The page size is 1 to 100 (`match_route`): nothing was read or charged yet if it somehow isn't.
    let Ok(size) = i32::try_from(query.limit) else {
        return Read::Unowned;
    };
    run(
        db,
        settings,
        key_hash,
        &GET_ROUTING_VERSION,
        &[&version, &query.cursor, &size],
        |key, row| {
            auth::require_receiving_admin(key)?;
            let current: i32 = present(row, "current_version")?;
            let manifest = match column::<Option<bool>>(row, "found")? {
                Some(true) => Some(Manifest {
                    more: present(row, "more")?,
                    routes: present(row, "routes")?,
                    diff: present(row, "diff")?,
                }),
                _ => None,
            };
            routing_version(version, current, manifest.as_ref(), query.cursor, size)
        },
    )
    .await
}

pub(crate) async fn get_rules(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    version: Option<i32>,
) -> Read {
    run_with_etag(
        db,
        settings,
        key_hash,
        &GET_RULES,
        &[&version],
        |key, row| {
            auth::require_receiving_admin(key)?;
            let Some(version) = column::<Option<i32>>(row, "version")? else {
                return Err(Failure::new(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "Rule version not found.",
                ));
            };
            let config = if present::<bool>(row, "has_config")? {
                Some(StoredConfig {
                    rules: column(row, "rules")?,
                    attachments_type: column(row, "attachments_type")?,
                    attachments: present(row, "attachments")?,
                    sender_lists: column(row, "sender_lists")?,
                    evaluate_domains: column(row, "evaluate_domains")?,
                    evaluate_routes: column(row, "evaluate_routes")?,
                })
            } else {
                None
            };
            Ok((rules_state(version, config.as_ref())?, Some(etag(version))))
        },
    )
    .await
}

pub(crate) async fn get_rule(db: &Database, settings: &Owned, key_hash: &str, key: &str) -> Read {
    run(db, settings, key_hash, &GET_RULE, &[&key], |access, row| {
        auth::require_receiving_admin(access)?;
        // TypeScript reads `rituals` of whatever is stored: anything but a list there is its TypeError.
        let rituals_type: Option<String> = column(row, "rituals_type")?;
        if present::<bool>(row, "has_config")? && rituals_type.as_deref() != Some("array") {
            return Err(Failure::internal());
        }
        let Some(rule) = column::<Option<String>>(row, "rule")? else {
            return Err(Failure::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "Rule not found.",
            ));
        };
        rewritten(&rule)
    })
    .await
}

pub(crate) async fn list_rule_versions(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &IntCursorPageQuery,
) -> Read {
    let take = query.limit.saturating_add(1);
    // `Math.min(q.cursor ?? 2147483647, 2147483647)`: `match_route` passes a larger cursor through.
    let before = query.cursor.unwrap_or(i32::MAX);
    run(
        db,
        settings,
        key_hash,
        &LIST_RULE_VERSIONS,
        &[&before, &take],
        |key, row| {
            auth::require_receiving_admin(key)?;
            rule_versions_page(present(row, "items")?, query.limit)
        },
    )
    .await
}

pub(crate) async fn list_rule_recipes(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    run(db, settings, key_hash, &LIST_RULE_RECIPES, &[], |key, _| {
        auth::require_receiving_admin(key)?;
        Ok(include_str!("rule_recipes.json").trim_end().to_owned())
    })
    .await
}

pub(crate) async fn list_rule_templates(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    run(
        db,
        settings,
        key_hash,
        &LIST_RULE_TEMPLATES,
        &[],
        |key, row| {
            auth::require_receiving_admin(key)?;
            let endpoints: Vec<Endpoint> = stored(present(row, "endpoints")?)?;
            templates_json(&endpoints)
        },
    )
    .await
}

pub(crate) async fn get_rule_typings(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    run(
        db,
        settings,
        key_hash,
        &GET_RULE_TYPINGS,
        &[],
        |key, row| {
            auth::require_receiving_admin(key)?;
            let endpoints: Vec<Endpoint> = stored(present(row, "endpoints")?)?;
            let inboxes: Vec<String> = present(row, "inboxes")?;
            let mut lists: Vec<String> = present(row, "lists")?;
            // `Object.keys(saved.config.senderLists)`: of anything but an object there, TypeScript's TypeError or keys no
            // rule config has.
            let lists_type: Option<String> = column(row, "lists_type")?;
            if present::<bool>(row, "has_config")? && lists_type.as_deref() != Some("object") {
                return Err(Failure::internal());
            }
            sort_js_jsonb_keys(&mut lists);
            typings_json(&endpoints, &inboxes, &lists)
        },
    )
    .await
}

/// A payload column that is never NULL once the key passed `receivingAdmin` (the statement's gate is the same test).
fn present<'a, T: tokio_postgres::types::FromSql<'a>>(
    row: &'a Row,
    name: &str,
) -> Result<T, Failure> {
    column::<Option<T>>(row, name)?.ok_or_else(Failure::internal)
}

/// What a statement built, as the type that reads it.
fn stored<T: DeserializeOwned>(value: Value) -> Result<T, Failure> {
    serde_json::from_value(value).map_err(|_| Failure::internal())
}

fn written<T: Serialize + ?Sized>(value: &T) -> Result<String, Failure> {
    serde_json::to_string(value).map_err(|_| Failure::internal())
}

/// Stored JSON as JavaScript writes it back (`js_json`).
fn rewritten(text: &str) -> Result<String, Failure> {
    js_json(text).ok_or_else(Failure::internal)
}

/// `c.header('ETag', `"${version}"`)`.
fn etag(version: i32) -> String {
    format!("\"{version}\"")
}

fn page_size(limit: i64) -> usize {
    usize::try_from(limit).unwrap_or(0)
}

/// `{"data":[...],"nextCursor":...}` of rows written already; `next` is JSON too.
fn page_body(rows: &[String], next: &str) -> String {
    let mut out = String::with_capacity(
        rows.iter().map(|row| row.len() + 1).sum::<usize>() + next.len() + 24,
    );
    out.push_str(r#"{"data":["#);
    for (position, row) in rows.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(row);
    }
    out.push_str(r#"],"nextCursor":"#);
    out.push_str(next);
    out.push('}');
    out
}

/// `rows.slice(0, limit)` and the row a cursor is made of: the last of them, while one more was read.
fn cut<T>(mut rows: Vec<T>, limit: i64) -> (Vec<T>, bool) {
    let size = page_size(limit);
    let more = rows.len() > size;
    rows.truncate(size);
    (rows, more)
}

/// getRouting's answer: `{ version, routes }`, the routes as the statement aggregated them.
fn routing_config(version: i32, routes: &str) -> Result<String, Failure> {
    let routes = rewritten(routes)?;
    Ok(format!("{{\"version\":{version},\"routes\":{routes}}}"))
}

/// A row of `mail_routes` under `columns`' names. `to` is Postgres's text of the stored destinations.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRoute {
    id: String,
    key: Option<String>,
    r#match: String,
    to: String,
    subaddresses: bool,
    enabled: bool,
    note: String,
    created_at: String,
}

impl RawRoute {
    /// `api/src/mailbox/routing.ts MailRoute`, in `columns`' order.
    fn json(&self) -> Option<String> {
        let mut object = Object::open();
        object.member("id", &self.id)?;
        object.member("key", &self.key)?;
        object.member("match", &self.r#match)?;
        object.raw("to", &js_json(&self.to)?);
        object.member("subaddresses", &self.subaddresses)?;
        object.member("enabled", &self.enabled)?;
        object.member("note", &self.note)?;
        object.member("createdAt", &self.created_at)?;
        Some(object.close())
    }
}

/// `boundedRoutePage` after its statement: the first `limit` rows, cut again where the answer would pass
/// `PAGE_MAX_BYTES` (`fitPageByBytes` with 512 bytes of overhead), continued after the last one kept.
fn routes_page(items: Value, candidates: i32, limit: i64) -> Result<String, Failure> {
    let mut routes: Vec<RawRoute> = stored(items)?;
    routes.truncate(page_size(limit));
    let rows = routes
        .iter()
        .map(RawRoute::json)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(Failure::internal)?;
    let sizes: Vec<usize> = rows.iter().map(String::len).collect();
    let more = usize::try_from(candidates).unwrap_or(0) > routes.len();
    let (kept, more) = fit_page_by_bytes(&sizes, more, PAGE_MAX_BYTES, 512);
    let next = if more {
        kept.checked_sub(1)
            .and_then(|last| routes.get(last))
            .map(|route| route.r#match.as_str())
    } else {
        None
    };
    let rows = rows.get(..kept).ok_or_else(Failure::internal)?;
    Ok(page_body(rows, &written(&next)?))
}

/// `jsonb_build_object('type', actor_type, 'id', actor_id)` as it reaches TypeScript: jsonb lists `id` first.
fn actor_json(kind: &str, id: &str) -> Option<String> {
    let mut object = Object::open();
    object.member("id", id)?;
    object.member("type", kind)?;
    Some(object.close())
}

/// A row of `mail_routing_audit`. `before` and `after` are Postgres's text of the stored routes.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAudit {
    version: i32,
    resource_id: String,
    before: Option<String>,
    after: Option<String>,
    actor_type: String,
    actor_id: String,
    request_id: Option<String>,
    note: Option<String>,
    created_at: String,
}

impl RawAudit {
    /// `api/src/mailbox/routing.ts RoutingAuditEntry`, in the handler's column order.
    fn json(&self) -> Option<String> {
        let mut object = Object::open();
        object.member("version", &self.version)?;
        object.member("resourceId", &self.resource_id)?;
        object.raw("before", &stored_or_null(self.before.as_deref())?);
        object.raw("after", &stored_or_null(self.after.as_deref())?);
        object.raw("actor", &actor_json(&self.actor_type, &self.actor_id)?);
        object.member("requestId", &self.request_id)?;
        object.member("note", &self.note)?;
        object.member("createdAt", &self.created_at)?;
        Some(object.close())
    }
}

fn stored_or_null(text: Option<&str>) -> Option<String> {
    match text {
        Some(text) => js_json(text),
        None => Some(String::from("null")),
    }
}

/// getRoutingAudit's page: its cursor is the last entry's `version:resourceId`.
fn audit_page(items: Value, limit: i64) -> Result<String, Failure> {
    let (entries, more) = cut(stored::<Vec<RawAudit>>(items)?, limit);
    let next = match entries.last() {
        Some(last) if more => Some(format!("{}:{}", last.version, last.resource_id)),
        _ => None,
    };
    let rows = entries
        .iter()
        .map(RawAudit::json)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(Failure::internal)?;
    Ok(page_body(&rows, &written(&next)?))
}

/// A row of `mail_routing_versions`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRoutingVersion {
    version: i32,
    created_at: String,
    actor_type: String,
    actor_id: String,
    changes: i32,
    note: Option<String>,
}

impl RawRoutingVersion {
    /// `api/src/mailbox/routing.ts RoutingVersion`, in the handler's column order.
    fn json(&self) -> Option<String> {
        let mut object = Object::open();
        object.member("version", &self.version)?;
        object.member("createdAt", &self.created_at)?;
        object.raw("actor", &actor_json(&self.actor_type, &self.actor_id)?);
        object.member("changes", &self.changes)?;
        object.member("note", &self.note)?;
        Some(object.close())
    }
}

/// listRoutingVersions' page: its cursor is the last version, as a string.
fn routing_versions_page(items: Value, limit: i64) -> Result<String, Failure> {
    let (versions, more) = cut(stored::<Vec<RawRoutingVersion>>(items)?, limit);
    let next = match versions.last() {
        Some(last) if more => Some(last.version.to_string()),
        _ => None,
    };
    let rows = versions
        .iter()
        .map(RawRoutingVersion::json)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(Failure::internal)?;
    Ok(page_body(&rows, &written(&next)?))
}

/// `versionPage`'s manifest row: whether more follows, and its routes and diff as Postgres wrote them.
struct Manifest {
    more: bool,
    routes: String,
    diff: String,
}

/// getRoutingVersion's answer, in TypeScript's order: a version routing has not reached is not found, version 0 is
/// empty, and one whose manifest is gone (older than a year, or pruned) has expired.
fn routing_version(
    version: i32,
    current: i32,
    manifest: Option<&Manifest>,
    offset: i32,
    size: i32,
) -> Result<String, Failure> {
    if version > current {
        return Err(Failure::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!(
                "Version {version} does not exist yet. List versions with GET /v1/routing/versions."
            ),
        ));
    }
    if version == 0 {
        return Ok(String::from(
            r#"{"version":0,"routes":[],"diff":[],"nextCursor":null}"#,
        ));
    }
    let Some(manifest) = manifest else {
        return Err(Failure::known(
            StatusCode::GONE,
            "VERSION_EXPIRED",
            "This version is no longer retained (one year or 256 versions).",
        ));
    };
    // `String(offset + size)`.
    let next = manifest
        .more
        .then(|| (i64::from(offset) + i64::from(size)).to_string());
    let routes = rewritten(&manifest.routes)?;
    let diff = rewritten(&manifest.diff)?;
    Ok(format!(
        "{{\"version\":{version},\"routes\":{routes},\"diff\":{diff},\"nextCursor\":{}}}",
        written(&next)?
    ))
}

/// A stored rule config's parts, each as Postgres's text of it, or None where the config has no such member.
struct StoredConfig {
    rules: Option<String>,
    attachments_type: Option<String>,
    attachments: String,
    sender_lists: Option<String>,
    evaluate_domains: Option<String>,
    evaluate_routes: Option<String>,
}

/// `RitualConfig.parse({})` under the public names: what a workspace that never saved rules has.
const NO_RULES: &str =
    r#"{"rules":[],"attachments":[],"senderLists":{},"evaluateDomains":[],"evaluateRoutes":[]}"#;

/// getRules' answer: `stateOf`, the version and `asRules` of the config. TypeScript answers with whatever is stored:
/// a member the config lacks is left out, and attachments that are no list are its TypeError.
fn rules_state(version: i32, config: Option<&StoredConfig>) -> Result<String, Failure> {
    let config = match config {
        None => String::from(NO_RULES),
        Some(config) => {
            if config.attachments_type.as_deref() != Some("array") {
                return Err(Failure::internal());
            }
            let mut object = Object::open();
            if let Some(rules) = &config.rules {
                object.raw("rules", &rewritten(rules)?);
            }
            object.raw("attachments", &rewritten(&config.attachments)?);
            if let Some(lists) = &config.sender_lists {
                object.raw("senderLists", &rewritten(lists)?);
            }
            if let Some(domains) = &config.evaluate_domains {
                object.raw("evaluateDomains", &rewritten(domains)?);
            }
            if let Some(routes) = &config.evaluate_routes {
                object.raw("evaluateRoutes", &rewritten(routes)?);
            }
            object.close()
        }
    };
    Ok(format!("{{\"version\":{version},\"config\":{config}}}"))
}

/// A row of `mail_ritual_versions` as listRuleVersions answers with it.
#[derive(Deserialize, Serialize)]
struct RuleVersion {
    version: i32,
    actor: String,
}

/// listRuleVersions' page: its cursor is the last version, as a number.
fn rule_versions_page(items: Value, limit: i64) -> Result<String, Failure> {
    let (versions, more) = cut(stored::<Vec<RuleVersion>>(items)?, limit);
    let next = match versions.last() {
        Some(last) if more => Some(last.version),
        _ => None,
    };
    let rows = versions
        .iter()
        .map(written)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(page_body(&rows, &written(&next)?))
}

/// A named endpoint of the workspace (`api/src/ritual-schema.ts RitualWorkspace`).
#[derive(Deserialize, Serialize)]
struct Endpoint {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    status: String,
}

/// `api/src/ritual-schema.ts ident`: `/^[A-Za-z_$][\w$]*$/`.
fn is_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || matches!(first, b'_' | b'$'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
}

/// `api/src/ritual-schema.ts endpointCall`.
fn endpoint_call(name: &str) -> Result<String, Failure> {
    Ok(if is_ident(name) {
        format!("endpoints.{name}")
    } else {
        format!("endpoints[{}]", written(name)?)
    })
}

/// One of `api/src/ritual-schema.ts ritualTemplates`. `source` is what `wrap` makes of the template's body; for a
/// template that needs an endpoint it is the text before the endpoint's call, and `rest` the text after it.
struct Template {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    /// The endpoint type it needs and the name it calls while the workspace has none ready.
    needs: Option<(&'static str, &'static str)>,
    source: &'static str,
    rest: &'static str,
}

impl Template {
    /// One item of listRuleTemplates' `data`, in the handler's member order.
    fn json(&self, endpoint: Option<&str>, source: &str) -> Option<String> {
        let mut object = Object::open();
        object.member("id", self.id)?;
        object.member("name", self.name)?;
        object.member("description", self.description)?;
        object.member("needs", &self.needs.map(|(kind, _)| kind))?;
        object.member("endpoint", &endpoint)?;
        object.member("source", source)?;
        Some(object.close())
    }
}

/// `api/src/ritual-schema.ts ritualTemplates` with `productName` "Nightmail" (`api/src/brand.ts`) and
/// `NOT_EVALUATED_FORWARDS` "own-mx" (`api/src/mailbox/dmarc-policy.ts`: the earlier DMARC preset).
static TEMPLATES: [Template; 9] = [
    Template {
        id: "slack-summary",
        name: "Post to Slack",
        description: "Post the sender and subject of authenticated mail to a Slack channel.",
        needs: Some(("slack", "support")),
        source: "export default function route(email, ctx) {\n  if (!email.auth.fromVerified) return\n  ",
        rest: "({ text: `New mail from ${email.from.address}: ${email.subject}` })\n}\n",
    },
    Template {
        id: "discord-alert",
        name: "Alert on Discord",
        description: "Post urgent-looking subjects to a Discord channel.",
        needs: Some(("discord", "alerts")),
        source: "export default function route(email, ctx) {\n  if (/urgent|outage|down/i.test(email.subject)) {\n    ",
        rest: "({ content: `${email.from.address}: ${email.subject}` })\n  }\n}\n",
    },
    Template {
        id: "json-webhook",
        name: "Send JSON to a webhook",
        description: "Reshape the message into the record your service expects.",
        needs: Some(("webhook", "crm")),
        source: "export default function route(email, ctx) {\n  ",
        rest: "({\n    sender: email.from.address,\n    verified: email.auth.fromVerified,\n    subject: email.subject,\n    preview: text.snippet(email.visibleText, 280),\n    recipient: ctx.recipient,\n  })\n}\n",
    },
    Template {
        id: "forward-team",
        name: "Forward to a team address",
        description: "Forward authenticated, non-bulk mail to a confirmed address.",
        needs: Some(("forward", "team")),
        source: "export default function route(email, ctx) {\n  if (email.auth.fromVerified && !email.flags.bulk) ",
        rest: "()\n}\n",
    },
    Template {
        id: "junk-newsletters",
        name: "Junk newsletters",
        description: "Store bulk mail with List-Unsubscribe as junk.",
        needs: None,
        source: "export default function route(email, ctx) {\n  if (email.headers.has(\"list-unsubscribe\") || email.flags.bulk) junk(\"newsletter\")\n}\n",
        rest: "",
    },
    Template {
        id: "refund-decision",
        name: "Label refund requests",
        description: "Ask Nightmail’s AI whether the sender wants a refund, then label it. Needs AI decisions turned on for the domain.",
        needs: None,
        source: "export default function route(email, ctx) {\n  const result = decisions(email, { refund: \"Is the sender asking for a refund?\" })\n  if (result.refund >= 0.7) label(\"refund\")\n}\n",
        rest: "",
    },
    Template {
        id: "block-domain",
        name: "Block a domain",
        description: "Reject everything from one sending domain.",
        needs: None,
        source: "export default function route(email, ctx) {\n  if (email.from.domain === \"spam.example\") block(\"blocked domain\")\n}\n",
        rest: "",
    },
    Template {
        id: "vip-allow-list",
        name: "Always accept VIP senders",
        description: "Clear junk for authenticated senders on the vip list and label them.",
        needs: None,
        source: "export default function route(email, ctx) {\n  if (lists.has(\"vip\", email.from.address)) {\n    allow()\n    label(\"vip\")\n  }\n}\n",
        rest: "",
    },
    Template {
        id: "junk-failed-dmarc",
        name: "Junk failed DMARC",
        description: "Store mail whose From domain failed DMARC as junk.",
        needs: None,
        source: "export default function route(email, ctx) {\n  if (email.auth.dmarc === \"fail\") junk(\"DMARC failed\")\n}\n",
        rest: "",
    },
];

/// listRuleTemplates' answer: each template with the first ready endpoint of the type it needs, if it needs one.
fn templates_json(endpoints: &[Endpoint]) -> Result<String, Failure> {
    let mut rows = Vec::with_capacity(TEMPLATES.len());
    for template in &TEMPLATES {
        let endpoint = template.needs.and_then(|(kind, _)| {
            endpoints
                .iter()
                .find(|endpoint| endpoint.kind == kind && endpoint.status == "ready")
                .map(|endpoint| endpoint.name.as_str())
        });
        let mut source = String::from(template.source);
        if let Some((_, placeholder)) = template.needs {
            source.push_str(&endpoint_call(endpoint.unwrap_or(placeholder))?);
            source.push_str(template.rest);
        }
        rows.push(
            template
                .json(endpoint, &source)
                .ok_or_else(Failure::internal)?,
        );
    }
    Ok(format!("{{\"data\":[{}]}}", rows.join(",")))
}

/// What an endpoint type takes (`api/src/ritual-schema.ts endpointPayloads`, and the parameter and argument
/// `ritualTypings` and `ritualCompletions` write for it).
struct Payload {
    /// The declared parameter.
    param: &'static str,
    /// The arguments of its signature.
    signature: &'static str,
    /// The argument a completion applies.
    apply: &'static str,
    doc: &'static str,
}

fn payload(kind: &str) -> Option<Payload> {
    Some(match kind {
        "slack" => Payload {
            param: "message: { text: string }",
            signature: "({ text })",
            apply: "{ text: `` }",
            doc: "Posts plain text to a Slack incoming webhook. Mentions and link previews are off.",
        },
        "discord" => Payload {
            param: "message: { content: string }",
            signature: "({ content })",
            apply: "{ content: `` }",
            doc: "Posts plain text to a Discord webhook. Mentions are off.",
        },
        "webhook" => Payload {
            param: "payload?: Record<string, unknown>",
            signature: "(payload?)",
            apply: "",
            doc: "Posts a signed JSON request: your payload as its body, or the message.received event without one.",
        },
        "forward" => Payload {
            param: "",
            signature: "()",
            apply: "",
            doc: "Forwards the message (text, HTML and attachments) from the receiving address. The recipient must have confirmed.",
        },
        _ => return None,
    })
}

/// The parts of `ritualTypings` and `ritualCompletions` no workspace changes (`rule_typings_base.json`).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TypingsText {
    prefix: String,
    after_endpoints: String,
    after_inboxes: String,
    suffix: String,
}

struct TypingsBase {
    text: TypingsText,
    /// The members of `baseCompletions` as the file has them (JavaScript's own text of them, in its member order).
    completions: &'static str,
}

static TYPINGS_BASE: LazyLock<Option<TypingsBase>> = LazyLock::new(|| {
    const FILE: &str = include_str!("rule_typings_base.json");
    // `baseCompletions` is the file's last member. Its marker cannot be inside a string: a quote there is escaped.
    const MARKER: &str = "\"baseCompletions\":[";
    let text: TypingsText = serde_json::from_str(FILE).ok()?;
    let at = FILE.rfind(MARKER)?;
    let completions = FILE
        .get(at + MARKER.len()..)?
        .trim_end()
        .strip_suffix("]}")?;
    Some(TypingsBase { text, completions })
});

/// `api/src/ritual-schema.ts union`.
fn union(values: &[String]) -> Result<String, Failure> {
    if values.is_empty() {
        return Ok(String::from("never"));
    }
    let quoted = values
        .iter()
        .map(|value| written(value.as_str()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(quoted.join(" | "))
}

/// A completion `ritualCompletions` adds for the workspace.
fn completion(
    label: &str,
    detail: &str,
    info: &str,
    apply: Option<&str>,
) -> Result<String, Failure> {
    let body = || {
        let mut object = Object::open();
        object.member("label", label)?;
        object.member("type", "function")?;
        object.member("detail", detail)?;
        object.member("info", info)?;
        if let Some(apply) = apply {
            object.member("apply", apply)?;
        }
        Some(object.close())
    };
    body().ok_or_else(Failure::internal)
}

/// getRuleTypings' answer: `{ typescript: ritualTypings(symbols), completions: ritualCompletions(symbols), ...symbols }`.
/// An endpoint of a type `endpointPayloads` has not is TypeScript's TypeError.
fn typings_json(
    endpoints: &[Endpoint],
    inboxes: &[String],
    lists: &[String],
) -> Result<String, Failure> {
    let base = TYPINGS_BASE.as_ref().ok_or_else(Failure::internal)?;
    let mut typescript = String::with_capacity(8192 + endpoints.len() * 192);
    typescript.push_str(&base.text.prefix);
    let mut completions = String::with_capacity(base.completions.len() + 2 + endpoints.len() * 256);
    completions.push('[');
    completions.push_str(base.completions);
    for endpoint in endpoints {
        let payload = payload(&endpoint.kind).ok_or_else(Failure::internal)?;
        let (kind, status, name) = (&endpoint.kind, &endpoint.status, &endpoint.name);
        let property = if is_ident(name) {
            name.clone()
        } else {
            written(name.as_str())?
        };
        typescript.push_str(&format!(
            "  /** {kind} · {status}. {} */\n  {property}({}): void;\n",
            payload.doc, payload.param
        ));
        let call = endpoint_call(name)?;
        completions.push(',');
        completions.push_str(&completion(
            &call,
            &format!("{kind} · {status}"),
            &format!("endpoints.{name}{} — {}", payload.signature, payload.doc),
            Some(&format!("{call}({})", payload.apply)),
        )?);
    }
    typescript.push_str(&base.text.after_endpoints);
    typescript.push_str(&union(inboxes)?);
    typescript.push_str(&base.text.after_inboxes);
    typescript.push_str(&union(lists)?);
    typescript.push_str(&base.text.suffix);
    for key in inboxes {
        completions.push(',');
        completions.push_str(&completion(
            &format!("inbox.deliver({})", written(key.as_str())?),
            "inbox",
            &format!("Deliver to the inbox {key}."),
            None,
        )?);
    }
    for name in lists {
        completions.push(',');
        completions.push_str(&completion(
            &format!("lists.has({}, email.from.address)", written(name.as_str())?),
            "sender list",
            &format!("True when {name} contains the sender."),
            None,
        )?);
    }
    completions.push(']');
    let body = || {
        let mut object = Object::open();
        object.member("typescript", &typescript)?;
        object.raw("completions", &completions);
        object.member("endpoints", endpoints)?;
        object.member("inboxes", inboxes)?;
        object.member("lists", lists)?;
        Some(object.close())
    };
    body().ok_or_else(Failure::internal)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn refused(result: Result<String, Failure>, status: StatusCode, code: &str, message: &str) {
        let failure = result.unwrap_err();
        assert_eq!(failure.status, status);
        assert_eq!(failure.code, code);
        assert_eq!(failure.message, message);
        assert!(!failure.retryable);
    }

    fn internal(result: Result<String, Failure>) {
        let failure = result.unwrap_err();
        assert_eq!(failure.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(failure.code, "INTERNAL_ERROR");
    }

    /// Rows as LIST_ROUTES builds them: `to` is Postgres's text of the stored destinations.
    const ROUTES: &str = r#"[{"id":"rte_1","key":"support","match":"support@acme.com","to":"[\"mbx_a\", \"mwh_b\", \"con_c\"]","subaddresses":true,"enabled":true,"note":"Desk “A” \\ \"quoted\"\n","createdAt":"2026-11-01 10:00:00.123456+00"},{"id":"rte_2","key":null,"match":"*@acme.com","to":"\"drop\"","subaddresses":false,"enabled":true,"note":"","createdAt":"2026-11-02 10:00:00+00"},{"id":"rte_3","key":"keep","match":"archive@acme.com","to":"[]","subaddresses":true,"enabled":false,"note":"kept","createdAt":"2026-11-03 10:00:00.5+00"}]"#;

    #[test]
    fn routes_are_written_in_column_order_with_postgres_time() {
        assert_eq!(
            routes_page(value(ROUTES), 3, 2).unwrap(),
            r#"{"data":[{"id":"rte_1","key":"support","match":"support@acme.com","to":["mbx_a","mwh_b","con_c"],"subaddresses":true,"enabled":true,"note":"Desk “A” \\ \"quoted\"\n","createdAt":"2026-11-01 10:00:00.123456+00"},{"id":"rte_2","key":null,"match":"*@acme.com","to":"drop","subaddresses":false,"enabled":true,"note":"","createdAt":"2026-11-02 10:00:00+00"}],"nextCursor":"*@acme.com"}"#
        );
        assert_eq!(
            routes_page(value(ROUTES), 3, 100).unwrap(),
            r#"{"data":[{"id":"rte_1","key":"support","match":"support@acme.com","to":["mbx_a","mwh_b","con_c"],"subaddresses":true,"enabled":true,"note":"Desk “A” \\ \"quoted\"\n","createdAt":"2026-11-01 10:00:00.123456+00"},{"id":"rte_2","key":null,"match":"*@acme.com","to":"drop","subaddresses":false,"enabled":true,"note":"","createdAt":"2026-11-02 10:00:00+00"},{"id":"rte_3","key":"keep","match":"archive@acme.com","to":[],"subaddresses":true,"enabled":false,"note":"kept","createdAt":"2026-11-03 10:00:00.5+00"}],"nextCursor":null}"#
        );
        assert_eq!(
            routes_page(value("[]"), 0, 100).unwrap(),
            r#"{"data":[],"nextCursor":null}"#
        );
        internal(routes_page(value(r#"[{"id":"rte_1"}]"#), 1, 100));
        // Destinations that are not JSON never leave as they are.
        internal(routes_page(
            value(
                r#"[{"id":"rte_1","key":null,"match":"a@acme.com","to":"[","subaddresses":true,"enabled":true,"note":"","createdAt":"2026-11-01 10:00:00+00"}]"#,
            ),
            1,
            100,
        ));
    }

    #[test]
    fn a_route_page_is_cut_where_it_passes_its_bytes() {
        let route = |id: &str, note: &str| {
            serde_json::json!({
                "id": id, "key": null, "match": format!("{id}@acme.com"), "to": "[]", "subaddresses": true,
                "enabled": true, "note": note, "createdAt": "2026-11-01 10:00:00+00"
            })
        };
        let long = "x".repeat(300 * 1024);
        let items = Value::Array(vec![route("a", &long), route("b", &long), route("c", "")]);
        // The first always stays; the second would pass 512 KiB with fitPageByBytes' 512 bytes of overhead.
        let body = routes_page(items, 3, 100).unwrap();
        assert!(
            body.starts_with(r#"{"data":[{"id":"a","#),
            "{}",
            &body[..40]
        );
        assert!(
            body.ends_with(r#""createdAt":"2026-11-01 10:00:00+00"}],"nextCursor":"a@acme.com"}"#)
        );
        assert_eq!(body.matches(r#""id":"#).count(), 1);
        assert!(body.len() < PAGE_MAX_BYTES);
        // One row over the limit is one more candidate than the page: the cursor is the last row kept.
        let items = Value::Array(vec![route("a", ""), route("b", "")]);
        let body = routes_page(items, 2, 1).unwrap();
        assert!(body.ends_with(r#"],"nextCursor":"a@acme.com"}"#));
        assert_eq!(body.matches(r#""id":"#).count(), 1);
    }

    #[test]
    fn the_routing_config_is_postgres_jsonb_as_javascript_writes_it() {
        // jsonb lists the shortest names first; TypeScript answers with that order, and so does this.
        assert_eq!(
            routing_config(7, r#"[{"id": "rte_1", "to": ["mbx_a"], "key": null, "note": "", "match": "a@acme.com", "enabled": true, "createdAt": "2026-11-01 10:00:00+00", "subaddresses": true}]"#).unwrap(),
            r#"{"version":7,"routes":[{"id":"rte_1","to":["mbx_a"],"key":null,"note":"","match":"a@acme.com","enabled":true,"createdAt":"2026-11-01 10:00:00+00","subaddresses":true}]}"#
        );
        assert_eq!(
            routing_config(0, "[]").unwrap(),
            r#"{"version":0,"routes":[]}"#
        );
        assert_eq!(etag(7), "\"7\"");
        internal(routing_config(1, "[{"));
    }

    /// Rows as GET_ROUTING_AUDIT builds them: `before` and `after` are Postgres's text of the stored routes.
    const AUDIT: &str = r#"[{"version":3,"resourceId":"rte_3","before":null,"after":"{\"id\": \"rte_3\", \"to\": [\"mbx_a\"], \"key\": null, \"note\": \"was\", \"match\": \"archive@acme.com\", \"enabled\": true, \"createdAt\": \"2026-10-01T00:00:00.000Z\", \"subaddresses\": true}","actorType":"dashboard","actorId":"usr_1","requestId":null,"note":"note “n”","createdAt":"2026-11-28 00:00:00+00"},{"version":3,"resourceId":"rte_9","before":"{\"1\": \"index\", \"id\": \"rte_9\", \"to\": \"drop\", \"nested\": {\"a\": [1e21, 0.10], \"b\": 1.50}}","after":"null","actorType":"apiKey","actorId":"key_1","requestId":"req_1","note":null,"createdAt":"2026-11-28 00:00:01.25+00"},{"version":2,"resourceId":"rte_2","before":null,"after":null,"actorType":"mcp","actorId":"mcp_1","requestId":"req_2","note":null,"createdAt":"2026-11-18 00:00:00+00"}]"#;

    #[test]
    fn audit_entries_keep_stored_routes_and_list_the_actor_as_jsonb_does() {
        assert_eq!(
            audit_page(value(AUDIT), 2).unwrap(),
            r#"{"data":[{"version":3,"resourceId":"rte_3","before":null,"after":{"id":"rte_3","to":["mbx_a"],"key":null,"note":"was","match":"archive@acme.com","enabled":true,"createdAt":"2026-10-01T00:00:00.000Z","subaddresses":true},"actor":{"id":"usr_1","type":"dashboard"},"requestId":null,"note":"note “n”","createdAt":"2026-11-28 00:00:00+00"},{"version":3,"resourceId":"rte_9","before":{"1":"index","id":"rte_9","to":"drop","nested":{"a":[1e+21,0.1],"b":1.5}},"after":null,"actor":{"id":"key_1","type":"apiKey"},"requestId":"req_1","note":null,"createdAt":"2026-11-28 00:00:01.25+00"}],"nextCursor":"3:rte_9"}"#
        );
        assert_eq!(
            audit_page(value(AUDIT), 3).unwrap(),
            r#"{"data":[{"version":3,"resourceId":"rte_3","before":null,"after":{"id":"rte_3","to":["mbx_a"],"key":null,"note":"was","match":"archive@acme.com","enabled":true,"createdAt":"2026-10-01T00:00:00.000Z","subaddresses":true},"actor":{"id":"usr_1","type":"dashboard"},"requestId":null,"note":"note “n”","createdAt":"2026-11-28 00:00:00+00"},{"version":3,"resourceId":"rte_9","before":{"1":"index","id":"rte_9","to":"drop","nested":{"a":[1e+21,0.1],"b":1.5}},"after":null,"actor":{"id":"key_1","type":"apiKey"},"requestId":"req_1","note":null,"createdAt":"2026-11-28 00:00:01.25+00"},{"version":2,"resourceId":"rte_2","before":null,"after":null,"actor":{"id":"mcp_1","type":"mcp"},"requestId":"req_2","note":null,"createdAt":"2026-11-18 00:00:00+00"}],"nextCursor":null}"#
        );
        assert_eq!(
            audit_page(value("[]"), 50).unwrap(),
            r#"{"data":[],"nextCursor":null}"#
        );
    }

    /// Rows as LIST_ROUTING_VERSIONS builds them.
    const VERSIONS: &str = r#"[{"version":7,"createdAt":"2026-12-17 21:49:00.123456+00","actorType":"apiKey","actorId":"key_2","changes":0,"note":"Rule configuration"},{"version":6,"createdAt":"2026-12-16 21:49:00+00","actorType":"dashboard","actorId":"usr_1","changes":3,"note":null},{"version":5,"createdAt":"2026-12-13 21:49:00+00","actorType":"mcp","actorId":"mcp_1","changes":1,"note":"removed"}]"#;

    #[test]
    fn routing_versions_page_by_a_version_written_as_a_string() {
        assert_eq!(
            routing_versions_page(value(VERSIONS), 2).unwrap(),
            r#"{"data":[{"version":7,"createdAt":"2026-12-17 21:49:00.123456+00","actor":{"id":"key_2","type":"apiKey"},"changes":0,"note":"Rule configuration"},{"version":6,"createdAt":"2026-12-16 21:49:00+00","actor":{"id":"usr_1","type":"dashboard"},"changes":3,"note":null}],"nextCursor":"6"}"#
        );
        assert_eq!(
            routing_versions_page(value(VERSIONS), 3).unwrap(),
            r#"{"data":[{"version":7,"createdAt":"2026-12-17 21:49:00.123456+00","actor":{"id":"key_2","type":"apiKey"},"changes":0,"note":"Rule configuration"},{"version":6,"createdAt":"2026-12-16 21:49:00+00","actor":{"id":"usr_1","type":"dashboard"},"changes":3,"note":null},{"version":5,"createdAt":"2026-12-13 21:49:00+00","actor":{"id":"mcp_1","type":"mcp"},"changes":1,"note":"removed"}],"nextCursor":null}"#
        );
    }

    #[test]
    fn a_routing_version_is_refused_empty_expired_or_one_page() {
        let manifest = |more| Manifest {
            more,
            routes: String::from(
                r#"[{"id": "rte_1", "to": ["mbx_a"], "key": null, "note": "was", "match": "support@acme.com", "enabled": true, "createdAt": "2026-10-01T00:00:00.000Z", "subaddresses": true}, null]"#,
            ),
            diff: String::from(r#"[{"after": null, "before": {"id": "rte_9", "to": "drop"}}]"#),
        };
        refused(
            routing_version(8, 7, None, 0, 50),
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Version 8 does not exist yet. List versions with GET /v1/routing/versions.",
        );
        // Not yet reached comes before version 0, and version 0 before a missing manifest.
        refused(
            routing_version(1, 0, None, 0, 50),
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Version 1 does not exist yet. List versions with GET /v1/routing/versions.",
        );
        assert_eq!(
            routing_version(0, 7, None, 0, 50).unwrap(),
            r#"{"version":0,"routes":[],"diff":[],"nextCursor":null}"#
        );
        refused(
            routing_version(1, 7, None, 0, 50),
            StatusCode::GONE,
            "VERSION_EXPIRED",
            "This version is no longer retained (one year or 256 versions).",
        );
        assert_eq!(
            routing_version(3, 7, Some(&manifest(true)), 50, 2).unwrap(),
            r#"{"version":3,"routes":[{"id":"rte_1","to":["mbx_a"],"key":null,"note":"was","match":"support@acme.com","enabled":true,"createdAt":"2026-10-01T00:00:00.000Z","subaddresses":true},null],"diff":[{"after":null,"before":{"id":"rte_9","to":"drop"}}],"nextCursor":"52"}"#
        );
        assert_eq!(
            routing_version(3, 7, Some(&manifest(false)), 50, 2).unwrap(),
            r#"{"version":3,"routes":[{"id":"rte_1","to":["mbx_a"],"key":null,"note":"was","match":"support@acme.com","enabled":true,"createdAt":"2026-10-01T00:00:00.000Z","subaddresses":true},null],"diff":[{"after":null,"before":{"id":"rte_9","to":"drop"}}],"nextCursor":null}"#
        );
    }

    fn config() -> StoredConfig {
        StoredConfig {
            rules: Some(String::from(
                r#"[{"key": "post", "recipe": {"id": "slack", "params": {"list": ["a", "b"], "channel": "my-slack"}}, "source": "export default function route(email, ctx) {\n  junk(\"x\")\n}\n"}, {"key": "second", "source": "", "enabled": false}]"#,
            )),
            attachments_type: Some(String::from("array")),
            attachments: String::from(
                r#"[{"rule": "post", "target": "mbx_a", "continue": false}, {"rule": "second", "target": "support@acme.com", "continue": true}]"#,
            ),
            sender_lists: Some(String::from(
                r#"{"2": [], "7": ["z@z.com"], "10": [], "vip": ["a@x.com", "@y.com"], "blocked-senders": []}"#,
            )),
            evaluate_domains: Some(String::from(r#"["acme.com"]"#)),
            evaluate_routes: Some(String::from(r#"["rte_1"]"#)),
        }
    }

    #[test]
    fn rules_are_the_stored_config_under_the_public_names() {
        assert_eq!(
            rules_state(7, Some(&config())).unwrap(),
            r#"{"version":7,"config":{"rules":[{"key":"post","recipe":{"id":"slack","params":{"list":["a","b"],"channel":"my-slack"}},"source":"export default function route(email, ctx) {\n  junk(\"x\")\n}\n"},{"key":"second","source":"","enabled":false}],"attachments":[{"rule":"post","target":"mbx_a","continue":false},{"rule":"second","target":"support@acme.com","continue":true}],"senderLists":{"2":[],"7":["z@z.com"],"10":[],"vip":["a@x.com","@y.com"],"blocked-senders":[]},"evaluateDomains":["acme.com"],"evaluateRoutes":["rte_1"]}}"#
        );
        // A workspace that never saved rules has RitualConfig's defaults.
        assert_eq!(
            rules_state(0, None).unwrap(),
            r#"{"version":0,"config":{"rules":[],"attachments":[],"senderLists":{},"evaluateDomains":[],"evaluateRoutes":[]}}"#
        );
        // A member the stored config lacks is left out, as JSON.stringify leaves out undefined.
        let partial = StoredConfig {
            rules: None,
            attachments: String::from("[]"),
            evaluate_domains: None,
            evaluate_routes: None,
            ..config()
        };
        assert_eq!(
            rules_state(2, Some(&partial)).unwrap(),
            r#"{"version":2,"config":{"attachments":[],"senderLists":{"2":[],"7":["z@z.com"],"10":[],"vip":["a@x.com","@y.com"],"blocked-senders":[]}}}"#
        );
        // Attachments that are no list are TypeScript's TypeError.
        for kind in [None, Some("object"), Some("null")] {
            let odd = StoredConfig {
                attachments_type: kind.map(String::from),
                attachments: String::from("[]"),
                ..config()
            };
            internal(rules_state(7, Some(&odd)));
        }
    }

    #[test]
    fn rule_versions_page_by_a_version_written_as_a_number() {
        let items = r#"[{"version":7,"actor":"usr_9"},{"version":6,"actor":"key_2"},{"version":5,"actor":"key_2"}]"#;
        assert_eq!(
            rule_versions_page(value(items), 2).unwrap(),
            r#"{"data":[{"version":7,"actor":"usr_9"},{"version":6,"actor":"key_2"}],"nextCursor":6}"#
        );
        assert_eq!(
            rule_versions_page(value(items), 25).unwrap(),
            r#"{"data":[{"version":7,"actor":"usr_9"},{"version":6,"actor":"key_2"},{"version":5,"actor":"key_2"}],"nextCursor":null}"#
        );
    }

    #[test]
    fn an_endpoint_is_called_by_property_or_by_index() {
        for (name, call) in [
            ("a", "endpoints.a"),
            ("$x_1", "endpoints.$x_1"),
            ("_", "endpoints._"),
            ("my-slack", r#"endpoints["my-slack"]"#),
            ("9x", r#"endpoints["9x"]"#),
            ("é", r#"endpoints["é"]"#),
            ("", r#"endpoints[""]"#),
        ] {
            assert_eq!(endpoint_call(name).unwrap(), call, "{name}");
        }
    }

    fn endpoints() -> Vec<Endpoint> {
        stored(value(r#"[{"name":"alerts","type":"discord","status":"pending"},{"name":"crm-hook","type":"webhook","status":"ready"},{"name":"fwd","type":"forward","status":"declined"},{"name":"my-slack","type":"slack","status":"ready"},{"name":"ops","type":"discord","status":"ready"},{"name":"team2","type":"forward","status":"ready"},{"name":"zslack","type":"slack","status":"ready"}]"#)).unwrap()
    }

    #[test]
    fn templates_are_typescripts_for_a_workspace_without_endpoints() {
        assert_eq!(
            templates_json(&[]).unwrap(),
            r#"{"data":[{"id":"slack-summary","name":"Post to Slack","description":"Post the sender and subject of authenticated mail to a Slack channel.","needs":"slack","endpoint":null,"source":"export default function route(email, ctx) {\n  if (!email.auth.fromVerified) return\n  endpoints.support({ text: `New mail from ${email.from.address}: ${email.subject}` })\n}\n"},{"id":"discord-alert","name":"Alert on Discord","description":"Post urgent-looking subjects to a Discord channel.","needs":"discord","endpoint":null,"source":"export default function route(email, ctx) {\n  if (/urgent|outage|down/i.test(email.subject)) {\n    endpoints.alerts({ content: `${email.from.address}: ${email.subject}` })\n  }\n}\n"},{"id":"json-webhook","name":"Send JSON to a webhook","description":"Reshape the message into the record your service expects.","needs":"webhook","endpoint":null,"source":"export default function route(email, ctx) {\n  endpoints.crm({\n    sender: email.from.address,\n    verified: email.auth.fromVerified,\n    subject: email.subject,\n    preview: text.snippet(email.visibleText, 280),\n    recipient: ctx.recipient,\n  })\n}\n"},{"id":"forward-team","name":"Forward to a team address","description":"Forward authenticated, non-bulk mail to a confirmed address.","needs":"forward","endpoint":null,"source":"export default function route(email, ctx) {\n  if (email.auth.fromVerified && !email.flags.bulk) endpoints.team()\n}\n"},{"id":"junk-newsletters","name":"Junk newsletters","description":"Store bulk mail with List-Unsubscribe as junk.","needs":null,"endpoint":null,"source":"export default function route(email, ctx) {\n  if (email.headers.has(\"list-unsubscribe\") || email.flags.bulk) junk(\"newsletter\")\n}\n"},{"id":"refund-decision","name":"Label refund requests","description":"Ask Nightmail’s AI whether the sender wants a refund, then label it. Needs AI decisions turned on for the domain.","needs":null,"endpoint":null,"source":"export default function route(email, ctx) {\n  const result = decisions(email, { refund: \"Is the sender asking for a refund?\" })\n  if (result.refund >= 0.7) label(\"refund\")\n}\n"},{"id":"block-domain","name":"Block a domain","description":"Reject everything from one sending domain.","needs":null,"endpoint":null,"source":"export default function route(email, ctx) {\n  if (email.from.domain === \"spam.example\") block(\"blocked domain\")\n}\n"},{"id":"vip-allow-list","name":"Always accept VIP senders","description":"Clear junk for authenticated senders on the vip list and label them.","needs":null,"endpoint":null,"source":"export default function route(email, ctx) {\n  if (lists.has(\"vip\", email.from.address)) {\n    allow()\n    label(\"vip\")\n  }\n}\n"},{"id":"junk-failed-dmarc","name":"Junk failed DMARC","description":"Store mail whose From domain failed DMARC as junk.","needs":null,"endpoint":null,"source":"export default function route(email, ctx) {\n  if (email.auth.dmarc === \"fail\") junk(\"DMARC failed\")\n}\n"}]}"#
        );
    }

    #[test]
    fn templates_call_the_first_ready_endpoint_of_their_type() {
        // alerts is a Discord endpoint still pending and fwd a forward its recipient declined: neither is used.
        assert_eq!(
            templates_json(&endpoints()).unwrap(),
            r#"{"data":[{"id":"slack-summary","name":"Post to Slack","description":"Post the sender and subject of authenticated mail to a Slack channel.","needs":"slack","endpoint":"my-slack","source":"export default function route(email, ctx) {\n  if (!email.auth.fromVerified) return\n  endpoints[\"my-slack\"]({ text: `New mail from ${email.from.address}: ${email.subject}` })\n}\n"},{"id":"discord-alert","name":"Alert on Discord","description":"Post urgent-looking subjects to a Discord channel.","needs":"discord","endpoint":"ops","source":"export default function route(email, ctx) {\n  if (/urgent|outage|down/i.test(email.subject)) {\n    endpoints.ops({ content: `${email.from.address}: ${email.subject}` })\n  }\n}\n"},{"id":"json-webhook","name":"Send JSON to a webhook","description":"Reshape the message into the record your service expects.","needs":"webhook","endpoint":"crm-hook","source":"export default function route(email, ctx) {\n  endpoints[\"crm-hook\"]({\n    sender: email.from.address,\n    verified: email.auth.fromVerified,\n    subject: email.subject,\n    preview: text.snippet(email.visibleText, 280),\n    recipient: ctx.recipient,\n  })\n}\n"},{"id":"forward-team","name":"Forward to a team address","description":"Forward authenticated, non-bulk mail to a confirmed address.","needs":"forward","endpoint":"team2","source":"export default function route(email, ctx) {\n  if (email.auth.fromVerified && !email.flags.bulk) endpoints.team2()\n}\n"},{"id":"junk-newsletters","name":"Junk newsletters","description":"Store bulk mail with List-Unsubscribe as junk.","needs":null,"endpoint":null,"source":"export default function route(email, ctx) {\n  if (email.headers.has(\"list-unsubscribe\") || email.flags.bulk) junk(\"newsletter\")\n}\n"},{"id":"refund-decision","name":"Label refund requests","description":"Ask Nightmail’s AI whether the sender wants a refund, then label it. Needs AI decisions turned on for the domain.","needs":null,"endpoint":null,"source":"export default function route(email, ctx) {\n  const result = decisions(email, { refund: \"Is the sender asking for a refund?\" })\n  if (result.refund >= 0.7) label(\"refund\")\n}\n"},{"id":"block-domain","name":"Block a domain","description":"Reject everything from one sending domain.","needs":null,"endpoint":null,"source":"export default function route(email, ctx) {\n  if (email.from.domain === \"spam.example\") block(\"blocked domain\")\n}\n"},{"id":"vip-allow-list","name":"Always accept VIP senders","description":"Clear junk for authenticated senders on the vip list and label them.","needs":null,"endpoint":null,"source":"export default function route(email, ctx) {\n  if (lists.has(\"vip\", email.from.address)) {\n    allow()\n    label(\"vip\")\n  }\n}\n"},{"id":"junk-failed-dmarc","name":"Junk failed DMARC","description":"Store mail whose From domain failed DMARC as junk.","needs":null,"endpoint":null,"source":"export default function route(email, ctx) {\n  if (email.auth.dmarc === \"fail\") junk(\"DMARC failed\")\n}\n"}]}"#
        );
    }

    #[test]
    fn typings_of_an_empty_workspace_are_the_base() {
        let base = TYPINGS_BASE.as_ref().unwrap();
        assert_eq!(base.completions.matches(r#"{"label":"#).count(), 100);
        let body = typings_json(&[], &[], &[]).unwrap();
        assert_eq!(body.len(), 18804);
        let typescript = format!(
            "{}{}never{}never{}",
            base.text.prefix, base.text.after_endpoints, base.text.after_inboxes, base.text.suffix
        );
        assert_eq!(
            body,
            format!(
                r#"{{"typescript":{},"completions":[{}],"endpoints":[],"inboxes":[],"lists":[]}}"#,
                serde_json::to_string(&typescript).unwrap(),
                base.completions
            )
        );
        assert!(body.starts_with(r#"{"typescript":"// Rule declarations. Rules are a deterministic subset of JavaScript: one default\n// function, const bin"#));
        assert!(body.ends_with(r#"ion","detail":"email.headers.has(name: string)","info":"True when the header is present.","apply":"email.headers.has("}],"endpoints":[],"inboxes":[],"lists":[]}"#));
    }

    #[test]
    fn typings_declare_the_workspaces_endpoints_inboxes_and_lists() {
        let base = TYPINGS_BASE.as_ref().unwrap();
        let inboxes = ["billing", "support"].map(String::from);
        // Sender lists arrive in jsonb's order and leave in JavaScript's: array indexes first.
        let mut lists = ["7", "2", "10", "vip", "blocked-senders"].map(String::from);
        sort_js_jsonb_keys(&mut lists);
        assert_eq!(lists, ["2", "7", "10", "vip", "blocked-senders"]);
        let body = typings_json(&endpoints(), &inboxes, &lists).unwrap();
        assert_eq!(body.len(), 22951);
        let typescript = format!(
            "{}{}{}{}{}{}{}",
            base.text.prefix,
            "  /** discord · pending. Posts plain text to a Discord webhook. Mentions are off. */\n  alerts(message: { content: string }): void;\n  /** webhook · ready. Posts a signed JSON request: your payload as its body, or the message.received event without one. */\n  \"crm-hook\"(payload?: Record<string, unknown>): void;\n  /** forward · declined. Forwards the message (text, HTML and attachments) from the receiving address. The recipient must have confirmed. */\n  fwd(): void;\n  /** slack · ready. Posts plain text to a Slack incoming webhook. Mentions and link previews are off. */\n  \"my-slack\"(message: { text: string }): void;\n  /** discord · ready. Posts plain text to a Discord webhook. Mentions are off. */\n  ops(message: { content: string }): void;\n  /** forward · ready. Forwards the message (text, HTML and attachments) from the receiving address. The recipient must have confirmed. */\n  team2(): void;\n  /** slack · ready. Posts plain text to a Slack incoming webhook. Mentions and link previews are off. */\n  zslack(message: { text: string }): void;\n",
            base.text.after_endpoints,
            "\"billing\" | \"support\"",
            base.text.after_inboxes,
            "\"2\" | \"7\" | \"10\" | \"vip\" | \"blocked-senders\"",
            base.text.suffix
        );
        assert_eq!(
            body,
            format!(
                "{{\"typescript\":{},\"completions\":[{},{}]{}",
                serde_json::to_string(&typescript).unwrap(),
                base.completions,
                r#"{"label":"endpoints.alerts","type":"function","detail":"discord · pending","info":"endpoints.alerts({ content }) — Posts plain text to a Discord webhook. Mentions are off.","apply":"endpoints.alerts({ content: `` })"},{"label":"endpoints[\"crm-hook\"]","type":"function","detail":"webhook · ready","info":"endpoints.crm-hook(payload?) — Posts a signed JSON request: your payload as its body, or the message.received event without one.","apply":"endpoints[\"crm-hook\"]()"},{"label":"endpoints.fwd","type":"function","detail":"forward · declined","info":"endpoints.fwd() — Forwards the message (text, HTML and attachments) from the receiving address. The recipient must have confirmed.","apply":"endpoints.fwd()"},{"label":"endpoints[\"my-slack\"]","type":"function","detail":"slack · ready","info":"endpoints.my-slack({ text }) — Posts plain text to a Slack incoming webhook. Mentions and link previews are off.","apply":"endpoints[\"my-slack\"]({ text: `` })"},{"label":"endpoints.ops","type":"function","detail":"discord · ready","info":"endpoints.ops({ content }) — Posts plain text to a Discord webhook. Mentions are off.","apply":"endpoints.ops({ content: `` })"},{"label":"endpoints.team2","type":"function","detail":"forward · ready","info":"endpoints.team2() — Forwards the message (text, HTML and attachments) from the receiving address. The recipient must have confirmed.","apply":"endpoints.team2()"},{"label":"endpoints.zslack","type":"function","detail":"slack · ready","info":"endpoints.zslack({ text }) — Posts plain text to a Slack incoming webhook. Mentions and link previews are off.","apply":"endpoints.zslack({ text: `` })"},{"label":"inbox.deliver(\"billing\")","type":"function","detail":"inbox","info":"Deliver to the inbox billing."},{"label":"inbox.deliver(\"support\")","type":"function","detail":"inbox","info":"Deliver to the inbox support."},{"label":"lists.has(\"2\", email.from.address)","type":"function","detail":"sender list","info":"True when 2 contains the sender."},{"label":"lists.has(\"7\", email.from.address)","type":"function","detail":"sender list","info":"True when 7 contains the sender."},{"label":"lists.has(\"10\", email.from.address)","type":"function","detail":"sender list","info":"True when 10 contains the sender."},{"label":"lists.has(\"vip\", email.from.address)","type":"function","detail":"sender list","info":"True when vip contains the sender."},{"label":"lists.has(\"blocked-senders\", email.from.address)","type":"function","detail":"sender list","info":"True when blocked-senders contains the sender."}"#,
                r#","endpoints":[{"name":"alerts","type":"discord","status":"pending"},{"name":"crm-hook","type":"webhook","status":"ready"},{"name":"fwd","type":"forward","status":"declined"},{"name":"my-slack","type":"slack","status":"ready"},{"name":"ops","type":"discord","status":"ready"},{"name":"team2","type":"forward","status":"ready"},{"name":"zslack","type":"slack","status":"ready"}],"inboxes":["billing","support"],"lists":["2","7","10","vip","blocked-senders"]}"#
            )
        );
        // An endpoint of a type endpointPayloads has not is TypeScript's TypeError.
        let odd: Vec<Endpoint> =
            stored(value(r#"[{"name":"x","type":"teams","status":"ready"}]"#)).unwrap();
        internal(typings_json(&odd, &[], &[]));
    }

    #[test]
    fn recipes_are_the_catalog_as_typescript_writes_it() {
        let body = include_str!("rule_recipes.json").trim_end();
        assert!(body.starts_with(r#"{"groups":[{"id":"notify","title":"Tell your team"}"#));
        assert!(body.ends_with(r#""decisionPricePerThousand":"0.00"}"#));
        assert!(!body.contains('\n'));
    }

    #[test]
    fn every_statement_is_registered_gated_and_uses_its_parameters() {
        let all = statements();
        assert_eq!(all.len(), 12);
        for (position, statement) in all.iter().enumerate() {
            let name = statement.name;
            assert!(name.starts_with("read_"), "{name}");
            assert!(
                all.iter()
                    .skip(position + 1)
                    .all(|other| other.name != name),
                "{name}"
            );
            let (_, lateral) = statement.sql.split_once("LEFT JOIN LATERAL").unwrap();
            // receivingAdmin in SQL too: a key without manage, or limited to sender domains, reads nothing.
            assert!(lateral.contains(mailbox_admin_ok!()), "{name}");
            assert!(!lateral.contains("touched"), "{name}");
            assert!(lateral.ends_with(") payload ON true"), "{name}");
            for parameter in 4..=statement.params.len() {
                assert!(
                    lateral.contains(&format!("${parameter}::")),
                    "{name} ${parameter}"
                );
            }
            let beyond = format!("${}", statement.params.len() + 1);
            assert!(!statement.sql.contains(&beyond), "{name} {beyond}");
            // Every table is read in the key's workspace (the recipes are no table's).
            let tables =
                lateral.matches("FROM mail").count() + lateral.matches("JOIN mail").count();
            let scoped = lateral
                .matches(".workspace_id = credential.workspace_id")
                .count();
            assert!(scoped >= tables, "{name}: {scoped} of {tables}");
            assert_eq!(
                tables == 0,
                std::ptr::eq(*statement, &LIST_RULE_RECIPES),
                "{name}"
            );
        }
        // Stored JSON leaves Postgres as text, never as jsonb a parser would sort and round.
        for statement in [&LIST_ROUTES, &GET_ROUTE] {
            assert!(statement.sql.contains(".destinations::text"));
        }
        assert!(GET_ROUTING.sql.contains("END)::text AS routes"));
        assert!(GET_ROUTING_AUDIT.sql.contains("'before', a.before::text"));
        assert!(GET_ROUTING_AUDIT.sql.contains("'after', a.after::text"));
        assert!(
            GET_ROUTING_VERSION
                .sql
                .contains("'[]'::jsonb)::text AS routes")
        );
        assert!(
            GET_ROUTING_VERSION
                .sql
                .contains("'[]'::jsonb)::text AS diff")
        );
        assert!(
            GET_RULES
                .sql
                .contains("(src.config -> 'rituals')::text AS rules")
        );
        assert!(GET_RULE.sql.contains("SELECT r.item::text"));
    }
}
