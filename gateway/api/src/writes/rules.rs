//! R5d `w1`: pure-Postgres receiving rules writes (6 operations), as `api/src/rituals/routes.ts` answers them for
//! an ordinary API key:
//!
//! - `PUT /v1/rules` (`applyRules`)
//! - `PUT /v1/rules/attachments` (`attachRules`)
//! - `PUT /v1/rules/decisions` (`setDecisionOptIns`)
//! - `POST /v1/rules/restore` (`restoreRuleVersion`)
//! - `DELETE /v1/rules/scripts/{key}` (`deleteRule`)
//! - `PATCH /v1/rules/scripts/{key}` (`updateRule`)
//!
//! Each is `edit` (`routes.ts:319-332`): the workspace's `address` lane, the routing version against `If-Match`,
//! the change, then `save` (`routes.ts:241-314`) and the `audit_events` row, all in one transaction.
//!
//! This server has no rule compiler. `save` compiles every rule on every write (`pipeline.ts compileConfig`); here
//! a rule is saved again only as it already is, with the compiled form `mail_ritual_configs.programs` holds for it
//! (migration 131). Whether that is so is decided with the key, before it is charged
//! (`reads::read_statement_gated!`): a write that would save a rule with a new source, a rule the plan has no
//! compiled form of (a workspace with no running attachment has no plan), or a recipe written with a character
//! outside ASCII is handed back uncharged. One that only becomes TypeScript's after the key was charged (a
//! concurrent change) is rolled back and answered 503 `DATABASE_CONFLICT`, to retry.
//!
//! An ordinary API key has no approval behind it (`grantId`), so `holdReceiving` and the approval's ownership
//! checks never run, `owners` are null for what a write changes, and `mail_routing_versions` names it as `apiKey`.
//!
//! `prepare` owns only bodies the Zod schemas accept. These pass through to TypeScript:
//! - a member the schema does not name, a wrong type, a missing member and every other 422;
//! - text with U+0000, and any text but a rule's `source` with a character outside ASCII (`toLowerCase` and
//!   `trim` differ from Rust's at the edges);
//! - `restoreRuleVersion`'s `version` that isn't a plain safe integer token (`1.0`, `1e3`).
//!
//! `error.details` of a 422 carries each diagnostic's members; `respond::Details::Json` writes them in sorted
//! order, not TypeScript's (`rule`, `line`, `column`, `endLine`, `endColumn`, `message`, `hint`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use axum::http::StatusCode;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::types::{ToSql, Type};

use crate::auth;
use crate::config::Owned;
use crate::db::{Database, DbError, Statement, WriteTx, column};
use crate::emails::Read;
use crate::reads::audience_campaigns::{Object, js_number};
use crate::respond::{Details, Failure};

use super::{
    AuditMeta, AuthResult, AuthenticatedKey, RulesTarget, WriteOk, authenticate_gated, begin_tx,
    finish_write, is_routing_key, js_len, js_trim, lock_mailbox_lane, map_db_error, record_audit,
    value_has_nul,
};

/// `api/src/rituals/pipeline.ts compileConfig`: the rules' sources together, and the plan, in bytes.
const PLAN_MAX_BYTES: usize = 256 * 1024;
/// `api/src/ritual-schema.ts RITUALS_PER_ADDRESS`.
const RITUALS_PER_ADDRESS: usize = 10;
/// `Number.MAX_SAFE_INTEGER`: what `z.number().int()` accepts.
const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;
/// `api/src/ritual-schema.ts splitTests`.
const SPLIT_TESTS: [&str; 5] = ["always", "from", "subject", "text", "attachment"];
/// `api/src/ritual-schema.ts JUNK_DMARC_EARLIER`, which is `dmarcPreset` while `NOT_EVALUATED_FORWARDS` is
/// `own-mx` (`api/src/mailbox/dmarc-policy.ts`).
const JUNK_DMARC_EARLIER: &str = "if (email.auth.dmarc === \"fail\") junk(\"DMARC failed\")";
/// `api/src/ritual-schema.ts JUNK_DMARC` as `wrap` indents it (`EARLIER`'s second pair).
const JUNK_DMARC_WRAPPED: &str = "if (email.auth.dmarc === \"fail\") junk(\"DMARC failed\")\n  else if (email.auth.dmarc === \"processing_failed\") junk(\"DMARC not evaluated\")";
/// `api/src/ritual-schema.ts SENDER`.
const SENDER: &str = "${email.from.address}: ${email.subject}";

// ---------- statements ----------

/// Whether `$ir` is a rule's compiled form as the compiler writes one now (`engine.ts:390`): its endpoint calls
/// (`sites`) and sender lists (`lists`) are what `save` checks a rule by.
macro_rules! ir_ready {
    ($ir:literal) => {
        concat!(
            "coalesce(jsonb_typeof(",
            $ir,
            ") = 'object' AND jsonb_typeof(",
            $ir,
            "->'refs') = 'array' AND jsonb_typeof(",
            $ir,
            "->'omens') = 'object' AND jsonb_typeof(",
            $ir,
            "->'sites') = 'array' AND jsonb_typeof(",
            $ir,
            "->'lists') = 'array', false)"
        )
    };
}

/// The rules of the config `$config`, one row each.
macro_rules! rules_of {
    ($config:literal) => {
        concat!(
            "jsonb_array_elements(CASE WHEN jsonb_typeof(",
            $config,
            "->'rituals') = 'array' THEN ",
            $config,
            "->'rituals' ELSE '[]'::jsonb END)"
        )
    };
}

/// Whether the config `$config` lists its rules as an array, or not at all.
macro_rules! rules_listed {
    ($config:literal) => {
        concat!(
            "coalesce(jsonb_typeof(",
            $config,
            "->'rituals'), 'null') IN ('array', 'null')"
        )
    };
}

/// Whether the recipe of the rule `$item` is written with a character outside ASCII (one that takes more than a byte).
macro_rules! recipe_not_ascii {
    ($item:literal) => {
        concat!(
            "coalesce(octet_length((",
            $item,
            "->'recipe')::text) <> char_length((",
            $item,
            "->'recipe')::text), false)"
        )
    };
}

/// Whether the saved rule `r.item` of `c` can't be saved again here: the plan has no compiled form of it, or its
/// recipe is written with a character outside ASCII.
macro_rules! rule_unready {
    () => {
        concat!(
            "(NOT ",
            ir_ready!("(c.programs->'rituals'->(r.item->>'key'))"),
            " OR ",
            recipe_not_ascii!("r.item"),
            ")"
        )
    };
}

/// Every saved rule (`$only` narrows which) can be saved again here.
macro_rules! saved_gate {
    ($only:literal) => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM mail_ritual_configs c WHERE c.workspace_id = credential.workspace_id AND (NOT ",
            rules_listed!("c.config"),
            " OR EXISTS (SELECT 1 FROM ",
            rules_of!("c.config"),
            " AS r(item) WHERE ",
            $only,
            rule_unready!(),
            ")))"
        )
    };
}

/// The rule `q.item` is saved with that key and source, and the plan has its compiled form.
macro_rules! saved_as_is {
    () => {
        concat!(
            "EXISTS (SELECT 1 FROM mail_ritual_configs c CROSS JOIN LATERAL ",
            rules_of!("c.config"),
            " AS r(item) WHERE c.workspace_id = credential.workspace_id AND r.item->>'key' = q.item->>'key' \
             AND r.item->>'source' = q.item->>'source' AND ",
            ir_ready!("(c.programs->'rituals'->(r.item->>'key'))"),
            ")"
        )
    };
}

/// The saved config lists its rules as an array, or there is none.
macro_rules! saved_listed {
    () => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM mail_ritual_configs c WHERE c.workspace_id = credential.workspace_id AND NOT ",
            rules_listed!("c.config"),
            ")"
        )
    };
}

/// attachRules', setDecisionOptIns' and updateRule's key: owned when every saved rule can be saved again here.
pub(crate) static GATE_SAVED: Statement = crate::reads::read_statement_gated!(
    "write_w1d_gate_saved",
    crate::reads::auth_params!(),
    saved_gate!(""),
    "SELECT true AS gated"
);

/// deleteRule's key. `$4` the rule: owned when every other saved rule can be saved again here.
pub(crate) static GATE_DELETE: Statement = crate::reads::read_statement_gated!(
    "write_w1d_gate_delete",
    crate::reads::auth_params!(Type::TEXT),
    saved_gate!("r.item->>'key' IS DISTINCT FROM $4::text AND "),
    "SELECT true AS gated"
);

/// applyRules' key. `$4` the written rules as a JSON array of `{ key, source }`: owned when each is saved as it
/// is, with its compiled form.
static GATE_APPLY: Statement = crate::reads::read_statement_gated!(
    "write_w1d_gate_apply",
    crate::reads::auth_params!(Type::TEXT),
    concat!(
        saved_listed!(),
        " AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements($4::jsonb) AS q(item) WHERE NOT ",
        saved_as_is!(),
        ")"
    ),
    "SELECT true AS gated"
);

/// restoreRuleVersion's key. `$4` the version, or NULL for one past Postgres's integer: owned when no such version
/// is retained (the handler's 404), or each of its rules is saved as it is, with its compiled form.
static GATE_RESTORE: Statement = crate::reads::read_statement_gated!(
    "write_w1d_gate_restore",
    crate::reads::auth_params!(Type::INT4),
    concat!(
        saved_listed!(),
        " AND NOT EXISTS (SELECT 1 FROM mail_ritual_versions v WHERE v.workspace_id = credential.workspace_id \
         AND v.version = $4::int4 AND (NOT ",
        rules_listed!("v.config"),
        " OR EXISTS (SELECT 1 FROM ",
        rules_of!("v.config"),
        " AS q(item) WHERE ",
        recipe_not_ascii!("q.item"),
        " OR NOT ",
        saved_as_is!(),
        ")))"
    ),
    "SELECT true AS gated"
);

/// `api/src/rituals/routes.ts current`: the routing version and the saved config.
static CURRENT: Statement = Statement::write(
    "write_w1d_current",
    &[Type::TEXT],
    "SELECT coalesce(s.version, 0) AS version, h.config::text AS config FROM (SELECT 1) one \
     LEFT JOIN mail_routing_state s ON s.workspace_id = $1 LEFT JOIN mail_ritual_configs h ON h.workspace_id = $1",
);

/// restoreRuleVersion's retained version. Parameters: workspace, the version.
static VERSION_CONFIG: Statement = Statement::write(
    "write_w1d_version_config",
    &[Type::TEXT, Type::INT4],
    "SELECT config::text AS config FROM mail_ritual_versions WHERE workspace_id = $1 AND version = $2::int4",
);

/// `save`'s lock on the saved config, and what it reads of it.
static PRIOR: Statement = Statement::write(
    "write_w1d_prior",
    &[Type::TEXT],
    "SELECT config::text AS config, owners::text AS owners FROM mail_ritual_configs WHERE workspace_id = $1 FOR UPDATE",
);

/// The saved plan's compiled rules (after `PRIOR` locked the row): each as Postgres writes it, and without its
/// instruction tree for what `save` reads of one.
static PLANS: Statement = Statement::write(
    "write_w1d_plans",
    &[Type::TEXT],
    "SELECT r.key AS key, r.value::text AS ir, CASE WHEN jsonb_typeof(r.value) = 'object' THEN (r.value - 'root')::text END AS meta \
     FROM mail_ritual_configs c \
     CROSS JOIN LATERAL jsonb_each(CASE WHEN jsonb_typeof(c.programs->'rituals') = 'object' THEN c.programs->'rituals' ELSE '{}'::jsonb END) AS r(key, value) \
     WHERE c.workspace_id = $1",
);

/// `api/src/rituals/routes.ts endpointKinds`.
static ENDPOINT_KINDS: Statement = Statement::write(
    "write_w1d_endpoint_kinds",
    &[Type::TEXT],
    "SELECT key AS name, type::text AS kind FROM mailbox_webhooks WHERE workspace_id = $1 AND key IS NOT NULL",
);

/// `api/src/rituals/routes.ts ownOptIns`. Parameters: workspace, the new routes and the new domains as JSON arrays.
static OPT_INS: Statement = Statement::write(
    "write_w1d_opt_ins",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT \
       (SELECT r FROM jsonb_array_elements_text($2::jsonb) r WHERE NOT EXISTS (SELECT FROM mail_routes x WHERE x.workspace_id = $1 AND x.id = r) LIMIT 1) AS route, \
       (SELECT d FROM jsonb_array_elements_text($3::jsonb) d WHERE NOT EXISTS (SELECT FROM mailbox_domains x CROSS JOIN LATERAL (VALUES (x.name), (x.receiving_host)) h(host) \
         WHERE x.workspace_id = $1 AND h.host IS NOT NULL AND (d = h.host OR right(d, length(h.host) + 1) = '.' || h.host)) LIMIT 1) AS domain",
);

/// `save`'s attachment targets with no address left. Parameters: workspace, the targets as a JSON array.
static TARGETS_GONE: Statement = Statement::write(
    "write_w1d_targets_gone",
    &[Type::TEXT, Type::TEXT],
    "SELECT t FROM jsonb_array_elements_text($2::jsonb) t \
     WHERE NOT EXISTS (SELECT FROM mailbox_addresses a WHERE a.workspace_id = $1 AND (a.address = t OR a.mailbox_id = t))",
);

/// `api/src/rituals/routes.ts prepare`'s first attachment target that is no address or inbox of the workspace.
static TARGET_UNKNOWN: Statement = Statement::write(
    "write_w1d_target_unknown",
    &[Type::TEXT, Type::TEXT],
    "SELECT t FROM jsonb_array_elements_text($2::jsonb) t \
     WHERE NOT EXISTS (SELECT FROM mailbox_addresses a WHERE a.workspace_id = $1 AND (a.address = t OR a.mailbox_id = t)) LIMIT 1",
);

/// `api/src/rituals/routes.ts unknownTarget`: the first ten addresses an attachment can name.
static TARGETS_LISTED: Statement = Statement::write(
    "write_w1d_targets_listed",
    &[Type::TEXT],
    "SELECT a.address, a.mailbox_id, count(*) OVER()::int AS total FROM mailbox_addresses a \
     JOIN mailboxes m ON m.id = a.mailbox_id AND m.workspace_id = a.workspace_id \
     WHERE a.workspace_id = $1 AND a.kind = 'primary' AND (m.delete_after IS NULL OR m.delete_after > now()) ORDER BY a.address LIMIT 10",
);

/// `api/src/rituals/routes.ts analyze`: the inbox or endpoint each reference names. Parameters: workspace, the
/// references as a JSON array.
static REFS_RESOLVE: Statement = Statement::write(
    "write_w1d_refs_resolve",
    &[Type::TEXT, Type::TEXT],
    "WITH refs AS (SELECT ref, split_part(ref, ':', 2) AS key FROM jsonb_array_elements_text($2::jsonb) ref) \
     SELECT refs.ref AS ref, b.id AS id, 'inbox'::text AS kind, true AS ready FROM refs JOIN mailboxes b ON b.workspace_id = $1 AND b.key = refs.key WHERE starts_with(refs.ref, 'inbox:') \
     UNION ALL SELECT refs.ref, h.id, h.type::text, h.declined_at IS NULL FROM refs JOIN mailbox_webhooks h ON h.workspace_id = $1 AND h.key = refs.key WHERE starts_with(refs.ref, 'endpoint:')",
);

/// `analyze`'s endpoint names, for a "did you mean" hint.
static ENDPOINT_NAMES: Statement = Statement::write(
    "write_w1d_endpoint_names",
    &[Type::TEXT],
    "SELECT key AS name FROM mailbox_webhooks WHERE workspace_id = $1 AND key IS NOT NULL LIMIT 1000",
);

static INBOX_NAMES: Statement = Statement::write(
    "write_w1d_inbox_names",
    &[Type::TEXT],
    "SELECT key FROM mailboxes WHERE workspace_id = $1 AND key IS NOT NULL LIMIT 1000",
);

/// `save`'s next routing version (the first one runs `mail_first_routing_state`, migration 120).
static STATE_UPSERT: Statement = Statement::write(
    "write_w1d_state_upsert",
    &[Type::TEXT, Type::INT4],
    "INSERT INTO mail_routing_state(workspace_id, version) VALUES ($1, $2::int4) \
     ON CONFLICT (workspace_id) DO UPDATE SET version = excluded.version",
);

/// `save`'s config and plan. Parameters: workspace, the version, the config, the plan or NULL, the owners.
static CONFIG_UPSERT: Statement = Statement::write(
    "write_w1d_config_upsert",
    &[Type::TEXT, Type::INT4, Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO mail_ritual_configs(workspace_id, version, config, programs, owners) VALUES ($1, $2::int4, $3::jsonb, $4::jsonb, $5::jsonb) \
     ON CONFLICT (workspace_id) DO UPDATE SET version = excluded.version, config = excluded.config, programs = excluded.programs, owners = excluded.owners",
);

/// `save`'s routing manifest of the version. Parameters: workspace, the version, the API key's ID.
static ROUTING_VERSION_INSERT: Statement = Statement::write(
    "write_w1d_routing_version_insert",
    &[Type::TEXT, Type::INT4, Type::TEXT],
    "INSERT INTO mail_routing_versions(workspace_id, version, route_ids, changed_ids, actor_type, actor_id, note) \
     VALUES ($1, $2::int4, ARRAY(SELECT id FROM mail_routes WHERE workspace_id = $1 ORDER BY match), ARRAY[]::text[], 'apiKey', $3, 'Rule configuration')",
);

/// `save`'s retained version. Parameters: workspace, the version, the config, the API key's ID.
static RULE_VERSION_INSERT: Statement = Statement::write(
    "write_w1d_rule_version_insert",
    &[Type::TEXT, Type::INT4, Type::TEXT, Type::TEXT],
    "INSERT INTO mail_ritual_versions(workspace_id, version, config, actor) VALUES ($1, $2::int4, $3::jsonb, $4)",
);

/// `save`'s retirement of rule versions. Parameters: workspace, the newest version to delete.
static RULE_VERSIONS_PRUNE: Statement = Statement::write(
    "write_w1d_rule_versions_prune",
    &[Type::TEXT, Type::INT4],
    "DELETE FROM mail_ritual_versions WHERE workspace_id = $1 AND (version <= $2::int4 OR created_at < now() - interval '1 year')",
);

/// `save`'s retirement of the routing manifest 256 versions back. Parameters: workspace, the newest to delete.
static ROUTING_VERSIONS_PRUNE: Statement = Statement::write(
    "write_w1d_routing_versions_prune",
    &[Type::TEXT, Type::INT4],
    "DELETE FROM mail_routing_versions WHERE workspace_id = $1 AND version <= $2::int4",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GATE_SAVED,
        &GATE_DELETE,
        &GATE_APPLY,
        &GATE_RESTORE,
        &CURRENT,
        &VERSION_CONFIG,
        &PRIOR,
        &PLANS,
        &ENDPOINT_KINDS,
        &OPT_INS,
        &TARGETS_GONE,
        &TARGET_UNKNOWN,
        &TARGETS_LISTED,
        &REFS_RESOLVE,
        &ENDPOINT_NAMES,
        &INBOX_NAMES,
        &STATE_UPSERT,
        &CONFIG_UPSERT,
        &ROUTING_VERSION_INSERT,
        &RULE_VERSION_INSERT,
        &RULE_VERSIONS_PRUNE,
        &ROUTING_VERSIONS_PRUNE,
    ]
}

// ---------- the config ----------

/// One recipe field as stored: text, or a list (`pipeline.ts recipeRef`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Param {
    Text(String),
    List(Vec<String>),
}

/// `pipeline.ts RecipeRef`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RecipeRef {
    pub(crate) id: String,
    pub(crate) params: Vec<(String, Param)>,
}

/// `pipeline.ts Ritual`: one rule as stored.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Ritual {
    pub(crate) key: String,
    pub(crate) source: String,
    pub(crate) recipe: Option<RecipeRef>,
    pub(crate) enabled: Option<bool>,
}

/// `pipeline.ts Binding`: one attachment as stored.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Binding {
    pub(crate) ritual: String,
    pub(crate) target: String,
    pub(crate) next: bool,
}

/// `pipeline.ts RitualConfig`. Sender lists are in the order JavaScript lists the object's members.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Config {
    pub(crate) rituals: Vec<Ritual>,
    pub(crate) attachments: Vec<Binding>,
    pub(crate) sender_lists: Vec<(String, Vec<String>)>,
    pub(crate) evaluate_domains: Vec<String>,
    pub(crate) evaluate_routes: Vec<String>,
}

/// Where a config was read: a request body (ASCII but for a rule's source) or the database.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Request,
    Store,
}

/// The names of an object's members in the order they are written; a repeated name keeps its first place, as in
/// `JSON.parse`.
#[derive(Default)]
struct Names(Vec<String>);

impl<'de> Deserialize<'de> for Names {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members;
        impl<'de> Visitor<'de> for Members {
            type Value = Names;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Names, A::Error> {
                let mut seen: HashSet<String> = HashSet::new();
                let mut names: Vec<String> = Vec::new();
                while let Some(name) = map.next_key::<String>()? {
                    map.next_value::<IgnoredAny>()?;
                    if seen.insert(name.clone()) {
                        names.push(name);
                    }
                }
                Ok(Names(names))
            }
        }
        deserializer.deserialize_map(Members)
    }
}

/// The order a config's sender lists are written in.
#[derive(Deserialize)]
struct ListOrder {
    #[serde(default, rename = "senderLists")]
    sender_lists: Names,
}

/// The array index a member name is to JavaScript: a whole number below 2^32 - 1 written the one canonical way.
fn array_index(name: &str) -> Option<u32> {
    let canonical = !name.is_empty()
        && name.bytes().all(|byte| byte.is_ascii_digit())
        && (name == "0" || !name.starts_with('0'));
    if !canonical {
        return None;
    }
    name.parse::<u32>().ok().filter(|index| *index < u32::MAX)
}

/// The order JavaScript lists an object's members in: array indexes first, by number, then the rest as added.
fn js_order<N: AsRef<str>, T>(entries: Vec<(N, T)>) -> Vec<(N, T)> {
    let mut indexed = Vec::new();
    let mut named = Vec::new();
    for entry in entries {
        if array_index(entry.0.as_ref()).is_some() {
            indexed.push(entry);
        } else {
            named.push(entry);
        }
    }
    indexed.sort_by_key(|(name, _)| array_index(name.as_ref()));
    indexed.extend(named);
    indexed
}

/// A strict object's members: none but `names`.
fn members<'a>(value: &'a Value, names: &[&str]) -> Option<&'a Map<String, Value>> {
    let fields = value.as_object()?;
    fields
        .keys()
        .all(|name| names.contains(&name.as_str()))
        .then_some(fields)
}

/// `z.string().max(max)`, ASCII when it is written in a request.
fn text_of(value: &Value, max: usize, origin: Origin) -> Option<&str> {
    let text = value.as_str()?;
    (js_len(text) <= max && (origin == Origin::Store || text.is_ascii())).then_some(text)
}

/// `pipeline.ts bounded`: 1 to 254 characters.
fn bounded(value: &Value, origin: Origin) -> Option<&str> {
    text_of(value, 254, origin).filter(|text| !text.is_empty())
}

/// `pipeline.ts key`.
fn key_of(value: &Value) -> Option<&str> {
    value.as_str().filter(|key| is_routing_key(key))
}

/// `String.prototype.toLowerCase`.
fn lower(text: &str) -> String {
    if text.is_ascii() {
        text.to_ascii_lowercase()
    } else {
        text.to_lowercase()
    }
}

/// `z.array(bounded).max(max)`, each lowercased where the schema says so.
fn bounded_list(value: &Value, max: usize, lowered: bool, origin: Origin) -> Option<Vec<String>> {
    let items = value.as_array()?;
    if items.len() > max {
        return None;
    }
    items
        .iter()
        .map(|item| {
            let text = bounded(item, origin)?;
            Some(if lowered {
                lower(text)
            } else {
                text.to_owned()
            })
        })
        .collect()
}

/// `pipeline.ts recipeRef`.
fn recipe_of(value: &Value, origin: Origin) -> Option<RecipeRef> {
    let fields = members(value, &["id", "params"])?;
    let id = text_of(fields.get("id")?, 40, origin)?.to_owned();
    let mut params: Vec<(String, Param)> = Vec::new();
    if let Some(raw) = fields.get("params") {
        for (name, given) in raw.as_object()? {
            if js_len(name) > 32
                || (origin == Origin::Request && (!name.is_ascii() || name == "__proto__"))
            {
                return None;
            }
            let param = match given {
                Value::String(_) => Param::Text(text_of(given, 500, origin)?.to_owned()),
                Value::Array(items) if items.len() <= 100 => Param::List(
                    items
                        .iter()
                        .map(|item| text_of(item, 254, origin).map(str::to_owned))
                        .collect::<Option<Vec<String>>>()?,
                ),
                _ => return None,
            };
            params.push((name.clone(), param));
        }
    }
    Some(RecipeRef { id, params })
}

/// `pipeline.ts Ritual` (and `Rule`, the same shape).
fn ritual_of(value: &Value, origin: Origin) -> Option<Ritual> {
    let fields = members(value, &["key", "source", "recipe", "enabled"])?;
    let key = key_of(fields.get("key")?)?.to_owned();
    let source = fields.get("source")?.as_str()?;
    if js_len(source) > 65_536 {
        return None;
    }
    let recipe = match fields.get("recipe") {
        None => None,
        Some(raw) => Some(recipe_of(raw, origin)?),
    };
    let enabled = match fields.get("enabled") {
        None => None,
        Some(raw) => Some(raw.as_bool()?),
    };
    Some(Ritual {
        key,
        source: source.to_owned(),
        recipe,
        enabled,
    })
}

/// `z.array(Ritual).max(50)`.
fn rituals_of(value: &Value, origin: Origin) -> Option<Vec<Ritual>> {
    let items = value.as_array()?;
    if items.len() > 50 {
        return None;
    }
    items.iter().map(|item| ritual_of(item, origin)).collect()
}

/// `pipeline.ts next`: `continue`, false when it is left out.
fn next_of(fields: &Map<String, Value>) -> Option<bool> {
    match fields.get("continue") {
        None => Some(false),
        Some(raw) => raw.as_bool(),
    }
}

/// `pipeline.ts Binding`: an attachment as stored.
fn stored_binding(value: &Value) -> Option<Binding> {
    let fields = members(value, &["ritual", "target", "continue"])?;
    Some(Binding {
        ritual: key_of(fields.get("ritual")?)?.to_owned(),
        target: bounded(fields.get("target")?, Origin::Store)?.to_owned(),
        next: next_of(fields)?,
    })
}

/// `pipeline.ts RuleBindingInput` and `bindingsFrom`: an attachment as written names its rule, or its ritual, not
/// both.
fn written_binding(value: &Value) -> Option<Binding> {
    let fields = members(value, &["rule", "ritual", "target", "continue"])?;
    let ritual = match (fields.get("rule"), fields.get("ritual")) {
        (Some(rule), None) => key_of(rule)?,
        (None, Some(ritual)) => key_of(ritual)?,
        _ => return None,
    };
    Some(Binding {
        ritual: ritual.to_owned(),
        target: bounded(fields.get("target")?, Origin::Request)?.to_owned(),
        next: next_of(fields)?,
    })
}

/// `z.array(RuleBindingInput).max(256)`, or `z.array(Binding).max(256)` of a stored config.
fn bindings_of(value: &Value, origin: Origin) -> Option<Vec<Binding>> {
    let items = value.as_array()?;
    if items.len() > 256 {
        return None;
    }
    items
        .iter()
        .map(|item| match origin {
            Origin::Request => written_binding(item),
            Origin::Store => stored_binding(item),
        })
        .collect()
}

/// `pipeline.ts senderLists`, in JavaScript's order of the members as `order` has them written.
fn lists_of(value: &Value, order: &[String], origin: Origin) -> Option<Vec<(String, Vec<String>)>> {
    let fields = value.as_object()?;
    if order.len() != fields.len() {
        return None;
    }
    let mut lists: Vec<(String, Vec<String>)> = Vec::with_capacity(order.len());
    for name in order {
        if !is_routing_key(name) {
            return None;
        }
        let entries = bounded_list(fields.get(name)?, 500, true, origin)?;
        lists.push((name.clone(), entries));
    }
    Some(js_order(lists))
}

/// The members `RitualConfig` and `RuleConfigInput` share, read from `fields`.
fn shared_members(fields: &Map<String, Value>, order: &[String], origin: Origin) -> Option<Config> {
    Some(Config {
        rituals: Vec::new(),
        attachments: match fields.get("attachments") {
            None => Vec::new(),
            Some(raw) => bindings_of(raw, origin)?,
        },
        sender_lists: match fields.get("senderLists") {
            None => Vec::new(),
            Some(raw) => lists_of(raw, order, origin)?,
        },
        evaluate_domains: match fields.get("evaluateDomains") {
            None => Vec::new(),
            Some(raw) => bounded_list(raw, 100, true, origin)?,
        },
        evaluate_routes: match fields.get("evaluateRoutes") {
            None => Vec::new(),
            Some(raw) => bounded_list(raw, 100, false, origin)?,
        },
    })
}

/// `pipeline.ts RitualConfig.parse` of a stored config (`None` for one it refuses).
fn stored_config(text: &str) -> Option<Config> {
    let value: Value = serde_json::from_str(text).ok()?;
    let fields = members(
        &value,
        &[
            "rituals",
            "attachments",
            "senderLists",
            "evaluateDomains",
            "evaluateRoutes",
        ],
    )?;
    let order: ListOrder = serde_json::from_str(text).ok()?;
    let mut config = shared_members(fields, &order.sender_lists.0, Origin::Store)?;
    if let Some(raw) = fields.get("rituals") {
        config.rituals = rituals_of(raw, Origin::Store)?;
    }
    Some(config)
}

/// The body as a JSON object. Text with U+0000 is TypeScript's to refuse (Postgres stores none).
fn parsed(body: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(body).ok()?;
    (value.is_object() && !value_has_nul(&value)).then_some(value)
}

/// `pipeline.ts RuleConfigInput` and `configFrom`: rules, or (deprecated) rituals, not both.
fn written_config(body: &[u8]) -> Option<Config> {
    let value = parsed(body)?;
    let fields = members(
        &value,
        &[
            "rules",
            "rituals",
            "attachments",
            "senderLists",
            "evaluateDomains",
            "evaluateRoutes",
        ],
    )?;
    let order: ListOrder = serde_json::from_slice(body).ok()?;
    let mut config = shared_members(fields, &order.sender_lists.0, Origin::Request)?;
    config.rituals = match (fields.get("rules"), fields.get("rituals")) {
        (Some(_), Some(_)) => return None,
        (Some(raw), None) | (None, Some(raw)) => rituals_of(raw, Origin::Request)?,
        (None, None) => Vec::new(),
    };
    Some(config)
}

// ---------- prepare ----------

#[derive(Debug)]
pub(crate) enum Command {
    Apply {
        config: Box<Config>,
        if_match: Option<String>,
    },
    Attach {
        attachments: Vec<Binding>,
        if_match: Option<String>,
    },
    Decisions {
        evaluate_domains: Vec<String>,
        evaluate_routes: Vec<String>,
        if_match: Option<String>,
    },
    Restore {
        version: u64,
        if_match: Option<String>,
    },
    Delete {
        key: String,
        if_match: Option<String>,
    },
    Update {
        key: String,
        enabled: bool,
        if_match: Option<String>,
    },
}

impl Command {
    fn if_match(&self) -> Option<&str> {
        match self {
            Self::Apply { if_match, .. }
            | Self::Attach { if_match, .. }
            | Self::Decisions { if_match, .. }
            | Self::Restore { if_match, .. }
            | Self::Delete { if_match, .. }
            | Self::Update { if_match, .. } => if_match.as_deref(),
        }
    }
}

pub(crate) fn prepare(
    target: RulesTarget,
    body: &[u8],
    if_match: Option<&str>,
    _settings: &Owned,
) -> Option<Command> {
    command(target, body, if_match)
}

/// The write a request asks for, when its body is one the operation's schema accepts as this server reads it.
fn command(target: RulesTarget, body: &[u8], if_match: Option<&str>) -> Option<Command> {
    let if_match = if_match.map(str::to_owned);
    match target {
        RulesTarget::ApplyRules => Some(Command::Apply {
            config: Box::new(written_config(body)?),
            if_match,
        }),
        RulesTarget::AttachRules => {
            let value = parsed(body)?;
            let fields = members(&value, &["attachments"])?;
            Some(Command::Attach {
                attachments: bindings_of(fields.get("attachments")?, Origin::Request)?,
                if_match,
            })
        }
        RulesTarget::SetDecisionOptIns => {
            let value = parsed(body)?;
            let fields = members(&value, &["evaluateDomains", "evaluateRoutes"])?;
            let picked = shared_members(fields, &[], Origin::Request)?;
            Some(Command::Decisions {
                evaluate_domains: picked.evaluate_domains,
                evaluate_routes: picked.evaluate_routes,
                if_match,
            })
        }
        RulesTarget::RestoreRuleVersion => {
            let value = parsed(body)?;
            let fields = members(&value, &["version"])?;
            let version = fields
                .get("version")?
                .as_u64()
                .filter(|version| (1..=MAX_SAFE_INT).contains(version))?;
            Some(Command::Restore { version, if_match })
        }
        RulesTarget::DeleteRule(key) => Some(Command::Delete { key, if_match }),
        RulesTarget::UpdateRule(key) => {
            let value = parsed(body)?;
            let fields = members(&value, &["enabled"])?;
            Some(Command::Update {
                key,
                enabled: fields.get("enabled")?.as_bool()?,
                if_match,
            })
        }
    }
}

// ---------- refusals ----------

/// What the key's gate left to TypeScript and a concurrent change brought back after the key was charged: the
/// write is rolled back and the caller retries, as after any conflicting change (core/errors.ts DATABASE_CONFLICT).
pub(crate) fn raced() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
    .retry("1")
}

pub(crate) fn refusal(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: Option<&'static str>,
) -> Failure {
    let mut failure = Failure::new(status, code, message);
    failure.field = field;
    failure
}

/// `api/src/core/errors.ts describeApiFailure` for a rules statement: `BR001` is `mail_first_routing_state`'s
/// oversize plan (migration 120).
pub(crate) fn db_error(error: DbError) -> Failure {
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

/// `edit`'s `If-Match` (`routes.ts:324-326`): the version with at most one quote taken from each end.
pub(crate) fn check_version(if_match: Option<&str>, version: i32) -> Result<(), Failure> {
    let Some(header) = if_match else {
        return Ok(());
    };
    let expected = header.strip_prefix('"').unwrap_or(header);
    let expected = expected.strip_suffix('"').unwrap_or(expected);
    if expected == version.to_string() {
        return Ok(());
    }
    Err(refusal(
        StatusCode::CONFLICT,
        "VERSION_CONFLICT",
        format!("Routing is now at version {version}. Reload before saving."),
        None,
    ))
}

/// `api/src/rituals/engine.ts Diagnostic`, always of a rule (`''` for the config as a whole).
#[derive(Clone, Debug, PartialEq)]
struct Diagnostic {
    ritual: String,
    line: u64,
    column: u64,
    message: String,
    hint: Option<String>,
}

/// `pipeline.ts at`.
fn at(ritual: &str, message: String, hint: Option<String>, line: u64, column: u64) -> Diagnostic {
    Diagnostic {
        ritual: ritual.to_owned(),
        line,
        column,
        message,
        hint,
    }
}

/// `pipeline.ts formatDiagnostic`.
fn format_diagnostic(diagnostic: &Diagnostic) -> String {
    let place = if diagnostic.ritual.is_empty() {
        String::from("Line")
    } else {
        format!("Rule {}, line", diagnostic.ritual)
    };
    let hint = match &diagnostic.hint {
        Some(hint) => format!(" {hint}"),
        None => String::new(),
    };
    format!(
        "{place} {}, column {}: {}{hint}",
        diagnostic.line, diagnostic.column, diagnostic.message
    )
}

/// `routes.ts invalidRules`, with `ruleDiagnostic` of each.
fn invalid_rules(code: &'static str, diagnostics: &[Diagnostic]) -> Failure {
    let Some(first) = diagnostics.first() else {
        return Failure::internal();
    };
    let more = if diagnostics.len() > 1 {
        format!(" (and {} more in error.details)", diagnostics.len() - 1)
    } else {
        String::new()
    };
    let details: Vec<Value> = diagnostics
        .iter()
        .map(|diagnostic| {
            let mut entry = Map::new();
            entry.insert("rule".to_owned(), json!(diagnostic.ritual));
            entry.insert("line".to_owned(), json!(diagnostic.line));
            entry.insert("column".to_owned(), json!(diagnostic.column));
            entry.insert("endLine".to_owned(), json!(diagnostic.line));
            entry.insert("endColumn".to_owned(), json!(diagnostic.column));
            entry.insert("message".to_owned(), json!(diagnostic.message));
            if let Some(hint) = &diagnostic.hint {
                entry.insert("hint".to_owned(), json!(hint));
            }
            Value::Object(entry)
        })
        .collect();
    let mut failure = refusal(
        StatusCode::UNPROCESSABLE_ENTITY,
        code,
        format!("{}{more}", format_diagnostic(first)),
        Some("rules"),
    );
    failure.details = Some(Box::new(Details::Json(Value::Array(details))));
    failure
}

// ---------- hints (api/src/ritual-schema.ts) ----------

/// `ritual-schema.ts distance`, over UTF-16 code units.
fn distance(a: &[u16], b: &[u16]) -> usize {
    if a.len().abs_diff(b.len()) > 3 {
        return 99;
    }
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, left) in a.iter().enumerate() {
        let mut next: Vec<usize> = Vec::with_capacity(b.len() + 1);
        next.push(i + 1);
        for (j, right) in b.iter().enumerate() {
            let above = previous.get(j + 1).copied().unwrap_or(99);
            let before = next.get(j).copied().unwrap_or(99);
            let across = previous.get(j).copied().unwrap_or(99);
            let step = usize::from(left != right);
            next.push((above + 1).min(before + 1).min(across + step));
        }
        previous = next;
    }
    previous.last().copied().unwrap_or(99)
}

/// `ritual-schema.ts closest`: the closest candidate by edit distance, for "did you mean" hints.
pub(crate) fn closest<'a>(word: &str, options: &[&'a str]) -> Option<&'a str> {
    let length = js_len(word);
    if length > 64 || options.len() > 128 {
        return None;
    }
    let lowered: Vec<u16> = lower(word).encode_utf16().collect();
    let mut cells: usize = 8192;
    let mut best: Option<&'a str> = None;
    let mut score = (length / 3).max(2) + 1;
    for option in options.iter().copied() {
        let other = js_len(option);
        if other > 64 || other.abs_diff(length) > 3 {
            continue;
        }
        let Some(left) = cells.checked_sub(length * other) else {
            break;
        };
        cells = left;
        let candidate: Vec<u16> = lower(option).encode_utf16().collect();
        let found = distance(&lowered, &candidate);
        if found < score {
            score = found;
            best = Some(option);
        }
    }
    best
}

/// `JSON.stringify` of a string.
fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

/// `ritual-schema.ts ident`: `/^[A-Za-z_$][\w$]*$/`.
fn is_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || matches!(first, b'_' | b'$'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
}

/// `ritual-schema.ts endpointCall`.
pub(crate) fn endpoint_call(name: &str) -> String {
    if is_ident(name) {
        format!("endpoints.{name}")
    } else {
        format!("endpoints[{}]", quoted(name))
    }
}

// ---------- recipes (api/src/ritual-schema.ts buildRecipe) ----------

/// `ritual-schema.ts EndpointType`, or whatever else a named endpoint is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Slack,
    Discord,
    Webhook,
    Forward,
    Other,
}

impl Kind {
    fn of(name: &str) -> Self {
        match name {
            "slack" => Self::Slack,
            "discord" => Self::Discord,
            "webhook" => Self::Webhook,
            "forward" => Self::Forward,
            _ => Self::Other,
        }
    }
}

/// `ritual-schema.ts RecipeFieldType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldType {
    Slack,
    Discord,
    Chat,
    Forward,
    Webhook,
    Meaning,
    Label,
    Senders,
    Test,
    Words,
    Destination,
}

/// `ritual-schema.ts RecipeField`: what `buildRecipe` reads of one.
struct Field {
    name: &'static str,
    kind: FieldType,
    optional: bool,
}

const fn field(name: &'static str, kind: FieldType) -> Field {
    Field {
        name,
        kind,
        optional: false,
    }
}

const fn optional(name: &'static str, kind: FieldType) -> Field {
    Field {
        name,
        kind,
        optional: true,
    }
}

const NO_FIELDS: &[Field] = &[];
const SLACK_FIELDS: &[Field] = &[field("channel", FieldType::Slack)];
const DISCORD_FIELDS: &[Field] = &[field("channel", FieldType::Discord)];
const FORWARD_FIELDS: &[Field] = &[field("to", FieldType::Forward)];
const WEBHOOK_FIELDS: &[Field] = &[field("app", FieldType::Webhook)];
const SENDERS_FIELDS: &[Field] = &[field("senders", FieldType::Senders)];
const LABEL_FIELDS: &[Field] = &[
    field("meaning", FieldType::Meaning),
    field("label", FieldType::Label),
];
const ALERT_FIELDS: &[Field] = &[
    field("meaning", FieldType::Meaning),
    field("channel", FieldType::Chat),
];
const SPLIT_FIELDS: &[Field] = &[
    field("test", FieldType::Test),
    optional("value", FieldType::Words),
    field("then", FieldType::Destination),
    optional("otherwise", FieldType::Destination),
];
const SPLIT_MEANING_FIELDS: &[Field] = &[
    field("meaning", FieldType::Meaning),
    field("then", FieldType::Destination),
    field("otherwise", FieldType::Destination),
];

/// `ritual-schema.ts ritualRecipes`: a recipe's fields, in order.
fn recipe_fields(id: &str) -> Option<&'static [Field]> {
    match id {
        "slack" => Some(SLACK_FIELDS),
        "discord" => Some(DISCORD_FIELDS),
        "forward" => Some(FORWARD_FIELDS),
        "webhook" => Some(WEBHOOK_FIELDS),
        "junk-newsletters" | "junk-failed-dmarc" => Some(NO_FIELDS),
        "block-senders" | "allow-senders" => Some(SENDERS_FIELDS),
        "label-by-meaning" => Some(LABEL_FIELDS),
        "alert-by-meaning" => Some(ALERT_FIELDS),
        "split" => Some(SPLIT_FIELDS),
        "split-by-meaning" => Some(SPLIT_MEANING_FIELDS),
        _ => None,
    }
}

/// What JavaScript's `\s` matches, and `trim` takes off: Unicode White_Space but U+0085, and U+FEFF.
fn js_space(character: char) -> bool {
    (character.is_whitespace() && character != '\u{0085}') || character == '\u{feff}'
}

/// `ritual-schema.ts SENDER_ENTRY`: an address, or `@domain`.
fn sender_entry(entry: &str) -> bool {
    let Some((local, domain)) = entry.split_once('@') else {
        return false;
    };
    let local_fits = js_len(local) <= 64
        && !local
            .chars()
            .any(|character| js_space(character) || matches!(character, '"' | '\\'));
    if !local_fits {
        return false;
    }
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(top) = labels.pop() else {
        return false;
    };
    let edge = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    !labels.is_empty()
        && (2..=63).contains(&top.len())
        && top.bytes().all(|byte| byte.is_ascii_lowercase())
        && labels.iter().all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes.first().copied().is_some_and(edge)
                && bytes.last().copied().is_some_and(edge)
                && bytes.iter().all(|byte| edge(*byte) || *byte == b'-')
        })
}

/// `/^inbox:[a-z0-9][a-z0-9_-]{0,63}$/`.
fn is_inbox_destination(value: &str) -> bool {
    let Some(key) = value.strip_prefix("inbox:") else {
        return false;
    };
    let bytes = key.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

/// `/^[a-z0-9][a-z0-9:_-]{0,63}$/`.
fn is_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b':' | b'_' | b'-')
        })
}

/// `buildRecipe`'s entries of a `senders` or `words` field: trimmed, lowercased, without repeats.
fn entries_of(raw: Option<&Param>, senders: bool) -> Vec<String> {
    let parts: Vec<&str> = match raw {
        Some(Param::List(items)) => items.iter().map(String::as_str).collect(),
        Some(Param::Text(text)) if senders => text
            .split(|character: char| js_space(character) || matches!(character, ',' | ';'))
            .collect(),
        Some(Param::Text(text)) => text.split([',', ';', '\n']).collect(),
        None => Vec::new(),
    };
    let mut entries: Vec<String> = Vec::new();
    for part in parts {
        let entry = lower(js_trim(part));
        if !entry.is_empty() && !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    entries
}

/// `buildRecipe`'s meaning: one space between words, no closing punctuation, and a capital only where it is an
/// acronym.
fn meaning_of(value: &str) -> String {
    let mut spaced = String::with_capacity(value.len());
    let mut in_space = false;
    for character in value.chars() {
        if js_space(character) {
            if !in_space {
                spaced.push(' ');
            }
            in_space = true;
        } else {
            spaced.push(character);
            in_space = false;
        }
    }
    let ended = spaced.trim_end_matches(['.', '?', '!']);
    let mut characters = ended.chars();
    match (characters.next(), characters.next()) {
        (Some(first), Some(second))
            if first.is_ascii_uppercase() && (second.is_ascii_lowercase() || js_space(second)) =>
        {
            let mut out = String::with_capacity(ended.len());
            out.push(first.to_ascii_lowercase());
            out.push(second);
            out.push_str(characters.as_str());
            out
        }
        _ => ended.to_owned(),
    }
}

/// `ritual-schema.ts wrap`.
fn wrap(body: &str) -> String {
    let lines: Vec<String> = js_trim(body)
        .split('\n')
        .map(|line| {
            if line.is_empty() {
                String::new()
            } else {
                format!("  {line}")
            }
        })
        .collect();
    format!(
        "export default function route(email, ctx) {{\n{}\n}}\n",
        lines.join("\n")
    )
}

/// `ritual-schema.ts chatPost` of `SENDER`.
fn chat_post(name: &str, kind: Option<Kind>) -> String {
    let member = if kind == Some(Kind::Discord) {
        "content"
    } else {
        "text"
    };
    format!("{}({{ {member}: `{SENDER}` }})", endpoint_call(name))
}

/// `ritual-schema.ts fromAny`.
fn from_any(senders: &[String]) -> String {
    senders
        .iter()
        .map(|sender| match sender.strip_prefix('@') {
            Some(domain) => format!("email.from.domain === {}", quoted(domain)),
            None => format!("email.from.address === {}", quoted(sender)),
        })
        .collect::<Vec<String>>()
        .join(" || ")
}

/// `ritual-schema.ts askAi`.
fn ask_ai(meaning: &str) -> String {
    format!(
        "const asks = decisions(email, {{ match: {} }})",
        quoted(&format!("Does this email look like {meaning}?"))
    )
}

/// `ritual-schema.ts mentions`.
fn mentions(member: &str, words: &[String]) -> String {
    words
        .iter()
        .map(|word| format!("{member}.toLowerCase().includes({})", quoted(word)))
        .collect::<Vec<String>>()
        .join(" || ")
}

/// `ritual-schema.ts deliverTo`.
fn deliver_to(destination: &str, kinds: &HashMap<String, Kind>) -> String {
    if destination == "store" {
        return String::from("return");
    }
    if destination == "drop" {
        return String::from("drop(\"sorted out\")");
    }
    if let Some(key) = destination.strip_prefix("inbox:") {
        return format!("inbox.deliver({})", quoted(key));
    }
    match kinds.get(destination).copied() {
        Some(kind @ (Kind::Slack | Kind::Discord)) => {
            format!("if (!ctx.junk) {}", chat_post(destination, Some(kind)))
        }
        _ => format!("if (!ctx.junk) {}()", endpoint_call(destination)),
    }
}

/// A recipe's `source`, from the fields `buildRecipe` accepted.
fn recipe_source(
    id: &str,
    text: &HashMap<&'static str, String>,
    lists: &HashMap<&'static str, Vec<String>>,
    kinds: &HashMap<String, Kind>,
) -> Option<String> {
    let kind = |name: &str| kinds.get(name).copied();
    let body = match id {
        "slack" | "discord" => {
            let channel = text.get("channel")?;
            format!(
                "if (ctx.junk) return\n{}",
                chat_post(channel, kind(channel))
            )
        }
        "forward" => format!("if (ctx.junk) return\n{}()", endpoint_call(text.get("to")?)),
        "webhook" => format!(
            "if (ctx.junk) return\n{}()",
            endpoint_call(text.get("app")?)
        ),
        "junk-newsletters" => String::from(
            "if (email.headers.has(\"list-unsubscribe\") || email.flags.bulk) junk(\"newsletter\")",
        ),
        "block-senders" => format!(
            "if ({}) block(\"blocked sender\")",
            from_any(lists.get("senders")?)
        ),
        "allow-senders" => format!(
            "if ({}) {{\n  allow()\n  label(\"vip\")\n}}",
            from_any(lists.get("senders")?)
        ),
        "junk-failed-dmarc" => String::from(JUNK_DMARC_EARLIER),
        "label-by-meaning" => format!(
            "{}\nif (asks.match >= 0.7) label({})",
            ask_ai(text.get("meaning")?),
            quoted(text.get("label")?)
        ),
        "alert-by-meaning" => {
            let channel = text.get("channel")?;
            format!(
                "if (ctx.junk) return\n{}\nif (asks.match >= 0.7) {}",
                ask_ai(text.get("meaning")?),
                chat_post(channel, kind(channel))
            )
        }
        "split" => {
            let test = text.get("test")?.as_str();
            let then = deliver_to(text.get("then")?, kinds);
            if test == "always" {
                then
            } else {
                let no_words: Vec<String> = Vec::new();
                let words = lists.get("value").unwrap_or(&no_words);
                let condition = match test {
                    "from" => from_any(words),
                    "subject" => mentions("email.subject", words),
                    "text" => format!(
                        "{} || {}",
                        mentions("email.subject", words),
                        mentions("email.visibleText", words)
                    ),
                    _ => String::from("email.attachments.length > 0"),
                };
                let otherwise = deliver_to(text.get("otherwise")?, kinds);
                format!("if ({condition}) {{\n  {then}\n}} else {{\n  {otherwise}\n}}")
            }
        }
        "split-by-meaning" => format!(
            "{}\nif (asks.match >= 0.7) {{\n  {}\n}} else {{\n  {}\n}}",
            ask_ai(text.get("meaning")?),
            deliver_to(text.get("then")?, kinds),
            deliver_to(text.get("otherwise")?, kinds)
        ),
        _ => return None,
    };
    Some(wrap(&body))
}

/// What `buildRecipe` returns of a recipe it accepts: its fields normalized, and the script it writes.
pub(crate) struct Built {
    pub(crate) params: Vec<(String, Param)>,
    pub(crate) source: String,
}

/// `ritual-schema.ts buildRecipe`: `None` where it answers `ok: false`.
pub(crate) fn build_recipe(
    id: &str,
    params: &[(String, Param)],
    kinds: &HashMap<String, Kind>,
) -> Option<Built> {
    let fields = recipe_fields(id)?;
    if params
        .iter()
        .any(|(name, _)| !fields.iter().any(|field| field.name == name.as_str()))
    {
        return None;
    }
    let given = |name: &str| {
        params
            .iter()
            .find(|(member, _)| member.as_str() == name)
            .map(|(_, value)| value)
    };
    let test = match given("test") {
        Some(Param::Text(test)) => lower(js_trim(test)),
        _ => String::new(),
    };
    let mut text: HashMap<&'static str, String> = HashMap::new();
    let mut lists: HashMap<&'static str, Vec<String>> = HashMap::new();
    let mut out: Vec<(String, Param)> = Vec::new();
    for field in fields {
        let raw = given(field.name);
        match field.kind {
            FieldType::Test => {
                if !SPLIT_TESTS.contains(&test.as_str()) {
                    return None;
                }
                text.insert(field.name, test.clone());
                out.push((field.name.to_owned(), Param::Text(test.clone())));
            }
            FieldType::Words => {
                // always and attachment check nothing in the message's words.
                if test == "always" || test == "attachment" {
                    let filled = match raw {
                        None => false,
                        Some(Param::List(items)) => !items.is_empty(),
                        Some(Param::Text(words)) => !js_trim(words).is_empty(),
                    };
                    if filled {
                        return None;
                    }
                    continue;
                }
                let senders = test == "from";
                let entries = entries_of(raw, senders);
                if entries.is_empty() || entries.len() > 20 {
                    return None;
                }
                let bad = if senders {
                    entries.iter().any(|entry| !sender_entry(entry))
                } else {
                    entries.iter().any(|entry| js_len(entry) > 80)
                };
                if bad {
                    return None;
                }
                lists.insert(field.name, entries.clone());
                out.push((field.name.to_owned(), Param::List(entries)));
            }
            FieldType::Destination => {
                let value = match raw {
                    Some(Param::Text(value)) => lower(js_trim(value)),
                    _ => String::new(),
                };
                // One way only (always) has no otherwise.
                if field.optional && test == "always" {
                    if !value.is_empty() {
                        return None;
                    }
                    continue;
                }
                if value.is_empty() {
                    return None;
                }
                let known = if value == "store" || value == "drop" {
                    true
                } else if value.starts_with("inbox:") {
                    is_inbox_destination(&value)
                } else {
                    is_routing_key(&value) && kinds.contains_key(&value)
                };
                if !known {
                    return None;
                }
                text.insert(field.name, value.clone());
                out.push((field.name.to_owned(), Param::Text(value)));
            }
            FieldType::Senders => {
                let entries = entries_of(raw, true);
                if entries.is_empty()
                    || entries.len() > 100
                    || entries.iter().any(|entry| !sender_entry(entry))
                {
                    return None;
                }
                lists.insert(field.name, entries.clone());
                out.push((field.name.to_owned(), Param::List(entries)));
            }
            FieldType::Slack
            | FieldType::Discord
            | FieldType::Chat
            | FieldType::Forward
            | FieldType::Webhook
            | FieldType::Meaning
            | FieldType::Label => {
                let value = match raw {
                    Some(Param::Text(value)) => js_trim(value),
                    _ => "",
                };
                if value.is_empty() {
                    return None;
                }
                let accepted = match field.kind {
                    FieldType::Label => {
                        let label = lower(value);
                        if !is_label(&label) {
                            return None;
                        }
                        label
                    }
                    FieldType::Meaning => {
                        let meaning = meaning_of(value);
                        if !(3..=120).contains(&js_len(&meaning)) {
                            return None;
                        }
                        meaning
                    }
                    endpoint => {
                        let found = if is_routing_key(value) {
                            kinds.get(value).copied()
                        } else {
                            None
                        };
                        let fits = matches!(
                            (endpoint, found),
                            (FieldType::Slack, Some(Kind::Slack))
                                | (FieldType::Discord, Some(Kind::Discord))
                                | (FieldType::Chat, Some(Kind::Slack | Kind::Discord))
                                | (FieldType::Forward, Some(Kind::Forward))
                                | (FieldType::Webhook, Some(Kind::Webhook))
                        );
                        if !fits {
                            return None;
                        }
                        value.to_owned()
                    }
                };
                text.insert(field.name, accepted.clone());
                out.push((field.name.to_owned(), Param::Text(accepted)));
            }
        }
    }
    let source = recipe_source(id, &text, &lists, kinds)?;
    Some(Built {
        params: out,
        source,
    })
}

/// `ritual-schema.ts recipeWrote`: whether a stored source is what the recipe writes, now or under an earlier name.
fn recipe_wrote(built: &str, source: &str) -> bool {
    const EARLIER: [(&str, &str); 2] = [
        ("const asks = decisions(", "const asks = omens("),
        (JUNK_DMARC_WRAPPED, JUNK_DMARC_EARLIER),
    ];
    source == built
        || EARLIER
            .iter()
            .any(|(now, then)| built.contains(*now) && source == built.replacen(*now, then, 1))
}

/// `routes.ts normalize`: a rule keeps its recipe only while its source is what the recipe writes; `enabled` is
/// stored only when false. `kinds` is the workspace's endpoints when a rule has a recipe.
fn normalize(mut config: Config, kinds: Option<&HashMap<String, Kind>>) -> Config {
    for ritual in &mut config.rituals {
        let kept = match (ritual.recipe.take(), kinds) {
            (Some(recipe), Some(kinds)) => build_recipe(&recipe.id, &recipe.params, kinds)
                .filter(|built| recipe_wrote(&built.source, &ritual.source))
                .map(|built| RecipeRef {
                    id: recipe.id,
                    params: built.params,
                }),
            _ => None,
        };
        ritual.recipe = kept;
        if ritual.enabled != Some(false) {
            ritual.enabled = None;
        }
    }
    config
}

// ---------- the plan (api/src/rituals/pipeline.ts compileConfig) ----------

/// `api/src/rituals/engine.ts CallSite`.
#[derive(Debug, Deserialize)]
pub(crate) struct Site {
    #[serde(rename = "ref")]
    pub(crate) reference: String,
    #[serde(default)]
    pub(crate) line: u64,
    #[serde(default)]
    pub(crate) column: u64,
    pub(crate) args: Option<u64>,
    pub(crate) fields: Option<Vec<String>>,
}

/// `api/src/rituals/engine.ts ListSite`.
#[derive(Debug, Deserialize)]
pub(crate) struct ListSite {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) line: u64,
    #[serde(default)]
    pub(crate) column: u64,
}

/// `api/src/rituals/engine.ts Omen`: what `save` reads of one.
#[derive(Debug, Deserialize)]
pub(crate) struct Omen {
    pub(crate) prompt: Option<String>,
}

/// `api/src/rituals/engine.ts RitualIR` without its instruction tree.
#[derive(Debug, Deserialize)]
pub(crate) struct IrMeta {
    pub(crate) refs: Vec<String>,
    pub(crate) omens: BTreeMap<String, Omen>,
    pub(crate) sites: Vec<Site>,
    pub(crate) lists: Vec<ListSite>,
}

/// A rule's compiled form as the saved plan holds it.
#[derive(Debug)]
pub(crate) struct Ir {
    pub(crate) meta: IrMeta,
    /// `JSON.stringify` of it, but for the order of an object's members.
    pub(crate) json: String,
}

/// `JSON.stringify(JSON.parse(text))` of the text Postgres writes jsonb as, members in Postgres's order: nothing
/// between tokens, strings as written, and numbers as JavaScript writes them. A compiled rule nests as deep as its
/// source does, so this reads it without a stack.
fn js_compact(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    while let Some(byte) = bytes.get(at).copied() {
        match byte {
            b' ' | b'\t' | b'\n' | b'\r' => at += 1,
            b'"' => {
                let start = at;
                at += 1;
                loop {
                    match *bytes.get(at)? {
                        b'"' => break,
                        b'\\' => at += 2,
                        _ => at += 1,
                    }
                }
                at += 1;
                out.push_str(text.get(start..at)?);
            }
            b'-' | b'0'..=b'9' => {
                let start = at;
                while bytes.get(at).is_some_and(|digit| {
                    digit.is_ascii_digit() || matches!(digit, b'-' | b'+' | b'.' | b'e' | b'E')
                }) {
                    at += 1;
                }
                let number: f64 = text.get(start..at)?.parse().ok()?;
                out.push_str(&js_number(number)?);
            }
            _ if byte.is_ascii() => {
                out.push(char::from(byte));
                at += 1;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// `JSON.stringify` of a list of strings.
fn list_json(items: &[String]) -> Result<String, Failure> {
    serde_json::to_string(items).map_err(|_| Failure::internal())
}

/// `JSON.stringify` of the sender lists, in JavaScript's order.
fn lists_json(lists: &[(String, Vec<String>)]) -> Result<String, Failure> {
    let mut out = String::from("{");
    for (position, (name, entries)) in lists.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&quoted(name));
        out.push(':');
        out.push_str(&list_json(entries)?);
    }
    out.push('}');
    Ok(out)
}

/// `JSON.stringify` of attachments: under the stored name of their rule (`ritual`), or the public one (`rule`).
fn bindings_json<'a>(
    bindings: impl Iterator<Item = &'a Binding>,
    rule: &str,
) -> Result<String, Failure> {
    let mut rows: Vec<String> = Vec::new();
    for binding in bindings {
        let mut object = Object::open();
        object
            .member(rule, &binding.ritual)
            .ok_or_else(Failure::internal)?;
        object
            .member("target", &binding.target)
            .ok_or_else(Failure::internal)?;
        object
            .member("continue", &binding.next)
            .ok_or_else(Failure::internal)?;
        rows.push(object.close());
    }
    Ok(format!("[{}]", rows.join(",")))
}

/// `JSON.stringify` of a recipe's fields, in the order `buildRecipe` wrote them.
fn params_json(params: &[(String, Param)]) -> Result<String, Failure> {
    let mut out = String::from("{");
    for (position, (name, value)) in params.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&quoted(name));
        out.push(':');
        match value {
            Param::Text(text) => out.push_str(&quoted(text)),
            Param::List(items) => out.push_str(&list_json(items)?),
        }
    }
    out.push('}');
    Ok(out)
}

/// `JSON.stringify` of a rule, in `Ritual`'s order: key, source, recipe, enabled.
fn ritual_json(ritual: &Ritual) -> Result<String, Failure> {
    let mut object = Object::open();
    object
        .member("key", &ritual.key)
        .ok_or_else(Failure::internal)?;
    object
        .member("source", &ritual.source)
        .ok_or_else(Failure::internal)?;
    if let Some(recipe) = &ritual.recipe {
        let mut reference = Object::open();
        reference
            .member("id", &recipe.id)
            .ok_or_else(Failure::internal)?;
        reference.raw("params", &params_json(&recipe.params)?);
        object.raw("recipe", &reference.close());
    }
    if let Some(enabled) = ritual.enabled {
        object
            .member("enabled", &enabled)
            .ok_or_else(Failure::internal)?;
    }
    Ok(object.close())
}

/// `JSON.stringify` of a config: as stored (`rituals`, and attachments that name their `ritual`), or under the
/// public names (`pipeline.ts asRules`).
pub(crate) fn config_json(config: &Config, public: bool) -> Result<String, Failure> {
    let rules = config
        .rituals
        .iter()
        .map(ritual_json)
        .collect::<Result<Vec<String>, Failure>>()?;
    let mut object = Object::open();
    object.raw(
        if public { "rules" } else { "rituals" },
        &format!("[{}]", rules.join(",")),
    );
    object.raw(
        "attachments",
        &bindings_json(
            config.attachments.iter(),
            if public { "rule" } else { "ritual" },
        )?,
    );
    object.raw("senderLists", &lists_json(&config.sender_lists)?);
    object.raw("evaluateDomains", &list_json(&config.evaluate_domains)?);
    object.raw("evaluateRoutes", &list_json(&config.evaluate_routes)?);
    Ok(object.close())
}

/// The rules a config compiles to, from the saved plan, and the attachments that run.
struct Compiled<'a> {
    /// Each rule's compiled form, in the order JavaScript lists `Programs.rituals`.
    rituals: Vec<(&'a str, &'a Ir)>,
    /// `Programs.attachments`: those of rules that are not turned off.
    running: Vec<&'a Binding>,
}

/// `JSON.stringify` of `pipeline.ts Programs`: with `refs` alone as `compileConfig` measures it, or with what
/// `analyze` and `save` add (`types`, `owners`).
fn plan_json(
    compiled: &Compiled<'_>,
    config: &Config,
    refs: &str,
    resolved: Option<(&str, &str)>,
) -> Result<String, Failure> {
    let mut rituals = String::from("{");
    for (position, (key, ir)) in compiled.rituals.iter().enumerate() {
        if position > 0 {
            rituals.push(',');
        }
        rituals.push_str(&quoted(key));
        rituals.push(':');
        rituals.push_str(&ir.json);
    }
    rituals.push('}');
    let mut object = Object::open();
    object.raw("rituals", &rituals);
    object.raw(
        "attachments",
        &bindings_json(compiled.running.iter().copied(), "ritual")?,
    );
    object.raw("evaluateDomains", &list_json(&config.evaluate_domains)?);
    object.raw("evaluateRoutes", &list_json(&config.evaluate_routes)?);
    object.raw("senderLists", &lists_json(&config.sender_lists)?);
    object.raw("refs", refs);
    if let Some((types, owners)) = resolved {
        object.raw("types", types);
        object.raw("owners", owners);
    }
    Ok(object.close())
}

/// `pipeline.ts compileConfig`, with each rule's compiled form taken from the saved plan: a rule that isn't saved
/// with this source, or that the plan has no compiled form of, was TypeScript's when the key was charged, so a
/// concurrent change brought it here (`raced`).
#[cfg(test)]
fn compile<'a>(
    config: &'a Config,
    prior: Option<&Config>,
    plans: &'a HashMap<String, Ir>,
) -> Result<Compiled<'a>, Failure> {
    compile_with_extra(config, prior, plans, None)
}

fn compile_with_extra<'a>(
    config: &'a Config,
    prior: Option<&Config>,
    plans: &'a HashMap<String, Ir>,
    extra: Option<&'a HashMap<String, Ir>>,
) -> Result<Compiled<'a>, Failure> {
    let bytes: usize = config
        .rituals
        .iter()
        .map(|ritual| ritual.source.len())
        .sum();
    if bytes > PLAN_MAX_BYTES {
        let over = at(
            "",
            String::from("Workspace rule sources exceed 256 KiB."),
            None,
            1,
            1,
        );
        return Err(invalid_rules("RULE_INVALID", &[over]));
    }
    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let mut compiled: Vec<(&'a str, &'a Ir)> = Vec::new();
    for ritual in &config.rituals {
        if compiled.iter().any(|(key, _)| *key == ritual.key.as_str()) {
            diagnostics.push(at(
                &ritual.key,
                format!("Two rules use the key {}.", ritual.key),
                Some(String::from("Keys must be unique.")),
                1,
                1,
            ));
            continue;
        }
        let ir = if let Some(fresh) = extra.and_then(|map| map.get(&ritual.key)) {
            fresh
        } else {
            let unchanged = prior
                .and_then(|saved| saved.rituals.iter().find(|other| other.key == ritual.key))
                .is_some_and(|saved| saved.source == ritual.source);
            let Some(ir) = plans.get(&ritual.key).filter(|_| unchanged) else {
                return Err(raced());
            };
            ir
        };
        compiled.push((ritual.key.as_str(), ir));
    }
    let rituals = js_order(compiled);
    let list_names: Vec<&str> = config
        .sender_lists
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    for (name, ir) in &rituals {
        for list in &ir.meta.lists {
            if list_names.contains(&list.name.as_str()) {
                continue;
            }
            let hint = match closest(&list.name, &list_names) {
                Some(guess) => format!("Did you mean \"{guess}\"?"),
                None => String::from(
                    "Add it to senderLists, for example { \"vip\": [\"ceo@example.com\", \"@partner.com\"] }.",
                ),
            };
            diagnostics.push(at(
                name,
                format!("No sender list named {}.", list.name),
                Some(hint),
                list.line,
                list.column,
            ));
        }
    }
    let known: Vec<&str> = rituals
        .iter()
        .map(|(key, _)| *key)
        .chain(config.rituals.iter().map(|ritual| ritual.key.as_str()))
        .collect();
    // A rule turned off keeps its attachments in the config; the plan leaves them out, so it never runs.
    let off: HashSet<&str> = config
        .rituals
        .iter()
        .filter(|ritual| ritual.enabled == Some(false))
        .map(|ritual| ritual.key.as_str())
        .collect();
    let running: Vec<&'a Binding> = config
        .attachments
        .iter()
        .filter(|binding| !off.contains(binding.ritual.as_str()))
        .collect();
    let mut prompts: HashSet<Option<&str>> = HashSet::new();
    for binding in &running {
        if let Some((_, ir)) = rituals
            .iter()
            .find(|(key, _)| *key == binding.ritual.as_str())
        {
            prompts.extend(ir.meta.omens.values().map(|omen| omen.prompt.as_deref()));
        }
    }
    if prompts.len() > 10
        && (!config.evaluate_domains.is_empty() || !config.evaluate_routes.is_empty())
    {
        diagnostics.push(at(
            "",
            String::from(
                "Opted-in attachments may reference at most ten distinct decision questions in total.",
            ),
            None,
            1,
            1,
        ));
    }
    for binding in &config.attachments {
        if !known.contains(&binding.ritual.as_str()) {
            let hint =
                closest(&binding.ritual, &known).map(|guess| format!("Did you mean {guess}?"));
            diagnostics.push(at(
                &binding.ritual,
                format!(
                    "Attachment to {} names rule {}, which does not exist.",
                    binding.target, binding.ritual
                ),
                hint,
                1,
                1,
            ));
            continue;
        }
        let same = config
            .attachments
            .iter()
            .filter(|other| other.target == binding.target && other.ritual == binding.ritual)
            .count();
        if same > 1 {
            diagnostics.push(at(
                &binding.ritual,
                format!(
                    "{} is attached to {} twice.",
                    binding.ritual, binding.target
                ),
                None,
                1,
                1,
            ));
        }
        let on_target = config
            .attachments
            .iter()
            .filter(|other| other.target == binding.target)
            .count();
        if on_target > RITUALS_PER_ADDRESS {
            diagnostics.push(at(
                &binding.ritual,
                format!(
                    "{} has more than {RITUALS_PER_ADDRESS} rules attached.",
                    binding.target
                ),
                Some(format!(
                    "Combine them, or attach at most {RITUALS_PER_ADDRESS} per inbox or address."
                )),
                1,
                1,
            ));
        }
    }
    if !diagnostics.is_empty() {
        let mut seen: HashSet<String> = HashSet::new();
        let unique: Vec<Diagnostic> = diagnostics
            .into_iter()
            .filter(|diagnostic| seen.insert(format_diagnostic(diagnostic)))
            .take(50)
            .collect();
        return Err(invalid_rules("RULE_INVALID", &unique));
    }
    let compiled = Compiled { rituals, running };
    if plan_json(&compiled, config, "{}", None)?.len() > PLAN_MAX_BYTES {
        let over = at(
            "",
            String::from("The workspace rule plan exceeds 256 KiB."),
            Some(String::from("Shorten rules or sender lists.")),
            1,
            1,
        );
        return Err(invalid_rules("RULE_INVALID", &[over]));
    }
    Ok(compiled)
}

// ---------- save (api/src/rituals/routes.ts) ----------

/// `routes.ts bindingKey`.
fn binding_key(binding: &Binding) -> String {
    format!("attachment:{}:{}", binding.target, binding.ritual)
}

/// `save`'s `parts`: what each part of a config is, by the name its owner is kept under.
fn parts(config: &Config) -> Result<BTreeMap<String, String>, Failure> {
    let mut all: BTreeMap<String, String> = BTreeMap::new();
    for ritual in &config.rituals {
        all.insert(format!("ritual:{}", ritual.key), ritual.source.clone());
    }
    for binding in &config.attachments {
        all.insert(binding_key(binding), binding.next.to_string());
    }
    for (name, entries) in &config.sender_lists {
        all.insert(format!("list:{name}"), list_json(entries)?);
    }
    for domain in &config.evaluate_domains {
        all.insert(format!("domain:{domain}"), domain.clone());
    }
    for route in &config.evaluate_routes {
        all.insert(format!("route:{route}"), route.clone());
    }
    Ok(all)
}

/// `save`'s owners for an API key (no approval): a part that is as it was keeps its owner, a changed one has none.
fn owners_of(
    before: Option<&BTreeMap<String, String>>,
    after: &BTreeMap<String, String>,
    saved: Option<&Map<String, Value>>,
) -> Map<String, Value> {
    let mut owners = Map::new();
    for (name, value) in after {
        let kept = before.and_then(|parts| parts.get(name)) == Some(value);
        let owner = if kept {
            saved
                .and_then(|owners| owners.get(name))
                .cloned()
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        owners.insert(name.clone(), owner);
    }
    owners
}

/// The saved config row `save` locks.
struct Prior {
    config: Config,
    owners: Map<String, Value>,
}

/// `save`'s lock on the saved config. One `RitualConfig` refuses is not this server's to save over.
async fn load_prior(tx: &mut WriteTx<'_>, workspace: &str) -> Result<Option<Prior>, Failure> {
    let rows = tx.query(&PRIOR, &[&workspace]).await.map_err(db_error)?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let config: String = column(row, "config")?;
    let owners: String = column(row, "owners")?;
    let config = stored_config(&config).ok_or_else(raced)?;
    let owners = match serde_json::from_str::<Value>(&owners) {
        Ok(Value::Object(owners)) => owners,
        _ => Map::new(),
    };
    Ok(Some(Prior { config, owners }))
}

/// The saved plan's compiled rules, by key. One the compiler would not write now is left out.
pub(crate) async fn load_plans(
    tx: &mut WriteTx<'_>,
    workspace: &str,
) -> Result<HashMap<String, Ir>, Failure> {
    let rows = tx.query(&PLANS, &[&workspace]).await.map_err(db_error)?;
    let mut all: HashMap<String, Ir> = HashMap::with_capacity(rows.len());
    for row in &rows {
        let key: String = column(row, "key")?;
        let ir: String = column(row, "ir")?;
        let meta: Option<String> = column(row, "meta")?;
        let meta = meta.and_then(|meta| serde_json::from_str::<IrMeta>(&meta).ok());
        if let (Some(meta), Some(json)) = (meta, js_compact(&ir)) {
            all.insert(key, Ir { meta, json });
        }
    }
    Ok(all)
}

/// `routes.ts endpointKinds`: endpoint name to type in this workspace.
pub(crate) async fn endpoint_kinds(
    tx: &mut WriteTx<'_>,
    workspace: &str,
) -> Result<HashMap<String, Kind>, Failure> {
    let rows = tx
        .query(&ENDPOINT_KINDS, &[&workspace])
        .await
        .map_err(db_error)?;
    let mut kinds: HashMap<String, Kind> = HashMap::with_capacity(rows.len());
    for row in &rows {
        let name: String = column(row, "name")?;
        let kind: String = column(row, "kind")?;
        kinds.insert(name, Kind::of(&kind));
    }
    Ok(kinds)
}

/// `routes.ts ownOptIns`: the opt-ins the saved config doesn't name are this workspace's routes and receiving hosts.
async fn own_opt_ins(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    config: &Config,
    saved: Option<&Config>,
) -> Result<(), Failure> {
    let routes: Vec<&str> = config
        .evaluate_routes
        .iter()
        .filter(|route| !saved.is_some_and(|saved| saved.evaluate_routes.contains(*route)))
        .map(String::as_str)
        .collect();
    let domains: Vec<&str> = config
        .evaluate_domains
        .iter()
        .filter(|domain| !saved.is_some_and(|saved| saved.evaluate_domains.contains(*domain)))
        .map(String::as_str)
        .collect();
    if routes.is_empty() && domains.is_empty() {
        return Ok(());
    }
    let routes = serde_json::to_string(&routes).map_err(|_| Failure::internal())?;
    let domains = serde_json::to_string(&domains).map_err(|_| Failure::internal())?;
    let rows = tx
        .query(&OPT_INS, &[&workspace, &routes, &domains])
        .await
        .map_err(db_error)?;
    let Some(row) = rows.first() else {
        return Ok(());
    };
    let route: Option<String> = column(row, "route")?;
    let domain: Option<String> = column(row, "domain")?;
    if let Some(route) = route.filter(|route| !route.is_empty()) {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "UNKNOWN_ROUTE",
            format!("No route {route} in this workspace."),
            Some("evaluateRoutes"),
        ));
    }
    if let Some(domain) = domain.filter(|domain| !domain.is_empty()) {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "UNKNOWN_DOMAIN",
            format!("No receiving domain {domain} in this workspace."),
            Some("evaluateDomains"),
        ));
    }
    Ok(())
}

/// `routes.ts unknownTarget`: a rule target this workspace doesn't have, refused with the ones it can use.
pub(crate) async fn unknown_target(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    target: &str,
) -> Result<Failure, Failure> {
    unknown_target_field(tx, workspace, target, "attachments").await
}

pub(crate) async fn unknown_target_field(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    target: &str,
    field: &'static str,
) -> Result<Failure, Failure> {
    let rows = tx
        .query(&TARGETS_LISTED, &[&workspace])
        .await
        .map_err(db_error)?;
    let mut valid: Vec<String> = Vec::with_capacity(rows.len());
    let mut details: Vec<Value> = Vec::with_capacity(rows.len());
    let mut total: i32 = 0;
    for (position, row) in rows.iter().enumerate() {
        let address: String = column(row, "address")?;
        let inbox: String = column(row, "mailbox_id")?;
        if position == 0 {
            total = column(row, "total")?;
        }
        valid.push(format!("{address} ({inbox})"));
        details.push(json!({ "address": address, "inboxId": inbox }));
    }
    let more = i64::from(total) - i64::try_from(rows.len()).unwrap_or(i64::MAX);
    let message = if rows.is_empty() {
        format!(
            "No receiving inbox or address {target} in this workspace, and it has none yet. Create one with POST /v1/inbound/addresses or POST /v1/inboxes first."
        )
    } else {
        let rest = if more > 0 {
            format!(", or {more} more (GET /v1/inbound/addresses)")
        } else {
            String::new()
        };
        format!(
            "No receiving inbox or address {target} in this workspace. Use one of: {}{rest}.",
            valid.join(", ")
        )
    };
    let mut failure = refusal(
        StatusCode::UNPROCESSABLE_ENTITY,
        "UNKNOWN_TARGET",
        message,
        Some(field),
    );
    failure.details = Some(Box::new(Details::Json(Value::Array(details))));
    Ok(failure)
}

/// What a reference of a rule resolved to.
struct Resolved {
    kind: String,
    ready: bool,
}

/// `routes.ts analyze`'s check of one endpoint call against the type of the endpoint it names
/// (`ritual-schema.ts endpointPayloads`): the arguments it takes and the one member of its record.
fn call_problem(site: &Site, name: &str, kind: &str) -> Option<(String, String)> {
    let (least, most, member, signature) = match kind {
        "slack" => (1, 1, Some("text"), "({ text })"),
        "discord" => (1, 1, Some("content"), "({ content })"),
        "forward" => (0, 0, None, "()"),
        _ => return None,
    };
    let other_members = match (member, &site.fields) {
        (Some(member), Some(fields)) => {
            fields.len() != 1 || fields.first().map(String::as_str) != Some(member)
        }
        _ => false,
    };
    let miscounted = site.args.is_some_and(|args| args < least || args > most);
    if !miscounted && !other_members {
        return None;
    }
    let call = endpoint_call(name);
    let hint = match member {
        Some(member) => format!("Pass one record with a {member} field."),
        None => String::from("A forward sends this message itself; it takes no payload."),
    };
    Some((
        format!("{call} is a {kind} endpoint: call it as {call}{signature}."),
        hint,
    ))
}

/// `routes.ts analyze` after `compileConfig`: resolves endpoint and inbox names to IDs and checks every call
/// against its endpoint's type. Answers `Programs.refs` and `Programs.types`, as JSON.
///
/// Every rule here is saved as it was (`compile`), so an inbox deleted since and a forward its recipient declined
/// since pass, as TypeScript lets them for an unchanged rule.
async fn analyze(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    compiled: &Compiled<'_>,
    changed: &HashSet<&str>,
) -> Result<(String, String), Failure> {
    let mut refs: Vec<&str> = Vec::new();
    for (_, ir) in &compiled.rituals {
        for reference in &ir.meta.refs {
            if !refs.contains(&reference.as_str()) {
                refs.push(reference.as_str());
            }
        }
    }
    let mut by_ref: HashMap<String, Resolved> = HashMap::new();
    let mut ids = Map::new();
    let mut types = Map::new();
    if !refs.is_empty() {
        let wanted = serde_json::to_string(&refs).map_err(|_| Failure::internal())?;
        let rows = tx
            .query(&REFS_RESOLVE, &[&workspace, &wanted])
            .await
            .map_err(db_error)?;
        for row in &rows {
            let reference: String = column(row, "ref")?;
            let id: String = column(row, "id")?;
            let kind: String = column(row, "kind")?;
            let ready: bool = column(row, "ready")?;
            ids.insert(reference.clone(), Value::String(id));
            types.insert(reference.clone(), Value::String(kind.clone()));
            by_ref.insert(reference, Resolved { kind, ready });
        }
    }
    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let mut endpoints: Option<Vec<String>> = None;
    let mut inboxes: Option<Vec<String>> = None;
    for (ritual, ir) in &compiled.rituals {
        let is_changed = changed.contains(ritual);
        for site in &ir.meta.sites {
            let name = site
                .reference
                .split_once(':')
                .map_or(site.reference.as_str(), |(_, name)| name);
            let Some(found) = by_ref.get(&site.reference) else {
                if site.reference.starts_with("inbox:") {
                    if !is_changed {
                        continue;
                    }
                    let names = match inboxes.take() {
                        Some(names) => names,
                        None => {
                            let rows = tx
                                .query(&INBOX_NAMES, &[&workspace])
                                .await
                                .map_err(db_error)?;
                            rows.iter()
                                .map(|row| column::<String>(row, "key"))
                                .collect::<Result<Vec<String>, Failure>>()?
                        }
                    };
                    let options: Vec<&str> = names.iter().map(String::as_str).collect();
                    let hint = match closest(name, &options) {
                        Some(guess) => format!("Did you mean inbox.deliver(\"{guess}\")?"),
                        None => String::from(
                            "Give the inbox a key with updateInboundAddress, or use one listed by listInboundAddresses.",
                        ),
                    };
                    diagnostics.push(at(
                        ritual,
                        format!("No inbox has the key {name}."),
                        Some(hint),
                        site.line,
                        site.column,
                    ));
                    inboxes = Some(names);
                    continue;
                }
                let names = match endpoints.take() {
                    Some(names) => names,
                    None => {
                        let rows = tx
                            .query(&ENDPOINT_NAMES, &[&workspace])
                            .await
                            .map_err(db_error)?;
                        rows.iter()
                            .map(|row| column::<String>(row, "name"))
                            .collect::<Result<Vec<String>, Failure>>()?
                    }
                };
                let options: Vec<&str> = names.iter().map(String::as_str).collect();
                let hint = match closest(name, &options) {
                    Some(guess) => format!("Did you mean {}?", endpoint_call(guess)),
                    None => String::from(
                        "Create it first with createEndpoint (type slack, discord, webhook or forward).",
                    ),
                };
                diagnostics.push(at(
                    ritual,
                    format!("No endpoint named {name}."),
                    Some(hint),
                    site.line,
                    site.column,
                ));
                endpoints = Some(names);
                continue;
            };
            if !found.ready {
                if is_changed {
                    diagnostics.push(at(
                        ritual,
                        format!(
                            "{} is a forward its recipient declined or stopped.",
                            endpoint_call(name)
                        ),
                        Some(String::from(
                            "A new request is possible 30 days after; getEndpoint shows its status.",
                        )),
                        site.line,
                        site.column,
                    ));
                }
                continue;
            }
            if let Some((message, hint)) = call_problem(site, name, &found.kind) {
                diagnostics.push(at(ritual, message, Some(hint), site.line, site.column));
            }
        }
    }
    if !diagnostics.is_empty() {
        return Err(invalid_rules("UNKNOWN_ENDPOINT", &diagnostics));
    }
    let ids = serde_json::to_string(&ids).map_err(|_| Failure::internal())?;
    let types = serde_json::to_string(&types).map_err(|_| Failure::internal())?;
    Ok((ids, types))
}

/// What `save` saved: the version and the config as stored.
pub(crate) struct Saved {
    pub(crate) version: i32,
    pub(crate) config: Config,
}

/// `routes.ts save` for an API key: the rule config as the next version.
async fn save(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    input: Config,
    version: i32,
) -> Result<Saved, Failure> {
    save_with_extra(tx, key, input, version, HashMap::new()).await
}

/// `routes.ts save` with caller-supplied compiled `Ir` entries for newly created or rewritten rules
/// (used by R6b `createRuleFromRecipe` / `updateRuleFromRecipe`).
pub(crate) async fn save_with_extra(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    input: Config,
    version: i32,
    extra: HashMap<String, Ir>,
) -> Result<Saved, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let prior = load_prior(tx, workspace).await?;
    let kinds = if input.rituals.iter().any(|ritual| ritual.recipe.is_some()) {
        Some(endpoint_kinds(tx, workspace).await?)
    } else {
        None
    };
    let mut config = normalize(input, kinds.as_ref());
    own_opt_ins(
        tx,
        workspace,
        &config,
        prior.as_ref().map(|prior| &prior.config),
    )
    .await?;
    // Attachments to an address deleted since don't block a save: the saved ones are dropped; a new attachment to
    // a missing address is still refused.
    let saved: HashSet<String> = prior
        .as_ref()
        .map(|prior| prior.config.attachments.iter().map(binding_key).collect())
        .unwrap_or_default();
    let mut kept: Vec<&str> = Vec::new();
    for binding in &config.attachments {
        if saved.contains(&binding_key(binding)) && !kept.contains(&binding.target.as_str()) {
            kept.push(binding.target.as_str());
        }
    }
    let mut gone: HashSet<String> = HashSet::new();
    if !kept.is_empty() {
        let targets = serde_json::to_string(&kept).map_err(|_| Failure::internal())?;
        let rows = tx
            .query(&TARGETS_GONE, &[&workspace, &targets])
            .await
            .map_err(db_error)?;
        for row in &rows {
            gone.insert(column::<String>(row, "t")?);
        }
    }
    if !gone.is_empty() {
        config.attachments.retain(|binding| {
            !(gone.contains(&binding.target) && saved.contains(&binding_key(binding)))
        });
    }
    let plans = load_plans(tx, workspace).await?;
    let compiled = compile_with_extra(
        &config,
        prior.as_ref().map(|prior| &prior.config),
        &plans,
        Some(&extra),
    )?;
    let changed: HashSet<&str> = config
        .rituals
        .iter()
        .filter(|ritual| {
            !prior
                .as_ref()
                .and_then(|saved| {
                    saved
                        .config
                        .rituals
                        .iter()
                        .find(|other| other.key == ritual.key)
                })
                .is_some_and(|saved| saved.source == ritual.source)
        })
        .map(|ritual| ritual.key.as_str())
        .collect();
    let (refs, types) = analyze(tx, workspace, &compiled, &changed).await?;
    let targets: Vec<&str> = config
        .attachments
        .iter()
        .map(|binding| binding.target.as_str())
        .collect();
    if !targets.is_empty() {
        let targets = serde_json::to_string(&targets).map_err(|_| Failure::internal())?;
        let rows = tx
            .query(&TARGET_UNKNOWN, &[&workspace, &targets])
            .await
            .map_err(db_error)?;
        if let Some(row) = rows.first() {
            let target: String = column(row, "t")?;
            return Err(unknown_target(tx, workspace, &target).await?);
        }
    }
    let next = version.checked_add(1).ok_or_else(Failure::internal)?;
    let before = match &prior {
        Some(prior) => Some(parts(&prior.config)?),
        None => None,
    };
    let owners = owners_of(
        before.as_ref(),
        &parts(&config)?,
        prior.as_ref().map(|prior| &prior.owners),
    );
    let owners = serde_json::to_string(&owners).map_err(|_| Failure::internal())?;
    let stored = config_json(&config, false)?;
    let plan = if compiled.running.is_empty() {
        None
    } else {
        Some(plan_json(
            &compiled,
            &config,
            &refs,
            Some((&types, &owners)),
        )?)
    };
    tx.query(&STATE_UPSERT, &[&workspace, &next])
        .await
        .map_err(db_error)?;
    tx.query(
        &CONFIG_UPSERT,
        &[&workspace, &next, &stored, &plan, &owners],
    )
    .await
    .map_err(db_error)?;
    tx.query(&ROUTING_VERSION_INSERT, &[&workspace, &next, &key.id])
        .await
        .map_err(db_error)?;
    tx.query(&RULE_VERSION_INSERT, &[&workspace, &next, &stored, &key.id])
        .await
        .map_err(db_error)?;
    let retired = next.saturating_sub(256);
    tx.query(&RULE_VERSIONS_PRUNE, &[&workspace, &retired])
        .await
        .map_err(db_error)?;
    tx.query(&ROUTING_VERSIONS_PRUNE, &[&workspace, &retired])
        .await
        .map_err(db_error)?;
    Ok(Saved {
        version: next,
        config,
    })
}

// ---------- the six writes ----------

/// `routes.ts current`: the routing version, and the saved config as Postgres writes it.
pub(crate) async fn current(
    tx: &mut WriteTx<'_>,
    workspace: &str,
) -> Result<(i32, Option<String>), Failure> {
    let rows = tx.query(&CURRENT, &[&workspace]).await.map_err(db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    Ok((column(row, "version")?, column(row, "config")?))
}

/// `RitualConfig.parse` of the saved config, or of `{}` for a workspace with none. One it refuses is not this
/// server's to change.
pub(crate) fn saved_config(text: Option<&str>) -> Result<Config, Failure> {
    match text {
        None => Ok(Config::default()),
        Some(text) => stored_config(text).ok_or_else(raced),
    }
}

/// restoreRuleVersion's 404 for a version that is not retained.
fn not_retained() -> Failure {
    refusal(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        "Version no longer retained.",
        None,
    )
}

/// restoreRuleVersion's retained version, read before `edit` (`routes.ts:335`).
async fn version_config(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    version: u64,
) -> Result<String, Failure> {
    // Versions are Postgres integers: a larger one cannot exist.
    let version = i32::try_from(version).map_err(|_| not_retained())?;
    let rows = tx
        .query(&VERSION_CONFIG, &[&workspace, &version])
        .await
        .map_err(db_error)?;
    let row = rows.first().ok_or_else(not_retained)?;
    column(row, "config")
}

/// The config a write asks for, from the saved one (`edit`'s `change`).
fn changed(cmd: &Command, saved: Option<&str>, restored: Option<&str>) -> Result<Config, Failure> {
    match cmd {
        Command::Apply { config, .. } => Ok((**config).clone()),
        Command::Attach { attachments, .. } => {
            let mut config = saved_config(saved)?;
            config.attachments.clone_from(attachments);
            Ok(config)
        }
        Command::Decisions {
            evaluate_domains,
            evaluate_routes,
            ..
        } => {
            let mut config = saved_config(saved)?;
            config.evaluate_domains.clone_from(evaluate_domains);
            config.evaluate_routes.clone_from(evaluate_routes);
            Ok(config)
        }
        Command::Restore { .. } => {
            let restored = restored.ok_or_else(Failure::internal)?;
            stored_config(restored).ok_or_else(raced)
        }
        Command::Delete { key, .. } => {
            let mut config = saved_config(saved)?;
            config.rituals.retain(|ritual| ritual.key != *key);
            config.attachments.retain(|binding| binding.ritual != *key);
            Ok(config)
        }
        Command::Update { key, enabled, .. } => {
            let mut config = saved_config(saved)?;
            let mut found = false;
            for ritual in &mut config.rituals {
                if ritual.key == *key {
                    ritual.enabled = Some(*enabled);
                    found = true;
                }
            }
            if !found {
                return Err(refusal(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "Rule not found.",
                    None,
                ));
            }
            Ok(config)
        }
    }
}

/// `routes.ts counts`.
fn counts(after: &mut Map<String, Value>, config: &Config) {
    after.insert("rituals".to_owned(), json!(config.rituals.len()));
    after.insert("attachments".to_owned(), json!(config.attachments.len()));
    after.insert("senderLists".to_owned(), json!(config.sender_lists.len()));
}

/// A write's audit row: its action, what it is about (a rule, or the workspace's rules) and what it saved, never
/// a rule's source.
fn audited<'a>(
    cmd: &'a Command,
    workspace: &'a str,
    saved: &Saved,
) -> (&'static str, &'static str, &'a str, Map<String, Value>) {
    let config = &saved.config;
    let mut after = Map::new();
    after.insert("version".to_owned(), json!(saved.version));
    match cmd {
        Command::Apply { .. } => {
            counts(&mut after, config);
            ("ritual.apply", "rituals", workspace, after)
        }
        Command::Attach { .. } => {
            let mut rituals: Vec<&str> = Vec::new();
            for binding in &config.attachments {
                if !rituals.contains(&binding.ritual.as_str()) {
                    rituals.push(binding.ritual.as_str());
                }
            }
            after.insert("attachments".to_owned(), json!(config.attachments.len()));
            after.insert("rituals".to_owned(), json!(rituals));
            ("ritual.attach", "rituals", workspace, after)
        }
        Command::Decisions { .. } => {
            after.insert("evaluateDomains".to_owned(), json!(config.evaluate_domains));
            after.insert("evaluateRoutes".to_owned(), json!(config.evaluate_routes));
            ("ritual.omens", "rituals", workspace, after)
        }
        Command::Restore { version, .. } => {
            after.insert("restoredVersion".to_owned(), json!(version));
            counts(&mut after, config);
            ("ritual.restore", "rituals", workspace, after)
        }
        Command::Delete { key, .. } => {
            after.insert("key".to_owned(), json!(key));
            ("ritual.delete", "ritual", key.as_str(), after)
        }
        Command::Update { key, enabled, .. } => {
            after.insert("key".to_owned(), json!(key));
            after.insert("enabled".to_owned(), json!(enabled));
            let action = if *enabled {
                "ritual.enable"
            } else {
                "ritual.disable"
            };
            (action, "ritual", key.as_str(), after)
        }
    }
}

/// `stateOf`: the version and the config under the public names.
pub(crate) fn state_json(saved: &Saved) -> Result<String, Failure> {
    Ok(format!(
        "{{\"version\":{},\"config\":{}}}",
        saved.version,
        config_json(&saved.config, true)?
    ))
}

/// `routes.ts edit`: a write's statements, all in the transaction `run` commits or rolls back.
async fn edit(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    cmd: &Command,
    meta: &AuditMeta,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let restored = match cmd {
        Command::Restore { version, .. } => Some(version_config(tx, workspace, *version).await?),
        _ => None,
    };
    lock_mailbox_lane(tx, workspace, "address")
        .await
        .map_err(db_error)?;
    let (version, config) = current(tx, workspace).await?;
    check_version(cmd.if_match(), version)?;
    let input = changed(cmd, config.as_deref(), restored.as_deref())?;
    let saved = save(tx, key, input, version).await?;
    let (action, target_type, target_id, after) = audited(cmd, workspace, &saved);
    let summary = json!({ "before": { "version": version }, "after": after });
    record_audit(
        tx,
        workspace,
        &key.id,
        meta,
        action,
        Some(target_type),
        Some(target_id),
        &summary,
    )
    .await
    .map_err(db_error)?;
    Ok(WriteOk::json(state_json(&saved)?).with_etag(format!("\"{}\"", saved.version)))
}

async fn run(
    db: &Database,
    key: &AuthenticatedKey,
    cmd: &Command,
    meta: &AuditMeta,
) -> Result<WriteOk, Failure> {
    auth::require_receiving_admin_write(&key.row)?;
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    match edit(&mut tx, key, cmd, meta).await {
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

/// applyRules' gate parameter: each written rule's key and source.
fn written_sources(config: &Config) -> String {
    let rules: Vec<Value> = config
        .rituals
        .iter()
        .map(|ritual| json!({ "key": ritual.key, "source": ritual.source }))
        .collect();
    Value::Array(rules).to_string()
}

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    // What a write leaves to TypeScript by what the database holds is decided with the key, before it is charged.
    let authenticated = match &cmd {
        Command::Apply { config, .. } => {
            let written = written_sources(config);
            let gate: [&(dyn ToSql + Sync); 1] = [&written];
            authenticate_gated(db, settings, key_hash, &GATE_APPLY, &gate).await
        }
        Command::Attach { .. } | Command::Decisions { .. } | Command::Update { .. } => {
            authenticate_gated(db, settings, key_hash, &GATE_SAVED, &[]).await
        }
        Command::Delete { key, .. } => {
            let gate: [&(dyn ToSql + Sync); 1] = [key];
            authenticate_gated(db, settings, key_hash, &GATE_DELETE, &gate).await
        }
        Command::Restore { version, .. } => {
            let version: Option<i32> = i32::try_from(*version).ok();
            let gate: [&(dyn ToSql + Sync); 1] = [&version];
            authenticate_gated(db, settings, key_hash, &GATE_RESTORE, &gate).await
        }
    };
    let key = match authenticated {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    let ran = run(db, &key, &cmd, audit).await;
    finish_write(
        Some(key.row.workspace_id.clone()),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds() -> HashMap<String, Kind> {
        [
            ("alerts", Kind::Slack),
            ("my-hook", Kind::Webhook),
            ("dc", Kind::Discord),
            ("fw", Kind::Forward),
            ("9lives", Kind::Slack),
        ]
        .into_iter()
        .map(|(name, kind)| (name.to_owned(), kind))
        .collect()
    }

    /// `buildRecipe(id, params, kind)`: the fields it normalized, as JSON, and the script.
    fn recipe(id: &str, params: Value) -> Option<(String, String)> {
        let reference = recipe_of(&json!({ "id": id, "params": params }), Origin::Store).unwrap();
        let built = build_recipe(&reference.id, &reference.params, &kinds())?;
        Some((params_json(&built.params).unwrap(), built.source))
    }

    fn rule(key: &str, source: &str) -> Ritual {
        Ritual {
            key: key.to_owned(),
            source: source.to_owned(),
            recipe: None,
            enabled: None,
        }
    }

    fn binding(ritual: &str, target: &str, next: bool) -> Binding {
        Binding {
            ritual: ritual.to_owned(),
            target: target.to_owned(),
            next,
        }
    }

    fn ir(meta: Value) -> Ir {
        Ir {
            json: js_compact(&meta.to_string()).unwrap(),
            meta: serde_json::from_value(meta).unwrap(),
        }
    }

    fn plain_ir() -> Ir {
        ir(json!({ "root": [], "refs": [], "omens": {}, "sites": [], "lists": [] }))
    }

    #[test]
    fn statements_are_w1ds_and_distinct() {
        let all = statements();
        let mut names: Vec<&str> = all.iter().map(|statement| statement.name).collect();
        assert!(names.iter().all(|name| name.starts_with("write_w1d_")));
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
            assert_eq!(
                statement.sql.matches('(').count(),
                statement.sql.matches(')').count(),
                "{}",
                statement.name
            );
        }
    }

    #[test]
    fn members_are_listed_as_javascript_lists_them() {
        let listed = js_order(vec![("b", 1), ("10", 2), ("a", 3), ("2", 4), ("01", 5)]);
        let names: Vec<&str> = listed.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["2", "10", "b", "a", "01"]);
        assert_eq!(array_index("4294967294"), Some(4_294_967_294));
        assert_eq!(array_index("4294967295"), None);
        assert_eq!(array_index(""), None);
    }

    #[test]
    fn hints_are_ritual_schemas() {
        // api/src/ritual-schema.ts closest and endpointCall, as bun answers them.
        assert_eq!(closest("vip", &["vips", "blocked", "VIP2"]), Some("vips"));
        assert_eq!(closest("suport", &["support", "sales"]), Some("support"));
        assert_eq!(closest("abcdefgh", &["zzzzzzzz"]), None);
        assert_eq!(closest("a", &["b", "c"]), Some("b"));
        assert_eq!(closest("alerts", &[]), None);
        assert_eq!(
            closest("slak-alerts", &["slack-alerts", "slack-alert"]),
            Some("slack-alerts")
        );
        assert_eq!(closest(&"x".repeat(65), &["x"]), None);
        assert_eq!(closest("Ops", &["ops", "OPS"]), Some("ops"));
        assert_eq!(endpoint_call("alerts"), "endpoints.alerts");
        assert_eq!(endpoint_call("my-hook"), "endpoints[\"my-hook\"]");
        assert_eq!(endpoint_call("9lives"), "endpoints[\"9lives\"]");
        assert_eq!(endpoint_call("_a$"), "endpoints._a$");
    }

    #[test]
    fn recipes_write_what_build_recipe_writes() {
        // api/src/ritual-schema.ts buildRecipe, as bun answers each.
        assert_eq!(
            recipe("slack", json!({ "channel": " alerts " })),
            Some((
                r#"{"channel":"alerts"}"#.to_owned(),
                "export default function route(email, ctx) {\n  if (ctx.junk) return\n  endpoints.alerts({ text: `${email.from.address}: ${email.subject}` })\n}\n".to_owned()
            ))
        );
        assert_eq!(recipe("slack", json!({ "channel": "dc" })), None);
        assert_eq!(
            recipe("webhook", json!({ "app": "my-hook" })),
            Some((
                r#"{"app":"my-hook"}"#.to_owned(),
                "export default function route(email, ctx) {\n  if (ctx.junk) return\n  endpoints[\"my-hook\"]()\n}\n".to_owned()
            ))
        );
        assert_eq!(recipe("junk-newsletters", json!({ "x": "y" })), None);
        assert_eq!(
            recipe(
                "block-senders",
                json!({ "senders": "CEO@Example.com, @spam.example;a@b.co  a@b.co" })
            ),
            Some((
                r#"{"senders":["ceo@example.com","@spam.example","a@b.co"]}"#.to_owned(),
                "export default function route(email, ctx) {\n  if (email.from.address === \"ceo@example.com\" || email.from.domain === \"spam.example\" || email.from.address === \"a@b.co\") block(\"blocked sender\")\n}\n".to_owned()
            ))
        );
        assert_eq!(
            recipe("block-senders", json!({ "senders": ["@x.io", "bad"] })),
            None
        );
        assert_eq!(
            recipe(
                "allow-senders",
                json!({ "senders": ["Boss@Example.com", "@partner.example"] })
            ),
            Some((
                r#"{"senders":["boss@example.com","@partner.example"]}"#.to_owned(),
                "export default function route(email, ctx) {\n  if (email.from.address === \"boss@example.com\" || email.from.domain === \"partner.example\") {\n    allow()\n    label(\"vip\")\n  }\n}\n".to_owned()
            ))
        );
        assert_eq!(
            recipe(
                "label-by-meaning",
                json!({ "meaning": "  A refund   request?!. ", "label": "Refund" })
            ),
            Some((
                r#"{"meaning":"a refund request","label":"refund"}"#.to_owned(),
                "export default function route(email, ctx) {\n  const asks = decisions(email, { match: \"Does this email look like a refund request?\" })\n  if (asks.match >= 0.7) label(\"refund\")\n}\n".to_owned()
            ))
        );
        assert_eq!(
            recipe(
                "label-by-meaning",
                json!({ "meaning": "API outage", "label": "ops:api_1" })
            )
            .map(|(params, _)| params),
            Some(r#"{"meaning":"API outage","label":"ops:api_1"}"#.to_owned())
        );
        assert_eq!(
            recipe("label-by-meaning", json!({ "meaning": "ab", "label": "x" })),
            None
        );
        assert_eq!(
            recipe(
                "split",
                json!({ "test": "Always", "then": "inbox:support" })
            ),
            Some((
                r#"{"test":"always","then":"inbox:support"}"#.to_owned(),
                "export default function route(email, ctx) {\n  inbox.deliver(\"support\")\n}\n"
                    .to_owned()
            ))
        );
        assert_eq!(
            recipe(
                "split",
                json!({ "test": "always", "then": "alerts", "otherwise": "drop" })
            ),
            None
        );
        assert_eq!(
            recipe(
                "split",
                json!({ "test": "subject", "value": "Invoice; Receipt\nPaid \"now\"", "then": "drop", "otherwise": "fw" })
            ),
            Some((
                r#"{"test":"subject","value":["invoice","receipt","paid \"now\""],"then":"drop","otherwise":"fw"}"#.to_owned(),
                "export default function route(email, ctx) {\n  if (email.subject.toLowerCase().includes(\"invoice\") || email.subject.toLowerCase().includes(\"receipt\") || email.subject.toLowerCase().includes(\"paid \\\"now\\\"\")) {\n    drop(\"sorted out\")\n  } else {\n    if (!ctx.junk) endpoints.fw()\n  }\n}\n".to_owned()
            ))
        );
        assert_eq!(
            recipe(
                "split",
                json!({ "test": "attachment", "then": "inbox:files_1", "otherwise": "alerts" })
            ),
            Some((
                r#"{"test":"attachment","then":"inbox:files_1","otherwise":"alerts"}"#.to_owned(),
                "export default function route(email, ctx) {\n  if (email.attachments.length > 0) {\n    inbox.deliver(\"files_1\")\n  } else {\n    if (!ctx.junk) endpoints.alerts({ text: `${email.from.address}: ${email.subject}` })\n  }\n}\n".to_owned()
            ))
        );
        assert_eq!(
            recipe(
                "split",
                json!({ "test": "attachment", "value": "x", "then": "store", "otherwise": "drop" })
            ),
            None
        );
        assert_eq!(
            recipe(
                "split-by-meaning",
                json!({ "meaning": "spam", "then": "drop" })
            ),
            None
        );
        assert_eq!(recipe("nope", json!({})), None);
    }

    #[test]
    fn a_recipe_keeps_a_source_it_wrote_under_an_earlier_name() {
        let (_, now) = recipe(
            "label-by-meaning",
            json!({ "meaning": "a refund request", "label": "refund" }),
        )
        .unwrap();
        let then = now.replace("const asks = decisions(", "const asks = omens(");
        assert_ne!(now, then);
        assert!(recipe_wrote(&now, &now));
        assert!(recipe_wrote(&now, &then));
        assert!(!recipe_wrote(&now, &format!("{then} ")));
        let (_, dmarc) = recipe("junk-failed-dmarc", json!({})).unwrap();
        assert_eq!(
            dmarc,
            "export default function route(email, ctx) {\n  if (email.auth.dmarc === \"fail\") junk(\"DMARC failed\")\n}\n"
        );
        // JUNK_DMARC, which the recipe writes once NOT_EVALUATED_FORWARDS is all-receiving.
        let later = wrap(
            "if (email.auth.dmarc === \"fail\") junk(\"DMARC failed\")\nelse if (email.auth.dmarc === \"processing_failed\") junk(\"DMARC not evaluated\")",
        );
        assert!(later.contains(JUNK_DMARC_WRAPPED));
        assert!(recipe_wrote(&later, &dmarc));

        let mut config = Config {
            rituals: vec![
                Ritual {
                    recipe: recipe_of(
                        &json!({ "id": "slack", "params": { "channel": " alerts " } }),
                        Origin::Store,
                    ),
                    enabled: Some(true),
                    ..rule(
                        "a",
                        "export default function route(email, ctx) {\n  if (ctx.junk) return\n  endpoints.alerts({ text: `${email.from.address}: ${email.subject}` })\n}\n",
                    )
                },
                Ritual {
                    recipe: recipe_of(
                        &json!({ "id": "slack", "params": { "channel": "alerts" } }),
                        Origin::Store,
                    ),
                    enabled: Some(false),
                    ..rule("b", "export default function route() {}")
                },
            ],
            ..Config::default()
        };
        config = normalize(config, Some(&kinds()));
        assert_eq!(
            config_json(&config, true).unwrap(),
            r#"{"rules":[{"key":"a","source":"export default function route(email, ctx) {\n  if (ctx.junk) return\n  endpoints.alerts({ text: `${email.from.address}: ${email.subject}` })\n}\n","recipe":{"id":"slack","params":{"channel":"alerts"}}},{"key":"b","source":"export default function route() {}","enabled":false}],"attachments":[],"senderLists":{},"evaluateDomains":[],"evaluateRoutes":[]}"#
        );
    }

    #[test]
    fn apply_rules_reads_what_the_schema_accepts() {
        let body = r#"{"rules":[{"key":"a","source":"é","enabled":true}],
            "attachments":[{"rule":"a","target":"Box@Example.com","continue":true},{"ritual":"a","target":"mbx_1"}],
            "senderLists":{"vip":["CEO@Example.com"],"10":[],"2":[]},
            "evaluateDomains":["Example.COM"],"evaluateRoutes":["Rte_1"]}"#;
        let Some(Command::Apply { config, if_match }) =
            command(RulesTarget::ApplyRules, body.as_bytes(), Some("\"3\""))
        else {
            panic!("applyRules")
        };
        assert_eq!(if_match.as_deref(), Some("\"3\""));
        assert_eq!(
            config_json(&config, false).unwrap(),
            r#"{"rituals":[{"key":"a","source":"é","enabled":true}],"attachments":[{"ritual":"a","target":"Box@Example.com","continue":true},{"ritual":"a","target":"mbx_1","continue":false}],"senderLists":{"2":[],"10":[],"vip":["ceo@example.com"]},"evaluateDomains":["example.com"],"evaluateRoutes":["Rte_1"]}"#
        );
        assert_eq!(written_sources(&config), r#"[{"key":"a","source":"é"}]"#);
        let empty = command(RulesTarget::ApplyRules, b"{}", None);
        assert!(
            matches!(empty, Some(Command::Apply { config, .. }) if *config == Config::default())
        );

        for refused in [
            r#"[]"#,
            r#"{"rules":[],"rituals":[]}"#,
            r#"{"rules":[],"other":1}"#,
            r#"{"rules":[{"key":"A","source":""}]}"#,
            r#"{"rules":[{"key":"a"}]}"#,
            r#"{"rules":[{"key":"a","source":"","enabled":null}]}"#,
            r#"{"rules":[{"key":"a","source":"","recipe":null}]}"#,
            r#"{"rules":[{"key":"a","source":"","recipe":{"id":"slack","params":{"channel":"é"}}}]}"#,
            r#"{"rules":[{"key":"a","source":"a\u0000"}]}"#,
            r#"{"attachments":[{"rule":"a","ritual":"a","target":"x"}]}"#,
            r#"{"attachments":[{"target":"x"}]}"#,
            r#"{"attachments":[{"rule":"a","target":""}]}"#,
            r#"{"attachments":[{"rule":"a","target":"é@example.com"}]}"#,
            r#"{"attachments":[{"rule":"a","target":"x","continue":1}]}"#,
            r#"{"senderLists":{"VIP":[]}}"#,
            r#"{"senderLists":{"vip":[""]}}"#,
            r#"{"senderLists":{},"senderLists":{}}"#,
            r#"{"evaluateDomains":null}"#,
        ] {
            assert!(
                command(RulesTarget::ApplyRules, refused.as_bytes(), None).is_none(),
                "{refused}"
            );
        }
    }

    #[test]
    fn the_other_writes_read_what_their_schemas_accept() {
        let attach = |body: &str| command(RulesTarget::AttachRules, body.as_bytes(), None);
        assert!(matches!(
            attach(r#"{"attachments":[{"rule":"a","target":"mbx_1"}]}"#),
            Some(Command::Attach { attachments, .. }) if attachments == [binding("a", "mbx_1", false)]
        ));
        assert!(attach("{}").is_none());
        assert!(attach(r#"{"attachments":[],"other":1}"#).is_none());

        let decide = |body: &str| command(RulesTarget::SetDecisionOptIns, body.as_bytes(), None);
        assert!(matches!(
            decide(r#"{"evaluateDomains":["A.example"]}"#),
            Some(Command::Decisions { evaluate_domains, evaluate_routes, .. })
                if evaluate_domains == ["a.example"] && evaluate_routes.is_empty()
        ));
        assert!(decide(r#"{"evaluateDomains":[],"rules":[]}"#).is_none());

        let restore = |body: &str| command(RulesTarget::RestoreRuleVersion, body.as_bytes(), None);
        assert!(matches!(
            restore(r#"{"version":4294967296}"#),
            Some(Command::Restore {
                version: 4_294_967_296,
                ..
            })
        ));
        for refused in [
            r#"{}"#,
            r#"{"version":0}"#,
            r#"{"version":-1}"#,
            r#"{"version":1.0}"#,
            r#"{"version":1e3}"#,
            r#"{"version":"1"}"#,
            r#"{"version":9007199254740992}"#,
            r#"{"version":1,"other":1}"#,
        ] {
            assert!(restore(refused).is_none(), "{refused}");
        }

        let update = |body: &str| {
            command(
                RulesTarget::UpdateRule("a".to_owned()),
                body.as_bytes(),
                None,
            )
        };
        assert!(matches!(
            update(r#"{"enabled":false}"#),
            Some(Command::Update { key, enabled: false, .. }) if key == "a"
        ));
        assert!(update("{}").is_none());
        assert!(update(r#"{"enabled":"false"}"#).is_none());
        assert!(update(r#"{"enabled":true,"other":1}"#).is_none());
        assert!(matches!(
            command(RulesTarget::DeleteRule("a".to_owned()), b"", Some("7")),
            Some(Command::Delete { key, if_match }) if key == "a" && if_match.as_deref() == Some("7")
        ));
    }

    #[test]
    fn a_stored_config_is_ritual_configs() {
        // As Postgres writes jsonb: members by length, then bytes.
        let stored = r#"{"rituals": [{"key": "a", "source": "x", "enabled": false}], "senderLists": {"b": ["x@y.co"], "10": [], "ab": []}, "attachments": [{"ritual": "a", "target": "mbx_1", "continue": true}], "evaluateRoutes": [], "evaluateDomains": ["a.example"]}"#;
        let config = stored_config(stored).unwrap();
        assert_eq!(
            config_json(&config, true).unwrap(),
            r#"{"rules":[{"key":"a","source":"x","enabled":false}],"attachments":[{"rule":"a","target":"mbx_1","continue":true}],"senderLists":{"10":[],"b":["x@y.co"],"ab":[]},"evaluateDomains":["a.example"],"evaluateRoutes":[]}"#
        );
        assert_eq!(stored_config("{}"), Some(Config::default()));
        assert_eq!(stored_config(r#"{"rituals": {}}"#), None);
        assert_eq!(stored_config(r#"{"rules": []}"#), None);
        assert_eq!(saved_config(None).ok(), Some(Config::default()));
        assert_eq!(
            saved_config(Some("[]")).err().map(|failure| failure.code),
            Some("DATABASE_CONFLICT")
        );
    }

    #[test]
    fn a_compiled_rule_is_written_as_json_stringify_writes_it() {
        assert_eq!(
            js_compact(
                r#"{"a": 1, "b": [1.0, -2.50, "x: y, \" \\", {"c": null}], "d": true, "é": "é"}"#
            )
            .as_deref(),
            Some(r#"{"a":1,"b":[1,-2.5,"x: y, \" \\",{"c":null}],"d":true,"é":"é"}"#)
        );
        assert_eq!(js_compact(r#"{"a": "unterminated}"#), None);
        let deep = format!("{}1{}", "[".repeat(5000), "]".repeat(5000));
        assert_eq!(js_compact(&deep).as_deref(), Some(deep.as_str()));
    }

    #[test]
    fn a_config_compiles_from_the_saved_plan() {
        let mut plans: HashMap<String, Ir> = HashMap::new();
        plans.insert("a".to_owned(), plain_ir());
        plans.insert(
            "b".to_owned(),
            ir(json!({ "root": [], "refs": [], "omens": { "match": { "prompt": "p" } }, "sites": [],
                "lists": [{ "name": "vip", "line": 3, "column": 7 }] })),
        );
        let prior = Config {
            rituals: vec![rule("a", "one"), rule("b", "two")],
            ..Config::default()
        };

        let mut config = Config {
            rituals: vec![
                rule("a", "one"),
                Ritual {
                    enabled: Some(false),
                    ..rule("b", "two")
                },
            ],
            attachments: vec![binding("a", "mbx_1", false), binding("b", "mbx_1", true)],
            sender_lists: vec![("vip".to_owned(), vec!["x@y.co".to_owned()])],
            ..Config::default()
        };
        let compiled = compile(&config, Some(&prior), &plans).unwrap();
        assert_eq!(compiled.running, [&binding("a", "mbx_1", false)]);
        assert_eq!(
            plan_json(&compiled, &config, "{}", Some(("{}", "{}"))).unwrap(),
            r#"{"rituals":{"a":{"lists":[],"omens":{},"refs":[],"root":[],"sites":[]},"b":{"lists":[{"column":7,"line":3,"name":"vip"}],"omens":{"match":{"prompt":"p"}},"refs":[],"root":[],"sites":[]}},"attachments":[{"ritual":"a","target":"mbx_1","continue":false}],"evaluateDomains":[],"evaluateRoutes":[],"senderLists":{"vip":["x@y.co"]},"refs":{},"types":{},"owners":{}}"#
        );

        // A sender list the rule reads, an attachment's rule, a repeated attachment.
        config.sender_lists = vec![("vips".to_owned(), Vec::new())];
        config.attachments = vec![
            binding("c", "mbx_1", false),
            binding("a", "mbx_1", false),
            binding("a", "mbx_1", false),
        ];
        let failure = compile(&config, Some(&prior), &plans).err().unwrap();
        assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(failure.code, "RULE_INVALID");
        assert_eq!(failure.field, Some("rules"));
        assert_eq!(
            failure.message,
            "Rule b, line 3, column 7: No sender list named vip. Did you mean \"vips\"? (and 2 more in error.details)"
        );
        assert_eq!(
            failure.details.as_deref(),
            Some(&Details::Json(json!([
                { "rule": "b", "line": 3, "column": 7, "endLine": 3, "endColumn": 7,
                  "message": "No sender list named vip.", "hint": "Did you mean \"vips\"?" },
                { "rule": "c", "line": 1, "column": 1, "endLine": 1, "endColumn": 1,
                  "message": "Attachment to mbx_1 names rule c, which does not exist.", "hint": "Did you mean a?" },
                { "rule": "a", "line": 1, "column": 1, "endLine": 1, "endColumn": 1,
                  "message": "a is attached to mbx_1 twice." },
            ])))
        );

        // A rule with a new source, or with no compiled form, is TypeScript's: after the key was charged, a conflict.
        for changed in [vec![rule("a", "other")], vec![rule("c", "one")]] {
            let config = Config {
                rituals: changed,
                ..Config::default()
            };
            let failure = compile(&config, Some(&prior), &plans).err().unwrap();
            assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(failure.code, "DATABASE_CONFLICT");
        }
        let two = Config {
            rituals: vec![rule("a", "one"), rule("a", "one")],
            ..Config::default()
        };
        assert_eq!(
            compile(&two, Some(&prior), &plans)
                .err()
                .map(|failure| failure.message)
                .as_deref(),
            Some("Rule a, line 1, column 1: Two rules use the key a. Keys must be unique.")
        );
    }

    #[test]
    fn a_call_is_checked_against_its_endpoints_type() {
        let site = |args: u64, fields: Option<&[&str]>| Site {
            reference: "endpoint:alerts".to_owned(),
            line: 2,
            column: 3,
            args: Some(args),
            fields: fields.map(|fields| fields.iter().map(|field| (*field).to_owned()).collect()),
        };
        assert_eq!(
            call_problem(&site(1, Some(&["text"])), "alerts", "slack"),
            None
        );
        assert_eq!(call_problem(&site(1, None), "alerts", "slack"), None);
        assert_eq!(
            call_problem(&site(1, Some(&["content"])), "alerts", "slack"),
            Some((
                "endpoints.alerts is a slack endpoint: call it as endpoints.alerts({ text })."
                    .to_owned(),
                "Pass one record with a text field.".to_owned()
            ))
        );
        assert_eq!(
            call_problem(&site(0, None), "my-chat", "discord"),
            Some((
                "endpoints[\"my-chat\"] is a discord endpoint: call it as endpoints[\"my-chat\"]({ content }).".to_owned(),
                "Pass one record with a content field.".to_owned()
            ))
        );
        assert_eq!(
            call_problem(&site(1, None), "fw", "forward"),
            Some((
                "endpoints.fw is a forward endpoint: call it as endpoints.fw().".to_owned(),
                "A forward sends this message itself; it takes no payload.".to_owned()
            ))
        );
        assert_eq!(call_problem(&site(0, None), "fw", "forward"), None);
        assert_eq!(call_problem(&site(5, None), "hook", "webhook"), None);
        assert_eq!(call_problem(&site(5, None), "support", "inbox"), None);
    }

    #[test]
    fn if_match_is_the_version_with_or_without_quotes() {
        assert!(check_version(None, 3).is_ok());
        assert!(check_version(Some("3"), 3).is_ok());
        assert!(check_version(Some("\"3\""), 3).is_ok());
        assert!(check_version(Some("\"3"), 3).is_ok());
        for stale in ["2", "\"\"3\"\"", "W/\"3\"", "*", "", "03"] {
            let failure = check_version(Some(stale), 3).err().unwrap();
            assert_eq!(failure.status, StatusCode::CONFLICT, "{stale}");
            assert_eq!(failure.code, "VERSION_CONFLICT");
            assert_eq!(
                failure.message,
                "Routing is now at version 3. Reload before saving."
            );
        }
    }

    #[test]
    fn a_part_that_is_as_it_was_keeps_its_owner() {
        let before = Config {
            rituals: vec![rule("a", "one"), rule("b", "two")],
            attachments: vec![binding("a", "mbx_1", false)],
            sender_lists: vec![("vip".to_owned(), vec!["x@y.co".to_owned()])],
            evaluate_domains: vec!["a.example".to_owned()],
            ..Config::default()
        };
        let after = Config {
            rituals: vec![rule("a", "one"), rule("b", "changed")],
            attachments: vec![binding("a", "mbx_1", true)],
            evaluate_routes: vec!["rte_1".to_owned()],
            ..before.clone()
        };
        let saved = json!({ "ritual:a": "grt_1", "ritual:b": "grt_1", "attachment:mbx_1:a": "grt_1", "list:vip": null });
        let owners = owners_of(
            Some(&parts(&before).unwrap()),
            &parts(&after).unwrap(),
            saved.as_object(),
        );
        assert_eq!(
            Value::Object(owners),
            json!({ "ritual:a": "grt_1", "ritual:b": null, "attachment:mbx_1:a": null, "list:vip": null,
                "domain:a.example": null, "route:rte_1": null })
        );
    }

    #[test]
    fn a_write_is_audited_without_a_rules_source() {
        let saved = Saved {
            version: 8,
            config: Config {
                rituals: vec![rule("a", "one")],
                attachments: vec![binding("a", "mbx_1", false), binding("a", "mbx_2", false)],
                evaluate_domains: vec!["a.example".to_owned()],
                ..Config::default()
            },
        };
        let after = |cmd: Command| {
            let (action, kind, id, after) = audited(&cmd, "ws_1", &saved);
            (action, kind, id.to_owned(), Value::Object(after))
        };
        assert_eq!(
            after(Command::Attach {
                attachments: Vec::new(),
                if_match: None
            }),
            (
                "ritual.attach",
                "rituals",
                "ws_1".to_owned(),
                json!({ "version": 8, "attachments": 2, "rituals": ["a"] })
            )
        );
        assert_eq!(
            after(Command::Restore {
                version: 5,
                if_match: None
            }),
            (
                "ritual.restore",
                "rituals",
                "ws_1".to_owned(),
                json!({ "version": 8, "restoredVersion": 5, "rituals": 1, "attachments": 2, "senderLists": 0 })
            )
        );
        assert_eq!(
            after(Command::Decisions {
                evaluate_domains: Vec::new(),
                evaluate_routes: Vec::new(),
                if_match: None
            }),
            (
                "ritual.omens",
                "rituals",
                "ws_1".to_owned(),
                json!({ "version": 8, "evaluateDomains": ["a.example"], "evaluateRoutes": [] })
            )
        );
        assert_eq!(
            after(Command::Update {
                key: "a".to_owned(),
                enabled: false,
                if_match: None
            }),
            (
                "ritual.disable",
                "ritual",
                "a".to_owned(),
                json!({ "version": 8, "key": "a", "enabled": false })
            )
        );
        assert_eq!(
            after(Command::Delete {
                key: "a".to_owned(),
                if_match: None
            }),
            (
                "ritual.delete",
                "ritual",
                "a".to_owned(),
                json!({ "version": 8, "key": "a" })
            )
        );
        assert_eq!(
            state_json(&saved).unwrap(),
            r#"{"version":8,"config":{"rules":[{"key":"a","source":"one"}],"attachments":[{"rule":"a","target":"mbx_1","continue":false},{"rule":"a","target":"mbx_2","continue":false}],"senderLists":{},"evaluateDomains":["a.example"],"evaluateRoutes":[]}}"#
        );
    }
}
