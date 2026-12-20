//! Milestone R7 `w1`: the rule compiler and its dry run (3 writes, SQL prefix `write_w1g_`), as
//! `api/src/rituals/routes.ts` answers them for an ordinary API key:
//!
//! - `POST /v1/rules/check` (`checkRule`)
//! - `PUT /v1/rules/scripts/{key}` (`saveRule`)
//! - `POST /v1/rules/test` (`testRules`)
//!
//! [`lang`] is `api/src/rituals/engine.ts`: a lexer and parser for the JavaScript a rule is written in (what
//! acorn reads of it), `compileRitual` and `runRitual`. `prepare` performs only JSON structure and size
//! validation (no rule lexing, parsing, compilation, or pasted-MIME parsing). `execute` runs the
//! non-charging `GATE_AUTH_PROBE` before dispatching parsing and compilation onto Tokio's blocking pool
//! under `COMPILE_SLOTS`; unknown, revoked, and expired keys receive 401 without parsing, and any source or
//! message outside the supported subset passes through uncharged (a syntax error, whose wording is acorn's;
//! nesting past `PARSE_DEPTH`; a regex literal only RE2 can judge; a name or an escape outside ASCII).
//!
//! What passes through to TypeScript, uncharged:
//! - every body its Zod schema refuses, text with U+0000, and text other than a rule's source or a pasted message
//!   with a character outside ASCII;
//! - `checkRule` with a source this parser does not read;
//! - `saveRule` with a source that does not compile here (TypeScript words the 422), and, by what the workspace
//!   has saved (checked via `GATE_SAVE_PROBE`, which charges in one round trip when no other rule exists and
//!   otherwise peeks `config` only for an active, ordinary, unrestricted `manage`, within-budget key before
//!   charging via `GATE_SAVE`), a saved rule that does not compile here, a 51st rule, or a config over 4 MiB;
//! - `testRules` with `evaluateDecisions: true`, with `messageId` alone, with a `config` holding a rule that
//!   does not compile here or contains a regex (`Op::Regex`), with a pasted message that is not a plain one
//!   (one text/plain part in ASCII, headers on one line each, and addresses written `name <local@host>` or
//!   `local@host`), or (when testing saved rules) with saved programs containing a `"regex"` token (checked
//!   via `GATE_TEST` before charging). Regex-bearing dry runs stay with TypeScript because TypeScript charges
//!   re2js lazy-DFA state memory into `steps` and enforces its 512 KiB state cap.
//!
//! A regex introduced concurrently between `GATE_TEST` and `staged()` fails with 503 `DATABASE_CONFLICT`.
//! A change that lands between the uncharged read and the write is rolled back and answered 503
//! `DATABASE_CONFLICT` (`rules::raced`), never handed back after the key was charged.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use axum::http::StatusCode;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::{Map, Value as Json, json};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_postgres::types::{ToSql, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, WriteTx, column, key_columns};
use crate::emails::Read;
use crate::reads::display_text::display_text;
use crate::reads::webhook_crypto::WebhookKeys;
use crate::reads::workspace_identity::receiving_policy;
use crate::respond::Failure;
use crate::writes::routing::{address_glob, plus_base, warn_forward_for_recipients};
use crate::writes::rules::{self, Binding, Config, Ir, IrMeta, Param, RecipeRef, Ritual};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, MAX_RULE_SOURCE_BODY, MAX_RULE_TEST_BODY,
    RulesR7Target, WriteOk, authenticate, authenticate_gated, begin_tx, finish_write,
    is_routing_key, js_len, lock_mailbox_lane, record_audit, value_has_nul,
};

use self::lang::{
    Diag, Inst, Lit, OmenDef, OnError, Op, Program, Regexes, RunControl, Runnable, Step, Stop,
    Value,
};

/// What `lang` takes from the rest of the crate.
mod ext {
    pub(super) use crate::reads::audience_campaigns::js_number;
    pub(super) use crate::writes::routing::address_glob;
    pub(super) use crate::writes::rules::closest;
    pub(super) use crate::writes::{js_len, js_trim};
}

/// `api/src/rituals/pipeline.ts compileConfig`: the plan, in bytes.
const PLAN_MAX_BYTES: usize = 256 * 1024;
/// `api/src/ritual-schema.ts RITUALS_PER_ADDRESS`.
const RITUALS_PER_ADDRESS: usize = 10;
/// `api/src/mailbox/routing-match.ts MESSAGE_INBOX_LIMIT` and `MESSAGE_WEBHOOK_LIMIT`.
const MESSAGE_INBOX_LIMIT: usize = 10;
const MESSAGE_WEBHOOK_LIMIT: usize = 20;
/// testRules' `mime`, in bytes.
const MIME_MAX_BYTES: usize = 256 * 1024;
/// Maximum concurrent rule parse/compile tasks on Tokio's blocking pool.
const COMPILE_CONCURRENCY: usize = 8;
static COMPILE_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(COMPILE_CONCURRENCY)));
/// Maximum concurrent `testRules` evaluations on Tokio's blocking pool.
const RUN_CONCURRENCY: usize = 4;
/// Maximum concurrent `testRules` evaluations allowed per workspace.
const PER_WORKSPACE: u8 = 2;
/// Maximum distinct workspaces tracked concurrently in `WorkspaceSlots`.
const MAX_WORKSPACE_SLOTS: usize = 4_096;
/// Maximum time a `testRules` request waits for a global execution slot.
const RUN_SLOT_WAIT: Duration = Duration::from_millis(100);
/// Cooperative inner wall-clock deadline enforced while running `testRules`.
#[cfg(not(test))]
const RUN_INNER_DEADLINE: Duration = Duration::from_millis(250);
#[cfg(test)]
const RUN_INNER_DEADLINE: Duration = Duration::from_millis(2_000);
/// Outer await timeout wrapping the `testRules` blocking task.
#[cfg(not(test))]
const RUN_OUTER_TIMEOUT: Duration = Duration::from_millis(500);
#[cfg(test)]
const RUN_OUTER_TIMEOUT: Duration = Duration::from_millis(2_500);
static RUN_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(RUN_CONCURRENCY)));
static WORKSPACE_RUN_SLOTS: LazyLock<WorkspaceSlots> = LazyLock::new(WorkspaceSlots::new);

/// Tracks up to `PER_WORKSPACE` in-flight `testRules` executions per workspace.
struct WorkspaceSlots {
    active: Arc<Mutex<HashMap<String, u8>>>,
    per_workspace: u8,
    max_workspaces: usize,
}

/// RAII guard decrementing or removing a workspace's active entry on return, cancellation, or unwind.
struct WorkspaceSlot {
    active: Arc<Mutex<HashMap<String, u8>>>,
    workspace: String,
}

impl WorkspaceSlots {
    fn new() -> Self {
        Self::with_limits(PER_WORKSPACE, MAX_WORKSPACE_SLOTS)
    }

    fn with_limits(per_workspace: u8, max_workspaces: usize) -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
            per_workspace,
            max_workspaces,
        }
    }

    fn try_acquire(&self, workspace: &str) -> Option<WorkspaceSlot> {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let owned = if let Some(count) = active.get_mut(workspace) {
            if *count >= self.per_workspace {
                return None;
            }
            *count += 1;
            workspace.to_owned()
        } else {
            if self.per_workspace == 0 || active.len() >= self.max_workspaces {
                return None;
            }
            let owned = workspace.to_owned();
            active.insert(owned.clone(), 1);
            owned
        };
        Some(WorkspaceSlot {
            active: Arc::clone(&self.active),
            workspace: owned,
        })
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl Drop for WorkspaceSlot {
    fn drop(&mut self) {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = active.get_mut(&self.workspace) {
            if *count > 1 {
                *count -= 1;
            } else {
                active.remove(&self.workspace);
            }
        }
        if active.is_empty() && active.capacity() > 256 {
            active.shrink_to(64);
        }
    }
}

/// Signals cooperative cancellation and aborts a queued blocking task if the caller drops or times out.
struct CancelOnDrop<T> {
    cancel: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<T>,
}

impl<T> Drop for CancelOnDrop<T> {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.handle.abort();
    }
}

fn rule_workspace_busy() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "RULE_TEST_BUSY",
        "Too many rule tests are already running for this workspace. Retry shortly.",
    )
    .retry("1")
}

fn rule_pool_busy() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "RULE_TEST_BUSY",
        "Rule testing is temporarily busy. Retry shortly.",
    )
    .retry("1")
}

fn rule_test_timeout() -> Failure {
    Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "RULE_TEST_TIMEOUT",
        "The rule test exceeded the execution time limit.",
    )
}

/// Runs `testRules` CPU work on Tokio's blocking pool while holding both `workspace_slot` and a
/// permit from `global` inside the closure until the worker thread exits.
async fn run_bounded<T, F>(
    workspace_slot: WorkspaceSlot,
    global: &Arc<Semaphore>,
    slot_wait: Duration,
    inner_deadline: Duration,
    outer_timeout: Duration,
    work: F,
) -> Result<T, Failure>
where
    T: Send + 'static,
    F: FnOnce(&RunControl) -> Result<T, Failure> + Send + 'static,
{
    let global_permit =
        match tokio::time::timeout(slot_wait, Arc::clone(global).acquire_owned()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) | Err(_) => return Err(rule_pool_busy()),
        };
    let cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = Arc::clone(&cancel);
    let handle = tokio::task::spawn_blocking(move || {
        let _workspace_slot = workspace_slot;
        let _global_permit = global_permit;
        let control =
            RunControl::bounded(std::time::Instant::now() + inner_deadline, worker_cancel);
        work(&control)
    });
    let mut guard = CancelOnDrop { cancel, handle };
    match tokio::time::timeout(outer_timeout, &mut guard.handle).await {
        Ok(Ok(result)) => result,
        Ok(Err(_join_error)) => Err(Failure::internal()),
        Err(_elapsed) => Err(rule_test_timeout()),
    }
}

async fn run_test_with_slot<T, F>(workspace_slot: WorkspaceSlot, work: F) -> Result<T, Failure>
where
    T: Send + 'static,
    F: FnOnce(&RunControl) -> Result<T, Failure> + Send + 'static,
{
    run_bounded(
        workspace_slot,
        &RUN_SLOTS,
        RUN_SLOT_WAIT,
        RUN_INNER_DEADLINE,
        RUN_OUTER_TIMEOUT,
        work,
    )
    .await
}

/// Runs rule parsing and compilation off async request workers under `COMPILE_SLOTS`.
/// Returns `None` if the semaphore is closed or the blocking task fails to join.
async fn run_compile<T, F>(work: F) -> Option<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = Arc::clone(&COMPILE_SLOTS).acquire_owned().await.ok()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .ok()
}

// ---------- statements ----------

/// saveRule's key: owned when the saved config lists its rules as an array, or not at all, and no saved recipe
/// is written with a character outside ASCII (`rules::normalize` reads each again).
static GATE_SAVE: Statement = crate::reads::read_statement_gated!(
    "write_w1g_gate_save",
    crate::reads::auth_params!(),
    "NOT EXISTS (SELECT 1 FROM mail_ritual_configs c WHERE c.workspace_id = credential.workspace_id \
     AND (coalesce(jsonb_typeof(c.config->'rituals'), 'null') NOT IN ('array', 'null') \
     OR EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(c.config->'rituals') = 'array' \
       THEN c.config->'rituals' ELSE '[]'::jsonb END) AS r(item) \
       WHERE coalesce(octet_length((r.item->'recipe')::text) <> char_length((r.item->'recipe')::text), false))))",
    "SELECT true AS gated"
);

/// Caller predicate allowing an uncharged probe to read the caller's own workspace's `mail_ritual_configs`
/// row only when the gate did not pass directly and the key is active, ordinary (not sender-bound or
/// grant-backed), unrestricted `manage` (matching `auth::require_receiving_admin{,_write}`), and within its
/// current minute budget. Invalid, revoked, expired, sender/grant, non-admin, and exhausted keys never trigger
/// a config/program read or Rust-side recompilation/inspection.
macro_rules! receiving_admin_peek_ok {
    () => {
        "NOT coalesce(gate.ok, false) \
         AND NOT credential.ended \
         AND credential.sender_id IS NULL \
         AND credential.grant_id IS NULL \
         AND jsonb_array_length(credential.domains) = 0 \
         AND credential.permissions ? 'manage' \
         AND credential.max_requests > 0 \
         AND NOT EXISTS (SELECT 1 FROM api_request_budgets b \
           WHERE b.workspace_id = credential.workspace_id \
             AND b.key_id = credential.key_id \
             AND b.window_start = date_trunc('minute', now()) \
             AND b.used >= credential.max_requests)"
    };
}

/// Non-charging authentication and eligibility probe run before lexing, parsing, or compiling any
/// rule source or pasted MIME message. `gate` is always `false` so `api_request_budgets` and
/// `last_used_at` stay untouched; unknown, revoked, and expired keys still return 401 before any
/// parse, while sender-bound, approval-backed, non-manage, domain-restricted, and exhausted keys
/// yield `allow_parse = false` and pass through uncharged.
static GATE_AUTH_PROBE: Statement = crate::reads::read_statement_gated!(
    "write_w1g_gate_auth_probe",
    crate::reads::auth_params!(),
    "false",
    concat!(
        "SELECT coalesce((",
        receiving_admin_peek_ok!(),
        "), false) AS allow_parse"
    )
);

/// `GATE_SAVE_PROBE` parameter types: auth params plus `$4` (target rule key).
const SAVE_PROBE_PARAMS: &[Type] = crate::reads::auth_params!(Type::TEXT);

/// saveRule's single-round-trip gate when no other saved rule exists; otherwise leaves the key uncharged and
/// returns the caller's own `config::text` (or `''` when over 4 MiB) only for an eligible receiving-admin key
/// whose config satisfies `GATE_SAVE`'s array/ASCII-recipe predicate.
static GATE_SAVE_PROBE: Statement = crate::reads::read_statement_gated!(
    "write_w1g_gate_save_probe",
    SAVE_PROBE_PARAMS,
    "NOT EXISTS (SELECT 1 FROM mail_ritual_configs c WHERE c.workspace_id = credential.workspace_id \
     AND (coalesce(jsonb_typeof(c.config->'rituals'), 'null') NOT IN ('array', 'null') \
     OR EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(c.config->'rituals') = 'array' \
       THEN c.config->'rituals' ELSE '[]'::jsonb END) AS r(item) \
       WHERE coalesce(octet_length((r.item->'recipe')::text) <> char_length((r.item->'recipe')::text), false) \
       OR r.item->>'key' IS DISTINCT FROM $4::text)))",
    concat!(
        "SELECT (SELECT CASE WHEN octet_length(c.config::text) <= 4194304 THEN c.config::text ELSE '' END \
         FROM mail_ritual_configs c WHERE c.workspace_id = credential.workspace_id AND ",
        receiving_admin_peek_ok!(),
        " AND coalesce(jsonb_typeof(c.config->'rituals'), 'null') = 'array' \
         AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(c.config->'rituals') = 'array' \
           THEN c.config->'rituals' ELSE '[]'::jsonb END) AS r(item) \
           WHERE coalesce(octet_length((r.item->'recipe')::text) <> char_length((r.item->'recipe')::text), false))) AS peek_config"
    )
);

/// testRules' single-round-trip gate: owned only when saved programs contain no `"regex"` token; otherwise
/// leaves the key uncharged and passes through so TypeScript computes re2js lazy-DFA `steps` and state limits.
static GATE_TEST: Statement = crate::reads::read_statement_gated!(
    "write_w1g_gate_test",
    crate::reads::auth_params!(),
    "NOT EXISTS (SELECT 1 FROM mail_ritual_configs c WHERE c.workspace_id = credential.workspace_id \
     AND c.programs IS NOT NULL AND c.programs::text LIKE '%\"regex\"%')",
    "SELECT true AS gated"
);

/// checkRule's saved config (`routes.ts current`).
static SAVED_CONFIG: Statement = Statement::write(
    "write_w1g_saved_config",
    &[Type::TEXT],
    "SELECT h.config::text AS config FROM (SELECT 1) one LEFT JOIN mail_ritual_configs h ON h.workspace_id = $1",
);

/// `routes.ts analyze`: the inbox or endpoint each reference names. Parameters: workspace, the references as a
/// JSON array.
static REFS_RESOLVE: Statement = Statement::write(
    "write_w1g_refs_resolve",
    &[Type::TEXT, Type::TEXT],
    "WITH refs AS (SELECT ref, split_part(ref, ':', 2) AS key FROM jsonb_array_elements_text($2::jsonb) ref) \
     SELECT refs.ref AS ref, 'inbox'::text AS kind, true AS ready FROM refs JOIN mailboxes b ON b.workspace_id = $1 AND b.key = refs.key WHERE starts_with(refs.ref, 'inbox:') \
     UNION ALL SELECT refs.ref, h.type::text, h.declined_at IS NULL FROM refs JOIN mailbox_webhooks h ON h.workspace_id = $1 AND h.key = refs.key WHERE starts_with(refs.ref, 'endpoint:')",
);

/// `analyze`'s endpoint names, for a "did you mean" hint.
static ENDPOINT_NAMES: Statement = Statement::write(
    "write_w1g_endpoint_names",
    &[Type::TEXT],
    "SELECT key AS name FROM mailbox_webhooks WHERE workspace_id = $1 AND key IS NOT NULL LIMIT 1000",
);

static INBOX_NAMES: Statement = Statement::write(
    "write_w1g_inbox_names",
    &[Type::TEXT],
    "SELECT key AS name FROM mailboxes WHERE workspace_id = $1 AND key IS NOT NULL LIMIT 1000",
);

/// testRules' claim input (`routes.ts:555-559`). Parameters: workspace, the recipients as a JSON array, the
/// receiving policy.
static ROUTE_INPUT: Statement = Statement::write(
    "write_w1g_route_input",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT mail_route_input($1::text, $2::jsonb, true, $3::jsonb)::text AS p",
);

/// Every static SQL statement owned by `writes::rules_r7` (prefix `write_w1g_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GATE_AUTH_PROBE,
        &GATE_SAVE,
        &GATE_SAVE_PROBE,
        &GATE_TEST,
        &SAVED_CONFIG,
        &REFS_RESOLVE,
        &ENDPOINT_NAMES,
        &INBOX_NAMES,
        &ROUTE_INPUT,
    ]
}

// ---------- request bodies (api/src/rituals/pipeline.ts, as writes::rules reads them) ----------

/// The names of an object's members in the order they are written; a repeated name keeps its first place, as in
/// `JSON.parse`.
#[derive(Default)]
struct Names(Vec<String>);

impl<'de> Deserialize<'de> for Names {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Seen;

        impl<'de> Visitor<'de> for Seen {
            type Value = Names;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Names, A::Error> {
                let mut names: Vec<String> = Vec::new();
                while let Some(name) = map.next_key::<String>()? {
                    map.next_value::<IgnoredAny>()?;
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
                Ok(Names(names))
            }
        }

        deserializer.deserialize_map(Seen)
    }
}

/// The order a body writes its sender lists in.
#[derive(Default, Deserialize)]
struct ListOrder {
    #[serde(default, rename = "senderLists")]
    sender_lists: Names,
}

/// The order testRules' `config` writes its sender lists in.
#[derive(Default, Deserialize)]
struct TestOrder {
    #[serde(default)]
    config: Option<ListOrder>,
}

/// An array index as JavaScript reads a property name: plain digits below 2^32 - 1.
fn index_key(name: &str) -> Option<u32> {
    let canonical = !name.is_empty()
        && name.bytes().all(|byte| byte.is_ascii_digit())
        && (name == "0" || !name.starts_with('0'));
    if !canonical {
        return None;
    }
    name.parse::<u32>().ok().filter(|index| *index < u32::MAX)
}

/// The order JavaScript lists an object's members in: array indexes ascending, then the rest as written.
type Entries<T> = Vec<(String, T)>;

fn js_order<T>(entries: Entries<T>) -> Entries<T> {
    let (mut indexed, named): (Entries<T>, Entries<T>) = entries
        .into_iter()
        .partition(|(name, _)| index_key(name).is_some());
    indexed.sort_by_key(|(name, _)| index_key(name).unwrap_or(u32::MAX));
    indexed.extend(named);
    indexed
}

/// The body as a JSON object within `max_bytes`, using `serde_json`'s default 128-level recursion
/// limit. Text with U+0000 is TypeScript's to refuse (Postgres stores none).
fn parsed(body: &[u8], max_bytes: usize) -> Option<Json> {
    if body.len() > max_bytes {
        return None;
    }
    let value: Json = serde_json::from_slice(body).ok()?;
    (value.is_object() && !value_has_nul(&value)).then_some(value)
}

/// A strict object: its members, when it has none but these.
fn members<'a>(value: &'a Json, names: &[&str]) -> Option<&'a Map<String, Json>> {
    let fields = value.as_object()?;
    fields
        .keys()
        .all(|name| names.contains(&name.as_str()))
        .then_some(fields)
}

/// `z.string().max(max)`, in ASCII.
fn ascii_text(value: &Json, max: usize) -> Option<&str> {
    value
        .as_str()
        .filter(|text| text.is_ascii() && text.len() <= max)
}

/// `pipeline.ts bounded`: 1 to 254 characters.
fn bounded(value: &Json) -> Option<&str> {
    ascii_text(value, 254).filter(|text| !text.is_empty())
}

/// `pipeline.ts key`.
fn key_of(value: &Json) -> Option<&str> {
    value.as_str().filter(|key| is_routing_key(key))
}

/// `z.array(bounded).max(max)`, each lowercased where the schema says so.
fn bounded_list(value: &Json, max: usize, lowered: bool) -> Option<Vec<String>> {
    let items = value.as_array()?;
    if items.len() > max {
        return None;
    }
    items
        .iter()
        .map(|item| {
            let text = bounded(item)?;
            Some(if lowered {
                text.to_ascii_lowercase()
            } else {
                text.to_owned()
            })
        })
        .collect()
}

/// `pipeline.ts recipeRef`.
fn recipe_of(value: &Json) -> Option<RecipeRef> {
    let fields = members(value, &["id", "params"])?;
    let id = ascii_text(fields.get("id")?, 40)?.to_owned();
    let mut params: Vec<(String, Param)> = Vec::new();
    if let Some(raw) = fields.get("params") {
        for (name, given) in raw.as_object()? {
            if name.len() > 32 || !name.is_ascii() || name == "__proto__" {
                return None;
            }
            let param = match given {
                Json::String(_) => Param::Text(ascii_text(given, 500)?.to_owned()),
                Json::Array(items) if items.len() <= 100 => Param::List(
                    items
                        .iter()
                        .map(|item| ascii_text(item, 254).map(str::to_owned))
                        .collect::<Option<Vec<String>>>()?,
                ),
                _ => return None,
            };
            params.push((name.clone(), param));
        }
    }
    Some(RecipeRef { id, params })
}

/// `pipeline.ts Rule`.
fn ritual_of(value: &Json) -> Option<Ritual> {
    let fields = members(value, &["key", "source", "recipe", "enabled"])?;
    let key = key_of(fields.get("key")?)?.to_owned();
    let source = fields.get("source")?.as_str()?;
    if js_len(source) > 65_536 {
        return None;
    }
    let recipe = match fields.get("recipe") {
        None => None,
        Some(raw) => Some(recipe_of(raw)?),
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

/// `pipeline.ts RuleBindingInput` and `bindingsFrom`: an attachment names its rule, or its ritual, not both.
fn binding_of(value: &Json) -> Option<Binding> {
    let fields = members(value, &["rule", "ritual", "target", "continue"])?;
    let ritual = match (fields.get("rule"), fields.get("ritual")) {
        (Some(rule), None) => key_of(rule)?,
        (None, Some(ritual)) => key_of(ritual)?,
        _ => return None,
    };
    let next = match fields.get("continue") {
        None => false,
        Some(raw) => raw.as_bool()?,
    };
    Some(Binding {
        ritual: ritual.to_owned(),
        target: bounded(fields.get("target")?)?.to_owned(),
        next,
    })
}

/// `pipeline.ts senderLists`, in JavaScript's order of the members as `order` has them written.
fn lists_of(value: &Json, order: &[String]) -> Option<Vec<(String, Vec<String>)>> {
    let fields = value.as_object()?;
    if order.len() != fields.len() {
        return None;
    }
    let mut lists: Vec<(String, Vec<String>)> = Vec::with_capacity(order.len());
    for name in order {
        if !is_routing_key(name) {
            return None;
        }
        lists.push((name.clone(), bounded_list(fields.get(name)?, 500, true)?));
    }
    Some(js_order(lists))
}

/// `pipeline.ts RuleConfigInput` and `configFrom`: rules, or (deprecated) rituals, not both.
fn config_of(value: &Json, order: &[String]) -> Option<Config> {
    let fields = members(
        value,
        &[
            "rules",
            "rituals",
            "attachments",
            "senderLists",
            "evaluateDomains",
            "evaluateRoutes",
        ],
    )?;
    let rituals = match (fields.get("rules"), fields.get("rituals")) {
        (Some(_), Some(_)) => return None,
        (Some(raw), None) | (None, Some(raw)) => {
            let items = raw.as_array()?;
            if items.len() > 50 {
                return None;
            }
            items
                .iter()
                .map(ritual_of)
                .collect::<Option<Vec<Ritual>>>()?
        }
        (None, None) => Vec::new(),
    };
    let attachments = match fields.get("attachments") {
        None => Vec::new(),
        Some(raw) => {
            let items = raw.as_array()?;
            if items.len() > 256 {
                return None;
            }
            items
                .iter()
                .map(binding_of)
                .collect::<Option<Vec<Binding>>>()?
        }
    };
    Some(Config {
        rituals,
        attachments,
        sender_lists: match fields.get("senderLists") {
            None => Vec::new(),
            Some(raw) => lists_of(raw, order)?,
        },
        evaluate_domains: match fields.get("evaluateDomains") {
            None => Vec::new(),
            Some(raw) => bounded_list(raw, 100, true)?,
        },
        evaluate_routes: match fields.get("evaluateRoutes") {
            None => Vec::new(),
            Some(raw) => bounded_list(raw, 100, false)?,
        },
    })
}

/// Zod's `z.email()`:
/// `/^(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$/`.
fn zod_email(text: &str) -> bool {
    let Some((local, domain)) = text.split_once('@') else {
        return false;
    };
    let local_byte =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'\'' | b'+' | b'-');
    let local_ok = !local.is_empty()
        && !local.ends_with('\'')
        && local
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(local_byte));
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(top) = labels.pop() else {
        return false;
    };
    local_ok
        && top.len() >= 2
        && top.bytes().all(|byte| byte.is_ascii_alphabetic())
        && !labels.is_empty()
        && labels.iter().all(|label| {
            let mut bytes = label.bytes();
            bytes
                .next()
                .is_some_and(|first| first.is_ascii_alphanumeric())
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

// ---------- prepare ----------

/// checkRule: structurally validated request fields; `source` is compiled only after auth.
#[derive(Debug)]
pub(crate) struct Check {
    key: String,
    source: String,
    /// The lists to check against; the saved ones when the body names none.
    lists: Option<Vec<(String, Vec<String>)>>,
}

/// saveRule: structurally validated request fields; `rule.source` is compiled only after auth.
#[derive(Debug)]
pub(crate) struct Save {
    key: String,
    rule: Ritual,
    if_match: Option<String>,
}

/// testRules: structurally validated request fields; `mime` and `draft` are parsed only after auth.
#[derive(Debug)]
pub(crate) struct TestInput {
    mime: String,
    /// Explicit `to` recipients, when provided by the caller.
    to: Option<Vec<String>>,
    /// `scores`, by question.
    scores: Vec<(String, f64)>,
    /// A proposed config, compiled after authentication succeeds.
    draft: Option<Config>,
}

/// testRules: parsed message and compiled proposed config, constructed after authentication.
struct Dry {
    message: Pasted,
    /// `envelope.to`.
    recipients: Vec<String>,
    /// `scores`, by question.
    scores: Vec<(String, f64)>,
    /// A proposed config, with each of its rules compiled.
    draft: Option<(Config, Vec<(String, Program)>)>,
}

/// Post-auth result of parsing a `testRules` pasted message and optional draft config.
enum PreparedTest {
    Ready(Box<Dry>),
    Refused {
        code: &'static str,
        message: &'static str,
    },
}

/// Prepared `rules_r7` write command.
#[derive(Debug)]
pub(crate) enum Command {
    Check(Box<Check>),
    Save(Box<Save>),
    Test(Box<TestInput>),
    /// testRules' 422 for a body the handler refuses by itself.
    TestRefused {
        code: &'static str,
        message: &'static str,
    },
}

fn check_command(body: &[u8]) -> Option<Command> {
    let value = parsed(body, MAX_RULE_SOURCE_BODY)?;
    let fields = members(&value, &["source", "key", "senderLists"])?;
    let source = fields.get("source")?.as_str()?;
    if js_len(source) > 65_536 {
        return None;
    }
    let key = match fields.get("key") {
        None => "draft",
        Some(raw) => key_of(raw)?,
    };
    let lists = match fields.get("senderLists") {
        None => None,
        Some(raw) => {
            let order: ListOrder = serde_json::from_slice(body).ok()?;
            Some(lists_of(raw, &order.sender_lists.0)?)
        }
    };
    Some(Command::Check(Box::new(Check {
        key: key.to_owned(),
        source: source.to_owned(),
        lists,
    })))
}

fn save_command(key: String, body: &[u8], if_match: Option<&str>) -> Option<Command> {
    if if_match.is_some_and(|header| js_len(header) > 32) {
        return None;
    }
    let rule = ritual_of(&parsed(body, MAX_RULE_SOURCE_BODY)?)?;
    Some(Command::Save(Box::new(Save {
        key,
        rule,
        if_match: if_match.map(str::to_owned),
    })))
}

fn test_command(body: &[u8]) -> Option<Command> {
    let value = parsed(body, MAX_RULE_TEST_BODY)?;
    let fields = members(
        &value,
        &[
            "config",
            "messageId",
            "mime",
            "to",
            "scores",
            "evaluateDecisions",
        ],
    )?;
    let message_id = match fields.get("messageId") {
        None => None,
        Some(raw) => Some(raw.as_str().filter(|id| js_len(id) <= 128)?),
    };
    let mime = match fields.get("mime") {
        None => None,
        Some(raw) => Some(raw.as_str().filter(|mime| js_len(mime) <= MIME_MAX_BYTES)?),
    };
    let to = match fields.get("to") {
        None => None,
        Some(raw) => {
            let items = raw.as_array()?;
            if items.is_empty() || items.len() > 100 {
                return None;
            }
            Some(
                items
                    .iter()
                    .map(|item| {
                        item.as_str()
                            .filter(|address| zod_email(address))
                            .map(str::to_owned)
                    })
                    .collect::<Option<Vec<String>>>()?,
            )
        }
    };
    let mut scores: Vec<(String, f64)> = Vec::new();
    if let Some(raw) = fields.get("scores") {
        for (question, score) in raw.as_object()? {
            let score = score.as_f64().filter(|score| (0.0..=1.0).contains(score))?;
            if js_len(question) > 500 || question == "__proto__" {
                return None;
            }
            scores.push((question.clone(), score));
        }
    }
    let live = match fields.get("evaluateDecisions") {
        None => false,
        Some(raw) => raw.as_bool()?,
    };
    let draft = match fields.get("config") {
        None => None,
        Some(raw) => {
            let order: TestOrder = serde_json::from_slice(body).ok()?;
            let order = order.config.unwrap_or_default();
            Some(config_of(raw, &order.sender_lists.0)?)
        }
    };
    // Asking the classifier is TypeScript's.
    if live {
        return None;
    }
    let message_id = message_id.filter(|id| !id.is_empty());
    let mime = mime.filter(|mime| !mime.is_empty());
    let mime = match (message_id, mime) {
        (Some(_), Some(_)) | (None, None) => {
            return Some(Command::TestRefused {
                code: "INVALID_TEST",
                message: "Supply messageId or mime.",
            });
        }
        // A stored message is read, and its HTML with it, by TypeScript.
        (Some(_), None) => return None,
        (None, Some(mime)) => mime,
    };
    if mime.len() > MIME_MAX_BYTES {
        return Some(Command::TestRefused {
            code: "INVALID_MIME",
            message: "Paste a MIME message of at most 256 KiB.",
        });
    }
    Some(Command::Test(Box::new(TestInput {
        mime: mime.to_owned(),
        to,
        scores,
        draft,
    })))
}

/// Compiles a `checkRule` source after authentication succeeds; `None` passes through uncharged.
fn compile_check(source: &str) -> Option<Result<Program, Diag>> {
    match lang::compile_ritual(source, false) {
        Ok(program) => Some(Ok(program)),
        Err(Stop::Diag(diag)) => Some(Err(*diag)),
        Err(Stop::Unknown) => None,
    }
}

/// Parses a `testRules` pasted MIME message and compiles any proposed draft config after
/// authentication succeeds; `None` passes through uncharged.
fn prepare_dry(input: TestInput) -> Option<PreparedTest> {
    let message = pasted(&input.mime)?;
    let recipients = match input.to {
        Some(to) => to,
        None => message
            .to
            .iter()
            .chain(message.cc.iter())
            .map(|(_, address)| address.clone())
            .collect(),
    };
    if recipients.is_empty() || recipients.len() > 100 {
        return Some(PreparedTest::Refused {
            code: "INVALID_TEST",
            message: "Supply 1–100 envelope recipients.",
        });
    }
    let draft = match input.draft {
        None => None,
        Some(config) => {
            let mut programs: Vec<(String, Program)> = Vec::with_capacity(config.rituals.len());
            for ritual in &config.rituals {
                // A key written twice is the config's own diagnostic; its first rule is the one compiled.
                if programs.iter().any(|(key, _)| *key == ritual.key) {
                    continue;
                }
                let program = lang::compile_ritual(&ritual.source, false).ok()?;
                // Regex tests charge re2js lazy-DFA state memory into `steps`; hand off uncharged.
                if lang::has_regex(&program.root, 0) {
                    return None;
                }
                programs.push((ritual.key.clone(), program));
            }
            Some((config, programs))
        }
    };
    Some(PreparedTest::Ready(Box::new(Dry {
        message,
        recipients,
        scores: input.scores,
        draft,
    })))
}

/// Performs JSON structure and size validation only before authentication or DB access.
pub(crate) fn prepare(
    target: RulesR7Target,
    body: &[u8],
    if_match: Option<&str>,
    _settings: &Owned,
) -> Option<Command> {
    match target {
        RulesR7Target::CheckRule => check_command(body),
        RulesR7Target::SaveRule(key) => save_command(key, body, if_match),
        RulesR7Target::TestRules => test_command(body),
    }
}

// ---------- compiled rules as writes::rules saves them ----------

/// A compiled rule as `rules::save_with_extra` takes one: what `save` checks a rule by, and its JSON.
fn saved_ir(program: &Program) -> Ir {
    let omens: BTreeMap<String, rules::Omen> = program
        .omens
        .iter()
        .map(|(name, omen)| {
            (
                name.clone(),
                rules::Omen {
                    prompt: Some(omen.prompt.clone()),
                },
            )
        })
        .collect();
    let sites: Vec<rules::Site> = program
        .sites
        .iter()
        .map(|site| rules::Site {
            reference: site.reference.clone(),
            line: u64::from(site.line),
            column: u64::from(site.column),
            args: u64::try_from(site.args).ok(),
            fields: site.fields.clone(),
        })
        .collect();
    let lists: Vec<rules::ListSite> = program
        .lists
        .iter()
        .map(|list| rules::ListSite {
            name: list.name.clone(),
            line: u64::from(list.line),
            column: u64::from(list.column),
        })
        .collect();
    Ir {
        meta: IrMeta {
            refs: program.refs.clone(),
            omens,
            sites,
            lists,
        },
        json: program.json.clone(),
    }
}

/// `JSON.stringify` of a list of strings.
fn strings_json(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| String::from("[]"))
}

/// `JSON.stringify` of the sender lists.
fn lists_json(lists: &[(String, Vec<String>)]) -> String {
    let members: Vec<String> = lists
        .iter()
        .map(|(name, entries)| format!("{}:{}", lang::quoted(name), strings_json(entries)))
        .collect();
    format!("{{{}}}", members.join(","))
}

// ---------- checkRule (routes.ts:342-357, analyze) ----------

/// `engine.ts Diagnostic` as the rule operations return one.
struct Found {
    rule: String,
    line: u64,
    column: u64,
    end_line: u64,
    end_column: u64,
    message: String,
    hint: Option<String>,
}

impl Found {
    /// `pipeline.ts at`.
    fn at(rule: &str, message: String, hint: Option<String>, line: u32, column: u32) -> Self {
        Self {
            rule: rule.to_owned(),
            line: u64::from(line),
            column: u64::from(column),
            end_line: u64::from(line),
            end_column: u64::from(column),
            message,
            hint,
        }
    }

    /// `pipeline.ts formatDiagnostic`.
    fn text(&self) -> String {
        let place = if self.rule.is_empty() {
            String::from("Line")
        } else {
            format!("Rule {}, line", self.rule)
        };
        let hint = self
            .hint
            .as_ref()
            .map_or_else(String::new, |hint| format!(" {hint}"));
        format!(
            "{place} {}, column {}: {}{hint}",
            self.line, self.column, self.message
        )
    }

    /// `routes.ts ruleDiagnostic`, members in TypeScript's order.
    fn json(&self) -> String {
        let mut out = format!(
            "{{\"rule\":{},\"line\":{},\"column\":{},\"endLine\":{},\"endColumn\":{},\"message\":{}",
            lang::quoted(&self.rule),
            self.line,
            self.column,
            self.end_line,
            self.end_column,
            lang::quoted(&self.message)
        );
        if let Some(hint) = &self.hint {
            out.push_str(",\"hint\":");
            out.push_str(&lang::quoted(hint));
        }
        out.push('}');
        out
    }
}

/// `analyze`'s check of one endpoint call against its endpoint's type (`ritual-schema.ts endpointPayloads`).
fn call_problem(site: &lang::CallSite, name: &str, kind: &str) -> Option<(String, String)> {
    let (min, max, field, shown) = match kind {
        "slack" => (1, 1, Some("text"), "({ text })"),
        "discord" => (1, 1, Some("content"), "({ content })"),
        "forward" => (0, 0, None, "()"),
        _ => return None,
    };
    let fields_off = match (field, &site.fields) {
        (Some(field), Some(fields)) => !matches!(fields.as_slice(), [only] if only == field),
        _ => false,
    };
    if (min..=max).contains(&site.args) && !fields_off {
        return None;
    }
    let call = rules::endpoint_call(name);
    let hint = match field {
        Some(field) => format!("Pass one record with a {field} field."),
        None => String::from("A forward sends this message itself; it takes no payload."),
    };
    Some((
        format!("{call} is a {kind} endpoint: call it as {call}{shown}."),
        hint,
    ))
}

async fn names(
    db: &Database,
    statement: &Statement,
    workspace: &str,
) -> Result<Vec<String>, Failure> {
    let rows = db.query(statement, &[&workspace]).await?;
    rows.iter()
        .map(|row| column::<String>(row, "name"))
        .collect()
}

/// `analyze` after `compileConfig`: every call of the rule against this workspace's endpoints and inboxes.
async fn analyze(
    db: &Database,
    workspace: &str,
    rule: &str,
    program: &Program,
) -> Result<Vec<Found>, Failure> {
    let mut resolved: HashMap<String, (String, bool)> = HashMap::new();
    if !program.refs.is_empty() {
        let wanted = strings_json(&program.refs);
        let rows = db.query(&REFS_RESOLVE, &[&workspace, &wanted]).await?;
        for row in &rows {
            let reference: String = column(row, "ref")?;
            resolved.insert(reference, (column(row, "kind")?, column(row, "ready")?));
        }
    }
    let mut found: Vec<Found> = Vec::new();
    // Endpoint names, then inbox keys: read once, when a call names neither.
    let mut known: Option<(Vec<String>, Vec<String>)> = None;
    for site in &program.sites {
        let name = site.reference.split_once(':').map_or("", |(_, name)| name);
        let inbox = site.reference.starts_with("inbox:");
        let Some((kind, ready)) = resolved.get(&site.reference) else {
            if known.is_none() {
                let endpoints = names(db, &ENDPOINT_NAMES, workspace).await?;
                let inboxes = names(db, &INBOX_NAMES, workspace).await?;
                known = Some((endpoints, inboxes));
            }
            let options: Vec<&str> = known
                .as_ref()
                .map(|(endpoints, inboxes)| if inbox { inboxes } else { endpoints })
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect();
            let guess = rules::closest(name, &options);
            let (message, hint) = if inbox {
                (
                    format!("No inbox has the key {name}."),
                    match guess {
                        Some(guess) => format!("Did you mean inbox.deliver(\"{guess}\")?"),
                        None => String::from(
                            "Give the inbox a key with updateInboundAddress, or use one listed by listInboundAddresses.",
                        ),
                    },
                )
            } else {
                (
                    format!("No endpoint named {name}."),
                    match guess {
                        Some(guess) => format!("Did you mean {}?", rules::endpoint_call(guess)),
                        None => String::from(
                            "Create it first with createEndpoint (type slack, discord, webhook or forward).",
                        ),
                    },
                )
            };
            found.push(Found::at(rule, message, Some(hint), site.line, site.column));
            continue;
        };
        if !*ready {
            found.push(Found::at(
                rule,
                format!(
                    "{} is a forward its recipient declined or stopped.",
                    rules::endpoint_call(name)
                ),
                Some(String::from(
                    "A new request is possible 30 days after; getEndpoint shows its status.",
                )),
                site.line,
                site.column,
            ));
            continue;
        }
        if let Some((message, hint)) = call_problem(site, name, kind) {
            found.push(Found::at(rule, message, Some(hint), site.line, site.column));
        }
    }
    Ok(found)
}

async fn check_rule(
    db: &Database,
    key: &AuthenticatedKey,
    rule: &str,
    compiled: &Result<Program, Diag>,
    lists: Option<Vec<(String, Vec<String>)>>,
) -> Result<WriteOk, Failure> {
    auth::require_receiving_admin(&key.row)?;
    let workspace = key.row.workspace_id.as_str();
    let lists = match lists {
        Some(lists) => lists,
        None => {
            let rows = db.query(&SAVED_CONFIG, &[&workspace]).await?;
            let row = rows.first().ok_or_else(Failure::internal)?;
            let saved: Option<String> = column(row, "config")?;
            rules::saved_config(saved.as_deref())?.sender_lists
        }
    };
    let mut diagnostics: Vec<Found> = Vec::new();
    match compiled {
        Err(diag) => diagnostics.push(Found {
            rule: rule.to_owned(),
            line: u64::from(diag.line),
            column: u64::from(diag.column),
            end_line: u64::from(diag.end_line),
            end_column: u64::from(diag.end_column),
            message: diag.message.clone(),
            hint: diag.hint.clone(),
        }),
        Ok(program) => {
            // `compileConfig`: the sender lists the rule reads, then the size of the plan.
            let list_names: Vec<&str> = lists.iter().map(|(name, _)| name.as_str()).collect();
            let mut said: Vec<String> = Vec::new();
            for list in &program.lists {
                if list_names.contains(&list.name.as_str()) {
                    continue;
                }
                let hint = match rules::closest(&list.name, &list_names) {
                    Some(guess) => format!("Did you mean \"{guess}\"?"),
                    None => String::from(
                        "Add it to senderLists, for example { \"vip\": [\"ceo@example.com\", \"@partner.com\"] }.",
                    ),
                };
                let missing = Found::at(
                    rule,
                    format!("No sender list named {}.", list.name),
                    Some(hint),
                    list.line,
                    list.column,
                );
                let text = missing.text();
                if !said.contains(&text) && diagnostics.len() < 50 {
                    said.push(text);
                    diagnostics.push(missing);
                }
            }
            if diagnostics.is_empty() {
                let plan = format!(
                    "{{\"rituals\":{{{}:{}}},\"attachments\":[],\"evaluateDomains\":[],\"evaluateRoutes\":[],\"senderLists\":{},\"refs\":{{}}}}",
                    lang::quoted(rule),
                    program.json,
                    lists_json(&lists)
                );
                if plan.len() > PLAN_MAX_BYTES {
                    diagnostics.push(Found::at(
                        "",
                        String::from("The workspace rule plan exceeds 256 KiB."),
                        Some(String::from("Shorten rules or sender lists.")),
                        1,
                        1,
                    ));
                } else {
                    diagnostics = analyze(db, workspace, rule, program).await?;
                }
            }
        }
    }
    let shown: Vec<String> = diagnostics.iter().map(Found::json).collect();
    let mut calls: Vec<String> = Vec::new();
    let mut decisions: Vec<String> = Vec::new();
    let mut questions: Vec<String> = Vec::new();
    let mut read: Vec<String> = Vec::new();
    if let Ok(program) = compiled {
        for reference in &program.refs {
            calls.push(match reference.strip_prefix("inbox:") {
                Some(inbox) => format!("inbox.deliver(\"{inbox}\")"),
                None => {
                    rules::endpoint_call(reference.strip_prefix("endpoint:").unwrap_or(reference))
                }
            });
        }
        for (name, omen) in &program.omens {
            decisions.push(name.clone());
            questions.push(format!(
                "{}:{}",
                lang::quoted(name),
                lang::quoted(&omen.prompt)
            ));
        }
        for list in &program.lists {
            if !read.contains(&list.name) {
                read.push(list.name.clone());
            }
        }
    }
    Ok(WriteOk::json(format!(
        "{{\"ok\":{},\"diagnostics\":[{}],\"calls\":{},\"decisions\":{},\"questions\":{{{}}},\"lists\":{}}}",
        diagnostics.is_empty(),
        shown.join(","),
        strings_json(&calls),
        strings_json(&decisions),
        questions.join(","),
        strings_json(&read)
    )))
}

// ---------- saveRule (routes.ts:395, edit, save) ----------

/// Every saved rule but `target`, compiled: nothing when one does not compile here, or `target` would be a 51st.
fn others(config: &Config, target: &str) -> Option<Vec<(String, Program)>> {
    let kept = config.rituals.iter().filter(|ritual| ritual.key != target);
    if kept.clone().count() >= 50 {
        return None;
    }
    kept.map(|ritual| {
        let program = lang::compile_ritual(&ritual.source, true).ok()?;
        Some((ritual.key.clone(), program))
    })
    .collect()
}

enum Probe {
    Ready(Box<AuthenticatedKey>),
    Peek(Option<String>),
    Unowned,
    Refused(Failure),
}

/// Runs a gated probe statement (`GATE_SAVE_PROBE`): authenticates and enforces
/// `auth::working_key` in one round trip, returning `Probe::Ready` when the gate passed and charged the key,
/// or `Probe::Peek` (uncharged, and only for an active, ordinary, unrestricted `manage` key) when Rust must
/// inspect the workspace's saved JSON before deciding whether to charge.
async fn probe_gated(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    statement: &Statement,
    extra: &[&(dyn ToSql + Sync)],
    peek_column: &str,
) -> Probe {
    let clock_iso = clock::now_iso();
    let mut values: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(3 + extra.len());
    values.push(&settings.rate_limit);
    values.push(&key_hash);
    values.push(&clock_iso);
    values.extend_from_slice(extra);
    let rows = match db.query(statement, &values).await {
        Ok(rows) => rows,
        Err(failure) => return Probe::Refused(failure),
    };
    if rows.len() > 1 {
        return Probe::Refused(Failure::internal());
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => Probe::Refused(Failure::internal()),
            Err(failure) => Probe::Refused(failure),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return Probe::Refused(failure),
    };
    let gated_ok = match column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => return Probe::Refused(failure),
    };
    if key.sender_id.is_some() || key.grant_id.is_some() {
        return if key.used.is_none() {
            Probe::Unowned
        } else {
            Probe::Refused(Failure::internal())
        };
    }
    if gated_ok {
        if key.used.is_none() {
            return Probe::Refused(Failure::internal());
        }
        return match column::<String>(row, "key_id") {
            Ok(id) => Probe::Ready(Box::new(AuthenticatedKey { id, row: key })),
            Err(failure) => Probe::Refused(failure),
        };
    }
    if key.used.is_some() {
        return Probe::Refused(Failure::internal());
    }
    if !key.manages() || !key.domains.is_empty() {
        return Probe::Unowned;
    }
    match column::<Option<String>>(row, peek_column) {
        Ok(saved) => Probe::Peek(saved),
        Err(failure) => Probe::Refused(failure),
    }
}

/// Runs the non-charging `GATE_AUTH_PROBE` before any rule source or MIME body is parsed.
/// Returns `Err(Read)` for 401/5xx responses (unknown, revoked, expired, or DB/invariant errors),
/// `Ok(false)` when the caller should pass through uncharged (sender-bound, approval-backed,
/// non-manage, domain-restricted, or over minute budget), and `Ok(true)` when parsing may proceed.
async fn probe_parse_allowed(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    started: Instant,
) -> Result<bool, Read> {
    let clock_iso = clock::now_iso();
    let values: [&(dyn ToSql + Sync); 3] = [&settings.rate_limit, &key_hash, &clock_iso];
    let refuse = |failure| Err(finish_write(None, started, Err((failure, Vec::new()))));
    let rows = match db.query(&GATE_AUTH_PROBE, &values).await {
        Ok(rows) => rows,
        Err(failure) => return refuse(failure),
    };
    if rows.len() > 1 {
        return refuse(Failure::internal());
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => refuse(Failure::internal()),
            Err(failure) => refuse(failure),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return refuse(failure),
    };
    let gated_ok = match column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => return refuse(failure),
    };
    if gated_ok || key.used.is_some() {
        return refuse(Failure::internal());
    }
    if key.sender_id.is_some() || key.grant_id.is_some() {
        return Ok(false);
    }
    if !key.manages() || !key.domains.is_empty() {
        return Ok(false);
    }
    match column::<bool>(row, "allow_parse") {
        Ok(allowed) => Ok(allowed),
        Err(failure) => refuse(failure),
    }
}

/// Authenticates `saveRule`, probing other saved rules before charging when the workspace has any.
async fn probe_and_auth_save(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    target: &str,
) -> AuthResult {
    match probe_gated(
        db,
        settings,
        key_hash,
        &GATE_SAVE_PROBE,
        &[&target],
        "peek_config",
    )
    .await
    {
        Probe::Ready(key) => AuthResult::Ok(key),
        Probe::Unowned | Probe::Peek(None) => AuthResult::Unowned,
        Probe::Refused(failure) => AuthResult::Refused(failure),
        Probe::Peek(Some(saved)) => {
            let target = target.to_owned();
            let compilable = !saved.is_empty()
                && run_compile(move || {
                    rules::saved_config(Some(&saved))
                        .ok()
                        .is_some_and(|config| others(&config, &target).is_some())
                })
                .await
                .unwrap_or(false);
            if compilable {
                authenticate_gated(db, settings, key_hash, &GATE_SAVE, &[]).await
            } else {
                AuthResult::Unowned
            }
        }
    }
}

/// `edit` with saveRule's change, in the transaction `save_rule` commits or rolls back.
async fn save_edit(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    save: &Save,
    program: &Program,
    meta: &AuditMeta,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    lock_mailbox_lane(tx, workspace, "address")
        .await
        .map_err(rules::db_error)?;
    let (version, saved) = rules::current(tx, workspace).await?;
    rules::check_version(save.if_match.as_deref(), version)?;
    let config = rules::saved_config(saved.as_deref())?;
    // What the uncharged read found compilable changed since: the caller retries.
    let kept = if config.rituals.iter().any(|ritual| ritual.key != save.key) {
        let kept_config = config.clone();
        let target = save.key.clone();
        let Some(compiled) = run_compile(move || others(&kept_config, &target)).await else {
            return Err(Failure::internal());
        };
        let Some(kept) = compiled else {
            return Err(rules::raced());
        };
        kept
    } else {
        Vec::new()
    };
    let prev = config.rituals.iter().find(|ritual| ritual.key == save.key);
    let rule = Ritual {
        key: save.rule.key.clone(),
        source: save.rule.source.clone(),
        recipe: save
            .rule
            .recipe
            .clone()
            .or_else(|| prev.and_then(|prev| prev.recipe.clone())),
        enabled: save
            .rule
            .enabled
            .or_else(|| prev.and_then(|prev| prev.enabled)),
    };
    let mut next = config.clone();
    next.rituals.retain(|ritual| ritual.key != save.key);
    next.rituals.push(rule);
    let mut extra: HashMap<String, Ir> = HashMap::with_capacity(kept.len() + 1);
    for (name, compiled) in &kept {
        if !extra.contains_key(name) {
            extra.insert(name.clone(), saved_ir(compiled));
        }
    }
    extra.insert(save.key.clone(), saved_ir(program));
    let saved = rules::save_with_extra(tx, key, next, version, extra).await?;
    let summary = json!({
        "before": { "version": version },
        "after": { "version": saved.version, "key": save.key },
    });
    record_audit(
        tx,
        workspace,
        &key.id,
        meta,
        "ritual.save",
        Some("ritual"),
        Some(save.key.as_str()),
        &summary,
    )
    .await
    .map_err(rules::db_error)?;
    Ok(WriteOk::json(rules::state_json(&saved)?).with_etag(format!("\"{}\"", saved.version)))
}

async fn save_rule(
    db: &Database,
    key: &AuthenticatedKey,
    save: &Save,
    program: Option<&Program>,
    meta: &AuditMeta,
) -> Result<WriteOk, Failure> {
    let Some(program) = program else {
        return Err(rules::refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_KEY",
            "The rule key must match the URL.",
            None,
        ));
    };
    auth::require_receiving_admin_write(&key.row)?;
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    match save_edit(&mut tx, key, save, program, meta).await {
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

// ---------- execute ----------

/// The key a write runs as, or the answer it ends with.
fn signed(result: AuthResult, started: Instant) -> Result<Box<AuthenticatedKey>, Read> {
    match result {
        AuthResult::Ok(key) => Ok(key),
        AuthResult::Unowned => Err(Read::Unowned),
        AuthResult::Refused(failure) => {
            Err(finish_write(None, started, Err((failure, Vec::new()))))
        }
    }
}

/// Executes a prepared `rules_r7` command.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    _path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let (key, ran) = match cmd {
        Command::Check(check) => {
            match probe_parse_allowed(db, settings, key_hash, started).await {
                Ok(true) => {}
                Ok(false) => return Read::Unowned,
                Err(answer) => return answer,
            }
            let source = check.source;
            let Some(Some(compiled)) = run_compile(move || compile_check(&source)).await else {
                return Read::Unowned;
            };
            let key = match signed(authenticate(db, settings, key_hash).await, started) {
                Ok(key) => key,
                Err(answer) => return answer,
            };
            let ran = check_rule(db, &key, &check.key, &compiled, check.lists).await;
            (key, ran)
        }
        Command::Save(save) => {
            if save.rule.key != save.key {
                // The handler refuses a body/URL key mismatch before reading the rule source.
                let key = match signed(authenticate(db, settings, key_hash).await, started) {
                    Ok(key) => key,
                    Err(answer) => return answer,
                };
                let ran = save_rule(db, &key, &save, None, audit).await;
                (key, ran)
            } else {
                match probe_parse_allowed(db, settings, key_hash, started).await {
                    Ok(true) => {}
                    Ok(false) => return Read::Unowned,
                    Err(answer) => return answer,
                }
                let source = save.rule.source.clone();
                let Some(Ok(program)) =
                    run_compile(move || lang::compile_ritual(&source, false)).await
                else {
                    return Read::Unowned;
                };
                // What the write would compile again is judged before the key is charged.
                let gated = probe_and_auth_save(db, settings, key_hash, &save.key).await;
                let key = match signed(gated, started) {
                    Ok(key) => key,
                    Err(answer) => return answer,
                };
                let ran = save_rule(db, &key, &save, Some(&program), audit).await;
                (key, ran)
            }
        }
        Command::Test(input) => {
            match probe_parse_allowed(db, settings, key_hash, started).await {
                Ok(true) => {}
                Ok(false) => return Read::Unowned,
                Err(answer) => return answer,
            }
            let Some(Some(prepared)) = run_compile(move || prepare_dry(*input)).await else {
                return Read::Unowned;
            };
            match prepared {
                PreparedTest::Refused { code, message } => {
                    let key = match signed(authenticate(db, settings, key_hash).await, started) {
                        Ok(key) => key,
                        Err(answer) => return answer,
                    };
                    let ran = match auth::require_receiving_admin(&key.row) {
                        Ok(()) => Err(rules::refusal(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            code,
                            message,
                            None,
                        )),
                        Err(failure) => Err(failure),
                    };
                    (key, ran)
                }
                PreparedTest::Ready(dry) => {
                    // Draft configs are rejected above when any rule contains a regex; saved configs
                    // are gated so any workspace with a `"regex"` token in programs passes through
                    // uncharged (preserving TypeScript's re2js lazy-DFA step accounting).
                    let gated = if dry.draft.is_some() {
                        authenticate(db, settings, key_hash).await
                    } else {
                        authenticate_gated(db, settings, key_hash, &GATE_TEST, &[]).await
                    };
                    let key = match signed(gated, started) {
                        Ok(key) => key,
                        Err(answer) => return answer,
                    };
                    let ran = match auth::require_receiving_admin(&key.row) {
                        Ok(()) => test_rules(db, settings, &key, *dry).await,
                        Err(failure) => Err(failure),
                    };
                    (key, ran)
                }
            }
        }
        Command::TestRefused { code, message } => {
            let key = match signed(authenticate(db, settings, key_hash).await, started) {
                Ok(key) => key,
                Err(answer) => return answer,
            };
            let ran = match auth::require_receiving_admin(&key.row) {
                Ok(()) => Err(rules::refusal(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    code,
                    message,
                    None,
                )),
                Err(failure) => Err(failure),
            };
            (key, ran)
        }
    };
    finish_write(
        Some(key.row.workspace_id.clone()),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}

// ---------- testRules: the pasted message (mailbox/ingest/pipeline.ts parseInboundMime, postal-mime) ----------

/// A parsed address: its display name, and the address in lower case.
type Mailbox = (Option<String>, String);

/// A pasted message postal-mime and this server read alike: a plain one.
#[derive(Debug)]
pub(crate) struct Pasted {
    subject: String,
    from: Option<Mailbox>,
    to: Vec<Mailbox>,
    cc: Vec<Mailbox>,
    reply_to: Vec<Mailbox>,
    /// Each header's name as written and its value, but for Bcc (`headersOf`).
    headers: Vec<(String, String)>,
    text: String,
    size: usize,
}

/// `local@host` in the plainest form an address has, in lower case.
fn plain_address(text: &str) -> Option<String> {
    let (local, host) = text.split_once('@')?;
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-'));
    let host_ok = host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    (local_ok && host_ok).then(|| text.to_ascii_lowercase())
}

/// An address header's mailboxes, each `local@host` or `Some Name <local@host>`. Any other form is
/// postal-mime's address parser's to read.
fn mailboxes(value: &str) -> Option<Vec<Mailbox>> {
    if value.is_empty() {
        return Some(Vec::new());
    }
    value
        .split(',')
        .map(|piece| {
            let piece = piece.trim_matches(' ');
            let Some(open) = piece.strip_suffix('>') else {
                return Some((None, plain_address(piece)?));
            };
            let (name, address) = open.split_once(" <")?;
            let named = !name.is_empty()
                && name.len() <= 64
                && name.split(' ').all(|word| {
                    !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_alphanumeric())
                });
            if !named {
                return None;
            }
            Some((Some(name.to_owned()), plain_address(address)?))
        })
        .collect()
}

/// The one header of this name, when there is at most one.
fn single<'a>(headers: &'a [(String, String)], name: &str) -> Option<Option<&'a str>> {
    let mut found = headers
        .iter()
        .filter(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str());
    let first = found.next();
    if found.next().is_some() {
        return None;
    }
    Some(first)
}

/// `parseInboundMime` of a plain message: headers of one line each in printable ASCII, no MIME structure, and a
/// body in ASCII. Nothing for any other message, which postal-mime reads.
fn pasted(mime: &str) -> Option<Pasted> {
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut header_bytes = 0usize;
    let mut rest = mime;
    let body = loop {
        if rest.is_empty() {
            break None;
        }
        let (line, after) = rest.split_once('\n').unwrap_or((rest, ""));
        let line = line.strip_suffix('\r').unwrap_or(line);
        rest = after;
        if line.is_empty() {
            break Some(after);
        }
        header_bytes += line.len();
        if headers.len() >= 200 || header_bytes > 32 * 1024 || line.len() > 998 {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        let plain = !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            && !value.contains("=?");
        if !plain {
            return None;
        }
        headers.push((name.to_owned(), value.trim_matches(' ').to_owned()));
    };
    if headers.is_empty() {
        return None;
    }
    let mut typed = false;
    let mut encoded = false;
    for (name, value) in &headers {
        let name = name.to_ascii_lowercase();
        let value = value.to_ascii_lowercase();
        match name.as_str() {
            "content-type" => {
                let plain = matches!(
                    value.as_str(),
                    "text/plain"
                        | "text/plain; charset=utf-8"
                        | "text/plain; charset=\"utf-8\""
                        | "text/plain; charset=us-ascii"
                        | "text/plain; charset=\"us-ascii\""
                );
                if typed || !plain {
                    return None;
                }
                typed = true;
            }
            "content-transfer-encoding" => {
                if encoded || !matches!(value.as_str(), "7bit" | "8bit") {
                    return None;
                }
                encoded = true;
            }
            other if other.starts_with("content-") => return None,
            _ => {}
        }
    }
    let from = match single(&headers, "from")? {
        Some(value) => mailboxes(value)?.into_iter().next(),
        None => None,
    };
    let to = mailboxes(single(&headers, "to")?.unwrap_or_default())?;
    let cc = mailboxes(single(&headers, "cc")?.unwrap_or_default())?;
    let reply_to = mailboxes(single(&headers, "reply-to")?.unwrap_or_default())?;
    let subject = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("subject"))
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    let text = match body {
        None => String::new(),
        Some(body) => {
            let printable = body
                .bytes()
                .all(|byte| matches!(byte, b'\t' | b'\n' | b'\r' | 0x20..=0x7e));
            if !printable {
                return None;
            }
            // Text is LF, and its last line ends with one.
            let mut text = body.replace("\r\n", "\n");
            if text.contains('\r') || text.bytes().filter(|byte| *byte == b'\n').count() > 20_000 {
                return None;
            }
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text
        }
    };
    headers.retain(|(name, _)| {
        !name.eq_ignore_ascii_case("bcc") && !name.eq_ignore_ascii_case("resent-bcc")
    });
    Some(Pasted {
        subject,
        from,
        to,
        cc,
        reply_to,
        headers,
        text,
        size: mime.len(),
    })
}

// ---------- testRules: the message a rule sees (pipeline.ts projectEmail, inboxes/content.ts visibleMail) ----------

fn record(entries: Vec<(&str, Value)>) -> Value {
    Value::record(
        entries
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

/// JavaScript's `\s`, in ASCII.
fn js_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `visibleMail`'s plain links: each `/\bhttps?:\/\/[^\s<>"'`]+/gi` of an ASCII text that is a web address,
/// without what punctuation ends it, once each and twenty at most. Each as `{ text, href, mismatch }`.
fn plain_links(text: &str, control: Option<&RunControl>) -> Result<Vec<Value>, Failure> {
    let bytes = text.as_bytes();
    let mut links: Vec<Value> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() && links.len() < 20 {
        if control.is_some_and(RunControl::check) {
            return Err(rule_test_timeout());
        }
        let bounded = at == 0
            || bytes
                .get(at - 1)
                .is_none_or(|before| !before.is_ascii_alphanumeric() && *before != b'_');
        let scheme = bytes
            .get(at..at + 4)
            .is_some_and(|found| found.eq_ignore_ascii_case(b"http"));
        if !(bounded && scheme) {
            at += 1;
            continue;
        }
        let secure = usize::from(matches!(bytes.get(at + 4), Some(b's' | b'S')));
        let begin = at + 4 + secure + 3;
        if bytes.get(at + 4 + secure..begin) != Some(b"://".as_slice()) {
            at += 1;
            continue;
        }
        let mut end = begin;
        while bytes.get(end).is_some_and(|byte| {
            !js_space(*byte) && !matches!(byte, b'<' | b'>' | b'"' | b'\'' | b'`')
        }) {
            end += 1;
        }
        if end == begin {
            at += 1;
            continue;
        }
        let mut raw = text.get(at..end).unwrap_or_default();
        at = end;
        // Pre-count excess closing delimiters in one pass so trailing trimming stays O(n).
        let (mut paren_excess, mut bracket_excess, mut brace_excess) = (0isize, 0isize, 0isize);
        for &byte in raw.as_bytes() {
            match byte {
                b'(' => paren_excess -= 1,
                b')' => paren_excess += 1,
                b'[' => bracket_excess -= 1,
                b']' => bracket_excess += 1,
                b'{' => brace_excess -= 1,
                b'}' => brace_excess += 1,
                _ => {}
            }
        }
        while raw.len() > 8 {
            if control.is_some_and(RunControl::check) {
                return Err(rule_test_timeout());
            }
            let Some(last) = raw.as_bytes().last().copied() else {
                break;
            };
            let cut = match last {
                b'.' | b',' | b';' | b':' | b'!' | b'?' | b'\'' | b'"' => true,
                b')' if paren_excess > 0 => {
                    paren_excess -= 1;
                    true
                }
                b']' if bracket_excess > 0 => {
                    bracket_excess -= 1;
                    true
                }
                b'}' if brace_excess > 0 => {
                    brace_excess -= 1;
                    true
                }
                _ => false,
            };
            if !cut {
                break;
            }
            raw = raw.get(..raw.len() - 1).unwrap_or_default();
        }
        if control.is_some_and(RunControl::check_now) {
            return Err(rule_test_timeout());
        }
        let Ok(url) = url::Url::parse(raw) else {
            continue;
        };
        let web = matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none_or(str::is_empty);
        if !web || seen.iter().any(|href| href == url.as_str()) {
            continue;
        }
        seen.push(url.as_str().to_owned());
        links.push(record(vec![
            ("text", Value::text(raw)),
            ("href", Value::text(url.as_str())),
            ("mismatch", Value::Bool(false)),
        ]));
    }
    Ok(links)
}

/// `projectEmail`'s `mailbox`.
fn mailbox_value(name: Option<&str>, address: &str) -> Value {
    let (local, domain) = address.split_once('@').unwrap_or((address, ""));
    record(vec![
        ("name", name.map_or(Value::Null, Value::text)),
        ("address", Value::text(address)),
        ("local", Value::text(local)),
        ("domain", Value::text(domain)),
    ])
}

fn mailbox_values(list: &[Mailbox]) -> Value {
    Value::list(
        list.iter()
            .map(|(name, address)| mailbox_value(name.as_deref(), address))
            .collect(),
    )
}

/// `projectEmail` of a pasted message, as testRules gives it one (`routes.ts:488-516`): no verdicts, no
/// attachments, received now.
fn email_value(
    message: &Pasted,
    recipients: &[String],
    received: &str,
    control: Option<&RunControl>,
) -> Result<Value, Failure> {
    if control.is_some_and(RunControl::check_now) {
        return Err(rule_test_timeout());
    }
    let mut headers: Vec<(String, Vec<Value>)> = Vec::new();
    for (name, value) in &message.headers {
        let name = name.to_ascii_lowercase();
        let place = headers.iter().position(|(known, _)| *known == name);
        match place.and_then(|place| headers.get_mut(place)) {
            Some((_, values)) => values.push(Value::text(value)),
            None => headers.push((name, vec![Value::text(value)])),
        }
    }
    let count = |name: &str| {
        headers
            .iter()
            .find(|(known, _)| known == name)
            .map_or(0, |(_, values)| values.len())
    };
    // `brand.ts loopHeaderNames`.
    let hops = count("x-nightmail-loop") + count("x-bane-loop") + count("x-opensend-loop");
    let list_id = headers
        .iter()
        .find(|(known, _)| known == "list-id")
        .and_then(|(_, values)| values.first().cloned())
        .unwrap_or(Value::Null);
    let auto_reply = count("auto-submitted") > 0;
    let bulk = count("list-id") > 0;
    if control.is_some_and(RunControl::check_now) {
        return Err(rule_test_timeout());
    }
    let visible = display_text(&message.text);
    let hidden = *visible != *message.text;
    let links = plain_links(&visible, control)?;
    let from = match &message.from {
        Some((name, address)) => mailbox_value(name.as_deref(), address),
        None => mailbox_value(None, ""),
    };
    Ok(record(vec![
        ("id", Value::text("msg_preview")),
        ("messageId", Value::Undefined),
        ("subject", Value::text(&message.subject)),
        ("from", from),
        ("to", mailbox_values(&message.to)),
        ("cc", mailbox_values(&message.cc)),
        ("replyTo", mailbox_values(&message.reply_to)),
        (
            "envelope",
            record(vec![
                ("from", Value::Undefined),
                (
                    "to",
                    Value::list(
                        recipients
                            .iter()
                            .map(|address| Value::text(address))
                            .collect(),
                    ),
                ),
            ]),
        ),
        ("date", Value::Undefined),
        ("receivedAt", Value::text(received)),
        ("size", Value::number(message.size)),
        (
            "headers",
            Value::record(
                headers
                    .into_iter()
                    .map(|(name, values)| (name, Value::list(values)))
                    .collect(),
            ),
        ),
        (
            "text",
            Value::text(lang::utf16_prefix(&message.text, 65_536)),
        ),
        (
            "visibleText",
            Value::text(lang::utf16_prefix(ext::js_trim(&visible), 65_536)),
        ),
        ("hiddenContent", Value::Bool(hidden)),
        ("links", Value::list(links)),
        ("html", Value::Null),
        ("attachments", Value::list(Vec::new())),
        ("images", Value::list(Vec::new())),
        (
            "auth",
            record(vec![
                ("fromVerified", Value::Bool(false)),
                ("spf", Value::text("none")),
                ("dkim", Value::text("none")),
                ("dmarc", Value::text("none")),
            ]),
        ),
        (
            "spam",
            record(vec![
                ("ses", Value::text("none")),
                ("junk", Value::Bool(false)),
                ("reason", Value::Null),
            ]),
        ),
        (
            "flags",
            record(vec![
                ("automated", Value::Bool(false)),
                ("autoReply", Value::Bool(auto_reply)),
                ("bulk", Value::Bool(bulk)),
                ("listId", list_id),
                ("forwardHops", Value::number(hops)),
                ("baneHops", Value::number(hops)),
            ]),
        ),
        (
            "thread",
            record(vec![
                ("id", Value::Null),
                ("isReply", Value::Bool(false)),
                ("inReplyTo", Value::Null),
                ("references", Value::list(Vec::new())),
            ]),
        ),
        ("parsed", Value::Bool(true)),
        ("truncated", Value::Bool(false)),
    ]))
}

// ---------- testRules: the claim input (mailbox/routing-match.ts RoutingInput) ----------

/// A plan's or an exact route's `to`.
#[derive(Debug, Deserialize)]
#[serde(from = "Json")]
enum Reach {
    Drop,
    List(Vec<String>),
}

impl From<Json> for Reach {
    fn from(value: Json) -> Self {
        match value {
            Json::String(text) if text == "drop" => Self::Drop,
            Json::Array(items) => Self::List(
                items
                    .into_iter()
                    .filter_map(|item| match item {
                        Json::String(text) => Some(text),
                        _ => None,
                    })
                    .collect(),
            ),
            _ => Self::List(Vec::new()),
        }
    }
}

/// `routing-match.ts Route`: an exact route, or one of a host's patterns.
#[derive(Debug, Deserialize)]
struct Route {
    id: Option<String>,
    #[serde(rename = "match")]
    pattern: String,
    to: Reach,
    subaddresses: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct Host {
    default: Option<String>,
    #[serde(default)]
    patterns: Vec<Route>,
}

#[derive(Debug, Deserialize)]
struct Owner {
    id: String,
    #[serde(default)]
    public: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Inbox {
    dmarc: Option<bool>,
    created: Option<String>,
    expires: Option<String>,
    delete_after: Option<String>,
}

/// `routing-match.ts RoutingInput` as `mail_route_input` writes it (migrations 136 and 163).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RouteInput {
    version: i64,
    #[serde(default)]
    legacy: bool,
    hosts: Option<HashMap<String, Host>>,
    exact: Option<HashMap<String, Route>>,
    owners: Option<HashMap<String, Owner>>,
    boxes: Option<HashMap<String, Inbox>>,
    hooks: Option<HashMap<String, Option<String>>>,
    route_owners: Option<HashMap<String, Vec<String>>>,
    grants: Option<Vec<String>>,
    #[serde(default)]
    programs: Json,
}

/// A compiled rule as the plan holds it.
#[derive(Debug)]
struct Compiled {
    /// `ir.v === 1`.
    current: bool,
    root: Inst,
    refs: Vec<String>,
    /// In the order JavaScript lists them: as jsonb writes an object's members.
    omens: Vec<(String, OmenDef)>,
    lists: Vec<String>,
}

#[derive(Debug)]
struct Attachment {
    ritual: String,
    target: String,
    next: bool,
}

/// `pipeline.ts Programs`.
#[derive(Debug, Default)]
struct Plan {
    rituals: HashMap<String, Compiled>,
    attachments: Vec<Attachment>,
    sender_lists: Vec<(String, Vec<String>)>,
    evaluate_domains: Vec<String>,
    evaluate_routes: Vec<String>,
    refs: HashMap<String, String>,
    types: HashMap<String, String>,
    /// The approval that owns each part, for those one owns.
    owners: HashMap<String, String>,
}

fn texts(value: Option<&Json>) -> Vec<String> {
    value
        .and_then(Json::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn text_map(value: Option<&Json>) -> HashMap<String, String> {
    value
        .and_then(Json::as_object)
        .map(|fields| {
            fields
                .iter()
                .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

/// An instruction of a stored rule. One that is none runs as an invalid instruction.
fn inst_of(value: &Json, depth: usize) -> Inst {
    let Some(fields) = value.as_object() else {
        return Inst::new(Op::Other, 0);
    };
    let line = fields
        .get("l")
        .and_then(Json::as_u64)
        .and_then(|line| u32::try_from(line).ok())
        .unwrap_or(0);
    let op = fields
        .get("op")
        .and_then(Json::as_str)
        .map_or(Op::Other, Op::of);
    let mut inst = Inst::new(op, line);
    inst.k = fields.get("k").and_then(Json::as_str).map(str::to_owned);
    if depth + 1 < lang::IR_DEPTH
        && let Some(items) = fields.get("a").and_then(Json::as_array)
    {
        inst.a = Some(items.iter().map(|item| inst_of(item, depth + 1)).collect());
    }
    inst.v = match fields.get("v") {
        Some(Json::Null) => Some(Lit::Null),
        Some(Json::Bool(flag)) => Some(Lit::Bool(*flag)),
        Some(Json::Number(number)) => Some(Lit::Num(number.as_f64().unwrap_or(f64::NAN))),
        Some(Json::String(text)) => Some(Lit::Str(text.clone())),
        _ => None,
    };
    inst.p = fields.get("p").and_then(Json::as_array).and_then(|items| {
        let span: Vec<u32> = items
            .iter()
            .filter_map(|item| item.as_u64().and_then(|part| u32::try_from(part).ok()))
            .collect();
        <[u32; 4]>::try_from(span).ok()
    });
    inst
}

fn compiled_of(ir: &Json) -> Compiled {
    let mut omens: Vec<(String, OmenDef)> = ir
        .get("omens")
        .and_then(Json::as_object)
        .map(|fields| {
            fields
                .iter()
                .map(|(name, omen)| {
                    let boolean = omen.get("type").and_then(Json::as_str) == Some("boolean");
                    let on_error = match omen.get("onError") {
                        Some(Json::String(_)) => OnError::Defer,
                        Some(Json::Bool(flag)) => OnError::Flag(*flag),
                        Some(Json::Number(number)) => {
                            OnError::Score(number.as_f64().unwrap_or(0.0))
                        }
                        _ if boolean => OnError::Flag(false),
                        _ => OnError::Score(0.0),
                    };
                    let def = OmenDef {
                        prompt: omen
                            .get("prompt")
                            .and_then(Json::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        boolean,
                        threshold: omen.get("threshold").and_then(Json::as_f64).unwrap_or(0.5),
                        on_error,
                    };
                    (name.clone(), def)
                })
                .collect()
        })
        .unwrap_or_default();
    // jsonb writes an object's members shortest name first, then in byte order.
    omens.sort_by(|(left, _), (right, _)| {
        left.len()
            .cmp(&right.len())
            .then_with(|| left.as_bytes().cmp(right.as_bytes()))
    });
    Compiled {
        current: ir.get("v").and_then(Json::as_f64) == Some(1.0),
        root: ir
            .get("root")
            .map_or_else(|| Inst::new(Op::Other, 0), |root| inst_of(root, 0)),
        refs: texts(ir.get("refs")),
        omens,
        lists: ir
            .get("lists")
            .and_then(Json::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get("name").and_then(Json::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn plan_has_no_regex(plan: &Plan) -> bool {
    plan.rituals
        .values()
        .all(|compiled| !compiled.current || !lang::has_regex(&compiled.root, 0))
}

/// The plan of a claim input; an empty one for a workspace with none (`routes.ts:560`).
fn plan_of(programs: &Json) -> Plan {
    let Some(fields) = programs.as_object() else {
        return Plan::default();
    };
    Plan {
        rituals: fields
            .get("rituals")
            .and_then(Json::as_object)
            .map(|rituals| {
                rituals
                    .iter()
                    .map(|(key, ir)| (key.clone(), compiled_of(ir)))
                    .collect()
            })
            .unwrap_or_default(),
        attachments: fields
            .get("attachments")
            .and_then(Json::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        Some(Attachment {
                            ritual: item.get("ritual")?.as_str()?.to_owned(),
                            target: item.get("target")?.as_str()?.to_owned(),
                            next: item
                                .get("continue")
                                .and_then(Json::as_bool)
                                .unwrap_or(false),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
        sender_lists: fields
            .get("senderLists")
            .and_then(Json::as_object)
            .map(|lists| {
                lists
                    .iter()
                    .map(|(name, entries)| (name.clone(), texts(Some(entries))))
                    .collect()
            })
            .unwrap_or_default(),
        evaluate_domains: texts(fields.get("evaluateDomains")),
        evaluate_routes: texts(fields.get("evaluateRoutes")),
        refs: text_map(fields.get("refs")),
        types: text_map(fields.get("types")),
        owners: text_map(fields.get("owners")),
    }
}

// ---------- testRules: the matcher (mailbox/routing-match.ts) ----------

/// `pipeline.ts RitualDecision`: what the rules decided for one recipient.
#[derive(Debug, Default)]
struct Decision {
    refs: Vec<String>,
    bodies: Vec<(String, Value)>,
    actions: Vec<(String, Vec<Call>)>,
    labels: Vec<String>,
    junk: bool,
    dropped: bool,
    warnings: Vec<String>,
}

/// One endpoint call a rule queued.
#[derive(Debug)]
struct Call {
    /// `ritualAction`, which the rule operations name `actionId`.
    id: String,
    grants: Vec<String>,
    body: Option<Value>,
}

struct Resolved<'a> {
    tier: &'static str,
    route: Option<&'a Route>,
    /// The destinations, or nothing for `'drop'`.
    to: Option<Vec<&'a str>>,
}

fn reach(to: &Reach) -> Option<Vec<&str>> {
    match to {
        Reach::Drop => None,
        Reach::List(list) => Some(list.iter().map(String::as_str).collect()),
    }
}

/// A route no approval owns, or whose owning approvals all still stand (`resolve`'s `active`).
fn route_active(input: &RouteInput, route: &Route) -> bool {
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

/// `resolve`'s `at`: the exact route for an address, else the inbox that owns it.
fn at_address<'a>(input: &'a RouteInput, address: &str) -> Option<Resolved<'a>> {
    let route = input.exact.as_ref().and_then(|exact| exact.get(address));
    if let Some(route) = route
        && route_active(input, route)
    {
        return Some(Resolved {
            tier: "exact",
            route: Some(route),
            to: reach(&route.to),
        });
    }
    let owner = input
        .owners
        .as_ref()
        .and_then(|owners| owners.get(address))?;
    Some(Resolved {
        tier: "address",
        route: None,
        to: Some(if owner.public {
            Vec::new()
        } else {
            vec![owner.id.as_str()]
        }),
    })
}

/// `routing-match.ts resolve`: the most specific tier that matches.
fn resolve<'a>(input: &'a RouteInput, address: &str) -> Resolved<'a> {
    let host = address
        .split('@')
        .nth(1)
        .and_then(|host| input.hosts.as_ref()?.get(host));
    let base = plus_base(address);
    let pattern = |catch_all: bool| -> Option<Resolved<'a>> {
        let route = host?.patterns.iter().find(|route| {
            route_active(input, route)
                && route.pattern.starts_with("*@") == catch_all
                && address_glob(&route.pattern, address)
        })?;
        Some(Resolved {
            tier: if catch_all { "catchall" } else { "pattern" },
            route: Some(route),
            to: reach(&route.to),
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
        to: Some(Vec::new()),
    })
}

/// One recipient of `matchRouting`'s answer.
#[derive(Debug)]
struct Routed {
    address: String,
    tier: &'static str,
    route: Option<String>,
    inboxes: Vec<String>,
    webhooks: Vec<String>,
    limited: bool,
    skip_base: bool,
    dropped: bool,
    junk: bool,
    /// `domainDefault` is `create_address`.
    creates: bool,
    warnings: Vec<String>,
    /// The inbox that owns the address, or its plus base.
    owner: Option<String>,
    /// Inboxes the rules added: not among the route's own destinations.
    added: Vec<String>,
    /// Which of the decisions is this address's.
    decided: Option<usize>,
}

/// `routing-match.ts matchRouting` of a message that is not junk and whose DMARC did not pass, as a pasted one
/// is: where each recipient's mail goes and why, with what the rules decided when they have run.
fn match_routing(
    input: &RouteInput,
    addresses: &[String],
    received: &str,
    now: i64,
    decisions: Option<&[Decision]>,
    control: Option<&RunControl>,
) -> Result<Vec<Routed>, Failure> {
    let mut extra_inboxes: Vec<String> = Vec::new();
    let mut webhooks: Vec<String> = Vec::new();
    let at = clock::ms_from_iso(received);
    let time = |text: &Option<String>| {
        text.as_deref()
            .filter(|text| !text.is_empty())
            .map(clock::ms_from_iso)
    };
    let receives = |state: &Inbox| -> bool {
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
    let mut routed: Vec<Routed> = Vec::with_capacity(addresses.len());
    for address in addresses {
        if control.is_some_and(RunControl::check_now) {
            return Err(rule_test_timeout());
        }
        let Resolved { tier, route, to } = resolve(input, address);
        // `changes[address]`: the last recipient with this address decides for each of them.
        let decided = decisions.and_then(|_| addresses.iter().rposition(|other| other == address));
        let decision = decided.and_then(|place| decisions?.get(place));
        let junk = decision.is_some_and(|decision| decision.junk);
        let dropped = to.is_none() || decision.is_some_and(|decision| decision.dropped);
        let direct: &[&str] = to.as_deref().unwrap_or_default();
        let mut references: Vec<&str> = Vec::new();
        if !dropped {
            let decided_refs = decision
                .map(|decision| decision.refs.as_slice())
                .unwrap_or_default();
            for reference in direct
                .iter()
                .copied()
                .chain(decided_refs.iter().map(String::as_str))
            {
                if !references.contains(&reference) {
                    references.push(reference);
                }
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
        let mut warnings: Vec<String> = decision
            .map(|decision| decision.warnings.clone())
            .unwrap_or_default();
        // Each message reaches a bounded number of destinations across all of its recipients.
        let mut limited = false;
        // requireDmarc on the addressed inbox, or on any inbox destination, holds this recipient's webhooks.
        let held = owner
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
                } else if !extra_inboxes.iter().any(|seen| seen == id)
                    && extra_inboxes.len() >= MESSAGE_INBOX_LIMIT
                {
                    limited = true;
                    warnings.push(format!(
                        "{id} skipped: fan-out is limited to {MESSAGE_INBOX_LIMIT} extra inboxes."
                    ));
                } else {
                    if !extra_inboxes.iter().any(|seen| seen == id) {
                        extra_inboxes.push(id.to_owned());
                    }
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
                if !webhooks.iter().any(|seen| seen == id)
                    && webhooks.len() >= MESSAGE_WEBHOOK_LIMIT
                {
                    limited = true;
                    warnings.push(format!(
                        "{id} skipped: fan-out is limited to {MESSAGE_WEBHOOK_LIMIT} extra webhooks."
                    ));
                } else {
                    if !webhooks.iter().any(|seen| seen == id) {
                        webhooks.push(id.to_owned());
                    }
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
        let added: Vec<String> = match decision {
            Some(decision) => inboxes
                .iter()
                .filter(|id| {
                    decision.refs.contains(*id) && !(to.is_some() && direct.contains(&id.as_str()))
                })
                .cloned()
                .collect(),
            None => Vec::new(),
        };
        routed.push(Routed {
            address: address.clone(),
            tier,
            route: route_id.map(str::to_owned),
            inboxes,
            webhooks: hooked,
            limited,
            skip_base,
            dropped,
            junk,
            creates,
            warnings,
            owner: owner.map(|owner| owner.id.clone()),
            added,
            decided,
        });
    }
    Ok(routed)
}

// ---------- testRules: the pipeline (rituals/pipeline.ts ritualPipeline, as a dry run) ----------

/// `routes.ts bindingKey`.
fn binding_key(binding: &Attachment) -> String {
    format!("attachment:{}:{}", binding.target, binding.ritual)
}

/// `pipeline.ts payloadProblem`: what a rule may hand an endpoint while running.
fn payload_problem(kind: Option<&str>, body: Option<&Value>) -> Option<String> {
    match kind {
        Some(kind @ ("slack" | "discord")) => {
            let field = if kind == "slack" { "text" } else { "content" };
            let fits = match body {
                Some(Value::Record(entries)) => matches!(
                    entries.as_slice(),
                    [(name, Value::Str(text))] if name == field && !text.is_empty()
                ),
                _ => false,
            };
            (!fits).then(|| format!("expects {{ {field}: \"…\" }} with non-empty text"))
        }
        Some("forward") if body.is_some() => Some(String::from("takes no payload")),
        _ => None,
    }
}

/// `ritualPipeline`'s `fail`: the recipient's mail is junk, and nothing a rule asked for happens.
fn fail(decision: &mut Decision, failed: &mut bool, why: &str) {
    *failed = true;
    decision.junk = true;
    decision.refs.clear();
    decision.actions.clear();
    decision.bodies.clear();
    decision.labels = vec![String::from("ritual-error")];
    decision.warnings.push(why.to_owned());
}

/// The `ctx` a rule runs with for one recipient.
fn ctx_value(routed: &Routed, junk: bool, received: &str) -> Value {
    let mut parts = routed.address.split('@');
    let local = parts.next().unwrap_or_default();
    let host = parts.next();
    let mut defaults: Vec<Value> = Vec::new();
    for id in routed.inboxes.iter().chain(routed.webhooks.iter()) {
        defaults.push(Value::text(id));
    }
    record(vec![
        ("recipient", Value::text(&routed.address)),
        ("local", Value::text(local)),
        ("host", host.map_or(Value::Undefined, Value::text)),
        (
            "subaddress",
            local.split('+').nth(1).map_or(Value::Null, Value::text),
        ),
        (
            "route",
            record(vec![
                (
                    "id",
                    routed.route.as_deref().map_or(Value::Null, Value::text),
                ),
                ("tier", Value::text(routed.tier)),
            ]),
        ),
        ("defaults", Value::list(defaults)),
        ("junk", Value::Bool(junk)),
        ("now", Value::text(received)),
    ])
}

/// One row of the trace, as the rule operations return it (`kind` is `rule`).
#[allow(clippy::too_many_arguments)]
fn trace_row(
    recipient: &str,
    key: &str,
    scores: &str,
    steps: i64,
    lines: &[u32],
    error: Option<&str>,
    actions: &[String],
    timeline: &[String],
) -> String {
    let lines: Vec<String> = lines.iter().map(u32::to_string).collect();
    format!(
        "{{\"recipient\":{},\"kind\":\"rule\",\"key\":{},\"scores\":{scores},\"steps\":{steps},\"lines\":[{}],\"error\":{},\"actions\":[{}],\"timeline\":[{}]}}",
        lang::quoted(recipient),
        lang::quoted(key),
        lines.join(","),
        error.map_or_else(|| String::from("null"), lang::quoted),
        actions.join(","),
        timeline.join(",")
    )
}

/// What the rules of one message share as they run.
struct Runs<'a> {
    input: &'a RouteInput,
    plan: &'a Plan,
    email: &'a Value,
    received: &'a str,
    /// `scores`, by question.
    answers: &'a [(String, f64)],
    /// The sender lists no lapsed approval owns.
    lists: Vec<(String, Vec<String>)>,
    steps: i64,
    bytes: usize,
    trace: Vec<String>,
    regexes: Regexes,
    control: Option<&'a RunControl>,
}

impl Runs<'_> {
    /// The approval that owns a part of the plan.
    fn owner(&self, part: &str) -> Option<&str> {
        self.plan.owners.get(part).map(String::as_str)
    }

    /// A part no approval owns, or whose approval still stands.
    fn active(&self, part: &str) -> bool {
        match self.owner(part) {
            None => true,
            Some(owner) => self
                .input
                .grants
                .as_ref()
                .is_some_and(|grants| grants.iter().any(|grant| grant == owner)),
        }
    }

    /// `optIn`: the opt-in a recipient's decisions are asked under.
    fn opt_in(&self, address: &str, route: Option<&str>) -> Option<String> {
        let domain = address.split('@').nth(1).unwrap_or_default();
        let mut keys: Vec<String> = Vec::new();
        if self
            .plan
            .evaluate_domains
            .iter()
            .any(|known| known == domain)
        {
            keys.push(format!("domain:{domain}"));
        }
        if let Some(route) = route.filter(|route| !route.is_empty())
            && self.plan.evaluate_routes.iter().any(|known| known == route)
        {
            keys.push(format!("route:{route}"));
        }
        keys.iter()
            .find(|key| self.owner(key).is_none())
            .or_else(|| keys.iter().find(|key| self.active(key)))
            .or_else(|| keys.first())
            .cloned()
    }

    /// `execute`: one rule for one recipient. Whether it took an action.
    fn execute(
        &mut self,
        routed: &Routed,
        binding: &Attachment,
        ir: &Compiled,
        decision: &mut Decision,
        failed: &mut bool,
    ) -> Result<bool, Failure> {
        if self.control.is_some_and(RunControl::check_now) {
            return Err(rule_test_timeout());
        }
        let key = binding.ritual.as_str();
        let opt = self.opt_in(&routed.address, routed.route.as_deref());
        let mut deps: Vec<String> = vec![format!("ritual:{key}"), binding_key(binding)];
        deps.extend(ir.lists.iter().map(|list| format!("list:{list}")));
        if let Some(opt) = &opt
            && !ir.omens.is_empty()
        {
            deps.push(opt.clone());
        }
        if deps.iter().any(|dep| !self.active(dep)) {
            let error =
                "A sender list or decision opt-in required by this rule lost receiving approval.";
            fail(decision, failed, error);
            self.trace.push(trace_row(
                &routed.address,
                key,
                "{}",
                0,
                &[],
                Some(error),
                &[],
                &[],
            ));
            return Ok(false);
        }
        let mut grants: Vec<String> = Vec::new();
        for dep in &deps {
            if let Some(owner) = self.owner(dep)
                && !grants.iter().any(|grant| grant == owner)
            {
                grants.push(owner.to_owned());
            }
        }
        let enabled = opt.is_some();
        let mut scores: Vec<(String, Value)> = Vec::with_capacity(ir.omens.len());
        for (name, omen) in &ir.omens {
            let answer = if enabled {
                self.answers
                    .iter()
                    .find(|(question, _)| *question == omen.prompt)
                    .map(|(_, score)| *score)
            } else {
                None
            };
            let score = match answer {
                Some(score) if omen.boolean => Value::Bool(score >= omen.threshold),
                Some(score) => Value::Num(score),
                None => {
                    if enabled
                        && !decision
                            .warnings
                            .iter()
                            .any(|warning| warning == "Decision unavailable.")
                    {
                        decision
                            .warnings
                            .push(String::from("Decision unavailable."));
                    }
                    let fallback = if enabled {
                        omen.on_error.clone()
                    } else if omen.boolean {
                        OnError::Flag(false)
                    } else {
                        OnError::Score(0.0)
                    };
                    match fallback {
                        OnError::Defer => {
                            decision
                                .warnings
                                .push(String::from("Decision requested deferral."));
                            Value::Num(0.0)
                        }
                        OnError::Flag(flag) => Value::Bool(flag),
                        OnError::Score(score) => Value::Num(score),
                    }
                }
            };
            scores.push((name.clone(), score));
        }
        let ctx = ctx_value(routed, decision.junk, self.received);
        let mut timeline: Vec<Step> = Vec::new();
        let runnable = Runnable {
            current: ir.current,
            root: &ir.root,
            refs: &ir.refs,
        };
        let result = lang::run_ritual_with_control(
            &runnable,
            self.email,
            &ctx,
            &scores,
            &self.lists,
            lang::MESSAGE_STEPS - self.steps,
            Some(&mut timeline),
            &mut self.regexes,
            self.control,
        );
        if result.cancelled {
            return Err(rule_test_timeout());
        }
        self.steps += result.steps;
        self.bytes += result.bytes;
        let error = result.error.clone().or_else(|| {
            (self.bytes > lang::MESSAGE_BYTES)
                .then(|| String::from("Message output budget exceeded"))
        });
        if let Some(error) = &error {
            fail(decision, failed, error);
        }
        let actions: &[lang::Intent] = if error.is_some() {
            &[]
        } else {
            &result.intents
        };
        let shown: Vec<String> = actions.iter().map(lang::Intent::json).collect();
        let steps: Vec<String> = timeline.iter().map(Step::json).collect();
        self.trace.push(trace_row(
            &routed.address,
            key,
            &Value::record(scores).json(),
            result.steps,
            &result.trace,
            error.as_deref(),
            &shown,
            &steps,
        ));
        for (index, action) in actions.iter().enumerate() {
            let Some(reference) = &action.reference else {
                match action.op.as_str() {
                    "drop" | "block" => decision.dropped = true,
                    "junk" => decision.junk = true,
                    "allow" => decision.junk = false,
                    "label" => {
                        let label = action.value.as_deref().filter(|label| {
                            !label.is_empty()
                                && !matches!(*label, "guard-allowed" | "spam" | "unverified")
                        });
                        if let Some(label) = label
                            && decision.labels.len() < 10
                        {
                            decision.labels.push(label.to_owned());
                        }
                    }
                    _ => {}
                }
                continue;
            };
            let Some(id) = self.plan.refs.get(reference).filter(|id| !id.is_empty()) else {
                decision.warnings.push(format!("Unavailable: {reference}"));
                continue;
            };
            let kind = self.plan.types.get(reference).map(String::as_str);
            if let Some(problem) = payload_problem(kind, action.body.as_ref()) {
                let shown = match reference.strip_prefix("endpoint:") {
                    Some(name) => format!("endpoints.{name}"),
                    None => reference.clone(),
                };
                decision
                    .warnings
                    .push(format!("Skipped {shown}: {problem}."));
                continue;
            }
            if !reference.starts_with("inbox:") {
                let place = match decision.actions.iter().position(|(known, _)| known == id) {
                    Some(place) => place,
                    None => {
                        decision.actions.push((id.clone(), Vec::new()));
                        decision.actions.len() - 1
                    }
                };
                let Some((_, calls)) = decision.actions.get_mut(place) else {
                    continue;
                };
                if calls.len() >= 3 {
                    decision.warnings.push(format!(
                        "Skipped {reference}: at most three calls per endpoint."
                    ));
                    continue;
                }
                calls.push(Call {
                    id: format!(
                        "msg_preview:{}:ritual:{key}:{index}:{}",
                        self.input.version, routed.address
                    ),
                    grants: grants.clone(),
                    body: action.body.clone(),
                });
            }
            if !decision.refs.contains(id) {
                decision.refs.push(id.clone());
            }
            if let Some(body) = &action.body {
                let place = decision.bodies.iter().position(|(known, _)| known == id);
                match place.and_then(|place| decision.bodies.get_mut(place)) {
                    Some(slot) => slot.1 = body.clone(),
                    None => decision.bodies.push((id.clone(), body.clone())),
                }
            }
        }
        Ok(!actions.is_empty())
    }
}

/// What a dry run found: where each recipient's mail goes, what the rules decided, and the trace.
struct Tested {
    recipients: Vec<Routed>,
    decisions: Vec<Decision>,
    trace: Vec<String>,
    steps: i64,
}

/// `ritualPipeline` as testRules runs it: a dry run with the scores it was given and no classifier.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_rules(
    input: &RouteInput,
    plan: &Plan,
    email: &Value,
    recipients: &[String],
    answers: &[(String, f64)],
    received: &str,
    now: i64,
) -> Result<Tested, Failure> {
    run_rules_bounded(input, plan, email, recipients, answers, received, now, None)
}

#[allow(clippy::too_many_arguments)]
fn run_rules_bounded(
    input: &RouteInput,
    plan: &Plan,
    email: &Value,
    recipients: &[String],
    answers: &[(String, f64)],
    received: &str,
    now: i64,
    control: Option<&RunControl>,
) -> Result<Tested, Failure> {
    let base = match_routing(input, recipients, received, now, None, control)?;
    let mut runs = Runs {
        input,
        plan,
        email,
        received,
        answers,
        lists: Vec::new(),
        steps: 0,
        bytes: 0,
        trace: Vec::new(),
        regexes: Regexes::default(),
        control,
    };
    runs.lists = plan
        .sender_lists
        .iter()
        .filter(|(name, _)| runs.active(&format!("list:{name}")))
        .cloned()
        .collect();
    // The rules attached to each recipient, and the addresses a lapsed approval took one from.
    let mut skipped: Vec<&str> = Vec::new();
    let mut selected: Vec<Vec<&Attachment>> = Vec::with_capacity(base.len());
    for routed in &base {
        let mut chosen: Vec<&Attachment> = Vec::new();
        if !routed.dropped {
            for binding in &plan.attachments {
                if control.is_some_and(RunControl::check) {
                    return Err(rule_test_timeout());
                }
                let attached = binding.target == routed.address
                    || routed.owner.as_deref() == Some(binding.target.as_str())
                    || routed.inboxes.contains(&binding.target);
                if !attached {
                    continue;
                }
                if !(runs.active(&format!("ritual:{}", binding.ritual))
                    && runs.active(&binding_key(binding)))
                {
                    skipped.push(routed.address.as_str());
                    continue;
                }
                if !chosen.iter().any(|other| other.ritual == binding.ritual) {
                    chosen.push(binding);
                }
            }
            chosen.truncate(RITUALS_PER_ADDRESS);
        }
        selected.push(chosen);
    }
    let mut decisions: Vec<Decision> = Vec::with_capacity(base.len());
    for (routed, chosen) in base.iter().zip(&selected) {
        if control.is_some_and(RunControl::check_now) {
            return Err(rule_test_timeout());
        }
        let mut decision = Decision {
            junk: routed.junk,
            dropped: routed.dropped,
            ..Decision::default()
        };
        if skipped.contains(&routed.address.as_str()) {
            decision.warnings.push(String::from(
                "Skipped a rule whose receiving approval is no longer active.",
            ));
        }
        let mut failed = false;
        for binding in chosen {
            if decision.dropped || failed {
                break;
            }
            if runs.steps >= lang::MESSAGE_STEPS {
                fail(&mut decision, &mut failed, "Message step budget exceeded");
                break;
            }
            // A plan that runs a rule it does not hold is not one `save` writes.
            let Some(ir) = plan.rituals.get(&binding.ritual) else {
                return Err(Failure::internal());
            };
            if runs.execute(routed, binding, ir, &mut decision, &mut failed)? && !binding.next {
                break;
            }
        }
        decisions.push(decision);
    }
    let recipients = match_routing(input, recipients, received, now, Some(&decisions), control)?;
    Ok(Tested {
        recipients,
        decisions,
        trace: runs.trace,
        steps: runs.steps,
    })
}

/// One recipient as the rule operations return it, members in `matchRouting`'s order.
fn routed_json(routed: &Routed, decision: Option<&Decision>, forwards: &[String]) -> String {
    let mut out = format!(
        "{{\"address\":{},\"tier\":\"{}\",\"route\":{},\"inboxes\":{},\"webhooks\":{}",
        lang::quoted(&routed.address),
        routed.tier,
        routed
            .route
            .as_deref()
            .map_or_else(|| String::from("null"), lang::quoted),
        strings_json(&routed.inboxes),
        strings_json(&routed.webhooks)
    );
    if routed.limited {
        out.push_str(",\"limited\":true");
    }
    if routed.skip_base {
        out.push_str(",\"skipBase\":true");
    }
    out.push_str(&format!(",\"dropped\":{}", routed.dropped));
    if let Some(decision) = decision {
        let mut actions: Vec<String> = Vec::new();
        let mut bodies: Vec<String> = Vec::new();
        for id in &routed.webhooks {
            if let Some((_, calls)) = decision.actions.iter().find(|(known, _)| known == id) {
                let calls: Vec<String> = calls
                    .iter()
                    .map(|call| {
                        let mut one = format!("{{\"actionId\":{}", lang::quoted(&call.id));
                        if !call.grants.is_empty() {
                            one.push_str(",\"grants\":");
                            one.push_str(&strings_json(&call.grants));
                        }
                        if let Some(body) = &call.body {
                            one.push_str(",\"body\":");
                            body.write_json(&mut one);
                        }
                        one.push('}');
                        one
                    })
                    .collect();
                actions.push(format!("{}:[{}]", lang::quoted(id), calls.join(",")));
            }
            if let Some((_, body)) = decision.bodies.iter().find(|(known, _)| known == id) {
                bodies.push(format!("{}:{}", lang::quoted(id), body.json()));
            }
        }
        out.push_str(&format!(
            ",\"labels\":{},\"actions\":{{{}}},\"bodies\":{{{}}},\"added\":{}",
            strings_json(&decision.labels),
            actions.join(","),
            bodies.join(","),
            strings_json(&routed.added)
        ));
    }
    let mut warnings = routed.warnings.clone();
    warnings.extend(forwards.iter().cloned());
    out.push_str(&format!(
        ",\"junk\":{},\"domainDefault\":\"{}\",\"warnings\":{}}}",
        routed.junk,
        if routed.creates {
            "create_address"
        } else {
            "store"
        },
        strings_json(&warnings)
    ));
    out
}

/// What testRules reads in the transaction it always rolls back (`routes.ts:522-562`): the routing version, and
/// the claim input under the proposed config when one is given.
async fn staged(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    dry: &Dry,
    recipients: &str,
    policy: &str,
) -> Result<(i32, String), Failure> {
    let workspace = key.row.workspace_id.as_str();
    lock_mailbox_lane(tx, workspace, "address")
        .await
        .map_err(rules::db_error)?;
    let (version, _) = rules::current(tx, workspace).await?;
    if let Some((config, programs)) = &dry.draft {
        let extra: HashMap<String, Ir> = programs
            .iter()
            .map(|(name, program)| (name.clone(), saved_ir(program)))
            .collect();
        rules::save_with_extra(tx, key, config.clone(), version, extra).await?;
    }
    let rows = tx
        .query(&ROUTE_INPUT, &[&workspace, &recipients, &policy])
        .await
        .map_err(rules::db_error)?;
    let text: Option<String> = column(rows.first().ok_or_else(Failure::internal)?, "p")?;
    Ok((version, text.ok_or_else(Failure::internal)?))
}

/// testRules (`routes.ts:461-589`) on a pasted message: nothing is delivered, stored or saved.
async fn test_rules(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    dry: Dry,
) -> Result<WriteOk, Failure> {
    // `Target::supported_by` hands this over only with both set.
    let (Some(public_url), Some(keys)) = (
        settings.public_url.as_deref(),
        settings.webhook_keys.as_ref(),
    ) else {
        return Err(Failure::internal());
    };
    let keys: &WebhookKeys = keys;
    let workspace = key.row.workspace_id.as_str();
    let received = clock::now_iso();
    let recipients_json = strings_json(&dry.recipients);
    let policy = receiving_policy(settings, public_url);
    let (version, text) = {
        let (mut conn, deadline) = begin_tx(db).await?;
        let mut tx = conn.transaction(deadline).await?;
        let read = staged(&mut tx, key, &dry, &recipients_json, &policy).await;
        // Whatever was read, and saved to read it, the transaction ends rolled back.
        if tx.rollback().await {
            conn.recycle();
        }
        read?
    };
    // Claim the per-workspace slot only after DB work completes so it guards CPU execution alone.
    let Some(workspace_slot) = WORKSPACE_RUN_SLOTS.try_acquire(workspace) else {
        return Err(rule_workspace_busy());
    };
    let now = clock::unix_ms();
    let Dry {
        message,
        recipients,
        scores,
        ..
    } = dry;
    let tested = run_test_with_slot(workspace_slot, move |control| {
        if control.check_now() {
            return Err(rule_test_timeout());
        }
        let email = email_value(&message, &recipients, &received, Some(control))?;
        if control.check_now() {
            return Err(rule_test_timeout());
        }
        let input: RouteInput = serde_json::from_str(&text).map_err(|_| Failure::internal())?;
        let plan = plan_of(&input.programs);
        // A concurrent saveRule could introduce a regex between GATE_TEST and staged().
        if !plan_has_no_regex(&plan) {
            return Err(rules::raced());
        }
        run_rules_bounded(
            &input,
            &plan,
            &email,
            &recipients,
            &scores,
            &received,
            now,
            Some(control),
        )
    })
    .await?;
    let hooked: Vec<(String, Vec<String>)> = tested
        .recipients
        .iter()
        .map(|routed| (routed.address.clone(), routed.webhooks.clone()))
        .collect();
    let forwards = warn_forward_for_recipients(db, settings, keys, workspace, &hooked).await?;
    let shown: Vec<String> = tested
        .recipients
        .iter()
        .enumerate()
        .map(|(position, routed)| {
            routed_json(
                routed,
                routed.decided.and_then(|place| tested.decisions.get(place)),
                forwards
                    .get(position)
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
            )
        })
        .collect();
    Ok(WriteOk::json(format!(
        "{{\"version\":{version},\"recipients\":[{}],\"trace\":[{}],\"steps\":{}}}",
        shown.join(","),
        tested.trace.join(","),
        tested.steps
    )))
}

// ---------- the rule language (api/src/rituals/engine.ts): lexer, parser, compiler and VM ----------

/// The pure half of this module: nothing here reads the database or the network.
pub(super) mod lang {
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::ext::{address_glob, closest, js_len, js_number, js_trim};

    // ---------- limits (engine.ts) ----------

    pub(crate) const RUN_STEPS: i64 = 50_000;
    pub(crate) const MESSAGE_STEPS: i64 = 250_000;
    pub(crate) const BODY_BYTES: usize = 65_536;
    pub(crate) const MESSAGE_BYTES: usize = 4 * BODY_BYTES;
    pub(crate) const TIMELINE_STEPS: usize = 128;
    const SOURCE_MAX_BYTES: usize = 65_536;
    const IR_MAX_BYTES: usize = 131_072;
    const COMPILE_TOKENS: usize = 8192;
    const COMPILE_WORK: i64 = 8192;
    const NAME_MAX: u32 = 64;
    const NESTING_MAX: usize = 64;
    /// How deep this parser recurses before it leaves a source to TypeScript.
    const PARSE_DEPTH: usize = 128;
    /// How deep compiled or stored IR trees are decoded, scanned, or serialized.
    pub(super) const IR_DEPTH: usize = 128;
    /// How tall a syntax tree this parser builds before it leaves a source to TypeScript.
    const TREE_HEIGHT: u32 = 400;

    // ---------- diagnostics ----------

    /// engine.ts `Diagnostic`, without its rule.
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct Diag {
        pub(crate) line: u32,
        pub(crate) column: u32,
        pub(crate) end_line: u32,
        pub(crate) end_column: u32,
        pub(crate) message: String,
        pub(crate) hint: Option<String>,
    }

    impl Diag {
        /// engine.ts `RitualError.message`.
        #[cfg(test)]
        pub(crate) fn text(&self) -> String {
            match &self.hint {
                Some(hint) => format!(
                    "Line {}, column {}: {} {hint}",
                    self.line, self.column, self.message
                ),
                None => format!(
                    "Line {}, column {}: {}",
                    self.line, self.column, self.message
                ),
            }
        }
    }

    /// Why compiling stopped: a diagnostic TypeScript words the same way, or a source only TypeScript can answer
    /// (a syntax error whose wording is acorn's, or syntax this parser does not read).
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) enum Stop {
        Diag(Box<Diag>),
        Unknown,
    }

    type P<T> = Result<T, Stop>;

    fn unknown<T>() -> P<T> {
        Err(Stop::Unknown)
    }

    /// A place in the source: its line from 1 and its column from 0 in UTF-16 code units, as acorn counts them.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
    pub(crate) struct Pos {
        line: u32,
        col: u32,
    }

    fn diag_at<T>(start: Pos, end: Pos, message: impl Into<String>, hint: Option<String>) -> P<T> {
        Err(Stop::Diag(Box::new(Diag {
            line: start.line,
            column: start.col + 1,
            end_line: end.line,
            end_column: end.col + 1,
            message: message.into(),
            hint,
        })))
    }

    /// `JSON.stringify` of a string.
    pub(crate) fn quoted(text: &str) -> String {
        serde_json::to_string(text).unwrap_or_else(|_| String::from("\"\""))
    }

    // ---------- lexer ----------

    #[derive(Clone, Debug, PartialEq)]
    enum Tok {
        Name(String),
        Kw(&'static str),
        Num(f64),
        BigInt,
        Str(String),
        Regex(String, String),
        P(&'static str),
        BackQuote,
        Eof,
    }

    #[derive(Clone, Debug)]
    struct Token {
        tok: Tok,
        start: Pos,
        end: Pos,
        /// A line break lies between the previous token and this one.
        nl: bool,
        /// Where it starts, as an index into the source's characters.
        at: usize,
        /// Its length in UTF-16 code units.
        len16: u32,
    }

    const KEYWORDS: [&str; 35] = [
        "break",
        "case",
        "catch",
        "continue",
        "debugger",
        "default",
        "do",
        "else",
        "finally",
        "for",
        "function",
        "if",
        "return",
        "switch",
        "throw",
        "try",
        "var",
        "const",
        "while",
        "with",
        "new",
        "this",
        "super",
        "class",
        "extends",
        "export",
        "import",
        "null",
        "true",
        "false",
        "in",
        "instanceof",
        "typeof",
        "void",
        "delete",
    ];

    /// Punctuators, longest first where one starts another.
    const PUNCTUATORS: [&str; 55] = [
        ">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=", "=>", "==",
        "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=",
        "|=", "^=", "<<", ">>", "**", "{", "}", "(", ")", "[", "]", ";", ",", ".", "?", ":", "=",
        "!", "<", ">", "+", "-", "*", "/", "%", "&", "|",
    ];
    const PUNCTUATORS_MORE: [&str; 2] = ["^", "~"];

    const ASSIGN_OPS: [&str; 16] = [
        "=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=",
        "||=", "??=",
    ];

    fn ident_start(ch: char) -> bool {
        ch.is_ascii_alphabetic() || ch == '_' || ch == '$'
    }

    fn ident_part(ch: char) -> bool {
        ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
    }

    #[derive(Clone)]
    struct Lexer<'a> {
        chars: &'a [char],
        /// The UTF-16 offset of each character, and of the end.
        units: &'a [u32],
        i: usize,
        line: u32,
        line_start: usize,
    }

    /// How a template literal's text ended.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ChunkEnd {
        Dollar,
        Back,
    }

    struct Chunk {
        cooked: String,
        end_kind: ChunkEnd,
        start: Pos,
        end: Pos,
    }

    impl Lexer<'_> {
        fn peek(&self) -> Option<char> {
            self.chars.get(self.i).copied()
        }

        fn peek_at(&self, ahead: usize) -> Option<char> {
            self.chars.get(self.i + ahead).copied()
        }

        fn unit(&self, index: usize) -> u32 {
            self.units.get(index).copied().unwrap_or(0)
        }

        fn pos(&self) -> Pos {
            Pos {
                line: self.line,
                col: self.unit(self.i).saturating_sub(self.unit(self.line_start)),
            }
        }

        /// Steps over a line break at the cursor (`\r\n`, `\r` or `\n`), counting the line.
        fn newline(&mut self) {
            if self.peek() == Some('\r') && self.peek_at(1) == Some('\n') {
                self.i += 2;
            } else {
                self.i += 1;
            }
            self.line += 1;
            self.line_start = self.i;
        }

        /// Skips white space and comments; whether a line break was among them.
        fn skip_space(&mut self) -> P<bool> {
            let mut broke = false;
            loop {
                match self.peek() {
                    Some(' ' | '\t' | '\u{b}' | '\u{c}') => self.i += 1,
                    Some('\n' | '\r') => {
                        self.newline();
                        broke = true;
                    }
                    Some('/') if self.peek_at(1) == Some('/') => {
                        while let Some(ch) = self.peek() {
                            if ch == '\n' || ch == '\r' {
                                break;
                            }
                            self.i += 1;
                        }
                    }
                    Some('/') if self.peek_at(1) == Some('*') => {
                        self.i += 2;
                        loop {
                            match self.peek() {
                                None => return unknown(),
                                Some('*') if self.peek_at(1) == Some('/') => {
                                    self.i += 2;
                                    break;
                                }
                                Some('\n' | '\r') => {
                                    self.newline();
                                    broke = true;
                                }
                                Some(_) => self.i += 1,
                            }
                        }
                    }
                    _ => return Ok(broke),
                }
            }
        }

        fn token(&self, tok: Tok, at: usize, start: Pos, nl: bool) -> Token {
            Token {
                tok,
                start,
                end: self.pos(),
                nl,
                at,
                len16: self.unit(self.i).saturating_sub(self.unit(at)),
            }
        }

        fn scan(&mut self) -> P<Token> {
            let nl = self.skip_space()?;
            let at = self.i;
            let start = self.pos();
            let Some(first) = self.peek() else {
                return Ok(self.token(Tok::Eof, at, start, nl));
            };
            if ident_start(first) {
                while self.peek().is_some_and(ident_part) {
                    self.i += 1;
                }
                // An escape or a letter outside ASCII may go on with the name: acorn's to read.
                if self.peek().is_some_and(|ch| ch == '\\' || !ch.is_ascii()) {
                    return unknown();
                }
                let word: String = self
                    .chars
                    .get(at..self.i)
                    .unwrap_or_default()
                    .iter()
                    .collect();
                let tok = match KEYWORDS.iter().copied().find(|keyword| *keyword == word) {
                    Some(keyword) => Tok::Kw(keyword),
                    None => Tok::Name(word),
                };
                return Ok(self.token(tok, at, start, nl));
            }
            if first.is_ascii_digit()
                || (first == '.' && self.peek_at(1).is_some_and(|ch| ch.is_ascii_digit()))
            {
                let tok = self.number()?;
                return Ok(self.token(tok, at, start, nl));
            }
            if first == '"' || first == '\'' {
                let text = self.string(first)?;
                return Ok(self.token(Tok::Str(text), at, start, nl));
            }
            if first == '`' {
                self.i += 1;
                return Ok(self.token(Tok::BackQuote, at, start, nl));
            }
            let found = PUNCTUATORS
                .iter()
                .chain(PUNCTUATORS_MORE.iter())
                .copied()
                .find(|punctuator| {
                    punctuator
                        .chars()
                        .enumerate()
                        .all(|(offset, ch)| self.peek_at(offset) == Some(ch))
                });
            let Some(mut punctuator) = found else {
                return unknown();
            };
            // `a?.5:b` is a conditional, not an optional chain.
            if punctuator == "?." && self.peek_at(2).is_some_and(|ch| ch.is_ascii_digit()) {
                punctuator = "?";
            }
            // `^=` is in the list; a lone `^` and `~` are found after it.
            self.i += punctuator.len();
            Ok(self.token(Tok::P(punctuator), at, start, nl))
        }

        fn number(&mut self) -> P<Tok> {
            let begin = self.i;
            let radix = match (self.peek(), self.peek_at(1)) {
                (Some('0'), Some('x' | 'X')) => Some((16u32, 13usize)),
                (Some('0'), Some('o' | 'O')) => Some((8, 17)),
                (Some('0'), Some('b' | 'B')) => Some((2, 53)),
                _ => None,
            };
            if let Some((radix, most)) = radix {
                self.i += 2;
                let digits_at = self.i;
                let mut value = 0f64;
                while let Some(digit) = self.peek().and_then(|ch| ch.to_digit(radix)) {
                    value = value * f64::from(radix) + f64::from(digit);
                    self.i += 1;
                }
                let count = self.i - digits_at;
                let big = self.peek() == Some('n');
                if big {
                    self.i += 1;
                }
                if count == 0
                    || self
                        .peek()
                        .is_some_and(|ch| ident_part(ch) || !ch.is_ascii())
                {
                    return unknown();
                }
                if big {
                    return Ok(Tok::BigInt);
                }
                if count > most {
                    return unknown();
                }
                return Ok(Tok::Num(value));
            }
            // A leading zero before another digit is an octal of old, which a module refuses.
            if self.peek() == Some('0') && self.peek_at(1).is_some_and(|ch| ch.is_ascii_digit()) {
                return unknown();
            }
            while self.peek().is_some_and(|ch| ch.is_ascii_digit()) {
                self.i += 1;
            }
            let mut whole = true;
            if self.peek() == Some('n') {
                self.i += 1;
                if self
                    .peek()
                    .is_some_and(|ch| ident_part(ch) || !ch.is_ascii())
                {
                    return unknown();
                }
                return Ok(Tok::BigInt);
            }
            if self.peek() == Some('.') {
                whole = false;
                self.i += 1;
                while self.peek().is_some_and(|ch| ch.is_ascii_digit()) {
                    self.i += 1;
                }
            }
            if matches!(self.peek(), Some('e' | 'E')) {
                whole = false;
                self.i += 1;
                if matches!(self.peek(), Some('+' | '-')) {
                    self.i += 1;
                }
                let exponent_at = self.i;
                while self.peek().is_some_and(|ch| ch.is_ascii_digit()) {
                    self.i += 1;
                }
                if self.i == exponent_at {
                    return unknown();
                }
            }
            if self
                .peek()
                .is_some_and(|ch| ident_part(ch) || !ch.is_ascii())
            {
                return unknown();
            }
            let text: String = self
                .chars
                .get(begin..self.i)
                .unwrap_or_default()
                .iter()
                .collect();
            let _ = whole;
            match text.parse::<f64>() {
                Ok(value) => Ok(Tok::Num(value)),
                Err(_) => unknown(),
            }
        }

        /// One escape after its backslash, in a string or a template. Nothing for a line continuation.
        fn escape(&mut self) -> P<Option<char>> {
            let Some(ch) = self.peek() else {
                return unknown();
            };
            match ch {
                '\n' | '\r' => {
                    self.newline();
                    return Ok(None);
                }
                'n' | 'r' | 't' | 'b' | 'v' | 'f' => {
                    self.i += 1;
                    return Ok(Some(match ch {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'b' => '\u{8}',
                        'v' => '\u{b}',
                        _ => '\u{c}',
                    }));
                }
                'x' => {
                    self.i += 1;
                    let code = self.hex(2)?;
                    return char::from_u32(code).map(Some).ok_or(Stop::Unknown);
                }
                'u' => {
                    self.i += 1;
                    let code = self.unicode_escape()?;
                    if (0xd800..0xdc00).contains(&code) {
                        // A surrogate pair written as two escapes.
                        if self.peek() == Some('\\') && self.peek_at(1) == Some('u') {
                            self.i += 2;
                            let low = self.unicode_escape()?;
                            if (0xdc00..0xe000).contains(&low) {
                                let joined = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                return char::from_u32(joined).map(Some).ok_or(Stop::Unknown);
                            }
                        }
                        return unknown();
                    }
                    return char::from_u32(code).map(Some).ok_or(Stop::Unknown);
                }
                '0' => {
                    if self.peek_at(1).is_some_and(|next| next.is_ascii_digit()) {
                        return unknown();
                    }
                    self.i += 1;
                    return Ok(Some('\0'));
                }
                '1'..='9' => return unknown(),
                _ => {}
            }
            if ch == '\u{2028}' || ch == '\u{2029}' {
                return unknown();
            }
            self.i += 1;
            Ok(Some(ch))
        }

        fn hex(&mut self, count: usize) -> P<u32> {
            let mut code = 0u32;
            for _ in 0..count {
                let Some(digit) = self.peek().and_then(|ch| ch.to_digit(16)) else {
                    return unknown();
                };
                code = code * 16 + digit;
                self.i += 1;
            }
            Ok(code)
        }

        fn unicode_escape(&mut self) -> P<u32> {
            if self.peek() != Some('{') {
                return self.hex(4);
            }
            self.i += 1;
            let mut code = 0u32;
            let mut count = 0usize;
            while let Some(digit) = self.peek().and_then(|ch| ch.to_digit(16)) {
                code = code.saturating_mul(16).saturating_add(digit);
                count += 1;
                self.i += 1;
                if code > 0x0010_ffff {
                    return unknown();
                }
            }
            if count == 0 || self.peek() != Some('}') {
                return unknown();
            }
            self.i += 1;
            Ok(code)
        }

        fn string(&mut self, quote: char) -> P<String> {
            self.i += 1;
            let mut out = String::new();
            loop {
                let Some(ch) = self.peek() else {
                    return unknown();
                };
                if ch == quote {
                    self.i += 1;
                    return Ok(out);
                }
                match ch {
                    '\n' | '\r' | '\u{2028}' | '\u{2029}' => return unknown(),
                    '\\' => {
                        self.i += 1;
                        if let Some(escaped) = self.escape()? {
                            out.push(escaped);
                        }
                    }
                    _ => {
                        out.push(ch);
                        self.i += 1;
                    }
                }
            }
        }

        /// A template literal's text from the cursor to its next `${` or its closing backtick, which is consumed.
        fn template_chunk(&mut self) -> P<Chunk> {
            let start = self.pos();
            let mut cooked = String::new();
            loop {
                let Some(ch) = self.peek() else {
                    return unknown();
                };
                match ch {
                    '`' => {
                        let end = self.pos();
                        self.i += 1;
                        return Ok(Chunk {
                            cooked,
                            end_kind: ChunkEnd::Back,
                            start,
                            end,
                        });
                    }
                    '$' if self.peek_at(1) == Some('{') => {
                        let end = self.pos();
                        self.i += 2;
                        return Ok(Chunk {
                            cooked,
                            end_kind: ChunkEnd::Dollar,
                            start,
                            end,
                        });
                    }
                    '\\' => {
                        self.i += 1;
                        if let Some(escaped) = self.escape()? {
                            cooked.push(escaped);
                        }
                    }
                    '\n' | '\r' => {
                        self.newline();
                        cooked.push('\n');
                    }
                    '\u{2028}' | '\u{2029}' => return unknown(),
                    _ => {
                        cooked.push(ch);
                        self.i += 1;
                    }
                }
            }
        }

        /// The regex literal that starts at `at` (a `/`), read in place of the punctuator scanned there.
        fn regex(&mut self, at: usize, start: Pos, nl: bool) -> P<Token> {
            self.i = at + 1;
            let mut in_class = false;
            loop {
                let Some(ch) = self.peek() else {
                    return unknown();
                };
                match ch {
                    '\n' | '\r' | '\u{2028}' | '\u{2029}' => return unknown(),
                    '\\' => {
                        if matches!(self.peek_at(1), None | Some('\n' | '\r')) {
                            return unknown();
                        }
                        self.i += 2;
                    }
                    '[' => {
                        in_class = true;
                        self.i += 1;
                    }
                    ']' => {
                        in_class = false;
                        self.i += 1;
                    }
                    '/' if !in_class => break,
                    _ => self.i += 1,
                }
            }
            let pattern: String = self
                .chars
                .get(at + 1..self.i)
                .unwrap_or_default()
                .iter()
                .collect();
            self.i += 1;
            let flags_at = self.i;
            while self.peek().is_some_and(ident_part) {
                self.i += 1;
            }
            if self.peek().is_some_and(|ch| ch == '\\' || !ch.is_ascii()) {
                return unknown();
            }
            let flags: String = self
                .chars
                .get(flags_at..self.i)
                .unwrap_or_default()
                .iter()
                .collect();
            Ok(self.token(Tok::Regex(pattern, flags), at, start, nl))
        }
    }

    // ---------- syntax tree (what acorn parses, as far as the compiler reads it) ----------

    #[derive(Debug)]
    pub(crate) struct Node {
        kind: Kind,
        start: Pos,
        end: Pos,
        /// Its height as a tree.
        h: u32,
    }

    #[derive(Debug)]
    enum PropKey {
        Ident(String),
        Str(String),
        /// A number or BigInt literal.
        Other,
        /// `[expression]`.
        Computed,
    }

    #[derive(Debug)]
    struct Prop {
        /// A spread, a method or an accessor: not a plain `key: value`.
        plain: bool,
        key: PropKey,
        key_start: Pos,
        key_end: Pos,
        value: Option<Node>,
        start: Pos,
        end: Pos,
    }

    #[derive(Debug)]
    struct Declarator {
        name: String,
        id_start: Pos,
        id_end: Pos,
        init: Option<Node>,
        start: Pos,
        end: Pos,
    }

    #[derive(Debug)]
    struct Function {
        is_async: bool,
        generator: bool,
        /// Each parameter's name and place.
        params: Vec<(String, Pos, Pos)>,
        body: Box<Node>,
    }

    #[derive(Debug)]
    enum Kind {
        Block(Vec<Node>),
        Empty,
        Return(Option<Box<Node>>),
        ExprStmt(Box<Node>),
        VarDecl {
            kind: &'static str,
            decls: Vec<Declarator>,
        },
        If {
            test: Box<Node>,
            then: Box<Node>,
            otherwise: Option<Box<Node>>,
        },
        /// A node the compiler refuses by its type alone, such as `ForStatement`.
        Other(&'static str),
        ExportDefault(Box<Node>),
        FunctionDecl(Function),
        Ident(String),
        Str(String),
        Num(f64),
        Bool(bool),
        Null,
        BigInt,
        Regex {
            pattern: String,
            flags: String,
            info: Option<RegexInfo>,
        },
        Member {
            object: Box<Node>,
            property: Box<Node>,
            computed: bool,
        },
        Chain(Box<Node>),
        Array(Vec<Option<Node>>),
        Object(Vec<Prop>),
        Template {
            quasis: Vec<String>,
            parts: Vec<Node>,
        },
        Unary {
            operator: &'static str,
            argument: Box<Node>,
        },
        Binary {
            operator: &'static str,
            left: Box<Node>,
            right: Box<Node>,
        },
        Conditional {
            test: Box<Node>,
            then: Box<Node>,
            otherwise: Box<Node>,
        },
        Call {
            callee: Box<Node>,
            arguments: Vec<Node>,
        },
        Spread,
    }

    fn tallest<'n>(nodes: impl Iterator<Item = &'n Node>) -> u32 {
        nodes.map(|node| node.h).max().unwrap_or(0)
    }

    impl Kind {
        fn height(&self) -> u32 {
            match self {
                Self::Block(body) => tallest(body.iter()),
                Self::Return(argument) => argument.as_ref().map_or(0, |node| node.h),
                Self::ExprStmt(node) | Self::ExportDefault(node) | Self::Chain(node) => node.h,
                Self::VarDecl { decls, .. } => {
                    tallest(decls.iter().filter_map(|decl| decl.init.as_ref()))
                }
                Self::If {
                    test,
                    then,
                    otherwise,
                } => test
                    .h
                    .max(then.h)
                    .max(otherwise.as_ref().map_or(0, |node| node.h)),
                Self::FunctionDecl(function) => function.body.h,
                Self::Member {
                    object, property, ..
                } => object.h.max(property.h),
                Self::Array(elements) => tallest(elements.iter().flatten()),
                Self::Object(props) => tallest(props.iter().filter_map(|prop| prop.value.as_ref())),
                Self::Template { parts, .. } => tallest(parts.iter()),
                Self::Unary { argument, .. } => argument.h,
                Self::Binary { left, right, .. } => left.h.max(right.h),
                Self::Conditional {
                    test,
                    then,
                    otherwise,
                } => test.h.max(then.h).max(otherwise.h),
                Self::Call { callee, arguments } => callee.h.max(tallest(arguments.iter())),
                Self::Empty
                | Self::Other(_)
                | Self::Ident(_)
                | Self::Str(_)
                | Self::Num(_)
                | Self::Bool(_)
                | Self::Null
                | Self::BigInt
                | Self::Regex { .. }
                | Self::Spread => 0,
            }
        }
    }

    fn node(kind: Kind, start: Pos, end: Pos) -> P<Node> {
        let h = kind.height() + 1;
        if h > TREE_HEIGHT {
            return unknown();
        }
        Ok(Node {
            kind,
            start,
            end,
            h,
        })
    }

    // ---------- parser (acorn, ecmaVersion 2022, sourceType module) ----------

    #[derive(Default)]
    struct Scope {
        function: bool,
        simple_catch: bool,
        var: Vec<String>,
        lexical: Vec<String>,
        functions: Vec<String>,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Bind {
        Var,
        Lexical,
        SimpleCatch,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Label {
        Loop,
        Switch,
    }

    /// A name a strict module lets a binding or a reference have. `eval`, `arguments` and `async` are valid in
    /// places, and are left to acorn everywhere.
    fn ident_ok(name: &str) -> bool {
        !matches!(
            name,
            "implements"
                | "interface"
                | "let"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "static"
                | "yield"
                | "enum"
                | "await"
                | "eval"
                | "arguments"
                | "async"
        )
    }

    struct Parser<'a> {
        lexer: Lexer<'a>,
        cur: Token,
        last_end: Pos,
        tokens: usize,
        scopes: Vec<Scope>,
        labels: Vec<Label>,
        depth: usize,
        /// A rule saved before: its regex literals passed acorn and RE2 when it was saved.
        trusted: bool,
        exported: bool,
    }

    /// RAII guard incrementing `Parser::depth` on entry and always decrementing it on exit.
    struct DepthGuard<'p, 'a>(&'p mut Parser<'a>);

    impl<'a> std::ops::Deref for DepthGuard<'_, 'a> {
        type Target = Parser<'a>;

        fn deref(&self) -> &Self::Target {
            self.0
        }
    }

    impl std::ops::DerefMut for DepthGuard<'_, '_> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            self.0
        }
    }

    impl Drop for DepthGuard<'_, '_> {
        fn drop(&mut self) {
            self.0.depth = self.0.depth.saturating_sub(1);
        }
    }

    impl<'a> Parser<'a> {
        /// acorn's `onToken` for the current token, as engine.ts gives it.
        fn count(&mut self, start: Pos, end: Pos, name_units: Option<u32>) -> P<()> {
            self.tokens += 1;
            if self.tokens > COMPILE_TOKENS {
                return diag_at(start, end, "Compile token budget exceeded.", None);
            }
            if name_units.is_some_and(|units| units > NAME_MAX) {
                return diag_at(
                    start,
                    end,
                    "Identifiers are limited to 64 characters.",
                    None,
                );
            }
            Ok(())
        }

        fn count_cur(&mut self) -> P<()> {
            let units = match &self.cur.tok {
                Tok::Name(_) => Some(self.cur.len16),
                _ => None,
            };
            let (start, end) = (self.cur.start, self.cur.end);
            self.count(start, end, units)
        }

        /// acorn's `next`: the current token is consumed and the one after it read.
        fn next(&mut self) -> P<Token> {
            self.count_cur()?;
            self.last_end = self.cur.end;
            let following = self.lexer.scan()?;
            Ok(std::mem::replace(&mut self.cur, following))
        }

        fn at_p(&self, punctuator: &str) -> bool {
            matches!(&self.cur.tok, Tok::P(found) if *found == punctuator)
        }

        fn at_kw(&self, keyword: &str) -> bool {
            matches!(&self.cur.tok, Tok::Kw(found) if *found == keyword)
        }

        fn at_name(&self, name: &str) -> bool {
            matches!(&self.cur.tok, Tok::Name(found) if found == name)
        }

        fn eat_p(&mut self, punctuator: &str) -> P<bool> {
            if self.at_p(punctuator) {
                self.next()?;
                return Ok(true);
            }
            Ok(false)
        }

        fn expect_p(&mut self, punctuator: &str) -> P<Token> {
            if self.at_p(punctuator) {
                return self.next();
            }
            unknown()
        }

        fn expect_kw(&mut self, keyword: &str) -> P<Token> {
            if self.at_kw(keyword) {
                return self.next();
            }
            unknown()
        }

        /// acorn's `canInsertSemicolon`.
        fn can_insert_semicolon(&self) -> bool {
            matches!(self.cur.tok, Tok::Eof) || self.at_p("}") || self.cur.nl
        }

        /// acorn's `semicolon`.
        fn semicolon(&mut self) -> P<()> {
            if self.eat_p(";")? || self.can_insert_semicolon() {
                return Ok(());
            }
            unknown()
        }

        fn enter(&mut self) -> P<DepthGuard<'_, 'a>> {
            if self.depth >= PARSE_DEPTH {
                return unknown();
            }
            self.depth += 1;
            Ok(DepthGuard(self))
        }

        // ----- scopes (acorn scope.js) -----

        fn push_scope(&mut self, function: bool, simple_catch: bool) {
            self.scopes.push(Scope {
                function,
                simple_catch,
                ..Scope::default()
            });
        }

        fn pop_scope(&mut self) {
            self.scopes.pop();
        }

        fn in_function(&self) -> bool {
            self.scopes.iter().any(|scope| scope.function)
        }

        /// acorn's `declareName`: a redeclaration is its syntax error.
        fn declare(&mut self, name: &str, bind: Bind) -> P<()> {
            if !ident_ok(name) {
                return unknown();
            }
            match bind {
                Bind::Lexical | Bind::SimpleCatch => {
                    let Some(scope) = self.scopes.last_mut() else {
                        return unknown();
                    };
                    let taken = scope.lexical.iter().any(|other| other == name)
                        || (bind == Bind::Lexical
                            && (scope.functions.iter().any(|other| other == name)
                                || scope.var.iter().any(|other| other == name)));
                    if taken {
                        return unknown();
                    }
                    scope.lexical.push(name.to_owned());
                }
                Bind::Var => {
                    for scope in self.scopes.iter_mut().rev() {
                        let catch_param = scope.simple_catch
                            && scope.lexical.first().is_some_and(|first| first == name);
                        if (scope.lexical.iter().any(|other| other == name) && !catch_param)
                            || (!scope.function
                                && scope.functions.iter().any(|other| other == name))
                        {
                            return unknown();
                        }
                        scope.var.push(name.to_owned());
                        if scope.function {
                            break;
                        }
                    }
                }
            }
            Ok(())
        }

        // ----- program -----

        fn program(&mut self) -> P<(Vec<Node>, Pos)> {
            let mut body: Vec<Node> = Vec::new();
            while !matches!(self.cur.tok, Tok::Eof) {
                body.push(self.top_statement()?);
            }
            self.count_cur()?;
            Ok((body, self.cur.end))
        }

        fn top_statement(&mut self) -> P<Node> {
            if self.at_kw("import") {
                return unknown();
            }
            if !self.at_kw("export") {
                return self.statement(false);
            }
            let export = self.next()?;
            // A second default export is acorn's "Duplicate export".
            if !self.at_kw("default") || self.exported {
                return unknown();
            }
            self.exported = true;
            self.next()?;
            let is_async = self.at_name("async");
            if is_async {
                // `async function` on one line; anything else that starts with `async` is acorn's.
                let mut ahead = self.lexer.clone();
                let following = ahead.scan()?;
                if following.nl || !matches!(following.tok, Tok::Kw("function")) {
                    return unknown();
                }
            }
            let declaration = if self.at_kw("function") || is_async {
                let start = self.cur.start;
                if is_async {
                    self.next()?;
                }
                self.function(start, true, is_async, true)?
            } else if self.at_kw("class") {
                return unknown();
            } else {
                let expression = self.maybe_assign(false)?;
                self.semicolon()?;
                expression
            };
            node(
                Kind::ExportDefault(Box::new(declaration)),
                export.start,
                self.last_end,
            )
        }

        /// acorn's `parseFunction` from the `function` keyword. `statement`: a declaration, whose name is bound
        /// outside it. `nullable`: `export default function () {}` needs no name.
        fn function(
            &mut self,
            start: Pos,
            statement: bool,
            is_async: bool,
            nullable: bool,
        ) -> P<Node> {
            let mut parser = self.enter()?;
            parser.function_inner(start, statement, is_async, nullable)
        }

        fn function_inner(
            &mut self,
            start: Pos,
            statement: bool,
            is_async: bool,
            nullable: bool,
        ) -> P<Node> {
            self.expect_kw("function")?;
            let generator = self.eat_p("*")?;
            if let Tok::Name(name) = &self.cur.tok {
                let name = name.clone();
                if !ident_ok(&name) {
                    return unknown();
                }
                self.next()?;
                if statement {
                    // A function declared in a function's own scope is a `var` there; anywhere else it is lexical.
                    let var = self.scopes.last().is_some_and(|scope| scope.function);
                    self.declare(&name, if var { Bind::Var } else { Bind::Lexical })?;
                }
            } else if statement && !nullable {
                return unknown();
            }
            self.push_scope(true, false);
            let outer = std::mem::take(&mut self.labels);
            self.expect_p("(")?;
            let mut params: Vec<(String, Pos, Pos)> = Vec::new();
            while !self.at_p(")") {
                if !params.is_empty() {
                    self.expect_p(",")?;
                    if self.at_p(")") {
                        break;
                    }
                }
                let Tok::Name(name) = &self.cur.tok else {
                    return unknown();
                };
                let name = name.clone();
                if !ident_ok(&name) || params.iter().any(|(other, _, _)| *other == name) {
                    return unknown();
                }
                let token = self.next()?;
                params.push((name, token.start, token.end));
                // A default value is a pattern acorn reads.
                if self.at_p("=") {
                    return unknown();
                }
            }
            self.expect_p(")")?;
            for (name, _, _) in &params {
                self.declare(name, Bind::Var)?;
            }
            let body = self.block(false)?;
            self.labels = outer;
            self.pop_scope();
            let function = Function {
                is_async,
                generator,
                params,
                body: Box::new(body),
            };
            if statement {
                node(Kind::FunctionDecl(function), start, self.last_end)
            } else {
                if function.generator || function.is_async {
                    return unknown();
                }
                node(Kind::Other("FunctionExpression"), start, self.last_end)
            }
        }

        /// acorn's `parseBlock`.
        fn block(&mut self, scoped: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.block_inner(scoped)
        }

        fn block_inner(&mut self, scoped: bool) -> P<Node> {
            let open = self.expect_p("{")?;
            if scoped {
                self.push_scope(false, false);
            }
            let mut body: Vec<Node> = Vec::new();
            while !self.at_p("}") {
                if matches!(self.cur.tok, Tok::Eof) {
                    return unknown();
                }
                body.push(self.statement(false)?);
            }
            self.next()?;
            if scoped {
                self.pop_scope();
            }
            node(Kind::Block(body), open.start, self.last_end)
        }

        /// acorn's `parseVar` after the keyword. `in_for`: a loop's head, where `in` ends an initializer and a
        /// lone `const x` may be a `for…of` binding.
        fn declarations(&mut self, kind: &'static str, in_for: bool) -> P<Vec<Declarator>> {
            let mut parser = self.enter()?;
            parser.declarations_inner(kind, in_for)
        }

        fn declarations_inner(&mut self, kind: &'static str, in_for: bool) -> P<Vec<Declarator>> {
            let mut decls: Vec<Declarator> = Vec::new();
            loop {
                let Tok::Name(name) = &self.cur.tok else {
                    // A destructuring pattern, or a keyword.
                    return unknown();
                };
                let name = name.clone();
                let id = self.next()?;
                self.declare(
                    &name,
                    if kind == "var" {
                        Bind::Var
                    } else {
                        Bind::Lexical
                    },
                )?;
                let init = if self.eat_p("=")? {
                    Some(self.maybe_assign(in_for)?)
                } else {
                    let looping = in_for && (self.at_kw("in") || self.at_name("of"));
                    if kind == "const" && !looping {
                        return unknown();
                    }
                    None
                };
                decls.push(Declarator {
                    name,
                    id_start: id.start,
                    id_end: id.end,
                    init,
                    start: id.start,
                    end: self.last_end,
                });
                if !self.eat_p(",")? {
                    return Ok(decls);
                }
            }
        }

        /// Whether `let` starts a declaration (acorn's `isLet`): a name follows it.
        fn let_declares(&mut self) -> P<bool> {
            if !self.at_name("let") {
                return Ok(false);
            }
            let mut ahead = self.lexer.clone();
            let following = ahead.scan()?;
            match following.tok {
                Tok::Name(_) => Ok(true),
                // `let [`, `let {` and `let` as a name are acorn's.
                _ => unknown(),
            }
        }

        fn paren_expression(&mut self) -> P<Node> {
            let mut parser = self.enter()?;
            parser.expect_p("(")?;
            let expression = parser.expression(false)?;
            parser.expect_p(")")?;
            Ok(expression)
        }

        fn loop_body(&mut self) -> P<()> {
            let mut parser = self.enter()?;
            parser.labels.push(Label::Loop);
            let body = parser.statement(true);
            parser.labels.pop();
            body.map(|_| ())
        }

        /// acorn's `parseStatement`. `sub`: the body of an `if` or a loop, where a declaration is a syntax error.
        fn statement(&mut self, sub: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.statement_inner(sub)
        }

        fn statement_inner(&mut self, sub: bool) -> P<Node> {
            let start = self.cur.start;
            if let Tok::Kw(keyword) = self.cur.tok {
                match keyword {
                    "break" | "continue" => {
                        self.next()?;
                        if !(self.eat_p(";")? || self.can_insert_semicolon()) {
                            // A label.
                            return unknown();
                        }
                        let allowed = if keyword == "break" {
                            !self.labels.is_empty()
                        } else {
                            self.labels.contains(&Label::Loop)
                        };
                        if !allowed {
                            return unknown();
                        }
                        let name = if keyword == "break" {
                            "BreakStatement"
                        } else {
                            "ContinueStatement"
                        };
                        return node(Kind::Other(name), start, self.last_end);
                    }
                    "do" => return self.do_statement(start),
                    "for" => return self.for_statement(start),
                    "function" => {
                        if sub {
                            return unknown();
                        }
                        let declared = self.function(start, true, false, false)?;
                        return match declared.kind {
                            Kind::FunctionDecl(function) if !function.generator => {
                                node(Kind::Other("FunctionDeclaration"), start, declared.end)
                            }
                            _ => unknown(),
                        };
                    }
                    "if" => return self.if_statement(start),
                    "return" => return self.return_statement(start),
                    "switch" => return self.switch_statement(start),
                    "throw" => return self.throw_statement(start),
                    "try" => return self.try_statement(start),
                    "const" | "var" => {
                        if sub && keyword != "var" {
                            return unknown();
                        }
                        self.next()?;
                        let decls = self.declarations(keyword, false)?;
                        self.semicolon()?;
                        return node(
                            Kind::VarDecl {
                                kind: keyword,
                                decls,
                            },
                            start,
                            self.last_end,
                        );
                    }
                    "while" => return self.while_statement(start),
                    "class" | "debugger" | "with" | "import" | "export" => return unknown(),
                    _ => {}
                }
            }
            if self.at_p("{") {
                return self.block(true);
            }
            if self.at_p(";") {
                self.next()?;
                return node(Kind::Empty, start, self.last_end);
            }
            if self.let_declares()? {
                if sub {
                    return unknown();
                }
                self.next()?;
                let decls = self.declarations("let", false)?;
                self.semicolon()?;
                return node(Kind::VarDecl { kind: "let", decls }, start, self.last_end);
            }
            let expression = self.expression(false)?;
            // A label.
            if matches!(expression.kind, Kind::Ident(_)) && self.at_p(":") {
                return unknown();
            }
            self.semicolon()?;
            node(Kind::ExprStmt(Box::new(expression)), start, self.last_end)
        }

        fn do_statement(&mut self, start: Pos) -> P<Node> {
            let mut parser = self.enter()?;
            parser.next()?;
            parser.loop_body()?;
            parser.expect_kw("while")?;
            parser.paren_expression()?;
            parser.eat_p(";")?;
            node(Kind::Other("DoWhileStatement"), start, parser.last_end)
        }

        fn if_statement(&mut self, start: Pos) -> P<Node> {
            let mut parser = self.enter()?;
            parser.next()?;
            let test = parser.paren_expression()?;
            let then = parser.statement(true)?;
            let otherwise = if parser.at_kw("else") {
                parser.next()?;
                Some(Box::new(parser.statement(true)?))
            } else {
                None
            };
            node(
                Kind::If {
                    test: Box::new(test),
                    then: Box::new(then),
                    otherwise,
                },
                start,
                parser.last_end,
            )
        }

        fn return_statement(&mut self, start: Pos) -> P<Node> {
            let mut parser = self.enter()?;
            if !parser.in_function() {
                return unknown();
            }
            parser.next()?;
            let argument = if parser.eat_p(";")? || parser.can_insert_semicolon() {
                None
            } else {
                let argument = parser.expression(false)?;
                parser.semicolon()?;
                Some(Box::new(argument))
            };
            node(Kind::Return(argument), start, parser.last_end)
        }

        fn switch_statement(&mut self, start: Pos) -> P<Node> {
            let mut parser = self.enter()?;
            parser.next()?;
            parser.paren_expression()?;
            parser.expect_p("{")?;
            parser.labels.push(Label::Switch);
            parser.push_scope(false, false);
            let mut defaulted = false;
            let mut cased = false;
            while !parser.at_p("}") {
                if parser.at_kw("case") {
                    parser.next()?;
                    parser.expression(false)?;
                    parser.expect_p(":")?;
                    cased = true;
                } else if parser.at_kw("default") {
                    if defaulted {
                        return unknown();
                    }
                    defaulted = true;
                    parser.next()?;
                    parser.expect_p(":")?;
                    cased = true;
                } else {
                    if !cased || matches!(parser.cur.tok, Tok::Eof) {
                        return unknown();
                    }
                    parser.statement(false)?;
                }
            }
            parser.pop_scope();
            parser.next()?;
            parser.labels.pop();
            node(Kind::Other("SwitchStatement"), start, parser.last_end)
        }

        fn throw_statement(&mut self, start: Pos) -> P<Node> {
            let mut parser = self.enter()?;
            parser.next()?;
            if parser.cur.nl {
                return unknown();
            }
            parser.expression(false)?;
            parser.semicolon()?;
            node(Kind::Other("ThrowStatement"), start, parser.last_end)
        }

        fn try_statement(&mut self, start: Pos) -> P<Node> {
            let mut parser = self.enter()?;
            parser.next()?;
            parser.block(true)?;
            let mut handled = false;
            if parser.at_kw("catch") {
                parser.next()?;
                if parser.eat_p("(")? {
                    let Tok::Name(name) = &parser.cur.tok else {
                        return unknown();
                    };
                    let name = name.clone();
                    parser.next()?;
                    parser.push_scope(false, true);
                    parser.declare(&name, Bind::SimpleCatch)?;
                    parser.expect_p(")")?;
                } else {
                    parser.push_scope(false, false);
                }
                parser.block(false)?;
                parser.pop_scope();
                handled = true;
            }
            if parser.at_kw("finally") {
                parser.next()?;
                parser.block(true)?;
                handled = true;
            }
            if !handled {
                return unknown();
            }
            node(Kind::Other("TryStatement"), start, parser.last_end)
        }

        fn while_statement(&mut self, start: Pos) -> P<Node> {
            let mut parser = self.enter()?;
            parser.next()?;
            parser.paren_expression()?;
            parser.loop_body()?;
            node(Kind::Other("WhileStatement"), start, parser.last_end)
        }

        /// acorn's `parseForStatement`.
        fn for_statement(&mut self, start: Pos) -> P<Node> {
            let mut parser = self.enter()?;
            parser.for_statement_inner(start)
        }

        fn for_statement_inner(&mut self, start: Pos) -> P<Node> {
            self.next()?;
            // `for await`.
            if matches!(self.cur.tok, Tok::Name(_)) {
                return unknown();
            }
            self.push_scope(false, false);
            self.expect_p("(")?;
            let mut name = "ForStatement";
            let mut each = false;
            if !self.at_p(";") {
                let declares = if self.at_kw("var") {
                    Some("var")
                } else if self.at_kw("const") {
                    Some("const")
                } else if self.let_declares()? {
                    Some("let")
                } else {
                    None
                };
                if let Some(kind) = declares {
                    self.next()?;
                    let decls = self.declarations(kind, true)?;
                    if self.at_kw("in") || self.at_name("of") {
                        let [only] = decls.as_slice() else {
                            return unknown();
                        };
                        if only.init.is_some() {
                            return unknown();
                        }
                        let of = self.at_name("of");
                        self.next()?;
                        if of {
                            self.maybe_assign(false)?;
                            name = "ForOfStatement";
                        } else {
                            self.expression(false)?;
                            name = "ForInStatement";
                        }
                        each = true;
                    } else if decls
                        .iter()
                        .any(|decl| decl.init.is_none() && kind == "const")
                    {
                        return unknown();
                    }
                } else {
                    self.expression(true)?;
                    // `for (x of …)`: an assignment target, which acorn checks.
                    if self.at_kw("in") || self.at_name("of") {
                        return unknown();
                    }
                }
            }
            if !each {
                self.expect_p(";")?;
                if !self.at_p(";") {
                    self.expression(false)?;
                }
                self.expect_p(";")?;
                if !self.at_p(")") {
                    self.expression(false)?;
                }
            }
            self.expect_p(")")?;
            self.loop_body()?;
            self.pop_scope();
            node(Kind::Other(name), start, self.last_end)
        }

        // ----- expressions -----

        /// acorn's `parseExpression`.
        fn expression(&mut self, no_in: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.expression_inner(no_in)
        }

        fn expression_inner(&mut self, no_in: bool) -> P<Node> {
            let start = self.cur.start;
            let first = self.maybe_assign(no_in)?;
            if !self.at_p(",") {
                return Ok(first);
            }
            while self.eat_p(",")? {
                self.maybe_assign(no_in)?;
            }
            node(Kind::Other("SequenceExpression"), start, self.last_end)
        }

        /// The parameters of an arrow function that starts at the current token, when one does: `name =>`, or
        /// `(a, b) =>` with plain names. Nothing is consumed.
        fn arrow_ahead(&self) -> P<Option<usize>> {
            let mut ahead = self.lexer.clone();
            match &self.cur.tok {
                Tok::Name(_) => {
                    let following = ahead.scan()?;
                    Ok((matches!(following.tok, Tok::P("=>")) && !following.nl).then_some(1))
                }
                Tok::P("(") => {
                    let mut count = 0usize;
                    let mut names: Vec<String> = Vec::new();
                    loop {
                        let token = ahead.scan()?;
                        count += 1;
                        match token.tok {
                            Tok::P(")") => break,
                            Tok::Name(name) => {
                                if !ident_ok(&name) || names.contains(&name) {
                                    return Ok(None);
                                }
                                names.push(name);
                                let separator = ahead.scan()?;
                                count += 1;
                                match separator.tok {
                                    Tok::P(")") => break,
                                    Tok::P(",") => {}
                                    _ => return Ok(None),
                                }
                            }
                            _ => return Ok(None),
                        }
                    }
                    let arrow = ahead.scan()?;
                    Ok((matches!(arrow.tok, Tok::P("=>")) && !arrow.nl).then_some(count + 1))
                }
                _ => Ok(None),
            }
        }

        /// An arrow function whose head is the next `head` tokens.
        fn arrow(&mut self, head: usize, no_in: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.arrow_inner(head, no_in)
        }

        fn arrow_inner(&mut self, head: usize, no_in: bool) -> P<Node> {
            let start = self.cur.start;
            let mut names: Vec<String> = Vec::new();
            for _ in 0..head {
                if let Tok::Name(name) = &self.cur.tok {
                    names.push(name.clone());
                }
                self.next()?;
            }
            // The last of them was `=>`.
            if names.iter().any(|name| !ident_ok(name)) {
                return unknown();
            }
            self.push_scope(true, false);
            if self.at_p("{") {
                let outer = std::mem::take(&mut self.labels);
                for name in &names {
                    self.declare(name, Bind::Var)?;
                }
                self.block(false)?;
                self.labels = outer;
            } else {
                self.maybe_assign(no_in)?;
                for name in &names {
                    self.declare(name, Bind::Var)?;
                }
            }
            self.pop_scope();
            node(Kind::Other("ArrowFunctionExpression"), start, self.last_end)
        }

        /// acorn's `parseMaybeAssign`.
        fn maybe_assign(&mut self, no_in: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.maybe_assign_inner(no_in)
        }

        fn maybe_assign_inner(&mut self, no_in: bool) -> P<Node> {
            let start = self.cur.start;
            if let Some(head) = self.arrow_ahead()? {
                return self.arrow(head, no_in);
            }
            let left = self.maybe_conditional(no_in)?;
            let Tok::P(operator) = self.cur.tok else {
                return Ok(left);
            };
            if !ASSIGN_OPS.contains(&operator) {
                return Ok(left);
            }
            // A plain name or member, written without parentheses: every other target is acorn's to judge.
            let simple =
                matches!(left.kind, Kind::Ident(_) | Kind::Member { .. }) && left.start == start;
            if !simple {
                return unknown();
            }
            self.next()?;
            self.maybe_assign(no_in)?;
            node(Kind::Other("AssignmentExpression"), start, self.last_end)
        }

        /// acorn's `parseMaybeConditional`.
        fn maybe_conditional(&mut self, no_in: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.maybe_conditional_inner(no_in)
        }

        fn maybe_conditional_inner(&mut self, no_in: bool) -> P<Node> {
            let start = self.cur.start;
            let test = self.expr_ops(no_in)?;
            if !self.eat_p("?")? {
                return Ok(test);
            }
            let then = self.maybe_assign(false)?;
            self.expect_p(":")?;
            let otherwise = self.maybe_assign(no_in)?;
            node(
                Kind::Conditional {
                    test: Box::new(test),
                    then: Box::new(then),
                    otherwise: Box::new(otherwise),
                },
                start,
                self.last_end,
            )
        }

        /// A binary operator's precedence (acorn's `binop`), and its text.
        fn binop(&self, no_in: bool) -> Option<(u8, &'static str)> {
            match self.cur.tok {
                Tok::P(operator) => {
                    let precedence = match operator {
                        "??" | "||" => 1,
                        "&&" => 2,
                        "|" => 3,
                        "^" => 4,
                        "&" => 5,
                        "==" | "!=" | "===" | "!==" => 6,
                        "<" | ">" | "<=" | ">=" => 7,
                        "<<" | ">>" | ">>>" => 8,
                        "+" | "-" => 9,
                        "%" | "*" | "/" => 10,
                        _ => return None,
                    };
                    Some((precedence, operator))
                }
                Tok::Kw("instanceof") => Some((7, "instanceof")),
                Tok::Kw("in") if !no_in => Some((7, "in")),
                _ => None,
            }
        }

        fn expr_ops(&mut self, no_in: bool) -> P<Node> {
            let mut parser = self.enter()?;
            let start = parser.cur.start;
            let left = parser.maybe_unary(no_in)?;
            parser.expr_op(left, start, 0, no_in)
        }

        /// acorn's `parseExprOp`: `min` is one more than its `minPrec`.
        fn expr_op(&mut self, left: Node, start: Pos, min: u8, no_in: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.expr_op_inner(left, start, min, no_in)
        }

        fn expr_op_inner(&mut self, left: Node, start: Pos, min: u8, no_in: bool) -> P<Node> {
            let mut left = left;
            loop {
                let Some((precedence, operator)) = self.binop(no_in) else {
                    return Ok(left);
                };
                if precedence < min {
                    return Ok(left);
                }
                let logical = operator == "||" || operator == "&&";
                let coalesce = operator == "??";
                // `??` binds its right side as tightly as `&&` does, so that mixing them is seen below.
                let inner = if coalesce { 2 } else { precedence };
                self.next()?;
                let right_start = self.cur.start;
                let operand = self.maybe_unary(no_in)?;
                let right = self.expr_op(operand, right_start, inner + 1, no_in)?;
                left = node(
                    Kind::Binary {
                        operator,
                        left: Box::new(left),
                        right: Box::new(right),
                    },
                    start,
                    self.last_end,
                )?;
                let mixed = (logical && self.at_p("??"))
                    || (coalesce && (self.at_p("||") || self.at_p("&&")));
                if mixed {
                    return unknown();
                }
            }
        }

        /// acorn's `parseMaybeUnary`.
        fn maybe_unary(&mut self, no_in: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.maybe_unary_inner(no_in)
        }

        fn maybe_unary_inner(&mut self, no_in: bool) -> P<Node> {
            let start = self.cur.start;
            let prefix = match self.cur.tok {
                Tok::P(operator @ ("!" | "~" | "+" | "-" | "++" | "--")) => Some(operator),
                Tok::Kw(operator @ ("typeof" | "void" | "delete")) => Some(operator),
                _ => None,
            };
            let expression = if let Some(operator) = prefix {
                self.next()?;
                let argument = self.maybe_unary(no_in)?;
                if operator == "++" || operator == "--" {
                    if !matches!(argument.kind, Kind::Ident(_) | Kind::Member { .. }) {
                        return unknown();
                    }
                    node(Kind::Other("UpdateExpression"), start, self.last_end)?
                } else {
                    // `delete name` is a strict-mode syntax error.
                    if operator == "delete" && matches!(argument.kind, Kind::Ident(_)) {
                        return unknown();
                    }
                    node(
                        Kind::Unary {
                            operator,
                            argument: Box::new(argument),
                        },
                        start,
                        self.last_end,
                    )?
                }
            } else {
                let mut expression = self.subscripts(no_in)?;
                while (self.at_p("++") || self.at_p("--")) && !self.can_insert_semicolon() {
                    if !matches!(expression.kind, Kind::Ident(_) | Kind::Member { .. }) {
                        return unknown();
                    }
                    self.next()?;
                    expression = node(Kind::Other("UpdateExpression"), start, self.last_end)?;
                }
                expression
            };
            if self.at_p("**") {
                return unknown();
            }
            Ok(expression)
        }

        /// acorn's `parseExprList` up to `close`: a call's arguments or an array's elements.
        fn list(&mut self, close: &'static str, holes: bool) -> P<Vec<Option<Node>>> {
            let mut parser = self.enter()?;
            parser.list_inner(close, holes)
        }

        fn list_inner(&mut self, close: &'static str, holes: bool) -> P<Vec<Option<Node>>> {
            let mut items: Vec<Option<Node>> = Vec::new();
            let mut first = true;
            while !self.eat_p(close)? {
                if first {
                    first = false;
                } else {
                    self.expect_p(",")?;
                    if self.eat_p(close)? {
                        break;
                    }
                }
                if holes && self.at_p(",") {
                    items.push(None);
                } else if self.at_p("...") {
                    let start = self.cur.start;
                    self.next()?;
                    self.maybe_assign(false)?;
                    items.push(Some(node(Kind::Spread, start, self.last_end)?));
                } else {
                    items.push(Some(self.maybe_assign(false)?));
                }
            }
            Ok(items)
        }

        /// acorn's `parseExprSubscripts` and `parseSubscripts`.
        fn subscripts(&mut self, no_in: bool) -> P<Node> {
            let mut parser = self.enter()?;
            let start = parser.cur.start;
            let base = parser.atom(no_in)?;
            parser.subscripts_of(base, start, false)
        }

        fn subscripts_of(&mut self, base: Node, start: Pos, no_calls: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.subscripts_of_inner(base, start, no_calls)
        }

        fn subscripts_of_inner(&mut self, base: Node, start: Pos, no_calls: bool) -> P<Node> {
            let mut base = base;
            let mut chained = false;
            let mut links = 0usize;
            loop {
                links += 1;
                if links > 256 {
                    return unknown();
                }
                let optional = self.eat_p("?.")?;
                if optional {
                    if no_calls {
                        return unknown();
                    }
                    chained = true;
                }
                if self.at_p("[") {
                    self.next()?;
                    let property = self.expression(false)?;
                    self.expect_p("]")?;
                    base = node(
                        Kind::Member {
                            object: Box::new(base),
                            property: Box::new(property),
                            computed: true,
                        },
                        start,
                        self.last_end,
                    )?;
                } else if (optional && !self.at_p("(") && !matches!(self.cur.tok, Tok::BackQuote))
                    || (!optional && self.at_p("."))
                {
                    if !optional {
                        self.next()?;
                    }
                    // Any name, a keyword too.
                    let name = match &self.cur.tok {
                        Tok::Name(name) => name.clone(),
                        Tok::Kw(keyword) => (*keyword).to_owned(),
                        _ => return unknown(),
                    };
                    let token = self.next()?;
                    let property = node(Kind::Ident(name), token.start, token.end)?;
                    base = node(
                        Kind::Member {
                            object: Box::new(base),
                            property: Box::new(property),
                            computed: false,
                        },
                        start,
                        self.last_end,
                    )?;
                } else if !no_calls && self.at_p("(") {
                    self.next()?;
                    let arguments: Vec<Node> =
                        self.list(")", false)?.into_iter().flatten().collect();
                    base = node(
                        Kind::Call {
                            callee: Box::new(base),
                            arguments,
                        },
                        start,
                        self.last_end,
                    )?;
                } else if matches!(self.cur.tok, Tok::BackQuote) {
                    // A tagged template.
                    return unknown();
                } else {
                    if optional {
                        return unknown();
                    }
                    if chained {
                        return node(Kind::Chain(Box::new(base)), start, self.last_end);
                    }
                    return Ok(base);
                }
            }
        }

        /// acorn's `parseExprAtom`.
        fn atom(&mut self, no_in: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.atom_inner(no_in)
        }

        fn atom_inner(&mut self, no_in: bool) -> P<Node> {
            let start = self.cur.start;
            if self.at_p("/") || self.at_p("/=") {
                let (at, nl) = (self.cur.at, self.cur.nl);
                self.cur = self.lexer.regex(at, start, nl)?;
            }
            match &self.cur.tok {
                Tok::Name(name) => {
                    let name = name.clone();
                    if !ident_ok(&name) {
                        return unknown();
                    }
                    let token = self.next()?;
                    node(Kind::Ident(name), token.start, token.end)
                }
                Tok::Num(value) => {
                    let value = *value;
                    let token = self.next()?;
                    node(Kind::Num(value), token.start, token.end)
                }
                Tok::BigInt => {
                    let token = self.next()?;
                    node(Kind::BigInt, token.start, token.end)
                }
                Tok::Str(text) => {
                    let text = text.clone();
                    let token = self.next()?;
                    node(Kind::Str(text), token.start, token.end)
                }
                Tok::Regex(pattern, flags) => {
                    let (pattern, flags) = (pattern.clone(), flags.clone());
                    self.regex_atom(pattern, flags)
                }
                Tok::Kw(keyword) => {
                    let keyword = *keyword;
                    match keyword {
                        "null" | "true" | "false" => {
                            let token = self.next()?;
                            let kind = match keyword {
                                "null" => Kind::Null,
                                "true" => Kind::Bool(true),
                                _ => Kind::Bool(false),
                            };
                            node(kind, token.start, token.end)
                        }
                        "this" => {
                            let token = self.next()?;
                            node(Kind::Other("ThisExpression"), token.start, token.end)
                        }
                        "function" => self.function(start, false, false, true),
                        "new" => self.new_expression(start),
                        _ => unknown(),
                    }
                }
                Tok::P("(") => self.paren_atom(),
                Tok::P("[") => {
                    self.next()?;
                    let elements = self.list("]", true)?;
                    node(Kind::Array(elements), start, self.last_end)
                }
                Tok::P("{") => self.object(start),
                Tok::BackQuote => self.template(start, no_in),
                _ => unknown(),
            }
        }

        fn regex_atom(&mut self, pattern: String, flags: String) -> P<Node> {
            let info = if self.trusted {
                None
            } else {
                // acorn refuses a flag it does not know, and one given twice.
                let known = flags.chars().all(|flag| "dgimsuy".contains(flag))
                    && flags
                        .char_indices()
                        .all(|(at, flag)| !flags.get(..at).unwrap_or_default().contains(flag));
                if !known {
                    return unknown();
                }
                match regex_check(&pattern, &flags) {
                    Some(info) => Some(info),
                    None => return unknown(),
                }
            };
            let token = self.next()?;
            node(
                Kind::Regex {
                    pattern,
                    flags,
                    info,
                },
                token.start,
                token.end,
            )
        }

        fn new_expression(&mut self, start: Pos) -> P<Node> {
            let mut parser = self.enter()?;
            parser.next()?;
            // `new.target`.
            if parser.at_p(".") || parser.at_kw("import") {
                return unknown();
            }
            let callee_start = parser.cur.start;
            let callee = parser.atom(false)?;
            parser.subscripts_of(callee, callee_start, true)?;
            if parser.eat_p("(")? {
                parser.list(")", false)?;
            }
            node(Kind::Other("NewExpression"), start, parser.last_end)
        }

        fn paren_atom(&mut self) -> P<Node> {
            let mut parser = self.enter()?;
            parser.next()?;
            let inner_start = parser.cur.start;
            let mut count = 0usize;
            let only = loop {
                // `()`, a trailing comma and a rest element belong to an arrow function's head.
                if parser.at_p(")") || parser.at_p("...") {
                    return unknown();
                }
                let item = parser.maybe_assign(false)?;
                count += 1;
                if !parser.eat_p(",")? {
                    break item;
                }
            };
            let inner_end = parser.last_end;
            parser.expect_p(")")?;
            // An arrow function with a head this parser does not read.
            if parser.at_p("=>") {
                return unknown();
            }
            if count == 1 {
                Ok(only)
            } else {
                node(Kind::Other("SequenceExpression"), inner_start, inner_end)
            }
        }

        /// acorn's `parseObj`.
        fn object(&mut self, start: Pos) -> P<Node> {
            let mut parser = self.enter()?;
            parser.object_inner(start)
        }

        fn object_inner(&mut self, start: Pos) -> P<Node> {
            self.next()?;
            let mut props: Vec<Prop> = Vec::new();
            let mut first = true;
            let mut proto = false;
            while !self.eat_p("}")? {
                if first {
                    first = false;
                } else {
                    self.expect_p(",")?;
                    if self.eat_p("}")? {
                        break;
                    }
                }
                let prop_start = self.cur.start;
                if self.at_p("...") {
                    self.next()?;
                    self.maybe_assign(false)?;
                    props.push(Prop {
                        plain: false,
                        key: PropKey::Computed,
                        key_start: prop_start,
                        key_end: self.last_end,
                        value: None,
                        start: prop_start,
                        end: self.last_end,
                    });
                    continue;
                }
                // A generator method.
                if self.at_p("*") {
                    return unknown();
                }
                let key = if self.at_p("[") {
                    self.next()?;
                    self.maybe_assign(false)?;
                    self.expect_p("]")?;
                    PropKey::Computed
                } else {
                    let key = match &self.cur.tok {
                        Tok::Name(name) => PropKey::Ident(name.clone()),
                        Tok::Kw(keyword) => PropKey::Ident((*keyword).to_owned()),
                        Tok::Str(text) => PropKey::Str(text.clone()),
                        Tok::Num(_) | Tok::BigInt => PropKey::Other,
                        _ => return unknown(),
                    };
                    let was_name = matches!(self.cur.tok, Tok::Name(_));
                    self.next()?;
                    // A shorthand, which must be a name a binding may have.
                    if !self.at_p(":") {
                        let shorthand = match &key {
                            PropKey::Ident(name) => {
                                was_name && ident_ok(name) && (self.at_p(",") || self.at_p("}"))
                            }
                            _ => false,
                        };
                        if !shorthand {
                            // A method, an accessor, a default value, or a syntax error.
                            return unknown();
                        }
                    }
                    key
                };
                let key_end = self.last_end;
                let value = if self.eat_p(":")? {
                    let literal = match &key {
                        PropKey::Ident(name) | PropKey::Str(name) => name == "__proto__",
                        _ => false,
                    };
                    if literal {
                        if proto {
                            return unknown();
                        }
                        proto = true;
                    }
                    self.maybe_assign(false)?
                } else {
                    match &key {
                        PropKey::Ident(name) => {
                            node(Kind::Ident(name.clone()), prop_start, key_end)?
                        }
                        // A computed key with no value is a method or a syntax error.
                        _ => return unknown(),
                    }
                };
                props.push(Prop {
                    plain: !matches!(key, PropKey::Computed),
                    key,
                    key_start: prop_start,
                    key_end,
                    value: Some(value),
                    start: prop_start,
                    end: self.last_end,
                });
            }
            node(Kind::Object(props), start, self.last_end)
        }

        /// acorn's `parseTemplate`, with the tokens it counts: the backticks, each run of text, `${` and `}`.
        fn template(&mut self, start: Pos, no_in: bool) -> P<Node> {
            let mut parser = self.enter()?;
            parser.template_inner(start, no_in)
        }

        fn template_inner(&mut self, start: Pos, _no_in: bool) -> P<Node> {
            // The opening backtick.
            self.count_cur()?;
            let mut quasis: Vec<String> = Vec::new();
            let mut parts: Vec<Node> = Vec::new();
            loop {
                let chunk = self.lexer.template_chunk()?;
                self.count(chunk.start, chunk.end, None)?;
                quasis.push(chunk.cooked);
                let after = self.lexer.pos();
                match chunk.end_kind {
                    ChunkEnd::Back => {
                        // The closing backtick.
                        self.count(chunk.end, after, None)?;
                        self.last_end = after;
                        self.cur = self.lexer.scan()?;
                        break;
                    }
                    ChunkEnd::Dollar => {
                        self.count(chunk.end, after, None)?;
                        self.cur = self.lexer.scan()?;
                        parts.push(self.expression(false)?);
                        if !self.at_p("}") {
                            return unknown();
                        }
                        // The closing brace; the template's text follows it, not a token.
                        self.count_cur()?;
                    }
                }
            }
            node(Kind::Template { quasis, parts }, start, self.last_end)
        }
    }

    /// The parsed module: its statements, and where its text ends.
    struct Module {
        body: Vec<Node>,
        end: Pos,
    }

    #[cfg(test)]
    pub(super) fn parse_only(source: &str) -> P<()> {
        parse_module(source, false).map(|_| ())
    }

    fn parse_module(source: &str, trusted: bool) -> P<Module> {
        // acorn counts these as line breaks wherever they are written.
        if source.contains('\u{2028}') || source.contains('\u{2029}') {
            return unknown();
        }
        let chars: Vec<char> = source.chars().collect();
        let mut units: Vec<u32> = Vec::with_capacity(chars.len() + 1);
        let mut offset = 0u32;
        for ch in &chars {
            units.push(offset);
            offset += u32::try_from(ch.len_utf16()).unwrap_or(1);
        }
        units.push(offset);
        let mut lexer = Lexer {
            chars: &chars,
            units: &units,
            i: 0,
            line: 1,
            line_start: 0,
        };
        let first = lexer.scan()?;
        let mut parser = Parser {
            lexer,
            cur: first,
            last_end: Pos { line: 1, col: 0 },
            tokens: 0,
            scopes: vec![Scope::default()],
            labels: Vec::new(),
            depth: 0,
            trusted,
            exported: false,
        };
        let (body, end) = parser.program()?;
        Ok(Module { body, end })
    }

    // ---------- regex literals: what acorn reads, what RE2 compiles, and the same pattern for the regex crate ----------

    /// What RE2 (re2js) makes of a regex literal acorn accepted.
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) enum Re2 {
        /// It compiles: this is the same pattern as the `regex` crate reads it.
        Ok(String),
        /// It refuses it: a lookaround or a backreference.
        Refused,
        /// Only RE2 can say.
        Unjudged,
    }

    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct RegexInfo {
        re2: Re2,
    }

    /// What came before the cursor in a pattern, for what may be repeated.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Last {
        Nothing,
        Assertion,
        Atom,
        Repeated,
        Lazy,
    }

    /// One member of a character class.
    enum ClassItem {
        One(char),
        /// `\d`, `\w` or `\s`, as the ranges it stands for.
        Set(&'static str),
        /// Something only RE2 can read.
        Opaque,
    }

    /// A character that stands for itself in the `regex` crate's syntax, wherever it is written.
    fn push_literal(out: &mut String, ch: char) {
        if ch.is_ascii_alphanumeric() || !ch.is_ascii() {
            out.push(ch);
        } else {
            out.push_str(&format!("\\x{:02X}", u32::from(ch)));
        }
    }

    fn hex_pair(chars: &[char], at: usize) -> Option<(char, char)> {
        let first = chars.get(at).copied().filter(char::is_ascii_hexdigit)?;
        let second = chars.get(at + 1).copied().filter(char::is_ascii_hexdigit)?;
        Some((first, second))
    }

    /// Punctuation both JavaScript (without `u`) and RE2 read as itself after a backslash.
    fn identity_escape(ch: char) -> bool {
        matches!(
            ch,
            '!' | '"' | '#' | '%' | '&' | '\'' | ',' | ':' | ';' | '=' | '@' | '~'
        )
    }

    /// JavaScript's `SyntaxCharacter`, and `/`.
    fn syntax_escape(ch: char) -> bool {
        matches!(
            ch,
            '^' | '$'
                | '\\'
                | '.'
                | '*'
                | '+'
                | '?'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '|'
                | '/'
        )
    }

    /// Reads a regex literal's pattern as far as this server can vouch for it. `None`: whether acorn accepts it
    /// is acorn's to say. The pattern is short, so nothing here recurses: groups are counted on a stack.
    /// Translates `pattern` + `flags` into RE2-equivalent `regex`-crate syntax, or returns `None` when the
    /// pattern or flags fall outside the verified subset (never falls back to Unicode-aware Rust `regex`).
    fn translate_regex(pattern: &str, flags: &str) -> Option<String> {
        if js_len(pattern) > 256
            || pattern.contains(['{', '}'])
            || !flags.chars().all(|flag| "imsu".contains(flag))
        {
            return None;
        }
        match regex_check(pattern, flags) {
            Some(RegexInfo {
                re2: Re2::Ok(translated),
            }) => Some(translated),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn regex_supported(pattern: &str, flags: &str) -> bool {
        translate_regex(pattern, flags).is_some()
    }

    /// True when `inst` contains `Op::Regex` (or exceeds the IR depth guard, failing closed).
    pub(crate) fn has_regex(inst: &Inst, depth: usize) -> bool {
        if depth >= IR_DEPTH || matches!(inst.op, Op::Regex) {
            return true;
        }
        inst.a
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|child| has_regex(child, depth + 1))
    }

    pub(crate) fn regex_check(pattern: &str, flags: &str) -> Option<RegexInfo> {
        let chars: Vec<char> = pattern.chars().collect();
        let unicode = flags.contains('u');
        let mut out = String::with_capacity(pattern.len() + 16);
        let mut refused = false;
        let mut unjudged = false;
        let mut braces = false;
        let mut estimate = 0usize;
        // Each open group: whether it is a lookaround.
        let mut groups: Vec<bool> = Vec::new();
        let mut last = Last::Nothing;
        let mut i = 0usize;
        while let Some(ch) = chars.get(i).copied() {
            match ch {
                '\\' => {
                    let escaped = chars.get(i + 1).copied()?;
                    i += 2;
                    last = Last::Atom;
                    estimate += 1;
                    match escaped {
                        'd' => out.push_str("[0-9]"),
                        'D' => out.push_str("[^0-9]"),
                        'w' => out.push_str("[0-9A-Za-z_]"),
                        'W' => out.push_str("[^0-9A-Za-z_]"),
                        's' => out.push_str("[\\t\\n\\x0C\\r\\x20]"),
                        'S' => out.push_str("[^\\t\\n\\x0C\\r\\x20]"),
                        'b' => {
                            out.push_str("(?-u:\\b)");
                            last = Last::Assertion;
                        }
                        'B' => {
                            unjudged = true;
                            last = Last::Assertion;
                        }
                        'n' => out.push_str("\\n"),
                        'r' => out.push_str("\\r"),
                        't' => out.push_str("\\t"),
                        'f' => out.push_str("\\x0C"),
                        'v' => out.push_str("\\x0B"),
                        '0' => {
                            if chars.get(i).is_some_and(char::is_ascii_digit) {
                                if unicode {
                                    return None;
                                }
                                unjudged = true;
                            } else {
                                out.push_str("\\x00");
                            }
                        }
                        '1'..='9' => {
                            if unicode {
                                return None;
                            }
                            // A lone digit is a backreference, which RE2 has none of; more digits may be an octal.
                            if chars.get(i).is_some_and(char::is_ascii_digit) {
                                unjudged = true;
                            } else {
                                refused = true;
                            }
                        }
                        'x' => match hex_pair(&chars, i) {
                            Some((first, second)) => {
                                out.push_str("\\x");
                                out.push(first);
                                out.push(second);
                                i += 2;
                            }
                            None => {
                                if unicode {
                                    return None;
                                }
                                unjudged = true;
                            }
                        },
                        'c' | 'k' => return None,
                        '-' => {
                            if unicode {
                                return None;
                            }
                            push_literal(&mut out, '-');
                        }
                        _ if syntax_escape(escaped) => push_literal(&mut out, escaped),
                        _ if identity_escape(escaped) => {
                            if unicode {
                                return None;
                            }
                            push_literal(&mut out, escaped);
                        }
                        _ => {
                            if unicode {
                                return None;
                            }
                            unjudged = true;
                        }
                    }
                }
                '[' => {
                    i += 1;
                    out.push('[');
                    if chars.get(i) == Some(&'^') {
                        out.push('^');
                        i += 1;
                    }
                    // `[]` matches nothing and `[^]` anything in JavaScript; RE2 reads the bracket as a member.
                    if chars.get(i) == Some(&']') {
                        unjudged = true;
                    }
                    let mut first = true;
                    loop {
                        let member = chars.get(i).copied()?;
                        if member == ']' {
                            i += 1;
                            break;
                        }
                        let (item, next) = class_item(&chars, i, unicode, &mut unjudged)?;
                        i = next;
                        let ranged = chars.get(i) == Some(&'-')
                            && chars.get(i + 1).is_some_and(|after| *after != ']');
                        if ranged {
                            let (end, next) = class_item(&chars, i + 1, unicode, &mut unjudged)?;
                            i = next;
                            match (&item, &end) {
                                (ClassItem::One(low), ClassItem::One(high)) => {
                                    if low > high {
                                        return None;
                                    }
                                    if *low == '-' || *high == '-' {
                                        unjudged = true;
                                    }
                                    push_literal(&mut out, *low);
                                    out.push('-');
                                    push_literal(&mut out, *high);
                                }
                                _ => {
                                    if unicode {
                                        return None;
                                    }
                                    unjudged = true;
                                }
                            }
                        } else {
                            match item {
                                ClassItem::One(one) => {
                                    // A hyphen that is neither first nor last is read differently by each engine.
                                    if one == '-' && !first && chars.get(i) != Some(&']') {
                                        unjudged = true;
                                    }
                                    push_literal(&mut out, one);
                                }
                                ClassItem::Set(ranges) => out.push_str(ranges),
                                ClassItem::Opaque => unjudged = true,
                            }
                        }
                        first = false;
                    }
                    out.push(']');
                    last = Last::Atom;
                    estimate += 1;
                }
                '(' => {
                    i += 1;
                    estimate += 2;
                    last = Last::Nothing;
                    if chars.get(i) != Some(&'?') {
                        out.push('(');
                        groups.push(false);
                        continue;
                    }
                    match (chars.get(i + 1).copied(), chars.get(i + 2).copied()) {
                        (Some(':'), _) => {
                            out.push_str("(?:");
                            groups.push(false);
                            i += 2;
                        }
                        (Some('=' | '!'), _) => {
                            refused = true;
                            out.push_str("(?:");
                            groups.push(true);
                            i += 2;
                        }
                        (Some('<'), Some('=' | '!')) => {
                            refused = true;
                            out.push_str("(?:");
                            groups.push(true);
                            i += 3;
                        }
                        // A named group, or no group JavaScript knows.
                        _ => return None,
                    }
                }
                ')' => {
                    let lookaround = groups.pop()?;
                    out.push(')');
                    last = if lookaround {
                        Last::Assertion
                    } else {
                        Last::Atom
                    };
                    i += 1;
                }
                '|' => {
                    out.push('|');
                    last = Last::Nothing;
                    estimate += 2;
                    i += 1;
                }
                '*' | '+' | '?' => {
                    last = match last {
                        Last::Atom => Last::Repeated,
                        Last::Repeated if ch == '?' => Last::Lazy,
                        _ => return None,
                    };
                    out.push(ch);
                    estimate += 2;
                    i += 1;
                }
                '{' => {
                    // `{n}`, `{n,}` or `{n,m}` after something to repeat; any other brace is acorn's to read.
                    let mut at = i + 1;
                    let digits = |from: usize| -> usize {
                        chars
                            .get(from..)
                            .unwrap_or_default()
                            .iter()
                            .take_while(|digit| digit.is_ascii_digit())
                            .count()
                    };
                    let low = digits(at);
                    if low == 0 || low > 9 {
                        return None;
                    }
                    let low_text: String = chars.get(at..at + low)?.iter().collect();
                    at += low;
                    let mut high_text: Option<String> = None;
                    if chars.get(at) == Some(&',') {
                        at += 1;
                        let high = digits(at);
                        if high > 9 {
                            return None;
                        }
                        if high > 0 {
                            high_text = Some(chars.get(at..at + high)?.iter().collect());
                            at += high;
                        }
                    }
                    if chars.get(at) != Some(&'}') || last != Last::Atom {
                        return None;
                    }
                    if let Some(high_text) = high_text {
                        let low: u64 = low_text.parse().ok()?;
                        let high: u64 = high_text.parse().ok()?;
                        if high < low {
                            return None;
                        }
                    }
                    braces = true;
                    last = Last::Repeated;
                    i = at + 1;
                }
                '}' | ']' => return None,
                '^' | '$' => {
                    out.push(ch);
                    last = Last::Assertion;
                    estimate += 1;
                    i += 1;
                }
                '.' => {
                    out.push('.');
                    last = Last::Atom;
                    estimate += 1;
                    i += 1;
                }
                _ => {
                    push_literal(&mut out, ch);
                    last = Last::Atom;
                    estimate += 1;
                    i += 1;
                }
            }
        }
        if !groups.is_empty() {
            return None;
        }
        let re2 = if braces {
            Re2::Unjudged
        } else if refused {
            Re2::Refused
        } else if unjudged || estimate > 300 {
            // re2js refuses a program of more than 512 instructions; this far below it, none is.
            Re2::Unjudged
        } else {
            Re2::Ok(out)
        };
        Some(RegexInfo { re2 })
    }

    /// One member of a character class at `at`, and where the next starts.
    fn class_item(
        chars: &[char],
        at: usize,
        unicode: bool,
        unjudged: &mut bool,
    ) -> Option<(ClassItem, usize)> {
        let ch = chars.get(at).copied()?;
        // A pair of surrogates is two members to JavaScript without `u`, and one to RE2.
        if u32::from(ch) > 0xffff {
            return None;
        }
        if ch == '[' {
            *unjudged = true;
            return Some((ClassItem::One('['), at + 1));
        }
        if ch != '\\' {
            return Some((ClassItem::One(ch), at + 1));
        }
        let escaped = chars.get(at + 1).copied()?;
        let item = match escaped {
            'd' => ClassItem::Set("0-9"),
            'w' => ClassItem::Set("0-9A-Za-z_"),
            's' => ClassItem::Set("\\t\\n\\x0C\\r\\x20"),
            'n' => ClassItem::One('\n'),
            'r' => ClassItem::One('\r'),
            't' => ClassItem::One('\t'),
            'f' => ClassItem::One('\u{c}'),
            'v' => ClassItem::One('\u{b}'),
            '0' if !chars.get(at + 2).is_some_and(char::is_ascii_digit) => ClassItem::One('\0'),
            'x' => {
                if let Some((first, second)) = hex_pair(chars, at + 2) {
                    let code = first.to_digit(16)? * 16 + second.to_digit(16)?;
                    return Some((ClassItem::One(char::from_u32(code)?), at + 4));
                }
                if unicode {
                    return None;
                }
                ClassItem::Opaque
            }
            'c' | 'k' => return None,
            '-' => ClassItem::One('-'),
            _ if syntax_escape(escaped) => ClassItem::One(escaped),
            _ if identity_escape(escaped) => {
                if unicode {
                    return None;
                }
                ClassItem::One(escaped)
            }
            _ => {
                if unicode {
                    return None;
                }
                ClassItem::Opaque
            }
        };
        Some((item, at + 2))
    }

    // ---------- the fields of email and ctx (api/src/ritual-schema.ts) ----------

    #[derive(Clone, Copy)]
    enum Shape {
        Text,
        Number,
        Flag,
        Object(&'static [Member]),
        List(&'static Shape),
        Record(&'static Shape),
    }

    #[derive(Clone, Copy)]
    struct Member {
        name: &'static str,
        shape: Shape,
        /// An earlier name: rules saved with it still compile, hints leave it out.
        renamed: bool,
    }

    const fn member(name: &'static str, shape: Shape) -> Member {
        Member {
            name,
            shape,
            renamed: false,
        }
    }

    const MAILBOX: Shape = Shape::Object(&[
        member("name", Shape::Text),
        member("address", Shape::Text),
        member("local", Shape::Text),
        member("domain", Shape::Text),
    ]);
    const ATTACHMENT: Shape = Shape::Object(&[
        member("id", Shape::Text),
        member("filename", Shape::Text),
        member("contentType", Shape::Text),
        member("size", Shape::Number),
        member("inline", Shape::Flag),
        member("contentId", Shape::Text),
        member("sha256", Shape::Text),
        member("isImage", Shape::Flag),
        member("safe", Shape::Flag),
    ]);
    const TEXTS: Shape = Shape::List(&Shape::Text);
    const EMAIL_FIELDS: &[Member] = &[
        member("id", Shape::Text),
        member("messageId", Shape::Text),
        member("subject", Shape::Text),
        member("from", MAILBOX),
        member("to", Shape::List(&MAILBOX)),
        member("cc", Shape::List(&MAILBOX)),
        member("replyTo", Shape::List(&MAILBOX)),
        member(
            "envelope",
            Shape::Object(&[member("from", Shape::Text), member("to", TEXTS)]),
        ),
        member("date", Shape::Text),
        member("receivedAt", Shape::Text),
        member("size", Shape::Number),
        member("headers", Shape::Record(&TEXTS)),
        member("text", Shape::Text),
        member("visibleText", Shape::Text),
        member("hiddenContent", Shape::Flag),
        member("links", TEXTS),
        member("html", Shape::Text),
        member("attachments", Shape::List(&ATTACHMENT)),
        member("images", Shape::List(&ATTACHMENT)),
        member(
            "auth",
            Shape::Object(&[
                member("fromVerified", Shape::Flag),
                member("spf", Shape::Text),
                member("dkim", Shape::Text),
                member("dmarc", Shape::Text),
            ]),
        ),
        member(
            "spam",
            Shape::Object(&[
                member("ses", Shape::Text),
                member("junk", Shape::Flag),
                member("reason", Shape::Text),
            ]),
        ),
        member(
            "flags",
            Shape::Object(&[
                member("automated", Shape::Flag),
                member("autoReply", Shape::Flag),
                member("bulk", Shape::Flag),
                member("listId", Shape::Text),
                member("forwardHops", Shape::Number),
                Member {
                    name: "baneHops",
                    shape: Shape::Number,
                    renamed: true,
                },
            ]),
        ),
        member(
            "thread",
            Shape::Object(&[
                member("id", Shape::Text),
                member("isReply", Shape::Flag),
                member("inReplyTo", Shape::Text),
                member("references", TEXTS),
            ]),
        ),
        member("parsed", Shape::Flag),
        member("truncated", Shape::Flag),
    ];
    const CTX_FIELDS: &[Member] = &[
        member("recipient", Shape::Text),
        member("local", Shape::Text),
        member("host", Shape::Text),
        member("subaddress", Shape::Text),
        member(
            "route",
            Shape::Object(&[member("id", Shape::Text), member("tier", Shape::Text)]),
        ),
        member("defaults", TEXTS),
        member("junk", Shape::Flag),
        member("now", Shape::Text),
    ];

    /// `fieldAt`'s miss: the name that is no field, the fields there are, and where.
    struct Missing {
        missing: String,
        options: Vec<&'static str>,
        at: String,
    }

    fn members_of(shape: Shape) -> Option<&'static [Member]> {
        match shape {
            Shape::Object(members) => Some(members),
            _ => None,
        }
    }

    /// `ritual-schema.ts fieldAt`, for what the compiler reads of it: a path that names no field.
    fn field_at(path: &[String]) -> Option<Missing> {
        let root = match path.first().map(String::as_str) {
            Some("email") => EMAIL_FIELDS,
            Some("ctx") => CTX_FIELDS,
            _ => return None,
        };
        let mut fields: Option<&'static [Member]> = Some(root);
        let mut field: Option<Shape> = None;
        for (position, key) in path.iter().enumerate().skip(1) {
            let at = || path.get(..position).unwrap_or_default().join(".");
            match field {
                Some(Shape::Record(items)) => {
                    field = Some(*items);
                    fields = members_of(*items);
                    continue;
                }
                Some(Shape::List(items)) => {
                    if !key.is_empty() && key.bytes().all(|byte| byte.is_ascii_digit()) {
                        field = Some(*items);
                        fields = members_of(*items);
                        continue;
                    }
                    if key == "length" {
                        return None;
                    }
                    return Some(Missing {
                        missing: key.clone(),
                        options: vec!["length", "[index]"],
                        at: at(),
                    });
                }
                Some(Shape::Text) => {
                    if key == "length" {
                        return None;
                    }
                    return Some(Missing {
                        missing: key.clone(),
                        options: vec!["length"],
                        at: at(),
                    });
                }
                _ => {}
            }
            let found = fields.and_then(|all| all.iter().find(|one| one.name == key.as_str()));
            let Some(found) = found else {
                return Some(Missing {
                    missing: key.clone(),
                    options: fields
                        .unwrap_or_default()
                        .iter()
                        .filter(|one| !one.renamed)
                        .map(|one| one.name)
                        .collect(),
                    at: at(),
                });
            };
            field = Some(found.shape);
            fields = members_of(found.shape);
        }
        None
    }

    // ---------- built-ins (api/src/ritual-schema.ts) ----------

    struct Builtin {
        name: &'static str,
        args: (usize, usize),
        signature: &'static str,
        action: bool,
    }

    const fn builtin(
        name: &'static str,
        args: (usize, usize),
        signature: &'static str,
        action: bool,
    ) -> Builtin {
        Builtin {
            name,
            args,
            signature,
            action,
        }
    }

    static BUILTINS: [Builtin; 13] = [
        builtin("block", (0, 1), "block(reason?: string)", true),
        builtin("drop", (0, 1), "drop(reason?: string)", true),
        builtin("junk", (0, 1), "junk(reason?: string)", true),
        builtin("allow", (0, 0), "allow()", true),
        builtin("label", (1, 1), "label(name: string)", true),
        builtin("inbox.deliver", (1, 1), "inbox.deliver(key: string)", true),
        builtin(
            "decisions",
            (2, 2),
            "decisions(email, { name: \"question\" })",
            false,
        ),
        builtin(
            "lists.has",
            (2, 2),
            "lists.has(list: string, value: string)",
            false,
        ),
        builtin(
            "addr.matches",
            (2, 2),
            "addr.matches(address: string, pattern: string)",
            false,
        ),
        builtin(
            "text.snippet",
            (2, 2),
            "text.snippet(text: string, maxChars: number)",
            false,
        ),
        builtin(
            "email.headers.get",
            (1, 1),
            "email.headers.get(name: string)",
            false,
        ),
        builtin(
            "email.headers.getAll",
            (1, 1),
            "email.headers.getAll(name: string)",
            false,
        ),
        builtin(
            "email.headers.has",
            (1, 1),
            "email.headers.has(name: string)",
            false,
        ),
    ];

    /// `ritual-schema.ts stringMethods`.
    static STRING_METHODS: [(&str, (usize, usize), &str); 6] = [
        ("includes", (1, 1), "text.includes(part)"),
        ("startsWith", (1, 1), "text.startsWith(prefix)"),
        ("endsWith", (1, 1), "text.endsWith(suffix)"),
        ("toLowerCase", (0, 0), "text.toLowerCase()"),
        ("toUpperCase", (0, 0), "text.toUpperCase()"),
        ("trim", (0, 0), "text.trim()"),
    ];

    /// engine.ts `callable`.
    static CALLABLE: [&str; 14] = [
        "block",
        "drop",
        "junk",
        "allow",
        "label",
        "inbox.deliver",
        "endpoints.<name>",
        "decisions",
        "lists.has",
        "addr.matches",
        "text.snippet",
        "email.headers.get",
        "email.headers.has",
        "email.headers.getAll",
    ];

    const LOOPS: &str =
        "Loops are not available; a rule runs once per recipient within a fixed step budget.";
    const SPREAD: &str = "Spread is not available. List the fields you want.";
    const REGEX_ALONE: &str = "A regex literal can only be used with .test(text).";
    const REGEX_ALONE_HINT: &str = "Example: /refund/i.test(email.subject). For addresses, use addr.matches(address, \"*@example.com\").";
    const QUOTE_IT: &str = "Write the text in quotes; it cannot come from the email.";

    /// engine.ts `UNSUPPORTED`, and what it says of every other node type.
    fn unsupported(kind: &str) -> String {
        let known = match kind {
            "ForStatement" | "ForOfStatement" | "ForInStatement" | "WhileStatement"
            | "DoWhileStatement" => LOOPS,
            "FunctionDeclaration" | "FunctionExpression" | "ArrowFunctionExpression" => {
                "Only the default export may be a function."
            }
            "AssignmentExpression" | "UpdateExpression" => {
                "Bindings cannot change. Declare a new const instead."
            }
            "TryStatement" => {
                "try/catch is not available. A failed rule takes no actions and records a ritual-error label."
            }
            "ThrowStatement" => "throw is not available. Call block(), drop() or junk() instead.",
            "NewExpression" => "Constructors are not available.",
            "AwaitExpression" => {
                "Rules are synchronous; endpoint calls are queued and delivered after the rule returns."
            }
            "SwitchStatement" => "Use if / else if instead of switch.",
            "SpreadElement" => SPREAD,
            "SequenceExpression" => "Write one expression per statement.",
            _ => "",
        };
        if !known.is_empty() {
            return known.to_owned();
        }
        // `type.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase()`.
        let mut spaced = String::with_capacity(kind.len() + 8);
        let mut lower = false;
        for ch in kind.chars() {
            if lower && ch.is_ascii_uppercase() {
                spaced.push(' ');
            }
            lower = ch.is_ascii_lowercase();
            spaced.push(ch.to_ascii_lowercase());
        }
        format!("{spaced} is not available in rules.")
    }

    fn reserved(name: &str) -> bool {
        matches!(name, "__proto__" | "constructor" | "prototype")
    }

    /// `/^<first><rest>{0,more}$/` over ASCII.
    fn keyed(text: &str, first: fn(u8) -> bool, rest: fn(u8) -> bool, more: usize) -> bool {
        let mut bytes = text.bytes();
        bytes.next().is_some_and(first) && text.len() <= more + 1 && bytes.all(rest)
    }

    fn lower_or_digit(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }

    /// `/^[a-z0-9][a-z0-9-]{0,62}$/`.
    fn endpoint_name(text: &str) -> bool {
        keyed(
            text,
            lower_or_digit,
            |byte| lower_or_digit(byte) || byte == b'-',
            62,
        )
    }

    /// `/^[a-z0-9][a-z0-9_-]{0,63}$/`.
    fn inbox_key(text: &str) -> bool {
        keyed(
            text,
            lower_or_digit,
            |byte| lower_or_digit(byte) || matches!(byte, b'_' | b'-'),
            63,
        )
    }

    /// `/^[a-z][a-zA-Z0-9_]{0,39}$/`.
    fn decision_name(text: &str) -> bool {
        keyed(
            text,
            |byte| byte.is_ascii_lowercase(),
            |byte| byte.is_ascii_alphanumeric() || byte == b'_',
            39,
        )
    }

    /// `/^[a-z0-9][a-z0-9:_-]{0,63}$/i`.
    pub(crate) fn label_name(text: &str) -> bool {
        keyed(
            text,
            |byte| byte.is_ascii_alphanumeric(),
            |byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-'),
            63,
        )
    }

    /// `String(number)`.
    pub(crate) fn number_text(value: f64) -> String {
        if value.is_nan() {
            return String::from("NaN");
        }
        if value.is_infinite() {
            return String::from(if value > 0.0 { "Infinity" } else { "-Infinity" });
        }
        js_number(value).unwrap_or_else(|| String::from("0"))
    }

    // ---------- instructions (engine.ts `I` and `RitualIR`) ----------

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Op {
        Literal,
        Load,
        Get,
        Bind,
        Return,
        Block,
        If,
        Not,
        Array,
        Record,
        Field,
        Template,
        Binary,
        Scores,
        Key,
        Regex,
        Builtin,
        Action,
        /// One the VM has no case for.
        Other,
    }

    impl Op {
        fn name(self) -> &'static str {
            match self {
                Self::Literal => "literal",
                Self::Load => "load",
                Self::Get => "get",
                Self::Bind => "bind",
                Self::Return => "return",
                Self::Block => "block",
                Self::If => "if",
                Self::Not => "not",
                Self::Array => "array",
                Self::Record => "record",
                Self::Field => "field",
                Self::Template => "template",
                Self::Binary => "binary",
                Self::Scores => "scores",
                Self::Key => "key",
                Self::Regex => "regex",
                Self::Builtin => "builtin",
                Self::Action => "action",
                Self::Other => "",
            }
        }

        pub(crate) fn of(name: &str) -> Self {
            match name {
                "literal" => Self::Literal,
                "load" => Self::Load,
                "get" => Self::Get,
                "bind" => Self::Bind,
                "return" => Self::Return,
                "block" => Self::Block,
                "if" => Self::If,
                "not" => Self::Not,
                "array" => Self::Array,
                "record" => Self::Record,
                "field" => Self::Field,
                "template" => Self::Template,
                "binary" => Self::Binary,
                "scores" => Self::Scores,
                "key" => Self::Key,
                "regex" => Self::Regex,
                "builtin" => Self::Builtin,
                "action" => Self::Action,
                _ => Self::Other,
            }
        }
    }

    /// An instruction's `v`.
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) enum Lit {
        Null,
        Bool(bool),
        Num(f64),
        Str(String),
    }

    /// engine.ts `I`.
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct Inst {
        pub(crate) op: Op,
        pub(crate) l: u32,
        pub(crate) k: Option<String>,
        pub(crate) a: Option<Vec<Inst>>,
        pub(crate) v: Option<Lit>,
        pub(crate) p: Option<[u32; 4]>,
    }

    impl Inst {
        pub(crate) fn new(op: Op, line: u32) -> Self {
            Self {
                op,
                l: line,
                k: None,
                a: None,
                v: None,
                p: None,
            }
        }

        fn keyed(mut self, key: impl Into<String>) -> Self {
            self.k = Some(key.into());
            self
        }

        fn with(mut self, arguments: Vec<Inst>) -> Self {
            self.a = Some(arguments);
            self
        }

        fn valued(mut self, value: Lit) -> Self {
            self.v = Some(value);
            self
        }

        /// `JSON.stringify` of it, returning `Stop::Unknown` if nesting reaches `IR_DEPTH`.
        pub(super) fn write_at(&self, out: &mut String, depth: usize) -> P<()> {
            if depth >= IR_DEPTH {
                return unknown();
            }
            out.push_str("{\"op\":\"");
            out.push_str(self.op.name());
            out.push_str("\",\"l\":");
            out.push_str(&self.l.to_string());
            if let Some(key) = &self.k {
                out.push_str(",\"k\":");
                out.push_str(&quoted(key));
            }
            if let Some(arguments) = &self.a {
                out.push_str(",\"a\":[");
                for (position, argument) in arguments.iter().enumerate() {
                    if position > 0 {
                        out.push(',');
                    }
                    argument.write_at(out, depth + 1)?;
                }
                out.push(']');
            }
            if let Some(value) = &self.v {
                out.push_str(",\"v\":");
                match value {
                    Lit::Null => out.push_str("null"),
                    Lit::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
                    Lit::Num(number) => {
                        out.push_str(&js_number(*number).unwrap_or_else(|| String::from("null")));
                    }
                    Lit::Str(text) => out.push_str(&quoted(text)),
                }
            }
            if let Some([line, column, end_line, end_column]) = self.p {
                out.push_str(&format!(",\"p\":[{line},{column},{end_line},{end_column}]"));
            }
            out.push('}');
            Ok(())
        }
    }

    /// engine.ts `Omen['onError']`.
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) enum OnError {
        Defer,
        Flag(bool),
        Score(f64),
    }

    /// engine.ts `Omen`.
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct OmenDef {
        pub(crate) prompt: String,
        /// `type`: a boolean decision, or a score.
        pub(crate) boolean: bool,
        pub(crate) threshold: f64,
        pub(crate) on_error: OnError,
    }

    impl OmenDef {
        fn json(&self) -> String {
            let on_error = match &self.on_error {
                OnError::Defer => String::from("\"defer\""),
                OnError::Flag(flag) => flag.to_string(),
                OnError::Score(score) => js_number(*score).unwrap_or_else(|| String::from("null")),
            };
            format!(
                "{{\"prompt\":{},\"type\":\"{}\",\"threshold\":{},\"onError\":{on_error}}}",
                quoted(&self.prompt),
                if self.boolean { "boolean" } else { "score" },
                js_number(self.threshold).unwrap_or_else(|| String::from("null")),
            )
        }
    }

    /// engine.ts `CallSite`.
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct CallSite {
        pub(crate) reference: String,
        pub(crate) line: u32,
        pub(crate) column: u32,
        pub(crate) args: usize,
        pub(crate) fields: Option<Vec<String>>,
    }

    /// engine.ts `ListSite`.
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct ListSite {
        pub(crate) name: String,
        pub(crate) line: u32,
        pub(crate) column: u32,
    }

    /// engine.ts `RitualIR`, and `JSON.stringify` of it.
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct Program {
        pub(crate) root: Inst,
        pub(crate) refs: Vec<String>,
        pub(crate) omens: Vec<(String, OmenDef)>,
        pub(crate) sites: Vec<CallSite>,
        pub(crate) lists: Vec<ListSite>,
        pub(crate) json: String,
    }

    fn strings_json(items: &[String]) -> String {
        let quoted_items: Vec<String> = items.iter().map(|item| quoted(item)).collect();
        format!("[{}]", quoted_items.join(","))
    }

    fn program_json(
        root: &Inst,
        refs: &[String],
        omens: &[(String, OmenDef)],
        sites: &[CallSite],
        lists: &[ListSite],
    ) -> P<String> {
        let mut out = String::from("{\"v\":1,\"root\":");
        root.write_at(&mut out, 0)?;
        out.push_str(",\"refs\":");
        out.push_str(&strings_json(refs));
        out.push_str(",\"omens\":{");
        for (position, (name, omen)) in omens.iter().enumerate() {
            if position > 0 {
                out.push(',');
            }
            out.push_str(&quoted(name));
            out.push(':');
            out.push_str(&omen.json());
        }
        out.push_str("},\"sites\":[");
        for (position, site) in sites.iter().enumerate() {
            if position > 0 {
                out.push(',');
            }
            let fields = match &site.fields {
                Some(fields) => strings_json(fields),
                None => String::from("null"),
            };
            out.push_str(&format!(
                "{{\"ref\":{},\"line\":{},\"column\":{},\"args\":{},\"fields\":{fields}}}",
                quoted(&site.reference),
                site.line,
                site.column,
                site.args
            ));
        }
        out.push_str("],\"lists\":[");
        for (position, list) in lists.iter().enumerate() {
            if position > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"name\":{},\"line\":{},\"column\":{}}}",
                quoted(&list.name),
                list.line,
                list.column
            ));
        }
        out.push_str("]}");
        Ok(out)
    }

    // ---------- compiler (engine.ts compileRitual) ----------

    fn fail<T>(node: &Node, message: impl Into<String>, hint: Option<&str>) -> P<T> {
        diag_at(node.start, node.end, message, hint.map(str::to_owned))
    }

    /// engine.ts `span`: a source span in the 1-based form diagnostics use.
    fn span(node: &Node) -> [u32; 4] {
        [
            node.start.line,
            node.start.col + 1,
            node.end.line,
            node.end.col + 1,
        ]
    }

    /// engine.ts `staticPath`: `email.from.address` as its names; nothing for anything dynamic.
    fn static_path(node: &Node) -> P<Option<Vec<String>>> {
        let mut path: Vec<String> = Vec::new();
        let mut current = node;
        loop {
            if path.len() > NESTING_MAX {
                return fail(current, "Nesting exceeds 64 levels.", None);
            }
            match &current.kind {
                Kind::Ident(name) => {
                    path.push(name.clone());
                    path.reverse();
                    return Ok(Some(path));
                }
                Kind::Chain(inner) => current = inner,
                Kind::Member {
                    object,
                    property,
                    computed,
                } => {
                    match (&property.kind, *computed) {
                        (Kind::Ident(name), false) => path.push(name.clone()),
                        (Kind::Str(text), true) => path.push(text.clone()),
                        (Kind::Num(value), true) => path.push(number_text(*value)),
                        _ => return Ok(None),
                    }
                    current = object;
                }
                _ => return Ok(None),
            }
        }
    }

    /// engine.ts `dotted`.
    fn dotted(node: &Node) -> P<String> {
        Ok(static_path(node)?
            .map(|path| path.join("."))
            .unwrap_or_default())
    }

    /// engine.ts `str`.
    fn text_of<'n>(node: &'n Node, what: &str) -> P<&'n str> {
        match &node.kind {
            Kind::Str(text) => Ok(text.as_str()),
            _ => fail(node, format!("Expected {what}."), Some(QUOTE_IT)),
        }
    }

    /// engine.ts `props`: a literal record's keys and values.
    fn props(node: &Node) -> P<Vec<(&str, &Node)>> {
        let Kind::Object(properties) = &node.kind else {
            return fail(
                node,
                "Expected a literal record such as { name: \"question\" }.",
                None,
            );
        };
        let mut all: Vec<(&str, &Node)> = Vec::with_capacity(properties.len());
        for property in properties {
            let plain = property.plain.then_some(property.value.as_ref()).flatten();
            let Some(value) = plain else {
                return diag_at(
                    property.start,
                    property.end,
                    "Use plain literal keys.",
                    Some(String::from(
                        "Spread, computed keys and methods are not available.",
                    )),
                );
            };
            let key = match &property.key {
                PropKey::Ident(name) | PropKey::Str(name) => name.as_str(),
                PropKey::Other | PropKey::Computed => {
                    return diag_at(
                        property.key_start,
                        property.key_end,
                        "Expected a string literal.",
                        Some(String::from(QUOTE_IT)),
                    );
                }
            };
            if reserved(key) {
                return diag_at(
                    property.start,
                    property.end,
                    format!("{key} is a reserved property name."),
                    None,
                );
            }
            all.push((key, value));
        }
        Ok(all)
    }

    /// engine.ts `arity`.
    fn arity(
        node: &Node,
        name: &str,
        got: usize,
        (min, max): (usize, usize),
        signature: &str,
    ) -> P<()> {
        if (min..=max).contains(&got) {
            return Ok(());
        }
        let takes = if min == max {
            min.to_string()
        } else {
            format!("{min}–{max}")
        };
        let plural = if max == 1 { "" } else { "s" };
        fail(
            node,
            format!("{name}() takes {takes} argument{plural}; got {got}."),
            Some(&format!("Signature: {signature}")),
        )
    }

    /// decisions(…) is the documented name; omens(…), its name before the rename, compiles to the same plan.
    fn asks(name: &str) -> bool {
        name == "decisions" || name == "omens"
    }

    fn word_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    /// The first match of
    /// `/hooks\.slack\.com\/services\/|discord\.com\/api\/webhooks\/|\b(?:ghp_|xox[bap]-|sk_live_)/i`: where it
    /// starts, in bytes, and how long it is.
    fn secret(source: &str) -> Option<(usize, usize)> {
        let bytes = source.as_bytes();
        let starts = |at: usize, text: &str| -> bool {
            bytes
                .get(at..at + text.len())
                .is_some_and(|found| found.eq_ignore_ascii_case(text.as_bytes()))
        };
        for at in 0..bytes.len() {
            for text in ["hooks.slack.com/services/", "discord.com/api/webhooks/"] {
                if starts(at, text) {
                    return Some((at, text.len()));
                }
            }
            let bounded = at == 0 || !bytes.get(at - 1).copied().is_some_and(word_byte);
            if !bounded {
                continue;
            }
            for text in ["ghp_", "sk_live_"] {
                if starts(at, text) {
                    return Some((at, text.len()));
                }
            }
            if starts(at, "xox")
                && bytes
                    .get(at + 3)
                    .is_some_and(|kind| matches!(kind.to_ascii_lowercase(), b'b' | b'a' | b'p'))
                && bytes.get(at + 4) == Some(&b'-')
            {
                return Some((at, 5));
            }
        }
        None
    }

    /// What a decision option's literal holds.
    #[derive(Clone, Copy)]
    enum Given<'n> {
        Text(&'n str),
        Number(f64),
        Flag(bool),
        Null,
        /// A regex or a BigInt.
        Other,
    }

    fn given(node: &Node) -> Option<Given<'_>> {
        match &node.kind {
            Kind::Str(text) => Some(Given::Text(text.as_str())),
            Kind::Num(value) => Some(Given::Number(*value)),
            Kind::Bool(flag) => Some(Given::Flag(*flag)),
            Kind::Null => Some(Given::Null),
            Kind::Regex { .. } | Kind::BigInt => Some(Given::Other),
            _ => None,
        }
    }

    struct Compiler<'m> {
        work: i64,
        refs: Vec<String>,
        sites: Vec<CallSite>,
        lists: Vec<ListSite>,
        omens: Vec<(String, OmenDef)>,
        /// Top-level constants: literal question sets.
        globals: Vec<(&'m str, &'m Node)>,
        /// The decisions each binding of a `decisions(…)` call holds.
        asked: Vec<(String, Vec<String>)>,
    }

    impl<'m> Compiler<'m> {
        fn global(&self, name: &str) -> Option<&'m Node> {
            self.globals
                .iter()
                .rev()
                .find(|(known, _)| *known == name)
                .map(|(_, node)| *node)
        }

        fn refer(&mut self, reference: &str) {
            if !self.refs.iter().any(|known| known == reference) {
                self.refs.push(reference.to_owned());
            }
        }

        /// engine.ts `compile`. It recurses once per level of the syntax tree, and refuses the 65th.
        fn compile(&mut self, node: &'m Node, env: &mut Vec<String>, depth: usize) -> P<Inst> {
            let scoped = matches!(node.kind, Kind::Block(_) | Kind::If { .. });
            let cost = if scoped {
                i64::try_from(env.len()).unwrap_or(i64::MAX)
            } else {
                0
            };
            self.work = self.work.saturating_sub(1).saturating_sub(cost);
            if self.work < 0 {
                return fail(node, "Compile work budget exceeded.", None);
            }
            if depth > NESTING_MAX {
                return fail(node, "Nesting exceeds 64 levels.", None);
            }
            let line = node.start.line;
            let below = depth + 1;
            match &node.kind {
                Kind::Block(body) => self.compile_block(body, env, line, below),
                Kind::Empty => Ok(Inst::new(Op::Block, line).with(Vec::new())),
                Kind::Return(argument) => {
                    let mut arguments: Vec<Inst> = Vec::new();
                    if let Some(argument) = argument {
                        arguments.push(self.compile(argument, env, below)?);
                    }
                    Ok(Inst::new(Op::Return, line).with(arguments))
                }
                Kind::ExprStmt(expression) | Kind::Chain(expression) => {
                    self.compile(expression, env, below)
                }
                Kind::VarDecl { kind, decls } => {
                    self.compile_var_decl(node, kind, decls, env, line, below)
                }
                Kind::If {
                    test,
                    then,
                    otherwise,
                } => self.compile_if(test, then, otherwise.as_deref(), env, line, below),
                Kind::Conditional {
                    test,
                    then,
                    otherwise,
                } => self.compile_conditional(test, then, otherwise, env, line, below),
                Kind::Ident(name) => Self::compile_ident(node, name.as_str(), env, line),
                Kind::Str(text) => Ok(Inst::new(Op::Literal, line).valued(Lit::Str(text.clone()))),
                Kind::Num(value) => {
                    if !value.is_finite() {
                        return fail(node, REGEX_ALONE, Some(REGEX_ALONE_HINT));
                    }
                    Ok(Inst::new(Op::Literal, line).valued(Lit::Num(*value)))
                }
                Kind::Bool(flag) => Ok(Inst::new(Op::Literal, line).valued(Lit::Bool(*flag))),
                Kind::Null => Ok(Inst::new(Op::Literal, line).valued(Lit::Null)),
                Kind::Regex { .. } => fail(node, REGEX_ALONE, Some(REGEX_ALONE_HINT)),
                Kind::BigInt => fail(node, "BigInt literals are not available.", None),
                Kind::Member {
                    object,
                    property,
                    computed,
                } => self.compile_member(node, object, property, *computed, env, line, below),
                Kind::Array(elements) => self.compile_array(node, elements, env, line, below),
                Kind::Object(_) => self.compile_object(node, env, line, below),
                Kind::Template { quasis, parts } => {
                    self.compile_template(quasis, parts, env, line, below)
                }
                Kind::Unary { operator, argument } => {
                    self.compile_unary(node, operator, argument, env, line, below)
                }
                Kind::Binary {
                    operator,
                    left,
                    right,
                } => self.compile_binary(node, operator, left, right, env, line, below),
                Kind::Call { callee, arguments } => self.call(node, callee, arguments, env, depth),
                Kind::Other(kind) => fail(node, unsupported(kind), None),
                Kind::Spread => fail(node, unsupported("SpreadElement"), None),
                Kind::ExportDefault(_) => fail(node, unsupported("ExportDefaultDeclaration"), None),
                Kind::FunctionDecl(_) => fail(node, unsupported("FunctionDeclaration"), None),
            }
        }

        fn compile_block(
            &mut self,
            body: &'m [Node],
            env: &[String],
            line: u32,
            below: usize,
        ) -> P<Inst> {
            let mut names = env.to_vec();
            let mut statements: Vec<Inst> = Vec::with_capacity(body.len());
            for statement in body {
                statements.push(self.compile(statement, &mut names, below)?);
            }
            Ok(Inst::new(Op::Block, line).with(statements))
        }

        fn compile_if(
            &mut self,
            test: &'m Node,
            then: &'m Node,
            otherwise: Option<&'m Node>,
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            let mut arguments = vec![self.compile(test, env, below)?];
            let mut inner = env.clone();
            arguments.push(self.compile(then, &mut inner, below)?);
            if let Some(otherwise) = otherwise {
                arguments.push(self.compile(otherwise, env, below)?);
            }
            let mut compiled = Inst::new(Op::If, line).with(arguments);
            compiled.p = Some(span(test));
            Ok(compiled)
        }

        fn compile_conditional(
            &mut self,
            test: &'m Node,
            then: &'m Node,
            otherwise: &'m Node,
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            let arguments = vec![
                self.compile(test, env, below)?,
                self.compile(then, env, below)?,
                self.compile(otherwise, env, below)?,
            ];
            let mut compiled = Inst::new(Op::If, line).with(arguments);
            compiled.p = Some(span(test));
            Ok(compiled)
        }

        fn compile_array(
            &mut self,
            node: &Node,
            elements: &'m [Option<Node>],
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            let mut items: Vec<Inst> = Vec::with_capacity(elements.len());
            for element in elements {
                let Some(element) = element else {
                    return fail(node, "Arrays cannot have holes.", None);
                };
                items.push(self.compile(element, env, below)?);
            }
            Ok(Inst::new(Op::Array, line).with(items))
        }

        fn compile_object(
            &mut self,
            node: &'m Node,
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            let mut fields: Vec<Inst> = Vec::new();
            for (key, value) in props(node)? {
                let value = self.compile(value, env, below)?;
                fields.push(Inst::new(Op::Field, line).keyed(key).with(vec![value]));
            }
            Ok(Inst::new(Op::Record, line).with(fields))
        }

        fn compile_template(
            &mut self,
            quasis: &[String],
            parts: &'m [Node],
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            let mut pieces: Vec<Inst> = Vec::with_capacity(quasis.len() + parts.len());
            for (position, quasi) in quasis.iter().enumerate() {
                pieces.push(Inst::new(Op::Literal, line).valued(Lit::Str(quasi.clone())));
                if let Some(part) = parts.get(position) {
                    pieces.push(self.compile(part, env, below)?);
                }
            }
            Ok(Inst::new(Op::Template, line).with(pieces))
        }

        fn compile_unary(
            &mut self,
            node: &Node,
            operator: &str,
            argument: &'m Node,
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            if operator == "!" {
                let inner = self.compile(argument, env, below)?;
                return Ok(Inst::new(Op::Not, line).with(vec![inner]));
            }
            if operator == "-"
                && let Kind::Num(value) = &argument.kind
            {
                // `JSON.stringify` writes a number past a double's range as null.
                let negated = if value.is_finite() {
                    Lit::Num(-*value)
                } else {
                    Lit::Null
                };
                return Ok(Inst::new(Op::Literal, line).valued(negated));
            }
            fail(
                node,
                format!("The {operator} operator is not available."),
                Some("Use !, comparisons, && and ||."),
            )
        }

        #[allow(clippy::too_many_arguments)]
        fn compile_binary(
            &mut self,
            node: &Node,
            operator: &str,
            left: &'m Node,
            right: &'m Node,
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            if matches!(
                operator,
                "&&" | "||" | "??" | "===" | "!==" | ">" | "<" | ">=" | "<=" | "+"
            ) {
                let arguments = vec![
                    self.compile(left, env, below)?,
                    self.compile(right, env, below)?,
                ];
                return Ok(Inst::new(Op::Binary, line).keyed(operator).with(arguments));
            }
            if matches!(operator, "==" | "!=") {
                return fail(
                    node,
                    format!("Use {operator}= instead of {operator}."),
                    Some("Loose equality is not available."),
                );
            }
            fail(
                node,
                format!("The {operator} operator is not available."),
                Some("Available: === !== < <= > >= + && || ??"),
            )
        }

        fn compile_var_decl(
            &mut self,
            node: &'m Node,
            kind: &str,
            decls: &'m [Declarator],
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            if kind != "const" {
                return fail(
                    node,
                    format!("Use const, not {kind}."),
                    Some("Bindings cannot change after they are declared."),
                );
            }
            let [decl] = decls else {
                return fail(node, "Declare one const per statement.", None);
            };
            let name = decl.name.as_str();
            let Some(init) = &decl.init else {
                return diag_at(
                    decl.start,
                    decl.end,
                    format!("const {name} needs a value."),
                    None,
                );
            };
            if env.iter().any(|known| known == name) || self.global(name).is_some() {
                return diag_at(
                    decl.id_start,
                    decl.id_end,
                    format!("{name} is already defined."),
                    Some(String::from("Choose a new name.")),
                );
            }
            if reserved(name) {
                return diag_at(
                    decl.id_start,
                    decl.id_end,
                    format!("{name} is a reserved name."),
                    None,
                );
            }
            let value = self.compile(init, env, below)?;
            if let Kind::Call { callee, .. } = &init.kind
                && asks(&dotted(callee)?)
            {
                let names: Vec<String> = value
                    .a
                    .iter()
                    .flatten()
                    .filter_map(|key| key.k.clone())
                    .collect();
                self.asked.retain(|(known, _)| known != name);
                self.asked.push((name.to_owned(), names));
            }
            env.push(name.to_owned());
            Ok(Inst::new(Op::Bind, line).keyed(name).with(vec![value]))
        }

        fn compile_ident(node: &Node, name: &str, env: &[String], line: u32) -> P<Inst> {
            if env.iter().any(|known| known == name) {
                return Ok(Inst::new(Op::Load, line).keyed(name));
            }
            if name == "undefined" {
                return Ok(Inst::new(Op::Literal, line).valued(Lit::Null));
            }
            if matches!(name, "endpoints" | "inbox" | "lists" | "addr" | "text") {
                let example = if name == "endpoints" {
                    "endpoints.<name>(…)"
                } else {
                    let prefix = format!("{name}.");
                    BUILTINS
                        .iter()
                        .find(|known| known.name.starts_with(&prefix))
                        .map_or("", |known| known.signature)
                };
                return fail(
                    node,
                    format!("{name} is only available as a call, such as {example}."),
                    None,
                );
            }
            let known: Vec<&str> = env
                .iter()
                .map(String::as_str)
                .chain(["email", "ctx"])
                .collect();
            let hint = match closest(name, &known) {
                Some(guess) => format!("Did you mean {guess}?"),
                None => String::from("Available: email, ctx and your const bindings."),
            };
            fail(node, format!("Unknown name {name}."), Some(&hint))
        }

        #[allow(clippy::too_many_arguments)]
        fn compile_member(
            &mut self,
            node: &'m Node,
            object: &'m Node,
            property: &Node,
            computed: bool,
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            let key = if computed {
                match &property.kind {
                    Kind::Str(text) => text.clone(),
                    Kind::Num(value) => number_text(*value),
                    _ => {
                        return fail(
                            property,
                            "Use a literal property name or index.",
                            Some("Computed lookups like value[key] are not available."),
                        );
                    }
                }
            } else {
                match &property.kind {
                    Kind::Ident(name) => name.clone(),
                    _ => String::new(),
                }
            };
            if key.is_empty() || reserved(&key) {
                return fail(property, "Use a literal property name.", None);
            }
            if let Some(path) = static_path(node)? {
                if let Some(found) = field_at(&path) {
                    let hint = match closest(&found.missing, &found.options) {
                        Some(guess) => format!("Did you mean {}.{guess}?", found.at),
                        None => {
                            let shown: Vec<&str> = found.options.iter().copied().take(12).collect();
                            format!("Fields: {}.", shown.join(", "))
                        }
                    };
                    return fail(
                        property,
                        format!("{} has no field {}.", found.at, found.missing),
                        Some(&hint),
                    );
                }
                if let [binding, decision] = path.as_slice()
                    && let Some((_, names)) = self.asked.iter().find(|(known, _)| known == binding)
                    && !names.contains(decision)
                {
                    let options: Vec<&str> = names.iter().map(String::as_str).collect();
                    let hint = match closest(decision, &options) {
                        Some(guess) => format!("Did you mean {binding}.{guess}?"),
                        None => format!("Decisions: {}.", options.join(", ")),
                    };
                    return fail(
                        property,
                        format!("{binding} has no decision named {decision}."),
                        Some(&hint),
                    );
                }
            }
            let target = self.compile(object, env, below)?;
            Ok(Inst::new(Op::Get, line).keyed(key).with(vec![target]))
        }

        /// engine.ts `call`.
        fn call(
            &mut self,
            node: &'m Node,
            callee: &'m Node,
            arguments: &'m [Node],
            env: &mut Vec<String>,
            depth: usize,
        ) -> P<Inst> {
            if depth > NESTING_MAX {
                return fail(node, "Nesting exceeds 64 levels.", None);
            }
            let line = node.start.line;
            let below = depth + 1;
            for argument in arguments {
                if matches!(argument.kind, Kind::Spread) {
                    return fail(argument, SPREAD, None);
                }
            }
            let name = dotted(callee)?;
            let member = match &callee.kind {
                Kind::Member {
                    object,
                    property,
                    computed,
                } => Some((object.as_ref(), property.as_ref(), *computed)),
                _ => None,
            };
            // A method written with a dot: its name.
            let method = match member {
                Some((_, property, false)) => match &property.kind {
                    Kind::Ident(method) => Some(method.as_str()),
                    _ => None,
                },
                _ => None,
            };
            if let Some((object, _, false)) = member
                && method == Some("test")
                && matches!(object.kind, Kind::Regex { .. })
            {
                return self.call_regex_test(node, object, arguments, env, line, below);
            }
            if let Some((object, property, computed)) = member
                && let Kind::Ident(space) = &object.kind
            {
                if space == "endpoints" {
                    return self.call_endpoint(
                        node, property, computed, method, arguments, env, line, below,
                    );
                }
                if matches!(space.as_str(), "slack" | "discord" | "webhook" | "forward")
                    && !env.contains(space)
                {
                    return Self::call_endpoint_typo(callee, space, property, computed, method);
                }
            }
            if name == "inbox.deliver" {
                return self.call_inbox_deliver(node, name, arguments, line);
            }
            if asks(&name) {
                return self.call_decisions(node, &name, arguments, line);
            }
            if name == "lists.has" {
                return self.call_lists_has(node, name, arguments, env, line, below);
            }
            if let Some(known) = BUILTINS.iter().find(|known| known.name == name) {
                return self.call_builtin(node, name, known, arguments, env, line, below);
            }
            if let Some((object, _, _)) = member
                && let Some(method) = method
                && let Some((_, args, signature)) =
                    STRING_METHODS.iter().find(|(known, _, _)| *known == method)
            {
                arity(node, method, arguments.len(), *args, signature)?;
                let mut compiled = vec![self.compile(object, env, below)?];
                for argument in arguments {
                    compiled.push(self.compile(argument, env, below)?);
                }
                return Ok(Inst::new(Op::Builtin, line).keyed(method).with(compiled));
            }
            Self::call_unknown(callee, &name, member, method)
        }

        fn call_regex_test(
            &mut self,
            node: &Node,
            object: &Node,
            arguments: &'m [Node],
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            let Kind::Regex {
                pattern,
                flags,
                info,
            } = &object.kind
            else {
                return unknown();
            };
            let [text] = arguments else {
                return fail(
                    node,
                    ".test() takes one argument: the text to search.",
                    None,
                );
            };
            if js_len(pattern) > 256
                || flags.chars().any(|flag| !"imsu".contains(flag))
                || pattern.contains(['{', '}'])
            {
                return fail(
                    object,
                    "Use a short RE2 pattern with flags i, m, s or u and no counted repeats such as {2,5}.",
                    None,
                );
            }
            match info.as_ref().map(|info| &info.re2) {
                None | Some(Re2::Ok(_)) => {}
                Some(Re2::Refused) => {
                    return fail(
                        object,
                        "This pattern is not supported by RE2.",
                        Some("Lookarounds and backreferences are not available."),
                    );
                }
                Some(Re2::Unjudged) => return unknown(),
            }
            let searched = self.compile(text, env, below)?;
            Ok(Inst::new(Op::Regex, line)
                .keyed(flags.as_str())
                .with(vec![searched])
                .valued(Lit::Str(pattern.clone())))
        }

        #[allow(clippy::too_many_arguments)]
        fn call_endpoint(
            &mut self,
            node: &Node,
            property: &Node,
            computed: bool,
            method: Option<&str>,
            arguments: &'m [Node],
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            let endpoint = if computed {
                text_of(property, "a literal endpoint name")?
            } else {
                method.unwrap_or_default()
            };
            if !endpoint_name(endpoint) || reserved(endpoint) {
                return fail(
                    property,
                    "Endpoint names use lowercase letters, digits and hyphens.",
                    Some(
                        "Hyphenated names are called with quotes: endpoints[\"support-hook\"](…).",
                    ),
                );
            }
            if arguments.len() > 1 {
                return fail(
                    node,
                    format!("endpoints.{endpoint}() takes at most one payload argument."),
                    None,
                );
            }
            let reference = format!("endpoint:{endpoint}");
            self.refer(&reference);
            let fields = match arguments.first() {
                Some(payload) if matches!(payload.kind, Kind::Object(_)) => Some(
                    props(payload)?
                        .into_iter()
                        .map(|(key, _)| key.to_owned())
                        .collect::<Vec<String>>(),
                ),
                _ => None,
            };
            self.sites.push(CallSite {
                reference: reference.clone(),
                line,
                column: node.start.col + 1,
                args: arguments.len(),
                fields,
            });
            let mut compiled = vec![Inst::new(Op::Literal, line).valued(Lit::Str(reference))];
            for argument in arguments {
                compiled.push(self.compile(argument, env, below)?);
            }
            Ok(Inst::new(Op::Action, line).keyed("endpoint").with(compiled))
        }

        fn call_endpoint_typo(
            callee: &Node,
            space: &str,
            property: &Node,
            computed: bool,
            method: Option<&str>,
        ) -> P<Inst> {
            let endpoint = if computed {
                match &property.kind {
                    Kind::Str(text) => text.clone(),
                    Kind::Num(value) => number_text(*value),
                    Kind::Bool(flag) => flag.to_string(),
                    Kind::Null => String::from("null"),
                    // `String()` of a RegExp or a BigInt.
                    Kind::Regex { .. } | Kind::BigInt => return unknown(),
                    _ => String::from("<name>"),
                }
            } else {
                method.unwrap_or("<name>").to_owned()
            };
            let payload = match space {
                "slack" => "{ text }",
                "discord" => "{ content }",
                "webhook" => "payload",
                _ => "",
            };
            fail(
                callee,
                "Endpoints are called by name, whatever their type.",
                Some(&format!("Write endpoints.{endpoint}({payload}).")),
            )
        }

        fn call_inbox_deliver(
            &mut self,
            node: &Node,
            name: String,
            arguments: &[Node],
            line: u32,
        ) -> P<Inst> {
            arity(
                node,
                &name,
                arguments.len(),
                (1, 1),
                "inbox.deliver(key: string)",
            )?;
            let Some(first) = arguments.first() else {
                return unknown();
            };
            let key = text_of(first, "a literal inbox key")?;
            if !inbox_key(key) {
                return fail(
                    first,
                    "Use the inbox key, not an address or URL.",
                    Some("Find keys with listInboundAddresses or in the typings."),
                );
            }
            let reference = format!("inbox:{key}");
            self.refer(&reference);
            self.sites.push(CallSite {
                reference: reference.clone(),
                line: first.start.line,
                column: first.start.col + 1,
                args: 1,
                fields: None,
            });
            let target = Inst::new(Op::Literal, line).valued(Lit::Str(reference));
            Ok(Inst::new(Op::Action, line).keyed(name).with(vec![target]))
        }

        fn call_decisions(
            &mut self,
            node: &Node,
            name: &str,
            arguments: &'m [Node],
            line: u32,
        ) -> P<Inst> {
            arity(
                node,
                name,
                arguments.len(),
                (2, 2),
                "decisions(email, { name: \"question\" })",
            )?;
            let [subject, questions] = arguments else {
                return unknown();
            };
            if dotted(subject)? != "email" {
                return fail(
                    subject,
                    format!("The first argument to {name}() is email."),
                    None,
                );
            }
            let record = match &questions.kind {
                Kind::Ident(set) => match self.global(set) {
                    Some(record) => record,
                    None => {
                        return fail(
                            questions,
                            format!("Unknown question set {set}."),
                            Some("Declare it at the top level as a literal const."),
                        );
                    }
                },
                _ => questions,
            };
            let defs = props(record)?;
            if defs.is_empty() {
                return fail(questions, "Ask at least one question.", None);
            }
            for &(key, value) in &defs {
                self.decision(key, value)?;
            }
            let keys: Vec<Inst> = defs
                .iter()
                .map(|(key, _)| Inst::new(Op::Key, line).keyed(*key))
                .collect();
            Ok(Inst::new(Op::Scores, line).with(keys))
        }

        fn call_lists_has(
            &mut self,
            node: &Node,
            name: String,
            arguments: &'m [Node],
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            arity(
                node,
                &name,
                arguments.len(),
                (2, 2),
                "lists.has(list: string, value: string)",
            )?;
            let [list, value] = arguments else {
                return unknown();
            };
            let written = text_of(list, "a literal list name")?;
            let list_name = written.strip_prefix("list:").unwrap_or(written);
            self.lists.push(ListSite {
                name: list_name.to_owned(),
                line: list.start.line,
                column: list.start.col + 1,
            });
            let compiled = vec![
                Inst::new(Op::Literal, line).valued(Lit::Str(list_name.to_owned())),
                self.compile(value, env, below)?,
            ];
            Ok(Inst::new(Op::Builtin, line).keyed(name).with(compiled))
        }

        #[allow(clippy::too_many_arguments)]
        fn call_builtin(
            &mut self,
            node: &Node,
            name: String,
            known: &Builtin,
            arguments: &'m [Node],
            env: &mut Vec<String>,
            line: u32,
            below: usize,
        ) -> P<Inst> {
            arity(node, &name, arguments.len(), known.args, known.signature)?;
            if name == "label"
                && let Some(first) = arguments.first()
            {
                let written = match &first.kind {
                    Kind::Str(text) => Some(text.clone()),
                    Kind::Num(value) => Some(number_text(*value)),
                    Kind::Bool(flag) => Some(flag.to_string()),
                    Kind::Null => Some(String::from("null")),
                    // `String()` of a RegExp starts with a slash, which no label does.
                    Kind::Regex { .. } => Some(String::from("/")),
                    Kind::BigInt => return unknown(),
                    _ => None,
                };
                if written.is_some_and(|written| !label_name(&written)) {
                    return fail(
                        first,
                        "Labels use letters, digits, :, - and _ (up to 64).",
                        None,
                    );
                }
            }
            let mut compiled: Vec<Inst> = Vec::with_capacity(arguments.len());
            for argument in arguments {
                compiled.push(self.compile(argument, env, below)?);
            }
            let op = if known.action {
                Op::Action
            } else {
                Op::Builtin
            };
            Ok(Inst::new(op, line).keyed(name).with(compiled))
        }

        fn call_unknown(
            callee: &Node,
            name: &str,
            member: Option<(&Node, &Node, bool)>,
            method: Option<&str>,
        ) -> P<Inst> {
            let namespace = match member {
                Some((object, _, _)) => dotted(object)?,
                None => String::new(),
            };
            if matches!(
                namespace.as_str(),
                "inbox" | "lists" | "addr" | "text" | "email.headers"
            ) {
                let prefix = format!("{namespace}.");
                let options: Vec<&str> = BUILTINS
                    .iter()
                    .map(|known| known.name)
                    .filter(|known| known.starts_with(&prefix))
                    .collect();
                let hint = match closest(name, &options) {
                    Some(guess) => format!("Did you mean {guess}()?"),
                    None => format!("Available: {}.", options.join(", ")),
                };
                return fail(callee, format!("Unknown function {name}()."), Some(&hint));
            }
            if let Some((_, property, _)) = member
                && let Some(method) = method
            {
                let options: Vec<&str> =
                    STRING_METHODS.iter().map(|(known, _, _)| *known).collect();
                let hint = match closest(method, &options) {
                    Some(guess) => format!("Did you mean {guess}()?"),
                    None => format!("Text methods: {}.", options.join(", ")),
                };
                return fail(
                    property,
                    format!("{method}() is not available."),
                    Some(&hint),
                );
            }
            let hint = match closest(if name.is_empty() { "?" } else { name }, &CALLABLE) {
                Some(guess) => format!("Did you mean {guess}()?"),
                None => format!("Rules can call {}.", CALLABLE.join(", ")),
            };
            fail(
                callee,
                format!(
                    "Unknown function {}().",
                    if name.is_empty() { "call" } else { name }
                ),
                Some(&hint),
            )
        }

        /// One question of a `decisions(…)` call (engine.ts:337-356).
        fn decision(&mut self, key: &str, value: &Node) -> P<()> {
            if !decision_name(key) {
                return fail(
                    value,
                    format!(
                        "Decision name {key} must start with a lowercase letter and use letters, digits or _."
                    ),
                    None,
                );
            }
            let mut prompt: Option<Given<'_>> = None;
            let mut kind: Option<Given<'_>> = None;
            let mut threshold: Option<Given<'_>> = None;
            let mut on_error: Option<Given<'_>> = None;
            if given(value).is_some() {
                prompt = Some(Given::Text(text_of(value, "a literal question")?));
            } else {
                for (option, written) in props(value)? {
                    if !matches!(option, "prompt" | "type" | "threshold" | "onError") {
                        return fail(
                            written,
                            format!("Unknown decision option {option}."),
                            Some("Options: prompt, type, threshold, onError."),
                        );
                    }
                    let Some(literal) = given(written) else {
                        return fail(
                            written,
                            format!("Decision option {option} must be a literal."),
                            Some("Questions are fixed so the email cannot change what is asked."),
                        );
                    };
                    match option {
                        "prompt" => prompt = Some(literal),
                        "type" => kind = Some(literal),
                        "threshold" => threshold = Some(literal),
                        _ => on_error = Some(literal),
                    }
                }
            }
            let prompt = match prompt {
                Some(Given::Text(text)) if (8..=500).contains(&js_len(text)) => text,
                _ => return fail(value, "A decision question needs 8–500 characters.", None),
            };
            let boolean = match kind {
                None | Some(Given::Text("score")) => false,
                Some(Given::Text("boolean")) => true,
                _ => return fail(value, "Decision type is \"score\" or \"boolean\".", None),
            };
            let threshold = match threshold {
                None => 0.5,
                Some(Given::Number(number)) if (0.05..=0.95).contains(&number) => number,
                _ => {
                    return fail(
                        value,
                        "Decision threshold is a number from 0.05 to 0.95.",
                        None,
                    );
                }
            };
            let on_error = match on_error {
                None if boolean => OnError::Flag(false),
                None => OnError::Score(0.0),
                Some(Given::Text("defer")) => OnError::Defer,
                Some(Given::Flag(flag)) if boolean => OnError::Flag(flag),
                Some(Given::Number(number)) if !boolean && (0.0..=1.0).contains(&number) => {
                    OnError::Score(number)
                }
                _ => {
                    return fail(
                        value,
                        if boolean {
                            "onError for a boolean decision is true, false or \"defer\"."
                        } else {
                            "onError for a score decision is a number from 0 to 1, or \"defer\"."
                        },
                        None,
                    );
                }
            };
            let omen = OmenDef {
                prompt: prompt.to_owned(),
                boolean,
                threshold,
                on_error,
            };
            match self.omens.iter().find(|(known, _)| known == key) {
                Some((_, defined)) if *defined != omen => fail(
                    value,
                    format!(
                        "Decision {key} is already defined with a different question or options."
                    ),
                    None,
                ),
                Some(_) => Ok(()),
                None => {
                    self.omens.push((key.to_owned(), omen));
                    Ok(())
                }
            }
        }
    }

    /// engine.ts `compileRitual`. `trusted`: a rule saved before, whose regex literals acorn and RE2 accepted then.
    pub(crate) fn compile_ritual(source: &str, trusted: bool) -> Result<Program, Stop> {
        let origin = Pos { line: 1, col: 0 };
        if source.len() > SOURCE_MAX_BYTES {
            return diag_at(origin, origin, "Source exceeds 64 KiB.", None);
        }
        if let Some((at, length)) = secret(source) {
            let before = source.get(..at).unwrap_or_default();
            let line = u32::try_from(before.matches('\n').count() + 1).unwrap_or(u32::MAX);
            let tail = before.rsplit('\n').next().unwrap_or_default();
            let col = u32::try_from(js_len(tail)).unwrap_or(u32::MAX);
            let width = u32::try_from(length).unwrap_or(0);
            return diag_at(
                Pos { line, col },
                Pos {
                    line,
                    col: col.saturating_add(width),
                },
                "The source contains a credential or webhook URL.",
                Some(String::from(
                    "Create an endpoint with the URL and call it by name: endpoints.<name>(…).",
                )),
            );
        }
        let module = parse_module(source, trusted)?;
        let mut compiler = Compiler {
            work: COMPILE_WORK,
            refs: Vec::new(),
            sites: Vec::new(),
            lists: Vec::new(),
            omens: Vec::new(),
            globals: Vec::new(),
            asked: Vec::new(),
        };
        let mut entry: Option<(&Node, &Function)> = None;
        for statement in &module.body {
            match &statement.kind {
                Kind::ExportDefault(declaration) => match &declaration.kind {
                    Kind::FunctionDecl(function) if entry.is_none() => {
                        entry = Some((declaration.as_ref(), function));
                    }
                    _ if entry.is_some() => {
                        return fail(statement, "Export only one default function.", None);
                    }
                    _ => {
                        return fail(
                            statement,
                            "A rule exports one default function: export default function route(email, ctx) { … }",
                            None,
                        );
                    }
                },
                Kind::VarDecl { kind, decls } if *kind == "const" => {
                    for decl in decls {
                        match &decl.init {
                            Some(init) if matches!(init.kind, Kind::Object(_)) => {
                                compiler.globals.push((decl.name.as_str(), init));
                            }
                            _ => {
                                return diag_at(
                                    decl.start,
                                    decl.end,
                                    "Top-level constants may only hold literal decision questions.",
                                    Some(String::from(
                                        "Example: const QUESTIONS = { refund: \"Is this a refund request?\" }",
                                    )),
                                );
                            }
                        }
                    }
                }
                _ => {
                    return fail(
                        statement,
                        "A rule exports one default function: export default function route(email, ctx) { … }",
                        None,
                    );
                }
            }
        }
        let example = "Example: export default function route(email, ctx) { … }";
        let Some((entry, function)) = entry else {
            return diag_at(
                origin,
                module.end,
                "Missing the entry point.",
                Some(String::from(
                    "Start with: export default function route(email, ctx) { … }",
                )),
            );
        };
        if function.is_async || function.generator {
            return fail(
                entry,
                "The entry point must be a plain function, not async or a generator.",
                None,
            );
        }
        let named = !function.params.is_empty()
            && function.params.len() <= 2
            && function
                .params
                .iter()
                .zip(["email", "ctx"])
                .all(|((name, _, _), expected)| name == expected);
        if !named {
            return match function.params.first() {
                Some((_, start, end)) => diag_at(
                    *start,
                    *end,
                    "Name the parameters (email, ctx).",
                    Some(String::from(example)),
                ),
                None => fail(entry, "Name the parameters (email, ctx).", Some(example)),
            };
        }
        let mut env = vec![String::from("email"), String::from("ctx")];
        let root = compiler.compile(&function.body, &mut env, 0)?;
        if compiler.omens.len() > 10 {
            return fail(entry, "A rule can ask at most 10 decisions.", None);
        }
        let json = program_json(
            &root,
            &compiler.refs,
            &compiler.omens,
            &compiler.sites,
            &compiler.lists,
        )?;
        if json.len() > IR_MAX_BYTES {
            return fail(entry, "The compiled rule exceeds 128 KiB.", None);
        }
        Ok(Program {
            root,
            refs: compiler.refs,
            omens: compiler.omens,
            sites: compiler.sites,
            lists: compiler.lists,
            json,
        })
    }

    // ---------- values (what a rule computes with) ----------

    /// A JavaScript value as a rule sees one. A list and a record are shared, as objects are: two reads of
    /// `email.from` are the same record, which `===` tells apart from an equal one.
    #[derive(Clone, Debug)]
    pub(crate) enum Value {
        Undefined,
        Null,
        Bool(bool),
        Num(f64),
        Str(Arc<str>),
        List(Arc<Vec<Value>>),
        Record(Arc<Vec<(String, Value)>>),
    }

    /// An array index as JavaScript reads a property name: plain digits below 2^32 - 1.
    fn array_index(name: &str) -> Option<u32> {
        let canonical = !name.is_empty()
            && name.bytes().all(|byte| byte.is_ascii_digit())
            && (name == "0" || !name.starts_with('0'));
        if !canonical {
            return None;
        }
        name.parse::<u32>().ok().filter(|index| *index < u32::MAX)
    }

    fn count(length: usize) -> f64 {
        f64::from(u32::try_from(length).unwrap_or(u32::MAX))
    }

    /// The first `units` UTF-16 code units of a text, cut back to a whole character.
    pub(crate) fn utf16_prefix(text: &str, units: usize) -> &str {
        if text.len() <= units {
            return text;
        }
        let mut seen = 0usize;
        for (at, ch) in text.char_indices() {
            seen += ch.len_utf16();
            if seen > units {
                return text.get(..at).unwrap_or_default();
            }
        }
        text
    }

    impl Value {
        pub(crate) fn text(text: &str) -> Self {
            Self::Str(Arc::from(text))
        }

        pub(crate) fn list(items: Vec<Value>) -> Self {
            Self::List(Arc::new(items))
        }

        pub(crate) fn number(length: usize) -> Self {
            Self::Num(count(length))
        }

        /// A record with its members in JavaScript's order: array indexes ascending, then the rest as written.
        /// A name written twice keeps its first place and its last value.
        pub(crate) fn record(entries: Vec<(String, Value)>) -> Self {
            let mut unique: Vec<(String, Value)> = Vec::with_capacity(entries.len());
            for (name, value) in entries {
                let place = unique.iter().position(|(known, _)| *known == name);
                match place.and_then(|at| unique.get_mut(at)) {
                    Some(slot) => slot.1 = value,
                    None => unique.push((name, value)),
                }
            }
            if unique.iter().any(|(name, _)| array_index(name).is_some()) {
                let (mut indexed, named): (Vec<_>, Vec<_>) = unique
                    .into_iter()
                    .partition(|(name, _)| array_index(name).is_some());
                indexed.sort_by_key(|(name, _)| array_index(name).unwrap_or(u32::MAX));
                indexed.extend(named);
                unique = indexed;
            }
            Self::Record(Arc::new(unique))
        }

        /// A JSON value as a rule sees it.
        #[cfg(test)]
        pub(crate) fn from_json(value: &serde_json::Value) -> Self {
            match value {
                serde_json::Value::Null => Self::Null,
                serde_json::Value::Bool(flag) => Self::Bool(*flag),
                serde_json::Value::Number(number) => Self::Num(number.as_f64().unwrap_or(f64::NAN)),
                serde_json::Value::String(text) => Self::text(text),
                serde_json::Value::Array(items) => {
                    Self::list(items.iter().map(Self::from_json).collect())
                }
                serde_json::Value::Object(members) => Self::record(
                    members
                        .iter()
                        .map(|(name, member)| (name.clone(), Self::from_json(member)))
                        .collect(),
                ),
            }
        }

        fn truthy(&self) -> bool {
            match self {
                Self::Undefined | Self::Null => false,
                Self::Bool(flag) => *flag,
                Self::Num(number) => *number != 0.0 && !number.is_nan(),
                Self::Str(text) => !text.is_empty(),
                Self::List(_) | Self::Record(_) => true,
            }
        }

        /// `typeof value === 'object'`, which null is too.
        fn is_object(&self) -> bool {
            matches!(self, Self::Null | Self::List(_) | Self::Record(_))
        }

        fn nullish(&self) -> bool {
            matches!(self, Self::Undefined | Self::Null)
        }

        /// `===`.
        fn same(&self, other: &Value) -> bool {
            match (self, other) {
                (Self::Undefined, Self::Undefined) | (Self::Null, Self::Null) => true,
                (Self::Bool(left), Self::Bool(right)) => left == right,
                (Self::Num(left), Self::Num(right)) => left == right,
                (Self::Str(left), Self::Str(right)) => left == right,
                (Self::List(left), Self::List(right)) => Arc::ptr_eq(left, right),
                (Self::Record(left), Self::Record(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
        }

        /// `Object.hasOwn(record, name)`, and the member.
        fn own(&self, name: &str) -> Option<&Value> {
            match self {
                Self::Record(entries) => entries
                    .iter()
                    .find(|(known, _)| known == name)
                    .map(|(_, value)| value),
                _ => None,
            }
        }

        /// engine.ts `get`: an own property, or a text's length.
        pub(crate) fn get(&self, name: &str) -> Value {
            match self {
                Self::Str(text) if name == "length" => Self::number(js_len(text)),
                Self::List(items) => {
                    if name == "length" {
                        return Self::number(items.len());
                    }
                    array_index(name)
                        .and_then(|index| items.get(usize::try_from(index).ok()?))
                        .cloned()
                        .unwrap_or(Self::Undefined)
                }
                Self::Record(_) if !reserved(name) => {
                    self.own(name).cloned().unwrap_or(Self::Undefined)
                }
                _ => Self::Undefined,
            }
        }

        /// `JSON.stringify` of it: nothing for undefined in a record, null for it in a list.
        pub(crate) fn write_json(&self, out: &mut String) {
            self.write_at(out, 0);
        }

        fn write_at(&self, out: &mut String, depth: usize) {
            match self {
                Self::Undefined | Self::Null => out.push_str("null"),
                Self::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
                Self::Num(number) => {
                    out.push_str(&js_number(*number).unwrap_or_else(|| String::from("null")));
                }
                Self::Str(text) => out.push_str(&quoted(text)),
                Self::List(_) | Self::Record(_) if depth > VALUE_DEPTH => out.push_str("null"),
                Self::List(items) => {
                    out.push('[');
                    for (position, item) in items.iter().enumerate() {
                        if position > 0 {
                            out.push(',');
                        }
                        item.write_at(out, depth + 1);
                    }
                    out.push(']');
                }
                Self::Record(entries) => {
                    out.push('{');
                    let mut written = false;
                    for (name, value) in entries.iter() {
                        if matches!(value, Self::Undefined) {
                            continue;
                        }
                        if written {
                            out.push(',');
                        }
                        written = true;
                        out.push_str(&quoted(name));
                        out.push(':');
                        value.write_at(out, depth + 1);
                    }
                    out.push('}');
                }
            }
        }

        pub(crate) fn json(&self) -> String {
            let mut out = String::new();
            self.write_json(&mut out);
            out
        }
    }

    /// How deep a value is written or weighed before it is cut short. A rule's own values nest no deeper than
    /// its source may.
    const VALUE_DEPTH: usize = 128;
    /// How deep the VM follows a compiled rule read from the database (above `NESTING_MAX`).
    const VISIT_DEPTH: usize = 96;
    /// engine.ts `REGEX_STATE_BYTES`.
    const REGEX_STATE_BYTES: usize = 512 * 1024;
    /// What one dry run's regex tests may cost together, in text bytes times pattern bytes: the `regex` crate
    /// answers in time linear in both, and re2js's own allowance (its matcher states) is not this crate's to count.
    const REGEX_WORK: u64 = 256 * 1024 * 1024;

    /// `Number(text)`.
    fn text_number(text: &str) -> f64 {
        let trimmed = js_trim(text);
        if trimmed.is_empty() {
            return 0.0;
        }
        let radix = match trimmed.get(..2) {
            Some("0x" | "0X") => Some(16),
            Some("0o" | "0O") => Some(8),
            Some("0b" | "0B") => Some(2),
            _ => None,
        };
        if let Some(radix) = radix {
            let digits = trimmed.get(2..).unwrap_or_default();
            if digits.is_empty() {
                return f64::NAN;
            }
            let mut value = 0f64;
            for ch in digits.chars() {
                let Some(digit) = ch.to_digit(radix) else {
                    return f64::NAN;
                };
                value = value * f64::from(radix) + f64::from(digit);
            }
            return value;
        }
        let unsigned = trimmed.strip_prefix(['+', '-']).unwrap_or(trimmed);
        if unsigned == "Infinity" {
            return if trimmed.starts_with('-') {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            };
        }
        // A decimal literal: digits, an optional fraction, an optional exponent.
        let bytes = unsigned.as_bytes();
        let mut at = 0usize;
        let digits = |from: usize| -> usize {
            bytes
                .get(from..)
                .unwrap_or_default()
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .count()
        };
        let whole = digits(at);
        at += whole;
        let mut fraction = 0usize;
        if bytes.get(at) == Some(&b'.') {
            at += 1;
            fraction = digits(at);
            at += fraction;
        }
        if whole + fraction == 0 {
            return f64::NAN;
        }
        if matches!(bytes.get(at), Some(b'e' | b'E')) {
            at += 1;
            if matches!(bytes.get(at), Some(b'+' | b'-')) {
                at += 1;
            }
            let exponent = digits(at);
            if exponent == 0 {
                return f64::NAN;
            }
            at += exponent;
        }
        if at != bytes.len() {
            return f64::NAN;
        }
        trimmed.parse::<f64>().unwrap_or(f64::NAN)
    }

    /// Maximum byte length written while coercing a value (including nested lists) via `loose_text`.
    const MAX_LOOSE_TEXT_BYTES: usize = BODY_BYTES;

    /// Cooperative wall-clock deadline and cancellation flag shared across one `testRules` run.
    #[derive(Debug)]
    pub(crate) struct RunControl {
        deadline: std::time::Instant,
        cancel: Arc<AtomicBool>,
        checks: Cell<u32>,
    }

    impl RunControl {
        pub(crate) fn bounded(deadline: std::time::Instant, cancel: Arc<AtomicBool>) -> Self {
            Self {
                deadline,
                cancel,
                checks: Cell::new(0),
            }
        }

        /// Checks cancellation immediately on the first call and every 256 calls thereafter.
        #[inline]
        pub(crate) fn check(&self) -> bool {
            let current = self.checks.get();
            self.checks.set(current.wrapping_add(1));
            if current & 0xff != 0 {
                return false;
            }
            self.check_now()
        }

        /// Checks the cancellation flag and wall-clock deadline immediately.
        #[inline]
        pub(crate) fn check_now(&self) -> bool {
            self.cancel.load(Ordering::Relaxed) || std::time::Instant::now() >= self.deadline
        }
    }

    /// Execution failure produced inside the rule VM or its value coercions.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum VmErr {
        Fault(std::borrow::Cow<'static, str>),
        Cancelled,
    }

    fn fault<T>(message: &'static str) -> Result<T, VmErr> {
        Err(VmErr::Fault(std::borrow::Cow::Borrowed(message)))
    }

    /// Shared step accounting and optional cooperative cancellation handle for a single rule run.
    pub(super) struct StepBudget<'a> {
        pub(super) steps: i64,
        pub(super) limit: i64,
        pub(super) control: Option<&'a RunControl>,
    }

    impl<'a> StepBudget<'a> {
        pub(super) fn new(limit: i64, control: Option<&'a RunControl>) -> Self {
            Self {
                steps: 0,
                limit,
                control,
            }
        }

        fn tick(&mut self, count: i64) -> Result<(), VmErr> {
            if let Some(control) = self.control {
                let stop = if count >= 256 {
                    control.check_now()
                } else {
                    control.check()
                };
                if stop {
                    return Err(VmErr::Cancelled);
                }
            }
            self.steps = self.steps.saturating_add(count);
            if self.steps > self.limit.min(RUN_STEPS) {
                return fault("Step budget exceeded");
            }
            Ok(())
        }

        fn check_cancel(&self) -> Result<(), VmErr> {
            if self.control.is_some_and(RunControl::check) {
                return Err(VmErr::Cancelled);
            }
            Ok(())
        }
    }

    fn push_bounded(
        out: &mut String,
        piece: &str,
        limit_bytes: usize,
        budget: &mut StepBudget<'_>,
    ) -> Result<(), VmErr> {
        budget.tick(per_32(piece.len()))?;
        if out.len().saturating_add(piece.len()) > limit_bytes {
            return fault("String limit");
        }
        out.push_str(piece);
        Ok(())
    }

    /// Writes `String(value)` into a single bounded buffer, aborting on `limit_bytes`, step budget,
    /// or cooperative cancellation without materializing intermediate per-element strings.
    fn write_loose_text(
        value: &Value,
        depth: usize,
        out: &mut String,
        limit_bytes: usize,
        budget: &mut StepBudget<'_>,
    ) -> Result<(), VmErr> {
        budget.tick(1)?;
        match value {
            Value::Undefined => push_bounded(out, "undefined", limit_bytes, budget),
            Value::Null => push_bounded(out, "null", limit_bytes, budget),
            Value::Bool(flag) => push_bounded(
                out,
                if *flag { "true" } else { "false" },
                limit_bytes,
                budget,
            ),
            Value::Num(number) => {
                let text = number_text(*number);
                push_bounded(out, &text, limit_bytes, budget)
            }
            Value::Str(text) => push_bounded(out, text, limit_bytes, budget),
            Value::List(items) if depth < 8 => {
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        push_bounded(out, ",", limit_bytes, budget)?;
                    }
                    match item {
                        Value::Undefined | Value::Null => budget.tick(1)?,
                        other => write_loose_text(other, depth + 1, out, limit_bytes, budget)?,
                    }
                }
                Ok(())
            }
            Value::List(_) => Ok(()),
            Value::Record(_) => push_bounded(out, "[object Object]", limit_bytes, budget),
        }
    }

    /// `String(value)` of anything, as far as `Number()` reads it, bounded by `MAX_LOOSE_TEXT_BYTES`
    /// and the VM step/cancellation budget.
    pub(super) fn loose_text(value: &Value, budget: &mut StepBudget<'_>) -> Result<String, VmErr> {
        let mut out = String::new();
        write_loose_text(value, 0, &mut out, MAX_LOOSE_TEXT_BYTES, budget)?;
        Ok(out)
    }

    /// `Number(value)`, charging and bounding recursive list coercion.
    pub(super) fn to_number(value: &Value, budget: &mut StepBudget<'_>) -> Result<f64, VmErr> {
        match value {
            Value::Undefined | Value::Record(_) => Ok(f64::NAN),
            Value::Null => Ok(0.0),
            Value::Bool(flag) => Ok(f64::from(u8::from(*flag))),
            Value::Num(number) => Ok(*number),
            Value::Str(text) => Ok(text_number(text)),
            Value::List(_) => Ok(text_number(&loose_text(value, budget)?)),
        }
    }

    // ---------- VM (engine.ts runRitual) ----------

    /// engine.ts `Intent`.
    #[derive(Clone, Debug)]
    pub(crate) struct Intent {
        pub(crate) op: String,
        pub(crate) reference: Option<String>,
        /// A payload that is not undefined.
        pub(crate) body: Option<Value>,
        pub(crate) value: Option<String>,
    }

    impl Intent {
        pub(crate) fn json(&self) -> String {
            let mut out = format!("{{\"op\":{}", quoted(&self.op));
            if let Some(reference) = &self.reference {
                out.push_str(",\"ref\":");
                out.push_str(&quoted(reference));
            }
            if let Some(body) = &self.body {
                out.push_str(",\"body\":");
                body.write_json(&mut out);
            }
            if let Some(value) = &self.value {
                out.push_str(",\"value\":");
                out.push_str(&quoted(value));
            }
            out.push('}');
            out
        }
    }

    /// engine.ts `TimelineStep`.
    #[derive(Clone, Debug)]
    pub(crate) enum Step {
        Condition {
            span: [u32; 4],
            result: bool,
        },
        Decisions {
            line: u32,
            scores: Value,
        },
        Action {
            line: u32,
            op: String,
            reference: Option<String>,
            value: Option<String>,
        },
        Return {
            line: u32,
        },
    }

    impl Step {
        pub(crate) fn json(&self) -> String {
            match self {
                Self::Condition {
                    span: [line, column, end_line, end_column],
                    result,
                } => format!(
                    "{{\"kind\":\"condition\",\"line\":{line},\"column\":{column},\"endLine\":{end_line},\"endColumn\":{end_column},\"result\":{result}}}"
                ),
                Self::Decisions { line, scores } => format!(
                    "{{\"kind\":\"decisions\",\"line\":{line},\"scores\":{}}}",
                    scores.json()
                ),
                Self::Action {
                    line,
                    op,
                    reference,
                    value,
                } => {
                    let mut out = format!(
                        "{{\"kind\":\"action\",\"line\":{line},\"op\":{}",
                        quoted(op)
                    );
                    if let Some(reference) = reference {
                        out.push_str(",\"ref\":");
                        out.push_str(&quoted(reference));
                    } else if let Some(value) = value {
                        out.push_str(",\"value\":");
                        out.push_str(&quoted(value));
                    }
                    out.push('}');
                    out
                }
                Self::Return { line } => format!("{{\"kind\":\"return\",\"line\":{line}}}"),
            }
        }
    }

    /// What `runRitual` answers.
    #[derive(Clone, Debug)]
    pub(crate) struct Outcome {
        pub(crate) intents: Vec<Intent>,
        pub(crate) steps: i64,
        pub(crate) bytes: usize,
        pub(crate) trace: Vec<u32>,
        pub(crate) error: Option<String>,
        pub(crate) cancelled: bool,
    }

    /// The patterns one dry run compiled, and what its tests have cost.
    #[derive(Default)]
    pub(crate) struct Regexes {
        compiled: HashMap<String, regex::Regex>,
        work: u64,
    }

    /// A compiled rule as the VM runs it.
    pub(crate) struct Runnable<'a> {
        /// `ir.v === 1`.
        pub(crate) current: bool,
        pub(crate) root: &'a Inst,
        pub(crate) refs: &'a [String],
    }

    fn per_32(units: usize) -> i64 {
        i64::try_from(units.div_ceil(32)).unwrap_or(i64::MAX)
    }

    struct Machine<'a> {
        refs: &'a [String],
        email: &'a Value,
        scores: &'a [(String, Value)],
        lists: &'a [(String, Vec<String>)],
        regexes: &'a mut Regexes,
        timeline: Option<&'a mut Vec<Step>>,
        vars: HashMap<String, Value>,
        intents: Vec<Intent>,
        trace: Vec<u32>,
        budget: StepBudget<'a>,
        bytes: usize,
        returned: bool,
        line: u32,
    }

    impl Machine<'_> {
        fn tick(&mut self, count: i64) -> Result<(), VmErr> {
            self.budget.tick(count)
        }

        fn record(&mut self, step: Step) {
            if let Some(timeline) = self.timeline.as_deref_mut()
                && timeline.len() < TIMELINE_STEPS
            {
                timeline.push(step);
            }
        }

        /// engine.ts `scalar`.
        fn scalar(value: &Value) -> Result<String, VmErr> {
            match value {
                Value::List(_) | Value::Record(_) => fault("Expected a scalar"),
                Value::Undefined | Value::Null => Ok(String::new()),
                Value::Bool(flag) => Ok(flag.to_string()),
                Value::Num(number) => Ok(number_text(*number)),
                Value::Str(text) => Ok(text.to_string()),
            }
        }

        fn argument(
            &mut self,
            arguments: &[Inst],
            position: usize,
            depth: usize,
        ) -> Result<Value, VmErr> {
            match arguments.get(position) {
                Some(argument) => self.visit(argument, depth + 1),
                None => fault("Invalid instruction"),
            }
        }

        /// engine.ts `regex`: a pattern costs 200 steps the first time a run compiles it.
        fn regex(&mut self, pattern: &str, flags: &str) -> Result<regex::Regex, VmErr> {
            let key = format!("{flags}\n{pattern}");
            if let Some(found) = self.regexes.compiled.get(&key) {
                return Ok(found.clone());
            }
            self.tick(200)?;
            // Never fall back to raw Unicode-aware Rust `regex`: testRules gates out untranslatable saved
            // patterns before charging and returns 503 DATABASE_CONFLICT on a concurrent race.
            let Some(translated) = translate_regex(pattern, flags) else {
                return fault("Regex pattern is not supported here");
            };
            let built = regex::RegexBuilder::new(&translated)
                .case_insensitive(flags.contains('i'))
                .multi_line(flags.contains('m'))
                .dot_matches_new_line(flags.contains('s'))
                .size_limit(REGEX_STATE_BYTES)
                .dfa_size_limit(REGEX_STATE_BYTES)
                .build();
            let Ok(built) = built else {
                return fault("Regex program exceeds 512 instructions");
            };
            if self.regexes.compiled.len() >= 64 {
                self.regexes.compiled.clear();
            }
            self.regexes.compiled.insert(key, built.clone());
            Ok(built)
        }

        /// engine.ts `weigh`: refuses a large output before it is written.
        fn weigh(
            value: &Value,
            size: &mut usize,
            depth: usize,
            budget: &StepBudget<'_>,
        ) -> Result<(), VmErr> {
            budget.check_cancel()?;
            if depth > 64 {
                return fault("Output nesting limit");
            }
            let charge = |units: usize, size: &mut usize| -> Result<(), VmErr> {
                *size = size.saturating_add(units);
                if *size > BODY_BYTES {
                    return fault("Output budget exceeded");
                }
                Ok(())
            };
            charge(1, size)?;
            match value {
                Value::Str(text) => charge(js_len(text), size)?,
                Value::List(items) => {
                    for (position, item) in items.iter().enumerate() {
                        charge(position.to_string().len() + 1, size)?;
                        Self::weigh(item, size, depth + 1, budget)?;
                    }
                }
                Value::Record(entries) => {
                    for (name, item) in entries.iter() {
                        charge(js_len(name) + 1, size)?;
                        Self::weigh(item, size, depth + 1, budget)?;
                    }
                }
                _ => {}
            }
            Ok(())
        }

        /// engine.ts `visit`.
        fn visit(&mut self, inst: &Inst, depth: usize) -> Result<Value, VmErr> {
            self.tick(1)?;
            self.line = inst.l;
            if depth > VISIT_DEPTH {
                return fault("Invalid instruction");
            }
            let arguments: &[Inst] = inst.a.as_deref().unwrap_or_default();
            let key = inst.k.as_deref().unwrap_or_default();
            match inst.op {
                Op::Literal => Ok(match &inst.v {
                    None => Value::Undefined,
                    Some(Lit::Null) => Value::Null,
                    Some(Lit::Bool(flag)) => Value::Bool(*flag),
                    Some(Lit::Num(number)) => Value::Num(*number),
                    Some(Lit::Str(text)) => Value::text(text),
                }),
                Op::Load => Ok(self.vars.get(key).cloned().unwrap_or(Value::Undefined)),
                Op::Get => Ok(self.argument(arguments, 0, depth)?.get(key)),
                Op::Bind => {
                    let value = self.argument(arguments, 0, depth)?;
                    self.vars.insert(key.to_owned(), value);
                    Ok(Value::Undefined)
                }
                Op::Return => {
                    if !arguments.is_empty() {
                        self.argument(arguments, 0, depth)?;
                    }
                    self.record(Step::Return { line: inst.l });
                    self.returned = true;
                    Ok(Value::Undefined)
                }
                Op::Block => {
                    for statement in arguments {
                        if self.returned {
                            break;
                        }
                        if self.trace.len() < 128 {
                            self.trace.push(statement.l);
                        }
                        self.visit(statement, depth + 1)?;
                    }
                    Ok(Value::Undefined)
                }
                Op::If => {
                    let test = self.argument(arguments, 0, depth)?.truthy();
                    if let Some(span) = inst.p {
                        self.record(Step::Condition { span, result: test });
                    }
                    if test {
                        self.argument(arguments, 1, depth)
                    } else if arguments.len() > 2 {
                        self.argument(arguments, 2, depth)
                    } else {
                        Ok(Value::Undefined)
                    }
                }
                Op::Not => Ok(Value::Bool(!self.argument(arguments, 0, depth)?.truthy())),
                Op::Array => {
                    let mut items: Vec<Value> = Vec::with_capacity(arguments.len());
                    for item in arguments {
                        items.push(self.visit(item, depth + 1)?);
                    }
                    Ok(Value::list(items))
                }
                Op::Record => {
                    let mut entries: Vec<(String, Value)> = Vec::with_capacity(arguments.len());
                    for field in arguments {
                        let inner: &[Inst] = field.a.as_deref().unwrap_or_default();
                        let value = self.argument(inner, 0, depth)?;
                        entries.push((field.k.clone().unwrap_or_default(), value));
                    }
                    Ok(Value::record(entries))
                }
                Op::Template => {
                    let mut out = String::new();
                    let mut units = 0usize;
                    for piece in arguments {
                        let text = Self::scalar(&self.visit(piece, depth + 1)?)?;
                        let length = js_len(&text);
                        self.tick(per_32(length))?;
                        if units.saturating_add(length) > BODY_BYTES {
                            return fault("String limit");
                        }
                        units += length;
                        out.push_str(&text);
                    }
                    Ok(Value::text(&out))
                }
                Op::Binary => self.binary(key, arguments, depth),
                Op::Scores => {
                    let entries: Vec<(String, Value)> = arguments
                        .iter()
                        .map(|asked| {
                            let name = asked.k.clone().unwrap_or_default();
                            let answer = self
                                .scores
                                .iter()
                                .find(|(known, _)| *known == name)
                                .map_or(Value::Undefined, |(_, answer)| answer.clone());
                            (name, answer)
                        })
                        .collect();
                    let answered = Value::record(entries);
                    self.record(Step::Decisions {
                        line: inst.l,
                        scores: answered.clone(),
                    });
                    Ok(answered)
                }
                Op::Regex => {
                    let Value::Str(text) = self.argument(arguments, 0, depth)? else {
                        return fault("Regex expected text");
                    };
                    let input = utf16_prefix(&text, BODY_BYTES);
                    let pattern = match &inst.v {
                        Some(Lit::Str(pattern)) => pattern.clone(),
                        _ => return fault("Invalid instruction"),
                    };
                    let matcher = self.regex(&pattern, key)?;
                    self.tick(per_32(js_len(input) + 1))?;
                    let cost = u64::try_from(input.len())
                        .unwrap_or(u64::MAX)
                        .saturating_mul(
                            u64::try_from(pattern.len())
                                .unwrap_or(u64::MAX)
                                .saturating_add(8),
                        );
                    self.regexes.work = self.regexes.work.saturating_add(cost);
                    if self.regexes.work > REGEX_WORK {
                        return fault("Regex needs too many matcher states for this text");
                    }
                    Ok(Value::Bool(matcher.is_match(input)))
                }
                Op::Builtin => self.builtin(key, arguments, depth),
                Op::Action => self.action(inst, key, arguments, depth),
                Op::Field | Op::Key | Op::Other => fault("Invalid instruction"),
            }
        }

        fn binary(
            &mut self,
            operator: &str,
            arguments: &[Inst],
            depth: usize,
        ) -> Result<Value, VmErr> {
            if depth > VISIT_DEPTH {
                return fault("Invalid instruction");
            }
            let left = self.argument(arguments, 0, depth)?;
            match operator {
                "&&" => {
                    return if left.truthy() {
                        self.argument(arguments, 1, depth)
                    } else {
                        Ok(left)
                    };
                }
                "||" => {
                    return if left.truthy() {
                        Ok(left)
                    } else {
                        self.argument(arguments, 1, depth)
                    };
                }
                "??" => {
                    return if left.nullish() {
                        self.argument(arguments, 1, depth)
                    } else {
                        Ok(left)
                    };
                }
                _ => {}
            }
            let right = self.argument(arguments, 1, depth)?;
            let units = |value: &Value| match value {
                Value::Str(text) => Some(js_len(text)),
                _ => None,
            };
            if units(&left).is_some() || units(&right).is_some() {
                self.tick(per_32(
                    units(&left).unwrap_or(0) + units(&right).unwrap_or(0),
                ))?;
            }
            match operator {
                "===" => return Ok(Value::Bool(left.same(&right))),
                "!==" => return Ok(Value::Bool(!left.same(&right))),
                _ => {}
            }
            if left.is_object() || right.is_object() {
                return fault("Expected scalars");
            }
            if operator == "+" {
                if let (Value::Num(a), Value::Num(b)) = (&left, &right) {
                    return Ok(Value::Num(a + b));
                }
                let left_text = Self::scalar(&left)?;
                let right_text = Self::scalar(&right)?;
                if js_len(&left_text).saturating_add(js_len(&right_text)) > BODY_BYTES {
                    return fault("String limit");
                }
                let mut joined = String::with_capacity(left_text.len() + right_text.len());
                joined.push_str(&left_text);
                joined.push_str(&right_text);
                return Ok(Value::text(&joined));
            }
            // JavaScript compares two texts by their code units, and anything else as numbers.
            let order = match (&left, &right) {
                (Value::Str(a), Value::Str(b)) => Some(a.encode_utf16().cmp(b.encode_utf16())),
                _ => {
                    let lhs = to_number(&left, &mut self.budget)?;
                    let rhs = to_number(&right, &mut self.budget)?;
                    lhs.partial_cmp(&rhs)
                }
            };
            let answer = match (operator, order) {
                (_, None) => false,
                (">", Some(order)) => order.is_gt(),
                ("<", Some(order)) => order.is_lt(),
                (">=", Some(order)) => order.is_ge(),
                (_, Some(order)) => order.is_le(),
            };
            Ok(Value::Bool(answer))
        }

        fn builtin(
            &mut self,
            name: &str,
            arguments: &[Inst],
            depth: usize,
        ) -> Result<Value, VmErr> {
            if depth > VISIT_DEPTH {
                return fault("Invalid instruction");
            }
            let mut values: Vec<Value> = Vec::with_capacity(arguments.len());
            for argument in arguments {
                let value = match self.visit(argument, depth + 1)? {
                    Value::Str(text) if text.len() <= BODY_BYTES => Value::Str(text),
                    Value::Str(text) => Value::text(utf16_prefix(&text, BODY_BYTES)),
                    other => other,
                };
                values.push(value);
            }
            let expected =
                || VmErr::Fault(std::borrow::Cow::Owned(format!("{name}() expected text")));
            let Some(Value::Str(text)) = values.first() else {
                return Err(expected());
            };
            let text: &str = text;
            let other = values.get(1);
            let other_text: Option<&str> = match other {
                Some(Value::Str(other)) => Some(other.as_ref()),
                _ => None,
            };
            self.tick(per_32(js_len(text) + other_text.map_or(0, js_len)))?;
            if name == "lists.has" {
                let lists = self.lists;
                let entries: &[String] = lists
                    .iter()
                    .find(|(known, _)| known.as_str() == text)
                    .map(|(_, entries)| entries.as_slice())
                    .unwrap_or_default();
                self.tick(i64::try_from(entries.len()).unwrap_or(i64::MAX))?;
                let value = other_text.map(str::to_lowercase).unwrap_or_default();
                let listed = !value.is_empty()
                    && entries.iter().any(|entry| {
                        *entry == value
                            || (entry.starts_with('@') && value.ends_with(entry.as_str()))
                    });
                return Ok(Value::Bool(listed));
            }
            if name.starts_with("email.headers.") {
                // `Object.hasOwn(headers, name)`: any name a header has, a reserved one too.
                let all = self
                    .email
                    .get("headers")
                    .own(&text.to_lowercase())
                    .cloned()
                    .unwrap_or(Value::Undefined);
                let values = match &all {
                    Value::List(values) => Some(values),
                    _ => None,
                };
                return Ok(if name.ends_with(".has") {
                    Value::Bool(values.is_some_and(|values| !values.is_empty()))
                } else if name.ends_with(".get") {
                    match values.and_then(|values| values.first()) {
                        Some(first) if !first.nullish() => first.clone(),
                        _ => Value::Null,
                    }
                } else if values.is_some() {
                    all
                } else {
                    Value::list(Vec::new())
                });
            }
            Ok(match name {
                "addr.matches" => Value::Bool(other_text.is_some_and(|pattern| {
                    js_len(pattern) <= 254
                        && js_len(text) <= 320
                        && address_glob(&pattern.to_lowercase(), &text.to_lowercase())
                })),
                "text.snippet" => {
                    let asked = match other {
                        Some(value) => to_number(value, &mut self.budget)?,
                        None => f64::NAN,
                    };
                    let asked = if asked.is_nan() { 0.0 } else { asked };
                    let most = asked.clamp(0.0, 4096.0).trunc();
                    let mut units = 0usize;
                    while count(units + 1) <= most {
                        units += 1;
                    }
                    Value::text(utf16_prefix(text, units))
                }
                "toLowerCase" => Value::text(&text.to_lowercase()),
                "toUpperCase" => Value::text(&text.to_uppercase()),
                "trim" => Value::text(js_trim(text)),
                _ => {
                    let Some(part) = other_text else {
                        return Err(expected());
                    };
                    Value::Bool(match name {
                        "includes" => text.contains(part),
                        "startsWith" => text.starts_with(part),
                        _ => text.ends_with(part),
                    })
                }
            })
        }

        fn action(
            &mut self,
            inst: &Inst,
            name: &str,
            arguments: &[Inst],
            depth: usize,
        ) -> Result<Value, VmErr> {
            if depth > VISIT_DEPTH {
                return fault("Invalid instruction");
            }
            if self.intents.len() >= 32 {
                return fault("Action budget exceeded");
            }
            let mut values: Vec<Value> = Vec::with_capacity(arguments.len());
            for argument in arguments {
                values.push(self.visit(argument, depth + 1)?);
            }
            // Actions whose first argument names a destination resolved at save time.
            let named = matches!(name, "inbox.deliver" | "endpoint");
            if name == "label"
                && !matches!(values.first(), Some(Value::Str(label)) if label_name(label))
            {
                return fault("Invalid label");
            }
            let reference = match values.first().filter(|first| named && first.truthy()) {
                None => None,
                Some(Value::Str(reference))
                    if self.refs.iter().any(|known| *known == **reference) =>
                {
                    Some(reference.to_string())
                }
                Some(_) => return fault("Undeclared endpoint"),
            };
            if name == "allow" && !self.email.get("auth").get("fromVerified").truthy() {
                return Ok(Value::Undefined);
            }
            let mut size = 0usize;
            for value in &values {
                Self::weigh(value, &mut size, 0, &self.budget)?;
            }
            self.tick(per_32(size))?;
            let written = Value::list(values.clone()).json().len();
            if written > BODY_BYTES || self.bytes + written > MESSAGE_BYTES {
                if written <= BODY_BYTES {
                    self.bytes += written;
                }
                return fault("Output budget exceeded");
            }
            self.bytes += written;
            let said = match (&reference, values.first()) {
                (None, Some(first)) => Some(utf16_prefix(&Self::scalar(first)?, 128).to_owned()),
                _ => None,
            };
            let body = match (&reference, values.get(1)) {
                (Some(_), Some(body)) if !matches!(body, Value::Undefined) => Some(body.clone()),
                _ => None,
            };
            self.intents.push(Intent {
                op: name.to_owned(),
                reference: reference.clone(),
                body,
                value: said.clone(),
            });
            self.record(Step::Action {
                line: inst.l,
                op: name.to_owned(),
                reference,
                value: said,
            });
            Ok(Value::Undefined)
        }
    }

    /// engine.ts `runRitual`.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_ritual(
        program: &Runnable<'_>,
        email: &Value,
        ctx: &Value,
        scores: &[(String, Value)],
        lists: &[(String, Vec<String>)],
        limit: i64,
        timeline: Option<&mut Vec<Step>>,
        regexes: &mut Regexes,
    ) -> Outcome {
        run_ritual_with_control(
            program, email, ctx, scores, lists, limit, timeline, regexes, None,
        )
    }

    /// engine.ts `runRitual` with optional cooperative deadline/cancellation checks.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_ritual_with_control(
        program: &Runnable<'_>,
        email: &Value,
        ctx: &Value,
        scores: &[(String, Value)],
        lists: &[(String, Vec<String>)],
        limit: i64,
        timeline: Option<&mut Vec<Step>>,
        regexes: &mut Regexes,
        control: Option<&RunControl>,
    ) -> Outcome {
        let mut machine = Machine {
            refs: program.refs,
            email,
            scores,
            lists,
            regexes,
            timeline,
            vars: HashMap::from([
                (String::from("email"), email.clone()),
                (String::from("ctx"), ctx.clone()),
            ]),
            intents: Vec::new(),
            trace: Vec::new(),
            budget: StepBudget::new(limit, control),
            bytes: 0,
            returned: false,
            line: 0,
        };
        let ran = if program.current {
            machine.visit(program.root, 0).map(|_| ())
        } else {
            fault("Unsupported rule instruction version")
        };
        match ran {
            Ok(()) => Outcome {
                intents: machine.intents,
                steps: machine.budget.steps,
                bytes: machine.bytes,
                trace: machine.trace,
                error: None,
                cancelled: false,
            },
            Err(VmErr::Fault(message)) => Outcome {
                intents: Vec::new(),
                steps: machine.budget.steps,
                bytes: 0,
                trace: machine.trace,
                error: Some(format!("Line {}: {message}", machine.line)),
                cancelled: false,
            },
            Err(VmErr::Cancelled) => Outcome {
                intents: Vec::new(),
                steps: machine.budget.steps,
                bytes: 0,
                trace: machine.trace,
                error: Some(format!(
                    "Line {}: Execution time limit exceeded",
                    machine.line
                )),
                cancelled: true,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `compileRitual` of each source, from TypeScript (golden-vectors-R7.json `ritualCompile`).
    const GOLDEN_RULES: [(&str, &str); 5] = [
        (
            r##"export default function route(email, ctx) {
  if (email.from.domain === "spam.example") block("blocked")
  else if (/refund/i.test(email.subject)) label("refund")
}
"##,
            r##"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"binary","l":2,"k":"===","a":[{"op":"get","l":2,"k":"domain","a":[{"op":"get","l":2,"k":"from","a":[{"op":"load","l":2,"k":"email"}]}]},{"op":"literal","l":2,"v":"spam.example"}]},{"op":"action","l":2,"k":"block","a":[{"op":"literal","l":2,"v":"blocked"}]},{"op":"if","l":3,"a":[{"op":"regex","l":3,"k":"i","a":[{"op":"get","l":3,"k":"subject","a":[{"op":"load","l":3,"k":"email"}]}],"v":"refund"},{"op":"action","l":3,"k":"label","a":[{"op":"literal","l":3,"v":"refund"}]}],"p":[3,12,3,41]}],"p":[2,7,2,43]}]},"refs":[],"omens":{},"sites":[],"lists":[]}"##,
        ),
        (
            r##"const Q = { refund: "Is the sender asking for a refund?", urgent: { prompt: "Is this urgent?", type: "boolean", threshold: 0.8, onError: false } };
export default function route(email) {
  const r = decisions(email, Q);
  if (r.urgent && r.refund >= 0.7) {
    endpoints["support-hook"]({ text: `${email.from.address}: ${email.subject}` });
    inbox.deliver("support");
    return;
  }
}
"##,
            r##"{"v":1,"root":{"op":"block","l":2,"a":[{"op":"bind","l":3,"k":"r","a":[{"op":"scores","l":3,"a":[{"op":"key","l":3,"k":"refund"},{"op":"key","l":3,"k":"urgent"}]}]},{"op":"if","l":4,"a":[{"op":"binary","l":4,"k":"&&","a":[{"op":"get","l":4,"k":"urgent","a":[{"op":"load","l":4,"k":"r"}]},{"op":"binary","l":4,"k":">=","a":[{"op":"get","l":4,"k":"refund","a":[{"op":"load","l":4,"k":"r"}]},{"op":"literal","l":4,"v":0.7}]}]},{"op":"block","l":4,"a":[{"op":"action","l":5,"k":"endpoint","a":[{"op":"literal","l":5,"v":"endpoint:support-hook"},{"op":"record","l":5,"a":[{"op":"field","l":5,"k":"text","a":[{"op":"template","l":5,"a":[{"op":"literal","l":5,"v":""},{"op":"get","l":5,"k":"address","a":[{"op":"get","l":5,"k":"from","a":[{"op":"load","l":5,"k":"email"}]}]},{"op":"literal","l":5,"v":": "},{"op":"get","l":5,"k":"subject","a":[{"op":"load","l":5,"k":"email"}]},{"op":"literal","l":5,"v":""}]}]}]}]},{"op":"action","l":6,"k":"inbox.deliver","a":[{"op":"literal","l":6,"v":"inbox:support"}]},{"op":"return","l":7,"a":[]}]}],"p":[4,7,4,34]}]},"refs":["endpoint:support-hook","inbox:support"],"omens":{"refund":{"prompt":"Is the sender asking for a refund?","type":"score","threshold":0.5,"onError":0},"urgent":{"prompt":"Is this urgent?","type":"boolean","threshold":0.8,"onError":false}},"sites":[{"ref":"endpoint:support-hook","line":5,"column":5,"args":1,"fields":["text"]},{"ref":"inbox:support","line":6,"column":19,"args":1,"fields":null}],"lists":[]}"##,
        ),
        (
            r##"export default function route(email) {
  const hdr = email.headers.get("x-tag") ?? "none";
  if (lists.has("list:vip", email.from.address) && addr.matches(email.from.address, "*@acme.io")) {
    allow();
    label(hdr.trim().toLowerCase());
  }
}
"##,
            r##"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"bind","l":2,"k":"hdr","a":[{"op":"binary","l":2,"k":"??","a":[{"op":"builtin","l":2,"k":"email.headers.get","a":[{"op":"literal","l":2,"v":"x-tag"}]},{"op":"literal","l":2,"v":"none"}]}]},{"op":"if","l":3,"a":[{"op":"binary","l":3,"k":"&&","a":[{"op":"builtin","l":3,"k":"lists.has","a":[{"op":"literal","l":3,"v":"vip"},{"op":"get","l":3,"k":"address","a":[{"op":"get","l":3,"k":"from","a":[{"op":"load","l":3,"k":"email"}]}]}]},{"op":"builtin","l":3,"k":"addr.matches","a":[{"op":"get","l":3,"k":"address","a":[{"op":"get","l":3,"k":"from","a":[{"op":"load","l":3,"k":"email"}]}]},{"op":"literal","l":3,"v":"*@acme.io"}]}]},{"op":"block","l":3,"a":[{"op":"action","l":4,"k":"allow","a":[]},{"op":"action","l":5,"k":"label","a":[{"op":"builtin","l":5,"k":"toLowerCase","a":[{"op":"builtin","l":5,"k":"trim","a":[{"op":"load","l":5,"k":"hdr"}]}]}]}]}],"p":[3,7,3,97]}]},"refs":[],"omens":{},"sites":[],"lists":[{"name":"vip","line":3,"column":17}]}"##,
        ),
        (
            r##"export default function route(email, ctx) {
  const s = ctx.junk ? "junk" : text.snippet(email.visibleText, 120);
  endpoints.crm({ body: s, arr: [1, -2.5, true, false, null, undefined] });
}
"##,
            r##"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"bind","l":2,"k":"s","a":[{"op":"if","l":2,"a":[{"op":"get","l":2,"k":"junk","a":[{"op":"load","l":2,"k":"ctx"}]},{"op":"literal","l":2,"v":"junk"},{"op":"builtin","l":2,"k":"text.snippet","a":[{"op":"get","l":2,"k":"visibleText","a":[{"op":"load","l":2,"k":"email"}]},{"op":"literal","l":2,"v":120}]}],"p":[2,13,2,21]}]},{"op":"action","l":3,"k":"endpoint","a":[{"op":"literal","l":3,"v":"endpoint:crm"},{"op":"record","l":3,"a":[{"op":"field","l":3,"k":"body","a":[{"op":"load","l":3,"k":"s"}]},{"op":"field","l":3,"k":"arr","a":[{"op":"array","l":3,"a":[{"op":"literal","l":3,"v":1},{"op":"literal","l":3,"v":-2.5},{"op":"literal","l":3,"v":true},{"op":"literal","l":3,"v":false},{"op":"literal","l":3,"v":null},{"op":"literal","l":3,"v":null}]}]}]}]}]},"refs":["endpoint:crm"],"omens":{},"sites":[{"ref":"endpoint:crm","line":3,"column":3,"args":1,"fields":["body","arr"]}],"lists":[]}"##,
        ),
        (
            r##"export default function route(email) {
  const r = omens(email, { billing: "Is this about a billing invoice?" });
  if (email.from?.name === "Alice" && email.to[0]?.address === "hi@example.com") {
    if (r.billing >= 0.5) junk("billing");
  }
}
"##,
            r##"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"bind","l":2,"k":"r","a":[{"op":"scores","l":2,"a":[{"op":"key","l":2,"k":"billing"}]}]},{"op":"if","l":3,"a":[{"op":"binary","l":3,"k":"&&","a":[{"op":"binary","l":3,"k":"===","a":[{"op":"get","l":3,"k":"name","a":[{"op":"get","l":3,"k":"from","a":[{"op":"load","l":3,"k":"email"}]}]},{"op":"literal","l":3,"v":"Alice"}]},{"op":"binary","l":3,"k":"===","a":[{"op":"get","l":3,"k":"address","a":[{"op":"get","l":3,"k":"0","a":[{"op":"get","l":3,"k":"to","a":[{"op":"load","l":3,"k":"email"}]}]}]},{"op":"literal","l":3,"v":"hi@example.com"}]}]},{"op":"block","l":3,"a":[{"op":"if","l":4,"a":[{"op":"binary","l":4,"k":">=","a":[{"op":"get","l":4,"k":"billing","a":[{"op":"load","l":4,"k":"r"}]},{"op":"literal","l":4,"v":0.5}]},{"op":"action","l":4,"k":"junk","a":[{"op":"literal","l":4,"v":"billing"}]}],"p":[4,9,4,25]}]}],"p":[3,7,3,80]}]},"refs":[],"omens":{"billing":{"prompt":"Is this about a billing invoice?","type":"score","threshold":0.5,"onError":0}},"sites":[],"lists":[]}"##,
        ),
    ];

    /// `compileRitual`'s diagnostic for each source, and its message (`ritualErrors`).
    #[allow(clippy::type_complexity)]
    const GOLDEN_ERRORS: [(&str, [u32; 4], &str, Option<&str>, &str); 8] = [
        (
            r##"export default function route(email) { const u = "https://hooks.slack.com/services/T0/B0/XX"; }"##,
            [1, 59, 1, 84],
            r##"The source contains a credential or webhook URL."##,
            Some(r##"Create an endpoint with the URL and call it by name: endpoints.<name>(…)."##),
            r##"Line 1, column 59: The source contains a credential or webhook URL. Create an endpoint with the URL and call it by name: endpoints.<name>(…)."##,
        ),
        (
            r##"export default function route(email) { for (const x of []) {} }"##,
            [1, 40, 1, 62],
            r##"Loops are not available; a rule runs once per recipient within a fixed step budget."##,
            None,
            r##"Line 1, column 40: Loops are not available; a rule runs once per recipient within a fixed step budget."##,
        ),
        (
            r##"export default function route(email) { if (email.subject == "a") return }"##,
            [1, 44, 1, 64],
            r##"Use === instead of ==."##,
            Some(r##"Loose equality is not available."##),
            r##"Line 1, column 44: Use === instead of ==. Loose equality is not available."##,
        ),
        (
            r##"export default function route(email) { email.subjet }"##,
            [1, 46, 1, 52],
            r##"email has no field subjet."##,
            Some(r##"Did you mean email.subject?"##),
            r##"Line 1, column 46: email has no field subjet. Did you mean email.subject?"##,
        ),
        (
            r##"export default function route(email) { slack.alerts({ text: "hi" }) }"##,
            [1, 40, 1, 52],
            r##"Endpoints are called by name, whatever their type."##,
            Some(r##"Write endpoints.alerts({ text })."##),
            r##"Line 1, column 40: Endpoints are called by name, whatever their type. Write endpoints.alerts({ text })."##,
        ),
        (
            r##"export default function route(email) { /foo/g.test(email.subject) }"##,
            [1, 40, 1, 46],
            r##"Use a short RE2 pattern with flags i, m, s or u and no counted repeats such as {2,5}."##,
            None,
            r##"Line 1, column 40: Use a short RE2 pattern with flags i, m, s or u and no counted repeats such as {2,5}."##,
        ),
        (
            r##"export default function route(email) { let x = 1; }"##,
            [1, 40, 1, 50],
            r##"Use const, not let."##,
            Some(r##"Bindings cannot change after they are declared."##),
            r##"Line 1, column 40: Use const, not let. Bindings cannot change after they are declared."##,
        ),
        (
            r##"export default function route(email) { /a{2,5}/.test(email.subject) }"##,
            [1, 40, 1, 48],
            r##"Use a short RE2 pattern with flags i, m, s or u and no counted repeats such as {2,5}."##,
            None,
            r##"Line 1, column 40: Use a short RE2 pattern with flags i, m, s or u and no counted repeats such as {2,5}."##,
        ),
    ];

    fn compiled(source: &str) -> Program {
        lang::compile_ritual(source, false).unwrap()
    }

    fn stopped(source: &str) -> Stop {
        lang::compile_ritual(source, false).unwrap_err()
    }

    fn rule(body: &str) -> String {
        format!("export default function route(email, ctx) {{ {body} }}")
    }

    /// The actions a rule takes on a message, or its error.
    fn ran(source: &str, email: &Value) -> Result<Vec<String>, String> {
        let program = compiled(source);
        let runnable = Runnable {
            current: true,
            root: &program.root,
            refs: &program.refs,
        };
        let ctx = Value::from_json(&json!({ "junk": false }));
        let outcome = lang::run_ritual(
            &runnable,
            email,
            &ctx,
            &[],
            &[(String::from("vip"), vec![String::from("@acme.io")])],
            lang::RUN_STEPS,
            None,
            &mut Regexes::default(),
        );
        match outcome.error {
            Some(error) => Err(error),
            None => Ok(outcome.intents.iter().map(lang::Intent::json).collect()),
        }
    }

    fn message() -> Value {
        Value::from_json(&json!({
            "from": { "address": "a@acme.io", "name": null },
            "subject": "Re: Need refund",
            "headers": { "x-tag": ["  VIP  "] },
            "auth": { "fromVerified": true },
        }))
    }

    #[test]
    fn compiles_the_golden_rules() {
        for (source, ir) in GOLDEN_RULES {
            assert_eq!(compiled(source).json, ir);
        }
    }

    #[test]
    fn words_the_golden_errors() {
        for (source, span, message, hint, text) in GOLDEN_ERRORS {
            let Stop::Diag(diag) = stopped(source) else {
                panic!("no diagnostic for {source}");
            };
            assert_eq!(
                [diag.line, diag.column, diag.end_line, diag.end_column],
                span,
                "{source}"
            );
            assert_eq!(diag.message, message);
            assert_eq!(diag.hint.as_deref(), hint);
            assert_eq!(diag.text(), text);
        }
    }

    #[test]
    fn runs_the_golden_rule() {
        let program = compiled(GOLDEN_RULES[1].0);
        let email = Value::from_json(&json!({
            "from": { "address": "a@example.com" },
            "subject": "Need refund",
        }));
        let scores = vec![
            (String::from("refund"), Value::Num(0.85)),
            (String::from("urgent"), Value::Bool(true)),
        ];
        let mut timeline: Vec<Step> = Vec::new();
        let outcome = lang::run_ritual(
            &Runnable {
                current: true,
                root: &program.root,
                refs: &program.refs,
            },
            &email,
            &Value::from_json(&json!({})),
            &scores,
            &[],
            lang::RUN_STEPS,
            Some(&mut timeline),
            &mut Regexes::default(),
        );
        assert_eq!(outcome.error, None);
        assert_eq!((outcome.steps, outcome.bytes), (33, 80));
        assert_eq!(outcome.trace, vec![3, 4, 5, 6, 7]);
        let intents: Vec<String> = outcome.intents.iter().map(lang::Intent::json).collect();
        assert_eq!(
            intents.join(","),
            r##"{"op":"endpoint","ref":"endpoint:support-hook","body":{"text":"a@example.com: Need refund"}},{"op":"inbox.deliver","ref":"inbox:support"}"##
        );
        let steps: Vec<String> = timeline.iter().map(Step::json).collect();
        assert_eq!(
            steps.join(","),
            r##"{"kind":"decisions","line":3,"scores":{"refund":0.85,"urgent":true}},{"kind":"condition","line":4,"column":7,"endLine":4,"endColumn":34,"result":true},{"kind":"action","line":5,"op":"endpoint","ref":"endpoint:support-hook"},{"kind":"action","line":6,"op":"inbox.deliver","ref":"inbox:support"},{"kind":"return","line":7}"##
        );
    }

    #[test]
    fn leaves_what_only_acorn_or_re2_can_say() {
        for body in [
            "if ( }",
            "const caf\u{e9} = 1",
            r"/a\Bb/.test(email.subject)",
            "const n = 1_000",
            "label(`a` `b`)",
        ] {
            assert_eq!(stopped(&rule(body)), Stop::Unknown, "{body}");
        }
        // A rule saved before is not asked again.
        assert!(lang::compile_ritual(&rule(r"/a\Bb/.test(email.subject)"), true).is_ok());
    }

    #[test]
    fn refuses_what_typescript_refuses() {
        let said = |body: &str| match stopped(&rule(body)) {
            Stop::Diag(diag) => diag.text(),
            Stop::Unknown => String::from("unknown"),
        };
        assert_eq!(
            said("/a(?=b)/.test(email.subject)"),
            "Line 1, column 45: This pattern is not supported by RE2. Lookarounds and backreferences are not available."
        );
        assert_eq!(
            said("const a = 1; const a = 2"),
            "unknown",
            "a redeclaration is acorn's syntax error"
        );
        assert_eq!(
            said("email.subject = 1"),
            "Line 1, column 45: Bindings cannot change. Declare a new const instead."
        );
        assert_eq!(
            said("label(\"no spaces\")"),
            "Line 1, column 51: Labels use letters, digits, :, - and _ (up to 64)."
        );
        assert_eq!(
            said("lists.has(\"vip\")"),
            "Line 1, column 45: lists.has() takes 2 arguments; got 1. Signature: lists.has(list: string, value: string)"
        );
        assert_eq!(
            said("email.to.first"),
            "Line 1, column 54: email.to has no field first. Fields: length, [index]."
        );
        let big = format!(
            "export default function route(email) {{ }}{}",
            " ".repeat(65_536)
        );
        assert_eq!(
            stopped(&big),
            Stop::Diag(Box::new(Diag {
                line: 1,
                column: 1,
                end_line: 1,
                end_column: 1,
                message: String::from("Source exceeds 64 KiB."),
                hint: None,
            }))
        );
    }

    #[test]
    fn runs_builtins_as_javascript_does() {
        let email = message();
        assert_eq!(
            ran(
                &rule(
                    r#"if (/^re:\s/i.test(email.subject) && lists.has("vip", email.from.address)) label(email.headers.get("x-tag").trim().toLowerCase())"#
                ),
                &email
            ),
            Ok(vec![String::from(r#"{"op":"label","value":"vip"}"#)])
        );
        assert_eq!(
            ran(
                &rule(
                    r#"if (addr.matches(email.from.address, "*@ACME.io") && email.subject.length === 15) junk(text.snippet(email.subject, 2) + 1)"#
                ),
                &email
            ),
            Ok(vec![String::from(r#"{"op":"junk","value":"Re1"}"#)])
        );
        assert_eq!(
            ran(
                &rule(r#"allow(); block(email.from.name ?? "nobody")"#),
                &email
            ),
            Ok(vec![
                String::from(r#"{"op":"allow"}"#),
                String::from(r#"{"op":"block","value":"nobody"}"#)
            ])
        );
        assert_eq!(
            ran(&rule("label(email.from)"), &email),
            Err(String::from("Line 1: Invalid label"))
        );
        assert_eq!(
            ran(&rule("if (email.from > 1) drop()"), &email),
            Err(String::from("Line 1: Expected scalars"))
        );
    }

    #[test]
    fn reads_a_plain_pasted_message() {
        let mime = "From: Ana <ana@example.org>\r\nTo: a@x.io, B@Y.io\r\nSubject:  two  words \r\nX-Tag: v1\r\nX-Tag: v2\r\nList-Id: <l.example>\r\n\r\nLine one\r\nsee https://example.com/a?b=1.";
        let message = pasted(mime).unwrap();
        assert_eq!(
            message.from,
            Some((Some(String::from("Ana")), String::from("ana@example.org")))
        );
        assert_eq!(
            message.to,
            vec![
                (None, String::from("a@x.io")),
                (None, String::from("b@y.io"))
            ]
        );
        assert_eq!(message.subject, "two  words");
        assert_eq!(message.text, "Line one\nsee https://example.com/a?b=1.\n");
        assert_eq!(message.size, mime.len());
        let email = email_value(
            &message,
            &[String::from("a@x.io")],
            "2026-01-01T00:00:00.000Z",
            None,
        )
        .unwrap();
        assert_eq!(
            email.get("visibleText").json(),
            r#""Line one\nsee https://example.com/a?b=1.""#
        );
        assert_eq!(
            email.get("links").json(),
            r#"[{"text":"https://example.com/a?b=1","href":"https://example.com/a?b=1","mismatch":false}]"#
        );
        assert_eq!(email.get("headers").get("x-tag").json(), r#"["v1","v2"]"#);
        assert_eq!(
            email.get("flags").json(),
            r#"{"automated":false,"autoReply":false,"bulk":true,"listId":"<l.example>","forwardHops":0,"baneHops":0}"#
        );
        assert_eq!(
            email.get("from").json(),
            r#"{"name":"Ana","address":"ana@example.org","local":"ana","domain":"example.org"}"#
        );
        assert_eq!(pasted("Subject: s").unwrap().text, "");
        assert_eq!(pasted("Subject: s\r\n\r\n").unwrap().text, "");
        for other in [
            "Subject: =?utf-8?q?hi?=\r\n\r\nx",
            "Subject: a\r\n folded\r\n\r\nx",
            "From: \"Ana B\" <ana@example.org>\r\n\r\nx",
            "Content-Type: multipart/mixed; boundary=b\r\n\r\nx",
            "Content-Transfer-Encoding: base64\r\n\r\neA==",
            "Subject: caf\u{e9}\r\n\r\nx",
            "To: a@x.io\r\nTo: b@x.io\r\n\r\nx",
            "\r\nbody only",
        ] {
            assert!(pasted(other).is_none(), "{other}");
        }
    }

    #[test]
    fn reads_addresses_as_zod_does() {
        for address in [
            "a@b.co",
            "a.b+c@sub.example.org",
            "o'neil@x.io",
            "A_1-@X-1.Example",
        ] {
            assert!(zod_email(address), "{address}");
        }
        for address in [
            "a@b",
            ".a@b.co",
            "a.@b.co",
            "a..b@b.co",
            "a'@b.co",
            "a@-b.co",
            "a@b.c",
            "a b@b.co",
            "a@b@c.co",
            "@b.co",
            "a@b.co.",
        ] {
            assert!(!zod_email(address), "{address}");
        }
    }

    fn test_settings() -> Owned {
        let env = |k: &str| match k {
            "NIGHTMAIL_TS_UPSTREAM" => Some("http://127.0.0.1:8787".into()),
            "DATABASE_URL" => Some("postgres://localhost/db".into()),
            "PUBLIC_URL" => Some("https://nightmail.dev".into()),
            _ => None,
        };
        crate::config::Config::load(env).unwrap().owned.unwrap()
    }

    #[test]
    fn owns_only_the_test_shapes_it_reads() {
        let command = |body: &str| test_command(body.as_bytes());
        assert!(command(r#"{"mime":"To: a@x.io\r\n\r\nhi","evaluateDecisions":true}"#).is_none());
        assert!(command(r#"{"messageId":"msg_1"}"#).is_none());
        assert!(command(r#"{"mime":"To: a@x.io\r\n\r\nhi","to":["not an address"]}"#).is_none());
        assert!(command(r#"{"mime":"To: a@x.io\r\n\r\nhi","scores":{"q":2}}"#).is_none());
        assert!(matches!(
            command("{}"),
            Some(Command::TestRefused {
                code: "INVALID_TEST",
                message: "Supply messageId or mime."
            })
        ));

        // MIME parsing and draft compilation are deferred until after auth (prepare_dry).
        let post = |body: &str| match command(body) {
            Some(Command::Test(input)) => prepare_dry(*input),
            other => panic!("expected Command::Test for {body}, got {other:?}"),
        };
        assert!(post(r#"{"mime":"To: a@x.io\r\n\r\nhi","config":{"rules":[{"key":"r","source":"export default"}]}}"#).is_none());
        // Draft configs containing any regex (even a simple RE2-compatible one) pass through uncharged.
        assert!(post(r#"{"mime":"To: a@x.io\r\n\r\nhi","config":{"rules":[{"key":"r","source":"export default function route(email) { if (/refund/i.test(email.subject)) junk() }"}]}}"#).is_none());
        assert!(post(r#"{"mime":"To: a@x.io\r\n\r\nhi","config":{"rules":[{"key":"r","source":"export default function route(email) { if (/^[a-z]+$/.test(email.subject)) junk() }"}]}}"#).is_none());
        assert!(post(r#"{"mime":"Content-Type: multipart/mixed; boundary=b\r\n\r\nx"}"#).is_none());
        assert!(matches!(
            post(r#"{"mime":"Subject: none\r\n\r\nhi"}"#),
            Some(PreparedTest::Refused {
                code: "INVALID_TEST",
                message: "Supply 1–100 envelope recipients."
            })
        ));
        let Some(PreparedTest::Ready(dry)) = post(
            r#"{"mime":"To: a@x.io\r\nCc: c@x.io\r\n\r\nhi","scores":{"Is it?":0.5},"config":{"rules":[{"key":"r","source":"export default function route(email) { junk() }"}],"senderLists":{"b":[],"2":["A@X.io"],"a":[]}}}"#,
        ) else {
            panic!("not owned");
        };
        assert_eq!(
            dry.recipients,
            vec![String::from("a@x.io"), String::from("c@x.io")]
        );
        assert_eq!(dry.scores, vec![(String::from("Is it?"), 0.5)]);
        let (config, programs) = dry.draft.as_ref().unwrap();
        assert_eq!(programs.len(), 1);
        assert_eq!(
            lists_json(&config.sender_lists),
            r#"{"2":["a@x.io"],"b":[],"a":[]}"#
        );
    }

    #[test]
    fn owns_only_the_rules_it_compiles() {
        let good = r#"{"key":"r","source":"export default function route(email) { junk() }"}"#;
        let with_regex = r#"{"key":"r","source":"export default function route(email) { if (/refund/i.test(email.subject)) junk() }"}"#;
        let Some(Command::Check(check)) = check_command(with_regex.as_bytes()) else {
            panic!("expected Command::Check");
        };
        assert!(matches!(compile_check(&check.source), Some(Ok(_))));
        let Some(Command::Save(save)) =
            save_command(String::from("r"), with_regex.as_bytes(), None)
        else {
            panic!("expected Command::Save");
        };
        assert!(lang::compile_ritual(&save.rule.source, false).is_ok());
        assert!(matches!(
            save_command(String::from("r"), good.as_bytes(), Some("\"3\"")),
            Some(Command::Save(save)) if save.rule.key == "r" && save.if_match.as_deref() == Some("\"3\"")
        ));
        // The handler refuses a key that is not the URL's before it reads the rule.
        assert!(matches!(
            save_command(String::from("other"), good.as_bytes(), None),
            Some(Command::Save(save)) if save.rule.key != save.key
        ));
        let bad = r#"{"key":"r","source":"export default function route(email) { let a = 1 }"}"#;
        let Some(Command::Save(bad_save)) = save_command(String::from("r"), bad.as_bytes(), None)
        else {
            panic!("expected structurally valid Command::Save");
        };
        assert!(lang::compile_ritual(&bad_save.rule.source, false).is_err());
        let Some(Command::Check(bad_check)) =
            check_command(bad.replace("\"key\":\"r\",", "").as_bytes())
        else {
            panic!("expected structurally valid Command::Check");
        };
        assert_eq!(bad_check.key, "draft");
        assert!(matches!(compile_check(&bad_check.source), Some(Err(_))));
        let Some(Command::Check(syntax_err)) =
            check_command(br#"{"source":"export default function ("}"#)
        else {
            panic!("prepare must defer syntax errors until after auth");
        };
        assert!(compile_check(&syntax_err.source).is_none());
        assert!(check_command(br#"{"source":"","extra":1}"#).is_none());
    }

    #[test]
    fn prepare_defers_parsing_for_deep_new_and_invalid_syntax() {
        let settings = test_settings();
        let deep_new = "new ".repeat(3_000);
        let check_deep = serde_json::to_vec(&json!({ "source": deep_new })).unwrap();
        let save_deep = serde_json::to_vec(&json!({ "key": "x", "source": deep_new })).unwrap();
        let test_deep = serde_json::to_vec(&json!({
            "mime": "To: a@x.io\r\n\r\nhi",
            "config": { "rules": [{ "key": "x", "source": deep_new }] }
        }))
        .unwrap();

        assert!(matches!(
            prepare(RulesR7Target::CheckRule, &check_deep, None, &settings),
            Some(Command::Check(_))
        ));
        assert!(matches!(
            prepare(
                RulesR7Target::SaveRule(String::from("x")),
                &save_deep,
                None,
                &settings
            ),
            Some(Command::Save(_))
        ));
        assert!(matches!(
            prepare(RulesR7Target::TestRules, &test_deep, None, &settings),
            Some(Command::Test(_))
        ));

        let bad_syntax = "export default function ( {";
        let check_bad = serde_json::to_vec(&json!({ "source": bad_syntax })).unwrap();
        let save_bad = serde_json::to_vec(&json!({ "key": "x", "source": bad_syntax })).unwrap();
        let test_bad = serde_json::to_vec(&json!({
            "mime": "not plain\r\n folded",
            "config": { "rules": [{ "key": "x", "source": bad_syntax }] }
        }))
        .unwrap();
        assert!(matches!(
            prepare(RulesR7Target::CheckRule, &check_bad, None, &settings),
            Some(Command::Check(_))
        ));
        assert!(matches!(
            prepare(
                RulesR7Target::SaveRule(String::from("x")),
                &save_bad,
                None,
                &settings
            ),
            Some(Command::Save(_))
        ));
        assert!(matches!(
            prepare(RulesR7Target::TestRules, &test_bad, None, &settings),
            Some(Command::Test(_))
        ));

        // Body length limits and serde_json's default 128-level recursion cap remain enforced.
        let oversized_source = vec![b' '; MAX_RULE_SOURCE_BODY + 1];
        assert!(prepare(RulesR7Target::CheckRule, &oversized_source, None, &settings).is_none());
        assert!(
            prepare(
                RulesR7Target::SaveRule(String::from("x")),
                &oversized_source,
                None,
                &settings
            )
            .is_none()
        );
        let oversized_test = vec![b' '; MAX_RULE_TEST_BODY + 1];
        assert!(prepare(RulesR7Target::TestRules, &oversized_test, None, &settings).is_none());
        let nested_json = format!(
            r#"{{"source":"a","x":{}{}}}"#,
            "[".repeat(140),
            "]".repeat(140)
        );
        assert!(
            prepare(
                RulesR7Target::CheckRule,
                nested_json.as_bytes(),
                None,
                &settings
            )
            .is_none()
        );
    }

    #[test]
    fn adversarial_recursion_survives_small_stack() {
        let run_suite = || {
            let repeated = [
                "new ",
                "function(){",
                "function f(){",
                "(function(){",
                "new function(){",
                "if(1){}else ",
                "for(;;) ",
                "if(1)",
                "while(1)",
                "for(;;)",
                "(",
                "[",
                "{a:",
                "!",
                "1?2:",
                "a.",
                "a[0]",
                "a=",
                "x=>",
                "do ",
                "try{",
                "switch(1){case 1:",
                "`${",
                "a[",
                "a(",
                "typeof ",
                "delete ",
                "{",
                "const x=",
            ];
            for pattern in repeated {
                let full = pattern.repeat(8_000);
                assert_eq!(
                    lang::parse_only(&full),
                    Err(Stop::Unknown),
                    "parse {pattern}"
                );
                assert_eq!(
                    lang::parse_only(&rule(&full)),
                    Err(Stop::Unknown),
                    "parse in fn {pattern}"
                );
                assert!(
                    lang::compile_ritual(&full, false).is_err(),
                    "compile {pattern}"
                );
                let under = (65_000 / pattern.len()).min(8_000);
                let bounded = pattern.repeat(under);
                assert_eq!(
                    lang::compile_ritual(&bounded, false),
                    Err(Stop::Unknown),
                    "compile bounded {pattern}"
                );
                assert_eq!(
                    lang::compile_ritual(&rule(&bounded), false),
                    Err(Stop::Unknown),
                    "compile bounded in fn {pattern}"
                );
            }
            for suffix in [".a", "[0]", "()"] {
                let chain = format!("a{}", suffix.repeat(8_000));
                assert_eq!(
                    lang::parse_only(&chain),
                    Err(Stop::Unknown),
                    "chain {suffix}"
                );
                let under = (65_000 / suffix.len()).min(8_000);
                let bounded = format!("a{}", suffix.repeat(under));
                assert_eq!(
                    lang::compile_ritual(&bounded, false),
                    Err(Stop::Unknown),
                    "compile chain {suffix}"
                );
            }
            // Iterative parser chains (links <= 256) that reach Compiler::compile / Compiler::call depth.
            let trims_100 = rule(&format!("email.subject{}", ".trim()".repeat(100)));
            assert!(matches!(
                lang::compile_ritual(&trims_100, false),
                Err(Stop::Diag(_))
            ));
            let trims_200 = rule(&format!("email.subject{}", ".trim()".repeat(200)));
            assert_eq!(lang::compile_ritual(&trims_200, false), Err(Stop::Unknown));
            let adds = rule(&format!("1{}", "+1".repeat(200)));
            assert!(matches!(
                lang::compile_ritual(&adds, false),
                Err(Stop::Diag(_))
            ));
            let members = rule(&format!("email.headers{}", "[\"x\"]".repeat(200)));
            assert!(matches!(
                lang::compile_ritual(&members, false),
                Err(Stop::Diag(_))
            ));

            // Deep Inst trees (constructed and dropped iteratively) are capped in has_regex, write_at, and VM.
            for (op, key, two_args) in [(Op::Not, None, false), (Op::Binary, Some("&&"), true)] {
                let mut deep = Inst::new(Op::Literal, 1);
                for _ in 0..500 {
                    let mut parent = Inst::new(op, 1);
                    parent.k = key.map(str::to_owned);
                    parent.a = Some(if two_args {
                        vec![deep, Inst::new(Op::Literal, 1)]
                    } else {
                        vec![deep]
                    });
                    deep = parent;
                }
                assert!(lang::has_regex(&deep, 0));
                let mut out = String::new();
                assert_eq!(deep.write_at(&mut out, 0), Err(Stop::Unknown));
                let outcome = lang::run_ritual(
                    &Runnable {
                        current: true,
                        root: &deep,
                        refs: &[],
                    },
                    &Value::record(Vec::new()),
                    &Value::record(Vec::new()),
                    &[],
                    &[],
                    lang::RUN_STEPS,
                    None,
                    &mut Regexes::default(),
                );
                assert_eq!(
                    outcome.error.as_deref(),
                    Some("Line 1: Invalid instruction")
                );
                let mut stack = vec![deep];
                while let Some(mut node) = stack.pop() {
                    if let Some(children) = node.a.take() {
                        stack.extend(children);
                    }
                }
            }

            // Parser depth guard still returns to 0 across sibling expressions after errors and valid rules.
            for (source, ir) in GOLDEN_RULES {
                assert_eq!(compiled(source).json, ir);
            }
        };

        for stack_bytes in [2 * 1024 * 1024, 1024 * 1024] {
            std::thread::Builder::new()
                .name(format!("rules-r7-stack-{stack_bytes}"))
                .stack_size(stack_bytes)
                .spawn(run_suite)
                .expect("spawn stack-bounded test thread")
                .join()
                .expect("adversarial recursion thread must not overflow stack or panic");
        }
    }

    #[tokio::test]
    async fn run_compile_executes_off_worker_thread() {
        let source = GOLDEN_RULES[0].0.to_owned();
        let compiled = run_compile(move || lang::compile_ritual(&source, false)).await;
        assert!(matches!(compiled, Some(Ok(p)) if p.json == GOLDEN_RULES[0].1));

        let deep = "new ".repeat(8_000);
        let rejected = run_compile(move || lang::compile_ritual(&deep, false)).await;
        assert_eq!(rejected, Some(Err(Stop::Unknown)));
    }

    #[test]
    fn routes_a_message_through_its_rules() {
        let program = compiled(
            "export default function route(email) { label(\"seen\"); endpoints.crm({ subject: email.subject }) }",
        );
        let input = format!(
            r#"{{"version":3,"legacy":false,"hosts":{{"x.io":{{"default":"store","patterns":[]}}}},"exact":null,"owners":{{"a@x.io":{{"id":"mbx_1","public":false}}}},"boxes":{{"mbx_1":{{"kept":true,"dmarc":false,"created":"2026-01-01T00:00:00+00:00","expires":null,"deleteAfter":null}}}},"hooks":{{"whk_1":"skip"}},"programs":{{"rituals":{{"tag":{}}},"attachments":[{{"ritual":"tag","target":"mbx_1","continue":false}}],"senderLists":{{}},"evaluateDomains":[],"evaluateRoutes":[],"refs":{{"endpoint:crm":"whk_1"}},"types":{{"endpoint:crm":"webhook"}},"owners":{{}}}}}}"#,
            program.json
        );
        let input: RouteInput = serde_json::from_str(&input).unwrap();
        let plan = plan_of(&input.programs);
        let recipients = vec![String::from("a@x.io")];
        let received = "2026-06-01T00:00:00.000Z";
        let message = pasted("From: b@y.io\r\nTo: a@x.io\r\nSubject: Hi\r\n\r\nHello").unwrap();
        let email = email_value(&message, &recipients, received, None).unwrap();
        let tested = run_rules(
            &input,
            &plan,
            &email,
            &recipients,
            &[],
            received,
            1_800_000_000_000,
        )
        .map_err(|_| "failed")
        .unwrap();
        assert_eq!(tested.recipients.len(), 1);
        assert_eq!(
            routed_json(&tested.recipients[0], tested.decisions.first(), &[]),
            r#"{"address":"a@x.io","tier":"address","route":null,"inboxes":["mbx_1"],"webhooks":["whk_1"],"dropped":false,"labels":["seen"],"actions":{"whk_1":[{"actionId":"msg_preview:3:ritual:tag:1:a@x.io","body":{"subject":"Hi"}}]},"bodies":{"whk_1":{"subject":"Hi"}},"added":[],"junk":false,"domainDefault":"store","warnings":[]}"#
        );
        assert_eq!(tested.trace.len(), 1);
        assert!(tested.trace[0].starts_with(
            r#"{"recipient":"a@x.io","kind":"rule","key":"tag","scores":{},"steps":"#
        ));
        assert!(tested.trace[0].ends_with(
            r#""lines":[1,1],"error":null,"actions":[{"op":"label","value":"seen"},{"op":"endpoint","ref":"endpoint:crm","body":{"subject":"Hi"}}],"timeline":[{"kind":"action","line":1,"op":"label","value":"seen"},{"kind":"action","line":1,"op":"endpoint","ref":"endpoint:crm"}]}"#
        ));
        assert_eq!(tested.steps, 10);
    }

    #[test]
    fn names_each_statement_once() {
        let all = statements();
        assert_eq!(all.len(), 9);
        let mut names = std::collections::HashSet::new();
        for statement in all {
            assert!(
                statement.name.starts_with("write_w1g_"),
                "{}",
                statement.name
            );
            assert!(names.insert(statement.name), "duplicate {}", statement.name);
            for n in 1..=statement.params.len() {
                assert!(
                    statement.sql.contains(&format!("${n}")),
                    "{} misses ${n}",
                    statement.name
                );
            }
        }
    }

    #[test]
    fn probe_statements_enforce_admin_scope_budget_and_no_false_gate() {
        assert!(
            statements()
                .iter()
                .any(|statement| statement.name == GATE_AUTH_PROBE.name)
        );
        let auth_sql = GATE_AUTH_PROBE.sql;
        assert!(
            auth_sql.contains("THEN coalesce(( false ), false)"),
            "{}",
            GATE_AUTH_PROBE.name
        );
        for required in [
            "credential.workspace_id",
            "NOT credential.ended",
            "credential.sender_id IS NULL",
            "credential.grant_id IS NULL",
            "jsonb_array_length(credential.domains) = 0",
            "credential.permissions ? 'manage'",
            "credential.max_requests > 0",
            "api_request_budgets",
            "b.used >= credential.max_requests",
            "AS allow_parse",
        ] {
            assert!(
                auth_sql.contains(required),
                "{} missing {required}",
                GATE_AUTH_PROBE.name
            );
        }
        let save_sql = GATE_SAVE_PROBE.sql;
        assert!(
            !save_sql.contains("coalesce(( false ),"),
            "{}",
            GATE_SAVE_PROBE.name
        );
        for required in [
            "credential.workspace_id",
            "NOT coalesce(gate.ok, false)",
            "NOT credential.ended",
            "credential.sender_id IS NULL",
            "credential.grant_id IS NULL",
            "jsonb_array_length(credential.domains) = 0",
            "credential.permissions ? 'manage'",
            "api_request_budgets",
            "4194304",
        ] {
            assert!(
                save_sql.contains(required),
                "{} missing {required}",
                GATE_SAVE_PROBE.name
            );
        }
        let test_sql = GATE_TEST.sql;
        assert!(
            !test_sql.contains("coalesce(( false ),"),
            "{}",
            GATE_TEST.name
        );
        for required in [
            "credential.workspace_id",
            r#"c.programs::text LIKE '%"regex"%'"#,
            "SELECT true AS gated",
        ] {
            assert!(
                test_sql.contains(required),
                "{} missing {required}",
                GATE_TEST.name
            );
        }
    }

    #[test]
    fn untranslatable_saved_regex_is_rejected_not_run_as_unicode() {
        for (pattern, flags, expected) in [
            ("refund", "i", true),
            (r"\d+\s+\w+", "", true),
            (r"\bhi\b", "ms", true),
            (r"a\Bb", "", false),
            (r"\d{2,4}", "", false),
            ("(?<name>a)", "", false),
            ("a(?=b)", "", false),
            ("abc", "g", false),
            (r"\012", "", false),
        ] {
            assert_eq!(
                lang::regex_supported(pattern, flags),
                expected,
                "/{pattern}/{flags}"
            );
        }
        // Any saved program containing Op::Regex (translatable or not) fails plan_has_no_regex so testRules
        // hands off to TypeScript (or fails with 503 DATABASE_CONFLICT on a concurrent save race).
        let raw = json!({
            "rituals": {
                "legacy": {
                    "v": 1,
                    "root": {
                        "op": "if",
                        "l": 1,
                        "a": [
                            { "op": "regex", "l": 1, "k": "", "v": r"a\Bb", "a": [{ "op": "literal", "l": 1, "v": "axb" }] },
                            { "op": "action", "l": 1, "k": "label", "a": [{ "op": "literal", "l": 1, "v": "hit" }] }
                        ]
                    }
                }
            }
        });
        assert!(!plan_has_no_regex(&plan_of(&raw)));
        let compiled = compiled_of(&raw["rituals"]["legacy"]);
        let runnable = Runnable {
            current: compiled.current,
            root: &compiled.root,
            refs: &compiled.refs,
        };
        let outcome = lang::run_ritual(
            &runnable,
            &Value::record(Vec::new()),
            &Value::record(Vec::new()),
            &[],
            &[],
            lang::RUN_STEPS,
            None,
            &mut Regexes::default(),
        );
        assert!(outcome.error.is_some());
        assert!(outcome.intents.is_empty());

        // Translatable saved regex is also excluded from testRules, and if run directly in the VM still uses
        // ASCII \d (does not match Arabic-Indic digits).
        let ok_raw = json!({
            "rituals": {
                "ascii": {
                    "v": 1,
                    "root": {
                        "op": "if",
                        "l": 1,
                        "a": [
                            { "op": "regex", "l": 1, "k": "", "v": r"\d+", "a": [{ "op": "literal", "l": 1, "v": "\u{0661}\u{0662}" }] },
                            { "op": "action", "l": 1, "k": "label", "a": [{ "op": "literal", "l": 1, "v": "hit" }] }
                        ]
                    }
                }
            }
        });
        assert!(!plan_has_no_regex(&plan_of(&ok_raw)));
        let plain = json!({
            "rituals": {
                "plain": {
                    "v": 1,
                    "root": { "op": "action", "l": 1, "k": "junk", "a": [] }
                }
            }
        });
        assert!(plan_has_no_regex(&plan_of(&plain)));
        let compiled_ok = compiled_of(&ok_raw["rituals"]["ascii"]);
        let outcome_ok = lang::run_ritual(
            &Runnable {
                current: compiled_ok.current,
                root: &compiled_ok.root,
                refs: &compiled_ok.refs,
            },
            &Value::record(Vec::new()),
            &Value::record(Vec::new()),
            &[],
            &[],
            lang::RUN_STEPS,
            None,
            &mut Regexes::default(),
        );
        assert_eq!(outcome_ok.error, None);
        assert!(outcome_ok.intents.is_empty());
    }

    #[test]
    fn loose_text_and_to_number_bound_shared_nested_lists_and_preserve_small_values() {
        let mut budget = lang::StepBudget::new(lang::RUN_STEPS, None);
        assert_eq!(
            lang::to_number(
                &Value::list(vec![Value::list(vec![Value::list(vec![Value::Num(42.0)])])]),
                &mut budget,
            ),
            Ok(42.0)
        );
        assert!(
            lang::to_number(
                &Value::list(vec![Value::Num(1.0), Value::Num(2.0)]),
                &mut budget,
            )
            .unwrap()
            .is_nan()
        );
        assert_eq!(
            lang::to_number(&Value::list(vec![Value::Null]), &mut budget),
            Ok(0.0)
        );
        assert_eq!(
            lang::to_number(&Value::list(Vec::new()), &mut budget),
            Ok(0.0)
        );
        assert_eq!(
            ran(
                &rule(r#"label(text.snippet("hello", [[["3"]]]))"#),
                &message()
            ),
            Ok(vec![String::from(r#"{"op":"label","value":"hel"}"#)])
        );

        // Shared nested list DAG (fan-out 13, depth 13): previously expanded to > 1.5 GiB.
        let mut dag = Value::list(vec![Value::text("x"); 13]);
        for _ in 0..13 {
            dag = Value::list(vec![dag.clone(); 13]);
        }
        let started = std::time::Instant::now();
        let mut loose_budget = lang::StepBudget::new(lang::RUN_STEPS, None);
        let loose_err = lang::loose_text(&dag, &mut loose_budget).unwrap_err();
        assert!(
            matches!(
                loose_err,
                lang::VmErr::Fault(ref msg)
                    if msg == "Step budget exceeded" || msg == "String limit"
            ),
            "unexpected loose_text error: {loose_err:?}"
        );
        let mut num_budget = lang::StepBudget::new(lang::RUN_STEPS, None);
        let num_err = lang::to_number(&dag, &mut num_budget).unwrap_err();
        assert!(
            matches!(
                num_err,
                lang::VmErr::Fault(ref msg)
                    if msg == "Step budget exceeded" || msg == "String limit"
            ),
            "unexpected to_number error: {num_err:?}"
        );

        // Also exercise the string-byte cap before the step budget runs out (large leaf strings).
        let big_leaf = Value::text(&"a".repeat(32_768));
        let three = Value::list(vec![big_leaf.clone(), big_leaf.clone(), big_leaf]);
        let mut cap_budget = lang::StepBudget::new(lang::RUN_STEPS, None);
        assert_eq!(
            lang::loose_text(&three, &mut cap_budget),
            Err(lang::VmErr::Fault(std::borrow::Cow::Borrowed(
                "String limit"
            )))
        );

        // Full compiled rule dry run passing the K=13 shared DAG (both a7 and a13) to text.snippet.
        let mut lines7 = vec![format!("const a0 = [{}];", vec!["\"x\""; 13].join(","))];
        for level in 1..=7 {
            let prev = format!("a{}", level - 1);
            lines7.push(format!(
                "const a{level} = [{}];",
                vec![prev.as_str(); 13].join(",")
            ));
        }
        lines7.push("text.snippet(\"hello\", a7);".to_owned());
        let err7 = ran(&rule(&lines7.join(" ")), &message()).unwrap_err();
        assert!(
            err7.contains("Step budget exceeded") || err7.contains("String limit"),
            "unexpected a7 rule error: {err7}"
        );

        let mut lines = vec![format!("const a0 = [{}];", vec!["\"x\""; 13].join(","))];
        for level in 1..=13 {
            let prev = format!("a{}", level - 1);
            lines.push(format!(
                "const a{level} = [{}];",
                vec![prev.as_str(); 13].join(",")
            ));
        }
        lines.push("text.snippet(\"hello\", a13);".to_owned());
        let src = rule(&lines.join(" "));
        let err = ran(&src, &message()).unwrap_err();
        assert!(
            err.contains("Step budget exceeded") || err.contains("String limit"),
            "unexpected rule error: {err}"
        );

        // Narrower width-2 DAG repeated 13+ times stays well under budget and finishes cleanly.
        let mut narrow_lines = vec![String::from("const n0 = [\"x\", \"x\"];")];
        for level in 1..=14 {
            narrow_lines.push(format!(
                "const n{level} = [n{}, n{}];",
                level - 1,
                level - 1
            ));
        }
        narrow_lines.push("text.snippet(\"hello\", n14);".to_owned());
        assert_eq!(ran(&rule(&narrow_lines.join(" ")), &message()), Ok(vec![]));

        // Cooperative cancellation aborts loose_text immediately.
        let cancelled = RunControl::bounded(
            std::time::Instant::now() + Duration::from_secs(10),
            Arc::new(AtomicBool::new(true)),
        );
        let mut cancel_budget = lang::StepBudget::new(lang::RUN_STEPS, Some(&cancelled));
        assert_eq!(
            lang::loose_text(&dag, &mut cancel_budget),
            Err(lang::VmErr::Cancelled)
        );
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "nested list checks took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn plain_links_trims_trailing_delimiters_in_linear_time() {
        let extract = |text: &str| -> Vec<String> {
            plain_links(text, None)
                .unwrap()
                .into_iter()
                .map(|item| match item.get("text") {
                    Value::Str(s) => s.to_string(),
                    other => panic!("expected text, got {other:?}"),
                })
                .collect()
        };
        assert_eq!(
            extract("(https://example.com/a_(b))"),
            vec!["https://example.com/a_(b)"]
        );
        assert_eq!(
            extract("[https://example.com/x[1]]] {https://example.com/y{2}}}"),
            vec!["https://example.com/x[1]", "https://example.com/y{2}"]
        );
        assert_eq!(
            extract("https://example.com/path))),"),
            vec!["https://example.com/path"]
        );

        let huge_parens = format!("https://example.com/{}", ")".repeat(64_000));
        let huge_brackets = format!("https://example.com/{}", "]".repeat(64_000));
        let huge_braces = format!("https://example.com/{}", "}".repeat(64_000));
        let started = std::time::Instant::now();
        assert_eq!(extract(&huge_parens), vec!["https://example.com/"]);
        assert_eq!(extract(&huge_brackets), vec!["https://example.com/"]);
        assert_eq!(extract(&huge_braces), vec!["https://example.com/"]);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "plain_links on 3x64k delimiters took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn workspace_slots_reject_same_workspace_allow_others_and_clean_up_on_panic() {
        let slots = WorkspaceSlots::new();
        assert_eq!(slots.len(), 0);
        let ws1_a = slots.try_acquire("ws_1").unwrap();
        let ws1_b = slots.try_acquire("ws_1").unwrap();
        assert_eq!(slots.len(), 1);
        assert!(slots.try_acquire("ws_1").is_none());
        let ws2 = slots.try_acquire("ws_2").unwrap();
        assert_eq!(slots.len(), 2);
        drop(ws1_a);
        assert_eq!(slots.len(), 2);
        let ws1_c = slots.try_acquire("ws_1").unwrap();
        assert!(slots.try_acquire("ws_1").is_none());
        drop(ws2);
        assert_eq!(slots.len(), 1);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = ws1_b;
            panic!("boom");
        }));
        assert!(panicked.is_err());
        assert_eq!(slots.len(), 1);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = ws1_c;
            panic!("boom");
        }));
        assert!(panicked.is_err());
        assert_eq!(slots.len(), 0);
        assert!(slots.try_acquire("ws_1").is_some());

        // Map cap rejects new workspaces once full while keeping existing workspaces usable.
        let capped = WorkspaceSlots::with_limits(PER_WORKSPACE, 2);
        let a1 = capped.try_acquire("ws_a").unwrap();
        let b1 = capped.try_acquire("ws_b").unwrap();
        assert!(capped.try_acquire("ws_c").is_none());
        let a2 = capped.try_acquire("ws_a").unwrap();
        assert!(capped.try_acquire("ws_a").is_none());
        drop(b1);
        assert_eq!(capped.len(), 1);
        let c1 = capped.try_acquire("ws_c").unwrap();
        drop((a1, a2, c1));
        assert_eq!(capped.len(), 0);
    }

    #[tokio::test]
    async fn run_bounded_enforces_deadline_and_cancel_on_drop() {
        let slots = WorkspaceSlots::new();
        let global = Arc::new(Semaphore::new(1));

        // Inner deadline trips cleanly and returns RULE_TEST_TIMEOUT.
        let slot = slots.try_acquire("ws_a").unwrap();
        let err = run_bounded::<(), _>(
            slot,
            &global,
            Duration::from_millis(50),
            Duration::from_millis(10),
            Duration::from_millis(500),
            |control| {
                while !control.check() {
                    std::hint::spin_loop();
                }
                Err(rule_test_timeout())
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "RULE_TEST_TIMEOUT");
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(slots.len(), 0);

        // Dropping the caller future triggers CancelOnDrop and cancels the blocking worker.
        let observed_cancel = Arc::new(AtomicBool::new(false));
        let observed_clone = Arc::clone(&observed_cancel);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let slot = slots.try_acquire("ws_b").unwrap();
        let worker_global = Arc::clone(&global);
        let handle = tokio::spawn(async move {
            run_bounded::<(), _>(
                slot,
                &worker_global,
                Duration::from_millis(50),
                Duration::from_secs(5),
                Duration::from_secs(5),
                move |control| {
                    started_tx.send(()).unwrap();
                    while !control.check_now() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    observed_clone.store(true, Ordering::Relaxed);
                    done_tx.send(()).unwrap();
                    Err(rule_test_timeout())
                },
            )
            .await
        });
        started_rx.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), done_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(observed_cancel.load(Ordering::Relaxed));

        // Wait briefly for the blocking closure's RAII guards to finish dropping.
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while slots.len() > 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(slots.len(), 0);

        // Global slot contention returns 503 Retry-After: 1 and releases the workspace slot.
        let _held = Arc::clone(&global).acquire_owned().await.unwrap();
        let slot = slots.try_acquire("ws_c").unwrap();
        let busy = run_bounded::<(), _>(
            slot,
            &global,
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_millis(200),
            |_| Ok(()),
        )
        .await
        .unwrap_err();
        assert_eq!(busy.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(busy.retry_after, Some("1"));
        assert_eq!(slots.len(), 0);

        // Second concurrent slot for the same workspace runs while the first is held; third is rejected.
        drop(_held);
        let held_ws_1 = slots.try_acquire("ws_d").unwrap();
        let second_slot = slots.try_acquire("ws_d").unwrap();
        assert!(slots.try_acquire("ws_d").is_none());
        assert_eq!(
            run_bounded(
                second_slot,
                &global,
                Duration::from_millis(50),
                Duration::from_millis(50),
                Duration::from_millis(200),
                |_| Ok(7),
            )
            .await
            .unwrap(),
            7
        );
        drop(held_ws_1);
        assert_eq!(slots.len(), 0);

        // Per-workspace busy failure uses 503 with Retry-After: 1 so the client retries.
        let ws_busy = rule_workspace_busy();
        assert_eq!(ws_busy.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(ws_busy.code, "RULE_TEST_BUSY");
        assert_eq!(ws_busy.retry_after, Some("1"));

        // VM and plain_links both abort immediately when already cancelled.
        let cancelled = RunControl::bounded(
            std::time::Instant::now() + Duration::from_secs(10),
            Arc::new(AtomicBool::new(true)),
        );
        let program = compiled(&rule(r#"label("ok")"#));
        let outcome = lang::run_ritual_with_control(
            &Runnable {
                current: true,
                root: &program.root,
                refs: &program.refs,
            },
            &message(),
            &Value::record(Vec::new()),
            &[],
            &[],
            lang::RUN_STEPS,
            None,
            &mut Regexes::default(),
            Some(&cancelled),
        );
        assert!(outcome.cancelled);
        assert_eq!(
            plain_links("https://example.com/", Some(&cancelled))
                .unwrap_err()
                .code,
            "RULE_TEST_TIMEOUT"
        );
    }
}
