//! R5a pure-Postgres audience writes (`w1`, 11 operations): topics, contact lists and their members, segments and
//! `updateContact`, as `api/src/audience/topics.ts`, `api/src/audience/routes.ts` and
//! `api/src/audience/schemas.ts` answer them for an ordinary API key.
//!
//! - `POST /v1/topics` (`createTopic`), `PATCH /v1/topics/{id}` (`updateTopic`)
//! - `POST /v1/lists` (`createContactList`), `PATCH /v1/lists/{id}` (`updateContactList`),
//!   `DELETE /v1/lists/{id}` (`deleteContactList`)
//! - `POST /v1/lists/{id}/members` (`addListMembers`),
//!   `DELETE /v1/lists/{id}/members/{contactId}` (`removeListMember`)
//! - `POST /v1/segments` (`createSegment`), `PATCH /v1/segments/{id}` (`updateSegment`),
//!   `DELETE /v1/segments/{id}` (`deleteSegment`)
//! - `PATCH /v1/contacts/{id}` (`updateContact`)
//!
//! Every route is under `unrestrictedRoute` (`api/src/app.ts:465-469`), so the order of refusals is: a key limited
//! to sender domains (`UNRESTRICTED_KEY_REQUIRED`), then on the three creates the `Idempotency-Key` claim
//! (`authenticatedCreates`, `api/src/app.ts:480`), then `actor(c, 'manage')` (`editContent` is `manage` for an API
//! key, `api/src/core/access.ts:11`). None of them writes `audit_events` or `jobs`.
//!
//! `prepare` owns only bodies TypeScript's Zod schemas accept and whose stored form is certain to be the same.
//! Everything else passes through, including these shapes that are valid for TypeScript:
//! - `updateContactList` without `description`: `ListInput.partial()` keeps `description`'s `.default('')`
//!   (Zod 4 applies a default inside an optional), so TypeScript clears the description there.
//! - a number serde_json might read one unit in the last place away from `JSON.parse` (`plain_numbers`), a contact
//!   property past 1e19 or below 1e-18 (`propertiesByteLength` counts those by `Math.log10`), and a property named
//!   `__proto__` (Zod's record skips it).
//! - text with U+0085 where Zod trims: `js_trim` strips it and `String.prototype.trim` does not.
//! - a string past its limit in UTF-16 units but within it in code points (Zod 4 counts code points), and a
//!   segment date in year 0000 (`z.iso.date()` accepts it).

use std::collections::HashSet;

use axum::http::StatusCode;
use serde::Serialize;
use serde_json::{Map, Value};
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, DbError, Statement, WriteTx, column};
use crate::reads::audience_campaigns::{contact_body, segment};
use crate::reads::{iso_opt, iso_req, not_found};
use crate::respond::{AUDIENCE_WRITE, AUDIENCE_WRITE_WORKSPACE, Failure};
use crate::writes::{
    AudienceTarget, AuditMeta, AuthenticatedKey, ClaimOutcome, IdempotencyScope, WriteOk, begin_tx,
    canonical_json, claim_idempotency, complete_create_idempotency, create_middleware_hash, js_len,
    js_trim, map_db_error, new_id, row_id, unwrap_create_replay, value_has_nul,
};

/// `api/src/audience/schemas.ts CONTACT_PROPERTIES_MAX_KEYS`.
const CONTACT_PROPERTIES_MAX_KEYS: usize = 50;
/// `api/src/audience/schemas.ts CONTACT_PROPERTIES_MAX_BYTES`.
const CONTACT_PROPERTIES_MAX_BYTES: usize = 16 * 1024;
/// `api/src/audience/schemas.ts CONTACT_LIST_IDS_SINGLE_MAX`.
const CONTACT_LIST_IDS_SINGLE_MAX: usize = 200;
/// The deepest a segment's group may sit (`api/src/audience/schemas.ts ruleSchema`: three nested groups).
const SEGMENT_GROUP_DEPTH: usize = 3;
/// `api/src/audience/schemas.ts Rule`: a segment's rules, groups included.
const SEGMENT_RULES_MAX: usize = 50;

/// A row of `audience_topics` as `topic_view` reads it. Timestamps are Postgres's text.
macro_rules! topic_columns {
    () => {
        "id, workspace_id, name, description, subscribed_by_default, archived_at::text AS archived_at, created_at::text AS created_at, updated_at::text AS updated_at"
    };
}

/// `api/src/audience/schemas.ts listColumns` as `list_view` reads them.
macro_rules! list_columns {
    () => {
        "id, workspace_id, name, description, created_at::text AS created_at, updated_at::text AS updated_at"
    };
}

/// A row of `audience_segments` as `reads::audience_campaigns::segment` reads it.
macro_rules! segment_item {
    () => {
        "jsonb_build_object('id', id, 'workspaceId', workspace_id, 'name', name, 'rule', rule::text, 'createdAt', created_at::text, 'updatedAt', updated_at::text) AS item"
    };
}

/// createTopic's insert while the workspace has fewer than `TOPICS_MAX` (100) topics that aren't archived
/// (`api/src/audience/topics.ts:173-174`). Parameters: ID, workspace, name, description, subscribedByDefault, now.
static TOPIC_INSERT: Statement = Statement::write(
    "write_w1_topic_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
    ],
    concat!(
        "INSERT INTO audience_topics (id, workspace_id, name, description, subscribed_by_default, created_at, updated_at) \
         SELECT $1, $2, $3, $4, $5, $6::timestamptz, $6::timestamptz \
         WHERE (SELECT count(*) FROM audience_topics WHERE workspace_id = $2 AND archived_at IS NULL) < 100 \
         RETURNING ",
        topic_columns!()
    ),
);

/// updateTopic's read of the topic, unlocked as TypeScript's is (`api/src/audience/topics.ts:181`).
static TOPIC_FIND: Statement = Statement::write(
    "write_w1_topic_find",
    &[Type::TEXT, Type::TEXT],
    "SELECT archived_at::text AS archived_at FROM audience_topics WHERE workspace_id = $1 AND id = $2",
);

/// updateTopic's update (`api/src/audience/topics.ts:184-185`). Parameters: workspace, ID, name or null, description
/// or null, whether archivedAt is set, its new value, now, whether an archived topic is coming back (then only
/// while fewer than 100 aren't archived).
static TOPIC_UPDATE: Statement = Statement::write(
    "write_w1_topic_update",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
    ],
    concat!(
        "UPDATE audience_topics SET name = coalesce($3, name), description = coalesce($4, description), \
         archived_at = CASE WHEN $5::bool THEN $6::timestamptz ELSE archived_at END, updated_at = $7::timestamptz \
         WHERE workspace_id = $1 AND id = $2 \
         AND (NOT $8::bool OR (SELECT count(*) FROM audience_topics WHERE workspace_id = $1 AND archived_at IS NULL) < 100) \
         RETURNING ",
        topic_columns!()
    ),
);

/// createContactList (`api/src/audience/routes.ts:255`). Parameters: ID, workspace, name, description.
static LIST_INSERT: Statement = Statement::write(
    "write_w1_list_insert",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "INSERT INTO audience_lists (id, workspace_id, name, description) VALUES ($1, $2, $3, $4) RETURNING ",
        list_columns!()
    ),
);

/// updateContactList with a description (`api/src/audience/routes.ts:262`). Parameters: workspace, ID, name or null,
/// description, now.
static LIST_UPDATE: Statement = Statement::write(
    "write_w1_list_update",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "UPDATE audience_lists SET name = coalesce($3, name), description = $4, updated_at = $5::timestamptz \
         WHERE workspace_id = $1 AND id = $2 RETURNING ",
        list_columns!()
    ),
);

/// deleteContactList's first statement: the list (`api/src/audience/routes.ts:266`).
static LIST_DELETE: Statement = Statement::write(
    "write_w1_list_delete",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM audience_lists WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// deleteContactList's second statement: the memberships, after the list is gone, so `audience_members_removed`
/// (migration 405) reads no contact for them.
static LIST_MEMBERS_CLEAR: Statement = Statement::write(
    "write_w1_list_members_clear",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM audience_list_members WHERE workspace_id = $1 AND list_id = $2",
);

/// addListMembers's hold on the list (`api/src/audience/routes.ts:282`).
static LIST_LOCK: Statement = Statement::write(
    "write_w1_list_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM audience_lists WHERE workspace_id = $1 AND id = $2 LIMIT 1 FOR UPDATE",
);

/// removeListMember's `findList` (`api/src/audience/schemas.ts:121`).
static LIST_FIND: Statement = Statement::write(
    "write_w1_list_find",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM audience_lists WHERE workspace_id = $1 AND id = $2 LIMIT 1",
);

/// `api/src/audience/consent.ts lockContacts`: the contacts a membership change counts, deleted ones too, held FOR
/// SHARE in email order. Parameters: workspace, contact IDs.
static CONTACTS_LOCK: Statement = Statement::write(
    "write_w1_contacts_lock",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT id, deleted_at IS NOT NULL AS deleted FROM audience_contacts \
     WHERE workspace_id = $1 AND id = ANY($2::text[]) ORDER BY email ASC FOR SHARE",
);

/// addListMembers's insert: one row back for each new membership. Parameters: workspace, list, contact IDs.
static MEMBERS_ADD: Statement = Statement::write(
    "write_w1_members_add",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY],
    "INSERT INTO audience_list_members (workspace_id, list_id, contact_id) \
     SELECT $1, $2, u.contact_id FROM unnest($3::text[]) AS u(contact_id) ON CONFLICT DO NOTHING RETURNING 1 AS added",
);

/// removeListMember's delete (`api/src/audience/routes.ts:286`). Parameters: workspace, list, contact.
static MEMBER_REMOVE: Statement = Statement::write(
    "write_w1_member_remove",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "DELETE FROM audience_list_members WHERE workspace_id = $1 AND list_id = $2 AND contact_id = $3",
);

/// createSegment (`api/src/audience/routes.ts:292`). Parameters: ID, workspace, name, the rule's JSON.
static SEGMENT_INSERT: Statement = Statement::write(
    "write_w1_segment_insert",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "INSERT INTO audience_segments (id, workspace_id, name, rule) VALUES ($1, $2, $3, $4::jsonb) RETURNING ",
        segment_item!()
    ),
);

/// updateSegment (`api/src/audience/routes.ts:296`). Parameters: workspace, ID, name or null, the rule's JSON or
/// null, now.
static SEGMENT_UPDATE: Statement = Statement::write(
    "write_w1_segment_update",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "UPDATE audience_segments SET name = coalesce($3, name), rule = coalesce($4::jsonb, rule), updated_at = $5::timestamptz \
         WHERE workspace_id = $1 AND id = $2 RETURNING ",
        segment_item!()
    ),
);

/// deleteSegment (`api/src/audience/routes.ts:299`).
static SEGMENT_DELETE: Statement = Statement::write(
    "write_w1_segment_delete",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM audience_segments WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// updateContact's `findContact` (`api/src/audience/schemas.ts:118`): the risk the caller's allowance is for.
static CONTACT_FIND: Statement = Statement::write(
    "write_w1_contact_find",
    &[Type::TEXT, Type::TEXT],
    "SELECT risk FROM audience_contacts WHERE workspace_id = $1 AND id = $2 AND deleted_at IS NULL LIMIT 1",
);

/// `api/src/audience/schemas.ts lockLists`: the lists a contact is to be on, held FOR SHARE in ID order before the
/// contact is written. Parameters: workspace, list IDs.
static LISTS_SHARE: Statement = Statement::write(
    "write_w1_lists_share",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT id FROM audience_lists WHERE workspace_id = $1 AND id = ANY($2::text[]) ORDER BY id ASC FOR SHARE",
);

/// updateContact's update (`api/src/audience/routes.ts:175`), returning the row as
/// `reads::audience_campaigns::contact_body` reads it. Parameters: workspace, ID, whether name is set and its value,
/// whether properties are set and their JSON, whether riskAllowed is set and its value, now, the risk the allowance
/// is for (the row is left alone when the hourly pass changed it meanwhile).
static CONTACT_UPDATE: Statement = Statement::write(
    "write_w1_contact_update",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::BOOL,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE audience_contacts SET name = CASE WHEN $3::bool THEN $4 ELSE name END, \
     properties = CASE WHEN $5::bool THEN $6::jsonb ELSE properties END, \
     risk_allowed = CASE WHEN $7::bool THEN $8::bool ELSE risk_allowed END, updated_at = $9::timestamptz \
     WHERE workspace_id = $1 AND id = $2 AND deleted_at IS NULL AND (NOT $7::bool OR risk = $10) \
     RETURNING jsonb_build_object('id', id, 'workspaceId', workspace_id, 'email', email, 'name', name, \
     'properties', properties::text, 'marketingConsent', marketing_consent, 'suppressed', suppressed, \
     'suppressionReason', suppression_reason, 'risk', risk, 'riskAllowed', risk_allowed, \
     'lastOpenAt', last_open_at::text, 'lastClickAt', last_click_at::text, 'observedSince', observed_since::text, \
     'openObservedSince', open_observed_since::text, 'clickObservedSince', click_observed_since::text, \
     'deletedAt', deleted_at::text, 'createdAt', created_at::text, 'updatedAt', updated_at::text) AS item",
);

/// The lists the contact is on now, those that still exist (`api/src/audience/routes.ts:187`).
static CONTACT_MEMBERSHIPS: Statement = Statement::write(
    "write_w1_contact_memberships",
    &[Type::TEXT, Type::TEXT],
    "SELECT m.list_id FROM audience_list_members m \
     INNER JOIN audience_lists l ON l.workspace_id = m.workspace_id AND l.id = m.list_id \
     WHERE m.workspace_id = $1 AND m.contact_id = $2",
);

/// updateContact's removal of the memberships `listIds` no longer names, all of them when it names none
/// (`api/src/audience/routes.ts:196`). Parameters: workspace, contact, the lists to keep.
static CONTACT_MEMBERS_PRUNE: Statement = Statement::write(
    "write_w1_contact_members_prune",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY],
    "DELETE FROM audience_list_members WHERE workspace_id = $1 AND contact_id = $2 \
     AND (cardinality($3::text[]) = 0 OR NOT (list_id = ANY($3::text[])))",
);

/// updateContact's memberships of the lists `listIds` names, in a statement of its own so the count triggers see
/// the removal first (`api/src/audience/routes.ts:197`). Parameters: workspace, contact, list IDs.
static CONTACT_MEMBERS_ADD: Statement = Statement::write(
    "write_w1_contact_members_add",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY],
    "INSERT INTO audience_list_members (workspace_id, list_id, contact_id) \
     SELECT $1, u.list_id, $2 FROM unnest($3::text[]) AS u(list_id) ON CONFLICT DO NOTHING",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &TOPIC_INSERT,
        &TOPIC_FIND,
        &TOPIC_UPDATE,
        &LIST_INSERT,
        &LIST_UPDATE,
        &LIST_DELETE,
        &LIST_MEMBERS_CLEAR,
        &LIST_LOCK,
        &LIST_FIND,
        &CONTACTS_LOCK,
        &MEMBERS_ADD,
        &MEMBER_REMOVE,
        &SEGMENT_INSERT,
        &SEGMENT_UPDATE,
        &SEGMENT_DELETE,
        &CONTACT_FIND,
        &LISTS_SHARE,
        &CONTACT_UPDATE,
        &CONTACT_MEMBERSHIPS,
        &CONTACT_MEMBERS_PRUNE,
        &CONTACT_MEMBERS_ADD,
    ]
}

/// A create's `Idempotency-Key` and the body as `JSON.parse` reads it, which the claim's hash covers
/// (`api/src/core/idempotency.ts idempotentCreates`).
pub(crate) struct Idem {
    key: String,
    raw: Value,
}

/// `api/src/audience/schemas.ts ContactPatch`, validated: only what the body names is written.
pub(crate) struct ContactPatch {
    /// Absent, null, or the trimmed name.
    name: Option<Option<String>>,
    /// The properties' JSON as JavaScript writes it.
    properties: Option<String>,
    risk_allowed: Option<bool>,
    /// The distinct list IDs, sorted as JavaScript sorts strings.
    list_ids: Option<Vec<String>>,
}

/// One validated request.
pub(crate) enum Command {
    CreateTopic {
        name: String,
        description: String,
        subscribed_by_default: bool,
        idem: Option<Idem>,
    },
    UpdateTopic {
        id: String,
        name: Option<String>,
        description: Option<String>,
        archived: Option<bool>,
    },
    CreateContactList {
        name: String,
        description: String,
        idem: Option<Idem>,
    },
    UpdateContactList {
        id: String,
        name: Option<String>,
        description: String,
    },
    DeleteContactList {
        id: String,
    },
    AddListMembers {
        list_id: String,
        contact_ids: Vec<String>,
    },
    RemoveListMember {
        list_id: String,
        contact_id: String,
    },
    CreateSegment {
        name: String,
        /// The rule's JSON as JavaScript writes it.
        rule: String,
        idem: Option<Idem>,
    },
    UpdateSegment {
        id: String,
        name: Option<String>,
        rule: Option<String>,
    },
    DeleteSegment {
        id: String,
    },
    UpdateContact {
        id: String,
        patch: ContactPatch,
    },
}

impl Command {
    /// Whether the request claims an `Idempotency-Key`, which TypeScript does before the handler's permission check.
    fn keyed(&self) -> bool {
        matches!(
            self,
            Self::CreateTopic { idem: Some(_), .. }
                | Self::CreateContactList { idem: Some(_), .. }
                | Self::CreateSegment { idem: Some(_), .. }
        )
    }
}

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

/// An optional member: nothing when absent, `read`'s value when it is valid, and no command otherwise (null too).
fn optional<T>(value: Option<&Value>, read: impl FnOnce(&Value) -> Option<T>) -> Option<Option<T>> {
    match value {
        None => Some(None),
        Some(value) => read(value).map(Some),
    }
}

/// `z.string().trim().min(min).max(max)`: the trimmed text. Lengths are UTF-16 units, never more lenient than the
/// code points Zod 4 counts.
fn trimmed(value: &Value, min: usize, max: usize) -> Option<String> {
    let text = value.as_str()?;
    // js_trim strips U+0085 (Rust's White_Space) and String.prototype.trim keeps it.
    if text.contains('\u{85}') {
        return None;
    }
    let text = js_trim(text);
    (min..=max).contains(&js_len(text)).then(|| text.to_owned())
}

/// `z.string().min(min).max(max)`: the text as it is.
fn plain(value: &Value, min: usize, max: usize) -> Option<&str> {
    let text = value.as_str()?;
    (min..=max).contains(&js_len(text)).then_some(text)
}

/// `z.array(z.string().min(1).max(120)).min(min).max(max)`.
fn ids(value: &Value, min: usize, max: usize) -> Option<Vec<String>> {
    let items = value.as_array()?;
    if !(min..=max).contains(&items.len()) {
        return None;
    }
    items
        .iter()
        .map(|item| plain(item, 1, 120).map(str::to_owned))
        .collect()
}

/// The create middleware's part of a request: its key and the parsed body, when the body hashes as TypeScript
/// hashes it.
fn keyed(raw: &Value, idempotency_key: Option<&str>) -> Option<Option<Idem>> {
    let Some(key) = idempotency_key else {
        return Some(None);
    };
    canonical_json(raw)?;
    Some(Some(Idem {
        key: key.to_owned(),
        raw: raw.clone(),
    }))
}

/// Whether every number in the JSON text `body` is one serde_json and `JSON.parse` read as the same double: at most
/// 15 digits, scaled by a power of ten no further than 22 either way, where one correctly rounded multiplication or
/// division gives the nearest double. Past that serde_json (without `float_roundtrip`) may be one unit in the last
/// place off, and the stored number or the request's hash would differ from TypeScript's.
fn plain_numbers(body: &[u8]) -> bool {
    let mut at = 0;
    while let Some(byte) = body.get(at).copied() {
        match byte {
            b'"' => {
                at += 1;
                loop {
                    match body.get(at).copied() {
                        Some(b'\\') => at += 2,
                        Some(b'"') => {
                            at += 1;
                            break;
                        }
                        Some(_) => at += 1,
                        None => return false,
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = at;
                while body.get(at).is_some_and(|next| {
                    matches!(*next, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                }) {
                    at += 1;
                }
                if !body.get(start..at).is_some_and(plain_number) {
                    return false;
                }
            }
            _ => at += 1,
        }
    }
    true
}

/// One number of `plain_numbers`, as JSON writes it.
fn plain_number(token: &[u8]) -> bool {
    let empty: &[u8] = &[];
    let token = token.strip_prefix(b"-").unwrap_or(token);
    let (mantissa, exponent) = match token.iter().position(|byte| matches!(*byte, b'e' | b'E')) {
        Some(at) => {
            let (mantissa, rest) = token.split_at(at);
            (mantissa, rest.get(1..))
        }
        None => (token, None),
    };
    let (whole, fraction) = match mantissa.iter().position(|byte| *byte == b'.') {
        Some(at) => {
            let (whole, rest) = mantissa.split_at(at);
            (whole, rest.get(1..).unwrap_or(empty))
        }
        None => (mantissa, empty),
    };
    let digits = whole
        .iter()
        .chain(fraction)
        .skip_while(|digit| **digit == b'0')
        .count();
    if digits > 15 {
        return false;
    }
    let exponent = match exponent {
        None => Some(0),
        Some(text) => std::str::from_utf8(text)
            .ok()
            .and_then(|text| text.parse::<i64>().ok()),
    };
    let fraction = i64::try_from(fraction.len()).ok();
    match (exponent, fraction) {
        (Some(exponent), Some(fraction)) => (-22..=22).contains(&exponent.saturating_sub(fraction)),
        _ => false,
    }
}

/// `api/src/audience/schemas.ts Rule` at `depth` (the root is 0): how many rules it is (`ruleSize`), or nothing for
/// a rule the schema refuses. Every alternative is strict, so a rule is valid as exactly one of them.
fn rule_size(rule: &Value, depth: usize) -> Option<usize> {
    let fields = rule.as_object()?;
    let operator = fields.get("operator")?.as_str()?;
    if let Some(rules) = fields.get("rules") {
        let rules = rules.as_array()?;
        let group = depth < SEGMENT_GROUP_DEPTH
            && fields.len() == 2
            && matches!(operator, "and" | "or")
            && (1..=10).contains(&rules.len());
        if !group {
            return None;
        }
        let mut size: usize = 1;
        for child in rules {
            size = size.checked_add(rule_size(child, depth + 1)?)?;
        }
        return Some(size);
    }
    let text = |name: &str, max: usize| {
        fields
            .get(name)
            .and_then(Value::as_str)
            .is_some_and(|value| js_len(value) <= max)
    };
    let leaf = match fields.get("field")?.as_str()? {
        "email" | "firstName" | "plan" | "country" => {
            fields.len() == 3 && matches!(operator, "eq" | "neq" | "contains") && text("value", 200)
        }
        // A whole number as JSON writes one: 7.0 and 7e0 are integers to JavaScript and TypeScript's to answer.
        "lastOpenAt" | "lastClickAt" => {
            fields.len() == 3
                && matches!(operator, "within" | "inactive")
                && fields
                    .get("days")
                    .and_then(Value::as_i64)
                    .is_some_and(|days| (1..=730).contains(&days))
        }
        "property" => {
            let key = fields
                .get("key")
                .and_then(Value::as_str)
                .is_some_and(|key| (1..=80).contains(&js_len(key)));
            let kind = fields.get("type")?.as_str()?;
            let compared = match (kind, operator) {
                ("string" | "number" | "date", "set" | "notSet") => fields.len() == 4,
                ("string", "eq" | "neq" | "contains") => fields.len() == 5 && text("value", 200),
                ("number", "eq" | "lt" | "gt") => {
                    fields.len() == 5
                        && fields
                            .get("value")
                            .and_then(Value::as_f64)
                            .is_some_and(f64::is_finite)
                }
                // clock::days_from_date takes the valid days of years 0001 to 9999: z.iso.date() without year 0000.
                ("date", "before" | "after" | "on") => {
                    fields.len() == 5
                        && fields
                            .get("value")
                            .and_then(Value::as_str)
                            .is_some_and(|day| clock::days_from_date(day).is_some())
                }
                _ => false,
            };
            key && compared
        }
        _ => false,
    };
    leaf.then_some(1)
}

/// A segment's rule as the JSON JavaScript stores of it (`canonical_json` writes its numbers as `JSON.stringify`
/// does; jsonb keeps no member order).
fn rule_text(value: &Value) -> Option<String> {
    (rule_size(value, 0)? <= SEGMENT_RULES_MAX).then_some(())?;
    canonical_json(value)
}

/// `api/src/audience/schemas.ts PropertiesInput`: the properties as the JSON JavaScript stores of them.
fn properties_text(value: &Value) -> Option<String> {
    let fields = value.as_object()?;
    if fields.len() > CONTACT_PROPERTIES_MAX_KEYS {
        return None;
    }
    for (name, property) in fields {
        // Zod's record skips __proto__: what TypeScript stores of it is TypeScript's to say.
        if name == "__proto__" || !(1..=80).contains(&js_len(name)) {
            return None;
        }
        let held = match property {
            Value::String(text) => js_len(text) <= 2000,
            // propertiesByteLength adds to a number of 20 digits or more, or as small, by Math.log10: none is owned.
            Value::Number(number) => number
                .as_f64()
                .is_some_and(|number| number == 0.0 || (1e-18..1e19).contains(&number.abs())),
            Value::Bool(_) | Value::Null => true,
            Value::Array(_) | Value::Object(_) => false,
        };
        if !held {
            return None;
        }
    }
    let text = canonical_json(value)?;
    (text.len() <= CONTACT_PROPERTIES_MAX_BYTES).then_some(text)
}

/// `[...new Set(listIds)].sort()`: distinct, in UTF-16 code unit order.
fn sorted_unique(mut list: Vec<String>) -> Vec<String> {
    list.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
    list.dedup();
    list
}

/// `[...new Set(contactIds)]`: distinct, in the order first named.
fn unique(list: Vec<String>) -> Vec<String> {
    let mut seen: Vec<String> = Vec::with_capacity(list.len());
    for item in list {
        if !seen.contains(&item) {
            seen.push(item);
        }
    }
    seen
}

pub(crate) fn prepare(
    target: AudienceTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
) -> Option<Command> {
    match target {
        AudienceTarget::CreateTopic => {
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["name", "description", "subscribedByDefault"])?;
            let name = trimmed(fields.get("name")?, 1, 100)?;
            let description = optional(fields.get("description"), |value| trimmed(value, 0, 300))?
                .unwrap_or_default();
            let subscribed_by_default =
                optional(fields.get("subscribedByDefault"), Value::as_bool)?.unwrap_or(true);
            let idem = keyed(&raw, idempotency_key)?;
            Some(Command::CreateTopic {
                name,
                description,
                subscribed_by_default,
                idem,
            })
        }
        AudienceTarget::UpdateTopic(id) => {
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["name", "description", "archived"])?;
            Some(Command::UpdateTopic {
                id,
                name: optional(fields.get("name"), |value| trimmed(value, 1, 100))?,
                description: optional(fields.get("description"), |value| trimmed(value, 0, 300))?,
                archived: optional(fields.get("archived"), Value::as_bool)?,
            })
        }
        AudienceTarget::CreateContactList => {
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["name", "description"])?;
            let name = trimmed(fields.get("name")?, 1, 200)?;
            let description = optional(fields.get("description"), |value| {
                plain(value, 0, 2000).map(str::to_owned)
            })?
            .unwrap_or_default();
            let idem = keyed(&raw, idempotency_key)?;
            Some(Command::CreateContactList {
                name,
                description,
                idem,
            })
        }
        AudienceTarget::UpdateContactList(id) => {
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["name", "description"])?;
            // Without a description ListInput.partial() still answers its default (''), which TypeScript then writes.
            let description = plain(fields.get("description")?, 0, 2000)?.to_owned();
            Some(Command::UpdateContactList {
                id,
                name: optional(fields.get("name"), |value| trimmed(value, 1, 200))?,
                description,
            })
        }
        AudienceTarget::DeleteContactList(id) => Some(Command::DeleteContactList { id }),
        AudienceTarget::AddListMembers(list_id) => {
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["contactIds"])?;
            let contact_ids = unique(ids(fields.get("contactIds")?, 1, 100)?);
            Some(Command::AddListMembers {
                list_id,
                contact_ids,
            })
        }
        AudienceTarget::RemoveListMember {
            list_id,
            contact_id,
        } => Some(Command::RemoveListMember {
            list_id,
            contact_id,
        }),
        AudienceTarget::CreateSegment => {
            if !plain_numbers(body) {
                return None;
            }
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["name", "rule"])?;
            let name = trimmed(fields.get("name")?, 1, 200)?;
            let rule = rule_text(fields.get("rule")?)?;
            let idem = keyed(&raw, idempotency_key)?;
            Some(Command::CreateSegment { name, rule, idem })
        }
        AudienceTarget::UpdateSegment(id) => {
            if !plain_numbers(body) {
                return None;
            }
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["name", "rule"])?;
            Some(Command::UpdateSegment {
                id,
                name: optional(fields.get("name"), |value| trimmed(value, 1, 200))?,
                rule: optional(fields.get("rule"), rule_text)?,
            })
        }
        AudienceTarget::DeleteSegment(id) => Some(Command::DeleteSegment { id }),
        AudienceTarget::UpdateContact(id) => {
            if !plain_numbers(body) {
                return None;
            }
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["name", "properties", "riskAllowed", "listIds"])?;
            let name = match fields.get("name") {
                None => None,
                Some(Value::Null) => Some(None),
                Some(value) => Some(Some(trimmed(value, 0, 200)?)),
            };
            let patch = ContactPatch {
                name,
                properties: optional(fields.get("properties"), properties_text)?,
                risk_allowed: optional(fields.get("riskAllowed"), Value::as_bool)?,
                list_ids: optional(fields.get("listIds"), |value| {
                    ids(value, 0, CONTACT_LIST_IDS_SINGLE_MAX).map(sorted_unique)
                })?,
            };
            Some(Command::UpdateContact { id, patch })
        }
    }
}

pub(crate) async fn execute(
    db: &Database,
    _settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
    _audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    auth::require_unrestricted(
        &key.row,
        "The workspace audience needs",
        &AUDIENCE_WRITE_WORKSPACE,
    )?;
    // A create with an Idempotency-Key claims it first (`claim`): a key without manage needs no transaction otherwise.
    if !cmd.keyed() {
        auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
    }
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran = run(&mut tx, key, path, cmd).await;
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

/// The command's statements, all in the one transaction `execute` commits or rolls back.
async fn run(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    match cmd {
        Command::CreateTopic {
            name,
            description,
            subscribed_by_default,
            idem,
        } => {
            if let Some(replayed) = claim(tx, key, path, idem.as_ref()).await? {
                return Ok(replayed);
            }
            let (id, now) = (row_id("top"), clock::now_iso());
            let rows = tx
                .query(
                    &TOPIC_INSERT,
                    &[
                        &id,
                        &workspace,
                        &name,
                        &description,
                        &subscribed_by_default,
                        &now,
                    ],
                )
                .await
                .map_err(topic_error)?;
            let body = topic_view(rows.first().ok_or_else(topic_limit)?)?;
            complete(tx, key, path, idem.as_ref(), &body).await?;
            Ok(WriteOk::json(body))
        }
        Command::UpdateTopic {
            id,
            name,
            description,
            archived,
        } => update_topic(tx, workspace, &id, name, description, archived).await,
        Command::CreateContactList {
            name,
            description,
            idem,
        } => {
            if let Some(replayed) = claim(tx, key, path, idem.as_ref()).await? {
                return Ok(replayed);
            }
            let id = new_id("lst");
            let rows = tx
                .query(&LIST_INSERT, &[&id, &workspace, &name, &description])
                .await
                .map_err(map_db_error)?;
            let body = list_view(rows.first().ok_or_else(Failure::internal)?)?;
            complete(tx, key, path, idem.as_ref(), &body).await?;
            Ok(WriteOk::json(body))
        }
        Command::UpdateContactList {
            id,
            name,
            description,
        } => {
            let now = clock::now_iso();
            let rows = tx
                .query(&LIST_UPDATE, &[&workspace, &id, &name, &description, &now])
                .await
                .map_err(map_db_error)?;
            let row = rows.first().ok_or_else(|| not_found("List"))?;
            Ok(WriteOk::json(list_view(row)?))
        }
        Command::DeleteContactList { id } => {
            let rows = tx
                .query(&LIST_DELETE, &[&workspace, &id])
                .await
                .map_err(map_db_error)?;
            if rows.is_empty() {
                return Err(not_found("List"));
            }
            tx.query(&LIST_MEMBERS_CLEAR, &[&workspace, &id])
                .await
                .map_err(map_db_error)?;
            Ok(WriteOk::json(deleted(&id)?))
        }
        Command::AddListMembers {
            list_id,
            contact_ids,
        } => add_list_members(tx, workspace, &list_id, &contact_ids).await,
        Command::RemoveListMember {
            list_id,
            contact_id,
        } => {
            let rows = tx
                .query(&LIST_FIND, &[&workspace, &list_id])
                .await
                .map_err(map_db_error)?;
            if rows.is_empty() {
                return Err(not_found("List"));
            }
            // The contact is held as a membership change holds it; one that isn't there is no refusal.
            let contact_ids = vec![contact_id.clone()];
            tx.query(&CONTACTS_LOCK, &[&workspace, &contact_ids])
                .await
                .map_err(map_db_error)?;
            tx.query(&MEMBER_REMOVE, &[&workspace, &list_id, &contact_id])
                .await
                .map_err(map_db_error)?;
            Ok(WriteOk::json(deleted(&contact_id)?))
        }
        Command::CreateSegment { name, rule, idem } => {
            if let Some(replayed) = claim(tx, key, path, idem.as_ref()).await? {
                return Ok(replayed);
            }
            let id = new_id("seg");
            let rows = tx
                .query(&SEGMENT_INSERT, &[&id, &workspace, &name, &rule])
                .await
                .map_err(map_db_error)?;
            let body = segment(item(rows.first().ok_or_else(Failure::internal)?)?)?;
            complete(tx, key, path, idem.as_ref(), &body).await?;
            Ok(WriteOk::json(body))
        }
        Command::UpdateSegment { id, name, rule } => {
            let now = clock::now_iso();
            let rows = tx
                .query(&SEGMENT_UPDATE, &[&workspace, &id, &name, &rule, &now])
                .await
                .map_err(map_db_error)?;
            let row = rows.first().ok_or_else(|| not_found("Segment"))?;
            Ok(WriteOk::json(segment(item(row)?)?))
        }
        Command::DeleteSegment { id } => {
            let rows = tx
                .query(&SEGMENT_DELETE, &[&workspace, &id])
                .await
                .map_err(map_db_error)?;
            if rows.is_empty() {
                return Err(not_found("Segment"));
            }
            Ok(WriteOk::json(deleted(&id)?))
        }
        Command::UpdateContact { id, patch } => update_contact(tx, workspace, &id, &patch).await,
    }
}

/// `api/src/audience/topics.ts:180-187`.
async fn update_topic(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
    name: Option<String>,
    description: Option<String>,
    archived: Option<bool>,
) -> Result<WriteOk, Failure> {
    let now = clock::now_iso();
    let rows = tx
        .query(&TOPIC_FIND, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let found = rows.first().ok_or_else(|| not_found("Topic"))?;
    let was_archived_at: Option<String> = column(found, "archived_at")?;
    // Bringing an archived topic back counts against the limit; archiving an archived one keeps its time.
    let restoring = archived == Some(false) && was_archived_at.is_some();
    let (sets_archived, archived_at) = match archived {
        None => (false, None),
        Some(true) => (true, Some(was_archived_at.unwrap_or_else(|| now.clone()))),
        Some(false) => (true, None),
    };
    let rows = tx
        .query(
            &TOPIC_UPDATE,
            &[
                &workspace,
                &id,
                &name,
                &description,
                &sets_archived,
                &archived_at,
                &now,
                &restoring,
            ],
        )
        .await
        .map_err(topic_error)?;
    let row = rows.first().ok_or_else(topic_limit)?;
    Ok(WriteOk::json(topic_view(row)?))
}

/// `api/src/audience/routes.ts:281-282`: the list held FOR UPDATE, then the contacts FOR SHARE in email order, then
/// the memberships.
async fn add_list_members(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    list_id: &str,
    contact_ids: &[String],
) -> Result<WriteOk, Failure> {
    let rows = tx
        .query(&LIST_LOCK, &[&workspace, &list_id])
        .await
        .map_err(map_db_error)?;
    if rows.is_empty() {
        return Err(not_found("List"));
    }
    let rows = tx
        .query(&CONTACTS_LOCK, &[&workspace, &contact_ids])
        .await
        .map_err(map_db_error)?;
    let mut active: usize = 0;
    for row in &rows {
        if !column::<bool>(row, "deleted")? {
            active += 1;
        }
    }
    if active != contact_ids.len() {
        return Err(not_found("Contact"));
    }
    let added = tx
        .query(&MEMBERS_ADD, &[&workspace, &list_id, &contact_ids])
        .await
        .map_err(map_db_error)?
        .len();
    Ok(WriteOk::json(format!("{{\"added\":{added}}}")))
}

/// `api/src/audience/routes.ts:167-208`. Lock order: the lists `listIds` names (FOR SHARE, by ID), the contact (its
/// update), then its memberships, removed and added in statements of their own.
async fn update_contact(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
    patch: &ContactPatch,
) -> Result<WriteOk, Failure> {
    let rows = tx
        .query(&CONTACT_FIND, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let found = rows.first().ok_or_else(|| not_found("Contact"))?;
    let risk: Option<String> = column(found, "risk")?;
    if patch.risk_allowed.is_some() && risk.as_deref().is_none_or(str::is_empty) {
        return Err(conflict(
            "CONTACT_NOT_RISKY",
            "This contact is not flagged as risky, so there is nothing to allow.",
            "riskAllowed",
        ));
    }
    if let Some(desired) = &patch.list_ids
        && !desired.is_empty()
    {
        let rows = tx
            .query(&LISTS_SHARE, &[&workspace, desired])
            .await
            .map_err(contact_error)?;
        if rows.len() != desired.len() {
            return Err(not_found("List"));
        }
    }
    let now = clock::now_iso();
    let (sets_name, name) = match &patch.name {
        None => (false, None),
        Some(name) => (true, name.as_deref()),
    };
    let (sets_properties, sets_risk) = (patch.properties.is_some(), patch.risk_allowed.is_some());
    let rows = tx
        .query(
            &CONTACT_UPDATE,
            &[
                &workspace,
                &id,
                &sets_name,
                &name,
                &sets_properties,
                &patch.properties,
                &sets_risk,
                &patch.risk_allowed,
                &now,
                &risk,
            ],
        )
        .await
        .map_err(contact_error)?;
    let body = contact_body(item(rows.first().ok_or_else(|| not_found("Contact"))?)?)?;
    let Some(desired) = &patch.list_ids else {
        return Ok(WriteOk::json(body));
    };
    let rows = tx
        .query(&CONTACT_MEMBERSHIPS, &[&workspace, &id])
        .await
        .map_err(contact_error)?;
    let mut current: HashSet<String> = HashSet::with_capacity(rows.len());
    for row in &rows {
        current.insert(column(row, "list_id")?);
    }
    let changed =
        desired.len() != current.len() || desired.iter().any(|list| !current.contains(list));
    if changed {
        // Nobody can have read, or can name, every list of a contact on more than listIds holds.
        if current.len() > CONTACT_LIST_IDS_SINGLE_MAX {
            return Err(conflict(
                "CONTACT_LISTS_TOO_MANY",
                "This contact is on more than 200 lists, more than listIds can name. Change its lists one at a time with addListMembers and removeListMember.",
                "listIds",
            ));
        }
        tx.query(&CONTACT_MEMBERS_PRUNE, &[&workspace, &id, desired])
            .await
            .map_err(contact_error)?;
        if !desired.is_empty() {
            tx.query(&CONTACT_MEMBERS_ADD, &[&workspace, &id, desired])
                .await
                .map_err(contact_error)?;
        }
    }
    Ok(WriteOk::json(body))
}

fn scope<'a>(key: &'a AuthenticatedKey, path: &'a str, idem: &'a Idem) -> IdempotencyScope<'a> {
    IdempotencyScope {
        workspace_id: &key.row.workspace_id,
        actor_key_id: &key.id,
        path,
        key: &idem.key,
    }
}

/// What comes before a create's handler: the middleware's claim of its `Idempotency-Key`, which answers a finished
/// request's stored result (`Some`), then `actor(c, 'manage')`. A refusal after the claim rolls the claim back with
/// the transaction, as TypeScript releases it.
async fn claim(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    path: &str,
    idem: Option<&Idem>,
) -> Result<Option<WriteOk>, Failure> {
    if let Some(idem) = idem {
        let hash = create_middleware_hash(&idem.raw, &key.row).ok_or_else(Failure::internal)?;
        let claimed = claim_idempotency(tx, &scope(key, path, idem), &hash).await?;
        if let ClaimOutcome::Replayed(stored) = claimed {
            return unwrap_create_replay(stored, path, StatusCode::CREATED).map(Some);
        }
    }
    auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
    Ok(None)
}

/// Stores a create's 201 under its `Idempotency-Key`, in the transaction that made it.
async fn complete(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    path: &str,
    idem: Option<&Idem>,
    body: &str,
) -> Result<(), Failure> {
    match idem {
        Some(idem) => {
            complete_create_idempotency(tx, &scope(key, path, idem), StatusCode::CREATED, body)
                .await
        }
        None => Ok(()),
    }
}

/// A statement's `item`.
fn item(row: &Row) -> Result<Value, Failure> {
    column(row, "item")
}

fn conflict(code: &'static str, message: &str, field: &'static str) -> Failure {
    let mut failure = Failure::new(StatusCode::CONFLICT, code, message);
    failure.field = Some(field);
    failure
}

/// `api/src/audience/topics.ts limitReached`.
fn topic_limit() -> Failure {
    Failure::new(
        StatusCode::CONFLICT,
        "TOPIC_LIMIT_REACHED",
        "A workspace has at most 100 topics that aren\u{2019}t archived. Archive one you no longer send.",
    )
}

/// `api/src/audience/topics.ts named`: the unique index on the names of topics that aren't archived
/// (`audience_topics_active_name`, migration 541) settles two writes racing for one name.
fn topic_error(error: DbError) -> Failure {
    if error.is_unique(None) {
        return conflict(
            "TOPIC_EXISTS",
            "The workspace already has a topic with this name.",
            "name",
        );
    }
    map_db_error(error)
}

/// `api/src/audience/schemas.ts isContactSizeCheckViolation` (migration 453's checks).
fn contact_error(error: DbError) -> Failure {
    if error.is_check("audience_contacts_properties_size")
        || error.is_check("audience_contacts_name_length")
    {
        let mut failure = Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
            "Contact properties must total at most 16 KiB of JSON.",
        );
        failure.field = Some("properties");
        return failure;
    }
    map_db_error(error)
}

/// `api/src/audience/topics.ts topicView`: no `counts`, and its times through `isoTime`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TopicView {
    id: String,
    workspace_id: String,
    name: String,
    description: String,
    subscribed_by_default: bool,
    archived_at: Option<String>,
    created_at: String,
    updated_at: String,
}

fn topic_view(row: &Row) -> Result<String, Failure> {
    let archived_at: Option<String> = column(row, "archived_at")?;
    let created_at: String = column(row, "created_at")?;
    let updated_at: String = column(row, "updated_at")?;
    written(&TopicView {
        id: column(row, "id")?,
        workspace_id: column(row, "workspace_id")?,
        name: column(row, "name")?,
        description: column(row, "description")?,
        subscribed_by_default: column(row, "subscribed_by_default")?,
        archived_at: iso_opt(archived_at.as_deref())?,
        created_at: iso_req(&created_at)?,
        updated_at: iso_req(&updated_at)?,
    })
}

/// `api/src/audience/schemas.ts listColumns` as drizzle returns them: no `counts`, and Postgres's text for its times.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListView {
    id: String,
    workspace_id: String,
    name: String,
    description: String,
    created_at: String,
    updated_at: String,
}

fn list_view(row: &Row) -> Result<String, Failure> {
    written(&ListView {
        id: column(row, "id")?,
        workspace_id: column(row, "workspace_id")?,
        name: column(row, "name")?,
        description: column(row, "description")?,
        created_at: column(row, "created_at")?,
        updated_at: column(row, "updated_at")?,
    })
}

/// `api/src/audience/schemas.ts Deleted`.
#[derive(Serialize)]
struct Deleted<'a> {
    id: &'a str,
    deleted: bool,
}

fn deleted(id: &str) -> Result<String, Failure> {
    written(&Deleted { id, deleted: true })
}

fn written<T: Serialize>(value: &T) -> Result<String, Failure> {
    serde_json::to_string(value).map_err(|_| Failure::internal())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn text(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap_or_default()
    }

    #[test]
    fn statements_are_w1s_and_distinct() {
        let all = statements();
        let names: HashSet<&str> = all.iter().map(|statement| statement.name).collect();
        assert_eq!(all.len(), 21);
        assert_eq!(names.len(), all.len());
        assert!(names.iter().all(|name| name.starts_with("write_w1_")));
    }

    #[test]
    fn topics_take_topic_input_and_topic_patch() {
        assert!(matches!(
            prepare(AudienceTarget::CreateTopic, br#"{"name":"  News \n"}"#, None),
            Some(Command::CreateTopic { name, description, subscribed_by_default: true, idem: None })
                if name == "News" && description.is_empty()
        ));
        assert!(matches!(
            prepare(
                AudienceTarget::CreateTopic,
                br#"{"name":"News","description":" Monthly ","subscribedByDefault":false}"#,
                Some("key-1"),
            ),
            Some(Command::CreateTopic { description, subscribed_by_default: false, idem: Some(idem), .. })
                if description == "Monthly" && idem.key == "key-1" && idem.raw["description"] == " Monthly "
        ));
        for refused in [
            &br#"{"name":"   "}"#[..],
            br#"{"name":"News","extra":1}"#,
            br#"{"name":"News","description":null}"#,
            br#"{"name":"News","subscribedByDefault":"yes"}"#,
            br#"{"description":"x"}"#,
            br#"["name"]"#,
            br#"{"name":"News"#,
            b"{\"name\":\"\xc2\x85News\"}",
            br#"{"name":"a\u0000b"}"#,
        ] {
            assert!(prepare(AudienceTarget::CreateTopic, refused, None).is_none());
        }
        let long = text(&json!({ "name": "n".repeat(101) }));
        assert!(prepare(AudienceTarget::CreateTopic, &long, None).is_none());

        assert!(matches!(
            prepare(AudienceTarget::UpdateTopic("top_1".into()), b"{}", None),
            Some(Command::UpdateTopic { id, name: None, description: None, archived: None }) if id == "top_1"
        ));
        assert!(matches!(
            prepare(
                AudienceTarget::UpdateTopic("top_1".into()),
                br#"{"description":"","archived":false}"#,
                None,
            ),
            Some(Command::UpdateTopic { name: None, description: Some(description), archived: Some(false), .. })
                if description.is_empty()
        ));
        assert!(
            prepare(
                AudienceTarget::UpdateTopic("top_1".into()),
                br#"{"subscribedByDefault":false}"#,
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn lists_keep_their_description_as_written() {
        assert!(matches!(
            prepare(
                AudienceTarget::CreateContactList,
                br#"{"name":" Customers ","description":" as is "}"#,
                None,
            ),
            Some(Command::CreateContactList { name, description, idem: None })
                if name == "Customers" && description == " as is "
        ));
        assert!(matches!(
            prepare(AudienceTarget::CreateContactList, br#"{"name":"Customers"}"#, None),
            Some(Command::CreateContactList { description, .. }) if description.is_empty()
        ));
        // TypeScript writes '' for a description the patch leaves out: that request is its own to answer.
        assert!(
            prepare(
                AudienceTarget::UpdateContactList("lst_1".into()),
                br#"{"name":"Customers"}"#,
                None,
            )
            .is_none()
        );
        assert!(
            prepare(
                AudienceTarget::UpdateContactList("lst_1".into()),
                b"{}",
                None
            )
            .is_none()
        );
        assert!(matches!(
            prepare(
                AudienceTarget::UpdateContactList("lst_1".into()),
                br#"{"description":"Everyone"}"#,
                None,
            ),
            Some(Command::UpdateContactList { name: None, description, .. }) if description == "Everyone"
        ));
    }

    #[test]
    fn members_are_distinct_in_the_order_named() {
        assert!(matches!(
            prepare(
                AudienceTarget::AddListMembers("lst_1".into()),
                br#"{"contactIds":["con_b","con_a","con_b"]}"#,
                None,
            ),
            Some(Command::AddListMembers { contact_ids, .. }) if contact_ids == ["con_b", "con_a"]
        ));
        for refused in [
            &br#"{"contactIds":[]}"#[..],
            br#"{"contactIds":[""]}"#,
            br#"{"contactIds":["con_a",1]}"#,
            br#"{"contactIds":"con_a"}"#,
            br#"{}"#,
        ] {
            assert!(
                prepare(
                    AudienceTarget::AddListMembers("lst_1".into()),
                    refused,
                    None
                )
                .is_none()
            );
        }
        let many: Vec<String> = (0..101).map(|at| format!("con_{at}")).collect();
        let many = text(&json!({ "contactIds": many }));
        assert!(prepare(AudienceTarget::AddListMembers("lst_1".into()), &many, None).is_none());
    }

    #[test]
    fn segment_rules_are_the_schemas() {
        for rule in [
            json!({ "field": "email", "operator": "contains", "value": "@example.com" }),
            json!({ "field": "lastOpenAt", "operator": "within", "days": 730 }),
            json!({ "field": "property", "key": "plan", "type": "string", "operator": "neq", "value": "" }),
            json!({ "field": "property", "key": "seats", "type": "number", "operator": "gt", "value": 2.5 }),
            json!({ "field": "property", "key": "renewal", "type": "date", "operator": "on", "value": "2024-02-29" }),
            json!({ "field": "property", "key": "plan", "type": "date", "operator": "notSet" }),
            json!({ "operator": "and", "rules": [{ "operator": "or", "rules": [{ "operator": "and", "rules": [
                { "field": "plan", "operator": "eq", "value": "pro" }] }] }] }),
        ] {
            assert!(rule_text(&rule).is_some(), "{rule}");
        }
        for rule in [
            json!({ "field": "email", "operator": "within", "value": "x" }),
            json!({ "field": "email", "operator": "eq", "value": "x", "days": 1 }),
            json!({ "field": "lastOpenAt", "operator": "within", "days": 0 }),
            json!({ "field": "lastOpenAt", "operator": "within", "days": 731 }),
            json!({ "field": "lastOpenAt", "operator": "within", "days": 7.0 }),
            json!({ "field": "property", "key": "", "type": "string", "operator": "set" }),
            json!({ "field": "property", "key": "plan", "type": "string", "operator": "set", "value": "x" }),
            json!({ "field": "property", "key": "plan", "type": "number", "operator": "eq", "value": "1" }),
            json!({ "field": "property", "key": "plan", "type": "string", "operator": "gt", "value": "x" }),
            json!({ "field": "property", "key": "day", "type": "date", "operator": "on", "value": "2023-02-29" }),
            json!({ "field": "property", "key": "day", "type": "date", "operator": "on", "value": "0000-01-01" }),
            json!({ "operator": "and", "rules": [] }),
            json!({ "operator": "xor", "rules": [{ "field": "plan", "operator": "eq", "value": "pro" }] }),
            json!({ "operator": "and", "rules": [{ "operator": "and", "rules": [{ "operator": "and", "rules": [
                { "operator": "and", "rules": [{ "field": "plan", "operator": "eq", "value": "pro" }] }] }] }] }),
            json!("email"),
        ] {
            assert!(rule_text(&rule).is_none(), "{rule}");
        }
        let leaf = json!({ "field": "plan", "operator": "eq", "value": "pro" });
        let group = |count: usize| json!({ "operator": "or", "rules": vec![leaf.clone(); count] });
        // 1 + 4 * 11 + 5 = 50 rules, then one more.
        let mut rules = vec![group(10); 4];
        rules.extend(vec![leaf.clone(); 5]);
        assert!(rule_text(&json!({ "operator": "and", "rules": rules })).is_some());
        rules.push(leaf.clone());
        assert!(rule_text(&json!({ "operator": "and", "rules": rules })).is_none());

        assert!(matches!(
            prepare(
                AudienceTarget::CreateSegment,
                br#"{"name":" Pro ","rule":{"value":1.50,"operator":"gt","type":"number","key":"seats","field":"property"}}"#,
                Some("k"),
            ),
            Some(Command::CreateSegment { name, rule, idem: Some(_) })
                if name == "Pro" && rule == r#"{"field":"property","key":"seats","operator":"gt","type":"number","value":1.5}"#
        ));
        assert!(matches!(
            prepare(AudienceTarget::UpdateSegment("seg_1".into()), b"{}", None),
            Some(Command::UpdateSegment {
                name: None,
                rule: None,
                ..
            })
        ));
        assert!(
            prepare(
                AudienceTarget::UpdateSegment("seg_1".into()),
                br#"{"rule":{"field":"property","key":"seats","type":"number","operator":"eq","value":0.1234567890123456}}"#,
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn numbers_past_an_exact_parse_are_not_owned() {
        for plain in [
            &br#"{"a":1,"b":-0,"c":19.99,"d":1.5e3,"e":1E-7,"f":123456789012345}"#[..],
            br#"{"a":"1234567890123456789","b":"x\"1e999","c":true,"d":null}"#,
            br#"{"a":0.000001,"b":1e22,"c":100e-22,"d":[1.50,-2e+3]}"#,
        ] {
            assert!(plain_numbers(plain));
        }
        for unsure in [
            &br#"{"a":1234567890123456}"#[..],
            br#"{"a":0.1234567890123456}"#,
            br#"{"a":1e23}"#,
            br#"{"a":1e-23}"#,
            br#"{"a":1.5e-22}"#,
            br#"{"a":100e-24}"#,
            br#"{"a":1e99999999999999999999}"#,
            br#"{"a":"unfinished"#,
        ] {
            assert!(!plain_numbers(unsure));
        }
    }

    #[test]
    fn contacts_take_contact_patch() {
        let target = || AudienceTarget::UpdateContact("con_1".into());
        assert!(matches!(
            prepare(target(), b"{}", None),
            Some(Command::UpdateContact {
                id,
                patch: ContactPatch { name: None, properties: None, risk_allowed: None, list_ids: None },
            }) if id == "con_1"
        ));
        assert!(matches!(
            prepare(target(), br#"{"name":null,"riskAllowed":true}"#, None),
            Some(Command::UpdateContact {
                patch: ContactPatch {
                    name: Some(None),
                    risk_allowed: Some(true),
                    ..
                },
                ..
            })
        ));
        assert!(matches!(
            prepare(
                target(),
                br#"{"name":"  ","properties":{"plan":"pro","seats":3.0,"vip":null,"10":true},"listIds":["lst_b","lst_a","lst_b"]}"#,
                None,
            ),
            Some(Command::UpdateContact {
                patch: ContactPatch { name: Some(Some(name)), properties: Some(properties), list_ids: Some(lists), .. },
                ..
            }) if name.is_empty()
                && properties == r#"{"10":true,"plan":"pro","seats":3,"vip":null}"#
                && lists == ["lst_a", "lst_b"]
        ));
        assert!(matches!(
            prepare(target(), br#"{"listIds":[]}"#, None),
            Some(Command::UpdateContact { patch: ContactPatch { list_ids: Some(lists), .. }, .. })
                if lists.is_empty()
        ));
        for refused in [
            &br#"{"marketingConsent":"subscribed"}"#[..],
            br#"{"properties":{"":1}}"#,
            br#"{"properties":{"__proto__":1}}"#,
            br#"{"properties":{"nested":{}}}"#,
            br#"{"properties":{"list":[]}}"#,
            br#"{"properties":{"big":1e20}}"#,
            br#"{"properties":{"small":1e-19}}"#,
            br#"{"properties":[]}"#,
            br#"{"properties":null}"#,
            br#"{"riskAllowed":null}"#,
            br#"{"listIds":[""]}"#,
            br#"{"name":5}"#,
        ] {
            assert!(prepare(target(), refused, None).is_none());
        }
        let wide: Map<String, Value> = (0..51).map(|at| (format!("k{at}"), json!(at))).collect();
        assert!(prepare(target(), &text(&json!({ "properties": wide })), None).is_none());
        let heavy: Map<String, Value> = (0..9)
            .map(|at| (format!("k{at}"), json!("v".repeat(2000))))
            .collect();
        assert!(prepare(target(), &text(&json!({ "properties": heavy })), None).is_none());
        let named = text(&json!({ "name": "n".repeat(201) }));
        assert!(prepare(target(), &named, None).is_none());
    }

    #[test]
    fn bodiless_routes_carry_their_ids() {
        assert!(matches!(
            prepare(AudienceTarget::DeleteContactList("lst_1".into()), b"", None),
            Some(Command::DeleteContactList { id }) if id == "lst_1"
        ));
        assert!(matches!(
            prepare(
                AudienceTarget::RemoveListMember { list_id: "lst_1".into(), contact_id: "con_1".into() },
                b"",
                None,
            ),
            Some(Command::RemoveListMember { list_id, contact_id }) if list_id == "lst_1" && contact_id == "con_1"
        ));
        assert!(matches!(
            prepare(AudienceTarget::DeleteSegment("seg_1".into()), b"", None),
            Some(Command::DeleteSegment { id }) if id == "seg_1"
        ));
    }

    #[test]
    fn refusals_are_typescripts() {
        let limit = topic_limit();
        assert_eq!(
            (limit.status, limit.code, limit.field),
            (StatusCode::CONFLICT, "TOPIC_LIMIT_REACHED", None)
        );
        assert_eq!(
            limit.message,
            "A workspace has at most 100 topics that aren’t archived. Archive one you no longer send."
        );
        let risky = conflict("CONTACT_NOT_RISKY", "x", "riskAllowed");
        assert_eq!(
            (risky.status, risky.field),
            (StatusCode::CONFLICT, Some("riskAllowed"))
        );
        assert_eq!(
            deleted("lst_1").ok().as_deref(),
            Some(r#"{"id":"lst_1","deleted":true}"#)
        );
    }
}
