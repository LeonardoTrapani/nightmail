//! R1 single-round-trip read handlers for Audience, Templates & Campaigns:
//! - `GET /v1/contacts` (`listContacts`)
//! - `GET /v1/contacts/{id}` (`getContact`)
//! - `GET /v1/contacts/{id}/consent` (`listContactConsentEvents`)
//! - `GET /v1/lists` (`listContactLists`)
//! - `GET /v1/lists/{id}` (`getContactList`)
//! - `GET /v1/topics` (`listTopics`)
//! - `GET /v1/segments` (`listSegments`)
//! - `GET /v1/segments/{id}` (`getSegment`)
//! - `GET /v1/template-assets/{id}` (`getTemplateAsset`)
//! - `GET /v1/campaigns/{id}/state` (`getCampaignState`)
//!
//! Timestamps are written as TypeScript writes them: Postgres's own text where drizzle returns the column as it
//! is, ISO 8601 in UTC where the handler calls `isoTime` (topics, a contact's topic choices, a campaign's state).
//!
//! A contact's `properties` and a segment's `rule` are whatever JSON was stored. They are read as Postgres's text of
//! them and rewritten token by token (`js_json`), never through `serde_json::Value`: without `float_roundtrip` its
//! parser may be one unit in the last place off for a 17-digit number, and its map re-sorts keys.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth::{self, KeyRow};
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::reads::{
    ContactsQuery, IdPageQuery, ListsQuery, PAGE_MAX_BYTES, TopicsQuery, build_bounded_page_json,
    contact_risk, iso_opt, iso_req, not_found, page_json, run, with_read_limit,
};
use crate::respond::{AUDIENCE_READ, AUDIENCE_READ_WORKSPACE, Failure};

/// `api/src/audience/schemas.ts AUDIENCE_READ_SECONDS`.
const AUDIENCE_READ_SECONDS: u32 = 5;

/// What the workspace audience asks of a key, in SQL, so a refused key scans nothing: no sender-domain limit
/// (`api/src/app.ts` over `unrestrictedRoute`) and read (`actor(c)`).
macro_rules! audience_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND jsonb_array_length(credential.domains) = 0 AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')"
        )
    };
}

/// The same for the two routes a sender-domain key reaches too (`getTemplateAsset`, `getCampaignState`): read alone.
macro_rules! read_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')"
        )
    };
}

/// A contact `c` as `RawContact` reads it, with at most `$lists` of its lists' IDs
/// (`api/src/audience/consent.ts readContacts`). `properties` is its text: see the module comment.
macro_rules! contact_json {
    ($lists:literal) => {
        concat!(
            "jsonb_build_object('id', c.id, 'workspaceId', c.workspace_id, 'email', c.email, 'name', c.name,
    'properties', c.properties::text, 'marketingConsent', c.marketing_consent, 'suppressed', c.suppressed,
    'suppressionReason', c.suppression_reason, 'risk', c.risk, 'riskAllowed', c.risk_allowed,
    'lastOpenAt', c.last_open_at::text, 'lastClickAt', c.last_click_at::text, 'observedSince', c.observed_since::text,
    'openObservedSince', c.open_observed_since::text, 'clickObservedSince', c.click_observed_since::text,
    'deletedAt', c.deleted_at::text, 'createdAt', c.created_at::text, 'updatedAt', c.updated_at::text,
    'listIds', to_jsonb(ARRAY(SELECT m.list_id FROM audience_list_members m
      JOIN audience_lists l ON l.workspace_id = m.workspace_id AND l.id = m.list_id
      WHERE m.workspace_id = c.workspace_id AND m.contact_id = c.id ORDER BY m.list_id ASC LIMIT ",
            $lists,
            ")))"
        )
    };
}

/// A list `l` as `RawList` reads it (`api/src/audience/schemas.ts listColumns`: never a newsletter's sender or
/// readers), with the sums of its count rows while `$counted` holds (`api/src/audience/consent.ts readLists`).
macro_rules! list_json {
    ($counted:literal) => {
        concat!(
            "jsonb_build_object('id', l.id, 'workspaceId', l.workspace_id, 'name', l.name, 'description', l.description,
    'createdAt', l.created_at::text, 'updatedAt', l.updated_at::text, 'counts', CASE WHEN ",
            $counted,
            " THEN (
      SELECT jsonb_build_object('subscribed', coalesce(sum(lc.subscribed), 0)::int, 'unsubscribed', coalesce(sum(lc.unsubscribed), 0)::int,
        'unknown', coalesce(sum(lc.unknown), 0)::int, 'suppressed', coalesce(sum(lc.suppressed), 0)::int)
      FROM audience_list_counts lc WHERE lc.workspace_id = l.workspace_id AND lc.list_id = l.id) END)"
        )
    };
}

/// A segment `s` as `RawSegment` reads it. `rule` is its text: see the module comment.
macro_rules! segment_json {
    () => {
        "jsonb_build_object('id', s.id, 'workspaceId', s.workspace_id, 'name', s.name, 'rule', s.rule::text,
    'createdAt', s.created_at::text, 'updatedAt', s.updated_at::text)"
    };
}

// A cursor is an ID to read after. `id > coalesce($n, '')` is the same test as `$n IS NULL OR id > $n` for the IDs
// there are (none is empty) and stays an index bound in a generic plan, where the OR would walk the workspace's rows
// up to the cursor on every page.

const ID_PARAM: &[Type] = auth_params!(Type::TEXT);
const ID_PAGE_PARAMS: &[Type] = auth_params!(Type::INT8, Type::TEXT);
const FLAGGED_PAGE_PARAMS: &[Type] = auth_params!(Type::INT8, Type::TEXT, Type::BOOL);
const CONSENT_PAGE_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::INT8, Type::TEXT);
const LIST_CONTACTS_PARAMS: &[Type] =
    auth_params!(Type::INT8, Type::TEXT, Type::TEXT, Type::BOOL, Type::BOOL);

/// `api/src/audience/consent.ts boundedContactPage` without search, email or list: one page in ID order, cut where
/// the rows' size passes `PAGE_MAX_BYTES` (always at least one), and how many candidates there were. Parameters: the
/// limit, the cursor, consent, suppressed, risky.
static LIST_CONTACTS: Statement = read_statement!(
    "read_list_contacts",
    LIST_CONTACTS_PARAMS,
    "WITH candidate AS (
  SELECT c.id, c.workspace_id, c.email, c.name, c.properties, c.marketing_consent, c.suppressed, c.suppression_reason, c.risk, c.risk_allowed,
    c.last_open_at, c.last_click_at, c.observed_since, c.open_observed_since, c.click_observed_since, c.deleted_at, c.created_at, c.updated_at,
    (octet_length(c.properties::text) + octet_length(c.email) + coalesce(octet_length(c.name), 0) + 384) AS row_bytes
  FROM audience_contacts c
  WHERE ",
    audience_gate!(),
    " AND c.workspace_id = credential.workspace_id AND c.deleted_at IS NULL AND c.id > coalesce($5::text, '')
    AND ($6::text IS NULL OR c.marketing_consent = $6::text)
    AND ($7::bool IS NULL OR c.suppressed = $7::bool)
    AND (NOT $8::bool OR (c.risk IS NOT NULL AND NOT c.risk_allowed))
  ORDER BY c.id ASC LIMIT ($4::bigint + 1)
), sized AS (
  SELECT *, row_number() OVER (ORDER BY id) AS rn, sum(row_bytes) OVER (ORDER BY id ROWS UNBOUNDED PRECEDING) AS cum_bytes
  FROM candidate
), page AS (
  SELECT * FROM sized WHERE rn = 1 OR cum_bytes <= 524288
)
SELECT (SELECT count(*)::int FROM candidate) AS candidate_count,
  coalesce((SELECT jsonb_agg(",
    contact_json!("50"),
    " ORDER BY c.rn) FROM page c), '[]'::jsonb) AS items"
);

/// `findContact`, `readContacts` and `api/src/audience/topics.ts topicStates` for one contact. Parameter: its ID.
static GET_CONTACT: Statement = read_statement!(
    "read_get_contact",
    ID_PARAM,
    "SELECT ",
    contact_json!("200"),
    " || jsonb_build_object('topics', coalesce((
    SELECT jsonb_agg(jsonb_build_object('topicId', tp.id, 'name', tp.name, 'subscribed', coalesce(ct.subscribed, tp.subscribed_by_default),
      'chosen', ct.topic_id IS NOT NULL, 'updatedAt', ct.updated_at::text) ORDER BY tp.id ASC)
    FROM audience_topics tp
    LEFT JOIN audience_contact_topics ct ON ct.workspace_id = tp.workspace_id AND ct.topic_id = tp.id AND ct.contact_id = c.id
    WHERE tp.workspace_id = c.workspace_id AND tp.archived_at IS NULL), '[]'::jsonb)) AS item
FROM audience_contacts c
WHERE ",
    audience_gate!(),
    " AND c.workspace_id = credential.workspace_id AND c.id = $4::text AND c.deleted_at IS NULL
LIMIT 1"
);

/// The contact, then its consent history in ID order. Parameters: the contact's ID, the limit, the cursor.
static LIST_CONTACT_CONSENT_EVENTS: Statement = read_statement!(
    "read_list_contact_consent_events",
    CONSENT_PAGE_PARAMS,
    "WITH parent AS MATERIALIZED (
  SELECT 1 AS ok FROM audience_contacts c
  WHERE ",
    audience_gate!(),
    " AND c.workspace_id = credential.workspace_id AND c.id = $4::text AND c.deleted_at IS NULL
  LIMIT 1
)
SELECT EXISTS (SELECT 1 FROM parent) AS parent_found,
  coalesce((SELECT jsonb_agg(t.obj ORDER BY t.sort_id ASC) FROM (
    SELECT a.id AS sort_id, jsonb_build_object('id', a.id, 'workspaceId', a.workspace_id, 'contactId', a.contact_id, 'email', a.email,
      'status', a.status, 'source', a.source, 'policyVersion', a.policy_version, 'evidence', a.evidence, 'actorKeyId', a.actor_key_id,
      'importId', a.import_id, 'topicId', a.topic_id, 'occurredAt', a.occurred_at::text, 'createdAt', a.created_at::text) AS obj
    FROM parent, audience_consent_audit a
    WHERE a.workspace_id = credential.workspace_id AND a.contact_id = $4::text AND a.id > coalesce($6::text, '')
    ORDER BY a.id ASC LIMIT ($5::bigint + 1)) t), '[]'::jsonb) AS items"
);

/// The workspace's lists in ID order. Parameters: the limit, the cursor, whether to count.
static LIST_CONTACT_LISTS: Statement = read_statement!(
    "read_list_contact_lists",
    FLAGGED_PAGE_PARAMS,
    "SELECT coalesce((SELECT jsonb_agg(t.obj ORDER BY t.sort_id ASC) FROM (
  SELECT l.id AS sort_id, ",
    list_json!("$6::bool"),
    " AS obj
  FROM audience_lists l
  WHERE ",
    audience_gate!(),
    " AND l.workspace_id = credential.workspace_id AND l.id > coalesce($5::text, '')
  ORDER BY l.id ASC LIMIT ($4::bigint + 1)) t), '[]'::jsonb) AS items"
);

/// One list with its counts. Parameter: its ID.
static GET_CONTACT_LIST: Statement = read_statement!(
    "read_get_contact_list",
    ID_PARAM,
    "SELECT ",
    list_json!("true"),
    " AS item
FROM audience_lists l
WHERE ",
    audience_gate!(),
    " AND l.workspace_id = credential.workspace_id AND l.id = $4::text
LIMIT 1"
);

/// The workspace's topics in ID order: the archived ones, or the others. Parameters: the limit, the cursor, archived.
static LIST_TOPICS: Statement = read_statement!(
    "read_list_topics",
    FLAGGED_PAGE_PARAMS,
    "SELECT coalesce((SELECT jsonb_agg(t.obj ORDER BY t.sort_id ASC) FROM (
  SELECT tp.id AS sort_id, jsonb_build_object('id', tp.id, 'workspaceId', tp.workspace_id, 'name', tp.name, 'description', tp.description,
    'subscribedByDefault', tp.subscribed_by_default, 'archivedAt', tp.archived_at::text, 'createdAt', tp.created_at::text,
    'updatedAt', tp.updated_at::text) AS obj
  FROM audience_topics tp
  WHERE ",
    audience_gate!(),
    " AND tp.workspace_id = credential.workspace_id
    AND CASE WHEN $6::bool THEN tp.archived_at IS NOT NULL ELSE tp.archived_at IS NULL END
    AND tp.id > coalesce($5::text, '')
  ORDER BY tp.id ASC LIMIT ($4::bigint + 1)) t), '[]'::jsonb) AS items"
);

/// The workspace's segments in ID order. Parameters: the limit, the cursor.
static LIST_SEGMENTS: Statement = read_statement!(
    "read_list_segments",
    ID_PAGE_PARAMS,
    "SELECT coalesce((SELECT jsonb_agg(t.obj ORDER BY t.sort_id ASC) FROM (
  SELECT s.id AS sort_id, ",
    segment_json!(),
    " AS obj
  FROM audience_segments s
  WHERE ",
    audience_gate!(),
    " AND s.workspace_id = credential.workspace_id AND s.id > coalesce($5::text, '')
  ORDER BY s.id ASC LIMIT ($4::bigint + 1)) t), '[]'::jsonb) AS items"
);

/// One segment. Parameter: its ID.
static GET_SEGMENT: Statement = read_statement!(
    "read_get_segment",
    ID_PARAM,
    "SELECT ",
    segment_json!(),
    " AS item
FROM audience_segments s
WHERE ",
    audience_gate!(),
    " AND s.workspace_id = credential.workspace_id AND s.id = $4::text
LIMIT 1"
);

/// One template asset of the workspace, whatever the key's sender domains (`api/src/sending/templates.ts`), without
/// where it is stored or its checksum. Parameter: its ID.
static GET_TEMPLATE_ASSET: Statement = read_statement!(
    "read_get_template_asset",
    ID_PARAM,
    "SELECT jsonb_build_object('id', ta.id, 'filename', ta.filename, 'contentType', ta.content_type, 'size', ta.size,
  'disposition', ta.disposition, 'contentId', ta.content_id, 'createdAt', ta.created_at::text) AS item
FROM template_assets ta
WHERE ",
    read_gate!(),
    " AND ta.workspace_id = credential.workspace_id AND ta.id = $4::text
LIMIT 1"
);

/// `api/src/campaigns/views.ts campaignStateColumns` of the one campaign the key may see
/// (`api/src/sending/schemas.ts campaignWhere`). Parameter: its ID.
static GET_CAMPAIGN_STATE: Statement = read_statement!(
    "read_get_campaign_state",
    ID_PARAM,
    "SELECT jsonb_build_object('id', c.id, 'revision', c.revision, 'updatedAt', c.updated_at::text, 'state', c.state,
  'scheduledAt', c.scheduled_at::text, 'archivedAt', c.archived_at::text) AS item
FROM sending_campaigns c
WHERE ",
    read_gate!(),
    " AND ",
    campaign_where!("c"),
    " AND c.id = $4::text
LIMIT 1"
);

static STATEMENTS: [&Statement; 10] = [
    &LIST_CONTACTS,
    &GET_CONTACT,
    &LIST_CONTACT_CONSENT_EVENTS,
    &LIST_CONTACT_LISTS,
    &GET_CONTACT_LIST,
    &LIST_TOPICS,
    &LIST_SEGMENTS,
    &GET_SEGMENT,
    &GET_TEMPLATE_ASSET,
    &GET_CAMPAIGN_STATE,
];

pub(crate) fn statements() -> &'static [&'static Statement] {
    &STATEMENTS
}

pub(crate) async fn list_contacts(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &ContactsQuery,
) -> Read {
    let read = run(
        db,
        settings,
        key_hash,
        &LIST_CONTACTS,
        &[
            &query.limit,
            &query.cursor,
            &query.consent,
            &query.suppressed,
            &query.risky,
        ],
        |key, row| {
            audience_read(key)?;
            let candidates: Option<i32> = column(row, "candidate_count")?;
            contacts_page(items(row)?, candidates.unwrap_or(0), query.limit)
        },
    )
    .await;
    with_read_limit(read, AUDIENCE_READ_SECONDS)
}

pub(crate) async fn get_contact(db: &Database, settings: &Owned, key_hash: &str, id: &str) -> Read {
    run(db, settings, key_hash, &GET_CONTACT, &[&id], |key, row| {
        audience_read(key)?;
        contact_detail(found(row, "Contact")?)
    })
    .await
}

pub(crate) async fn list_contact_consent_events(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    query: &IdPageQuery,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &LIST_CONTACT_CONSENT_EVENTS,
        &[&id, &query.limit, &query.cursor],
        |key, row| {
            audience_read(key)?;
            if !column::<bool>(row, "parent_found")? {
                return Err(not_found("Contact"));
            }
            consent_page(items(row)?, query.limit)
        },
    )
    .await
}

pub(crate) async fn list_contact_lists(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &ListsQuery,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &LIST_CONTACT_LISTS,
        &[&query.limit, &query.cursor, &query.counts],
        |key, row| {
            audience_read(key)?;
            lists_page(items(row)?, query.limit, query.counts)
        },
    )
    .await
}

pub(crate) async fn get_contact_list(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &GET_CONTACT_LIST,
        &[&id],
        |key, row| {
            audience_read(key)?;
            contact_list(found(row, "List")?)
        },
    )
    .await
}

pub(crate) async fn list_topics(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &TopicsQuery,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &LIST_TOPICS,
        &[&query.limit, &query.cursor, &query.archived],
        |key, row| {
            audience_read(key)?;
            topics_page(items(row)?, query.limit)
        },
    )
    .await
}

pub(crate) async fn list_segments(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &IdPageQuery,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &LIST_SEGMENTS,
        &[&query.limit, &query.cursor],
        |key, row| {
            audience_read(key)?;
            segments_page(items(row)?, query.limit)
        },
    )
    .await
}

pub(crate) async fn get_segment(db: &Database, settings: &Owned, key_hash: &str, id: &str) -> Read {
    run(db, settings, key_hash, &GET_SEGMENT, &[&id], |key, row| {
        audience_read(key)?;
        segment(found(row, "Segment")?)
    })
    .await
}

pub(crate) async fn get_template_asset(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &GET_TEMPLATE_ASSET,
        &[&id],
        |key, row| {
            auth::require_read(key, &AUDIENCE_READ)?;
            template_asset(found(row, "Template asset")?)
        },
    )
    .await
}

pub(crate) async fn get_campaign_state(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &GET_CAMPAIGN_STATE,
        &[&id],
        |key, row| {
            auth::require_read(key, &AUDIENCE_READ)?;
            campaign_state(found(row, "Campaign")?)
        },
    )
    .await
}

/// The workspace audience's two refusals, in TypeScript's order: the middleware's of a key limited to sender domains
/// (`api/src/app.ts` over `unrestrictedRoute`), then `actor(c)`'s of one without read.
fn audience_read(key: &KeyRow) -> Result<(), Failure> {
    auth::require_unrestricted(
        key,
        "The workspace audience needs",
        &AUDIENCE_READ_WORKSPACE,
    )?;
    auth::require_read(key, &AUDIENCE_READ)
}

/// A list statement's rows.
fn items(row: &Row) -> Result<Value, Failure> {
    column(row, "items")
}

/// A detail statement's row, or `api/src/core/errors.ts notFound` of `entity`.
fn found(row: &Row, entity: &str) -> Result<Value, Failure> {
    column::<Option<Value>>(row, "item")?.ok_or_else(|| not_found(entity))
}

/// What a statement built, as the type that reads it. A stored row no schema of TypeScript's would hold is a failure.
fn stored<T: DeserializeOwned>(value: Value) -> Result<T, Failure> {
    serde_json::from_value(value).map_err(|_| Failure::internal())
}

fn written<T: Serialize>(value: &T) -> Result<String, Failure> {
    serde_json::to_string(value).map_err(|_| Failure::internal())
}

fn page_size(limit: i64) -> usize {
    usize::try_from(limit).unwrap_or(0)
}

/// `api/src/audience/schemas.ts paginate`: the first `limit` of `limit + 1` rows, and the last of them's ID while
/// more follow.
fn paginate<T>(mut rows: Vec<T>, limit: i64, id: impl Fn(&T) -> &str) -> (Vec<T>, Option<String>) {
    let size = page_size(limit);
    let next = if rows.len() > size {
        size.checked_sub(1)
            .and_then(|last| rows.get(last))
            .map(|row| id(row).to_owned())
    } else {
        None
    };
    rows.truncate(size);
    (rows, next)
}

/// `paginate`'s page of rows written already, each beside its ID.
fn written_page(rows: &[(String, String)], more: bool) -> Result<String, Failure> {
    build_bounded_page_json(rows, more, usize::MAX, |last| Some(last.to_owned()))
        .ok_or_else(Failure::internal)
}

/// One JSON object, written member by member in the order TypeScript's object lists them.
struct Object(String);

impl Object {
    fn open() -> Self {
        Self(String::from("{"))
    }

    /// A member whose value is JSON already. Every name here is a plain word: nothing to escape.
    fn raw(&mut self, name: &str, json: &str) {
        if self.0.len() > 1 {
            self.0.push(',');
        }
        self.0.push('"');
        self.0.push_str(name);
        self.0.push_str("\":");
        self.0.push_str(json);
    }

    fn member<T: Serialize + ?Sized>(&mut self, name: &str, value: &T) -> Option<()> {
        let json = serde_json::to_string(value).ok()?;
        self.raw(name, &json);
        Some(())
    }

    fn close(mut self) -> String {
        self.0.push('}');
        self.0
    }
}

/// A contact's row (`api/src/db/audience.ts contacts`) with its lists, and on getContact its topics. Timestamps stay
/// Postgres's text, as drizzle returns them.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawContact {
    id: String,
    workspace_id: String,
    email: String,
    name: Option<String>,
    /// The stored JSON, as Postgres writes it.
    properties: String,
    marketing_consent: String,
    suppressed: bool,
    suppression_reason: Option<String>,
    risk: Option<String>,
    risk_allowed: bool,
    last_open_at: Option<String>,
    last_click_at: Option<String>,
    observed_since: Option<String>,
    open_observed_since: Option<String>,
    click_observed_since: Option<String>,
    deleted_at: Option<String>,
    created_at: String,
    updated_at: String,
    list_ids: Vec<String>,
    #[serde(default)]
    topics: Vec<TopicState>,
}

impl RawContact {
    /// `ContactRead`, or with `detail` `ContactDetail`: `contactBody` (the risk as reason, suggestion and allowance,
    /// never riskAllowed) and the list IDs. The members are in TypeScript's order, which differs in where the risk is:
    /// listContacts builds its rows by hand (`api/src/audience/consent.ts mapRawContact`, risk after
    /// suppressionReason), getContact reads the table's columns (risk after updatedAt).
    fn json(&self, detail: bool) -> Option<String> {
        let risk = contact_risk(&self.email, self.risk.as_deref(), self.risk_allowed);
        let mut object = Object::open();
        object.member("id", &self.id)?;
        object.member("workspaceId", &self.workspace_id)?;
        object.member("email", &self.email)?;
        object.member("name", &self.name)?;
        object.raw("properties", &js_json(&self.properties)?);
        object.member("marketingConsent", &self.marketing_consent)?;
        object.member("suppressed", &self.suppressed)?;
        object.member("suppressionReason", &self.suppression_reason)?;
        if !detail {
            object.member("risk", &risk)?;
        }
        object.member("lastOpenAt", &self.last_open_at)?;
        object.member("lastClickAt", &self.last_click_at)?;
        object.member("observedSince", &self.observed_since)?;
        object.member("openObservedSince", &self.open_observed_since)?;
        object.member("clickObservedSince", &self.click_observed_since)?;
        object.member("deletedAt", &self.deleted_at)?;
        object.member("createdAt", &self.created_at)?;
        object.member("updatedAt", &self.updated_at)?;
        if detail {
            object.member("risk", &risk)?;
        }
        object.member("listIds", &self.list_ids)?;
        if detail {
            object.member("topics", &self.topics)?;
        }
        Some(object.close())
    }
}

/// `api/src/audience/topics.ts ContactTopic`: a topic that isn't archived, with the contact's choice or its default.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct TopicState {
    topic_id: String,
    name: String,
    subscribed: bool,
    chosen: bool,
    updated_at: Option<String>,
}

/// listContacts's answer: `readContacts` over the page, then `api/src/core/read-bounds.ts buildBoundedPageJson`.
/// `candidates` is how many rows the statement found before it cut the page by size.
fn contacts_page(items: Value, candidates: i32, limit: i64) -> Result<String, Failure> {
    let mut contacts: Vec<RawContact> = stored(items)?;
    contacts.truncate(page_size(limit));
    let rows = contacts
        .iter()
        .map(|contact| contact.json(false).map(|json| (contact.id.clone(), json)))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(Failure::internal)?;
    let more = usize::try_from(candidates).unwrap_or(0) > rows.len();
    build_bounded_page_json(&rows, more, PAGE_MAX_BYTES, |last| Some(last.to_owned()))
        .ok_or_else(Failure::internal)
}

/// getContact's answer. A topic choice's time is ISO 8601 (`topicStates` calls `isoTime`); the contact's own are not.
fn contact_detail(item: Value) -> Result<String, Failure> {
    let mut contact: RawContact = stored(item)?;
    for topic in &mut contact.topics {
        topic.updated_at = iso_opt(topic.updated_at.as_deref())?;
    }
    contact.json(true).ok_or_else(Failure::internal)
}

/// `api/src/audience/schemas.ts Audit`: a row of `audience_consent_audit` as it is.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConsentEvent {
    id: String,
    workspace_id: String,
    contact_id: String,
    email: String,
    status: String,
    source: String,
    policy_version: Option<String>,
    evidence: Option<String>,
    actor_key_id: Option<String>,
    import_id: Option<String>,
    topic_id: Option<String>,
    occurred_at: String,
    created_at: String,
}

fn consent_page(items: Value, limit: i64) -> Result<String, Failure> {
    let events: Vec<ConsentEvent> = stored(items)?;
    let (events, next) = paginate(events, limit, |event| event.id.as_str());
    page_json(&events, next.as_deref()).ok_or_else(Failure::internal)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawList {
    id: String,
    workspace_id: String,
    name: String,
    description: String,
    created_at: String,
    updated_at: String,
    counts: Option<RawCounts>,
}

/// The sums of a list's rows in `audience_list_counts`.
#[derive(Deserialize)]
struct RawCounts {
    subscribed: i32,
    unsubscribed: i32,
    unknown: i32,
    suppressed: i32,
}

impl RawList {
    /// `ContactListRead`: with `counted` the list's counts and their total (`readLists`), null without.
    fn read(self, counted: bool) -> Result<ListRead, Failure> {
        let counts = match (counted, self.counts) {
            (false, _) => None,
            (true, Some(counts)) => Some(ListCounts {
                total: [
                    counts.subscribed,
                    counts.unsubscribed,
                    counts.unknown,
                    counts.suppressed,
                ]
                .into_iter()
                .map(i64::from)
                .sum(),
                subscribed: counts.subscribed,
                unsubscribed: counts.unsubscribed,
                unknown: counts.unknown,
                suppressed: counts.suppressed,
            }),
            (true, None) => return Err(Failure::internal()),
        };
        Ok(ListRead {
            id: self.id,
            workspace_id: self.workspace_id,
            name: self.name,
            description: self.description,
            created_at: self.created_at,
            updated_at: self.updated_at,
            counts,
        })
    }
}

/// `api/src/audience/schemas.ts ListRead`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListRead {
    id: String,
    workspace_id: String,
    name: String,
    description: String,
    created_at: String,
    updated_at: String,
    counts: Option<ListCounts>,
}

#[derive(Serialize)]
struct ListCounts {
    total: i64,
    subscribed: i32,
    unsubscribed: i32,
    unknown: i32,
    suppressed: i32,
}

fn lists_page(items: Value, limit: i64, counted: bool) -> Result<String, Failure> {
    let lists: Vec<RawList> = stored(items)?;
    let (lists, next) = paginate(lists, limit, |list| list.id.as_str());
    let lists = lists
        .into_iter()
        .map(|list| list.read(counted))
        .collect::<Result<Vec<_>, _>>()?;
    page_json(&lists, next.as_deref()).ok_or_else(Failure::internal)
}

/// getContactList's answer: the list, always counted.
fn contact_list(item: Value) -> Result<String, Failure> {
    written(&stored::<RawList>(item)?.read(true)?)
}

/// `api/src/audience/topics.ts topicView`. Without counts there is no `counts` member at all.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Topic {
    id: String,
    workspace_id: String,
    name: String,
    description: String,
    subscribed_by_default: bool,
    archived_at: Option<String>,
    created_at: String,
    updated_at: String,
}

fn topics_page(items: Value, limit: i64) -> Result<String, Failure> {
    let topics: Vec<Topic> = stored(items)?;
    let (mut topics, next) = paginate(topics, limit, |topic| topic.id.as_str());
    for topic in &mut topics {
        topic.archived_at = iso_opt(topic.archived_at.as_deref())?;
        topic.created_at = iso_req(&topic.created_at)?;
        topic.updated_at = iso_req(&topic.updated_at)?;
    }
    page_json(&topics, next.as_deref()).ok_or_else(Failure::internal)
}

/// A row of `audience_segments`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSegment {
    id: String,
    workspace_id: String,
    name: String,
    /// The stored JSON, as Postgres writes it.
    rule: String,
    created_at: String,
    updated_at: String,
}

impl RawSegment {
    /// `api/src/audience/schemas.ts Segment`: the row as it is, its rule never evaluated.
    fn json(&self) -> Option<String> {
        let mut object = Object::open();
        object.member("id", &self.id)?;
        object.member("workspaceId", &self.workspace_id)?;
        object.member("name", &self.name)?;
        object.raw("rule", &js_json(&self.rule)?);
        object.member("createdAt", &self.created_at)?;
        object.member("updatedAt", &self.updated_at)?;
        Some(object.close())
    }
}

fn segments_page(items: Value, limit: i64) -> Result<String, Failure> {
    let segments: Vec<RawSegment> = stored(items)?;
    let (segments, next) = paginate(segments, limit, |segment| segment.id.as_str());
    let rows = segments
        .iter()
        .map(|segment| segment.json().map(|json| (segment.id.clone(), json)))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(Failure::internal)?;
    written_page(&rows, next.is_some())
}

fn segment(item: Value) -> Result<String, Failure> {
    stored::<RawSegment>(item)?
        .json()
        .ok_or_else(Failure::internal)
}

/// `api/src/sending/templates.ts Asset`.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct TemplateAsset {
    id: String,
    filename: String,
    content_type: String,
    size: i32,
    disposition: String,
    content_id: Option<String>,
    created_at: String,
}

/// getTemplateAsset's answer: `Asset.parse` of the row.
fn template_asset(item: Value) -> Result<String, Failure> {
    let asset: TemplateAsset = stored(item)?;
    if !matches!(asset.disposition.as_str(), "attachment" | "inline") {
        return Err(Failure::internal());
    }
    written(&asset)
}

/// `api/src/core/states.ts CAMPAIGN_STATES`.
const CAMPAIGN_STATES: [&str; 8] = [
    "draft",
    "preparing",
    "scheduled",
    "sending",
    "paused",
    "done",
    "failed",
    "canceled",
];

/// `api/src/sending/schemas.ts CampaignState`.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct CampaignState {
    id: String,
    revision: i32,
    updated_at: String,
    state: String,
    scheduled_at: Option<String>,
    archived_at: Option<String>,
}

/// getCampaignState's answer: `CampaignState.parse` of `api/src/campaigns/views.ts campaignTimes` of the row.
fn campaign_state(item: Value) -> Result<String, Failure> {
    let mut campaign: CampaignState = stored(item)?;
    campaign.updated_at = iso_req(&campaign.updated_at)?;
    campaign.scheduled_at = iso_opt(campaign.scheduled_at.as_deref())?;
    campaign.archived_at = iso_opt(campaign.archived_at.as_deref())?;
    if !CAMPAIGN_STATES.contains(&campaign.state.as_str()) {
        return Err(Failure::internal());
    }
    written(&campaign)
}

/// How deep stored JSON may nest and still be rewritten. A contact's properties are one object of scalars and a
/// segment's rule nests four groups at most.
const JSON_DEPTH: usize = 64;

/// `JSON.stringify(JSON.parse(text))` for the text Postgres writes jsonb as: what TypeScript answers with after its
/// driver parsed the column. Nothing is decoded on the way:
/// - a string is copied as written (Postgres and JSON.stringify escape the same characters the same way);
/// - a number is read as the double JSON.parse makes of it and written as JavaScript writes one (`js_number`);
/// - an object's members keep Postgres's order, but for the names JavaScript lists first (`array_index`).
///
/// None for text that isn't JSON, or nests deeper than `JSON_DEPTH`.
fn js_json(text: &str) -> Option<String> {
    let mut reader = JsonText { text, at: 0 };
    let mut out = String::with_capacity(text.len());
    reader.value(&mut out, 0)?;
    reader.skip_space();
    (reader.at == text.len()).then_some(out)
}

struct JsonText<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> JsonText<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn value(&mut self, out: &mut String, depth: usize) -> Option<()> {
        self.skip_space();
        match self.peek()? {
            b'{' => self.object(out, depth),
            b'[' => self.array(out, depth),
            b'"' => {
                out.push_str(self.string()?);
                Some(())
            }
            b't' => self.word("true", out),
            b'f' => self.word("false", out),
            b'n' => self.word("null", out),
            _ => self.number(out),
        }
    }

    fn word(&mut self, word: &str, out: &mut String) -> Option<()> {
        let end = self.at.checked_add(word.len())?;
        if self.text.get(self.at..end)? != word {
            return None;
        }
        self.at = end;
        out.push_str(word);
        Some(())
    }

    /// One string as it is written, quotes and escapes included.
    fn string(&mut self) -> Option<&'a str> {
        let text = self.text;
        let bytes = text.as_bytes();
        let start = self.at;
        let mut at = start.checked_add(1)?;
        loop {
            match *bytes.get(at)? {
                b'"' => break,
                b'\\' => at = at.checked_add(2)?,
                _ => at = at.checked_add(1)?,
            }
        }
        let end = at.checked_add(1)?;
        self.at = end;
        text.get(start..end)
    }

    fn number(&mut self, out: &mut String) -> Option<()> {
        let text = self.text;
        let bytes = text.as_bytes();
        let start = self.at;
        let mut end = start;
        while bytes.get(end).copied().is_some_and(|byte| {
            byte.is_ascii_digit() || matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E')
        }) {
            end += 1;
        }
        let token = text.get(start..end)?;
        if !token.starts_with(|first: char| first == '-' || first.is_ascii_digit()) {
            return None;
        }
        let value: f64 = token.parse().ok()?;
        out.push_str(&js_number(value)?);
        self.at = end;
        Some(())
    }

    fn array(&mut self, out: &mut String, depth: usize) -> Option<()> {
        if depth >= JSON_DEPTH {
            return None;
        }
        self.at += 1;
        out.push('[');
        self.skip_space();
        if self.peek()? == b']' {
            self.at += 1;
            out.push(']');
            return Some(());
        }
        loop {
            self.value(out, depth + 1)?;
            self.skip_space();
            let next = self.peek()?;
            self.at += 1;
            match next {
                b',' => out.push(','),
                b']' => {
                    out.push(']');
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn object(&mut self, out: &mut String, depth: usize) -> Option<()> {
        if depth >= JSON_DEPTH {
            return None;
        }
        self.at += 1;
        self.skip_space();
        if self.peek()? == b'}' {
            self.at += 1;
            out.push_str("{}");
            return Some(());
        }
        let mut indexed: Vec<(u32, String)> = Vec::new();
        let mut named: Vec<String> = Vec::new();
        loop {
            self.skip_space();
            if self.peek()? != b'"' {
                return None;
            }
            let name = self.string()?;
            self.skip_space();
            if self.peek()? != b':' {
                return None;
            }
            self.at += 1;
            let mut member = String::with_capacity(name.len().saturating_add(16));
            member.push_str(name);
            member.push(':');
            self.value(&mut member, depth + 1)?;
            match array_index(name) {
                Some(index) => indexed.push((index, member)),
                None => named.push(member),
            }
            self.skip_space();
            let next = self.peek()?;
            self.at += 1;
            match next {
                b',' => {}
                b'}' => break,
                _ => return None,
            }
        }
        indexed.sort_by_key(|(index, _)| *index);
        out.push('{');
        let members = indexed.iter().map(|(_, member)| member).chain(&named);
        for (position, member) in members.enumerate() {
            if position > 0 {
                out.push(',');
            }
            out.push_str(member);
        }
        out.push('}');
        Some(())
    }
}

/// The array index a quoted member name is to JavaScript: a whole number below 2^32 - 1 written the one canonical
/// way. An object lists these first, in numeric order, whatever order they were added in.
fn array_index(quoted: &str) -> Option<u32> {
    let digits = quoted.strip_prefix('"')?.strip_suffix('"')?;
    let canonical = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    if !canonical {
        return None;
    }
    digits.parse::<u32>().ok().filter(|index| *index < u32::MAX)
}

/// ECMAScript's Number::toString, as JSON.stringify writes a number: the shortest digits that read back as the same
/// double, as a plain decimal from 1e-6 up to 1e21 and with an exponent beyond. A number past a double's range parses
/// to Infinity, which JSON.stringify writes as null.
fn js_number(value: f64) -> Option<String> {
    if !value.is_finite() {
        return Some("null".to_owned());
    }
    if value == 0.0 {
        return Some("0".to_owned());
    }
    let magnitude = value.abs();
    // Rust's exponent form has the same shortest digits: d[.ddd]e[-]x.
    let scientific = format!("{magnitude:e}");
    let (mantissa, exponent) = scientific.split_once('e')?;
    let exponent: i32 = exponent.parse().ok()?;
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let count = i32::try_from(digits.len()).ok()?;
    // Where the decimal point is, counted in digits from the first one (the specification's n).
    let point = exponent.checked_add(1)?;
    let mut out = String::with_capacity(digits.len().saturating_add(8));
    if value < 0.0 {
        out.push('-');
    }
    if (count..=21).contains(&point) {
        out.push_str(&digits);
        for _ in count..point {
            out.push('0');
        }
    } else if (1..=21).contains(&point) {
        let (whole, fraction) = digits.split_at_checked(usize::try_from(point).ok()?)?;
        out.push_str(whole);
        out.push('.');
        out.push_str(fraction);
    } else if (-5..=0).contains(&point) {
        out.push_str("0.");
        for _ in point..0 {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        let (first, rest) = digits.split_at_checked(1)?;
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        out.push(if exponent < 0 { '-' } else { '+' });
        out.push_str(&exponent.unsigned_abs().to_string());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::key;
    use axum::http::StatusCode;
    use serde_json::json;

    const LISTED: &str = r#"{"id":"con_1","workspaceId":"ws_0","email":"ada@example.com","name":null,"properties":{"plan":"pro","seats":3},"marketingConsent":"subscribed","suppressed":false,"suppressionReason":null,"risk":{"reason":"role","suggestion":null,"allowed":true},"lastOpenAt":null,"lastClickAt":"2026-12-18 14:30:00.123456+00","observedSince":null,"openObservedSince":null,"clickObservedSince":null,"deletedAt":null,"createdAt":"2026-12-01 09:00:00+00","updatedAt":"2026-12-18 14:30:00.123456+00","listIds":["lst_1","lst_2"]}"#;

    const DETAILED: &str = r#"{"id":"con_1","workspaceId":"ws_0","email":"ada@example.com","name":null,"properties":{"plan":"pro","seats":3},"marketingConsent":"subscribed","suppressed":false,"suppressionReason":null,"lastOpenAt":null,"lastClickAt":"2026-12-18 14:30:00.123456+00","observedSince":null,"openObservedSince":null,"clickObservedSince":null,"deletedAt":null,"createdAt":"2026-12-01 09:00:00+00","updatedAt":"2026-12-18 14:30:00.123456+00","risk":{"reason":"role","suggestion":null,"allowed":true},"listIds":["lst_1","lst_2"],"topics":[{"topicId":"top_1","name":"News","subscribed":true,"chosen":true,"updatedAt":"2026-11-29T14:30:00.123Z"},{"topicId":"top_2","name":"Events","subscribed":false,"chosen":false,"updatedAt":null}]}"#;

    /// A contact as the statements build it: `properties` is Postgres's text of the stored JSON.
    fn contact(id: &str) -> Value {
        json!({
            "id": id,
            "workspaceId": "ws_0",
            "email": "ada@example.com",
            "name": null,
            "properties": r#"{"plan": "pro", "seats": 3}"#,
            "marketingConsent": "subscribed",
            "suppressed": false,
            "suppressionReason": null,
            "risk": "role",
            "riskAllowed": true,
            "lastOpenAt": null,
            "lastClickAt": "2026-12-18 14:30:00.123456+00",
            "observedSince": null,
            "openObservedSince": null,
            "clickObservedSince": null,
            "deletedAt": null,
            "createdAt": "2026-12-01 09:00:00+00",
            "updatedAt": "2026-12-18 14:30:00.123456+00",
            "listIds": ["lst_1", "lst_2"]
        })
    }

    fn internal(result: Result<String, Failure>) {
        let failure = result.unwrap_err();
        assert_eq!(failure.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(failure.code, "INTERNAL_ERROR");
    }

    #[test]
    fn numbers_are_written_as_javascript_writes_them() {
        for (value, expected) in [
            (0.0, "0"),
            (-0.0, "0"),
            (42.0, "42"),
            (-7.0, "-7"),
            (1.5, "1.5"),
            (0.5, "0.5"),
            (-0.25, "-0.25"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (-1e-7, "-1e-7"),
            (1.2345e-7, "1.2345e-7"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1.5e300, "1.5e+300"),
            (f64::INFINITY, "null"),
            (f64::NEG_INFINITY, "null"),
            (f64::NAN, "null"),
        ] {
            assert_eq!(js_number(value).as_deref(), Some(expected), "{value}");
        }
    }

    #[test]
    fn stored_json_is_rewritten_as_javascript_rewrites_it() {
        for (text, expected) in [
            ("{}", "{}"),
            ("[ ]", "[]"),
            (
                " [1, 2.50, -0, true, false, null] ",
                "[1,2.5,0,true,false,null]",
            ),
            // Strings are copied, escapes and spaces included.
            (
                r#"{"a b": "q \" , : \\ \u001f é", "c": ""}"#,
                r#"{"a b":"q \" , : \\ \u001f é","c":""}"#,
            ),
            // Array indexes first, in numeric order; then the other names in stored order.
            (
                r#"{"b": 1, "a": [{"x": null}], "10": true, "2": "two", "01": 0, "4294967295": 0}"#,
                r#"{"2":"two","10":true,"b":1,"a":[{"x":null}],"01":0,"4294967295":0}"#,
            ),
            // The double JSON.parse reads, with JavaScript's digits.
            ("0.30000000000000004", "0.30000000000000004"),
            ("9007199254740993", "9007199254740992"),
            ("123456789012345680000", "123456789012345680000"),
            ("10000000000000000000000000", "1e+25"),
            ("0.0000001", "1e-7"),
            (r#"{"big": 1e400}"#, r#"{"big":null}"#),
        ] {
            assert_eq!(js_json(text).as_deref(), Some(expected), "{text}");
        }
        for text in [
            "",
            "{",
            r#"{"a":}"#,
            r#"{"a" 1}"#,
            "{a: 1}",
            "[1,]",
            "[1 2]",
            "nul",
            r#"{"a":1} x"#,
            "+1",
            ".5",
            "1.2.3",
            r#""open"#,
            "NaN",
        ] {
            assert_eq!(js_json(text), None, "{text}");
        }
        let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        assert_eq!(js_json(&nested(JSON_DEPTH)), Some(nested(JSON_DEPTH)));
        assert_eq!(js_json(&nested(JSON_DEPTH + 1)), None);
    }

    #[test]
    fn array_indexes_are_javascripts() {
        assert_eq!(array_index(r#""0""#), Some(0));
        assert_eq!(array_index(r#""4294967294""#), Some(4_294_967_294));
        for name in [
            r#""4294967295""#,
            r#""01""#,
            r#""-1""#,
            r#""1.5""#,
            r#""""#,
            r#""a1""#,
            r#""99999999999""#,
            "7",
        ] {
            assert_eq!(array_index(name), None, "{name}");
        }
    }

    #[test]
    fn a_contact_page_is_cut_and_continued_as_typescript_does() {
        let items = json!([contact("con_1"), contact("con_2"), contact("con_3")]);
        // The statement read limit + 1: the page is the first two, and the cursor is the last one's ID.
        let page = contacts_page(items, 3, 2).unwrap();
        let second = LISTED.replace("con_1", "con_2");
        assert_eq!(
            page,
            format!(r#"{{"data":[{LISTED},{second}],"nextCursor":"con_2"}}"#)
        );
        assert!(!page.contains("riskAllowed"));
        // Nothing after the page.
        let page = contacts_page(json!([contact("con_1")]), 1, 2).unwrap();
        assert_eq!(page, format!(r#"{{"data":[{LISTED}],"nextCursor":null}}"#));
        // The statement cut the page by size: more candidates than rows.
        let page = contacts_page(json!([contact("con_1")]), 2, 25).unwrap();
        assert_eq!(
            page,
            format!(r#"{{"data":[{LISTED}],"nextCursor":"con_1"}}"#)
        );
        assert_eq!(
            contacts_page(json!([]), 0, 25).unwrap(),
            r#"{"data":[],"nextCursor":null}"#
        );
    }

    #[test]
    fn a_contact_page_stays_within_its_bytes() {
        let large = |id: &str| {
            let mut row = contact(id);
            row["properties"] = json!(format!(r#"{{"blob": "{}"}}"#, "x".repeat(300_000)));
            row
        };
        let body = contacts_page(json!([large("con_1"), large("con_2")]), 2, 25).unwrap();
        assert!(body.len() < PAGE_MAX_BYTES);
        let page: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["data"].as_array().unwrap().len(), 1);
        assert_eq!(page["nextCursor"], "con_1");
    }

    #[test]
    fn a_contact_risk_is_shown_or_null() {
        let mut unknown = contact("con_1");
        unknown["risk"] = json!("something_new");
        let mut none = contact("con_1");
        none["risk"] = json!(null);
        none["riskAllowed"] = json!(false);
        for item in [unknown, none] {
            let body = stored::<RawContact>(item).unwrap().json(false).unwrap();
            assert!(body.contains(r#""suppressionReason":null,"risk":null,"lastOpenAt""#));
        }
        let mut typo = contact("con_1");
        typo["email"] = json!("user@gmial.com");
        typo["risk"] = json!("typo_domain");
        typo["riskAllowed"] = json!(false);
        let body = stored::<RawContact>(typo).unwrap().json(false).unwrap();
        assert!(body.contains(
            r#""risk":{"reason":"typo_domain","suggestion":"user@gmail.com","allowed":false}"#
        ));
    }

    #[test]
    fn a_contact_detail_has_its_topics_in_iso_time() {
        let mut item = contact("con_1");
        item["topics"] = json!([
            { "topicId": "top_1", "name": "News", "subscribed": true, "chosen": true, "updatedAt": "2026-11-29 14:30:00.123456+00" },
            { "topicId": "top_2", "name": "Events", "subscribed": false, "chosen": false, "updatedAt": null }
        ]);
        assert_eq!(contact_detail(item.clone()).unwrap(), DETAILED);

        item["topics"][0]["updatedAt"] = json!("yesterday");
        internal(contact_detail(item));

        let mut item = contact("con_1");
        item["properties"] = json!("{not json");
        internal(contact_detail(item));
        internal(contact_detail(json!({ "id": "con_1" })));
    }

    #[test]
    fn consent_events_page_by_id() {
        let event = |id: &str| {
            json!({
                "id": id,
                "workspaceId": "ws_0",
                "contactId": "con_1",
                "email": "ada@example.com",
                "status": "subscribed",
                "source": "api",
                "policyVersion": null,
                "evidence": "Checkout",
                "actorKeyId": "key_1",
                "importId": null,
                "topicId": null,
                "occurredAt": "2026-12-01 09:00:00+00",
                "createdAt": "2026-12-01 09:00:00.5+00"
            })
        };
        let shown = r#"{"id":"cns_1","workspaceId":"ws_0","contactId":"con_1","email":"ada@example.com","status":"subscribed","source":"api","policyVersion":null,"evidence":"Checkout","actorKeyId":"key_1","importId":null,"topicId":null,"occurredAt":"2026-12-01 09:00:00+00","createdAt":"2026-12-01 09:00:00.5+00"}"#;
        let items = json!([event("cns_1"), event("cns_2"), event("cns_3")]);
        let second = shown.replace("cns_1", "cns_2");
        assert_eq!(
            consent_page(items, 2).unwrap(),
            format!(r#"{{"data":[{shown},{second}],"nextCursor":"cns_2"}}"#)
        );
        assert_eq!(
            consent_page(json!([event("cns_1")]), 1).unwrap(),
            format!(r#"{{"data":[{shown}],"nextCursor":null}}"#)
        );
        internal(consent_page(json!({}), 25));
    }

    #[test]
    fn lists_have_counts_with_a_total_or_null() {
        let list = |counts: Value| {
            json!({
                "id": "lst_1",
                "workspaceId": "ws_0",
                "name": "Customers",
                "description": "",
                "createdAt": "2026-12-01 09:00:00+00",
                "updatedAt": "2026-12-02 09:00:00+00",
                "counts": counts
            })
        };
        let counts = json!({ "subscribed": 4, "unsubscribed": 3, "unknown": 2, "suppressed": 1 });
        let counted = r#"{"id":"lst_1","workspaceId":"ws_0","name":"Customers","description":"","createdAt":"2026-12-01 09:00:00+00","updatedAt":"2026-12-02 09:00:00+00","counts":{"total":10,"subscribed":4,"unsubscribed":3,"unknown":2,"suppressed":1}}"#;
        assert_eq!(
            lists_page(json!([list(counts.clone())]), 25, true).unwrap(),
            format!(r#"{{"data":[{counted}],"nextCursor":null}}"#)
        );
        assert_eq!(contact_list(list(counts)).unwrap(), counted);

        let uncounted = counted.replace(
            r#"{"total":10,"subscribed":4,"unsubscribed":3,"unknown":2,"suppressed":1}"#,
            "null",
        );
        assert_eq!(
            lists_page(json!([list(json!(null)), list(json!(null))]), 1, false).unwrap(),
            format!(r#"{{"data":[{uncounted}],"nextCursor":"lst_1"}}"#)
        );
        // A counted list always has counts, and their total never wraps.
        internal(lists_page(json!([list(json!(null))]), 25, true));
        internal(contact_list(list(json!(null))));
        let full = json!({ "subscribed": i32::MAX, "unsubscribed": i32::MAX, "unknown": i32::MAX, "suppressed": i32::MAX });
        let body = lists_page(json!([list(full)]), 25, true).unwrap();
        assert!(body.contains(r#""counts":{"total":8589934588,"subscribed":2147483647,"#));
    }

    #[test]
    fn topics_are_in_iso_time_without_counts() {
        let topic = |id: &str, archived: Value| {
            json!({
                "id": id,
                "workspaceId": "ws_0",
                "name": "News",
                "description": "Monthly",
                "subscribedByDefault": true,
                "archivedAt": archived,
                "createdAt": "2026-11-29 14:30:00+00",
                "updatedAt": "2026-11-29 20:00:00.25+05:30"
            })
        };
        let items = json!([
            topic("top_1", json!(null)),
            topic("top_2", json!("2026-12-31 23:30:00-02"))
        ]);
        let body = topics_page(items.clone(), 25).unwrap();
        assert_eq!(
            body,
            concat!(
                r#"{"data":[{"id":"top_1","workspaceId":"ws_0","name":"News","description":"Monthly","subscribedByDefault":true,"archivedAt":null,"createdAt":"2026-11-29T14:30:00.000Z","updatedAt":"2026-11-29T14:30:00.250Z"},"#,
                r#"{"id":"top_2","workspaceId":"ws_0","name":"News","description":"Monthly","subscribedByDefault":true,"archivedAt":"2027-01-01T01:30:00.000Z","createdAt":"2026-11-29T14:30:00.000Z","updatedAt":"2026-11-29T14:30:00.250Z"}],"nextCursor":null}"#
            )
        );
        assert!(!body.contains("counts"));
        let page: Value = serde_json::from_str(&topics_page(items, 1).unwrap()).unwrap();
        assert_eq!(page["data"].as_array().unwrap().len(), 1);
        assert_eq!(page["nextCursor"], "top_1");
        internal(topics_page(json!([topic("top_1", json!("soon"))]), 25));
    }

    #[test]
    fn a_segment_keeps_its_rule_as_stored() {
        let rule = r#"{"rules": [{"days": 30, "field": "lastOpenAt", "operator": "within"}, {"key": "score", "type": "number", "field": "property", "value": 0.30000000000000004, "operator": "gt"}], "operator": "and"}"#;
        let row = |id: &str, rule: &str| {
            json!({
                "id": id,
                "workspaceId": "ws_0",
                "name": "Engaged",
                "rule": rule,
                "createdAt": "2026-12-01 09:00:00+00",
                "updatedAt": "2026-12-01 09:00:00+00"
            })
        };
        let shown = r#"{"id":"seg_1","workspaceId":"ws_0","name":"Engaged","rule":{"rules":[{"days":30,"field":"lastOpenAt","operator":"within"},{"key":"score","type":"number","field":"property","value":0.30000000000000004,"operator":"gt"}],"operator":"and"},"createdAt":"2026-12-01 09:00:00+00","updatedAt":"2026-12-01 09:00:00+00"}"#;
        assert_eq!(segment(row("seg_1", rule)).unwrap(), shown);
        let items = json!([row("seg_1", rule), row("seg_2", rule)]);
        assert_eq!(
            segments_page(items.clone(), 1).unwrap(),
            format!(r#"{{"data":[{shown}],"nextCursor":"seg_1"}}"#)
        );
        let second = shown.replace("seg_1", "seg_2");
        assert_eq!(
            segments_page(items, 2).unwrap(),
            format!(r#"{{"data":[{shown},{second}],"nextCursor":null}}"#)
        );
        internal(segment(row("seg_1", "{")));
    }

    #[test]
    fn a_template_asset_is_its_published_fields() {
        let asset = |disposition: &str| {
            json!({
                "id": "tasset_1",
                "filename": "logo.png",
                "contentType": "image/png",
                "size": 2048,
                "disposition": disposition,
                "contentId": "logo",
                "createdAt": "2026-12-01 09:00:00+00",
                "storageKey": "never shown",
                "checksum": "never shown"
            })
        };
        assert_eq!(
            template_asset(asset("inline")).unwrap(),
            r#"{"id":"tasset_1","filename":"logo.png","contentType":"image/png","size":2048,"disposition":"inline","contentId":"logo","createdAt":"2026-12-01 09:00:00+00"}"#
        );
        assert!(template_asset(asset("attachment")).is_ok());
        internal(template_asset(asset("hidden")));
    }

    #[test]
    fn a_campaign_state_is_in_iso_time() {
        let campaign = |state: &str, updated: &str| {
            json!({
                "id": "cmp_1",
                "revision": 7,
                "updatedAt": updated,
                "state": state,
                "scheduledAt": "2026-12-31 23:30:00-02",
                "archivedAt": null
            })
        };
        assert_eq!(
            campaign_state(campaign("scheduled", "2026-11-29 14:30:00.123456+00")).unwrap(),
            r#"{"id":"cmp_1","revision":7,"updatedAt":"2026-11-29T14:30:00.123Z","state":"scheduled","scheduledAt":"2027-01-01T01:30:00.000Z","archivedAt":null}"#
        );
        for state in CAMPAIGN_STATES {
            assert!(campaign_state(campaign(state, "2026-11-29 14:30:00+00")).is_ok());
        }
        internal(campaign_state(campaign(
            "launched",
            "2026-11-29 14:30:00+00",
        )));
        internal(campaign_state(campaign("draft", "infinity")));
    }

    #[test]
    fn the_audience_refuses_a_sender_domain_key_before_one_without_read() {
        let limited = audience_read(&key(&["send"], &["example.com"])).unwrap_err();
        assert_eq!(limited.status, StatusCode::FORBIDDEN);
        assert_eq!(limited.code, "UNRESTRICTED_KEY_REQUIRED");
        assert_eq!(limited.required, Some(&AUDIENCE_READ_WORKSPACE));
        assert!(limited.message.contains("The workspace audience needs"));

        let send_only = audience_read(&key(&["send"], &[])).unwrap_err();
        assert_eq!(send_only.status, StatusCode::FORBIDDEN);
        assert_eq!(send_only.code, "PERMISSION_DENIED");
        assert_eq!(send_only.required, Some(&AUDIENCE_READ));

        assert!(audience_read(&key(&["read"], &[])).is_ok());
        assert!(audience_read(&key(&["manage"], &[])).is_ok());
        // A key that reads is still refused the audience while it is limited to sender domains.
        let scoped = audience_read(&key(&["read", "manage"], &["example.com"])).unwrap_err();
        assert_eq!(scoped.code, "UNRESTRICTED_KEY_REQUIRED");
    }

    #[test]
    fn pages_end_at_the_limit() {
        let ids = |rows: &[&str]| {
            rows.iter()
                .map(|id| (*id).to_owned())
                .collect::<Vec<String>>()
        };
        let (page, next) = paginate(ids(&["a", "b", "c"]), 2, |id| id.as_str());
        assert_eq!((page, next), (ids(&["a", "b"]), Some("b".to_owned())));
        let (page, next) = paginate(ids(&["a", "b"]), 2, |id| id.as_str());
        assert_eq!((page, next), (ids(&["a", "b"]), None));
        let (page, next) = paginate(ids(&[]), 25, |id| id.as_str());
        assert_eq!((page, next), (ids(&[]), None));
    }

    #[test]
    fn every_statement_is_registered_gated_and_uses_its_parameters() {
        let all = statements();
        assert_eq!(all.len(), 10);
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
            assert!(lateral.contains(auth_ok!()), "{name}");
            assert!(
                lateral.contains(
                    "(credential.permissions ? 'manage' OR credential.permissions ? 'read')"
                ),
                "{name}"
            );
            assert!(
                lateral.contains(".workspace_id = credential.workspace_id"),
                "{name}"
            );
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
        }
        // The workspace audience is closed to a key limited to sender domains in SQL too.
        for statement in &all[..8] {
            let (_, lateral) = statement.sql.split_once("LEFT JOIN LATERAL").unwrap();
            assert!(lateral.contains(audience_gate!()), "{}", statement.name);
        }
        // Template assets and campaign state are not in unrestrictedRoute: read_gate only.
        for statement in &all[8..] {
            let (_, lateral) = statement.sql.split_once("LEFT JOIN LATERAL").unwrap();
            assert!(lateral.contains(read_gate!()), "{}", statement.name);
        }
        // Stored JSON leaves Postgres as text, never as jsonb a parser would round.
        for statement in [&LIST_CONTACTS, &GET_CONTACT] {
            assert!(statement.sql.contains("'properties', c.properties::text"));
        }
        for statement in [&LIST_SEGMENTS, &GET_SEGMENT] {
            assert!(statement.sql.contains("'rule', s.rule::text"));
        }
    }
}
