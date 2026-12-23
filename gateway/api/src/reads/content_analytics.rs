//! R2 single-round-trip read handlers for Content, Audience & Analytics/Logs:
//! - `GET /v1/campaign-content-guide` (`getCampaignContentGuide`)
//! - `GET /v1/templates` (`listCampaignTemplates`)
//! - `GET /v1/templates/{id}` (`getCampaignTemplate`)
//! - `GET /v1/newsletters` (`listNewsletters`)
//! - `GET /v1/contact-imports` (`listContactImports`)
//! - `GET /v1/lists/{id}/members` (`listListMembers`)
//! - `GET /v1/metrics` (`getMetrics`)
//! - `GET /v1/logs` (`listLogs`)
//!
//! Each is its TypeScript handler in one statement: the key, its charge and what it may read. Timestamps are written
//! as TypeScript writes them: Postgres's own text where drizzle returns the column as it is (templates, imports),
//! ISO 8601 in UTC where the handler calls `isoTime` or `new Date(..).toISOString()` (newsletters, logs).

use std::collections::BTreeMap;

use axum::http::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio_postgres::Row;
use tokio_postgres::types::{Json, ToSql, Type};

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::{Read, redact};
use crate::reads::audience_campaigns::{Object, contacts_page};
use crate::reads::{
    ContactsQuery, IdPageQuery, LogsQuery, MetricsQuery, NewslettersQuery, PAGE_MAX_BYTES,
    TemplatesQuery, email_page_binding, encode_bound_cursor, encode_log_cursor,
    encode_template_cursor, encode_uri_component, invalid_cursor, iso_any, iso_any_opt, iso_req,
    not_found, page_json, resource_page_binding_prefix, run, with_read_limit,
};
use crate::respond::{
    AUDIENCE_READ, AUDIENCE_READ_WORKSPACE, Failure, SENT_MAIL_READ, SENT_MAIL_READ_WORKSPACE,
};

/// `api/src/audience/schemas.ts AUDIENCE_READ_SECONDS`.
const AUDIENCE_READ_SECONDS: u32 = 5;
/// `api/src/domains/routes.ts METRICS_READ`.
const METRICS_READ_SECONDS: u32 = 5;
/// `api/src/logs/routes.ts LOGS_READ`.
const LOGS_READ_SECONDS: u32 = 5;

/// `api/src/campaigns/blocks.ts CAMPAIGN_CONTENT_GUIDE`.
const CONTENT_GUIDE: &str = include_str!("campaign_content_guide.md");

/// What a route a sender-domain key reaches too asks of a key, in SQL, so a refused key scans nothing: read
/// (`actor(c)`).
macro_rules! read_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')"
        )
    };
}

/// The same for a workspace-wide route: no sender-domain limit either (`api/src/app.ts` over `unrestrictedRoute`).
macro_rules! workspace_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND jsonb_array_length(credential.domains) = 0 AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')"
        )
    };
}

/// A key that reads received mail (`api/src/core/access.ts actorMailAccess`): unrestricted, with manage.
macro_rules! is_admin {
    () => {
        "(jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage')"
    };
}

const AUTH_PARAMS: &[Type] = auth_params!();
const ID_PARAM: &[Type] = auth_params!(Type::TEXT);
const ID_PAGE_PARAMS: &[Type] = auth_params!(Type::INT8, Type::TEXT);

/// getCampaignContentGuide reads nothing: the key and its charge alone.
static GET_CAMPAIGN_CONTENT_GUIDE: Statement = read_statement!(
    "read_campaign_content_guide",
    AUTH_PARAMS,
    "SELECT true AS ok WHERE false"
);

/// $4 the limit, $5 and $6 the cursor's time and ID, $7 archived, $8 publishedOnly.
const LIST_TEMPLATES_PARAMS: &[Type] =
    auth_params!(Type::INT8, Type::TEXT, Type::TEXT, Type::BOOL, Type::BOOL);

/// listCampaignTemplates without search: `templateSummaryColumns`, newest change first, one row past the limit. The
/// first cursor bound is the one a generic plan keeps as an index bound; the second is TypeScript's.
static LIST_CAMPAIGN_TEMPLATES: Statement = read_statement!(
    "read_list_campaign_templates",
    LIST_TEMPLATES_PARAMS,
    "SELECT coalesce((SELECT jsonb_agg(x.obj ORDER BY x.sort_at DESC, x.sort_id DESC) FROM (
  SELECT t.updated_at AS sort_at, t.id AS sort_id,
    jsonb_build_object('id', t.id, 'revision', t.revision, 'publishedRevision', t.published_revision,
      'archivedAt', t.archived_at::text, 'createdAt', t.created_at::text, 'updatedAt', t.updated_at::text,
      'name', coalesce(t.draft->>'name', ''), 'description', coalesce(t.draft->>'description', ''),
      'subject', coalesce(t.draft->>'subject', ''), 'published', t.published IS NOT NULL) AS obj
  FROM campaign_templates t
  WHERE ",
    read_gate!(),
    " AND t.workspace_id = credential.workspace_id
    AND CASE WHEN $7::bool THEN t.archived_at IS NOT NULL ELSE t.archived_at IS NULL END
    AND (NOT $8::bool OR t.published IS NOT NULL)
    AND t.updated_at <= coalesce($5::timestamptz, 'infinity'::timestamptz)
    AND ($5::text IS NULL OR t.updated_at < $5::timestamptz OR (t.updated_at = $5::timestamptz AND t.id < $6::text))
  ORDER BY t.updated_at DESC, t.id DESC LIMIT ($4::bigint + 1)) x), '[]'::jsonb) AS items"
);

/// getCampaignTemplate: `findTemplate`'s row, without its workspace. Parameter: its ID.
static GET_CAMPAIGN_TEMPLATE: Statement = read_statement!(
    "read_get_campaign_template",
    ID_PARAM,
    "SELECT jsonb_build_object('id', t.id, 'revision', t.revision, 'draft', t.draft, 'published', t.published,
  'publishedRevision', t.published_revision, 'archivedAt', t.archived_at::text, 'createdAt', t.created_at::text,
  'updatedAt', t.updated_at::text) AS item
FROM campaign_templates t
WHERE ",
    read_gate!(),
    " AND t.workspace_id = credential.workspace_id AND t.id = $4::text
LIMIT 1"
);

/// $4 the limit, $5 and $6 the cursor's time and ID, $7 the cursor's binding.
const LIST_NEWSLETTERS_PARAMS: &[Type] =
    auth_params!(Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT);

/// listNewsletters: the lists with a sender, oldest first, one row past the limit. A cursor bound to another
/// workspace reads nothing (the answer is INVALID_CURSOR).
static LIST_NEWSLETTERS: Statement = read_statement!(
    "read_list_newsletters",
    LIST_NEWSLETTERS_PARAMS,
    "SELECT coalesce((SELECT jsonb_agg(x.obj ORDER BY x.sort_at ASC, x.sort_id ASC) FROM (
  SELECT l.created_at AS sort_at, l.id AS sort_id,
    jsonb_build_object('id', l.id, 'name', l.name, 'from', l.newsletter_from, 'fromName', l.newsletter_from_name,
      'createdAt', l.created_at::text) AS obj
  FROM audience_lists l
  WHERE ",
    workspace_gate!(),
    "
    AND ($7::text IS NULL OR left(encode(sha256(convert_to('newsletters:' || credential.workspace_id, 'UTF8')), 'hex'), 24) = $7::text)
    AND l.workspace_id = credential.workspace_id AND l.newsletter_from IS NOT NULL
    AND l.created_at >= coalesce($5::timestamptz, '-infinity'::timestamptz)
    AND ($5::text IS NULL OR (l.created_at, l.id) > ($5::timestamptz, $6::text))
  ORDER BY l.created_at ASC, l.id ASC LIMIT ($4::bigint + 1)) x), '[]'::jsonb) AS items"
);

/// listContactImports: `importMetaColumns` in ID order, never the rows or their errors. Parameters: the limit, the
/// cursor.
static LIST_CONTACT_IMPORTS: Statement = read_statement!(
    "read_list_contact_imports",
    ID_PAGE_PARAMS,
    "SELECT coalesce((SELECT jsonb_agg(x.obj ORDER BY x.sort_id ASC) FROM (
  SELECT i.id AS sort_id, jsonb_build_object('id', i.id, 'workspaceId', i.workspace_id, 'listId', i.list_id,
    'status', i.status, 'imported', i.imported, 'createdAt', i.created_at::text, 'updatedAt', i.updated_at::text,
    'rowsRetained', i.rows_scrubbed_at IS NULL, 'errorsRetained', i.errors_scrubbed_at IS NULL,
    'riskSummary', i.risk_summary) AS obj
  FROM audience_imports i
  WHERE ",
    workspace_gate!(),
    " AND i.workspace_id = credential.workspace_id AND i.id > coalesce($5::text, '')
  ORDER BY i.id ASC LIMIT ($4::bigint + 1)) x), '[]'::jsonb) AS items"
);

/// The columns `boundedContactPage` reads of a contact `c`, and what its row weighs.
macro_rules! member_columns {
    () => {
        "c.id, c.workspace_id, c.email, c.name, c.properties, c.marketing_consent, c.suppressed, c.suppression_reason, c.risk, c.risk_allowed,
      c.last_open_at, c.last_click_at, c.observed_since, c.open_observed_since, c.click_observed_since, c.deleted_at, c.created_at, c.updated_at,
      (octet_length(c.properties::text) + octet_length(c.email) + coalesce(octet_length(c.name), 0) + 384) AS row_bytes"
    };
}

/// `contactFilters` without search or email: consent, suppressed, risky.
macro_rules! member_filters {
    () => {
        "($7::text IS NULL OR c.marketing_consent = $7::text)
      AND ($8::bool IS NULL OR c.suppressed = $8::bool)
      AND (NOT $9::bool OR (c.risk IS NOT NULL AND NOT c.risk_allowed))"
    };
}

/// $4 the list's ID, $5 the limit, $6 the cursor, $7 consent, $8 suppressed, $9 risky, $10 whether any of them
/// filters.
const LIST_MEMBERS_PARAMS: &[Type] = auth_params!(
    Type::TEXT,
    Type::INT8,
    Type::TEXT,
    Type::TEXT,
    Type::BOOL,
    Type::BOOL,
    Type::BOOL
);

/// listListMembers without search or email: `findList`, then `boundedContactPage` with the list. Unfiltered, or on a
/// list of at most 5000 memberships, the page walks the memberships; otherwise the contacts. One page in ID order,
/// cut where the rows' size passes `PAGE_MAX_BYTES` (always at least one), and how many candidates there were.
static LIST_LIST_MEMBERS: Statement = read_statement!(
    "read_list_list_members",
    LIST_MEMBERS_PARAMS,
    "WITH parent AS MATERIALIZED (
  SELECT 1 AS ok FROM audience_lists l
  WHERE ",
    workspace_gate!(),
    " AND l.workspace_id = credential.workspace_id AND l.id = $4::text
  LIMIT 1
), walk AS MATERIALIZED (
  SELECT EXISTS (SELECT 1 FROM parent) AS parent_found,
    (NOT $10::bool OR NOT EXISTS (SELECT 1 FROM parent, audience_list_members pm
      WHERE pm.workspace_id = credential.workspace_id AND pm.list_id = $4::text OFFSET 5000 LIMIT 1)) AS by_membership
), candidate AS (
  (SELECT ",
    member_columns!(),
    "
    FROM audience_list_members m
    JOIN audience_contacts c ON c.workspace_id = m.workspace_id AND c.id = m.contact_id
    WHERE (SELECT w.parent_found AND w.by_membership FROM walk w)
      AND m.workspace_id = credential.workspace_id AND m.list_id = $4::text AND c.deleted_at IS NULL
      AND ",
    member_filters!(),
    "
      AND m.contact_id > coalesce($6::text, '') AND c.id > coalesce($6::text, '')
    ORDER BY m.contact_id ASC LIMIT ($5::bigint + 1))
  UNION ALL
  (SELECT ",
    member_columns!(),
    "
    FROM audience_contacts c
    WHERE (SELECT w.parent_found AND NOT w.by_membership FROM walk w)
      AND c.workspace_id = credential.workspace_id AND c.deleted_at IS NULL
      AND ",
    member_filters!(),
    "
      AND EXISTS (SELECT 1 FROM audience_list_members m
        WHERE m.workspace_id = credential.workspace_id AND m.list_id = $4::text AND m.contact_id = c.id OFFSET 0)
      AND c.id > coalesce($6::text, '')
    ORDER BY c.id ASC LIMIT ($5::bigint + 1))
), sized AS (
  SELECT *, row_number() OVER (ORDER BY id) AS rn, sum(row_bytes) OVER (ORDER BY id ROWS UNBOUNDED PRECEDING) AS cum_bytes
  FROM candidate
), page AS (
  SELECT * FROM sized WHERE rn = 1 OR cum_bytes <= 524288
)
SELECT (SELECT w.parent_found FROM walk w) AS parent_found,
  (SELECT count(*)::int FROM candidate) AS candidate_count,
  coalesce((SELECT jsonb_agg(",
    contact_json!("50"),
    " ORDER BY c.rn) FROM page c), '[]'::jsonb) AS items"
);

/// What getMetrics asks of a key, and that its window is one to read ($4: valid and not empty).
macro_rules! metrics_gate {
    () => {
        concat!(workspace_gate!(), " AND $4::bool")
    };
}

/// The ten counts of a rollup row under `$alias`.
macro_rules! rollup_columns {
    ($alias:literal) => {
        concat!(
            $alias,
            ".emails, ",
            $alias,
            ".accepted, ",
            $alias,
            ".delivered, ",
            $alias,
            ".bounced, ",
            $alias,
            ".complained, ",
            $alias,
            ".opened, ",
            $alias,
            ".clicked, ",
            $alias,
            ".failed, ",
            $alias,
            ".delivery_delayed, ",
            $alias,
            ".simulated"
        )
    };
}

/// Their sums.
macro_rules! rollup_sums {
    ($alias:literal) => {
        concat!(
            "sum(",
            $alias,
            ".emails)::bigint AS emails, sum(",
            $alias,
            ".accepted)::bigint AS accepted, sum(",
            $alias,
            ".delivered)::bigint AS delivered, sum(",
            $alias,
            ".bounced)::bigint AS bounced, sum(",
            $alias,
            ".complained)::bigint AS complained, sum(",
            $alias,
            ".opened)::bigint AS opened, sum(",
            $alias,
            ".clicked)::bigint AS clicked, sum(",
            $alias,
            ".failed)::bigint AS failed, sum(",
            $alias,
            ".delivery_delayed)::bigint AS delivery_delayed, sum(",
            $alias,
            ".simulated)::bigint AS simulated"
        )
    };
}

/// getMetrics' `counts` over `sending_emails e`: the predicates of `api/src/sending/outcomes.ts`, which migration 407's
/// tally triggers count with.
macro_rules! outcome_counts {
    () => {
        "count(*)::bigint AS emails,
      count(*) FILTER (WHERE NOT e.simulated AND (e.status <> 'suppressed' AND (e.provider_id IS NOT NULL OR e.status IN ('accepted','sent','delivered','bounced','complained','delayed') OR (e.event_outcomes & 1) <> 0)))::bigint AS accepted,
      count(*) FILTER (WHERE (e.status = 'delivered' OR (e.event_outcomes & 2) <> 0))::bigint AS delivered,
      count(*) FILTER (WHERE (e.status = 'bounced' OR (e.event_outcomes & 4) <> 0))::bigint AS bounced,
      count(*) FILTER (WHERE (e.status = 'complained' OR (e.event_outcomes & 8) <> 0))::bigint AS complained,
      count(*) FILTER (WHERE (e.event_outcomes & 16) <> 0)::bigint AS opened,
      count(*) FILTER (WHERE (e.event_outcomes & 32) <> 0)::bigint AS clicked,
      count(*) FILTER (WHERE e.status IN ('rejected', 'rendering_failed') OR (e.event_outcomes & 64) <> 0)::bigint AS failed,
      count(*) FILTER (WHERE e.status = 'delayed' OR (e.event_outcomes & 128) <> 0)::bigint AS delivery_delayed,
      count(*) FILTER (WHERE e.simulated)::bigint AS simulated"
    };
}

/// `collectFrom` of `api/src/domains/routes.ts` over the rollup `<p>_rollup` of one period, as the CTEs `<p>_edge`
/// and `<p>_items`. The period is [$from, $to); $rmin is the slot $from is in, $wstart the first whole slot, $wend
/// the slot $to is in and $wnext the one after; $right says $to cuts a slot the period reaches, $single that the
/// period lies within one slot, $left that $from cuts one.
///
/// - `extended`: the slot $to cuts is read whole from the rollup, because it has no row there or no email was
///   created in it at or after $to.
/// - Whole slots come from the rollup; a cut slot is counted from its emails, only when the rollup knows the slot.
macro_rules! metrics_period {
    ($p:literal, $from:literal, $to:literal, $rmin:literal, $wstart:literal, $wend:literal, $wnext:literal, $right:literal, $single:literal, $left:literal) => {
        concat!(
            $p,
            "_edge AS MATERIALIZED (
  SELECT (",
            $right,
            "::bool AND NOT (EXISTS (SELECT 1 FROM ",
            $p,
            "_rollup r WHERE r.slot_ts = ",
            $wend,
            "::timestamptz)
      AND EXISTS (SELECT 1 FROM sending_emails e WHERE ",
            metrics_gate!(),
            " AND e.workspace_id = credential.workspace_id
        AND e.created_at >= ",
            $to,
            "::timestamptz AND e.created_at < ",
            $wnext,
            "::timestamptz))) AS extended,
    EXISTS (SELECT 1 FROM ",
            $p,
            "_rollup r WHERE r.slot_ts = ",
            $rmin,
            "::timestamptz) AS has_first
), ",
            $p,
            "_items AS (
  SELECT r.slot_ts, r.kind, ",
            rollup_columns!("r"),
            "
  FROM ",
            $p,
            "_rollup r
  WHERE NOT ",
            $single,
            "::bool AND r.slot_ts >= ",
            $wstart,
            "::timestamptz
    AND r.slot_ts < (SELECT CASE WHEN x.extended THEN ",
            $wnext,
            "::timestamptz ELSE ",
            $wend,
            "::timestamptz END FROM ",
            $p,
            "_edge x)
  UNION ALL
  SELECT ",
            $rmin,
            "::timestamptz, coalesce(e.snapshot->>'kind', ''), ",
            outcome_counts!(),
            "
  FROM sending_emails e
  WHERE ",
            metrics_gate!(),
            " AND (",
            $single,
            "::bool OR ",
            $left,
            "::bool) AND (SELECT x.has_first FROM ",
            $p,
            "_edge x)
    AND e.workspace_id = credential.workspace_id AND e.created_at >= ",
            $from,
            "::timestamptz
    AND e.created_at < CASE WHEN ",
            $single,
            "::bool THEN ",
            $to,
            "::timestamptz ELSE ",
            $wstart,
            "::timestamptz END
    AND ($7::text IS NULL OR e.snapshot->>'kind' = $7::text)
  GROUP BY 2
  UNION ALL
  SELECT ",
            $wend,
            "::timestamptz, coalesce(e.snapshot->>'kind', ''), ",
            outcome_counts!(),
            "
  FROM sending_emails e
  WHERE ",
            metrics_gate!(),
            " AND NOT ",
            $single,
            "::bool AND ",
            $right,
            "::bool AND NOT (SELECT x.extended FROM ",
            $p,
            "_edge x)
    AND e.workspace_id = credential.workspace_id AND e.created_at >= ",
            $wend,
            "::timestamptz AND e.created_at < ",
            $to,
            "::timestamptz
    AND ($7::text IS NULL OR e.snapshot->>'kind' = $7::text)
  GROUP BY 2
)"
        )
    };
}

/// $4 whether the window is valid and not empty, $5 whether the granularity is 10m, $6 the granularity, $7 the kind
/// to read alone (the stream filter, unless the streams are asked for), $8 whether the streams are asked for, $9
/// whether the previous period is, $10 and $11 the window as the caller wrote it, $12 where the live read starts
/// (the previous period's start when asked for), $13 to $22 the window's `Period` and $23 to $32 the previous one's.
const GET_METRICS_PARAMS: &[Type] = auth_params!(
    Type::BOOL,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
    Type::BOOL,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::BOOL,
    Type::BOOL,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::BOOL,
    Type::BOOL,
    Type::BOOL
);

/// getMetrics without a region, each row `[in the window, bucket, kind, the ten counts]`.
///
/// While the three tally triggers are on (`api/src/sending/tallies.ts talliesEnabled`) the window is read from its
/// rollup (10-minute slots for 10m, else hourly) and the previous period from the hourly one, each through
/// `metrics_period!`. Otherwise the emails are counted live, by window, creation bucket and kind. The buckets are
/// the granularity's; rows before the window have none.
static GET_METRICS: Statement = read_statement!(
    "read_get_metrics",
    GET_METRICS_PARAMS,
    "WITH tallies_on AS MATERIALIZED (
  SELECT count(*) = 3 AS ok FROM pg_trigger
  WHERE ",
    metrics_gate!(),
    " AND tgrelid = 'sending_emails'::regclass
    AND tgname = ANY(ARRAY['sending_tally_insert', 'sending_tally_update', 'sending_tally_delete']::text[]) AND tgenabled <> 'D'
), cur_rollup AS MATERIALIZED (
  SELECT u.slot_ts, u.kind, ",
    rollup_sums!("u"),
    "
  FROM (
    SELECT date_trunc('minute', t.bucket) AS slot_ts, t.kind, ",
    rollup_columns!("t"),
    "
    FROM sending_metrics_ten_minute t
    WHERE ",
    metrics_gate!(),
    " AND $5::bool AND (SELECT o.ok FROM tallies_on o) AND t.workspace_id = credential.workspace_id
      AND t.bucket >= $15::timestamptz AND t.bucket < $16::timestamptz AND ($7::text IS NULL OR t.kind = $7::text)
    UNION ALL
    SELECT date_trunc('hour', h.hour, 'UTC') AS slot_ts, h.kind, ",
    rollup_columns!("h"),
    "
    FROM sending_metrics_hourly h
    WHERE ",
    metrics_gate!(),
    " AND NOT $5::bool AND (SELECT o.ok FROM tallies_on o) AND h.workspace_id = credential.workspace_id
      AND h.hour >= $15::timestamptz AND h.hour < $16::timestamptz AND ($7::text IS NULL OR h.kind = $7::text)
  ) u
  GROUP BY 1, 2 HAVING sum(u.emails) <> 0
), ",
    metrics_period!(
        "cur", "$13", "$14", "$15", "$17", "$18", "$19", "$20", "$21", "$22"
    ),
    ", prev_rollup AS MATERIALIZED (
  SELECT date_trunc('hour', h.hour, 'UTC') AS slot_ts, h.kind, ",
    rollup_sums!("h"),
    "
  FROM sending_metrics_hourly h
  WHERE ",
    metrics_gate!(),
    " AND $9::bool AND (SELECT o.ok FROM tallies_on o) AND h.workspace_id = credential.workspace_id
    AND h.hour >= $25::timestamptz AND h.hour < $26::timestamptz AND ($7::text IS NULL OR h.kind = $7::text)
  GROUP BY 1, 2 HAVING sum(h.emails) <> 0
), ",
    metrics_period!(
        "prev", "$23", "$24", "$25", "$27", "$28", "$29", "$30", "$31", "$32"
    ),
    r#", raw_items AS (
  SELECT (e.created_at >= $10::timestamptz) AS in_cur,
    CASE WHEN e.created_at >= $10::timestamptz THEN
      CASE WHEN $5::bool THEN to_char(date_bin('10 minutes', e.created_at, timestamptz '2000-01-01 00:00:00+00') AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI":00.000Z"')
        WHEN $6::text = 'hour' THEN to_char(e.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24":00:00.000Z"')
        ELSE to_char(e.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') END
      ELSE ''::text END AS bucket,
    CASE WHEN $8::bool THEN coalesce(e.snapshot->>'kind', '') ELSE coalesce($7::text, '') END AS kind,
    "#,
    outcome_counts!(),
    "
  FROM sending_emails e
  WHERE ",
    metrics_gate!(),
    r#" AND NOT (SELECT o.ok FROM tallies_on o) AND e.workspace_id = credential.workspace_id
    AND e.created_at >= $12::timestamptz AND e.created_at < $11::timestamptz
    AND ($7::text IS NULL OR e.snapshot->>'kind' = $7::text)
  GROUP BY 1, 2, 3
), all_items AS (
  SELECT true AS in_cur,
    CASE WHEN $6::text = 'day' THEN to_char(i.slot_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD')
      WHEN $5::bool THEN to_char(i.slot_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI":00.000Z"')
      ELSE to_char(i.slot_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24":00:00.000Z"') END AS bucket,
    i.kind, "#,
    rollup_columns!("i"),
    "
  FROM cur_items i
  UNION ALL
  SELECT false, ''::text, i.kind, ",
    rollup_columns!("i"),
    "
  FROM prev_items i
  UNION ALL
  SELECT w.in_cur, w.bucket, w.kind, ",
    rollup_columns!("w"),
    "
  FROM raw_items w
)
SELECT coalesce((SELECT jsonb_agg(jsonb_build_array(g.in_cur, g.bucket, g.kind, ",
    rollup_columns!("g"),
    "))
  FROM (SELECT a.in_cur, a.bucket, a.kind, ",
    rollup_sums!("a"),
    " FROM all_items a GROUP BY 1, 2, 3) g), '[]'::jsonb) AS items"
);

/// `api/src/mailbox/inbound/bounds.ts sliceJsonbArray` of a jsonb array, to `INBOUND_ADDRESS_PAGE_LIMIT`.
macro_rules! first_twenty {
    ($column:literal) => {
        concat!(
            "CASE WHEN jsonb_array_length(",
            $column,
            ") <= 20 THEN ",
            $column,
            " ELSE coalesce((SELECT jsonb_agg(s.el ORDER BY s.ord) FROM (SELECT t.el, t.ord FROM jsonb_array_elements(",
            $column,
            ") WITH ORDINALITY t(el, ord) LIMIT 20) s), '[]'::jsonb) END"
        )
    };
}

/// `api/src/logs/routes.ts precise`: a time with its microseconds.
macro_rules! precise {
    ($column:literal) => {
        concat!(
            "to_char(",
            $column,
            r#" AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"#
        )
    };
}

/// What listLogs asks of a key: read, received mail's access when the filters ask for it ($12), and a cursor made
/// for these filters ($8 the binding's canonical JSON up to the workspace ID, $9 the cursor's binding).
macro_rules! logs_gate {
    () => {
        concat!(
            read_gate!(),
            " AND (NOT $12::bool OR ",
            is_admin!(),
            ") AND ($9::text IS NULL OR left(encode(sha256(convert_to($8::text || to_json(credential.workspace_id)::text || '}', 'UTF8')), 'hex'), 24) = $9::text)"
        )
    };
}

/// $4 the limit, $5 to $7 the cursor's time, direction and ID, $8 and $9 the binding (`logs_gate!`), $10 whether
/// sent mail is listed, $11 whether received mail is asked for, $12 whether the filters need received mail's access,
/// $13 a sent status, $14 kind, $15 campaignId, $16 and $17 from and to, $18 received or spam.
const LIST_LOGS_PARAMS: &[Type] = auth_params!(
    Type::INT8,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::BOOL,
    Type::BOOL,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT
);

/// listLogs without region, search or counts: a page of sent mail (`mailWhere`) and one of received mail (every
/// retained message, for a key that reads received mail), merged newest first, sent before received at one instant,
/// one row past the limit and cut where the rows' size passes `PAGE_MAX_BYTES`; then each thread on the page with how
/// many of its messages the key reads (`threadSize`). In each page the first cursor and date bounds are the ones a
/// generic plan keeps as index bounds.
static LIST_LOGS: Statement = read_statement!(
    "read_list_logs",
    LIST_LOGS_PARAMS,
    "WITH sent_page AS (
  SELECT 'sent'::text AS direction,
    (e.campaign_id IS NULL AND e.snapshot->'untrustedContent' IS DISTINCT FROM 'false'::jsonb) AS untrusted,
    e.id, e.created_at AS sort_at, ",
    precise!("e.created_at"),
    " AS at_text, e.status,
    e.from_address, e.snapshot->>'fromName' AS from_name, ",
    first_twenty!("e.to_addresses"),
    " AS to_list,
    jsonb_array_length(e.to_addresses)::int AS to_count, e.subject, e.snapshot->>'kind' AS stream, e.campaign_id,
    CASE WHEN e.status = 'scheduled' THEN ",
    precise!("e.scheduled_at"),
    " END AS scheduled_at, e.simulated, NULL::int AS attachment_count,
    CASE WHEN ",
    is_admin!(),
    " THEN coalesce((SELECT mm.thread_id FROM mail_messages mm WHERE mm.workspace_id = e.workspace_id AND mm.sending_email_id = e.id),
      e.snapshot->>'threadId') END AS thread_id,
    NULL::jsonb AS addresses, e.region, NULL::jsonb AS envelope_to, NULL::int AS envelope_to_count
  FROM sending_emails e
  WHERE ",
    logs_gate!(),
    " AND $10::bool AND ",
    mail_where!("e"),
    "
    AND e.created_at <= coalesce($5::timestamptz, 'infinity'::timestamptz)
    AND ($5::text IS NULL OR CASE WHEN $6::text = 'sent' THEN (e.created_at, e.id) < ($5::timestamptz, $7::text) ELSE e.created_at < $5::timestamptz END)
    AND ($15::text IS NULL OR e.campaign_id = $15::text)
    AND ($13::text IS NULL OR e.status = $13::text)
    AND ($14::text IS NULL OR e.snapshot->>'kind' = $14::text)
    AND e.created_at >= coalesce($16::timestamptz, '-infinity'::timestamptz)
    AND e.created_at < coalesce($17::timestamptz, 'infinity'::timestamptz)
  ORDER BY e.created_at DESC, e.id DESC LIMIT ($4::bigint + 1)
), received_page AS (
  SELECT 'received'::text AS direction, true AS untrusted, mm.id, mm.received_at AS sort_at, ",
    precise!("mm.received_at"),
    r#" AS at_text,
    CASE WHEN mm.spam THEN 'spam' ELSE mm.status END AS status, mm.from_address, mm.from_name,
    coalesce((SELECT jsonb_agg(s.el->>'address' ORDER BY s.ord)
      FROM (SELECT t.el, t.ord FROM jsonb_array_elements(mm."to") WITH ORDINALITY t(el, ord) LIMIT 20) s), '[]'::jsonb) AS to_list,
    greatest(jsonb_array_length(mm."to"), coalesce((mm.verdicts->>'toCount')::int, 0))::int AS to_count,
    mm.subject, NULL::text AS stream, NULL::text AS campaign_id, NULL::text AS scheduled_at, false AS simulated,
    mm.attachment_count, mm.thread_id,
    coalesce((SELECT jsonb_agg(jsonb_build_object('id', a.id, 'address', a.address) ORDER BY a.id)
      FROM mailbox_messages lk JOIN mailboxes a ON a.id = lk.mailbox_id
      WHERE NOT EXISTS (SELECT FROM mailboxes ended WHERE ended.id = lk.mailbox_id AND ended.delete_after <= statement_timestamp())
        AND lk.held_reason IS NULL AND lk.workspace_id = credential.workspace_id AND lk.message_id = mm.id), '[]'::jsonb) AS addresses,
    mm.region, "#,
    first_twenty!("mm.envelope_to"),
    " AS envelope_to,
    jsonb_array_length(mm.envelope_to)::int AS envelope_to_count
  FROM mail_messages mm
  WHERE ",
    logs_gate!(),
    " AND $11::bool AND ",
    is_admin!(),
    "
    AND mm.workspace_id = credential.workspace_id
    AND (mm.lifecycle = 'default' OR COALESCE((SELECT true FROM mailbox_messages l JOIN mailboxes b ON b.id = l.mailbox_id
      WHERE l.message_id = mm.id AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp()) LIMIT 1), false))
    AND mm.direction = 'inbound'
    AND mm.received_at <= coalesce($5::timestamptz, 'infinity'::timestamptz)
    AND ($5::text IS NULL OR $6::text <> 'received' OR (mm.received_at, mm.id) < ($5::timestamptz, $7::text))
    AND mm.received_at >= coalesce($16::timestamptz, '-infinity'::timestamptz)
    AND mm.received_at < coalesce($17::timestamptz, 'infinity'::timestamptz)
    AND ($18::text IS NULL OR CASE WHEN $18::text = 'spam' THEN mm.spam ELSE NOT mm.spam END)
  ORDER BY mm.received_at DESC, mm.id DESC LIMIT ($4::bigint + 1)
), candidate AS MATERIALIZED (
  SELECT u.* FROM (SELECT * FROM sent_page UNION ALL SELECT * FROM received_page) u
  ORDER BY u.sort_at DESC, u.direction DESC, u.id DESC LIMIT ($4::bigint + 1)
), sized AS (
  SELECT c.*,
    row_number() OVER (ORDER BY c.sort_at DESC, c.direction DESC, c.id DESC) AS rn,
    sum(octet_length(c.to_list::text) + coalesce(octet_length(c.envelope_to::text), 0) + coalesce(octet_length(c.addresses::text), 0)
        + octet_length(c.subject) + octet_length(c.from_address) + coalesce(octet_length(c.from_name), 0) + 384)
      OVER (ORDER BY c.sort_at DESC, c.direction DESC, c.id DESC ROWS UNBOUNDED PRECEDING) AS cum_bytes
  FROM candidate c
), page AS MATERIALIZED (
  SELECT s.* FROM sized s WHERE s.rn = 1 OR s.cum_bytes <= 524288
), sizes AS (
  SELECT t.thread_id, (SELECT CASE WHEN n.stored > 0 THEN n.stored + (SELECT count(*) FROM sending_emails se
        WHERE se.workspace_id = credential.workspace_id AND se.snapshot ? 'threadId' AND se.snapshot->>'threadId' = t.thread_id
          AND NOT se.snapshot @> ",
    r#"'{"mailbox":true}'::jsonb"#,
    "
          AND NOT EXISTS (SELECT FROM mail_messages m WHERE m.workspace_id = se.workspace_id AND m.sending_email_id = se.id)) END
      FROM (SELECT count(*) AS stored FROM mail_messages tm
        WHERE tm.thread_id = t.thread_id AND tm.workspace_id = credential.workspace_id
          AND (tm.lifecycle = 'default' OR EXISTS (SELECT FROM mailbox_messages l JOIN mailboxes b ON b.id = l.mailbox_id
            WHERE l.message_id = tm.id AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp())))) n)::int AS thread_count
  FROM (SELECT DISTINCT p.thread_id FROM page p WHERE p.thread_id IS NOT NULL AND ",
    is_admin!(),
    ") t
)
SELECT (SELECT count(*)::int FROM candidate) AS candidate_count,
  coalesce((SELECT jsonb_agg(jsonb_build_object('direction', p.direction, 'untrusted', p.untrusted, 'id', p.id,
      'sortAt', p.sort_at::text, 'at', p.at_text, 'status', p.status, 'fromAddress', p.from_address, 'fromName', p.from_name,
      'to', p.to_list, 'toCount', p.to_count, 'subject', p.subject, 'stream', p.stream, 'campaignId', p.campaign_id,
      'scheduledAt', p.scheduled_at, 'simulated', p.simulated, 'attachmentCount', p.attachment_count, 'threadId', p.thread_id,
      'addresses', p.addresses, 'region', p.region, 'envelopeTo', p.envelope_to, 'envelopeToCount', p.envelope_to_count,
      'rn', p.rn, 'cumBytes', p.cum_bytes, 'threadCount', z.thread_count) ORDER BY p.rn)
    FROM page p LEFT JOIN sizes z ON z.thread_id = p.thread_id), '[]'::jsonb) AS items"
);

static STATEMENTS: [&Statement; 8] = [
    &GET_CAMPAIGN_CONTENT_GUIDE,
    &LIST_CAMPAIGN_TEMPLATES,
    &GET_CAMPAIGN_TEMPLATE,
    &LIST_NEWSLETTERS,
    &LIST_CONTACT_IMPORTS,
    &LIST_LIST_MEMBERS,
    &GET_METRICS,
    &LIST_LOGS,
];

pub(crate) fn statements() -> &'static [&'static Statement] {
    &STATEMENTS
}

pub(crate) async fn get_campaign_content_guide(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
) -> Read {
    let statement = &GET_CAMPAIGN_CONTENT_GUIDE;
    run(db, settings, key_hash, statement, &[], |key, _row| {
        auth::require_read(key, &AUDIENCE_READ)?;
        let markdown = serde_json::to_string(CONTENT_GUIDE).map_err(|_| Failure::internal())?;
        Ok(format!(r#"{{"format":"markdown","markdown":{markdown}}}"#))
    })
    .await
}

pub(crate) async fn list_campaign_templates(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &TemplatesQuery,
) -> Read {
    let cursor = query.cursor.as_ref();
    let cursor_at = cursor.map(|cursor| cursor.at.as_str());
    let cursor_id = cursor.map(|cursor| cursor.id.as_str());
    let extra: [&(dyn ToSql + Sync); 5] = [
        &query.limit,
        &cursor_at,
        &cursor_id,
        &query.archived,
        &query.published_only,
    ];
    let statement = &LIST_CAMPAIGN_TEMPLATES;
    run(db, settings, key_hash, statement, &extra, |key, row| {
        auth::require_read(key, &AUDIENCE_READ)?;
        templates_page(settings, query.limit, &listed::<StoredSummary>(row)?)
    })
    .await
}

pub(crate) async fn get_campaign_template(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    let extra: [&(dyn ToSql + Sync); 1] = [&id];
    let statement = &GET_CAMPAIGN_TEMPLATE;
    run(db, settings, key_hash, statement, &extra, |key, row| {
        auth::require_read(key, &AUDIENCE_READ)?;
        let Some(Json(template)) = column::<Option<Json<StoredTemplate>>>(row, "item")? else {
            return Err(not_found("Template"));
        };
        template_view(settings, &template)
    })
    .await
}

pub(crate) async fn list_newsletters(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &NewslettersQuery,
) -> Read {
    let cursor = query.cursor.as_ref();
    let cursor_at = cursor.map(|cursor| cursor.at.as_str());
    let cursor_id = cursor.map(|cursor| cursor.id.as_str());
    let cursor_binding = cursor.map(|cursor| cursor.binding.as_str());
    let extra: [&(dyn ToSql + Sync); 4] = [&query.limit, &cursor_at, &cursor_id, &cursor_binding];
    let statement = &LIST_NEWSLETTERS;
    run(db, settings, key_hash, statement, &extra, |key, row| {
        auth::require_unrestricted(key, "Newsletters need", &AUDIENCE_READ_WORKSPACE)?;
        auth::require_read(key, &AUDIENCE_READ)?;
        // api/src/campaigns/newsletters.ts binding, then readCursor.
        let digest = auth::digest(&format!("newsletters:{}", key.workspace_id));
        let binding = digest.get(..24).ok_or_else(Failure::internal)?;
        if cursor_binding.is_some_and(|bound| bound != binding) {
            return Err(invalid_cursor(
                "Use the returned cursor with the same filters.",
            ));
        }
        newsletters_page(
            settings,
            query.limit,
            binding,
            &listed::<StoredNewsletter>(row)?,
        )
    })
    .await
}

pub(crate) async fn list_contact_imports(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &IdPageQuery,
) -> Read {
    let extra: [&(dyn ToSql + Sync); 2] = [&query.limit, &query.cursor];
    let statement = &LIST_CONTACT_IMPORTS;
    run(db, settings, key_hash, statement, &extra, |key, row| {
        audience_read(key)?;
        imports_page(query.limit, &listed::<StoredImport>(row)?)
    })
    .await
}

pub(crate) async fn list_list_members(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    query: &ContactsQuery,
) -> Read {
    let filtered = query.consent.is_some() || query.suppressed.is_some() || query.risky;
    let extra: [&(dyn ToSql + Sync); 7] = [
        &id,
        &query.limit,
        &query.cursor,
        &query.consent,
        &query.suppressed,
        &query.risky,
        &filtered,
    ];
    let statement = &LIST_LIST_MEMBERS;
    let read = run(db, settings, key_hash, statement, &extra, |key, row| {
        audience_read(key)?;
        if !column::<Option<bool>>(row, "parent_found")?.unwrap_or(false) {
            return Err(not_found("List"));
        }
        let candidates = column::<Option<i32>>(row, "candidate_count")?.unwrap_or(0);
        contacts_page(column(row, "items")?, candidates, query.limit)
    })
    .await;
    with_read_limit(read, AUDIENCE_READ_SECONDS)
}

pub(crate) async fn get_metrics(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &MetricsQuery,
) -> Read {
    // Nothing is charged yet: a window no time can be written for is TypeScript's to answer.
    let Some(window) = Window::of(query, clock::unix_ms()) else {
        return Read::Unowned;
    };
    let ten = window.ten;
    let scan = window.valid && window.start_ms != window.end_ms;
    let step = if ten { TEN_MIN_MS } else { HOUR_MS };
    let periods = if scan {
        Period::of(window.start_ms, window.end_ms, step).zip(Period::of(
            window.previous_ms,
            window.start_ms,
            HOUR_MS,
        ))
    } else {
        Some((Period::idle(), Period::idle()))
    };
    let Some((current, previous)) = periods else {
        return Read::Unowned;
    };
    let streams = query.include_streams;
    let kind = query.stream.as_deref().filter(|_| !streams);
    let scan_from = if query.include_previous {
        window.previous.as_str()
    } else {
        window.start.as_str()
    };
    let extra: [&(dyn ToSql + Sync); 29] = [
        &scan,
        &ten,
        &query.granularity,
        &kind,
        &streams,
        &query.include_previous,
        &window.start,
        &window.end,
        &scan_from,
        &current.from,
        &current.to,
        &current.first,
        &current.past,
        &current.whole_from,
        &current.whole_to,
        &current.next,
        &current.right,
        &current.single,
        &current.left,
        &previous.from,
        &previous.to,
        &previous.first,
        &previous.past,
        &previous.whole_from,
        &previous.whole_to,
        &previous.next,
        &previous.right,
        &previous.single,
        &previous.left,
    ];
    let read = run(db, settings, key_hash, &GET_METRICS, &extra, |key, row| {
        auth::require_unrestricted(
            key,
            "Workspace-wide numbers need",
            &SENT_MAIL_READ_WORKSPACE,
        )?;
        auth::require_read(key, &SENT_MAIL_READ)?;
        if !window.valid {
            let message = if ten {
                "10-minute metrics require a range within the last 6 days with from no later than to."
            } else {
                "Metrics require a range of at most 366 days with from no later than to."
            };
            return Err(Failure::known(
                StatusCode::UNPROCESSABLE_ENTITY,
                "INVALID_DATE_RANGE",
                message,
            ));
        }
        metrics_view(query, &window, &listed::<MetricItem>(row)?)
    })
    .await;
    with_read_limit(read, METRICS_READ_SECONDS)
}

pub(crate) async fn list_logs(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &LogsQuery,
) -> Read {
    let status = query.status.as_deref();
    let only_received = matches!(status, Some("received" | "spam"));
    let needs_received = query.direction == "received" || only_received;
    let want_sent = query.direction != "received" && !only_received;
    let want_received = query.direction != "sent"
        && query.kind.is_none()
        && query.campaign_id.is_none()
        && (status.is_none() || only_received);
    let sent_status = status.filter(|_| !only_received);
    let received_status = status.filter(|_| only_received);

    // api/src/sending/schemas.ts pageBinding over every filter the query carries: never cursor, limit or counts.
    let mut filters: BTreeMap<&str, &str> = BTreeMap::new();
    filters.insert("direction", query.direction.as_str());
    let optional = [
        ("status", &query.status),
        ("kind", &query.kind),
        ("campaignId", &query.campaign_id),
        ("from", &query.from),
        ("to", &query.to),
    ];
    for (name, value) in optional {
        if let Some(value) = value {
            filters.insert(name, value.as_str());
        }
    }
    let prefix = resource_page_binding_prefix("logs", &filters);

    let cursor = query.cursor.as_ref();
    let after_at = cursor.map(|cursor| cursor.at.as_str());
    let after_direction = cursor.map(|cursor| cursor.direction.as_str());
    let after_id = cursor.map(|cursor| cursor.id.as_str());
    let cursor_binding = cursor.map(|cursor| cursor.binding.as_str());
    let extra: [&(dyn ToSql + Sync); 15] = [
        &query.limit,
        &after_at,
        &after_direction,
        &after_id,
        &prefix,
        &cursor_binding,
        &want_sent,
        &want_received,
        &needs_received,
        &sent_status,
        &query.kind,
        &query.campaign_id,
        &query.from,
        &query.to,
        &received_status,
    ];
    let read = run(db, settings, key_hash, &LIST_LOGS, &extra, |key, row| {
        // logAccess, then pageBinding and readCursor.
        auth::require_read(key, &SENT_MAIL_READ)?;
        if needs_received {
            auth::require_received_mail(key)?;
        }
        let binding =
            email_page_binding(&prefix, &key.workspace_id).ok_or_else(Failure::internal)?;
        if cursor_binding.is_some_and(|bound| bound != binding) {
            return Err(invalid_cursor(
                "Use the returned cursor with the same filters.",
            ));
        }
        let page = LogPage {
            manages: key.manages(),
            limit: query.limit,
            binding: &binding,
            candidates: column::<Option<i32>>(row, "candidate_count")?.unwrap_or(0),
            received: want_received && key.domains.is_empty() && key.manages(),
        };
        page.json(&listed::<StoredLog>(row)?)
    })
    .await;
    with_read_limit(read, LOGS_READ_SECONDS)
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

/// A list statement's rows, as the type that reads them. A stored row no schema of TypeScript's would hold is a
/// failure.
fn listed<T: DeserializeOwned>(row: &Row) -> Result<Vec<T>, Failure> {
    let items = column::<Option<Json<Vec<T>>>>(row, "items")?;
    Ok(items.map_or_else(Vec::new, |Json(items)| items))
}

/// The first `limit` of `limit + 1` rows, and the last of them while more follow.
fn cut<T>(rows: &[T], limit: i64) -> (&[T], Option<&T>) {
    let size = usize::try_from(limit).unwrap_or(0);
    let page = rows.get(..size).unwrap_or(rows);
    let last = if rows.len() > size { page.last() } else { None };
    (page, last)
}

/// `new URL(area + '/' + encodeURIComponent(id), publicUrl).href`: the dashboard's page of a template or a
/// newsletter. The URL parser resolves an ID that is one or two dots as a path segment.
fn dashboard_url(settings: &Owned, area: &str, id: &str) -> Result<String, Failure> {
    let origin = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    Ok(match id {
        "." => format!("{origin}{area}/"),
        ".." => format!(
            "{origin}{}/",
            area.rsplit_once('/').map_or("", |(up, _)| up)
        ),
        _ => format!("{origin}{area}/{}", encode_uri_component(id)),
    })
}

/// `templateSummaryColumns` of one template.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredSummary {
    id: String,
    revision: i32,
    published_revision: Option<i32>,
    archived_at: Option<String>,
    created_at: String,
    updated_at: String,
    name: String,
    description: String,
    subject: String,
    published: bool,
}

/// `api/src/sending/templates.ts TemplateSummary`. Its times stay Postgres's text, as drizzle returns them.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TemplateSummary<'a> {
    id: &'a str,
    url: String,
    revision: i32,
    published_revision: Option<i32>,
    archived_at: Option<&'a str>,
    created_at: &'a str,
    updated_at: &'a str,
    name: &'a str,
    description: &'a str,
    subject: &'a str,
    published: bool,
}

/// listCampaignTemplates's answer: `summary` of each row, and `templateCursor` after the last while more follow.
fn templates_page(settings: &Owned, limit: i64, rows: &[StoredSummary]) -> Result<String, Failure> {
    let (page, last) = cut(rows, limit);
    let next = last
        .map(|last| encode_template_cursor(&last.updated_at, &last.id))
        .map(|cursor| cursor.ok_or_else(Failure::internal))
        .transpose()?;
    let data = page
        .iter()
        .map(|row| {
            Ok(TemplateSummary {
                id: &row.id,
                url: dashboard_url(settings, "/campaigns/templates", &row.id)?,
                revision: row.revision,
                published_revision: row.published_revision,
                archived_at: row.archived_at.as_deref(),
                created_at: &row.created_at,
                updated_at: &row.updated_at,
                name: &row.name,
                description: &row.description,
                subject: &row.subject,
                published: row.published,
            })
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    page_json(&data, next.as_deref()).ok_or_else(Failure::internal)
}

/// A row of `campaign_templates`, its draft and published revision as stored.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StoredTemplate {
    id: String,
    revision: i32,
    draft: Value,
    published: Option<Value>,
    published_revision: Option<i32>,
    archived_at: Option<String>,
    created_at: String,
    updated_at: String,
}

/// getCampaignTemplate's answer: `view`, which is `Template.parse` of the row. A stored draft the schema refuses is a
/// failure, as a ZodError is.
pub(crate) fn template_view(
    settings: &Owned,
    template: &StoredTemplate,
) -> Result<String, Failure> {
    let draft = draft_json(&template.draft).ok_or_else(Failure::internal)?;
    let published = match &template.published {
        Some(published) => draft_json(published).ok_or_else(Failure::internal)?,
        None => "null".to_owned(),
    };
    let url = dashboard_url(settings, "/campaigns/templates", &template.id)?;
    template_json(template, &url, &draft, &published).ok_or_else(Failure::internal)
}

/// `api/src/sending/templates.ts Template`, in the schema's order.
fn template_json(
    template: &StoredTemplate,
    url: &str,
    draft: &str,
    published: &str,
) -> Option<String> {
    let mut object = Object::open();
    object.member("id", &template.id)?;
    object.member("url", &url)?;
    object.member("revision", &template.revision)?;
    object.raw("draft", draft);
    object.raw("published", published);
    object.member("publishedRevision", &template.published_revision)?;
    object.member("archivedAt", &template.archived_at)?;
    object.member("createdAt", &template.created_at)?;
    object.member("updatedAt", &template.updated_at)?;
    Some(object.close())
}

/// `api/src/sending/templates.ts DraftFields`, in the schema's order.
const DRAFT_FIELDS: [&str; 9] = [
    "name",
    "description",
    "subject",
    "previewText",
    "fromName",
    "replyTo",
    "html",
    "attachments",
    "unsubscribePageUrl",
];

/// `TemplateDraftSchema.parse` of a stored draft, written in the schema's order: the name and description trimmed,
/// the defaults filled in, absent optional fields left out. None for what the strict schema refuses.
fn draft_json(value: &Value) -> Option<String> {
    let members = value.as_object()?;
    if !members
        .keys()
        .all(|name| DRAFT_FIELDS.contains(&name.as_str()))
    {
        return None;
    }
    let name = js_trim(optional_text(members, "name")??);
    let description = js_trim(optional_text(members, "description")?.unwrap_or(""));
    let subject = optional_text(members, "subject")?.unwrap_or("");
    let preview_text = optional_text(members, "previewText")?;
    let from_name = optional_text(members, "fromName")?;
    let reply_to = text_list(members, "replyTo", 10, mail_address)?;
    let html = optional_text(members, "html")?;
    let attachments = text_list(members, "attachments", 100, template_asset_id)?;
    let unsubscribe_page_url = optional_text(members, "unsubscribePageUrl")?;
    let valid = (1..=200).contains(&utf16_len(name))
        && utf16_len(description) <= 500
        && utf16_len(subject) <= 998
        && !subject.contains(['\r', '\n'])
        && preview_text.is_none_or(|text| utf16_len(text) <= 200)
        && from_name.is_none_or(|text| utf16_len(text) <= 200 && display_name_allowed(text))
        && html.is_none_or(|text| utf16_len(text) <= 512 * 1024)
        && unsubscribe_page_url.is_none_or(|text| {
            utf16_len(text) <= 1000 && unsubscribe_page_allowed(text) && !own_token(text)
        });
    if !valid {
        return None;
    }
    let mut object = Object::open();
    object.member("name", &name)?;
    object.member("description", &description)?;
    object.member("subject", &subject)?;
    if let Some(text) = preview_text {
        object.member("previewText", &text)?;
    }
    if let Some(text) = from_name {
        object.member("fromName", &text)?;
    }
    object.member("replyTo", &reply_to)?;
    if let Some(text) = html {
        object.member("html", &text)?;
    }
    object.member("attachments", &attachments)?;
    if let Some(text) = unsubscribe_page_url {
        object.member("unsubscribePageUrl", &text)?;
    }
    Some(object.close())
}

/// A member that is a string, if there is one. None for a member of another kind.
fn optional_text<'a>(members: &'a Map<String, Value>, name: &str) -> Option<Option<&'a str>> {
    match members.get(name) {
        None => Some(None),
        Some(Value::String(text)) => Some(Some(text)),
        Some(_) => None,
    }
}

/// A member that is a list of at most `most` strings `allowed` accepts; empty without one.
fn text_list<'a>(
    members: &'a Map<String, Value>,
    name: &str,
    most: usize,
    allowed: fn(&str) -> bool,
) -> Option<Vec<&'a str>> {
    let items = match members.get(name) {
        None => return Some(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return None,
    };
    if items.len() > most {
        return None;
    }
    items
        .iter()
        .map(|item| item.as_str().filter(|text| allowed(text)))
        .collect()
}

/// A string's length as JavaScript counts it.
fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// What `\s` matches in JavaScript, which is also what `String.prototype.trim` removes.
fn js_space(character: char) -> bool {
    matches!(
        character,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

fn js_trim(text: &str) -> &str {
    text.trim_matches(js_space)
}

/// `AssetIds`' pattern, `^tasset_[0-9a-f]{32}$`.
fn template_asset_id(id: &str) -> bool {
    id.strip_prefix("tasset_").is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// `api/src/sending/outbound-content.ts mailAddress`: printable ASCII, at most 254 characters, no leading dot and no
/// two dots together, one @; a local part of [A-Za-z0-9_'+.-] not ending in a dot or an apostrophe, at most 64; then
/// labels of letters, digits and inner hyphens, at most 63 each, and a top-level label of two or more letters or
/// xn-- and at least two more characters.
fn mail_address(address: &str) -> bool {
    let printable = address.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !printable
        || !(1..=254).contains(&address.len())
        || address.starts_with('.')
        || address.contains("..")
    {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    let local_ok = local.len() <= 64
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_'+.-".contains(&b))
        && local
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b));
    let label = |label: &str| {
        let bytes = label.as_bytes();
        bytes.len() <= 63
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    };
    let Some((inner, top)) = domain.rsplit_once('.') else {
        return false;
    };
    let top_ok = top.len() <= 63
        && ((top.len() >= 2 && top.bytes().all(|b| b.is_ascii_alphabetic()))
            || (top
                .get(..4)
                .is_some_and(|xn| xn.eq_ignore_ascii_case("xn--"))
                && top
                    .get(4..)
                    .is_some_and(|rest| rest.len() >= 2 && label(rest))));
    local_ok && inner.split('.').all(label) && top_ok
}

/// `api/src/sending/outbound-content.ts CONTROL`.
fn display_control(character: char) -> bool {
    matches!(
        character,
        '\0'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{180e}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

/// A character `foldedDisplayName` turns into @, < or > whatever stands around it: the three themselves, the
/// CONFUSABLES that map to them, the circled letters, and the forms Unicode normalization decomposes to them.
fn folds_to_address_mark(character: char) -> bool {
    matches!(
        character,
        '@' | '<'
            | '>'
            | '\u{2c2}'
            | '\u{2c3}'
            | '\u{2039}'
            | '\u{203a}'
            | '\u{226a}'
            | '\u{226b}'
            | '\u{226e}'
            | '\u{226f}'
            | '\u{22d6}'..='\u{22d9}'
            | '\u{2329}'
            | '\u{232a}'
            | '\u{24b6}'
            | '\u{24d0}'
            | '\u{276c}'..='\u{276f}'
            | '\u{27e8}'
            | '\u{27e9}'
            | '\u{2a20}'
            | '\u{2aa5}'
            | '\u{3008}'
            | '\u{3009}'
            | '\u{31db}'
            | '\u{fe64}'
            | '\u{fe65}'
            | '\u{fe6b}'
            | '\u{ff1c}'
            | '\u{ff1e}'
            | '\u{ff20}'
            | '\u{1d236}'
            | '\u{1d237}'
            | '\u{1f150}'
    )
}

/// `api/src/sending/outbound-content.ts displayNameAllowed`. Exact for a name of ASCII without an encoded word, where
/// it is "no control character, @, < or >". TypeScript judges any other name after Unicode normalization and RFC 2047
/// decoding, for which this server has no tables: such a name is refused here only for what is certain (a control
/// character, a character that folds to @, < or >, an a under an enclosing mark) and otherwise passes, since every
/// stored name passed the full check when it was saved.
fn display_name_allowed(name: &str) -> bool {
    let mut before = None;
    for character in name.chars() {
        let enclosed = matches!(before, Some('a' | 'A'))
            && matches!(character, '\u{20dd}'..='\u{20e0}' | '\u{20e2}'..='\u{20e4}');
        if display_control(character) || folds_to_address_mark(character) || enclosed {
            return false;
        }
        before = Some(character);
    }
    true
}

/// `api/src/sending/outbound-content.ts unsubscribePageAllowed`: https, no whitespace or control character, no @
/// before the path, and a URL `new URL` reads with a host and without a user name or password. The host is judged as
/// far as its characters and port go: a name only IDNA or the IPv4 parser would refuse passes.
fn unsubscribe_page_allowed(value: &str) -> bool {
    let https = value
        .as_bytes()
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"https://"));
    if !https
        || value
            .chars()
            .any(|c| js_space(c) || c <= '\u{1f}' || c == '\u{7f}')
    {
        return false;
    }
    let Some(rest) = value.get(8..) else {
        return false;
    };
    let before_path = rest.split(['/', '?', '#']).next().unwrap_or("");
    if before_path.contains('@') {
        return false;
    }
    // The URL parser skips every slash and backslash after the scheme, then reads the authority to the next one.
    let authority = rest
        .trim_start_matches(['/', '\\'])
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or("");
    let host = match authority.rsplit_once('@') {
        Some((credentials, host)) if credentials.is_empty() || credentials == ":" => host,
        Some(_) => return false,
        None => authority,
    };
    let name = match host.strip_prefix('[') {
        Some(literal) => {
            let Some((_, after)) = literal.split_once(']') else {
                return false;
            };
            return after.is_empty() || after.strip_prefix(':').is_some_and(port);
        }
        None => match host.rsplit_once(':') {
            Some((name, digits)) if port(digits) => name,
            Some(_) => return false,
            None => host,
        },
    };
    !name.is_empty() && !name.contains(['<', '>', '[', ']', '^', '|', ':'])
}

/// A URL's port: nothing, or a number up to 65535.
fn port(digits: &str) -> bool {
    digits.bytes().all(|b| b.is_ascii_digit())
        && digits
            .trim_start_matches('0')
            .parse::<u32>()
            .map_or(digits.bytes().all(|b| b == b'0'), |port| port <= 65_535)
}

/// `api/src/sending/outbound-content.ts ownToken`: whether the URL's query has an unsubscribe_token parameter, read
/// as URLSearchParams reads names (a plus is a space, percent escapes are decoded).
fn own_token(value: &str) -> bool {
    let before_fragment = value.split('#').next().unwrap_or("");
    let Some((_, query)) = before_fragment.split_once('?') else {
        return false;
    };
    query.split('&').any(|pair| {
        let name = pair.split('=').next().unwrap_or("").as_bytes();
        let mut decoded = Vec::with_capacity(name.len());
        let mut rest = name;
        while let Some((&byte, after)) = rest.split_first() {
            let escaped = (byte == b'%')
                .then(|| after.get(..2))
                .flatten()
                .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
                .and_then(|hex| std::str::from_utf8(hex).ok())
                .and_then(|hex| u8::from_str_radix(hex, 16).ok());
            match escaped {
                Some(value) => {
                    decoded.push(value);
                    rest = after.get(2..).unwrap_or(&[]);
                }
                None => {
                    decoded.push(if byte == b'+' { b' ' } else { byte });
                    rest = after;
                }
            }
        }
        decoded == b"unsubscribe_token"
    })
}

/// `api/src/campaigns/newsletters.ts columns` of one list.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredNewsletter {
    id: String,
    name: String,
    from: String,
    from_name: Option<String>,
    created_at: String,
}

/// `api/src/campaigns/newsletters.ts Newsletter`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Newsletter<'a> {
    id: &'a str,
    name: &'a str,
    from: &'a str,
    from_name: Option<&'a str>,
    url: String,
    created_at: String,
}

/// listNewsletters's answer: `view` of each row, and `nextCursor` after the last while more follow.
fn newsletters_page(
    settings: &Owned,
    limit: i64,
    binding: &str,
    rows: &[StoredNewsletter],
) -> Result<String, Failure> {
    let (page, last) = cut(rows, limit);
    let next = last
        .map(|last| encode_bound_cursor(&last.created_at, &last.id, binding))
        .map(|cursor| cursor.ok_or_else(Failure::internal))
        .transpose()?;
    let data = page
        .iter()
        .map(|row| {
            Ok(Newsletter {
                id: &row.id,
                name: &row.name,
                from: &row.from,
                from_name: row.from_name.as_deref(),
                url: dashboard_url(settings, "/newsletters", &row.id)?,
                created_at: iso_req(&row.created_at)?,
            })
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    page_json(&data, next.as_deref()).ok_or_else(Failure::internal)
}

/// `api/src/audience/schemas.ts importMetaColumns` of one import, the two scrub times as whether they are unset.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StoredImport {
    id: String,
    workspace_id: String,
    list_id: Option<String>,
    status: String,
    imported: i32,
    created_at: String,
    updated_at: String,
    rows_retained: bool,
    errors_retained: bool,
    risk_summary: Value,
}

impl StoredImport {
    /// `api/src/audience/schemas.ts importSummary`. Its times stay Postgres's text, as drizzle returns them.
    fn json(&self) -> Option<String> {
        let mut object = Object::open();
        object.member("id", &self.id)?;
        object.member("workspaceId", &self.workspace_id)?;
        object.member("listId", &self.list_id)?;
        object.member("status", &self.status)?;
        object.member("imported", &self.imported)?;
        object.member("createdAt", &self.created_at)?;
        object.member("updatedAt", &self.updated_at)?;
        object.member("rowsRetained", &self.rows_retained)?;
        object.member("errorsRetained", &self.errors_retained)?;
        object.raw("risky", &receipt_risk(&self.risk_summary)?);
        Some(object.close())
    }

    /// `api/src/audience/imports.ts streamImportResponse` JSON layout (200, no `subscribed` field).
    pub(crate) fn detail_json(&self, rows_json: &str, errors_json: &str) -> Option<String> {
        let mut object = Object::open();
        object.member("id", &self.id)?;
        object.member("workspaceId", &self.workspace_id)?;
        object.member("listId", &self.list_id)?;
        object.member("status", &self.status)?;
        object.raw("rows", rows_json);
        object.raw("errors", errors_json);
        object.member("imported", &self.imported)?;
        object.member("rowsRetained", &self.rows_retained)?;
        object.member("errorsRetained", &self.errors_retained)?;
        object.raw("risky", &receipt_risk(&self.risk_summary)?);
        object.member("createdAt", &self.created_at)?;
        object.member("updatedAt", &self.updated_at)?;
        Some(object.close())
    }
}

/// `api/src/audience/hygiene/lists.ts RISKS`, the order `noRisks` lists them in.
const RISKS: [&str; 6] = [
    "invalid",
    "disposable",
    "typo_domain",
    "role",
    "dead",
    "no_mail_domain",
];

/// `api/src/audience/schemas.ts receiptRisk`: the stored total, and every reason's count, zero for the ones the
/// receipt did not know. Null for a receipt without a summary.
pub(crate) fn receipt_risk(stored: &Value) -> Option<String> {
    let truthy = match stored {
        Value::Null | Value::Bool(false) => false,
        Value::Number(number) => number.as_f64().is_some_and(|value| value != 0.0),
        Value::String(text) => !text.is_empty(),
        _ => true,
    };
    if !truthy {
        return Some("null".to_owned());
    }
    let by_reason = stored.get("byReason").and_then(Value::as_object);
    // The known reasons in `noRisks`' order, then any other the receipt has, in jsonb's order (shorter keys first).
    let mut reasons: Vec<(&str, Value)> = RISKS
        .iter()
        .map(|reason| {
            let count = by_reason.and_then(|known| known.get(*reason));
            (*reason, count.cloned().unwrap_or_else(|| Value::from(0)))
        })
        .collect();
    let mut others: Vec<(&str, Value)> = by_reason
        .into_iter()
        .flatten()
        .filter(|(reason, _)| !RISKS.contains(&reason.as_str()))
        .map(|(reason, count)| (reason.as_str(), count.clone()))
        .collect();
    others.sort_by(|a, b| (a.0.len(), a.0).cmp(&(b.0.len(), b.0)));
    reasons.extend(others);
    let mut counts = String::from("{");
    for (index, (reason, count)) in reasons.iter().enumerate() {
        if index > 0 {
            counts.push(',');
        }
        counts.push_str(&serde_json::to_string(reason).ok()?);
        counts.push(':');
        counts.push_str(&serde_json::to_string(count).ok()?);
    }
    counts.push('}');
    let mut object = Object::open();
    if let Some(total) = stored.get("total") {
        object.member("total", total)?;
    }
    object.raw("byReason", &counts);
    Some(object.close())
}

/// listContactImports's answer: `paginate`, then `importSummary` of each row.
fn imports_page(limit: i64, rows: &[StoredImport]) -> Result<String, Failure> {
    let (page, last) = cut(rows, limit);
    let data = page
        .iter()
        .map(StoredImport::json)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(Failure::internal)?;
    let next = serde_json::to_string(&last.map(|last| last.id.as_str()))
        .map_err(|_| Failure::internal())?;
    Ok(format!(
        r#"{{"data":[{}],"nextCursor":{next}}}"#,
        data.join(",")
    ))
}

const DAY_MS: i64 = 86_400_000;
const HOUR_MS: i64 = 3_600_000;
const TEN_MIN_MS: i64 = 600_000;

/// getMetrics' window, as its handler works it out before it reads.
struct Window {
    /// `start` and `end`: what the caller wrote, or the default's ISO time.
    start: String,
    end: String,
    start_ms: i64,
    end_ms: i64,
    /// `previousFrom`: as long before the start as the window is.
    previous: String,
    previous_ms: i64,
    /// The granularity is 10m.
    ten: bool,
    /// The range is one the handler does not refuse.
    valid: bool,
}

impl Window {
    /// An omitted end is now, or the given start when that is later; an omitted start is a day (10m) or thirty before
    /// the end. None when a time has no ISO form.
    fn of(query: &MetricsQuery, now_ms: i64) -> Option<Self> {
        let ten = query.granularity == "10m";
        let (end, end_ms) = match (query.to.as_deref(), query.to_ms) {
            (Some(text), Some(ms)) => (text.to_owned(), ms),
            _ => match (query.from.as_deref(), query.from_ms) {
                (Some(text), Some(ms)) if ms > now_ms => (text.to_owned(), ms),
                _ => (clock::iso(now_ms)?, now_ms),
            },
        };
        let (start, start_ms) = match (query.from.as_deref(), query.from_ms) {
            (Some(text), Some(ms)) => (text.to_owned(), ms),
            _ => {
                let days: i64 = if ten { 1 } else { 30 };
                let ms = end_ms.checked_sub(days.checked_mul(DAY_MS)?)?;
                (clock::iso(ms)?, ms)
            }
        };
        let length = end_ms.checked_sub(start_ms)?;
        let most: i64 = if ten { 6 } else { 366 };
        let valid = start_ms <= end_ms
            && length <= most.saturating_mul(DAY_MS)
            && (!ten || start_ms >= now_ms.saturating_sub(DAY_MS.saturating_mul(6)));
        // Only a valid window's previous period is read or answered.
        let previous_ms = if valid {
            start_ms.checked_sub(length)?
        } else {
            start_ms
        };
        Some(Self {
            previous: clock::iso(previous_ms)?,
            start,
            end,
            start_ms,
            end_ms,
            previous_ms,
            ten,
            valid,
        })
    }
}

/// One period of getMetrics against a rollup of `step` milliseconds: what `readRollup` and `collectFrom` of
/// `api/src/domains/routes.ts` work out before they read (`metrics_period!` has the rest).
struct Period {
    /// The period, [from, to).
    from: String,
    to: String,
    /// The slot `from` is in, and the end of the one the period's last millisecond is in: the rollup rows read.
    first: String,
    past: String,
    /// `wStart` and `wEnd`: the first slot that starts in the period, and the slot `to` is in.
    whole_from: String,
    whole_to: String,
    /// The slot after `whole_to`.
    next: String,
    /// `to` cuts a slot the period reaches the start of.
    right: bool,
    /// The period lies within one slot.
    single: bool,
    /// `from` cuts a slot.
    left: bool,
}

impl Period {
    fn of(from_ms: i64, to_ms: i64, step: i64) -> Option<Self> {
        let floor = |ms: i64| ms.checked_div_euclid(step)?.checked_mul(step);
        let first = floor(from_ms)?;
        let whole_from = if first == from_ms {
            from_ms
        } else {
            first.checked_add(step)?
        };
        let whole_to = floor(to_ms)?;
        let past = floor(to_ms.checked_sub(1)?)?.checked_add(step)?;
        Some(Self {
            from: clock::iso(from_ms)?,
            to: clock::iso(to_ms)?,
            first: clock::iso(first)?,
            past: clock::iso(past)?,
            whole_from: clock::iso(whole_from)?,
            whole_to: clock::iso(whole_to)?,
            next: clock::iso(whole_to.checked_add(step)?)?,
            right: to_ms > whole_to && from_ms <= whole_to,
            single: whole_from > whole_to,
            left: from_ms < whole_from,
        })
    }

    /// The parameters of a period that is not read.
    fn idle() -> Self {
        let epoch = || "1970-01-01T00:00:00.000Z".to_owned();
        Self {
            from: epoch(),
            to: epoch(),
            first: epoch(),
            past: epoch(),
            whole_from: epoch(),
            whole_to: epoch(),
            next: epoch(),
            right: false,
            single: false,
            left: false,
        }
    }
}

/// One row of getMetrics' statement: whether it is of the window (or of the previous period), its bucket, its kind
/// and the ten counts in `Totals`' order.
#[derive(Deserialize)]
struct MetricItem(
    bool,
    String,
    String,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
);

impl MetricItem {
    fn totals(&self) -> Totals {
        Totals {
            emails: self.3,
            accepted: self.4,
            delivered: self.5,
            bounced: self.6,
            complained: self.7,
            opened: self.8,
            clicked: self.9,
            failed: self.10,
            delivery_delayed: self.11,
            simulated: self.12,
        }
    }
}

/// `api/src/domains/routes.ts totalsSchema`.
#[derive(Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Totals {
    emails: i64,
    accepted: i64,
    delivered: i64,
    bounced: i64,
    complained: i64,
    opened: i64,
    clicked: i64,
    failed: i64,
    delivery_delayed: i64,
    simulated: i64,
}

impl Totals {
    fn merged(self, other: Self, with: fn(i64, i64) -> i64) -> Self {
        Self {
            emails: with(self.emails, other.emails),
            accepted: with(self.accepted, other.accepted),
            delivered: with(self.delivered, other.delivered),
            bounced: with(self.bounced, other.bounced),
            complained: with(self.complained, other.complained),
            opened: with(self.opened, other.opened),
            clicked: with(self.clicked, other.clicked),
            failed: with(self.failed, other.failed),
            delivery_delayed: with(self.delivery_delayed, other.delivery_delayed),
            simulated: with(self.simulated, other.simulated),
        }
    }

    fn add(&mut self, other: Self) {
        *self = self.merged(other, i64::saturating_add);
    }
}

/// One creation bucket of getMetrics.
#[derive(Clone, Serialize)]
struct Bucket {
    date: String,
    count: i64,
    sent: i64,
    delivered: i64,
    bounced: i64,
    complained: i64,
}

#[derive(Serialize)]
struct PreviousPeriod<'a> {
    from: &'a str,
    to: &'a str,
    totals: Totals,
}

#[derive(Serialize)]
struct StreamTotals {
    transactional: Totals,
    marketing: Totals,
}

/// `api/src/domains/routes.ts` Metrics.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Metrics<'a> {
    basis: &'static str,
    from: &'a str,
    to: &'a str,
    region: Option<&'a str>,
    stream: Option<&'a str>,
    totals: Totals,
    daily: &'a [Bucket],
    #[serde(skip_serializing_if = "Option::is_none")]
    hourly: Option<&'a [Bucket]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ten_minute: Option<&'a [Bucket]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<PreviousPeriod<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    streams: Option<StreamTotals>,
}

/// getMetrics' answer from its statement's rows: the shown stream's buckets in date order, their totals, the days
/// they fall on, and when asked for the previous period's totals and each stream's.
fn metrics_view(
    query: &MetricsQuery,
    window: &Window,
    items: &[MetricItem],
) -> Result<String, Failure> {
    let stream = query.stream.as_deref();
    let shown = |kind: &str| stream.is_none_or(|stream| stream == kind);
    let own_kind = stream.unwrap_or("marketing");
    let mut by_bucket: BTreeMap<&str, Totals> = BTreeMap::new();
    let (mut before, mut all, mut own) = (Totals::default(), Totals::default(), Totals::default());
    for item in items {
        let (current, bucket, kind) = (item.0, item.1.as_str(), item.2.as_str());
        if !current {
            if shown(kind) {
                before.add(item.totals());
            }
            continue;
        }
        if shown(kind) {
            by_bucket.entry(bucket).or_default().add(item.totals());
        }
        all.add(item.totals());
        if kind == own_kind {
            own.add(item.totals());
        }
    }
    let mut totals = Totals::default();
    let mut buckets = Vec::with_capacity(by_bucket.len());
    for (date, sums) in by_bucket {
        totals.add(sums);
        buckets.push(Bucket {
            date: date.to_owned(),
            count: sums.emails,
            sent: sums.accepted,
            delivered: sums.delivered,
            bounced: sums.bounced,
            complained: sums.complained,
        });
    }
    let by_day = query.granularity == "day";
    // The buckets are in date order, so a day's are together.
    let mut days: Vec<Bucket> = Vec::new();
    if !by_day {
        for bucket in &buckets {
            let date = bucket.date.get(..10).unwrap_or(&bucket.date);
            match days.last_mut().filter(|day| day.date == date) {
                Some(day) => {
                    day.count = day.count.saturating_add(bucket.count);
                    day.sent = day.sent.saturating_add(bucket.sent);
                    day.delivered = day.delivered.saturating_add(bucket.delivered);
                    day.bounced = day.bounced.saturating_add(bucket.bounced);
                    day.complained = day.complained.saturating_add(bucket.complained);
                }
                None => days.push(Bucket {
                    date: date.to_owned(),
                    ..bucket.clone()
                }),
            }
        }
    }
    let rest = all.merged(own, i64::saturating_sub);
    let daily: &[Bucket] = if by_day { &buckets } else { &days };
    let metrics = Metrics {
        basis: "created-cohort",
        from: &window.start,
        to: &window.end,
        region: None,
        stream,
        totals,
        daily,
        hourly: (query.granularity == "hour").then_some(buckets.as_slice()),
        ten_minute: window.ten.then_some(buckets.as_slice()),
        previous: query.include_previous.then_some(PreviousPeriod {
            from: &window.previous,
            to: &window.start,
            totals: before,
        }),
        streams: query.include_streams.then_some(if own_kind == "marketing" {
            StreamTotals {
                transactional: rest,
                marketing: own,
            }
        } else {
            StreamTotals {
                transactional: own,
                marketing: rest,
            }
        }),
    };
    serde_json::to_string(&metrics).map_err(|_| Failure::internal())
}

/// A receiving address a received email was delivered to.
#[derive(Deserialize, Serialize)]
struct LogAddress {
    id: String,
    address: String,
}

/// One row of listLogs' page as its statement builds it (`api/src/logs/routes.ts Row`).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredLog {
    direction: String,
    untrusted: bool,
    id: String,
    /// When it was created or received, as Postgres writes it.
    sort_at: String,
    /// The same with its microseconds (`precise`), which the cursor keeps.
    at: String,
    status: String,
    from_address: String,
    from_name: Option<String>,
    to: Option<Vec<Value>>,
    to_count: Option<i64>,
    subject: String,
    stream: Option<String>,
    campaign_id: Option<String>,
    scheduled_at: Option<String>,
    simulated: bool,
    attachment_count: Option<i64>,
    thread_id: Option<String>,
    addresses: Option<Vec<LogAddress>>,
    region: Option<String>,
    envelope_to: Option<Vec<Value>>,
    envelope_to_count: Option<i64>,
    rn: i64,
    cum_bytes: i64,
    thread_count: Option<i64>,
}

/// The row as TypeScript's driver returns it, in the statement's column order: the page is cut by the size of each
/// row together with its entry (`fitPageByBytes` over `{ raw, entry }`). Times and 64-bit numbers arrive as text.
#[derive(Serialize)]
struct DriverLog<'a> {
    direction: &'a str,
    untrusted: bool,
    id: &'a str,
    sort_at: &'a str,
    at: &'a str,
    status: &'a str,
    from_address: &'a str,
    from_name: Option<&'a str>,
    to: &'a Option<Vec<Value>>,
    to_count: Option<i64>,
    subject: &'a str,
    stream: Option<&'a str>,
    campaign_id: Option<&'a str>,
    scheduled_at: Option<&'a str>,
    simulated: bool,
    attachment_count: Option<i64>,
    thread_id: Option<&'a str>,
    addresses: &'a Option<Vec<LogAddress>>,
    region: Option<&'a str>,
    envelope_to: &'a Option<Vec<Value>>,
    envelope_to_count: Option<i64>,
    rn: String,
    cum_bytes: String,
    candidate_count: i32,
    thread_count: Option<i64>,
}

#[derive(Serialize)]
struct LogSender<'a> {
    name: Option<&'a str>,
    address: &'a str,
}

/// `api/src/logs/routes.ts LogEntry`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogEntry<'a> {
    id: &'a str,
    direction: &'a str,
    untrusted_content: bool,
    at: String,
    status: &'a str,
    from: LogSender<'a>,
    to: Vec<String>,
    to_count: i64,
    subject: String,
    stream: Option<&'a str>,
    campaign_id: Option<&'a str>,
    scheduled_at: Option<String>,
    simulated: bool,
    attachment_count: Option<i64>,
    thread_id: Option<&'a str>,
    thread_count: Option<i64>,
    addresses: &'a Option<Vec<LogAddress>>,
    region: Option<&'a str>,
    envelope_to: &'a Option<Vec<Value>>,
    envelope_to_count: Option<i64>,
}

/// `String(value)` of a JSON value.
fn js_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "null".to_owned(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Null => String::new(),
                other => js_string(other),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_owned(),
    }
}

fn count_of(length: usize) -> i64 {
    i64::try_from(length).unwrap_or(i64::MAX)
}

impl StoredLog {
    /// The entry the handler maps the row to. A key without manage reads the subject without its capabilities
    /// (`listedSubject`); the thread is named only with its count.
    fn entry(&self, manages: bool) -> Result<String, Failure> {
        let to: Vec<String> = self.to.iter().flatten().map(js_string).collect();
        let to_count = count_of(to.len()).max(self.to_count.unwrap_or(0));
        let entry = LogEntry {
            id: &self.id,
            direction: &self.direction,
            untrusted_content: self.untrusted,
            at: iso_any(&self.at)?,
            status: &self.status,
            from: LogSender {
                name: self.from_name.as_deref(),
                address: &self.from_address,
            },
            to,
            to_count,
            subject: if manages {
                self.subject.clone()
            } else {
                redact(&self.subject)
            },
            stream: self.stream.as_deref(),
            campaign_id: self.campaign_id.as_deref(),
            scheduled_at: iso_any_opt(self.scheduled_at.as_deref())?,
            simulated: self.simulated,
            attachment_count: self.attachment_count,
            thread_id: self.thread_count.and(self.thread_id.as_deref()),
            thread_count: self.thread_count,
            addresses: &self.addresses,
            region: self.region.as_deref(),
            envelope_to: &self.envelope_to,
            envelope_to_count: self
                .envelope_to
                .as_ref()
                .map(|envelope| count_of(envelope.len()).max(self.envelope_to_count.unwrap_or(0))),
        };
        serde_json::to_string(&entry).map_err(|_| Failure::internal())
    }

    /// How many bytes the row is as JSON the way TypeScript holds it.
    fn driver_bytes(&self, candidates: i32) -> Result<usize, Failure> {
        let row = DriverLog {
            direction: &self.direction,
            untrusted: self.untrusted,
            id: &self.id,
            sort_at: &self.sort_at,
            at: &self.at,
            status: &self.status,
            from_address: &self.from_address,
            from_name: self.from_name.as_deref(),
            to: &self.to,
            to_count: self.to_count,
            subject: &self.subject,
            stream: self.stream.as_deref(),
            campaign_id: self.campaign_id.as_deref(),
            scheduled_at: self.scheduled_at.as_deref(),
            simulated: self.simulated,
            attachment_count: self.attachment_count,
            thread_id: self.thread_id.as_deref(),
            addresses: &self.addresses,
            region: self.region.as_deref(),
            envelope_to: &self.envelope_to,
            envelope_to_count: self.envelope_to_count,
            rn: self.rn.to_string(),
            cum_bytes: self.cum_bytes.to_string(),
            candidate_count: candidates,
            thread_count: self.thread_count,
        };
        serde_json::to_string(&row)
            .map(|json| json.len())
            .map_err(|_| Failure::internal())
    }
}

/// What listLogs' page is made with, beside its rows.
struct LogPage<'a> {
    manages: bool,
    limit: i64,
    binding: &'a str,
    /// How many rows the statement found before it cut the page by size.
    candidates: i32,
    /// Whether received mail is included.
    received: bool,
}

impl LogPage<'_> {
    /// `{"raw":…,"entry":…}` around a row and its entry.
    const WRAPPER_BYTES: usize = 17;
    /// `fitPageByBytes`' overhead for this page.
    const OVERHEAD_BYTES: usize = 512;

    /// listLogs's answer: at most `limit` entries, cut where the rows and entries together pass `PAGE_MAX_BYTES`
    /// (always at least one), and a cursor after the last one written when the statement found more or the page was
    /// cut.
    fn json(&self, rows: &[StoredLog]) -> Result<String, Failure> {
        let size = usize::try_from(self.limit).unwrap_or(0);
        let mapped = rows.get(..size).unwrap_or(rows);
        let mut more = usize::try_from(self.candidates.max(0)).unwrap_or(0) > mapped.len();
        let mut entries: Vec<String> = Vec::with_capacity(mapped.len());
        let mut bytes = Self::OVERHEAD_BYTES;
        for row in mapped {
            let entry = row.entry(self.manages)?;
            let cost = entry
                .len()
                .saturating_add(row.driver_bytes(self.candidates)?)
                .saturating_add(Self::WRAPPER_BYTES)
                .saturating_add(usize::from(!entries.is_empty()));
            if !entries.is_empty() && bytes.saturating_add(cost) > PAGE_MAX_BYTES {
                more = true;
                break;
            }
            bytes = bytes.saturating_add(cost);
            entries.push(entry);
        }
        let last = entries
            .len()
            .checked_sub(1)
            .and_then(|last| mapped.get(last))
            .filter(|_| more);
        let next = last
            .map(|last| encode_log_cursor(&last.at, &last.direction, &last.id, self.binding))
            .map(|cursor| cursor.ok_or_else(Failure::internal))
            .transpose()?;
        let next = serde_json::to_string(&next).map_err(|_| Failure::internal())?;
        Ok(format!(
            r#"{{"data":[{}],"nextCursor":{next},"received":{}}}"#,
            entries.join(","),
            self.received
        ))
    }
}
