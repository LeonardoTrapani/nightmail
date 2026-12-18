//! Expanded single-round-trip read routes (R1), sharing the same API-key credential, budget-charge and
//! `last_used_at` CTE semantics as `db.rs` / `api/src/auth/keys.ts`.
//!
//! All 18 routes run in reverse-proxy mode (`!proxy.reads_only()`). In dedicated read-slot mode
//! (`NIGHTMAIL_ORIGIN_MODE=reads`), only routes whose columns are already granted to the restricted
//! reader role in `api/scripts/grant-origin-reads.ts` are enabled (`listEmails`, which shares
//! `getEmail`'s granted tables); the other 17 stay gated to reverse-proxy mode until their grants land.
//!
//! Sender-bound keys (`sender_id IS NOT NULL`) and MCP-approval-backed keys (`grant_id IS NOT NULL`)
//! are left uncharged, untouched and unread in SQL, and returned as `Read::Unowned` so the caller
//! falls back cleanly to TypeScript (matching `SEND_KEY`/`SEND_NOKEY` and `getEmail` in `reads` mode).

/// Parameters `$1..=$3` shared by every `read_statement!`: rate limit, key hash, ISO-8601 clock.
macro_rules! auth_params {
    () => {
        &[
            tokio_postgres::types::Type::INT4,
            tokio_postgres::types::Type::TEXT,
            tokio_postgres::types::Type::TEXT,
        ]
    };
    ($($extra:expr),+ $(,)?) => {
        &[
            tokio_postgres::types::Type::INT4,
            tokio_postgres::types::Type::TEXT,
            tokio_postgres::types::Type::TEXT,
            $($extra),+
        ]
    };
}

/// Predicate satisfied only for an active, within-budget, non-sender, non-grant API key.
/// Use inside the `LATERAL` payload subquery so refused/unowned keys skip scanning data tables.
macro_rules! auth_ok {
    () => {
        "NOT credential.ended AND budget.used <= credential.max_requests AND credential.grant_id IS NULL AND credential.sender_id IS NULL"
    };
}

/// Reverse-domain C-collation prefix check matching `api/src/sending/schemas.ts senderDomainWhere`.
macro_rules! sender_domain_where {
    ($col:expr, $domains:expr) => {
        concat!(
            "EXISTS (SELECT FROM jsonb_array_elements_text(",
            $domains,
            ") sd(name) WHERE (reverse(lower(split_part(",
            $col,
            ", '@', 2))) || '.') COLLATE \"C\" >= reverse(lower(sd.name)) || '.' AND (reverse(lower(split_part(",
            $col,
            ", '@', 2))) || '.') COLLATE \"C\" < reverse(lower(sd.name)) || '/')"
        )
    };
}

/// `api/src/mailbox/inbound/thread-view.ts mailboxMail` for a `sending_emails` alias.
macro_rules! mailbox_mail {
    ($alias:literal) => {
        concat!(
            "(",
            $alias,
            ".snapshot @> '{\"mailbox\":true}'::jsonb OR EXISTS (SELECT FROM mail_messages mm WHERE mm.workspace_id = ",
            $alias,
            ".workspace_id AND mm.sending_email_id = ",
            $alias,
            ".id))"
        )
    };
}

/// `api/src/sending/schemas.ts mailWhere` for a `sending_emails` alias against `credential`.
macro_rules! mail_where {
    ($alias:literal) => {
        concat!(
            "(",
            $alias,
            ".workspace_id = credential.workspace_id AND (jsonb_array_length(credential.domains) = 0 OR (",
            sender_domain_where!(concat!($alias, ".from_address"), "credential.domains"),
            " AND ",
            $alias,
            ".campaign_id IS NULL AND ",
            $alias,
            ".snapshot->'testCampaignId' = 'null'::jsonb)) AND ((jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage') OR NOT ",
            mailbox_mail!($alias),
            "))"
        )
    };
}

/// `api/src/sending/schemas.ts campaignWhere` for a `sending_campaigns` alias against `credential`.
macro_rules! campaign_where {
    ($alias:literal) => {
        concat!(
            "(",
            $alias,
            ".workspace_id = credential.workspace_id AND (jsonb_array_length(credential.domains) = 0 OR (",
            sender_domain_where!(concat!($alias, ".draft->>'from'"), "credential.domains"),
            " AND ",
            $alias,
            ".state = 'draft' AND ",
            $alias,
            ".review_id IS NULL AND ",
            $alias,
            ".draft->'audience' = '{}'::jsonb)))"
        )
    };
}

/// `api/src/sending/schemas.ts scopedAttachment` (`conversation = false`) for `sending_attachments` alias `a`.
macro_rules! scoped_attachment {
    ($alias:literal) => {
        concat!(
            "(CASE WHEN jsonb_array_length(credential.domains) > 0 THEN (",
            $alias,
            ".uploaded_by = credential.id OR EXISTS (SELECT FROM sending_attachment_links al JOIN sending_emails se ON se.workspace_id = al.workspace_id AND se.id = al.owner_id WHERE al.workspace_id = ",
            $alias,
            ".workspace_id AND al.attachment_id = ",
            $alias,
            ".id AND al.owner_type = 'email' AND se.campaign_id IS NULL AND se.snapshot->'testCampaignId' = 'null'::jsonb AND NOT ",
            mailbox_mail!("se"),
            " AND ",
            sender_domain_where!("se.from_address", "credential.domains"),
            ")) WHEN credential.permissions ? 'manage' THEN true ELSE (",
            $alias,
            ".uploaded_by = credential.id OR NOT EXISTS (SELECT FROM sending_attachment_links al WHERE al.workspace_id = ",
            $alias,
            ".workspace_id AND al.attachment_id = ",
            $alias,
            ".id AND (al.owner_type = 'mailbox' OR (al.owner_type = 'email' AND EXISTS (SELECT FROM sending_emails se WHERE se.workspace_id = al.workspace_id AND se.id = al.owner_id AND ",
            mailbox_mail!("se"),
            ")))) OR EXISTS (SELECT FROM sending_attachment_links al WHERE al.workspace_id = ",
            $alias,
            ".workspace_id AND al.attachment_id = ",
            $alias,
            ".id AND (al.owner_type IN ('campaign', 'review') OR (al.owner_type = 'email' AND EXISTS (SELECT FROM sending_emails se WHERE se.workspace_id = al.workspace_id AND se.id = al.owner_id AND NOT ",
            mailbox_mail!("se"),
            "))))) END)"
        )
    };
}

/// Builds a single-round-trip read `Statement` that runs the credential + budget + `touched` CTE
/// (matching `db.rs KEY_GET_EMAIL`, leaving sender-bound and grant-backed keys uncharged) and
/// joins a `LATERAL` subquery producing at most one row aliased `payload`.
///
/// The final query must never name `touched`. Parameters start at `$4` after the three auth params.
macro_rules! read_statement {
    ($name:literal, $params:expr, $($lateral:expr),+ $(,)?) => {
        crate::db::Statement::read(
            $name,
            $params,
            concat!(
                r#"WITH deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout),
credential AS MATERIALIZED (
  SELECT k.id, k.workspace_id, k.id AS key_id, k.permissions, k.domains, g.grant_id, k.agent_setup_id IS NOT NULL AS agent_setup,
    k.sender_id, k.expires_at::text AS expires_at, k.revoked_at::text AS revoked_at, CASE WHEN k.revoked_at IS NOT NULL THEN (SELECT a.via FROM audit_events a WHERE a.workspace_id = k.workspace_id AND a.target_type = 'api_key'
  AND a.target_id = k.id AND a.action = 'api_key.revoke' ORDER BY a.at DESC, a.id DESC LIMIT 1) END AS revoked_via,
      (k.revoked_at IS NOT NULL OR coalesce(k.expires_at <= now(), false)) AS ended, $1::int AS max_requests
  FROM deadline, api_keys k LEFT JOIN mail_grant_objects g ON g.workspace_id=k.workspace_id AND g.kind='api_key' AND g.resource=k.id
  WHERE k.hash = $2 ), chargeable AS MATERIALIZED (
      SELECT workspace_id, key_id, max_requests FROM credential WHERE NOT credential.ended AND credential.sender_id IS NULL AND credential.grant_id IS NULL
    ), budget_charge AS (
      INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used)
      SELECT c.workspace_id, c.key_id, date_trunc('minute', now()), 1 FROM chargeable c
      WHERE NOT EXISTS (
        SELECT 1 FROM api_request_budgets e
        WHERE e.workspace_id = c.workspace_id AND e.key_id = c.key_id
          AND e.window_start = date_trunc('minute', now()) AND e.used > c.max_requests
      )
      ON CONFLICT (workspace_id, key_id) DO UPDATE SET
        used = CASE WHEN b.window_start = excluded.window_start THEN least(b.used + 1, (SELECT max_requests + 1 FROM credential)) ELSE 1 END,
        window_start = excluded.window_start
      WHERE b.window_start <> excluded.window_start OR b.used <= (SELECT max_requests FROM credential)
      RETURNING used
    ), budget AS (
      SELECT used FROM budget_charge
      UNION ALL
      SELECT c.max_requests + 1 AS used FROM chargeable c WHERE NOT EXISTS (SELECT 1 FROM budget_charge)
    ), touched AS (
      UPDATE "api_keys" k SET last_used_at = $3::timestamptz FROM credential, budget WHERE k.id = credential.id
        AND (k.last_used_at IS NULL OR k.last_used_at < now() - interval '1 minute')
    )
SELECT credential.id AS key_id, credential.workspace_id, credential.permissions, credential.domains, credential.grant_id, credential.sender_id, credential.agent_setup,
  credential.expires_at, credential.revoked_at, credential.revoked_via, credential.ended, credential.max_requests, budget.used, payload.*
FROM credential LEFT JOIN budget ON true
LEFT JOIN LATERAL (
"#,
                $($lateral),+,
                "\n) payload ON true"
            ),
        )
    };
}

pub(crate) mod audience_campaigns;
pub(crate) mod domains_infra;
pub(crate) mod emails;

use std::collections::BTreeMap;

use axum::http::StatusCode;
use serde::Serialize;
use serde_json::{Map, Value};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::ToSql;

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, key_columns};
use crate::emails::{Outcome, Read, redact};
use crate::respond::Failure;
use crate::routes::{Answering, Route};

/// `api/src/core/read-bounds.ts PAGE_MAX_BYTES`.
pub(crate) const PAGE_MAX_BYTES: usize = 512 * 1024;

/// Every statement registered by the 3 read submodules, appended to `db::statements()`.
pub(crate) fn statements() -> Vec<&'static Statement> {
    let mut all = Vec::new();
    all.extend(emails::statements());
    all.extend(domains_infra::statements());
    all.extend(audience_campaigns::statements());
    all
}

/// Parity-ledger entries for all 18 R1 read routes (none may contain `|`).
pub(crate) const ROUTES: [Route; 18] = [
    Route {
        operation_id: "listEmails",
        method: "GET",
        path: "/v1/emails",
        shape: "reverse-proxy mode and NIGHTMAIL_ORIGIN_MODE=reads (all required columns already granted in grant-origin-reads.ts), ordinary bearer API key (not sender-bound or approval-backed; those pass through uncharged), optional canonical cursor/limit/campaignId/status/kind query params (no region, search, from, to, since, until, duplicate, empty or percent-encoded params), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listEmailEvents",
        method: "GET",
        path: "/v1/emails/{id}/events",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional valid bound cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getAttachment",
        method: "GET",
        path: "/v1/attachments/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getWorkspaceSettings",
        method: "GET",
        path: "/v1/settings/workspace",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listAgentTokens",
        method: "GET",
        path: "/v1/agent-tokens",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100 and includeInactive, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listApiKeyChanges",
        method: "GET",
        path: "/v1/api-keys/{id}/changes",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional valid audit cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listWebhookDeliveries",
        method: "GET",
        path: "/v1/webhooks/{id}/deliveries",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional valid bound cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getWebhookDelivery",
        method: "GET",
        path: "/v1/webhooks/{id}/deliveries/{deliveryId}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), IDs of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listContacts",
        method: "GET",
        path: "/v1/contacts",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100, consent, suppressed and risky=true (no search, email or listId), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getContact",
        method: "GET",
        path: "/v1/contacts/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listContactConsentEvents",
        method: "GET",
        path: "/v1/contacts/{id}/consent",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, optional canonical cursor and limit 1..=100, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listContactLists",
        method: "GET",
        path: "/v1/lists",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100 and counts (no search), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getContactList",
        method: "GET",
        path: "/v1/lists/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listTopics",
        method: "GET",
        path: "/v1/topics",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor, limit 1..=100, archived and counts=false (counts=true passes through), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "listSegments",
        method: "GET",
        path: "/v1/segments",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), optional canonical cursor and limit 1..=100 (no search), no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getSegment",
        method: "GET",
        path: "/v1/segments/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getTemplateAsset",
        method: "GET",
        path: "/v1/template-assets/{id}",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
    Route {
        operation_id: "getCampaignState",
        method: "GET",
        path: "/v1/campaigns/{id}/state",
        shape: "reverse-proxy mode only (not NIGHTMAIL_ORIGIN_MODE=reads), ordinary bearer API key (not sender-bound or approval-backed), ID of 1 to 120 letters, digits, _ or -, no query, no body, no environment header, no Connection token but close or keep-alive, headers of at most 15,000 bytes (not HEAD)",
    },
];

const fn get_answers(route: &'static str, health: &'static str) -> Answering {
    Answering {
        route,
        method: "GET",
        health,
        success: StatusCode::OK,
        timing: "budget-db",
    }
}

const ANS_LIST_EMAILS: Answering = get_answers("/v1/emails", "GET /v1/emails");
const ANS_LIST_EMAIL_EVENTS: Answering =
    get_answers("/v1/emails/:id/events", "GET /v1/emails/:id/events");
const ANS_GET_ATTACHMENT: Answering = get_answers("/v1/attachments/:id", "GET /v1/attachments/:id");
const ANS_GET_WORKSPACE_SETTINGS: Answering =
    get_answers("/v1/settings/workspace", "GET /v1/settings/workspace");
const ANS_LIST_AGENT_TOKENS: Answering = get_answers("/v1/agent-tokens", "GET /v1/agent-tokens");
const ANS_LIST_API_KEY_CHANGES: Answering =
    get_answers("/v1/api-keys/:id/changes", "GET /v1/api-keys/:id/changes");
const ANS_LIST_WEBHOOK_DELIVERIES: Answering = get_answers(
    "/v1/webhooks/:id/deliveries",
    "GET /v1/webhooks/:id/deliveries",
);
const ANS_GET_WEBHOOK_DELIVERY: Answering = get_answers(
    "/v1/webhooks/:id/deliveries/:deliveryId",
    "GET /v1/webhooks/:id/deliveries/:deliveryId",
);
const ANS_LIST_CONTACTS: Answering = get_answers("/v1/contacts", "GET /v1/contacts");
const ANS_GET_CONTACT: Answering = get_answers("/v1/contacts/:id", "GET /v1/contacts/:id");
const ANS_LIST_CONTACT_CONSENT: Answering =
    get_answers("/v1/contacts/:id/consent", "GET /v1/contacts/:id/consent");
const ANS_LIST_LISTS: Answering = get_answers("/v1/lists", "GET /v1/lists");
const ANS_GET_LIST: Answering = get_answers("/v1/lists/:id", "GET /v1/lists/:id");
const ANS_LIST_TOPICS: Answering = get_answers("/v1/topics", "GET /v1/topics");
const ANS_LIST_SEGMENTS: Answering = get_answers("/v1/segments", "GET /v1/segments");
const ANS_GET_SEGMENT: Answering = get_answers("/v1/segments/:id", "GET /v1/segments/:id");
const ANS_GET_TEMPLATE_ASSET: Answering =
    get_answers("/v1/template-assets/:id", "GET /v1/template-assets/:id");
const ANS_GET_CAMPAIGN_STATE: Answering =
    get_answers("/v1/campaigns/:id/state", "GET /v1/campaigns/:id/state");

/// Decoded `(created_at, id, binding)` cursor (`api/src/core/http.ts readCursor`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BoundCursor {
    pub at: String,
    pub id: String,
    pub binding: String,
}

/// Decoded `at|uid` audit cursor (`api/src/auth/audit.ts parseCursor`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuditCursor {
    pub at: String,
    pub uid: String,
}

/// Parsed canonical query for `GET /v1/emails`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmailListQuery {
    pub cursor: Option<BoundCursor>,
    pub limit: i64,
    pub campaign_id: Option<String>,
    pub status: Option<String>,
    pub kind: Option<String>,
}

/// Parsed canonical query for `GET /v1/emails/{id}/events` and `GET /v1/webhooks/{id}/deliveries`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BoundPageQuery {
    pub cursor: Option<BoundCursor>,
    pub limit: i64,
}

/// Parsed canonical query for `GET /v1/agent-tokens`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentTokensQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub include_inactive: bool,
}

/// Parsed canonical query for `GET /v1/api-keys/{id}/changes` (default limit 50).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApiKeyChangesQuery {
    pub cursor: Option<AuditCursor>,
    pub limit: i64,
}

/// Parsed canonical query for ID-ordered list endpoints (`listContactConsentEvents`, `listSegments`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdPageQuery {
    pub cursor: Option<String>,
    pub limit: i64,
}

/// Parsed canonical query for `GET /v1/contacts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContactsQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub consent: Option<String>,
    pub suppressed: Option<bool>,
    pub risky: bool,
}

/// Parsed canonical query for `GET /v1/lists`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ListsQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub counts: bool,
}

/// Parsed canonical query for `GET /v1/topics` (`counts=true` passes through to TS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TopicsQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub archived: bool,
}

/// A matched canonical R1 read request ready to dispatch once authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    ListEmails(EmailListQuery),
    ListEmailEvents {
        id: String,
        query: BoundPageQuery,
    },
    GetAttachment(String),
    GetWorkspaceSettings,
    ListAgentTokens(AgentTokensQuery),
    ListApiKeyChanges {
        id: String,
        query: ApiKeyChangesQuery,
    },
    ListWebhookDeliveries {
        id: String,
        query: BoundPageQuery,
    },
    GetWebhookDelivery {
        id: String,
        delivery_id: String,
    },
    ListContacts(ContactsQuery),
    GetContact(String),
    ListContactConsentEvents {
        id: String,
        query: IdPageQuery,
    },
    ListContactLists(ListsQuery),
    GetContactList(String),
    ListTopics(TopicsQuery),
    ListSegments(IdPageQuery),
    GetSegment(String),
    GetTemplateAsset(String),
    GetCampaignState(String),
}

/// Whether a request URI is eligible for `NIGHTMAIL_ORIGIN_MODE=reads` under today's
/// `api/scripts/grant-origin-reads.ts` column grants (used by `origin::Origin::authorize`).
pub(crate) fn is_reads_slot_target(path: &str, query: Option<&str>) -> bool {
    match_route(path, query).is_some_and(|target| target.reads_slot_eligible())
}

impl Target {
    /// Whether `api/scripts/grant-origin-reads.ts` already grants the restricted read-slot role
    /// every column this route reads (`listEmails` shares `getEmail`'s exact granted tables).
    pub(crate) fn reads_slot_eligible(&self) -> bool {
        matches!(self, Self::ListEmails(_))
    }

    pub(crate) fn answering(&self) -> &'static Answering {
        match self {
            Self::ListEmails(_) => &ANS_LIST_EMAILS,
            Self::ListEmailEvents { .. } => &ANS_LIST_EMAIL_EVENTS,
            Self::GetAttachment(_) => &ANS_GET_ATTACHMENT,
            Self::GetWorkspaceSettings => &ANS_GET_WORKSPACE_SETTINGS,
            Self::ListAgentTokens(_) => &ANS_LIST_AGENT_TOKENS,
            Self::ListApiKeyChanges { .. } => &ANS_LIST_API_KEY_CHANGES,
            Self::ListWebhookDeliveries { .. } => &ANS_LIST_WEBHOOK_DELIVERIES,
            Self::GetWebhookDelivery { .. } => &ANS_GET_WEBHOOK_DELIVERY,
            Self::ListContacts(_) => &ANS_LIST_CONTACTS,
            Self::GetContact(_) => &ANS_GET_CONTACT,
            Self::ListContactConsentEvents { .. } => &ANS_LIST_CONTACT_CONSENT,
            Self::ListContactLists(_) => &ANS_LIST_LISTS,
            Self::GetContactList(_) => &ANS_GET_LIST,
            Self::ListTopics(_) => &ANS_LIST_TOPICS,
            Self::ListSegments(_) => &ANS_LIST_SEGMENTS,
            Self::GetSegment(_) => &ANS_GET_SEGMENT,
            Self::GetTemplateAsset(_) => &ANS_GET_TEMPLATE_ASSET,
            Self::GetCampaignState(_) => &ANS_GET_CAMPAIGN_STATE,
        }
    }
}

/// Positive grammar matching the 18 canonical R1 read routes; anything else returns `None` and
/// passes through to TypeScript untouched.
pub(crate) fn match_route(path: &str, query: Option<&str>) -> Option<Target> {
    let segments: Vec<&str> = path.split('/').collect();
    match segments.as_slice() {
        ["", "v1", "emails"] => {
            let mut params = parse_query(query)?;
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => {
                    let parsed = decode_bound_cursor(raw)?;
                    if parsed.binding.len() != 24
                        || !parsed
                            .binding
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    {
                        return None;
                    }
                    Some(parsed)
                }
                None => None,
            };
            let campaign_id = match take_param(&mut params, "campaignId") {
                Some(raw) if plain_id(raw, 120) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let status = match take_param(&mut params, "status") {
                Some(raw) if is_valid_email_status(raw) => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            let kind = match take_param(&mut params, "kind") {
                Some(raw) if matches!(raw, "transactional" | "marketing") => Some(raw.to_owned()),
                Some(_) => return None,
                None => None,
            };
            params
                .is_empty()
                .then_some(Target::ListEmails(EmailListQuery {
                    cursor,
                    limit,
                    campaign_id,
                    status,
                    kind,
                }))
        }
        ["", "v1", "emails", id, "events"] if plain_id(id, 120) => {
            let expected = format!("email-events:{id}");
            let query = parse_bound_page(query, &expected)?;
            Some(Target::ListEmailEvents {
                id: (*id).to_owned(),
                query,
            })
        }
        ["", "v1", "attachments", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetAttachment((*id).to_owned()))
        }
        ["", "v1", "settings", "workspace"] if query.is_none() => {
            Some(Target::GetWorkspaceSettings)
        }
        ["", "v1", "agent-tokens"] => {
            let mut params = parse_query(query)?;
            let cursor = take_param(&mut params, "cursor").map(str::to_owned);
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let include_inactive = match take_param(&mut params, "includeInactive") {
                Some(raw) => parse_bool_str(raw)?,
                None => false,
            };
            params
                .is_empty()
                .then_some(Target::ListAgentTokens(AgentTokensQuery {
                    cursor,
                    limit,
                    include_inactive,
                }))
        }
        ["", "v1", "api-keys", id, "changes"] if plain_id(id, 120) => {
            let mut params = parse_query(query)?;
            let cursor = match take_param(&mut params, "cursor") {
                Some(raw) => Some(decode_audit_cursor(raw)?),
                None => None,
            };
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 50,
            };
            params.is_empty().then_some(Target::ListApiKeyChanges {
                id: (*id).to_owned(),
                query: ApiKeyChangesQuery { cursor, limit },
            })
        }
        ["", "v1", "webhooks", id, "deliveries"] if plain_id(id, 120) => {
            let expected = format!("webhook-deliveries:{id}");
            let query = parse_bound_page(query, &expected)?;
            Some(Target::ListWebhookDeliveries {
                id: (*id).to_owned(),
                query,
            })
        }
        ["", "v1", "webhooks", id, "deliveries", delivery_id]
            if plain_id(id, 120) && plain_id(delivery_id, 120) && query.is_none() =>
        {
            Some(Target::GetWebhookDelivery {
                id: (*id).to_owned(),
                delivery_id: (*delivery_id).to_owned(),
            })
        }
        ["", "v1", "contacts"] => {
            let mut params = parse_query(query)?;
            let cursor = take_param(&mut params, "cursor").map(str::to_owned);
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let consent = match take_param(&mut params, "consent") {
                Some(raw) if matches!(raw, "unknown" | "subscribed" | "unsubscribed") => {
                    Some(raw.to_owned())
                }
                Some(_) => return None,
                None => None,
            };
            let suppressed = match take_param(&mut params, "suppressed") {
                Some(raw) => Some(parse_bool_str(raw)?),
                None => None,
            };
            let risky = match take_param(&mut params, "risky") {
                Some("true") => true,
                Some(_) => return None,
                None => false,
            };
            params
                .is_empty()
                .then_some(Target::ListContacts(ContactsQuery {
                    cursor,
                    limit,
                    consent,
                    suppressed,
                    risky,
                }))
        }
        ["", "v1", "contacts", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetContact((*id).to_owned()))
        }
        ["", "v1", "contacts", id, "consent"] if plain_id(id, 120) => {
            Some(Target::ListContactConsentEvents {
                id: (*id).to_owned(),
                query: parse_id_page(query)?,
            })
        }
        ["", "v1", "lists"] => {
            let mut params = parse_query(query)?;
            let cursor = take_param(&mut params, "cursor").map(str::to_owned);
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let counts = match take_param(&mut params, "counts") {
                Some(raw) => parse_bool_str(raw)?,
                None => true,
            };
            params
                .is_empty()
                .then_some(Target::ListContactLists(ListsQuery {
                    cursor,
                    limit,
                    counts,
                }))
        }
        ["", "v1", "lists", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetContactList((*id).to_owned()))
        }
        ["", "v1", "topics"] => {
            let mut params = parse_query(query)?;
            let cursor = take_param(&mut params, "cursor").map(str::to_owned);
            let limit = match take_param(&mut params, "limit") {
                Some(raw) => parse_limit(raw)?,
                None => 25,
            };
            let archived = match take_param(&mut params, "archived") {
                Some(raw) => parse_bool_str(raw)?,
                None => false,
            };
            if let Some(raw) = take_param(&mut params, "counts")
                && raw != "false"
            {
                return None;
            }
            params.is_empty().then_some(Target::ListTopics(TopicsQuery {
                cursor,
                limit,
                archived,
            }))
        }
        ["", "v1", "segments"] => Some(Target::ListSegments(parse_id_page(query)?)),
        ["", "v1", "segments", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetSegment((*id).to_owned()))
        }
        ["", "v1", "template-assets", id] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetTemplateAsset((*id).to_owned()))
        }
        ["", "v1", "campaigns", id, "state"] if plain_id(id, 120) && query.is_none() => {
            Some(Target::GetCampaignState((*id).to_owned()))
        }
        _ => None,
    }
}

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    target: Target,
) -> Read {
    match target {
        Target::ListEmails(query) => emails::list_emails(db, settings, key_hash, &query).await,
        Target::ListEmailEvents { id, query } => {
            emails::list_email_events(db, settings, key_hash, &id, &query).await
        }
        Target::GetAttachment(id) => emails::get_attachment(db, settings, key_hash, &id).await,
        Target::GetWorkspaceSettings => {
            domains_infra::get_workspace_settings(db, settings, key_hash).await
        }
        Target::ListAgentTokens(query) => {
            domains_infra::list_agent_tokens(db, settings, key_hash, &query).await
        }
        Target::ListApiKeyChanges { id, query } => {
            domains_infra::list_api_key_changes(db, settings, key_hash, &id, &query).await
        }
        Target::ListWebhookDeliveries { id, query } => {
            domains_infra::list_webhook_deliveries(db, settings, key_hash, &id, &query).await
        }
        Target::GetWebhookDelivery { id, delivery_id } => {
            domains_infra::get_webhook_delivery(db, settings, key_hash, &id, &delivery_id).await
        }
        Target::ListContacts(query) => {
            audience_campaigns::list_contacts(db, settings, key_hash, &query).await
        }
        Target::GetContact(id) => {
            audience_campaigns::get_contact(db, settings, key_hash, &id).await
        }
        Target::ListContactConsentEvents { id, query } => {
            audience_campaigns::list_contact_consent_events(db, settings, key_hash, &id, &query)
                .await
        }
        Target::ListContactLists(query) => {
            audience_campaigns::list_contact_lists(db, settings, key_hash, &query).await
        }
        Target::GetContactList(id) => {
            audience_campaigns::get_contact_list(db, settings, key_hash, &id).await
        }
        Target::ListTopics(query) => {
            audience_campaigns::list_topics(db, settings, key_hash, &query).await
        }
        Target::ListSegments(query) => {
            audience_campaigns::list_segments(db, settings, key_hash, &query).await
        }
        Target::GetSegment(id) => {
            audience_campaigns::get_segment(db, settings, key_hash, &id).await
        }
        Target::GetTemplateAsset(id) => {
            audience_campaigns::get_template_asset(db, settings, key_hash, &id).await
        }
        Target::GetCampaignState(id) => {
            audience_campaigns::get_campaign_state(db, settings, key_hash, &id).await
        }
    }
}

/// Runs a `read_statement!`, verifies the API key and budget charge, fails closed on sender/grant
/// mismatch, and invokes `render` once the key is accepted and charged.
pub(crate) async fn run<F>(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    statement: &Statement,
    extra: &[&(dyn ToSql + Sync)],
    render: F,
) -> Read
where
    F: FnOnce(&KeyRow, &Row) -> Result<String, Failure>,
{
    let clock_iso = clock::now_iso();
    let mut values: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(3 + extra.len());
    values.push(&settings.rate_limit);
    values.push(&key_hash);
    values.push(&clock_iso);
    values.extend_from_slice(extra);

    let started = Instant::now();
    let rows = db.query(statement, &values).await;
    let timing = started.elapsed();
    let outcome = |workspace, result| Outcome {
        workspace,
        timing,
        result,
    };
    let rows = match rows {
        Ok(rows) => rows,
        Err(failure) => return Read::Answered(outcome(None, Err(failure))),
    };
    if rows.len() > 1 {
        return Read::Answered(outcome(None, Err(Failure::internal())));
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => Read::Answered(outcome(None, Err(Failure::internal()))),
            Err(failure) => Read::Answered(outcome(None, Err(failure))),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return Read::Answered(outcome(None, Err(failure))),
    };
    let unowned = key.sender_id.is_some() || key.grant_id.is_some();
    match (unowned, key.used) {
        (true, None) => return Read::Unowned,
        (false, Some(_)) => {}
        _ => return Read::Answered(outcome(None, Err(Failure::internal()))),
    }
    let result = render(&key, row);
    Read::Answered(outcome(Some(key.workspace_id), result))
}

/// Maps SQLSTATE `57014` (`statement_timeout`) to `422 READ_TOO_LARGE` (`api/src/core/http.ts readLimit`).
pub(crate) fn with_read_limit(read: Read, seconds: u32) -> Read {
    match read {
        Read::Answered(mut outcome) => {
            if let Err(ref mut failure) = outcome.result
                && failure.database_code.as_deref() == Some("57014")
            {
                let mut mapped = Failure::known(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "READ_TOO_LARGE",
                    format!(
                        "This request is too broad to answer within {seconds} seconds. Narrow the dates or filters."
                    ),
                );
                mapped.database_code = Some("57014".to_owned());
                *failure = mapped;
            }
            Read::Answered(outcome)
        }
        Read::Unowned => Read::Unowned,
    }
}

/// `api/src/core/errors.ts notFound`.
pub(crate) fn not_found(entity: &str) -> Failure {
    Failure::new(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        format!("{entity} was not found."),
    )
}

/// `422 INVALID_CURSOR` with `field: "cursor"`.
pub(crate) fn invalid_cursor(message: &str) -> Failure {
    let mut failure = Failure::new(StatusCode::UNPROCESSABLE_ENTITY, "INVALID_CURSOR", message);
    failure.field = Some("cursor");
    failure
}

/// `api/src/core/errors.ts redactCapabilityData`.
pub(crate) fn redact_data(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact(text)),
        Value::Array(items) => Value::Array(items.iter().map(redact_data).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (key, child) in map {
                out.insert(redact(key), redact_data(child));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// `api/src/core/types.ts withoutVerdict`.
pub(crate) fn without_verdict(value: &mut Value) {
    if let Value::Object(map) = value {
        map.remove("screen");
    }
}

/// `api/src/senders/paths.ts withoutSenderId`.
pub(crate) fn without_sender_id(value: &mut Value) {
    if let Value::Object(map) = value {
        map.remove("senderId");
    }
}

/// Validates `api/src/core/types.ts EmailEventData`: an object whose known string fields, if present, are strings.
pub(crate) fn valid_event_data(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    for key in [
        "suppressionReason",
        "bounceType",
        "bounceSubType",
        "diagnosticCode",
        "delayType",
        "expirationTime",
    ] {
        if let Some(field) = map.get(key)
            && !field.is_string()
        {
            return false;
        }
    }
    true
}

/// `api/src/auth/audit.ts auditSummary`.
pub(crate) fn audit_summary(stored: Option<Value>, senders: bool) -> Value {
    let mut summary = stored.unwrap_or_else(|| Value::Object(Map::new()));
    if senders {
        return summary;
    }
    if let Value::Object(ref mut map) = summary {
        if let Some(before) = map.get_mut("before") {
            without_sender_id(before);
        }
        if let Some(after) = map.get_mut("after") {
            without_sender_id(after);
        }
    }
    summary
}

/// `api/src/audience/schemas.ts ContactRisk` + `api/src/audience/hygiene/lists.ts contactRisk`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ContactRisk {
    pub reason: &'static str,
    pub suggestion: Option<String>,
    pub allowed: bool,
}

const RISKS: [&str; 6] = [
    "invalid",
    "disposable",
    "typo_domain",
    "role",
    "dead",
    "no_mail_domain",
];

pub(crate) fn contact_risk(email: &str, risk: Option<&str>, allowed: bool) -> Option<ContactRisk> {
    let reason = risk.and_then(|value| RISKS.iter().copied().find(|known| *known == value))?;
    let suggestion = if reason == "typo_domain" && valid_address(email) {
        crate::send::hygiene::classify(email).and_then(|(_, fix)| fix)
    } else {
        None
    };
    Some(ContactRisk {
        reason,
        suggestion,
        allowed,
    })
}

/// `api/src/audience/hygiene/lists.ts validAddress`.
fn valid_address(email: &str) -> bool {
    let bytes = email.as_bytes();
    if bytes.is_empty() || bytes.len() > 254 || !bytes.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let lb = local.as_bytes();
    if lb.first() == Some(&b'.') || lb.last() == Some(&b'.') || local.contains("..") {
        return false;
    }
    if !lb
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\'' | b'+' | b'.' | b'-'))
    {
        return false;
    }
    if !lb
        .last()
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty() || l.len() > 63) {
        return false;
    }
    let (tld, init) = match labels.split_last() {
        Some(pair) => pair,
        None => return false,
    };
    let ok_label = |label: &str| {
        let b = label.as_bytes();
        b.first().is_some_and(u8::is_ascii_alphanumeric)
            && b.last().is_some_and(u8::is_ascii_alphanumeric)
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    };
    if !init.iter().all(|l| ok_label(l)) {
        return false;
    }
    let tld_lower = tld.to_ascii_lowercase();
    if tld_lower.len() >= 2 && tld_lower.bytes().all(|b| b.is_ascii_lowercase()) {
        return true;
    }
    tld_lower.strip_prefix("xn--").is_some_and(|rest| {
        let b = rest.as_bytes();
        b.len() >= 2
            && b.first().is_some_and(u8::is_ascii_alphanumeric)
            && b.last().is_some_and(u8::is_ascii_alphanumeric)
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    })
}

pub(crate) fn iso_req(pg_text: &str) -> Result<String, Failure> {
    clock::iso_from_postgres(pg_text).ok_or_else(Failure::internal)
}

pub(crate) fn iso_opt(pg_text: Option<&str>) -> Result<Option<String>, Failure> {
    pg_text.map(iso_req).transpose()
}

/// Serializes `{"data":[...],"nextCursor":...}`.
pub(crate) fn page_json<T: Serialize>(data: &[T], next_cursor: Option<&str>) -> Option<String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Page<'a, T: Serialize> {
        data: &'a [T],
        next_cursor: Option<&'a str>,
    }
    serde_json::to_string(&Page { data, next_cursor }).ok()
}

/// Mirrors `api/src/core/read-bounds.ts buildBoundedPageJson` with an optional cursor formatter.
/// Each entry in `items` is `(id, compact_json)`.
pub(crate) fn build_bounded_page_json(
    items: &[(String, String)],
    has_more_from_query: bool,
    max_bytes: usize,
    format_cursor: impl FnOnce(&str) -> Option<String>,
) -> Option<String> {
    let mut parts: Vec<&str> = Vec::with_capacity(items.len());
    let mut bytes: usize = 32; // {"data":[],"nextCursor":null}
    let mut trimmed = false;
    for (i, (_, serialized)) in items.iter().enumerate() {
        let size = serialized.len() + usize::from(i > 0);
        if i > 0 && bytes.saturating_add(size).saturating_add(64) > max_bytes {
            trimmed = true;
            break;
        }
        parts.push(serialized.as_str());
        bytes = bytes.saturating_add(size);
    }
    let has_more = has_more_from_query || trimmed;
    let next = if has_more && !parts.is_empty() {
        let last_id = &items[parts.len() - 1].0;
        Some(format_cursor(last_id)?)
    } else {
        None
    };
    let next_json = serde_json::to_string(&next).ok()?;
    let mut out = String::with_capacity(bytes + next_json.len() + 24);
    out.push_str(r#"{"data":["#);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(part);
    }
    out.push_str(r#"],"nextCursor":"#);
    out.push_str(&next_json);
    out.push('}');
    Some(out)
}

/// Prefix of `canonical({ environment: 'live', filters, resource: 'emails', workspaceId })`
/// up to (not including) the JSON-encoded `workspaceId` and closing `}`.
pub(crate) fn email_page_binding_prefix(
    campaign_id: Option<&str>,
    kind: Option<&str>,
    status: Option<&str>,
) -> String {
    let mut filters: BTreeMap<&str, &str> = BTreeMap::new();
    if let Some(v) = campaign_id {
        filters.insert("campaignId", v);
    }
    if let Some(v) = kind {
        filters.insert("kind", v);
    }
    if let Some(v) = status {
        filters.insert("status", v);
    }
    let filters_json = serde_json::to_string(&filters).unwrap_or_else(|_| "{}".to_owned());
    format!(r#"{{"environment":"live","filters":{filters_json},"resource":"emails","workspaceId":"#)
}

/// `api/src/sending/schemas.ts pageBinding(a, 'emails', filters)` (24 lowercase hex chars).
pub(crate) fn email_page_binding(prefix: &str, workspace_id: &str) -> Option<String> {
    let ws_json = serde_json::to_string(workspace_id).ok()?;
    let full = format!("{prefix}{ws_json}}}");
    auth::digest(&full).get(..24).map(str::to_owned)
}

/// `api/src/core/http.ts encodeCursor` timestamp transform.
pub(crate) fn format_cursor_timestamp(pg_text: &str) -> String {
    let mut out = pg_text.replacen(' ', "T", 1);
    let b = out.as_bytes();
    if b.len() >= 3
        && matches!(b[b.len() - 3], b'+' | b'-')
        && b[b.len() - 2].is_ascii_digit()
        && b[b.len() - 1].is_ascii_digit()
    {
        out.push_str(":00");
    }
    out
}

/// `api/src/core/http.ts encodeCursor`.
pub(crate) fn encode_bound_cursor(pg_created_at: &str, id: &str, binding: &str) -> Option<String> {
    let ts = format_cursor_timestamp(pg_created_at);
    let json = serde_json::to_string(&(&ts, id, binding)).ok()?;
    Some(base64url_encode(json.as_bytes()))
}

/// Strict canonical subset of `api/src/core/http.ts readCursor`. Returns `None` on anything odd so
/// `match_route` passes the request through to TypeScript for exact 422 formatting.
pub(crate) fn decode_bound_cursor(raw: &str) -> Option<BoundCursor> {
    if raw.is_empty() || raw.len() > 200 {
        return None;
    }
    let bytes = base64url_decode_strict(raw)?;
    let (at, id, binding): (String, String, String) = serde_json::from_slice(&bytes).ok()?;
    if id.is_empty() || id.len() > 120 || id.contains('\0') {
        return None;
    }
    if !is_valid_timestamp(&at, false) {
        return None;
    }
    Some(BoundCursor { at, id, binding })
}

/// `api/src/auth/audit.ts cursorOf`.
pub(crate) fn encode_audit_cursor(at_text: &str, uid: &str) -> String {
    base64url_encode(format!("{at_text}|{uid}").as_bytes())
}

/// Strict canonical subset of `api/src/auth/audit.ts parseCursor`.
pub(crate) fn decode_audit_cursor(raw: &str) -> Option<AuditCursor> {
    if raw.is_empty() || raw.len() > 200 {
        return None;
    }
    let bytes = base64url_decode_strict(raw)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let (at, uid) = text.split_once('|')?;
    if uid.contains('|') || !is_valid_audit_uid(uid) || !is_valid_timestamp(at, true) {
        return None;
    }
    Some(AuditCursor {
        at: at.to_owned(),
        uid: uid.to_owned(),
    })
}

fn is_valid_audit_uid(uid: &str) -> bool {
    let Some((prefix, rest)) = uid.split_once('_') else {
        return false;
    };
    (3..=4).contains(&prefix.len())
        && prefix.bytes().all(|b| b.is_ascii_lowercase())
        && plain_id(rest, 120)
}

/// Validates a timestamp with year 0001..=9999, valid calendar day, 0..=6 fractional digits, and
/// offset `Z` or `±(00..=15):(00..=59)` (plus space separator and `±HH` when `allow_pg` is true).
fn is_valid_timestamp(text: &str, allow_pg: bool) -> bool {
    let b = text.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let num = |at: usize, len: usize| -> Option<u32> {
        let slice = b.get(at..at + len)?;
        slice.iter().all(u8::is_ascii_digit).then(|| {
            slice
                .iter()
                .fold(0u32, |acc, byte| acc * 10 + u32::from(byte - b'0'))
        })
    };
    let sep_ok = b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && (b.get(10) == Some(&b'T') || (allow_pg && b.get(10) == Some(&b' ')))
        && b.get(13) == Some(&b':')
        && b.get(16) == Some(&b':');
    if !sep_ok {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        num(0, 4),
        num(5, 2),
        num(8, 2),
        num(11, 2),
        num(14, 2),
        num(17, 2),
    ) else {
        return false;
    };
    if year == 0
        || !is_valid_calendar_day(year, month, day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return false;
    }
    let mut at = 19;
    if b.get(at) == Some(&b'.') {
        let digits = b[at + 1..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if !(1..=6).contains(&digits) {
            return false;
        }
        at += 1 + digits;
    }
    match b.get(at..) {
        Some(b"Z") => true,
        Some([sign, h1, h2, b':', m1, m2])
            if matches!(sign, b'+' | b'-')
                && [h1, h2, m1, m2].iter().all(|c| c.is_ascii_digit()) =>
        {
            let oh = u32::from(h1 - b'0') * 10 + u32::from(h2 - b'0');
            let om = u32::from(m1 - b'0') * 10 + u32::from(m2 - b'0');
            oh <= 15 && om <= 59
        }
        Some([sign, h1, h2])
            if allow_pg
                && matches!(sign, b'+' | b'-')
                && h1.is_ascii_digit()
                && h2.is_ascii_digit() =>
        {
            let oh = u32::from(h1 - b'0') * 10 + u32::from(h2 - b'0');
            oh <= 15
        }
        _ => false,
    }
}

fn is_valid_calendar_day(year: u32, month: u32, day: u32) -> bool {
    if day == 0 {
        return false;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let max = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 §5 base64url encoder without padding (`Buffer.from(...).toString('base64url')`).
pub(crate) fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(B64URL[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(B64URL[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(B64URL[((triple >> 6) & 0x3f) as usize]));
        }
        if chunk.len() > 2 {
            out.push(char::from(B64URL[(triple & 0x3f) as usize]));
        }
    }
    out
}

/// Strict RFC 4648 §5 unpadded base64url decoder (rejects padding, invalid lengths, non-zero tail bits).
pub(crate) fn base64url_decode_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let val = |byte: u8| -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 2);
    for chunk in bytes.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        match chunk.len() {
            2 => {
                if (b & 0x0f) != 0 {
                    return None;
                }
                out.push(((a << 2) | (b >> 4)) as u8);
            }
            3 => {
                let c = val(chunk[2])?;
                if (c & 0x03) != 0 {
                    return None;
                }
                out.push(((a << 2) | (b >> 4)) as u8);
                out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            }
            4 => {
                let c = val(chunk[2])?;
                let d = val(chunk[3])?;
                out.push(((a << 2) | (b >> 4)) as u8);
                out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
                out.push((((c & 0x03) << 6) | d) as u8);
            }
            _ => return None,
        }
    }
    Some(out)
}

pub(crate) fn plain_id(value: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn parse_limit(value: &str) -> Option<i64> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed: i64 = value.parse().ok()?;
    (1..=100).contains(&parsed).then_some(parsed)
}

fn parse_bool_str(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn is_valid_email_status(value: &str) -> bool {
    matches!(
        value,
        "queued"
            | "attempting"
            | "accepted"
            | "sent"
            | "delivered"
            | "bounced"
            | "complained"
            | "rejected"
            | "rendering_failed"
            | "delayed"
            | "suppressed"
            | "canceled"
            | "acceptance_unknown"
            | "simulated"
            | "scheduled"
    )
}

fn parse_query(query: Option<&str>) -> Option<Vec<(&str, &str)>> {
    let Some(raw) = query else {
        return Some(Vec::new());
    };
    if raw.is_empty() {
        return None;
    }
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for part in raw.split('&') {
        let (key, value) = part.split_once('=')?;
        if !plain_id(key, 40) || !plain_id(value, 200) {
            return None;
        }
        if pairs.iter().any(|(existing, _)| *existing == key) {
            return None;
        }
        pairs.push((key, value));
    }
    Some(pairs)
}

fn take_param<'a>(params: &mut Vec<(&'a str, &'a str)>, name: &str) -> Option<&'a str> {
    let pos = params.iter().position(|(key, _)| *key == name)?;
    Some(params.swap_remove(pos).1)
}

fn parse_id_page(query: Option<&str>) -> Option<IdPageQuery> {
    let mut params = parse_query(query)?;
    let cursor = take_param(&mut params, "cursor").map(str::to_owned);
    let limit = match take_param(&mut params, "limit") {
        Some(raw) => parse_limit(raw)?,
        None => 25,
    };
    params.is_empty().then_some(IdPageQuery { cursor, limit })
}

fn parse_bound_page(query: Option<&str>, expected_binding: &str) -> Option<BoundPageQuery> {
    let mut params = parse_query(query)?;
    let limit = match take_param(&mut params, "limit") {
        Some(raw) => parse_limit(raw)?,
        None => 25,
    };
    let cursor = match take_param(&mut params, "cursor") {
        Some(raw) => {
            let parsed = decode_bound_cursor(raw)?;
            if parsed.binding != expected_binding {
                return None;
            }
            Some(parsed)
        }
        None => None,
    };
    params
        .is_empty()
        .then_some(BoundPageQuery { cursor, limit })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::key;
    use crate::respond::{AUDIENCE_READ, AUDIENCE_READ_WORKSPACE};
    use serde_json::json;

    #[test]
    fn base64url_round_trips_and_rejects_non_canonical() {
        for sample in [&b""[..], b"a", b"ab", b"abc", b"hello-world\xff\xfe"] {
            let encoded = base64url_encode(sample);
            assert!(!encoded.contains('='));
            assert_eq!(base64url_decode_strict(&encoded).as_deref(), Some(sample));
        }
        assert_eq!(base64url_decode_strict("a"), None);
        assert_eq!(base64url_decode_strict("ab=="), None);
        // "YQ" is "a" (0x61); "YR" has a stray low bit set.
        assert_eq!(base64url_decode_strict("YQ").as_deref(), Some(&b"a"[..]));
        assert_eq!(base64url_decode_strict("YR"), None);
        assert_eq!(base64url_decode_strict("ab+c"), None);
    }

    #[test]
    fn bound_and_audit_cursors_match_typescript() {
        assert_eq!(
            format_cursor_timestamp("2026-12-18 14:30:00.123456+00"),
            "2026-12-18T14:30:00.123456+00:00"
        );
        assert_eq!(
            format_cursor_timestamp("2026-12-18 14:30:00+05:30"),
            "2026-12-18T14:30:00+05:30"
        );
        let encoded = encode_bound_cursor(
            "2026-12-18 14:30:00.123456+00",
            "evt_1",
            "email-events:em_1",
        )
        .unwrap();
        let decoded = decode_bound_cursor(&encoded).unwrap();
        assert_eq!(decoded.at, "2026-12-18T14:30:00.123456+00:00");
        assert_eq!(decoded.id, "evt_1");
        assert_eq!(decoded.binding, "email-events:em_1");

        // Reject invalid calendar date and offset past ±15:59.
        let bad_date = base64url_encode(br#"["2026-02-29T00:00:00Z","evt_1","b"]"#);
        assert_eq!(decode_bound_cursor(&bad_date), None);
        let bad_off = base64url_encode(br#"["2026-03-01T00:00:00+16:00","evt_1","b"]"#);
        assert_eq!(decode_bound_cursor(&bad_off), None);
        let leap_ok = base64url_encode(br#"["2024-02-29T23:59:59.5Z","evt_1","b"]"#);
        assert!(decode_bound_cursor(&leap_ok).is_some());

        let audit = encode_audit_cursor("2026-12-18 12:00:00.5+00", "aud_42");
        assert_eq!(
            decode_audit_cursor(&audit),
            Some(AuditCursor {
                at: "2026-12-18 12:00:00.5+00".into(),
                uid: "aud_42".into(),
            })
        );
        assert_eq!(
            decode_audit_cursor(&base64url_encode(b"2026-12-18T12:00:00Z|bad")),
            None
        );
    }

    #[test]
    fn email_page_binding_sorts_keys_canonically() {
        let prefix = email_page_binding_prefix(Some("cmp_1"), Some("marketing"), Some("sent"));
        assert_eq!(
            prefix,
            r#"{"environment":"live","filters":{"campaignId":"cmp_1","kind":"marketing","status":"sent"},"resource":"emails","workspaceId":"#
        );
        let expected = auth::digest(
            r#"{"environment":"live","filters":{"campaignId":"cmp_1","kind":"marketing","status":"sent"},"resource":"emails","workspaceId":"ws_1"}"#,
        );
        assert_eq!(email_page_binding(&prefix, "ws_1").unwrap(), expected[..24]);
    }

    #[test]
    fn route_matching_accepts_canonical_and_passes_through_others() {
        assert_eq!(
            match_route(
                "/v1/emails",
                Some("limit=10&status=queued&kind=transactional")
            ),
            Some(Target::ListEmails(EmailListQuery {
                cursor: None,
                limit: 10,
                campaign_id: None,
                status: Some("queued".into()),
                kind: Some("transactional".into()),
            }))
        );
        // Unsupported/invalid params pass through.
        assert_eq!(match_route("/v1/emails", Some("region=us-east-1")), None);
        assert_eq!(match_route("/v1/emails", Some("search=hello")), None);
        assert_eq!(match_route("/v1/emails", Some("limit=0")), None);
        assert_eq!(match_route("/v1/emails", Some("limit=101")), None);
        assert_eq!(match_route("/v1/emails", Some("limit=01")), None);
        assert_eq!(match_route("/v1/emails", Some("limit=5&limit=5")), None);
        assert_eq!(match_route("/v1/emails", Some("")), None);
        assert_eq!(match_route("/v1/emails/em_1", None), None);
        assert_eq!(
            match_route("/v1/api-keys/key_1/changes", None),
            Some(Target::ListApiKeyChanges {
                id: "key_1".into(),
                query: ApiKeyChangesQuery {
                    cursor: None,
                    limit: 50,
                },
            })
        );
        assert_eq!(match_route("/v1/topics", Some("counts=true")), None);
        assert!(match_route("/v1/topics", Some("counts=false&archived=true")).is_some());
        assert_eq!(match_route("/v1/contacts", Some("search=alice")), None);
        assert_eq!(match_route("/v1/contacts", Some("listId=lst_1")), None);
        assert_eq!(match_route("/v1/contacts/con_1", Some("x=1")), None);
        assert!(match_route("/v1/contacts/con_1", None).is_some());
        assert!(match_route("/v1/campaigns/cmp_1/state", None).is_some());
        assert!(match_route("/v1/template-assets/tasset_1", None).is_some());
        assert!(match_route("/v1/attachments/att_1", None).is_some());
        assert!(match_route("/v1/settings/workspace", None).is_some());
        assert!(match_route("/v1/webhooks/wh_1/deliveries/whd_1", None).is_some());
    }

    #[test]
    fn bounded_page_json_keeps_at_least_one_and_trims() {
        let items = vec![
            ("id_1".to_owned(), r#"{"id":"id_1","v":"aaaa"}"#.to_owned()),
            ("id_2".to_owned(), r#"{"id":"id_2","v":"bbbb"}"#.to_owned()),
        ];
        // Tiny budget forces trimming after first item.
        let body =
            build_bounded_page_json(&items, false, 10, |id| Some(format!("cur:{id}"))).unwrap();
        assert_eq!(
            body,
            r#"{"data":[{"id":"id_1","v":"aaaa"}],"nextCursor":"cur:id_1"}"#
        );
        let full = build_bounded_page_json(&items, false, 10_000, |_| Some("x".into())).unwrap();
        assert_eq!(
            full,
            r#"{"data":[{"id":"id_1","v":"aaaa"},{"id":"id_2","v":"bbbb"}],"nextCursor":null}"#
        );
    }

    #[test]
    fn helpers_redact_and_strip_and_check_risk() {
        let token = format!("u_{}", "a".repeat(64));
        let mut data = redact_data(
            &json!({ token.clone(): format!("x {token}"), "screen": { "spam": 0.9 }, "senderId": "snd_1" }),
        );
        without_verdict(&mut data);
        without_sender_id(&mut data);
        assert_eq!(data, json!({ "[redacted]": "x [redacted]" }));
        assert!(valid_event_data(&data));
        assert!(!valid_event_data(&json!({ "bounceType": 123 })));

        let sum = audit_summary(
            Some(
                json!({ "before": { "senderId": "snd_1", "name": "a" }, "after": { "senderId": "snd_2" } }),
            ),
            false,
        );
        assert_eq!(sum, json!({ "before": { "name": "a" }, "after": {} }));

        let risk = contact_risk("user@gmial.com", Some("typo_domain"), false).unwrap();
        assert_eq!(risk.reason, "typo_domain");
        assert_eq!(risk.suggestion.as_deref(), Some("user@gmail.com"));
        assert!(!risk.allowed);
        assert_eq!(contact_risk("user@example.com", None, false), None);

        let scoped = key(&["send"], &["example.com"]);
        let err = auth::require_unrestricted(
            &scoped,
            "The workspace audience needs",
            &AUDIENCE_READ_WORKSPACE,
        )
        .unwrap_err();
        assert_eq!(err.code, "UNRESTRICTED_KEY_REQUIRED");
        assert_eq!(
            err.required.unwrap().header,
            r#"audience=read; scope="workspace""#
        );

        let send_only = key(&["send"], &[]);
        let err = auth::require_read(&send_only, &AUDIENCE_READ).unwrap_err();
        assert_eq!(err.code, "PERMISSION_DENIED");
        assert!(err.message.ends_with("Needs Audience & content: read."));

        let mut agent = key(&["read", "send", "manage"], &[]);
        agent.agent_setup = true;
        let err = auth::require_key_admin(&agent).unwrap_err();
        assert_eq!(err.required.unwrap().person, Some("admin"));
        assert_eq!(
            err.required.unwrap().header,
            "configuration=write; person=admin"
        );
    }

    #[test]
    fn reads_slot_eligibility_is_limited_to_granted_tables() {
        assert!(is_reads_slot_target("/v1/emails", None));
        assert!(is_reads_slot_target(
            "/v1/emails",
            Some("limit=10&status=sent")
        ));
        assert!(!is_reads_slot_target(
            "/v1/emails",
            Some("region=us-east-1")
        ));
        assert!(!is_reads_slot_target("/v1/emails", Some("limit=0")));
        for ungranted in [
            "/v1/emails/em_1/events",
            "/v1/attachments/att_1",
            "/v1/settings/workspace",
            "/v1/agent-tokens",
            "/v1/api-keys/key_1/changes",
            "/v1/webhooks/wh_1/deliveries",
            "/v1/webhooks/wh_1/deliveries/whd_1",
            "/v1/contacts",
            "/v1/contacts/con_1",
            "/v1/contacts/con_1/consent",
            "/v1/lists",
            "/v1/lists/lst_1",
            "/v1/topics",
            "/v1/segments",
            "/v1/segments/seg_1",
            "/v1/template-assets/tasset_1",
            "/v1/campaigns/cmp_1/state",
        ] {
            assert!(!is_reads_slot_target(ungranted, None), "{ungranted}");
        }
    }

    #[test]
    fn route_shapes_have_no_pipes() {
        assert_eq!(ROUTES.len(), 18);
        for route in ROUTES {
            assert!(!route.shape.contains('|'), "{}", route.operation_id);
        }
    }

    #[test]
    fn sql_macros_expand_cleanly() {
        let params: &[tokio_postgres::types::Type] =
            auth_params!(tokio_postgres::types::Type::TEXT);
        assert_eq!(params.len(), 4);
        let stmt = read_statement!(
            "test_read",
            auth_params!(),
            "SELECT 1 AS ok WHERE ",
            auth_ok!(),
            " AND ",
            mail_where!("e"),
            " AND ",
            campaign_where!("c"),
            " AND ",
            scoped_attachment!("a")
        );
        assert!(
            stmt.sql
                .contains("credential.sender_id IS NULL AND credential.grant_id IS NULL")
        );
        assert!(stmt.sql.contains("LEFT JOIN LATERAL"));
        assert!(stmt.sql.contains(") payload ON true"));
    }
}
