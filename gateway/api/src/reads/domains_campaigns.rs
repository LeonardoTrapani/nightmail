//! R4 single-round-trip read handlers for hosted domains, the workspace's setup, campaigns and one contact import.
//! - `GET /v1/domains` (`listDomains`, api/src/domains/hosted.ts domainPage)
//! - `GET /v1/domains/{id}` (`getDomain`, api/src/domains/routes.ts and hosted.ts hostedDomainSelect)
//! - `GET /v1/overview/setup` (`getOverviewSetup`, api/src/domains/overview-setup.ts)
//! - `GET /v1/campaigns` (`listCampaigns`, api/src/campaigns/routes.ts and views.ts campaignViews)
//! - `GET /v1/campaigns/{id}/stats` (`getCampaignStats`, api/src/campaigns/stats.ts campaignStats)
//! - `GET /v1/contact-imports/{id}` (`getContactImport`, api/src/audience/imports.ts)
//!
//! The three domain reads are Hosted only (`Target::supported_by`): a domain's document is derived here from its claim
//! as `derivedReadiness` derives it, with its link record (`withLinkRecords`). An API key never starts the dashboard's
//! recheck, so `getDomain` is a pure read.
//!
//! Stored JSON TypeScript answers with as it is (`identity.issue`, a host's `issue`, `setup_check.host`, each
//! `publicDns`) is read as Postgres's text of it and rewritten token by token (`js_json`), never through
//! `serde_json::Value`, whose map re-sorts keys. A stored row TypeScript's response schema would refuse is a 500 here
//! too.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::oneshot;
use tokio_postgres::Row;
use tokio_postgres::types::{Json, ToSql, Type};

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::{LinkHosts, LinkWarmup, Owned};
use crate::db::{Database, Statement, WriteTx, column};
use crate::emails::{Outcome, Read};
use crate::reads::audience_campaigns::{Object, js_json, js_number};
use crate::reads::content_analytics::StoredImport;
use crate::reads::{
    CampaignsQuery, DomainsQuery, ImportWaitError, SharedState, email_page_binding,
    encode_bound_cursor, encode_uri_component, import_stream_bytes, invalid_cursor, iso_any,
    iso_any_opt, not_found, resource_page_binding_prefix, run, with_read_limit, workspace_identity,
};
use crate::respond::{
    AUDIENCE_READ, AUDIENCE_READ_WORKSPACE, CONFIGURATION_READ, Failure, SENT_MAIL_READ,
    SENT_MAIL_READ_WORKSPACE,
};

/// A working key that reads: `actor(c)` on a GET.
macro_rules! reader_ok {
    () => {
        concat!(
            auth_ok!(),
            " AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')"
        )
    };
}

/// One domain as `RawDomain` reads it: `operation_domains d`, its claim `dc` and the claim's ready connection `pc`
/// (hosted.ts hostedDomainSelect and domainRows), its receiving hosts in core/states.ts domainHosts' order, and its
/// link host (link-domains.ts withLinkRecords) where the installation has link hosts (`$links`). `$dns_first` is
/// `dc.dns_first` for getDomain and false for the list, which does not select it. Never the connection's role or
/// external ID.
macro_rules! domain_object {
    ($dns_first:literal, $links:literal) => {
        concat!(
            "jsonb_build_object('id', d.id, 'name', d.name, 'region', d.region, 'token', dc.token::text,
      'proofLabel', dc.proof_label, 'claimScope', dc.claim_scope, 'sendingState', dc.sending_state,
      'receivingState', dc.receiving_state, 'receivingHost', dc.receiving_host,
      'provedAt', dc.receiving_proved_at::text, 'identityAt', dc.receiving_identity_at::text,
      'missedAt', dc.receiving_proof_missed_at::text, 'createdAt', dc.created_at::text,
      'everProven', dc.ever_proven, 'dnsFirst', ",
            $dns_first,
            ", 'mxHost', dc.mx_host, 'kind', pc.kind, 'legacy', pc.legacy,
      'templateVersion', pc.template_version,
      'identity', CASE WHEN jsonb_typeof(dc.identity) = 'object' THEN jsonb_build_object(
        'builtin', dc.identity->'builtin', 'ses', dc.identity->'ses', 'proven', dc.identity->'proven',
        'mx', CASE WHEN jsonb_typeof(dc.identity->'mx') = 'object' THEN jsonb_build_object(
          'expected', dc.identity->'mx'->'expected', 'state', dc.identity->'mx'->'state') END,
        'note', dc.identity->'note', 'dmarc', dc.identity->'dmarc', 'issue', (dc.identity->'issue')::text,
        'issueHost', dc.identity->'issue'->'host', 'receivingChoice', dc.identity->'receivingChoice',
        'adopted', dc.identity->'adopted', 'imported', dc.identity->'imported') END,
      'setup', CASE WHEN jsonb_typeof(dc.setup_check) = 'object' THEN jsonb_build_object(
        'records', CASE WHEN jsonb_typeof(dc.setup_check->'records') = 'array' THEN (
          SELECT coalesce(jsonb_agg(jsonb_build_object('type', r.item->'type', 'name', r.item->'name',
            'value', r.item->'value', 'publicDns', (r.item->'publicDns')::text) ORDER BY r.ord), '[]'::jsonb)
          FROM jsonb_array_elements(dc.setup_check->'records') WITH ORDINALITY r(item, ord)) END,
        'host', (dc.setup_check->'host')::text, 'noDns', dc.setup_check->'noDns') END,
      'hosts', (SELECT coalesce(jsonb_agg(jsonb_build_object('host', coalesce(m.receiving_host, m.name),
          'own', m.parent_id IS NULL, 'status', m.status, 'mxState', m.mx->'state', 'issue', m.issue::text)
          ORDER BY m.parent_id IS NOT NULL, m.created_at, m.id), '[]'::jsonb)
        FROM mailbox_domains m WHERE m.workspace_id = d.workspace_id AND m.domain_id = d.id),
      'link', CASE WHEN ",
            $links,
            "::boolean THEN (SELECT jsonb_build_object('status', lh.status, 'detail', lh.detail,
          'publicDns', lh.public_dns::text)
        FROM link_hosts lh WHERE lh.workspace_id = d.workspace_id AND lh.domain = d.name) END)"
        )
    };
}

/// hosted.ts domainRows' page, newest ID first: at most `$limit` domains the key reads (a key restricted to sender
/// domains reads those and their subdomains), after `$cursor`.
macro_rules! domains_page {
    ($limit:literal, $cursor:literal, $links:literal) => {
        concat!(
            "coalesce((SELECT jsonb_agg(x.obj ORDER BY x.id DESC) FROM (
    SELECT d.id, ",
            domain_object!("false", $links),
            " AS obj
    FROM operation_domains d
    JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id
    JOIN regional_connections pc ON pc.id = dc.connection_id AND pc.workspace_id = d.workspace_id
      AND pc.region = d.region AND pc.state = 'ready'
    WHERE ",
            reader_ok!(),
            " AND d.workspace_id = credential.workspace_id
      AND (jsonb_array_length(credential.domains) = 0 OR EXISTS (
        SELECT FROM jsonb_array_elements_text(credential.domains) p(parent)
        WHERE d.name = p.parent OR d.name LIKE '%.' || p.parent))",
            $cursor,
            "
    ORDER BY d.id DESC LIMIT ",
            $limit,
            ") x), '[]'::jsonb)"
        )
    };
}

/// $4 the limit, $5 the cursor (a domain ID), $6 whether the installation has link hosts.
const LIST_DOMAINS_PARAMS: &[Type] = auth_params!(Type::INT8, Type::TEXT, Type::BOOL);

/// listDomains: one more domain than the limit, and claims.ts domainQuota for a key on every domain (no total with
/// the workspace's own AWS account; the built-in domain is not counted).
static LIST_DOMAINS: Statement = read_statement!(
    "read_list_domains",
    LIST_DOMAINS_PARAMS,
    "SELECT ",
    domains_page!(
        "($4::bigint + 1)",
        " AND ($5::text IS NULL OR d.id < $5::text)",
        "$6"
    ),
    " AS items,
  CASE WHEN ",
    reader_ok!(),
    " AND jsonb_array_length(credential.domains) = 0 THEN (
    SELECT jsonb_build_object('used', count(*)::int, 'limit', CASE WHEN EXISTS (
        SELECT FROM provider_connections bc WHERE bc.workspace_id = credential.workspace_id AND bc.kind = 'byo')
      THEN NULL ELSE workspace_domain_limit(credential.workspace_id) END)
    FROM domain_claims q
    WHERE q.workspace_id = credential.workspace_id AND NOT coalesce(q.identity ? 'builtin', false)) END AS quota"
);

/// $4 the domain's ID, $5 whether the installation has link hosts.
const GET_DOMAIN_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::BOOL);

/// getDomain: hostedDomainSelect's row, whatever domains the key is restricted to (a domain outside them is refused
/// by name, after the read).
static GET_DOMAIN: Statement = read_statement!(
    "read_get_domain",
    GET_DOMAIN_PARAMS,
    "SELECT ",
    domain_object!("dc.dns_first", "$5"),
    " AS item
FROM operation_domains d
JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id
JOIN domain_sending_bindings b ON b.domain_id = d.id AND b.connection_id = dc.connection_id AND b.region = d.region
JOIN regional_connections pc ON pc.id = b.connection_id AND pc.workspace_id = dc.workspace_id
  AND pc.region = b.region AND pc.state = 'ready'
WHERE ",
    reader_ok!(),
    " AND d.workspace_id = credential.workspace_id AND d.id = $4::text
LIMIT 1"
);

/// $4 whether the installation has link hosts.
const GET_OVERVIEW_SETUP_PARAMS: &[Type] = auth_params!(Type::BOOL);

/// getOverviewSetup: listDomains' first ten domains and the counts of overview-setup.ts, each only where its own list
/// operation would answer the key: the domain total and webhooks on every domain, API keys for a full-access key no
/// agent setup made (core/access.ts keyAdminRefusal), the first steps for a full-access key.
static GET_OVERVIEW_SETUP: Statement = read_statement!(
    "read_get_overview_setup",
    GET_OVERVIEW_SETUP_PARAMS,
    "SELECT ",
    domains_page!("11", "", "$4"),
    " AS items,
  CASE WHEN ",
    reader_ok!(),
    " AND jsonb_array_length(credential.domains) = 0 THEN (
    SELECT jsonb_build_object('used', count(*)::int, 'limit', workspace_domain_limit(credential.workspace_id))
    FROM domain_claims q
    WHERE q.workspace_id = credential.workspace_id AND NOT coalesce(q.identity ? 'builtin', false)
    HAVING NOT EXISTS (
      SELECT FROM provider_connections bc WHERE bc.workspace_id = credential.workspace_id AND bc.kind = 'byo')) END AS quota,
  CASE WHEN ",
    reader_ok!(),
    " AND jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage'
      AND NOT credential.agent_setup THEN (
    SELECT count(*)::int FROM api_keys ak
    WHERE ak.workspace_id = credential.workspace_id AND ak.revoked_at IS NULL
      AND (ak.expires_at IS NULL OR ak.expires_at > now())) END AS api_keys,
  CASE WHEN ",
    reader_ok!(),
    " THEN EXISTS (SELECT FROM sending_emails e WHERE ",
    mail_where!("e"),
    ") END AS any_email,
  CASE WHEN ",
    reader_ok!(),
    " AND jsonb_array_length(credential.domains) = 0 THEN (
    SELECT count(*)::int FROM operation_webhooks ow WHERE ow.workspace_id = credential.workspace_id) END AS webhooks,
  CASE WHEN ",
    reader_ok!(),
    " AND jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage' THEN jsonb_build_object(
    'inbox', EXISTS (SELECT FROM mailboxes mb WHERE mb.workspace_id = credential.workspace_id AND mb.kind = 'inbox'),
    'received', EXISTS (SELECT FROM mail_messages mm WHERE mm.workspace_id = credential.workspace_id AND mm.direction = 'inbound'),
    'contacts', EXISTS (SELECT FROM audience_contacts ac WHERE ac.workspace_id = credential.workspace_id),
    'campaign', EXISTS (SELECT FROM sending_campaigns sc WHERE sc.workspace_id = credential.workspace_id),
    'campaignSent', EXISTS (SELECT FROM sending_campaigns sc WHERE sc.workspace_id = credential.workspace_id
      AND sc.state IN ('preparing','scheduled','sending','paused','done')),
    'newsletter', EXISTS (SELECT FROM audience_lists al WHERE al.workspace_id = credential.workspace_id
      AND al.newsletter_from IS NOT NULL),
    'readers', EXISTS (SELECT FROM audience_lists al
      JOIN audience_list_members lm ON lm.workspace_id = al.workspace_id AND lm.list_id = al.id
      WHERE al.workspace_id = credential.workspace_id AND al.newsletter_from IS NOT NULL),
    'issueSent', EXISTS (SELECT FROM sending_campaigns sc
      JOIN audience_lists al ON al.workspace_id = sc.workspace_id AND al.id = sc.list_id
      WHERE sc.workspace_id = credential.workspace_id AND al.newsletter_from IS NOT NULL
        AND sc.state IN ('preparing','scheduled','sending','paused','done')),
    'agent', EXISTS (SELECT FROM api_keys ak WHERE ak.workspace_id = credential.workspace_id AND ak.revoked_at IS NULL
        AND ak.agent_setup_id IS NOT NULL AND (ak.expires_at IS NULL OR ak.expires_at > now()))
      OR EXISTS (SELECT FROM workspace_members wm JOIN nightmail_resource_grants g ON g.user_id = wm.user_id
        WHERE wm.workspace_id = credential.workspace_id AND NOT g.revoked
          AND (g.workspace_id = credential.workspace_id OR EXISTS (
            SELECT FROM agent_tokens t WHERE t.workspace_id = credential.workspace_id AND t.grant_id = g.id)))) END AS progress"
);

/// What sending/schemas.ts deliveryView reads of a campaign `c`, times as Postgres writes them.
macro_rules! campaign_core {
    () => {
        "jsonb_build_object('id', c.id, 'state', c.state, 'reviewId', c.review_id, 'total', c.total,
      'prepared', c.prepared, 'expanded', c.expanded, 'canceled', c.canceled, 'error', c.error,
      'pacePerDay', c.pace_per_day, 'autoPause', c.auto_pause, 'rateShare', c.rate_share,
      'windowStartedAt', c.window_started_at::text, 'windowExpanded', c.window_expanded,
      'pausedAt', c.paused_at::text, 'pauseReason', c.pause_reason, 'waitingReason', c.waiting_reason,
      'waitingUntil', c.waiting_until::text, 'deliveredOnly', c.delivered_only, 'pacePlan', c.pace_plan,
      'windowIndex', c.window_index, 'paceFirstBatch', c.pace_first_batch,
      'paceFirstWaitMinutes', c.pace_first_wait_minutes, 'planHeld', c.plan_held, 'consent', c.consent)"
    };
}

/// Whether sending_emails' tally triggers are all on (sending/tallies.ts talliesEnabled).
macro_rules! tallies_on {
    () => {
        "(SELECT count(*) = 3 FROM pg_trigger WHERE tgrelid = 'sending_emails'::regclass
      AND tgname = ANY(ARRAY['sending_tally_insert', 'sending_tally_update', 'sending_tally_delete']::text[])
      AND tgenabled <> 'D')"
    };
}

/// The shared link domain's warm-up age in UTC days (link-domains.ts linkBudget), for the link host `$host`.
macro_rules! link_age {
    ($host:literal) => {
        concat!(
            "coalesce((now() AT TIME ZONE 'UTC')::date - (SELECT min(lf.day) FROM link_fallback_days lf WHERE lf.host = ",
            $host,
            "::text AND lf.recipients > 0), 0)"
        )
    };
}

/// One (status, simulated) group of a campaign's outcome counts, as `Group` reads it.
macro_rules! stats_group {
    () => {
        "jsonb_build_object('status', g.status, 'simulated', g.simulated, 'count', g.n, 'accepted', g.accepted,
        'delivered', g.delivered, 'bounced', g.bounced, 'complained', g.complained, 'opened', g.opened,
        'clicked', g.clicked, 'failed', g.failed, 'deliveryDelayed', g.delivery_delayed)"
    };
}

/// $4 the limit, $5 archived, $6 state, $7 newsletter, $8 and $9 the cursor's time and ID, $10 the binding's
/// canonical JSON up to the workspace ID (reads/mod.rs resource_page_binding_prefix), $11 the cursor's binding, $12
/// the shared link host while it warms up.
const LIST_CAMPAIGNS_PARAMS: &[Type] = auth_params!(
    Type::INT8,
    Type::BOOL,
    Type::TEXT,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT
);

/// listCampaigns: campaignWhere and the filters, newest first, one row past the limit, each with views.ts
/// campaignSummaryColumns' draft; then campaignViews' reads for the campaigns shown: their emails by status (from
/// the tallies, or counted while the triggers are off; none for a key restricted to sender domains), the feedback
/// lag while one is in flight, the domains they stopped sending to (50 each) and the link domain's age while one
/// waits for its allowance. A cursor bound to other filters reads nothing (the answer is INVALID_CURSOR).
static LIST_CAMPAIGNS: Statement = read_statement!(
    "read_list_campaigns",
    LIST_CAMPAIGNS_PARAMS,
    "WITH page AS MATERIALIZED (
  SELECT c.id, c.revision, c.source_template_id, c.source_template_revision, c.state, c.review_id, c.scheduled_at,
    c.archived_at, c.created_at, c.updated_at, c.total, c.prepared, c.expanded, c.canceled, c.error, c.pace_per_day,
    c.auto_pause, c.rate_share, c.window_started_at, c.window_expanded, c.paused_at, c.pause_reason,
    c.waiting_reason, c.waiting_until, c.delivered_only, c.pace_plan, c.window_index, c.pace_first_batch,
    c.pace_first_wait_minutes, c.plan_held, c.consent,
    jsonb_strip_nulls(jsonb_build_object('name', c.draft->'name', 'region', c.draft->'region',
      'from', c.draft->'from', 'fromName', c.draft->'fromName', 'subject', c.draft->'subject',
      'previewText', c.draft->'previewText', 'audience', jsonb_build_object(
        'listId', c.draft->'audience'->'listId', 'segmentId', c.draft->'audience'->'segmentId'))) AS draft_summary,
    CASE WHEN c.review_id <> '' AND c.stats->'reviewId' = to_jsonb(c.review_id) THEN c.stats END AS stored_stats,
    CASE WHEN c.stats->>'reviewId' = c.review_id THEN (c.draft->>'tracking')::boolean END AS tracking,
    row_number() OVER (ORDER BY c.created_at DESC, c.id DESC) AS rn
  FROM sending_campaigns c
  WHERE ",
    reader_ok!(),
    "
    AND ",
    campaign_where!("c"),
    "
    AND ($8::text IS NULL OR substr(encode(sha256(convert_to($10::text || to_json(credential.workspace_id)::text || '}', 'UTF8')), 'hex'), 1, 24) = $11::text)
    AND CASE WHEN $5::boolean THEN c.archived_at IS NOT NULL ELSE c.archived_at IS NULL END
    AND ($8::text IS NULL OR (c.created_at, c.id) < ($8::timestamptz, $9::text))
    AND ($6::text IS NULL OR c.state = $6::text)
    AND ($7::boolean IS NULL OR $7::boolean = EXISTS (
      SELECT 1 FROM audience_lists l
      WHERE l.workspace_id = c.workspace_id AND l.id = c.list_id AND l.newsletter_from IS NOT NULL))
  ORDER BY c.created_at DESC, c.id DESC LIMIT ($4::bigint + 1)
), shown AS MATERIALIZED (
  SELECT p.* FROM page p WHERE p.rn <= $4::bigint
)
SELECT (SELECT count(*)::int FROM page) AS candidate_count,
  coalesce((SELECT jsonb_agg(jsonb_build_object('core', ",
    campaign_core!(),
    ",
      'revision', c.revision, 'sourceTemplateId', c.source_template_id,
      'sourceTemplateRevision', c.source_template_revision, 'scheduledAt', c.scheduled_at::text,
      'archivedAt', c.archived_at::text, 'createdAt', c.created_at::text, 'updatedAt', c.updated_at::text,
      'draft', c.draft_summary, 'stats', c.stored_stats, 'tracking', c.tracking) ORDER BY c.rn)
    FROM shown c), '[]'::jsonb) AS items,
  CASE WHEN jsonb_array_length(credential.domains) <> 0 OR NOT EXISTS (SELECT 1 FROM shown s) THEN '[]'::jsonb
    WHEN ",
    tallies_on!(),
    " THEN (
      SELECT coalesce(jsonb_agg(jsonb_build_array(g.campaign_id, g.status, g.n)), '[]'::jsonb) FROM (
        SELECT t.campaign_id, t.status, sum(t.email_count)::int AS n FROM sending_campaign_tallies t
        WHERE t.workspace_id = credential.workspace_id AND t.campaign_id IN (SELECT s.id FROM shown s)
        GROUP BY t.campaign_id, t.status HAVING sum(t.email_count) > 0) g)
    ELSE (
      SELECT coalesce(jsonb_agg(jsonb_build_array(g.campaign_id, g.status, g.n)), '[]'::jsonb) FROM (
        SELECT e.campaign_id, e.status, count(*)::int AS n FROM sending_emails e
        WHERE e.workspace_id = credential.workspace_id AND e.campaign_id IN (SELECT s.id FROM shown s)
        GROUP BY e.campaign_id, e.status) g) END AS counts,
  CASE WHEN EXISTS (
      SELECT 1 FROM shown s WHERE s.review_id IS NOT NULL AND s.state IN ('preparing', 'sending', 'paused')) THEN (
    SELECT jsonb_build_object('lane', fl.lane, 'oldestMs', fl.oldest_ms) FROM operation_feedback_lag fl
    WHERE fl.updated_at > now() - make_interval(secs => 300) AND fl.oldest_ms >= 120000
    ORDER BY fl.oldest_ms DESC, (fl.lane = 'priority') DESC LIMIT 1) END AS lag,
  CASE WHEN EXISTS (SELECT 1 FROM shown s WHERE s.review_id IS NOT NULL) THEN (
    SELECT coalesce(jsonb_agg(jsonb_build_array(sd.campaign_id, sd.domain, sd.stopped) ORDER BY sd.campaign_id, sd.rn), '[]'::jsonb)
    FROM (
      SELECT d.campaign_id, d.domain,
        to_char(d.stopped_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS stopped,
        row_number() OVER (PARTITION BY d.campaign_id ORDER BY d.stopped_at, d.domain) AS rn
      FROM campaign_stopped_domains d
      WHERE d.workspace_id = credential.workspace_id
        AND d.campaign_id IN (SELECT s.id FROM shown s WHERE s.review_id IS NOT NULL)) sd
    WHERE sd.rn <= 50) ELSE '[]'::jsonb END AS stopped,
  CASE WHEN $12::text IS NOT NULL AND EXISTS (SELECT 1 FROM shown s WHERE s.waiting_reason = 'link_budget') THEN ",
    link_age!("$12"),
    " END AS link_age"
);

/// $4 the campaign's ID, $5 the shared link host while it warms up.
const GET_CAMPAIGN_STATS_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::TEXT);

/// getCampaignStats: the campaign (`stats_target`, which also starts its background count when one is due) with its
/// outcome groups: from the tallies while the triggers are on; else counted from its emails (stats.ts statsGroups),
/// unless it is counted in the background and has a stored count of this launch.
static GET_CAMPAIGN_STATS: Statement = read_statement_campaign_stats!(
    "read_get_campaign_stats",
    GET_CAMPAIGN_STATS_PARAMS,
    "SELECT jsonb_build_object('core', ",
    campaign_core!(),
    ",
    'name', c.draft->'name', 'tracking', c.draft->'tracking',
    'stats', CASE WHEN c.review_id <> '' AND c.stats->'reviewId' = to_jsonb(c.review_id) THEN c.stats END) AS item,
  tl.live AS tallies_live,
  CASE WHEN tl.live THEN (
      SELECT coalesce(jsonb_agg(",
    stats_group!(),
    "), '[]'::jsonb) FROM (
        SELECT t.status, t.simulated, sum(t.email_count)::int AS n, sum(t.accepted)::int AS accepted,
          sum(t.delivered)::int AS delivered, sum(t.bounced)::int AS bounced, sum(t.complained)::int AS complained,
          sum(t.opened)::int AS opened, sum(t.clicked)::int AS clicked, sum(t.failed)::int AS failed,
          sum(t.delivery_delayed)::int AS delivery_delayed
        FROM sending_campaign_tallies t
        WHERE t.workspace_id = c.workspace_id AND t.campaign_id = c.id
        GROUP BY t.status, t.simulated HAVING sum(t.email_count) > 0) g)
    WHEN NOT (c.total >= 20000
        AND coalesce(c.review_id <> '' AND c.stats->'reviewId' = to_jsonb(c.review_id), false)) THEN (
      SELECT coalesce(jsonb_agg(",
    stats_group!(),
    "), '[]'::jsonb) FROM (
        SELECT e.status, e.simulated, count(*)::int AS n,
          count(*) FILTER (WHERE NOT e.simulated AND e.status <> 'suppressed' AND (e.provider_id IS NOT NULL
            OR e.status IN ('accepted', 'sent', 'delivered', 'bounced', 'complained', 'delayed')
            OR (e.event_outcomes & 1) <> 0))::int AS accepted,
          count(*) FILTER (WHERE e.status = 'delivered' OR (e.event_outcomes & 2) <> 0)::int AS delivered,
          count(*) FILTER (WHERE e.status = 'bounced' OR (e.event_outcomes & 4) <> 0)::int AS bounced,
          count(*) FILTER (WHERE e.status = 'complained' OR (e.event_outcomes & 8) <> 0)::int AS complained,
          count(*) FILTER (WHERE (e.event_outcomes & 16) <> 0)::int AS opened,
          count(*) FILTER (WHERE (e.event_outcomes & 32) <> 0)::int AS clicked,
          count(*) FILTER (WHERE e.status IN ('rejected', 'rendering_failed') OR (e.event_outcomes & 64) <> 0)::int AS failed,
          count(*) FILTER (WHERE e.status = 'delayed' OR (e.event_outcomes & 128) <> 0)::int AS delivery_delayed
        FROM sending_emails e
        WHERE e.workspace_id = c.workspace_id AND e.campaign_id = c.id
        GROUP BY e.status, e.simulated) g)
    ELSE '[]'::jsonb END AS groups,
  CASE WHEN $5::text IS NOT NULL AND c.waiting_reason = 'link_budget' THEN ",
    link_age!("$5"),
    " END AS link_age
FROM stats_target c, (SELECT ",
    tallies_on!(),
    " AS live) tl"
);

/// `$1` workspace ID, `$2` import ID.
const GET_CONTACT_IMPORT_PARAMS: &[Type] = &[Type::TEXT, Type::TEXT];

/// getContactImport payload: `importMetaColumns` of one import, with its rows and errors as the text
/// Postgres writes them (answered as they are). Runs only after `workspace_identity::READ_AUTH_ONLY`
/// verifies and authorizes the key and `SharedState::acquire_import_read` grants the workspace's
/// memory lease (mirroring `api/src/audience/imports.ts` and `getEmail`'s grant read).
pub(crate) static GET_CONTACT_IMPORT: Statement = Statement::read(
    "read_get_contact_import",
    GET_CONTACT_IMPORT_PARAMS,
    "SELECT jsonb_build_object('id', i.id, 'workspaceId', i.workspace_id, 'listId', i.list_id, 'status', i.status,
    'imported', i.imported, 'createdAt', i.created_at::text, 'updatedAt', i.updated_at::text,
    'rowsRetained', i.rows_scrubbed_at IS NULL, 'errorsRetained', i.errors_scrubbed_at IS NULL,
    'riskSummary', i.risk_summary) AS meta, i.rows::text AS rows_text, i.errors::text AS errors_text
FROM audience_imports i
WHERE i.workspace_id = $1::text AND i.id = $2::text
LIMIT 1",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &LIST_DOMAINS,
        &GET_DOMAIN,
        &GET_OVERVIEW_SETUP,
        &LIST_CAMPAIGNS,
        &GET_CAMPAIGN_STATS,
        &GET_CONTACT_IMPORT,
        &READ_CAMPAIGN_DETAIL_BY_ID,
        &READ_CAMPAIGN_LIMITS_HOSTED,
        &READ_CAMPAIGN_LIMITS_SELF,
        &READ_CAMPAIGN_RAMP_HISTORY,
        &READ_CAMPAIGN_LINK_BUDGET,
        &READ_CAMPAIGN_OWN_LINK_HOSTS,
        &READ_CAMPAIGN_MAY_LINK,
        &READ_HOSTED_DOMAIN_BY_ID,
    ]
}

const READ_HOSTED_DOMAIN_BY_ID_PARAMS: &[Type] = &[Type::TEXT, Type::TEXT, Type::BOOL];

static READ_HOSTED_DOMAIN_BY_ID: Statement = Statement::read(
    "read_r6a_hosted_domain_by_id",
    READ_HOSTED_DOMAIN_BY_ID_PARAMS,
    concat!(
        "SELECT ",
        domain_object!("dc.dns_first", "$3"),
        " AS item
FROM operation_domains d
JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id
JOIN domain_sending_bindings b ON b.domain_id = d.id AND b.connection_id = dc.connection_id AND b.region = d.region
JOIN regional_connections pc ON pc.id = b.connection_id AND pc.workspace_id = dc.workspace_id
  AND pc.region = b.region AND pc.state = 'ready'
WHERE d.workspace_id = $1::text AND d.id = $2::text
LIMIT 1"
    ),
);

/// Reads and renders one hosted domain via `domain_object!` + `domain_json` inside an active
/// transaction (reused by R6a `chooseReceivingHost` and `configure/removeDomainMailFrom`).
pub(crate) async fn read_hosted_domain_json(
    tx: &mut WriteTx<'_>,
    workspace_id: &str,
    domain_id: &str,
    settings: &Owned,
) -> Result<Option<String>, Failure> {
    let links_flag = settings.link_hosts.is_some();
    let params: [&(dyn ToSql + Sync); 3] = [&workspace_id, &domain_id, &links_flag];
    let rows = tx
        .query(&READ_HOSTED_DOMAIN_BY_ID, &params)
        .await
        .map_err(|err| *err.failure)?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let Some(Json(found)) = column::<Option<Json<RawDomain>>>(row, "item")? else {
        return Ok(None);
    };
    let links = own_link_hosts(settings, workspace_id);
    domain_json(&found, settings, links, clock::unix_ms()).map(Some)
}

pub(crate) async fn list_domains(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &DomainsQuery,
) -> Read {
    let links = settings.link_hosts.is_some();
    let extra: [&(dyn ToSql + Sync); 3] = [&query.limit, &query.cursor, &links];
    run(db, settings, key_hash, &LIST_DOMAINS, &extra, |key, row| {
        auth::require_read(key, &CONFIGURATION_READ)?;
        let (data, next) = domain_page(key, row, settings, query.limit)?;
        let quota = column::<Option<Json<RawQuota>>>(row, "quota")?;
        let mut page = Object::open();
        page.raw("data", &data);
        put(&mut page, "nextCursor", &next)?;
        // No total with the workspace's own AWS account, and none for a key restricted to sender domains.
        if let Some(Json(RawQuota {
            used,
            limit: Some(limit),
        })) = quota
            && key.domains.is_empty()
        {
            page.raw("quota", &quota_json(used, Some(limit))?);
        }
        Ok(page.close())
    })
    .await
}

pub(crate) async fn get_domain(db: &Database, settings: &Owned, key_hash: &str, id: &str) -> Read {
    let links = settings.link_hosts.is_some();
    let extra: [&(dyn ToSql + Sync); 2] = [&id, &links];
    run(db, settings, key_hash, &GET_DOMAIN, &extra, |key, row| {
        auth::require_read(key, &CONFIGURATION_READ)?;
        let Some(Json(found)) = column::<Option<Json<RawDomain>>>(row, "item")? else {
            return Err(not_found("Domain"));
        };
        if !auth::sender_domain_allowed(&key.domains, &found.name) {
            return Err(auth::domain_not_allowed());
        }
        let links = own_link_hosts(settings, &key.workspace_id);
        domain_json(&found, settings, links, clock::unix_ms())
    })
    .await
}

pub(crate) async fn get_overview_setup(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    let links = settings.link_hosts.is_some();
    let extra: [&(dyn ToSql + Sync); 1] = [&links];
    let statement = &GET_OVERVIEW_SETUP;
    run(db, settings, key_hash, statement, &extra, |key, row| {
        auth::require_read(key, &SENT_MAIL_READ)?;
        let (data, next) = domain_page(key, row, settings, 10)?;
        let mut domains = Object::open();
        domains.raw("data", &data);
        put(&mut domains, "nextCursor", &next)?;
        if let Some(Json(quota)) = column::<Option<Json<RawQuota>>>(row, "quota")? {
            domains.raw("quota", &quota_json(quota.used, quota.limit)?);
        }
        let count = |name: &str, member: &str| -> Result<String, Failure> {
            Ok(match column::<Option<i32>>(row, name)? {
                Some(count) => format!("{{\"{member}\":{count}}}"),
                None => "null".to_owned(),
            })
        };
        let any_email = column::<Option<bool>>(row, "any_email")?.unwrap_or(false);
        let progress = match column::<Option<Json<RawProgress>>>(row, "progress")? {
            Some(Json(progress)) => progress.json()?,
            None => "null".to_owned(),
        };
        let mut setup = Object::open();
        setup.raw("domains", &domains.close());
        setup.raw("apiKeys", &count("api_keys", "active")?);
        setup.raw("emails", &format!("{{\"any\":{any_email}}}"));
        setup.raw("webhooks", &count("webhooks", "total")?);
        // Pending invitations are a signed-in owner's or admin's to read (dashboardSession): never an API key's.
        setup.raw("invitations", "null");
        setup.raw("progress", &progress);
        Ok(setup.close())
    })
    .await
}

pub(crate) async fn list_campaigns(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &CampaignsQuery,
) -> Read {
    let mut filters: BTreeMap<&str, &str> = BTreeMap::new();
    filters.insert("archived", if query.archived { "true" } else { "false" });
    if let Some(newsletter) = query.newsletter {
        filters.insert("newsletter", if newsletter { "true" } else { "false" });
    }
    if let Some(state) = query.state.as_deref() {
        filters.insert("state", state);
    }
    let prefix = resource_page_binding_prefix("campaigns", &filters);
    let cursor = query.cursor.as_ref();
    let cursor_at = cursor.map(|cursor| cursor.at.as_str());
    let cursor_id = cursor.map(|cursor| cursor.id.as_str());
    let cursor_binding = cursor.map(|cursor| cursor.binding.as_str());
    let link_host = shared_link_host(settings);
    let extra: [&(dyn ToSql + Sync); 9] = [
        &query.limit,
        &query.archived,
        &query.state,
        &query.newsletter,
        &cursor_at,
        &cursor_id,
        &prefix,
        &cursor_binding,
        &link_host,
    ];
    run(
        db,
        settings,
        key_hash,
        &LIST_CAMPAIGNS,
        &extra,
        |key, row| {
            auth::require_read(key, &AUDIENCE_READ)?;
            let binding =
                email_page_binding(&prefix, &key.workspace_id).ok_or_else(Failure::internal)?;
            if cursor.is_some_and(|cursor| cursor.binding != binding) {
                return Err(invalid_cursor(
                    "Use the returned cursor with the same filters.",
                ));
            }
            campaign_page(row, settings, query.limit, &binding)
        },
    )
    .await
}

pub(crate) async fn get_campaign_stats(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    let link_host = shared_link_host(settings);
    let extra: [&(dyn ToSql + Sync); 2] = [&id, &link_host];
    let statement = &GET_CAMPAIGN_STATS;
    let read = run(db, settings, key_hash, statement, &extra, |key, row| {
        auth::require_unrestricted(
            key,
            "A campaign’s audience and delivery need",
            &SENT_MAIL_READ_WORKSPACE,
        )?;
        auth::require_read(key, &SENT_MAIL_READ)?;
        let Some(Json(found)) = column::<Option<Json<RawStats>>>(row, "item")? else {
            return Err(not_found("Campaign"));
        };
        let live = column::<Option<bool>>(row, "tallies_live")?.unwrap_or(false);
        let counted = column::<Option<Json<Vec<Group>>>>(row, "groups")?
            .map_or_else(Vec::new, |Json(counted)| counted);
        let daily = link_daily(settings, column::<Option<i32>>(row, "link_age")?)?;
        stats_json(&found, live, &counted, daily)
    })
    .await;
    with_read_limit(read, CAMPAIGN_STATS_READ_SECONDS)
}

pub(crate) async fn get_contact_import(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    id: &str,
    cancelled: oneshot::Receiver<()>,
) -> Read {
    // Authenticate and authorize first (mirroring TS `actor(c)` in `api/src/audience/imports.ts`)
    // so invalid, ended, over-budget, sender-bound, grant-backed or forbidden callers never reserve
    // or queue on the import budget, and 401s still count against the auth failure lane.
    let auth = run(
        db,
        settings,
        key_hash,
        &workspace_identity::READ_AUTH_ONLY,
        &[],
        |key, _row| {
            auth::require_unrestricted(
                key,
                "The workspace audience needs",
                &AUDIENCE_READ_WORKSPACE,
            )?;
            auth::require_read(key, &AUDIENCE_READ)?;
            Ok(String::new())
        },
    )
    .await;
    let (workspace_id, auth_timing) = match auth {
        Read::Unowned => return Read::Unowned,
        Read::Answered(outcome) => match (&outcome.result, &outcome.workspace) {
            (Ok(_), Some(workspace)) => (workspace.clone(), outcome.timing),
            (Ok(_), None) => {
                return Read::Answered(Box::new(Outcome {
                    workspace: None,
                    timing: outcome.timing,
                    etag: None,
                    status: None,
                    content_type: None,
                    headers: Vec::new(),
                    lease: None,
                    result: Err(Failure::internal()),
                }));
            }
            (Err(_), _) => return Read::Answered(outcome),
        },
    };
    let answer = |result| {
        Read::Answered(Box::new(Outcome {
            workspace: Some(workspace_id.clone()),
            timing: auth_timing,
            etag: None,
            status: None,
            content_type: None,
            headers: Vec::new(),
            lease: None,
            result,
        }))
    };
    let mut lease = match shared.acquire_import_read(&workspace_id, cancelled).await {
        Ok(lease) => lease,
        Err(ImportWaitError::Busy(failure)) => return answer(Err(failure)),
        Err(ImportWaitError::Aborted) => {
            let status = StatusCode::from_u16(499).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
            return Read::Answered(Box::new(Outcome {
                workspace: Some(workspace_id),
                timing: auth_timing,
                etag: None,
                status: Some((status, Some("CLIENT_CLOSED"))),
                content_type: None,
                headers: Vec::new(),
                lease: None,
                result: Ok(String::new()),
            }));
        }
    };
    let rows = match db.query(&GET_CONTACT_IMPORT, &[&workspace_id, &id]).await {
        Ok(rows) => rows,
        Err(failure) => return answer(Err(failure)),
    };
    let row = match rows.as_slice() {
        [] => {
            return answer(Err(Failure::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                IMPORT_NOT_FOUND,
            )));
        }
        [row] => row,
        _ => return answer(Err(Failure::internal())),
    };
    let decoded = (|| -> Result<(String, usize), Failure> {
        let Some(Json(meta)) = column::<Option<Json<StoredImport>>>(row, "meta")? else {
            return Err(Failure::internal());
        };
        let rows_text =
            column::<Option<String>>(row, "rows_text")?.ok_or_else(Failure::internal)?;
        let errors_text =
            column::<Option<String>>(row, "errors_text")?.ok_or_else(Failure::internal)?;
        let payload_bytes = rows_text.len().saturating_add(errors_text.len());
        let body = meta
            .detail_json(&rows_text, &errors_text)
            .ok_or_else(Failure::internal)?;
        Ok((body, payload_bytes))
    })();
    drop(rows);
    let (body, payload_bytes) = match decoded {
        Ok(value) => value,
        Err(failure) => return answer(Err(failure)),
    };
    // audience/imports.ts streamImportResponse: shrink to the unread stream bound and hold the
    // lease until the response body finishes writing or is dropped; a refusal is plain JSON.
    lease.shrink(import_stream_bytes(payload_bytes));
    Read::Answered(Box::new(Outcome {
        workspace: Some(workspace_id),
        timing: auth_timing,
        etag: None,
        status: None,
        content_type: Some("application/json; charset=UTF-8"),
        headers: Vec::new(),
        lease: Some(lease),
        result: Ok(body),
    }))
}

/// sending/schemas.ts READ_LIMIT.campaignStats.
const CAMPAIGN_STATS_READ_SECONDS: u32 = 5;

/// audience/schemas.ts importNotFound (IMPORT_OPEN_PREVIEW_CAP is 50).
const IMPORT_NOT_FOUND: &str = "Import was not found. A preview that was never committed is removed once the workspace has 50 newer ones (or after 7 days). Preview the file again.";

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;

/// core/states.ts PROOF_LABELS: the ownership TXT record's labels, current first.
const PROOF_LABELS: [&str; 3] = ["nightmail", "bane", "opensend"];

/// domains/receiving/host.ts receivingLabels.
const RECEIVING_LABELS: [&str; 6] = ["reply", "inbound", "mail", "inbox", "incoming", "replies"];

/// domains/builtin-limits.ts BUILTIN_UNSUPPORTED.
const BUILTIN_UNSUPPORTED: [&str; 8] = [
    "from",
    "replyTo",
    "headers",
    "attachments",
    "template",
    "scheduledAt",
    "kind",
    "campaign",
];

fn put<T: Serialize + ?Sized>(object: &mut Object, name: &str, value: &T) -> Result<(), Failure> {
    object.member(name, value).ok_or_else(Failure::internal)
}

/// Stored JSON as TypeScript answers with it.
fn rewritten(text: &str) -> Result<String, Failure> {
    js_json(text).ok_or_else(Failure::internal)
}

/// A number as JSON.stringify writes it.
fn number_json(value: f64) -> Result<String, Failure> {
    if !value.is_finite() {
        return Err(Failure::internal());
    }
    rewritten(&format!("{value:e}"))
}

/// JavaScript's truthiness of a JSON value (a missing one is undefined).
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|number| number != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

/// The same of JSON text.
fn truthy_json(text: &str) -> bool {
    serde_json::from_str::<Value>(text).is_ok_and(|value| truthy(Some(&value)))
}

/// `value === text`.
fn is_text(value: Option<&Value>, text: &str) -> bool {
    value.and_then(Value::as_str) == Some(text)
}

fn state(verified: bool) -> &'static str {
    if verified { "verified" } else { "pending" }
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// `text.slice(0, units)`, never ending inside a character.
fn truncate_utf16(text: &str, units: usize) -> &str {
    let mut used = 0_usize;
    for (at, character) in text.char_indices() {
        used = used.saturating_add(character.len_utf16());
        if used > units {
            return text.get(..at).unwrap_or(text);
        }
    }
    text
}

/// link-domains.ts ownLinkHosts: the installation's link hosts, when this workspace uses them.
pub(crate) fn own_link_hosts<'a>(settings: &'a Owned, workspace_id: &str) -> Option<&'a LinkHosts> {
    settings.link_hosts.as_ref().filter(|hosts| {
        hosts
            .workspaces
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|id| id == workspace_id))
    })
}

/// The shared link host while its warm-up applies (views.ts linkBudgetLoader): both settings or nothing.
pub(crate) fn shared_link_host(settings: &Owned) -> Option<&str> {
    settings
        .link_host
        .as_deref()
        .filter(|_| settings.link_warmup.is_some())
}

/// claims.ts domainQuota's answer.
#[derive(Deserialize)]
struct RawQuota {
    used: i64,
    limit: Option<i64>,
}

fn quota_json(used: i64, limit: Option<i64>) -> Result<String, Failure> {
    let mut quota = Object::open();
    put(&mut quota, "used", &used)?;
    put(&mut quota, "limit", &limit)?;
    Ok(quota.close())
}

/// overview-setup.ts progress: each focus's first steps, and whether an agent is connected.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProgress {
    inbox: bool,
    received: bool,
    contacts: bool,
    campaign: bool,
    campaign_sent: bool,
    newsletter: bool,
    readers: bool,
    issue_sent: bool,
    agent: bool,
}

impl RawProgress {
    /// In the statement's order (TypeScript reads it as json, which keeps it).
    fn json(&self) -> Result<String, Failure> {
        let mut progress = Object::open();
        put(&mut progress, "inbox", &self.inbox)?;
        put(&mut progress, "received", &self.received)?;
        put(&mut progress, "contacts", &self.contacts)?;
        put(&mut progress, "campaign", &self.campaign)?;
        put(&mut progress, "campaignSent", &self.campaign_sent)?;
        put(&mut progress, "newsletter", &self.newsletter)?;
        put(&mut progress, "readers", &self.readers)?;
        put(&mut progress, "issueSent", &self.issue_sent)?;
        put(&mut progress, "agent", &self.agent)?;
        Ok(progress.close())
    }
}

/// A domain's row as `domain_object!` writes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDomain {
    id: String,
    name: String,
    region: String,
    token: String,
    proof_label: Option<String>,
    claim_scope: Option<String>,
    sending_state: Option<String>,
    receiving_state: Option<String>,
    receiving_host: Option<String>,
    proved_at: Option<String>,
    identity_at: Option<String>,
    missed_at: Option<String>,
    created_at: String,
    ever_proven: Option<bool>,
    dns_first: Option<bool>,
    mx_host: Option<String>,
    kind: Option<String>,
    legacy: Option<bool>,
    template_version: Option<String>,
    identity: Option<RawIdentity>,
    setup: Option<RawSetup>,
    hosts: Vec<RawHost>,
    link: Option<RawLink>,
}

/// core/states.ts IdentityFacts, as far as a read uses them. `issue` is the stored text.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIdentity {
    builtin: Option<Value>,
    ses: Option<Ses>,
    proven: Option<Value>,
    mx: Option<RawMx>,
    note: Option<Value>,
    /// domains/dmarc.ts DmarcObservation, as stored.
    dmarc: Option<Value>,
    issue: Option<String>,
    issue_host: Option<Value>,
    receiving_choice: Option<String>,
    adopted: Option<Value>,
    imported: Option<Value>,
}

/// What SES said of the identity (GetEmailIdentity), in its own names.
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Ses {
    verification_status: Option<String>,
    verified_for_sending_status: Option<bool>,
    dkim_attributes: Option<Dkim>,
    mail_from_attributes: Option<MailFrom>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Dkim {
    status: Option<String>,
    signing_enabled: Option<bool>,
    signing_hosted_zone: Option<String>,
    signing_attributes_origin: Option<String>,
    tokens: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct MailFrom {
    mail_from_domain: Option<String>,
    mail_from_domain_status: Option<String>,
}

/// db/mailbox.ts MxReport: the record the last check expected, and what it found.
#[derive(Deserialize)]
struct RawMx {
    expected: Option<RawExpected>,
    state: Option<Value>,
}

/// mailbox/dns.ts expectedMx as stored: jsonb keeps it as name, type, value, priority.
#[derive(Deserialize)]
struct RawExpected {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    value: String,
    priority: Option<Value>,
}

/// domains/domain-setup.ts SetupCheck: the last background DNS check of a pending domain. `host` and each
/// `publicDns` are the stored text.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSetup {
    records: Option<Vec<RawSeen>>,
    host: Option<String>,
    no_dns: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSeen {
    #[serde(rename = "type")]
    kind: Option<Value>,
    name: Option<Value>,
    value: Option<Value>,
    public_dns: Option<String>,
}

/// domains/receiving/host.ts ReceivingHostRow. `issue` is the stored text.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawHost {
    host: String,
    own: bool,
    status: Option<String>,
    mx_state: Option<Value>,
    issue: Option<String>,
}

impl RawHost {
    /// core/states.ts hostRoutes.
    fn routes(&self) -> bool {
        matches!(self.status.as_deref(), Some("active" | "provisioning"))
    }

    /// Another host than the domain's own row, that its owner has not removed (hostRemoved).
    fn other(&self) -> bool {
        !self.own && !matches!(self.status.as_deref(), Some("disabled" | "disabling"))
    }

    fn issue(&self) -> Option<&str> {
        self.issue.as_deref().filter(|issue| truthy_json(issue))
    }
}

/// The domain's link host (link_hosts). `public_dns` is the stored text.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLink {
    status: Option<String>,
    detail: Option<String>,
    public_dns: Option<String>,
}

/// One DNS record of a domain's document. hosted.ts builds every record as name, type, value but the receiving MX
/// that mailbox/dns.ts expectedMx generates, which starts with its type.
struct Record {
    type_first: bool,
    name: String,
    kind: String,
    value: String,
    priority: Option<Value>,
    purpose: &'static str,
    verified: bool,
    note: Option<String>,
    /// What public DNS showed for it, as JSON.
    public_dns: Option<String>,
}

impl Record {
    fn plain(
        name: String,
        kind: &str,
        value: String,
        purpose: &'static str,
        verified: bool,
    ) -> Self {
        Self {
            type_first: false,
            name,
            kind: kind.to_owned(),
            value,
            priority: None,
            purpose,
            verified,
            note: None,
            public_dns: None,
        }
    }

    fn receiving(&self) -> bool {
        self.purpose == "receiving"
    }

    fn json(&self) -> Result<String, Failure> {
        let mut record = Object::open();
        if self.type_first {
            put(&mut record, "type", &self.kind)?;
            put(&mut record, "name", &self.name)?;
        } else {
            put(&mut record, "name", &self.name)?;
            put(&mut record, "type", &self.kind)?;
        }
        put(&mut record, "value", &self.value)?;
        if let Some(priority) = &self.priority {
            put(&mut record, "priority", priority)?;
        }
        put(&mut record, "purpose", self.purpose)?;
        put(&mut record, "status", state(self.verified))?;
        if let Some(note) = &self.note {
            put(&mut record, "note", note)?;
        }
        if let Some(seen) = &self.public_dns {
            record.raw("publicDns", seen);
        }
        Ok(record.close())
    }
}

fn records_json(records: &[Record]) -> Result<String, Failure> {
    let written = records
        .iter()
        .map(Record::json)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(format!("[{}]", written.join(",")))
}

/// domains/public-dns.ts fqdn.
fn fqdn(host: &str) -> String {
    let mut name = host.to_lowercase();
    if name.ends_with('.') {
        name.pop();
    }
    name
}

/// hosted.ts readiness: `/^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}\.?$/`.
fn dkim_zone(zone: &str) -> bool {
    let zone = zone.strip_suffix('.').unwrap_or(zone);
    let mut labels: Vec<&str> = zone.split('.').collect();
    let Some(top) = labels.pop() else {
        return false;
    };
    !labels.is_empty()
        && (2..=63).contains(&top.len())
        && top.bytes().all(|byte| byte.is_ascii_alphabetic())
        && labels.iter().all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// hosted.ts readiness: the regions MAIL FROM instructions are written for.
fn commercial_region(region: &str) -> bool {
    let Some((area, number)) = region.rsplit_once('-') else {
        return false;
    };
    !number.is_empty()
        && number.bytes().all(|byte| byte.is_ascii_digit())
        && matches!(
            area,
            "us-east"
                | "us-west"
                | "af-south"
                | "ap-east"
                | "ap-south"
                | "ap-northeast"
                | "ap-southeast"
                | "ca-central"
                | "ca-west"
                | "eu-central"
                | "eu-north"
                | "eu-south"
                | "eu-west"
                | "il-central"
                | "me-south"
                | "me-central"
                | "mx-central"
                | "sa-east"
        )
}

/// domains/receiving/host.ts baneRecordUse: the record Nightmail itself publishes at `host`, if any.
fn record_use(host: &str, domain: &str, ses: Option<&Ses>) -> Option<&'static str> {
    let name = fqdn(host);
    let mail_from = ses
        .and_then(|ses| ses.mail_from_attributes.as_ref())
        .and_then(|mail_from| mail_from.mail_from_domain.as_deref());
    if mail_from.is_some_and(|mail_from| mail_from.to_lowercase() == name) {
        return Some("custom MAIL FROM subdomain");
    }
    if PROOF_LABELS
        .iter()
        .any(|label| name == format!("_{label}.{domain}"))
    {
        return Some("ownership TXT record");
    }
    if name == format!("_dmarc.{domain}") {
        return Some("DMARC record");
    }
    let tokens = ses
        .and_then(|ses| ses.dkim_attributes.as_ref())
        .and_then(|dkim| dkim.tokens.as_deref())
        .unwrap_or_default();
    let signs = name.ends_with(&format!("._domainkey.{domain}"))
        || tokens
            .iter()
            .any(|token| name == format!("{token}._domainkey.{domain}"));
    signs.then_some("DKIM CNAME")
}

/// domains/receiving/host.ts baneRecordIssue, without a suggestion.
fn record_issue(
    host: &str,
    domain: &str,
    ses: Option<&Ses>,
    region: &str,
) -> Result<Option<String>, Failure> {
    let Some(used) = record_use(host, domain, ses) else {
        return Ok(None);
    };
    let why = if used == "custom MAIL FROM subdomain" {
        format!(
            "{host} is {domain}’s custom MAIL FROM subdomain, so its MX must point to feedback-smtp.{region}.amazonses.com for bounces"
        )
    } else {
        format!("{host} holds Nightmail’s {used} for {domain}")
    };
    let mut issue = Object::open();
    put(&mut issue, "code", "bane_record")?;
    put(&mut issue, "host", host)?;
    put(&mut issue, "blocking", &true)?;
    issue.raw("suggestion", "null");
    put(
        &mut issue,
        "message",
        &format!("{why}; it can’t also receive mail."),
    )?;
    Ok(Some(issue.close()))
}

/// domains/receiving/host.ts defaultReceivingHost.
fn default_receiving_host(domain: &str, ses: Option<&Ses>) -> String {
    RECEIVING_LABELS
        .iter()
        .map(|label| format!("{label}.{domain}"))
        .find(|host| record_use(host, domain, ses).is_none())
        .unwrap_or_else(|| format!("reply.{domain}"))
}

/// hosted.ts proofTime: `new Date(at).getTime()`, zero for none.
fn proof_time(at: Option<&str>) -> Result<i64, Failure> {
    match at.filter(|at| !at.is_empty()) {
        Some(at) => clock::ms_from_iso(at).ok_or_else(Failure::internal),
        None => Ok(0),
    }
}

/// hosted.ts domainRows' page from a statement's `items`: at most `limit` documents as a JSON array, and the ID
/// to continue after when one more was read.
fn domain_page(
    key: &KeyRow,
    row: &Row,
    settings: &Owned,
    limit: i64,
) -> Result<(String, Option<String>), Failure> {
    let mut found = column::<Option<Json<Vec<RawDomain>>>>(row, "items")?
        .map_or_else(Vec::new, |Json(found)| found);
    let limit = usize::try_from(limit).unwrap_or(0);
    let next = if found.len() > limit {
        limit
            .checked_sub(1)
            .and_then(|at| found.get(at))
            .map(|last| last.id.clone())
    } else {
        None
    };
    found.truncate(limit);
    let links = own_link_hosts(settings, &key.workspace_id);
    let now = clock::unix_ms();
    let written = found
        .iter()
        .map(|domain| domain_json(domain, settings, links, now))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((format!("[{}]", written.join(",")), next))
}

/// link-domains.ts withLinkRecords: the domain's link record, after its sending records. A built-in domain has no
/// DNS of its own.
fn link_record(
    dns: &mut Vec<Record>,
    domain: &RawDomain,
    settings: &Owned,
    links: Option<&LinkHosts>,
) -> Result<(), Failure> {
    let Some(links) = links else {
        return Ok(());
    };
    let name = domain.name.as_str();
    let builtin = settings.builtin_domain.as_deref().is_some_and(|parent| {
        !parent.is_empty() && name.to_lowercase().ends_with(&format!(".{parent}"))
    });
    if builtin || dns.iter().any(|record| record.purpose == "links") {
        return Ok(());
    }
    let host = domain.link.as_ref();
    let active = host.is_some_and(|host| host.status.as_deref() == Some("active"));
    let mut record = Record::plain(
        format!("links.{name}"),
        "CNAME",
        links.target.clone(),
        "links",
        active,
    );
    if !active {
        let detail = host.and_then(|host| host.detail.as_deref());
        record.note = Some(if settings.link_host.is_some() {
            // With the link domain on too, the domain's links go there meanwhile.
            let prefix = detail
                .filter(|detail| !detail.is_empty())
                .map(|detail| format!("{detail} "))
                .unwrap_or_default();
            let note = format!(
                "{prefix}Until it is set up, links in campaign and marketing mail from {name} use Nightmail's link domain."
            );
            truncate_utf16(&note, 500).to_owned()
        } else {
            detail.map_or_else(
                || {
                    format!(
                        "Campaign and marketing mail from {name} carries its unsubscribe link on this host, and is refused until it verifies. If the domain's DNS is on Cloudflare, set the record to DNS only."
                    )
                },
                str::to_owned,
            )
        });
        record.public_dns = host
            .and_then(|host| host.public_dns.as_deref())
            .filter(|seen| truthy_json(seen))
            .map(rewritten)
            .transpose()?;
    }
    let at = dns
        .iter()
        .rposition(|record| record.purpose == "sending")
        .map_or(0, |last| last.saturating_add(1));
    dns.insert(at, record);
    Ok(())
}

/// hosted.ts derivedReadiness for the built-in domain: no DNS records of its own, and what it may send
/// (domains/builtin-limits.ts).
fn builtin_json(
    domain: &RawDomain,
    settings: &Owned,
    links: Option<&LinkHosts>,
    held: bool,
    receives: bool,
) -> Result<String, Failure> {
    let ses = domain
        .identity
        .as_ref()
        .and_then(|facts| facts.ses.as_ref())
        .ok_or_else(Failure::internal)?;
    let mail_from = ses.mail_from_attributes.as_ref();
    let status = if held { "SUCCESS" } else { "PENDING" };
    let mut dns = Vec::new();
    link_record(&mut dns, domain, settings, links)?;
    let members = settings.builtin_scope == "members";
    let (per_day, per_minute) = if members { (10, 3) } else { (100, 10) };
    let summary = if members {
        "For now, built-in domains send only to your workspace members’ own sign-in addresses, up to 10 a day (3 a minute), and only plain transactional mail: no Reply-To elsewhere, custom headers, attachments, stored templates, scheduling, marketing or campaigns. Add your own domain to email anyone and to use them."
    } else {
        "Built-in domains send plain transactional mail: no Reply-To elsewhere, custom headers, attachments, stored templates, scheduling, marketing or campaigns, up to 100 recipients a day (10 a minute). Add your own domain to use them."
    };
    let mut limits = Object::open();
    put(&mut limits, "scope", settings.builtin_scope)?;
    put(&mut limits, "perDay", &per_day)?;
    put(&mut limits, "perMinute", &per_minute)?;
    put(&mut limits, "unsupported", &BUILTIN_UNSUPPORTED)?;
    put(&mut limits, "summary", summary)?;
    let mut report = Object::open();
    put(&mut report, "id", &domain.id)?;
    put(&mut report, "name", &domain.name)?;
    put(&mut report, "region", &domain.region)?;
    put(&mut report, "verificationStatus", status)?;
    put(&mut report, "verified", &held)?;
    put(&mut report, "dkimStatus", status)?;
    report.raw("dmarc", "null");
    put(&mut report, "ready", &held)?;
    put(&mut report, "sending", state(held))?;
    put(&mut report, "receiving", state(receives))?;
    put(
        &mut report,
        "mailFromDomain",
        &mail_from.and_then(|mail_from| mail_from.mail_from_domain.as_deref()),
    )?;
    put(
        &mut report,
        "mailFromStatus",
        &mail_from.and_then(|mail_from| mail_from.mail_from_domain_status.as_deref()),
    )?;
    put(&mut report, "dnsStatus", "available")?;
    report.raw("dnsUnavailableReason", "null");
    report.raw("dns", &records_json(&dns)?);
    report.raw("releasesAt", "null");
    report.raw("receivingIssue", "null");
    put(&mut report, "builtIn", &true)?;
    report.raw("limits", &limits.close());
    Ok(report.close())
}

/// hosted.ts derivedReadiness (and readiness within it), then the domain's link record: SES and DNS facts give the
/// records, the claim's explicit states give every boolean.
#[allow(clippy::too_many_lines)]
fn domain_json(
    domain: &RawDomain,
    settings: &Owned,
    links: Option<&LinkHosts>,
    now: i64,
) -> Result<String, Failure> {
    let name = domain.name.as_str();
    let facts = domain.identity.as_ref();
    let held = matches!(domain.sending_state.as_deref(), Some("verified" | "lost"));
    let receives = matches!(domain.receiving_state.as_deref(), Some("active" | "lost"));
    if facts.is_some_and(|facts| truthy(facts.builtin.as_ref())) {
        return builtin_json(domain, settings, links, held, receives);
    }

    // readiness: the records from what SES and the last checks said.
    let pending = Ses {
        verification_status: Some("PENDING".to_owned()),
        ..Ses::default()
    };
    let stored_ses = facts.and_then(|facts| facts.ses.as_ref());
    let ses = stored_ses.unwrap_or(&pending);
    let mx = facts.and_then(|facts| facts.mx.as_ref());
    // A stored check always names the record it expected.
    let expected = match mx {
        Some(mx) => Some(mx.expected.as_ref().ok_or_else(Failure::internal)?),
        None => None,
    };
    let mx_active = mx.is_some_and(|mx| is_text(mx.state.as_ref(), "active"));
    let mx_host = domain.mx_host.as_deref().filter(|host| !host.is_empty());
    let kind = domain.kind.as_deref();
    let shared = kind == Some("shared");
    let imported =
        kind == Some("byo") && facts.is_some_and(|facts| facts.imported == Some(Value::Bool(true)));
    let send_only = kind == Some("byo") && domain.template_version.as_deref() == Some("v5");
    let proven = held || facts.is_some_and(|facts| truthy(facts.proven.as_ref()));
    let proof_name = format!(
        "_{}.{name}",
        domain.proof_label.as_deref().unwrap_or("null")
    );

    let dkim = ses.dkim_attributes.as_ref();
    let tokens: &[String] = dkim
        .and_then(|dkim| dkim.tokens.as_deref())
        .unwrap_or_default();
    let signed = dkim.is_some_and(|dkim| {
        dkim.status.as_deref() == Some("SUCCESS") && dkim.signing_enabled == Some(true)
    });
    let origin = dkim
        .and_then(|dkim| dkim.signing_attributes_origin.as_deref())
        .filter(|origin| !origin.is_empty());
    let zone = dkim
        .and_then(|dkim| dkim.signing_hosted_zone.as_deref())
        .filter(|zone| dkim_zone(zone) && !tokens.is_empty());
    let mut dns: Vec<Record> = Vec::new();
    let mut unavailable: Option<&'static str> = None;
    if origin == Some("EXTERNAL") {
        unavailable = Some("Bring-your-own DKIM records must be obtained from the identity owner.");
    } else if let Some(zone) = zone {
        for token in tokens {
            dns.push(Record::plain(
                format!("{token}._domainkey.{name}"),
                "CNAME",
                format!("{token}.{zone}"),
                "sending",
                signed,
            ));
        }
    } else {
        unavailable = Some(
            "SES did not return an authoritative DKIM signing zone and tokens; DNS records are unavailable.",
        );
    }
    let mail_from = ses.mail_from_attributes.as_ref();
    let mail_from_ok = mail_from
        .is_some_and(|mail_from| mail_from.mail_from_domain_status.as_deref() == Some("SUCCESS"));
    if let Some(bounce) = mail_from
        .and_then(|mail_from| mail_from.mail_from_domain.as_deref())
        .filter(|bounce| !bounce.is_empty())
    {
        if commercial_region(&domain.region) {
            let mut feedback = Record::plain(
                bounce.to_owned(),
                "MX",
                format!("feedback-smtp.{}.amazonses.com", domain.region),
                "mail_from",
                mail_from_ok,
            );
            feedback.priority = Some(Value::from(10));
            dns.push(feedback);
            dns.push(Record::plain(
                bounce.to_owned(),
                "TXT",
                "v=spf1 include:amazonses.com ~all".to_owned(),
                "mail_from",
                mail_from_ok,
            ));
        } else {
            unavailable =
                Some("MAIL FROM DNS instructions are supported only for commercial AWS regions.");
        }
    }
    let mut verification = ses.verification_status.as_deref().unwrap_or("NOT_STARTED");
    if shared {
        dns.push(Record::plain(
            proof_name.clone(),
            "TXT",
            domain.token.clone(),
            "sending",
            proven,
        ));
    }
    if imported {
        let mut proof = Record::plain(
            proof_name.clone(),
            "TXT",
            domain.token.clone(),
            "sending",
            domain.claim_scope.as_deref() == Some("txt"),
        );
        proof.note = Some(
            "Optional for sending. Publish this record and verify the domain to claim exclusive ownership."
                .to_owned(),
        );
        dns.push(proof);
    }
    let distinct: BTreeSet<&str> = tokens.iter().map(String::as_str).collect();
    let checked = ses.verified_for_sending_status == Some(true)
        && proven
        && signed
        && (imported || (distinct.len() == 3 && origin.is_none_or(|origin| origin == "AWS_SES")));
    if !checked && verification == "SUCCESS" {
        verification = "PENDING";
    }
    // A domain on its own MX hostname shows it even beside a check stored before it had one.
    let region = if shared && domain.legacy == Some(false) {
        "us-east-2"
    } else {
        domain.region.as_str()
    };
    if !send_only {
        let mut receiving = match (expected, mx_host) {
            (Some(expected), None) => Record {
                type_first: false,
                name: expected.name.clone(),
                kind: expected.kind.clone(),
                value: expected.value.clone(),
                priority: expected.priority.clone(),
                purpose: "receiving",
                verified: mx_active,
                note: None,
                public_dns: None,
            },
            _ => Record {
                type_first: true,
                name: expected.map_or_else(|| name.to_owned(), |expected| expected.name.clone()),
                kind: "MX".to_owned(),
                value: domain
                    .mx_host
                    .clone()
                    .unwrap_or_else(|| format!("inbound-smtp.{region}.amazonaws.com")),
                priority: Some(Value::from(10)),
                purpose: "receiving",
                verified: mx_active,
                note: None,
                public_dns: None,
            },
        };
        receiving.note = facts
            .and_then(|facts| facts.note.as_ref())
            .and_then(Value::as_str)
            .filter(|note| !note.is_empty())
            .map(str::to_owned);
        dns.push(receiving);
    }
    // dmarc.ts dmarcView: nothing of an observation older than SEND_LIMITS.dmarcMaxAgeHours (48).
    let stale_before = now.saturating_sub(48 * HOUR_MS) as f64;
    let dmarc = facts
        .and_then(|facts| facts.dmarc.as_ref())
        .filter(|&seen| truthy(Some(seen)))
        .filter(|seen| {
            let checked_at = seen.get("checkedAt").and_then(Value::as_f64);
            checked_at.is_none_or(|at| at >= stale_before)
        });
    let dmarc_json = match dmarc {
        Some(seen) => {
            let aligned = seen
                .get("alignedMailFrom")
                .and_then(Value::as_str)
                .filter(|aligned| !aligned.is_empty());
            let bounce = fqdn(
                mail_from
                    .and_then(|mail_from| mail_from.mail_from_domain.as_deref())
                    .unwrap_or(""),
            );
            let spf = mail_from_ok && aligned.is_some_and(|aligned| aligned == bounce);
            let mut alignment = Object::open();
            put(&mut alignment, "dkim", &signed)?;
            put(&mut alignment, "spf", &spf)?;
            // What the observation has of each; JSON.stringify leaves out a member it lacks.
            let mut view = Object::open();
            for member in ["status", "record", "source", "adkim", "aspf"] {
                if let Some(value) = seen.get(member) {
                    put(&mut view, member, value)?;
                }
            }
            view.raw("alignment", &alignment.close());
            view.close()
        }
        None => "null".to_owned(),
    };
    if dmarc
        .is_some_and(|seen| is_text(seen.get("status"), "missing") && truthy(seen.get("recommend")))
    {
        let mut policy = Record::plain(
            format!("_dmarc.{name}"),
            "TXT",
            "v=DMARC1; p=none".to_owned(),
            "dmarc",
            false,
        );
        policy.note = Some(
            "Recommended only if no policy exists. Nightmail does not collect aggregate reports."
                .to_owned(),
        );
        dns.push(policy);
    }
    let dns_status = if unavailable.is_some() {
        "unavailable"
    } else {
        "available"
    };

    // derivedReadiness: the claim's states over the records.
    if domain.dns_first == Some(true) && domain.ever_proven != Some(true) {
        if !dns.iter().any(|record| record.name == proof_name) {
            let proof = Record::plain(
                proof_name.clone(),
                "TXT",
                domain.token.clone(),
                "sending",
                false,
            );
            dns.insert(0, proof);
        }
        unavailable =
            Some("Publish the ownership TXT record first. DKIM records follow after DNS proof.");
    }
    if domain.sending_state.as_deref() == Some("failed") {
        verification = "FAILED";
    } else if !held && verification == "SUCCESS" {
        verification = "PENDING";
    }
    let mut receiving = receives;
    // Receiving: one MX record per host, the domain's own row first. That row's host floats with the suggestion
    // until it routes; every other host is exactly where it was added.
    let own = domain.hosts.iter().find(|host| host.own);
    let own_disabled = own.is_some_and(|own| own.status.as_deref() == Some("disabled"));
    let established: Option<&str> = match own {
        Some(own) => own.routes().then_some(own.host.as_str()),
        None => domain.receiving_host.as_deref(),
    };
    let chosen = facts
        .and_then(|facts| facts.receiving_choice.as_deref())
        .filter(|chosen| !chosen.is_empty());
    let root_active = established == Some(name)
        || chosen == Some(name)
        || (mx_active && expected.is_some_and(|expected| expected.name == name));
    let receiving_name = |shown: &str| -> String {
        if let Some(host) = established {
            return host.to_owned();
        }
        if let Some(host) = chosen.filter(|host| record_use(host, name, stored_ses).is_none()) {
            return host.to_owned();
        }
        if (shown == name && !root_active) || record_use(shown, name, stored_ses).is_some() {
            return default_receiving_host(name, stored_ses);
        }
        shown.to_owned()
    };
    let template = dns
        .iter()
        .find(|record| record.receiving())
        .map(|record| (record.value.clone(), record.priority.clone()));
    if own_disabled {
        dns.retain(|record| !record.receiving());
    } else {
        for record in dns.iter_mut().filter(|record| record.receiving()) {
            record.name = receiving_name(&record.name);
            record.verified = established.is_some();
        }
    }
    if let Some((value, priority)) = template {
        for host in domain.hosts.iter().filter(|host| host.other()) {
            dns.push(Record {
                type_first: false,
                name: host.host.clone(),
                kind: "MX".to_owned(),
                value: value.clone(),
                priority: priority.clone(),
                purpose: "receiving",
                verified: host.routes(),
                note: None,
                public_dns: None,
            });
        }
    }
    // On our own MX hostname a record is verified only once its host's last check found exactly that record, and
    // the domain reads as receiving only when all are.
    if mx_host.is_some() {
        for record in dns
            .iter_mut()
            .filter(|record| record.receiving() && record.verified)
        {
            let checked = domain
                .hosts
                .iter()
                .find(|host| host.host == record.name)
                .is_some_and(|host| is_text(host.mx_state.as_ref(), "active"));
            if !checked {
                record.verified = false;
            }
        }
        if receiving
            && dns
                .iter()
                .any(|record| record.receiving() && !record.verified)
        {
            receiving = false;
        }
    }
    let shown = if own_disabled {
        None
    } else {
        dns.iter()
            .find(|record| record.receiving())
            .map(|record| record.name.clone())
            .filter(|shown| !shown.is_empty())
    };
    let mut issue = match established {
        Some(host) => record_issue(host, name, stored_ses, &domain.region)?,
        None => None,
    };
    if issue.is_none() {
        let stored = facts
            .and_then(|facts| facts.issue.as_deref())
            .filter(|stored| truthy_json(stored));
        let named = facts
            .and_then(|facts| facts.issue_host.as_ref())
            .and_then(Value::as_str);
        let found = match (shown.as_deref(), stored) {
            (Some(shown), Some(stored)) if named == Some(shown) => Some(stored),
            _ => domain
                .hosts
                .iter()
                .filter(|host| host.other())
                .find_map(RawHost::issue),
        };
        issue = found.map(rewritten).transpose()?;
    }
    if let Some(host) = domain
        .receiving_host
        .as_deref()
        .filter(|host| !host.is_empty() && receiving)
    {
        // Only legacy receiving has an SES identity deadline.
        let identity_at = match mx_host {
            Some(_) => None,
            None => Some(proof_time(domain.identity_at.as_deref())?),
        };
        let proved_at = proof_time(domain.proved_at.as_deref())?;
        let missed_at = domain.missed_at.as_deref().filter(|at| !at.is_empty());
        let mut deadline = proved_at.saturating_add(72 * HOUR_MS);
        if let Some(missed_at) = missed_at {
            let missed_at = proof_time(Some(missed_at))?;
            deadline = deadline.min(missed_at.saturating_add(48 * HOUR_MS));
        }
        if let Some(identity_at) = identity_at {
            deadline = deadline.min(identity_at.saturating_add(96 * HOUR_MS));
        }
        let blocking = deadline <= now;
        let stale = missed_at.is_some() || proved_at < now.saturating_sub(24 * HOUR_MS);
        let identity_stale = identity_at.is_some_and(|at| at < now.saturating_sub(48 * HOUR_MS));
        if stale || identity_stale {
            let what = if stale {
                "Recheck the ownership TXT record"
            } else {
                "Recheck the SES domain identity"
            };
            let hold = if blocking {
                "New mail is held until verification succeeds.".to_owned()
            } else {
                format!(
                    "New mail will be held after {} if verification does not succeed.",
                    clock::iso(deadline).ok_or_else(Failure::internal)?
                )
            };
            let mut stale_issue = Object::open();
            put(
                &mut stale_issue,
                "code",
                if stale {
                    "proof_stale"
                } else {
                    "identity_stale"
                },
            )?;
            put(&mut stale_issue, "host", host)?;
            put(&mut stale_issue, "blocking", &blocking)?;
            put(&mut stale_issue, "message", &format!("{what}. {hold}"))?;
            issue = Some(stale_issue.close());
            if blocking {
                receiving = false;
            }
        }
    }
    // No DNS setup is authorized by a send-only operator attestation. The adopted platform domain also receives:
    // it shows only its receiving MX.
    if facts.is_some_and(|facts| truthy(facts.adopted.as_ref())) {
        if chosen.is_some() || domain.receiving_state.as_deref() != Some("off") {
            dns.retain(Record::receiving);
        } else {
            dns.clear();
        }
    }
    // The last background DNS check of a domain still pending: each pending record's state, and its DNS host.
    let mut checked_dns: Option<(Option<String>, String)> = None;
    if let Some(check) = domain.setup.as_ref().filter(|_| !held) {
        for record in dns
            .iter_mut()
            .filter(|record| !record.verified && matches!(record.purpose, "sending" | "mail_from"))
        {
            let records = check.records.as_ref().ok_or_else(Failure::internal)?;
            let seen = records.iter().find(|seen| {
                is_text(seen.kind.as_ref(), &record.kind)
                    && is_text(seen.name.as_ref(), &record.name)
                    && is_text(seen.value.as_ref(), &record.value)
            });
            if let Some(seen) = seen {
                record.public_dns = seen.public_dns.as_deref().map(rewritten).transpose()?;
            }
        }
        let host = check.host.as_deref().map(rewritten).transpose()?;
        let no_dns = if truthy(check.no_dns.as_ref()) {
            let mut no_dns = Object::open();
            put(&mut no_dns, "code", "no_dns")?;
            put(
                &mut no_dns,
                "message",
                &format!(
                    "No DNS found for {name}: check the spelling, or that the domain is registered."
                ),
            )?;
            no_dns.close()
        } else {
            "null".to_owned()
        };
        checked_dns = Some((host, no_dns));
    }
    // An unproven claim is released 72 hours after it was made.
    let releases_at = if domain.ever_proven == Some(false) && !held {
        let created_at = clock::ms_from_iso(&domain.created_at).ok_or_else(Failure::internal)?;
        Some(clock::iso(created_at.saturating_add(72 * HOUR_MS)).ok_or_else(Failure::internal)?)
    } else {
        None
    };
    link_record(&mut dns, domain, settings, links)?;

    let mut report = Object::open();
    put(&mut report, "id", &domain.id)?;
    put(&mut report, "name", name)?;
    put(&mut report, "region", &domain.region)?;
    put(&mut report, "verificationStatus", verification)?;
    put(&mut report, "verified", &held)?;
    put(
        &mut report,
        "dkimStatus",
        dkim.and_then(|dkim| dkim.status.as_deref())
            .unwrap_or("NOT_STARTED"),
    )?;
    report.raw("dmarc", &dmarc_json);
    put(&mut report, "ready", &held)?;
    put(&mut report, "sending", state(held))?;
    put(&mut report, "receiving", state(receiving))?;
    put(
        &mut report,
        "mailFromDomain",
        &mail_from.and_then(|mail_from| mail_from.mail_from_domain.as_deref()),
    )?;
    put(
        &mut report,
        "mailFromStatus",
        &mail_from.and_then(|mail_from| mail_from.mail_from_domain_status.as_deref()),
    )?;
    put(&mut report, "dnsStatus", dns_status)?;
    put(&mut report, "dnsUnavailableReason", &unavailable)?;
    report.raw("dns", &records_json(&dns)?);
    report.raw("receivingIssue", issue.as_deref().unwrap_or("null"));
    if let Some((host, no_dns)) = &checked_dns {
        if let Some(host) = host {
            report.raw("dnsHost", host);
        }
        report.raw("dnsIssue", no_dns);
    }
    put(&mut report, "releasesAt", &releases_at)?;
    Ok(report.close())
}
/// core/states.ts CAMPAIGN_STATES.
pub(crate) const CAMPAIGN_STATES: [&str; 8] = [
    "draft",
    "preparing",
    "scheduled",
    "sending",
    "paused",
    "done",
    "failed",
    "canceled",
];

/// sending/schemas.ts Status, in the order emptyCounts lists them.
pub(crate) const STATUSES: [&str; 14] = [
    "queued",
    "attempting",
    "accepted",
    "sent",
    "delivered",
    "bounced",
    "complained",
    "rejected",
    "rendering_failed",
    "delayed",
    "suppressed",
    "canceled",
    "acceptance_unknown",
    "simulated",
];

/// What sending/schemas.ts Delivery lets a campaign wait for. A wait for the link domain reads as one of these.
const WAITING_REASONS: [&str; 8] = [
    "pacing_window",
    "ses_daily_quota",
    "hosted_daily_quota",
    "list_probe",
    "balance",
    "feedback_lag",
    "ramp",
    "link_record",
];

/// Why sending/schemas.ts Delivery lets a plan be held on a batch.
const HELD_REASONS: [&str; 3] = ["bounces", "complaints", "blocklist"];

/// sending/schemas.ts deliveryView: what a held plan waits for.
const HELD_TO_GROW: &str = "It opens its next batch after a day with hard bounces at most 3% of what was accepted, complaints under 0.08% and no reply naming a blocklist: remove the addresses that bounce or complain, and fix whatever the blocklist lists.";

/// sending/schemas.ts CAMPAIGN_STATS.from: a campaign of at least this many recipients is counted in the background.
const BACKGROUND_COUNTED_FROM: i64 = 20_000;

/// campaigns/stats.ts statsView's outcomes, in its order.
const OUTCOMES: [&str; 8] = [
    "accepted",
    "delivered",
    "bounced",
    "complained",
    "opened",
    "clicked",
    "failed",
    "deliveryDelayed",
];

/// What `campaign_core!` writes of a campaign: the columns sending/schemas.ts deliveryView reads.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawCore {
    pub(crate) id: String,
    pub(crate) state: String,
    pub(crate) review_id: Option<String>,
    pub(crate) total: i64,
    pub(crate) prepared: i64,
    pub(crate) expanded: i64,
    pub(crate) canceled: i64,
    pub(crate) error: Option<Value>,
    pub(crate) pace_per_day: Option<i64>,
    pub(crate) auto_pause: bool,
    pub(crate) rate_share: Option<f64>,
    pub(crate) window_started_at: Option<String>,
    pub(crate) window_expanded: i64,
    pub(crate) paused_at: Option<String>,
    pub(crate) pause_reason: Option<Value>,
    pub(crate) waiting_reason: Option<String>,
    pub(crate) waiting_until: Option<String>,
    pub(crate) delivered_only: bool,
    pub(crate) pace_plan: Option<Vec<i64>>,
    pub(crate) window_index: i64,
    pub(crate) pace_first_batch: Option<i64>,
    pub(crate) pace_first_wait_minutes: Option<i64>,
    pub(crate) plan_held: Option<Value>,
    pub(crate) consent: Option<Value>,
}

/// sending/events.ts activeFeedbackLag.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawLag {
    pub(crate) lane: String,
    pub(crate) oldest_ms: i64,
}

/// A listed campaign: its row, views.ts campaignSummaryColumns' draft, and its stored count of this launch with the
/// draft's tracking beside it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCampaign {
    core: RawCore,
    revision: i64,
    source_template_id: Option<String>,
    source_template_revision: Option<i64>,
    scheduled_at: Option<String>,
    archived_at: Option<String>,
    created_at: String,
    updated_at: String,
    draft: RawDraft,
    stats: Option<ListedStats>,
    tracking: Option<bool>,
}

/// sending/schemas.ts CampaignDraftSummary's input: whatever the draft stores under each name.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDraft {
    name: Option<Value>,
    region: Option<Value>,
    from: Option<Value>,
    from_name: Option<Value>,
    subject: Option<Value>,
    preview_text: Option<Value>,
    audience: Option<RawAudience>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAudience {
    list_id: Option<Value>,
    segment_id: Option<Value>,
}

/// What campaigns/stats.ts listedStats reads of a stored count.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListedStats {
    computed_at: String,
    groups: Vec<ListedGroup>,
}

#[derive(Deserialize)]
struct ListedGroup {
    accepted: Option<i64>,
    delivered: Option<i64>,
    opened: Option<i64>,
    clicked: Option<i64>,
}

/// getCampaignStats' campaign: its row, its draft's name and tracking, and its stored count of this launch.
#[derive(Deserialize)]
struct RawStats {
    core: RawCore,
    name: Option<Value>,
    tracking: Option<Value>,
    stats: Option<StoredStats>,
}

/// db/sending.ts StoredCampaignStats, as far as a read uses it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredStats {
    computed_at: Option<Value>,
    emails: Option<Value>,
    frozen: Option<Value>,
    groups: Option<Vec<Group>>,
}

/// db/sending.ts CampaignStatsGroup: the outcome counts of the emails of one status, simulated or not.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    status: Option<String>,
    simulated: Option<bool>,
    count: Option<i64>,
    accepted: Option<i64>,
    delivered: Option<i64>,
    bounced: Option<i64>,
    complained: Option<i64>,
    opened: Option<i64>,
    clicked: Option<i64>,
    failed: Option<i64>,
    delivery_delayed: Option<i64>,
}

impl Group {
    /// In `OUTCOMES`' order.
    fn outcomes(&self) -> [Option<i64>; 8] {
        [
            self.accepted,
            self.delivered,
            self.bounced,
            self.complained,
            self.opened,
            self.clicked,
            self.failed,
            self.delivery_delayed,
        ]
    }
}

/// sending/schemas.ts CampaignCounts: a campaign's emails by status.
#[derive(Default)]
pub(crate) struct Tally {
    by_status: [i64; 14],
    total: i64,
}

impl Tally {
    /// A status the API does not publish is one its response schema refuses.
    pub(crate) fn record(&mut self, status: &str, count: i64) -> Result<(), Failure> {
        let slot = STATUSES
            .iter()
            .zip(self.by_status.iter_mut())
            .find_map(|(name, slot)| (*name == status).then_some(slot))
            .ok_or_else(Failure::internal)?;
        *slot = slot.saturating_add(count);
        self.total = self.total.saturating_add(count);
        Ok(())
    }

    pub(crate) fn json(&self) -> Result<String, Failure> {
        if self.total < 0 || self.by_status.iter().any(|count| *count < 0) {
            return Err(Failure::internal());
        }
        let mut by_status = Object::open();
        for (name, count) in STATUSES.iter().zip(self.by_status.iter()) {
            put(&mut by_status, name, count)?;
        }
        let mut counts = Object::open();
        put(&mut counts, "total", &self.total)?;
        counts.raw("byStatus", &by_status.close());
        Ok(counts.close())
    }
}

/// A member Zod reads as an optional string: nothing where the draft has none.
fn text(value: Option<&Value>) -> Result<Option<&str>, Failure> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(Failure::internal()),
    }
}

/// A whole number as `z.number().int()` accepts one.
fn whole(value: Option<&Value>) -> Option<i64> {
    let number = value?.as_f64()?;
    (number.fract() == 0.0 && number.abs() <= 9_007_199_254_740_991.0).then_some(number as i64)
}

/// What `String.prototype.trim` removes.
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

/// sending/outbound-content.ts mailAddress: the pattern (case-insensitive), at most 254 characters of printable ASCII,
/// a local part of at most 64 and domain labels of at most 63.
fn mail_address(address: &str) -> bool {
    let word = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-');
    let label = |label: &str| {
        let bytes = label.as_bytes();
        bytes.len() <= 63
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    };
    if address.len() > 254 || address.contains("..") {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(top) = labels.pop() else {
        return false;
    };
    let punycode = top
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
        && top
            .get(4..)
            .is_some_and(|rest| rest.len() >= 2 && label(rest));
    let top_level = top.len() <= 63
        && (punycode || (top.len() >= 2 && top.bytes().all(|byte| byte.is_ascii_alphabetic())));
    local.len() <= 64
        && !local.starts_with('.')
        && local
            .bytes()
            .all(|byte| word(byte) || matches!(byte, b'\'' | b'.'))
        && local.as_bytes().last().is_some_and(|byte| word(*byte))
        && !labels.is_empty()
        && labels.iter().all(|part| label(part))
        && top_level
}

/// sending/outbound-content.ts displayNameAllowed, as far as it is certain without Unicode's tables: no control
/// character (CONTROL) and no @, < or >. A name that only folds to one of those after normalization or RFC 2047
/// decoding passes here; every stored name passed the full check when it was saved.
fn sender_name_allowed(name: &str) -> bool {
    !name.chars().any(|character| {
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
                | '@'
                | '<'
                | '>'
        )
    })
}

/// `CampaignDraftSummary.parse` of the listed draft: a draft its schema refuses is a 500, as it is in TypeScript.
fn draft_json(draft: &RawDraft) -> Result<String, Failure> {
    let within = |text: &str, least: usize, most: usize| (least..=most).contains(&utf16_len(text));
    let refuse = |allowed: bool| {
        if allowed {
            Ok(())
        } else {
            Err(Failure::internal())
        }
    };
    let name = text(draft.name.as_ref())?
        .ok_or_else(Failure::internal)?
        .trim_matches(js_space);
    refuse(within(name, 1, 200))?;
    let region = text(draft.region.as_ref())?.ok_or_else(Failure::internal)?;
    refuse(within(region, 1, 40))?;
    let from = text(draft.from.as_ref())?.unwrap_or("");
    refuse(from.is_empty() || mail_address(from))?;
    let from_name = text(draft.from_name.as_ref())?;
    refuse(from_name.is_none_or(|name| within(name, 0, 200) && sender_name_allowed(name)))?;
    let subject = text(draft.subject.as_ref())?.unwrap_or("");
    refuse(within(subject, 0, 998) && !subject.contains(['\r', '\n']))?;
    let preview_text = text(draft.preview_text.as_ref())?;
    refuse(preview_text.is_none_or(|preview| within(preview, 0, 200)))?;
    let stored = draft.audience.as_ref();
    let list_id = text(stored.and_then(|audience| audience.list_id.as_ref()))?;
    let segment_id = text(stored.and_then(|audience| audience.segment_id.as_ref()))?;
    refuse(list_id.is_none_or(|id| within(id, 1, 120)))?;
    refuse(segment_id.is_none_or(|id| within(id, 1, 120)))?;

    let mut audience = Object::open();
    if let Some(id) = list_id {
        put(&mut audience, "listId", id)?;
    }
    if let Some(id) = segment_id {
        put(&mut audience, "segmentId", id)?;
    }
    let mut summary = Object::open();
    put(&mut summary, "name", name)?;
    put(&mut summary, "region", region)?;
    put(&mut summary, "from", from)?;
    if let Some(from_name) = from_name {
        put(&mut summary, "fromName", from_name)?;
    }
    put(&mut summary, "subject", subject)?;
    if let Some(preview_text) = preview_text {
        put(&mut summary, "previewText", preview_text)?;
    }
    summary.raw("audience", &audience.close());
    Ok(summary.close())
}

/// link-domains.ts linkDayAllowance's share: what one workspace may release to the shared link domain on the `day`th
/// day of its warm-up.
pub(crate) fn link_share(policy: LinkWarmup, day: i64) -> Result<i64, Failure> {
    let (initial, full) = (f64::from(policy.initial), f64::from(policy.full));
    let last = i64::from(policy.days).saturating_sub(1);
    let limit = if day >= last {
        full
    } else {
        (initial * (full / initial).powf(day as f64 / last as f64)).floor()
    };
    let share = (limit * f64::from(policy.workspace_percent) / 100.0).floor();
    if !share.is_finite() {
        return Err(Failure::internal());
    }
    Ok(share.max(1.0) as i64)
}

/// link-domains.ts linkBudget's share today and tomorrow, from the link domain's age in days. Nothing unless the
/// statement read the age: only for a campaign that waits for its allowance, with the warm-up on.
pub(crate) fn link_daily(
    settings: &Owned,
    age: Option<i32>,
) -> Result<Option<(i64, i64)>, Failure> {
    let (Some(policy), Some(age)) = (settings.link_warmup, age) else {
        return Ok(None);
    };
    let age = i64::from(age).max(0);
    Ok(Some((
        link_share(policy, age)?,
        link_share(policy, age.saturating_add(1))?,
    )))
}

/// sending/schemas.ts Failure of a stored error or pause reason, null for none.
fn failure_json(stored: Option<&Value>) -> Result<String, Failure> {
    let Some(stored) = stored.filter(|stored| !stored.is_null()) else {
        return Ok("null".to_owned());
    };
    let member = |name: &str| {
        stored
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(Failure::internal)
    };
    let mut failure = Object::open();
    put(&mut failure, "code", member("code")?)?;
    put(&mut failure, "message", member("message")?)?;
    Ok(failure.close())
}

/// sending/schemas.ts deliveryView, then `Delivery.parse`: null before a launch. `lag` is the feedback lag to show
/// while the campaign is in flight, `stopped` the recipient domains it stopped sending to (domain, when), and
/// `link_daily` the link domain's allowance today and tomorrow.
pub(crate) fn delivery_json(
    core: &RawCore,
    lag: Option<&RawLag>,
    stopped: &[(&str, &str)],
    link_daily: Option<(i64, i64)>,
) -> Result<String, Failure> {
    if core.review_id.as_deref().is_none_or(str::is_empty) {
        return Ok("null".to_owned());
    }
    let state = core.state.as_str();
    let plan = core.pace_plan.as_deref();
    // dailyCap: the plan's batch, else the daily cap.
    let capped = plan.is_some_and(|plan| !plan.is_empty()) || core.pace_per_day.is_some();
    let window_started = core
        .window_started_at
        .as_deref()
        .filter(|at| capped && !at.is_empty());
    let next_window = match window_started {
        Some(at) => {
            let started = clock::ms_from_iso(at).ok_or_else(Failure::internal)?;
            Some(clock::iso(started.saturating_add(DAY_MS)).ok_or_else(Failure::internal)?)
        }
        None => None,
    };
    let batch = plan.map(|plan| {
        let last = i64::try_from(plan.len())
            .unwrap_or(i64::MAX)
            .saturating_sub(1);
        core.window_index.min(last).saturating_add(1)
    });
    // Only while it still sends: a finished or canceled campaign isn't repeating a batch.
    let held = match core.plan_held.as_ref().filter(|&held| {
        plan.is_some() && matches!(state, "sending" | "paused") && truthy(Some(held))
    }) {
        Some(stored) => {
            let since = stored
                .get("since")
                .and_then(Value::as_str)
                .ok_or_else(Failure::internal)?;
            let batch = whole(stored.get("batch")).ok_or_else(Failure::internal)?;
            let why = stored
                .get("why")
                .and_then(Value::as_array)
                .ok_or_else(Failure::internal)?
                .iter()
                .map(|reason| {
                    reason
                        .as_str()
                        .filter(|reason| HELD_REASONS.contains(reason))
                        .ok_or_else(Failure::internal)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut held = Object::open();
            put(&mut held, "since", since)?;
            put(&mut held, "batch", &batch)?;
            put(&mut held, "why", &why)?;
            put(&mut held, "toGrow", HELD_TO_GROW)?;
            held.close()
        }
        None => "null".to_owned(),
    };
    let first_batch = match (plan, core.pace_first_batch, core.pace_first_wait_minutes) {
        (Some(_), Some(size), Some(wait)) if size != 0 && wait != 0 => {
            let mut first = Object::open();
            put(&mut first, "size", &size)?;
            put(&mut first, "waitMinutes", &wait)?;
            first.close()
        }
        _ => "null".to_owned(),
    };
    let mut pacing = Object::open();
    put(&mut pacing, "perDay", &core.pace_per_day)?;
    put(&mut pacing, "autoPause", &core.auto_pause)?;
    pacing.raw("rateShare", &number_json(core.rate_share.unwrap_or(1.0))?);
    put(&mut pacing, "windowStartedAt", &core.window_started_at)?;
    put(&mut pacing, "windowExpanded", &core.window_expanded)?;
    put(&mut pacing, "nextWindowAt", &next_window)?;
    put(&mut pacing, "plan", &core.pace_plan)?;
    put(&mut pacing, "batch", &batch)?;
    pacing.raw("held", &held);
    pacing.raw("firstBatch", &first_batch);

    let consent = match core
        .consent
        .as_ref()
        .filter(|&consent| truthy(Some(consent)))
    {
        Some(stored) => {
            let member = |name: &str| {
                stored
                    .get(name)
                    .and_then(Value::as_str)
                    .ok_or_else(Failure::internal)
            };
            let mut consent = Object::open();
            put(&mut consent, "source", member("source")?)?;
            put(&mut consent, "confirmedAt", member("confirmedAt")?)?;
            consent.close()
        }
        None => "null".to_owned(),
    };
    let waits = (
        core.waiting_reason
            .as_deref()
            .filter(|reason| !reason.is_empty()),
        core.waiting_until
            .as_deref()
            .filter(|until| !until.is_empty()),
    );
    let waiting = match waits {
        (Some(reason), Some(until)) => {
            let mut waiting = Object::open();
            match reason {
                // The link domain's daily allowance reads as a pacing window, with the allowance beside it.
                "link_budget" => {
                    put(&mut waiting, "reason", "pacing_window")?;
                    put(&mut waiting, "linkHold", "daily_budget")?;
                    if let Some((today, next)) = link_daily {
                        let mut daily = Object::open();
                        put(&mut daily, "today", &today)?;
                        put(&mut daily, "next", &next)?;
                        waiting.raw("linkDaily", &daily.close());
                    }
                }
                "link_listing" => {
                    put(&mut waiting, "reason", "link_record")?;
                    put(&mut waiting, "linkHold", "blocklist")?;
                }
                reason if WAITING_REASONS.contains(&reason) => {
                    put(&mut waiting, "reason", reason)?;
                }
                _ => return Err(Failure::internal()),
            }
            put(&mut waiting, "until", until)?;
            waiting.close()
        }
        _ => "null".to_owned(),
    };
    let stopped_domains = stopped
        .iter()
        .map(|(domain, stopped_at)| {
            let mut stopped = Object::open();
            put(&mut stopped, "domain", domain)?;
            put(&mut stopped, "stoppedAt", stopped_at)?;
            Ok(stopped.close())
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    let feedback_lag = match lag.filter(|_| matches!(state, "preparing" | "sending" | "paused")) {
        Some(lag) => {
            if !matches!(lag.lane.as_str(), "routine" | "priority") {
                return Err(Failure::internal());
            }
            let mut feedback = Object::open();
            put(&mut feedback, "oldestMs", &lag.oldest_ms)?;
            put(&mut feedback, "lane", &lag.lane)?;
            feedback.close()
        }
        None => "null".to_owned(),
    };

    let mut delivery = Object::open();
    put(&mut delivery, "total", &core.total)?;
    put(&mut delivery, "prepared", &core.prepared)?;
    put(&mut delivery, "expanded", &core.expanded)?;
    put(&mut delivery, "canceled", &core.canceled)?;
    delivery.raw("error", &failure_json(core.error.as_ref())?);
    delivery.raw("pacing", &pacing.close());
    delivery.raw("consent", &consent);
    put(&mut delivery, "pausedAt", &core.paused_at)?;
    delivery.raw("pauseReason", &failure_json(core.pause_reason.as_ref())?);
    put(&mut delivery, "deliveredOnly", &core.delivered_only)?;
    delivery.raw("waiting", &waiting);
    delivery.raw(
        "stoppedDomains",
        &format!("[{}]", stopped_domains.join(",")),
    );
    delivery.raw("feedbackLag", &feedback_lag);
    Ok(delivery.close())
}

/// views.ts campaignUrl: the dashboard's page of the campaign, its editor while it can still be edited
/// (core/states.ts campaignEditable). The URL parser resolves an ID that is one or two dots as a path segment.
pub(crate) fn campaign_url(settings: &Owned, core: &RawCore) -> Result<String, Failure> {
    let origin = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let editable = core.state == "draft" || (core.state == "failed" && core.expanded == 0);
    let page = if editable { "edit" } else { "review" };
    Ok(match core.id.as_str() {
        "." => format!("{origin}/campaigns/{page}"),
        ".." => format!("{origin}/{page}"),
        id => format!("{origin}/campaigns/{}/{page}", encode_uri_component(id)),
    })
}

/// campaigns/stats.ts listedStats: the stored count's totals, without counting anything.
fn listed_stats_json(stored: &ListedStats, tracking: Option<bool>) -> Result<String, Failure> {
    let total = |pick: fn(&ListedGroup) -> Option<i64>| {
        stored.groups.iter().try_fold(0_i64, |sum, group| {
            pick(group)
                .map(|count| sum.saturating_add(count))
                .ok_or_else(Failure::internal)
        })
    };
    let mut stats = Object::open();
    put(&mut stats, "tracking", &tracking.unwrap_or(true))?;
    put(&mut stats, "accepted", &total(|group| group.accepted)?)?;
    put(&mut stats, "delivered", &total(|group| group.delivered)?)?;
    put(&mut stats, "opened", &total(|group| group.opened)?)?;
    put(&mut stats, "clicked", &total(|group| group.clicked)?)?;
    put(&mut stats, "computedAt", &stored.computed_at)?;
    Ok(stats.close())
}

/// `CampaignSummary.parse` of views.ts campaignViews' row with its stored count.
fn campaign_json(
    campaign: &RawCampaign,
    settings: &Owned,
    counts: &Tally,
    delivery: &str,
) -> Result<String, Failure> {
    let core = &campaign.core;
    if !CAMPAIGN_STATES.contains(&core.state.as_str()) {
        return Err(Failure::internal());
    }
    let stats = match &campaign.stats {
        Some(stored) => listed_stats_json(stored, campaign.tracking)?,
        None => "null".to_owned(),
    };
    let mut summary = Object::open();
    put(&mut summary, "id", &core.id)?;
    put(&mut summary, "url", &campaign_url(settings, core)?)?;
    put(&mut summary, "revision", &campaign.revision)?;
    put(
        &mut summary,
        "sourceTemplateId",
        &campaign.source_template_id,
    )?;
    put(
        &mut summary,
        "sourceTemplateRevision",
        &campaign.source_template_revision,
    )?;
    put(&mut summary, "state", &core.state)?;
    put(
        &mut summary,
        "scheduledAt",
        &iso_any_opt(campaign.scheduled_at.as_deref())?,
    )?;
    put(
        &mut summary,
        "archivedAt",
        &iso_any_opt(campaign.archived_at.as_deref())?,
    )?;
    put(&mut summary, "createdAt", &iso_any(&campaign.created_at)?)?;
    put(&mut summary, "updatedAt", &iso_any(&campaign.updated_at)?)?;
    summary.raw("counts", &counts.json()?);
    summary.raw("delivery", delivery);
    summary.raw("draft", &draft_json(&campaign.draft)?);
    summary.raw("stats", &stats);
    Ok(summary.close())
}

/// listCampaigns' answer from the statement's row: the campaigns shown, each with its counts and delivery
/// (views.ts campaignViews), and the cursor after the last when one more was read.
fn campaign_page(
    row: &Row,
    settings: &Owned,
    limit: i64,
    binding: &str,
) -> Result<String, Failure> {
    let candidates = column::<Option<i32>>(row, "candidate_count")?.unwrap_or(0);
    let shown = column::<Option<Json<Vec<RawCampaign>>>>(row, "items")?
        .map_or_else(Vec::new, |Json(shown)| shown);
    let counted = column::<Option<Json<Vec<(String, String, i64)>>>>(row, "counts")?
        .map_or_else(Vec::new, |Json(counted)| counted);
    let lag = column::<Option<Json<RawLag>>>(row, "lag")?.map(|Json(lag)| lag);
    let stopped = column::<Option<Json<Vec<(String, String, String)>>>>(row, "stopped")?
        .map_or_else(Vec::new, |Json(stopped)| stopped);
    let daily = link_daily(settings, column::<Option<i32>>(row, "link_age")?)?;

    let mut tallies: BTreeMap<&str, Tally> = BTreeMap::new();
    for (campaign, status, count) in &counted {
        tallies
            .entry(campaign.as_str())
            .or_default()
            .record(status, *count)?;
    }
    let mut stops: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for (campaign, domain, stopped_at) in &stopped {
        stops
            .entry(campaign.as_str())
            .or_default()
            .push((domain.as_str(), stopped_at.as_str()));
    }
    let none = Tally::default();
    let written = shown
        .iter()
        .map(|campaign| {
            let id = campaign.core.id.as_str();
            let stopped = stops.get(id).map_or(&[][..], Vec::as_slice);
            let delivery = delivery_json(&campaign.core, lag.as_ref(), stopped, daily)?;
            let counts = tallies.get(id).unwrap_or(&none);
            campaign_json(campaign, settings, counts, &delivery)
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    let next = match shown.last() {
        Some(last) if i64::from(candidates) > limit => Some(
            encode_bound_cursor(&last.created_at, &last.core.id, binding)
                .ok_or_else(Failure::internal)?,
        ),
        _ => None,
    };
    let mut page = Object::open();
    page.raw("data", &format!("[{}]", written.join(",")));
    put(&mut page, "nextCursor", &next)?;
    Ok(page.close())
}

/// campaigns/stats.ts statsView's rate: a fraction, null for a zero denominator or (opens and clicks) with tracking
/// off.
fn rate_json(numerator: i64, denominator: i64, enabled: bool) -> Result<String, Failure> {
    if numerator < 0 || denominator < 0 {
        return Err(Failure::internal());
    }
    let mut rate = Object::open();
    if denominator != 0 && enabled {
        rate.raw(
            "value",
            &number_json(numerator as f64 / denominator as f64)?,
        );
    } else {
        rate.raw("value", "null");
    }
    put(&mut rate, "numerator", &numerator)?;
    put(&mut rate, "denominator", &denominator)?;
    Ok(rate.close())
}

/// campaigns/stats.ts campaignStats for one campaign, then `CampaignStats.parse`: the stored count of this launch
/// where it stays in force (frozen, or of more emails than are left; with the tally triggers off, also whenever the
/// campaign is counted in the background), else `counted`, as of now. `live` is whether the triggers are on.
fn stats_json(
    found: &RawStats,
    live: bool,
    counted: &[Group],
    link_daily: Option<(i64, i64)>,
) -> Result<String, Failure> {
    let core = &found.core;
    if !CAMPAIGN_STATES.contains(&core.state.as_str()) {
        return Err(Failure::internal());
    }
    let Some(Value::String(name)) = &found.name else {
        return Err(Failure::internal());
    };
    let Some(Value::Bool(tracking)) = &found.tracking else {
        return Err(Failure::internal());
    };
    let left = counted.iter().try_fold(0_i64, |sum, group| {
        group
            .count
            .map(|count| sum.saturating_add(count))
            .ok_or_else(Failure::internal)
    })?;
    let kept = found.stats.as_ref().filter(|stored| {
        let more = stored
            .emails
            .as_ref()
            .and_then(Value::as_f64)
            .is_some_and(|emails| emails > left as f64);
        if live {
            truthy(stored.frozen.as_ref()) || more
        } else {
            core.total >= BACKGROUND_COUNTED_FROM || more
        }
    });
    let (groups, computed_at) = match kept {
        Some(stored) => {
            let groups = stored.groups.as_deref().ok_or_else(Failure::internal)?;
            let Some(Value::String(computed_at)) = &stored.computed_at else {
                return Err(Failure::internal());
            };
            (groups, computed_at.clone())
        }
        None => (counted, clock::now_iso()),
    };

    // statsView: every email by status, each outcome over all emails, and over the real ones for the rates.
    let mut counts = Tally::default();
    let (mut totals, mut real, mut simulated) = ([0_i64; 8], [0_i64; 8], 0_i64);
    for group in groups {
        let count = group.count.ok_or_else(Failure::internal)?;
        counts.record(group.status.as_deref().unwrap_or(""), count)?;
        let pretend = group.simulated == Some(true);
        if pretend {
            simulated = simulated.saturating_add(count);
        }
        for ((total, real), outcome) in totals.iter_mut().zip(real.iter_mut()).zip(group.outcomes())
        {
            let outcome = outcome.ok_or_else(Failure::internal)?;
            *total = total.saturating_add(outcome);
            if !pretend {
                *real = real.saturating_add(outcome);
            }
        }
    }
    let mut total_json = Object::open();
    for (name, total) in OUTCOMES.iter().zip(totals.iter()) {
        put(&mut total_json, name, total)?;
    }
    put(&mut total_json, "simulated", &simulated)?;
    let [
        accepted,
        delivered,
        bounced,
        complained,
        opened,
        clicked,
        ..,
    ] = real;
    let mut rates = Object::open();
    rates.raw("delivery", &rate_json(delivered, accepted, true)?);
    rates.raw("bounce", &rate_json(bounced, accepted, true)?);
    rates.raw("complaint", &rate_json(complained, accepted, true)?);
    rates.raw("open", &rate_json(opened, delivered, *tracking)?);
    rates.raw("click", &rate_json(clicked, delivered, *tracking)?);

    let mut stats = Object::open();
    put(&mut stats, "id", &core.id)?;
    put(&mut stats, "name", name)?;
    put(&mut stats, "state", &core.state)?;
    put(&mut stats, "tracking", tracking)?;
    stats.raw("counts", &counts.json()?);
    stats.raw("delivery", &delivery_json(core, None, &[], link_daily)?);
    stats.raw("totals", &total_json.close());
    stats.raw("rates", &rates.close());
    put(&mut stats, "computedAt", &computed_at)?;
    Ok(stats.close())
}

// ---------------------------------------------------------------------------
// R5c shared full Campaign detail & sendEstimate helpers (w1 getCampaign + w3 campaigns_lifecycle)
// ---------------------------------------------------------------------------

/// Reads one campaign's full row, status counts, active feedback lag, stopped domains (up to 50)
/// and optional shared link-domain warm-up age for `api/src/campaigns/views.ts campaignViews`.
/// Params: `$1` workspace_id, `$2` campaign_id, `$3` domains jsonb, `$4` shared link host (nullable).
static READ_CAMPAIGN_DETAIL_BY_ID: Statement = Statement::read(
    "read_campaign_detail_by_id",
    &[Type::TEXT, Type::TEXT, Type::JSONB, Type::TEXT],
    concat!(
        "WITH c AS MATERIALIZED (
  SELECT c.id, c.revision, c.source_template_id, c.source_template_revision, c.state, c.review_id,
    c.scheduled_at, c.archived_at, c.created_at, c.updated_at, c.simulated, c.audience_estimate,
    c.ramp_step, c.ramp_window_started_at, c.ramp_from, c.total, c.prepared, c.expanded, c.canceled,
    c.error, c.pace_per_day, c.auto_pause, c.rate_share, c.window_started_at, c.window_expanded,
    c.paused_at, c.pause_reason, c.waiting_reason, c.waiting_until, c.delivered_only, c.pace_plan,
    c.window_index, c.pace_first_batch, c.pace_first_wait_minutes, c.plan_held, c.consent,
    c.draft::text AS draft_text, coalesce((c.draft->'defaults')::text, '{}') AS defaults_text
  FROM sending_campaigns c
  WHERE c.workspace_id = $1::text AND c.id = $2::text
    AND (jsonb_array_length($3::jsonb) = 0 OR (
      ",
        sender_domain_where!("c.draft->>'from'", "$3::jsonb"),
        " AND c.state = 'draft' AND c.review_id IS NULL AND c.draft->'audience' = '{}'::jsonb))
  LIMIT 1
)
SELECT jsonb_build_object(
  'core', ",
        campaign_core!(),
        ",
  'revision', c.revision,
  'sourceTemplateId', c.source_template_id,
  'sourceTemplateRevision', c.source_template_revision,
  'scheduledAt', c.scheduled_at::text,
  'archivedAt', c.archived_at::text,
  'createdAt', c.created_at::text,
  'updatedAt', c.updated_at::text,
  'simulated', c.simulated,
  'audienceEstimate', c.audience_estimate,
  'rampStep', c.ramp_step,
  'rampWindowStartedAt', c.ramp_window_started_at::text,
  'rampFrom', c.ramp_from,
  'draftText', c.draft_text,
  'defaultsText', c.defaults_text
) AS item,
CASE WHEN jsonb_array_length($3::jsonb) <> 0 THEN '[]'::jsonb
  WHEN ",
        tallies_on!(),
        " THEN (
    SELECT coalesce(jsonb_agg(jsonb_build_array(g.status, g.n)), '[]'::jsonb) FROM (
      SELECT t.status, sum(t.email_count)::int AS n FROM sending_campaign_tallies t
      WHERE t.workspace_id = $1::text AND t.campaign_id = c.id GROUP BY t.status HAVING sum(t.email_count) > 0) g)
  ELSE (
    SELECT coalesce(jsonb_agg(jsonb_build_array(g.status, g.n)), '[]'::jsonb) FROM (
      SELECT e.status, count(*)::int AS n FROM sending_emails e
      WHERE e.workspace_id = $1::text AND e.campaign_id = c.id GROUP BY e.status) g) END AS counts,
CASE WHEN c.review_id IS NOT NULL AND c.state IN ('preparing', 'sending', 'paused') THEN (
  SELECT jsonb_build_object('lane', fl.lane, 'oldestMs', fl.oldest_ms) FROM operation_feedback_lag fl
  WHERE fl.updated_at > now() - make_interval(secs => 300) AND fl.oldest_ms >= 120000
  ORDER BY fl.oldest_ms DESC, (fl.lane = 'priority') DESC LIMIT 1) END AS lag,
CASE WHEN c.review_id IS NOT NULL THEN (
  SELECT coalesce(jsonb_agg(jsonb_build_array(sd.domain, sd.stopped) ORDER BY sd.rn), '[]'::jsonb) FROM (
    SELECT d.domain, to_char(d.stopped_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS stopped,
      row_number() OVER (ORDER BY d.stopped_at, d.domain) AS rn
    FROM campaign_stopped_domains d WHERE d.workspace_id = $1::text AND d.campaign_id = c.id) sd
  WHERE sd.rn <= 50) ELSE '[]'::jsonb END AS stopped,
CASE WHEN $4::text IS NOT NULL AND c.waiting_reason = 'link_budget' THEN ",
        link_age!("$4"),
        " END AS link_age
FROM c"
    ),
);

static READ_CAMPAIGN_LIMITS_HOSTED: Statement = Statement::read(
    "read_campaign_limits_hosted",
    &[Type::TEXT, Type::TEXT],
    "SELECT coalesce((SELECT max_send_rate FROM regional_workspace_limits WHERE workspace_id = $1 AND region = $2 LIMIT 1), 0)::float8 AS rate,      EXISTS (SELECT 1 FROM provider_connections WHERE workspace_id = $1 AND kind = 'shared') AS hosted",
);

static READ_CAMPAIGN_LIMITS_SELF: Statement = Statement::read(
    "read_campaign_limits_self",
    &[Type::TEXT, Type::TEXT],
    "SELECT coalesce((SELECT max_send_rate FROM sending_region_limits WHERE workspace_id = $1 AND region = $2), 0)::float8 AS rate,      false AS hosted",
);

static READ_CAMPAIGN_RAMP_HISTORY: Statement = Statement::read(
    "read_campaign_ramp_history",
    &[Type::TEXT, Type::JSONB],
    "SELECT coalesce(ramp_clean_hour($1, $2::jsonb), 0)::float8 AS best",
);

static READ_CAMPAIGN_LINK_BUDGET: Statement = Statement::read(
    "read_campaign_link_budget",
    &[Type::TEXT, Type::TEXT],
    "WITH siblings AS MATERIALIZED (       SELECT $1::text AS id        UNION ALL        SELECT o.id FROM workspaces me        JOIN workspaces o ON o.quota_sponsor = me.quota_sponsor AND o.id <> me.id AND NOT o.exempt_hosted_quotas        WHERE me.id = $1::text AND me.quota_sponsor IS NOT NULL AND NOT me.exempt_hosted_quotas     )      SELECT coalesce((now() AT TIME ZONE 'UTC')::date - (SELECT min(day) FROM link_fallback_days WHERE host = $2::text AND recipients > 0), 0)::int AS age,        coalesce(sum(f.recipients) FILTER (WHERE s.id IS NOT NULL), 0)::float8 AS mine,        (((now() AT TIME ZONE 'UTC')::date + 1)::timestamp AT TIME ZONE 'UTC')::text AS until      FROM link_fallback_days f LEFT JOIN siblings s ON s.id = f.workspace_id      WHERE f.host = $2::text AND f.day = (now() AT TIME ZONE 'UTC')::date AND f.recipients > 0",
);

static READ_CAMPAIGN_OWN_LINK_HOSTS: Statement = Statement::read(
    "read_campaign_own_link_hosts",
    &[Type::TEXT, Type::TEXT],
    "SELECT h.hostname IS NOT NULL AS active      FROM (SELECT domain AS name FROM link_hosts WHERE workspace_id = $1 AND status <> 'retired'            UNION SELECT name FROM operation_domains WHERE workspace_id = $1) d      LEFT JOIN link_hosts h ON h.workspace_id = $1 AND h.domain = d.name AND h.status = 'active'      WHERE d.name = $2 OR right($2, length(d.name) + 1) = '.' || d.name      ORDER BY length(d.name) DESC",
);

static READ_CAMPAIGN_MAY_LINK: Statement = Statement::read(
    "read_campaign_may_link",
    &[Type::TEXT],
    "SELECT NOT (EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = $1 AND pc.paused_at IS NOT NULL)      OR EXISTS (SELECT 1 FROM sender_standing s WHERE s.workspace_id = $1 AND s.step = 'pause')) AS ok",
);

const RAMP_CEILINGS: [i64; 9] = [
    1_000, 2_500, 5_000, 10_000, 20_000, 40_000, 75_000, 150_000, 300_000,
];
const RAMP_ADVANCE: f64 = 0.5;
const RAMP_HOUR_MS: f64 = 3_600_000.0;
const ESTIMATE_DAY_MS: f64 = 86_400_000.0;

#[derive(Clone, Copy)]
struct RampAt {
    step: usize,
    started_at: Option<f64>,
    released: i64,
}

#[derive(Clone, Copy)]
struct LinkEst {
    today: i64,
    left: i64,
    next: i64,
    days: i64,
    policy: LinkWarmup,
    start_age: i64,
}

/// Full campaign row payload read by `READ_CAMPAIGN_DETAIL_BY_ID`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawCampaignDetail {
    pub(crate) core: RawCore,
    pub(crate) revision: i64,
    pub(crate) source_template_id: Option<String>,
    pub(crate) source_template_revision: Option<i64>,
    pub(crate) scheduled_at: Option<String>,
    pub(crate) archived_at: Option<String>,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
    pub(crate) simulated: bool,
    pub(crate) audience_estimate: Option<i64>,
    pub(crate) ramp_step: Option<i64>,
    pub(crate) ramp_window_started_at: Option<String>,
    pub(crate) ramp_from: i64,
    pub(crate) draft_text: String,
    pub(crate) defaults_text: String,
}

/// Inputs to `api/src/standing-model.ts estimateFinish`.
pub(crate) struct EstimateInput<'a> {
    pub(crate) recipients: i64,
    pub(crate) start: f64,
    pub(crate) rate_per_second: f64,
    pub(crate) rate_share: Option<f64>,
    pub(crate) per_day: Option<i64>,
    pub(crate) plan: Option<&'a [i64]>,
    pub(crate) day_started: Option<f64>,
    pub(crate) day_released: i64,
    pub(crate) day_index: usize,
    pub(crate) ramp: Option<(usize, Option<f64>, i64)>,
    pub(crate) link_reset_at: Option<f64>,
    pub(crate) link_est: Option<(LinkWarmup, i64, i64)>,
}

/// `api/src/standing-model.ts estimateFinish`.
pub(crate) fn estimate_finish(input: &EstimateInput<'_>) -> Option<f64> {
    let per_ms = input.rate_per_second * input.rate_share.unwrap_or(1.0) / 1000.0;
    let rec = input.recipients as f64;
    if per_ms.is_nan() || per_ms <= 0.0 || !rec.is_finite() {
        return None;
    }
    let link_cap = |index: i64| -> f64 {
        let Some((policy, start_age, start_left)) = input.link_est else {
            return f64::INFINITY;
        };
        if index == 0 {
            start_left as f64
        } else {
            link_share(policy, start_age.saturating_add(index)).unwrap_or(1) as f64
        }
    };
    if input.link_est.is_some() && !(link_cap(0) > 0.0 || link_cap(1) > 0.0) {
        return None;
    }
    let has_per_day = input.plan.is_some_and(|p| !p.is_empty()) || input.per_day.is_some();
    let day_cap = |idx: usize| -> f64 {
        if let Some(p) = input.plan
            && !p.is_empty()
        {
            p[idx.min(p.len() - 1)] as f64
        } else if let Some(d) = input.per_day {
            d as f64
        } else {
            f64::INFINITY
        }
    };
    let mut left = rec.max(0.0);
    let mut t = input.start;
    let (mut step, mut hour_start, mut hour_used) = match input.ramp {
        Some((s, hs, hr)) => (s, hs, hr as f64),
        None => (RAMP_CEILINGS.len(), None, 0.0),
    };
    let mut day_start = input.day_started;
    let mut day_used = input.day_released as f64;
    let mut day_index = input.day_index;
    let mut link_end = if input.link_est.is_some() {
        input.link_reset_at.unwrap_or(f64::INFINITY)
    } else {
        f64::INFINITY
    };
    let mut link_used = 0.0_f64;
    let mut link_index = 0_i64;
    for _ in 0..100_000 {
        if left <= 1e-6 {
            break;
        }
        let ramping = step < RAMP_CEILINGS.len();
        if ramping
            && let Some(hs) = hour_start
            && t >= hs + RAMP_HOUR_MS
        {
            if hour_used >= RAMP_CEILINGS[step] as f64 * RAMP_ADVANCE {
                step += 1;
            }
            hour_start = None;
            hour_used = 0.0;
            continue;
        }
        if ramping && hour_start.is_none() {
            hour_start = Some(t);
        }
        if has_per_day && day_start.is_none_or(|ds| t >= ds + ESTIMATE_DAY_MS) {
            if day_start.is_some() {
                day_index += 1;
            }
            day_start = Some(t);
            day_used = 0.0;
        }
        if input.link_est.is_some() && t >= link_end {
            let skipped = ((t - link_end) / ESTIMATE_DAY_MS).floor() as i64 + 1;
            link_index += skipped;
            link_end += skipped as f64 * ESTIMATE_DAY_MS;
            link_used = 0.0;
        }
        let hour_left = if ramping {
            RAMP_CEILINGS[step] as f64 - hour_used
        } else {
            f64::INFINITY
        };
        let day_left = day_cap(day_index) - day_used;
        let link_left = link_cap(link_index) - link_used;
        if hour_left <= 0.0 || day_left <= 0.0 || link_left <= 1e-6 {
            let next_h = if hour_left <= 0.0 {
                hour_start.map_or(t, |hs| hs + RAMP_HOUR_MS)
            } else {
                t
            };
            let next_d = if day_left <= 0.0 {
                day_start.map_or(t, |ds| ds + ESTIMATE_DAY_MS)
            } else {
                t
            };
            let next_l = if link_left <= 1e-6 { link_end } else { t };
            t = next_h.max(next_d).max(next_l);
            continue;
        }
        let n = left.min(hour_left).min(day_left).min(link_left);
        let end = (t + n / per_ms)
            .min(if ramping {
                hour_start.map_or(f64::INFINITY, |hs| hs + RAMP_HOUR_MS)
            } else {
                f64::INFINITY
            })
            .min(if has_per_day {
                day_start.map_or(f64::INFINITY, |ds| ds + ESTIMATE_DAY_MS)
            } else {
                f64::INFINITY
            })
            .min(if input.link_est.is_some() {
                link_end
            } else {
                f64::INFINITY
            });
        let sent = n.min((end - t) * per_ms);
        left -= sent;
        hour_used += sent;
        day_used += sent;
        link_used += sent;
        t = end;
    }
    (left <= 1e-6).then(|| (t + 0.5).floor())
}

fn format_campaign_draft_view(draft_val: &Value, defaults_text: &str) -> Result<String, Failure> {
    let map = draft_val.as_object().ok_or_else(Failure::internal)?;
    let mut out = Object::open();
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(Failure::internal)?;
    put(&mut out, "name", name)?;
    put(
        &mut out,
        "from",
        map.get("from").and_then(Value::as_str).unwrap_or(""),
    )?;
    if let Some(v) = map.get("fromName").filter(|v| !v.is_null()) {
        put(&mut out, "fromName", v)?;
    }
    if let Some(v) = map.get("previewText").filter(|v| !v.is_null()) {
        put(&mut out, "previewText", v)?;
    }
    match map.get("replyTo") {
        Some(v) => put(&mut out, "replyTo", v)?,
        None => out.raw("replyTo", "[]"),
    }
    let region = map
        .get("region")
        .and_then(Value::as_str)
        .ok_or_else(Failure::internal)?;
    put(&mut out, "region", region)?;
    if let Some(v) = map.get("regionPinned").filter(|v| !v.is_null()) {
        put(&mut out, "regionPinned", v)?;
    }
    put(
        &mut out,
        "subject",
        map.get("subject").and_then(Value::as_str).unwrap_or(""),
    )?;
    match map.get("attachments") {
        Some(v) => put(&mut out, "attachments", v)?,
        None => out.raw("attachments", "[]"),
    }
    put(
        &mut out,
        "tracking",
        &map.get("tracking").and_then(Value::as_bool).unwrap_or(true),
    )?;
    if let Some(aud) = map.get("audience").and_then(Value::as_object) {
        let mut a = Object::open();
        for key in [
            "listId",
            "segmentId",
            "excludeListIds",
            "excludeSegmentIds",
            "priority",
        ] {
            if let Some(v) = aud.get(key) {
                put(&mut a, key, v)?;
            }
        }
        out.raw("audience", &a.close());
    } else {
        out.raw("audience", "{}");
    }
    let defaults_json = js_json(defaults_text).ok_or_else(Failure::internal)?;
    out.raw("defaults", &defaults_json);
    if let Some(v) = map.get("unsubscribePageUrl").filter(|v| !v.is_null()) {
        put(&mut out, "unsubscribePageUrl", v)?;
    }
    if let Some(v) = map.get("topicId").filter(|v| !v.is_null()) {
        put(&mut out, "topicId", v)?;
    }
    if let Some(v) = map.get("requiredNotice").filter(|v| !v.is_null()) {
        put(&mut out, "requiredNotice", v)?;
    }
    if let Some(v) = map.get("html").filter(|v| !v.is_null()) {
        put(&mut out, "html", v)?;
    }
    Ok(out.close())
}

async fn uses_shared_link(
    db: &Database,
    settings: &Owned,
    workspace_id: &str,
    waiting_reason: Option<&str>,
    from: &str,
    required_notice: bool,
) -> Result<bool, Failure> {
    let Some(link_host) = settings.link_host.as_deref() else {
        return Ok(false);
    };
    if settings.link_warmup.is_none() || required_notice {
        return Ok(false);
    }
    if waiting_reason == Some("link_budget") {
        return Ok(true);
    }
    if from.is_empty() {
        return Ok(false);
    }
    let sender = from
        .rsplit_once('@')
        .map_or(from, |(_, d)| d)
        .trim()
        .to_ascii_lowercase();
    let sender = sender.trim_end_matches('.');
    if own_link_hosts(settings, workspace_id).is_some() {
        let rows = db
            .query(&READ_CAMPAIGN_OWN_LINK_HOSTS, &[&workspace_id, &sender])
            .await?;
        if rows
            .iter()
            .any(|r| column::<bool>(r, "active").unwrap_or(false))
        {
            return Ok(false);
        }
        if !settings.multi_tenant {
            return Ok(false);
        }
    }
    let rows = db.query(&READ_CAMPAIGN_MAY_LINK, &[&workspace_id]).await?;
    let ok = rows
        .first()
        .and_then(|r| column::<bool>(r, "ok").ok())
        .unwrap_or(false);
    Ok(ok && !link_host.is_empty())
}

/// Computes `api/src/campaigns/views.ts sendEstimates` for one campaign row.
pub(crate) async fn compute_send_estimate_json(
    db: &Database,
    settings: &Owned,
    workspace_id: &str,
    item: &RawCampaignDetail,
    draft_val: &Value,
) -> Result<String, Failure> {
    let core = &item.core;
    let state = core.state.as_str();
    let editable = state == "draft" || (state == "failed" && core.expanded == 0);
    let held = !editable && matches!(state, "paused" | "failed");
    let running = matches!(state, "preparing" | "scheduled" | "sending");
    if !editable && !held && !running {
        return Ok("null".to_owned());
    }
    let region = draft_val
        .get("region")
        .and_then(Value::as_str)
        .unwrap_or("");
    let from = draft_val.get("from").and_then(Value::as_str).unwrap_or("");
    let required_notice = draft_val
        .get("requiredNotice")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let lim_stmt = if settings.multi_tenant {
        &READ_CAMPAIGN_LIMITS_HOSTED
    } else {
        &READ_CAMPAIGN_LIMITS_SELF
    };
    let lim_rows = db.query(lim_stmt, &[&workspace_id, &region]).await?;
    let (rate, hosted) = match lim_rows.first() {
        Some(r) => (column::<f64>(r, "rate")?, column::<bool>(r, "hosted")?),
        None => (0.0, false),
    };
    let is_sim = if editable {
        settings.live_enabled == Some(false) || !settings.aws_configured
    } else {
        item.simulated
    };
    let mut ramp: Option<RampAt> = None;
    if hosted && !is_sim {
        let step = match if editable { None } else { item.ramp_step } {
            Some(s) if s >= 0 => s as usize,
            _ => {
                let policy = serde_json::json!({
                    "days": 30,
                    "resolved": 0.9,
                    "bounceRate": 0.03,
                    "complaintRate": 0.0008,
                    "complaints": 2,
                });
                let rows = db
                    .query(&READ_CAMPAIGN_RAMP_HISTORY, &[&workspace_id, &Json(policy)])
                    .await?;
                let clean = rows
                    .first()
                    .and_then(|r| column::<f64>(r, "best").ok())
                    .unwrap_or(0.0);
                RAMP_CEILINGS
                    .iter()
                    .position(|&c| clean < c as f64 * RAMP_ADVANCE)
                    .unwrap_or(RAMP_CEILINGS.len())
            }
        };
        let started_at = if !editable && item.ramp_step.is_some() {
            item.ramp_window_started_at
                .as_deref()
                .and_then(clock::ms_from_iso)
                .map(|m| m as f64)
        } else {
            None
        };
        if step < RAMP_CEILINGS.len() {
            let released = if started_at.is_none() {
                0
            } else {
                (core.expanded - item.ramp_from).max(0)
            };
            ramp = Some(RampAt {
                step,
                started_at,
                released,
            });
        }
    }
    let recipients = if editable {
        item.audience_estimate
    } else {
        Some((core.total - core.expanded).max(0))
    };
    let updated_ms = clock::ms_from_iso(&item.updated_at).ok_or_else(Failure::internal)?;
    let scheduled_ms = if core.expanded == 0 {
        item.scheduled_at.as_deref().and_then(clock::ms_from_iso)
    } else {
        None
    };
    let start = if editable {
        0.0
    } else {
        updated_ms.max(scheduled_ms.unwrap_or(0)) as f64
    };
    let mut link_est: Option<LinkEst> = None;
    let mut link_reset_ms: Option<f64> = None;
    if let (Some(policy), Some(host), Some(rec)) = (
        settings.link_warmup,
        settings.link_host.as_deref(),
        recipients,
    ) && rec > 0
        && uses_shared_link(
            db,
            settings,
            workspace_id,
            core.waiting_reason.as_deref(),
            from,
            required_notice,
        )
        .await?
    {
        let brows = db
            .query(&READ_CAMPAIGN_LINK_BUDGET, &[&workspace_id, &host])
            .await?;
        if let Some(br) = brows.first() {
            let age = i64::from(column::<i32>(br, "age")?).max(0);
            let mine = column::<f64>(br, "mine")?;
            let until_text = column::<String>(br, "until")?;
            let today_reset = clock::ms_from_iso(&until_text).ok_or_else(Failure::internal)? as f64;
            let share = link_share(policy, age)?;
            let own_left = (share as f64 - mine).max(0.0);
            let day_offset = if editable || start < today_reset {
                0_i64
            } else {
                ((start - today_reset) / ESTIMATE_DAY_MS).floor() as i64 + 1
            };
            let start_age = age.saturating_add(day_offset);
            let start_share = if day_offset == 0 {
                share
            } else {
                link_share(policy, start_age)?
            };
            let start_left = if day_offset == 0 {
                own_left.floor() as i64
            } else {
                start_share
            };
            let threshold = if day_offset == 0 {
                own_left
            } else {
                start_share as f64
            };
            if (rec as f64) > threshold {
                let next_share = link_share(policy, start_age.saturating_add(1))?;
                let mut rem = rec;
                let mut days = 60_i64;
                for off in 0..60_i64 {
                    let cap = if off == 0 {
                        start_left.max(0)
                    } else {
                        link_share(policy, start_age.saturating_add(off))?
                    };
                    rem -= cap;
                    if rem <= 0 {
                        days = off + 1;
                        break;
                    }
                }
                link_est = Some(LinkEst {
                    today: start_share,
                    left: start_left,
                    next: next_share,
                    days,
                    policy,
                    start_age,
                });
                link_reset_ms = Some(if editable {
                    ESTIMATE_DAY_MS
                } else {
                    today_reset + day_offset as f64 * ESTIMATE_DAY_MS
                });
            }
        }
    }
    let finish = match recipients {
        None => None,
        Some(rec) => estimate_finish(&EstimateInput {
            recipients: rec,
            start,
            rate_per_second: rate,
            rate_share: if editable { None } else { core.rate_share },
            per_day: if editable { None } else { core.pace_per_day },
            plan: if editable {
                None
            } else {
                core.pace_plan.as_deref()
            },
            day_started: if editable {
                None
            } else {
                core.window_started_at
                    .as_deref()
                    .and_then(clock::ms_from_iso)
                    .map(|m| m as f64)
            },
            day_released: if editable { 0 } else { core.window_expanded },
            day_index: if editable {
                0
            } else {
                core.window_index.max(0) as usize
            },
            ramp: ramp.map(|r| (r.step, r.started_at, r.released)),
            link_reset_at: link_reset_ms,
            link_est: link_est.map(|l| (l.policy, l.start_age, l.left)),
        }),
    };
    let mut est = Object::open();
    put(&mut est, "recipients", &recipients)?;
    if rate > 0.0 {
        let r = js_number(rate).ok_or_else(Failure::internal)?;
        est.raw("ratePerSecond", &r);
    } else {
        est.raw("ratePerSecond", "null");
    }
    match ramp {
        Some(r) => {
            let mut ro = Object::open();
            put(&mut ro, "step", &(r.step + 1))?;
            put(&mut ro, "steps", &RAMP_CEILINGS.len())?;
            put(&mut ro, "ceilingPerHour", &RAMP_CEILINGS[r.step])?;
            let started_iso = match r.started_at {
                Some(ms) => Some(clock::iso(ms as i64).ok_or_else(Failure::internal)?),
                None => None,
            };
            put(&mut ro, "startedAt", &started_iso)?;
            put(&mut ro, "released", &r.released)?;
            est.raw("ramp", &ro.close());
        }
        None => est.raw("ramp", "null"),
    }
    if let Some(l) = link_est {
        let mut lo = Object::open();
        put(&mut lo, "today", &l.today)?;
        put(&mut lo, "left", &l.left)?;
        put(&mut lo, "next", &l.next)?;
        put(&mut lo, "days", &l.days)?;
        est.raw("linkAllowance", &lo.close());
    }
    let seconds = finish.map(|f| (((f - start) / 1000.0) + 0.5).floor() as i64);
    put(&mut est, "seconds", &seconds)?;
    let finish_at = if editable || held {
        None
    } else {
        match finish {
            Some(f) => Some(clock::iso(f as i64).ok_or_else(Failure::internal)?),
            None => None,
        }
    };
    put(&mut est, "finishAt", &finish_at)?;
    Ok(est.close())
}

/// Renders one `Campaign` JSON object matching `api/src/sending/schemas.ts Campaign.parse`.
pub(crate) fn render_campaign_detail_json(
    settings: &Owned,
    item: &RawCampaignDetail,
    draft_val: &Value,
    counts_json: &str,
    delivery: &str,
    estimate_json: &str,
) -> Result<String, Failure> {
    let core = &item.core;
    if !CAMPAIGN_STATES.contains(&core.state.as_str()) {
        return Err(Failure::internal());
    }
    let draft_out = format_campaign_draft_view(draft_val, &item.defaults_text)?;
    let mut out = Object::open();
    put(&mut out, "id", &core.id)?;
    put(&mut out, "url", &campaign_url(settings, core)?)?;
    put(&mut out, "revision", &item.revision)?;
    out.raw("draft", &draft_out);
    put(&mut out, "sourceTemplateId", &item.source_template_id)?;
    put(
        &mut out,
        "sourceTemplateRevision",
        &item.source_template_revision,
    )?;
    put(&mut out, "state", &core.state)?;
    put(
        &mut out,
        "scheduledAt",
        &iso_any_opt(item.scheduled_at.as_deref())?,
    )?;
    put(
        &mut out,
        "archivedAt",
        &iso_any_opt(item.archived_at.as_deref())?,
    )?;
    put(&mut out, "createdAt", &iso_any(&item.created_at)?)?;
    put(&mut out, "updatedAt", &iso_any(&item.updated_at)?)?;
    out.raw("counts", counts_json);
    out.raw("delivery", delivery);
    out.raw("sendEstimate", estimate_json);
    Ok(out.close())
}

/// Loads one full `Campaign` JSON document (`api/src/campaigns/views.ts campaignViews`) for
/// `getCampaign` (w1) and campaign write responses (w3). Returns `Ok(None)` if missing/invisible.
pub(crate) async fn load_campaign_detail(
    db: &Database,
    settings: &Owned,
    key: &KeyRow,
    campaign_id: &str,
) -> Result<Option<String>, Failure> {
    let domains_json = Json(
        key.domains
            .iter()
            .cloned()
            .map(Value::String)
            .collect::<Vec<_>>(),
    );
    let link_host = shared_link_host(settings);
    let rows = db
        .query(
            &READ_CAMPAIGN_DETAIL_BY_ID,
            &[&key.workspace_id, &campaign_id, &domains_json, &link_host],
        )
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let item_val: Value = column(row, "item")?;
    let item: RawCampaignDetail =
        serde_json::from_value(item_val).map_err(|_| Failure::internal())?;
    let counts_val: Value = column(row, "counts")?;
    let mut tally = Tally::default();
    if let Some(arr) = counts_val.as_array() {
        for pair in arr {
            let status = pair
                .get(0)
                .and_then(Value::as_str)
                .ok_or_else(Failure::internal)?;
            let count = pair
                .get(1)
                .and_then(Value::as_i64)
                .ok_or_else(Failure::internal)?;
            tally.record(status, count)?;
        }
    }
    let lag_val: Option<Value> = column(row, "lag")?;
    let lag: Option<RawLag> = lag_val
        .map(|v| serde_json::from_value(v).map_err(|_| Failure::internal()))
        .transpose()?;
    let stopped_val: Value = column(row, "stopped")?;
    let mut stopped_owned: Vec<(String, String)> = Vec::new();
    if let Some(arr) = stopped_val.as_array() {
        for pair in arr {
            let domain = pair
                .get(0)
                .and_then(Value::as_str)
                .ok_or_else(Failure::internal)?;
            let at = pair
                .get(1)
                .and_then(Value::as_str)
                .ok_or_else(Failure::internal)?;
            stopped_owned.push((domain.to_owned(), at.to_owned()));
        }
    }
    let stopped_refs: Vec<(&str, &str)> = stopped_owned
        .iter()
        .map(|(d, a)| (d.as_str(), a.as_str()))
        .collect();
    let link_age: Option<i32> = column(row, "link_age")?;
    let daily = link_daily(settings, link_age)?;
    let draft_val: Value =
        serde_json::from_str(&item.draft_text).map_err(|_| Failure::internal())?;
    let delivery = delivery_json(&item.core, lag.as_ref(), &stopped_refs, daily)?;
    let estimate =
        compute_send_estimate_json(db, settings, &key.workspace_id, &item, &draft_val).await?;
    render_campaign_detail_json(
        settings,
        &item,
        &draft_val,
        &tally.json()?,
        &delivery,
        &estimate,
    )
    .map(Some)
}
