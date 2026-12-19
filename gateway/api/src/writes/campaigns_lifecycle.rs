//! R5c campaign & template lifecycle pure-Postgres write handlers (w3, 11 public OpenAPI ops):
//! - `createCampaign` (`POST /v1/campaigns`)
//! - `updateCampaign` (`PATCH /v1/campaigns/{id}`)
//! - `setCampaignArchived` (`PATCH /v1/campaigns/{id}/archive`)
//! - `cancelCampaign` (`POST /v1/campaigns/{id}/cancel`)
//! - `pauseCampaign` (`POST /v1/campaigns/{id}/pause`)
//! - `resumeCampaign` (`POST /v1/campaigns/{id}/resume`)
//! - `setCampaignPacing` (`POST /v1/campaigns/{id}/pacing`)
//! - `unscheduleCampaign` (`POST /v1/campaigns/{id}/unschedule`)
//! - `rescheduleCampaign` (`POST /v1/campaigns/{id}/reschedule`)
//! - `updateCampaignTemplate` (`PATCH /v1/templates/{id}`)
//! - `publishCampaignTemplate` (`POST /v1/templates/{id}/publish`)
//!
//! What stays TypeScript's, decided before the key is charged:
//! - any body Zod would refuse, and what this module cannot judge as Zod does (`unsubscribePageUrl`, `html` with
//!   content, a draft that names attachments, a display name outside plain ASCII, a `defaults` number that is not
//!   written as a safe integer, a `scheduledAt` with an offset);
//! - an Idempotency-Key on any route but createCampaign and cancelCampaign (app.ts authenticatedCreates);
//! - updateCampaign on Hosted (its route records the agent's visit in the campaign's room);
//! - createCampaign and updateCampaign for a key limited to sender domains (its refusals name the domain in
//!   `error.required.scope`), and createCampaign from a template whose published draft has assets;
//! - resumeCampaign of a campaign paused for blocklist replies or failed on an exhausted job lease;
//! - publishCampaignTemplate of a draft with html (block validation).
//!
//! The last three depend on what the database holds, so they are part of the statement that authenticates the key
//! (`reads::read_statement_gated!`): such a request is handed back uncharged. One that only becomes TypeScript's
//! after the key was charged (a concurrent change) is rolled back and answered 503 DATABASE_CONFLICT, to retry.
//!
//! Every statement is scoped to the key's workspace and each write runs in one transaction; a refusal rolls it
//! back, which also releases an Idempotency-Key the request claimed. Queue wakes (`wakeWebhooks`, `a.wakeJobs`)
//! are skipped: every job row is durable in Postgres and the workers poll it.

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{Json, ToSql, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, WriteTx, column};
use crate::emails::Read;
use crate::reads::content_analytics::{StoredTemplate, template_view};
use crate::reads::domains_campaigns::{
    RawCampaignDetail, Tally, compute_send_estimate_json, load_campaign_detail,
    render_campaign_detail_json,
};
use crate::reads::not_found;
use crate::reads::workspace_identity::region_settings_missing;
use crate::respond::{
    AUDIENCE_WRITE, AUDIENCE_WRITE_WORKSPACE, Failure, Required, SEND_EMAIL_ON,
    SEND_EMAIL_ON_WORKSPACE,
};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, CampaignsLifecycleTarget, ClaimOutcome,
    IdempotencyScope, WriteOk, authenticate, authenticate_gated, begin_tx, claim_idempotency,
    complete_direct_idempotency, finish_write, is_ascii_sender_display_name, is_iso_datetime_z,
    is_region_name, is_valid_mail_address, js_len, js_trim, map_db_error, new_id, record_audit,
    request_hash, valid_idempotency_key, value_has_nul,
};

/// `Number.MAX_SAFE_INTEGER`: what `z.number().int()` accepts.
const SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// api/src/sending/templates.ts MAX_ASSET_BYTES: a template's assets together.
const MAX_ASSET_BYTES: i64 = 8 * 1024 * 1024;

/// api/src/sending/attachment-limits.ts ATTACHMENT_CAPS.attachments.
const MAX_ATTACHMENTS: usize = 100;

/// api/src/sending/admission.ts QUARANTINE_CODES.
const QUARANTINE_CODES: [&str; 4] = [
    "LIST_QUALITY",
    "BOUNCE_RATE_HIGH",
    "COMPLAINT_RATE_HIGH",
    "BLOCKLISTED",
];

/// api/src/core/errors.ts restrictedArea of every `/v1/campaigns` path.
const CAMPAIGN_AREA: &str = "A campaign\u{2019}s audience and delivery need";

// ---------- statements ----------

/// api/src/sending/schemas.ts senderDomainWhere: `$column`'s domain is one of the `$domains` (a jsonb list) or below one.
macro_rules! sender_domain_sql {
    ($column:literal, $domains:literal) => {
        concat!(
            "EXISTS (SELECT FROM jsonb_array_elements_text(",
            $domains,
            "::jsonb) sd(name) WHERE (reverse(lower(split_part(",
            $column,
            ", '@', 2))) || '.') COLLATE \"C\" >= reverse(lower(sd.name)) || '.' AND (reverse(lower(split_part(",
            $column,
            ", '@', 2))) || '.') COLLATE \"C\" < reverse(lower(sd.name)) || '/')"
        )
    };
}

/// api/src/sending/schemas.ts campaignWhere for campaign `c`: `$1` the workspace, `$2` the campaign, `$3` the key's
/// sender domains. A key limited to domains reaches only an unreviewed draft from one of them with no audience.
macro_rules! campaign_scope {
    () => {
        concat!(
            "c.workspace_id = $1 AND c.id = $2 AND (jsonb_array_length($3::jsonb) = 0 OR (",
            sender_domain_sql!("c.draft->>'from'", "$3"),
            " AND c.state = 'draft' AND c.review_id IS NULL AND c.draft->'audience' = '{}'::jsonb))"
        )
    };
}

/// A `campaign_templates` row as `reads::content_analytics::StoredTemplate` reads it.
macro_rules! template_item {
    () => {
        "jsonb_build_object('id', id, 'revision', revision, 'draft', draft, 'published', published, \
         'publishedRevision', published_revision, 'archivedAt', archived_at::text, \
         'createdAt', created_at::text, 'updatedAt', updated_at::text) AS item"
    };
}

/// The inserted `sending_campaigns` row as drizzle returns it (api/src/db/sending.ts campaigns: every column under its
/// property name, a timestamp as Postgres writes it), which is what createCampaign stores under an Idempotency-Key.
/// Beside it, the draft's defaults as jsonb writes them, for the answer.
macro_rules! campaign_receipt {
    () => {
        "jsonb_build_object('id', id, 'workspaceId', workspace_id, 'revision', revision, 'draft', draft, \
         'sourceTemplateId', source_template_id, 'sourceTemplateRevision', source_template_revision, \
         'state', state, 'reviewId', review_id, 'scheduledAt', scheduled_at::text, \
         'archivedAt', archived_at::text, 'actorKeyId', actor_key_id, 'simulated', simulated, \
         'requestId', request_id, 'senderId', sender_id, 'total', total, 'prepared', prepared, \
         'expanded', expanded, 'canceled', canceled, 'error', error, 'pacePerDay', pace_per_day, \
         'autoPause', auto_pause, 'rateShare', rate_share, 'windowStartedAt', window_started_at::text, \
         'windowExpanded', window_expanded) \
         || jsonb_build_object('pausedAt', paused_at::text, 'pauseReason', pause_reason, \
         'healthCheckedAt', health_checked_at::text, 'waitingReason', waiting_reason, \
         'waitingUntil', waiting_until::text, 'probeWaitUntil', probe_wait_until::text, \
         'probeClearedAt', probe_cleared_at::text, 'quarantines', quarantines, \
         'probeSkippedAt', probe_skipped_at::text, 'deliveredOnly', delivered_only, 'stats', stats, \
         'createdAt', created_at::text, 'updatedAt', updated_at::text, 'listId', list_id, \
         'audienceEstimate', audience_estimate, 'rampStep', ramp_step, \
         'rampWindowStartedAt', ramp_window_started_at::text, 'rampFrom', ramp_from, \
         'pacePlan', to_jsonb(pace_plan), 'windowIndex', window_index, \
         'rampRequiredCap', ramp_required_cap, 'paceFirstBatch', pace_first_batch, \
         'paceFirstWaitMinutes', pace_first_wait_minutes, 'planHeld', plan_held, 'consent', consent) AS receipt, \
         coalesce((draft->'defaults')::text, '{}') AS defaults_text"
    };
}

/// createCampaign's key. `$4` the template, or NULL. Owned for a key with no sender-domain limit (draftSender's
/// refusals for one name the domain in error.required.scope), and for a template whose published draft has no
/// assets (instantiateTemplate copies them into attachments, and linkAttachments judges the copies).
static GATE_CREATE: Statement = crate::reads::read_statement_gated!(
    "write_w3c_gate_create",
    crate::reads::auth_params!(Type::TEXT),
    "jsonb_array_length(credential.domains) = 0 AND ($4::text IS NULL OR NOT EXISTS (\
     SELECT 1 FROM campaign_templates t WHERE t.workspace_id = credential.workspace_id AND t.id = $4::text \
     AND t.published IS NOT NULL AND t.published->'attachments' IS DISTINCT FROM '[]'::jsonb))",
    "SELECT true AS gated"
);

/// updateCampaign's key: owned for a key with no sender-domain limit, as createCampaign's.
static GATE_UPDATE: Statement = crate::reads::read_statement_gated!(
    "write_w3c_gate_update",
    crate::reads::auth_params!(),
    "jsonb_array_length(credential.domains) = 0",
    "SELECT true AS gated"
);

/// resumeCampaign's key. `$4` the campaign. A campaign paused for blocklist replies (campaignBlocklistReplies) or
/// failed on an exhausted job lease (reserveCampaign) is TypeScript's.
static GATE_RESUME: Statement = crate::reads::read_statement_gated!(
    "write_w3c_gate_resume",
    crate::reads::auth_params!(Type::TEXT),
    "NOT EXISTS (SELECT 1 FROM sending_campaigns c \
     WHERE c.workspace_id = credential.workspace_id AND c.id = $4::text \
     AND ((c.state = 'paused' AND c.pause_reason->>'code' = 'BLOCKLISTED') \
       OR (c.state = 'failed' AND c.error->>'code' = 'JOB_LEASE_EXHAUSTED')))",
    "SELECT true AS gated"
);

/// publishCampaignTemplate's key. `$4` the template. A draft with html is validated as block content
/// (assertContent), which is TypeScript's.
static GATE_PUBLISH: Statement = crate::reads::read_statement_gated!(
    "write_w3c_gate_publish",
    crate::reads::auth_params!(Type::TEXT),
    "NOT EXISTS (SELECT 1 FROM campaign_templates t \
     WHERE t.workspace_id = credential.workspace_id AND t.id = $4::text \
     AND coalesce(t.draft->>'html', '') <> '')",
    "SELECT true AS gated"
);

/// `$1` the workspace. api/src/ses/region-state.ts withRegionSettings: the regions a draft may name.
static REGION_SETTINGS: Statement = Statement::write(
    "write_w3c_region_settings",
    &[Type::TEXT],
    "SELECT default_region, enabled_regions FROM ses_installation_settings WHERE workspace_id = $1 LIMIT 1",
);

/// `$1` the workspace. assertRegionEnabled: getRegionSettings(db, workspaceId, 'share').
static REGION_SHARE: Statement = Statement::write(
    "write_w3c_region_share",
    &[Type::TEXT],
    "SELECT default_region, enabled_regions FROM ses_installation_settings WHERE workspace_id = $1 LIMIT 1 FOR SHARE",
);

/// `$1` the workspace, `$2` the From address's host. draftRegion's hint: the closest claim's bound region.
static REGION_HINT: Statement = Statement::write(
    "write_w3c_region_hint",
    &[Type::TEXT, Type::TEXT],
    "SELECT b.region FROM domain_claims dc \
     LEFT JOIN domain_sending_bindings b USING (workspace_id, name, connection_id) \
     WHERE dc.workspace_id = $1 AND right('.' || $2::text, length(dc.name) + 1) = '.' || dc.name \
     ORDER BY length(dc.name) DESC LIMIT 1",
);

/// Parameters as `campaign_scope!`. findCampaign(db, a, id, true): the campaign, locked until the transaction ends.
static CAMPAIGN_LOCK: Statement = Statement::write(
    "write_w3c_campaign_lock",
    &[Type::TEXT, Type::TEXT, Type::JSONB],
    concat!(
        "SELECT jsonb_build_object('draft', c.draft, 'state', c.state, 'revision', c.revision, 'total', c.total, \
         'prepared', c.prepared, 'expanded', c.expanded, 'archived', c.archived_at IS NOT NULL, \
         'scheduledAt', c.scheduled_at::text, 'quarantines', c.quarantines, 'pauseReason', c.pause_reason, \
         'error', c.error, 'requestId', c.request_id, 'rampRequiredCap', c.ramp_required_cap, \
         'consent', c.consent) AS item FROM sending_campaigns c WHERE ",
        campaign_scope!(),
        " FOR UPDATE OF c"
    ),
);

/// `$1` the new ID, `$2` the workspace, `$3` the draft, `$4` and `$5` the template it was made from.
static CAMPAIGN_INSERT: Statement = Statement::write(
    "write_w3c_campaign_insert",
    &[Type::TEXT, Type::TEXT, Type::JSONB, Type::TEXT, Type::INT4],
    concat!(
        "INSERT INTO sending_campaigns (id, workspace_id, draft, source_template_id, source_template_revision) \
         VALUES ($1, $2, $3::jsonb, $4, $5) RETURNING ",
        campaign_receipt!()
    ),
);

/// The scope of a claimed Idempotency-Key. A replayed createCampaign's defaults, as jsonb writes them.
static RECEIPT_DEFAULTS: Statement = Statement::write(
    "write_w3c_receipt_defaults",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT coalesce((result->'draft'->'defaults')::text, '{}') AS defaults_text FROM sending_idempotency \
     WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 AND request_key = $4",
);

/// `$1` the workspace, `$2` the campaign: the attachments its draft holds.
static CAMPAIGN_LINKS_DELETE: Statement = Statement::write(
    "write_w3c_campaign_links_delete",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM sending_attachment_links WHERE workspace_id = $1 AND owner_type = 'campaign' AND owner_id = $2",
);

/// api/src/core/states.ts reviseCampaign: `$3` the draft, `$4` the next revision, `$5` whether the audience changed.
static CAMPAIGN_REVISE: Statement = Statement::write(
    "write_w3c_campaign_revise",
    &[Type::TEXT, Type::TEXT, Type::JSONB, Type::INT4, Type::BOOL],
    "UPDATE sending_campaigns SET state = 'draft', updated_at = now(), review_id = NULL, error = NULL, total = 0, \
     prepared = 0, expanded = 0, canceled = 0, scheduled_at = NULL, draft = $3::jsonb, revision = $4, \
     audience_estimate = CASE WHEN $5::bool THEN NULL ELSE audience_estimate END \
     WHERE workspace_id = $1 AND id = $2 AND (state = 'draft' OR (state = 'failed' AND expanded = 0)) RETURNING id",
);

/// Parameters as `campaign_scope!`, then `$4` archived and `$5` `now()` of api/src/sending/schemas.ts.
static CAMPAIGN_ARCHIVE: Statement = Statement::write(
    "write_w3c_campaign_archive",
    &[Type::TEXT, Type::TEXT, Type::JSONB, Type::BOOL, Type::TEXT],
    concat!(
        "UPDATE sending_campaigns c SET archived_at = CASE WHEN $4::bool THEN $5::timestamptz ELSE NULL END, \
         updated_at = $5::timestamptz WHERE ",
        campaign_scope!()
    ),
);

/// api/src/core/states.ts cancelCampaign with no error.
static CAMPAIGN_CANCEL: Statement = Statement::write(
    "write_w3c_campaign_cancel",
    &[Type::TEXT, Type::TEXT],
    "UPDATE sending_campaigns SET state = 'canceled', updated_at = now(), canceled = canceled + (total - expanded), \
     paused_at = NULL, pause_reason = NULL, waiting_reason = NULL, waiting_until = NULL \
     WHERE workspace_id = $1 AND id = $2 AND state IN ('preparing', 'scheduled', 'sending', 'paused', 'failed') \
     RETURNING id",
);

/// api/src/campaigns/launch.ts cancelPage(first = true): `$1` the workspace, `$2` the campaign, `$3` the code, `$4`
/// the continuation job's ID. Up to 1,000 queued emails are canceled with their events (core/states.ts
/// terminalEvents, operationWebhookFanoutCtes), and a job takes the rest. `count` is every queued email.
static CANCEL_PAGE: Statement = Statement::write(
    "write_w3c_cancel_page",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "WITH page AS (
    SELECT id FROM sending_emails WHERE workspace_id = $1 AND campaign_id = $2 AND status = 'queued'
    ORDER BY id LIMIT 1000 FOR UPDATE SKIP LOCKED
  ), canceled AS (
    UPDATE sending_emails SET status = 'canceled', error_code = $3, lease_until = NULL, updated_at = now()
    WHERE id IN (SELECT id FROM page) AND workspace_id = $1 AND campaign_id = $2 AND status = 'queued'
    RETURNING id, workspace_id, status, region, simulated, error_code, suppression_reason, dispatch_version
  ), terminal AS (SELECT * FROM canceled), emitted AS (
    INSERT INTO sending_email_events(id, workspace_id, email_id, type, external_id, simulated, data)
    SELECT public.row_id('event'), workspace_id, id, CASE WHEN status = 'rejected' THEN 'reject' ELSE status END,
      CASE status WHEN 'acceptance_unknown' THEN 'interrupted:' || id || ':' || dispatch_version
        WHEN 'rejected' THEN 'preflight-failed:' || id ELSE status || ':' || id END, simulated,
      jsonb_strip_nulls(jsonb_build_object('status', status, 'code', error_code, 'suppressionReason', suppression_reason)) || '{}'::jsonb
    FROM terminal ON CONFLICT DO NOTHING RETURNING *
  ), published AS (
    INSERT INTO operation_events(id, workspace_id, type, region, created_at, data)
    SELECT v.id, v.workspace_id, 'email.rejected', t.region, v.created_at,
      (v.data - 'screen'::text) || jsonb_build_object('emailId', t.id, 'simulated', t.simulated)
    FROM emitted v JOIN terminal t ON t.id = v.email_id ON CONFLICT DO NOTHING RETURNING *
  ), deliveries AS (
    INSERT INTO operation_deliveries(id, workspace_id, webhook_id, event_id, payload)
    SELECT public.row_id('whd'), p.workspace_id, w.id, p.id,
      jsonb_build_object('id', p.id, 'workspaceId', p.workspace_id, 'type', p.type, 'region', p.region, 'createdAt', p.created_at, 'data', p.data)
    FROM published p JOIN operation_webhooks w ON w.workspace_id = p.workspace_id
    WHERE NOT w.paused AND w.event_types ? p.type AND (w.regions IS NULL OR p.region IS NULL OR w.regions ? p.region)
    ON CONFLICT DO NOTHING RETURNING id, workspace_id
  ), webhook_jobs AS (
    INSERT INTO jobs(id, workspace_id, type, payload)
    SELECT public.row_id('job'), workspace_id, 'operation.webhook', jsonb_build_object('deliveryId', id, 'generation', 0)
    FROM deliveries RETURNING id
  ), remaining AS (
    SELECT EXISTS (SELECT FROM sending_emails e WHERE e.workspace_id = $1 AND e.campaign_id = $2 AND e.status = 'queued'
      AND NOT EXISTS (SELECT FROM canceled c WHERE c.id = e.id)) AS more
  ), continuation AS (
    INSERT INTO jobs(id, workspace_id, type, payload)
    SELECT $4::text, $1::text, 'sending.cancelPage', jsonb_build_object('campaignId', $2::text, 'code', $3::text)
    FROM remaining WHERE more ON CONFLICT DO NOTHING RETURNING 1
  )
  SELECT (SELECT count(*)::int FROM sending_emails WHERE workspace_id = $1 AND campaign_id = $2 AND status = 'queued') AS count,
    more AS remaining,
    ((SELECT count(*) FROM webhook_jobs) + (SELECT count(*) FROM continuation))::int AS jobs
  FROM remaining",
);

/// cancelCampaignWork's inFlight: from the tallies while sending_emails' tally triggers are on (sending/tallies.ts
/// talliesEnabled), from the emails otherwise.
static IN_FLIGHT: Statement = Statement::write(
    "write_w3c_in_flight",
    &[Type::TEXT, Type::TEXT],
    "SELECT CASE WHEN (SELECT count(*) = 3 FROM pg_trigger WHERE tgrelid = 'sending_emails'::regclass \
       AND tgname = ANY(ARRAY['sending_tally_insert', 'sending_tally_update', 'sending_tally_delete']::text[]) \
       AND tgenabled <> 'D') \
     THEN (SELECT coalesce(sum(email_count), 0)::int FROM sending_campaign_tallies \
       WHERE workspace_id = $1 AND campaign_id = $2 \
       AND status IN ('attempting', 'accepted', 'sent', 'delivered', 'acceptance_unknown')) \
     ELSE (SELECT count(*)::int FROM sending_emails WHERE workspace_id = $1 AND campaign_id = $2 \
       AND status IN ('attempting', 'accepted', 'sent', 'delivered', 'acceptance_unknown')) END AS count",
);

/// api/src/core/states.ts pauseCampaign with schemas.ts pausing's reason.
static CAMPAIGN_PAUSE: Statement = Statement::write(
    "write_w3c_campaign_pause",
    &[Type::TEXT, Type::TEXT],
    "UPDATE sending_campaigns SET state = 'paused', updated_at = now(), paused_at = now(), \
     pause_reason = '{\"code\":\"PAUSED_BY_USER\",\"message\":\"Paused from the dashboard or API.\"}'::jsonb, \
     health_checked_at = now(), waiting_reason = NULL, waiting_until = NULL \
     WHERE workspace_id = $1 AND id = $2 AND state IN ('preparing', 'scheduled', 'sending') RETURNING id",
);

/// api/src/core/states.ts resumeCampaign: `$3` the running state it continues in.
static CAMPAIGN_RESUME: Statement = Statement::write(
    "write_w3c_campaign_resume",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE sending_campaigns SET state = $3::text, updated_at = now(), paused_at = NULL, pause_reason = NULL, \
     error = NULL, health_checked_at = now() \
     WHERE workspace_id = $1 AND id = $2 AND state IN ('paused', 'failed') AND (state = 'paused' OR expanded > 0) \
     AND CASE WHEN $3::text = 'preparing' THEN (total = 0 OR prepared < total) ELSE (total > 0 AND prepared >= total) END \
     RETURNING id",
);

/// api/src/core/states.ts clearProbe.
static CLEAR_PROBE: Statement = Statement::write(
    "write_w3c_clear_probe",
    &[Type::TEXT, Type::TEXT],
    "UPDATE sending_campaigns SET probe_cleared_at = now(), probe_wait_until = NULL, updated_at = now() \
     WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// api/src/core/states.ts restrictToDelivered.
static RESTRICT_DELIVERED: Statement = Statement::write(
    "write_w3c_restrict_delivered",
    &[Type::TEXT, Type::TEXT],
    "UPDATE sending_campaigns SET delivered_only = true, health_checked_at = NULL, updated_at = now() \
     WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// api/src/core/states.ts queueCampaignRun: `$1` the job (`campaign.run:<campaign>`), `$2` the workspace, `$3` the
/// payload with its fresh run token, `$4` when it is due (now when NULL).
static RUN_QUEUE: Statement = Statement::write(
    "write_w3c_run_queue",
    &[Type::TEXT, Type::TEXT, Type::JSONB, Type::TEXT],
    "INSERT INTO jobs(id, type, workspace_id, payload, available_at) \
     VALUES ($1, 'campaign.run', $2, $3::jsonb, coalesce($4::timestamptz, now())) \
     ON CONFLICT (id) DO UPDATE SET status = 'pending', attempts = 0, payload = excluded.payload, \
     available_at = excluded.available_at, lease_until = NULL, last_error = NULL",
);

/// api/src/core/states.ts retireCampaignRun: `$1` the job, `$2` the reason, `$3` the campaign's workspace.
static RUN_RETIRE: Statement = Statement::write(
    "write_w3c_run_retire",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE jobs SET status = 'completed', lease_until = NULL, last_error = $2 \
     WHERE id = $1 AND workspace_id = $3 AND status = 'pending'",
);

/// api/src/core/states.ts wakeCampaignRun: `$1` the job, `$2` the campaign's workspace.
static RUN_WAKE: Statement = Statement::write(
    "write_w3c_run_wake",
    &[Type::TEXT, Type::TEXT],
    "UPDATE jobs SET available_at = now() WHERE id = $1 AND workspace_id = $2 AND status = 'pending'",
);

/// api/src/campaigns/stats.ts queueCampaignStats: `$1` the job (`campaign-stats:<campaign>`), `$2` the workspace,
/// `$3` the payload.
static STATS_QUEUE: Statement = Statement::write(
    "write_w3c_stats_queue",
    &[Type::TEXT, Type::TEXT, Type::JSONB],
    "INSERT INTO jobs(id, type, workspace_id, payload, available_at) \
     VALUES ($1, 'sending.campaignStats', $2, $3::jsonb, now()) \
     ON CONFLICT (id) DO UPDATE SET status = 'pending', attempts = 0, payload = excluded.payload, \
     available_at = excluded.available_at, lease_until = NULL, last_error = NULL \
     WHERE jobs.status IN ('completed', 'failed')",
);

/// api/src/core/states.ts setCampaignPacing over the locked row: `$3` the daily cap, `$4` autoPause and `$5`
/// rateShare when the request names them, `$6` whether the cap (and so the launch plan) stays.
static CAMPAIGN_PACING: Statement = Statement::write(
    "write_w3c_campaign_pacing",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::BOOL,
        Type::FLOAT8,
        Type::BOOL,
    ],
    "UPDATE sending_campaigns SET updated_at = now(), \
     pace_plan = CASE WHEN $6::bool THEN pace_plan END, \
     pace_first_batch = CASE WHEN $6::bool THEN pace_first_batch END, \
     pace_first_wait_minutes = CASE WHEN $6::bool THEN pace_first_wait_minutes END, \
     pace_per_day = CASE WHEN $6::bool THEN pace_per_day ELSE $3::int END, \
     auto_pause = coalesce($4::bool, auto_pause), rate_share = coalesce($5::float8, rate_share), \
     waiting_reason = NULL, waiting_until = NULL \
     WHERE workspace_id = $1 AND id = $2 AND state IN ('preparing', 'scheduled', 'sending', 'paused') RETURNING id",
);

/// api/src/sending/schemas.ts sharedConnection.
static SHARED_CONNECTION: Statement = Statement::write(
    "write_w3c_shared_connection",
    &[Type::TEXT],
    "SELECT 1 AS shared WHERE EXISTS (SELECT 1 FROM provider_connections WHERE workspace_id = $1 AND kind = 'shared')",
);

/// api/src/core/states.ts unscheduleCampaign.
static CAMPAIGN_UNSCHEDULE: Statement = Statement::write(
    "write_w3c_campaign_unschedule",
    &[Type::TEXT, Type::TEXT],
    "UPDATE sending_campaigns SET state = 'draft', updated_at = now(), review_id = NULL, error = NULL, total = 0, \
     prepared = 0, expanded = 0, canceled = 0, scheduled_at = NULL, paused_at = NULL, pause_reason = NULL, \
     health_checked_at = NULL, waiting_reason = NULL, waiting_until = NULL, window_started_at = NULL, \
     window_expanded = 0 \
     WHERE workspace_id = $1 AND id = $2 AND state IN ('preparing', 'scheduled', 'paused') \
     AND expanded = 0 AND scheduled_at IS NOT NULL RETURNING id",
);

/// api/src/core/states.ts rescheduleCampaign: `$3` `new Date(at).toISOString()`.
static CAMPAIGN_RESCHEDULE: Statement = Statement::write(
    "write_w3c_campaign_reschedule",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE sending_campaigns SET updated_at = now(), scheduled_at = $3::timestamptz \
     WHERE workspace_id = $1 AND id = $2 AND state IN ('preparing', 'scheduled', 'paused') \
     AND expanded = 0 AND scheduled_at IS NOT NULL RETURNING id",
);

/// draftAudience: how many of the lists `$2` the workspace has.
static LISTS_FOUND: Statement = Statement::write(
    "write_w3c_lists_found",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT count(*)::int AS found FROM audience_lists WHERE workspace_id = $1 AND id = ANY($2::text[])",
);

/// draftAudience: how many of the segments `$2` the workspace has.
static SEGMENTS_FOUND: Statement = Statement::write(
    "write_w3c_segments_found",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT count(*)::int AS found FROM audience_segments WHERE workspace_id = $1 AND id = ANY($2::text[])",
);

/// api/src/audience/topics.ts assertTopics for one topic.
static TOPIC_FOUND: Statement = Statement::write(
    "write_w3c_topic_found",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM audience_topics WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL",
);

/// api/src/sending/front-door.ts requiredNoticesAllowed.
static REQUIRED_NOTICES: Statement = Statement::write(
    "write_w3c_required_notices",
    &[Type::TEXT],
    "SELECT required_notices AS allowed FROM workspaces WHERE id = $1",
);

/// instantiateTemplate: findTemplate(db, workspaceId, templateId, true).
static TEMPLATE_SOURCE: Statement = Statement::write(
    "write_w3c_template_source",
    &[Type::TEXT, Type::TEXT],
    "SELECT published, published_revision, archived_at IS NOT NULL AS archived FROM campaign_templates \
     WHERE workspace_id = $1 AND id = $2 LIMIT 1 FOR UPDATE",
);

/// The template routes' findTemplate(db, workspaceId, id, true).
static TEMPLATE_LOCK: Statement = Statement::write(
    "write_w3c_template_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT revision, draft, archived_at IS NOT NULL AS archived FROM campaign_templates \
     WHERE workspace_id = $1 AND id = $2 LIMIT 1 FOR UPDATE",
);

/// api/src/sending/templates.ts assetRows(db, workspaceId, ids, true).
static ASSETS_LOCK: Statement = Statement::write(
    "write_w3c_assets_lock",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT id, size FROM template_assets WHERE workspace_id = $1 AND id = ANY($2::text[]) ORDER BY id FOR UPDATE",
);

/// replaceLinks, first: `$3` the stage whose links go.
static TEMPLATE_LINKS_DELETE: Statement = Statement::write(
    "write_w3c_template_links_delete",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "DELETE FROM template_asset_links WHERE workspace_id = $1 AND template_id = $2 AND stage = $3",
);

/// replaceLinks, second: `$3` the assets, `$4` the stage.
static TEMPLATE_LINKS_INSERT: Statement = Statement::write(
    "write_w3c_template_links_insert",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY, Type::TEXT],
    "INSERT INTO template_asset_links (workspace_id, template_id, asset_id, stage) \
     SELECT $1::text, $2::text, asset.id, $4::text FROM unnest($3::text[]) AS asset(id)",
);

/// updateCampaignTemplate: `$3` the draft, `$4` the next revision, `$5` `new Date().toISOString()`.
static TEMPLATE_UPDATE: Statement = Statement::write(
    "write_w3c_template_update",
    &[Type::TEXT, Type::TEXT, Type::JSONB, Type::INT4, Type::TEXT],
    concat!(
        "UPDATE campaign_templates SET draft = $3::jsonb, revision = $4, updated_at = $5::timestamptz \
         WHERE workspace_id = $1 AND id = $2 RETURNING ",
        template_item!()
    ),
);

/// publishCampaignTemplate over the locked row: its draft and revision become the published ones. `$3`
/// `new Date().toISOString()`.
static TEMPLATE_PUBLISH: Statement = Statement::write(
    "write_w3c_template_publish",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "UPDATE campaign_templates SET published = draft, published_revision = revision, \
         updated_at = $3::timestamptz WHERE workspace_id = $1 AND id = $2 RETURNING ",
        template_item!()
    ),
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GATE_CREATE,
        &GATE_UPDATE,
        &GATE_RESUME,
        &GATE_PUBLISH,
        &REGION_SETTINGS,
        &REGION_SHARE,
        &REGION_HINT,
        &CAMPAIGN_LOCK,
        &CAMPAIGN_INSERT,
        &RECEIPT_DEFAULTS,
        &CAMPAIGN_LINKS_DELETE,
        &CAMPAIGN_REVISE,
        &CAMPAIGN_ARCHIVE,
        &CAMPAIGN_CANCEL,
        &CANCEL_PAGE,
        &IN_FLIGHT,
        &CAMPAIGN_PAUSE,
        &CAMPAIGN_RESUME,
        &CLEAR_PROBE,
        &RESTRICT_DELIVERED,
        &RUN_QUEUE,
        &RUN_RETIRE,
        &RUN_WAKE,
        &STATS_QUEUE,
        &CAMPAIGN_PACING,
        &SHARED_CONNECTION,
        &CAMPAIGN_UNSCHEDULE,
        &CAMPAIGN_RESCHEDULE,
        &LISTS_FOUND,
        &SEGMENTS_FOUND,
        &TOPIC_FOUND,
        &REQUIRED_NOTICES,
        &TEMPLATE_SOURCE,
        &TEMPLATE_LOCK,
        &ASSETS_LOCK,
        &TEMPLATE_LINKS_DELETE,
        &TEMPLATE_LINKS_INSERT,
        &TEMPLATE_UPDATE,
        &TEMPLATE_PUBLISH,
    ]
}
// ---------- commands ----------

/// `AudienceSpec.partial({ listId: true })`.
#[derive(Default)]
struct Audience {
    list_id: Option<String>,
    segment_id: Option<String>,
    exclude_list_ids: Option<Vec<String>>,
    exclude_segment_ids: Option<Vec<String>>,
    /// `property`, then `values`.
    priority: Option<(String, Vec<String>)>,
}

impl Audience {
    fn value(&self) -> Value {
        let mut out = Map::new();
        if let Some(id) = &self.list_id {
            out.insert("listId".to_owned(), json!(id));
        }
        if let Some(id) = &self.segment_id {
            out.insert("segmentId".to_owned(), json!(id));
        }
        if let Some(ids) = &self.exclude_list_ids {
            out.insert("excludeListIds".to_owned(), json!(ids));
        }
        if let Some(ids) = &self.exclude_segment_ids {
            out.insert("excludeSegmentIds".to_owned(), json!(ids));
        }
        if let Some((property, values)) = &self.priority {
            out.insert(
                "priority".to_owned(),
                json!({ "property": property, "values": values }),
            );
        }
        Value::Object(out)
    }

    fn lists(&self) -> Vec<&str> {
        self.list_id
            .iter()
            .chain(self.exclude_list_ids.iter().flatten())
            .map(String::as_str)
            .collect()
    }

    fn segments(&self) -> Vec<&str> {
        self.segment_id
            .iter()
            .chain(self.exclude_segment_ids.iter().flatten())
            .map(String::as_str)
            .collect()
    }
}

/// A member of the template's published draft createCampaign starts from, when it has one that isn't null.
fn inherited<'a>(source: Option<&'a Map<String, Value>>, name: &str) -> Option<&'a Value> {
    source
        .and_then(|draft| draft.get(name))
        .filter(|value| !value.is_null())
}

/// `input.x ?? source?.draft.x`, kept when it is truthy.
fn either(own: Option<&String>, source: Option<&Map<String, Value>>, name: &str) -> Option<Value> {
    own.map(|text| json!(text))
        .or_else(|| inherited(source, name).cloned())
        .filter(truthy)
}

/// `CampaignInput` as Zod reads it, before its defaults.
pub(crate) struct DraftInput {
    name: String,
    from: String,
    from_name: Option<String>,
    preview_text: Option<String>,
    reply_to: Vec<String>,
    region: Option<String>,
    region_pinned: Option<bool>,
    subject: String,
    tracking: Option<bool>,
    audience: Audience,
    defaults: Map<String, Value>,
    topic_id: Option<String>,
    required_notice: Option<bool>,
    /// The request names `html`, which is then empty: html with content is TypeScript's (assertBlockContent).
    html: bool,
}

impl DraftInput {
    /// The members every one of the three shapes below starts from.
    fn base(&self) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("name".to_owned(), json!(self.name));
        out.insert("from".to_owned(), json!(self.from));
        out.insert("attachments".to_owned(), json!([]));
        out.insert("audience".to_owned(), self.audience.value());
        out.insert("defaults".to_owned(), Value::Object(self.defaults.clone()));
        if let Some(topic) = &self.topic_id {
            out.insert("topicId".to_owned(), json!(topic));
        }
        out
    }

    /// `c.req.valid('json')` of createCampaign, which its Idempotency-Key is hashed over.
    fn parsed(&self, template_id: Option<&str>) -> Value {
        let mut out = self.base();
        if let Some(name) = &self.from_name {
            out.insert("fromName".to_owned(), json!(name));
        }
        if let Some(text) = &self.preview_text {
            out.insert("previewText".to_owned(), json!(text));
        }
        out.insert("replyTo".to_owned(), json!(self.reply_to));
        if let Some(region) = &self.region {
            out.insert("region".to_owned(), json!(region));
        }
        if let Some(pinned) = self.region_pinned {
            out.insert("regionPinned".to_owned(), json!(pinned));
        }
        out.insert("subject".to_owned(), json!(self.subject));
        if let Some(tracking) = self.tracking {
            out.insert("tracking".to_owned(), json!(tracking));
        }
        if let Some(notice) = self.required_notice {
            out.insert("requiredNotice".to_owned(), json!(notice));
        }
        if self.html {
            out.insert("html".to_owned(), json!(""));
        }
        if let Some(template) = template_id {
            out.insert("templateId".to_owned(), json!(template));
        }
        Value::Object(out)
    }

    /// createCampaign's draft: the request over the template's published draft (`source`), a member that is empty
    /// either way left out.
    fn created(
        &self,
        source: Option<&Map<String, Value>>,
        region: String,
        pinned: Option<bool>,
    ) -> Value {
        let mut out = self.base();
        if let Some(name) = either(self.from_name.as_ref(), source, "fromName") {
            out.insert("fromName".to_owned(), name);
        }
        if let Some(text) = either(self.preview_text.as_ref(), source, "previewText") {
            out.insert("previewText".to_owned(), text);
        }
        let reply_to = if self.reply_to.is_empty() {
            inherited(source, "replyTo")
                .cloned()
                .unwrap_or_else(|| json!([]))
        } else {
            json!(self.reply_to)
        };
        out.insert("replyTo".to_owned(), reply_to);
        out.insert("region".to_owned(), json!(region));
        if let Some(pinned) = pinned {
            out.insert("regionPinned".to_owned(), json!(pinned));
        }
        let subject = if self.subject.is_empty() {
            inherited(source, "subject")
                .filter(|value| truthy(value))
                .cloned()
                .unwrap_or_else(|| json!(""))
        } else {
            json!(self.subject)
        };
        out.insert("subject".to_owned(), subject);
        out.insert("tracking".to_owned(), json!(self.tracking.unwrap_or(true)));
        // The request's html is empty when it names one, and `'' ?? source` is that empty string.
        let html = if self.html {
            None
        } else {
            inherited(source, "html")
        };
        if let Some(html) = html.filter(|value| truthy(value)) {
            out.insert("html".to_owned(), html.clone());
        }
        if let Some(url) = inherited(source, "unsubscribePageUrl").filter(|value| truthy(value)) {
            out.insert("unsubscribePageUrl".to_owned(), url.clone());
        }
        if self.required_notice == Some(true) {
            out.insert("requiredNotice".to_owned(), json!(true));
        }
        Value::Object(out)
    }

    /// updateCampaign's draft: `{ ...input.draft, ...draftRegion }`, where outside regional sending the pin stays as
    /// the stored draft has it.
    fn revised(&self, region: String, pinned: Option<&Value>) -> Value {
        let mut out = self.base();
        if let Some(name) = &self.from_name {
            out.insert("fromName".to_owned(), json!(name));
        }
        if let Some(text) = &self.preview_text {
            out.insert("previewText".to_owned(), json!(text));
        }
        out.insert("replyTo".to_owned(), json!(self.reply_to));
        out.insert("region".to_owned(), json!(region));
        if let Some(pinned) = pinned {
            out.insert("regionPinned".to_owned(), pinned.clone());
        }
        out.insert("subject".to_owned(), json!(self.subject));
        out.insert("tracking".to_owned(), json!(self.tracking.unwrap_or(true)));
        if let Some(notice) = self.required_notice {
            out.insert("requiredNotice".to_owned(), json!(notice));
        }
        if self.html {
            out.insert("html".to_owned(), json!(""));
        }
        Value::Object(out)
    }
}

/// createCampaign's Idempotency-Key and `requestHash` of its parsed body.
struct Keyed {
    key: String,
    hash: String,
}

pub(crate) struct Create {
    draft: DraftInput,
    template_id: Option<String>,
    idempotency: Option<Keyed>,
}

/// setCampaignPacing's `perDay`.
#[derive(Clone, Copy)]
pub(crate) enum PerDay {
    /// Not named: the cap, and a launch plan's batches, stay.
    Keep,
    /// `null`: no cap.
    Unlimited,
    Cap(i32),
}

/// A delivery control (api/src/sending/schemas.ts controlCampaign).
pub(crate) enum Change {
    Pause,
    Resume,
    Pacing {
        per_day: PerDay,
        auto_pause: Option<bool>,
        rate_share: Option<f64>,
    },
    Unschedule,
    /// `Date.parse(scheduledAt)`.
    Reschedule(i64),
}

pub(crate) enum Command {
    Create(Box<Create>),
    Update {
        id: String,
        revision: i64,
        draft: Box<DraftInput>,
    },
    Archive {
        id: String,
        archived: bool,
    },
    Cancel {
        id: String,
        idempotency: Option<String>,
    },
    Control {
        id: String,
        change: Change,
    },
    UpdateTemplate {
        id: String,
        revision: i64,
        /// `TemplateDraftSchema`'s output.
        draft: Value,
        assets: Vec<String>,
    },
    PublishTemplate {
        id: String,
        revision: i64,
    },
}

// ---------- request bodies ----------

const DRAFT_MEMBERS: [&str; 15] = [
    "name",
    "from",
    "fromName",
    "previewText",
    "replyTo",
    "region",
    "regionPinned",
    "subject",
    "attachments",
    "tracking",
    "audience",
    "defaults",
    "topicId",
    "requiredNotice",
    "html",
];

const CREATE_MEMBERS: [&str; 16] = [
    "name",
    "from",
    "fromName",
    "previewText",
    "replyTo",
    "region",
    "regionPinned",
    "subject",
    "attachments",
    "tracking",
    "audience",
    "defaults",
    "topicId",
    "requiredNotice",
    "html",
    "templateId",
];

/// The body as `JSON.parse` reads it, when it is an object. Text holding U+0000 is TypeScript's to refuse
/// (Postgres does, 22021 or 22P05).
fn json_body(body: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(body).ok()?;
    (value.is_object() && !value_has_nul(&value)).then_some(value)
}

/// A strict object's members: nothing for a name the schema doesn't list. `unsubscribePageUrl` is on no list here
/// (its URL rules are TypeScript's), so a body naming it is left to TypeScript.
fn members<'a>(value: &'a Value, allowed: &[&str]) -> Option<&'a Map<String, Value>> {
    let members = value.as_object()?;
    members
        .keys()
        .all(|name| allowed.contains(&name.as_str()))
        .then_some(members)
}

/// `z.string().trim()`. `writes::js_trim` also cuts U+0085, which JavaScript's `trim` keeps, so text holding
/// one is left to TypeScript.
fn zod_trim(text: &str) -> Option<&str> {
    (!text.contains('\u{85}')).then(|| js_trim(text))
}

/// An optional string member: `Some(None)` when the body doesn't name it, nothing when it isn't a string.
fn text<'a>(fields: &'a Map<String, Value>, name: &str) -> Option<Option<&'a str>> {
    match fields.get(name) {
        None => Some(None),
        Some(value) => value.as_str().map(Some),
    }
}

/// An optional boolean member, as `text`.
fn flag(fields: &Map<String, Value>, name: &str) -> Option<Option<bool>> {
    match fields.get(name) {
        None => Some(None),
        Some(value) => value.as_bool().map(Some),
    }
}

/// `z.string().min(min).max(max)`.
fn sized(text: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&js_len(text))
}

/// api/src/sending/outbound-content.ts mailAddress. `writes::is_valid_mail_address` also takes a local part that
/// ends in an apostrophe, which the pattern does not.
fn address(text: &str) -> bool {
    is_valid_mail_address(text)
        && !text
            .split('@')
            .next()
            .is_some_and(|local| local.ends_with('\''))
}

/// `z.array(Address).max(10).default([])`.
fn addresses(value: Option<&Value>) -> Option<Vec<String>> {
    let Some(value) = value else {
        return Some(Vec::new());
    };
    let items = value.as_array()?;
    if items.len() > 10 {
        return None;
    }
    items
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|text| address(text))
                .map(str::to_owned)
        })
        .collect()
}

/// An optional `z.array(z.string().min(1).max(120)).max(20)`.
fn id_list(fields: &Map<String, Value>, name: &str) -> Option<Option<Vec<String>>> {
    let Some(value) = fields.get(name) else {
        return Some(None);
    };
    let items = value.as_array()?;
    if items.len() > 20 {
        return None;
    }
    items
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|id| sized(id, 1, 120))
                .map(str::to_owned)
        })
        .collect::<Option<Vec<String>>>()
        .map(Some)
}

/// An optional `z.string().min(1).max(120)`.
fn optional_id(fields: &Map<String, Value>, name: &str) -> Option<Option<String>> {
    match text(fields, name)? {
        None => Some(None),
        Some(id) => sized(id, 1, 120).then(|| Some(id.to_owned())),
    }
}

/// `prefix` and 32 lowercase hexadecimal digits (`/^tpl_[0-9a-f]{32}$/`, `/^tasset_[0-9a-f]{32}$/`).
fn prefixed_hex(text: &str, prefix: &str) -> bool {
    text.strip_prefix(prefix).is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// `z.number().int()` written as an integer: 1.0, 1e2 and -0 are numbers JavaScript reads as integers too, and are
/// left to TypeScript.
fn safe_integer(value: &Value) -> Option<i64> {
    let number = value.as_i64()?;
    (-SAFE_INTEGER..=SAFE_INTEGER)
        .contains(&number)
        .then_some(number)
}

/// `z.number().int().positive()`.
fn revision(value: Option<&Value>) -> Option<i64> {
    safe_integer(value?).filter(|revision| *revision > 0)
}

/// `Subject`, or the empty one a draft may have: at most 998 characters and no line break.
fn subject(fields: &Map<String, Value>) -> Option<String> {
    let subject = text(fields, "subject")?.unwrap_or("");
    (sized(subject, 0, 998) && !subject.contains(['\r', '\n'])).then(|| subject.to_owned())
}

/// `DraftAudience`.
fn audience(value: Option<&Value>) -> Option<Audience> {
    let Some(value) = value else {
        return Some(Audience::default());
    };
    let fields = members(
        value,
        &[
            "listId",
            "segmentId",
            "excludeListIds",
            "excludeSegmentIds",
            "priority",
        ],
    )?;
    let priority = match fields.get("priority") {
        None => None,
        Some(value) => {
            let fields = members(value, &["property", "values"])?;
            let property = fields.get("property")?.as_str()?;
            let named = property
                .bytes()
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic())
                && property.len() <= 80
                && property
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
            let values = fields.get("values")?.as_array()?;
            if !named || !(1..=20).contains(&values.len()) {
                return None;
            }
            let values = values
                .iter()
                .map(|item| {
                    item.as_str()
                        .filter(|text| sized(text, 0, 200))
                        .map(str::to_owned)
                })
                .collect::<Option<Vec<String>>>()?;
            Some((property.to_owned(), values))
        }
    };
    Some(Audience {
        list_id: optional_id(fields, "listId")?,
        segment_id: optional_id(fields, "segmentId")?,
        exclude_list_ids: id_list(fields, "excludeListIds")?,
        exclude_segment_ids: id_list(fields, "excludeSegmentIds")?,
        priority,
    })
}

/// `Data`: at most 100 members named in at most 120 characters, each a string, a number, a boolean or null. The
/// body's 64 KiB bounds its JSON. A number that is not written as a safe integer is left to TypeScript (JavaScript
/// reads and writes it as a double), as is `__proto__`, which `JSON.parse` keeps and Zod's record does not.
fn defaults(value: Option<&Value>) -> Option<Map<String, Value>> {
    let Some(value) = value else {
        return Some(Map::new());
    };
    let members = value.as_object()?;
    if members.len() > 100 {
        return None;
    }
    for (name, member) in members {
        if js_len(name) > 120 || name == "__proto__" {
            return None;
        }
        match member {
            Value::Null | Value::Bool(_) | Value::String(_) => {}
            Value::Number(_) => {
                safe_integer(member)?;
            }
            Value::Array(_) | Value::Object(_) => return None,
        }
    }
    Some(members.clone())
}

/// `CampaignInput`'s members, for what this module answers of them.
fn draft_input(fields: &Map<String, Value>) -> Option<DraftInput> {
    let name = zod_trim(fields.get("name")?.as_str()?)?;
    let from = text(fields, "from")?.unwrap_or("");
    let from_name = text(fields, "fromName")?;
    let preview_text = text(fields, "previewText")?;
    let region = text(fields, "region")?;
    // `Region` is 1 to 40 characters; past the 32 an AWS region's pattern allows, TypeScript says which refusal.
    let valid = sized(name, 1, 200)
        && (from.is_empty() || address(from))
        && from_name.is_none_or(is_ascii_sender_display_name)
        && preview_text.is_none_or(|text| sized(text, 0, 200))
        && region.is_none_or(|region| region.is_ascii() && (1..=32).contains(&region.len()));
    if !valid {
        return None;
    }
    // A draft that names attachments is TypeScript's: its refusals name the attachment's place in the list.
    match fields.get("attachments") {
        None => {}
        Some(Value::Array(items)) if items.is_empty() => {}
        Some(_) => return None,
    }
    let html = match text(fields, "html")? {
        None => false,
        Some("") => true,
        Some(_) => return None,
    };
    Some(DraftInput {
        name: name.to_owned(),
        from: from.to_owned(),
        from_name: from_name.map(str::to_owned),
        preview_text: preview_text.map(str::to_owned),
        reply_to: addresses(fields.get("replyTo"))?,
        region: region.map(str::to_owned),
        region_pinned: flag(fields, "regionPinned")?,
        subject: subject(fields)?,
        tracking: flag(fields, "tracking")?,
        audience: audience(fields.get("audience"))?,
        defaults: defaults(fields.get("defaults"))?,
        topic_id: optional_id(fields, "topicId")?,
        required_notice: flag(fields, "requiredNotice")?,
        html,
    })
}

/// `CampaignCreate`.
fn create(body: &[u8], idempotency_key: Option<&str>) -> Option<Command> {
    let raw = json_body(body)?;
    let fields = members(&raw, &CREATE_MEMBERS)?;
    let draft = draft_input(fields)?;
    let template_id = text(fields, "templateId")?;
    if template_id.is_some_and(|id| !prefixed_hex(id, "tpl_")) {
        return None;
    }
    let idempotency = match idempotency_key {
        None => None,
        Some(key) => Some(Keyed {
            key: valid_idempotency_key(key).then(|| key.to_owned())?,
            hash: request_hash(&draft.parsed(template_id))?,
        }),
    };
    Some(Command::Create(Box::new(Create {
        draft,
        template_id: template_id.map(str::to_owned),
        idempotency,
    })))
}

/// `CampaignUpdate`. Hosted, the route records the agent's visit in the campaign's room, which is TypeScript's.
fn update(id: String, body: &[u8], settings: &Owned) -> Option<Command> {
    if settings.multi_tenant {
        return None;
    }
    let raw = json_body(body)?;
    let fields = members(&raw, &["revision", "draft"])?;
    Some(Command::Update {
        id,
        revision: revision(fields.get("revision"))?,
        draft: Box::new(draft_input(members(fields.get("draft")?, &DRAFT_MEMBERS)?)?),
    })
}

/// `z.object({}).strict()`.
fn empty_object(body: &[u8]) -> Option<()> {
    json_body(body)?.as_object()?.is_empty().then_some(())
}

/// Whether every number the body writes is one `serde_json` reads to the double `JSON.parse` does: at most 15
/// characters and no exponent.
fn plain_numbers(body: &[u8]) -> bool {
    let (mut quoted, mut escaped, mut run) = (false, false, 0_usize);
    for &byte in body {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
            continue;
        }
        let numeric = if run == 0 {
            byte == b'-' || byte.is_ascii_digit()
        } else {
            byte.is_ascii_digit() || matches!(byte, b'.' | b'e' | b'E' | b'+' | b'-')
        };
        if !numeric {
            run = 0;
            quoted = byte == b'"';
            continue;
        }
        run += 1;
        if run > 15 || matches!(byte, b'e' | b'E') {
            return false;
        }
    }
    true
}

/// setCampaignPacing's body: `perDay` an integer from 100 to 10,000,000 or null, `autoPause` a boolean, `rateShare`
/// from 0.05 to 1.
fn pacing(body: &[u8]) -> Option<Change> {
    if !plain_numbers(body) {
        return None;
    }
    let raw = json_body(body)?;
    let fields = members(&raw, &["perDay", "autoPause", "rateShare"])?;
    let per_day = match fields.get("perDay") {
        None => PerDay::Keep,
        Some(Value::Null) => PerDay::Unlimited,
        Some(value) => {
            let cap = safe_integer(value).filter(|cap| (100..=10_000_000).contains(cap))?;
            PerDay::Cap(i32::try_from(cap).ok()?)
        }
    };
    let rate_share = match fields.get("rateShare") {
        None => None,
        Some(value) => Some(
            value
                .as_f64()
                .filter(|share| (0.05..=1.0).contains(share))?,
        ),
    };
    Some(Change::Pacing {
        per_day,
        auto_pause: flag(fields, "autoPause")?,
        rate_share,
    })
}

/// rescheduleCampaign's body: `scheduledAt`, here a UTC time written to the second or the millisecond. Zod also
/// takes an offset and other precisions, which `Date.parse` is left to read.
fn reschedule(body: &[u8]) -> Option<Change> {
    let raw = json_body(body)?;
    let at = members(&raw, &["scheduledAt"])?
        .get("scheduledAt")?
        .as_str()?;
    if !matches!(at.len(), 20 | 24) || !is_iso_datetime_z(at) {
        return None;
    }
    clock::ms_from_iso(at).map(Change::Reschedule)
}

/// `TemplateUpdate`. Html with content is TypeScript's (assertContent).
fn template_update(id: String, body: &[u8]) -> Option<Command> {
    let raw = json_body(body)?;
    let fields = members(&raw, &["revision", "draft"])?;
    let revision = revision(fields.get("revision"))?;
    let fields = members(
        fields.get("draft")?,
        &[
            "name",
            "description",
            "subject",
            "previewText",
            "fromName",
            "replyTo",
            "html",
            "attachments",
        ],
    )?;
    let name = zod_trim(fields.get("name")?.as_str()?)?;
    let description = zod_trim(text(fields, "description")?.unwrap_or(""))?;
    let preview_text = text(fields, "previewText")?;
    let from_name = text(fields, "fromName")?;
    let valid = sized(name, 1, 200)
        && sized(description, 0, 500)
        && preview_text.is_none_or(|text| sized(text, 0, 200))
        && from_name.is_none_or(is_ascii_sender_display_name);
    if !valid {
        return None;
    }
    let html = match text(fields, "html")? {
        None => false,
        Some("") => true,
        Some(_) => return None,
    };
    let assets = match fields.get("attachments") {
        None => Vec::new(),
        Some(value) => {
            let items = value.as_array()?;
            if items.len() > MAX_ATTACHMENTS {
                return None;
            }
            items
                .iter()
                .map(|item| {
                    item.as_str()
                        .filter(|id| prefixed_hex(id, "tasset_"))
                        .map(str::to_owned)
                })
                .collect::<Option<Vec<String>>>()?
        }
    };
    let mut draft = Map::new();
    draft.insert("name".to_owned(), json!(name));
    draft.insert("description".to_owned(), json!(description));
    draft.insert("subject".to_owned(), json!(subject(fields)?));
    if let Some(text) = preview_text {
        draft.insert("previewText".to_owned(), json!(text));
    }
    if let Some(name) = from_name {
        draft.insert("fromName".to_owned(), json!(name));
    }
    draft.insert(
        "replyTo".to_owned(),
        json!(addresses(fields.get("replyTo"))?),
    );
    if html {
        draft.insert("html".to_owned(), json!(""));
    }
    draft.insert("attachments".to_owned(), json!(assets));
    Some(Command::UpdateTemplate {
        id,
        revision,
        draft: Value::Object(draft),
        assets,
    })
}

/// Whether Hosted regional sending names regions by claim (api/src/domains/claims.ts regionalSending).
fn regional(settings: &Owned) -> bool {
    settings.multi_tenant && settings.regional_sending == Some(true)
}

pub(crate) fn prepare(
    target: CampaignsLifecycleTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    settings: &Owned,
) -> Option<Command> {
    use CampaignsLifecycleTarget as Target;
    // Only createCampaign and cancelCampaign read the header themselves; on the others it is the create
    // middleware's (app.ts authenticatedCreates).
    let keyed = matches!(target, Target::CreateCampaign | Target::CancelCampaign(_));
    if idempotency_key.is_some() && !keyed {
        return None;
    }
    // unscheduleCampaign and rescheduleCampaign run without the installation's stored regions: draftSender reads
    // DEFAULT_SES_REGION.
    let fixed_region = regional(settings) || settings.default_ses_region.is_some();
    let control = |id: String, change: Change| Command::Control { id, change };
    match target {
        Target::CreateCampaign => create(body, idempotency_key),
        Target::UpdateCampaign(id) => update(id, body, settings),
        Target::SetCampaignArchived(id) => {
            let raw = json_body(body)?;
            let archived = members(&raw, &["archived"])?.get("archived")?.as_bool()?;
            Some(Command::Archive { id, archived })
        }
        Target::CancelCampaign(id) => {
            let idempotency = match idempotency_key {
                None => None,
                Some(key) => Some(valid_idempotency_key(key).then(|| key.to_owned())?),
            };
            body.is_empty()
                .then_some(Command::Cancel { id, idempotency })
        }
        Target::PauseCampaign(id) => empty_object(body).map(|()| control(id, Change::Pause)),
        Target::ResumeCampaign(id) => empty_object(body).map(|()| control(id, Change::Resume)),
        Target::SetCampaignPacing(id) => pacing(body).map(|change| control(id, change)),
        Target::UnscheduleCampaign(id) => {
            if !fixed_region {
                return None;
            }
            empty_object(body).map(|()| control(id, Change::Unschedule))
        }
        Target::RescheduleCampaign(id) => {
            if !fixed_region {
                return None;
            }
            reschedule(body).map(|change| control(id, change))
        }
        Target::UpdateCampaignTemplate(id) => template_update(id, body),
        Target::PublishCampaignTemplate(id) => {
            let raw = json_body(body)?;
            let revision = revision(members(&raw, &["revision"])?.get("revision"))?;
            Some(Command::PublishTemplate { id, revision })
        }
    }
}
// ---------- shared pieces ----------

/// Ends a write: commits what `$ran` did and hands the connection back, or rolls it back (which also releases an
/// Idempotency-Key claimed inside it). A connection whose rollback did not finish is closed, not reused.
macro_rules! settled {
    ($conn:ident, $tx:ident, $ran:expr) => {
        match $ran {
            Ok(done) => {
                $tx.commit().await?;
                $conn.recycle();
                Ok(done)
            }
            Err(failure) => {
                if $tx.rollback().await {
                    $conn.recycle();
                }
                Err(failure)
            }
        }
    };
}

fn invalid(code: &'static str, message: impl Into<String>, field: &'static str) -> Failure {
    let mut failure = Failure::new(StatusCode::UNPROCESSABLE_ENTITY, code, message);
    failure.field = Some(field);
    failure
}

fn conflict(code: &'static str, message: &'static str) -> Failure {
    Failure::new(StatusCode::CONFLICT, code, message)
}

/// What the key's gate left to TypeScript and a concurrent change brought back after the key was charged: the
/// write is rolled back and the caller retries, as after any conflicting change (core/errors.ts DATABASE_CONFLICT).
fn raced() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
    .retry("1")
}

/// JavaScript's `Boolean(value)` of a JSON value.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// `Number.prototype.toLocaleString('en-US')` of an integer.
fn en_us(number: i64) -> String {
    let digits = number.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if number < 0 {
        out.push('-');
    }
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// The regions `region(runtime, …)` accepts (api/src/core/ses.ts), the default first.
struct Regions {
    default: String,
    known: Vec<String>,
}

/// app.ts `regions` (withRegionSettings), which runs before the handler asks for the key's permission: the
/// installation's stored default and enabled regions.
async fn installed_regions(db: &Database, workspace: &str) -> Result<Regions, Failure> {
    let rows = db.query(&REGION_SETTINGS, &[&workspace]).await?;
    let Some(row) = rows.first() else {
        return Err(region_settings_missing());
    };
    let default: String = column(row, "default_region")?;
    let enabled: Value = column(row, "enabled_regions")?;
    let mut known = vec![default.clone()];
    known.extend(
        enabled
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned),
    );
    Ok(Regions { default, known })
}

/// A route without that middleware: `config.regions` is DEFAULT_SES_REGION alone.
fn configured_regions(settings: &Owned) -> Regions {
    Regions {
        default: settings.default_ses_region.clone().unwrap_or_default(),
        known: settings.default_ses_region.iter().cloned().collect(),
    }
}

/// api/src/ses/region-state.ts assertRegionEnabled: the region, or the installation's default, when it is enabled.
async fn region_enabled(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    region: Option<&str>,
) -> Result<String, Failure> {
    let rows = tx
        .query(&REGION_SHARE, &[&workspace])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(region_settings_missing());
    };
    let default: String = column(row, "default_region")?;
    let enabled: Value = column(row, "enabled_regions")?;
    let selected = region.unwrap_or(&default);
    let listed = enabled
        .as_array()
        .is_some_and(|regions| regions.iter().any(|known| known.as_str() == Some(selected)));
    if !listed {
        return Err(invalid(
            "REGION_NOT_CONFIGURED",
            "The requested SES region is not enabled.",
            "region",
        ));
    }
    Ok(selected.to_owned())
}

/// api/src/sending/schemas.ts draftRegion for a new draft: its region, and whether the request pinned it.
async fn created_region(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    workspace: &str,
    input: &DraftInput,
    regions: &Regions,
) -> Result<(String, Option<bool>), Failure> {
    if !regional(settings) {
        let region = region_enabled(tx, workspace, input.region.as_deref()).await?;
        return Ok((region, None));
    }
    let fallback = regions.default.as_str();
    if input.region_pinned.unwrap_or(input.region.is_some()) {
        let selected = input.region.as_deref().unwrap_or(fallback);
        if !is_region_name(selected) {
            return Err(invalid(
                "INVALID_REGION",
                "Use a valid AWS region.",
                "region",
            ));
        }
        return Ok((selected.to_owned(), Some(true)));
    }
    // The closest claim's bound region is a hint, not send authorization.
    let host = input
        .from
        .split('@')
        .nth(1)
        .map(str::to_ascii_lowercase)
        .filter(|host| !host.is_empty());
    let hint: Option<String> = match host {
        None => None,
        Some(host) => {
            let rows = tx
                .query(&REGION_HINT, &[&workspace, &host])
                .await
                .map_err(map_db_error)?;
            match rows.first() {
                Some(row) => column(row, "region")?,
                None => None,
            }
        }
    };
    let region = hint
        .filter(|hint| !hint.is_empty())
        .unwrap_or_else(|| fallback.to_owned());
    Ok((region, Some(false)))
}

/// api/src/core/errors.ts denied for SENDER_DOMAIN_FORBIDDEN on a draft's From.
fn sender_domain_forbidden(message: String, required: &'static Required) -> Failure {
    let mut failure = Failure::new(StatusCode::FORBIDDEN, "SENDER_DOMAIN_FORBIDDEN", message);
    failure.field = Some("from");
    failure.required = Some(required);
    failure
}

/// api/src/sending/schemas.ts draftSender: the draft's region is one the installation has, and its From is one the
/// key may send from. Every campaign this module answers with a key limited to sender domains (setCampaignArchived
/// alone) passed campaignWhere, a draft from one of them with no audience, so those refusals stand here only as
/// TypeScript orders them.
fn draft_sender(
    settings: &Owned,
    key: &AuthenticatedKey,
    draft: &Value,
    regions: &Regions,
) -> Result<(), Failure> {
    if !regional(settings) {
        let configured = draft
            .get("region")
            .and_then(Value::as_str)
            .is_some_and(|region| regions.known.iter().any(|known| known == region));
        if !configured {
            return Err(invalid(
                "REGION_NOT_CONFIGURED",
                "The requested region is not configured for this deployment.",
                "region",
            ));
        }
    }
    let restricted = !key.row.domains.is_empty();
    let from = match draft.get("from") {
        None | Some(Value::Null) => "",
        Some(Value::String(from)) => from.as_str(),
        // Nothing but a string is ever stored; TypeScript would fail on anything else.
        Some(_) => return Err(Failure::internal()),
    };
    if from.is_empty() {
        if restricted {
            return Err(sender_domain_forbidden(
                "A domain-restricted key must supply a From address on one of its domains. Needs Send email on the whole workspace."
                    .to_owned(),
                &SEND_EMAIL_ON_WORKSPACE,
            ));
        }
        return Ok(());
    }
    // `from.split('@')[1]!.toLowerCase()` throws on an address with no @.
    let domain = from
        .split('@')
        .nth(1)
        .ok_or_else(Failure::internal)?
        .to_lowercase();
    if !auth::sender_domain_allowed(&key.row.domains, &domain) {
        return Err(sender_domain_forbidden(
            format!(
                "This API key cannot send from this domain or its parent domain. Needs Send email for {domain}."
            ),
            &SEND_EMAIL_ON,
        ));
    }
    Ok(())
}

/// A campaign as findCampaign(db, a, id, true) holds it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Locked {
    draft: Value,
    state: String,
    revision: i64,
    total: i64,
    prepared: i64,
    expanded: i64,
    archived: bool,
    scheduled_at: Option<String>,
    quarantines: i64,
    pause_reason: Option<Value>,
    error: Option<Value>,
    request_id: Option<String>,
    ramp_required_cap: Option<i64>,
    consent: Option<Value>,
}

impl Locked {
    /// api/src/core/states.ts CAMPAIGN_ACTIVE.
    fn active(&self) -> bool {
        matches!(
            self.state.as_str(),
            "preparing" | "scheduled" | "sending" | "paused"
        )
    }

    /// api/src/core/states.ts campaignResumable.
    fn resumable(&self) -> bool {
        self.state == "paused" || (self.state == "failed" && self.expanded > 0)
    }

    /// `code` of the pause reason or the error, `''` where there is none.
    fn code(reason: Option<&Value>) -> &str {
        reason
            .and_then(|reason| reason.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("")
    }

    /// api/src/core/states.ts runningState.
    fn running_state(&self) -> &'static str {
        if self.total <= 0 || self.prepared < self.total {
            return "preparing";
        }
        let later = self
            .scheduled_at
            .as_deref()
            .and_then(clock::ms_from_iso)
            .is_some_and(|at| at > clock::unix_ms());
        if later { "scheduled" } else { "sending" }
    }

    /// queueCampaignRun's payload: a fresh run token each time, which the job runner fences its completion on.
    fn run_payload(&self, id: &str) -> Value {
        let mut payload = Map::new();
        payload.insert("campaignId".to_owned(), json!(id));
        if let Some(request) = self.request_id.as_deref().filter(|id| !id.is_empty()) {
            payload.insert("requestId".to_owned(), json!(request));
        }
        payload.insert("run".to_owned(), json!(new_id("run")));
        Value::Object(payload)
    }
}

async fn lock_campaign(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<Locked, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&CAMPAIGN_LOCK, &[&workspace, &id, &Json(&key.row.domains)])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("Campaign"));
    };
    let Json(campaign) = column::<Json<Locked>>(row, "item")?;
    Ok(campaign)
}

/// api/src/campaigns/views.ts editable at `revision`.
fn editable(campaign: &Locked, revision: i64) -> Result<(), Failure> {
    if campaign.archived {
        return Err(conflict(
            "CAMPAIGN_ARCHIVED",
            "Restore this campaign before editing, reviewing or sending it.",
        ));
    }
    if campaign.revision != revision {
        return Err(conflict(
            "STALE_CAMPAIGN_REVISION",
            "The campaign has changed; fetch it and review again.",
        ));
    }
    if campaign.state == "draft" || (campaign.state == "failed" && campaign.expanded == 0) {
        return Ok(());
    }
    Err(conflict(
        "CAMPAIGN_LOCKED",
        if campaign.state == "failed" {
            "This campaign already released recipients; resume or cancel it instead of changing it."
        } else {
            "Only drafts and failed campaigns that released nothing may be changed."
        },
    ))
}

/// What a stored audience names under `single` and in the list `many`.
fn stored_ids<'a>(stored: Option<&'a Value>, single: &str, many: &str) -> Vec<&'a str> {
    let mut ids = Vec::new();
    if let Some(stored) = stored {
        ids.extend(stored.get(single).and_then(Value::as_str));
        if let Some(items) = stored.get(many).and_then(Value::as_array) {
            ids.extend(items.iter().filter_map(Value::as_str));
        }
    }
    ids
}

/// The IDs of `now` the stored draft did not name, each once.
fn added(now: &[&str], before: &[&str]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for id in now {
        if !before.contains(id) && !ids.iter().any(|seen| seen == id) {
            ids.push((*id).to_owned());
        }
    }
    ids
}

/// api/src/sending/schemas.ts draftAudience: the lists and segments a draft newly names are this workspace's.
/// Those the stored draft already names pass unchecked, since a draft outlives a deleted list.
async fn draft_audience(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    audience: &Audience,
    stored: Option<&Value>,
) -> Result<(), Failure> {
    // `stored.listId` of a stored null throws.
    if stored.is_some_and(Value::is_null) {
        return Err(Failure::internal());
    }
    let lists = added(
        &audience.lists(),
        &stored_ids(stored, "listId", "excludeListIds"),
    );
    let segments = added(
        &audience.segments(),
        &stored_ids(stored, "segmentId", "excludeSegmentIds"),
    );
    for (statement, ids, entity) in [
        (&LISTS_FOUND, &lists, "List"),
        (&SEGMENTS_FOUND, &segments, "Segment"),
    ] {
        if ids.is_empty() {
            continue;
        }
        let rows = tx
            .query(statement, &[&workspace, ids])
            .await
            .map_err(map_db_error)?;
        let found: i32 = column(rows.first().ok_or_else(Failure::internal)?, "found")?;
        if usize::try_from(found).ok() != Some(ids.len()) {
            return Err(not_found(entity));
        }
    }
    Ok(())
}

/// api/src/sending/front-door.ts draftTopic: marketing only, and a topic the workspace has and hasn't archived
/// whenever it is set or changed.
async fn draft_topic(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    input: &DraftInput,
    current: Option<&Value>,
) -> Result<(), Failure> {
    let Some(topic) = input.topic_id.as_deref() else {
        return Ok(());
    };
    if input.required_notice == Some(true) {
        return Err(invalid(
            "TOPIC_REQUIRES_MARKETING",
            "A required notice has no unsubscribe, so it can\u{2019}t have a topic.",
            "topicId",
        ));
    }
    if current.and_then(Value::as_str) == Some(topic) {
        return Ok(());
    }
    let found = tx
        .query(&TOPIC_FOUND, &[&workspace, &topic])
        .await
        .map_err(map_db_error)?;
    if found.is_empty() {
        return Err(invalid(
            "TOPIC_NOT_FOUND",
            format!("Topic {topic} was not found or is archived."),
            "topicId",
        ));
    }
    Ok(())
}

/// api/src/sending/front-door.ts requiredNoticesAllowed: a required notice is made, resumed or rescheduled only
/// while an operator has them on for the workspace.
async fn required_notices_allowed(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    draft: &Value,
) -> Result<(), Failure> {
    if !draft.get("requiredNotice").is_some_and(truthy) {
        return Ok(());
    }
    let rows = tx
        .query(&REQUIRED_NOTICES, &[&workspace])
        .await
        .map_err(map_db_error)?;
    let allowed = match rows.first() {
        Some(row) => column::<Option<bool>>(row, "allowed")?.unwrap_or(false),
        None => false,
    };
    if allowed {
        return Ok(());
    }
    let mut failure = Failure::new(
        StatusCode::FORBIDDEN,
        "REQUIRED_NOTICES_OFF",
        "Required notices are off for this workspace. Ask Nightmail to turn them on.",
    );
    failure.field = Some("requiredNotice");
    Err(failure)
}

/// The members of `AudienceSpec` in the order Zod writes them.
const AUDIENCE_ORDER: [&str; 7] = [
    "listId",
    "segmentId",
    "excludeListIds",
    "excludeSegmentIds",
    "priority",
    "property",
    "values",
];

/// `JSON.stringify` of an audience, as far as telling two apart needs: an object's members in the schema's order
/// for the request's (`zod`), in jsonb's for the stored one (shorter names first, then by bytes).
fn ordered_json(value: &Value, zod: bool, out: &mut String) -> Option<()> {
    match value {
        Value::Array(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                ordered_json(item, zod, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            if zod {
                names.sort_by_key(|name| {
                    AUDIENCE_ORDER
                        .iter()
                        .position(|known| *known == name.as_str())
                        .unwrap_or(usize::MAX)
                });
            } else {
                names.sort_by(|a, b| {
                    a.len()
                        .cmp(&b.len())
                        .then_with(|| a.as_bytes().cmp(b.as_bytes()))
                });
            }
            out.push('{');
            for (at, name) in names.into_iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(name).ok()?);
                out.push(':');
                ordered_json(members.get(name)?, zod, out)?;
            }
            out.push('}');
        }
        scalar => out.push_str(&serde_json::to_string(scalar).ok()?),
    }
    Some(())
}

/// updateCampaign's audienceChanged: the audience as written, whether it is a required notice, or its topic differ
/// from the stored draft's, so the stored estimate no longer stands.
fn audience_changed(input: &DraftInput, current: &Value) -> bool {
    let mut now = String::new();
    let mut before = String::new();
    let written = ordered_json(&input.audience.value(), true, &mut now).is_some()
        && match current.get("audience") {
            None | Some(Value::Null) => {
                before.push_str("null");
                true
            }
            Some(stored) => ordered_json(stored, false, &mut before).is_some(),
        };
    let notice = current.get("requiredNotice").is_some_and(truthy);
    let topic = match current.get("topicId") {
        None | Some(Value::Null) => input.topic_id.is_none(),
        Some(Value::String(stored)) => input.topic_id.as_deref() == Some(stored.as_str()),
        Some(_) => false,
    };
    !written || now != before || (input.required_notice == Some(true)) != notice || !topic
}

/// getCampaign's answer after a write (campaignViews of the row as it now is).
async fn campaign_answer(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<WriteOk, Failure> {
    load_campaign_detail(db, settings, &key.row, id)
        .await?
        .map(WriteOk::json)
        .ok_or_else(|| not_found("Campaign"))
}

// ---------- POST /v1/campaigns ----------

/// The published draft createCampaign copies (api/src/sending/templates.ts instantiateTemplate).
struct Source {
    published: Map<String, Value>,
    revision: i32,
}

async fn template_source(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    template: &str,
) -> Result<Source, Failure> {
    let rows = tx
        .query(&TEMPLATE_SOURCE, &[&workspace, &template])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("Template"));
    };
    let published: Option<Value> = column(row, "published")?;
    let revision: Option<i32> = column(row, "published_revision")?;
    let archived: bool = column(row, "archived")?;
    let published = match published {
        None | Some(Value::Null) => None,
        Some(Value::Object(published)) => Some(published),
        // Nothing but a draft is ever published.
        Some(_) => return Err(Failure::internal()),
    };
    let (Some(published), Some(revision), false) =
        (published, revision.filter(|n| *n != 0), archived)
    else {
        return Err(conflict(
            "TEMPLATE_NOT_AVAILABLE",
            "Choose a published, active template.",
        ));
    };
    // The key's gate passed a template whose published draft has no assets; one published with them since is
    // TypeScript's to copy.
    let bare =
        matches!(published.get("attachments"), Some(Value::Array(assets)) if assets.is_empty());
    if !bare {
        return Err(raced());
    }
    Ok(Source {
        published,
        revision,
    })
}

/// `{ ...row, counts: emptyCounts() }` and the draft's defaults as jsonb writes them: what createCampaign's
/// transaction returns, and what a replay reads back.
async fn insert_campaign(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    create: &Create,
    regions: &Regions,
) -> Result<(Value, String), Failure> {
    let workspace = key.row.workspace_id.as_str();
    let input = &create.draft;
    let source = match create.template_id.as_deref() {
        Some(template) => Some(template_source(tx, workspace, template).await?),
        None => None,
    };
    let (region, pinned) = created_region(tx, settings, workspace, input, regions).await?;
    let draft = input.created(
        source.as_ref().map(|source| &source.published),
        region,
        pinned,
    );
    draft_sender(settings, key, &draft, regions)?;
    draft_audience(tx, workspace, &input.audience, None).await?;
    draft_topic(tx, workspace, input, None).await?;
    required_notices_allowed(tx, workspace, &draft).await?;
    let id = new_id("campaign");
    let template_revision = source.as_ref().map(|source| source.revision);
    let rows = tx
        .query(
            &CAMPAIGN_INSERT,
            &[
                &id,
                &workspace,
                &Json(&draft),
                &create.template_id,
                &template_revision,
            ],
        )
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let mut receipt: Value = column(row, "receipt")?;
    let defaults: String = column(row, "defaults_text")?;
    let counts: Value =
        serde_json::from_str(&Tally::default().json()?).map_err(|_| Failure::internal())?;
    receipt
        .as_object_mut()
        .ok_or_else(Failure::internal)?
        .insert("counts".to_owned(), counts);
    Ok((receipt, defaults))
}

async fn create_campaign(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    create: &Create,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let regions = installed_regions(db, workspace).await?;
    auth::require_send(&key.row, &AUDIENCE_WRITE)?;
    let claim = create.idempotency.as_ref().map(|keyed| {
        let scope = IdempotencyScope {
            workspace_id: workspace,
            actor_key_id: &key.id,
            path,
            key: &keyed.key,
        };
        (scope, keyed.hash.as_str())
    });
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    // core/idempotency.ts idempotent: the claim, the work and its receipt in one transaction.
    let ran: Result<(Value, String), Failure> = async {
        if let Some((scope, hash)) = &claim
            && let ClaimOutcome::Replayed(receipt) = claim_idempotency(&mut tx, scope, hash).await?
        {
            let rows = tx
                .query(
                    &RECEIPT_DEFAULTS,
                    &[
                        &scope.workspace_id,
                        &scope.actor_key_id,
                        &scope.path,
                        &scope.key,
                    ],
                )
                .await
                .map_err(map_db_error)?;
            let defaults: String =
                column(rows.first().ok_or_else(Failure::internal)?, "defaults_text")?;
            return Ok((receipt, defaults));
        }
        let created = insert_campaign(&mut tx, settings, key, create, &regions).await?;
        if let Some((scope, _)) = &claim {
            complete_direct_idempotency(&mut tx, scope, &created.0).await?;
        }
        Ok(created)
    }
    .await;
    let (receipt, defaults) = settled!(conn, tx, ran)?;
    // The answer is the receipt's row, never the campaign as it is by now: sendEstimates and Campaign.parse of it.
    let draft = receipt
        .get("draft")
        .cloned()
        .ok_or_else(Failure::internal)?;
    let mut item = Map::new();
    for name in [
        "revision",
        "sourceTemplateId",
        "sourceTemplateRevision",
        "scheduledAt",
        "archivedAt",
        "createdAt",
        "updatedAt",
        "simulated",
        "audienceEstimate",
        "rampStep",
        "rampWindowStartedAt",
        "rampFrom",
    ] {
        let member = receipt.get(name).cloned().unwrap_or(Value::Null);
        item.insert(name.to_owned(), member);
    }
    let draft_text = serde_json::to_string(&draft).map_err(|_| Failure::internal())?;
    item.insert("draftText".to_owned(), Value::String(draft_text));
    item.insert("defaultsText".to_owned(), Value::String(defaults));
    item.insert("core".to_owned(), receipt);
    let item: RawCampaignDetail =
        serde_json::from_value(Value::Object(item)).map_err(|_| Failure::internal())?;
    let estimate = compute_send_estimate_json(db, settings, workspace, &item, &draft).await?;
    let body = render_campaign_detail_json(
        settings,
        &item,
        &draft,
        &Tally::default().json()?,
        "null",
        &estimate,
    )?;
    Ok(WriteOk::json(body).with_status(StatusCode::CREATED))
}

// ---------- PATCH /v1/campaigns/{id} ----------

async fn update_campaign(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    revision: i64,
    input: &DraftInput,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let regions = installed_regions(db, workspace).await?;
    auth::require_send(&key.row, &AUDIENCE_WRITE)?;
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<(), Failure> = async {
        let current = lock_campaign(&mut tx, key, id).await?;
        // draftRegion outside regional sending: the named region, or the stored one, when it is enabled.
        let named = input
            .region
            .as_deref()
            .or_else(|| current.draft.get("region").and_then(Value::as_str));
        let region = region_enabled(&mut tx, workspace, named).await?;
        let draft = input.revised(region, current.draft.get("regionPinned"));
        draft_sender(settings, key, &draft, &regions)?;
        draft_sender(settings, key, &current.draft, &regions)?;
        editable(&current, revision)?;
        draft_audience(
            &mut tx,
            workspace,
            &input.audience,
            current.draft.get("audience"),
        )
        .await?;
        draft_topic(&mut tx, workspace, input, current.draft.get("topicId")).await?;
        required_notices_allowed(&mut tx, workspace, &draft).await?;
        tx.query(&CAMPAIGN_LINKS_DELETE, &[&workspace, &id])
            .await
            .map_err(map_db_error)?;
        let changed = audience_changed(input, &current.draft);
        let next = current
            .revision
            .checked_add(1)
            .and_then(|next| i32::try_from(next).ok())
            .ok_or_else(Failure::internal)?;
        let revised = tx
            .query(
                &CAMPAIGN_REVISE,
                &[&workspace, &id, &Json(&draft), &next, &changed],
            )
            .await
            .map_err(map_db_error)?;
        if revised.is_empty() {
            return Err(conflict(
                "CAMPAIGN_LOCKED",
                "The campaign changed while it was being saved; fetch it and try again.",
            ));
        }
        Ok(())
    }
    .await;
    settled!(conn, tx, ran)?;
    campaign_answer(db, settings, key, id).await
}

// ---------- PATCH /v1/campaigns/{id}/archive ----------

async fn archive_campaign(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    archived: bool,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let regions = installed_regions(db, workspace).await?;
    auth::require_send(&key.row, &AUDIENCE_WRITE)?;
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<(), Failure> = async {
        let current = lock_campaign(&mut tx, key, id).await?;
        draft_sender(settings, key, &current.draft, &regions)?;
        if archived && (current.active() || current.resumable()) {
            return Err(conflict(
                "CAMPAIGN_ACTIVE",
                "Cancel or finish sending this campaign before archiving it.",
            ));
        }
        if current.archived != archived {
            let now = clock::now_iso();
            tx.query(
                &CAMPAIGN_ARCHIVE,
                &[&workspace, &id, &Json(&key.row.domains), &archived, &now],
            )
            .await
            .map_err(map_db_error)?;
        }
        Ok(())
    }
    .await;
    settled!(conn, tx, ran)?;
    campaign_answer(db, settings, key, id).await
}

// ---------- POST /v1/campaigns/{id}/cancel ----------

/// `CampaignCanceled.parse` of what cancelCampaignWork returned, or of the receipt a finished request left.
fn canceled_body(receipt: &Value) -> Result<String, Failure> {
    let id = receipt
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(Failure::internal)?;
    let count = |name: &str| {
        receipt
            .get(name)
            .and_then(Value::as_i64)
            .ok_or_else(Failure::internal)
    };
    if receipt.get("state").and_then(Value::as_str) != Some("canceled") {
        return Err(Failure::internal());
    }
    let id = serde_json::to_string(id).map_err(|_| Failure::internal())?;
    Ok(format!(
        "{{\"id\":{id},\"state\":\"canceled\",\"canceled\":{},\"inFlight\":{}}}",
        count("canceled")?,
        count("inFlight")?
    ))
}

/// api/src/campaigns/launch.ts cancelCampaignWork with the route's refusals and audit event before it.
async fn cancel_work(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    regions: &Regions,
    audit: &AuditMeta,
) -> Result<Value, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let campaign = lock_campaign(tx, key, id).await?;
    draft_sender(settings, key, &campaign.draft, regions)?;
    if campaign.state == "done" {
        return Err(conflict(
            "CAMPAIGN_ALREADY_DISPATCHED",
            "This campaign has already finished dispatching.",
        ));
    }
    if campaign.state == "draft" {
        return Err(conflict(
            "CAMPAIGN_NOT_SENDING",
            "Only a campaign that was sent or scheduled can be canceled.",
        ));
    }
    let moved = tx
        .query(&CAMPAIGN_CANCEL, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let mut canceled: i64 = 0;
    if !moved.is_empty() {
        // The recipients never released, then the queued mail: a first page here, the rest in a job.
        canceled = campaign.total.saturating_sub(campaign.expanded);
        let run = format!("campaign.run:{id}");
        tx.query(&RUN_RETIRE, &[&run, &"CAMPAIGN_CANCELED", &workspace])
            .await
            .map_err(map_db_error)?;
        let continuation = format!("cancel:{id}");
        let page = tx
            .query(
                &CANCEL_PAGE,
                &[&workspace, &id, &"CAMPAIGN_CANCELED", &continuation],
            )
            .await
            .map_err(map_db_error)?;
        let queued: i32 = column(page.first().ok_or_else(Failure::internal)?, "count")?;
        canceled = canceled.saturating_add(i64::from(queued));
    }
    let rows = tx
        .query(&IN_FLIGHT, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let in_flight: i32 = column(rows.first().ok_or_else(Failure::internal)?, "count")?;
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "campaign.cancel",
        Some("campaign"),
        Some(id),
        &json!({ "before": { "state": campaign.state } }),
    )
    .await
    .map_err(map_db_error)?;
    Ok(json!({ "id": id, "state": "canceled", "canceled": canceled, "inFlight": in_flight }))
}

async fn cancel_campaign(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    id: &str,
    idempotency: Option<&str>,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    // app.ts: a key limited to sender domains is refused a campaign's delivery before anything is read for it.
    auth::require_unrestricted(&key.row, CAMPAIGN_AREA, &SEND_EMAIL_ON_WORKSPACE)?;
    let regions = installed_regions(db, workspace).await?;
    auth::require_send(&key.row, &SEND_EMAIL_ON)?;
    let scope = idempotency.map(|idempotency| IdempotencyScope {
        workspace_id: workspace,
        actor_key_id: &key.id,
        path,
        key: idempotency,
    });
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    // idempotent(db, keyed(c, a), {}, …): the claim is over an empty body.
    let ran: Result<String, Failure> = async {
        if let Some(scope) = &scope {
            let hash = request_hash(&json!({})).ok_or_else(Failure::internal)?;
            if let ClaimOutcome::Replayed(receipt) =
                claim_idempotency(&mut tx, scope, &hash).await?
            {
                return canceled_body(&receipt);
            }
        }
        let receipt = cancel_work(&mut tx, settings, key, id, &regions, audit).await?;
        if let Some(scope) = &scope {
            complete_direct_idempotency(&mut tx, scope, &receipt).await?;
        }
        canceled_body(&receipt)
    }
    .await;
    settled!(conn, tx, ran).map(WriteOk::json)
}

// ---------- POST /v1/campaigns/{id}/pause, resume, pacing, unschedule, reschedule ----------

/// api/src/sending/schemas.ts sendingOnly.
fn sending_only(campaign: &Locked) -> Result<(), Failure> {
    if campaign.active() || campaign.resumable() {
        return Ok(());
    }
    Err(conflict(
        "CAMPAIGN_NOT_SENDING",
        "Only a preparing, scheduled, sending or paused campaign can be paused, resumed or paced.",
    ))
}

/// The schedule routes' unreleasedSchedule.
fn unreleased_schedule(campaign: &Locked) -> Result<(), Failure> {
    let waiting = matches!(
        campaign.state.as_str(),
        "preparing" | "scheduled" | "paused"
    );
    if campaign
        .scheduled_at
        .as_deref()
        .is_some_and(|at| !at.is_empty())
        && campaign.expanded <= 0
        && waiting
    {
        return Ok(());
    }
    Err(conflict(
        "CAMPAIGN_NOT_SCHEDULED",
        "Only a scheduled campaign that has not started sending can be unscheduled or rescheduled. Pause or cancel a campaign that is sending.",
    ))
}

/// api/src/sending/schemas.ts pausing.
async fn pause(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    id: &str,
    campaign: &Locked,
    audit: &AuditMeta,
) -> Result<(), Failure> {
    let workspace = key.row.workspace_id.as_str();
    let refusal = match campaign.state.as_str() {
        "paused" => Some("This campaign is already paused."),
        "failed" => Some("This campaign failed; resume or cancel it."),
        _ if campaign.expanded >= campaign.total => {
            Some("Only a campaign that is still releasing recipients can be paused.")
        }
        _ => None,
    };
    if let Some(message) = refusal {
        return Err(conflict("CAMPAIGN_NOT_PAUSABLE", message));
    }
    tx.query(&CAMPAIGN_PAUSE, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let run = format!("campaign.run:{id}");
    tx.query(&RUN_RETIRE, &[&run, &"CAMPAIGN_PAUSED", &workspace])
        .await
        .map_err(map_db_error)?;
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "campaign.pause",
        Some("campaign"),
        Some(id),
        &json!({ "before": { "state": campaign.state } }),
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// resumeCampaign's change: the campaign continues from its cursors on the same frozen snapshot.
async fn resume(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    id: &str,
    campaign: &Locked,
    audit: &AuditMeta,
) -> Result<(), Failure> {
    let workspace = key.row.workspace_id.as_str();
    if !campaign.resumable() {
        return Err(conflict(
            "CAMPAIGN_NOT_PAUSED",
            "Only a paused campaign, or one that failed after releasing recipients, can be resumed.",
        ));
    }
    let paused = campaign.state == "paused";
    let reason = Locked::code(campaign.pause_reason.as_ref());
    if paused && campaign.quarantines >= 2 && QUARANTINE_CODES.contains(&reason) {
        return Err(conflict(
            "QUARANTINE_REVIEW_REQUIRED",
            "This campaign was quarantined twice for list quality. An operator reviews it before it sends again: ask for a review from the dashboard.",
        ));
    }
    // The key's gate left these two to TypeScript (the blocklist replies' window, the reservation of a campaign
    // whose job lease ran out); one that became so since is the caller's to retry.
    let lease = campaign.state == "failed"
        && Locked::code(campaign.error.as_ref()) == "JOB_LEASE_EXHAUSTED";
    if (paused && reason == "BLOCKLISTED") || lease {
        return Err(raced());
    }
    required_notices_allowed(tx, workspace, &campaign.draft).await?;
    let next = campaign.running_state();
    tx.query(&CAMPAIGN_RESUME, &[&workspace, &id, &next])
        .await
        .map_err(map_db_error)?;
    // The owner's one resume of a failed list probe releases the rest only to contacts delivered to before; a
    // required notice goes on to everyone captured for it.
    if reason == "LIST_QUALITY" {
        tx.query(&CLEAR_PROBE, &[&workspace, &id])
            .await
            .map_err(map_db_error)?;
        if !campaign.draft.get("requiredNotice").is_some_and(truthy) {
            tx.query(&RESTRICT_DELIVERED, &[&workspace, &id])
                .await
                .map_err(map_db_error)?;
        }
    }
    let run = format!("campaign.run:{id}");
    let due = if next == "scheduled" {
        campaign.scheduled_at.as_deref()
    } else {
        None
    };
    tx.query(
        &RUN_QUEUE,
        &[&run, &workspace, &Json(campaign.run_payload(id)), &due],
    )
    .await
    .map_err(map_db_error)?;
    let stats = format!("campaign-stats:{id}");
    tx.query(
        &STATS_QUEUE,
        &[&stats, &workspace, &Json(json!({ "campaignId": id }))],
    )
    .await
    .map_err(map_db_error)?;
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "campaign.resume",
        Some("campaign"),
        Some(id),
        &json!({ "before": { "state": campaign.state }, "after": { "state": next } }),
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// setCampaignPacing's change.
async fn pace(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    workspace: &str,
    id: &str,
    campaign: &Locked,
    (per_day, auto_pause, rate_share): (PerDay, Option<bool>, Option<f64>),
) -> Result<(), Failure> {
    if campaign.expanded >= campaign.total {
        return Err(conflict(
            "CAMPAIGN_NOT_SENDING",
            "This campaign has finished releasing recipients.",
        ));
    }
    if campaign.state == "failed" {
        return Err(conflict(
            "CAMPAIGN_NOT_SENDING",
            "Resume this campaign before changing its pacing.",
        ));
    }
    if auto_pause == Some(false) && settings.multi_tenant {
        let shared = tx
            .query(&SHARED_CONNECTION, &[&workspace])
            .await
            .map_err(map_db_error)?;
        if !shared.is_empty() {
            return Err(invalid(
                "HOSTED_AUTO_PAUSE_REQUIRED",
                "Automatic bounce and complaint pauses cannot be disabled on Hosted shared sending.",
                "autoPause",
            ));
        }
    }
    // Where the review required a ramp and no consent source was confirmed, a daily limit stays no larger than the
    // plan's first day.
    let (cap, keep) = match per_day {
        PerDay::Keep => (None, true),
        PerDay::Unlimited => (None, false),
        PerDay::Cap(cap) => (Some(cap), false),
    };
    if let Some(most) = campaign.ramp_required_cap
        && !keep
        && !campaign.consent.as_ref().is_some_and(truthy)
        && cap.is_none_or(|cap| i64::from(cap) > most)
    {
        return Err(invalid(
            "RAMP_REQUIRED",
            format!(
                "This send needed a ramp when it launched, so its daily limit stays at most {}.",
                en_us(most)
            ),
            "perDay",
        ));
    }
    tx.query(
        &CAMPAIGN_PACING,
        &[&workspace, &id, &cap, &auto_pause, &rate_share, &keep],
    )
    .await
    .map_err(map_db_error)?;
    // A release waiting for the next window or quota rechecks now under the new settings.
    if campaign.state == "sending" {
        let run = format!("campaign.run:{id}");
        tx.query(&RUN_WAKE, &[&run, &workspace])
            .await
            .map_err(map_db_error)?;
    }
    Ok(())
}

/// rescheduleCampaign's change: the send time of the same unreleased schedule moves to `at`.
async fn move_schedule(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
    campaign: &Locked,
    at: i64,
) -> Result<(), Failure> {
    required_notices_allowed(tx, workspace, &campaign.draft).await?;
    let now = clock::unix_ms();
    let scheduled = if at <= now || at > now.saturating_add(365 * 86_400_000) {
        None
    } else {
        clock::iso(at)
    };
    let Some(scheduled) = scheduled else {
        return Err(invalid(
            "INVALID_SCHEDULE",
            "Schedule between now and one year from now.",
            "scheduledAt",
        ));
    };
    let moved = tx
        .query(&CAMPAIGN_RESCHEDULE, &[&workspace, &id, &scheduled])
        .await
        .map_err(map_db_error)?;
    if moved.is_empty() {
        return Err(conflict(
            "CAMPAIGN_NOT_SCHEDULED",
            "This campaign started sending; it can no longer be rescheduled.",
        ));
    }
    // A waiting run is requeued with a fresh token, so a worker that already decided to wait for the old time can
    // no longer settle it. A paused campaign has none, and resume queues one.
    if campaign.state != "paused" {
        let run = format!("campaign.run:{id}");
        let due: Option<&str> = None;
        tx.query(
            &RUN_QUEUE,
            &[&run, &workspace, &Json(campaign.run_payload(id)), &due],
        )
        .await
        .map_err(map_db_error)?;
    }
    Ok(())
}

/// The delivery routes' `control`: the campaign locked, its sender and state checked, then changed
/// (controlCampaign), and the campaign as it then is.
async fn control(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    change: &Change,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    // app.ts: a key limited to sender domains is refused a campaign's delivery before anything is read for it.
    auth::require_unrestricted(&key.row, CAMPAIGN_AREA, &SEND_EMAIL_ON_WORKSPACE)?;
    let regions = match change {
        Change::Unschedule | Change::Reschedule(_) => configured_regions(settings),
        Change::Pause | Change::Resume | Change::Pacing { .. } => {
            installed_regions(db, workspace).await?
        }
    };
    auth::require_send(&key.row, &SEND_EMAIL_ON)?;
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<(), Failure> = async {
        let campaign = lock_campaign(&mut tx, key, id).await?;
        draft_sender(settings, key, &campaign.draft, &regions)?;
        match change {
            Change::Pause => {
                sending_only(&campaign)?;
                pause(&mut tx, key, id, &campaign, audit).await
            }
            Change::Resume => {
                sending_only(&campaign)?;
                resume(&mut tx, key, id, &campaign, audit).await
            }
            Change::Pacing {
                per_day,
                auto_pause,
                rate_share,
            } => {
                sending_only(&campaign)?;
                let pacing = (*per_day, *auto_pause, *rate_share);
                pace(&mut tx, settings, workspace, id, &campaign, pacing).await
            }
            Change::Unschedule => {
                unreleased_schedule(&campaign)?;
                let moved = tx
                    .query(&CAMPAIGN_UNSCHEDULE, &[&workspace, &id])
                    .await
                    .map_err(map_db_error)?;
                if moved.is_empty() {
                    return Err(conflict(
                        "CAMPAIGN_NOT_SCHEDULED",
                        "This campaign started sending; pause or cancel it instead.",
                    ));
                }
                let run = format!("campaign.run:{id}");
                tx.query(&RUN_RETIRE, &[&run, &"CAMPAIGN_UNSCHEDULED", &workspace])
                    .await
                    .map_err(map_db_error)?;
                Ok(())
            }
            Change::Reschedule(at) => {
                unreleased_schedule(&campaign)?;
                move_schedule(&mut tx, workspace, id, &campaign, *at).await
            }
        }
    }
    .await;
    settled!(conn, tx, ran)?;
    campaign_answer(db, settings, key, id).await
}

// ---------- PATCH /v1/templates/{id}, POST /v1/templates/{id}/publish ----------

/// `manageTemplates`: `actor(c, 'editContent')` (manage, for an API key), then no sender-domain limit.
fn manage_templates(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
    auth::require_unrestricted(&key.row, "Templates need", &AUDIENCE_WRITE_WORKSPACE)
}

/// A template as findTemplate(db, workspaceId, id, true) holds it.
struct LockedTemplate {
    revision: i32,
    draft: Value,
}

/// The template at `revision`, locked: `saving` names what the refusals say the caller was doing.
async fn lock_template(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
    revision: i64,
    saving: bool,
) -> Result<LockedTemplate, Failure> {
    let rows = tx
        .query(&TEMPLATE_LOCK, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("Template"));
    };
    let current = LockedTemplate {
        revision: column(row, "revision")?,
        draft: column(row, "draft")?,
    };
    if column::<bool>(row, "archived")? {
        return Err(conflict(
            "TEMPLATE_ARCHIVED",
            if saving {
                "Restore this template before editing."
            } else {
                "Restore this template before publishing."
            },
        ));
    }
    if i64::from(current.revision) != revision {
        return Err(conflict(
            "STALE_TEMPLATE_REVISION",
            if saving {
                "The template changed. Load the latest revision before saving."
            } else {
                "The template changed. Load the latest revision before publishing."
            },
        ));
    }
    Ok(current)
}

/// api/src/sending/templates.ts replaceLinks: the assets are the workspace's, each named once and together within
/// the limit (assetRows), and the template's links of `stage` become them.
async fn replace_links(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    template: &str,
    stage: &str,
    assets: &[String],
) -> Result<(), Failure> {
    let mut unique: Vec<String> = Vec::with_capacity(assets.len());
    for asset in assets {
        if !unique.contains(asset) {
            unique.push(asset.clone());
        }
    }
    if unique.len() != assets.len() {
        return Err(Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "DUPLICATE_TEMPLATE_ASSET",
            "Template asset IDs must be unique.",
        ));
    }
    if !unique.is_empty() {
        let rows = tx
            .query(&ASSETS_LOCK, &[&workspace, &unique])
            .await
            .map_err(map_db_error)?;
        if rows.len() != unique.len() {
            return Err(Failure::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "TEMPLATE_ASSET_NOT_FOUND",
                "A template asset was not found.",
            ));
        }
        let mut total: i64 = 0;
        for row in &rows {
            total = total.saturating_add(i64::from(column::<i32>(row, "size")?));
        }
        if total > MAX_ASSET_BYTES {
            return Err(Failure::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "TEMPLATE_ASSETS_TOO_LARGE",
                "Template assets may total at most 8 MiB.",
            ));
        }
    }
    tx.query(&TEMPLATE_LINKS_DELETE, &[&workspace, &template, &stage])
        .await
        .map_err(map_db_error)?;
    if !unique.is_empty() {
        tx.query(
            &TEMPLATE_LINKS_INSERT,
            &[&workspace, &template, &unique, &stage],
        )
        .await
        .map_err(map_db_error)?;
    }
    Ok(())
}

/// The statement's one `item`.
fn stored_template(rows: &[Row]) -> Result<StoredTemplate, Failure> {
    let row = rows.first().ok_or_else(Failure::internal)?;
    let Json(template) = column::<Json<StoredTemplate>>(row, "item")?;
    Ok(template)
}

async fn update_template(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    revision: i64,
    draft: &Value,
    assets: &[String],
) -> Result<WriteOk, Failure> {
    manage_templates(key)?;
    let workspace = key.row.workspace_id.as_str();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<StoredTemplate, Failure> = async {
        let current = lock_template(&mut tx, workspace, id, revision, true).await?;
        replace_links(&mut tx, workspace, id, "draft", assets).await?;
        let next = current
            .revision
            .checked_add(1)
            .ok_or_else(Failure::internal)?;
        let now = clock::now_iso();
        let rows = tx
            .query(
                &TEMPLATE_UPDATE,
                &[&workspace, &id, &Json(draft), &next, &now],
            )
            .await
            .map_err(map_db_error)?;
        stored_template(&rows)
    }
    .await;
    let template = settled!(conn, tx, ran)?;
    template_view(settings, &template).map(WriteOk::json)
}

async fn publish_template(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    revision: i64,
) -> Result<WriteOk, Failure> {
    manage_templates(key)?;
    let workspace = key.row.workspace_id.as_str();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<StoredTemplate, Failure> = async {
        let current = lock_template(&mut tx, workspace, id, revision, false).await?;
        // The key's gate passed a draft with no html (assertContent(html, true) returns at once); one given html
        // since is TypeScript's to validate.
        match current.draft.get("html") {
            None | Some(Value::Null) => {}
            Some(Value::String(html)) if html.is_empty() => {}
            Some(_) => return Err(raced()),
        }
        // `current.draft.attachments`: nothing but a list of asset IDs is ever stored.
        let assets = current
            .draft
            .get("attachments")
            .and_then(Value::as_array)
            .and_then(|assets| {
                assets
                    .iter()
                    .map(|asset| asset.as_str().map(str::to_owned))
                    .collect::<Option<Vec<String>>>()
            })
            .ok_or_else(Failure::internal)?;
        replace_links(&mut tx, workspace, id, "published", &assets).await?;
        let now = clock::now_iso();
        let rows = tx
            .query(&TEMPLATE_PUBLISH, &[&workspace, &id, &now])
            .await
            .map_err(map_db_error)?;
        stored_template(&rows)
    }
    .await;
    let template = settled!(conn, tx, ran)?;
    template_view(settings, &template).map(WriteOk::json)
}

// ---------- entry ----------

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    // What a route leaves to TypeScript by what the database holds is decided with the key, before it is charged.
    let authenticated = match &cmd {
        Command::Create(create) => {
            let gate: [&(dyn ToSql + Sync); 1] = [&create.template_id];
            authenticate_gated(db, settings, key_hash, &GATE_CREATE, &gate).await
        }
        Command::Update { .. } => {
            authenticate_gated(db, settings, key_hash, &GATE_UPDATE, &[]).await
        }
        Command::Control {
            id,
            change: Change::Resume,
        } => {
            let gate: [&(dyn ToSql + Sync); 1] = [id];
            authenticate_gated(db, settings, key_hash, &GATE_RESUME, &gate).await
        }
        Command::PublishTemplate { id, .. } => {
            let gate: [&(dyn ToSql + Sync); 1] = [id];
            authenticate_gated(db, settings, key_hash, &GATE_PUBLISH, &gate).await
        }
        Command::Archive { .. }
        | Command::Cancel { .. }
        | Command::Control { .. }
        | Command::UpdateTemplate { .. } => authenticate(db, settings, key_hash).await,
    };
    let key = match authenticated {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    let ran = match &cmd {
        Command::Create(create) => create_campaign(db, settings, &key, path, create).await,
        Command::Update {
            id,
            revision,
            draft,
        } => update_campaign(db, settings, &key, id, *revision, draft).await,
        Command::Archive { id, archived } => {
            archive_campaign(db, settings, &key, id, *archived).await
        }
        Command::Cancel { id, idempotency } => {
            cancel_campaign(db, settings, &key, path, id, idempotency.as_deref(), audit).await
        }
        Command::Control { id, change } => control(db, settings, &key, id, change, audit).await,
        Command::UpdateTemplate {
            id,
            revision,
            draft,
            assets,
        } => update_template(db, settings, &key, id, *revision, draft, assets).await,
        Command::PublishTemplate { id, revision } => {
            publish_template(db, settings, &key, id, *revision).await
        }
    };
    finish_write(
        Some(key.row.workspace_id.clone()),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}
