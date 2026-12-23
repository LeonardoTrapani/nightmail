//! R5c `w4`: a scheduled email's cancel, a conversation's state, manual webhook posts, receiving hosts, the retiring
//! member invitation and stored files (11 operations).
//!
//! - `cancelEmail` (`POST /v1/emails/{id}/cancel`, api/src/sending/routes.ts and api/src/core/states.ts
//!   terminalEvents)
//! - `updateInboundThread` (`PATCH /v1/inbound/threads/{threadId}`, api/src/mailbox/routes.ts patchThread and
//!   api/src/mailbox/events.ts recordEvents)
//! - `redeliverInboundMessage` (`POST /v1/inbound/messages/{messageId}/redeliver`) and `retryInboundWebhookDelivery`
//!   (`POST /v1/inbound/webhooks/{id}/deliveries/{deliveryId}/retry`), api/src/webhooks/endpoints.ts
//! - `testWebhook` (`POST /v1/webhooks/{id}/test`) and `retryWebhookDelivery`
//!   (`POST /v1/webhooks/{id}/deliveries/{deliveryId}/retry`), api/src/webhooks/deliveries.ts
//! - `removeReceivingHost` (`DELETE /v1/inbound/domains/{id}/hosts/{hostId}`, api/src/domains/receiving/hosts.ts
//!   removeHost; self-hosted only) and `disableInboundDomain` (`POST /v1/inbound/domains/{id}/disable`,
//!   api/src/mailbox/routes.ts)
//! - `inviteWorkspaceMember` (`POST /v1/workspaces/current/members`, api/src/auth/workspaces.ts; retiring, see
//!   api/src/docs/deprecation.ts): an API key is always refused, with the notice's headers
//! - `deleteAttachment` (`DELETE /v1/attachments/{id}`, api/src/sending/routes.ts)
//! - `deleteTemplateAsset` (`DELETE /v1/template-assets/{id}`, api/src/sending/templates.ts)
//!
//! Every statement is scoped to the key's workspace and each change runs in one transaction that a refusal rolls
//! back, a refused manual-post charge (api/src/core/jobs.ts chargeManualDelivery) included. The jobs these queue are
//! durable rows: no worker is woken here. A body outside the shape answered here is TypeScript's (`prepare` returns
//! nothing for it), and so is removing a host on a hosted installation, which rewrites its claim's projection.

use std::net::Ipv4Addr;

use axum::http::StatusCode;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{Json, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, WriteTx, column};
use crate::emails::{MailRow, Read, view as email_view};
use crate::reads::audience_campaigns::Object;
use crate::reads::inbound_domains::{RawDomain, RawHost, domain_view, host_view, removed};
use crate::reads::not_found;
use crate::reads::public_polling::retiring_headers_for;
use crate::respond::{
    AUDIENCE_WRITE, AUDIENCE_WRITE_WORKSPACE, CONFIGURATION_WRITE, CONFIGURATION_WRITE_WORKSPACE,
    Details, Failure, RECEIVED_MAIL_WRITE, RECEIVED_MAIL_WRITE_WORKSPACE, RECEIVING_RULES_WRITE,
    RECEIVING_RULES_WRITE_WORKSPACE, Required, SEND_EMAIL_ON, SEND_EMAIL_ON_WORKSPACE,
};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, ClaimOutcome, IdempotencyScope, InboundExtraTarget,
    WriteOk, authenticate, begin_tx, canonical_json, claim_idempotency, create_middleware_hash,
    finish_write, is_own_webhook_host, is_valid_mail_address, js_len, js_trim, map_db_error,
    new_id, record_audit, row_id, unwrap_create_replay, value_has_nul, webhook_self_url_refusal,
};

/// api/src/core/errors.ts RESTRICTED_AREAS, and deleteAttachment's own area and note.
const MAILBOX_AREA: &str = "Received mail and inboxes need";
const DOMAINS_AREA: &str = "Inbound domains need";
const WEBHOOKS_AREA: &str = "Webhooks need";
const TEMPLATES_AREA: &str = "Templates need";
const ATTACHMENT_AREA: &str = "Deleting an attachment needs";
const ATTACHMENT_NOTE: &str = " Unused attachments are removed automatically after 30 days.";
/// api/src/core/errors.ts denied's closing sentence for `SEND_EMAIL_ON_WORKSPACE`.
const SEND_WORKSPACE_NEEDS: &str = " Needs Send email on the whole workspace.";

/// api/src/core/jobs.ts MANUAL_DELIVERY_BUDGET: manual webhook posts a workspace may queue an hour.
const MANUAL_DELIVERY_BUDGET: i32 = 1000;

/// api/src/docs/deprecation.ts retiringOperations: what replaces inviteWorkspaceMember.
const INVITE_SUCCESSOR: &str =
    "</docs/operations/createWorkspaceInvitation.md>; rel=\"successor-version\"";

/// api/src/mailbox/routes.ts labelName and UpdateInboundThread's lists.
const LABEL_MAX: usize = 64;
const LABELS_MAX: usize = 20;

// ---------- SQL shared by statements ----------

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

/// api/src/sending/schemas.ts mailWhere for email `e`: `$1` the workspace, `$2` the email, `$3` the key's sender
/// domains, `$4` whether the key reads conversation mail (access.ts actorMailAccess).
macro_rules! mail_scope {
    () => {
        concat!(
            "e.workspace_id = $1 AND e.id = $2 AND (jsonb_array_length($3::jsonb) = 0 OR (",
            sender_domain_sql!("e.from_address", "$3"),
            " AND e.campaign_id IS NULL AND e.snapshot->'testCampaignId' = 'null'::jsonb)) \
             AND ($4::bool OR NOT (e.snapshot @> '{\"mailbox\":true}'::jsonb OR EXISTS (SELECT FROM mail_messages mm \
             WHERE mm.workspace_id = e.workspace_id AND mm.sending_email_id = e.id)))"
        )
    };
}

/// api/src/mailbox/inbound/thread-view.ts mailboxMail for a `sending_emails` alias.
macro_rules! mailbox_mail_sql {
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

/// api/src/core/states.ts hostRemovedSql for a `mailbox_domains` alias.
macro_rules! removed_sql {
    ($m:literal) => {
        concat!($m, ".status IN ('disabled','disabling')")
    };
}

/// api/src/core/states.ts primaryHostOrder for a `mailbox_domains` alias.
macro_rules! shown_host_order_sql {
    ($m:literal) => {
        concat!(
            "(",
            removed_sql!($m),
            "), (",
            $m,
            ".parent_id IS NOT NULL), ",
            $m,
            ".created_at, ",
            $m,
            ".id"
        )
    };
}

/// api/src/db/mailbox.ts catchAll.fromDriver for a `mailbox_domains` alias: only the database spells it create_mailbox.
macro_rules! catch_all_sql {
    ($m:literal) => {
        concat!(
            "CASE WHEN ",
            $m,
            ".catch_all = 'store' THEN 'store' ELSE 'create_address' END"
        )
    };
}

/// How many of the workspace's addresses are on the host whose ID the expression names.
macro_rules! address_count_sql {
    ($host_id:literal) => {
        concat!(
            "(SELECT count(*)::int FROM mailboxes counted WHERE counted.workspace_id = $1::text AND counted.domain_id = ",
            $host_id,
            ")"
        )
    };
}

/// `api/src/core/states.ts receivingSetup` for a `domain_claims` alias.
macro_rules! setup_sql {
    ($dc:literal) => {
        concat!(
            "(SELECT CASE WHEN j.status IN ('pending','running') THEN jsonb_build_object('status','provisioning') WHEN j.status = 'failed' THEN jsonb_build_object('status','failed','error',j.last_error) END FROM jobs j WHERE ",
            $dc,
            ".identity->>'receivingRequested' IS NOT NULL AND j.id = (CASE WHEN ",
            $dc,
            ".mx_host IS NULL THEN 'domain.verify:' ELSE 'domain.mx:' END) || ",
            $dc,
            ".token::text)"
        )
    };
}

/// api/src/webhooks/endpoints.ts requeue: the deliveries `$condition` names are pending again, one generation on,
/// with a job each; a delivered action's record goes so it runs again. `n` is how many were queued.
macro_rules! requeue_sql {
    ($condition:literal) => {
        concat!(
            "WITH resumed AS (UPDATE mailbox_webhook_deliveries SET last_redelivery_at = now(), status = 'pending', \
             generation = generation + 1, last_error = NULL, updated_at = now() WHERE workspace_id = $1 AND ",
            $condition,
            " RETURNING *), \
             reset_success AS (DELETE FROM mail_action_attempts a USING resumed r \
             WHERE a.workspace_id = r.workspace_id AND a.delivery_id = r.id AND a.state = 'delivered'), \
             queued AS (INSERT INTO jobs(id, type, workspace_id, payload) \
             SELECT public.row_id('job'), 'mailbox.webhook', workspace_id, \
             jsonb_build_object('deliveryId', id, 'generation', generation) FROM resumed RETURNING 1) \
             SELECT count(*)::int AS n FROM queued"
        )
    };
}

// ---------- statements ----------

/// api/src/core/jobs.ts chargeManualDelivery: `$2` copies against the workspace's hour. No row when they do not fit.
static MANUAL_DELIVERY_CHARGE: Statement = Statement::write(
    "write_w4c_manual_delivery_charge",
    &[Type::TEXT, Type::INT4],
    "INSERT INTO mailbox_manual_delivery_budget AS b VALUES ($1, date_trunc('hour', now()), $2) \
     ON CONFLICT (workspace_id) DO UPDATE SET hour = excluded.hour, \
     used = CASE WHEN b.hour = excluded.hour THEN b.used ELSE 0 END + excluded.used \
     WHERE (CASE WHEN b.hour = excluded.hour THEN b.used ELSE 0 END) + excluded.used <= 1000 \
     RETURNING used",
);

/// Parameters as `mail_scope!`. The email, locked until the transaction ends (releaseScheduled takes the same lock).
static EMAIL_LOCK: Statement = Statement::write(
    "write_w4c_email_lock",
    &[Type::TEXT, Type::TEXT, Type::JSONB, Type::BOOL],
    concat!(
        "SELECT e.status FROM sending_emails e WHERE ",
        mail_scope!(),
        " FOR UPDATE OF e"
    ),
);

/// cancelEmail: `$3` the email's release job. The scheduled email is canceled with its canceled event, the
/// email.rejected event and a delivery and job for each webhook subscribed to it (states.ts terminalEvents and
/// operationWebhookFanoutCtes), and its waiting release is retired.
static EMAIL_CANCEL: Statement = Statement::write(
    "write_w4c_email_cancel",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "WITH canceled AS ( \
       UPDATE sending_emails SET status = 'canceled', error_code = 'EMAIL_CANCELED', updated_at = clock_timestamp() \
       WHERE workspace_id = $1 AND id = $2 AND status = 'scheduled' \
       RETURNING id, workspace_id, status, region, simulated, error_code, suppression_reason, dispatch_version \
     ), terminal AS (SELECT * FROM canceled), emitted AS ( \
       INSERT INTO sending_email_events(id, workspace_id, email_id, type, external_id, simulated, data) \
       SELECT public.row_id('event'), workspace_id, id, CASE WHEN status = 'rejected' THEN 'reject' ELSE status END, \
         CASE status WHEN 'acceptance_unknown' THEN 'interrupted:' || id || ':' || dispatch_version \
           WHEN 'rejected' THEN 'preflight-failed:' || id ELSE status || ':' || id END, simulated, \
         jsonb_strip_nulls(jsonb_build_object('status', status, 'code', error_code, 'suppressionReason', suppression_reason)) || '{}'::jsonb \
       FROM terminal ON CONFLICT DO NOTHING RETURNING * \
     ), published AS ( \
       INSERT INTO operation_events(id, workspace_id, type, region, created_at, data) \
       SELECT v.id, v.workspace_id, 'email.rejected', t.region, v.created_at, \
         (v.data - 'screen'::text) || jsonb_build_object('emailId', t.id, 'simulated', t.simulated) \
       FROM emitted v JOIN terminal t ON t.id = v.email_id ON CONFLICT DO NOTHING RETURNING * \
     ), deliveries AS ( \
       INSERT INTO operation_deliveries(id, workspace_id, webhook_id, event_id, payload) \
       SELECT public.row_id('whd'), p.workspace_id, w.id, p.id, \
         jsonb_build_object('id', p.id, 'workspaceId', p.workspace_id, 'type', p.type, 'region', p.region, 'createdAt', p.created_at, 'data', p.data) \
       FROM published p JOIN operation_webhooks w ON w.workspace_id = p.workspace_id \
       WHERE NOT w.paused AND w.event_types ? p.type AND (w.regions IS NULL OR p.region IS NULL OR w.regions ? p.region) \
       ON CONFLICT DO NOTHING RETURNING id, workspace_id \
     ), webhook_jobs AS ( \
       INSERT INTO jobs(id, workspace_id, type, payload) \
       SELECT public.row_id('job'), workspace_id, 'operation.webhook', jsonb_build_object('deliveryId', id, 'generation', 0) \
       FROM deliveries RETURNING id \
     ), retired AS ( \
       UPDATE jobs SET status = 'completed', lease_until = NULL, last_error = 'EMAIL_CANCELED' \
       WHERE id = $3 AND status = 'pending' RETURNING 1 \
     ) \
     SELECT count(*)::int AS n FROM webhook_jobs",
);

/// Parameters as `mail_scope!`. The email as `MailRow` reads it (api/src/campaigns/views.ts emailColumns).
static EMAIL_READ: Statement = Statement::write(
    "write_w4c_email_read",
    &[Type::TEXT, Type::TEXT, Type::JSONB, Type::BOOL],
    concat!(
        "SELECT e.campaign_id IS NULL AND e.snapshot->'untrustedContent' IS DISTINCT FROM 'false'::jsonb AS untrusted_content, \
           e.id AS email_id, e.region, e.campaign_id, e.from_address, \
           coalesce(e.snapshot->>'fromName', CASE WHEN e.review_id IS NOT NULL THEN \
             (SELECT cr.draft->>'fromName' FROM sending_campaign_reviews cr WHERE cr.id = e.review_id AND cr.workspace_id = e.workspace_id) END) AS from_name, \
           e.snapshot->>'kind' AS kind, e.to_addresses, e.cc_addresses, e.bcc_addresses, e.subject, e.status, e.provider_id, e.simulated, \
           e.attempt_started_at::text AS attempt_started_at, e.error_code, e.suppression_reason, e.scheduled_at::text AS scheduled_at, \
           e.created_at::text AS created_at, e.updated_at::text AS updated_at, e.sender_id AS email_sender_id \
         FROM sending_emails e WHERE ",
        mail_scope!(),
        " LIMIT 1"
    ),
);

/// updateInboundThread: the live addresses that hold the conversation `$2` (visibleThreadAddresses for the workspace
/// itself), or only `$3` when the caller names one. Two rows say the caller must choose.
static THREAD_ADDRESSES: Statement = Statement::write(
    "write_w4c_thread_addresses",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT t.mailbox_id FROM mailbox_threads t \
     WHERE NOT EXISTS (SELECT FROM mailboxes ended WHERE ended.id = t.mailbox_id \
       AND ended.delete_after <= statement_timestamp()) \
     AND t.thread_id = $2 AND t.workspace_id = $1 AND ($3::text IS NULL OR t.mailbox_id = $3) LIMIT 2",
);

/// `mailboxFor`: the address, unless its inbox is being deleted.
static THREAD_MAILBOX: Statement = Statement::write(
    "write_w4c_thread_mailbox",
    &[Type::TEXT, Type::TEXT],
    "SELECT b.id FROM mailboxes b WHERE b.workspace_id = $1 AND b.id = $2 \
     AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp()) LIMIT 1",
);

/// patchThread: `$2` the address, `$3` the conversation, `$4` the changes. The inbox's one writer (it takes the
/// workspace's ingest lane); false when the address does not hold the conversation.
static THREAD_PATCH: Statement = Statement::write(
    "write_w4c_thread_patch",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT inbox_patch_thread($1, $2, $3, $4::jsonb) AS ok",
);

/// api/src/mailbox/events.ts recordEvents for one thread.updated event: parameters as `THREAD_PATCH`. The event takes
/// the workspace's events lane, and each webhook subscribed to it (active ones first, at most 64) gets a delivery and
/// a job (mailboxEventCtes).
static THREAD_EVENT: Statement = Statement::write(
    "write_w4c_thread_event",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    r#"WITH items AS MATERIALIZED (
  SELECT $1::text AS workspace_id, 'thread.updated'::text AS type, $2::text AS mailbox_id, $3::text AS thread_id,
    NULL::text AS message_id, jsonb_build_object('changes', $4::jsonb) AS data, 1::bigint AS ord
), lanes AS (
  INSERT INTO mailbox_write_lanes(workspace_id, lane) SELECT DISTINCT workspace_id, 'events' FROM items ORDER BY workspace_id
  ON CONFLICT (workspace_id, lane) DO UPDATE SET lane = excluded.lane RETURNING workspace_id
), events AS (
  INSERT INTO mailbox_events(workspace_id, type, mailbox_id, thread_id, message_id, data)
  SELECT workspace_id, type, mailbox_id, thread_id, message_id, data FROM items JOIN lanes USING (workspace_id)
  ORDER BY workspace_id, ord RETURNING *
), deliveries AS (
  INSERT INTO mailbox_webhook_deliveries(id, workspace_id, webhook_id, event_seq, payload)
  SELECT public.row_id('mwd'), e.workspace_id, h.id, e.seq,
    jsonb_build_object('id', 'mev_' || e.seq, 'cursor', e.seq::text, 'type', e.type,
      'createdAt', to_char(e.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'addressId', e.mailbox_id, 'threadId', e.thread_id, 'messageId', e.message_id, 'data', e.data)
  FROM events e CROSS JOIN LATERAL (
    SELECT h.id FROM mailbox_webhooks h WHERE h.workspace_id = e.workspace_id
      AND (h.mailbox_ids IS NULL OR (e.type <> 'message.stored' AND h.mailbox_ids ? e.mailbox_id))
      AND h.event_types ? e.type ORDER BY h.paused, h.id LIMIT 64) h
  RETURNING id, workspace_id
), queued AS (
  INSERT INTO jobs(id, type, workspace_id, payload)
  SELECT public.row_id('job'), 'mailbox.webhook', workspace_id, jsonb_build_object('deliveryId', id) FROM deliveries
  RETURNING 1
)
SELECT count(*)::int AS n FROM queued"#,
);

/// The conversation's state at the address `$2`, as AddressState shows it.
static THREAD_STATE: Statement = Statement::write(
    "write_w4c_thread_state",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT t.unread_count, t.archived, t.starred, (t.trashed_at IS NOT NULL) AS trashed, t.spam, t.labels \
     FROM mailbox_threads t WHERE t.workspace_id = $1 AND t.mailbox_id = $2 AND t.thread_id = $3 LIMIT 1",
);

/// redeliverMessage: every routed copy of the message `$2` that finished (a delivered one at most once in ten
/// minutes), to the workspace's active webhooks or only to `$3`.
static MESSAGE_REDELIVER: Statement = Statement::write(
    "write_w4c_message_redeliver",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    requeue_sql!(
        "routed AND payload->>'messageId' = $2 AND status IN ('delivered', 'failed') \
         AND (status = 'failed' OR last_redelivery_at IS NULL OR last_redelivery_at <= now() - interval '10 minutes') \
         AND webhook_id IN (SELECT id FROM mailbox_webhooks WHERE workspace_id = $1 AND NOT paused \
         AND ($3::text IS NULL OR id = $3))"
    ),
);

/// retryInboundDelivery: the webhook, locked.
static INBOUND_HOOK_LOCK: Statement = Statement::write(
    "write_w4c_inbound_hook_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT h.paused FROM mailbox_webhooks h \
     WHERE h.workspace_id = $1 AND h.id = $2 AND h.type = 'webhook' FOR UPDATE OF h",
);

/// retryInboundDelivery: the failed delivery `$3` of the webhook `$2`.
static INBOUND_DELIVERY_RETRY: Statement = Statement::write(
    "write_w4c_inbound_delivery_retry",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    requeue_sql!("webhook_id = $2 AND id = $3 AND status = 'failed'"),
);

/// testSendingWebhook: the sending webhook.
static WEBHOOK_READ: Statement = Statement::write(
    "write_w4c_webhook_read",
    &[Type::TEXT, Type::TEXT],
    "SELECT w.url, w.reconfirm FROM operation_webhooks w WHERE w.workspace_id = $1 AND w.id = $2 LIMIT 1",
);

/// retrySendingDelivery: the sending webhook, held against a change until the transaction ends.
static WEBHOOK_SHARE: Statement = Statement::write(
    "write_w4c_webhook_share",
    &[Type::TEXT, Type::TEXT],
    "SELECT w.paused, w.reconfirm FROM operation_webhooks w \
     WHERE w.workspace_id = $1 AND w.id = $2 FOR SHARE OF w",
);

/// retrySendingDelivery: the delivery `$3` of the webhook `$2`, locked.
static DELIVERY_LOCK: Statement = Statement::write(
    "write_w4c_delivery_lock",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT d.status, d.synthetic, d.generation FROM operation_deliveries d \
     WHERE d.workspace_id = $1 AND d.webhook_id = $2 AND d.id = $3 FOR UPDATE OF d",
);

/// retrySendingDelivery: `$3` the next generation, `$4` `new Date().toISOString()`.
static DELIVERY_RETRY: Statement = Statement::write(
    "write_w4c_delivery_retry",
    &[Type::TEXT, Type::TEXT, Type::INT4, Type::TEXT],
    "UPDATE operation_deliveries SET status = 'pending', generation = $3, updated_at = $4::timestamptz \
     WHERE workspace_id = $1 AND id = $2",
);

/// `enqueue` of an operation.webhook job: `$2` the job, `$3` the delivery, `$4` its generation.
static WEBHOOK_JOB: Statement = Statement::write(
    "write_w4c_webhook_job",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::INT4],
    "INSERT INTO jobs(id, type, workspace_id, payload) \
     VALUES ($2, 'operation.webhook', $1, jsonb_build_object('deliveryId', $3::text, 'generation', $4::int))",
);

/// testSendingWebhook: `$2` the delivery, `$3` the webhook, `$4` the synthetic event's ID and `$5` the event.
static DELIVERY_TEST: Statement = Statement::write(
    "write_w4c_delivery_test",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::JSONB],
    "INSERT INTO operation_deliveries(id, workspace_id, webhook_id, event_id, payload, synthetic) \
     VALUES ($2, $1, $3, $4, $5::jsonb, true)",
);

/// `operationDomain`.
static OPERATION_DOMAIN: Statement = Statement::write(
    "write_w4c_operation_domain",
    &[Type::TEXT, Type::TEXT],
    "SELECT d.name, d.region FROM operation_domains d WHERE d.workspace_id = $1 AND d.id = $2 LIMIT 1",
);

/// `removeHost`'s `hostRows(db, wid, domain.id, true)`: the domain's hosts and those an earlier life of it left below
/// its own row, locked, that row first.
static HOSTS_LOCK: Statement = Statement::write(
    "write_w4c_hosts_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT m.id, m.domain_id, m.name, m.receiving_host, m.parent_id, m.region::text AS region, \
     m.status::text AS status \
     FROM mailbox_domains m WHERE m.workspace_id = $1 AND (m.domain_id = $2 OR m.parent_id IN (\
     SELECT o.id FROM mailbox_domains o WHERE o.workspace_id = $1 AND o.domain_id = $2 AND o.parent_id IS NULL)) \
     ORDER BY (m.parent_id IS NOT NULL), m.created_at, m.id FOR UPDATE OF m",
);

/// `removeHost`: `$3` the status the host moves to. Its last MX check goes with it.
static HOST_REMOVE: Statement = Statement::write(
    "write_w4c_host_remove",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE mailbox_domains SET status = $3, mx = NULL, checked_at = NULL, lost_since = NULL, \
     issue = NULL, enabled_at = NULL, updated_at = $4::timestamptz \
     WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// `rememberHostRemoval` (api/src/domains/claims.ts, api/src/core/states.ts removedHosts): `$2` the host, `$3` its
/// row's domain, `$4` the row it hangs off when it has no receiving host of its own, which must be enabled for the
/// removal to count, and `$5` the row whose enabled hosts below it stop with it (a self-hosted domain's own row).
static HOST_REMOVAL: Statement = Statement::write(
    "write_w4c_host_removal",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO mx_removed_hosts(host, workspace_id, domain_id, removed_at) \
     SELECT h.host, $1::text, h.domain_id, clock_timestamp() FROM (\
     SELECT DISTINCT candidates.host, candidates.domain_id FROM (\
     SELECT $2::text AS host, $3::text AS domain_id \
     WHERE $4::text IS NULL OR EXISTS (SELECT FROM mailbox_domains parent WHERE parent.workspace_id = $1::text \
     AND parent.id = $4::text AND parent.status IN ('provisioning','waiting_for_mx','active')) \
     UNION ALL \
     SELECT coalesce(c.receiving_host, c.name), c.domain_id FROM mailbox_domains c \
     WHERE $5::text IS NOT NULL AND c.workspace_id = $1::text AND c.parent_id = $5::text \
     AND c.receiving_host IS NULL AND c.region <> 'sandbox' AND c.status NOT IN ('disabled','disabling')\
     ) candidates) h \
     ORDER BY h.host, h.domain_id \
     ON CONFLICT (host, workspace_id, domain_id) DO UPDATE SET \
     removed_at = greatest(mx_removed_hosts.removed_at, excluded.removed_at)",
);

/// api/src/mailbox/setup.ts queueReconcile: one reconcile of the region `$2` (job `$3`) unless one is waiting.
static RECONCILE_QUEUE: Statement = Statement::write(
    "write_w4c_reconcile_queue",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO jobs(id, type, workspace_id, payload) \
     SELECT $3::text, 'mailbox.reconcile', $1::text, jsonb_build_object('region', $2::text) \
     WHERE NOT EXISTS (SELECT FROM jobs j WHERE j.workspace_id = $1::text AND j.type = 'mailbox.reconcile' \
     AND j.status = 'pending' AND j.payload->>'region' = $2::text)",
);

/// `hosts.ts views` for the host `$2` as `reads::inbound_domains::RawHost` reads it.
static HOST_VIEW: Statement = Statement::write(
    "write_w4c_host_view",
    &[Type::TEXT, Type::TEXT],
    concat!(
        "SELECT jsonb_build_object('id', m.id, 'domainId', m.domain_id, 'name', coalesce(m.receiving_host, m.name),
  'own', m.parent_id IS NULL, 'status', m.status, 'catchAll', ",
        catch_all_sql!("m"),
        ", 'region', m.region, 'mx', m.mx::text,
  'mxState', CASE WHEN jsonb_typeof(m.mx->'state') = 'string' THEN m.mx->>'state' END,
  'issue', m.issue::text, 'lostSince', m.lost_since::text, 'addressCount', ",
        address_count_sql!("m.id"),
        ",
  'metadata', m.metadata::text, 'createdAt', m.created_at::text, 'updatedAt', m.updated_at::text) AS item
FROM mailbox_domains m
WHERE m.workspace_id = $1::text AND m.id = $2::text
LIMIT 1"
    ),
);

/// disableInboundDomain: the domain's own rows that may move to disabling (states.ts selfHostedFrom), locked.
static DOMAIN_PARENTS_LOCK: Statement = Statement::write(
    "write_w4c_domain_parents_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT m.id, m.domain_id, m.name, m.receiving_host, m.region::text AS region, m.status::text AS status \
     FROM mailbox_domains m WHERE m.workspace_id = $1 AND m.domain_id = $2 AND m.parent_id IS NULL \
     AND m.status IN ('provisioning','waiting_for_mx','active','failed') ORDER BY m.id FOR UPDATE OF m",
);

/// disableInboundDomain: `$2` the rows `DOMAIN_PARENTS_LOCK` holds, `$3` `new Date().toISOString()`.
static DOMAIN_PARENTS_DISABLE: Statement = Statement::write(
    "write_w4c_domain_parents_disable",
    &[Type::TEXT, Type::TEXT_ARRAY, Type::TEXT],
    "UPDATE mailbox_domains SET status = 'disabling', updated_at = $3::timestamptz \
     WHERE workspace_id = $1 AND id = ANY($2::text[])",
);

/// `domainViews` for one domain as `reads::inbound_domains::RawDomain` reads it: `$3` whether the installation is
/// hosted, `$4` whether it sends regionally.
static DOMAIN_VIEW: Statement = Statement::write(
    "write_w4c_domain_view",
    &[Type::TEXT, Type::TEXT, Type::BOOL, Type::BOOL],
    concat!(
        "SELECT jsonb_build_object('id', d.id, 'name', d.name,
  'fallbackRegion', CASE WHEN $4::bool AND EXISTS (SELECT 1 FROM provider_connections shared WHERE shared.workspace_id = $1::text AND shared.kind = 'shared') THEN 'us-east-2' ELSE d.region END,
  'host', CASE WHEN host.id IS NOT NULL THEN jsonb_build_object('name', host.name, 'receivingHost', host.receiving_host, 'region', host.region,
    'status', host.status, 'catchAll', ",
        catch_all_sql!("host"),
        ", 'mx', host.mx::text, 'lastError', host.last_error,
    'enabledAt', host.enabled_at::text, 'checkedAt', host.checked_at::text, 'own', host.parent_id IS NULL) END,
  'acceptSubdomains', own.accept_subdomains, 'setup', claim.setup, 'mxHost', claim.mx_host,
  'others', (SELECT count(*)::int FROM mailbox_domains other
    WHERE other.workspace_id = $1::text AND other.domain_id = d.id AND other.id IS DISTINCT FROM host.id
      AND ($3::bool OR other.parent_id = own.id) AND NOT ",
        removed_sql!("other"),
        "),
  'addressCount', ",
        address_count_sql!("host.id"),
        ") AS item
FROM operation_domains d
LEFT JOIN LATERAL (
  SELECT m.id, m.name, m.receiving_host, m.region, m.status, m.catch_all, m.mx, m.last_error, m.enabled_at, m.checked_at, m.parent_id
  FROM mailbox_domains m
  WHERE m.workspace_id = $1::text AND m.domain_id = d.id AND ($3::bool OR m.parent_id IS NULL)
  ORDER BY ",
        shown_host_order_sql!("m"),
        "
  LIMIT 1
) host ON true
LEFT JOIN LATERAL (
  SELECT o.id, o.accept_subdomains
  FROM mailbox_domains o
  WHERE o.workspace_id = $1::text AND o.domain_id = d.id AND o.parent_id IS NULL
  ORDER BY ",
        shown_host_order_sql!("o"),
        "
  LIMIT 1
) own ON true
LEFT JOIN LATERAL (
  SELECT ",
        setup_sql!("dc"),
        " AS setup, dc.mx_host
  FROM domain_claims dc
  WHERE $3::bool AND dc.workspace_id = d.workspace_id AND dc.name = d.name
  LIMIT 1
) claim ON true
WHERE d.workspace_id = $1::text AND d.id = $2::text
LIMIT 1"
    ),
);

/// api/src/docs/deprecation.ts record: one call of the retiring operation today by the workspace `$1` (none for a
/// request refused before its key was known).
static DEPRECATED_CALL: Statement = Statement::write(
    "write_w4c_deprecated_call",
    &[Type::TEXT],
    "INSERT INTO deprecated_call_days (day, operation, workspace_id, calls) \
     VALUES ((now() AT TIME ZONE 'UTC')::date, 'inviteWorkspaceMember', $1, 1) \
     ON CONFLICT (day, operation, workspace_id) DO UPDATE SET calls = deprecated_call_days.calls + 1",
);

/// deleteAttachment's `attachmentRows(db, a, [id], true)`: `$3` the key and `$4` whether it reads conversation mail.
/// A key that does not reaches the file it uploaded, or one not only in conversation mail
/// (api/src/sending/schemas.ts sharedAttachmentAccess).
static ATTACHMENT_LOCK: Statement = Statement::write(
    "write_w4c_attachment_lock",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    concat!(
        "SELECT a.storage_key, a.source_template_asset_id FROM sending_attachments a \
         WHERE a.workspace_id = $1 AND a.id = $2 AND ($4::bool OR (a.uploaded_by = $3 \
         OR NOT EXISTS (SELECT FROM sending_attachment_links al WHERE al.workspace_id = a.workspace_id \
         AND al.attachment_id = a.id AND (al.owner_type = 'mailbox' OR (al.owner_type = 'email' AND EXISTS (\
         SELECT FROM sending_emails se WHERE se.workspace_id = al.workspace_id AND se.id = al.owner_id AND ",
        mailbox_mail_sql!("se"),
        ")))) OR EXISTS (SELECT FROM sending_attachment_links al WHERE al.workspace_id = a.workspace_id \
         AND al.attachment_id = a.id AND (al.owner_type IN ('campaign', 'review') OR (al.owner_type = 'email' AND EXISTS (\
         SELECT FROM sending_emails se WHERE se.workspace_id = al.workspace_id AND se.id = al.owner_id AND NOT ",
        mailbox_mail_sql!("se"),
        ")))))) ORDER BY a.id FOR UPDATE OF a"
    ),
);

/// deleteAttachment: whether a draft, an email or a campaign still lists the file.
static ATTACHMENT_LINKED: Statement = Statement::write(
    "write_w4c_attachment_linked",
    &[Type::TEXT, Type::TEXT],
    "SELECT 1 AS linked FROM sending_attachment_links l \
     WHERE l.workspace_id = $1 AND l.attachment_id = $2 LIMIT 1",
);

/// `enqueue` of a maintenance.deleteAttachment job: `$2` the job, `$3` the stored object's key.
static STORED_FILE_JOB: Statement = Statement::write(
    "write_w4c_stored_file_job",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO jobs(id, workspace_id, type, payload) \
     VALUES ($2, $1, 'maintenance.deleteAttachment', jsonb_build_object('key', $3::text))",
);

static ATTACHMENT_DELETE: Statement = Statement::write(
    "write_w4c_attachment_delete",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM sending_attachments WHERE workspace_id = $1 AND id = $2",
);

/// deleteTemplateAsset: the asset, locked in a statement of its own, so the check that follows reads what a
/// concurrent replaceLinks or instantiateTemplate committed.
static TEMPLATE_ASSET_LOCK: Statement = Statement::write(
    "write_w4c_template_asset_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT FROM template_assets WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
);

/// deleteTemplateAsset: `$3` the job that removes the stored object. Deleted, with that job, unless a template or a
/// copied attachment still uses it.
static TEMPLATE_ASSET_DELETE: Statement = Statement::write(
    "write_w4c_template_asset_delete",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "WITH target AS ( \
       SELECT id, storage_key FROM template_assets WHERE workspace_id = $1 AND id = $2 \
     ), in_use AS ( \
       SELECT EXISTS (SELECT 1 FROM template_asset_links WHERE workspace_id = $1 AND asset_id = $2) \
         OR EXISTS (SELECT 1 FROM sending_attachments WHERE workspace_id = $1 AND source_template_asset_id = $2) AS used \
     ), deleted AS ( \
       DELETE FROM template_assets \
       WHERE workspace_id = $1 AND id = $2 AND NOT (SELECT used FROM in_use) \
       RETURNING id, storage_key \
     ), queued AS ( \
       INSERT INTO jobs (id, workspace_id, type, payload) \
       SELECT $3::text, $1::text, 'maintenance.deleteAttachment', jsonb_build_object('key', storage_key) \
       FROM deleted \
       RETURNING 1 \
     ) \
     SELECT EXISTS (SELECT 1 FROM target) AS found, (SELECT used FROM in_use) AS in_use, \
       (SELECT count(*)::int FROM queued) AS queued",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &MANUAL_DELIVERY_CHARGE,
        &EMAIL_LOCK,
        &EMAIL_CANCEL,
        &EMAIL_READ,
        &THREAD_ADDRESSES,
        &THREAD_MAILBOX,
        &THREAD_PATCH,
        &THREAD_EVENT,
        &THREAD_STATE,
        &MESSAGE_REDELIVER,
        &INBOUND_HOOK_LOCK,
        &INBOUND_DELIVERY_RETRY,
        &WEBHOOK_READ,
        &WEBHOOK_SHARE,
        &DELIVERY_LOCK,
        &DELIVERY_RETRY,
        &WEBHOOK_JOB,
        &DELIVERY_TEST,
        &OPERATION_DOMAIN,
        &HOSTS_LOCK,
        &HOST_REMOVE,
        &HOST_REMOVAL,
        &RECONCILE_QUEUE,
        &HOST_VIEW,
        &DOMAIN_PARENTS_LOCK,
        &DOMAIN_PARENTS_DISABLE,
        &DOMAIN_VIEW,
        &DEPRECATED_CALL,
        &ATTACHMENT_LOCK,
        &ATTACHMENT_LINKED,
        &STORED_FILE_JOB,
        &ATTACHMENT_DELETE,
        &TEMPLATE_ASSET_LOCK,
        &TEMPLATE_ASSET_DELETE,
    ]
}

// ---------- commands ----------

/// A create's Idempotency-Key and the body `authenticatedCreates` hashes: the JSON as sent, before any schema.
pub(crate) struct Idempotency {
    key: String,
    raw_body: Value,
}

impl Idempotency {
    /// Nothing without a key. A body whose canonical form JavaScript might write differently is TypeScript's.
    fn of(key: Option<&str>, raw_body: Value) -> Option<Option<Self>> {
        let Some(key) = key else {
            return Some(None);
        };
        canonical_json(&raw_body)?;
        Some(Some(Self {
            key: key.to_owned(),
            raw_body,
        }))
    }
}

pub(crate) enum Command {
    CancelEmail(String),
    /// `patch` is the body without `addressId`, as JSON: its labels trimmed and in lower case.
    UpdateThread {
        thread_id: String,
        address_id: Option<String>,
        patch: String,
    },
    RedeliverMessage {
        message_id: String,
        destination: Option<String>,
    },
    RetryDelivery {
        id: String,
        delivery_id: String,
    },
    RetryInboundDelivery {
        id: String,
        delivery_id: String,
    },
    TestWebhook(String),
    RemoveHost {
        domain_id: String,
        host_id: String,
    },
    DisableDomain(String),
    InviteMember {
        idempotency: Option<Idempotency>,
    },
    DeleteAttachment(String),
    DeleteTemplateAsset(String),
}

/// The body as `JSON.parse` reads it, when it is an object. Text holding U+0000 is TypeScript's to refuse
/// (Postgres does, 22021 or 22P05).
fn json_body(body: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(body).ok()?;
    (value.is_object() && !value_has_nul(&value)).then_some(value)
}

/// A strict object's members: nothing for a name the schema doesn't list.
fn members<'a>(value: &'a Value, allowed: &[&str]) -> Option<&'a Map<String, Value>> {
    let members = value.as_object()?;
    members
        .keys()
        .all(|name| allowed.contains(&name.as_str()))
        .then_some(members)
}

/// `labelName`: trimmed and in lower case, then 1 to 64 of `a-z 0-9 space _ . : / -` starting with a letter or
/// digit. A label with anything outside ASCII is left to TypeScript, whose `toLowerCase` may still make it one.
fn label(value: &Value) -> Option<String> {
    let trimmed = js_trim(value.as_str()?);
    if !trimmed.is_ascii() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let starts = bytes
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    let plain = bytes.iter().all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b' ' | b'_' | b'.' | b':' | b'/' | b'-')
    });
    (starts && plain && bytes.len() <= LABEL_MAX).then_some(lower)
}

fn labels(value: &Value) -> Option<Value> {
    let listed = value.as_array()?;
    if listed.len() > LABELS_MAX {
        return None;
    }
    listed
        .iter()
        .map(|item| label(item).map(Value::String))
        .collect::<Option<Vec<Value>>>()
        .map(Value::Array)
}

/// `UpdateInboundThread`: the address, when one is named, and the changes (at least one) as JSON.
fn thread_input(body: &[u8]) -> Option<(Option<String>, String)> {
    let raw = json_body(body)?;
    let supplied = members(
        &raw,
        &[
            "addressId",
            "read",
            "archived",
            "starred",
            "trashed",
            "spam",
            "addLabels",
            "removeLabels",
        ],
    )?;
    let address_id = match supplied.get("addressId") {
        Some(value) => {
            let id = value.as_str()?;
            if !(1..=120).contains(&js_len(id)) {
                return None;
            }
            Some(id.to_owned())
        }
        None => None,
    };
    let mut patch = Map::new();
    for name in ["read", "archived", "starred", "trashed", "spam"] {
        if let Some(value) = supplied.get(name) {
            patch.insert(name.to_owned(), Value::Bool(value.as_bool()?));
        }
    }
    for name in ["addLabels", "removeLabels"] {
        if let Some(value) = supplied.get(name) {
            patch.insert(name.to_owned(), labels(value)?);
        }
    }
    if patch.is_empty() {
        return None;
    }
    let patch = serde_json::to_string(&Value::Object(patch)).ok()?;
    Some((address_id, patch))
}

/// `RedeliverInboundMessage`: the one webhook to redeliver to, if any. JavaScript reads an empty one as none.
fn redeliver_input(body: &[u8]) -> Option<Option<String>> {
    let raw = json_body(body)?;
    let supplied = members(&raw, &["destination"])?;
    match supplied.get("destination") {
        Some(value) => {
            let destination = value.as_str()?;
            (js_len(destination) <= 128)
                .then(|| (!destination.is_empty()).then(|| destination.to_owned()))
        }
        None => Some(None),
    }
}

/// What `z.email()` takes: dot-separated words that end in a letter, digit, `_`, `+` or `-`, then a domain of
/// labels and a TLD of two letters or more.
fn zod_email(text: &str) -> bool {
    let Some((local, domain)) = text.rsplit_once('@') else {
        return false;
    };
    let word =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'\'' | b'+' | b'-');
    let ends_well = local
        .as_bytes()
        .last()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-'));
    if !ends_well
        || local.starts_with('.')
        || local.contains("..")
        || !local.bytes().all(|byte| word(byte) || byte == b'.')
    {
        return false;
    }
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(tld) = labels.pop() else {
        return false;
    };
    !labels.is_empty()
        && tld.len() >= 2
        && tld.bytes().all(|byte| byte.is_ascii_alphabetic())
        && labels.iter().all(|label| {
            label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// `Invite`: an email address, untrimmed, and a role. Only what both `z.email()` and the gateway's own address
/// test take is answered here.
fn invitation(body: &[u8], idempotency_key: Option<&str>) -> Option<Command> {
    let raw = json_body(body)?;
    {
        let supplied = members(&raw, &["email", "role"])?;
        let email = supplied.get("email")?.as_str()?;
        if !zod_email(email) || !is_valid_mail_address(email) {
            return None;
        }
        if !matches!(
            supplied.get("role")?.as_str()?,
            "owner" | "admin" | "member"
        ) {
            return None;
        }
    }
    Some(Command::InviteMember {
        idempotency: Idempotency::of(idempotency_key, raw)?,
    })
}

/// Validates the body before authentication or any statement. Nothing for a body the schema refuses or one
/// whose answer could differ from TypeScript's: the request passes through with its bytes.
pub(crate) fn prepare(
    target: InboundExtraTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    settings: &Owned,
) -> Option<Command> {
    match target {
        InboundExtraTarget::CancelEmail(id) => body.is_empty().then_some(Command::CancelEmail(id)),
        InboundExtraTarget::UpdateInboundThread(thread_id) => {
            let (address_id, patch) = thread_input(body)?;
            Some(Command::UpdateThread {
                thread_id,
                address_id,
                patch,
            })
        }
        InboundExtraTarget::RedeliverInboundMessage(message_id) => {
            Some(Command::RedeliverMessage {
                message_id,
                destination: redeliver_input(body)?,
            })
        }
        InboundExtraTarget::RetryWebhookDelivery { id, delivery_id } => body
            .is_empty()
            .then_some(Command::RetryDelivery { id, delivery_id }),
        InboundExtraTarget::RetryInboundWebhookDelivery { id, delivery_id } => body
            .is_empty()
            .then_some(Command::RetryInboundDelivery { id, delivery_id }),
        InboundExtraTarget::TestWebhook(id) => body.is_empty().then_some(Command::TestWebhook(id)),
        // Hosted, removing a host rewrites its claim's projection: TypeScript's.
        InboundExtraTarget::RemoveReceivingHost { domain_id, host_id } => (body.is_empty()
            && !settings.multi_tenant)
            .then_some(Command::RemoveHost { domain_id, host_id }),
        InboundExtraTarget::DisableInboundDomain(id) => {
            // The domain's view needs to know whether the installation sends regionally.
            settings.regional_sending?;
            body.is_empty().then_some(Command::DisableDomain(id))
        }
        InboundExtraTarget::InviteWorkspaceMember => invitation(body, idempotency_key),
        InboundExtraTarget::DeleteAttachment(id) => {
            body.is_empty().then_some(Command::DeleteAttachment(id))
        }
        InboundExtraTarget::DeleteTemplateAsset(id) => {
            body.is_empty().then_some(Command::DeleteTemplateAsset(id))
        }
    }
}

// ---------- execution ----------

/// Runs `$work` in one write transaction: committed when it succeeds, rolled back when it refuses. The
/// connection returns to the pool only after a clean commit or rollback.
macro_rules! within_tx {
    ($db:expr, |$tx:ident| $work:expr) => {{
        let (mut conn, deadline) = begin_tx($db).await?;
        let mut $tx = conn.transaction(deadline).await?;
        let ran: Result<_, Failure> = $work.await;
        match ran {
            Ok(done) => {
                $tx.commit().await?;
                conn.recycle();
                Ok(done)
            }
            Err(failure) => {
                if $tx.rollback().await {
                    conn.recycle();
                }
                Err(failure)
            }
        }
    }};
}

/// Authenticates the key (a sender's or an approval's is TypeScript's, uncharged) and runs the command. Every
/// answer to inviteWorkspaceMember, a refused key's included, carries the notice's headers.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let retiring = matches!(cmd, Command::InviteMember { .. });
    let notice = || {
        if retiring {
            retiring_headers_for(INVITE_SUCCESSOR)
        } else {
            Vec::new()
        }
    };
    let key = match authenticate(db, settings, key_hash).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            // A key that is unknown or ended, or one over its budget: TypeScript counts the call for no workspace.
            if retiring
                && matches!(
                    failure.status,
                    StatusCode::UNAUTHORIZED | StatusCode::TOO_MANY_REQUESTS
                )
            {
                count_deprecated_call(db, "").await;
            }
            return finish_write(None, started, Err((failure, notice())));
        }
    };
    let workspace = key.row.workspace_id.clone();
    if retiring {
        count_deprecated_call(db, &workspace).await;
    }
    let ran = run(db, settings, &key, path, cmd, audit).await;
    let ran = match ran {
        Ok(done) => Ok(done.with_headers(notice())),
        Err(failure) => Err((failure, notice())),
    };
    finish_write(Some(workspace), started, ran)
}

async fn run(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    match cmd {
        Command::CancelEmail(id) => cancel_email(db, settings, key, &id).await,
        Command::UpdateThread {
            thread_id,
            address_id,
            patch,
        } => update_thread(db, key, &thread_id, address_id.as_deref(), &patch).await,
        Command::RedeliverMessage {
            message_id,
            destination,
        } => {
            mailbox_admin(key, &RECEIVED_MAIL_WRITE, &RECEIVED_MAIL_WRITE_WORKSPACE)?;
            let queued: Result<i32, Failure> = within_tx!(db, |tx| redeliver_message(
                &mut tx,
                key,
                &message_id,
                destination.as_deref()
            ));
            let mut body = Object::open();
            put(&mut body, "queued", &queued?)?;
            Ok(WriteOk::json(body.close()).with_status(StatusCode::ACCEPTED))
        }
        Command::RetryDelivery { id, delivery_id } => {
            webhook_manager(key)?;
            let retried: Result<(), Failure> =
                within_tx!(db, |tx| retry_delivery(&mut tx, key, &id, &delivery_id));
            retried?;
            queued_delivery(&delivery_id)
        }
        Command::RetryInboundDelivery { id, delivery_id } => {
            mailbox_admin(key, &CONFIGURATION_WRITE, &CONFIGURATION_WRITE_WORKSPACE)?;
            let retried: Result<(), Failure> = within_tx!(db, |tx| retry_inbound_delivery(
                &mut tx,
                key,
                &id,
                &delivery_id
            ));
            retried?;
            Ok(WriteOk::json("{\"ok\":true}".to_owned()).with_status(StatusCode::ACCEPTED))
        }
        Command::TestWebhook(id) => {
            webhook_manager(key)?;
            let delivery_id: Result<String, Failure> =
                within_tx!(db, |tx| test_webhook(&mut tx, settings, key, &id));
            queued_delivery(&delivery_id?)
        }
        Command::RemoveHost { domain_id, host_id } => {
            host_admin(key)?;
            let host: Result<RawHost, Failure> = within_tx!(db, |tx| remove_host(
                &mut tx, key, audit, &domain_id, &host_id
            ));
            host_view(&host?, None).map(WriteOk::json)
        }
        Command::DisableDomain(id) => {
            host_admin(key)?;
            let domain: Result<RawDomain, Failure> =
                within_tx!(db, |tx| disable_domain(&mut tx, settings, key, audit, &id));
            domain_view(&domain?).map(|body| WriteOk::json(body).with_status(StatusCode::ACCEPTED))
        }
        Command::InviteMember { idempotency } => {
            let refusal = member_admin_refusal(settings);
            // With a key, authenticatedCreates claims it before the handler refuses; the refusal releases it.
            let Some(idempotency) = idempotency else {
                return Err(refusal);
            };
            within_tx!(db, |tx| refuse_claimed(
                &mut tx,
                key,
                path,
                &idempotency,
                refusal
            ))
        }
        Command::DeleteAttachment(id) => delete_attachment(db, key, &id).await,
        Command::DeleteTemplateAsset(id) => delete_template_asset(db, key, &id).await,
    }
}

// ---------- shared pieces ----------

/// `mailboxAuth`'s administrator for a workspace API key: no sender-domain limit, then manage.
fn mailbox_admin(
    key: &AuthenticatedKey,
    required: &'static Required,
    required_workspace: &'static Required,
) -> Result<(), Failure> {
    auth::require_mailbox_admin(
        &key.row,
        &key.id,
        MAILBOX_AREA,
        required,
        required_workspace,
    )
}

/// `hostAdmin` for a workspace API key: `mailboxAuth`'s administrator. `lasting` only refuses agent tokens.
fn host_admin(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_mailbox_admin(
        &key.row,
        &key.id,
        DOMAINS_AREA,
        &RECEIVING_RULES_WRITE,
        &RECEIVING_RULES_WRITE_WORKSPACE,
    )
}

/// api/src/webhooks/crypto.ts workspaceActor(c, 'manage') for an API key, behind app.ts's unrestrictedRoute guard: a
/// key on no sender domain, then one that manages.
fn webhook_manager(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_unrestricted(&key.row, WEBHOOKS_AREA, &CONFIGURATION_WRITE_WORKSPACE)?;
    auth::require_manage(&key.row, &CONFIGURATION_WRITE)
}

/// `manageTemplates`: `actor(c, 'editContent')` (manage, for an API key), then no sender-domain limit.
fn manage_templates(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
    auth::require_unrestricted(&key.row, TEMPLATES_AREA, &AUDIENCE_WRITE_WORKSPACE)
}

fn conflict(code: &'static str, message: impl Into<String>) -> Failure {
    Failure::new(StatusCode::CONFLICT, code, message)
}

fn fielded(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: &'static str,
) -> Failure {
    let mut failure = Failure::new(status, code, message);
    failure.field = Some(field);
    failure
}

fn put<T: serde::Serialize + ?Sized>(
    object: &mut Object,
    name: &str,
    value: &T,
) -> Result<(), Failure> {
    object.member(name, value).ok_or_else(Failure::internal)
}

/// A column that holds one JSON object, or nothing when its row was not found.
fn found<T: DeserializeOwned>(row: &Row, name: &str) -> Result<Option<T>, Failure> {
    column::<Option<Value>>(row, name)?
        .map(|value| serde_json::from_value(value).map_err(|_| Failure::internal()))
        .transpose()
}

/// `Removed`: `{ id, deleted: true }`.
fn deleted_body(id: &str) -> Result<String, Failure> {
    let mut body = Object::open();
    put(&mut body, "id", id)?;
    body.raw("deleted", "true");
    Ok(body.close())
}

/// `QueuedWebhookDelivery`, answered 202: `{ id, status: "pending" }`.
fn queued_delivery(id: &str) -> Result<WriteOk, Failure> {
    let mut body = Object::open();
    put(&mut body, "id", id)?;
    body.raw("status", "\"pending\"");
    Ok(WriteOk::json(body.close()).with_status(StatusCode::ACCEPTED))
}

/// api/src/core/jobs.ts chargeManualDelivery: `units` queued copies against the workspace's hourly budget of manual
/// webhook posts. Refused inside the caller's transaction, so what it queued rolls back with it.
async fn charge_manual_delivery(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    units: i32,
) -> Result<(), Failure> {
    if units == 0 {
        return Ok(());
    }
    let rows = tx
        .query(&MANUAL_DELIVERY_CHARGE, &[&workspace, &units])
        .await
        .map_err(map_db_error)?;
    if rows.is_empty() || units > MANUAL_DELIVERY_BUDGET {
        let mut refusal = Failure::new(
            StatusCode::TOO_MANY_REQUESTS,
            "WEBHOOK_REDELIVERY_LIMIT",
            "At most 1,000 manual webhook posts per workspace per hour.",
        );
        refusal.retryable = true;
        return Err(refusal);
    }
    Ok(())
}

// ---------- POST /v1/emails/{id}/cancel ----------

/// The email a statement read, as `emails::view` takes it.
fn mail_row(row: &Row) -> Result<MailRow, Failure> {
    Ok(MailRow {
        untrusted_content: column(row, "untrusted_content")?,
        id: column(row, "email_id")?,
        region: column(row, "region")?,
        campaign_id: column(row, "campaign_id")?,
        from: column(row, "from_address")?,
        from_name: column(row, "from_name")?,
        kind: column(row, "kind")?,
        to: column(row, "to_addresses")?,
        cc: column(row, "cc_addresses")?,
        bcc: column(row, "bcc_addresses")?,
        subject: column(row, "subject")?,
        status: column(row, "status")?,
        provider_id: column(row, "provider_id")?,
        simulated: column(row, "simulated")?,
        attempt_started_at: column(row, "attempt_started_at")?,
        error_code: column(row, "error_code")?,
        suppression_reason: column(row, "suppression_reason")?,
        scheduled_at: column(row, "scheduled_at")?,
        created_at: column(row, "created_at")?,
        updated_at: column(row, "updated_at")?,
        sender_id: column(row, "email_sender_id")?,
    })
}

/// cancelEmail: a scheduled email becomes canceled with its event and the email.rejected webhook, and its release is
/// retired; a canceled one is returned as it is. Once it was released to send, 409.
async fn cancel_email(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<WriteOk, Failure> {
    auth::require_send(&key.row, &SEND_EMAIL_ON)?;
    let workspace = key.row.workspace_id.as_str();
    let domains = Json(&key.row.domains);
    // api/src/core/access.ts actorMailAccess for an API key: conversation mail is read only by an unrestricted key that manages.
    let mail_access = key.row.domains.is_empty() && key.row.manages();
    let canceled: Result<(), Failure> =
        within_tx!(db, |tx| cancel_scheduled(&mut tx, key, id, mail_access));
    canceled?;
    let rows = db
        .query(&EMAIL_READ, &[&workspace, &id, &domains, &mail_access])
        .await?;
    let Some(row) = rows.first() else {
        return Err(not_found("Email"));
    };
    // api/src/campaigns/views.ts listedSubject: a key that does not manage reads the subject redacted.
    email_view(&mail_row(row)?, key.row.manages(), settings.senders)
        .map(WriteOk::json)
        .ok_or_else(Failure::internal)
}

async fn cancel_scheduled(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    id: &str,
    mail_access: bool,
) -> Result<(), Failure> {
    let workspace = key.row.workspace_id.as_str();
    let domains = Json(&key.row.domains);
    let rows = tx
        .query(&EMAIL_LOCK, &[&workspace, &id, &domains, &mail_access])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("Email"));
    };
    let status: String = column(row, "status")?;
    if status == "canceled" {
        return Ok(());
    }
    if status != "scheduled" {
        return Err(conflict(
            "EMAIL_NOT_SCHEDULED",
            "Only a scheduled email that has not started sending can be canceled or rescheduled.",
        ));
    }
    // api/src/sending/scheduled.ts releaseJobId.
    let release = format!("release:{id}");
    tx.query(&EMAIL_CANCEL, &[&workspace, &id, &release])
        .await
        .map_err(map_db_error)?;
    Ok(())
}

// ---------- PATCH /v1/inbound/threads/{threadId} ----------

/// updateInboundThread for the workspace itself: the one live address that holds the conversation (or the one the
/// caller names), `patchThread` there, and the conversation's state at that address.
async fn update_thread(
    db: &Database,
    key: &AuthenticatedKey,
    thread_id: &str,
    address_id: Option<&str>,
    patch: &str,
) -> Result<WriteOk, Failure> {
    mailbox_admin(key, &RECEIVED_MAIL_WRITE, &RECEIVED_MAIL_WRITE_WORKSPACE)?;
    let workspace = key.row.workspace_id.as_str();
    let options = db
        .query(&THREAD_ADDRESSES, &[&workspace, &thread_id, &address_id])
        .await?;
    let mailbox: String = match options.as_slice() {
        [] => return Err(not_found("Thread")),
        [only] => column(only, "mailbox_id")?,
        _ => {
            return Err(fielded(
                StatusCode::CONFLICT,
                "ADDRESS_REQUIRED",
                "Choose an address before changing its conversation state.",
                "addressId",
            ));
        }
    };
    let live = db.query(&THREAD_MAILBOX, &[&workspace, &mailbox]).await?;
    if live.is_empty() {
        return Err(not_found("Receiving address"));
    }
    let patched: Result<(), Failure> = within_tx!(db, |tx| patch_thread(
        &mut tx, workspace, &mailbox, thread_id, patch
    ));
    patched?;
    let rows = db
        .query(&THREAD_STATE, &[&workspace, &mailbox, &thread_id])
        .await?;
    // AddressState has no answer for a conversation that went meanwhile.
    let row = rows.first().ok_or_else(Failure::internal)?;
    let unread: i32 = column(row, "unread_count")?;
    let labels: Vec<String> = column(row, "labels")?;
    let mut body = Object::open();
    put(&mut body, "addressId", &mailbox)?;
    put(&mut body, "unreadCount", &unread)?;
    put(&mut body, "archived", &column::<bool>(row, "archived")?)?;
    put(&mut body, "starred", &column::<bool>(row, "starred")?)?;
    put(&mut body, "trashed", &column::<bool>(row, "trashed")?)?;
    put(&mut body, "spam", &column::<bool>(row, "spam")?)?;
    put(&mut body, "labels", &labels)?;
    Ok(WriteOk::json(body.close()))
}

/// `patchThread`'s transaction: the inbox's writer, then the thread.updated event and its webhook deliveries.
async fn patch_thread(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    mailbox: &str,
    thread_id: &str,
    patch: &str,
) -> Result<(), Failure> {
    let rows = tx
        .query(&THREAD_PATCH, &[&workspace, &mailbox, &thread_id, &patch])
        .await
        .map_err(map_db_error)?;
    let ok = match rows.first() {
        Some(row) => column::<Option<bool>>(row, "ok")?.unwrap_or(false),
        None => false,
    };
    if !ok {
        return Err(Failure::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Thread was not found in this inbox.",
        ));
    }
    tx.query(&THREAD_EVENT, &[&workspace, &mailbox, &thread_id, &patch])
        .await
        .map_err(map_db_error)?;
    Ok(())
}

// ---------- inbound webhook redelivery ----------

/// `redeliverMessage`: how many copies it queued, each charged as one manual post.
async fn redeliver_message(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    message_id: &str,
    destination: Option<&str>,
) -> Result<i32, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&MESSAGE_REDELIVER, &[&workspace, &message_id, &destination])
        .await
        .map_err(map_db_error)?;
    let queued: i32 = column(rows.first().ok_or_else(Failure::internal)?, "n")?;
    charge_manual_delivery(tx, workspace, queued).await?;
    Ok(queued)
}

/// `retryInboundDelivery`: a failed delivery of an active webhook, queued again and charged as one manual post.
async fn retry_inbound_delivery(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    id: &str,
    delivery_id: &str,
) -> Result<(), Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&INBOUND_HOOK_LOCK, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let Some(hook) = rows.first() else {
        return Err(not_found("Webhook"));
    };
    if column::<bool>(hook, "paused")? {
        return Err(conflict(
            "ENDPOINT_PAUSED",
            "Resume the webhook before retrying.",
        ));
    }
    let rows = tx
        .query(&INBOUND_DELIVERY_RETRY, &[&workspace, &id, &delivery_id])
        .await
        .map_err(map_db_error)?;
    let queued: i32 = column(rows.first().ok_or_else(Failure::internal)?, "n")?;
    if queued == 0 {
        return Err(conflict(
            "DELIVERY_NOT_FAILED",
            "No failed delivery on this endpoint.",
        ));
    }
    charge_manual_delivery(tx, workspace, 1).await
}

// ---------- sending webhooks ----------

/// api/src/webhooks/deliveries.ts webhookNeedsUrl: nothing is posted to a held webhook until its URL is sent again.
fn webhook_needs_url() -> Failure {
    fielded(
        StatusCode::CONFLICT,
        "WEBHOOK_URL_REQUIRED",
        "Deliveries were held when the approval that set up or changed this webhook was removed, and its URL is write-only. Send the URL again to resume; the webhook then gets a new signing secret.",
        "url",
    )
}

/// What api/src/webhooks/crypto.ts webhookUrl refuses in a URL, by message.
const URL_REQUIRED: &str = "A public HTTPS webhook URL is required.";
const URL_NOT_PUBLIC: &str =
    "Webhook endpoints must use public HTTPS DNS names without credentials or fragments.";

/// api/src/webhooks/crypto.ts webhookUrl for a stored URL, which is `URL.toString()`'s own writing: its host, or the
/// message of what the URL is refused for (not HTTPS, credentials, a fragment, an address, a name that is not public).
fn stored_webhook_host(url: &str) -> Result<String, &'static str> {
    let Some(rest) = url.strip_prefix("https://") else {
        let parses = url.split_once(':').is_some_and(|(scheme, _)| {
            scheme
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic())
                && scheme
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        });
        return Err(if parses { URL_NOT_PUBLIC } else { URL_REQUIRED });
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.is_empty() {
        return Err(URL_REQUIRED);
    }
    let fragment = rest
        .split_once('#')
        .is_some_and(|(_, hash)| !hash.is_empty());
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
        _ => authority,
    }
    .to_ascii_lowercase();
    let reserved = host.rsplit('.').next().is_some_and(|last| {
        matches!(
            last,
            "localhost" | "local" | "internal" | "invalid" | "test" | "home" | "lan" | "arpa"
        )
    });
    if authority.contains('@')
        || fragment
        || host.starts_with('[')
        || host.parse::<Ipv4Addr>().is_ok()
        || !host.contains('.')
        || reserved
        || host.ends_with('.')
    {
        return Err(URL_NOT_PUBLIC);
    }
    Ok(host)
}

/// `testSendingWebhook`: one synthetic email.delivered delivery and its job, charged as one manual post. Nothing is
/// posted here.
async fn test_webhook(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&WEBHOOK_READ, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let Some(endpoint) = rows.first() else {
        return Err(not_found("Webhook"));
    };
    let url: String = column(endpoint, "url")?;
    match stored_webhook_host(&url) {
        Ok(host) if is_own_webhook_host(settings, &host) => {
            return Err(webhook_self_url_refusal());
        }
        Ok(_) => {}
        Err(message) => {
            return Err(fielded(
                StatusCode::UNPROCESSABLE_ENTITY,
                "INVALID_WEBHOOK_URL",
                message,
                "url",
            ));
        }
    }
    if column::<bool>(endpoint, "reconfirm")? {
        return Err(webhook_needs_url());
    }
    let delivery_id = row_id("whd");
    let event_id = new_id("evt_test");
    let event = json!({
        "id": event_id,
        "type": "email.delivered",
        "createdAt": clock::now_iso(),
        "workspaceId": workspace,
        "region": null,
        "data": {
            "synthetic": true,
            "test": true,
            "message": "Explicit webhook endpoint test. No email was sent.",
        },
    });
    charge_manual_delivery(tx, workspace, 1).await?;
    tx.query(
        &DELIVERY_TEST,
        &[&workspace, &delivery_id, &id, &event_id, &Json(&event)],
    )
    .await
    .map_err(map_db_error)?;
    let job = row_id("job");
    tx.query(&WEBHOOK_JOB, &[&workspace, &job, &delivery_id, &0_i32])
        .await
        .map_err(map_db_error)?;
    Ok(delivery_id)
}

/// `retrySendingDelivery`: a delivery that is not pending, pending again one generation on with its job, charged as
/// one manual post. A paused webhook retries only its tests.
async fn retry_delivery(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    id: &str,
    delivery_id: &str,
) -> Result<(), Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&WEBHOOK_SHARE, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let Some(endpoint) = rows.first() else {
        return Err(not_found("Webhook"));
    };
    if column::<bool>(endpoint, "reconfirm")? {
        return Err(webhook_needs_url());
    }
    let paused: bool = column(endpoint, "paused")?;
    let rows = tx
        .query(&DELIVERY_LOCK, &[&workspace, &id, &delivery_id])
        .await
        .map_err(map_db_error)?;
    let Some(delivery) = rows.first() else {
        return Err(not_found("Delivery"));
    };
    if paused && !column::<bool>(delivery, "synthetic")? {
        return Err(conflict(
            "ENDPOINT_PAUSED",
            "Resume the webhook before retrying.",
        ));
    }
    if column::<String>(delivery, "status")? == "pending" {
        return Err(conflict(
            "DELIVERY_PENDING",
            "This delivery already has a pending attempt.",
        ));
    }
    let generation = column::<i32>(delivery, "generation")?
        .checked_add(1)
        .ok_or_else(Failure::internal)?;
    let now = clock::now_iso();
    tx.query(
        &DELIVERY_RETRY,
        &[&workspace, &delivery_id, &generation, &now],
    )
    .await
    .map_err(map_db_error)?;
    let job = row_id("job");
    tx.query(&WEBHOOK_JOB, &[&workspace, &job, &delivery_id, &generation])
        .await
        .map_err(map_db_error)?;
    charge_manual_delivery(tx, workspace, 1).await
}

// ---------- /v1/inbound/domains ----------

/// api/src/core/states.ts hostEnabled.
fn host_enabled(status: &str) -> bool {
    matches!(status, "provisioning" | "waiting_for_mx" | "active")
}

/// `operationDomain`: the workspace's domain's name and region.
async fn operation_domain(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    id: &str,
) -> Result<(String, String), Failure> {
    let rows = tx
        .query(&OPERATION_DOMAIN, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    match rows.first() {
        Some(row) => Ok((column(row, "name")?, column(row, "region")?)),
        None => Err(not_found("Domain")),
    }
}

/// `queueReconcile`: one reconcile per region unless one is already waiting.
async fn queue_reconcile(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    region: &str,
) -> Result<(), Failure> {
    let job = row_id("job");
    tx.query(&RECONCILE_QUEUE, &[&workspace, &region, &job])
        .await
        .map_err(map_db_error)?;
    Ok(())
}

/// removeReceivingHost on a self-hosted installation (`removeHost`): the domain's own host moves to disabling with
/// its receipt rule (a reconcile is queued, and its enabled hosts below it stop with it) unless its setup had failed;
/// any other host is disabled. The removal is remembered and an `inbound_host.delete` audit row is written; a host
/// removed already is left as it is.
async fn remove_host(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    domain_id: &str,
    host_id: &str,
) -> Result<RawHost, Failure> {
    let workspace = key.row.workspace_id.as_str();
    operation_domain(tx, workspace, domain_id).await?;
    let rows = tx
        .query(&HOSTS_LOCK, &[&workspace, &domain_id])
        .await
        .map_err(map_db_error)?;
    let mut target = None;
    for row in &rows {
        if column::<String>(row, "id")? == host_id {
            target = Some(row);
            break;
        }
    }
    let Some(row) = target else {
        return Err(not_found("Receiving host"));
    };
    let status: String = column(row, "status")?;
    if !removed(&status) {
        let receiving_host: Option<String> = column(row, "receiving_host")?;
        let parent_id: Option<String> = column(row, "parent_id")?;
        let region: String = column(row, "region")?;
        let row_domain: String = column(row, "domain_id")?;
        let name: String = column(row, "name")?;
        let own = parent_id.is_none();
        let next = if own && status != "failed" {
            "disabling"
        } else {
            "disabled"
        };
        // rememberHostRemoval: a host without a receiving host of its own counts only while the row above it is enabled.
        let inherits = receiving_host.as_deref().is_none_or(str::is_empty);
        let above = parent_id.filter(|id| inherits && !id.is_empty());
        let host = receiving_host.unwrap_or(name);
        let now = clock::now_iso();
        tx.query(&HOST_REMOVE, &[&workspace, &host_id, &next, &now])
            .await
            .map_err(map_db_error)?;
        if region != "sandbox" {
            let below = (own && host_enabled(&status)).then_some(host_id);
            tx.query(
                &HOST_REMOVAL,
                &[&workspace, &host, &row_domain, &above, &below],
            )
            .await
            .map_err(map_db_error)?;
        }
        if next == "disabling" {
            queue_reconcile(tx, workspace, &region).await?;
        }
        let summary = json!({
            "before": { "domainId": domain_id, "name": host, "status": status },
        });
        record_audit(
            tx,
            workspace,
            &key.id,
            audit,
            "inbound_host.delete",
            Some("inbound_host"),
            Some(host_id),
            &summary,
        )
        .await
        .map_err(map_db_error)?;
    }
    let rows = tx
        .query(&HOST_VIEW, &[&workspace, &host_id])
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    found::<RawHost>(row, "item")?.ok_or_else(Failure::internal)
}

/// disableInboundDomain: hosted, receiving follows DNS and is not turned off here. Self-hosted, the domain's own rows
/// that receive (or whose setup failed) move to disabling, each removal is remembered with the enabled hosts below
/// it, a reconcile of the domain's region is queued and an `inbound_domain.disable` audit row is written.
async fn disable_domain(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
) -> Result<RawDomain, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let (name, region) = operation_domain(tx, workspace, id).await?;
    if settings.multi_tenant {
        return Err(conflict(
            "HOSTED_RECEIVING_MANAGED",
            "Receiving follows verified DNS. Remove the MX record to stop delivery.",
        ));
    }
    let parents = tx
        .query(&DOMAIN_PARENTS_LOCK, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    if !parents.is_empty() {
        let mut ids = Vec::with_capacity(parents.len());
        for parent in &parents {
            ids.push(column::<String>(parent, "id")?);
        }
        let now = clock::now_iso();
        tx.query(&DOMAIN_PARENTS_DISABLE, &[&workspace, &ids, &now])
            .await
            .map_err(map_db_error)?;
        for (parent, parent_id) in parents.iter().zip(&ids) {
            if column::<String>(parent, "region")? == "sandbox" {
                continue;
            }
            let receiving_host: Option<String> = column(parent, "receiving_host")?;
            let host = match receiving_host {
                Some(host) => host,
                None => column(parent, "name")?,
            };
            let row_domain: String = column(parent, "domain_id")?;
            let status: String = column(parent, "status")?;
            let above: Option<&str> = None;
            let below = host_enabled(&status).then_some(parent_id.as_str());
            tx.query(
                &HOST_REMOVAL,
                &[&workspace, &host, &row_domain, &above, &below],
            )
            .await
            .map_err(map_db_error)?;
        }
        queue_reconcile(tx, workspace, &region).await?;
        let summary = json!({ "before": { "name": name } });
        record_audit(
            tx,
            workspace,
            &key.id,
            audit,
            "inbound_domain.disable",
            Some("domain"),
            Some(id),
            &summary,
        )
        .await
        .map_err(map_db_error)?;
    }
    let regional = settings.regional_sending == Some(true);
    let rows = tx
        .query(
            &DOMAIN_VIEW,
            &[&workspace, &id, &settings.multi_tenant, &regional],
        )
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    found::<RawDomain>(row, "item")?.ok_or_else(Failure::internal)
}

// ---------- POST /v1/workspaces/current/members ----------

/// api/src/docs/deprecation.ts noticeResponse's count, committed on its own whatever the request's answer. Like
/// TypeScript's, a count that cannot be written is lost: it never changes the answer.
async fn count_deprecated_call(db: &Database, workspace: &str) {
    drop(db.query(&DEPRECATED_CALL, &[&workspace]).await);
}

/// `memberAdmin` for an API key: no such endpoint on a self-hosted installation, and hosted only a person.
fn member_admin_refusal(settings: &Owned) -> Failure {
    if settings.multi_tenant {
        auth::dashboard_auth_required()
    } else {
        not_found("Endpoint")
    }
}

/// `authenticatedCreates` around a handler that refuses: the claim (a key in use or used for another body is its
/// own refusal, a finished request's answer is replayed), then the refusal, which releases it.
async fn refuse_claimed(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    route: &str,
    idempotency: &Idempotency,
    refusal: Failure,
) -> Result<WriteOk, Failure> {
    let scope = IdempotencyScope {
        workspace_id: &key.row.workspace_id,
        actor_key_id: &key.id,
        path: route,
        key: &idempotency.key,
    };
    let hash =
        create_middleware_hash(&idempotency.raw_body, &key.row).ok_or_else(Failure::internal)?;
    match claim_idempotency(tx, &scope, &hash).await? {
        ClaimOutcome::Owned => Err(refusal),
        ClaimOutcome::Replayed(stored) => unwrap_create_replay(stored, route, StatusCode::CREATED),
    }
}

// ---------- DELETE /v1/attachments/{id} ----------

/// api/src/sending/mime.ts attachmentProblems and attachmentRefusal for a file that is not there, or not this key's
/// to reach.
fn attachment_not_found(id: &str) -> Failure {
    let line = format!(
        "attachments.0: {id} was not found in this workspace: upload the file (POST /v1/attachments, or /v1/attachments/upload for raw bytes) and list the id it returns"
    );
    let mut failure = Failure::new(
        StatusCode::NOT_FOUND,
        "ATTACHMENT_NOT_FOUND",
        format!("{line}."),
    );
    failure.field = Some("attachments.0");
    failure.details = Some(Box::new(Details::Json(json!([{
        "attachment": 0,
        "id": id,
        "code": "ATTACHMENT_NOT_FOUND",
        "message": line,
    }]))));
    failure
}

/// deleteAttachment's refusal of a key limited to sender domains (unrestrictedRequired with its note): attachments
/// belong to the workspace, so such a key can't show one is its own.
fn attachment_key_refusal(key: &AuthenticatedKey) -> Result<(), Failure> {
    let Err(mut refusal) =
        auth::require_unrestricted(&key.row, ATTACHMENT_AREA, &SEND_EMAIL_ON_WORKSPACE)
    else {
        return Ok(());
    };
    // The note comes before what the endpoint needs.
    let needs = refusal
        .message
        .strip_suffix(SEND_WORKSPACE_NEEDS)
        .map(str::len);
    match needs {
        Some(at) => refusal.message.insert_str(at, ATTACHMENT_NOTE),
        None => refusal.message.push_str(ATTACHMENT_NOTE),
    }
    Err(refusal)
}

/// deleteAttachment: a file no draft, email or campaign lists is deleted, and its stored object with it unless a
/// template asset holds that. `attachmentRows`' size check never refuses one file: the table holds none above 25 MiB
/// (migration 347).
async fn delete_attachment(
    db: &Database,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<WriteOk, Failure> {
    auth::require_send(&key.row, &SEND_EMAIL_ON)?;
    attachment_key_refusal(key)?;
    let deleted: Result<(), Failure> =
        within_tx!(db, |tx| delete_unused_attachment(&mut tx, key, id));
    deleted?;
    deleted_body(id).map(WriteOk::json)
}

async fn delete_unused_attachment(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<(), Failure> {
    let workspace = key.row.workspace_id.as_str();
    // api/src/sending/schemas.ts scopedAttachment: a key that reads conversation mail reaches every file.
    let mail_access = key.row.domains.is_empty() && key.row.manages();
    let rows = tx
        .query(&ATTACHMENT_LOCK, &[&workspace, &id, &key.id, &mail_access])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(attachment_not_found(id));
    };
    let storage_key: String = column(row, "storage_key")?;
    let source: Option<String> = column(row, "source_template_asset_id")?;
    let linked = tx
        .query(&ATTACHMENT_LINKED, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    if !linked.is_empty() {
        return Err(conflict(
            "ATTACHMENT_IN_USE",
            "Remove this attachment from all drafts first; queued and retained emails keep their immutable attachment references.",
        ));
    }
    if source.as_deref().is_none_or(str::is_empty) {
        let job = row_id("job");
        tx.query(&STORED_FILE_JOB, &[&workspace, &job, &storage_key])
            .await
            .map_err(map_db_error)?;
    }
    tx.query(&ATTACHMENT_DELETE, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    Ok(())
}

// ---------- DELETE /v1/template-assets/{id} ----------

/// deleteTemplateAsset: an asset no template and no copied attachment uses is deleted, with a job that removes its
/// stored object.
async fn delete_template_asset(
    db: &Database,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<WriteOk, Failure> {
    manage_templates(key)?;
    let outcome: Result<(bool, bool), Failure> =
        within_tx!(db, |tx| delete_unused_asset(&mut tx, key, id));
    let (found, in_use) = outcome?;
    if !found {
        return Err(not_found("Template asset"));
    }
    if in_use {
        return Err(conflict(
            "TEMPLATE_ASSET_IN_USE",
            "Remove this asset from template drafts, published revisions, and retained campaigns first.",
        ));
    }
    deleted_body(id).map(WriteOk::json)
}

/// Whether the asset was there, and whether something still uses it (it is deleted only when nothing does).
async fn delete_unused_asset(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<(bool, bool), Failure> {
    let workspace = key.row.workspace_id.as_str();
    tx.query(&TEMPLATE_ASSET_LOCK, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let job = row_id("job");
    let rows = tx
        .query(&TEMPLATE_ASSET_DELETE, &[&workspace, &id, &job])
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    Ok((column(row, "found")?, column(row, "in_use")?))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn statements_are_this_modules_own_and_name_their_parameters() {
        let all = statements();
        assert_eq!(all.len(), 34);
        let mut names = BTreeSet::new();
        for statement in &all {
            assert!(
                statement.name.starts_with("write_w4c_"),
                "{}",
                statement.name
            );
            assert!(names.insert(statement.name), "{}", statement.name);
            for n in 1..=statement.params.len() {
                assert!(
                    statement.sql.contains(&format!("${n}")),
                    "{} ${n}",
                    statement.name
                );
            }
            let beyond = format!("${}", statement.params.len() + 1);
            assert!(!statement.sql.contains(&beyond), "{}", statement.name);
        }
    }

    #[test]
    fn a_thread_change_is_the_strict_schema_with_one_state_field() {
        assert_eq!(
            thread_input(br#"{"read":true}"#),
            Some((None, r#"{"read":true}"#.to_owned()))
        );
        assert_eq!(
            thread_input(
                br#"{"addressId":"mbx_1","starred":false,"addLabels":["  To Do ","a/b:c.d_e-f"],"removeLabels":[]}"#
            ),
            Some((
                Some("mbx_1".to_owned()),
                r#"{"addLabels":["to do","a/b:c.d_e-f"],"removeLabels":[],"starred":false}"#.to_owned()
            ))
        );
        let long = format!(r#"{{"addLabels":["{}"]}}"#, "a".repeat(65));
        let many = format!(r#"{{"removeLabels":[{}]}}"#, vec![r#""a""#; 21].join(","));
        for refused in [
            &br#"{}"#[..],
            br#"[]"#,
            br#"{"addressId":"mbx_1"}"#,
            br#"{"addressId":"","read":true}"#,
            br#"{"read":null}"#,
            br#"{"read":"true"}"#,
            br#"{"read":true,"seen":true}"#,
            br#"{"addLabels":["-a"]}"#,
            br#"{"addLabels":["a,b"]}"#,
            br#"{"addLabels":["  "]}"#,
            br#"{"addLabels":"a"}"#,
            br#"{"addLabels":["\u212a"]}"#,
            br#"{"addLabels":["a\u0000"]}"#,
            long.as_bytes(),
            many.as_bytes(),
            b"",
        ] {
            assert!(thread_input(refused).is_none(), "{refused:?}");
        }
    }

    #[test]
    fn a_redelivery_names_one_webhook_or_none() {
        assert_eq!(redeliver_input(b"{}"), Some(None));
        assert_eq!(redeliver_input(br#"{"destination":""}"#), Some(None));
        assert_eq!(
            redeliver_input(br#"{"destination":"mwh_1"}"#),
            Some(Some("mwh_1".to_owned()))
        );
        let long = format!(r#"{{"destination":"{}"}}"#, "a".repeat(129));
        for refused in [
            &b""[..],
            b"null",
            br#"{"destination":null}"#,
            br#"{"destination":1}"#,
            br#"{"destination":"mwh_1","all":true}"#,
            long.as_bytes(),
        ] {
            assert!(redeliver_input(refused).is_none(), "{refused:?}");
        }
    }

    #[test]
    fn an_invitation_is_an_address_and_a_role() {
        assert!(matches!(
            invitation(br#"{"email":"Ada@Example.com","role":"admin"}"#, None),
            Some(Command::InviteMember { idempotency: None })
        ));
        assert!(matches!(
            invitation(
                br#"{"email":"ada@example.com","role":"owner"}"#,
                Some("key-1")
            ),
            Some(Command::InviteMember {
                idempotency: Some(_)
            })
        ));
        for refused in [
            &br#"{"email":"ada@example.com"}"#[..],
            br#"{"email":"ada@example.com","role":"viewer"}"#,
            br#"{"email":" ada@example.com","role":"member"}"#,
            br#"{"email":"ada@example","role":"member"}"#,
            br#"{"email":"ada@example.com","role":"member","name":"Ada"}"#,
        ] {
            assert!(invitation(refused, None).is_none());
        }
    }

    #[test]
    fn a_stored_webhook_url_is_checked_as_typescript_checks_it() {
        assert_eq!(
            stored_webhook_host("https://hooks.example.com/cb?a=1"),
            Ok("hooks.example.com".to_owned())
        );
        assert_eq!(
            stored_webhook_host("https://my_host.example.com:8443/"),
            Ok("my_host.example.com".to_owned())
        );
        assert_eq!(
            stored_webhook_host("https://xn--bcher-kva.example/#"),
            Ok("xn--bcher-kva.example".to_owned())
        );
        for refused in [
            "http://hooks.example.com/cb",
            "https://user@hooks.example.com/",
            "https://hooks.example.com/cb#part",
            "https://[::1]/",
            "https://203.0.113.9/",
            "https://localhost/",
            "https://hooks.internal/",
            "https://hooks.example.com./",
        ] {
            assert_eq!(
                stored_webhook_host(refused),
                Err(URL_NOT_PUBLIC),
                "{refused}"
            );
        }
        assert_eq!(stored_webhook_host("hooks.example.com"), Err(URL_REQUIRED));
        assert_eq!(stored_webhook_host("https://"), Err(URL_REQUIRED));
    }

    #[test]
    fn a_domain_key_is_told_attachments_expire_before_what_the_endpoint_needs() {
        let limited = AuthenticatedKey {
            id: "key_1".to_owned(),
            row: crate::auth::tests::key(&["send"], &["acme.com"]),
        };
        let refusal = attachment_key_refusal(&limited).err();
        let message = refusal
            .as_ref()
            .map(|failure| failure.message.as_str())
            .unwrap_or_default();
        assert!(
            message.ends_with(
                " Unused attachments are removed automatically after 30 days. Needs Send email on the whole workspace."
            ),
            "{message}"
        );
        assert!(
            message.contains("Deleting an attachment needs"),
            "{message}"
        );
        assert_eq!(
            refusal.as_ref().map(|failure| failure.code),
            Some("UNRESTRICTED_KEY_REQUIRED")
        );
        let whole = AuthenticatedKey {
            id: "key_2".to_owned(),
            row: crate::auth::tests::key(&["send"], &[]),
        };
        assert!(attachment_key_refusal(&whole).is_ok());
    }

    #[test]
    fn answers_are_written_in_typescripts_order() {
        assert_eq!(
            deleted_body("att_1").ok().as_deref(),
            Some(r#"{"id":"att_1","deleted":true}"#)
        );
        let missing = attachment_not_found("att_9");
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
        assert_eq!(missing.field, Some("attachments.0"));
        assert!(
            missing
                .message
                .starts_with("attachments.0: att_9 was not found")
        );
        assert!(missing.message.ends_with("list the id it returns."));
        assert!(host_enabled("waiting_for_mx") && !host_enabled("failed"));
    }
}
