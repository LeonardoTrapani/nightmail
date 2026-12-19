//! R5b write handlers for inbound webhooks, named endpoints, a contact, a campaign draft and a scheduled email (`w3`,
//! 8 operations):
//! - `POST /v1/inbound/webhooks` (`createInboundWebhook`, api/src/webhooks/endpoints.ts)
//! - `PATCH /v1/inbound/webhooks/{id}` (`updateInboundWebhook`; never `paused: false`)
//! - `POST /v1/endpoints` (`createEndpoint`; Slack, Discord and webhook, never a forward)
//! - `PATCH /v1/endpoints/{name}` (`updateEndpoint`; never `paused: false`)
//! - `PUT /v1/endpoints/{name}/reply-forwarding` (`setEndpointReplyForwarding`, api/src/mailbox/relay/routes.ts; only
//!   `enabled: false`)
//! - `DELETE /v1/contacts/{id}` (`deleteContact`, api/src/audience/routes.ts and api/src/flows/erase.ts)
//! - `DELETE /v1/campaigns/{id}` (`deleteCampaign`, api/src/campaigns/routes.ts)
//! - `POST /v1/emails/{id}/reschedule` (`rescheduleEmail`, api/src/sending/routes.ts; only a time more than a minute away)
//!
//! Each change runs in one transaction, with its `audit_events` row where TypeScript writes one. A body outside the
//! shape answered here (an unknown key, a URL `new URL()` would rewrite, an unpause, a forward, `enabled: true`, a time
//! near either bound) is TypeScript's to answer: `prepare` returns nothing for it. None of these enqueues a job that
//! needs a wake, sends mail or calls out.

use std::cmp::Ordering;

use axum::http::StatusCode;
use serde_json::{Map, Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::{Json, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, DbError, Statement, WriteTx, column};
use crate::emails::{MailRow, view as email_view};
use crate::reads::audience_campaigns::Object;
use crate::reads::not_found;
use crate::reads::webhook_crypto::{
    WebhookKeys, hmac_sha256_b64, webhook_secret, webhook_url_hint,
};
use crate::reads::webhooks_endpoints::{
    RawEndpoint, RawForwarding, RawInboundWebhook, endpoint_view, forwarding_view,
    inbound_webhook_view, missing_endpoint,
};
use crate::reads::workspace_identity::{receiving_policy, region_settings_missing};
use crate::respond::{
    AUDIENCE_WRITE, AUDIENCE_WRITE_WORKSPACE, CONFIGURATION_WRITE, CONFIGURATION_WRITE_WORKSPACE,
    Failure, SEND_EMAIL_ON, SEND_EMAIL_ON_WORKSPACE,
};
use crate::writes::{
    AuditMeta, AuthenticatedKey, ClaimOutcome, EndpointsHooksTarget, IdempotencyScope, WriteOk,
    begin_tx, canonical_json, canonical_webhook_url, claim_idempotency,
    complete_create_idempotency, create_middleware_hash, is_own_webhook_host, is_routing_key,
    js_len, lock_mailbox_lane, map_db_error, new_id, parse_webhook_headers, record_audit,
    request_hash, unwrap_create_replay, value_has_nul, webhook_self_url_refusal,
};

/// api/src/core/errors.ts RESTRICTED_AREAS, for `/v1/inbound/*` and for the audience.
const MAILBOX_AREA: &str = "Received mail and inboxes need";
const AUDIENCE_AREA: &str = "The workspace audience needs";

/// api/src/mailbox/events.ts inboundEventTypes.
const INBOUND_EVENT_TYPES: [&str; 17] = [
    "message.received",
    "message.junk",
    "message.stored",
    "message.queued",
    "message.sent",
    "message.delivered",
    "message.delayed",
    "message.bounced",
    "message.complained",
    "message.failed",
    "thread.updated",
    "address.created",
    "address.deleted",
    "inbox.created",
    "inbox.deleted",
    "message.held",
    "inbox.quota_exceeded",
];

/// api/src/webhooks/endpoints.ts ENDPOINT_CAPS.
const CAP_SUBSCRIBED: i64 = 32;
const CAP_ROUTE_ONLY: i64 = 500;

/// api/src/flows/keys.ts CLOSED_KEY: the request hash of a step key that was closed.
const CLOSED_KEY: &str = "flow-step-closed";

/// How far from "a minute away" and from the 30-day horizon a rescheduled time must be to be answered here
/// (api/src/sending/scheduled.ts scheduleTime, and the handler's wake for a release less than a minute away).
const RESCHEDULE_NEAR_MS: i64 = 65_000;
const RESCHEDULE_HORIZON_MS: i64 = 30 * 86_400_000 - 5_000;

// ---------- SQL shared by statements ----------

/// An inbound webhook `x` as `RawInboundWebhook` reads it (reads/webhooks_endpoints.rs inbound_webhook_json), ending
/// with `$approval`: its approval tie.
macro_rules! hook_json {
    ($approval:literal) => {
        concat!(
            "jsonb_build_object('key', x.key, 'name', x.name, 'format', x.format, 'junk', x.junk, 'include', x.include, \
             'timeoutSeconds', x.timeout_seconds, 'retryAttempts', x.retry_attempts, 'id', x.id, 'url', x.url, \
             'description', x.description, 'eventTypes', x.event_types, 'mailboxIds', x.mailbox_ids, 'paused', x.paused, \
             'encryptedHeaders', x.encrypted_headers, 'createdAt', x.created_at::text, 'updatedAt', x.updated_at::text, \
             'approval', ",
            $approval,
            ")"
        )
    };
}

/// A named endpoint `x` as `RawEndpoint` reads it (reads/webhooks_endpoints.rs endpoint_json). A write's answer never
/// carries a forward's last error (endpoints.ts endpointRowOf).
macro_rules! endpoint_json {
    () => {
        "jsonb_build_object('id', x.id, 'key', x.key, 'type', x.type, 'url', x.url, 'verified', x.verified, \
         'expiresAt', x.expires_at::text, 'declinedAt', x.declined_at::text, 'createdAt', x.created_at::text, \
         'paused', x.paused, 'reconfirm', x.reconfirm, 'encryptedTarget', x.encrypted_target, 'perMinute', x.per_minute, \
         'retryOnTimeout', x.retry_on_timeout, 'idempotent', x.idempotent, 'requestFrom', x.request_from, \
         'lastError', NULL::text)"
    };
}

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

// ---------- statements: endpoints (mailbox_webhooks) ----------

/// Parameters: `$1` the workspace, `$2` the endpoint's ID.
static ENDPOINT_BY_ID: Statement = Statement::write(
    "write_w3b_endpoint_by_id",
    &[Type::TEXT, Type::TEXT],
    "SELECT h.id, h.type FROM mailbox_webhooks h WHERE h.workspace_id = $1 AND h.id = $2 LIMIT 1",
);

/// Parameters: `$1` the workspace, `$2` the endpoint's name.
static ENDPOINT_BY_NAME: Statement = Statement::write(
    "write_w3b_endpoint_by_name",
    &[Type::TEXT, Type::TEXT],
    "SELECT h.id, h.type FROM mailbox_webhooks h WHERE h.workspace_id = $1 AND h.key = $2 LIMIT 1",
);

/// The transaction's lock wait as it was, and one second from here on (endpoints.ts lockEndpoint).
static ENDPOINT_SHORT_WAIT: Statement = Statement::write(
    "write_w3b_endpoint_short_wait",
    &[],
    "SELECT current_setting('lock_timeout') AS prior, set_config('lock_timeout', '1s', true) AS applied",
);

/// Parameters: `$1` the workspace, `$2` the endpoint's ID. The row, locked until the transaction ends.
static ENDPOINT_LOCK: Statement = Statement::write(
    "write_w3b_endpoint_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT h.type, h.key, h.url, h.name, h.event_types, h.mailbox_ids, h.format, h.junk, h.paused, \
       h.per_minute, h.retry_on_timeout, h.idempotent \
     FROM mailbox_webhooks h WHERE h.workspace_id = $1 AND h.id = $2 FOR UPDATE",
);

/// Parameter: `$1` the lock wait to put back.
static ENDPOINT_RESTORE_WAIT: Statement = Statement::write(
    "write_w3b_endpoint_restore_wait",
    &[Type::TEXT],
    "SELECT set_config('lock_timeout', $1, true) AS applied",
);

/// Parameters: `$1` the workspace, `$2` a name, `$3` the endpoint that may hold it. A row when another endpoint has
/// the name (endpoints.ts assertEndpointName).
static ENDPOINT_NAME_TAKEN: Statement = Statement::write(
    "write_w3b_endpoint_name_taken",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT 1 AS present FROM mailbox_webhooks WHERE workspace_id = $1 AND key = $2 AND id <> $3 LIMIT 1",
);

/// Parameters: `$1` the workspace, `$2` the webhook not counted, `$3` whether route-only webhooks are counted, `$4`
/// the cap less one. A row when that many other webhooks of the kind are active (endpoints.ts assertCapacity).
static WEBHOOK_CAPACITY: Statement = Statement::write(
    "write_w3b_webhook_capacity",
    &[Type::TEXT, Type::TEXT, Type::BOOL, Type::INT8],
    "SELECT 1 AS present FROM mailbox_webhooks WHERE workspace_id = $1 AND type = 'webhook' AND NOT paused \
       AND id <> $2 AND (event_types = '[]'::jsonb) = $3::bool LIMIT 1 OFFSET $4::bigint",
);

/// Parameter: `$1` the workspace. A row when it has 500 Slack, Discord and forward endpoints (assertCapacity, other).
static OTHER_CAPACITY: Statement = Statement::write(
    "write_w3b_other_capacity",
    &[Type::TEXT],
    "SELECT 1 AS present FROM mailbox_webhooks WHERE workspace_id = $1 AND type <> 'webhook' AND id <> '' \
     LIMIT 1 OFFSET 499",
);

/// Parameters: `$1` the workspace, `$2` address IDs. Those that are its receiving addresses (endpoints.ts ownAddresses).
static OWN_ADDRESSES: Statement = Statement::write(
    "write_w3b_own_addresses",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT id FROM mailboxes WHERE workspace_id = $1 AND id = ANY($2::text[]) \
       AND (delete_after IS NULL OR delete_after > now())",
);

/// Parameter: `$1` the workspace. api/src/mailbox/routing.ts enableRouting.
static ENABLE_ROUTING: Statement = Statement::write(
    "write_w3b_enable_routing",
    &[Type::TEXT],
    "INSERT INTO mail_routing_state (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING",
);

/// Parameters: `$1` the new ID, `$2` the workspace, `$3` its name as an endpoint, `$4` its display name, `$5` the URL,
/// `$6` the description, `$7` the event types, `$8` the addresses it is limited to, `$9` paused, `$10` the stored
/// format, `$11` junk, `$12` include, `$13` the timeout, `$14` the retries, `$15` the encrypted signing secret, `$16`
/// the encrypted headers. The row both ways it is answered; a webhook an ordinary key creates is tied to no approval.
static WEBHOOK_INSERT: Statement = Statement::write(
    "write_w3b_webhook_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::JSONB,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::INT2,
        Type::INT2,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        "INSERT INTO mailbox_webhooks AS x (id, workspace_id, type, key, name, url, description, event_types, mailbox_ids, \
           paused, format, junk, include, timeout_seconds, retry_attempts, encrypted_secret, encrypted_headers) \
         VALUES ($1, $2, 'webhook', $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9, $10, $11, \
           coalesce($12::jsonb, '[]'::jsonb), coalesce($13::smallint, 5::smallint), $14::smallint, $15, $16) \
         RETURNING ",
        hook_json!("NULL::jsonb"),
        " AS hook, ",
        endpoint_json!(),
        " AS endpoint"
    ),
);

/// Parameters: `$1` the new ID, `$2` the workspace, `$3` slack or discord, `$4` the name, `$5` the encrypted URL.
/// endpoints.ts createEndpointRecord for an endpoint that is ready at once.
static CHAT_INSERT: Statement = Statement::write(
    "write_w3b_chat_insert",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "INSERT INTO mailbox_webhooks AS x (id, workspace_id, type, key, encrypted_target, event_types, verified, \
           expires_at, preverified_by) \
         VALUES ($1, $2, $3, $4, $5, '[]'::jsonb, true, NULL, NULL) \
         RETURNING ",
        endpoint_json!(),
        " AS endpoint"
    ),
);

/// Parameters: `$1` the workspace, `$2` `endpoint:<name>`. The attached rules that call it (assertEndpointUnused).
static ENDPOINT_CALLERS: Statement = Statement::write(
    "write_w3b_endpoint_callers",
    &[Type::TEXT, Type::TEXT],
    "SELECT r.key AS caller FROM mail_ritual_configs c, jsonb_each(c.programs->'rituals') r \
     WHERE c.workspace_id = $1 AND r.value->'refs' ? $2 ORDER BY r.key",
);

/// endpoints.ts changeEndpointRecord's update: only what the change names is written. Parameters: `$1` the workspace,
/// `$2` the endpoint, `$3` now, `$4` whether its name changes and `$5` to what, `$6` paused, `$7` whether its
/// reconfirm mark goes, `$8` whether its display name changes and `$9` to what, `$10` the description, `$11` the event
/// types, `$12` whether its addresses change and `$13` to which, `$14` the stored format, `$15` junk, `$16` include,
/// `$17` the timeout, `$18` the retries, `$19` the URL, `$20` whether its headers are replaced and `$21` by what,
/// `$22` a new encrypted secret, `$23` a new type, `$24` a new encrypted target, `$25`–`$27` the policy, `$28`
/// receivingPolicy. The row both ways it is answered, with its approval tie (api/src/mcp/approval-ties.ts).
static ENDPOINT_UPDATE: Statement = Statement::write(
    "write_w3b_endpoint_update",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::BOOL,
        Type::BOOL,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::BOOL,
        Type::JSONB,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::INT2,
        Type::INT2,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::BOOL,
        Type::BOOL,
        Type::TEXT,
    ],
    concat!(
        "UPDATE mailbox_webhooks AS x SET \
           updated_at = $3::timestamptz, \
           key = CASE WHEN $4::bool THEN $5::text ELSE x.key END, \
           paused = coalesce($6::bool, x.paused), \
           reconfirm = CASE WHEN $7::bool THEN false ELSE x.reconfirm END, \
           name = CASE WHEN $8::bool THEN $9::text ELSE x.name END, \
           description = coalesce($10::text, x.description), \
           event_types = coalesce($11::jsonb, x.event_types), \
           mailbox_ids = CASE WHEN $12::bool THEN $13::jsonb ELSE x.mailbox_ids END, \
           format = coalesce($14::text, x.format), \
           junk = coalesce($15::text, x.junk), \
           include = coalesce($16::jsonb, x.include), \
           timeout_seconds = coalesce($17::smallint, x.timeout_seconds), \
           retry_attempts = coalesce($18::smallint, x.retry_attempts), \
           url = coalesce($19::text, x.url), \
           encrypted_headers = CASE WHEN $20::bool THEN $21::text ELSE x.encrypted_headers END, \
           encrypted_secret = coalesce($22::text, x.encrypted_secret), \
           type = coalesce($23::text, x.type), \
           encrypted_target = coalesce($24::text, x.encrypted_target), \
           per_minute = coalesce($25::int, x.per_minute), \
           retry_on_timeout = coalesce($26::bool, x.retry_on_timeout), \
           idempotent = coalesce($27::bool, x.idempotent) \
         WHERE x.workspace_id = $1 AND x.id = $2 \
         RETURNING ",
        hook_json!(
            "(SELECT jsonb_build_object('active', mail_key_grant_allows(o.workspace_id, o.resource, o.kind, $28::text::jsonb), \
               'endsAt', to_jsonb(min(nightmail_approval_ends(g))) #>> '{}', \
               'owners', jsonb_agg(jsonb_build_object('id', g.id, 'endsAt', nightmail_approval_ends(g), \
                 'active', mail_management_grant(o.workspace_id, o.grant_id, $28::text::jsonb, false)) ORDER BY g.id)) \
             FROM mail_grant_objects o JOIN nightmail_resource_grants g ON g.grant_key = o.grant_id \
             WHERE o.workspace_id = x.workspace_id AND o.kind = 'endpoint' AND o.resource = x.id \
             GROUP BY o.workspace_id, o.kind, o.resource LIMIT 1)"
        ),
        " AS hook, ",
        endpoint_json!(),
        " AS endpoint"
    ),
);

// ---------- statements: reply forwarding ----------

/// Parameters: `$1` the workspace, `$2` the endpoint's name. Whether an operator turned reply forwarding on for the
/// workspace (relay/replies.ts relayWorkspace) and, only then, the endpoint of that name as `RawForwarding` reads it
/// (relay/routes.ts select).
static FORWARDING_FIND: Statement = Statement::write(
    "write_w3b_forwarding_find",
    &[Type::TEXT, Type::TEXT],
    "SELECT r.enabled AS relay_enabled, \
       CASE WHEN r.enabled THEN ( \
         SELECT jsonb_build_object('id', h.id, 'type', h.type, 'encryptedTarget', h.encrypted_target, \
           'status', h.relay_replies_status, 'testAt', h.relay_replies_test_at::text, 'failure', h.relay_replies_failure, \
           'testFrom', (SELECT c.business_address FROM mail_forward_copies c \
             WHERE c.workspace_id = h.workspace_id AND c.endpoint_id = h.id AND c.is_setup_test \
             ORDER BY c.created_at DESC LIMIT 1)) \
         FROM mailbox_webhooks h WHERE h.workspace_id = $1 AND h.key = $2 LIMIT 1) END AS ep \
     FROM (SELECT coalesce((SELECT ws.relay_replies_enabled FROM workspaces ws WHERE ws.id = $1), false) AS enabled) r",
);

/// Parameters: `$1` the workspace, `$2` the endpoint. relay/routes.ts: the switch off, at once.
static FORWARDING_OFF: Statement = Statement::write(
    "write_w3b_forwarding_off",
    &[Type::TEXT, Type::TEXT],
    "UPDATE mailbox_webhooks SET relay_replies_enabled = false, relay_replies_status = 'off', \
       relay_replies_test_copy = NULL, relay_replies_failure = NULL, updated_at = now() \
     WHERE workspace_id = $1 AND id = $2",
);

// ---------- statements: deleteContact ----------

/// Parameters: `$1` the workspace, `$2` the contact. api/src/audience/schemas.ts findContact.
static CONTACT_FIND: Statement = Statement::write(
    "write_w3b_contact_find",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM audience_contacts WHERE workspace_id = $1 AND id = $2 AND deleted_at IS NULL LIMIT 1",
);

/// Parameters: `$1` the workspace, `$2` the contact, `$3` now. Its profile goes; consent and suppression stay.
static CONTACT_ERASE: Statement = Statement::write(
    "write_w3b_contact_erase",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE audience_contacts SET deleted_at = $3::timestamptz, updated_at = $3::timestamptz, name = NULL, \
       properties = '{}'::jsonb WHERE workspace_id = $1 AND id = $2",
);

/// Parameters: `$1` the workspace, `$2` the contact.
static CONTACT_MEMBERS: Statement = Statement::write(
    "write_w3b_contact_members",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM audience_list_members WHERE workspace_id = $1 AND contact_id = $2",
);

/// Parameters: `$1` the workspace, `$2` the contact. api/src/flows/erase.ts eraseContactFlowData, statement by statement.
static CONTACT_IDENTITIES: Statement = Statement::write(
    "write_w3b_contact_identities",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM audience_contact_identities WHERE workspace_id = $1 AND contact_id = $2",
);

/// Parameters: `$1` the workspace, `$2` the contact.
static CONTACT_TAGS: Statement = Statement::write(
    "write_w3b_contact_tags",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM audience_contact_tags WHERE workspace_id = $1 AND contact_id = $2",
);

/// Parameters: `$1` the workspace, `$2` the contact. A receipt another request holds fails the deletion (55P03): it is
/// neither waited for nor skipped.
static CONTACT_RECEIPTS: Statement = Statement::write(
    "write_w3b_contact_receipts",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM flow_input_receipts WHERE ctid IN (SELECT ctid FROM flow_input_receipts \
       WHERE workspace_id = $1 AND contact_id = $2 FOR UPDATE NOWAIT)",
);

/// Parameters: `$1` the workspace, `$2` the contact.
static CONTACT_EVENTS: Statement = Statement::write(
    "write_w3b_contact_events",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM flow_events WHERE workspace_id = $1 AND contact_id = $2",
);

/// Parameters: `$1` the workspace, `$2` the contact. The contact's flows, locked first as the runner locks them.
static CONTACT_FLOWS: Statement = Statement::write(
    "write_w3b_contact_flows",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM flows WHERE workspace_id = $1 \
       AND id IN (SELECT flow_id FROM flow_enrollments WHERE workspace_id = $1 AND contact_id = $2) \
     ORDER BY id FOR SHARE",
);

/// Parameters: `$1` the workspace, `$2` the contact. Its steps, each with its decision when its email was being sent.
static CONTACT_STEPS: Statement = Statement::write(
    "write_w3b_contact_steps",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM flow_step_runs WHERE workspace_id = $1 \
       AND enrollment_id IN (SELECT id FROM flow_enrollments WHERE workspace_id = $1 AND contact_id = $2) \
     RETURNING enrollment_id, node, flow_id, CASE WHEN state = 'sending' THEN decision END AS sending",
);

/// Parameters: `$1` the workspace, `$2` the contact.
static CONTACT_ENROLLMENTS: Statement = Statement::write(
    "write_w3b_contact_enrollments",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM flow_enrollments WHERE workspace_id = $1 AND contact_id = $2",
);

/// Parameters: `$1` the workspace, `$2` the key that admitted the step, `$3` the step's key. api/src/flows/keys.ts
/// closeKey, first half: a claim an attempt holds is overwritten with the marker.
static STEP_KEY_HELD: Statement = Statement::write(
    "write_w3b_step_key_held",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    r#"UPDATE sending_idempotency SET request_hash = 'flow-step-closed', result = '{"closed":true,"step":"erased"}'::jsonb
     WHERE workspace_id = $1 AND actor_key_id = $2 AND path = '/v1/flows/steps' AND request_key = $3 AND result IS NULL
     RETURNING 1 AS held"#,
);

/// Parameters as `STEP_KEY_HELD`. closeKey, second half: the free key is claimed with the marker, never waiting.
static STEP_KEY_CLAIM: Statement = Statement::write(
    "write_w3b_step_key_claim",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    r#"SELECT idempotency_claim($1, $2, '/v1/flows/steps', $3, 'flow-step-closed'::text,
       '{"closed":true,"step":"erased"}'::jsonb) AS state"#,
);

/// Parameters: `$1` the workspace, `$2` the flow. An email that may have been sent stays in its flow's tally.
static FLOW_TALLY: Statement = Statement::write(
    "write_w3b_flow_tally",
    &[Type::TEXT, Type::TEXT],
    "INSERT INTO flow_send_tally (workspace_id, flow_id, at) VALUES ($1, $2, clock_timestamp())",
);

// ---------- statements: deleteCampaign ----------

/// Parameter: `$1` the workspace. api/src/ses/region-state.ts withRegionSettings: the regions a draft may name.
static REGION_SETTINGS: Statement = Statement::write(
    "write_w3b_region_settings",
    &[Type::TEXT],
    "SELECT default_region, enabled_regions FROM ses_installation_settings WHERE workspace_id = $1 LIMIT 1",
);

/// Parameters as `campaign_scope!`. The campaign, locked until the transaction ends (schemas.ts findCampaign).
static CAMPAIGN_LOCK: Statement = Statement::write(
    "write_w3b_campaign_lock",
    &[Type::TEXT, Type::TEXT, Type::JSONB],
    concat!(
        "SELECT c.draft, c.state, c.expanded, c.archived_at IS NOT NULL AS archived FROM sending_campaigns c WHERE ",
        campaign_scope!(),
        " FOR UPDATE OF c"
    ),
);

/// Parameters: `$1` the workspace, `$2` the campaign. The attachments its reviews hold.
static CAMPAIGN_REVIEW_LINKS: Statement = Statement::write(
    "write_w3b_campaign_review_links",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM sending_attachment_links l USING sending_campaign_reviews r \
     WHERE l.owner_type = 'review' AND l.owner_id = r.id AND l.workspace_id = r.workspace_id \
       AND r.workspace_id = $1 AND r.campaign_id = $2",
);

/// Parameters: `$1` the workspace, `$2` the campaign.
static CAMPAIGN_REVIEWS: Statement = Statement::write(
    "write_w3b_campaign_reviews",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM sending_campaign_reviews WHERE workspace_id = $1 AND campaign_id = $2",
);

/// Parameters: `$1` the workspace, `$2` the campaign. The attachments its draft holds.
static CAMPAIGN_LINKS: Statement = Statement::write(
    "write_w3b_campaign_links",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM sending_attachment_links WHERE workspace_id = $1 AND owner_type = 'campaign' AND owner_id = $2",
);

/// Parameters as `campaign_scope!`.
static CAMPAIGN_DELETE: Statement = Statement::write(
    "write_w3b_campaign_delete",
    &[Type::TEXT, Type::TEXT, Type::JSONB],
    concat!("DELETE FROM sending_campaigns c WHERE ", campaign_scope!()),
);

// ---------- statements: rescheduleEmail ----------

/// Parameters as `mail_scope!`. The email, locked until the transaction ends (releaseScheduled takes the same lock).
static EMAIL_LOCK: Statement = Statement::write(
    "write_w3b_email_lock",
    &[Type::TEXT, Type::TEXT, Type::JSONB, Type::BOOL],
    concat!(
        "SELECT e.status, e.simulated FROM sending_emails e WHERE ",
        mail_scope!(),
        " FOR UPDATE OF e"
    ),
);

/// Parameters: `$1` the workspace, `$2` the email, `$3` the new time, `$4` whether the email is simulated, `$5` the
/// release's run. The time moved, its rescheduled event (api/src/sending/scheduled.ts scheduledEvent) and its release
/// moved with it (queueRelease).
static EMAIL_MOVE: Statement = Statement::write(
    "write_w3b_email_move",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL, Type::TEXT],
    "WITH moved AS ( \
       UPDATE sending_emails SET scheduled_at = $3::timestamptz, updated_at = clock_timestamp() \
       WHERE workspace_id = $1 AND id = $2 AND status = 'scheduled' \
       RETURNING workspace_id, id \
     ), noted AS ( \
       INSERT INTO sending_email_events (id, workspace_id, email_id, type, simulated, data) \
       SELECT public.row_id('event'), r.workspace_id, r.id, 'rescheduled', $4::bool, jsonb_build_object('scheduledAt', $3::text) \
       FROM moved r RETURNING 1 \
     ) \
     INSERT INTO jobs (id, type, workspace_id, payload, available_at) \
     SELECT 'release:' || r.id, 'sending.release', r.workspace_id, jsonb_build_object('emailId', r.id, 'run', $5::text), $3::timestamptz \
     FROM moved r \
     ON CONFLICT (id) DO UPDATE SET status = 'pending', attempts = 0, payload = excluded.payload, \
       available_at = excluded.available_at, lease_until = NULL, last_error = NULL \
     RETURNING 1 AS queued",
);

/// Parameters as `mail_scope!`. The email as `MailRow` reads it (api/src/campaigns/views.ts emailColumns).
static EMAIL_READ: Statement = Statement::write(
    "write_w3b_email_read",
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

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &ENDPOINT_BY_ID,
        &ENDPOINT_BY_NAME,
        &ENDPOINT_SHORT_WAIT,
        &ENDPOINT_LOCK,
        &ENDPOINT_RESTORE_WAIT,
        &ENDPOINT_NAME_TAKEN,
        &WEBHOOK_CAPACITY,
        &OTHER_CAPACITY,
        &OWN_ADDRESSES,
        &ENABLE_ROUTING,
        &WEBHOOK_INSERT,
        &CHAT_INSERT,
        &ENDPOINT_CALLERS,
        &ENDPOINT_UPDATE,
        &FORWARDING_FIND,
        &FORWARDING_OFF,
        &CONTACT_FIND,
        &CONTACT_ERASE,
        &CONTACT_MEMBERS,
        &CONTACT_IDENTITIES,
        &CONTACT_TAGS,
        &CONTACT_RECEIPTS,
        &CONTACT_EVENTS,
        &CONTACT_FLOWS,
        &CONTACT_STEPS,
        &CONTACT_ENROLLMENTS,
        &STEP_KEY_HELD,
        &STEP_KEY_CLAIM,
        &FLOW_TALLY,
        &REGION_SETTINGS,
        &CAMPAIGN_LOCK,
        &CAMPAIGN_REVIEW_LINKS,
        &CAMPAIGN_REVIEWS,
        &CAMPAIGN_LINKS,
        &CAMPAIGN_DELETE,
        &EMAIL_LOCK,
        &EMAIL_MOVE,
        &EMAIL_READ,
    ]
}

// ---------- commands ----------

/// A webhook URL as it was sent, as `new URL()` writes it, and its host.
#[derive(Debug, PartialEq)]
struct Target {
    raw: String,
    url: String,
    host: String,
}

/// What an update names (endpoints.ts EndpointChange), each field already as TypeScript would store it. A field sent
/// as `null` is `Some(None)`.
#[derive(Debug, Default)]
pub(crate) struct Change {
    /// The endpoint's name: `key` of an inbound webhook, `name` of an endpoint.
    key: Option<Option<String>>,
    kind: Option<&'static str>,
    url: Option<Target>,
    headers: Option<Vec<(String, String)>>,
    paused: Option<bool>,
    name: Option<Option<String>>,
    description: Option<String>,
    /// As sent: the writer drops repeats.
    event_types: Option<Vec<String>>,
    address_ids: Option<Option<Vec<String>>>,
    /// The stored format (endpoints.ts storedFormat).
    format: Option<&'static str>,
    junk: Option<&'static str>,
    include: Option<Vec<String>>,
    timeout_seconds: Option<i16>,
    retry_attempts: Option<i16>,
    per_minute: Option<i32>,
    retry_on_timeout: Option<bool>,
    idempotent: Option<bool>,
}

impl Change {
    /// endpoints.ts webhookOnly: the first field sent that only a webhook has.
    fn misplaced(&self) -> Option<&'static str> {
        [
            ("headers", self.headers.is_some()),
            ("name", self.name.is_some()),
            ("description", self.description.is_some()),
            ("eventTypes", self.event_types.is_some()),
            ("addressIds", self.address_ids.is_some()),
            ("format", self.format.is_some()),
            ("junk", self.junk.is_some()),
            ("include", self.include.is_some()),
            ("timeoutSeconds", self.timeout_seconds.is_some()),
            ("retryAttempts", self.retry_attempts.is_some()),
        ]
        .into_iter()
        .find_map(|(name, sent)| sent.then_some(name))
    }
}

/// endpoints.ts NewEndpoint for a webhook.
#[derive(Debug)]
struct WebhookSpec {
    key: Option<String>,
    name: Option<String>,
    url: String,
    host: String,
    description: String,
    /// As sent: the writer drops repeats.
    event_types: Vec<String>,
    address_ids: Option<Vec<String>>,
    paused: bool,
    format: &'static str,
    junk: Option<&'static str>,
    include: Option<Vec<String>>,
    timeout_seconds: Option<i16>,
    retry_attempts: Option<i16>,
    headers: Option<Vec<(String, String)>>,
}

/// A valid createInboundWebhook body with its schema's defaults applied.
#[derive(Debug)]
pub(crate) struct NewHook {
    spec: WebhookSpec,
    /// The Idempotency-Key and the body as parsed, which the create middleware hashes.
    idempotency: Option<(String, Value)>,
}

#[derive(Debug)]
enum EndpointSpec {
    Webhook(Box<WebhookSpec>),
    /// Slack or Discord, with the URL as it was sent.
    Chat {
        kind: &'static str,
        url: String,
    },
}

/// A valid createEndpoint body for a Slack, Discord or webhook endpoint.
#[derive(Debug)]
pub(crate) struct NewEndpoint {
    name: String,
    spec: EndpointSpec,
    idempotency: Option<(String, Value)>,
}

#[derive(Debug)]
pub(crate) enum Command {
    CreateInboundWebhook(Box<NewHook>),
    UpdateInboundWebhook(String, Box<Change>),
    CreateEndpoint(Box<NewEndpoint>),
    UpdateEndpoint(String, Box<Change>),
    /// setEndpointReplyForwarding with `enabled: false`.
    StopReplyForwarding(String),
    DeleteContact(String),
    DeleteCampaign(String),
    /// The email and its new time, as `new Date(at).toISOString()` writes it.
    RescheduleEmail(String, String),
}

// ---------- parsing ----------

/// An integer JSON wrote without a fraction or an exponent, within `min..=max`.
fn whole(value: &Value, min: u64, max: u64) -> Option<u64> {
    value.as_u64().filter(|number| (min..=max).contains(number))
}

fn small(value: &Value, min: u64, max: u64) -> Option<i16> {
    i16::try_from(whole(value, min, max)?).ok()
}

/// A string of at most `max` UTF-16 code units.
fn text(value: &Value, max: usize) -> Option<String> {
    let text = value.as_str()?;
    (js_len(text) <= max).then(|| text.to_owned())
}

/// A string that is one of `allowed`, as the constant it matched.
fn one_of(value: &Value, allowed: &[&'static str]) -> Option<&'static str> {
    let text = value.as_str()?;
    allowed.iter().copied().find(|known| *known == text)
}

/// At most `max` strings, each one of `allowed`.
fn list_of(value: &Value, allowed: &[&'static str], max: usize) -> Option<Vec<String>> {
    let items = value.as_array()?;
    if items.len() > max {
        return None;
    }
    items
        .iter()
        .map(|item| one_of(item, allowed).map(str::to_owned))
        .collect()
}

fn target(value: &Value) -> Option<Target> {
    let raw = value.as_str()?;
    let (url, host) = canonical_webhook_url(raw)?;
    Some(Target {
        raw: raw.to_owned(),
        url,
        host,
    })
}

/// endpoints.ts storedFormat over FormatInput: the earlier name of the default format is still accepted.
fn stored_format(value: &Value) -> Option<&'static str> {
    match value.as_str()? {
        "inbound" => Some("inbound"),
        "nightmail" | "bane" => Some("bane"),
        _ => None,
    }
}

/// The fields of an inbound webhook body (endpoints.ts webhookFields and idFilter), or nothing when any key or value
/// is outside its schema.
fn hook_fields(body: &Map<String, Value>) -> Option<Change> {
    let mut fields = Change::default();
    for (name, value) in body {
        match name.as_str() {
            "key" => {
                fields.key = Some(match value {
                    Value::Null => None,
                    Value::String(key) if is_routing_key(key) => Some(key.clone()),
                    _ => return None,
                });
            }
            "name" => {
                fields.name = Some(match value {
                    Value::Null => None,
                    other => Some(text(other, 120)?),
                });
            }
            "format" => fields.format = Some(stored_format(value)?),
            "junk" => fields.junk = Some(one_of(value, &["skip", "include"])?),
            "include" => fields.include = Some(list_of(value, &["message", "raw"], 2)?),
            "timeoutSeconds" => fields.timeout_seconds = Some(small(value, 1, 30)?),
            "retryAttempts" => fields.retry_attempts = Some(small(value, 0, 10)?),
            "url" => fields.url = Some(target(value)?),
            "description" => fields.description = Some(text(value, 500)?),
            "eventTypes" => {
                fields.event_types = Some(list_of(
                    value,
                    &INBOUND_EVENT_TYPES,
                    INBOUND_EVENT_TYPES.len(),
                )?);
            }
            "paused" => fields.paused = Some(value.as_bool()?),
            "headers" => fields.headers = Some(parse_webhook_headers(value)?),
            "addressIds" => {
                fields.address_ids = Some(match value {
                    Value::Null => None,
                    other => {
                        let items = other.as_array()?;
                        if !(1..=500).contains(&items.len()) {
                            return None;
                        }
                        let mut ids = Vec::with_capacity(items.len());
                        for item in items {
                            let id = text(item, 120)?;
                            if id.is_empty() {
                                return None;
                            }
                            ids.push(id);
                        }
                        Some(ids)
                    }
                });
            }
            _ => return None,
        }
    }
    Some(fields)
}

/// The fields of an updateEndpoint body (endpoints.ts UpdateEndpoint). A URL is kept only as `new URL()` leaves it:
/// every Slack and Discord webhook URL is, and any other spelling is TypeScript's to judge.
fn endpoint_fields(body: &Map<String, Value>) -> Option<Change> {
    let mut fields = Change::default();
    for (name, value) in body {
        match name.as_str() {
            "perMinute" => {
                fields.per_minute = Some(i32::try_from(whole(value, 1, 6000)?).ok()?);
            }
            "retryOnTimeout" => fields.retry_on_timeout = Some(value.as_bool()?),
            "idempotent" => fields.idempotent = Some(value.as_bool()?),
            "name" => {
                let key = value.as_str()?;
                if !is_routing_key(key) {
                    return None;
                }
                fields.key = Some(Some(key.to_owned()));
            }
            "type" => {
                fields.kind = Some(one_of(value, &["slack", "discord", "webhook", "forward"])?);
            }
            "paused" => fields.paused = Some(value.as_bool()?),
            "url" => fields.url = Some(target(value)?),
            "headers" => fields.headers = Some(parse_webhook_headers(value)?),
            "timeoutSeconds" => fields.timeout_seconds = Some(small(value, 1, 30)?),
            "retryAttempts" => fields.retry_attempts = Some(small(value, 0, 10)?),
            _ => return None,
        }
    }
    Some(fields)
}

/// A createEndpoint body (endpoints.ts CreateEndpoint) for a Slack, Discord or webhook endpoint. A forward emails its
/// recipient: TypeScript's.
fn new_endpoint(body: &Map<String, Value>) -> Option<(String, EndpointSpec)> {
    let kind = one_of(body.get("type")?, &["slack", "discord", "webhook"])?;
    let name = body.get("name")?.as_str()?;
    if !is_routing_key(name) {
        return None;
    }
    let url = body.get("url")?;
    let webhook = kind == "webhook";
    let mut headers = None;
    let mut timeout_seconds = None;
    let mut retry_attempts = None;
    for (member, value) in body {
        match member.as_str() {
            "type" | "name" | "url" => {}
            "headers" if webhook => headers = Some(parse_webhook_headers(value)?),
            "timeoutSeconds" if webhook => timeout_seconds = Some(small(value, 1, 30)?),
            "retryAttempts" if webhook => retry_attempts = Some(small(value, 0, 10)?),
            _ => return None,
        }
    }
    let spec = if webhook {
        // The route handler's spec for a webhook endpoint: route-only, in the earlier name of the default format.
        let Target { url, host, .. } = target(url)?;
        EndpointSpec::Webhook(Box::new(WebhookSpec {
            key: Some(name.to_owned()),
            name: Some(name.to_owned()),
            url,
            host,
            description: String::new(),
            event_types: Vec::new(),
            address_ids: None,
            paused: false,
            format: "bane",
            junk: None,
            include: None,
            timeout_seconds,
            retry_attempts,
            headers,
        }))
    } else {
        // The schema takes any string of that length; the writer pins it to the provider (pinnedUrl).
        EndpointSpec::Chat {
            kind,
            url: text(url, 2048)?,
        }
    };
    Some((name.to_owned(), spec))
}

/// An RFC 3339 instant with seconds, at most six fraction digits and `Z` or a `±HH:MM` offset, as milliseconds since
/// the epoch. Any other spelling Zod's datetime may take is TypeScript's to read.
fn schedule_ms(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let number = |from: usize| -> Option<u32> {
        let pair = bytes.get(from..from + 2)?;
        if !pair.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(pair).ok()?.parse().ok()
    };
    let punctuated = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
        .into_iter()
        .all(|(at, mark)| bytes.get(at) == Some(&mark));
    if !punctuated || !bytes.get(..4)?.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if number(5).is_none() || number(8).is_none() {
        return None;
    }
    if number(11)? > 23 || number(14)? > 59 || number(17)? > 59 {
        return None;
    }
    let mut at = 19;
    if bytes.get(at) == Some(&b'.') {
        let digits = bytes
            .get(at + 1..)?
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if !(1..=6).contains(&digits) {
            return None;
        }
        at += 1 + digits;
    }
    match bytes.get(at..)? {
        [b'Z'] => {}
        [b'+' | b'-', _, _, b':', _, _] => {
            // Postgres reads offsets up to fifteen hours; a wider one is left to TypeScript.
            if number(at + 1)? > 15 || number(at + 4)? > 59 {
                return None;
            }
        }
        _ => return None,
    }
    clock::ms_from_iso(text)
}

pub(crate) fn prepare(
    target: EndpointsHooksTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    _settings: &Owned,
) -> Option<Command> {
    parse(target, body, idempotency_key, clock::unix_ms())
}

/// The body as JSON, when no string in it holds U+0000.
fn json_body(body: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(body).ok()?;
    (!value_has_nul(&value)).then_some(value)
}

/// The Idempotency-Key with the body the create middleware hashes. A body whose hash could differ from TypeScript's is
/// TypeScript's to claim.
fn idempotency(key: Option<&str>, value: Value) -> Option<Option<(String, Value)>> {
    match key {
        Some(key) => {
            canonical_json(&value)?;
            Some(Some((key.to_owned(), value)))
        }
        None => Some(None),
    }
}

fn parse(
    target: EndpointsHooksTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    now_ms: i64,
) -> Option<Command> {
    match target {
        EndpointsHooksTarget::CreateInboundWebhook => {
            let value = json_body(body)?;
            let fields = hook_fields(value.as_object()?)?;
            let Target { url, host, .. } = fields.url?;
            let spec = WebhookSpec {
                key: fields.key.flatten(),
                name: fields.name.flatten(),
                url,
                host,
                description: fields.description.unwrap_or_default(),
                event_types: fields
                    .event_types
                    .unwrap_or_else(|| vec!["message.received".to_owned()]),
                address_ids: fields.address_ids.flatten(),
                paused: fields.paused.unwrap_or(false),
                format: fields.format.unwrap_or("bane"),
                junk: fields.junk,
                include: fields.include,
                timeout_seconds: fields.timeout_seconds,
                retry_attempts: fields.retry_attempts,
                headers: fields.headers,
            };
            let idempotency = idempotency(idempotency_key, value)?;
            Some(Command::CreateInboundWebhook(Box::new(NewHook {
                spec,
                idempotency,
            })))
        }
        EndpointsHooksTarget::UpdateInboundWebhook(id) => {
            let value = json_body(body)?;
            let fields = hook_fields(value.as_object()?)?;
            // Unpausing resumes held deliveries and enqueues mailbox.resumeDeliveries: TypeScript's.
            if fields.paused == Some(false) {
                return None;
            }
            Some(Command::UpdateInboundWebhook(id, Box::new(fields)))
        }
        EndpointsHooksTarget::CreateEndpoint => {
            let value = json_body(body)?;
            let (name, spec) = new_endpoint(value.as_object()?)?;
            let idempotency = idempotency(idempotency_key, value)?;
            Some(Command::CreateEndpoint(Box::new(NewEndpoint {
                name,
                spec,
                idempotency,
            })))
        }
        EndpointsHooksTarget::UpdateEndpoint(name) => {
            let value = json_body(body)?;
            let fields = endpoint_fields(value.as_object()?)?;
            if fields.paused == Some(false) {
                return None;
            }
            Some(Command::UpdateEndpoint(name, Box::new(fields)))
        }
        EndpointsHooksTarget::SetEndpointReplyForwarding(name) => {
            let value = json_body(body)?;
            let fields = value.as_object()?;
            // Turning it on sends the recipient a test email: TypeScript's.
            if fields.len() != 1 || fields.get("enabled")?.as_bool()? {
                return None;
            }
            Some(Command::StopReplyForwarding(name))
        }
        EndpointsHooksTarget::DeleteContact(id) => Some(Command::DeleteContact(id)),
        EndpointsHooksTarget::DeleteCampaign(id) => Some(Command::DeleteCampaign(id)),
        EndpointsHooksTarget::RescheduleEmail(id) => {
            let value = json_body(body)?;
            let fields = value.as_object()?;
            if fields.len() != 1 {
                return None;
            }
            let at = schedule_ms(fields.get("scheduledAt")?.as_str()?)?;
            // Inside scheduleTime's bounds with room to spare, and far enough ahead that the handler wakes no worker.
            let window = now_ms.checked_add(RESCHEDULE_NEAR_MS)?
                ..=now_ms.checked_add(RESCHEDULE_HORIZON_MS)?;
            if !window.contains(&at) {
                return None;
            }
            Some(Command::RescheduleEmail(id, clock::iso(at)?))
        }
    }
}

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    match cmd {
        Command::CreateInboundWebhook(new) => {
            create_inbound_webhook(db, settings, key, path, &new, audit).await
        }
        Command::UpdateInboundWebhook(id, patch) => {
            update_inbound_webhook(db, settings, key, &id, &patch, audit).await
        }
        Command::CreateEndpoint(new) => create_endpoint(db, settings, key, path, &new, audit).await,
        Command::UpdateEndpoint(name, patch) => {
            update_endpoint(db, settings, key, &name, &patch, audit).await
        }
        Command::StopReplyForwarding(name) => stop_reply_forwarding(db, settings, key, &name).await,
        Command::DeleteContact(id) => delete_contact(db, key, &id).await,
        Command::DeleteCampaign(id) => delete_campaign(db, settings, key, &id).await,
        Command::RescheduleEmail(id, at) => reschedule_email(db, settings, key, &id, &at).await,
    }
}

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

// ---------- shared pieces ----------

/// What an endpoint write works with: the installation's settings, its encryption keys and the key's workspace.
struct Env<'a> {
    settings: &'a Owned,
    keys: &'a WebhookKeys,
    workspace: &'a str,
}

/// routes.rs hands these writes over only with the encryption keys set (Target::supported_by).
fn webhook_keys(settings: &Owned) -> Result<&WebhookKeys, Failure> {
    settings.webhook_keys.as_ref().ok_or_else(Failure::internal)
}

/// api/src/webhooks/endpoints.ts manageHook for an API key (mailbox/routes.ts mailboxAuth, then admin).
fn inbound_webhook_manager(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_mailbox_admin(
        &key.row,
        &key.id,
        MAILBOX_AREA,
        &CONFIGURATION_WRITE,
        &CONFIGURATION_WRITE_WORKSPACE,
    )
}

fn invalid(code: &'static str, message: impl Into<String>, field: &'static str) -> Failure {
    let mut failure = Failure::new(StatusCode::UNPROCESSABLE_ENTITY, code, message);
    failure.field = Some(field);
    failure
}

fn conflict(code: &'static str, message: impl Into<String>) -> Failure {
    Failure::new(StatusCode::CONFLICT, code, message)
}

/// The JSON column `name` of the one row a statement returned.
fn item(rows: &[Row], name: &str) -> Result<Value, Failure> {
    column(rows.first().ok_or_else(Failure::internal)?, name)
}

fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

/// `[...new Set(items)]`: each value once, where it first stood.
fn dedupe(items: &[String]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        if !seen.contains(item) {
            seen.push(item.clone());
        }
    }
    seen
}

fn header_names(headers: &[(String, String)]) -> Value {
    Value::Array(
        headers
            .iter()
            .map(|(name, _)| Value::String(name.clone()))
            .collect(),
    )
}

/// The view, then what a write shows once: a signing secret and, in the inbound format, its verification token.
fn with_disclosed(
    view: &str,
    secret: Option<&str>,
    token: Option<&str>,
) -> Result<String, Failure> {
    let mut body = view
        .strip_suffix('}')
        .ok_or_else(Failure::internal)?
        .to_owned();
    for (name, value) in [("secret", secret), ("verificationToken", token)] {
        if let Some(value) = value {
            let value = serde_json::to_string(value).map_err(|_| Failure::internal())?;
            body.push_str(",\"");
            body.push_str(name);
            body.push_str("\":");
            body.push_str(&value);
        }
    }
    body.push('}');
    Ok(body)
}

/// `{"id":…,"deleted":true}`.
fn deleted_body(id: &str) -> Result<String, Failure> {
    let mut body = Object::open();
    body.member("id", id).ok_or_else(Failure::internal)?;
    body.raw("deleted", "true");
    Ok(body.close())
}

/// endpoints.ts shownFormat: the stored earlier name reads as the default format's.
fn shown_format(stored: &str) -> &'static str {
    if stored == "inbound" {
        "inbound"
    } else {
        "nightmail"
    }
}

/// endpoints.ts defaultJunk.
fn default_junk(format: &str) -> &'static str {
    if format == "inbound" {
        "include"
    } else {
        "skip"
    }
}

fn is_chat(kind: &str) -> bool {
    kind == "slack" || kind == "discord"
}

/// api/src/rituals/retry.ts DEFAULT_POLICY: calls a minute, replaying a timeout, deduplicating by Idempotency-Key.
fn default_policy(kind: &str) -> Option<(i32, bool, bool)> {
    match kind {
        "slack" => Some((60, false, false)),
        "discord" => Some((30, false, false)),
        "webhook" => Some((600, false, false)),
        "forward" => Some((60, true, true)),
        _ => None,
    }
}

/// endpoints.ts pinnedUrl: a Slack or Discord URL is a credential pinned to its provider's host and path.
fn pinned_url(kind: &str, value: &str) -> Result<(), Failure> {
    let word = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    };
    let slack = kind == "slack";
    let pinned = if slack {
        value
            .strip_prefix("https://hooks.slack.com/services/")
            .is_some_and(|rest| {
                let parts: Vec<&str> = rest.split('/').collect();
                parts.len() == 3 && parts.iter().all(|part| word(part))
            })
    } else {
        value
            .strip_prefix("https://discord.com/api/webhooks/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(id, token)| {
                !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()) && word(token)
            })
    };
    if pinned {
        return Ok(());
    }
    Err(invalid(
        "INVALID_CONNECTOR",
        if slack {
            "Use the Slack incoming webhook URL: https://hooks.slack.com/services/…"
        } else {
            "Use the Discord webhook URL: https://discord.com/api/webhooks/…"
        },
        "url",
    ))
}

/// endpoints.ts checkScope.
fn check_scope(ids: Option<&[String]>, types: &[String], format: &str) -> Result<(), Failure> {
    if ids.is_some() && types.iter().any(|kind| kind == "message.stored") {
        return Err(invalid(
            "INVALID_EVENT_SCOPE",
            "message.stored requires a workspace webhook without an addressIds filter.",
            "addressIds",
        ));
    }
    if format == "inbound"
        && types
            .iter()
            .any(|kind| kind != "message.received" && kind != "message.junk")
    {
        return Err(invalid(
            "INVALID_EVENT_SCOPE",
            "The inbound format carries received mail only. Use eventTypes [\"message.received\"], or [] for a route-only webhook.",
            "eventTypes",
        ));
    }
    Ok(())
}

/// endpoints.ts assertEndpointName: one name space across every type. `field` is what the caller calls the name.
async fn assert_name(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    name: &str,
    except: &str,
    field: &'static str,
) -> Result<(), Failure> {
    let taken = tx
        .query(&ENDPOINT_NAME_TAKEN, &[&workspace, &name, &except])
        .await
        .map_err(map_db_error)?;
    if taken.is_empty() {
        return Ok(());
    }
    let mut failure = conflict(
        "ENDPOINT_NAME_TAKEN",
        format!(
            "Another endpoint is already named {name}. Names are shared by Slack, Discord, webhook and forward endpoints."
        ),
    );
    failure.field = Some(field);
    Err(failure)
}

/// endpoints.ts assertCapacity for webhooks: those with event subscriptions, or the route-only ones. Paused webhooks
/// don't count.
async fn assert_capacity(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    route_only: bool,
    except: &str,
) -> Result<(), Failure> {
    let cap = if route_only {
        CAP_ROUTE_ONLY
    } else {
        CAP_SUBSCRIBED
    };
    let over = tx
        .query(
            &WEBHOOK_CAPACITY,
            &[&workspace, &except, &route_only, &(cap - 1)],
        )
        .await
        .map_err(map_db_error)?;
    if over.is_empty() {
        return Ok(());
    }
    Err(conflict(
        "MAILBOX_HOOK_LIMIT",
        if route_only {
            format!("At most {cap} route-only webhooks can be active. Pause or delete one first.")
        } else {
            format!(
                "At most {cap} webhooks with event subscriptions can be active. Pause or delete one, or use eventTypes [] for a route-only webhook."
            )
        },
    ))
}

/// endpoints.ts ownAddresses: every address a webhook newly names is one of this workspace's. Those it already names
/// pass unchecked.
async fn own_addresses(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    ids: Option<&[String]>,
    stored: Option<&[String]>,
) -> Result<(), Failure> {
    let added: Vec<String> = dedupe(ids.unwrap_or_default())
        .into_iter()
        .filter(|id| !stored.is_some_and(|stored| stored.contains(id)))
        .collect();
    if added.is_empty() {
        return Ok(());
    }
    let found = tx
        .query(&OWN_ADDRESSES, &[&workspace, &added])
        .await
        .map_err(map_db_error)?;
    if found.len() == added.len() {
        return Ok(());
    }
    Err(invalid(
        "MAILBOX_NOT_FOUND",
        "Every ID must identify an existing receiving address.",
        "addressIds",
    ))
}

/// endpoints.ts assertEndpointUnused for a rename or a switch of type: no attached rule may call `endpoints.<name>`.
async fn assert_uncalled(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    name: Option<&str>,
    change: &str,
    field: &'static str,
) -> Result<(), Failure> {
    let Some(name) = name else {
        return Ok(());
    };
    let reference = format!("endpoint:{name}");
    let rows = tx
        .query(&ENDPOINT_CALLERS, &[&workspace, &reference])
        .await
        .map_err(map_db_error)?;
    let callers = rows
        .iter()
        .map(|row| column::<String>(row, "caller"))
        .collect::<Result<Vec<_>, _>>()?;
    if callers.is_empty() {
        return Ok(());
    }
    let (them, verb) = if callers.len() == 1 {
        ("rule", "calls")
    } else {
        ("rules", "call")
    };
    let mut failure = conflict(
        "ENDPOINT_IN_USE",
        format!(
            "Attached {them} {} {verb} endpoints.{name}. To {change} it, create a new endpoint, point the {them} at it, then delete this one.",
            callers.join(", ")
        ),
    );
    failure.field = Some(field);
    Err(failure)
}

// ---------- endpoints: the lock every change takes ----------

/// How a write names the endpoint it changes: an inbound webhook by ID, a named endpoint by name.
enum Wanted<'a> {
    Id(&'a str),
    Name(&'a str),
}

/// An endpoint's row (api/src/db/mailbox.ts endpoints) as a change reads it under its lock.
#[derive(Debug)]
struct Locked {
    id: String,
    kind: String,
    key: Option<String>,
    url: Option<String>,
    name: Option<String>,
    event_types: Vec<String>,
    mailbox_ids: Option<Vec<String>>,
    format: String,
    junk: String,
    paused: bool,
    per_minute: Option<i32>,
    retry_on_timeout: Option<bool>,
    idempotent: Option<bool>,
}

/// api/src/webhooks/endpoints.ts lockEndpoint for a key no approval stands behind: the address lane, then the row,
/// waiting at most a second for it (409 ENDPOINT_BUSY past that) before the transaction's own lock wait applies again.
/// Nothing when the workspace has no such endpoint.
async fn lock_endpoint(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    wanted: Wanted<'_>,
) -> Result<Option<Locked>, Failure> {
    lock_mailbox_lane(tx, workspace, "address")
        .await
        .map_err(map_db_error)?;
    let found = match wanted {
        Wanted::Id(id) => tx.query(&ENDPOINT_BY_ID, &[&workspace, &id]).await,
        Wanted::Name(name) => tx.query(&ENDPOINT_BY_NAME, &[&workspace, &name]).await,
    }
    .map_err(map_db_error)?;
    let Some(found) = found.first() else {
        return Ok(None);
    };
    let id: String = column(found, "id")?;
    let kind: String = column(found, "type")?;
    let waited = tx
        .query(&ENDPOINT_SHORT_WAIT, &[])
        .await
        .map_err(map_db_error)?;
    let prior: String = column(waited.first().ok_or_else(Failure::internal)?, "prior")?;
    let locked = match tx.query(&ENDPOINT_LOCK, &[&workspace, &id]).await {
        Ok(rows) => rows,
        Err(error) if error.is_lock_timeout() => {
            let what = if kind == "forward" {
                "This forward"
            } else {
                "This endpoint"
            };
            let mut busy = conflict(
                "ENDPOINT_BUSY",
                format!(
                    "{what} is busy: a message to it is being sent or it is being changed. Try again in a moment."
                ),
            );
            // Retryable, with no Retry-After (app.ts onError adds one only to database failures).
            busy.retryable = true;
            return Err(busy);
        }
        Err(error) => return Err(map_db_error(error)),
    };
    tx.query(&ENDPOINT_RESTORE_WAIT, &[&prior])
        .await
        .map_err(map_db_error)?;
    let Some(row) = locked.first() else {
        return Ok(None);
    };
    let event_types: Value = column(row, "event_types")?;
    let mailbox_ids = match column::<Option<Value>>(row, "mailbox_ids")? {
        None | Some(Value::Null) => None,
        Some(ids) => Some(strings(&ids).ok_or_else(Failure::internal)?),
    };
    Ok(Some(Locked {
        id,
        kind: column(row, "type")?,
        key: column(row, "key")?,
        url: column(row, "url")?,
        name: column(row, "name")?,
        event_types: strings(&event_types).ok_or_else(Failure::internal)?,
        mailbox_ids,
        format: column(row, "format")?,
        junk: column(row, "junk")?,
        paused: column(row, "paused")?,
        per_minute: column(row, "per_minute")?,
        retry_on_timeout: column(row, "retry_on_timeout")?,
        idempotent: column(row, "idempotent")?,
    }))
}

// ---------- endpoints: the writer ----------

/// What creating a webhook made: the row both ways it is answered, its signing secret and its event types.
struct CreatedWebhook {
    id: String,
    hook: Value,
    endpoint: Value,
    secret: String,
    event_types: Vec<String>,
}

/// endpoints.ts createEndpointRecord for a webhook. `name_field` is what the caller calls the endpoint's name.
async fn insert_webhook(
    tx: &mut WriteTx<'_>,
    env: &Env<'_>,
    spec: &WebhookSpec,
    name_field: &'static str,
) -> Result<CreatedWebhook, Failure> {
    let workspace = env.workspace;
    lock_mailbox_lane(tx, workspace, "address")
        .await
        .map_err(map_db_error)?;
    if let Some(name) = spec.key.as_deref() {
        assert_name(tx, workspace, name, "", name_field).await?;
    }
    let id = new_id("mwh");
    // api/src/webhooks/crypto.ts webhookUrl's own-installation rule; the rest of it `prepare` already held the URL to.
    if is_own_webhook_host(env.settings, &spec.host) {
        return Err(webhook_self_url_refusal());
    }
    let event_types = dedupe(&spec.event_types);
    check_scope(spec.address_ids.as_deref(), &event_types, spec.format)?;
    own_addresses(tx, workspace, spec.address_ids.as_deref(), None).await?;
    if !spec.paused {
        assert_capacity(tx, workspace, event_types.is_empty(), "").await?;
    }
    let junk = spec.junk.unwrap_or_else(|| default_junk(spec.format));
    // Junk delivery needs the routed store, which emits message.junk.
    if junk == "include" {
        tx.query(&ENABLE_ROUTING, &[&workspace])
            .await
            .map_err(map_db_error)?;
    }
    let secret = webhook_secret()?;
    // api/src/mailbox/events.ts webhookSecretBinding.
    let binding = format!("{workspace}:live:mailbox:{id}");
    let sealed_secret = env.keys.encrypt(&secret, &binding)?;
    let sealed_headers = match &spec.headers {
        Some(headers) => env
            .keys
            .encrypt_headers(headers, &binding, &clock::now_iso())?,
        None => None,
    };
    let retry_attempts: i16 =
        spec.retry_attempts
            .unwrap_or(if spec.format == "inbound" { 3 } else { 9 });
    let key = spec.key.as_deref();
    let name = spec.name.as_deref();
    let types = Json(&event_types);
    let address_ids = spec.address_ids.as_ref().map(Json);
    let include = spec.include.as_ref().map(Json);
    let rows = tx
        .query(
            &WEBHOOK_INSERT,
            &[
                &id,
                &workspace,
                &key,
                &name,
                &spec.url,
                &spec.description,
                &types,
                &address_ids,
                &spec.paused,
                &spec.format,
                &junk,
                &include,
                &spec.timeout_seconds,
                &retry_attempts,
                &sealed_secret,
                &sealed_headers,
            ],
        )
        .await
        .map_err(map_db_error)?;
    Ok(CreatedWebhook {
        hook: item(&rows, "hook")?,
        endpoint: item(&rows, "endpoint")?,
        id,
        secret,
        event_types,
    })
}

/// endpoints.ts createEndpointRecord for Slack or Discord: the endpoint's ID and its row as `RawEndpoint` reads it.
async fn insert_chat(
    tx: &mut WriteTx<'_>,
    env: &Env<'_>,
    kind: &str,
    name: &str,
    url: &str,
) -> Result<(String, Value), Failure> {
    let workspace = env.workspace;
    lock_mailbox_lane(tx, workspace, "address")
        .await
        .map_err(map_db_error)?;
    assert_name(tx, workspace, name, "", "name").await?;
    let id = new_id("con");
    let full = tx
        .query(&OTHER_CAPACITY, &[&workspace])
        .await
        .map_err(map_db_error)?;
    if !full.is_empty() {
        return Err(conflict(
            "ENDPOINT_LIMIT",
            "At most 500 Slack, Discord and forward endpoints per workspace. Delete one first.",
        ));
    }
    pinned_url(kind, url)?;
    // endpoints.ts targetBinding.
    let sealed = env
        .keys
        .encrypt(url, &format!("{workspace}:endpoint:{id}"))?;
    let rows = tx
        .query(&CHAT_INSERT, &[&id, &workspace, &kind, &name, &sealed])
        .await
        .map_err(map_db_error)?;
    let endpoint = item(&rows, "endpoint")?;
    Ok((id, endpoint))
}

/// What a change left: the row both ways it is answered, what it shows once, and what its audit row says of it.
struct Changed {
    hook: Value,
    endpoint: Value,
    secret: Option<String>,
    token: Option<String>,
    key: Option<String>,
    kind: String,
    event_types: Vec<String>,
}

/// endpoints.ts changeEndpointRecord for an endpoint the caller locked, less what `prepare` leaves to TypeScript (an
/// unpause). Only what the change names is written. `policy` is receivingPolicy, for the approval tie.
async fn change_endpoint(
    tx: &mut WriteTx<'_>,
    env: &Env<'_>,
    policy: &str,
    row: &Locked,
    q: &Change,
    name_field: &'static str,
) -> Result<Changed, Failure> {
    let workspace = env.workspace;
    let webhook = row.kind == "webhook";
    let label = row.key.as_deref().unwrap_or(&row.id);
    if q.idempotent == Some(true) && !webhook {
        return Err(invalid(
            "UNSUPPORTED_IDEMPOTENCY",
            "Only webhook endpoints can declare that they deduplicate by Idempotency-Key.",
            "idempotent",
        ));
    }
    let retype = q.kind.filter(|kind| *kind != row.kind);
    if let Some(retype) = retype {
        if !(is_chat(&row.kind) && is_chat(retype)) {
            return Err(invalid(
                "ENDPOINT_TYPE_FIXED",
                format!(
                    "Only Slack and Discord endpoints switch type. Create a new {retype} endpoint instead."
                ),
                "type",
            ));
        }
        if q.url.is_none() {
            let (brand, what) = if retype == "slack" {
                ("Slack", "Slack incoming webhook")
            } else {
                ("Discord", "Discord webhook")
            };
            return Err(invalid(
                "ENDPOINT_URL_REQUIRED",
                format!("Switching {label} to {brand} needs its {what} URL."),
                "url",
            ));
        }
    }
    if !webhook && let Some(misplaced) = q.misplaced() {
        return Err(invalid(
            "WEBHOOK_SETTING_ONLY",
            format!("{misplaced} applies to webhook endpoints only."),
            misplaced,
        ));
    }
    if q.url.is_some() && row.kind == "forward" {
        return Err(invalid(
            "FORWARD_ADDRESS_FIXED",
            "A forward address cannot change. Create a new forward endpoint so its recipient can confirm.",
            "url",
        ));
    }
    // The new name when it differs from the one the endpoint has; a webhook's may be taken away (null).
    let rekey: Option<Option<&str>> = match &q.key {
        Some(key) if key.as_deref() != row.key.as_deref() => Some(key.as_deref()),
        _ => None,
    };
    if rekey == Some(None) && !webhook {
        return Err(invalid(
            "ENDPOINT_NAME_REQUIRED",
            "Slack, Discord and forward endpoints are called by name.",
            name_field,
        ));
    }
    if rekey.is_some() {
        assert_uncalled(tx, workspace, row.key.as_deref(), "rename", name_field).await?;
    } else if retype.is_some() {
        assert_uncalled(tx, workspace, row.key.as_deref(), "switch", "type").await?;
    }
    if let Some(Some(name)) = rekey {
        assert_name(tx, workspace, name, &row.id, name_field).await?;
    }
    let paused = q.paused.unwrap_or(row.paused);
    // A new URL answers a reconfirm mark; a forward has no URL to send again, so pausing it clears the mark.
    let clear_reconfirm = q.url.is_some() || (row.kind == "forward" && q.paused.is_some());
    let now = clock::now_iso();
    let deduped = q.event_types.as_deref().map(dedupe);
    let events: &[String] = deduped.as_deref().unwrap_or(&row.event_types);
    let mut set_name = q.name.is_some();
    let mut name: Option<&str> = q.name.as_ref().and_then(|name| name.as_deref());
    let mut junk: Option<&str> = None;
    let mut url: Option<&str> = None;
    let mut set_headers = false;
    let mut sealed_headers: Option<String> = None;
    let mut sealed_secret: Option<String> = None;
    let mut sealed_target: Option<String> = None;
    let mut secret: Option<String> = None;
    let mut token: Option<String> = None;
    if webhook {
        let format = q.format.unwrap_or(row.format.as_str());
        let reformatted = format != row.format;
        let resulting_junk = match q.junk {
            Some(junk) => junk,
            None if reformatted => default_junk(format),
            None => row.junk.as_str(),
        };
        let scoped = match &q.address_ids {
            Some(ids) => ids.as_deref(),
            None => row.mailbox_ids.as_deref(),
        };
        check_scope(scoped, events, format)?;
        if let Some(ids) = &q.address_ids {
            own_addresses(tx, workspace, ids.as_deref(), row.mailbox_ids.as_deref()).await?;
        }
        if !paused && (row.paused || row.event_types.is_empty() != events.is_empty()) {
            assert_capacity(tx, workspace, events.is_empty(), &row.id).await?;
        }
        if resulting_junk == "include" {
            tx.query(&ENABLE_ROUTING, &[&workspace])
                .await
                .map_err(map_db_error)?;
        }
        if let Some(target) = &q.url
            && is_own_webhook_host(env.settings, &target.host)
        {
            return Err(webhook_self_url_refusal());
        }
        url = q.url.as_ref().map(|target| target.url.as_str());
        let moved = url.is_some_and(|url| Some(url) != row.url.as_deref());
        let binding = format!("{workspace}:live:mailbox:{}", row.id);
        // Headers that were sent replace the list; a URL that moved drops the ones the earlier URL was given.
        (set_headers, sealed_headers) = match (&q.headers, moved) {
            (Some(headers), _) => (true, env.keys.encrypt_headers(headers, &binding, &now)?),
            (None, true) => (true, None),
            (None, false) => (false, None),
        };
        // A secret never outlives the format or the URL its verification token was live on.
        let inbound = format == "inbound";
        let was_inbound = row.format == "inbound";
        if (moved && (inbound || was_inbound)) || inbound != was_inbound {
            let rotated = webhook_secret()?;
            sealed_secret = Some(env.keys.encrypt(&rotated, &binding)?);
            if inbound {
                token = Some(hmac_sha256_b64(&rotated, "inbound-verification-token")?);
            }
            secret = Some(rotated);
        }
        if q.junk.is_some() || reformatted {
            junk = Some(resulting_junk);
        }
        // A webhook named after its endpoint name keeps the two together.
        if let Some(Some(renamed)) = rekey
            && row.name == row.key
            && q.name.is_none()
        {
            set_name = true;
            name = Some(renamed);
        }
    } else if let Some(target) = &q.url {
        let kind = retype.unwrap_or(row.kind.as_str());
        pinned_url(kind, &target.raw)?;
        sealed_target = Some(
            env.keys
                .encrypt(&target.raw, &format!("{workspace}:endpoint:{}", row.id))?,
        );
    }
    // api/src/rituals/retry.ts endpointPolicy over the row, then what was sent: all three are written, or none.
    let (per_minute, retry_on_timeout, idempotent) =
        if q.per_minute.is_some() || q.retry_on_timeout.is_some() || q.idempotent.is_some() {
            let (base_rate, base_retry, base_idempotent) =
                default_policy(&row.kind).ok_or_else(Failure::internal)?;
            let forward = row.kind == "forward";
            (
                Some(q.per_minute.unwrap_or(row.per_minute.unwrap_or(base_rate))),
                Some(
                    q.retry_on_timeout
                        .unwrap_or(forward || row.retry_on_timeout.unwrap_or(base_retry)),
                ),
                Some(
                    q.idempotent
                        .unwrap_or(forward || row.idempotent.unwrap_or(base_idempotent)),
                ),
            )
        } else {
            (None, None, None)
        };
    let set_key = rekey.is_some();
    let key: Option<&str> = rekey.flatten();
    let description = q.description.as_deref();
    let event_types = deduped.as_ref().map(Json);
    let set_address_ids = q.address_ids.is_some();
    let address_ids = q.address_ids.as_ref().and_then(Option::as_ref).map(Json);
    let include = q.include.as_ref().map(Json);
    let rows = tx
        .query(
            &ENDPOINT_UPDATE,
            &[
                &workspace,
                &row.id,
                &now,
                &set_key,
                &key,
                &q.paused,
                &clear_reconfirm,
                &set_name,
                &name,
                &description,
                &event_types,
                &set_address_ids,
                &address_ids,
                &q.format,
                &junk,
                &include,
                &q.timeout_seconds,
                &q.retry_attempts,
                &url,
                &set_headers,
                &sealed_headers,
                &sealed_secret,
                &retype,
                &sealed_target,
                &per_minute,
                &retry_on_timeout,
                &idempotent,
                &policy,
            ],
        )
        .await
        .map_err(map_db_error)?;
    Ok(Changed {
        hook: item(&rows, "hook")?,
        endpoint: item(&rows, "endpoint")?,
        secret,
        token,
        key: match rekey {
            Some(renamed) => renamed.map(str::to_owned),
            None => row.key.clone(),
        },
        kind: retype.map_or_else(|| row.kind.clone(), str::to_owned),
        event_types: events.to_vec(),
    })
}

// ---------- POST /v1/inbound/webhooks ----------

/// createInboundWebhook's audit summary: the webhook's non-secret settings. A URL is its hint; header values never appear.
fn hook_create_summary(spec: &WebhookSpec, event_types: &[String]) -> Value {
    let mut after = Map::new();
    after.insert("url".to_owned(), Value::String(webhook_url_hint(&spec.url)));
    if let Some(key) = &spec.key {
        after.insert("key".to_owned(), Value::String(key.clone()));
    }
    if let Some(name) = &spec.name {
        after.insert("name".to_owned(), Value::String(name.clone()));
    }
    after.insert("eventTypes".to_owned(), json!(event_types));
    if let Some(ids) = &spec.address_ids {
        after.insert("addressIds".to_owned(), json!(ids));
    }
    after.insert(
        "format".to_owned(),
        Value::String(shown_format(spec.format).to_owned()),
    );
    after.insert("paused".to_owned(), Value::Bool(spec.paused));
    if let Some(headers) = &spec.headers {
        after.insert("headerNames".to_owned(), header_names(headers));
    }
    json!({ "after": after })
}

async fn create_inbound_webhook(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    new: &NewHook,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    // mailboxAuth refuses before the create middleware claims the Idempotency-Key.
    inbound_webhook_manager(key)?;
    let keys = webhook_keys(settings)?;
    let workspace = key.row.workspace_id.as_str();
    let env = Env {
        settings,
        keys,
        workspace,
    };
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        let scope = new
            .idempotency
            .as_ref()
            .map(|(idempotency_key, _)| IdempotencyScope {
                workspace_id: workspace,
                actor_key_id: &key.id,
                path,
                key: idempotency_key,
            });
        if let (Some(scope), Some((_, raw))) = (&scope, &new.idempotency) {
            let hash = create_middleware_hash(raw, &key.row).ok_or_else(Failure::internal)?;
            if let ClaimOutcome::Replayed(stored) = claim_idempotency(&mut tx, scope, &hash).await?
            {
                return unwrap_create_replay(stored, path, StatusCode::CREATED);
            }
        }
        let created = insert_webhook(&mut tx, &env, &new.spec, "key").await?;
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "inbound_webhook.create",
            Some("inbound_webhook"),
            Some(created.id.as_str()),
            &hook_create_summary(&new.spec, &created.event_types),
        )
        .await
        .map_err(map_db_error)?;
        let raw: RawInboundWebhook =
            serde_json::from_value(created.hook).map_err(|_| Failure::internal())?;
        // The key passed mailboxAuth's admin check, so its header views carry hints.
        let view = inbound_webhook_view(keys, workspace, true, raw)?;
        // api/src/mailbox/inbound/webhook.ts verificationToken, for the inbound format.
        let token = if new.spec.format == "inbound" {
            Some(hmac_sha256_b64(
                &created.secret,
                "inbound-verification-token",
            )?)
        } else {
            None
        };
        let body = with_disclosed(&view, Some(&created.secret), token.as_deref())?;
        if let Some(scope) = &scope {
            // The answer carries the secret, so the receipt withholds it: a replay is 409 IDEMPOTENT_SECRET_WITHHELD.
            complete_create_idempotency(&mut tx, scope, StatusCode::CREATED, &body).await?;
        }
        Ok(WriteOk::json(body))
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- PATCH /v1/inbound/webhooks/{id} ----------

/// The body's fields in the patch schema's order, as Zod returns them (endpoints.ts webhookFields, then addressIds).
fn hook_fields_sent(q: &Change) -> Vec<&'static str> {
    [
        ("key", q.key.is_some()),
        ("name", q.name.is_some()),
        ("format", q.format.is_some()),
        ("junk", q.junk.is_some()),
        ("include", q.include.is_some()),
        ("timeoutSeconds", q.timeout_seconds.is_some()),
        ("retryAttempts", q.retry_attempts.is_some()),
        ("url", q.url.is_some()),
        ("description", q.description.is_some()),
        ("eventTypes", q.event_types.is_some()),
        ("paused", q.paused.is_some()),
        ("headers", q.headers.is_some()),
        ("addressIds", q.address_ids.is_some()),
    ]
    .into_iter()
    .filter_map(|(name, sent)| sent.then_some(name))
    .collect()
}

/// updateInboundWebhook's audit summary: the fields the body named, with the earlier and new values of those that
/// are not secret. A URL is its hint; header values never appear.
fn hook_update_summary(q: &Change, row: &Locked, event_types: &[String]) -> Value {
    let mut before = Map::new();
    let mut after = Map::new();
    if let Some(target) = &q.url {
        if let Some(url) = &row.url {
            before.insert("url".to_owned(), Value::String(webhook_url_hint(url)));
        }
        after.insert(
            "url".to_owned(),
            Value::String(webhook_url_hint(&target.url)),
        );
    }
    if let Some(paused) = q.paused {
        before.insert("paused".to_owned(), Value::Bool(row.paused));
        after.insert("paused".to_owned(), Value::Bool(paused));
    }
    if q.event_types.is_some() {
        before.insert("eventTypes".to_owned(), json!(row.event_types));
        after.insert("eventTypes".to_owned(), json!(event_types));
    }
    if let Some(Some(ids)) = &q.address_ids {
        after.insert("addressIds".to_owned(), json!(ids));
    }
    if let Some(Some(key)) = &q.key {
        after.insert("key".to_owned(), Value::String(key.clone()));
    }
    if let Some(format) = q.format {
        after.insert(
            "format".to_owned(),
            Value::String(shown_format(format).to_owned()),
        );
    }
    if let Some(junk) = q.junk {
        after.insert("junk".to_owned(), Value::String(junk.to_owned()));
    }
    if let Some(headers) = &q.headers {
        after.insert("headerNames".to_owned(), header_names(headers));
    }
    json!({ "before": before, "after": after, "fields": hook_fields_sent(q) })
}

async fn update_inbound_webhook(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    patch: &Change,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    inbound_webhook_manager(key)?;
    // routes.rs hands this over only with the encryption keys and PUBLIC_URL set (Target::supported_by).
    let keys = webhook_keys(settings)?;
    let public_url = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let policy = receiving_policy(settings, public_url);
    let workspace = key.row.workspace_id.as_str();
    let env = Env {
        settings,
        keys,
        workspace,
    };
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        // endpoints.ts lockWebhook: the endpoint of that ID, locked, when it is a webhook.
        let row = match lock_endpoint(&mut tx, workspace, Wanted::Id(id)).await? {
            Some(row) if row.kind == "webhook" => row,
            _ => return Err(not_found("Webhook")),
        };
        let changed = change_endpoint(&mut tx, &env, &policy, &row, patch, "key").await?;
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "inbound_webhook.update",
            Some("inbound_webhook"),
            Some(row.id.as_str()),
            &hook_update_summary(patch, &row, &changed.event_types),
        )
        .await
        .map_err(map_db_error)?;
        let raw: RawInboundWebhook =
            serde_json::from_value(changed.hook).map_err(|_| Failure::internal())?;
        let view = inbound_webhook_view(keys, workspace, true, raw)?;
        Ok(WriteOk::json(with_disclosed(
            &view,
            changed.secret.as_deref(),
            changed.token.as_deref(),
        )?))
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- POST /v1/endpoints ----------

async fn create_endpoint(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    new: &NewEndpoint,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    // With an Idempotency-Key the create middleware claims it (and replays) before the handler's receivingAdmin.
    if new.idempotency.is_none() {
        auth::require_receiving_admin_write(&key.row)?;
    }
    let keys = webhook_keys(settings)?;
    let workspace = key.row.workspace_id.as_str();
    let env = Env {
        settings,
        keys,
        workspace,
    };
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        let scope = new
            .idempotency
            .as_ref()
            .map(|(idempotency_key, _)| IdempotencyScope {
                workspace_id: workspace,
                actor_key_id: &key.id,
                path,
                key: idempotency_key,
            });
        if let (Some(scope), Some((_, raw))) = (&scope, &new.idempotency) {
            let hash = create_middleware_hash(raw, &key.row).ok_or_else(Failure::internal)?;
            if let ClaimOutcome::Replayed(stored) = claim_idempotency(&mut tx, scope, &hash).await?
            {
                return unwrap_create_replay(stored, path, StatusCode::CREATED);
            }
            auth::require_receiving_admin_write(&key.row)?;
        }
        // Slack and Discord URLs are credentials: the audit row names only the endpoint and its type.
        let mut after = Map::new();
        after.insert("name".to_owned(), Value::String(new.name.clone()));
        let (id, endpoint, secret) = match &new.spec {
            EndpointSpec::Webhook(spec) => {
                let created = insert_webhook(&mut tx, &env, spec, "name").await?;
                after.insert("type".to_owned(), Value::String("webhook".to_owned()));
                if let Some(headers) = &spec.headers {
                    after.insert("headerNames".to_owned(), header_names(headers));
                }
                (created.id, created.endpoint, Some(created.secret))
            }
            EndpointSpec::Chat { kind, url } => {
                let (id, endpoint) = insert_chat(&mut tx, &env, kind, &new.name, url).await?;
                after.insert("type".to_owned(), Value::String((*kind).to_owned()));
                (id, endpoint, None)
            }
        };
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "endpoint.create",
            Some("endpoint"),
            Some(id.as_str()),
            &json!({ "after": after }),
        )
        .await
        .map_err(map_db_error)?;
        let raw: RawEndpoint = serde_json::from_value(endpoint).map_err(|_| Failure::internal())?;
        let view = endpoint_view(keys, workspace, &raw, clock::unix_ms())?;
        let body = with_disclosed(&view, secret.as_deref(), None)?;
        if let Some(scope) = &scope {
            // A webhook's answer carries its secret, so its receipt withholds it; Slack's and Discord's is stored.
            complete_create_idempotency(&mut tx, scope, StatusCode::CREATED, &body).await?;
        }
        Ok(WriteOk::json(body))
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- PATCH /v1/endpoints/{name} ----------

/// The body's fields in UpdateEndpoint's order, as Zod returns them.
fn endpoint_fields_sent(q: &Change) -> Vec<&'static str> {
    [
        ("perMinute", q.per_minute.is_some()),
        ("retryOnTimeout", q.retry_on_timeout.is_some()),
        ("idempotent", q.idempotent.is_some()),
        ("name", q.key.is_some()),
        ("type", q.kind.is_some()),
        ("paused", q.paused.is_some()),
        ("url", q.url.is_some()),
        ("headers", q.headers.is_some()),
        ("timeoutSeconds", q.timeout_seconds.is_some()),
        ("retryAttempts", q.retry_attempts.is_some()),
    ]
    .into_iter()
    .filter_map(|(name, sent)| sent.then_some(name))
    .collect()
}

/// updateEndpoint's audit summary. URLs and header values are credentials: only that they changed is recorded (in
/// fields), never their values. `name` is the name the request addressed it by.
fn endpoint_update_summary(q: &Change, name: &str, row: &Locked, changed: &Changed) -> Value {
    let mut summary = Map::new();
    if changed.key != row.key || changed.kind != row.kind {
        summary.insert(
            "before".to_owned(),
            json!({ "name": name, "type": row.kind }),
        );
    }
    let mut after = Map::new();
    if let Some(key) = &changed.key {
        after.insert("name".to_owned(), Value::String(key.clone()));
    }
    after.insert("type".to_owned(), Value::String(changed.kind.clone()));
    if let Some(paused) = q.paused {
        after.insert("paused".to_owned(), Value::Bool(paused));
    }
    if let Some(per_minute) = q.per_minute {
        after.insert("perMinute".to_owned(), json!(per_minute));
    }
    if let Some(retry_on_timeout) = q.retry_on_timeout {
        after.insert("retryOnTimeout".to_owned(), Value::Bool(retry_on_timeout));
    }
    if let Some(idempotent) = q.idempotent {
        after.insert("idempotent".to_owned(), Value::Bool(idempotent));
    }
    if let Some(timeout_seconds) = q.timeout_seconds {
        after.insert("timeoutSeconds".to_owned(), json!(timeout_seconds));
    }
    if let Some(retry_attempts) = q.retry_attempts {
        after.insert("retryAttempts".to_owned(), json!(retry_attempts));
    }
    if let Some(headers) = &q.headers {
        after.insert("headerNames".to_owned(), header_names(headers));
    }
    summary.insert("after".to_owned(), Value::Object(after));
    summary.insert("fields".to_owned(), json!(endpoint_fields_sent(q)));
    Value::Object(summary)
}

async fn update_endpoint(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    name: &str,
    patch: &Change,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    auth::require_receiving_admin_write(&key.row)?;
    // routes.rs hands this over only with the encryption keys and PUBLIC_URL set (Target::supported_by).
    let keys = webhook_keys(settings)?;
    let public_url = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let policy = receiving_policy(settings, public_url);
    let workspace = key.row.workspace_id.as_str();
    let env = Env {
        settings,
        keys,
        workspace,
    };
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        let Some(row) = lock_endpoint(&mut tx, workspace, Wanted::Name(name)).await? else {
            return Err(missing_endpoint(name));
        };
        let changed = change_endpoint(&mut tx, &env, &policy, &row, patch, "name").await?;
        record_audit(
            &mut tx,
            workspace,
            &key.id,
            audit,
            "endpoint.update",
            Some("endpoint"),
            Some(row.id.as_str()),
            &endpoint_update_summary(patch, name, &row, &changed),
        )
        .await
        .map_err(map_db_error)?;
        let raw: RawEndpoint =
            serde_json::from_value(changed.endpoint).map_err(|_| Failure::internal())?;
        let view = endpoint_view(keys, workspace, &raw, clock::unix_ms())?;
        Ok(WriteOk::json(with_disclosed(
            &view,
            changed.secret.as_deref(),
            changed.token.as_deref(),
        )?))
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- PUT /v1/endpoints/{name}/reply-forwarding ----------

/// api/src/mailbox/relay/routes.ts find: the workspace's switch, then the endpoint, then its type.
async fn find_forwarding(
    db: &Database,
    workspace: &str,
    name: &str,
) -> Result<RawForwarding, Failure> {
    let rows = db.query(&FORWARDING_FIND, &[&workspace, &name]).await?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    if !column::<Option<bool>>(row, "relay_enabled")?.unwrap_or(false) {
        return Err(Failure::new(
            StatusCode::NOT_FOUND,
            "REPLY_FORWARDING_UNAVAILABLE",
            "Reply forwarding isn't turned on for this workspace.",
        ));
    }
    let found = match column::<Option<Value>>(row, "ep")? {
        None | Some(Value::Null) => return Err(missing_endpoint(name)),
        Some(found) => found,
    };
    let raw: RawForwarding = serde_json::from_value(found).map_err(|_| Failure::internal())?;
    if raw.kind != "forward" {
        return Err(Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "NOT_A_FORWARD",
            "Only a forward endpoint has reply forwarding.",
        ));
    }
    Ok(raw)
}

/// setEndpointReplyForwarding with `enabled: false`: off at once, with no audit row, as TypeScript writes none.
async fn stop_reply_forwarding(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    name: &str,
) -> Result<WriteOk, Failure> {
    auth::require_receiving_admin_write(&key.row)?;
    let keys = webhook_keys(settings)?;
    let workspace = key.row.workspace_id.as_str();
    find_forwarding(db, workspace, name).await?;
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<(), Failure> = async {
        // The address lane serializes endpoint writes; the row found under it is switched off whatever its type.
        lock_mailbox_lane(&mut tx, workspace, "address")
            .await
            .map_err(map_db_error)?;
        let found = tx
            .query(&ENDPOINT_BY_NAME, &[&workspace, &name])
            .await
            .map_err(map_db_error)?;
        let Some(found) = found.first() else {
            return Err(missing_endpoint(name));
        };
        let id: String = column(found, "id")?;
        tx.query(&FORWARDING_OFF, &[&workspace, &id])
            .await
            .map_err(map_db_error)?;
        Ok(())
    }
    .await;
    let stopped: Result<(), Failure> = settled!(conn, tx, ran);
    stopped?;
    let raw = find_forwarding(db, workspace, name).await?;
    let encrypted = raw
        .encrypted_target
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let recipient = keys.decrypt(encrypted, &format!("{workspace}:endpoint:{}", raw.id))?;
    Ok(WriteOk::json(forwarding_view(&raw, &recipient)?))
}

// ---------- DELETE /v1/contacts/{id} ----------

/// Why a contact's deletion stopped: a row another request holds (SQLSTATE 55P03), or anything else.
enum Erase {
    Busy,
    Failed(Failure),
}

fn erase_error(error: DbError) -> Erase {
    if error.is_lock_timeout() {
        Erase::Busy
    } else {
        Erase::Failed(map_db_error(error))
    }
}

/// What closing a step's key found under it (api/src/flows/keys.ts KeyEnd).
enum KeyEnd {
    /// No attempt can send any more.
    Closed,
    /// Another open transaction holds the key.
    Busy,
    /// A record under the key: the hash it was made with and what it holds.
    Recorded {
        hash: Option<String>,
        previous: Value,
    },
}

/// A step whose email was being sent: its key, the API key that admitted it, its flow and its frozen request.
struct SendingStep {
    key: String,
    actor: String,
    flow_id: String,
    request: Option<Value>,
}

/// What JavaScript reads as true.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// How JavaScript orders two strings: by UTF-16 code unit.
fn utf16_order(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// api/src/flows/keys.ts admittedUnder: whether the record is an email the step's own request admitted.
fn admitted_under(hash: Option<&str>, previous: &Value, expected: &str) -> bool {
    hash == Some(expected)
        && previous.get("id").is_some_and(Value::is_string)
        && previous.get("unknown") != Some(&Value::Bool(true))
        && previous.get("oversized") != Some(&Value::Bool(true))
}

/// api/src/flows/keys.ts closeKey for an erased step: a claim an attempt holds is overwritten with the marker, else
/// the free key is claimed with it. A claim committed between the two statements is met once more.
async fn close_key(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    actor: &str,
    key: &str,
) -> Result<KeyEnd, Erase> {
    for _ in 0..2 {
        let held = tx
            .query(&STEP_KEY_HELD, &[&workspace, &actor, &key])
            .await
            .map_err(erase_error)?;
        if !held.is_empty() {
            return Ok(KeyEnd::Closed);
        }
        let claimed = tx
            .query(&STEP_KEY_CLAIM, &[&workspace, &actor, &key])
            .await
            .map_err(erase_error)?;
        let row = claimed
            .first()
            .ok_or_else(|| Erase::Failed(Failure::internal()))?;
        let state = match column::<Option<Value>>(row, "state").map_err(Erase::Failed)? {
            None | Some(Value::Null) => return Ok(KeyEnd::Closed),
            Some(state) => state,
        };
        if state.get("busy").is_some_and(truthy) {
            return Ok(KeyEnd::Busy);
        }
        if let Some(previous) = state.get("previous").filter(|previous| truthy(previous)) {
            let hash = state.get("hash").and_then(Value::as_str);
            if hash == Some(CLOSED_KEY) {
                return Ok(KeyEnd::Closed);
            }
            return Ok(KeyEnd::Recorded {
                hash: hash.map(str::to_owned),
                previous: previous.clone(),
            });
        }
    }
    Ok(KeyEnd::Busy)
}

/// deleteContact's transaction: the profile, then api/src/flows/erase.ts eraseContactFlowData, in its order.
async fn erase_contact(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    contact_id: &str,
) -> Result<(), Erase> {
    let found = tx
        .query(&CONTACT_FIND, &[&workspace, &contact_id])
        .await
        .map_err(erase_error)?;
    if found.is_empty() {
        return Err(Erase::Failed(not_found("Contact")));
    }
    let now = clock::now_iso();
    tx.query(&CONTACT_ERASE, &[&workspace, &contact_id, &now])
        .await
        .map_err(erase_error)?;
    for statement in [
        &CONTACT_MEMBERS,
        &CONTACT_IDENTITIES,
        &CONTACT_TAGS,
        &CONTACT_RECEIPTS,
        &CONTACT_EVENTS,
    ] {
        tx.query(statement, &[&workspace, &contact_id])
            .await
            .map_err(erase_error)?;
    }
    // The contact's flows are locked first, as the runner does: the tally's foreign key locks their rows.
    let flows = tx
        .query(&CONTACT_FLOWS, &[&workspace, &contact_id])
        .await
        .map_err(erase_error)?;
    if flows.is_empty() {
        return Ok(());
    }
    let steps = tx
        .query(&CONTACT_STEPS, &[&workspace, &contact_id])
        .await
        .map_err(erase_error)?;
    tx.query(&CONTACT_ENROLLMENTS, &[&workspace, &contact_id])
        .await
        .map_err(erase_error)?;
    let mut sending = Vec::new();
    for step in &steps {
        let decision: Option<Value> = column(step, "sending").map_err(Erase::Failed)?;
        let Some(decision) = decision.filter(truthy) else {
            continue;
        };
        let enrollment: String = column(step, "enrollment_id").map_err(Erase::Failed)?;
        let node: String = column(step, "node").map_err(Erase::Failed)?;
        let actor = decision
            .get("actorKeyId")
            .and_then(Value::as_str)
            .ok_or_else(|| Erase::Failed(Failure::internal()))?;
        sending.push(SendingStep {
            // api/src/flows/keys.ts flowStepKey.
            key: format!("flow:{enrollment}:{node}"),
            actor: actor.to_owned(),
            flow_id: column(step, "flow_id").map_err(Erase::Failed)?,
            request: decision.get("request").cloned(),
        });
    }
    // Each key is closed as the last row this locks, in the keys' order.
    sending.sort_by(|left, right| utf16_order(&left.key, &right.key));
    for step in &sending {
        match close_key(tx, workspace, &step.actor, &step.key).await? {
            KeyEnd::Closed => {}
            // A flow email of this contact is being admitted.
            KeyEnd::Busy => return Err(Erase::Busy),
            KeyEnd::Recorded { hash, previous } => {
                let expected = step
                    .request
                    .as_ref()
                    .and_then(request_hash)
                    .ok_or_else(|| Erase::Failed(Failure::internal()))?;
                // An email, or a record the step's request cannot have made: counted as one that may have been sent.
                if !admitted_under(hash.as_deref(), &previous, &expected) {
                    tracing::error!(
                        code = "FLOW_STEP_KEY_UNEXPECTED",
                        workspaceId = workspace,
                        flowId = step.flow_id.as_str()
                    );
                }
                tx.query(&FLOW_TALLY, &[&workspace, &step.flow_id])
                    .await
                    .map_err(erase_error)?;
            }
        }
    }
    Ok(())
}

async fn delete_contact(
    db: &Database,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<WriteOk, Failure> {
    // app.ts unrestrictedRoute, then the handler's actor(c, 'editContent').
    auth::require_unrestricted(&key.row, AUDIENCE_AREA, &AUDIENCE_WRITE_WORKSPACE)?;
    auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
    let workspace = key.row.workspace_id.as_str();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = match erase_contact(&mut tx, workspace, id).await {
        Ok(()) => deleted_body(id).map(WriteOk::json),
        // Nothing was deleted, and the same deletion succeeds once the other request lets go.
        Err(Erase::Busy) => Err(Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "DATABASE_CONFLICT",
            "This contact is being updated. Retry the deletion.",
        )
        .retry("1")),
        Err(Erase::Failed(failure)) => Err(failure),
    };
    settled!(conn, tx, ran)
}

// ---------- DELETE /v1/campaigns/{id} ----------

/// api/src/core/errors.ts denied for SENDER_DOMAIN_FORBIDDEN on a draft's From.
fn sender_domain_forbidden(
    message: String,
    required: &'static crate::respond::Required,
) -> Failure {
    let mut failure = Failure::new(StatusCode::FORBIDDEN, "SENDER_DOMAIN_FORBIDDEN", message);
    failure.field = Some("from");
    failure.required = Some(required);
    failure
}

/// api/src/sending/schemas.ts draftSender: the draft's region is one the installation has, and its From is one the
/// key may send from. campaignWhere already limits a key on sender domains to drafts from one of them with no
/// audience, so those refusals stand here only as TypeScript orders them.
fn draft_sender(
    settings: &Owned,
    key: &AuthenticatedKey,
    draft: &Value,
    default_region: &str,
    enabled_regions: &Value,
) -> Result<(), Failure> {
    // api/src/domains/claims.ts regionalSending: Hosted regional sending names regions by claim, not by this list.
    if !(settings.multi_tenant && settings.regional_sending == Some(true)) {
        let configured = draft
            .get("region")
            .and_then(Value::as_str)
            .is_some_and(|region| {
                region == default_region
                    || enabled_regions.as_array().is_some_and(|regions| {
                        regions.iter().any(|known| known.as_str() == Some(region))
                    })
            });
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

/// api/src/campaigns/views.ts editable: a campaign that is not archived, and a draft or a failed launch that released
/// nothing (api/src/core/states.ts campaignEditable).
fn editable(archived: bool, state: &str, expanded: i32) -> Result<(), Failure> {
    if archived {
        return Err(conflict(
            "CAMPAIGN_ARCHIVED",
            "Restore this campaign before editing, reviewing or sending it.",
        ));
    }
    if state == "draft" || (state == "failed" && expanded == 0) {
        return Ok(());
    }
    Err(conflict(
        "CAMPAIGN_LOCKED",
        if state == "failed" {
            "This campaign already released recipients; resume or cancel it instead of changing it."
        } else {
            "Only drafts and failed campaigns that released nothing may be changed."
        },
    ))
}

async fn delete_campaign(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    // app.ts runs withRegionSettings for this route before the handler asks for the key's permission.
    let regions = db.query(&REGION_SETTINGS, &[&workspace]).await?;
    let Some(regions) = regions.first() else {
        return Err(region_settings_missing());
    };
    let default_region: String = column(regions, "default_region")?;
    let enabled_regions: Value = column(regions, "enabled_regions")?;
    auth::require_send(&key.row, &AUDIENCE_WRITE)?;
    let domains = Json(&key.row.domains);
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<WriteOk, Failure> = async {
        let rows = tx
            .query(&CAMPAIGN_LOCK, &[&workspace, &id, &domains])
            .await
            .map_err(map_db_error)?;
        let Some(row) = rows.first() else {
            return Err(not_found("Campaign"));
        };
        let draft: Value = column(row, "draft")?;
        let state: String = column(row, "state")?;
        let expanded: i32 = column(row, "expanded")?;
        let archived: bool = column(row, "archived")?;
        draft_sender(settings, key, &draft, &default_region, &enabled_regions)?;
        editable(archived, &state, expanded)?;
        for statement in [&CAMPAIGN_REVIEW_LINKS, &CAMPAIGN_REVIEWS, &CAMPAIGN_LINKS] {
            tx.query(statement, &[&workspace, &id])
                .await
                .map_err(map_db_error)?;
        }
        tx.query(&CAMPAIGN_DELETE, &[&workspace, &id, &domains])
            .await
            .map_err(map_db_error)?;
        deleted_body(id).map(WriteOk::json)
    }
    .await;
    settled!(conn, tx, ran)
}

// ---------- POST /v1/emails/{id}/reschedule ----------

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

/// rescheduleEmail for a time `prepare` found well inside the schedule's bounds and more than a minute away, so no
/// worker is woken. `at` is that time in UTC, as the event and the release carry it.
async fn reschedule_email(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
    at: &str,
) -> Result<WriteOk, Failure> {
    auth::require_send(&key.row, &SEND_EMAIL_ON)?;
    let workspace = key.row.workspace_id.as_str();
    let domains = Json(&key.row.domains);
    // api/src/core/access.ts actorMailAccess for an API key: conversation mail is read only by an unrestricted key that manages.
    let mail_access = key.row.domains.is_empty() && key.row.manages();
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran: Result<(), Failure> = async {
        let rows = tx
            .query(&EMAIL_LOCK, &[&workspace, &id, &domains, &mail_access])
            .await
            .map_err(map_db_error)?;
        let Some(row) = rows.first() else {
            return Err(not_found("Email"));
        };
        let status: String = column(row, "status")?;
        let simulated: bool = column(row, "simulated")?;
        if status != "scheduled" {
            return Err(conflict(
                "EMAIL_NOT_SCHEDULED",
                "Only a scheduled email that has not started sending can be canceled or rescheduled.",
            ));
        }
        let run = new_id("run");
        tx.query(&EMAIL_MOVE, &[&workspace, &id, &at, &simulated, &run])
            .await
            .map_err(map_db_error)?;
        Ok(())
    }
    .await;
    let moved: Result<(), Failure> = settled!(conn, tx, ran);
    moved?;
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

#[cfg(test)]
mod tests {
    use super::*;

    const HOOK: &str = "https://hooks.example.com/cb";

    fn now() -> i64 {
        clock::ms_from_iso("2027-01-15T08:00:00Z").unwrap()
    }

    fn run(
        target: EndpointsHooksTarget,
        body: &str,
        idempotency_key: Option<&str>,
    ) -> Option<Command> {
        parse(target, body.as_bytes(), idempotency_key, now())
    }

    fn new_hook(body: &str, idempotency_key: Option<&str>) -> Option<NewHook> {
        match run(
            EndpointsHooksTarget::CreateInboundWebhook,
            body,
            idempotency_key,
        ) {
            Some(Command::CreateInboundWebhook(new)) => Some(*new),
            _ => None,
        }
    }

    fn hook_patch(body: &str) -> Option<Change> {
        match run(
            EndpointsHooksTarget::UpdateInboundWebhook("mwh_1".to_owned()),
            body,
            None,
        ) {
            Some(Command::UpdateInboundWebhook(_, patch)) => Some(*patch),
            _ => None,
        }
    }

    fn created_endpoint(body: &str, idempotency_key: Option<&str>) -> Option<NewEndpoint> {
        match run(EndpointsHooksTarget::CreateEndpoint, body, idempotency_key) {
            Some(Command::CreateEndpoint(new)) => Some(*new),
            _ => None,
        }
    }

    fn endpoint_patch(body: &str) -> Option<Change> {
        match run(
            EndpointsHooksTarget::UpdateEndpoint("my-hook".to_owned()),
            body,
            None,
        ) {
            Some(Command::UpdateEndpoint(_, patch)) => Some(*patch),
            _ => None,
        }
    }

    fn rescheduled(body: &str) -> Option<String> {
        match run(
            EndpointsHooksTarget::RescheduleEmail("em_1".to_owned()),
            body,
            None,
        ) {
            Some(Command::RescheduleEmail(_, at)) => Some(at),
            _ => None,
        }
    }

    fn webhook_row() -> Locked {
        Locked {
            id: "mwh_1".to_owned(),
            kind: "webhook".to_owned(),
            key: Some("my-hook".to_owned()),
            url: Some("https://old.example.com/hook".to_owned()),
            name: Some("my-hook".to_owned()),
            event_types: vec!["message.received".to_owned()],
            mailbox_ids: None,
            format: "bane".to_owned(),
            junk: "skip".to_owned(),
            paused: false,
            per_minute: None,
            retry_on_timeout: None,
            idempotent: None,
        }
    }

    #[test]
    fn create_inbound_webhook_applies_the_schema_defaults() {
        let new = new_hook(r#"{"url":"https://hooks.example.com"}"#, None).unwrap();
        assert_eq!(new.spec.url, "https://hooks.example.com/");
        assert_eq!(new.spec.host, "hooks.example.com");
        assert_eq!(new.spec.key, None);
        assert_eq!(new.spec.name, None);
        assert_eq!(new.spec.description, "");
        assert_eq!(new.spec.event_types, ["message.received"]);
        assert_eq!(new.spec.address_ids, None);
        assert!(!new.spec.paused);
        assert_eq!(new.spec.format, "bane");
        assert_eq!(new.spec.junk, None);
        assert_eq!(new.spec.include, None);
        assert_eq!(new.spec.timeout_seconds, None);
        assert_eq!(new.spec.retry_attempts, None);
        assert!(new.spec.headers.is_none());
        assert!(new.idempotency.is_none());

        let full = new_hook(
            r#"{"url":"https://hooks.example.com/cb","key":"orders","name":"Orders","format":"inbound","junk":"skip",
              "include":["raw","raw"],"timeoutSeconds":30,"retryAttempts":0,"description":"d",
              "eventTypes":["message.received","message.received"],"paused":true,
              "headers":[{"name":"Authorization","value":"Bearer x"}],"addressIds":["mbx_1","mbx_1"]}"#,
            Some("key-1"),
        )
        .unwrap();
        assert_eq!(full.spec.key.as_deref(), Some("orders"));
        assert_eq!(full.spec.name.as_deref(), Some("Orders"));
        assert_eq!(full.spec.format, "inbound");
        assert_eq!(full.spec.junk, Some("skip"));
        assert_eq!(
            full.spec.include,
            Some(vec!["raw".to_owned(), "raw".to_owned()])
        );
        assert_eq!(full.spec.timeout_seconds, Some(30));
        assert_eq!(full.spec.retry_attempts, Some(0));
        assert_eq!(full.spec.event_types.len(), 2);
        assert!(full.spec.paused);
        assert_eq!(
            full.spec.address_ids,
            Some(vec!["mbx_1".to_owned(), "mbx_1".to_owned()])
        );
        assert_eq!(
            full.idempotency.as_ref().map(|(key, _)| key.as_str()),
            Some("key-1")
        );
        // The earlier name of the default format is still accepted, and nulls read as absent.
        let earlier = new_hook(
            r#"{"url":"https://hooks.example.com/cb","format":"bane","key":null,"name":null,"addressIds":null}"#,
            None,
        )
        .unwrap();
        assert_eq!(earlier.spec.format, "bane");
        assert_eq!(earlier.spec.key, None);
        assert_eq!(earlier.spec.address_ids, None);
    }

    #[test]
    fn create_inbound_webhook_leaves_other_bodies_to_typescript() {
        for body in [
            r#"[]"#,
            r#"{}"#,
            r#"{"url":"https://HOOKS.example.com/cb"}"#,
            r#"{"url":"http://hooks.example.com/cb"}"#,
            r#"{"url":"https://hooks.example.com/cb","extra":1}"#,
            r#"{"url":"https://hooks.example.com/cb","key":"Not-A-Key"}"#,
            r#"{"url":"https://hooks.example.com/cb","format":"other"}"#,
            r#"{"url":"https://hooks.example.com/cb","junk":null}"#,
            r#"{"url":"https://hooks.example.com/cb","include":["message","raw","raw"]}"#,
            r#"{"url":"https://hooks.example.com/cb","include":["html"]}"#,
            r#"{"url":"https://hooks.example.com/cb","timeoutSeconds":0}"#,
            r#"{"url":"https://hooks.example.com/cb","timeoutSeconds":31}"#,
            r#"{"url":"https://hooks.example.com/cb","timeoutSeconds":5.0}"#,
            r#"{"url":"https://hooks.example.com/cb","retryAttempts":11}"#,
            r#"{"url":"https://hooks.example.com/cb","retryAttempts":-1}"#,
            r#"{"url":"https://hooks.example.com/cb","eventTypes":["email.sent"]}"#,
            r#"{"url":"https://hooks.example.com/cb","description":null}"#,
            r#"{"url":"https://hooks.example.com/cb","description":"a\u0000b"}"#,
            r#"{"url":"https://hooks.example.com/cb","paused":"no"}"#,
            r#"{"url":"https://hooks.example.com/cb","addressIds":[]}"#,
            r#"{"url":"https://hooks.example.com/cb","addressIds":[""]}"#,
            r#"{"url":"https://hooks.example.com/cb","addressIds":[1]}"#,
            r#"{"url":"https://hooks.example.com/cb","headers":[{"name":"Cookie","value":"x"}]}"#,
            r#"{"url":"https://hooks.example.com/cb""#,
        ] {
            assert!(new_hook(body, None).is_none(), "{body}");
        }
        let long = format!(r#"{{"url":"{HOOK}","name":"{}"}}"#, "a".repeat(121));
        assert!(new_hook(&long, None).is_none());
        let eighteen = format!(
            r#"{{"url":"{HOOK}","eventTypes":[{}]}}"#,
            [r#""message.sent""#; 18].join(",")
        );
        assert!(new_hook(&eighteen, None).is_none());
        // Every event type at once is within the schema.
        let all = format!(
            r#"{{"url":"{HOOK}","eventTypes":[{}]}}"#,
            INBOUND_EVENT_TYPES
                .map(|kind| format!("\"{kind}\""))
                .join(",")
        );
        assert_eq!(new_hook(&all, None).unwrap().spec.event_types.len(), 17);
    }

    #[test]
    fn update_inbound_webhook_takes_a_partial_body_but_never_an_unpause() {
        let empty = hook_patch("{}").unwrap();
        assert!(empty.url.is_none() && empty.paused.is_none() && empty.key.is_none());
        assert_eq!(
            hook_update_summary(&empty, &webhook_row(), &[]),
            json!({ "before": {}, "after": {}, "fields": [] })
        );

        // Zod returns the body in its schema's order, whatever order it was sent in.
        let patch = hook_patch(
            r#"{"addressIds":null,"headers":[],"paused":true,"eventTypes":["message.junk","message.junk"],"description":"x",
              "url":"https://hooks.example.com/cb","retryAttempts":2,"timeoutSeconds":9,"include":[],"junk":"include",
              "format":"nightmail","name":null,"key":null}"#,
        )
        .unwrap();
        assert_eq!(patch.key, Some(None));
        assert_eq!(patch.name, Some(None));
        assert_eq!(patch.address_ids, Some(None));
        assert_eq!(patch.format, Some("bane"));
        let summary = hook_update_summary(&patch, &webhook_row(), &["message.junk".to_owned()]);
        assert_eq!(
            summary["fields"],
            json!([
                "key",
                "name",
                "format",
                "junk",
                "include",
                "timeoutSeconds",
                "retryAttempts",
                "url",
                "description",
                "eventTypes",
                "paused",
                "headers",
                "addressIds"
            ])
        );
        assert_eq!(
            summary["before"],
            json!({ "url": "••••hook", "paused": false, "eventTypes": ["message.received"] })
        );
        assert_eq!(
            summary["after"],
            json!({ "url": "••••m/cb", "paused": true, "eventTypes": ["message.junk"], "format": "nightmail",
                "junk": "include", "headerNames": [] })
        );

        for body in [
            r#"{"paused":false}"#,
            r#"{"url":null}"#,
            r#"{"headers":null}"#,
            r#"{"type":"webhook"}"#,
            r#"{"perMinute":10}"#,
        ] {
            assert!(hook_patch(body).is_none(), "{body}");
        }
    }

    #[test]
    fn create_endpoint_takes_slack_discord_and_webhook_but_never_a_forward() {
        let slack = created_endpoint(
            r#"{"type":"slack","name":"alerts","url":"https://hooks.slack.com/services/T1/B2/abc_DEF-3"}"#,
            Some("key-1"),
        )
        .unwrap();
        assert_eq!(slack.name, "alerts");
        assert!(slack.idempotency.is_some());
        assert!(matches!(
            &slack.spec,
            EndpointSpec::Chat { kind: "slack", url } if url == "https://hooks.slack.com/services/T1/B2/abc_DEF-3"
        ));
        // The schema takes any URL; the writer refuses one that is not the provider's (422 INVALID_CONNECTOR).
        let loose = created_endpoint(
            r#"{"type":"discord","name":"alerts","url":"not a url"}"#,
            None,
        )
        .unwrap();
        assert!(matches!(
            &loose.spec,
            EndpointSpec::Chat {
                kind: "discord",
                ..
            }
        ));

        let webhook = created_endpoint(
            r#"{"type":"webhook","name":"orders","url":"https://hooks.example.com/cb","timeoutSeconds":7,
              "retryAttempts":4,"headers":[{"name":"Authorization","value":"Bearer x"}]}"#,
            None,
        )
        .unwrap();
        let EndpointSpec::Webhook(spec) = &webhook.spec else {
            panic!("a webhook endpoint");
        };
        assert_eq!(spec.key.as_deref(), Some("orders"));
        assert_eq!(spec.name.as_deref(), Some("orders"));
        assert_eq!(spec.format, "bane");
        assert!(spec.event_types.is_empty() && !spec.paused && spec.address_ids.is_none());
        assert_eq!(spec.timeout_seconds, Some(7));
        assert_eq!(spec.retry_attempts, Some(4));

        for body in [
            r#"{"type":"forward","name":"me","address":"me@example.com"}"#,
            r#"{"type":"slack","name":"alerts"}"#,
            r#"{"type":"slack","name":"Alerts","url":"https://hooks.slack.com/services/T1/B2/abc"}"#,
            r#"{"type":"slack","name":"alerts","url":"https://hooks.slack.com/services/T1/B2/abc","headers":[]}"#,
            r#"{"type":"slack","name":"alerts","url":"https://hooks.slack.com/services/T1/B2/abc","timeoutSeconds":5}"#,
            r#"{"type":"webhook","name":"orders","url":"http://hooks.example.com/cb"}"#,
            r#"{"type":"webhook","name":"orders","url":"https://hooks.example.com/cb","description":"x"}"#,
            r#"{"type":"email","name":"orders","url":"https://hooks.example.com/cb"}"#,
            r#"{"name":"orders","url":"https://hooks.example.com/cb"}"#,
        ] {
            assert!(created_endpoint(body, None).is_none(), "{body}");
        }
    }

    #[test]
    fn update_endpoint_takes_its_schema_but_never_an_unpause() {
        let patch = endpoint_patch(
            r#"{"retryAttempts":1,"timeoutSeconds":2,"headers":[],"url":"https://hooks.slack.com/services/T1/B2/abc",
              "paused":true,"type":"slack","name":"renamed","idempotent":false,"retryOnTimeout":true,"perMinute":6000}"#,
        )
        .unwrap();
        assert_eq!(patch.key, Some(Some("renamed".to_owned())));
        assert_eq!(patch.kind, Some("slack"));
        assert_eq!(patch.per_minute, Some(6000));
        assert_eq!(
            patch.url.as_ref().map(|target| target.raw.as_str()),
            Some("https://hooks.slack.com/services/T1/B2/abc")
        );
        assert_eq!(
            endpoint_fields_sent(&patch),
            [
                "perMinute",
                "retryOnTimeout",
                "idempotent",
                "name",
                "type",
                "paused",
                "url",
                "headers",
                "timeoutSeconds",
                "retryAttempts"
            ]
        );
        // The first webhook-only field, in webhookOnly's order.
        assert_eq!(patch.misplaced(), Some("headers"));
        assert_eq!(
            endpoint_patch(r#"{"retryAttempts":3,"timeoutSeconds":4}"#)
                .unwrap()
                .misplaced(),
            Some("timeoutSeconds")
        );
        assert_eq!(endpoint_patch("{}").unwrap().misplaced(), None);

        for body in [
            r#"{"paused":false}"#,
            r#"{"perMinute":0}"#,
            r#"{"perMinute":6001}"#,
            r#"{"perMinute":1.5}"#,
            r#"{"name":null}"#,
            r#"{"type":"email"}"#,
            r#"{"url":"hooks.slack.com/services/T1/B2/abc"}"#,
            r#"{"description":"x"}"#,
        ] {
            assert!(endpoint_patch(body).is_none(), "{body}");
        }
    }

    #[test]
    fn update_endpoint_audits_names_and_settings_but_no_credential() {
        let row = webhook_row();
        let patch = endpoint_patch(r#"{"name":"renamed","url":"https://hooks.example.com/cb","headers":[{"name":"X-One","value":"1"}],"perMinute":5}"#).unwrap();
        let changed = Changed {
            hook: Value::Null,
            endpoint: Value::Null,
            secret: None,
            token: None,
            key: Some("renamed".to_owned()),
            kind: "webhook".to_owned(),
            event_types: Vec::new(),
        };
        assert_eq!(
            endpoint_update_summary(&patch, "my-hook", &row, &changed),
            json!({
                "before": { "name": "my-hook", "type": "webhook" },
                "after": { "name": "renamed", "type": "webhook", "perMinute": 5, "headerNames": ["X-One"] },
                "fields": ["perMinute", "name", "url", "headers"]
            })
        );
        let same = Changed {
            key: row.key.clone(),
            ..changed
        };
        assert_eq!(
            endpoint_update_summary(&Change::default(), "my-hook", &row, &same),
            json!({ "after": { "name": "my-hook", "type": "webhook" }, "fields": [] })
        );
    }

    #[test]
    fn chat_urls_are_pinned_to_their_provider() {
        for url in [
            "https://hooks.slack.com/services/T1/B2/abc_DEF-3",
            "https://hooks.slack.com/services/a/b/c",
        ] {
            assert!(pinned_url("slack", url).is_ok(), "{url}");
        }
        for url in [
            "https://hooks.slack.com/services/T1/B2",
            "https://hooks.slack.com/services/T1/B2/abc/",
            "https://hooks.slack.com/services/T1/B2/abc/d",
            "https://hooks.slack.com/services/T1//abc",
            "https://hooks.slack.com/services/T1/B2/abc?x=1",
            "https://hooks.slack.com/services/T1/B2/abc\n",
            "http://hooks.slack.com/services/T1/B2/abc",
            "https://discord.com/api/webhooks/1/abc",
        ] {
            let refused = pinned_url("slack", url).unwrap_err();
            assert_eq!(
                (refused.status.as_u16(), refused.code, refused.field),
                (422, "INVALID_CONNECTOR", Some("url"))
            );
            assert_eq!(
                refused.message,
                "Use the Slack incoming webhook URL: https://hooks.slack.com/services/…"
            );
        }
        assert!(
            pinned_url(
                "discord",
                "https://discord.com/api/webhooks/123456/abc_DEF-3"
            )
            .is_ok()
        );
        for url in [
            "https://discord.com/api/webhooks/12a/abc",
            "https://discord.com/api/webhooks//abc",
            "https://discord.com/api/webhooks/123/",
            "https://discord.com/api/webhooks/123/abc/slack",
            "https://discordapp.com/api/webhooks/123/abc",
        ] {
            let refused = pinned_url("discord", url).unwrap_err();
            assert_eq!(
                refused.message,
                "Use the Discord webhook URL: https://discord.com/api/webhooks/…"
            );
        }
    }

    #[test]
    fn a_webhooks_scope_is_checked_as_typescript_checks_it() {
        let stored = ["message.stored".to_owned()];
        let received = ["message.received".to_owned(), "message.junk".to_owned()];
        let ids = ["mbx_1".to_owned()];
        assert!(check_scope(None, &stored, "bane").is_ok());
        assert!(check_scope(Some(&ids), &received, "inbound").is_ok());
        assert!(check_scope(None, &[], "inbound").is_ok());
        let scoped = check_scope(Some(&ids), &stored, "bane").unwrap_err();
        assert_eq!(
            (scoped.code, scoped.field),
            ("INVALID_EVENT_SCOPE", Some("addressIds"))
        );
        let inbound = check_scope(None, &stored, "inbound").unwrap_err();
        assert_eq!(
            (inbound.code, inbound.field),
            ("INVALID_EVENT_SCOPE", Some("eventTypes"))
        );
        assert_eq!(
            dedupe(&["b".to_owned(), "a".to_owned(), "b".to_owned()]),
            ["b", "a"]
        );
        assert_eq!(
            (default_junk("inbound"), default_junk("bane")),
            ("include", "skip")
        );
        assert_eq!(
            (shown_format("inbound"), shown_format("bane")),
            ("inbound", "nightmail")
        );
    }

    #[test]
    fn reply_forwarding_is_only_turned_off_here() {
        let target = || EndpointsHooksTarget::SetEndpointReplyForwarding("me".to_owned());
        assert!(matches!(
            run(target(), r#"{"enabled":false}"#, None),
            Some(Command::StopReplyForwarding(name)) if name == "me"
        ));
        for body in [
            r#"{"enabled":true}"#,
            r#"{"enabled":"false"}"#,
            r#"{"enabled":false,"extra":1}"#,
            r#"{}"#,
            r#"[]"#,
        ] {
            assert!(run(target(), body, None).is_none(), "{body}");
        }
    }

    #[test]
    fn reschedule_takes_only_a_time_well_inside_the_schedule() {
        assert_eq!(
            rescheduled(r#"{"scheduledAt":"2027-01-16T08:00:00Z"}"#).as_deref(),
            Some("2027-01-16T08:00:00.000Z")
        );
        assert_eq!(
            rescheduled(r#"{"scheduledAt":"2027-01-16T10:00:00.123456+02:00"}"#).as_deref(),
            Some("2027-01-16T08:00:00.123Z")
        );
        assert_eq!(
            rescheduled(r#"{"scheduledAt":"2027-01-15T08:01:05Z"}"#).as_deref(),
            Some("2027-01-15T08:01:05.000Z")
        );
        assert_eq!(
            rescheduled(r#"{"scheduledAt":"2027-02-14T07:59:55Z"}"#).as_deref(),
            Some("2027-02-14T07:59:55.000Z")
        );
        for body in [
            // Less than a minute away, in the past, or at the horizon: TypeScript wakes a worker or refuses.
            r#"{"scheduledAt":"2027-01-15T08:01:04Z"}"#,
            r#"{"scheduledAt":"2027-01-15T07:59:30Z"}"#,
            r#"{"scheduledAt":"2027-02-14T07:59:56Z"}"#,
            r#"{"scheduledAt":"2027-03-01T08:00:00Z"}"#,
            // Spellings left to Zod.
            r#"{"scheduledAt":"2027-01-16T08:00:00"}"#,
            r#"{"scheduledAt":"2027-01-16T08:00Z"}"#,
            r#"{"scheduledAt":"2027-01-16 08:00:00Z"}"#,
            r#"{"scheduledAt":"2027-01-16T08:00:00z"}"#,
            r#"{"scheduledAt":"2027-01-16T08:00:00.Z"}"#,
            r#"{"scheduledAt":"2027-01-16T08:00:00.1234567Z"}"#,
            r#"{"scheduledAt":"2027-01-16T08:00:00+0200"}"#,
            r#"{"scheduledAt":"2027-01-16T08:00:00+16:00"}"#,
            r#"{"scheduledAt":"2027-01-16T24:00:00Z"}"#,
            r#"{"scheduledAt":"2027-02-30T08:00:00Z"}"#,
            r#"{"scheduledAt":1800000000000}"#,
            r#"{"scheduledAt":"2027-01-16T08:00:00Z","extra":1}"#,
            r#"{}"#,
        ] {
            assert!(rescheduled(body).is_none(), "{body}");
        }
    }

    #[test]
    fn bodiless_routes_carry_their_path_parameter() {
        assert!(matches!(
            run(EndpointsHooksTarget::DeleteContact("con_1".to_owned()), "", None),
            Some(Command::DeleteContact(id)) if id == "con_1"
        ));
        assert!(matches!(
            run(EndpointsHooksTarget::DeleteCampaign("cmp_1".to_owned()), "", None),
            Some(Command::DeleteCampaign(id)) if id == "cmp_1"
        ));
    }

    #[test]
    fn a_campaign_is_deleted_only_while_it_may_be_changed() {
        assert!(editable(false, "draft", 0).is_ok());
        assert!(editable(false, "failed", 0).is_ok());
        let archived = editable(true, "draft", 0).unwrap_err();
        assert_eq!(
            (archived.status.as_u16(), archived.code),
            (409, "CAMPAIGN_ARCHIVED")
        );
        let released = editable(false, "failed", 3).unwrap_err();
        assert_eq!(released.code, "CAMPAIGN_LOCKED");
        assert_eq!(
            released.message,
            "This campaign already released recipients; resume or cancel it instead of changing it."
        );
        let sending = editable(false, "sending", 0).unwrap_err();
        assert_eq!(
            sending.message,
            "Only drafts and failed campaigns that released nothing may be changed."
        );
    }

    #[test]
    fn step_keys_close_in_javascripts_order_and_under_its_rules() {
        // U+FF5E sorts after a surrogate pair in UTF-16 and before it in UTF-8.
        assert_eq!(
            utf16_order("flow:a:\u{ff5e}", "flow:a:\u{1f600}"),
            Ordering::Greater
        );
        assert_eq!(utf16_order("flow:a:1", "flow:a:2"), Ordering::Less);
        assert!(truthy(&json!({})) && truthy(&json!("x")) && truthy(&json!(1)));
        assert!(
            !truthy(&Value::Null)
                && !truthy(&json!(false))
                && !truthy(&json!(""))
                && !truthy(&json!(0))
        );
        let email = json!({ "id": "em_1" });
        assert!(admitted_under(Some("abc"), &email, "abc"));
        assert!(!admitted_under(Some("abd"), &email, "abc"));
        assert!(!admitted_under(None, &email, "abc"));
        assert!(!admitted_under(Some("abc"), &json!({ "id": 1 }), "abc"));
        assert!(!admitted_under(
            Some("abc"),
            &json!({ "id": "em_1", "unknown": true }),
            "abc"
        ));
        assert!(!admitted_under(
            Some("abc"),
            &json!({ "id": "em_1", "oversized": true }),
            "abc"
        ));
        assert!(!admitted_under(
            Some("abc"),
            &json!({ "closed": true, "step": "erased" }),
            "abc"
        ));
    }

    #[test]
    fn answers_are_written_as_typescript_writes_them() {
        assert_eq!(
            with_disclosed(
                r#"{"id":"mwh_1","approval":null}"#,
                Some("whsec_a/b+c="),
                None
            )
            .ok(),
            Some(r#"{"id":"mwh_1","approval":null,"secret":"whsec_a/b+c="}"#.to_owned())
        );
        assert_eq!(
            with_disclosed(r#"{"id":"mwh_1"}"#, Some("whsec_x"), Some("tok")).ok(),
            Some(r#"{"id":"mwh_1","secret":"whsec_x","verificationToken":"tok"}"#.to_owned())
        );
        assert_eq!(
            with_disclosed(r#"{"id":"mwh_1"}"#, None, None).ok(),
            Some(r#"{"id":"mwh_1"}"#.to_owned())
        );
        assert_eq!(
            deleted_body("con_1").ok().as_deref(),
            Some(r#"{"id":"con_1","deleted":true}"#)
        );
    }

    #[test]
    fn statement_names_are_this_modules_own() {
        let all = statements();
        assert_eq!(all.len(), 38);
        assert!(
            all.iter()
                .all(|statement| statement.name.starts_with("write_w3b_"))
        );
        let mut names: Vec<&str> = all.iter().map(|statement| statement.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 38);
        // Every placeholder a statement names has a declared type, and every declared type is named.
        for statement in all {
            let highest = (1..=statement.params.len() + 1)
                .rev()
                .find(|n| {
                    let placeholder = format!("${n}");
                    statement.sql.match_indices(&placeholder).any(|(at, _)| {
                        !statement.sql[at + placeholder.len()..]
                            .starts_with(|next: char| next.is_ascii_digit())
                    })
                })
                .unwrap_or(0);
            assert_eq!(highest, statement.params.len(), "{}", statement.name);
        }
    }
}
