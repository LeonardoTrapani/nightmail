//! R5c contacts & audience pure-Postgres write handlers (w2, 5 public OpenAPI POST operations):
//! - `createContact` (`POST /v1/contacts`)
//! - `upsertContacts` (`POST /v1/contacts/batch`)
//! - `updateContactConsent` (`POST /v1/contacts/{id}/consent`)
//! - `applyAudiencePlan` (`POST /v1/audience-query/apply`)
//! - `unsubscribeOneClick` (`POST /unsubscribe/{token}`)
//!
//! The four `/v1/` routes are under `unrestrictedRoute` (`api/src/app.ts:465-469`), so their refusals come in
//! TypeScript's order: a key limited to sender domains (`UNRESTRICTED_KEY_REQUIRED`), on `createContact` the
//! `Idempotency-Key` claim (`authenticatedCreates`), then the handler's permission (`editContent` and `manage` are
//! both `manage` for an API key, `api/src/core/access.ts`).
//!
//! `createContact` and `upsertContacts` store what list hygiene says of an address
//! (`api/src/audience/hygiene/lists.ts riskFor`): the rules and the synced lists (`hygiene_lists` `'built'`), and
//! the domain's cached mail verdict. A database without the synced lists is TypeScript's to answer (its vendored
//! snapshot is not in this server): the key's statement finds that out before it charges anything
//! (`authenticate_gated`). The risk is read before the write's transaction, as TypeScript reads it before its own;
//! with an `Idempotency-Key` that is also before the claim, so a replay may queue a domain for the resolver that
//! TypeScript would not have (the queue is idempotent, and the stored contact is the same).
//!
//! `unsubscribeOneClick` carries no key. Nothing is charged for it but a preference page's Save
//! (`unsubscribe:<digest>`, ten a minute), so until a consent write begins a request this server can't answer as
//! TypeScript does is still TypeScript's: a campaign's own page that `new URL` may rewrite, and the confirmation
//! form of a campaign with its own page, which TypeScript answers with a bodyless 303 (`c.redirect`) that
//! `routes::finish` has no way to write (it gives every owned answer a content type).
//!
//! `prepare` owns only bodies TypeScript's Zod schemas accept and whose stored form is certain to be the same, as
//! `writes/audience.rs` does: no U+0000, no U+0085 where Zod trims, no number serde_json might read differently,
//! no `occurredAt` outside the plain RFC 3339 forms Postgres and `Date.parse` read alike or within five seconds of
//! the minute Zod allows into the future, and no form body with a broken percent escape or text that isn't UTF-8.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::http::header::{HeaderValue, RETRY_AFTER};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth;
use crate::clock;
use crate::config::{Owned, origin_hostname};
use crate::db::{Database, DbError, Statement, WriteTx, column};
use crate::emails::Read;
use crate::reads::audience_campaigns::{Object, contact_body, js_json};
use crate::reads::public_polling::{escape_text, link_headers, page_target, unsubscribe_page};
use crate::reads::{
    HYGIENE_ALLOWED, HygieneLists, SharedState, contact_risk, iso_opt, iso_req, not_found,
};
use crate::respond::{AUDIENCE_WRITE, AUDIENCE_WRITE_WORKSPACE, Failure};
use crate::send::hygiene;
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, ClaimOutcome, ContactsAudienceTarget,
    IdempotencyScope, WriteOk, authenticate, authenticate_gated, begin_tx, canonical_json,
    charge_budget, claim_idempotency, complete_create_idempotency, create_middleware_hash,
    finish_write, is_valid_mail_address, js_len, js_trim, map_db_error, record_audit, row_id,
    unwrap_create_replay, value_has_nul,
};

/// `api/src/audience/schemas.ts CONTACT_PROPERTIES_MAX_KEYS`.
const CONTACT_PROPERTIES_MAX_KEYS: usize = 50;
/// `api/src/audience/schemas.ts CONTACT_PROPERTIES_MAX_BYTES`.
const CONTACT_PROPERTIES_MAX_BYTES: usize = 16 * 1024;
/// `api/src/audience/schemas.ts CONTACT_LIST_IDS_SINGLE_MAX`.
const CONTACT_LIST_IDS_SINGLE_MAX: usize = 200;
/// `api/src/audience/schemas.ts CONTACT_BATCH_MAX`.
const CONTACT_BATCH_MAX: usize = 1_000;
/// `api/src/audience/unsubscribe.ts PREFERENCE_SAVES_PER_MINUTE`.
const PREFERENCE_SAVES_PER_MINUTE: i32 = 10;
/// How far before Zod's limit (a minute past now) an `occurredAt` stops being this server's: TypeScript reads its
/// own clock, a moment later.
const OCCURRED_AT_MARGIN_MS: i64 = 55_000;
/// A recipient page's content type, as Hono's `c.html` writes it.
const HTML: &str = "text/html; charset=UTF-8";

/// `api/src/audience/hygiene/lists.ts ROLES`: mailboxes nobody subscribes from.
pub(super) const ROLES: &[&str] = &[
    "abuse",
    "postmaster",
    "hostmaster",
    "mailer-daemon",
    "noc",
    "noreply",
    "no-reply",
    "no_reply",
    "donotreply",
    "do-not-reply",
    "do_not_reply",
    "nobody",
    "devnull",
    "spam",
    "usenet",
    "uucp",
    "unsubscribe",
    "list-request",
];

/// `api/src/audience/hygiene/lists.ts PUBLIC_MAILBOXES`: providers anyone can sign up with, whose mail DNS is
/// never looked up.
pub(super) const PUBLIC_MAILBOXES: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "ymail.com",
    "rocketmail.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "gmx.com",
    "gmx.net",
    "gmx.de",
    "web.de",
    "mail.com",
    "zoho.com",
    "zohomail.com",
    "yandex.com",
    "yandex.ru",
    "mail.ru",
    "qq.com",
    "163.com",
    "126.com",
    "sina.com",
    "fastmail.com",
    "fastmail.fm",
    "hey.com",
    "tutanota.com",
    "tuta.io",
    "tuta.com",
    "tutamail.com",
    "duck.com",
    "hotmail.co.uk",
    "hotmail.fr",
    "hotmail.de",
    "hotmail.it",
    "hotmail.es",
    "outlook.fr",
    "outlook.de",
    "outlook.es",
    "outlook.it",
    "live.co.uk",
    "live.fr",
    "yahoo.co.uk",
    "yahoo.fr",
    "yahoo.de",
    "yahoo.es",
    "yahoo.it",
    "yahoo.co.jp",
    "yahoo.co.in",
    "yahoo.com.br",
    "yahoo.ca",
    "comcast.net",
    "verizon.net",
    "att.net",
    "sbcglobal.net",
    "cox.net",
    "orange.fr",
    "free.fr",
    "laposte.net",
    "t-online.de",
    "libero.it",
    "naver.com",
    "daum.net",
    "seznam.cz",
    "wp.pl",
    "o2.pl",
    "btinternet.com",
    "sky.com",
];

/// A row of `audience_contacts` as `reads::audience_campaigns::contact_body` reads it: the table's columns under
/// drizzle's names, the properties and the times as Postgres's text.
macro_rules! contact_item {
    () => {
        "jsonb_build_object('id', id, 'workspaceId', workspace_id, 'email', email, 'name', name, \
         'properties', properties::text, 'marketingConsent', marketing_consent, 'suppressed', suppressed, \
         'suppressionReason', suppression_reason, 'risk', risk, 'riskAllowed', risk_allowed, \
         'lastOpenAt', last_open_at::text, 'lastClickAt', last_click_at::text, 'observedSince', observed_since::text, \
         'openObservedSince', open_observed_since::text, 'clickObservedSince', click_observed_since::text, \
         'deletedAt', deleted_at::text, 'createdAt', created_at::text, 'updatedAt', updated_at::text) AS item"
    };
}

/// A new contact's stored risk (`api/src/audience/hygiene/lists.ts riskFor` and `staticRiskSql`): what the address
/// and its domain say, else `dead` for an address that hard-bounced in another workspace in the last year
/// (`bouncedElsewhere`). `$risk`, `$email` and `$workspace` are the statement's parameters.
macro_rules! stored_risk {
    ($risk:literal, $email:literal, $workspace:literal) => {
        concat!(
            "CASE WHEN ",
            $risk,
            "::text IS NOT NULL THEN ",
            $risk,
            "::text WHEN EXISTS (SELECT 1 FROM audience_contacts b WHERE b.email = ",
            $email,
            "::text AND b.suppressed AND b.suppression_reason = 'hard_bounce' AND b.workspace_id <> ",
            $workspace,
            "::text AND b.suppressed_at > now() - interval '365 days') THEN 'dead' END"
        )
    };
}

/// The key of createContact and upsertContacts, charged only where the synced hygiene lists are
/// (`writes::authenticate_gated`): without them TypeScript reads its vendored snapshot.
static GATE: Statement = crate::reads::read_statement_gated!(
    "write_w2c_gate",
    crate::reads::auth_params!(),
    "EXISTS (SELECT 1 FROM hygiene_lists WHERE name = 'built')",
    "SELECT true AS ok"
);

/// `api/src/audience/hygiene/lists.ts hygieneLists`: the version of the synced lists.
static HYGIENE_VERSION: Statement = Statement::read(
    "write_w2c_hygiene_version",
    &[],
    "SELECT version FROM hygiene_lists WHERE name = 'built'",
);

/// `hygieneLists`: the synced lists themselves, when this process holds none of that version.
static HYGIENE_BUILT: Statement = Statement::read(
    "write_w2c_hygiene_built",
    &[],
    "SELECT version, body, coalesce(meta->'providers', '[]'::jsonb) AS providers FROM hygiene_lists WHERE name = 'built'",
);

/// `api/src/audience/hygiene/lists.ts domainRisks`: what is cached of these domains. Parameter: the domains.
static DOMAINS_KNOWN: Statement = Statement::read(
    "write_w2c_domains_known",
    &[Type::TEXT_ARRAY],
    "SELECT domain, verdict FROM hygiene_mail_domains WHERE domain = ANY($1::text[])",
);

/// `domainRisks`: the domains nothing is known of, left pending for the resolver. Parameter: the domains, sorted.
static DOMAINS_QUEUE: Statement = Statement::write(
    "write_w2c_domains_queue",
    &[Type::TEXT_ARRAY],
    "INSERT INTO hygiene_mail_domains (domain) SELECT unnest($1::text[]) ON CONFLICT (domain) DO NOTHING",
);

/// `api/src/audience/hygiene/lists.ts wakeResolver`: one resolver job a minute, however many writes queue domains.
static RESOLVER_WAKE: Statement = Statement::write(
    "write_w2c_resolver_wake",
    &[],
    "WITH elected AS (INSERT INTO job_schedule (workspace_id, next_wake_at) VALUES ('maintenance:hygiene-domains', now() + interval '1 minute') \
     ON CONFLICT (workspace_id) DO UPDATE SET next_wake_at = excluded.next_wake_at WHERE job_schedule.next_wake_at <= now() RETURNING 1) \
     INSERT INTO jobs (id, workspace_id, type, payload) SELECT 'job_' || replace(gen_random_uuid()::text, '-', ''), 'platform', 'hygiene.resolveDomains', '{}'::jsonb FROM elected",
);

/// `api/src/audience/schemas.ts lockLists`: the lists a contact is to be on, held FOR SHARE in ID order before the
/// contact is written. Parameters: workspace, list IDs.
static LISTS_SHARE: Statement = Statement::write(
    "write_w2c_lists_share",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT id FROM audience_lists WHERE workspace_id = $1 AND id = ANY($2::text[]) ORDER BY id ASC FOR SHARE",
);

/// createContact's insert (`api/src/audience/routes.ts:138`): no row for an address that has a contact or a
/// retained consent record. Parameters: ID, workspace, email, name or null, the properties' JSON, the risk or null.
static CONTACT_INSERT: Statement = Statement::write(
    "write_w2c_contact_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        "INSERT INTO audience_contacts (id, workspace_id, email, name, properties, risk) VALUES ($1, $2, $3, $4, $5::jsonb, ",
        stored_risk!("$6", "$3", "$2"),
        ") ON CONFLICT DO NOTHING RETURNING ",
        contact_item!()
    ),
);

/// createContact's memberships, in a statement of their own after the contact (`api/src/audience/routes.ts:146`).
/// Parameters: workspace, contact, list IDs.
static CONTACT_MEMBERS_ADD: Statement = Statement::write(
    "write_w2c_contact_members_add",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY],
    "INSERT INTO audience_list_members (workspace_id, list_id, contact_id) \
     SELECT $1, u.list_id, $2 FROM unnest($3::text[]) AS u(list_id) ON CONFLICT DO NOTHING",
);

/// upsertContacts's one statement over the batch (`api/src/audience/routes.ts:50-73`), contacts written in email
/// order: a new one is inserted, an active one has its name and properties merged, a deleted one is left alone
/// (no row). `bad`: the merged properties are past 50 keys or the size the table allows. Parameters: workspace,
/// the batch's JSON (ID, email, name, properties, risk), now.
static BATCH_UPSERT: Statement = Statement::write(
    "write_w2c_batch_upsert",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "WITH incoming AS (SELECT r.id, r.email, r.name, r.properties, r.risk \
     FROM jsonb_to_recordset($2::jsonb) AS r(id text, email text, name text, properties jsonb, risk text) ORDER BY r.email), \
     upserted AS (INSERT INTO audience_contacts AS c (id, workspace_id, email, name, properties, risk) \
     SELECT i.id, $1, i.email, i.name, i.properties, CASE WHEN i.risk IS NOT NULL THEN i.risk WHEN EXISTS (\
     SELECT 1 FROM audience_contacts b WHERE b.email = i.email AND b.suppressed AND b.suppression_reason = 'hard_bounce' \
     AND b.workspace_id <> $1::text AND b.suppressed_at > now() - interval '365 days') THEN 'dead' END \
     FROM incoming i ON CONFLICT ON CONSTRAINT audience_contacts_email_scope DO UPDATE SET \
     name = coalesce(excluded.name, c.name), properties = c.properties || excluded.properties, updated_at = $3::timestamptz \
     WHERE c.deleted_at IS NULL \
     RETURNING c.id, c.workspace_id, c.email, c.name, c.properties::text AS properties_text, c.marketing_consent, \
     c.suppressed, c.suppression_reason, c.risk, c.risk_allowed, c.last_open_at::text AS last_open_at, \
     c.last_click_at::text AS last_click_at, c.observed_since::text AS observed_since, \
     c.open_observed_since::text AS open_observed_since, c.click_observed_since::text AS click_observed_since, \
     c.deleted_at::text AS deleted_at, c.created_at::text AS created_at, c.updated_at::text AS updated_at, (xmax = 0) AS inserted) \
     SELECT u.*, ((NOT u.inserted AND (SELECT count(*) FROM jsonb_object_keys(u.properties_text::jsonb)) > 50) \
     OR octet_length(u.properties_text) > 16640) AS bad FROM upserted u",
);

/// upsertContacts's memberships, in a statement of their own so the count triggers read each contact once
/// (`api/src/audience/routes.ts:86-90`). Parameters: workspace, list IDs, the contact ID beside each.
static BATCH_MEMBERS: Statement = Statement::write(
    "write_w2c_batch_members",
    &[Type::TEXT, Type::TEXT_ARRAY, Type::TEXT_ARRAY],
    "INSERT INTO audience_list_members (workspace_id, list_id, contact_id) SELECT $1, m.list_id, m.contact_id \
     FROM unnest($2::text[], $3::text[]) AS m(list_id, contact_id) ORDER BY m.list_id, m.contact_id \
     ON CONFLICT (workspace_id, list_id, contact_id) DO NOTHING",
);

/// updateContactConsent's hold on the contact (`api/src/audience/routes.ts:231`).
static CONTACT_LOCK: Statement = Statement::write(
    "write_w2c_contact_lock",
    &[Type::TEXT, Type::TEXT],
    concat!(
        "SELECT id, email, marketing_consent, ",
        contact_item!(),
        " FROM audience_contacts WHERE workspace_id = $1 AND id = $2 AND deleted_at IS NULL LIMIT 1 FOR UPDATE"
    ),
);

/// `api/src/audience/topics.ts recordTopicChoices`: the topics chosen about, held FOR SHARE, with whether each
/// reaches the contact now and what the contact chose before. Parameters: workspace, contact, topic IDs, whether
/// an archived topic is accepted.
static TOPIC_CHOICES: Statement = Statement::write(
    "write_w2c_topic_choices",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY, Type::BOOL],
    "SELECT t.id, coalesce(c.subscribed, t.subscribed_by_default) AS subscribed, c.subscribed AS chosen \
     FROM audience_topics t LEFT JOIN audience_contact_topics c ON c.workspace_id = t.workspace_id AND c.contact_id = $2 AND c.topic_id = t.id \
     WHERE t.workspace_id = $1 AND t.id = ANY($3::text[]) AND ($4::bool OR t.archived_at IS NULL) ORDER BY t.id FOR SHARE OF t",
);

/// `recordTopicChoices`: each choice, stored. Parameters: workspace, contact, topic IDs, the choice beside each, now.
static TOPIC_CHOICES_STORE: Statement = Statement::write(
    "write_w2c_topic_choices_store",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::BOOL_ARRAY,
        Type::TEXT,
    ],
    "INSERT INTO audience_contact_topics (workspace_id, contact_id, topic_id, subscribed, updated_at) \
     SELECT $1, $2, c.topic_id, c.subscribed, $5::timestamptz FROM unnest($3::text[], $4::bool[]) AS c(topic_id, subscribed) \
     ON CONFLICT (workspace_id, contact_id, topic_id) DO UPDATE SET subscribed = excluded.subscribed, updated_at = excluded.updated_at",
);

/// `recordTopicChoices`: a consent record for each choice that changed what reaches the contact, and the jobs that
/// publish their events, in one statement. Parameters: workspace, contact, its email, source, policy version,
/// evidence, the acting key, when it occurred, the records (ID, topic, status), the jobs (ID, type, payload).
static TOPIC_CHOICES_AUDIT: Statement = Statement::write(
    "write_w2c_topic_choices_audit",
    &[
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
    ],
    "WITH audited AS (INSERT INTO audience_consent_audit (id, workspace_id, contact_id, email, status, source, policy_version, evidence, actor_key_id, topic_id, occurred_at) \
     SELECT r.id, $1, $2, $3, r.status, $4, $5, $6, $7, r.topic_id, $8::timestamptz \
     FROM jsonb_to_recordset($9::jsonb) AS r(id text, topic_id text, status text)) \
     INSERT INTO jobs (id, workspace_id, type, payload) SELECT j.id, $1, j.type, j.payload \
     FROM jsonb_to_recordset($10::jsonb) AS j(id text, type text, payload jsonb)",
);

/// updateContactConsent: the contact's newest decision about marketing as a whole
/// (`api/src/audience/routes.ts:239`).
static CONSENT_LATEST: Statement = Statement::write(
    "write_w2c_consent_latest",
    &[Type::TEXT, Type::TEXT],
    "SELECT occurred_at::text AS occurred_at FROM audience_consent_audit \
     WHERE workspace_id = $1 AND contact_id = $2 AND topic_id IS NULL ORDER BY occurred_at DESC LIMIT 1",
);

/// `api/src/audience/consent.ts recordConsent`: the decision's record. Parameters: ID, workspace, contact, its
/// email, status, source, policy version, evidence, when it occurred, the acting key.
static CONSENT_AUDIT: Statement = Statement::write(
    "write_w2c_consent_audit",
    &[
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
    ],
    "INSERT INTO audience_consent_audit (id, workspace_id, contact_id, email, status, source, policy_version, evidence, occurred_at, actor_key_id) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz, $10)",
);

/// `api/src/core/jobs.ts enqueue`. Parameters: ID, workspace, type, the payload's JSON.
static JOB_INSERT: Statement = Statement::write(
    "write_w2c_job_insert",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO jobs (id, workspace_id, type, payload) VALUES ($1, $2, $3, $4::jsonb)",
);

/// `recordConsent`: the contact's consent. Parameters: workspace, contact, status, now.
static CONSENT_SET: Statement = Statement::write(
    "write_w2c_consent_set",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "UPDATE audience_contacts SET marketing_consent = $3, updated_at = $4::timestamptz \
         WHERE workspace_id = $1 AND id = $2 RETURNING ",
        contact_item!()
    ),
);

/// applyAudiencePlan's hold on the plan, the caller's own only (`api/src/audience/query.ts:313`). `patch`: the
/// properties the plan sets, as Postgres holds them. Parameters: workspace, plan, the acting key.
static PLAN_LOCK: Statement = Statement::write(
    "write_w2c_plan_lock",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT id, operation::text AS operation, (operation->'set'->'properties')::text AS patch, matched, \
     expires_at::text AS expires_at, applied_at::text AS applied_at \
     FROM audience_operation_plans WHERE workspace_id = $1 AND id = $2 AND actor_key_id = $3 LIMIT 1 FOR UPDATE",
);

/// applyAudiencePlan: the contacts a plan updates, held FOR UPDATE in email order as every writer of several
/// contacts holds them (`api/src/audience/query.ts:321`). Parameters: workspace, contact IDs.
static PLAN_CONTACTS_LOCK: Statement = Statement::write(
    "write_w2c_plan_contacts_lock",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT id, email, updated_at::text AS updated_at, marketing_consent FROM audience_contacts \
     WHERE workspace_id = $1 AND id = ANY($2::text[]) AND deleted_at IS NULL ORDER BY email ASC FOR UPDATE",
);

/// `api/src/audience/query.ts assertMergedPropertiesWithinLimit`: the contacts whose properties the plan's would
/// take past 50 keys or the size the table allows. Parameters: workspace, contact IDs, the plan's properties.
static PLAN_PROPERTIES_CHECK: Statement = Statement::write(
    "write_w2c_plan_properties_check",
    &[Type::TEXT, Type::TEXT_ARRAY, Type::TEXT],
    "SELECT id FROM audience_contacts WHERE workspace_id = $1 AND id = ANY($2::text[]) AND deleted_at IS NULL \
     AND (octet_length((properties || $3::jsonb)::text) > 16640 \
     OR (SELECT count(*) FROM jsonb_object_keys(properties || $3::jsonb)) > 50) LIMIT 50",
);

/// applyAudiencePlan's update (`api/src/audience/query.ts:327`). Parameters: workspace, contact IDs, whether the
/// plan names a name and its value, the consent or null, the properties to merge or null, now.
static PLAN_CONTACTS_UPDATE: Statement = Statement::write(
    "write_w2c_plan_contacts_update",
    &[
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE audience_contacts SET name = CASE WHEN $3::bool THEN $4 ELSE name END, \
     marketing_consent = coalesce($5, marketing_consent), \
     properties = CASE WHEN $6::text IS NULL THEN properties ELSE properties || $6::jsonb END, \
     updated_at = $7::timestamptz WHERE workspace_id = $1 AND id = ANY($2::text[])",
);

/// applyAudiencePlan: a consent record for each contact whose consent the plan changed
/// (`api/src/audience/query.ts:334`). Parameters: workspace, record IDs, the contact and email beside each,
/// status, evidence, the acting key, now.
static PLAN_CONSENT_AUDIT: Statement = Statement::write(
    "write_w2c_plan_consent_audit",
    &[
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::TEXT_ARRAY,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO audience_consent_audit (id, workspace_id, contact_id, email, status, source, evidence, actor_key_id, occurred_at) \
     SELECT r.id, $1, r.contact_id, r.email, $5, 'audienceql', $6, $7, $8::timestamptz \
     FROM unnest($2::text[], $3::text[], $4::text[]) AS r(id, contact_id, email)",
);

/// applyAudiencePlan: the jobs that publish the consent events, a hundred to a job
/// (`api/src/audience/query.ts:335-336`). Parameters: workspace, the jobs (ID, payload).
static PLAN_JOBS: Statement = Statement::write(
    "write_w2c_plan_jobs",
    &[Type::TEXT, Type::TEXT],
    "INSERT INTO jobs (id, workspace_id, type, payload) SELECT j.id, $1, 'operation.publishBatch', j.payload \
     FROM jsonb_to_recordset($2::jsonb) AS j(id text, payload jsonb)",
);

/// applyAudiencePlan's hold on the planned list (`api/src/audience/query.ts:339`).
static PLAN_LIST_SHARE: Statement = Statement::write(
    "write_w2c_plan_list_share",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM audience_lists WHERE workspace_id = $1 AND id = $2 LIMIT 1 FOR SHARE",
);

/// applyAudiencePlan: how many of the planned contacts are on the list now (`api/src/audience/query.ts:341`).
/// Parameters: workspace, list, contact IDs.
static PLAN_MEMBERSHIPS: Statement = Statement::write(
    "write_w2c_plan_memberships",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY],
    "SELECT count(*)::int AS members FROM audience_list_members \
     WHERE workspace_id = $1 AND list_id = $2 AND contact_id = ANY($3::text[])",
);

/// `api/src/audience/consent.ts lockContacts`: the contacts a membership change counts, deleted ones too, held FOR
/// SHARE in email order. Parameters: workspace, contact IDs.
static PLAN_CONTACTS_SHARE: Statement = Statement::write(
    "write_w2c_plan_contacts_share",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT id, deleted_at IS NOT NULL AS deleted FROM audience_contacts \
     WHERE workspace_id = $1 AND id = ANY($2::text[]) ORDER BY email ASC FOR SHARE",
);

/// applyAudiencePlan's new memberships (`api/src/audience/query.ts:346`). Parameters: workspace, list, contact IDs.
static PLAN_MEMBERS_ADD: Statement = Statement::write(
    "write_w2c_plan_members_add",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY],
    "INSERT INTO audience_list_members (workspace_id, list_id, contact_id) \
     SELECT $1, $2, u.contact_id FROM unnest($3::text[]) AS u(contact_id) ON CONFLICT DO NOTHING",
);

/// applyAudiencePlan's removed memberships (`api/src/audience/query.ts:348`), spelled as drizzle spells a delete.
/// Parameters: workspace, list, contact IDs.
static PLAN_MEMBERS_REMOVE: Statement = Statement::write(
    "write_w2c_plan_members_remove",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY],
    "delete from \"audience_list_members\" where workspace_id = $1 and list_id = $2 and contact_id = any($3::text[])",
);

/// applyAudiencePlan: the plan, applied (`api/src/audience/query.ts:353`). Parameters: workspace, plan, now.
static PLAN_APPLIED: Statement = Statement::write(
    "write_w2c_plan_applied",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE audience_operation_plans SET applied_at = $3::timestamptz WHERE workspace_id = $1 AND id = $2 RETURNING id",
);

/// unsubscribeOneClick: `reads::public_polling`'s read of a link (`UNSUBSCRIBE_BY_LINK`) with what a write needs
/// of its token besides: the workspace and the address. The token's record, whether its link may answer on this
/// host (`api/src/domains/link-domains.ts servesWorkspace`) and, only then, the topics the preference page shows
/// (`api/src/audience/consent.ts linkPreferences`). No row for an unknown token. Parameters: the token's digest,
/// whether the host is the installation's own (or links are off), the host.
static UNSUBSCRIBE_LINK: Statement = Statement::read(
    "write_w2c_unsubscribe_link",
    &[Type::TEXT, Type::BOOL, Type::TEXT],
    "WITH tok AS MATERIALIZED (
  SELECT t.workspace_id, t.email, t.page_url, t.topic_id
  FROM operation_unsubscribe_tokens t WHERE t.token_hash = $1::text LIMIT 1
), served AS MATERIALIZED (
  SELECT ($2::bool
    OR EXISTS (SELECT 1 FROM link_hosts h WHERE h.workspace_id = tok.workspace_id AND h.hostname = $3::text
      AND (h.status = 'active' OR (h.status = 'pending' AND h.custom_hostname_id IS NOT NULL)
        OR (h.status = 'retired' AND h.retired_at > now() - make_interval(days => 30))))
    OR EXISTS (SELECT 1 FROM link_fallback_days f WHERE f.workspace_id = tok.workspace_id AND f.host = $3::text)) AS ok
  FROM tok
), contact AS MATERIALIZED (
  SELECT CASE WHEN c.deleted_at IS NULL THEN c.id END AS id
  FROM tok JOIN served ON served.ok
  JOIN audience_contacts c ON c.workspace_id = tok.workspace_id AND c.email = lower(btrim(tok.email))
  LIMIT 1
)
SELECT tok.workspace_id, tok.email, tok.page_url, tok.topic_id, served.ok AS served,
  CASE WHEN served.ok THEN coalesce((
    SELECT jsonb_agg(jsonb_build_object('id', t.id, 'name', t.name, 'archived', t.archived_at IS NOT NULL) ORDER BY t.id)
    FROM audience_topics t
    WHERE t.workspace_id = tok.workspace_id AND (t.archived_at IS NULL OR t.id = tok.topic_id)
  ), '[]'::jsonb) ELSE '[]'::jsonb END AS topics
FROM tok JOIN served ON true",
);

/// `api/src/audience/consent.ts linkContact`: a contact for the address a link names when it has none, so the
/// opt-out is kept for it. Parameters: ID, workspace, email, what the address says or null.
static LINK_CONTACT_INSERT: Statement = Statement::write(
    "write_w2c_link_contact_insert",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "INSERT INTO audience_contacts (id, workspace_id, email, risk) VALUES ($1, $2, $3, ",
        stored_risk!("$4", "$3", "$2"),
        ") ON CONFLICT DO NOTHING"
    ),
);

/// `linkContact`: the contact the link names, deleted or not, held FOR UPDATE.
static LINK_CONTACT_LOCK: Statement = Statement::write(
    "write_w2c_link_contact_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT id, email, marketing_consent FROM audience_contacts WHERE workspace_id = $1 AND email = $2 LIMIT 1 FOR UPDATE",
);

/// `api/src/audience/consent.ts recordPreferences`: the active contact a Save is for, held FOR UPDATE.
static PREFERENCES_CONTACT: Statement = Statement::write(
    "write_w2c_preferences_contact",
    &[Type::TEXT, Type::TEXT],
    "SELECT id, email, marketing_consent FROM audience_contacts \
     WHERE workspace_id = $1 AND email = $2 AND deleted_at IS NULL LIMIT 1 FOR UPDATE",
);

/// `recordPreferences`: every topic that isn't archived, with whether it reaches the contact
/// (`api/src/audience/topics.ts topicStates`). Parameters: workspace, contact.
static PREFERENCES_TOPICS: Statement = Statement::write(
    "write_w2c_preferences_topics",
    &[Type::TEXT, Type::TEXT],
    "SELECT t.id, t.name, coalesce(c.subscribed, t.subscribed_by_default) AS subscribed \
     FROM audience_topics t LEFT JOIN audience_contact_topics c ON c.workspace_id = t.workspace_id AND c.topic_id = t.id AND c.contact_id = $2 \
     WHERE t.workspace_id = $1 AND t.archived_at IS NULL ORDER BY t.id",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GATE,
        &HYGIENE_VERSION,
        &HYGIENE_BUILT,
        &DOMAINS_KNOWN,
        &DOMAINS_QUEUE,
        &RESOLVER_WAKE,
        &LISTS_SHARE,
        &CONTACT_INSERT,
        &CONTACT_MEMBERS_ADD,
        &BATCH_UPSERT,
        &BATCH_MEMBERS,
        &CONTACT_LOCK,
        &TOPIC_CHOICES,
        &TOPIC_CHOICES_STORE,
        &TOPIC_CHOICES_AUDIT,
        &CONSENT_LATEST,
        &CONSENT_AUDIT,
        &JOB_INSERT,
        &CONSENT_SET,
        &PLAN_LOCK,
        &PLAN_CONTACTS_LOCK,
        &PLAN_PROPERTIES_CHECK,
        &PLAN_CONTACTS_UPDATE,
        &PLAN_CONSENT_AUDIT,
        &PLAN_JOBS,
        &PLAN_LIST_SHARE,
        &PLAN_MEMBERSHIPS,
        &PLAN_CONTACTS_SHARE,
        &PLAN_MEMBERS_ADD,
        &PLAN_MEMBERS_REMOVE,
        &PLAN_APPLIED,
        &UNSUBSCRIBE_LINK,
        &LINK_CONTACT_INSERT,
        &LINK_CONTACT_LOCK,
        &PREFERENCES_CONTACT,
        &PREFERENCES_TOPICS,
    ]
}
/// A create's `Idempotency-Key` and the body as `JSON.parse` reads it, which the claim's hash covers
/// (`api/src/core/idempotency.ts idempotentCreates`).
pub(crate) struct Idem {
    key: String,
    raw: Value,
}

/// `api/src/audience/schemas.ts ContactInput`, validated.
pub(crate) struct ContactInput {
    /// Trimmed and lowercased.
    email: String,
    /// Nothing when the body names none: the column stays null.
    name: Option<String>,
    /// The properties' JSON as JavaScript writes it (`{}` when the body names none).
    properties: String,
    /// The list IDs as the body names them.
    list_ids: Option<Vec<String>>,
}

/// `api/src/audience/schemas.ts ConsentInput`, validated.
pub(crate) struct ConsentInput {
    contact_id: String,
    subscribed: bool,
    topic_id: Option<String>,
    source: Option<String>,
    policy_version: Option<String>,
    evidence: Option<String>,
    /// As the body writes it: Postgres reads the same text TypeScript gives it.
    occurred_at: Option<String>,
    confirm_resubscribe: bool,
}

/// The preference page's own forms (`api/src/audience/unsubscribe.ts`): `preferences=save` and `preferences=all`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Preferences {
    Save,
    All,
}

/// An unsubscribe link's POST: its token, the host it came to and what its form says.
pub(crate) struct LinkForm {
    token: String,
    host: String,
    preferences: Option<Preferences>,
    /// `confirm=footer`: the hosted confirmation form, not a mailbox's one-click.
    footer: bool,
    /// The topics the preference page showed.
    shown: Vec<String>,
    /// The topics it was sent back with checked.
    on: Vec<String>,
}

/// One validated request.
pub(crate) enum Command {
    CreateContact {
        input: ContactInput,
        idem: Option<Idem>,
    },
    UpsertContacts {
        contacts: Vec<ContactInput>,
    },
    UpdateContactConsent(ConsentInput),
    ApplyAudiencePlan {
        plan_id: String,
        confirm_resubscribe: bool,
        evidence: Option<String>,
    },
    UnsubscribeOneClick(LinkForm),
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
    // Rust counts U+0085 as white space and String.prototype.trim keeps it: TypeScript's to read.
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

/// `new Set(listIds)`: distinct, in the order first named.
fn distinct(list: &[String]) -> Vec<&str> {
    let mut seen: Vec<&str> = Vec::with_capacity(list.len());
    for item in list {
        if !seen.contains(&item.as_str()) {
            seen.push(item);
        }
    }
    seen
}

/// `api/src/audience/schemas.ts Email` (`mailAddress(z.string().trim())`, then lowercased): the address as it is
/// stored, or nothing for one the schema refuses. `is_valid_mail_address` is the pattern but for the local part's
/// last character, which may be no apostrophe.
pub(super) fn email_text(text: &str) -> Option<String> {
    if text.contains('\u{85}') {
        return None;
    }
    let text = js_trim(text);
    let (local, _) = text.split_once('@')?;
    let ends = local
        .bytes()
        .last()
        .is_some_and(|last| last.is_ascii_alphanumeric() || matches!(last, b'_' | b'+' | b'-'));
    (ends && is_valid_mail_address(text)).then(|| text.to_ascii_lowercase())
}

/// One `ContactInput`.
fn contact_input(value: &Value) -> Option<ContactInput> {
    let fields = value.as_object()?;
    known(fields, &["email", "name", "properties", "listIds"])?;
    Some(ContactInput {
        email: email_text(fields.get("email")?.as_str()?)?,
        name: optional(fields.get("name"), |value| trimmed(value, 0, 200))?,
        properties: optional(fields.get("properties"), properties_text)?
            .unwrap_or_else(|| "{}".to_owned()),
        list_ids: optional(fields.get("listIds"), |value| {
            ids(value, 0, CONTACT_LIST_IDS_SINGLE_MAX)
        })?,
    })
}

/// `z.string().datetime({ offset: true })` in the forms Postgres and `Date.parse` read alike: a calendar day of
/// years 0001 to 9999, `T`, seconds, up to six fractional digits, and `Z` or an offset of hours and minutes within
/// Postgres's fifteen hours.
fn offset_datetime(text: &str) -> bool {
    let bytes = text.as_bytes();
    let shaped = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
        .iter()
        .all(|(at, separator)| bytes.get(*at) == Some(separator));
    let Some(rest) = bytes.get(19..).filter(|_| shaped) else {
        return false;
    };
    let zone = match rest.split_first() {
        Some((b'.', fraction)) => {
            let digits = fraction
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            if !(1..=6).contains(&digits) {
                return false;
            }
            fraction.get(digits..).unwrap_or(&[])
        }
        _ => rest,
    };
    let zoned = match zone {
        [b'Z'] => true,
        [b'+' | b'-', tens, units, b':', minutes, _] => {
            tens.is_ascii_digit()
                && units.is_ascii_digit()
                && (*tens == b'0' || (*tens == b'1' && *units <= b'5'))
                && (b'0'..=b'5').contains(minutes)
        }
        _ => false,
    };
    zoned && clock::ms_from_iso(text).is_some()
}

/// ConsentInput's `occurredAt`: a time TypeScript's refinement (`Date.parse(v) <= Date.now() + 60000`) is certain
/// to accept when it reads its own clock.
fn occurred_at(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    if !offset_datetime(text) {
        return None;
    }
    let limit = clock::unix_ms().saturating_add(OCCURRED_AT_MARGIN_MS);
    (clock::ms_from_iso(text)? <= limit).then(|| text.to_owned())
}

/// `application/x-www-form-urlencoded` as `Request.formData()` reads it: each name and value in order. Nothing for
/// a broken percent escape or text that isn't UTF-8, which the standard's parser would rewrite.
fn form_fields(body: &[u8]) -> Option<Vec<(String, String)>> {
    let empty: &[u8] = &[];
    let mut fields = Vec::new();
    for part in body.split(|byte| *byte == b'&') {
        if part.is_empty() {
            continue;
        }
        let (name, value) = match part.iter().position(|byte| *byte == b'=') {
            Some(at) => {
                let (name, rest) = part.split_at(at);
                (name, rest.get(1..).unwrap_or(empty))
            }
            None => (part, empty),
        };
        fields.push((form_text(name)?, form_text(value)?));
    }
    Some(fields)
}

/// One name or value of a form: `+` is a space, `%XX` a byte.
fn form_text(raw: &[u8]) -> Option<String> {
    let hex = |byte: Option<&u8>| -> Option<u8> {
        match byte.copied()? {
            digit @ b'0'..=b'9' => Some(digit - b'0'),
            letter @ b'a'..=b'f' => Some(letter - b'a' + 10),
            letter @ b'A'..=b'F' => Some(letter - b'A' + 10),
            _ => None,
        }
    };
    let mut bytes = Vec::with_capacity(raw.len());
    let mut at = 0;
    while let Some(byte) = raw.get(at).copied() {
        match byte {
            b'+' => {
                bytes.push(b' ');
                at += 1;
            }
            b'%' => {
                bytes.push(hex(raw.get(at + 1))? * 16 + hex(raw.get(at + 2))?);
                at += 3;
            }
            _ => {
                bytes.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(bytes).ok()
}

/// An unsubscribe link's form as Hono's `parseBody({ all: true })` and the handler read it: a name sent twice is
/// a list, which is neither `save`, `all` nor `footer`.
fn link_form(token: String, host: &str, body: &[u8]) -> Option<LinkForm> {
    let hex = token.strip_prefix("u_").is_some_and(|digits| {
        digits.len() == 64
            && digits
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    if !hex {
        return None;
    }
    let fields = form_fields(body)?;
    let all = |name: &str| -> Vec<String> {
        fields
            .iter()
            .filter(|(field, _)| field == name)
            .map(|(_, value)| value.clone())
            .collect()
    };
    let preferences = match all("preferences").as_slice() {
        [only] if only == "save" => Some(Preferences::Save),
        [only] if only == "all" => Some(Preferences::All),
        _ => None,
    };
    let footer = matches!(all("confirm").as_slice(), [only] if only == "footer");
    Some(LinkForm {
        token,
        host: host.to_owned(),
        preferences,
        footer,
        shown: all("shown"),
        on: all("topic"),
    })
}

pub(crate) fn prepare(
    target: ContactsAudienceTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    host: &str,
    _settings: &Owned,
) -> Option<Command> {
    command(target, body, idempotency_key, host)
}

/// `prepare`, which needs nothing of the settings.
fn command(
    target: ContactsAudienceTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    host: &str,
) -> Option<Command> {
    match target {
        ContactsAudienceTarget::CreateContact => {
            if !plain_numbers(body) {
                return None;
            }
            let raw = parsed(body)?;
            let input = contact_input(&raw)?;
            let idem = keyed(&raw, idempotency_key)?;
            Some(Command::CreateContact { input, idem })
        }
        ContactsAudienceTarget::UpsertContacts => {
            if !plain_numbers(body) {
                return None;
            }
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["contacts"])?;
            let items = fields.get("contacts")?.as_array()?;
            if !(1..=CONTACT_BATCH_MAX).contains(&items.len()) {
                return None;
            }
            let contacts = items
                .iter()
                .map(contact_input)
                .collect::<Option<Vec<_>>>()?;
            Some(Command::UpsertContacts { contacts })
        }
        ContactsAudienceTarget::UpdateContactConsent(contact_id) => {
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(
                fields,
                &[
                    "status",
                    "topicId",
                    "source",
                    "policyVersion",
                    "evidence",
                    "occurredAt",
                    "confirmResubscribe",
                ],
            )?;
            let subscribed = match fields.get("status")?.as_str()? {
                "subscribed" => true,
                "unsubscribed" => false,
                _ => return None,
            };
            Some(Command::UpdateContactConsent(ConsentInput {
                contact_id,
                subscribed,
                topic_id: optional(fields.get("topicId"), |value| {
                    plain(value, 1, 120).map(str::to_owned)
                })?,
                source: optional(fields.get("source"), |value| trimmed(value, 1, 200))?,
                policy_version: optional(fields.get("policyVersion"), |value| {
                    trimmed(value, 1, 120)
                })?,
                evidence: optional(fields.get("evidence"), |value| trimmed(value, 1, 2000))?,
                occurred_at: optional(fields.get("occurredAt"), occurred_at)?,
                confirm_resubscribe: optional(fields.get("confirmResubscribe"), Value::as_bool)?
                    .unwrap_or(false),
            }))
        }
        ContactsAudienceTarget::ApplyAudiencePlan => {
            let raw = parsed(body)?;
            let fields = raw.as_object()?;
            known(fields, &["planId", "confirmResubscribe", "evidence"])?;
            let plan_id = fields.get("planId")?.as_str()?;
            let hex = plan_id.strip_prefix("aqp_").is_some_and(|digits| {
                digits.len() == 32
                    && digits
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            });
            if !hex {
                return None;
            }
            Some(Command::ApplyAudiencePlan {
                plan_id: plan_id.to_owned(),
                confirm_resubscribe: optional(fields.get("confirmResubscribe"), Value::as_bool)?
                    .unwrap_or(false),
                evidence: optional(fields.get("evidence"), |value| trimmed(value, 1, 2000))?,
            })
        }
        ContactsAudienceTarget::UnsubscribeOneClick(token) => {
            link_form(token, host, body).map(Command::UnsubscribeOneClick)
        }
    }
}
impl Command {
    /// Whether the request claims an `Idempotency-Key`, which TypeScript does before the handler's permission check.
    fn keyed(&self) -> bool {
        matches!(self, Self::CreateContact { idem: Some(_), .. })
    }

    /// Whether the key's statement is the one that looks for the synced hygiene lists first.
    fn gated(&self) -> bool {
        matches!(
            self,
            Self::CreateContact { .. } | Self::UpsertContacts { .. }
        )
    }
}

/// A request with what it read before its transaction.
enum Work {
    Create {
        input: ContactInput,
        idem: Option<Idem>,
        /// Nothing for a key that can't manage: its claim is answered or it is refused before a contact is written.
        risk: Option<Option<&'static str>>,
    },
    Upsert(Batch),
    Consent {
        input: ConsentInput,
        occurred_at: String,
    },
    Apply {
        plan_id: String,
        confirm_resubscribe: bool,
        evidence: Option<String>,
    },
}

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: Option<&str>,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let cmd = match cmd {
        Command::UnsubscribeOneClick(form) => {
            return unsubscribe(db, settings, shared, started, &form).await;
        }
        other => other,
    };
    let Some(key_hash) = key_hash else {
        return Read::Unowned;
    };
    let authenticated = if cmd.gated() {
        authenticate_gated(db, settings, key_hash, &GATE, &[]).await
    } else {
        authenticate(db, settings, key_hash).await
    };
    let key = match authenticated {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    // The key is charged from here on: every refusal is this server's to answer.
    let workspace = key.row.workspace_id.clone();
    let ran = owned(db, settings, shared, &key, path, cmd, audit).await;
    finish_write(
        Some(workspace),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}

/// A charged key's request: the refusals that need no transaction, what TypeScript reads before its own, then the
/// write, committed or rolled back whole.
async fn owned(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
    audit: &AuditMeta,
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
    let work = match cmd {
        Command::CreateContact { input, idem } => {
            let risk = if key.row.manages() {
                Some(risk_for(db, settings, shared, &input.email).await?)
            } else {
                None
            };
            Work::Create { input, idem, risk }
        }
        Command::UpsertContacts { contacts } => {
            Work::Upsert(stage_batch(db, settings, shared, contacts).await?)
        }
        Command::UpdateContactConsent(mut input) => {
            let occurred_at = input.occurred_at.take().unwrap_or_else(clock::now_iso);
            Work::Consent { input, occurred_at }
        }
        Command::ApplyAudiencePlan {
            plan_id,
            confirm_resubscribe,
            evidence,
        } => Work::Apply {
            plan_id,
            confirm_resubscribe,
            evidence,
        },
        Command::UnsubscribeOneClick(_) => return Err(Failure::internal()),
    };
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran = run(&mut tx, key, path, work, audit).await;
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

/// The request's statements, all in the one transaction `owned` commits or rolls back.
async fn run(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    path: &str,
    work: Work,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    match work {
        Work::Create { input, idem, risk } => {
            create_contact(tx, key, path, &input, idem.as_ref(), risk).await
        }
        Work::Upsert(batch) => upsert_contacts(tx, &key.row.workspace_id, &batch).await,
        Work::Consent { input, occurred_at } => update_consent(tx, key, &input, &occurred_at).await,
        Work::Apply {
            plan_id,
            confirm_resubscribe,
            evidence,
        } => {
            apply_plan(
                tx,
                key,
                audit,
                &plan_id,
                confirm_resubscribe,
                evidence.as_deref(),
            )
            .await
        }
    }
}

// ---------- list hygiene ----------

/// `api/src/audience/hygiene/lists.ts hygieneLists`: the synced lists, held by this process and checked against
/// the stored version every ten minutes. The key's statement found them (`GATE`); should they be gone by now, the
/// charged request can only fail.
pub(super) async fn load_hygiene(
    db: &Database,
    shared: &SharedState,
) -> Result<Arc<HygieneLists>, Failure> {
    if let Some(lists) = shared.cached_hygiene() {
        return Ok(lists);
    }
    let rows = db.query(&HYGIENE_VERSION, &[]).await?;
    let current = rows.first().ok_or_else(Failure::internal)?;
    let version: String = column(current, "version")?;
    if let Some(lists) = shared.touch_hygiene(&version) {
        return Ok(lists);
    }
    let rows = db.query(&HYGIENE_BUILT, &[]).await?;
    let built = rows.first().ok_or_else(Failure::internal)?;
    let providers: Value = column(built, "providers")?;
    let providers: HashSet<String> = providers
        .as_array()
        .map(|names| {
            names
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(shared.store_hygiene(HygieneLists::new(
        column(built, "version")?,
        column(built, "body")?,
        providers,
    )))
}

/// `api/src/audience/hygiene/lists.ts classifyAddress` for an address `Email` accepted (never `invalid`): a
/// provider's typo first, then a disposable domain by the lists (the floor without them), then a role mailbox.
pub(super) fn classify_address(email: &str, lists: Option<&HygieneLists>) -> Option<&'static str> {
    let floor = hygiene::classify(email).map(|(risk, _)| risk);
    let Some(lists) = lists else {
        return floor;
    };
    if floor == Some("typo_domain") {
        return floor;
    }
    let (local, domain) = email.rsplit_once('@')?;
    if lists.is_disposable(domain) {
        return Some("disposable");
    }
    let mailbox = match local.split_once('+') {
        Some((before, _)) if !before.is_empty() => before,
        _ => local,
    };
    ROLES
        .contains(&mailbox.to_ascii_lowercase().as_str())
        .then_some("role")
}

/// `api/src/audience/hygiene/lists.ts domainOf`: the address's domain (an accepted address is lowercase already).
pub(super) fn domain_of(email: &str) -> &str {
    email.rsplit_once('@').map_or("", |(_, domain)| domain)
}

/// `api/src/audience/hygiene/lists.ts combinedRisk`: the stronger of what the address says and what its domain
/// says. A domain that can't receive mail outranks a role name.
fn combined_risk(own: Option<&'static str>, no_mail: bool) -> Option<&'static str> {
    match own {
        Some(risk) if risk != "role" => Some(risk),
        _ if no_mail => Some("no_mail_domain"),
        _ => own,
    }
}

/// `api/src/audience/hygiene/lists.ts domainRisks` with no time to look anything up (`deadline` 0): the domains
/// whose cached verdict is that they can't receive mail. A domain nothing is known of is left pending for the
/// resolver, which is woken at most once a minute. Nothing is read while the lookups are off.
async fn domain_risks(
    db: &Database,
    settings: &Owned,
    lists: &HygieneLists,
    domains: &[&str],
) -> Result<HashSet<String>, Failure> {
    let mut no_mail = HashSet::new();
    if settings.hygiene_dns_enabled != Some(true) {
        return Ok(no_mail);
    }
    let mut wanted: Vec<&str> = Vec::new();
    for domain in domains.iter().copied() {
        let checkable = !lists.providers.contains(domain)
            && !HYGIENE_ALLOWED.contains(&domain)
            && !PUBLIC_MAILBOXES.contains(&domain);
        if checkable && !wanted.contains(&domain) {
            wanted.push(domain);
        }
    }
    if wanted.is_empty() {
        return Ok(no_mail);
    }
    let rows = db.query(&DOMAINS_KNOWN, &[&wanted]).await?;
    let mut known: HashMap<String, String> = HashMap::with_capacity(rows.len());
    for row in &rows {
        known.insert(column(row, "domain")?, column(row, "verdict")?);
    }
    let mut queued: Vec<&str> = wanted
        .iter()
        .copied()
        .filter(|domain| !known.contains_key(*domain))
        .collect();
    queued.sort_unstable();
    if !queued.is_empty() {
        db.query(&DOMAINS_QUEUE, &[&queued]).await?;
        db.query(&RESOLVER_WAKE, &[]).await?;
    }
    for domain in wanted {
        if known
            .get(domain)
            .is_some_and(|verdict| verdict == "no_mail")
        {
            no_mail.insert(domain.to_owned());
        }
    }
    Ok(no_mail)
}

/// `api/src/audience/hygiene/lists.ts riskFor`: what the address and its domain say of a new contact. The domain
/// is asked about only when the address alone says nothing, or names a role.
async fn risk_for(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    email: &str,
) -> Result<Option<&'static str>, Failure> {
    let lists = load_hygiene(db, shared).await?;
    let own = classify_address(email, Some(&lists));
    let domain = domain_of(email);
    let no_mail = if own.is_none() || own == Some("role") {
        domain_risks(db, settings, &lists, &[domain])
            .await?
            .contains(domain)
    } else {
        false
    };
    Ok(combined_risk(own, no_mail))
}

// ---------- createContact ----------

fn scope<'a>(key: &'a AuthenticatedKey, path: &'a str, idem: &'a Idem) -> IdempotencyScope<'a> {
    IdempotencyScope {
        workspace_id: &key.row.workspace_id,
        actor_key_id: &key.id,
        path,
        key: &idem.key,
    }
}

/// What comes before a create's handler: the middleware's claim of its `Idempotency-Key`, which answers a finished
/// request's stored result (`Some`), then `actor(c, 'editContent')`. A refusal after the claim rolls the claim back
/// with the transaction, as TypeScript releases it.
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

/// `api/src/audience/routes.ts:130-155`. Lock order: the lists `listIds` names (FOR SHARE, by ID), the contact,
/// then its memberships in a statement of their own.
async fn create_contact(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    path: &str,
    input: &ContactInput,
    idem: Option<&Idem>,
    risk: Option<Option<&'static str>>,
) -> Result<WriteOk, Failure> {
    if let Some(replayed) = claim(tx, key, path, idem).await? {
        return Ok(replayed);
    }
    // `claim` let the key through, so `owned` read the risk for it.
    let risk = risk.ok_or_else(Failure::internal)?;
    let workspace = key.row.workspace_id.as_str();
    let desired = sorted_unique(input.list_ids.clone().unwrap_or_default());
    if !desired.is_empty() {
        let rows = tx
            .query(&LISTS_SHARE, &[&workspace, &desired])
            .await
            .map_err(|error| contact_error(error, "properties"))?;
        if rows.len() != desired.len() {
            return Err(not_found("List"));
        }
    }
    let id = row_id("con");
    let rows = tx
        .query(
            &CONTACT_INSERT,
            &[
                &id,
                &workspace,
                &input.email,
                &input.name,
                &input.properties,
                &risk,
            ],
        )
        .await
        .map_err(|error| contact_error(error, "properties"))?;
    let created = rows.first().ok_or_else(|| {
        Failure::new(
            StatusCode::CONFLICT,
            "CONTACT_EXISTS",
            "This address already has a contact or retained consent record. Use imports to restore a deleted contact without changing consent.",
        )
    })?;
    let body = contact_body(item(created)?)?;
    if !desired.is_empty() {
        tx.query(&CONTACT_MEMBERS_ADD, &[&workspace, &id, &desired])
            .await
            .map_err(|error| contact_error(error, "properties"))?;
    }
    complete(tx, key, path, idem, &body).await?;
    Ok(WriteOk::json(body))
}

// ---------- upsertContacts ----------

/// One contact of a batch after `byEmail`: the last entry of its address.
struct BatchItem {
    email: String,
    /// Where the body named it, which is where the answer lists it.
    order: usize,
    /// Its distinct list IDs, in the order named.
    list_ids: Vec<String>,
}

/// A batch as `upsertContactsBatch` holds it before its transaction (`api/src/audience/routes.ts:30-45`).
struct Batch {
    /// By email, ascending.
    unique: Vec<BatchItem>,
    /// Every list the batch names, distinct and sorted.
    all_list_ids: Vec<String>,
    /// The statement's rows: ID, email, name, properties, risk.
    payload: String,
    now: String,
}

/// `upsertContactsBatch` up to its transaction: duplicate addresses keep the last entry, each address is
/// classified, and the domains of those that say nothing (or name a role) are asked about once.
async fn stage_batch(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    contacts: Vec<ContactInput>,
) -> Result<Batch, Failure> {
    let mut by_email: HashMap<String, (ContactInput, usize)> =
        HashMap::with_capacity(contacts.len());
    for (order, input) in contacts.into_iter().enumerate() {
        by_email.insert(input.email.clone(), (input, order));
    }
    let mut unique: Vec<(ContactInput, usize)> = by_email.into_values().collect();
    // Addresses are ASCII: bytes order them as JavaScript's `<` does.
    unique.sort_by(|left, right| left.0.email.cmp(&right.0.email));
    let all_list_ids = sorted_unique(
        unique
            .iter()
            .flat_map(|(input, _)| input.list_ids.iter().flatten().cloned())
            .collect(),
    );
    let lists = load_hygiene(db, shared).await?;
    let own: Vec<Option<&'static str>> = unique
        .iter()
        .map(|(input, _)| classify_address(&input.email, Some(&lists)))
        .collect();
    let asked: Vec<&str> = unique
        .iter()
        .zip(&own)
        .filter(|(_, own)| own.is_none() || **own == Some("role"))
        .map(|((input, _), _)| domain_of(&input.email))
        .collect();
    let no_mail = if asked.is_empty() {
        HashSet::new()
    } else {
        domain_risks(db, settings, &lists, &asked).await?
    };
    let mut payload = String::from("[");
    for ((input, _), own) in unique.iter().zip(&own) {
        let risk = combined_risk(*own, no_mail.contains(domain_of(&input.email)));
        let mut row = Object::open();
        row.member("id", &row_id("con"))
            .ok_or_else(Failure::internal)?;
        row.member("email", &input.email)
            .ok_or_else(Failure::internal)?;
        row.member("name", &input.name)
            .ok_or_else(Failure::internal)?;
        row.raw("properties", &input.properties);
        row.member("risk", &risk).ok_or_else(Failure::internal)?;
        if payload.len() > 1 {
            payload.push(',');
        }
        payload.push_str(&row.close());
    }
    payload.push(']');
    let unique = unique
        .into_iter()
        .map(|(input, order)| BatchItem {
            list_ids: input
                .list_ids
                .as_deref()
                .map(distinct)
                .unwrap_or_default()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            email: input.email,
            order,
        })
        .collect();
    Ok(Batch {
        unique,
        all_list_ids,
        payload,
        now: clock::now_iso(),
    })
}

/// A row `BATCH_UPSERT` wrote.
struct BatchRow {
    id: String,
    workspace_id: String,
    email: String,
    name: Option<String>,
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
    inserted: bool,
    bad: bool,
}

impl BatchRow {
    fn read(row: &Row) -> Result<Self, Failure> {
        Ok(Self {
            id: column(row, "id")?,
            workspace_id: column(row, "workspace_id")?,
            email: column(row, "email")?,
            name: column(row, "name")?,
            properties: column(row, "properties_text")?,
            marketing_consent: column(row, "marketing_consent")?,
            suppressed: column(row, "suppressed")?,
            suppression_reason: column(row, "suppression_reason")?,
            risk: column(row, "risk")?,
            risk_allowed: column(row, "risk_allowed")?,
            last_open_at: column(row, "last_open_at")?,
            last_click_at: column(row, "last_click_at")?,
            observed_since: column(row, "observed_since")?,
            open_observed_since: column(row, "open_observed_since")?,
            click_observed_since: column(row, "click_observed_since")?,
            deleted_at: column(row, "deleted_at")?,
            created_at: column(row, "created_at")?,
            updated_at: column(row, "updated_at")?,
            inserted: column(row, "inserted")?,
            bad: column(row, "bad")?,
        })
    }

    /// The contact as `upsertContactsBatch` answers it (`api/src/audience/routes.ts:100-108`): the members in the
    /// order its literal names them, the risk where `risk` stands (`contactBody`), and every time through `isoTime`.
    fn json(&self) -> Result<String, Failure> {
        let mut object = Object::open();
        self.members(&mut object).ok_or_else(Failure::internal)?;
        Ok(object.close())
    }

    /// `json`'s members, or nothing for a time or properties that can't be written.
    fn members(&self, object: &mut Object) -> Option<()> {
        let risk = contact_risk(&self.email, self.risk.as_deref(), self.risk_allowed);
        object.member("id", &self.id)?;
        object.member("workspaceId", &self.workspace_id)?;
        object.member("email", &self.email)?;
        object.member("name", &self.name)?;
        object.raw("properties", &js_json(&self.properties)?);
        object.member("marketingConsent", &self.marketing_consent)?;
        object.member("suppressed", &self.suppressed)?;
        object.member("suppressionReason", &self.suppression_reason)?;
        object.member("risk", &risk)?;
        object.member("lastOpenAt", &iso_opt(self.last_open_at.as_deref()).ok()?)?;
        object.member("lastClickAt", &iso_opt(self.last_click_at.as_deref()).ok()?)?;
        object.member(
            "observedSince",
            &iso_opt(self.observed_since.as_deref()).ok()?,
        )?;
        object.member(
            "openObservedSince",
            &iso_opt(self.open_observed_since.as_deref()).ok()?,
        )?;
        object.member(
            "clickObservedSince",
            &iso_opt(self.click_observed_since.as_deref()).ok()?,
        )?;
        object.member("deletedAt", &iso_opt(self.deleted_at.as_deref()).ok()?)?;
        object.member("createdAt", &iso_req(&self.created_at).ok()?)?;
        object.member("updatedAt", &iso_req(&self.updated_at).ok()?)
    }
}

/// `upsertContactsBatch`'s transaction (`api/src/audience/routes.ts:47-110`). Strict lock order: the lists (FOR
/// SHARE, by ID), the contacts (by email), then the memberships in a statement of their own.
async fn upsert_contacts(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    batch: &Batch,
) -> Result<WriteOk, Failure> {
    if !batch.all_list_ids.is_empty() {
        let rows = tx
            .query(&LISTS_SHARE, &[&workspace, &batch.all_list_ids])
            .await
            .map_err(|error| contact_error(error, "contacts"))?;
        if rows.len() != batch.all_list_ids.len() {
            return Err(not_found("List"));
        }
    }
    let rows = tx
        .query(&BATCH_UPSERT, &[&workspace, &batch.payload, &batch.now])
        .await
        .map_err(|error| contact_error(error, "contacts"))?;
    let mut upserted = rows
        .iter()
        .map(BatchRow::read)
        .collect::<Result<Vec<_>, _>>()?;
    if upserted.iter().any(|row| row.bad) {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
            "Merged contact properties must have at most 50 keys and total at most 16 KiB of JSON.",
            Some("contacts"),
        ));
    }
    let order: HashMap<&str, usize> = batch
        .unique
        .iter()
        .map(|item| (item.email.as_str(), item.order))
        .collect();
    if !batch.all_list_ids.is_empty() && !upserted.is_empty() {
        let written: HashMap<&str, &str> = upserted
            .iter()
            .map(|row| (row.email.as_str(), row.id.as_str()))
            .collect();
        let (mut list_ids, mut contact_ids): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
        for item in &batch.unique {
            let Some(contact_id) = written.get(item.email.as_str()).copied() else {
                continue;
            };
            for list_id in &item.list_ids {
                list_ids.push(list_id);
                contact_ids.push(contact_id);
            }
        }
        if !list_ids.is_empty() {
            tx.query(&BATCH_MEMBERS, &[&workspace, &list_ids, &contact_ids])
                .await
                .map_err(|error| contact_error(error, "contacts"))?;
        }
    }
    upserted.sort_by_key(|row| order.get(row.email.as_str()).copied().unwrap_or(usize::MAX));
    let (mut created, mut updated) = (0usize, 0usize);
    let mut data = String::from("[");
    for row in &upserted {
        if row.inserted {
            created += 1;
        } else {
            updated += 1;
        }
        if data.len() > 1 {
            data.push(',');
        }
        data.push_str(&row.json()?);
    }
    data.push(']');
    let skipped = batch.unique.len().saturating_sub(upserted.len());
    let mut body = Object::open();
    body.raw("data", &data);
    body.member("created", &created)
        .ok_or_else(Failure::internal)?;
    body.member("updated", &updated)
        .ok_or_else(Failure::internal)?;
    body.member("skipped", &skipped)
        .ok_or_else(Failure::internal)?;
    Ok(WriteOk::json(body.close()))
}
// ---------- consent ----------

/// A contact its caller holds FOR UPDATE.
struct Held {
    id: String,
    email: String,
    consent: String,
}

impl Held {
    fn read(row: &Row) -> Result<Self, Failure> {
        Ok(Self {
            id: column(row, "id")?,
            email: column(row, "email")?,
            consent: column(row, "marketing_consent")?,
        })
    }
}

/// What a consent record says besides its status.
struct Decision<'a> {
    source: &'a str,
    policy_version: Option<&'a str>,
    evidence: Option<&'a str>,
    occurred_at: &'a str,
    actor_key_id: Option<&'a str>,
}

/// The `contact.subscription_changed` event of a consent record (`api/src/audience/consent.ts:199`,
/// `api/src/audience/topics.ts:123-130`).
fn subscription_event(
    id: &str,
    workspace: &str,
    created_at: &str,
    contact_id: &str,
    status: &str,
    source: &str,
    topic_id: Option<&str>,
) -> Value {
    let mut data = Map::new();
    data.insert("contactId".to_owned(), json!(contact_id));
    data.insert("status".to_owned(), json!(status));
    data.insert("source".to_owned(), json!(source));
    if let Some(topic_id) = topic_id {
        data.insert("topicId".to_owned(), json!(topic_id));
    }
    json!({
        "id": id,
        "type": "contact.subscription_changed",
        "createdAt": created_at,
        "workspaceId": workspace,
        "region": null,
        "data": data,
    })
}

/// `api/src/audience/topics.ts recordTopicChoices` for a contact its caller holds FOR UPDATE: each choice is
/// stored, and each one that changes whether the topic reaches the contact gets a consent record with its topic
/// and a `contact.subscription_changed` event. `resubscribe`: whether turning back on a topic the contact opted
/// out of is allowed. `archived`: an archived topic is accepted too.
async fn record_topic_choices(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    contact: &Held,
    choices: &[(String, bool)],
    decision: &Decision<'_>,
    resubscribe: bool,
    archived: bool,
) -> Result<(), Failure> {
    let ids: Vec<&str> = choices.iter().map(|(id, _)| id.as_str()).collect();
    let rows = tx
        .query(&TOPIC_CHOICES, &[&workspace, &contact.id, &ids, &archived])
        .await
        .map_err(map_db_error)?;
    // Each topic: whether it reaches the contact now, and what the contact chose before.
    let mut known: HashMap<String, (bool, Option<bool>)> = HashMap::with_capacity(rows.len());
    for row in &rows {
        known.insert(
            column(row, "id")?,
            (column(row, "subscribed")?, column(row, "chosen")?),
        );
    }
    if let Some(missing) = ids.iter().copied().find(|id| !known.contains_key(*id)) {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "TOPIC_NOT_FOUND",
            format!("Topic {missing} was not found."),
            Some("topicId"),
        ));
    }
    let opted_out = |id: &String| {
        known
            .get(id)
            .is_some_and(|(_, chosen)| *chosen == Some(false))
    };
    if !resubscribe
        && choices
            .iter()
            .any(|(id, subscribed)| *subscribed && opted_out(id))
    {
        return Err(refusal(
            StatusCode::CONFLICT,
            "RESUBSCRIBE_CONFIRMATION_REQUIRED",
            "The contact opted out of this topic before: confirm they asked for it again (confirmResubscribe).",
            Some("confirmResubscribe"),
        ));
    }
    let at = clock::now_iso();
    let wanted: Vec<bool> = choices.iter().map(|(_, subscribed)| *subscribed).collect();
    tx.query(
        &TOPIC_CHOICES_STORE,
        &[&workspace, &contact.id, &ids, &wanted, &at],
    )
    .await
    .map_err(map_db_error)?;
    let changed: Vec<&(String, bool)> = choices
        .iter()
        .filter(|(id, subscribed)| {
            known
                .get(id)
                .is_some_and(|(reaches, _)| reaches != subscribed)
        })
        .collect();
    if changed.is_empty() {
        return Ok(());
    }
    let (mut records, mut events) = (Vec::new(), Vec::new());
    for (topic_id, subscribed) in changed.iter().copied() {
        let id = row_id("cns");
        let status = if *subscribed {
            "subscribed"
        } else {
            "unsubscribed"
        };
        events.push(subscription_event(
            &id,
            workspace,
            &at,
            &contact.id,
            status,
            decision.source,
            Some(topic_id.as_str()),
        ));
        records.push(json!({ "id": id, "topic_id": topic_id, "status": status }));
    }
    // A hundred events to a job; one event alone is published as itself.
    let jobs: Vec<Value> = events
        .chunks(100)
        .map(|slice| match slice {
            [event] => json!({ "id": row_id("job"), "type": "operation.publish", "payload": { "event": event } }),
            _ => json!({ "id": row_id("job"), "type": "operation.publishBatch", "payload": { "events": slice } }),
        })
        .collect();
    let (records, jobs) = (
        Value::Array(records).to_string(),
        Value::Array(jobs).to_string(),
    );
    tx.query(
        &TOPIC_CHOICES_AUDIT,
        &[
            &workspace,
            &contact.id,
            &contact.email,
            &decision.source,
            &decision.policy_version,
            &decision.evidence,
            &decision.actor_key_id,
            &decision.occurred_at,
            &records,
            &jobs,
        ],
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// `api/src/audience/consent.ts recordConsent` for a contact its caller holds FOR UPDATE: the decision's record,
/// the `contact.subscription_changed` event when the status changes, and the contact itself, which it returns.
/// `at`: one time for the event and the contact (an unsubscribe's decision time); without it each is stamped when
/// it is written.
async fn record_consent(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    contact: &Held,
    status: &str,
    decision: &Decision<'_>,
    at: Option<&str>,
) -> Result<Value, Failure> {
    let audit_id = row_id("cns");
    tx.query(
        &CONSENT_AUDIT,
        &[
            &audit_id,
            &workspace,
            &contact.id,
            &contact.email,
            &status,
            &decision.source,
            &decision.policy_version,
            &decision.evidence,
            &decision.occurred_at,
            &decision.actor_key_id,
        ],
    )
    .await
    .map_err(map_db_error)?;
    if contact.consent != status {
        let created_at = at.map_or_else(clock::now_iso, str::to_owned);
        let event = subscription_event(
            &audit_id,
            workspace,
            &created_at,
            &contact.id,
            status,
            decision.source,
            None,
        );
        let payload = json!({ "event": event }).to_string();
        tx.query(
            &JOB_INSERT,
            &[&row_id("job"), &workspace, &"operation.publish", &payload],
        )
        .await
        .map_err(map_db_error)?;
    }
    let updated_at = at.map_or_else(clock::now_iso, str::to_owned);
    let rows = tx
        .query(
            &CONSENT_SET,
            &[&workspace, &contact.id, &status, &updated_at],
        )
        .await
        .map_err(map_db_error)?;
    item(rows.first().ok_or_else(Failure::internal)?)
}

/// `api/src/audience/routes.ts:226-243`: the contact held FOR UPDATE, then a choice about one topic (the contact
/// is answered as it was) or a decision about marketing as a whole.
async fn update_consent(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    input: &ConsentInput,
    occurred_at: &str,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&CONTACT_LOCK, &[&workspace, &input.contact_id])
        .await
        .map_err(map_db_error)?;
    let existing = rows.first().ok_or_else(|| not_found("Contact"))?;
    let contact = Held::read(existing)?;
    let status = if input.subscribed {
        "subscribed"
    } else {
        "unsubscribed"
    };
    // An ordinary API key's credential is neither the dashboard's, MCP's nor an agent token's.
    let decision = Decision {
        source: input.source.as_deref().unwrap_or("api"),
        policy_version: input.policy_version.as_deref(),
        evidence: input.evidence.as_deref(),
        occurred_at,
        actor_key_id: Some(key.id.as_str()),
    };
    if let Some(topic_id) = &input.topic_id {
        let choices = [(topic_id.clone(), input.subscribed)];
        record_topic_choices(
            tx,
            workspace,
            &contact,
            &choices,
            &decision,
            input.confirm_resubscribe,
            false,
        )
        .await?;
        return Ok(WriteOk::json(contact_body(item(existing)?)?));
    }
    if contact.consent == "unsubscribed" && input.subscribed && !input.confirm_resubscribe {
        return Err(refusal(
            StatusCode::CONFLICT,
            "RESUBSCRIBE_CONFIRMATION_REQUIRED",
            "Explicitly confirm renewed verifiable consent to replace a prior opt-out.",
            Some("confirmResubscribe"),
        ));
    }
    if input.subscribed {
        let rows = tx
            .query(&CONSENT_LATEST, &[&workspace, &contact.id])
            .await
            .map_err(map_db_error)?;
        if let Some(latest) = rows.first() {
            let latest: String = column(latest, "occurred_at")?;
            // `Date.parse` of each: a time either can't read compares as false.
            let stale = matches!(
                (clock::ms_from_iso(occurred_at), clock::ms_from_iso(&latest)),
                (Some(renewed), Some(prior)) if renewed <= prior
            );
            if stale {
                return Err(refusal(
                    StatusCode::CONFLICT,
                    "STALE_CONSENT",
                    "Renewed consent must be newer than the prior consent decision.",
                    None,
                ));
            }
        }
    }
    let updated = record_consent(tx, workspace, &contact, status, &decision, None).await?;
    Ok(WriteOk::json(contact_body(updated)?))
}

// ---------- applyAudiencePlan ----------

/// `Object.keys` of an object Postgres held as jsonb: names that are array indexes first, in numeric order, then
/// the rest as jsonb keeps them (shorter first, then by bytes).
fn js_keys(fields: &Map<String, Value>) -> Vec<&str> {
    let index = |name: &str| -> Option<u32> {
        let canonical = name == "0"
            || (!name.is_empty()
                && !name.starts_with('0')
                && name.bytes().all(|byte| byte.is_ascii_digit()));
        name.parse::<u32>()
            .ok()
            .filter(|index| canonical && *index < u32::MAX)
    };
    let mut indexed: Vec<(u32, &str)> = Vec::new();
    let mut named: Vec<&str> = Vec::new();
    for name in fields.keys() {
        match index(name) {
            Some(at) => indexed.push((at, name.as_str())),
            None => named.push(name.as_str()),
        }
    }
    indexed.sort_unstable_by_key(|(at, _)| *at);
    named.sort_unstable_by(|left, right| {
        left.len()
            .cmp(&right.len())
            .then_with(|| left.as_bytes().cmp(right.as_bytes()))
    });
    indexed
        .into_iter()
        .map(|(_, name)| name)
        .chain(named)
        .collect()
}

/// A timestamptz as Postgres writes it, to the microsecond: `Date.parse`'s milliseconds and the three digits after.
fn micros(text: &str) -> Option<(i64, u32)> {
    let ms = clock::ms_from_iso(text)?;
    let fraction = text
        .as_bytes()
        .get(19..)
        .and_then(|rest| rest.strip_prefix(b"."))
        .unwrap_or(&[]);
    let mut below = 0;
    for place in 3..6 {
        let digit = fraction
            .get(place)
            .filter(|digit| digit.is_ascii_digit())
            .map_or(0, |digit| u32::from(digit - b'0'));
        below = below * 10 + digit;
    }
    Some((ms, below))
}

/// Whether a planned contact's `updatedAt` is the row's still: the text TypeScript compares, or the same instant
/// written for another session's time zone.
fn same_instant(planned: &str, current: &str) -> bool {
    planned == current
        || matches!((micros(planned), micros(current)), (Some(left), Some(right)) if left == right)
}

fn stale_plan(message: &str) -> Failure {
    Failure::new(StatusCode::CONFLICT, "STALE_AUDIENCE_PLAN", message)
}

/// `api/src/audience/query.ts:164` and `:329`: a plan whose properties or name a contact can't hold.
fn plan_properties_invalid() -> Failure {
    refusal(
        StatusCode::UNPROCESSABLE_ENTITY,
        "AUDIENCEQL_PROPERTIES_INVALID",
        "Merged contact properties exceed the 50-property or 16 KiB JSON limit.",
        Some("statement"),
    )
}

/// `api/src/audience/query.ts applyPlan`: the caller's own plan held FOR UPDATE, applied once, with its audit row.
async fn apply_plan(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    plan_id: &str,
    confirm_resubscribe: bool,
    evidence: Option<&str>,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let rows = tx
        .query(&PLAN_LOCK, &[&workspace, &plan_id, &key.id])
        .await
        .map_err(map_db_error)?;
    let plan = rows.first().ok_or_else(|| {
        Failure::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Audience operation plan was not found. Unapplied plans are removed once the workspace has 25 newer ones (or after expiry). Create a new plan.",
        )
    })?;
    let applied_before: Option<String> = column(plan, "applied_at")?;
    if applied_before.is_some() {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "AUDIENCE_PLAN_APPLIED",
            "This audience operation plan was already applied.",
        ));
    }
    let expires_at: String = column(plan, "expires_at")?;
    if clock::ms_from_iso(&expires_at).is_some_and(|expires| expires <= clock::unix_ms()) {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "AUDIENCE_PLAN_EXPIRED",
            "This audience operation plan expired. Create a new plan.",
        ));
    }
    let matched: i32 = column(plan, "matched")?;
    let operation: String = column(plan, "operation")?;
    let operation: Value = serde_json::from_str(&operation).map_err(|_| Failure::internal())?;
    let kind = operation
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(Failure::internal)?;
    let applied_at = clock::now_iso();
    let mut after = Map::new();
    after.insert("operation".to_owned(), json!(kind));
    after.insert("matched".to_owned(), json!(matched));
    match kind {
        "update_contacts" => {
            let patch: Option<String> = column(plan, "patch")?;
            let change = PlannedUpdate {
                operation: &operation,
                patch,
                confirm_resubscribe,
                evidence,
                applied_at: &applied_at,
            };
            apply_update(tx, key, &change, &mut after).await?;
        }
        "add_to_list" | "remove_from_list" => {
            apply_membership(tx, workspace, &operation, kind == "add_to_list", &mut after).await?;
        }
        _ => return Err(Failure::internal()),
    }
    tx.query(&PLAN_APPLIED, &[&workspace, &plan_id, &applied_at])
        .await
        .map_err(map_db_error)?;
    // The plan's own write carries its audit row: counts and field names, never a contact's address.
    let mut summary = Map::new();
    summary.insert("after".to_owned(), Value::Object(after));
    if confirm_resubscribe {
        summary.insert("resubscribeConfirmed".to_owned(), json!(true));
    }
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "audience.bulk_apply",
        Some("audience_plan"),
        Some(plan_id),
        &Value::Object(summary),
    )
    .await
    .map_err(map_db_error)?;
    let mut body = Object::open();
    body.member("id", plan_id).ok_or_else(Failure::internal)?;
    body.member("operation", kind)
        .ok_or_else(Failure::internal)?;
    body.member("affected", &matched)
        .ok_or_else(Failure::internal)?;
    body.member("appliedAt", &applied_at)
        .ok_or_else(Failure::internal)?;
    Ok(WriteOk::json(body.close()).with_content_type("application/json; charset=UTF-8"))
}

/// An `update_contacts` plan and what its apply was asked with.
struct PlannedUpdate<'a> {
    operation: &'a Value,
    /// The properties the plan sets, as Postgres holds them.
    patch: Option<String>,
    confirm_resubscribe: bool,
    evidence: Option<&'a str>,
    applied_at: &'a str,
}

/// `api/src/audience/query.ts:318-337`: the planned contacts held FOR UPDATE in email order and unchanged since
/// the plan, then the update, a consent record for each contact whose consent changed and the jobs that publish
/// their events. `after` gets what the audit row says of it.
async fn apply_update(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    change: &PlannedUpdate<'_>,
    after: &mut Map<String, Value>,
) -> Result<(), Failure> {
    let workspace = key.row.workspace_id.as_str();
    let targets = change
        .operation
        .get("targets")
        .and_then(Value::as_array)
        .ok_or_else(Failure::internal)?;
    let set = change
        .operation
        .get("set")
        .and_then(Value::as_object)
        .ok_or_else(Failure::internal)?;
    let mut ids: Vec<String> = Vec::with_capacity(targets.len());
    let mut expected: HashMap<&str, Option<&str>> = HashMap::with_capacity(targets.len());
    for target in targets {
        let id = target
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(Failure::internal)?;
        ids.push(id.to_owned());
        expected.insert(id, target.get("updatedAt").and_then(Value::as_str));
    }
    let rows = if ids.is_empty() {
        Vec::new()
    } else {
        tx.query(&PLAN_CONTACTS_LOCK, &[&workspace, &ids])
            .await
            .map_err(map_db_error)?
    };
    let mut stale = rows.len() != ids.len();
    let mut current: Vec<Held> = Vec::with_capacity(rows.len());
    for row in &rows {
        let contact = Held::read(row)?;
        let updated_at: String = column(row, "updated_at")?;
        let planned = expected.get(contact.id.as_str()).copied().flatten();
        stale |= !planned.is_some_and(|planned| same_instant(planned, &updated_at));
        current.push(contact);
    }
    if stale {
        return Err(stale_plan(
            "A planned contact changed or was deleted. Review a new plan.",
        ));
    }
    let consent = set
        .get("consent")
        .and_then(Value::as_str)
        .filter(|consent| !consent.is_empty());
    if consent == Some("subscribed")
        && !change.confirm_resubscribe
        && current
            .iter()
            .any(|contact| contact.consent == "unsubscribed")
    {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "RESUBSCRIBE_CONFIRMATION_REQUIRED",
            "This plan includes prior opt-outs. Explicitly confirm renewed consent before applying it.",
        ));
    }
    let properties = set.get("properties").and_then(Value::as_object);
    let patch = match properties {
        Some(_) => Some(change.patch.as_deref().ok_or_else(Failure::internal)?),
        None => None,
    };
    if let Some(patch) = patch {
        // Every contact this finds is one the update would refuse too, with the same answer.
        for batch in ids.chunks(2500) {
            let over = tx
                .query(&PLAN_PROPERTIES_CHECK, &[&workspace, &batch, &patch])
                .await
                .map_err(map_db_error)?;
            if !over.is_empty() {
                return Err(plan_properties_invalid());
            }
        }
    }
    // `Object.hasOwn(operation.set, 'name')`: a plan may set the name to null.
    let names = set.contains_key("name");
    let name = set.get("name").and_then(Value::as_str);
    for batch in ids.chunks(5000) {
        tx.query(
            &PLAN_CONTACTS_UPDATE,
            &[
                &workspace,
                &batch,
                &names,
                &name,
                &consent,
                &patch,
                &change.applied_at,
            ],
        )
        .await
        .map_err(|error| {
            if error.is_check("audience_contacts_properties_size")
                || error.is_check("audience_contacts_name_length")
            {
                plan_properties_invalid()
            } else {
                map_db_error(error)
            }
        })?;
    }
    if let Some(consent) = consent {
        let changed: Vec<(&Held, String)> = current
            .iter()
            .filter(|contact| contact.consent != consent)
            .map(|contact| (contact, row_id("cns")))
            .collect();
        for batch in changed.chunks(2500) {
            let event_ids: Vec<&str> = batch.iter().map(|(_, id)| id.as_str()).collect();
            let contact_ids: Vec<&str> = batch
                .iter()
                .map(|(contact, _)| contact.id.as_str())
                .collect();
            let emails: Vec<&str> = batch
                .iter()
                .map(|(contact, _)| contact.email.as_str())
                .collect();
            tx.query(
                &PLAN_CONSENT_AUDIT,
                &[
                    &workspace,
                    &event_ids,
                    &contact_ids,
                    &emails,
                    &consent,
                    &change.evidence,
                    &key.id,
                    &change.applied_at,
                ],
            )
            .await
            .map_err(map_db_error)?;
        }
        let jobs: Vec<Value> = changed
            .chunks(100)
            .map(|batch| {
                let events: Vec<Value> = batch
                    .iter()
                    .map(|(contact, id)| {
                        subscription_event(
                            id,
                            workspace,
                            change.applied_at,
                            &contact.id,
                            consent,
                            "audienceql",
                            None,
                        )
                    })
                    .collect();
                json!({ "id": row_id("job"), "payload": { "events": events } })
            })
            .collect();
        if !jobs.is_empty() {
            let jobs = Value::Array(jobs).to_string();
            tx.query(&PLAN_JOBS, &[&workspace, &jobs])
                .await
                .map_err(map_db_error)?;
        }
    }
    after.insert("fields".to_owned(), json!(js_keys(set)));
    after.insert(
        "properties".to_owned(),
        json!(properties.map(js_keys).unwrap_or_default()),
    );
    after.insert("consent".to_owned(), json!(consent));
    Ok(())
}

/// `api/src/audience/query.ts:338-349`: the planned list held FOR SHARE, its memberships as the plan saw them, the
/// contacts held FOR SHARE in email order, then the memberships added or removed.
async fn apply_membership(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    operation: &Value,
    add: bool,
    after: &mut Map<String, Value>,
) -> Result<(), Failure> {
    let list_id = operation
        .get("listId")
        .and_then(Value::as_str)
        .ok_or_else(Failure::internal)?;
    let targets: Vec<&str> = operation
        .get("targetIds")
        .and_then(Value::as_array)
        .and_then(|ids| ids.iter().map(Value::as_str).collect())
        .ok_or_else(Failure::internal)?;
    let rows = tx
        .query(&PLAN_LIST_SHARE, &[&workspace, &list_id])
        .await
        .map_err(map_db_error)?;
    if rows.is_empty() {
        return Err(stale_plan(
            "The planned list was deleted. Review a new plan.",
        ));
    }
    let members = if targets.is_empty() {
        0
    } else {
        let rows = tx
            .query(&PLAN_MEMBERSHIPS, &[&workspace, &list_id, &targets])
            .await
            .map_err(map_db_error)?;
        let members: i32 = column(rows.first().ok_or_else(Failure::internal)?, "members")?;
        usize::try_from(members).map_err(|_| Failure::internal())?
    };
    if (add && members > 0) || (!add && members != targets.len()) {
        return Err(stale_plan(
            "List memberships changed after review. Review a new plan.",
        ));
    }
    let mut active = 0usize;
    if !targets.is_empty() {
        let rows = tx
            .query(&PLAN_CONTACTS_SHARE, &[&workspace, &targets])
            .await
            .map_err(map_db_error)?;
        for row in &rows {
            if !column::<bool>(row, "deleted")? {
                active += 1;
            }
        }
    }
    if add && active != targets.len() {
        return Err(stale_plan(
            "A planned contact changed or was deleted. Review a new plan.",
        ));
    }
    if add {
        for batch in targets.chunks(1000) {
            tx.query(&PLAN_MEMBERS_ADD, &[&workspace, &list_id, &batch])
                .await
                .map_err(map_db_error)?;
        }
    } else {
        for batch in targets.chunks(5000) {
            tx.query(&PLAN_MEMBERS_REMOVE, &[&workspace, &list_id, &batch])
                .await
                .map_err(map_db_error)?;
        }
    }
    after.insert("listId".to_owned(), json!(list_id));
    Ok(())
}
// ---------- unsubscribeOneClick ----------

/// What `UNSUBSCRIBE_LINK` read of a known token.
struct Link {
    workspace_id: String,
    email: String,
    page_url: Option<String>,
    topic_id: Option<String>,
    served: bool,
    /// The workspace's topics that aren't archived, and the link's own whether archived or not.
    topics: Vec<LinkTopic>,
}

#[derive(Deserialize)]
struct LinkTopic {
    id: String,
    name: String,
    archived: bool,
}

fn link_row(row: &Row) -> Result<Link, Failure> {
    let topics: Value = column(row, "topics")?;
    Ok(Link {
        workspace_id: column(row, "workspace_id")?,
        email: column(row, "email")?,
        page_url: column(row, "page_url")?,
        topic_id: column(row, "topic_id")?,
        served: column(row, "served")?,
        topics: serde_json::from_value(topics).map_err(|_| Failure::internal())?,
    })
}

/// What a link's POST wrote.
enum Written {
    /// `preferences=save`: the names of the topics turned off, or nothing for an address with nothing to save.
    Saved(Option<Vec<String>>),
    /// Unsubscribed from all marketing.
    Everything,
    /// Unsubscribed from the link's own topic.
    Topic,
}

/// `api/src/audience/consent.ts RECIPIENT_EVIDENCE`.
fn recipient_evidence(source: &str) -> &'static str {
    match source {
        "footer-confirm" => {
            "Footer confirmation form submitted with a valid unsubscribe token; no human identity asserted."
        }
        "preferences" => {
            "Preference page submitted with a valid unsubscribe token; no human identity asserted."
        }
        _ => {
            "POST request presented a valid one-click unsubscribe token; no human identity asserted."
        }
    }
}

/// A recipient page (`c.html`).
fn page(title: &str, body: &str) -> WriteOk {
    WriteOk::json(unsubscribe_page(title, body)).with_content_type(HTML)
}

/// `api/src/audience/unsubscribe.ts`'s POST. The token is read as its digest alone, and until a write begins
/// nothing is charged or changed: what this server can't answer as TypeScript does is still TypeScript's.
async fn unsubscribe(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    started: Instant,
    form: &LinkForm,
) -> Read {
    let token_hash = auth::digest(&form.token);
    // `servesWorkspace`: with links off, or on the installation's own origins, every link answers.
    let links_off = settings.link_host.is_none() && settings.link_hosts.is_none();
    let own_origin = links_off
        || settings
            .public_url
            .as_deref()
            .and_then(origin_hostname)
            .is_some_and(|own| own == form.host)
        || settings.previous_public_hosts.contains(&form.host);
    let rows = db
        .query(&UNSUBSCRIBE_LINK, &[&token_hash, &own_origin, &form.host])
        .await;
    let link = match rows.and_then(|rows| match rows.as_slice() {
        [] => Ok(None),
        [row] => link_row(row).map(Some),
        _ => Err(Failure::internal()),
    }) {
        Ok(link) => link,
        // Thrown before the handler's headers are set.
        Err(failure) => return finish_write(None, started, Err((failure, Vec::new()))),
    };
    // The campaign's own page. One that isn't a plain https host is TypeScript's to read (`new URL(token.pageUrl)`).
    let target = match link.as_ref().and_then(|link| link.page_url.as_deref()) {
        Some(url) => match page_target(url) {
            Some(target) => Some(target),
            None => return Read::Unowned,
        },
        None => None,
    };
    let form_action = target
        .as_ref()
        .map_or_else(String::new, |target| format!(" {}", target.origin));
    let policy = format!(
        "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; form-action 'self'{form_action}; frame-ancestors 'none'; base-uri 'none'"
    );
    let Ok(policy) = HeaderValue::from_str(&policy) else {
        return Read::Unowned;
    };
    let Some(link) = link.filter(|link| link.served) else {
        // `browser(c)` is a GET's: a POST for a link that is unknown, or not this host's, gets the JSON error.
        return finish_write(
            None,
            started,
            Err((not_found("Unsubscribe link"), link_headers(policy))),
        );
    };
    // The confirmation form of a campaign with its own page continues to it (303, `unsubscribePageLink`).
    if form.preferences.is_none() && form.footer && target.is_some() {
        return Read::Unowned;
    }
    let ran = match link_answer(db, shared, &token_hash, &link, form).await {
        Ok(answer) => Ok(answer.with_headers(link_headers(policy))),
        Err(failure) => Err((failure, link_headers(policy))),
    };
    finish_write(None, started, ran)
}

/// A served link's POST: the Save's budget, the write in one transaction, then the page that says what happened.
async fn link_answer(
    db: &Database,
    shared: &SharedState,
    token_hash: &str,
    link: &Link,
    form: &LinkForm,
) -> Result<WriteOk, Failure> {
    // One link saves preferences at most ten times a minute; an opt-out is never refused.
    if form.preferences == Some(Preferences::Save) {
        let budget = format!("unsubscribe:{}", token_hash.get(..32).unwrap_or(token_hash));
        let within =
            charge_budget(db, &link.workspace_id, &budget, PREFERENCE_SAVES_PER_MINUTE).await?;
        if !within {
            return Ok(page(
                "Too many requests",
                "<p>This link was used many times in the last minute. Try again in a minute.</p>",
            )
            .with_status(StatusCode::TOO_MANY_REQUESTS)
            .with_headers(vec![(RETRY_AFTER, HeaderValue::from_static("60"))]));
        }
    }
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran = link_write(&mut tx, shared, link, form).await;
    let written = match ran {
        Ok(written) => {
            tx.commit().await?;
            conn.recycle();
            written
        }
        Err(failure) => {
            if tx.rollback().await {
                conn.recycle();
            }
            return Err(failure);
        }
    };
    // `linkPreferences`: the link's own topic, archived or not, and whether the workspace has topics to go back to.
    let again = if link.topics.iter().any(|topic| !topic.archived) {
        "<p><a href=\"\">Back to your email preferences</a></p>"
    } else {
        ""
    };
    Ok(match written {
        Written::Saved(None) => page(
            "Already unsubscribed",
            &format!(
                "<p>You’re unsubscribed from all marketing emails from this sender, so there was nothing to change.</p>{again}"
            ),
        ),
        Written::Saved(Some(names)) => {
            let names = names
                .iter()
                .map(|name| escape_text(name))
                .collect::<Vec<_>>()
                .join(", ");
            if names.is_empty() {
                page(
                    "Nothing changed",
                    &format!("<p>Your topics are as they were.</p>{again}"),
                )
            } else {
                page(
                    "Preferences saved",
                    &format!("<p>You’ll no longer receive: {names}.</p>{again}"),
                )
            }
        }
        Written::Everything => page(
            "You’re unsubscribed",
            "<p>You will no longer receive marketing emails from this sender.</p>",
        ),
        Written::Topic => {
            let linked = link
                .topic_id
                .as_deref()
                .and_then(|id| link.topics.iter().find(|topic| topic.id == id));
            let named = linked.map_or_else(
                || "these emails".to_owned(),
                |topic| format!("{} emails", escape_text(&topic.name)),
            );
            page(
                "You’re unsubscribed",
                &format!(
                    "<p>You will no longer receive {named} from this sender. Their other emails are unchanged.</p>{again}"
                ),
            )
        }
    })
}

/// The write a link's form asks for, in the transaction `link_answer` commits or rolls back.
async fn link_write(
    tx: &mut WriteTx<'_>,
    shared: &SharedState,
    link: &Link,
    form: &LinkForm,
) -> Result<Written, Failure> {
    let workspace = link.workspace_id.as_str();
    match form.preferences {
        Some(Preferences::Save) => {
            record_preferences(tx, workspace, &link.email, &form.shown, &form.on)
                .await
                .map(Written::Saved)
        }
        Some(Preferences::All) => {
            record_unsubscribe(tx, shared, workspace, &link.email, "preferences").await?;
            Ok(Written::Everything)
        }
        None => {
            let source = if form.footer {
                "footer-confirm"
            } else {
                "rfc8058-post"
            };
            // A link from mail with a topic opts out of that topic alone; any other, of all marketing.
            match link.topic_id.as_deref() {
                Some(topic_id) => {
                    record_topic_unsubscribe(tx, shared, workspace, &link.email, topic_id, source)
                        .await?;
                    Ok(Written::Topic)
                }
                None => {
                    record_unsubscribe(tx, shared, workspace, &link.email, source).await?;
                    Ok(Written::Everything)
                }
            }
        }
    }
}

/// `api/src/audience/consent.ts linkContact`: the contact an unsubscribe link names, held FOR UPDATE; made when
/// the address has none, so the opt-out is kept for it. Its risk is what the address says by the lists this
/// process holds (`peekHygieneLists`), else `dead` for an address that bounced elsewhere.
async fn link_contact(
    tx: &mut WriteTx<'_>,
    shared: &SharedState,
    workspace: &str,
    email: &str,
) -> Result<Held, Failure> {
    let email = email_text(email).ok_or_else(|| {
        Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_EMAIL",
            "A valid email address is required.",
        )
    })?;
    let lists = shared.peek_hygiene();
    let risk = classify_address(&email, lists.as_deref());
    tx.query(
        &LINK_CONTACT_INSERT,
        &[&row_id("con"), &workspace, &email, &risk],
    )
    .await
    .map_err(map_db_error)?;
    let rows = tx
        .query(&LINK_CONTACT_LOCK, &[&workspace, &email])
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(|| {
        Failure::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CONSENT_WRITE_FAILED",
            "Unable to persist consent.",
        )
    })?;
    Held::read(row)
}

/// `api/src/audience/consent.ts recordUnsubscribe`: nothing for a contact already unsubscribed, else the opt-out
/// with one time for its record, its event and the contact.
async fn record_unsubscribe(
    tx: &mut WriteTx<'_>,
    shared: &SharedState,
    workspace: &str,
    email: &str,
    source: &str,
) -> Result<(), Failure> {
    let contact = link_contact(tx, shared, workspace, email).await?;
    if contact.consent == "unsubscribed" {
        return Ok(());
    }
    let now = clock::now_iso();
    let decision = Decision {
        source,
        policy_version: None,
        evidence: Some(recipient_evidence(source)),
        occurred_at: &now,
        actor_key_id: None,
    };
    record_consent(
        tx,
        workspace,
        &contact,
        "unsubscribed",
        &decision,
        Some(now.as_str()),
    )
    .await
    .map(|_| ())
}

/// `api/src/audience/consent.ts recordTopicUnsubscribe`: that topic only, archived or not; the contact's marketing
/// consent stays as it is.
async fn record_topic_unsubscribe(
    tx: &mut WriteTx<'_>,
    shared: &SharedState,
    workspace: &str,
    email: &str,
    topic_id: &str,
    source: &str,
) -> Result<(), Failure> {
    let contact = link_contact(tx, shared, workspace, email).await?;
    let evidence = format!(
        "{} The link was about this topic.",
        recipient_evidence(source)
    );
    let now = clock::now_iso();
    let decision = Decision {
        source,
        policy_version: None,
        evidence: Some(evidence.as_str()),
        occurred_at: &now,
        actor_key_id: None,
    };
    let choices = [(topic_id.to_owned(), false)];
    record_topic_choices(tx, workspace, &contact, &choices, &decision, false, true).await
}

/// `api/src/audience/consent.ts recordPreferences`: the preference page's Save, which only ever removes. Of the
/// topics it showed that still reach the person, those left unchecked are recorded as opt-outs. Returns the names
/// of the topics it turned off, or nothing for a person unsubscribed from everything or with no contact.
async fn record_preferences(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    email: &str,
    shown: &[String],
    on: &[String],
) -> Result<Option<Vec<String>>, Failure> {
    let address = js_trim(email).to_lowercase();
    let rows = tx
        .query(&PREFERENCES_CONTACT, &[&workspace, &address])
        .await
        .map_err(map_db_error)?;
    let Some(contact) = rows.first().map(Held::read).transpose()? else {
        return Ok(None);
    };
    if contact.consent != "subscribed" {
        return Ok(None);
    }
    let rows = tx
        .query(&PREFERENCES_TOPICS, &[&workspace, &contact.id])
        .await
        .map_err(map_db_error)?;
    let (mut choices, mut names) = (Vec::new(), Vec::new());
    for row in &rows {
        let id: String = column(row, "id")?;
        let subscribed: bool = column(row, "subscribed")?;
        if subscribed && shown.contains(&id) && !on.contains(&id) {
            names.push(column(row, "name")?);
            choices.push((id, false));
        }
    }
    if !choices.is_empty() {
        let now = clock::now_iso();
        let decision = Decision {
            source: "preferences",
            policy_version: None,
            evidence: Some(recipient_evidence("preferences")),
            occurred_at: &now,
            actor_key_id: None,
        };
        record_topic_choices(tx, workspace, &contact, &choices, &decision, false, false).await?;
    }
    Ok(Some(names))
}

// ---------- shared ----------

/// A statement's `item`.
fn item(row: &Row) -> Result<Value, Failure> {
    column(row, "item")
}

/// A refusal TypeScript throws as an `ApiError`, about `field` when it names one.
fn refusal(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: Option<&'static str>,
) -> Failure {
    let mut failure = Failure::new(status, code, message);
    failure.field = field;
    failure
}

/// `api/src/audience/schemas.ts isContactSizeCheckViolation` (migration 453's checks), about `field`:
/// `properties` for createContact, `contacts` for a batch.
fn contact_error(error: DbError, field: &'static str) -> Failure {
    if error.is_check("audience_contacts_properties_size")
        || error.is_check("audience_contacts_name_length")
    {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
            "Contact properties must total at most 16 KiB of JSON.",
            Some(field),
        );
    }
    map_db_error(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "u_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn text(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap_or_default()
    }

    fn link(body: &[u8]) -> Option<LinkForm> {
        match command(
            ContactsAudienceTarget::UnsubscribeOneClick(TOKEN.to_owned()),
            body,
            None,
            "links.example.com",
        ) {
            Some(Command::UnsubscribeOneClick(form)) => Some(form),
            _ => None,
        }
    }

    #[test]
    fn statements_are_w2cs_distinct_and_name_every_parameter() {
        let all = statements();
        let names: HashSet<&str> = all.iter().map(|statement| statement.name).collect();
        assert_eq!(all.len(), 36);
        assert_eq!(names.len(), all.len());
        assert!(names.iter().all(|name| name.starts_with("write_w2c_")));
        for statement in all {
            let last = statement.params.len();
            for n in 1..=last {
                assert!(
                    statement.sql.contains(&format!("${n}")),
                    "{} ${n}",
                    statement.name
                );
            }
            assert!(
                !statement.sql.contains(&format!("${}", last + 1)),
                "{}",
                statement.name
            );
        }
    }

    #[test]
    fn statements_spell_the_locks_the_acceptance_tests_wait_on() {
        assert!(
            BATCH_UPSERT
                .sql
                .contains("INSERT INTO audience_contacts AS c")
        );
        assert!(
            BATCH_UPSERT
                .sql
                .contains("ON CONFLICT ON CONSTRAINT audience_contacts_email_scope")
        );
        assert!(
            BATCH_MEMBERS
                .sql
                .contains("INSERT INTO audience_list_members")
        );
        assert!(
            PLAN_MEMBERS_REMOVE
                .sql
                .contains("delete from \"audience_list_members\"")
        );
        for locked in [&CONTACT_LOCK, &PLAN_CONTACTS_LOCK] {
            assert!(locked.sql.contains("audience_contacts") && locked.sql.ends_with("FOR UPDATE"));
            assert!(!locked.sql.contains('\n'));
        }
        assert!(
            PLAN_CONTACTS_SHARE
                .sql
                .ends_with("ORDER BY email ASC FOR SHARE")
        );
        assert!(GATE.sql.contains("hygiene_lists") && GATE.sql.contains("_r5c_owned"));
    }

    #[test]
    fn contacts_take_contact_input() {
        assert!(matches!(
            command(
                ContactsAudienceTarget::CreateContact,
                br#"{"email":"  Ada@Example.COM "}"#,
                None,
                "",
            ),
            Some(Command::CreateContact { input, idem: None })
                if input.email == "ada@example.com" && input.name.is_none()
                    && input.properties == "{}" && input.list_ids.is_none()
        ));
        assert!(matches!(
            command(
                ContactsAudienceTarget::CreateContact,
                br#"{"email":"ada@example.com","name":"  ","properties":{"seats":3},"listIds":["lst_b","lst_a","lst_b"]}"#,
                Some("key-1"),
                "",
            ),
            Some(Command::CreateContact { input, idem: Some(idem) })
                if input.name.as_deref() == Some("") && input.properties.contains("\"seats\":3")
                    && input.list_ids.as_deref().is_some_and(|ids| ids.len() == 3)
                    && idem.key == "key-1" && idem.raw["name"] == "  "
        ));
        for refused in [
            &br#"{}"#[..],
            br#"{"email":"ada"}"#,
            br#"{"email":"ada@example"}"#,
            br#"{"email":"ada'@example.com"}"#,
            br#"{"email":"ada@example.com","name":null}"#,
            br#"{"email":"ada@example.com","properties":null}"#,
            br#"{"email":"ada@example.com","properties":{"nested":{}}}"#,
            br#"{"email":"ada@example.com","properties":{"big":12345678901234567890}}"#,
            br#"{"email":"ada@example.com","listIds":[""]}"#,
            br#"{"email":"ada@example.com","extra":1}"#,
            br#"{"email":"ada@example.com","name":"a\u0000b"}"#,
            b"{\"email\":\"ada@example.com\",\"name\":\"\xc2\x85Ada\"}",
            br#"["ada@example.com"]"#,
            br#"{"email":"ada@example.com""#,
        ] {
            assert!(command(ContactsAudienceTarget::CreateContact, refused, None, "").is_none());
        }
        let long = text(&json!({ "email": "ada@example.com", "name": "n".repeat(201) }));
        assert!(command(ContactsAudienceTarget::CreateContact, &long, None, "").is_none());
    }

    #[test]
    fn batches_take_one_to_a_thousand_contacts() {
        assert!(matches!(
            command(
                ContactsAudienceTarget::UpsertContacts,
                br#"{"contacts":[{"email":"b@example.com"},{"email":"A@example.com","listIds":["lst_1"]}]}"#,
                None,
                "",
            ),
            Some(Command::UpsertContacts { contacts })
                if contacts.len() == 2 && contacts[1].email == "a@example.com"
        ));
        for refused in [
            &br#"{"contacts":[]}"#[..],
            br#"{"contacts":[{"email":"nobody"}]}"#,
            br#"{"contacts":{"email":"a@example.com"}}"#,
            br#"{"contacts":[{"email":"a@example.com"}],"listId":"lst_1"}"#,
            br#"{}"#,
        ] {
            assert!(command(ContactsAudienceTarget::UpsertContacts, refused, None, "").is_none());
        }
        let many: Vec<Value> = (0..1001)
            .map(|at| json!({ "email": format!("c{at}@example.com") }))
            .collect();
        let many = text(&json!({ "contacts": many }));
        assert!(command(ContactsAudienceTarget::UpsertContacts, &many, None, "").is_none());
        assert_eq!(
            distinct(&["lst_b".to_owned(), "lst_a".to_owned(), "lst_b".to_owned()]),
            ["lst_b", "lst_a"]
        );
        assert_eq!(
            sorted_unique(vec![
                "lst_b".to_owned(),
                "lst_a".to_owned(),
                "lst_b".to_owned()
            ]),
            ["lst_a", "lst_b"]
        );
    }

    #[test]
    fn consent_takes_consent_input() {
        let target = || ContactsAudienceTarget::UpdateContactConsent("con_1".to_owned());
        assert!(matches!(
            command(target(), br#"{"status":"subscribed"}"#, None, ""),
            Some(Command::UpdateContactConsent(input))
                if input.contact_id == "con_1" && input.subscribed && input.topic_id.is_none()
                    && input.source.is_none() && input.occurred_at.is_none() && !input.confirm_resubscribe
        ));
        assert!(matches!(
            command(
                target(),
                br#"{"status":"unsubscribed","topicId":"top_1","source":" form ","occurredAt":"2020-01-01T00:00:00.5+02:00","confirmResubscribe":true}"#,
                None,
                "",
            ),
            Some(Command::UpdateContactConsent(input))
                if !input.subscribed && input.topic_id.as_deref() == Some("top_1")
                    && input.source.as_deref() == Some("form")
                    && input.occurred_at.as_deref() == Some("2020-01-01T00:00:00.5+02:00")
                    && input.confirm_resubscribe
        ));
        for refused in [
            &br#"{}"#[..],
            br#"{"status":"maybe"}"#,
            br#"{"status":"subscribed","source":"  "}"#,
            br#"{"status":"subscribed","topicId":""}"#,
            br#"{"status":"subscribed","occurredAt":"2020-01-01 00:00:00Z"}"#,
            br#"{"status":"subscribed","occurredAt":"2020-01-01T00:00Z"}"#,
            br#"{"status":"subscribed","occurredAt":"2020-01-01T00:00:00"}"#,
            br#"{"status":"subscribed","occurredAt":"2020-02-30T00:00:00Z"}"#,
            br#"{"status":"subscribed","occurredAt":"2020-01-01T00:00:00+16:00"}"#,
            br#"{"status":"subscribed","occurredAt":"9999-01-01T00:00:00Z"}"#,
            br#"{"status":"subscribed","confirmResubscribe":"yes"}"#,
            br#"{"status":"subscribed","extra":true}"#,
        ] {
            assert!(command(target(), refused, None, "").is_none());
        }
        assert!(offset_datetime("2020-01-01T00:00:00Z"));
        assert!(offset_datetime("2020-01-01T23:59:59.123456-15:59"));
        assert!(!offset_datetime("2020-01-01T00:00:00.1234567Z"));
        assert!(!offset_datetime("2020-01-01T00:00:00+0200"));
    }

    #[test]
    fn plans_are_applied_by_id() {
        assert!(matches!(
            command(
                ContactsAudienceTarget::ApplyAudiencePlan,
                br#"{"planId":"aqp_0123456789abcdef0123456789abcdef","evidence":" Opted in "}"#,
                None,
                "",
            ),
            Some(Command::ApplyAudiencePlan { plan_id, confirm_resubscribe: false, evidence })
                if plan_id == "aqp_0123456789abcdef0123456789abcdef"
                    && evidence.as_deref() == Some("Opted in")
        ));
        for refused in [
            &br#"{}"#[..],
            br#"{"planId":"aqp_0123456789ABCDEF0123456789abcdef"}"#,
            br#"{"planId":"aqp_0123"}"#,
            br#"{"planId":"aqp_0123456789abcdef0123456789abcdef","evidence":"  "}"#,
            br#"{"planId":"aqp_0123456789abcdef0123456789abcdef","confirmResubscribe":null}"#,
            br#"{"planId":"aqp_0123456789abcdef0123456789abcdef","statement":"x"}"#,
        ] {
            assert!(
                command(ContactsAudienceTarget::ApplyAudiencePlan, refused, None, "").is_none()
            );
        }
    }

    #[test]
    fn link_forms_are_read_as_hono_reads_them() {
        assert!(matches!(
            link(b""),
            Some(form) if form.preferences.is_none() && !form.footer && form.shown.is_empty()
                && form.host == "links.example.com" && form.token == TOKEN
        ));
        assert!(matches!(link(b"List-Unsubscribe=One-Click"), Some(form) if !form.footer));
        assert!(matches!(link(b"confirm=footer"), Some(form) if form.footer));
        assert!(matches!(link(b"confirm=footer&confirm=footer"), Some(form) if !form.footer));
        assert!(matches!(
            link(b"preferences=save&shown=top%5F1&shown=top_2&topic=top_1&&x"),
            Some(form) if form.preferences == Some(Preferences::Save)
                && form.shown == ["top_1", "top_2"] && form.on == ["top_1"]
        ));
        assert!(matches!(
            link(b"preferences=all"),
            Some(form) if form.preferences == Some(Preferences::All)
        ));
        assert!(matches!(
            link(b"preferences=save&preferences=all"),
            Some(form) if form.preferences.is_none()
        ));
        assert!(matches!(link(b"shown=a+b%20c"), Some(form) if form.shown == ["a b c"]));
        assert!(link(b"shown=%zz").is_none());
        assert!(link(b"shown=%f").is_none());
        assert!(link(b"shown=%ff").is_none());
        for token in [
            "u_123",
            "x_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            let target = ContactsAudienceTarget::UnsubscribeOneClick(token.to_owned());
            assert!(command(target, b"", None, "links.example.com").is_none());
        }
    }

    #[test]
    fn addresses_are_classified_by_the_rules_and_the_lists() {
        let lists = HygieneLists::new(
            "v1".to_owned(),
            "mailinator.com\nz.temp".to_owned(),
            HashSet::new(),
        );
        assert_eq!(classify_address("ada@example.com", Some(&lists)), None);
        assert_eq!(
            classify_address("ada@gmial.com", Some(&lists)),
            Some("typo_domain")
        );
        assert_eq!(
            classify_address("ada@sub.mailinator.com", Some(&lists)),
            Some("disposable")
        );
        assert_eq!(
            classify_address("noreply+x@example.com", Some(&lists)),
            Some("role")
        );
        // The floor is for a process without lists: with them, only what they name is disposable.
        assert_eq!(classify_address("ada@yopmail.com", Some(&lists)), None);
        assert_eq!(
            classify_address("ada@yopmail.com", None),
            Some("disposable")
        );
        assert_eq!(classify_address("abuse@example.com", None), Some("role"));
        assert_eq!(domain_of("ada@example.com"), "example.com");
        assert_eq!(combined_risk(None, false), None);
        assert_eq!(combined_risk(None, true), Some("no_mail_domain"));
        assert_eq!(combined_risk(Some("role"), true), Some("no_mail_domain"));
        assert_eq!(combined_risk(Some("role"), false), Some("role"));
        assert_eq!(combined_risk(Some("disposable"), true), Some("disposable"));
        assert_eq!(
            email_text(" Ada@Example.com\n").as_deref(),
            Some("ada@example.com")
        );
        assert_eq!(email_text("ada.@example.com"), None);
        assert_eq!(ROLES.len(), 18);
        assert_eq!(PUBLIC_MAILBOXES.len(), 75);
    }

    #[test]
    fn plan_keys_and_times_read_as_typescript_reads_them() {
        let set = json!({ "properties": {}, "name": null, "consent": "subscribed" });
        assert_eq!(
            set.as_object().map(js_keys),
            Some(vec!["name", "consent", "properties"])
        );
        let properties = json!({ "plan": 1, "10": 1, "b": 1, "2": 1, "01": 1, "aa": 1 });
        assert_eq!(
            properties.as_object().map(js_keys),
            Some(vec!["2", "10", "b", "01", "aa", "plan"])
        );
        assert!(same_instant(
            "2026-12-18 10:11:12.123456+00",
            "2026-12-18 10:11:12.123456+00"
        ));
        assert!(same_instant(
            "2026-12-18 10:11:12.123456+00",
            "2026-12-18 12:11:12.123456+02"
        ));
        assert!(!same_instant(
            "2026-12-18 10:11:12.123456+00",
            "2026-12-18 10:11:12.123457+00"
        ));
        assert!(!same_instant(
            "2026-12-18 10:11:12.12+00",
            "2026-12-18 10:11:12+00"
        ));
        assert!(same_instant(
            "2026-12-18 10:11:12.5+00",
            "2026-12-18 10:11:12.500000+00"
        ));
    }

    #[test]
    fn recipient_pages_say_what_the_record_says() {
        assert!(recipient_evidence("rfc8058-post").starts_with("POST request"));
        assert!(recipient_evidence("footer-confirm").starts_with("Footer confirmation"));
        assert!(recipient_evidence("preferences").starts_with("Preference page"));
        let event =
            subscription_event("cns_1", "ws_1", "now", "con_1", "unsubscribed", "api", None);
        assert_eq!(event["data"].get("topicId"), None);
        assert_eq!(event["region"], Value::Null);
        let event = subscription_event(
            "cns_1",
            "ws_1",
            "now",
            "con_1",
            "unsubscribed",
            "api",
            Some("top_1"),
        );
        assert_eq!(event["data"]["topicId"], "top_1");
    }
}
