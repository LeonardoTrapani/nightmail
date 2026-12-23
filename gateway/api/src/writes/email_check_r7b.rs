//! Milestone R7b: offline advisory sendability check (1 read-only POST, SQL prefix `write_r7b_`).
//!
//! - `checkEmail` (`POST /v1/emails/check`): `api/src/sending/routes.ts:34-54`,
//!   `api/src/campaigns/views.ts:406-424`, `api/src/sending/sendability/{check,context,schema}.ts`,
//!   `api/src/screening/classifier.ts`, `api/src/screening/screened-html.ts`,
//!   `api/src/standing/deliverability.ts`, `api/src/domains/dmarc.ts`, and `api/src/sending/limits.ts`.
//!
//! Zero DNS lookups, zero asset fetches, zero paid screening, zero network calls.
//! Any request shape or stored-row edge case that could diverge from TypeScript returns `None` from
//! `prepare` (no DB call) or `Read::Unowned` via `read_statement_gated!` (uncharged and untouched).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{Json, ToSql, Type};
use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory};
use url::Url;

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, column, key_columns};
use crate::emails::{Outcome, Read};
#[cfg(test)]
use crate::html::parse_document;
use crate::html::{check_budget_now, with_budget};
use crate::html_screen::{
    HTML_MAX_BYTES, HtmlStats, HtmlSupport, ReadHtml, inspect_html_supported, js_round, js_trim,
    jsws, read_html, screen_text_signals, screened_html_stats, u16len,
};
#[cfg(test)]
use crate::html_screen::{MAX_RULES, MAX_SHEET_BYTES, nth_matches, parse_stylesheet_rules};
use crate::reads::audience_campaigns::js_number;
use crate::reads::not_found;
use crate::reads::previews_r6b::{self, campaign_footer, content_refused, draft_refused};
use crate::reads::storage_r6a::blocked_extension;
use crate::respond::{Details, Failure, SEND_EMAIL_ON, SENT_MAIL_READ};
use crate::writes::email_preview_r7::{self, Issue, PreviewErr, client_name};
use crate::writes::rules_domain_r6b::placement_root;
use crate::writes::{
    AuditMeta, EmailCheckR7bTarget, is_ascii_sender_display_name, is_valid_mail_address,
};
#[cfg(test)]
use std::rc::Rc;

const LIMIT_MESSAGE: &str =
    "Simplify the HTML to fit the offline checker’s byte, tree and style budgets.";
const HTML_LINT_MAX_BYTES: usize = HTML_MAX_BYTES;
const DRAFT_BODY_MAX_U16: usize = 512 * 1024;
const DRAFT_ATTACHMENT_MAX_BYTES: u64 = 40 * 1024 * 1024;
const ENCODED_MIME_LIMIT_BYTES: u64 = 40_000_000;
const GMAIL_CLIP_BYTES: usize = 102_400;
const DMARC_MAX_AGE_MS: f64 = 48.0 * 3_600_000.0;
const DAY_MS: i64 = 86_400_000;
const NEW_DOMAIN_DAYS: i64 = 14;
const HARD_BOUNCE_SERIOUS: f64 = 0.02;
const COMPLAINT_SERIOUS: f64 = 0.001;
const MIN_RATE_EVENTS: i64 = 2;
const REGEX_SIZE_LIMIT: usize = 1 << 20;

const SHORTENERS: [&str; 19] = [
    "bit.ly",
    "bitly.com",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rb.gy",
    "bl.ink",
    "s.id",
    "t.ly",
    "lnkd.in",
    "shorte.st",
    "adf.ly",
];

/// Litmus October 2026 open shares (`check.ts:22-24`), indexed by `email_preview_r7::CLIENTS`.
const CLIENT_SHARES: [f64; 14] = [
    17.02 / 5.0, // 0: gmail-web
    17.02 / 5.0, // 1: gmail-ios
    17.02 / 5.0, // 2: gmail-android
    17.02 / 5.0, // 3: gmail-ios-non-google
    17.02 / 5.0, // 4: gmail-android-non-google
    75.84 / 2.0, // 5: apple-mail-macos
    75.84 / 2.0, // 6: apple-mail-ios
    0.31,        // 7: outlook-web
    3.49 / 3.0,  // 8: outlook-new-windows
    3.49 / 3.0,  // 9: outlook-mac
    3.49 / 3.0,  // 10: outlook-classic-windows
    2.25 / 2.0,  // 11: yahoo-web
    2.25 / 2.0,  // 12: aol-web
    0.01,        // 13: samsung-email
];

const CATEGORIES: [(&str, u32, &str); 6] = [
    ("authentication", 20, "domain"),
    ("content", 33, "message"),
    ("headers", 15, "message"),
    ("size", 12, "message"),
    ("rendering", 5, "message"),
    ("reputation", 15, "sending"),
];

const CAT_AUTH: usize = 0;
const CAT_CONTENT: usize = 1;
const CAT_HEADERS: usize = 2;
const CAT_SIZE: usize = 3;
const CAT_RENDERING: usize = 4;
const CAT_REPUTATION: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stream {
    Transactional,
    Marketing,
}

#[derive(Clone, Debug)]
struct Attachment {
    filename: String,
    content_type: String,
    size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DateHeader {
    Valid(i64),
    Invalid,
}

#[derive(Debug)]
pub(crate) struct Draft {
    from: String,
    from_domain: String,
    from_name: Option<String>,
    subject: String,
    html: Option<String>,
    text: Option<String>,
    stream: Stream,
    headers: HashMap<String, String>,
    date_header: Option<DateHeader>,
    attachments: Vec<Attachment>,
}

/// Prepared `checkEmail` command.
#[derive(Debug)]
pub(crate) enum Command {
    Draft(Box<Draft>),
    Email { id: String },
    Campaign { id: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Draft,
    Email,
    Campaign,
}

#[derive(Debug, Default)]
struct CheckContext {
    domain: Option<DomainCtx>,
    standing: Option<StandingCtx>,
    screen_limit_bytes: usize,
}

#[derive(Debug)]
struct DomainCtx {
    id: Option<String>,
    verified: bool,
    dkim: Option<bool>,
    mail_from: Option<bool>,
    spf: Option<bool>,
    from_spf: Option<bool>,
    dmarc: Option<String>,
    rua: Option<bool>,
    age_days: Option<i64>,
    pool: Option<String>,
}

#[derive(Debug)]
struct StandingCtx {
    score: Option<f64>,
    warmup: bool,
    accepted: i64,
    bounced: i64,
    complained: i64,
    daily: Option<i64>,
}

struct CheckMail<'a> {
    from: &'a str,
    from_name: Option<&'a str>,
    subject: &'a str,
    html: &'a str,
    html_over_limit: bool,
    text: &'a str,
    stream: Stream,
    headers: &'a HashMap<String, String>,
    date_header: Option<DateHeader>,
    tracking: bool,
    generated_unsubscribe: bool,
    postal_address: Option<bool>,
    recipient_count: Option<i64>,
    attachments: &'a [Attachment],
}

// ===================================================================================================================
// SQL macros and statements (prefix `write_r7b_`)
// ===================================================================================================================

macro_rules! r7b_auth_ok {
    () => {
        "NOT credential.ended AND budget.used <= credential.max_requests AND credential.grant_id IS NULL AND credential.sender_id IS NULL"
    };
}

macro_rules! r7b_has_read {
    () => {
        "(credential.permissions ? 'manage' OR credential.permissions ? 'read')"
    };
}

/// Reverse-domain C-collation prefix check on a bare domain expression `$dom` against `credential.domains`.
macro_rules! r7b_domain_allowed {
    ($dom:expr) => {
        concat!(
            "(jsonb_array_length(credential.domains) = 0 OR EXISTS (SELECT FROM jsonb_array_elements_text(credential.domains) sd(name) WHERE (reverse(lower(",
            $dom,
            ")) || '.') COLLATE \"C\" >= reverse(lower(sd.name)) || '.' AND (reverse(lower(",
            $dom,
            ")) || '.') COLLATE \"C\" < reverse(lower(sd.name)) || '/'))"
        )
    };
}

macro_rules! r7b_mail_where {
    () => {
        r#"(e.workspace_id = credential.workspace_id AND (jsonb_array_length(credential.domains) = 0 OR (EXISTS (SELECT FROM jsonb_array_elements_text(credential.domains) sd(name) WHERE (reverse(lower(split_part(e.from_address, '@', 2))) || '.') COLLATE "C" >= reverse(lower(sd.name)) || '.' AND (reverse(lower(split_part(e.from_address, '@', 2))) || '.') COLLATE "C" < reverse(lower(sd.name)) || '/') AND e.campaign_id IS NULL AND e.snapshot->'testCampaignId' = 'null'::jsonb)) AND ((jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage') OR NOT (e.snapshot @> '{"mailbox":true}'::jsonb OR EXISTS (SELECT FROM mail_messages mm WHERE mm.workspace_id = e.workspace_id AND mm.sending_email_id = e.id))))"#
    };
}

macro_rules! r7b_campaign_where {
    () => {
        r#"(c.workspace_id = credential.workspace_id AND (jsonb_array_length(credential.domains) = 0 OR (EXISTS (SELECT FROM jsonb_array_elements_text(credential.domains) sd(name) WHERE (reverse(lower(split_part(c.draft->>'from', '@', 2))) || '.') COLLATE "C" >= reverse(lower(sd.name)) || '.' AND (reverse(lower(split_part(c.draft->>'from', '@', 2))) || '.') COLLATE "C" < reverse(lower(sd.name)) || '/') AND c.state = 'draft' AND c.review_id IS NULL AND c.draft->'audience' = '{}'::jsonb)))"#
    };
}

macro_rules! r7b_scoped_attachment {
    ($alias:literal) => {
        concat!(
            "(CASE WHEN jsonb_array_length(credential.domains) > 0 THEN (",
            $alias,
            r#".uploaded_by = credential.id OR EXISTS (SELECT FROM sending_attachment_links al JOIN sending_emails se ON se.workspace_id = al.workspace_id AND se.id = al.owner_id WHERE al.workspace_id = "#,
            $alias,
            r#".workspace_id AND al.attachment_id = "#,
            $alias,
            r#".id AND al.owner_type = 'email' AND se.campaign_id IS NULL AND se.snapshot->'testCampaignId' = 'null'::jsonb AND NOT (se.snapshot @> '{"mailbox":true}'::jsonb OR EXISTS (SELECT FROM mail_messages mm WHERE mm.workspace_id = se.workspace_id AND mm.sending_email_id = se.id)) AND EXISTS (SELECT FROM jsonb_array_elements_text(credential.domains) sd(name) WHERE (reverse(lower(split_part(se.from_address, '@', 2))) || '.') COLLATE "C" >= reverse(lower(sd.name)) || '.' AND (reverse(lower(split_part(se.from_address, '@', 2))) || '.') COLLATE "C" < reverse(lower(sd.name)) || '/'))) WHEN credential.permissions ? 'manage' THEN true ELSE ("#,
            $alias,
            r#".uploaded_by = credential.id OR NOT EXISTS (SELECT FROM sending_attachment_links al WHERE al.workspace_id = "#,
            $alias,
            r#".workspace_id AND al.attachment_id = "#,
            $alias,
            r#".id AND (al.owner_type = 'mailbox' OR (al.owner_type = 'email' AND EXISTS (SELECT FROM sending_emails se WHERE se.workspace_id = al.workspace_id AND se.id = al.owner_id AND (se.snapshot @> '{"mailbox":true}'::jsonb OR EXISTS (SELECT FROM mail_messages mm WHERE mm.workspace_id = se.workspace_id AND mm.sending_email_id = se.id)))))) OR EXISTS (SELECT FROM sending_attachment_links al WHERE al.workspace_id = "#,
            $alias,
            r#".workspace_id AND al.attachment_id = "#,
            $alias,
            r#".id AND (al.owner_type IN ('campaign', 'review') OR (al.owner_type = 'email' AND EXISTS (SELECT FROM sending_emails se WHERE se.workspace_id = al.workspace_id AND se.id = al.owner_id AND NOT (se.snapshot @> '{"mailbox":true}'::jsonb OR EXISTS (SELECT FROM mail_messages mm WHERE mm.workspace_id = se.workspace_id AND mm.sending_email_id = se.id))))))) END)"#
        )
    };
}

macro_rules! r7b_file_list {
    ($files:literal) => {
        concat!(
            "(CASE WHEN jsonb_typeof(",
            $files,
            ") = 'array' THEN ",
            $files,
            " ELSE '[]'::jsonb END)"
        )
    };
}

macro_rules! r7b_files_refused {
    ($files:literal) => {
        concat!(
            "(coalesce(jsonb_typeof(",
            $files,
            "), 'null') <> 'array' OR EXISTS (SELECT 1 FROM jsonb_array_elements(",
            r7b_file_list!($files),
            ") e_att(v) WHERE jsonb_typeof(e_att.v) <> 'string') OR (SELECT count(*) <> count(DISTINCT i.id) FROM jsonb_array_elements_text(",
            r7b_file_list!($files),
            ") i(id)) OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(",
            r7b_file_list!($files),
            ") i(id) WHERE NOT EXISTS (SELECT 1 FROM sending_attachments a WHERE a.workspace_id = credential.workspace_id AND a.id = i.id AND ",
            r7b_scoped_attachment!("a"),
            ")) OR (SELECT coalesce(sum(a.size), 0) > 26214400 OR count(*) FILTER (WHERE coalesce(a.content_id, '') <> '') <> count(DISTINCT a.content_id) FILTER (WHERE coalesce(a.content_id, '') <> '') FROM sending_attachments a WHERE a.workspace_id = credential.workspace_id AND a.id IN (SELECT jsonb_array_elements_text(",
            r7b_file_list!($files),
            ")) AND ",
            r7b_scoped_attachment!("a"),
            "))"
        )
    };
}

macro_rules! r7b_attachments_json {
    ($files:literal) => {
        concat!(
            "coalesce((SELECT jsonb_agg(jsonb_build_object('filename', a.filename, 'contentType', a.content_type, 'size', a.size) ORDER BY a.id) FROM sending_attachments a WHERE a.workspace_id = credential.workspace_id AND ",
            r7b_scoped_attachment!("a"),
            " AND a.id IN (SELECT jsonb_array_elements_text(",
            r7b_file_list!($files),
            "))), '[]'::jsonb)"
        )
    };
}

macro_rules! r7b_probation_reason {
    ($wid:expr) => {
        concat!(
            "nullif(coalesce((SELECT CASE WHEN st_p.phase <> 'graded' THEN 'evaluation' WHEN st_p.growth_until > now() THEN 'growth' WHEN st_p.daily_limit IS NOT NULL OR st_p.step NOT IN ('ok', 'notice') THEN 'standing' ELSE '' END FROM sender_standing st_p WHERE st_p.workspace_id = ",
            $wid,
            "), 'evaluation'), '')"
        )
    };
}

macro_rules! r7b_domain_probation {
    ($dom:expr) => {
        concat!(
            "EXISTS (SELECT 1 FROM domain_claims dc_p LEFT JOIN domain_sending_bindings db_p ON (db_p.workspace_id, db_p.name) = (dc_p.workspace_id, dc_p.name) LEFT JOIN provider_connections pc_p ON pc_p.id = dc_p.connection_id LEFT JOIN provider_pool_regions pr_p ON pr_p.region = db_p.region WHERE dc_p.workspace_id = credential.workspace_id AND dc_p.name = ",
            $dom,
            " AND pc_p.kind = 'shared' AND coalesce(pr_p.pool_tier, 'probation') = 'probation' AND ",
            r7b_probation_reason!("dc_p.workspace_id"),
            " IS NOT NULL)"
        )
    };
}

macro_rules! r7b_domain_json {
    ($dom:expr) => {
        concat!(
            "(SELECT to_jsonb(d) FROM (SELECT b.domain_id AS id, c.identity, c.sending_state AS state, (s.signals->>'ageDays')::int + floor(extract(epoch FROM now() - s.started_at) / 86400)::int AS age, CASE WHEN s.started_at > now() - interval '48 hours' THEN (s.signals #>> '{exact,spf}')::boolean END AS from_spf, CASE WHEN pc.kind = 'shared' THEN coalesce(p.pool_tier, 'probation') END AS pool FROM domain_claims c LEFT JOIN domain_sending_bindings b ON (b.workspace_id, b.name) = (c.workspace_id, c.name) LEFT JOIN domain_placement_shadow s ON s.domain_id = b.domain_id LEFT JOIN provider_connections pc ON pc.id = c.connection_id LEFT JOIN provider_pool_regions p ON p.region = b.region WHERE c.workspace_id = credential.workspace_id AND c.name = ",
            $dom,
            " LIMIT 1) d)"
        )
    };
}

macro_rules! r7b_has_shared {
    () => {
        "($5::bool AND EXISTS (SELECT 1 FROM provider_connections pc_s WHERE pc_s.workspace_id = credential.workspace_id AND pc_s.kind = 'shared'))"
    };
}

macro_rules! r7b_standing_json {
    () => {
        concat!(
            "CASE WHEN $5::bool AND jsonb_array_length(credential.domains) = 0 THEN (SELECT to_jsonb(s) FROM (SELECT st.score::text AS score, st.phase, mail.accepted, mail.bounced, mail.complained, (SELECT allowance FROM hosted_allowance_read(credential.workspace_id, 0, 0, ",
            "500, NULL, NULL, $6::text::numeric)) AS allowance FROM provider_connections pc LEFT JOIN sender_standing st ON st.workspace_id = pc.workspace_id CROSS JOIN LATERAL (SELECT coalesce(sum(accepted), 0)::int AS accepted, coalesce(sum(bounced), 0)::int AS bounced, coalesce(sum(complained), 0)::int AS complained FROM sender_score_daily WHERE workspace_id = pc.workspace_id AND day > (now() AT TIME ZONE 'UTC')::date - 7) mail WHERE pc.workspace_id = credential.workspace_id AND pc.kind = 'shared' LIMIT 1) s) ELSE NULL::jsonb END"
        )
    };
}

/// True when the non-shared unrestricted standing fallback (`loadStanding` + `scoreView`) would read
/// non-empty state (`sender_standing` or a non-simulated email in the last 30 UTC days).
macro_rules! r7b_standing_refused {
    () => {
        concat!(
            "(jsonb_array_length(credential.domains) = 0 AND NOT ",
            r7b_has_shared!(),
            " AND (EXISTS (SELECT 1 FROM sender_standing ss WHERE ss.workspace_id = credential.workspace_id) OR EXISTS (SELECT 1 FROM sending_emails se WHERE se.workspace_id = credential.workspace_id AND NOT se.simulated AND se.created_at >= date_trunc('day', now(), 'UTC') - interval '29 days')))"
        )
    };
}

/// True when a matched `sending_emails e` row must pass through to TypeScript uncharged.
macro_rules! r7b_email_row_refused {
    () => {
        concat!(
            r#"(e.from_address ~ '[<>]' OR position('@' in e.from_address) = 0
            OR coalesce(octet_length(e.snapshot::text), 0) > 1048576
            OR jsonb_typeof(e.snapshot) <> 'object'
            OR coalesce(e.snapshot->'sealed', 'false'::jsonb) NOT IN ('false'::jsonb, 'null'::jsonb)
            OR coalesce(e.snapshot->'deferredCampaign', 'false'::jsonb) NOT IN ('false'::jsonb, 'null'::jsonb)
            OR e.campaign_id IS NOT NULL
            OR coalesce(e.snapshot->'mailbox', 'false'::jsonb) NOT IN ('false'::jsonb, 'null'::jsonb)
            OR coalesce(jsonb_typeof(e.snapshot->'subject'), '') <> 'string'
            OR coalesce(jsonb_typeof(e.snapshot->'html'), 'null') NOT IN ('string', 'null')
            OR coalesce(jsonb_typeof(e.snapshot->'text'), 'null') NOT IN ('string', 'null')
            OR coalesce(jsonb_typeof(e.snapshot->'raw'), 'null') NOT IN ('string', 'null')
            OR coalesce(jsonb_typeof(e.snapshot->'mime'), 'null') NOT IN ('string', 'null')
            OR coalesce(jsonb_typeof(e.snapshot->'fromName'), 'null') NOT IN ('string', 'null')
            OR coalesce(jsonb_typeof(e.snapshot->'previewText'), 'null') NOT IN ('string', 'null')
            OR coalesce(jsonb_typeof(e.snapshot->'kind'), 'null') NOT IN ('string', 'null')
            OR coalesce(e.snapshot->>'kind', 'transactional') NOT IN ('transactional', 'marketing')
            OR coalesce(jsonb_typeof(e.snapshot->'tracking'), 'null') NOT IN ('boolean', 'null')
            OR coalesce(jsonb_typeof(e.snapshot->'requiredNotice'), 'null') NOT IN ('boolean', 'null')
            OR coalesce(jsonb_typeof(e.snapshot->'headers'), 'null') NOT IN ('array', 'null')
            OR EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.snapshot->'headers') = 'array' THEN e.snapshot->'headers' ELSE '[]'::jsonb END) AS h(item)
              WHERE jsonb_typeof(h.item) <> 'object'
                OR coalesce(jsonb_typeof(h.item->'Name'), '') <> 'string'
                OR coalesce(jsonb_typeof(h.item->'Value'), '') <> 'string'
                OR lower(h.item->>'Name') = 'date')
            OR coalesce(jsonb_typeof(e.snapshot->'replyTo'), 'null') NOT IN ('array', 'null')
            OR (coalesce(jsonb_typeof(e.snapshot->'replyTo'), '') = 'array' AND jsonb_array_length(e.snapshot->'replyTo') > 0 AND coalesce(jsonb_typeof(e.snapshot->'replyTo'->0), '') <> 'string')
            OR coalesce(jsonb_typeof(e.snapshot->'attachments'), '') <> 'array'
            OR EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.snapshot->'attachments') = 'array' THEN e.snapshot->'attachments' ELSE '[]'::jsonb END) AS e_a(item) WHERE jsonb_typeof(e_a.item) <> 'string')
            OR coalesce(jsonb_typeof(e.snapshot->'template'), 'null') NOT IN ('object', 'null')
            OR (coalesce(jsonb_typeof(e.snapshot->'template'), '') = 'object' AND (
              (coalesce(jsonb_typeof(e.snapshot->'template'->'render'), 'null') <> 'null' AND coalesce(e.snapshot->'template'->'render' IN ('"direct"'::jsonb, '"ses"'::jsonb, '"simulated"'::jsonb), false) IS NOT TRUE)
              OR coalesce(jsonb_typeof(e.snapshot->'template'->'name'), 'null') NOT IN ('string', 'null')))
            OR ((coalesce(e.snapshot->>'html', '') <> '' OR coalesce(e.snapshot->>'text', '') <> '') AND (
              coalesce(octet_length(e.snapshot->>'html'), 0) > 262144
              OR "#,
            r7b_files_refused!("e.snapshot->'attachments'"),
            "\n              OR (coalesce(e.snapshot->>'html', '') <> '' AND ",
            r7b_domain_probation!("lower(split_part(e.from_address, '@', 2))"),
            ")\n              OR ",
            r7b_standing_refused!(),
            "\n            )))"
        )
    };
}

macro_rules! r7b_email_postal {
    () => {
        "CASE WHEN e.snapshot->>'kind' = 'marketing' AND NOT coalesce(e.snapshot->'requiredNotice' = 'true'::jsonb, false) THEN CASE WHEN $5::bool THEN coalesce((SELECT w.postal_address FROM workspaces w WHERE w.id = credential.workspace_id), '') <> '' ELSE coalesce((SELECT o.postal_address FROM operation_settings o WHERE o.workspace_id = credential.workspace_id), '') <> '' END ELSE NULL::bool END"
    };
}

/// `$4` from_domain (lowercase), `$5` multi_tenant.
const DRAFT_PROBE_PARAMS: &[Type] = crate::reads::auth_params!(Type::TEXT, Type::BOOL);

/// Non-charging authentication and eligibility probe for drafts carrying non-empty HTML within
/// `HTML_LINT_MAX_BYTES`. `gate` is always `false` so `api_request_budgets` and `last_used_at`
/// stay untouched; unknown, revoked, and expired keys still return 401 before any HTML parse,
/// while sender-bound, approval-backed, unauthorized, out-of-scope, probation, standing-refused,
/// or exhausted keys yield `allow_parse = false` and pass through uncharged.
static CHECK_DRAFT_PROBE: Statement = crate::reads::read_statement_gated!(
    "write_r7b_check_draft_probe",
    DRAFT_PROBE_PARAMS,
    "false",
    "SELECT coalesce((NOT credential.ended AND credential.grant_id IS NULL AND credential.sender_id IS NULL AND ",
    r7b_has_read!(),
    " AND ",
    r7b_domain_allowed!("$4::text"),
    " AND NOT ",
    r7b_domain_probation!("$4::text"),
    " AND NOT ",
    r7b_standing_refused!(),
    " AND coalesce((SELECT b.used FROM api_request_budgets b WHERE b.workspace_id = credential.workspace_id AND b.key_id = credential.id AND b.window_start = date_trunc('minute', now())), 0) < credential.max_requests), false) AS allow_parse"
);

/// `$4` from_domain (lowercase), `$5` multi_tenant, `$6` headroom_percent (nullable text), `$7` has_html.
const DRAFT_PARAMS: &[Type] =
    crate::reads::auth_params!(Type::TEXT, Type::BOOL, Type::TEXT, Type::BOOL);

static CHECK_DRAFT: Statement = crate::reads::read_statement_gated!(
    "write_r7b_check_draft",
    DRAFT_PARAMS,
    concat!(
        "NOT ",
        r7b_has_read!(),
        " OR NOT ",
        r7b_domain_allowed!("$4::text"),
        " OR (NOT ($7::bool AND ",
        r7b_domain_probation!("$4::text"),
        ") AND NOT ",
        r7b_standing_refused!(),
        ")"
    ),
    "SELECT ",
    r7b_domain_json!("$4::text"),
    " AS domain, ",
    r7b_standing_json!(),
    " AS standing WHERE ",
    r7b_auth_ok!(),
    " AND ",
    r7b_has_read!(),
    " AND ",
    r7b_domain_allowed!("$4::text")
);

/// `$4` email_id, `$5` multi_tenant, `$6` headroom_percent (nullable text).
const EMAIL_PROBE_PARAMS: &[Type] = crate::reads::auth_params!(Type::TEXT, Type::BOOL, Type::TEXT);

/// Single-round-trip path for `emailId` when the key lacks read permission, the email is missing,
/// or the email has no retained HTML; otherwise leaves the key uncharged and peeks `html` + SHA-256
/// (only when within budget and passing every SQL gate) so Rust can verify no non-doctype HTML
/// parse errors before charging via `CHECK_EMAIL`.
static CHECK_EMAIL_PROBE: Statement = crate::reads::read_statement_gated!(
    "write_r7b_check_email_probe",
    EMAIL_PROBE_PARAMS,
    concat!(
        "NOT ",
        r7b_has_read!(),
        " OR NOT EXISTS (SELECT 1 FROM sending_emails e WHERE e.id = $4::text AND ",
        r7b_mail_where!(),
        ") OR EXISTS (SELECT 1 FROM sending_emails e WHERE e.id = $4::text AND ",
        r7b_mail_where!(),
        " AND NOT coalesce(",
        r7b_email_row_refused!(),
        ", false)",
        " AND coalesce(e.snapshot->>'html', '') = '')"
    ),
    "SELECT e.id AS email_id, e.from_address, ",
    "CASE WHEN NOT gate.ok AND ",
    r7b_has_read!(),
    " AND NOT credential.ended AND credential.grant_id IS NULL AND credential.sender_id IS NULL AND NOT coalesce(",
    r7b_email_row_refused!(),
    ", false)",
    " AND coalesce(e.snapshot->>'html', '') <> '' AND coalesce((SELECT b.used FROM api_request_budgets b WHERE b.workspace_id = credential.workspace_id AND b.key_id = credential.id AND b.window_start = date_trunc('minute', now())), 0) < credential.max_requests THEN e.snapshot->>'html' ELSE NULL::text END AS peek_html, ",
    "CASE WHEN NOT gate.ok AND ",
    r7b_has_read!(),
    " AND NOT credential.ended AND credential.grant_id IS NULL AND credential.sender_id IS NULL AND NOT coalesce(",
    r7b_email_row_refused!(),
    ", false)",
    " AND coalesce(e.snapshot->>'html', '') <> '' AND coalesce((SELECT b.used FROM api_request_budgets b WHERE b.workspace_id = credential.workspace_id AND b.key_id = credential.id AND b.window_start = date_trunc('minute', now())), 0) < credential.max_requests THEN encode(sha256(convert_to(e.snapshot->>'html', 'UTF8')), 'hex') ELSE NULL::text END AS peek_sha, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " THEN e.snapshot->>'subject' END AS subject, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " THEN e.snapshot->>'text' END AS text_body, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " THEN e.snapshot->>'fromName' END AS from_name, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " THEN e.snapshot->>'kind' END AS kind, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " THEN coalesce(e.snapshot->'tracking' = 'true'::jsonb, false) END AS tracking, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " THEN coalesce(e.snapshot->'requiredNotice' = 'true'::jsonb, false) END AS required_notice, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " THEN e.snapshot->'headers' END AS headers_json, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " THEN e.snapshot->'replyTo'->>0 END AS reply_to, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " THEN ",
    r7b_email_postal!(),
    " END AS has_postal, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " THEN ",
    r7b_attachments_json!("e.snapshot->'attachments'"),
    " END AS attachments_json, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " AND coalesce(e.snapshot->>'text', '') <> '' THEN ",
    r7b_domain_json!("lower(split_part(e.from_address, '@', 2))"),
    " END AS domain, ",
    "CASE WHEN ",
    r7b_auth_ok!(),
    " AND coalesce(e.snapshot->>'text', '') <> '' THEN ",
    r7b_standing_json!(),
    " END AS standing ",
    "FROM sending_emails e WHERE ",
    r7b_has_read!(),
    " AND e.id = $4::text AND ",
    r7b_mail_where!(),
    " LIMIT 1"
);

/// `$4` email_id, `$5` multi_tenant, `$6` headroom_percent (nullable text), `$7` expected HTML SHA-256 hex, `$8` expected manage bit.
const EMAIL_PARAMS: &[Type] =
    crate::reads::auth_params!(Type::TEXT, Type::BOOL, Type::TEXT, Type::TEXT, Type::BOOL);

/// Charging read for `emailId` with verified HTML (SHA-256 and manage bit pin the peeked body against TOCTOU).
static CHECK_EMAIL: Statement = crate::reads::read_statement_gated!(
    "write_r7b_check_email",
    EMAIL_PARAMS,
    concat!(
        "EXISTS (SELECT 1 FROM sending_emails e WHERE ",
        r7b_has_read!(),
        " AND (credential.permissions ? 'manage') = $8::bool AND e.id = $4::text AND ",
        r7b_mail_where!(),
        " AND NOT coalesce(",
        r7b_email_row_refused!(),
        ", false)",
        " AND coalesce(e.snapshot->>'html', '') <> '' AND encode(sha256(convert_to(e.snapshot->>'html', 'UTF8')), 'hex') = $7::text)"
    ),
    "SELECT e.id AS email_id, e.from_address, e.snapshot->>'subject' AS subject, e.snapshot->>'text' AS text_body, e.snapshot->>'fromName' AS from_name, e.snapshot->>'kind' AS kind, coalesce(e.snapshot->'tracking' = 'true'::jsonb, false) AS tracking, coalesce(e.snapshot->'requiredNotice' = 'true'::jsonb, false) AS required_notice, e.snapshot->'headers' AS headers_json, e.snapshot->'replyTo'->>0 AS reply_to, ",
    r7b_email_postal!(),
    " AS has_postal, ",
    r7b_attachments_json!("e.snapshot->'attachments'"),
    " AS attachments_json, ",
    r7b_domain_json!("lower(split_part(e.from_address, '@', 2))"),
    " AS domain, ",
    r7b_standing_json!(),
    " AS standing FROM sending_emails e WHERE ",
    r7b_auth_ok!(),
    " AND ",
    r7b_has_read!(),
    " AND e.id = $4::text AND ",
    r7b_mail_where!(),
    " LIMIT 1"
);

/// `$4` campaign_id, `$5` multi_tenant, `$6` headroom_percent (nullable text).
const CAMPAIGN_PARAMS: &[Type] = crate::reads::auth_params!(Type::TEXT, Type::BOOL, Type::TEXT);

macro_rules! r7b_campaign_single_list {
    () => {
        "(jsonb_typeof(c.draft->'audience') = 'object' AND c.draft->'audience' ? 'listId' AND (SELECT count(*) FROM jsonb_object_keys(c.draft->'audience')) = 1 AND jsonb_typeof(c.draft->'audience'->'listId') = 'string' AND char_length(c.draft->'audience'->>'listId') BETWEEN 1 AND 120 AND octet_length(c.draft->'audience'->>'listId') = char_length(c.draft->'audience'->>'listId'))"
    };
}

macro_rules! r7b_campaign_empty_audience {
    () => {
        "(c.draft->'audience' IS NULL OR c.draft->'audience' = 'null'::jsonb OR c.draft->'audience' = '{}'::jsonb)"
    };
}

static CHECK_CAMPAIGN: Statement = crate::reads::read_statement_gated!(
    "write_r7b_check_campaign",
    CAMPAIGN_PARAMS,
    concat!(
        "NOT ",
        r7b_has_read!(),
        " OR NOT EXISTS (SELECT 1 FROM ",
        campaign_footer!(),
        " WHERE ",
        r7b_campaign_where!(),
        " AND c.id = $4::text AND (c.review_id IS NOT NULL OR jsonb_typeof(c.draft) <> 'object' OR ",
        draft_refused!("c.draft"),
        r#" OR coalesce(jsonb_typeof(c.draft->'subject'), '') <> 'string'
        OR (c.draft->>'subject') ~ '[\u0001-\u0008\u000b\u000c\u000e-\u001f\u007f]'
        OR coalesce(jsonb_typeof(c.draft->'from'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(c.draft->'fromName'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(c.draft->'previewText'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(c.draft->'tracking'), 'null') NOT IN ('boolean', 'null')
        OR coalesce(jsonb_typeof(c.draft->'requiredNotice'), 'null') NOT IN ('boolean', 'null')
        OR coalesce(jsonb_typeof(c.draft->'topicId'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(c.draft->'replyTo'), 'null') NOT IN ('array', 'null')
        OR (coalesce(jsonb_typeof(c.draft->'replyTo'), '') = 'array' AND jsonb_array_length(c.draft->'replyTo') > 0 AND coalesce(jsonb_typeof(c.draft->'replyTo'->0), '') <> 'string')
        OR coalesce(jsonb_typeof(c.draft->'audience'), 'null') NOT IN ('object', 'null')
        OR (coalesce(c.draft->>'from', '') <> '' AND ((c.draft->>'from') ~ '[<>]' OR position('@' in (c.draft->>'from')) = 0))
        OR (c.draft->>'html' IS NOT NULL AND "#,
        content_refused!("c.draft->>'html'"),
        ")\n        OR ",
        r7b_files_refused!("c.draft->'attachments'"),
        "\n        OR (jsonb_array_length(credential.domains) = 0 AND NOT ",
        r7b_campaign_empty_audience!(),
        " AND (NOT coalesce(",
        r7b_campaign_single_list!(),
        ", false)",
        " OR (NOT f.notice AND coalesce(c.draft->>'topicId', '') <> '') OR NOT EXISTS (SELECT 1 FROM audience_lists l WHERE l.workspace_id = credential.workspace_id AND l.id = c.draft->'audience'->>'listId') OR EXISTS (SELECT 1 FROM audience_contacts ac WHERE ac.workspace_id = credential.workspace_id AND ac.risk IS NOT NULL AND NOT ac.risk_allowed AND ac.deleted_at IS NULL LIMIT 1)))",
        "\n        OR (coalesce(c.draft->>'from', '') <> '' AND coalesce(c.draft->>'html', '') <> '' AND ",
        r7b_domain_probation!("f.sender"),
        ")\n        OR ",
        r7b_standing_refused!(),
        "\n    ))"
    ),
    "SELECT c.id AS campaign_id, c.pace_per_day, f.notice AS required_notice, (coalesce(x.postal_address, '') <> '') AS has_postal, c.draft->>'from' AS from_address, c.draft->>'fromName' AS from_name, c.draft->>'subject' AS subject, c.draft->>'html' AS draft_html, coalesce(c.draft->'tracking' = 'true'::jsonb, false) AS tracking, c.draft->'replyTo'->>0 AS reply_to, ",
    "CASE WHEN jsonb_array_length(credential.domains) = 0 AND ",
    r7b_campaign_single_list!(),
    " THEN (SELECT CASE WHEN f.notice THEN coalesce(sum(alc.subscribed + alc.unsubscribed + alc.unknown), 0)::bigint ELSE coalesce(sum(alc.subscribed), 0)::bigint END FROM audience_list_counts alc WHERE alc.workspace_id = credential.workspace_id AND alc.list_id = c.draft->'audience'->>'listId') ELSE NULL::bigint END AS audience_eligible, ",
    r7b_attachments_json!("c.draft->'attachments'"),
    " AS attachments_json, ",
    "CASE WHEN coalesce(c.draft->>'from', '') <> '' THEN ",
    r7b_domain_json!("f.sender"),
    " END AS domain, ",
    "CASE WHEN coalesce(c.draft->>'from', '') <> '' THEN ",
    r7b_standing_json!(),
    " END AS standing FROM ",
    campaign_footer!(),
    " WHERE ",
    r7b_auth_ok!(),
    " AND ",
    r7b_has_read!(),
    " AND ",
    r7b_campaign_where!(),
    " AND c.id = $4::text LIMIT 1"
);

/// Every static SQL statement owned by `writes::email_check_r7b` (prefix `write_r7b_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &CHECK_DRAFT_PROBE,
        &CHECK_DRAFT,
        &CHECK_EMAIL_PROBE,
        &CHECK_EMAIL,
        &CHECK_CAMPAIGN,
    ]
}

// ===================================================================================================================
// Request parsing (`prepare`) — zero DB access
// ===================================================================================================================

/// Validates and parses the `checkEmail` request body before authentication or DB access.
/// `None` hands the request to TypeScript untouched.
pub(crate) fn prepare(
    target: EmailCheckR7bTarget,
    body: &[u8],
    _settings: &Owned,
) -> Option<Command> {
    let EmailCheckR7bTarget::CheckEmail = target;
    let Value::Object(input) = serde_json::from_slice::<Value>(body).ok()? else {
        return None;
    };
    if input.len() == 1 {
        if let Some(id) = input.get("emailId") {
            let id = id.as_str()?;
            return (!id.is_empty() && u16len(id) <= 160 && !id.contains('\0'))
                .then(|| Command::Email { id: id.to_owned() });
        }
        if let Some(id) = input.get("campaignId") {
            let id = id.as_str()?;
            return (!id.is_empty() && u16len(id) <= 160 && !id.contains('\0'))
                .then(|| Command::Campaign { id: id.to_owned() });
        }
    }
    prepare_draft(&input).map(|d| Command::Draft(Box::new(d)))
}

fn prepare_draft(input: &serde_json::Map<String, Value>) -> Option<Draft> {
    let mut from: Option<&str> = None;
    let mut from_name: Option<String> = None;
    let mut subject: Option<&str> = None;
    let mut html: Option<&str> = None;
    let mut text: Option<&str> = None;
    let mut stream: Option<Stream> = None;
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut date_header: Option<DateHeader> = None;
    let mut attachments: Vec<Attachment> = Vec::new();

    for (key, value) in input {
        match key.as_str() {
            "from" => from = Some(value.as_str()?),
            "fromName" => {
                let s = value.as_str()?;
                if !is_ascii_sender_display_name(s) {
                    return None;
                }
                from_name = Some(s.to_owned());
            }
            "to" => match value {
                Value::String(s) => {
                    if !is_strict_mail_address(s) {
                        return None;
                    }
                }
                Value::Array(items) => {
                    if items.len() > 50 {
                        return None;
                    }
                    for item in items {
                        if !is_strict_mail_address(item.as_str()?) {
                            return None;
                        }
                    }
                }
                _ => return None,
            },
            "subject" => {
                let s = value.as_str()?;
                if u16len(s) > 998 {
                    return None;
                }
                subject = Some(s);
            }
            "html" => {
                let s = value.as_str()?;
                if u16len(s) > DRAFT_BODY_MAX_U16 {
                    return None;
                }
                html = Some(s);
            }
            "text" => {
                let s = value.as_str()?;
                if u16len(s) > DRAFT_BODY_MAX_U16 {
                    return None;
                }
                text = Some(s);
            }
            "stream" => {
                stream = Some(match value.as_str()? {
                    "transactional" => Stream::Transactional,
                    "marketing" => Stream::Marketing,
                    _ => return None,
                });
            }
            "headers" => {
                let map = value.as_object()?;
                if map.len() > 50 {
                    return None;
                }
                for (name, val) in map {
                    if !(1..=76).contains(&name.len())
                        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        return None;
                    }
                    let v = val.as_str()?;
                    if u16len(v) > 998 || v.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                        return None;
                    }
                    let lower = name.to_ascii_lowercase();
                    if lower == "date" {
                        date_header = Some(parse_date_header(v)?);
                    }
                    if headers.insert(lower, v.to_owned()).is_some() {
                        return None;
                    }
                }
            }
            "attachments" => {
                let items = value.as_array()?;
                if items.len() > 50 {
                    return None;
                }
                attachments.reserve(items.len());
                for item in items {
                    let obj = item.as_object()?;
                    if obj.len() != 3 {
                        return None;
                    }
                    let filename = obj.get("filename")?.as_str()?;
                    let content_type = obj.get("contentType")?.as_str()?;
                    let size = obj.get("size")?.as_u64()?;
                    if !(1..=200).contains(&u16len(filename))
                        || filename
                            .chars()
                            .any(|c| c <= '\u{1f}' || c == '\u{7f}' || c == '/' || c == '\\')
                        || !valid_content_type(content_type)
                        || size > DRAFT_ATTACHMENT_MAX_BYTES
                    {
                        return None;
                    }
                    attachments.push(Attachment {
                        filename: filename.to_owned(),
                        content_type: content_type.to_owned(),
                        size,
                    });
                }
            }
            _ => return None,
        }
    }

    let from = from?;
    if from.is_empty() || u16len(from) > 460 || from.contains('\0') {
        return None;
    }
    let mailbox = split_mailbox(from);
    if !is_strict_mail_address(&mailbox.address) {
        return None;
    }
    if let Some(name) = &mailbox.name
        && !name.is_empty()
        && !is_ascii_sender_display_name(name)
    {
        return None;
    }
    let from_domain = mailbox.address.rsplit('@').next()?.to_ascii_lowercase();
    let subject = subject?;
    let stream = stream?;
    let html_non_blank = html.is_some_and(|h| !js_trim(h).is_empty());
    let text_non_blank = text.is_some_and(|t| !js_trim(t).is_empty());
    if !html_non_blank && !text_non_blank {
        return None;
    }

    if html.is_some_and(|h| h.contains('\0')) {
        return None;
    }

    Some(Draft {
        from: from.to_owned(),
        from_domain,
        from_name,
        subject: subject.to_owned(),
        html: html.map(str::to_owned),
        text: text.map(str::to_owned),
        stream,
        headers,
        date_header,
        attachments,
    })
}

/// `api/src/sending/outbound-content.ts mailAddress` (also forbids trailing `'` in local part).
fn is_strict_mail_address(s: &str) -> bool {
    is_valid_mail_address(s)
        && s.split_once('@')
            .is_some_and(|(local, _)| !local.ends_with('\''))
}

fn valid_content_type(text: &str) -> bool {
    let token = |byte: &u8| byte.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(byte);
    let Some((kind, rest)) = text.split_once('/') else {
        return false;
    };
    if text.len() > 78 || kind.is_empty() || !kind.as_bytes().iter().all(token) {
        return false;
    }
    let rest = rest.as_bytes();
    let subtype = rest.iter().take_while(|byte| token(byte)).count();
    if subtype == 0 {
        return false;
    }
    let tail = rest.get(subtype..).unwrap_or(&[]);
    if tail.is_empty() {
        return true;
    }
    let spaces = tail.iter().take_while(|byte| **byte == b' ').count();
    tail.get(spaces) == Some(&b';')
        && tail
            .get(spaces + 1..)
            .unwrap_or(&[])
            .iter()
            .all(|byte| (b' '..=b'~').contains(byte))
}

struct Mailbox {
    address: String,
    name: Option<String>,
}

/// `api/src/sending/sendability/schema.ts splitMailbox`.
fn split_mailbox(from: &str) -> Mailbox {
    let trimmed = js_trim(from);
    if let Some(body) = trimmed.strip_suffix('>')
        && let Some((left, right)) = body.split_once('<')
        && !left.contains('>')
        && !right.is_empty()
        && !right.contains('<')
        && !right.contains('>')
    {
        let left_trim = js_trim(left);
        let unquoted = if left_trim.len() >= 2
            && left_trim.starts_with('"')
            && left_trim.ends_with('"')
            && !left_trim[1..left_trim.len() - 1]
                .chars()
                .any(|c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}'))
        {
            &left_trim[1..left_trim.len() - 1]
        } else {
            left_trim
        };
        return Mailbox {
            address: js_trim(right).to_owned(),
            name: Some(unquoted.to_owned()),
        };
    }
    Mailbox {
        address: trimmed.to_owned(),
        name: None,
    }
}

/// Strict `Date` header parser matching V8 `Date.parse`:
/// - empty / whitespace-only -> `DateHeader::Invalid`
/// - canonical ISO-8601 (`YYYY-MM-DDTHH:MM:SS[.sss](Z|±HH:MM)`) -> `DateHeader::Valid`
/// - canonical RFC 2822 (`[Dow, ]DD Mon YYYY HH:MM[:SS] (GMT|UTC|[+-]HHMM)`) -> `DateHeader::Valid`
/// - anything else -> `None` (pass through to TypeScript so V8 `Date.parse` decides).
fn parse_date_header(raw: &str) -> Option<DateHeader> {
    let s = js_trim(raw);
    if s.is_empty() {
        return Some(DateHeader::Invalid);
    }
    if s.is_ascii()
        && s.as_bytes().get(10) == Some(&b'T')
        && (s.ends_with('Z')
            || (s.len() >= 25
                && matches!(s.as_bytes().get(s.len() - 6), Some(b'+' | b'-'))
                && s.as_bytes().get(s.len() - 3) == Some(&b':')))
        && let Some(ms) = clock::ms_from_iso(s)
        && s.get(0..4)
            .and_then(|y| y.parse::<i64>().ok())
            .is_some_and(|y| (1970..=9999).contains(&y))
    {
        return Some(DateHeader::Valid(ms));
    }
    parse_rfc2822(s).map(DateHeader::Valid)
}

fn parse_rfc2822(s: &str) -> Option<i64> {
    if !s.is_ascii() {
        return None;
    }
    let rest = if let Some((dow, after)) = s.split_once(',') {
        let valid_dow = matches!(
            dow.to_ascii_lowercase().as_str(),
            "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun"
        );
        if !valid_dow {
            return None;
        }
        after.trim_start_matches(' ')
    } else {
        s
    };
    let parts: Vec<&str> = rest.split_ascii_whitespace().collect();
    if parts.len() != 5 {
        return None;
    }
    let day_str = *parts.first()?;
    if !(1..=2).contains(&day_str.len()) || !day_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let day: i64 = day_str.parse().ok()?;
    let month: i64 = match parts.get(1)?.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year_str = *parts.get(2)?;
    if year_str.len() != 4 || !year_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = year_str.parse().ok()?;
    if !(1970..=9999).contains(&year) || !valid_calendar_day(year, month, day) {
        return None;
    }
    let time_parts: Vec<&str> = parts.get(3)?.split(':').collect();
    if !(2..=3).contains(&time_parts.len()) {
        return None;
    }
    let two = |p: &str| -> Option<i64> {
        (p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<i64>().ok())
            .flatten()
    };
    let hour = two(time_parts.first()?)?;
    let minute = two(time_parts.get(1)?)?;
    let second = match time_parts.get(2) {
        Some(p) => two(p)?,
        None => 0,
    };
    if hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }
    let tz = *parts.get(4)?;
    let offset_min: i64 = if tz.eq_ignore_ascii_case("GMT") || tz.eq_ignore_ascii_case("UTC") {
        0
    } else if tz.len() == 5
        && matches!(tz.as_bytes()[0], b'+' | b'-')
        && tz.as_bytes()[1..].iter().all(u8::is_ascii_digit)
    {
        let sign = if tz.as_bytes()[0] == b'+' { 1 } else { -1 };
        let oh = two(&tz[1..3])?;
        let om = two(&tz[3..5])?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 60 + om)
    } else {
        return None;
    };
    let days = clock::days_from_civil(year, month, day);
    let time_ms = ((hour * 60 + minute) * 60 + second) * 1000;
    Some(days * DAY_MS + time_ms - offset_min * 60_000)
}

fn valid_calendar_day(year: i64, month: i64, day: i64) -> bool {
    if day <= 0 {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max
}

// ===================================================================================================================
// Execution (`execute`)
// ===================================================================================================================

/// Maximum concurrent offline email checks on Tokio's blocking pool.
const CHECK_CONCURRENCY: usize = 4;
/// Maximum concurrent offline email checks allowed per workspace.
const CHECK_PER_WORKSPACE: usize = 2;
/// Hard cap on tracked workspace entries in [`WORKSPACE_SLOTS`].
const MAX_WORKSPACE_SLOTS: usize = 4_096;
/// Maximum wait for a global blocking-pool permit before shedding with 503.
const CHECK_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(100);
/// Cooperative wall-clock deadline installed inside the blocking thread (matches `bounded-html.ts`).
#[cfg(not(test))]
const CHECK_BUDGET: Duration = Duration::from_millis(250);
#[cfg(test)]
const CHECK_BUDGET: Duration = Duration::from_millis(2_000);
/// Outer timeout wrapping the `spawn_blocking` join handle; triggers cooperative cancellation.
#[cfg(not(test))]
const CHECK_OUTER_TIMEOUT: Duration = Duration::from_millis(500);
#[cfg(test)]
const CHECK_OUTER_TIMEOUT: Duration = Duration::from_millis(4_000);

static CHECK_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(CHECK_CONCURRENCY)));
static WORKSPACE_SLOTS: LazyLock<Mutex<HashMap<String, usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct WorkspaceSlot {
    workspace: String,
}

impl WorkspaceSlot {
    fn try_acquire(workspace: &str) -> Option<Self> {
        let mut guard = WORKSPACE_SLOTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = guard.get(workspace).copied().unwrap_or(0);
        if count >= CHECK_PER_WORKSPACE || (count == 0 && guard.len() >= MAX_WORKSPACE_SLOTS) {
            return None;
        }
        guard.insert(workspace.to_owned(), count + 1);
        Some(Self {
            workspace: workspace.to_owned(),
        })
    }
}

impl Drop for WorkspaceSlot {
    fn drop(&mut self) {
        let mut guard = WORKSPACE_SLOTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = guard.get_mut(&self.workspace) {
            if *count <= 1 {
                guard.remove(&self.workspace);
            } else {
                *count -= 1;
            }
        }
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum BoundErr {
    Busy,
    Timeout,
    Failed,
}

fn busy_failure() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "EMAIL_CHECK_BUSY",
        "Another email check is already running. Retry shortly.",
    )
    .retry("1")
}

fn make_outcome(
    workspace: Option<String>,
    timing: Duration,
    result: Result<String, Failure>,
) -> Box<Outcome> {
    Box::new(Outcome {
        workspace,
        timing,
        etag: None,
        status: None,
        content_type: None,
        headers: Vec::new(),
        lease: None,
        result,
    })
}

fn map_bound_result(res: Result<Result<String, Failure>, BoundErr>) -> Result<String, Failure> {
    match res {
        Ok(inner) => inner,
        Err(BoundErr::Busy) => Err(busy_failure()),
        Err(BoundErr::Timeout) => Err(limit_failure()),
        Err(BoundErr::Failed) => Err(Failure::internal()),
    }
}

/// Runs CPU-bound check work on Tokio's blocking pool under the caller's already-acquired
/// [`WorkspaceSlot`], the global [`CHECK_SLOTS`] semaphore, an inner cooperative deadline, and an
/// outer join timeout with `CancelOnDrop`. Both the workspace slot and global permit are owned by
/// the blocking closure so a slow or timed-out task cannot spawn unbounded replacements before it
/// finishes unwinding.
async fn run_blocking_with_slot<T, F>(
    slot: WorkspaceSlot,
    acquire_timeout: Duration,
    budget: Duration,
    outer: Duration,
    work: F,
) -> Result<(WorkspaceSlot, T), BoundErr>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit =
        match tokio::time::timeout(acquire_timeout, Arc::clone(&CHECK_SLOTS).acquire_owned()).await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) | Err(_) => return Err(BoundErr::Busy),
        };
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
    let cancel_worker = Arc::clone(&cancel);
    let handle = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let deadline = std::time::Instant::now().checked_add(budget);
        let value = with_budget(deadline, Some(cancel_worker), work);
        (slot, value)
    });
    match tokio::time::timeout(outer, handle).await {
        Ok(Ok(pair)) => Ok(pair),
        Ok(Err(_)) => Err(BoundErr::Failed),
        Err(_) => Err(BoundErr::Timeout),
    }
}

async fn run_blocking_bounded<T, F>(
    workspace: &str,
    existing_slot: Option<WorkspaceSlot>,
    work: F,
) -> Result<T, BoundErr>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    // Acquire the per-workspace slot before the global permit so one workspace cannot starve others.
    let slot = match existing_slot {
        Some(slot) => slot,
        None => WorkspaceSlot::try_acquire(workspace).ok_or(BoundErr::Busy)?,
    };
    run_blocking_with_slot(
        slot,
        CHECK_ACQUIRE_TIMEOUT,
        CHECK_BUDGET,
        CHECK_OUTER_TIMEOUT,
        work,
    )
    .await
    .map(|(_slot, value)| value)
}

enum Gated<T> {
    Done(Read),
    Ready {
        workspace: String,
        timing: Duration,
        value: T,
    },
}

/// Runs a gated auth/read statement (matching `reads::run_gated`) and extracts owned inputs so the
/// DB connection is released before any blocking CPU work runs.
async fn query_gated<T, F>(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    statement: &Statement,
    extra: &[&(dyn ToSql + Sync)],
    extract: F,
) -> Gated<T>
where
    F: FnOnce(&KeyRow, &Row) -> Result<T, Failure>,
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
    let rows = match rows {
        Ok(rows) => rows,
        Err(failure) => {
            return Gated::Done(Read::Answered(make_outcome(None, timing, Err(failure))));
        }
    };
    if rows.len() > 1 {
        return Gated::Done(Read::Answered(make_outcome(
            None,
            timing,
            Err(Failure::internal()),
        )));
    }
    let Some(row) = rows.first() else {
        return Gated::Done(match auth::working_key(None) {
            Ok(_) => Read::Answered(make_outcome(None, timing, Err(Failure::internal()))),
            Err(failure) => Read::Answered(make_outcome(None, timing, Err(failure))),
        });
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => {
            return Gated::Done(Read::Answered(make_outcome(None, timing, Err(failure))));
        }
    };
    let gated_ok = match column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => {
            return Gated::Done(Read::Answered(make_outcome(None, timing, Err(failure))));
        }
    };
    let unowned = key.sender_id.is_some() || key.grant_id.is_some() || !gated_ok;
    match (unowned, key.used) {
        (true, None) => return Gated::Done(Read::Unowned),
        (false, Some(_)) => {}
        _ => {
            return Gated::Done(Read::Answered(make_outcome(
                None,
                timing,
                Err(Failure::internal()),
            )));
        }
    }
    match extract(&key, row) {
        Ok(value) => Gated::Ready {
            workspace: key.workspace_id,
            timing,
            value,
        },
        Err(failure) => Gated::Done(Read::Answered(make_outcome(
            Some(key.workspace_id),
            timing,
            Err(failure),
        ))),
    }
}

/// Executes a prepared `checkEmail` command.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    _path: &str,
    cmd: Command,
    _audit: &AuditMeta,
) -> Read {
    let headroom: Option<&str> = settings
        .multi_tenant
        .then_some(settings.daily_headroom_percent.as_deref())
        .flatten();
    match cmd {
        Command::Draft(draft) => execute_draft(db, settings, key_hash, *draft, headroom).await,
        Command::Email { id } => execute_email(db, settings, key_hash, &id, headroom).await,
        Command::Campaign { id } => {
            let prepared = match query_gated(
                db,
                settings,
                key_hash,
                &CHECK_CAMPAIGN,
                &[&id, &settings.multi_tenant, &headroom],
                |key, row| {
                    auth::require_read(key, &SENT_MAIL_READ)?;
                    extract_campaign_row(key, row, settings.screen_campaign_limit_bytes)
                },
            )
            .await
            {
                Gated::Done(read) => return read,
                Gated::Ready {
                    workspace,
                    timing,
                    value,
                } => (workspace, timing, value),
            };
            let (workspace, timing, campaign) = prepared;
            let now_ms = clock::unix_ms();
            let result = map_bound_result(
                run_blocking_bounded(&workspace, None, move || {
                    finish_campaign_check(campaign, now_ms)
                })
                .await,
            );
            Read::Answered(make_outcome(Some(workspace), timing, result))
        }
    }
}

enum DraftHtml {
    Empty,
    Ok(WorkspaceSlot),
    OverLimit,
}

async fn run_check_draft(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    draft: Draft,
    headroom: Option<&str>,
    html_state: DraftHtml,
) -> Read {
    let has_html = !matches!(html_state, DraftHtml::Empty);
    let html_over_limit = matches!(html_state, DraftHtml::OverLimit);
    let slot = match html_state {
        DraftHtml::Ok(slot) => Some(slot),
        DraftHtml::Empty | DraftHtml::OverLimit => None,
    };
    let (workspace, timing, ctx) = match query_gated(
        db,
        settings,
        key_hash,
        &CHECK_DRAFT,
        &[
            &draft.from_domain,
            &settings.multi_tenant,
            &headroom,
            &has_html,
        ],
        |key, row| {
            auth::require_read(key, &SENT_MAIL_READ)?;
            if !auth::sender_domain_allowed(&key.domains, &draft.from_domain) {
                return Err(domain_not_allowed(&draft.from_domain, Source::Draft));
            }
            build_context(key, row, settings.screen_message_limit_bytes)
        },
    )
    .await
    {
        Gated::Done(read) => return read,
        Gated::Ready {
            workspace,
            timing,
            value,
        } => (workspace, timing, value),
    };
    if html_over_limit {
        return Read::Answered(make_outcome(Some(workspace), timing, Err(limit_failure())));
    }
    let now_ms = clock::unix_ms();
    let result = map_bound_result(
        run_blocking_bounded(&workspace, slot, move || {
            let mail = CheckMail {
                from: &draft.from,
                from_name: draft.from_name.as_deref(),
                subject: &draft.subject,
                html: draft.html.as_deref().unwrap_or(""),
                html_over_limit: false,
                text: draft.text.as_deref().unwrap_or(""),
                stream: draft.stream,
                headers: &draft.headers,
                date_header: draft.date_header,
                tracking: false,
                generated_unsubscribe: false,
                postal_address: None,
                recipient_count: None,
                attachments: &draft.attachments,
            };
            check_mail_json(&mail, &ctx, now_ms)
        })
        .await,
    );
    Read::Answered(make_outcome(Some(workspace), timing, result))
}

async fn execute_draft(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    mut draft: Draft,
    headroom: Option<&str>,
) -> Read {
    let html_len = draft.html.as_deref().map_or(0, str::len);
    if html_len == 0 {
        return run_check_draft(db, settings, key_hash, draft, headroom, DraftHtml::Empty).await;
    }
    if html_len > HTML_LINT_MAX_BYTES {
        return run_check_draft(
            db,
            settings,
            key_hash,
            draft,
            headroom,
            DraftHtml::OverLimit,
        )
        .await;
    }
    let clock_iso = clock::now_iso();
    let params: [&(dyn ToSql + Sync); 5] = [
        &settings.rate_limit,
        &key_hash,
        &clock_iso,
        &draft.from_domain,
        &settings.multi_tenant,
    ];
    let started = Instant::now();
    let rows = db.query(&CHECK_DRAFT_PROBE, &params).await;
    let timing = started.elapsed();
    let rows = match rows {
        Ok(rows) => rows,
        Err(failure) => return Read::Answered(make_outcome(None, timing, Err(failure))),
    };
    if rows.len() > 1 {
        return Read::Answered(make_outcome(None, timing, Err(Failure::internal())));
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => Read::Answered(make_outcome(None, timing, Err(Failure::internal()))),
            Err(failure) => Read::Answered(make_outcome(None, timing, Err(failure))),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return Read::Answered(make_outcome(None, timing, Err(failure))),
    };
    let gated_ok = match column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => return Read::Answered(make_outcome(None, timing, Err(failure))),
    };
    if gated_ok || key.used.is_some() {
        return Read::Answered(make_outcome(None, timing, Err(Failure::internal())));
    }
    if key.sender_id.is_some() || key.grant_id.is_some() {
        return Read::Unowned;
    }
    let allow_parse = match column::<bool>(row, "allow_parse") {
        Ok(ok) => ok,
        Err(failure) => return Read::Answered(make_outcome(None, timing, Err(failure))),
    };
    if !allow_parse {
        return Read::Unowned;
    }
    let Some(slot) = WorkspaceSlot::try_acquire(&key.workspace_id) else {
        return Read::Answered(make_outcome(
            Some(key.workspace_id),
            timing,
            Err(busy_failure()),
        ));
    };
    let html_owned = draft.html.take().unwrap_or_default();
    let html_state = match run_blocking_with_slot(
        slot,
        CHECK_ACQUIRE_TIMEOUT,
        CHECK_BUDGET,
        CHECK_OUTER_TIMEOUT,
        move || {
            let support = inspect_html_supported(&html_owned);
            (html_owned, support)
        },
    )
    .await
    {
        Ok((slot, (html_owned, HtmlSupport::Ok))) => {
            draft.html = Some(html_owned);
            DraftHtml::Ok(slot)
        }
        Ok((_, (_, HtmlSupport::OverLimit | HtmlSupport::TimedOut))) | Err(BoundErr::Timeout) => {
            DraftHtml::OverLimit
        }
        Ok((_, (_, HtmlSupport::PassThrough))) => return Read::Unowned,
        Err(BoundErr::Busy) => {
            return Read::Answered(make_outcome(
                Some(key.workspace_id),
                timing,
                Err(busy_failure()),
            ));
        }
        Err(BoundErr::Failed) => {
            return Read::Answered(make_outcome(
                Some(key.workspace_id),
                timing,
                Err(Failure::internal()),
            ));
        }
    };
    run_check_draft(db, settings, key_hash, draft, headroom, html_state).await
}

async fn execute_email(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    headroom: Option<&str>,
) -> Read {
    let clock_iso = clock::now_iso();
    let params: [&(dyn ToSql + Sync); 6] = [
        &settings.rate_limit,
        &key_hash,
        &clock_iso,
        &id,
        &settings.multi_tenant,
        &headroom,
    ];
    let started = Instant::now();
    let rows = db.query(&CHECK_EMAIL_PROBE, &params).await;
    let timing = started.elapsed();
    let rows = match rows {
        Ok(rows) => rows,
        Err(failure) => return Read::Answered(make_outcome(None, timing, Err(failure))),
    };
    if rows.len() > 1 {
        return Read::Answered(make_outcome(None, timing, Err(Failure::internal())));
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => Read::Answered(make_outcome(None, timing, Err(Failure::internal()))),
            Err(failure) => Read::Answered(make_outcome(None, timing, Err(failure))),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return Read::Answered(make_outcome(None, timing, Err(failure))),
    };
    let gated_ok = match column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => return Read::Answered(make_outcome(None, timing, Err(failure))),
    };
    if key.sender_id.is_some() || key.grant_id.is_some() {
        return if key.used.is_none() {
            Read::Unowned
        } else {
            Read::Answered(make_outcome(None, timing, Err(Failure::internal())))
        };
    }
    if gated_ok {
        if key.used.is_none() {
            return Read::Answered(make_outcome(None, timing, Err(Failure::internal())));
        }
        let prepared = (|| {
            auth::require_read(&key, &SENT_MAIL_READ)?;
            extract_email_row(
                &key,
                row,
                None,
                false,
                false,
                settings.screen_message_limit_bytes,
            )
        })();
        let prepared = match prepared {
            Ok(p) => p,
            Err(failure) => {
                return Read::Answered(make_outcome(Some(key.workspace_id), timing, Err(failure)));
            }
        };
        let now_ms = clock::unix_ms();
        let result = map_bound_result(
            run_blocking_bounded(&key.workspace_id, None, move || {
                finish_email_check(prepared, now_ms)
            })
            .await,
        );
        return Read::Answered(make_outcome(Some(key.workspace_id), timing, result));
    }
    if key.used.is_some() {
        return Read::Answered(make_outcome(None, timing, Err(Failure::internal())));
    }
    let peek_html = match column::<Option<String>>(row, "peek_html") {
        Ok(Some(h)) => h,
        Ok(None) => return Read::Unowned,
        Err(failure) => return Read::Answered(make_outcome(None, timing, Err(failure))),
    };
    let peek_sha = match column::<Option<String>>(row, "peek_sha") {
        Ok(Some(s)) => s,
        Ok(None) => return Read::Unowned,
        Err(failure) => return Read::Answered(make_outcome(None, timing, Err(failure))),
    };
    let probe_manages = key.manages();
    let visible_html = if probe_manages {
        peek_html
    } else {
        crate::emails::redact(&peek_html)
    };
    if visible_html.contains('\0') {
        return Read::Unowned;
    }
    let has_html = !visible_html.is_empty();
    let Some(slot) = WorkspaceSlot::try_acquire(&key.workspace_id) else {
        return Read::Answered(make_outcome(
            Some(key.workspace_id),
            timing,
            Err(busy_failure()),
        ));
    };
    let (visible_html, html_over_limit, kept_slot) = match run_blocking_with_slot(
        slot,
        CHECK_ACQUIRE_TIMEOUT,
        CHECK_BUDGET,
        CHECK_OUTER_TIMEOUT,
        move || {
            let support = inspect_html_supported(&visible_html);
            (visible_html, support)
        },
    )
    .await
    {
        Ok((slot, (visible_html, HtmlSupport::Ok))) => (Some(visible_html), false, Some(slot)),
        Ok((_, (_, HtmlSupport::OverLimit | HtmlSupport::TimedOut))) | Err(BoundErr::Timeout) => {
            (None, true, None)
        }
        Ok((_slot, (_, HtmlSupport::PassThrough))) => return Read::Unowned,
        Err(BoundErr::Busy) => {
            return Read::Answered(make_outcome(
                Some(key.workspace_id),
                timing,
                Err(busy_failure()),
            ));
        }
        Err(BoundErr::Failed) => {
            return Read::Answered(make_outcome(
                Some(key.workspace_id),
                timing,
                Err(Failure::internal()),
            ));
        }
    };
    let (workspace, timing, prepared) = match query_gated(
        db,
        settings,
        key_hash,
        &CHECK_EMAIL,
        &[
            &id,
            &settings.multi_tenant,
            &headroom,
            &peek_sha,
            &probe_manages,
        ],
        |charged_key, charged_row| {
            auth::require_read(charged_key, &SENT_MAIL_READ)?;
            extract_email_row(
                charged_key,
                charged_row,
                visible_html,
                has_html,
                html_over_limit,
                settings.screen_message_limit_bytes,
            )
        },
    )
    .await
    {
        Gated::Done(read) => return read,
        Gated::Ready {
            workspace,
            timing,
            value,
        } => (workspace, timing, value),
    };
    if prepared.has_html && prepared.html_over_limit {
        return Read::Answered(make_outcome(Some(workspace), timing, Err(limit_failure())));
    }
    let now_ms = clock::unix_ms();
    let result = map_bound_result(
        run_blocking_bounded(&workspace, kept_slot, move || {
            finish_email_check(prepared, now_ms)
        })
        .await,
    );
    Read::Answered(make_outcome(Some(workspace), timing, result))
}

#[derive(Deserialize)]
struct StoredAttachment {
    filename: String,
    #[serde(rename = "contentType")]
    content_type: String,
    size: u64,
}

fn parse_stored_attachments(raw: Option<Json<Value>>) -> Result<Vec<Attachment>, Failure> {
    let Some(Json(val)) = raw else {
        return Ok(Vec::new());
    };
    let items: Vec<StoredAttachment> =
        serde_json::from_value(val).map_err(|_| Failure::internal())?;
    Ok(items
        .into_iter()
        .map(|a| Attachment {
            filename: a.filename,
            content_type: a.content_type,
            size: a.size,
        })
        .collect())
}

struct PreparedEmail {
    from: String,
    from_name: Option<String>,
    subject: String,
    html: String,
    has_html: bool,
    html_over_limit: bool,
    text: String,
    stream: Stream,
    headers: HashMap<String, String>,
    tracking: bool,
    generated_unsubscribe: bool,
    postal_address: Option<bool>,
    attachments: Vec<Attachment>,
    ctx: CheckContext,
}

fn extract_email_row(
    key: &KeyRow,
    row: &Row,
    visible_html: Option<String>,
    has_html: bool,
    html_over_limit: bool,
    screen_limit_bytes: usize,
) -> Result<PreparedEmail, Failure> {
    if column::<Option<String>>(row, "email_id")?.is_none() {
        return Err(not_found("Email"));
    }
    let redact_if = |s: String| {
        if key.manages() {
            s
        } else {
            crate::emails::redact(&s)
        }
    };
    let subject = column::<Option<String>>(row, "subject")?
        .map(redact_if)
        .unwrap_or_default();
    let text = column::<Option<String>>(row, "text_body")?
        .map(redact_if)
        .unwrap_or_default();
    let html = visible_html.unwrap_or_default();
    if !has_html && html.is_empty() && text.is_empty() {
        let mut failure = Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "EMAIL_BODY_UNAVAILABLE",
            "No retained HTML or plain text is available for checking.",
        );
        failure.field = Some("emailId");
        return Err(failure);
    }
    let from = column::<Option<String>>(row, "from_address")?.unwrap_or_default();
    let domain = split_mailbox(&from)
        .address
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !auth::sender_domain_allowed(&key.domains, &domain) {
        return Err(domain_not_allowed(&domain, Source::Email));
    }
    let from_name = column::<Option<String>>(row, "from_name")?;
    let kind = column::<Option<String>>(row, "kind")?;
    let tracking = column::<Option<bool>>(row, "tracking")?.unwrap_or(false);
    let notice = column::<Option<bool>>(row, "required_notice")?.unwrap_or(false);
    let is_marketing_sent = kind.as_deref() == Some("marketing") && !notice;
    let stream = if is_marketing_sent {
        Stream::Marketing
    } else {
        Stream::Transactional
    };
    let postal_address = if is_marketing_sent {
        Some(column::<Option<bool>>(row, "has_postal")?.unwrap_or(false))
    } else {
        None
    };

    // Reproduce `Object.fromEntries([...headers.map(h => [h.Name, h.Value]), ...replyTo])` then lowercase.
    let mut ordered: Vec<(String, String)> = Vec::new();
    let mut put = |k: String, v: String| {
        if let Some(existing) = ordered.iter_mut().find(|(ek, _)| *ek == k) {
            existing.1 = v;
        } else {
            ordered.push((k, v));
        }
    };
    if let Some(Json(Value::Array(items))) = column::<Option<Json<Value>>>(row, "headers_json")? {
        for item in items {
            let name = item
                .get("Name")
                .and_then(Value::as_str)
                .ok_or_else(Failure::internal)?;
            let value = item
                .get("Value")
                .and_then(Value::as_str)
                .ok_or_else(Failure::internal)?;
            put(name.to_owned(), value.to_owned());
        }
    }
    if let Some(reply) = column::<Option<String>>(row, "reply_to")? {
        put(String::from("Reply-To"), reply);
    }
    let headers: HashMap<String, String> = ordered
        .into_iter()
        .map(|(k, v)| (k.to_lowercase(), v))
        .collect();
    let attachments = parse_stored_attachments(column(row, "attachments_json")?)?;
    let ctx = build_context(key, row, screen_limit_bytes)?;
    Ok(PreparedEmail {
        from,
        from_name,
        subject,
        html,
        has_html,
        html_over_limit,
        text,
        stream,
        headers,
        tracking,
        generated_unsubscribe: is_marketing_sent,
        postal_address,
        attachments,
        ctx,
    })
}

fn finish_email_check(prepared: PreparedEmail, now_ms: i64) -> Result<String, Failure> {
    let mail = CheckMail {
        from: &prepared.from,
        from_name: prepared.from_name.as_deref(),
        subject: &prepared.subject,
        html: &prepared.html,
        html_over_limit: prepared.html_over_limit,
        text: &prepared.text,
        stream: prepared.stream,
        headers: &prepared.headers,
        date_header: None,
        tracking: prepared.tracking,
        generated_unsubscribe: prepared.generated_unsubscribe,
        postal_address: prepared.postal_address,
        recipient_count: None,
        attachments: &prepared.attachments,
    };
    check_mail_json(&mail, &prepared.ctx, now_ms)
}

struct PreparedCampaign {
    subject: String,
    draft_html: Option<String>,
    from: String,
    from_name: Option<String>,
    allowed_domains: Vec<String>,
    tracking: bool,
    notice: bool,
    has_postal: bool,
    recipient_count: Option<i64>,
    headers: HashMap<String, String>,
    attachments: Vec<Attachment>,
    domain_val: Option<Value>,
    standing_val: Option<Value>,
    screen_limit_bytes: usize,
}

fn extract_campaign_row(
    key: &KeyRow,
    row: &Row,
    screen_limit_bytes: usize,
) -> Result<PreparedCampaign, Failure> {
    if column::<Option<String>>(row, "campaign_id")?.is_none() {
        return Err(not_found("Campaign"));
    }
    let subject = column::<Option<String>>(row, "subject")?.unwrap_or_default();
    let draft_html = column::<Option<String>>(row, "draft_html")?;
    let from = column::<Option<String>>(row, "from_address")?.unwrap_or_default();
    let from_name = column::<Option<String>>(row, "from_name")?;
    let tracking = column::<Option<bool>>(row, "tracking")?.unwrap_or(false);
    let notice = column::<Option<bool>>(row, "required_notice")?.unwrap_or(false);
    let has_postal = column::<Option<bool>>(row, "has_postal")?.unwrap_or(false);
    let eligible = column::<Option<i64>>(row, "audience_eligible")?;
    let pace_per_day = column::<Option<i32>>(row, "pace_per_day")?.map(i64::from);
    let recipient_count = eligible.map(|n| {
        let n = n.max(0);
        pace_per_day.map_or(n, |p| n.min(p))
    });
    let mut headers = HashMap::new();
    if let Some(reply) = column::<Option<String>>(row, "reply_to")?
        && !reply.is_empty()
    {
        headers.insert(String::from("reply-to"), reply);
    }
    let attachments = parse_stored_attachments(column(row, "attachments_json")?)?;
    let domain_val = column::<Option<Json<Value>>>(row, "domain")?.map(|Json(v)| v);
    let standing_val = column::<Option<Json<Value>>>(row, "standing")?.map(|Json(v)| v);
    Ok(PreparedCampaign {
        subject,
        draft_html,
        from,
        from_name,
        allowed_domains: key.domains.clone(),
        tracking,
        notice,
        has_postal,
        recipient_count,
        headers,
        attachments,
        domain_val,
        standing_val,
        screen_limit_bytes,
    })
}

fn finish_campaign_check(prepared: PreparedCampaign, now_ms: i64) -> Result<String, Failure> {
    let (rendered_html, rendered_text) = match prepared.draft_html.as_deref() {
        Some(h) if !previews_r6b::is_blank_html(h) => {
            let (h, t) =
                previews_r6b::render_block_html(h, &prepared.subject, "CAMPAIGN_CONTENT_INVALID")?;
            (Some(h), (!t.is_empty()).then_some(t))
        }
        _ => (None, None),
    };
    if prepared.from.is_empty() || (rendered_html.is_none() && rendered_text.is_none()) {
        let mut failure = Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "CAMPAIGN_INCOMPLETE",
            "Set a sender and add content before checking this campaign.",
        );
        failure.field = Some("campaignId");
        return Err(failure);
    }
    let domain = split_mailbox(&prepared.from)
        .address
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !auth::sender_domain_allowed(&prepared.allowed_domains, &domain) {
        return Err(domain_not_allowed(&domain, Source::Campaign));
    }
    let ctx = build_context_values(
        prepared.domain_val.as_ref(),
        prepared.standing_val.as_ref(),
        prepared.allowed_domains.is_empty(),
        prepared.screen_limit_bytes,
        now_ms,
    )?;
    let html_ref = rendered_html.as_deref().unwrap_or("");
    let html_over_limit = html_ref.len() > HTML_LINT_MAX_BYTES;
    let mail = CheckMail {
        from: &prepared.from,
        from_name: prepared.from_name.as_deref(),
        subject: &prepared.subject,
        html: html_ref,
        html_over_limit,
        text: rendered_text.as_deref().unwrap_or(""),
        stream: if prepared.notice {
            Stream::Transactional
        } else {
            Stream::Marketing
        },
        headers: &prepared.headers,
        date_header: None,
        tracking: prepared.tracking,
        generated_unsubscribe: !prepared.notice,
        postal_address: (!prepared.notice).then_some(prepared.has_postal),
        recipient_count: prepared.recipient_count,
        attachments: &prepared.attachments,
    };
    check_mail_json(&mail, &ctx, now_ms)
}

fn domain_not_allowed(domain: &str, source: Source) -> Failure {
    match source {
        Source::Draft => {
            let mut failure = Failure::known(
                StatusCode::FORBIDDEN,
                "DOMAIN_NOT_ALLOWED",
                format!(
                    "The From domain is outside this key’s scope. Needs Send email for {domain}."
                ),
            );
            failure.field = Some("from");
            failure.required = Some(&SEND_EMAIL_ON);
            failure.details = Some(Box::new(Details::RequiredScope(format!("domain:{domain}"))));
            failure
        }
        Source::Email | Source::Campaign => {
            let mut failure = Failure::known(
                StatusCode::FORBIDDEN,
                "DOMAIN_NOT_ALLOWED",
                "The From domain is outside this key’s scope. Needs Send email.",
            );
            failure.field = Some("from");
            failure.required = Some(&SEND_EMAIL_ON);
            failure
        }
    }
}

fn build_context(
    key: &KeyRow,
    row: &Row,
    screen_limit_bytes: usize,
) -> Result<CheckContext, Failure> {
    let domain_val = column::<Option<Json<Value>>>(row, "domain")?.map(|Json(v)| v);
    let standing_val = column::<Option<Json<Value>>>(row, "standing")?.map(|Json(v)| v);
    build_context_values(
        domain_val.as_ref(),
        standing_val.as_ref(),
        key.domains.is_empty(),
        screen_limit_bytes,
        clock::unix_ms(),
    )
}

fn build_context_values(
    domain_val: Option<&Value>,
    standing_val: Option<&Value>,
    unrestricted: bool,
    screen_limit_bytes: usize,
    now_ms: i64,
) -> Result<CheckContext, Failure> {
    let domain = domain_val
        .filter(|val| val.is_object())
        .map(|val| parse_domain_ctx(val, now_ms));
    let standing = match standing_val {
        Some(val) if val.is_object() => Some(parse_standing_ctx(val)?),
        _ if unrestricted => Some(StandingCtx {
            score: None,
            warmup: true,
            accepted: 0,
            bounced: 0,
            complained: 0,
            daily: None,
        }),
        _ => None,
    };
    Ok(CheckContext {
        domain,
        standing,
        screen_limit_bytes,
    })
}

static RUA_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)(?:^|;)\s*rua\s*=\s*mailto:")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

fn fqdn(s: &str) -> String {
    let lower = s.to_lowercase();
    lower.strip_suffix('.').unwrap_or(&lower).to_owned()
}

fn parse_domain_ctx(val: &Value, now_ms: i64) -> DomainCtx {
    let id = val.get("id").and_then(Value::as_str).map(str::to_owned);
    let verified = val.get("state").and_then(Value::as_str) == Some("verified");
    let identity = val.get("identity").filter(|v| v.is_object());
    let ses = identity
        .and_then(|i| i.get("ses"))
        .filter(|v| v.is_object());
    let dkim = ses
        .and_then(|s| s.get("DkimAttributes"))
        .filter(|v| v.is_object())
        .map(|da| {
            da.get("SigningEnabled").and_then(Value::as_bool) == Some(true)
                && da.get("Status").and_then(Value::as_str) == Some("SUCCESS")
        });
    let mail_from = ses.map(|s| {
        s.get("MailFromAttributes")
            .and_then(|m| m.get("MailFromDomain"))
            .and_then(Value::as_str)
            .is_some_and(|d| !d.is_empty())
    });
    let mut spf = None;
    let mut dmarc = None;
    let mut rua = None;
    if let Some(ses_obj) = ses
        && let Some(obs) = identity
            .and_then(|i| i.get("dmarc"))
            .filter(|v| v.is_object())
    {
        let cutoff = (now_ms as f64) - DMARC_MAX_AGE_MS;
        let fresh = match obs.get("checkedAt") {
            Some(Value::Number(n)) => n.as_f64().is_none_or(|c| c.is_nan() || c >= cutoff),
            Some(Value::Null) => 0.0 >= cutoff,
            _ => true,
        };
        if fresh {
            dmarc = obs.get("status").and_then(Value::as_str).map(str::to_owned);
            let aligned_mf = obs
                .get("alignedMailFrom")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let mf = ses_obj.get("MailFromAttributes").filter(|v| v.is_object());
            let mf_ok = mf
                .and_then(|m| m.get("MailFromDomainStatus"))
                .and_then(Value::as_str)
                == Some("SUCCESS");
            let mf_dom = mf
                .and_then(|m| m.get("MailFromDomain"))
                .and_then(Value::as_str)
                .unwrap_or("");
            spf = Some(aligned_mf.is_some_and(|a| mf_ok && fqdn(mf_dom) == a));
            if let Some(record) = obs.get("record").and_then(Value::as_str)
                && !record.is_empty()
            {
                rua = Some(RUA_RE.as_ref().is_some_and(|re| re.is_match(record)));
            }
        }
    }
    let from_spf = val.get("from_spf").and_then(Value::as_bool);
    let age_days = val.get("age").and_then(Value::as_i64);
    let pool = val.get("pool").and_then(Value::as_str).map(str::to_owned);
    DomainCtx {
        id,
        verified,
        dkim,
        mail_from,
        spf,
        from_spf,
        dmarc,
        rua,
        age_days,
        pool,
    }
}

fn parse_standing_ctx(val: &Value) -> Result<StandingCtx, Failure> {
    let score = match val.get("score") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let n = s.trim().parse::<f64>().map_err(|_| Failure::internal())?;
            if !n.is_finite() {
                return Err(Failure::internal());
            }
            Some(n)
        }
        Some(Value::Number(n)) => {
            let f = n.as_f64().ok_or_else(Failure::internal)?;
            if !f.is_finite() {
                return Err(Failure::internal());
            }
            Some(f)
        }
        _ => return Err(Failure::internal()),
    };
    let warmup = val.get("phase").and_then(Value::as_str) != Some("graded");
    let accepted = val.get("accepted").and_then(Value::as_i64).unwrap_or(0);
    let bounced = val.get("bounced").and_then(Value::as_i64).unwrap_or(0);
    let complained = val.get("complained").and_then(Value::as_i64).unwrap_or(0);
    let daily = match val.get("allowance").and_then(|a| a.get("cap")) {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    };
    Ok(StandingCtx {
        score,
        warmup,
        accepted,
        bounced,
        complained,
        daily,
    })
}
// ===================================================================================================================
// Scoring engine (`api/src/sending/sendability/check.ts`)
// ===================================================================================================================

#[derive(Debug)]
enum Evidence {
    ClientSupport {
        issues: usize,
        feature: String,
    },
    Days(i64),
    SenderScore(f64),
    BounceRate {
        accepted: i64,
        bounced: i64,
    },
    ComplaintRate {
        accepted: i64,
        complained: i64,
    },
    Burst {
        recipients: i64,
        daily: i64,
    },
    Similarity(f64),
    Images(usize),
    HtmlBytes(usize),
    ScreenBytes {
        screened_bytes: usize,
        limit_bytes: usize,
        remaining_bytes: i64,
    },
    MimeSize {
        estimated_bytes: u64,
        limit_bytes: u64,
    },
}

#[derive(Debug)]
struct Finding {
    rule_id: &'static str,
    category: &'static str,
    severity: &'static str,
    title: &'static str,
    detail: String,
    fix: String,
    fix_in: &'static str,
    evidence: Option<Evidence>,
}

struct Collector {
    deductions: [u32; 6],
    findings: Vec<Finding>,
}

impl Collector {
    fn new() -> Self {
        Self {
            deductions: [0; 6],
            findings: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        cat: usize,
        rule_id: &'static str,
        severity: &'static str,
        points: u32,
        title: &'static str,
        detail: impl Into<String>,
        fix: impl Into<String>,
        evidence: Option<Evidence>,
        fix_in: Option<&'static str>,
    ) {
        self.deductions[cat] = self.deductions[cat].saturating_add(points);
        let (category, _, default_place) = CATEGORIES[cat];
        self.findings.push(Finding {
            rule_id,
            category,
            severity,
            title,
            detail: detail.into(),
            fix: fix.into(),
            fix_in: fix_in.unwrap_or(default_place),
            evidence,
        });
    }
}

fn limit_failure() -> Failure {
    Failure::known(
        StatusCode::PAYLOAD_TOO_LARGE,
        "EMAIL_CHECK_LIMIT_EXCEEDED",
        LIMIT_MESSAGE,
    )
}

fn grade_of(score: f64) -> &'static str {
    if score >= 95.0 {
        "A+"
    } else if score >= 90.0 {
        "A"
    } else if score >= 80.0 {
        "B"
    } else if score >= 70.0 {
        "C"
    } else if score >= 60.0 {
        "D"
    } else {
        "F"
    }
}

fn marketing_hour_for(limit: i64) -> i64 {
    25.max(limit.div_euclid(4))
}

fn short_domain(host: &str) -> String {
    let lower = host.to_lowercase();
    let name = lower.strip_suffix('.').unwrap_or(&lower);
    if u16len(name) > 253
        || name.starts_with('[')
        || (!name.is_empty() && name.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
    {
        return name.to_owned();
    }
    placement_root(name).unwrap_or_else(|| name.to_owned())
}

fn check_mail_json(
    mail: &CheckMail<'_>,
    ctx: &CheckContext,
    now_ms: i64,
) -> Result<String, Failure> {
    let mut out = Collector::new();
    let sender = split_mailbox(mail.from);
    let host = sender
        .address
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_lowercase();
    let from = short_domain(&host);
    authentication(ctx.domain.as_ref(), &host, &mut out);
    if let Some(reply) = mail.headers.get("reply-to")
        && !reply.is_empty()
    {
        let reply_host = split_mailbox(reply)
            .address
            .rsplit('@')
            .next()
            .unwrap_or("")
            .to_owned();
        if short_domain(&reply_host) != from {
            out.add(
                CAT_AUTH,
                "reply-domain",
                "warning",
                12,
                "Reply-To differs from From",
                "Replies go to a different registrable domain.",
                "Use a reply address on your own domain.",
                None,
                Some("message"),
            );
        }
    }

    let mut tags: HashSet<String> = HashSet::new();
    let (read, stats) = if !mail.html.is_empty() {
        if mail.html_over_limit {
            return Err(limit_failure());
        }
        let (issues, doc) = match email_preview_r7::lint_html(mail.html, false) {
            Ok(pair) => pair,
            Err(PreviewErr::Limit(_)) => return Err(limit_failure()),
            Err(PreviewErr::Crash) => return Err(Failure::internal()),
        };
        if !check_budget_now() {
            return Err(limit_failure());
        }
        rendering(&issues, &mut out);
        let read = read_html(mail.html, &mut tags).map_err(|_| limit_failure())?;
        let stats = screened_html_stats(&doc).map_err(|_| limit_failure())?;
        (Some(read), Some(stats))
    } else {
        (None, None)
    };

    let visible = read.as_ref().map_or("", |r| r.text.as_str());
    let (measured, overlap) = screen_text_signals(visible, mail.text);
    if !check_budget_now() {
        return Err(limit_failure());
    }
    let (copy, unsub) = content(
        mail,
        &from,
        read.as_ref(),
        stats.as_ref(),
        overlap,
        &tags,
        &mut out,
    );
    if !check_budget_now() {
        return Err(limit_failure());
    }
    compliance(mail, &copy, unsub, now_ms, &mut out);

    let html_bytes = mail.html.len();
    if html_bytes >= GMAIL_CLIP_BYTES {
        out.add(
            CAT_SIZE,
            "gmail-clip",
            "warning",
            45,
            "Gmail may clip the message",
            format!("{html_bytes} bytes of HTML before delivery-time rewriting."),
            "Shorten the email so Gmail shows all of it.",
            Some(Evidence::HtmlBytes(html_bytes)),
            None,
        );
    }

    let limit = ctx.screen_limit_bytes;
    let screened_bytes = measured.len();
    let left = (limit as i64) - (screened_bytes as i64);
    let near = (left as f64) < (limit as f64) * 0.1;
    let (sb_sev, sb_pts) = if left < 0 {
        ("error", 100)
    } else if near {
        ("warning", 20)
    } else {
        ("info", 0)
    };
    out.add(
        CAT_SIZE,
        "screen-bytes",
        sb_sev,
        sb_pts,
        "Hosted screened-text budget",
        format!(
            "{screened_bytes} of {limit} UTF-8 bytes ({} bytes {}; submitted).",
            left.unsigned_abs(),
            if left < 0 { "over" } else { "remaining" }
        ),
        if left < 0 {
            "Shorten the email."
        } else {
            "Keep room for personalization and the final footer."
        },
        Some(Evidence::ScreenBytes {
            screened_bytes,
            limit_bytes: limit,
            remaining_bytes: left,
        }),
        None,
    );

    let mime = estimated_mime_bytes(mail);
    let over = mime > ENCODED_MIME_LIMIT_BYTES;
    out.add(
        CAT_SIZE,
        "mime-size",
        if over { "error" } else { "info" },
        if over { 100 } else { 0 },
        "Estimated total MIME size",
        format!(
            "Nightmail’s conservative estimate is {mime} bytes including transfer encoding and headers; not an observed wire size."
        ),
        if over {
            "Make the attachments smaller."
        } else {
            "Reduce attachments or link to large documents if near the 40 MB limit."
        },
        Some(Evidence::MimeSize {
            estimated_bytes: mime,
            limit_bytes: ENCODED_MIME_LIMIT_BYTES,
        }),
        None,
    );

    reputation(mail, ctx, &mut out);

    let mut weighted_sum = 0.0f64;
    let mut weight_total = 0.0f64;
    let mut parts: [(&'static str, u32, u32); 6] = [("", 0, 0); 6];
    for (i, &(id, w, _)) in CATEGORIES.iter().enumerate() {
        let cat_score = 100u32.saturating_sub(out.deductions[i]);
        let weight = if (i == CAT_REPUTATION && ctx.standing.is_none())
            || (i == CAT_AUTH && ctx.domain.is_none() && out.deductions[i] == 0)
        {
            0
        } else {
            w
        };
        weighted_sum += f64::from(weight) * f64::from(cat_score);
        weight_total += f64::from(weight);
        parts[i] = (id, cat_score, weight);
    }
    let score = if weight_total > 0.0 {
        js_round(weighted_sum / weight_total) as u32
    } else {
        0
    };
    let grade = grade_of(f64::from(score));
    let domain_id = ctx.domain.as_ref().and_then(|d| d.id.as_deref());
    Ok(serialize_report(
        score,
        grade,
        domain_id,
        &parts,
        &out.findings,
    ))
}

fn estimated_mime_bytes(mail: &CheckMail<'_>) -> u64 {
    let content_bytes = (mail.html.len() + mail.text.len() + mail.subject.len()) as f64;
    let rows_sum = mail.attachments.iter().fold(0.0f64, |sum, r| {
        sum + (r.size as f64 / 3.0).ceil() * 4.0 * 1.04 + 2048.0
    });
    ((content_bytes * 1.4).ceil() + rows_sum + 16384.0).ceil() as u64
}

fn rendering(issues: &[Issue], out: &mut Collector) {
    let mut impact: Vec<(usize, f64)> = Vec::with_capacity(14);
    let mut top: Option<&Issue> = None;
    let mut largest = 0.0f64;
    for issue in issues {
        let factor = if issue.error { 1.0 } else { 0.25 };
        let mut reach = 0.0f64;
        for &c in &issue.clients {
            if let Some(slot) = impact.iter_mut().find(|(k, _)| *k == c) {
                if factor > slot.1 {
                    slot.1 = factor;
                }
            } else {
                impact.push((c, factor));
            }
            reach += CLIENT_SHARES[c] * factor;
        }
        if reach > largest {
            top = Some(issue);
            largest = reach;
        }
    }
    if let Some(top) = top {
        let total = impact
            .iter()
            .fold(0.0f64, |n, &(c, f)| n + CLIENT_SHARES[c] * f);
        let clients_list: Vec<&str> = top.clients.iter().map(|&c| client_name(c)).collect();
        out.add(
            CAT_RENDERING,
            "client-support",
            "warning",
            js_round(total) as u32,
            "Some clients need a fallback",
            format!(
                "The compatibility lint flags {} in {}.",
                top.feature,
                clients_list.join(", ")
            ),
            "Check how it looks in each mail app.",
            Some(Evidence::ClientSupport {
                issues: issues.len(),
                feature: top.feature.clone(),
            }),
            None,
        );
    }
}

fn authentication(d: Option<&DomainCtx>, host: &str, out: &mut Collector) {
    if d.is_none_or(|dom| dom.dmarc.is_none() || dom.dkim.is_none()) {
        out.add(
            CAT_AUTH,
            "auth-unknown",
            "info",
            0,
            "Authentication evidence is incomplete",
            "There is no complete, current cached observation for the exact From domain. Unknown checks are not scored.",
            format!("Check {host} in Domains."),
            None,
            None,
        );
    }
    let Some(d) = d else {
        return;
    };
    let records = format!("Finish setting up {host}.");
    if d.from_spf == Some(false) {
        out.add(
            CAT_AUTH,
            "spf-policy",
            "info",
            3,
            "Review the From domain SPF policy",
            "The most recent cached DNS check did not find a single restrictive SPF policy here. SPF authenticates the envelope domain; this is not a delivery verdict.",
            records.clone(),
            None,
            None,
        );
    }
    if !d.verified || d.dkim == Some(false) {
        out.add(
            CAT_AUTH,
            "dkim",
            "error",
            45,
            "Sender identity is not ready",
            "The exact domain is not verified for sending or its aligned DKIM signing is not ready.",
            records.clone(),
            None,
            None,
        );
    }
    if d.mail_from == Some(false) {
        out.add(
            CAT_AUTH,
            "mail-from",
            "warning",
            8,
            "No custom MAIL FROM",
            "The default SES envelope does not align with the From domain. DKIM can still satisfy DMARC.",
            records.clone(),
            None,
            None,
        );
    }
    if d.mail_from == Some(true) && d.spf == Some(false) {
        out.add(
            CAT_AUTH,
            "spf-alignment",
            "warning",
            16,
            "Custom MAIL FROM is not aligned",
            "Cached SES and DMARC checks do not confirm an aligned SPF path.",
            records.clone(),
            None,
            None,
        );
    }
    let dm = d.dmarc.as_deref();
    if matches!(dm, Some("invalid" | "missing"))
        || (dm.is_some_and(|s| !s.is_empty()) && d.dkim == Some(false) && d.spf == Some(false))
    {
        out.add(
            CAT_AUTH,
            "dmarc",
            "error",
            40,
            "No usable DMARC path",
            "Cached checks show a missing/invalid policy or no aligned identifier.",
            records,
            None,
            None,
        );
    }
    if dm == Some("none") {
        out.add(
            CAT_AUTH,
            "dmarc-monitor",
            "info",
            3,
            "DMARC is monitoring only",
            "p=none meets bulk-sender policy requirements but does not request enforcement.",
            "Inventory authorized senders before moving to quarantine or reject.",
            None,
            None,
        );
    }
    if d.rua == Some(false) && matches!(dm, Some("none" | "quarantine" | "reject")) {
        out.add(
            CAT_AUTH,
            "dmarc-reports",
            "info",
            2,
            "No DMARC aggregate reports",
            "No mailto reporting destination appears in the cached policy. This limits visibility, not authentication.",
            "Add a rua mailbox you operate and review the reports.",
            None,
            None,
        );
    }
    if let Some(age) = d.age_days
        && age < NEW_DOMAIN_DAYS
    {
        out.add(
            CAT_AUTH,
            "young-domain",
            "warning",
            18,
            "Recently registered domain",
            format!("Cached registration data puts the domain at {age} days old."),
            "Send small, steady amounts while the domain is new.",
            Some(Evidence::Days(age)),
            Some("sending"),
        );
    }
}

fn reputation(mail: &CheckMail<'_>, ctx: &CheckContext, out: &mut Collector) {
    if let Some(pool) = ctx.domain.as_ref().and_then(|d| d.pool.as_deref())
        && !pool.is_empty()
    {
        out.add(
            CAT_REPUTATION,
            "shared-pool",
            "info",
            0,
            "Hosted shared-IP delivery",
            format!(
                "The {pool} pool shares SES IP reputation; placement is not solely a property of the message."
            ),
            "Build your own domain history with consistent wanted mail.",
            None,
            None,
        );
    }
    let Some(s) = &ctx.standing else {
        return;
    };
    if s.warmup {
        out.add(
            CAT_REPUTATION,
            "warmup",
            "warning",
            22,
            "Sender is warming up",
            "There is not yet enough sending history for a graded sender score.",
            "Send a little more each day.",
            None,
            None,
        );
    }
    if let Some(score) = s.score
        && score < 80.0
    {
        let formatted = js_number(score).unwrap_or_else(|| score.to_string());
        out.add(
            CAT_REPUTATION,
            "sender-band",
            "warning",
            30,
            "Sender score below B",
            format!(
                "Current workspace sender score: {formatted} ({}).",
                grade_of(score)
            ),
            "Raise your sender score before sending more.",
            Some(Evidence::SenderScore(score)),
            None,
        );
    }
    if s.accepted != 0
        && s.bounced >= MIN_RATE_EVENTS
        && (s.bounced as f64) / (s.accepted as f64) > HARD_BOUNCE_SERIOUS
    {
        out.add(
            CAT_REPUTATION,
            "bounce-rate",
            "error",
            35,
            "Recent hard-bounce rate exceeds 2%",
            "At least two hard bounces in the last seven UTC dates.",
            "Remove addresses that bounce.",
            Some(Evidence::BounceRate {
                accepted: s.accepted,
                bounced: s.bounced,
            }),
            None,
        );
    }
    if s.accepted != 0
        && s.complained >= MIN_RATE_EVENTS
        && (s.complained as f64) / (s.accepted as f64) >= COMPLAINT_SERIOUS
    {
        out.add(
            CAT_REPUTATION,
            "complaint-rate",
            "error",
            45,
            "Recent complaint rate is at least 0.1%",
            "At least two complaints in the last seven UTC dates.",
            "Send only to people who asked for it.",
            Some(Evidence::ComplaintRate {
                accepted: s.accepted,
                complained: s.complained,
            }),
            None,
        );
    }
    if let Some(daily) = s.daily
        && let Some(rc) = mail.recipient_count
        && rc != 0
        && rc
            > if s.warmup {
                marketing_hour_for(daily)
            } else {
                daily
            }
    {
        out.add(
            CAT_REPUTATION,
            "burst",
            "warning",
            30,
            "Pace this audience",
            format!(
                "Planned volume is {rc} recipients against a {daily}/day allowance{}.",
                if s.warmup { " during warm-up" } else { "" }
            ),
            "Spread this send over several days.",
            Some(Evidence::Burst {
                recipients: rc,
                daily,
            }),
            None,
        );
    }
}

static PROMO_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i-u:\b(?:no credit check|you are a winner|this is not spam)\b)")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static UNSUB_URL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)unsub|opt-?out|preferences")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static RISKY_CT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r"(?i-u:^(?:text/html|application/(?:x-msdownload|javascript|x-sh|zip))\b)",
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

static TEXT_URL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r#"(?i)https?://[^\s\u{feff}<>"')]+"#)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static POSTAL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    // JS `/\b(?:p\.?\s*o\.?\s*box\s+\d+|\d{1,6}\s+(?:[\p{L}\d.'-]+\s+){0,5}(?:street|st|road|rd|avenue|ave|lane|ln|drive|dr|way|boulevard|blvd|suite))\b/iu`
    regex::RegexBuilder::new(
        r"(?i)(?-u:\b)(?:p\.?[ \t\n\r\x0b\x0c\u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}]*o\.?[ \t\n\r\x0b\x0c\u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}]*box[ \t\n\r\x0b\x0c\u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}]+[0-9]+|[0-9]{1,6}[ \t\n\r\x0b\x0c\u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}]+(?:[\p{L}0-9.'-]+[ \t\n\r\x0b\x0c\u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}]+){0,5}(?:street|st|road|rd|avenue|ave|lane|ln|drive|dr|way|boulevard|blvd|suite))(?-u:\b)",
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

static EXCL_RUN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"!{2,}|[!?]{3,}")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static PICTOGRAPHIC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"\p{Extended_Pictographic}")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

fn has_invisible_padding(visible: &str) -> bool {
    let is_pad = |c: char| {
        matches!(
            c,
            '\u{034f}' | '\u{200b}' | '\u{200c}' | '\u{2060}' | '\u{feff}'
        )
    };
    let mut after: Option<usize> = None;
    for c in visible.chars() {
        if let Some(count) = after {
            if is_pad(c) || jsws(c) || c == '\u{00a0}' {
                if count + 1 >= 3 {
                    return true;
                }
                after = Some(count + 1);
            } else {
                after = None;
            }
        } else if is_pad(c) {
            after = Some(0);
        }
    }
    false
}

fn is_ip_host(host: &str) -> bool {
    if host.starts_with('[') {
        return true;
    }
    let mut parts = host.split('.');
    let mut count = 0usize;
    for part in &mut parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn starts_with_http_ci(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://"))
        || (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://"))
}

fn is_valid_message_id(mid: &str) -> bool {
    let Some(inner) = mid.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
        return false;
    };
    let Some((left, right)) = inner.split_once('@') else {
        return false;
    };
    !left.is_empty()
        && !right.is_empty()
        && !right.contains('@')
        && !inner.chars().any(|c| matches!(c, '<' | '>') || jsws(c))
}

fn has_https_angle_target(list: &str) -> bool {
    let mut rest = list;
    while let Some(lt) = rest.find('<') {
        rest = rest.get(lt + 1..).unwrap_or("");
        if let Some(gt) = rest.find('>') {
            let inner = rest.get(..gt).unwrap_or("");
            if inner.len() > 8
                && inner.as_bytes()[..8].eq_ignore_ascii_case(b"https://")
                && !inner[8..]
                    .chars()
                    .any(|c| matches!(c, '<' | '>') || jsws(c))
            {
                return true;
            }
        }
    }
    false
}

fn content(
    mail: &CheckMail<'_>,
    from: &str,
    read: Option<&ReadHtml>,
    stats: Option<&HtmlStats>,
    overlap: Option<f64>,
    tags: &HashSet<String>,
    out: &mut Collector,
) -> (String, bool) {
    let visible = read.map_or("", |r| r.text.as_str());
    let copy = format!("{visible}\n{}", mail.text);
    if !mail.html.is_empty() && js_trim(mail.text).is_empty() {
        out.add(
            CAT_CONTENT,
            "text-part",
            "warning",
            32,
            "No plain-text alternative",
            "The HTML has no corresponding plain-text part.",
            "Add a plain-text version.",
            None,
            None,
        );
    }
    if !mail.html.is_empty()
        && !js_trim(mail.text).is_empty()
        && !js_trim(visible).is_empty()
        && overlap.unwrap_or(0.0) < 0.25
    {
        let sim = overlap.unwrap_or(0.0);
        out.add(
            CAT_CONTENT,
            "part-mismatch",
            "warning",
            52,
            "Text and HTML tell different stories",
            format!(
                "Only {}% word-set overlap between alternatives.",
                js_round(100.0 * sim) as u64
            ),
            "Make the plain-text version say the same as the HTML.",
            Some(Evidence::Similarity(sim)),
            None,
        );
    }
    if !mail.html.is_empty()
        && let Some(stats) = stats
    {
        let alt = read.map_or(0, |r| r.images.iter().filter(|&&has_alt| !has_alt).count());
        if !stats.image_rule_passes {
            let needed = stats
                .words_required_by_images
                .map_or_else(|| String::from("Infinity"), |n| n.to_string());
            out.add(
                CAT_CONTENT,
                "image-ratio",
                "warning",
                20,
                "Images outweigh readable copy",
                format!(
                    "{} visible words; the declared image area calls for {needed}.",
                    stats.words
                ),
                "Put the main message in text, not only in images.",
                None,
                None,
            );
        }
        if alt > 0 {
            out.add(
                CAT_CONTENT,
                "image-alt",
                "info",
                6,
                "Images without descriptive alt text",
                format!("{alt} image(s) have empty or missing alternatives."),
                "Describe informative images; decorative images can keep empty alt text.",
                Some(Evidence::Images(alt)),
                None,
            );
        }
        if stats.hidden_words > 0 || stats.recolored_words > 0 || has_invisible_padding(visible) {
            out.add(
                CAT_CONTENT,
                "hidden-text",
                "warning",
                16,
                "Hidden or hard-to-read text",
                "The HTML contains hidden words, very low contrast, tiny type or repeated invisible padding.",
                "Remove hidden or hard-to-read text.",
                None,
                None,
            );
        }
    }

    let mut hosts: HashSet<String> = HashSet::new();
    let mut short = false;
    let mut ip = false;
    let mut redirect = mail.tracking;
    let mut unsub = false;
    let html_links = read.map_or(&[][..], |r| r.links.as_slice());
    let mut text_links: Vec<&str> = Vec::new();
    if let Some(re) = TEXT_URL_RE.as_ref() {
        for m in re.find_iter(mail.text) {
            text_links.push(m.as_str());
        }
    }
    for value in html_links.iter().map(String::as_str).chain(text_links) {
        if !(starts_with_http_ci(value) || value.starts_with("//")) {
            continue;
        }
        let parsed = if value.starts_with("//") {
            Url::parse(&format!("https:{value}"))
        } else {
            Url::parse(value)
        };
        let Ok(u) = parsed else {
            continue;
        };
        let Some(hostname) = u.host_str() else {
            continue;
        };
        hosts.insert(hostname.to_owned());
        if SHORTENERS.contains(&hostname) {
            short = true;
        }
        if is_ip_host(hostname) {
            ip = true;
        }
        if !redirect && u.query_pairs().any(|(_, v)| starts_with_http_ci(&v)) {
            redirect = true;
        }
        if !unsub {
            let path_search = match u.query() {
                Some(q) if !q.is_empty() => format!("{}?{q}", u.path()),
                _ => u.path().to_owned(),
            };
            if UNSUB_URL_RE
                .as_ref()
                .is_some_and(|re| re.is_match(&path_search))
            {
                unsub = true;
            }
        }
    }

    if !hosts.is_empty() && !hosts.iter().any(|h| short_domain(h) == from) {
        out.add(
            CAT_CONTENT,
            "off-brand-links",
            "warning",
            25,
            "All link domains differ from the sender",
            "None of the web links shares the sender’s registrable domain. Third-party links can be legitimate.",
            "Link to your own website.",
            None,
            None,
        );
    }
    if read.is_some_and(|r| !r.mismatches.is_empty()) {
        out.add(
            CAT_CONTENT,
            "link-label",
            "warning",
            18,
            "Link label names a different host",
            "A displayed hostname differs from its actual destination.",
            "Make each link’s text match where it goes.",
            None,
            None,
        );
    }
    if short {
        out.add(
            CAT_CONTENT,
            "short-url",
            "warning",
            15,
            "Link shortener hides the destination",
            "A link uses a known public shortening service.",
            "Link to the page itself, not a shortened link.",
            None,
            None,
        );
    }
    if ip {
        out.add(
            CAT_CONTENT,
            "ip-link",
            "warning",
            20,
            "Link points to an IP address",
            "At least one web link has a numeric host instead of a recognizable domain.",
            "Link to a website name, not a number.",
            None,
            None,
        );
    }
    if redirect {
        out.add(
            CAT_CONTENT,
            "redirect",
            "info",
            5,
            "Link tracking or a nested destination",
            "Click tracking is enabled or a query parameter contains another URL. No redirect was followed.",
            "Use direct links where possible and avoid layered redirects.",
            None,
            None,
        );
    }
    let combined = format!("{} {copy}", mail.subject);
    if PROMO_RE.as_ref().is_some_and(|re| re.is_match(&combined)) {
        out.add(
            CAT_CONTENT,
            "promotional-phrase",
            "info",
            4,
            "High-pressure or unsolicited-mail phrasing",
            "Copy contains a credit, prize or unsolicited-mail claim. One phrase alone does not predict junk.",
            "Describe the specific offer and why the recipient is getting it.",
            None,
            None,
        );
    }
    let stats_subj = subject_stats(mail.subject);
    let excl_count = mail.subject.bytes().filter(|&b| b == b'!').count();
    if (stats_subj.length >= 10 && stats_subj.capitals_share.unwrap_or(0.0) > 0.65)
        || stats_subj.exclamation_runs > 0
        || excl_count >= 3
    {
        out.add(
            CAT_CONTENT,
            "shouting",
            "warning",
            8,
            "Subject reads as shouting",
            "The subject has a high share of capitals or repeated punctuation.",
            "Write the subject in ordinary sentence case.",
            None,
            None,
        );
    }
    if js_trim(mail.subject).is_empty() || stats_subj.length > 90 || stats_subj.emoji > 2 {
        out.add(
            CAT_CONTENT,
            "subject",
            "info",
            6,
            "Subject is empty, long or emoji-heavy",
            format!(
                "{} characters and {} pictographs.",
                stats_subj.length, stats_subj.emoji
            ),
            "Lead with the reason for the message in a concise descriptive subject.",
            None,
            None,
        );
    }
    if tags.contains("form") {
        out.add(
            CAT_CONTENT,
            "form",
            "warning",
            12,
            "Embedded form",
            "Form submission is blocked by many email clients.",
            "Link to a form on your website instead.",
            None,
            None,
        );
    }
    if tags.contains("script") {
        out.add(
            CAT_CONTENT,
            "script",
            "error",
            30,
            "Embedded script",
            "Email clients disable scripts; core content must not depend on them.",
            "Remove the scripts.",
            None,
            None,
        );
    }
    if !mail.attachments.is_empty() {
        let risky = mail.attachments.iter().any(|a| {
            blocked_extension(&a.filename).is_some()
                || RISKY_CT_RE
                    .as_ref()
                    .is_some_and(|re| re.is_match(&a.content_type))
        });
        out.add(
            CAT_CONTENT,
            "attachments",
            if risky { "error" } else { "info" },
            if risky { 30 } else { 0 },
            if risky {
                "Potentially blocked attachment"
            } else {
                "Message includes attachments"
            },
            format!(
                "{} file(s) checked by declared type and extension only.",
                mail.attachments.len()
            ),
            if risky {
                "Remove attachments that mail servers block."
            } else {
                "Keep expected files small and clearly identify them in the message."
            },
            None,
            None,
        );
    }
    (copy, unsub)
}

struct SubjectStats {
    length: usize,
    capitals_share: Option<f64>,
    exclamation_runs: usize,
    emoji: usize,
}

fn subject_stats(subject: &str) -> SubjectStats {
    let mut length = 0usize;
    let mut letters = 0usize;
    let mut capitals = 0usize;
    for c in subject.chars() {
        length += 1;
        if matches!(c.general_category_group(), GeneralCategoryGroup::Letter) {
            letters += 1;
            if matches!(c.general_category(), GeneralCategory::UppercaseLetter) {
                capitals += 1;
            }
        }
    }
    let capitals_share =
        (letters > 0).then(|| js_round((capitals as f64) / (letters as f64) * 1000.0) / 1000.0);
    let exclamation_runs = EXCL_RUN_RE
        .as_ref()
        .map_or(0, |re| re.find_iter(subject).count());
    let emoji = PICTOGRAPHIC_RE
        .as_ref()
        .map_or(0, |re| re.find_iter(subject).count());
    SubjectStats {
        length,
        capitals_share,
        exclamation_runs,
        emoji,
    }
}

fn compliance(mail: &CheckMail<'_>, copy: &str, unsub: bool, now_ms: i64, out: &mut Collector) {
    // JS: `!(mail.fromName || splitMailbox(mail.from).name)?.trim()`
    let mailbox_name;
    let display = match mail.from_name {
        Some(n) if !n.is_empty() => Some(n),
        _ => {
            mailbox_name = split_mailbox(mail.from).name;
            mailbox_name.as_deref()
        }
    };
    if display.is_none_or(|n| js_trim(n).is_empty()) {
        out.add(
            CAT_HEADERS,
            "display-name",
            "warning",
            30,
            "Sender has no display name",
            "Recipients see only an address in their inbox.",
            "Add a sender name.",
            None,
            None,
        );
    }
    if let Some(mid) = mail.headers.get("message-id")
        && !is_valid_message_id(mid)
    {
        out.add(
            CAT_HEADERS,
            "message-id",
            "warning",
            15,
            "Malformed Message-ID",
            "The supplied header is not a single bracketed message identifier.",
            "Remove your Message-ID header.",
            None,
            None,
        );
    }
    if let Some(date) = mail.date_header {
        let bad = match date {
            DateHeader::Invalid => true,
            DateHeader::Valid(ms) => ms > now_ms.saturating_add(DAY_MS),
        };
        if bad {
            out.add(
                CAT_HEADERS,
                "date",
                "warning",
                15,
                "Invalid or future Date",
                "The supplied Date cannot be parsed or is over a day in the future.",
                "Remove your Date header.",
                None,
                None,
            );
        }
    }
    if mail.stream != Stream::Marketing {
        return;
    }
    let list = mail
        .headers
        .get("list-unsubscribe")
        .map_or("", String::as_str);
    if !mail.generated_unsubscribe && !has_https_angle_target(list) {
        out.add(
            CAT_HEADERS,
            "unsubscribe-header",
            "error",
            30,
            "No HTTPS List-Unsubscribe target",
            "Marketing mail needs an HTTPS List-Unsubscribe endpoint for one-click unsubscribe (RFC 8058). Nightmail adds it to marketing mail it sends.",
            "Add one-click unsubscribe.",
            None,
            None,
        );
    }
    let post_ok = mail
        .headers
        .get("list-unsubscribe-post")
        .is_some_and(|v| js_trim(v).to_lowercase() == "list-unsubscribe=one-click");
    if !mail.generated_unsubscribe && !post_ok {
        out.add(
            CAT_HEADERS,
            "unsubscribe-post",
            "error",
            20,
            "One-click POST not declared",
            "The RFC 8058 opt-out header, List-Unsubscribe-Post: List-Unsubscribe=One-Click, is absent or invalid. Nightmail adds it to marketing mail it sends.",
            "Add one-click unsubscribe.",
            None,
            None,
        );
    }
    if !mail.generated_unsubscribe && !unsub {
        out.add(
            CAT_HEADERS,
            "unsubscribe-link",
            "error",
            25,
            "No recognizable opt-out link",
            "No HTTP unsubscribe, opt-out or preference link was recognized in the body.",
            "Add an unsubscribe link.",
            None,
            None,
        );
    }
    if mail.generated_unsubscribe {
        if mail.postal_address == Some(false) {
            out.add(
                CAT_HEADERS,
                "postal-address",
                "warning",
                18,
                "No postal address",
                "The workspace has no postal address for the footer of its marketing mail, which US law (CAN-SPAM) requires.",
                "Add your postal address.",
                None,
                Some("workspace"),
            );
        }
    } else if !POSTAL_RE.as_ref().is_some_and(|re| re.is_match(copy)) {
        out.add(
            CAT_HEADERS,
            "postal-address",
            "warning",
            18,
            "Check the mailing address",
            "No recognizable postal address was found. The heuristic is English-oriented, not a legal determination.",
            "Add your postal address to the footer.",
            None,
            None,
        );
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| String::from("\"\"")));
}

fn push_js_f64(out: &mut String, v: f64) {
    out.push_str(&js_number(v).unwrap_or_else(|| String::from("0")));
}

fn serialize_report(
    score: u32,
    grade: &str,
    domain_id: Option<&str>,
    parts: &[(&str, u32, u32); 6],
    findings: &[Finding],
) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(512 + findings.len() * 192);
    write!(out, r#"{{"score":{score},"grade":"#).unwrap_or_default();
    push_json_str(&mut out, grade);
    out.push_str(r#","domainId":"#);
    match domain_id {
        Some(id) => push_json_str(&mut out, id),
        None => out.push_str("null"),
    }
    out.push_str(r#","categories":["#);
    for (i, &(id, s, w)) in parts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(r#"{"id":"#);
        push_json_str(&mut out, id);
        write!(out, r#","score":{s},"weight":{w}}}"#).unwrap_or_default();
    }
    out.push_str(r#"],"findings":["#);
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(r#"{"ruleId":"#);
        push_json_str(&mut out, f.rule_id);
        out.push_str(r#","category":"#);
        push_json_str(&mut out, f.category);
        out.push_str(r#","severity":"#);
        push_json_str(&mut out, f.severity);
        out.push_str(r#","title":"#);
        push_json_str(&mut out, f.title);
        out.push_str(r#","detail":"#);
        push_json_str(&mut out, &f.detail);
        out.push_str(r#","fix":"#);
        push_json_str(&mut out, &f.fix);
        out.push_str(r#","fixIn":"#);
        push_json_str(&mut out, f.fix_in);
        if let Some(ev) = &f.evidence {
            out.push_str(r#","evidence":{"#);
            match ev {
                Evidence::ClientSupport { issues, feature } => {
                    write!(out, r#""issues":{issues},"feature":"#).unwrap_or_default();
                    push_json_str(&mut out, feature);
                }
                Evidence::Days(days) => {
                    write!(out, r#""days":{days}"#).unwrap_or_default();
                }
                Evidence::SenderScore(v) => {
                    out.push_str(r#""senderScore":"#);
                    push_js_f64(&mut out, *v);
                }
                Evidence::BounceRate { accepted, bounced } => {
                    write!(out, r#""accepted":{accepted},"bounced":{bounced}"#).unwrap_or_default();
                }
                Evidence::ComplaintRate {
                    accepted,
                    complained,
                } => {
                    write!(out, r#""accepted":{accepted},"complained":{complained}"#)
                        .unwrap_or_default();
                }
                Evidence::Burst { recipients, daily } => {
                    write!(out, r#""recipients":{recipients},"daily":{daily}"#).unwrap_or_default();
                }
                Evidence::Similarity(v) => {
                    out.push_str(r#""similarity":"#);
                    push_js_f64(&mut out, *v);
                }
                Evidence::Images(images) => {
                    write!(out, r#""images":{images}"#).unwrap_or_default();
                }
                Evidence::HtmlBytes(html_bytes) => {
                    write!(out, r#""htmlBytes":{html_bytes}"#).unwrap_or_default();
                }
                Evidence::ScreenBytes {
                    screened_bytes,
                    limit_bytes,
                    remaining_bytes,
                } => {
                    write!(
                        out,
                        r#""screenedBytes":{screened_bytes},"limitBytes":{limit_bytes},"remainingBytes":{remaining_bytes}"#
                    )
                    .unwrap_or_default();
                }
                Evidence::MimeSize {
                    estimated_bytes,
                    limit_bytes,
                } => {
                    write!(
                        out,
                        r#""estimatedBytes":{estimated_bytes},"limitBytes":{limit_bytes}"#
                    )
                    .unwrap_or_default();
                }
            }
            out.push('}');
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::respond::RequestId;

    const NOW: i64 = 1_797_638_400_000; // 2026-12-19T00:00:00.000Z

    fn test_settings() -> Owned {
        let env = |k: &str| match k {
            "NIGHTMAIL_TS_UPSTREAM" => Some("http://127.0.0.1:8787".into()),
            "DATABASE_URL" => Some("postgres://localhost/db".into()),
            "PUBLIC_URL" => Some("https://nightmail.dev".into()),
            _ => None,
        };
        crate::config::Config::load(env).unwrap().owned.unwrap()
    }

    fn base_mail<'a>(
        headers: &'a HashMap<String, String>,
        attachments: &'a [Attachment],
    ) -> CheckMail<'a> {
        CheckMail {
            from: "Shop <orders@shop.example.com>",
            from_name: None,
            subject: "Your order has shipped",
            html: "<p>Your order has shipped. Tracking details are available in your account.</p>",
            html_over_limit: false,
            text: "Your order has shipped. Tracking details are available in your account.",
            stream: Stream::Transactional,
            headers,
            date_header: None,
            tracking: false,
            generated_unsubscribe: false,
            postal_address: None,
            recipient_count: None,
            attachments,
        }
    }

    #[test]
    fn golden_parity_matches_typescript_byte_for_byte() {
        let headers = HashMap::new();
        let attachments = Vec::new();

        // chk1 at 24 KiB standalone default and 64 KiB HTTP message default.
        let mail = base_mail(&headers, &attachments);
        let ctx_24k = CheckContext {
            screen_limit_bytes: 24_576,
            ..CheckContext::default()
        };
        assert_eq!(
            check_mail_json(&mail, &ctx_24k, NOW).unwrap(),
            r#"{"score":100,"grade":"A+","domainId":null,"categories":[{"id":"authentication","score":100,"weight":0},{"id":"content","score":100,"weight":33},{"id":"headers","score":100,"weight":15},{"id":"size","score":100,"weight":12},{"id":"rendering","score":100,"weight":5},{"id":"reputation","score":100,"weight":0}],"findings":[{"ruleId":"auth-unknown","category":"authentication","severity":"info","title":"Authentication evidence is incomplete","detail":"There is no complete, current cached observation for the exact From domain. Unknown checks are not scored.","fix":"Check shop.example.com in Domains.","fixIn":"domain"},{"ruleId":"client-support","category":"rendering","severity":"warning","title":"Some clients need a fallback","detail":"The compatibility lint flags html-p in outlook-new-windows.","fix":"Check how it looks in each mail app.","fixIn":"message","evidence":{"issues":1,"feature":"html-p"}},{"ruleId":"screen-bytes","category":"size","severity":"info","title":"Hosted screened-text budget","detail":"143 of 24576 UTF-8 bytes (24433 bytes remaining; submitted).","fix":"Keep room for personalization and the final footer.","fixIn":"message","evidence":{"screenedBytes":143,"limitBytes":24576,"remainingBytes":24433}},{"ruleId":"mime-size","category":"size","severity":"info","title":"Estimated total MIME size","detail":"Nightmail’s conservative estimate is 16624 bytes including transfer encoding and headers; not an observed wire size.","fix":"Reduce attachments or link to large documents if near the 40 MB limit.","fixIn":"message","evidence":{"estimatedBytes":16624,"limitBytes":40000000}}]}"#
        );
        let ctx_64k = CheckContext {
            screen_limit_bytes: 65_536,
            ..CheckContext::default()
        };
        assert_eq!(
            check_mail_json(&mail, &ctx_64k, NOW).unwrap(),
            r#"{"score":100,"grade":"A+","domainId":null,"categories":[{"id":"authentication","score":100,"weight":0},{"id":"content","score":100,"weight":33},{"id":"headers","score":100,"weight":15},{"id":"size","score":100,"weight":12},{"id":"rendering","score":100,"weight":5},{"id":"reputation","score":100,"weight":0}],"findings":[{"ruleId":"auth-unknown","category":"authentication","severity":"info","title":"Authentication evidence is incomplete","detail":"There is no complete, current cached observation for the exact From domain. Unknown checks are not scored.","fix":"Check shop.example.com in Domains.","fixIn":"domain"},{"ruleId":"client-support","category":"rendering","severity":"warning","title":"Some clients need a fallback","detail":"The compatibility lint flags html-p in outlook-new-windows.","fix":"Check how it looks in each mail app.","fixIn":"message","evidence":{"issues":1,"feature":"html-p"}},{"ruleId":"screen-bytes","category":"size","severity":"info","title":"Hosted screened-text budget","detail":"143 of 65536 UTF-8 bytes (65393 bytes remaining; submitted).","fix":"Keep room for personalization and the final footer.","fixIn":"message","evidence":{"screenedBytes":143,"limitBytes":65536,"remainingBytes":65393}},{"ruleId":"mime-size","category":"size","severity":"info","title":"Estimated total MIME size","detail":"Nightmail’s conservative estimate is 16624 bytes including transfer encoding and headers; not an observed wire size.","fix":"Reduce attachments or link to large documents if near the 40 MB limit.","fixIn":"message","evidence":{"estimatedBytes":16624,"limitBytes":40000000}}]}"#
        );

        // Risky marketing draft from api.acceptance.test.ts with unrestricted empty warmup standing.
        let risky = CheckMail {
            from: "orders@shop.example.com",
            subject: "YOU ARE A WINNER!!!",
            html: r#"<p>Your monthly subscription has been renewed.</p><form action="https://192.0.2.1"><input></form><script src="https://example.net/never-fetch.js"></script><img src="http://192.0.2.1/pixel"><a href="https://bit.ly/fixture">Confirm</a>"#,
            text: "An unrelated synthetic fixture.",
            stream: Stream::Marketing,
            ..base_mail(&headers, &attachments)
        };
        let warmup_ctx = CheckContext {
            screen_limit_bytes: 65_536,
            standing: Some(StandingCtx {
                score: None,
                warmup: true,
                accepted: 0,
                bounced: 0,
                complained: 0,
                daily: None,
            }),
            domain: None,
        };
        assert_eq!(
            check_mail_json(&risky, &warmup_ctx, NOW).unwrap(),
            r#"{"score":36,"grade":"F","domainId":null,"categories":[{"id":"authentication","score":100,"weight":0},{"id":"content","score":0,"weight":33},{"id":"headers","score":0,"weight":15},{"id":"size","score":100,"weight":12},{"id":"rendering","score":95,"weight":5},{"id":"reputation","score":78,"weight":15}],"findings":[{"ruleId":"auth-unknown","category":"authentication","severity":"info","title":"Authentication evidence is incomplete","detail":"There is no complete, current cached observation for the exact From domain. Unknown checks are not scored.","fix":"Check shop.example.com in Domains.","fixIn":"domain"},{"ruleId":"client-support","category":"rendering","severity":"warning","title":"Some clients need a fallback","detail":"The compatibility lint flags html-form in gmail-ios-non-google, outlook-classic-windows.","fix":"Check how it looks in each mail app.","fixIn":"message","evidence":{"issues":6,"feature":"html-form"}},{"ruleId":"part-mismatch","category":"content","severity":"warning","title":"Text and HTML tell different stories","detail":"Only 0% word-set overlap between alternatives.","fix":"Make the plain-text version say the same as the HTML.","fixIn":"message","evidence":{"similarity":0}},{"ruleId":"image-ratio","category":"content","severity":"warning","title":"Images outweigh readable copy","detail":"7 visible words; the declared image area calls for 28.","fix":"Put the main message in text, not only in images.","fixIn":"message"},{"ruleId":"image-alt","category":"content","severity":"info","title":"Images without descriptive alt text","detail":"1 image(s) have empty or missing alternatives.","fix":"Describe informative images; decorative images can keep empty alt text.","fixIn":"message","evidence":{"images":1}},{"ruleId":"off-brand-links","category":"content","severity":"warning","title":"All link domains differ from the sender","detail":"None of the web links shares the sender’s registrable domain. Third-party links can be legitimate.","fix":"Link to your own website.","fixIn":"message"},{"ruleId":"short-url","category":"content","severity":"warning","title":"Link shortener hides the destination","detail":"A link uses a known public shortening service.","fix":"Link to the page itself, not a shortened link.","fixIn":"message"},{"ruleId":"promotional-phrase","category":"content","severity":"info","title":"High-pressure or unsolicited-mail phrasing","detail":"Copy contains a credit, prize or unsolicited-mail claim. One phrase alone does not predict junk.","fix":"Describe the specific offer and why the recipient is getting it.","fixIn":"message"},{"ruleId":"shouting","category":"content","severity":"warning","title":"Subject reads as shouting","detail":"The subject has a high share of capitals or repeated punctuation.","fix":"Write the subject in ordinary sentence case.","fixIn":"message"},{"ruleId":"form","category":"content","severity":"warning","title":"Embedded form","detail":"Form submission is blocked by many email clients.","fix":"Link to a form on your website instead.","fixIn":"message"},{"ruleId":"script","category":"content","severity":"error","title":"Embedded script","detail":"Email clients disable scripts; core content must not depend on them.","fix":"Remove the scripts.","fixIn":"message"},{"ruleId":"display-name","category":"headers","severity":"warning","title":"Sender has no display name","detail":"Recipients see only an address in their inbox.","fix":"Add a sender name.","fixIn":"message"},{"ruleId":"unsubscribe-header","category":"headers","severity":"error","title":"No HTTPS List-Unsubscribe target","detail":"Marketing mail needs an HTTPS List-Unsubscribe endpoint for one-click unsubscribe (RFC 8058). Nightmail adds it to marketing mail it sends.","fix":"Add one-click unsubscribe.","fixIn":"message"},{"ruleId":"unsubscribe-post","category":"headers","severity":"error","title":"One-click POST not declared","detail":"The RFC 8058 opt-out header, List-Unsubscribe-Post: List-Unsubscribe=One-Click, is absent or invalid. Nightmail adds it to marketing mail it sends.","fix":"Add one-click unsubscribe.","fixIn":"message"},{"ruleId":"unsubscribe-link","category":"headers","severity":"error","title":"No recognizable opt-out link","detail":"No HTTP unsubscribe, opt-out or preference link was recognized in the body.","fix":"Add an unsubscribe link.","fixIn":"message"},{"ruleId":"postal-address","category":"headers","severity":"warning","title":"Check the mailing address","detail":"No recognizable postal address was found. The heuristic is English-oriented, not a legal determination.","fix":"Add your postal address to the footer.","fixIn":"message"},{"ruleId":"screen-bytes","category":"size","severity":"info","title":"Hosted screened-text budget","detail":"83 of 65536 UTF-8 bytes (65453 bytes remaining; submitted).","fix":"Keep room for personalization and the final footer.","fixIn":"message","evidence":{"screenedBytes":83,"limitBytes":65536,"remainingBytes":65453}},{"ruleId":"mime-size","category":"size","severity":"info","title":"Estimated total MIME size","detail":"Nightmail’s conservative estimate is 16781 bytes including transfer encoding and headers; not an observed wire size.","fix":"Reduce attachments or link to large documents if near the 40 MB limit.","fixIn":"message","evidence":{"estimatedBytes":16781,"limitBytes":40000000}},{"ruleId":"warmup","category":"reputation","severity":"warning","title":"Sender is warming up","detail":"There is not yet enough sending history for a graded sender score.","fix":"Send a little more each day.","fixIn":"sending"}]}"#
        );

        // Campaign rendered via previews_r6b::render_block_html at 128 KiB campaign limit.
        let (camp_html, camp_text) = previews_r6b::render_block_html(
            "<p>Updates from the shop.</p>",
            "Shop review",
            "CAMPAIGN_CONTENT_INVALID",
        )
        .unwrap();
        assert_eq!(inspect_html_supported(&camp_html), HtmlSupport::Ok);
        let camp = CheckMail {
            from: "newsletter@shop.example.com",
            from_name: Some("Shop"),
            subject: "Shop review",
            html: &camp_html,
            text: &camp_text,
            stream: Stream::Marketing,
            generated_unsubscribe: true,
            postal_address: Some(false),
            recipient_count: Some(1),
            ..base_mail(&headers, &attachments)
        };
        let camp_ctx = CheckContext {
            screen_limit_bytes: 131_072,
            ..warmup_ctx
        };
        assert_eq!(
            check_mail_json(&camp, &camp_ctx, NOW).unwrap(),
            r#"{"score":89,"grade":"B","domainId":null,"categories":[{"id":"authentication","score":100,"weight":0},{"id":"content","score":100,"weight":33},{"id":"headers","score":82,"weight":15},{"id":"size","score":100,"weight":12},{"id":"rendering","score":40,"weight":5},{"id":"reputation","score":78,"weight":15}],"findings":[{"ruleId":"auth-unknown","category":"authentication","severity":"info","title":"Authentication evidence is incomplete","detail":"There is no complete, current cached observation for the exact From domain. Unknown checks are not scored.","fix":"Check shop.example.com in Domains.","fixIn":"domain"},{"ruleId":"client-support","category":"rendering","severity":"warning","title":"Some clients need a fallback","detail":"The compatibility lint flags html-meta-color-scheme in gmail-web, apple-mail-ios, outlook-web, outlook-mac, outlook-classic-windows, yahoo-web, aol-web, samsung-email.","fix":"Check how it looks in each mail app.","fixIn":"message","evidence":{"issues":36,"feature":"html-meta-color-scheme"}},{"ruleId":"postal-address","category":"headers","severity":"warning","title":"No postal address","detail":"The workspace has no postal address for the footer of its marketing mail, which US law (CAN-SPAM) requires.","fix":"Add your postal address.","fixIn":"workspace"},{"ruleId":"screen-bytes","category":"size","severity":"info","title":"Hosted screened-text budget","detail":"45 of 131072 UTF-8 bytes (131027 bytes remaining; submitted).","fix":"Keep room for personalization and the final footer.","fixIn":"message","evidence":{"screenedBytes":45,"limitBytes":131072,"remainingBytes":131027}},{"ruleId":"mime-size","category":"size","severity":"info","title":"Estimated total MIME size","detail":"Nightmail’s conservative estimate is 18084 bytes including transfer encoding and headers; not an observed wire size.","fix":"Reduce attachments or link to large documents if near the 40 MB limit.","fixIn":"message","evidence":{"estimatedBytes":18084,"limitBytes":40000000}},{"ruleId":"warmup","category":"reputation","severity":"warning","title":"Sender is warming up","detail":"There is not yet enough sending history for a graded sender score.","fix":"Send a little more each day.","fixIn":"sending"}]}"#
        );

        // Full authentication + reputation failures.
        let bad_auth = CheckMail {
            from: "Shop <a@shop.example.com>",
            subject: "Hi 🎉🔥🚀",
            html: "<p>Hello world</p>",
            text: "",
            recipient_count: Some(200),
            ..base_mail(&headers, &attachments)
        };
        let bad_ctx = CheckContext {
            screen_limit_bytes: 65_536,
            domain: Some(DomainCtx {
                id: Some("dom_bad".to_owned()),
                verified: false,
                dkim: Some(false),
                mail_from: Some(true),
                spf: Some(false),
                from_spf: Some(false),
                dmarc: Some("none".to_owned()),
                rua: Some(false),
                age_days: Some(5),
                pool: Some("probation".to_owned()),
            }),
            standing: Some(StandingCtx {
                score: Some(72.0),
                warmup: true,
                accepted: 100,
                bounced: 3,
                complained: 2,
                daily: Some(500),
            }),
        };
        assert_eq!(
            check_mail_json(&bad_auth, &bad_ctx, NOW).unwrap(),
            r#"{"score":52,"grade":"F","domainId":"dom_bad","categories":[{"id":"authentication","score":0,"weight":20},{"id":"content","score":62,"weight":33},{"id":"headers","score":100,"weight":15},{"id":"size","score":100,"weight":12},{"id":"rendering","score":100,"weight":5},{"id":"reputation","score":0,"weight":15}],"findings":[{"ruleId":"spf-policy","category":"authentication","severity":"info","title":"Review the From domain SPF policy","detail":"The most recent cached DNS check did not find a single restrictive SPF policy here. SPF authenticates the envelope domain; this is not a delivery verdict.","fix":"Finish setting up shop.example.com.","fixIn":"domain"},{"ruleId":"dkim","category":"authentication","severity":"error","title":"Sender identity is not ready","detail":"The exact domain is not verified for sending or its aligned DKIM signing is not ready.","fix":"Finish setting up shop.example.com.","fixIn":"domain"},{"ruleId":"spf-alignment","category":"authentication","severity":"warning","title":"Custom MAIL FROM is not aligned","detail":"Cached SES and DMARC checks do not confirm an aligned SPF path.","fix":"Finish setting up shop.example.com.","fixIn":"domain"},{"ruleId":"dmarc","category":"authentication","severity":"error","title":"No usable DMARC path","detail":"Cached checks show a missing/invalid policy or no aligned identifier.","fix":"Finish setting up shop.example.com.","fixIn":"domain"},{"ruleId":"dmarc-monitor","category":"authentication","severity":"info","title":"DMARC is monitoring only","detail":"p=none meets bulk-sender policy requirements but does not request enforcement.","fix":"Inventory authorized senders before moving to quarantine or reject.","fixIn":"domain"},{"ruleId":"dmarc-reports","category":"authentication","severity":"info","title":"No DMARC aggregate reports","detail":"No mailto reporting destination appears in the cached policy. This limits visibility, not authentication.","fix":"Add a rua mailbox you operate and review the reports.","fixIn":"domain"},{"ruleId":"young-domain","category":"authentication","severity":"warning","title":"Recently registered domain","detail":"Cached registration data puts the domain at 5 days old.","fix":"Send small, steady amounts while the domain is new.","fixIn":"sending","evidence":{"days":5}},{"ruleId":"client-support","category":"rendering","severity":"warning","title":"Some clients need a fallback","detail":"The compatibility lint flags html-p in outlook-new-windows.","fix":"Check how it looks in each mail app.","fixIn":"message","evidence":{"issues":1,"feature":"html-p"}},{"ruleId":"text-part","category":"content","severity":"warning","title":"No plain-text alternative","detail":"The HTML has no corresponding plain-text part.","fix":"Add a plain-text version.","fixIn":"message"},{"ruleId":"subject","category":"content","severity":"info","title":"Subject is empty, long or emoji-heavy","detail":"6 characters and 3 pictographs.","fix":"Lead with the reason for the message in a concise descriptive subject.","fixIn":"message"},{"ruleId":"screen-bytes","category":"size","severity":"info","title":"Hosted screened-text budget","detail":"11 of 65536 UTF-8 bytes (65525 bytes remaining; submitted).","fix":"Keep room for personalization and the final footer.","fixIn":"message","evidence":{"screenedBytes":11,"limitBytes":65536,"remainingBytes":65525}},{"ruleId":"mime-size","category":"size","severity":"info","title":"Estimated total MIME size","detail":"Nightmail’s conservative estimate is 16431 bytes including transfer encoding and headers; not an observed wire size.","fix":"Reduce attachments or link to large documents if near the 40 MB limit.","fixIn":"message","evidence":{"estimatedBytes":16431,"limitBytes":40000000}},{"ruleId":"shared-pool","category":"reputation","severity":"info","title":"Hosted shared-IP delivery","detail":"The probation pool shares SES IP reputation; placement is not solely a property of the message.","fix":"Build your own domain history with consistent wanted mail.","fixIn":"sending"},{"ruleId":"warmup","category":"reputation","severity":"warning","title":"Sender is warming up","detail":"There is not yet enough sending history for a graded sender score.","fix":"Send a little more each day.","fixIn":"sending"},{"ruleId":"sender-band","category":"reputation","severity":"warning","title":"Sender score below B","detail":"Current workspace sender score: 72 (C).","fix":"Raise your sender score before sending more.","fixIn":"sending","evidence":{"senderScore":72}},{"ruleId":"bounce-rate","category":"reputation","severity":"error","title":"Recent hard-bounce rate exceeds 2%","detail":"At least two hard bounces in the last seven UTC dates.","fix":"Remove addresses that bounce.","fixIn":"sending","evidence":{"accepted":100,"bounced":3}},{"ruleId":"complaint-rate","category":"reputation","severity":"error","title":"Recent complaint rate is at least 0.1%","detail":"At least two complaints in the last seven UTC dates.","fix":"Send only to people who asked for it.","fixIn":"sending","evidence":{"accepted":100,"complained":2}},{"ruleId":"burst","category":"reputation","severity":"warning","title":"Pace this audience","detail":"Planned volume is 200 recipients against a 500/day allowance during warm-up.","fix":"Spread this send over several days.","fixIn":"sending","evidence":{"recipients":200,"daily":500}}]}"#
        );

        // CSS custom properties, hidden/recolored text, preheader, image area & repeating decimal similarity.
        let styled = CheckMail {
            from: "Shop <a@shop.example.com>",
            subject: "Styled check",
            html: r#"<!doctype html><head><style>.ghost { color: #ffffff; background: white; } .hid { visibility: hidden; } .after::after { content: "bonus text"; } :root { --lbl: "var text"; } .v::before { content: var(--lbl); }</style></head><body><div style="display:none;max-height:0">Quiet preheader preview line</div><p class="ghost">invisible white</p><p class="hid">hidden</p><p class="after v">visible</p><img width="800" height="600" src="https://shop.example.com/a.png" alt="banner"><img width="100" height="100" src="https://shop.example.com/b.png"></body>"#,
            text: "visible",
            ..base_mail(&headers, &attachments)
        };
        assert_eq!(
            check_mail_json(&styled, &ctx_64k, NOW).unwrap(),
            r#"{"score":51,"grade":"F","domainId":null,"categories":[{"id":"authentication","score":100,"weight":0},{"id":"content","score":6,"weight":33},{"id":"headers","score":100,"weight":15},{"id":"size","score":100,"weight":12},{"id":"rendering","score":78,"weight":5},{"id":"reputation","score":100,"weight":0}],"findings":[{"ruleId":"auth-unknown","category":"authentication","severity":"info","title":"Authentication evidence is incomplete","detail":"There is no complete, current cached observation for the exact From domain. Unknown checks are not scored.","fix":"Check shop.example.com in Domains.","fixIn":"domain"},{"ruleId":"client-support","category":"rendering","severity":"warning","title":"Some clients need a fallback","detail":"The compatibility lint flags css-variables in gmail-web, gmail-ios, gmail-android, gmail-ios-non-google, gmail-android-non-google, outlook-web, outlook-mac, outlook-classic-windows, yahoo-web, aol-web.","fix":"Check how it looks in each mail app.","fixIn":"message","evidence":{"issues":25,"feature":"css-variables"}},{"ruleId":"part-mismatch","category":"content","severity":"warning","title":"Text and HTML tell different stories","detail":"Only 8% word-set overlap between alternatives.","fix":"Make the plain-text version say the same as the HTML.","fixIn":"message","evidence":{"similarity":0.08333333333333333}},{"ruleId":"image-ratio","category":"content","severity":"warning","title":"Images outweigh readable copy","detail":"4 visible words; the declared image area calls for 63.","fix":"Put the main message in text, not only in images.","fixIn":"message"},{"ruleId":"image-alt","category":"content","severity":"info","title":"Images without descriptive alt text","detail":"1 image(s) have empty or missing alternatives.","fix":"Describe informative images; decorative images can keep empty alt text.","fixIn":"message","evidence":{"images":1}},{"ruleId":"hidden-text","category":"content","severity":"warning","title":"Hidden or hard-to-read text","detail":"The HTML contains hidden words, very low contrast, tiny type or repeated invisible padding.","fix":"Remove hidden or hard-to-read text.","fixIn":"message"},{"ruleId":"screen-bytes","category":"size","severity":"info","title":"Hosted screened-text budget","detail":"94 of 65536 UTF-8 bytes (65442 bytes remaining; submitted).","fix":"Keep room for personalization and the final footer.","fixIn":"message","evidence":{"screenedBytes":94,"limitBytes":65536,"remainingBytes":65442}},{"ruleId":"mime-size","category":"size","severity":"info","title":"Estimated total MIME size","detail":"Nightmail’s conservative estimate is 17177 bytes including transfer encoding and headers; not an observed wire size.","fix":"Reduce attachments or link to large documents if near the 40 MB limit.","fixIn":"message","evidence":{"estimatedBytes":17177,"limitBytes":40000000}}]}"#
        );
    }

    #[test]
    fn prepare_validation_and_passthroughs() {
        let s = test_settings();
        let prep = |body: &str| prepare(EmailCheckR7bTarget::CheckEmail, body.as_bytes(), &s);

        assert!(matches!(
            prep(r#"{"emailId":"em_1"}"#),
            Some(Command::Email { .. })
        ));
        assert!(matches!(
            prep(r#"{"campaignId":"cmp_1"}"#),
            Some(Command::Campaign { .. })
        ));
        assert!(matches!(
            prep(r#"{"from":"a@b.com","subject":"hi","text":"ok","stream":"transactional"}"#),
            Some(Command::Draft(_))
        ));
        assert!(matches!(
            prep(
                r#"{"from":"\"\" <a@b.com>","fromName":"","subject":"","text":"ok","stream":"marketing"}"#
            ),
            Some(Command::Draft(_))
        ));

        // Invalid & unowned shapes return None (pass through untouched).
        for body in [
            r#"{}"#,
            r#"[]"#,
            r#"{"emailId":""}"#,
            r#"{"campaignId":""}"#,
            r#"{"emailId":"a","campaignId":"b"}"#,
            r#"{"emailId":"a\u0000b"}"#,
            r#"{"from":"a@b.com","subject":"hi","text":"   ","stream":"transactional"}"#,
            r#"{"from":"a@b.com","subject":"hi","text":"ok","stream":"other"}"#,
            r#"{"from":"bad","subject":"hi","text":"ok","stream":"transactional"}"#,
            r#"{"from":"a'@b.com","subject":"hi","text":"ok","stream":"transactional"}"#,
            r#"{"from":"Café <a@b.com>","subject":"hi","text":"ok","stream":"transactional"}"#,
            r#"{"from":"=?UTF-8?Q?A?= <a@b.com>","subject":"hi","text":"ok","stream":"transactional"}"#,
            r#"{"from":"a@b.com","subject":"hi","text":"ok","stream":"transactional","headers":{"X-A":"1","x-a":"2"}}"#,
            r#"{"from":"a@b.com","subject":"hi","text":"ok","stream":"transactional","headers":{"Date":"next tuesday"}}"#,
            r#"{"from":"a@b.com","subject":"hi","html":"<p>a\u0000b</p>","stream":"transactional"}"#,
            r#"{"from":"a@b.com","subject":"hi","text":"ok","stream":"transactional","attachments":[{"filename":"a.txt","contentType":"text/plain","size":1.5}]}"#,
            r#"{"from":"a@b.com","subject":"hi","text":"ok","stream":"transactional","attachments":[{"filename":"a/b.txt","contentType":"text/plain","size":1}]}"#,
            r#"{"from":"a@b.com","subject":"hi","text":"ok","stream":"transactional","attachments":[{"filename":"a.txt","contentType":"bad","size":1}]}"#,
            r#"{"from":"a@b.com","subject":"hi","text":"ok","stream":"transactional","extra":1}"#,
        ] {
            assert!(prep(body).is_none(), "expected None for {body}");
        }

        // Malformed, control-char, deeply nested, and >256 KiB HTML are all accepted by prepare()
        // without parsing HTML so execute_draft() authenticates before inspecting the markup.
        for deferred in [
            r#"{"from":"a@b.com","subject":"hi","html":"<div/>","stream":"transactional"}"#,
            r#"{"from":"a@b.com","subject":"hi","html":"<p>a\u000bb</p>","stream":"transactional"}"#,
            r#"{"from":"a@b.com","subject":"hi","html":"<p attr=\"a\"b=\"c\"><1<!-- --!>","stream":"transactional"}"#,
        ] {
            assert!(
                matches!(prep(deferred), Some(Command::Draft(_))),
                "expected prepare() to defer HTML inspection for {deferred}"
            );
        }
        let deep_html = "<div>".repeat(400);
        let deep = format!(
            r#"{{"from":"a@b.com","subject":"hi","html":"{deep_html}","stream":"transactional"}}"#
        );
        assert!(matches!(prep(&deep), Some(Command::Draft(_))));
        assert_eq!(inspect_html_supported(&deep_html), HtmlSupport::OverLimit);
        let big_html = "a".repeat(256 * 1024 + 1);
        let big = format!(
            r#"{{"from":"a@b.com","subject":"hi","html":"{big_html}","stream":"transactional"}}"#
        );
        assert!(matches!(prep(&big), Some(Command::Draft(_))));
        assert_eq!(inspect_html_supported(&big_html), HtmlSupport::OverLimit);
        let too_big_u16 = format!(
            r#"{{"from":"a@b.com","subject":"hi","html":"{}","stream":"transactional"}}"#,
            "a".repeat(512 * 1024 + 1)
        );
        assert!(prep(&too_big_u16).is_none());
    }

    #[test]
    fn bounded_css_and_html_parse_probes() {
        let headers = HashMap::new();
        let attachments = Vec::new();
        let ctx = CheckContext {
            screen_limit_bytes: 65_536,
            ..CheckContext::default()
        };
        let cyclic = CheckMail {
            html: "<!doctype html><style>:root{--a:var(--b);--b:var(--a)} p{content:var(--a)}</style><p>x</p>",
            text: "x",
            ..base_mail(&headers, &attachments)
        };
        let err = check_mail_json(&cyclic, &ctx, NOW).unwrap_err();
        assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.code, "EMAIL_CHECK_LIMIT_EXCEEDED");
        assert_eq!(err.message, LIMIT_MESSAGE);

        // Multi-byte UTF-8 immediately after CSS backslash must not panic.
        let mut tags = HashSet::new();
        assert!(
            read_html(
                r#"<!doctype html><style>p{content:"a\é"}</style><p>ok</p>"#,
                &mut tags
            )
            .is_ok()
        );

        for bad in [
            "<div/>",
            r#"<p id="1" id="2">x</p>"#,
            "<p>&amp</p>",
            "<p>x<!--></p>",
            "<p>a < b</p>",
            "<p>a<1</p>",
            r#"<p attr="a"b="c">x</p>"#,
            "<p>&#0;</p>",
            "<p>&#xD800;</p>",
            "<p><!-- --!></p>",
            r#"<!doctype html public "foo"><p>x</p>"#,
            "<p>x\x0b</p>",
            r#"<div style="color: red"">x</div>"#,
        ] {
            assert_eq!(
                inspect_html_supported(bad),
                HtmlSupport::PassThrough,
                "{bad}"
            );
        }
        for ok in [
            "<p>ok</p>",
            "<!doctype html><p>ok</p>",
            "<!-- hi --><p>x</p>",
            "<p>hello",
            "<!doctype html><br/><img src=\"x\" /><input type=\"text\"/>",
        ] {
            assert_eq!(inspect_html_supported(ok), HtmlSupport::Ok, "{ok}");
        }
    }

    #[test]
    fn date_dmarc_psl_and_refusal_contracts() {
        assert_eq!(parse_date_header("   "), Some(DateHeader::Invalid));
        assert_eq!(
            parse_date_header("2026-12-19T00:00:00.000Z"),
            Some(DateHeader::Valid(NOW))
        );
        assert_eq!(
            parse_date_header("2026-12-20T00:00:00.0009Z"),
            Some(DateHeader::Valid(NOW + DAY_MS))
        );
        assert_eq!(
            parse_date_header("Sun, 20 Dec 2026 05:30 +0530"),
            Some(DateHeader::Valid(NOW + DAY_MS))
        );
        assert_eq!(
            parse_date_header("Mon, 19 Dec 2026 00:00:00 GMT"),
            Some(DateHeader::Valid(NOW))
        );
        assert_eq!(parse_date_header("2026-12-19"), None);
        assert_eq!(parse_date_header("not-a-date"), None);
        assert_eq!(parse_date_header("19 Dec 2026 00:00:00 PST"), None);

        assert_eq!(short_domain("mail.shop.co.uk."), "shop.co.uk");
        assert_eq!(short_domain("myblog.wordpress.com"), "myblog.wordpress.com");
        assert_eq!(short_domain("[::1]"), "[::1]");
        assert_eq!(short_domain("192.0.2.1"), "192.0.2.1");

        let fresh = parse_domain_ctx(
            &serde_json::json!({
                "id": "dom_1",
                "state": "verified",
                "identity": {
                    "ses": {
                        "DkimAttributes": { "SigningEnabled": true, "Status": "SUCCESS" },
                        "MailFromAttributes": { "MailFromDomain": "MAIL.X.COM.", "MailFromDomainStatus": "SUCCESS" }
                    },
                    "dmarc": {
                        "status": "reject",
                        "record": "v=DMARC1; p=reject; RUA = MAILTO:d@x.com",
                        "checkedAt": NOW - 48 * 3_600_000,
                        "alignedMailFrom": "mail.x.com"
                    }
                }
            }),
            NOW,
        );
        assert_eq!(fresh.dmarc.as_deref(), Some("reject"));
        assert_eq!(fresh.spf, Some(true));
        assert_eq!(fresh.rua, Some(true));

        let stale = parse_domain_ctx(
            &serde_json::json!({
                "state": "verified",
                "identity": {
                    "ses": { "DkimAttributes": { "SigningEnabled": true, "Status": "SUCCESS" } },
                    "dmarc": { "status": "reject", "checkedAt": NOW - 48 * 3_600_000 - 1 }
                }
            }),
            NOW,
        );
        assert_eq!(stale.dmarc, None);
        assert_eq!(stale.spf, None);

        let id = RequestId::from_u128(1);
        let draft_err = domain_not_allowed("example.net", Source::Draft);
        assert_eq!(
            draft_err.message,
            "The From domain is outside this key’s scope. Needs Send email for example.net."
        );
        assert!(
            draft_err
                .body(&id)
                .contains(r#""scope":"domain:example.net""#)
        );
        assert!(!draft_err.body(&id).contains(r#""details""#));
        let email_err = domain_not_allowed("example.net", Source::Email);
        assert_eq!(
            email_err.message,
            "The From domain is outside this key’s scope. Needs Send email."
        );
        assert!(!email_err.body(&id).contains(r#""scope""#));
    }

    #[test]
    fn css_var_expansion_bomb_hits_413_without_blowup() {
        let headers = HashMap::new();
        let attachments = Vec::new();
        let ctx = CheckContext {
            screen_limit_bytes: 65_536,
            ..CheckContext::default()
        };
        let blob = "A".repeat(120_000);
        let refs = "var(--b) ".repeat(14_000);
        let html = format!(
            "<!doctype html><style>a{{--b:\"{blob}\"}} b{{content:{refs}}}</style><p>x</p>"
        );
        assert!(html.len() <= HTML_LINT_MAX_BYTES);
        assert_eq!(inspect_html_supported(&html), HtmlSupport::Ok);
        let mail = CheckMail {
            html: &html,
            text: "x",
            ..base_mail(&headers, &attachments)
        };
        let err = check_mail_json(&mail, &ctx, NOW).unwrap_err();
        assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.code, "EMAIL_CHECK_LIMIT_EXCEEDED");
        assert_eq!(err.message, LIMIT_MESSAGE);

        // Multi-variant cumulative byte budget (32 variants <= 64, 400 KB each <= 1 MiB, > 4 MiB total).
        let half = "B".repeat(80_000);
        let multi_refs = "var(--m) ".repeat(5);
        let multi_decls = format!(":root{{--m:\"{half}1\";--m:\"{half}2\"}} ");
        let multi_html =
            format!("<!doctype html><style>{multi_decls}p{{content:{multi_refs}}}</style><p>x</p>");
        assert!(multi_html.len() <= HTML_LINT_MAX_BYTES);
        let multi_mail = CheckMail {
            html: &multi_html,
            text: "x",
            ..base_mail(&headers, &attachments)
        };
        let err = check_mail_json(&multi_mail, &ctx, NOW).unwrap_err();
        assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.code, "EMAIL_CHECK_LIMIT_EXCEEDED");
    }

    #[test]
    fn survey_large_parent_classes_and_descendant_matching() {
        use std::fmt::Write;
        // 25k distinct classes on one parent + 19k children must not OOM or stall.
        let mut classes = String::with_capacity(25_000 * 5);
        for i in 0..25_000u32 {
            write!(classes, "c{i:x} ").unwrap();
        }
        let children = "<br>".repeat(19_000);
        let html_no_style = format!("<!doctype html><div class=\"{classes}\">{children}</div>");
        assert!(html_no_style.len() <= HTML_LINT_MAX_BYTES);
        let doc = parse_document(&html_no_style, false).unwrap();
        let stats = screened_html_stats(&doc).unwrap();
        assert_eq!(stats.words, 0);

        let html_with_style = format!(
            "<!doctype html><style>.c0 .hit {{ display: none; }}</style><div class=\"{classes}\"><span class=\"hit\">secret</span>{children}</div>"
        );
        assert!(html_with_style.len() <= HTML_LINT_MAX_BYTES);
        let doc = parse_document(&html_with_style, false).unwrap();
        let stats = screened_html_stats(&doc).unwrap();
        assert_eq!(stats.words, 0);
        assert_eq!(stats.hidden_words, 1);

        // Nested descendant & duplicate ancestor classes must stay exact across sibling exits.
        let nested = r#"<!doctype html><style>
            #wrap .outer .inner { display: none; }
            #wrap.outer .nope { display: none; }
            .dup .dup span { display: none; }
            .dup p { color: #ffffff; background: #ffffff; }
            .only-a .leaf { display: none; }
        </style><div id="WRAP"><div class="outer dup"><div class="dup"><span>one</span></div><p>two</p><div class="only-a"><em class="leaf">three</em></div><em class="leaf">four</em><b class="inner">five</b><b class="nope">seven</b></div></div><b class="inner">six</b>"#;
        let doc = parse_document(nested, false).unwrap();
        let stats = screened_html_stats(&doc).unwrap();
        assert_eq!(stats.hidden_words, 3); // one, three, five
        assert_eq!(stats.recolored_words, 1); // two (dup stays active after inner .dup exits)
        assert_eq!(stats.words, 4); // two, four, seven, six
    }

    #[test]
    fn stylesheet_many_selectors_shares_declarations() {
        let mut selectors = String::with_capacity(MAX_RULES * 2);
        for i in 0..MAX_RULES {
            if i > 0 {
                selectors.push(',');
            }
            selectors.push('a');
        }
        let body = "a:b;".repeat(60_000);
        let sheet = format!("{selectors}{{{body}}}");
        assert!(sheet.len() <= MAX_SHEET_BYTES);

        let mut rules = Vec::new();
        parse_stylesheet_rules(&sheet, &mut rules);
        assert_eq!(rules.len(), MAX_RULES);
        assert_eq!(rules[0].declarations.len(), 60_000);
        assert!(
            rules
                .iter()
                .all(|r| Rc::ptr_eq(&r.declarations, &rules[0].declarations))
        );

        let headers = HashMap::new();
        let attachments = Vec::new();
        let ctx = CheckContext {
            screen_limit_bytes: 65_536,
            ..CheckContext::default()
        };

        // Unmatched element finishes quickly without OOM (200).
        let unmatched = format!("<!doctype html><style>{sheet}</style><p>x</p>");
        assert!(unmatched.len() <= HTML_LINT_MAX_BYTES);
        let mail = CheckMail {
            html: &unmatched,
            text: "x",
            ..base_mail(&headers, &attachments)
        };
        assert!(check_mail_json(&mail, &ctx, NOW).is_ok());

        // Single matched `<a>` would inspect 4,000 * 60,000 = 240M decls -> 413.
        let matched = format!("<!doctype html><style>{sheet}</style><a>x</a>");
        assert!(matched.len() <= HTML_LINT_MAX_BYTES);
        let doc = parse_document(&matched, false).unwrap();
        assert!(screened_html_stats(&doc).is_err());
        let mail_matched = CheckMail {
            html: &matched,
            text: "x",
            ..base_mail(&headers, &attachments)
        };
        let err = check_mail_json(&mail_matched, &ctx, NOW).unwrap_err();
        assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.code, "EMAIL_CHECK_LIMIT_EXCEEDED");
    }

    #[test]
    fn universal_selector_declaration_bomb_hits_413() {
        use std::fmt::Write;
        let mut decls = String::with_capacity(16_000 * 8);
        for i in 0..16_000u32 {
            write!(decls, "a{i:x}:b;").unwrap();
        }
        let elems = "<b></b>".repeat(18_000);
        let html = format!("<!doctype html><style>*{{{decls}}}</style>{elems}");
        assert!(html.len() <= HTML_LINT_MAX_BYTES);

        let doc = parse_document(&html, false).unwrap();
        assert!(screened_html_stats(&doc).is_err());

        let headers = HashMap::new();
        let attachments = Vec::new();
        let ctx = CheckContext {
            screen_limit_bytes: 65_536,
            ..CheckContext::default()
        };
        let mail = CheckMail {
            html: &html,
            text: "x",
            ..base_mail(&headers, &attachments)
        };
        let err = check_mail_json(&mail, &ctx, NOW).unwrap_err();
        assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.code, "EMAIL_CHECK_LIMIT_EXCEEDED");
    }

    #[test]
    fn nth_matches_handles_overflow_without_panic() {
        assert!(!nth_matches(Some("n-9223372036854775808"), 1));
        assert!(!nth_matches(Some("-n-9223372036854775808"), 1));
        assert!(!nth_matches(Some("-n+9223372036854775807"), usize::MAX));
        assert!(nth_matches(Some("-n+9223372036854775807"), 1));
        assert!(nth_matches(Some("2n-1"), 3));
        assert!(!nth_matches(Some("2n-1"), 4));
    }

    #[test]
    fn statements_are_registered_and_pinned() {
        let all = statements();
        assert_eq!(all.len(), 5);
        let names: HashSet<&str> = all.iter().map(|s| s.name).collect();
        assert_eq!(names.len(), 5);
        assert!(names.iter().all(|n| n.starts_with("write_r7b_")));
        assert!(
            CHECK_DRAFT_PROBE
                .sql
                .contains("THEN coalesce(( false ), false)")
        );
        assert!(CHECK_DRAFT_PROBE.sql.contains("AS allow_parse"));
        assert!(
            CHECK_EMAIL
                .sql
                .contains("(credential.permissions ? 'manage') = $8::bool")
        );
        assert!(
            CHECK_EMAIL.sql.contains(
                "encode(sha256(convert_to(e.snapshot->>'html', 'UTF8')), 'hex') = $7::text"
            )
        );
        assert!(CHECK_CAMPAIGN.sql.contains("audience_list_counts"));
    }

    fn slot_present(workspace: &str) -> bool {
        WORKSPACE_SLOTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(workspace)
    }

    #[tokio::test]
    async fn workspace_slot_isolates_and_cleans_up_on_drop_and_panic() {
        let ws_a = "ws_test_slot_a_isolation";
        let ws_b = "ws_test_slot_b_isolation";
        let slot_a1 = WorkspaceSlot::try_acquire(ws_a).expect("first ws_a slot");
        let slot_a2 = WorkspaceSlot::try_acquire(ws_a).expect("second parallel ws_a slot");
        assert!(slot_present(ws_a));
        assert!(WorkspaceSlot::try_acquire(ws_a).is_none());
        let third = map_bound_result(run_blocking_bounded(ws_a, None, || Ok(String::new())).await)
            .expect_err("third concurrent ws_a check is shed with 503");
        assert_eq!(third.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(third.code, "EMAIL_CHECK_BUSY");
        assert!(third.retryable);
        assert_eq!(third.retry_after, Some("1"));

        let slot_b = WorkspaceSlot::try_acquire(ws_b).expect("independent ws_b slot");
        assert!(slot_present(ws_b));

        drop(slot_a1);
        assert!(slot_present(ws_a));
        let slot_a3 = WorkspaceSlot::try_acquire(ws_a).expect("released slot is reusable");
        drop(slot_a2);
        drop(slot_a3);
        assert!(!slot_present(ws_a));
        drop(slot_b);
        assert!(!slot_present(ws_b));

        // Panic inside the blocking closure still releases the workspace slot and returns Failed.
        let ws_panic = "ws_test_slot_panic";
        let res: Result<(), BoundErr> = run_blocking_bounded(ws_panic, None, || {
            assert_eq!(1, 2);
        })
        .await;
        assert_eq!(res, Err(BoundErr::Failed));
        assert!(!slot_present(ws_panic));
    }

    #[tokio::test]
    async fn run_blocking_bounded_cancels_on_deadline_timeout_and_drop() {
        let caller_thread = std::thread::current().id();
        let ws_off = "ws_test_off_thread";
        let worker_thread = run_blocking_bounded(ws_off, None, || std::thread::current().id())
            .await
            .expect("runs on blocking pool");
        assert_ne!(caller_thread, worker_thread);
        assert!(!slot_present(ws_off));

        // Inner cooperative deadline fires cleanly before outer timeout.
        let ws_dl = "ws_test_deadline";
        let slot_dl = WorkspaceSlot::try_acquire(ws_dl).expect("slot");
        let (slot_dl, observed_cancel) = run_blocking_with_slot(
            slot_dl,
            Duration::from_secs(1),
            Duration::from_millis(20),
            Duration::from_millis(500),
            || {
                let start = std::time::Instant::now();
                while start.elapsed() < Duration::from_millis(400) {
                    if !check_budget_now() {
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                false
            },
        )
        .await
        .expect("finishes cooperatively before outer timeout");
        assert!(observed_cancel);
        drop(slot_dl);
        assert!(!slot_present(ws_dl));

        // Outer timeout flips the cancel flag via CancelOnDrop.
        let ws_to = "ws_test_outer_timeout";
        let seen_cancel = Arc::new(AtomicBool::new(false));
        let seen_cancel_worker = Arc::clone(&seen_cancel);
        let slot_to = WorkspaceSlot::try_acquire(ws_to).expect("slot");
        let err = run_blocking_with_slot(
            slot_to,
            Duration::from_secs(1),
            Duration::from_secs(5),
            Duration::from_millis(40),
            move || {
                let start = std::time::Instant::now();
                while start.elapsed() < Duration::from_secs(1) {
                    if !check_budget_now() {
                        seen_cancel_worker.store(true, Ordering::Relaxed);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            },
        )
        .await;
        assert!(matches!(err, Err(BoundErr::Timeout)));
        // Wait briefly for the exiting worker thread to observe cancellation and release the slot.
        for _ in 0..100 {
            if seen_cancel.load(Ordering::Relaxed) && !slot_present(ws_to) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(seen_cancel.load(Ordering::Relaxed));
        assert!(!slot_present(ws_to));

        // Dropping the outer future flips the cancel flag immediately.
        let ws_drop = "ws_test_drop_cancel";
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let drop_seen = Arc::new(AtomicBool::new(false));
        let drop_seen_worker = Arc::clone(&drop_seen);
        let slot_drop = WorkspaceSlot::try_acquire(ws_drop).expect("slot");
        let fut = Box::pin(run_blocking_with_slot(
            slot_drop,
            Duration::from_secs(1),
            Duration::from_secs(5),
            Duration::from_secs(5),
            move || {
                let _unused = started_tx.send(());
                let start = std::time::Instant::now();
                while start.elapsed() < Duration::from_secs(1) {
                    if !check_budget_now() {
                        drop_seen_worker.store(true, Ordering::Relaxed);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            },
        ));
        tokio::select! {
            _ = fut => panic!("should not finish before signal"),
            _ = started_rx => {}
        }
        for _ in 0..100 {
            if drop_seen.load(Ordering::Relaxed) && !slot_present(ws_drop) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(drop_seen.load(Ordering::Relaxed));
        assert!(!slot_present(ws_drop));
    }

    #[tokio::test]
    async fn global_semaphore_sheds_fifth_workspace_without_leaking_slot() {
        let held = Arc::clone(&CHECK_SLOTS)
            .acquire_many_owned(CHECK_CONCURRENCY as u32)
            .await
            .expect("acquire all global permits");
        let ws_fifth = "ws_test_global_busy_fifth";
        let slot = WorkspaceSlot::try_acquire(ws_fifth).expect("workspace slot acquired");
        let started = std::time::Instant::now();
        let res = run_blocking_with_slot(
            slot,
            Duration::from_millis(30),
            Duration::from_millis(200),
            Duration::from_millis(400),
            || (),
        )
        .await;
        assert!(matches!(res, Err(BoundErr::Busy)));
        assert!(started.elapsed() >= Duration::from_millis(25));
        assert!(!slot_present(ws_fifth));
        drop(held);
    }

    #[test]
    fn root_attribute_table_shapes_and_cancelled_budget_never_500() {
        let headers = HashMap::new();
        let attachments = Vec::new();
        let ctx = CheckContext {
            screen_limit_bytes: 65_536,
            ..CheckContext::default()
        };
        for shape in [
            "<table><html a=1>",
            "<html a=1><table><html b=2>",
            "<table><body a=1>",
            "<table><thead><html a=1>",
            "<table><colgroup><html a=1>",
            "<table><tr><td><html a=1>",
            "<template><table><html a=1>",
            "<table>x<html a=1><html a=2 b=3>",
        ] {
            if let Err(err) = email_preview_r7::lint_html(shape, false) {
                assert!(!matches!(err, PreviewErr::Crash), "{shape}");
            }
            let mail = CheckMail {
                html: shape,
                text: "ok",
                ..base_mail(&headers, &attachments)
            };
            if let Err(failure) = check_mail_json(&mail, &ctx, NOW) {
                assert_ne!(failure.status, StatusCode::INTERNAL_SERVER_ERROR, "{shape}");
            }
        }

        let cancel = Arc::new(AtomicBool::new(true));
        let mail = base_mail(&headers, &attachments);
        let err = with_budget(None, Some(cancel), || check_mail_json(&mail, &ctx, NOW))
            .expect_err("cancelled budget maps to limit failure");
        assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.code, "EMAIL_CHECK_LIMIT_EXCEEDED");
        assert_eq!(err.message, LIMIT_MESSAGE);
    }
}
