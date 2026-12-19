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
use std::rc::Rc;
use std::sync::LazyLock;

use axum::http::StatusCode;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{Json, ToSql, Type};
use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory};
use url::Url;

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, column, key_columns};
use crate::emails::{Outcome, Read};
use crate::html::{
    Attr, Doc, Node, NodeKind, Ns, is_missing_doctype_error, parse_document, parse_fragment_clients,
};
use crate::reads::audience_campaigns::js_number;
use crate::reads::previews_r6b::{self, campaign_footer, content_refused, draft_refused};
use crate::reads::storage_r6a::blocked_extension;
use crate::reads::{not_found, run_gated};
use crate::respond::{Details, Failure, SEND_EMAIL_ON, SENT_MAIL_READ};
use crate::sends::jevf;
use crate::writes::email_preview_r7::{self, Issue, PreviewErr, client_name};
use crate::writes::rules_domain_r6b::placement_root;
use crate::writes::{
    AuditMeta, EmailCheckR7bTarget, is_ascii_sender_display_name, is_valid_mail_address,
};

const LIMIT_MESSAGE: &str =
    "Simplify the HTML to fit the offline checker’s byte, tree and style budgets.";
const HTML_LINT_MAX_BYTES: usize = 256 * 1024;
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
        Command::Draft(draft) => execute_draft(db, settings, key_hash, &draft, headroom).await,
        Command::Email { id } => execute_email(db, settings, key_hash, &id, headroom).await,
        Command::Campaign { id } => {
            run_gated(
                db,
                settings,
                key_hash,
                &CHECK_CAMPAIGN,
                &[&id, &settings.multi_tenant, &headroom],
                |key, row| {
                    auth::require_read(key, &SENT_MAIL_READ)?;
                    render_campaign_row(key, row, settings.screen_campaign_limit_bytes)
                },
            )
            .await
        }
    }
}

async fn run_check_draft(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    draft: &Draft,
    headroom: Option<&str>,
    has_html: bool,
    html_over_limit: bool,
) -> Read {
    run_gated(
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
            let ctx = build_context(key, row, settings.screen_message_limit_bytes)?;
            let mail = CheckMail {
                from: &draft.from,
                from_name: draft.from_name.as_deref(),
                subject: &draft.subject,
                html: draft.html.as_deref().unwrap_or(""),
                html_over_limit,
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
            check_mail_json(&mail, &ctx, clock::unix_ms())
        },
    )
    .await
}

async fn execute_draft(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    draft: &Draft,
    headroom: Option<&str>,
) -> Read {
    let html = draft.html.as_deref().unwrap_or("");
    if html.is_empty() {
        return run_check_draft(db, settings, key_hash, draft, headroom, false, false).await;
    }
    if html.len() > HTML_LINT_MAX_BYTES {
        return run_check_draft(db, settings, key_hash, draft, headroom, true, true).await;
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
    let outcome = |result| {
        Box::new(Outcome {
            workspace: None,
            timing,
            etag: None,
            status: None,
            content_type: None,
            headers: Vec::new(),
            lease: None,
            result,
        })
    };
    let rows = match rows {
        Ok(rows) => rows,
        Err(failure) => return Read::Answered(outcome(Err(failure))),
    };
    if rows.len() > 1 {
        return Read::Answered(outcome(Err(Failure::internal())));
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => Read::Answered(outcome(Err(Failure::internal()))),
            Err(failure) => Read::Answered(outcome(Err(failure))),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return Read::Answered(outcome(Err(failure))),
    };
    let gated_ok = match column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => return Read::Answered(outcome(Err(failure))),
    };
    if gated_ok || key.used.is_some() {
        return Read::Answered(outcome(Err(Failure::internal())));
    }
    if key.sender_id.is_some() || key.grant_id.is_some() {
        return Read::Unowned;
    }
    let allow_parse = match column::<bool>(row, "allow_parse") {
        Ok(ok) => ok,
        Err(failure) => return Read::Answered(outcome(Err(failure))),
    };
    if !allow_parse {
        return Read::Unowned;
    }
    let html_over_limit = match inspect_html_supported(html) {
        HtmlSupport::Ok => false,
        HtmlSupport::OverLimit => true,
        HtmlSupport::PassThrough => return Read::Unowned,
    };
    run_check_draft(
        db,
        settings,
        key_hash,
        draft,
        headroom,
        true,
        html_over_limit,
    )
    .await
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
    let outcome = |workspace, result| {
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
    let gated_ok = match column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => return Read::Answered(outcome(None, Err(failure))),
    };
    if key.sender_id.is_some() || key.grant_id.is_some() {
        return if key.used.is_none() {
            Read::Unowned
        } else {
            Read::Answered(outcome(None, Err(Failure::internal())))
        };
    }
    if gated_ok {
        if key.used.is_none() {
            return Read::Answered(outcome(None, Err(Failure::internal())));
        }
        let result = (|| {
            auth::require_read(&key, &SENT_MAIL_READ)?;
            render_email_row(&key, row, None, false, settings.screen_message_limit_bytes)
        })();
        return Read::Answered(outcome(Some(key.workspace_id), result));
    }
    if key.used.is_some() {
        return Read::Answered(outcome(None, Err(Failure::internal())));
    }
    let peek_html = match column::<Option<String>>(row, "peek_html") {
        Ok(Some(h)) => h,
        Ok(None) => return Read::Unowned,
        Err(failure) => return Read::Answered(outcome(None, Err(failure))),
    };
    let peek_sha = match column::<Option<String>>(row, "peek_sha") {
        Ok(Some(s)) => s,
        Ok(None) => return Read::Unowned,
        Err(failure) => return Read::Answered(outcome(None, Err(failure))),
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
    let html_over_limit = match inspect_html_supported(&visible_html) {
        HtmlSupport::Ok => false,
        HtmlSupport::OverLimit => true,
        HtmlSupport::PassThrough => return Read::Unowned,
    };
    run_gated(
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
            render_email_row(
                charged_key,
                charged_row,
                Some(visible_html),
                html_over_limit,
                settings.screen_message_limit_bytes,
            )
        },
    )
    .await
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

fn render_email_row(
    key: &KeyRow,
    row: &Row,
    visible_html: Option<String>,
    html_over_limit: bool,
    screen_limit_bytes: usize,
) -> Result<String, Failure> {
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
    if html.is_empty() && text.is_empty() {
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
    let mail = CheckMail {
        from: &from,
        from_name: from_name.as_deref(),
        subject: &subject,
        html: &html,
        html_over_limit,
        text: &text,
        stream,
        headers: &headers,
        date_header: None,
        tracking,
        generated_unsubscribe: is_marketing_sent,
        postal_address,
        recipient_count: None,
        attachments: &attachments,
    };
    check_mail_json(&mail, &ctx, clock::unix_ms())
}

fn render_campaign_row(
    key: &KeyRow,
    row: &Row,
    screen_limit_bytes: usize,
) -> Result<String, Failure> {
    if column::<Option<String>>(row, "campaign_id")?.is_none() {
        return Err(not_found("Campaign"));
    }
    let subject = column::<Option<String>>(row, "subject")?.unwrap_or_default();
    let draft_html = column::<Option<String>>(row, "draft_html")?;
    let (rendered_html, rendered_text) = match draft_html.as_deref() {
        Some(h) if !previews_r6b::is_blank_html(h) => {
            let (h, t) = previews_r6b::render_block_html(h, &subject, "CAMPAIGN_CONTENT_INVALID")?;
            (Some(h), (!t.is_empty()).then_some(t))
        }
        _ => (None, None),
    };
    let from = column::<Option<String>>(row, "from_address")?.unwrap_or_default();
    if from.is_empty() || (rendered_html.is_none() && rendered_text.is_none()) {
        let mut failure = Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "CAMPAIGN_INCOMPLETE",
            "Set a sender and add content before checking this campaign.",
        );
        failure.field = Some("campaignId");
        return Err(failure);
    }
    let domain = split_mailbox(&from)
        .address
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !auth::sender_domain_allowed(&key.domains, &domain) {
        return Err(domain_not_allowed(&domain, Source::Campaign));
    }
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
    let ctx = build_context(key, row, screen_limit_bytes)?;
    let html_ref = rendered_html.as_deref().unwrap_or("");
    let html_over_limit = html_ref.len() > HTML_LINT_MAX_BYTES;
    let mail = CheckMail {
        from: &from,
        from_name: from_name.as_deref(),
        subject: &subject,
        html: html_ref,
        html_over_limit,
        text: rendered_text.as_deref().unwrap_or(""),
        stream: if notice {
            Stream::Transactional
        } else {
            Stream::Marketing
        },
        headers: &headers,
        date_header: None,
        tracking,
        generated_unsubscribe: !notice,
        postal_address: (!notice).then_some(has_postal),
        recipient_count,
        attachments: &attachments,
    };
    check_mail_json(&mail, &ctx, clock::unix_ms())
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
    let now_ms = clock::unix_ms();
    let domain = match column::<Option<Json<Value>>>(row, "domain")? {
        Some(Json(val)) if val.is_object() => Some(parse_domain_ctx(&val, now_ms)),
        _ => None,
    };
    let standing = match column::<Option<Json<Value>>>(row, "standing")? {
        Some(Json(val)) if val.is_object() => Some(parse_standing_ctx(&val)?),
        _ if key.domains.is_empty() => Some(StandingCtx {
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

#[derive(Debug, PartialEq, Eq)]
enum HtmlSupport {
    Ok,
    OverLimit,
    PassThrough,
}

fn inspect_html_supported(html: &str) -> HtmlSupport {
    if html.is_empty() {
        return HtmlSupport::Ok;
    }
    if html.len() > HTML_LINT_MAX_BYTES {
        return HtmlSupport::OverLimit;
    }
    let Some(doc) = parse_document(html, true) else {
        return HtmlSupport::OverLimit;
    };
    if doc
        .parse_errors
        .iter()
        .any(|e| !is_missing_doctype_error(e))
    {
        return HtmlSupport::PassThrough;
    }
    // Guard against minor `html5ever` vs `parse5` diagnostic differences on control chars,
    // Unicode noncharacters, or self-closing non-void start tags (`<div/>`).
    if html.chars().any(|c| {
        let u = u32::from(c);
        (u <= 0x08 || u == 0x0b || (0x0e..=0x1f).contains(&u) || (0x7f..=0x9f).contains(&u))
            || (0xfdd0..=0xfdef).contains(&u)
            || (u & 0xfffe) == 0xfffe
    }) {
        return HtmlSupport::PassThrough;
    }
    HtmlSupport::Ok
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
        rendering(&issues, &mut out);
        let read = read_html(mail.html, &mut tags).map_err(|()| limit_failure())?;
        let stats = screened_html_stats(&doc).map_err(|()| limit_failure())?;
        (Some(read), Some(stats))
    } else {
        (None, None)
    };

    let visible = read.as_ref().map_or("", |r| r.text.as_str());
    let (measured, overlap) = screen_text_signals(visible, mail.text);
    let (copy, unsub) = content(
        mail,
        &from,
        read.as_ref(),
        stats.as_ref(),
        overlap,
        &tags,
        &mut out,
    );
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

// ===================================================================================================================
// `classifier.ts` `readHtml`, `cssReader`, and `screenTextSignals`
// ===================================================================================================================

fn screen_text_signals(visible: &str, text: &str) -> (String, Option<f64>) {
    let project = |s: &str| collapse_js_ws(&jevf::normalize(s));
    let plain = project(text);
    let rendered = project(visible);
    let plain_lower = plain.to_lowercase();
    let rendered_lower = rendered.to_lowercase();
    let a = visible_word_set(&plain_lower);
    let b = visible_word_set(&rendered_lower);
    let overlap = if !a.is_empty() && !b.is_empty() {
        let common = a.iter().filter(|w| b.contains(*w)).count();
        Some((common as f64) / ((a.len() + b.len() - common) as f64))
    } else {
        None
    };
    let content = match (rendered.is_empty(), plain.is_empty()) {
        (true, true) => String::new(),
        (false, true) => rendered,
        (true, false) => plain,
        (false, false) => format!("{rendered}\n{plain}"),
    };
    (content, overlap)
}

fn is_visible_word_char(c: char) -> bool {
    matches!(
        c.general_category_group(),
        GeneralCategoryGroup::Letter | GeneralCategoryGroup::Number
    ) && !default_ignorable(c)
}

fn visible_words_count(text: &str) -> usize {
    let mut count = 0usize;
    let mut in_word = false;
    for c in text.chars() {
        if is_visible_word_char(c) {
            if !in_word {
                count += 1;
                in_word = true;
            }
        } else {
            in_word = false;
        }
    }
    count
}

fn visible_word_set(text: &str) -> HashSet<&str> {
    let mut set = HashSet::new();
    let mut start: Option<usize> = None;
    for (i, c) in text.char_indices() {
        if is_visible_word_char(c) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            set.insert(&text[s..i]);
        }
    }
    if let Some(s) = start {
        set.insert(&text[s..]);
    }
    set
}

struct ReadHtml {
    text: String,
    mismatches: HashSet<String>,
    links: Vec<String>,
    images: Vec<bool>,
}

fn url_host(value: &str) -> String {
    let parsed = if value.starts_with("//") {
        Url::parse(&format!("https:{value}"))
    } else {
        Url::parse(value)
    };
    parsed
        .ok()
        .and_then(|u| u.host_str().map(str::to_lowercase))
        .unwrap_or_default()
}

fn is_undisplayed(tag: &str) -> bool {
    matches!(tag, "style" | "script" | "title" | "xml")
}

fn is_inline_tag(tag: &str) -> bool {
    matches!(
        tag,
        "a" | "abbr"
            | "b"
            | "bdi"
            | "bdo"
            | "big"
            | "cite"
            | "code"
            | "data"
            | "del"
            | "dfn"
            | "em"
            | "font"
            | "i"
            | "ins"
            | "kbd"
            | "label"
            | "mark"
            | "q"
            | "s"
            | "samp"
            | "small"
            | "span"
            | "strike"
            | "strong"
            | "sub"
            | "sup"
            | "time"
            | "tt"
            | "u"
            | "var"
            | "wbr"
            | "img"
            | "input"
            | "button"
            | "select"
            | "textarea"
            | "output"
            | "meter"
            | "progress"
            | "picture"
            | "source"
            | "svg"
            | "text"
            | "tspan"
            | "math"
            | "mi"
            | "mo"
            | "mn"
            | "ruby"
            | "rt"
            | "rp"
            | "nobr"
    )
}

static INLINE_DISPLAY_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)(?:^|;)\s*display\s*:\s*([a-z-]+)")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

fn read_html(html: &str, tags: &mut HashSet<String>) -> Result<ReadHtml, ()> {
    if u16len(html) > 512 * 1024 {
        return Err(());
    }
    let frag = parse_fragment_clients(html).ok_or(())?;
    let mut sheets: Vec<String> = Vec::new();
    let mut styles: Vec<String> = Vec::new();
    collect_css_sources(&frag, frag.root, &mut sheets, &mut styles);
    let mut css = CssReader::build(&sheets, &styles)?;

    let mut mismatches: HashSet<String> = HashSet::new();
    let mut links: Vec<String> = Vec::new();
    let mut images: Vec<bool> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let mut aside: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut line = String::new();

    struct WalkCtx<'a> {
        frag: &'a Doc,
        tags: &'a mut HashSet<String>,
        css: &'a mut CssReader,
        mismatches: &'a mut HashSet<String>,
        links: &'a mut Vec<String>,
        images: &'a mut Vec<bool>,
        lines: &'a mut Vec<String>,
        aside: &'a mut Vec<String>,
        rows: &'a mut Vec<Vec<String>>,
        line: &'a mut String,
    }

    impl WalkCtx<'_> {
        fn flush(&mut self) {
            if !js_trim(self.line).is_empty() {
                self.lines.push(std::mem::take(self.line));
            } else {
                self.line.clear();
            }
        }

        fn walk(&mut self, id: usize, anchor: &str) -> Result<(), ()> {
            let Some(node) = self.frag.get(id) else {
                return Ok(());
            };
            match &node.kind {
                NodeKind::Text(val) => {
                    self.line.push_str(val);
                    if !anchor.is_empty() {
                        let norm = jevf::normalize(val);
                        for word in split_js_ws(&norm) {
                            if !word.contains('.') || u16len(word) > 2048 {
                                continue;
                            }
                            let label = if word.contains("://") {
                                url_host(word)
                            } else {
                                url_host(&format!("https://{word}"))
                            };
                            if !label.is_empty() && label != anchor {
                                self.mismatches.insert(format!("{label} → {anchor}"));
                            }
                        }
                    }
                    Ok(())
                }
                NodeKind::Element { name, attrs, .. } => {
                    let tag = name.as_str();
                    self.tags.insert(name.clone());
                    if tag == "template"
                        || tag == "head"
                        || (is_undisplayed(tag) && !self.css.shown(tag, attrs)?)
                    {
                        return Ok(());
                    }
                    let mut next_anchor = anchor.to_owned();
                    let mut display = String::new();
                    for a in attrs {
                        if tag == "a" && a.name == "href" {
                            let norm = jevf::normalize(&a.value);
                            next_anchor = url_host(&norm);
                            self.links.push(norm);
                        }
                        if a.name == "style"
                            && let Some(re) = INLINE_DISPLAY_RE.as_ref()
                            && let Some(cap) = re.captures(&a.value).and_then(|c| c.get(1))
                        {
                            display = cap.as_str().to_ascii_lowercase();
                        }
                        if matches!(a.name.as_str(), "alt" | "title")
                            && !js_trim(&a.value).is_empty()
                        {
                            self.aside.push(a.value.clone());
                        }
                        if ((matches!(a.name.as_str(), "value" | "placeholder")
                            && matches!(tag, "input" | "textarea"))
                            || (a.name == "label" && matches!(tag, "option" | "optgroup")))
                            && !js_trim(&a.value).is_empty()
                        {
                            self.aside.push(a.value.clone());
                        }
                    }
                    self.aside.extend(self.css.attributes(attrs)?);
                    if tag == "img" {
                        self.images.push(
                            attrs
                                .iter()
                                .any(|a| a.name == "alt" && !js_trim(&a.value).is_empty()),
                        );
                    }
                    let inline = if !display.is_empty() {
                        display.starts_with("inline")
                    } else {
                        is_inline_tag(tag)
                    };
                    if !inline {
                        self.flush();
                    }
                    let start = self.lines.len();
                    if tag == "tr" {
                        self.rows.push(Vec::new());
                    }
                    for &cid in &node.children {
                        self.walk(cid, &next_anchor)?;
                    }
                    if tag == "iframe"
                        && let Some(content_id) = node.content
                        && let Some(cnode) = self.frag.get(content_id)
                    {
                        for &cid in &cnode.children {
                            self.walk(cid, &next_anchor)?;
                        }
                    }
                    if !inline {
                        self.flush();
                    }
                    if matches!(tag, "td" | "th")
                        && let Some(cur) = self.rows.last_mut()
                    {
                        cur.push(self.lines[start..].join(" "));
                    }
                    if tag == "tr"
                        && let Some(cells) = self.rows.pop()
                        && cells.len() > 1
                        && cells.iter().any(|cell| {
                            let t = js_trim(cell);
                            !t.is_empty() && u16len(t) <= 4
                        })
                    {
                        self.aside.push(cells.concat());
                    }
                    Ok(())
                }
                _ => {
                    for &cid in &node.children {
                        self.walk(cid, anchor)?;
                    }
                    Ok(())
                }
            }
        }
    }

    let mut w = WalkCtx {
        frag: &frag,
        tags,
        css: &mut css,
        mismatches: &mut mismatches,
        links: &mut links,
        images: &mut images,
        lines: &mut lines,
        aside: &mut aside,
        rows: &mut rows,
        line: &mut line,
    };
    if let Some(root) = frag.get(frag.root) {
        for &cid in &root.children {
            w.walk(cid, "")?;
        }
    }
    w.flush();
    let mut joined = lines;
    joined.extend(aside);
    joined.extend(css.texts);
    Ok(ReadHtml {
        text: joined.join("\n"),
        mismatches,
        links,
        images,
    })
}

fn collect_css_sources(doc: &Doc, id: usize, sheets: &mut Vec<String>, styles: &mut Vec<String>) {
    let Some(node) = doc.get(id) else {
        return;
    };
    for &cid in &node.children {
        let Some(child) = doc.get(cid) else {
            continue;
        };
        if let NodeKind::Element { name, attrs, .. } = &child.kind {
            if name == "style" {
                let mut text = String::new();
                for &tid in &child.children {
                    if let Some(Node {
                        kind: NodeKind::Text(t),
                        ..
                    }) = doc.get(tid)
                    {
                        text.push_str(t);
                    }
                }
                sheets.push(text);
            }
            for a in attrs {
                if a.name == "style" {
                    styles.push(a.value.clone());
                }
            }
        }
        if !child.children.is_empty() {
            collect_css_sources(doc, cid, sheets, styles);
        }
    }
}

const CSS_STEPS: usize = 1_000_000;
const CSS_MAX_VARIANT_BYTES: usize = 1024 * 1024;
const CSS_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;
const VARIANTS: usize = 64;
const VAR_DEPTH: usize = 16;
const MAX_RULES: usize = 4_000;

#[derive(Clone, Debug)]
enum Piece {
    Text(String),
    Ident(String),
    Attr {
        name: String,
        fallback: Option<Vec<Piece>>,
    },
    Var {
        name: String,
        fallback: Option<Vec<Piece>>,
    },
}

#[derive(Clone, Debug)]
struct Drawn {
    list: Rc<[Piece]>,
    idents: bool,
}

struct CssReader {
    texts: Vec<String>,
    properties: HashMap<String, Rc<[usize]>>,
    parsed_raw: Vec<String>,
    parsed_cache: Vec<Option<Rc<[Piece]>>>,
    per_element: Vec<Drawn>,
    attr_names: HashSet<String>,
    subjects: SelectorSubjects,
    steps: usize,
    bytes: usize,
}

fn is_undrawn_prop(name: &str) -> bool {
    matches!(
        name,
        "font"
            | "font-family"
            | "src"
            | "font-feature-settings"
            | "font-variation-settings"
            | "font-language-override"
            | "font-palette"
            | "grid-template-areas"
            | "grid-template"
            | "grid"
            | "will-change"
    )
}

fn is_symbol_prop(name: &str) -> bool {
    matches!(
        name,
        "symbols" | "additive-symbols" | "prefix" | "suffix" | "pad" | "negative"
    )
}

static DISPLAY_NONE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)^none\s*(?:!\s*important)?$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static PSEUDO_EL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)::|:(?:before|after|first-line|first-letter)(?-u:\b)")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static CSS_IDENT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r"^(?:--|-?(?:[_a-zA-Z\u{80}-\u{10ffff}]|\\[0-9a-fA-F]{1,6}(?:\r\n|[ \t\n\r\x0c])?|\\[^\n\r\x0c0-9a-fA-F]))(?:[-_a-zA-Z0-9\u{80}-\u{10ffff}]|\\[0-9a-fA-F]{1,6}(?:\r\n|[ \t\n\r\x0c])?|\\[^\n\r\x0c0-9a-fA-F])*",
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

fn displays(decls: &[(String, String)]) -> bool {
    decls.iter().any(|(name, value)| {
        name == "all"
            || (name == "display"
                && !DISPLAY_NONE_RE
                    .as_ref()
                    .is_some_and(|re| re.is_match(&unescape_css(value))))
    })
}

fn unescape_css(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(&(next_i, next_c)) = chars.peek() else {
            out.push('\\');
            break;
        };
        if next_c.is_ascii_hexdigit() {
            let mut hex_end = next_i;
            let mut count = 0;
            while count < 6 {
                if let Some(&(_, hc)) = chars.peek()
                    && hc.is_ascii_hexdigit()
                {
                    hex_end += 1;
                    count += 1;
                    chars.next();
                } else {
                    break;
                }
            }
            if let Some(&(_, ws)) = chars.peek() {
                if ws == '\r' {
                    chars.next();
                    if chars.peek().is_some_and(|&(_, lf)| lf == '\n') {
                        chars.next();
                    }
                } else if matches!(ws, ' ' | '\t' | '\n' | '\x0c') {
                    chars.next();
                }
            }
            let cp = u32::from_str_radix(&s[next_i..hex_end], 16).unwrap_or(0);
            let ch = if cp == 0 {
                '\u{fffd}'
            } else {
                char::from_u32(cp).unwrap_or('\u{fffd}')
            };
            out.push(ch);
        } else if next_c == '\r' {
            chars.next();
            if chars.peek().is_some_and(|&(_, lf)| lf == '\n') {
                chars.next();
            }
        } else if matches!(next_c, '\n' | '\x0c') {
            chars.next();
        } else {
            chars.next();
            out.push(next_c);
        }
    }
    out
}

fn string_end(css: &str, start: usize) -> usize {
    let quote = css.as_bytes().get(start).copied().unwrap_or(b'"');
    let bytes = css.as_bytes();
    let mut j = start + 1;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'\\' {
            j = skip_escape(css, j);
            continue;
        }
        if b == quote || b == b'\n' {
            return j + 1;
        }
        j += 1;
    }
    bytes.len()
}

struct CssRuleRaw {
    prelude: String,
    decls: Vec<(String, String)>,
}

fn property_name(raw: &str) -> String {
    let name = unescape_css(js_trim(raw));
    if name.starts_with("--") {
        name
    } else {
        name.to_lowercase()
    }
}

fn css_rules(css: &str) -> Vec<CssRuleRaw> {
    let mut rules = vec![CssRuleRaw {
        prelude: String::new(),
        decls: Vec::new(),
    }];
    let mut stack = vec![0usize];
    let mut buffer = String::new();
    let mut parens = 0usize;
    let under = |prelude: &str, parent: &str| -> String {
        if !prelude.starts_with('@') {
            prelude.to_owned()
        } else if !parent.is_empty() && !parent.starts_with('@') {
            parent.to_owned()
        } else {
            let un = unescape_css(prelude);
            let bytes = un.as_bytes();
            let is_scope = bytes.len() >= 6
                && bytes[..6].eq_ignore_ascii_case(b"@scope")
                && bytes
                    .get(6)
                    .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_'));
            if is_scope {
                String::from("*")
            } else {
                prelude.to_owned()
            }
        }
    };
    let flush = |buffer: &mut String, rules: &mut [CssRuleRaw], stack: &[usize]| {
        let text = js_trim(buffer).to_owned();
        buffer.clear();
        if let Some(colon) = text.find(':')
            && colon > 0
            && !text.starts_with('@')
            && let Some(&top) = stack.last()
            && let Some(rule) = rules.get_mut(top)
        {
            rule.decls.push((
                property_name(&text[..colon]),
                js_trim(&text[colon + 1..]).to_owned(),
            ));
        }
    };
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let end = string_end(css, i);
            buffer.push_str(&css[i..end]);
            i = end;
        } else if b == b'\\' {
            let next = css
                .get(i + 1..)
                .and_then(|r| r.chars().next())
                .map_or(i + 1, |c| i + 1 + c.len_utf8());
            buffer.push_str(&css[i..next]);
            i = next;
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = css[i + 2..].find("*/").map_or(bytes.len(), |p| i + 4 + p);
            buffer.push(' ');
            i = end;
        } else if b == b'(' {
            parens += 1;
            buffer.push('(');
            i += 1;
        } else if b == b')' && parens > 0 {
            parens -= 1;
            buffer.push(')');
            i += 1;
        } else if parens > 0 {
            let ch = css[i..].chars().next().unwrap_or(' ');
            buffer.push(ch);
            i += ch.len_utf8();
        } else if b == b'{' {
            let parent_prelude = stack
                .last()
                .and_then(|&idx| rules.get(idx))
                .map_or("", |r| r.prelude.as_str())
                .to_owned();
            let prelude = under(js_trim(&buffer), &parent_prelude);
            buffer.clear();
            let idx = rules.len();
            rules.push(CssRuleRaw {
                prelude,
                decls: Vec::new(),
            });
            stack.push(idx);
            i += 1;
        } else if b == b'}' {
            flush(&mut buffer, &mut rules, &stack);
            if stack.len() > 1 {
                stack.pop();
            }
            i += 1;
        } else if b == b';' {
            flush(&mut buffer, &mut rules, &stack);
            i += 1;
        } else {
            let ch = css[i..].chars().next().unwrap_or(' ');
            buffer.push(ch);
            i += ch.len_utf8();
        }
    }
    flush(&mut buffer, &mut rules, &stack);
    rules
}

fn selector_list(prelude: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = prelude.as_bytes();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut bare = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            let next = prelude
                .get(i + 1..)
                .and_then(|r| r.chars().next())
                .map_or(i + 1, |c| i + 1 + c.len_utf8());
            if depth == 0 {
                bare.push_str(&prelude[i..next]);
            }
            i = next;
        } else if b == b'"' || b == b'\'' {
            i = string_end(prelude, i);
        } else if b == b'[' || b == b'(' {
            depth += 1;
            i += 1;
        } else if b == b']' || b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
        } else if depth > 0 {
            let ch = prelude[i..].chars().next().unwrap_or(' ');
            i += ch.len_utf8();
        } else if b == b',' {
            out.push((prelude[start..i].to_owned(), std::mem::take(&mut bare)));
            start = i + 1;
            i += 1;
        } else {
            let ch = prelude[i..].chars().next().unwrap_or(' ');
            bare.push(ch);
            i += ch.len_utf8();
        }
    }
    out.push((prelude[start..].to_owned(), bare));
    out
}

#[derive(Default)]
struct Subject {
    tag: Option<String>,
    classes: Vec<String>,
    ids: Vec<String>,
}

fn subject_of(bare: &str) -> Subject {
    let trimmed = js_trim(bare);
    let last = trimmed
        .rsplit(|c: char| jsws(c) || matches!(c, '>' | '+' | '~'))
        .next()
        .unwrap_or("")
        .to_lowercase();
    if last.contains('\\') || last.contains('|') {
        return Subject::default();
    }
    let bytes = last.as_bytes();
    let tag = if bytes.first().is_some_and(u8::is_ascii_alphabetic) {
        let end = bytes
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_' || **b == b'-')
            .count();
        Some(last[..end].to_owned())
    } else {
        None
    };
    let mut classes = Vec::new();
    let mut ids = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'.' || b == b'#' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            if end > start {
                if b == b'.' {
                    classes.push(last[start..end].to_owned());
                } else {
                    ids.push(last[start..end].to_owned());
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    Subject { tag, classes, ids }
}

#[derive(Default)]
struct SelectorSubjects {
    index: HashMap<String, Vec<Subject>>,
    size: usize,
}

impl SelectorSubjects {
    fn add(&mut self, bare: &str) -> bool {
        self.size += 1;
        if self.size > MAX_RULES {
            return false;
        }
        let subject = subject_of(bare);
        let key = if let Some(c) = subject.classes.first() {
            format!(".{c}")
        } else if let Some(id) = subject.ids.first() {
            format!("#{id}")
        } else if let Some(tag) = &subject.tag {
            tag.clone()
        } else {
            String::from("*")
        };
        self.index.entry(key).or_default().push(subject);
        true
    }

    fn matches(
        &self,
        tag: &str,
        id: Option<&str>,
        classes: &HashSet<String>,
        steps: &mut usize,
    ) -> Result<bool, ()> {
        let mut keys = Vec::with_capacity(2 + usize::from(id.is_some()) + classes.len());
        keys.push(String::from("*"));
        keys.push(tag.to_owned());
        if let Some(id) = id
            && !id.is_empty()
        {
            keys.push(format!("#{id}"));
        }
        for c in classes {
            keys.push(format!(".{c}"));
        }
        for key in keys {
            if let Some(list) = self.index.get(&key) {
                for subject in list {
                    *steps += 1;
                    if *steps > CSS_STEPS {
                        return Err(());
                    }
                    if subject.tag.as_deref().is_none_or(|t| t == tag)
                        && subject.classes.iter().all(|c| classes.contains(c))
                        && subject.ids.iter().all(|sid| id == Some(sid.as_str()))
                    {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
}

fn arguments_end(value: &str, start: usize) -> usize {
    let bytes = value.as_bytes();
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = skip_escape(value, i);
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = string_end(value, i);
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return i;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn top_comma(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = skip_escape(value, i);
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = string_end(value, i);
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = depth.saturating_sub(1);
        } else if b == b',' && depth == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn leading_ident(value: &str) -> String {
    let trimmed = value.trim_start_matches(jsws);
    CSS_IDENT_RE
        .as_ref()
        .and_then(|re| re.find(trimmed))
        .map(|m| unescape_css(m.as_str()))
        .unwrap_or_default()
}

fn parse_pieces(value: &str, depth: usize) -> Vec<Piece> {
    if depth > 64 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let end = string_end(value, i);
            let inner_end = if end > i + 1 && bytes[end - 1] == b {
                end - 1
            } else {
                end
            };
            out.push(Piece::Text(unescape_css(&value[i + 1..inner_end])));
            i = end;
            continue;
        }
        let Some(m) = CSS_IDENT_RE.as_ref().and_then(|re| re.find(&value[i..])) else {
            let ch = value[i..].chars().next().unwrap_or(' ');
            i += ch.len_utf8();
            continue;
        };
        let name = unescape_css(m.as_str());
        let after = i + m.end();
        if bytes.get(after) != Some(&b'(') {
            out.push(Piece::Ident(name));
            i = after;
            continue;
        }
        let close = arguments_end(value, after + 1);
        let argument = &value[after + 1..close];
        let comma = top_comma(argument);
        let fn_name = name.to_lowercase();
        let fallback = comma.map(|c| parse_pieces(&argument[c + 1..], depth + 1));
        if fn_name == "attr" {
            out.push(Piece::Attr {
                name: leading_ident(argument).to_lowercase(),
                fallback,
            });
        } else if fn_name == "var" {
            out.push(Piece::Var {
                name: leading_ident(argument),
                fallback,
            });
        } else if fn_name != "url" {
            out.extend(parse_pieces(argument, depth + 1));
        }
        i = (close + 1).min(bytes.len());
    }
    out
}

fn collect_attr_names(list: &[Piece], names: &mut HashSet<String>) {
    for piece in list {
        match piece {
            Piece::Attr { name, fallback } => {
                names.insert(name.clone());
                if let Some(fb) = fallback {
                    collect_attr_names(fb, names);
                }
            }
            Piece::Var {
                fallback: Some(fb), ..
            } => {
                collect_attr_names(fb, names);
            }
            _ => {}
        }
    }
}

fn charge_css_bytes(bytes: &mut usize, add: usize) -> Result<(), ()> {
    let next = bytes.checked_add(add).ok_or(())?;
    if next > CSS_MAX_TOTAL_BYTES {
        return Err(());
    }
    *bytes = next;
    Ok(())
}

fn append_variants<S: AsRef<str>>(
    bytes: &mut usize,
    variants: &mut Vec<String>,
    texts: &[S],
) -> Result<(), ()> {
    if texts.is_empty() {
        variants.clear();
        return Ok(());
    }
    if let [single] = texts {
        let t = single.as_ref();
        if t.is_empty() {
            return Ok(());
        }
        for v in variants.iter() {
            if v.len()
                .checked_add(t.len())
                .is_none_or(|n| n > CSS_MAX_VARIANT_BYTES)
            {
                return Err(());
            }
        }
        charge_css_bytes(bytes, variants.len().checked_mul(t.len()).ok_or(())?)?;
        for v in variants.iter_mut() {
            v.push_str(t);
        }
        return Ok(());
    }
    let mut uniq: HashMap<String, usize> = HashMap::new();
    for v in variants.iter() {
        for item in texts {
            let t = item.as_ref();
            let new_len = v.len().checked_add(t.len()).ok_or(())?;
            if new_len > CSS_MAX_VARIANT_BYTES {
                return Err(());
            }
            charge_css_bytes(bytes, new_len.max(1))?;
            let mut combined = String::with_capacity(new_len);
            combined.push_str(v);
            combined.push_str(t);
            let next_idx = uniq.len();
            uniq.entry(combined).or_insert(next_idx);
            if uniq.len() > VARIANTS {
                return Err(());
            }
        }
    }
    let mut ordered: Vec<(String, usize)> = uniq.into_iter().collect();
    ordered.sort_unstable_by_key(|&(_, idx)| idx);
    *variants = ordered.into_iter().map(|(s, _)| s).collect();
    Ok(())
}

impl CssReader {
    fn build(sheets: &[String], styles: &[String]) -> Result<Self, ()> {
        let mut all_rules = Vec::new();
        for sheet in sheets {
            all_rules.extend(css_rules(sheet));
        }
        let mut inline_decls = Vec::new();
        for style in styles {
            if let Some(first) = css_rules(style).into_iter().next() {
                inline_decls.extend(first.decls);
            }
        }
        let mut decls: Vec<(String, String)> = Vec::new();
        for rule in &all_rules {
            decls.extend(rule.decls.iter().cloned());
        }
        decls.extend(inline_decls);

        let mut intern_val: HashMap<String, usize> = HashMap::new();
        let mut parsed_raw: Vec<String> = Vec::new();
        let mut decl_ids: Vec<usize> = Vec::with_capacity(decls.len());
        let mut prop_vecs: HashMap<String, Vec<usize>> = HashMap::new();
        for (name, value) in &decls {
            let id = if let Some(&existing) = intern_val.get(value) {
                existing
            } else {
                let next = parsed_raw.len();
                parsed_raw.push(value.clone());
                intern_val.insert(value.clone(), next);
                next
            };
            decl_ids.push(id);
            if name.starts_with("--") {
                prop_vecs.entry(name.clone()).or_default().push(id);
            }
        }
        let properties: HashMap<String, Rc<[usize]>> = prop_vecs
            .into_iter()
            .map(|(k, v)| (k, Rc::from(v)))
            .collect();
        let parsed_cache = vec![None; parsed_raw.len()];

        let mut reader = Self {
            texts: Vec::new(),
            properties,
            parsed_raw,
            parsed_cache,
            per_element: Vec::new(),
            attr_names: HashSet::new(),
            subjects: SelectorSubjects::default(),
            steps: 0,
            bytes: 0,
        };

        let mut drawn_all: Vec<(Rc<[Piece]>, bool)> = Vec::new();
        for ((name, _), &val_id) in decls.iter().zip(&decl_ids) {
            if is_undrawn_prop(name) {
                continue;
            }
            let list = reader.tokens_by_id(val_id)?;
            let idents = is_symbol_prop(name);
            let mut seen = Vec::new();
            let (draws, has_attr) = reader.refers(&list, idents, &mut seen)?;
            if draws {
                if has_attr {
                    reader.per_element.push(Drawn {
                        list: Rc::clone(&list),
                        idents,
                    });
                }
                drawn_all.push((list, idents));
            }
        }
        for val_id in 0..reader.parsed_raw.len() {
            let list = reader.tokens_by_id(val_id)?;
            collect_attr_names(&list, &mut reader.attr_names);
        }
        let mut text_set: HashSet<String> = HashSet::new();
        for (list, idents) in drawn_all {
            let mut seen = Vec::new();
            for t in reader.evaluate(&list, None, idents, &mut seen)? {
                let trimmed = js_trim(&t);
                if !trimmed.is_empty() && text_set.insert(trimmed.to_owned()) {
                    reader.texts.push(trimmed.to_owned());
                }
            }
        }
        for rule in &all_rules {
            if !rule.prelude.is_empty() && !rule.prelude.starts_with('@') && displays(&rule.decls) {
                for (_, bare) in selector_list(&rule.prelude) {
                    if !PSEUDO_EL_RE.as_ref().is_some_and(|re| re.is_match(&bare))
                        && !reader.subjects.add(&bare)
                    {
                        return Err(());
                    }
                }
            }
        }
        Ok(reader)
    }

    fn tokens_by_id(&mut self, id: usize) -> Result<Rc<[Piece]>, ()> {
        if let Some(Some(p)) = self.parsed_cache.get(id) {
            return Ok(Rc::clone(p));
        }
        let value = self.parsed_raw.get(id).ok_or(())?;
        self.steps = self.steps.saturating_add(u16len(value));
        if self.steps > CSS_STEPS {
            return Err(());
        }
        let p: Rc<[Piece]> = Rc::from(parse_pieces(value, 0));
        if let Some(slot) = self.parsed_cache.get_mut(id) {
            *slot = Some(Rc::clone(&p));
        }
        Ok(p)
    }

    fn refers(
        &mut self,
        list: &[Piece],
        idents: bool,
        seen: &mut Vec<String>,
    ) -> Result<(bool, bool), ()> {
        let mut draws = false;
        let mut attrs = false;
        for piece in list {
            self.steps += 1;
            if self.steps > CSS_STEPS {
                return Err(());
            }
            match piece {
                Piece::Text(_) => draws = true,
                Piece::Ident(_) => draws |= idents,
                Piece::Attr { fallback, .. } => {
                    draws = true;
                    attrs = true;
                    if let Some(fb) = fallback {
                        let (d, a) = self.refers(fb, idents, seen)?;
                        draws |= d;
                        attrs |= a;
                    }
                }
                Piece::Var { name, fallback } => {
                    charge_css_bytes(&mut self.bytes, name.len())?;
                    if let Some(values) = self.properties.get(name).cloned() {
                        for &val_id in values.iter() {
                            if seen.contains(name) || seen.len() >= VAR_DEPTH {
                                return Err(());
                            }
                            charge_css_bytes(&mut self.bytes, 1)?;
                            let tok = self.tokens_by_id(val_id)?;
                            seen.push(name.clone());
                            let (d, a) = self.refers(&tok, idents, seen)?;
                            seen.pop();
                            draws |= d;
                            attrs |= a;
                        }
                    }
                    if let Some(fb) = fallback {
                        let (d, a) = self.refers(fb, idents, seen)?;
                        draws |= d;
                        attrs |= a;
                    }
                }
            }
        }
        Ok((draws, attrs))
    }

    fn evaluate(
        &mut self,
        list: &[Piece],
        element: Option<&HashMap<&str, &str>>,
        idents: bool,
        seen: &mut Vec<String>,
    ) -> Result<Vec<String>, ()> {
        let mut variants = vec![String::new()];
        for piece in list {
            self.steps += 1;
            if self.steps > CSS_STEPS {
                return Err(());
            }
            match piece {
                Piece::Text(t) => append_variants(&mut self.bytes, &mut variants, &[t.as_str()])?,
                Piece::Ident(id) => {
                    if idents {
                        append_variants(&mut self.bytes, &mut variants, &[id.as_str()])?;
                        append_variants(&mut self.bytes, &mut variants, &[" "])?;
                    }
                }
                Piece::Attr { name, fallback } => {
                    if let Some(&val) = element.and_then(|e| e.get(name.as_str())) {
                        append_variants(&mut self.bytes, &mut variants, &[val])?;
                    } else if let Some(fb) = fallback {
                        let vals = self.evaluate(fb, element, idents, seen)?;
                        append_variants(&mut self.bytes, &mut variants, &vals)?;
                    }
                }
                Piece::Var { name, fallback } => {
                    charge_css_bytes(&mut self.bytes, name.len())?;
                    if let Some(values) = self.properties.get(name).cloned()
                        && !values.is_empty()
                    {
                        if seen.contains(name) || seen.len() >= VAR_DEPTH {
                            return Err(());
                        }
                        if let [val_id] = values.as_ref() {
                            let tok = self.tokens_by_id(*val_id)?;
                            seen.push(name.clone());
                            let vals = self.evaluate(&tok, element, idents, seen)?;
                            seen.pop();
                            append_variants(&mut self.bytes, &mut variants, &vals)?;
                        } else {
                            let mut all = Vec::new();
                            for &val_id in values.iter() {
                                charge_css_bytes(&mut self.bytes, 1)?;
                                let tok = self.tokens_by_id(val_id)?;
                                seen.push(name.clone());
                                let vals = self.evaluate(&tok, element, idents, seen)?;
                                seen.pop();
                                all.extend(vals);
                            }
                            append_variants(&mut self.bytes, &mut variants, &all)?;
                        }
                    } else if let Some(fb) = fallback {
                        let vals = self.evaluate(fb, element, idents, seen)?;
                        append_variants(&mut self.bytes, &mut variants, &vals)?;
                    }
                }
            }
        }
        Ok(variants)
    }

    fn attributes(&mut self, attrs: &[Attr]) -> Result<Vec<String>, ()> {
        if self.per_element.is_empty() || !attrs.iter().any(|a| self.attr_names.contains(&a.name)) {
            return Ok(Vec::new());
        }
        let mut element: HashMap<&str, &str> = HashMap::with_capacity(attrs.len());
        for a in attrs {
            element.insert(a.name.as_str(), a.value.as_str());
        }
        let mut out = Vec::new();
        for i in 0..self.per_element.len() {
            let list = Rc::clone(&self.per_element[i].list);
            let idents = self.per_element[i].idents;
            let mut seen = Vec::new();
            for t in self.evaluate(&list, Some(&element), idents, &mut seen)? {
                let trimmed = js_trim(&t);
                if !trimmed.is_empty() {
                    out.push(trimmed.to_owned());
                }
            }
        }
        Ok(out)
    }

    fn shown(&mut self, tag: &str, attrs: &[Attr]) -> Result<bool, ()> {
        if let Some(style) = attrs.iter().find(|a| a.name == "style")
            && let Some(first) = css_rules(&style.value).first()
            && displays(&first.decls)
        {
            return Ok(true);
        }
        let class_str = attrs
            .iter()
            .find(|a| a.name == "class")
            .map_or("", |a| a.value.as_str())
            .to_lowercase();
        let classes: HashSet<String> = split_js_ws_all(&class_str)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let id = attrs
            .iter()
            .find(|a| a.name == "id")
            .map(|a| a.value.to_lowercase());
        self.subjects
            .matches(tag, id.as_deref(), &classes, &mut self.steps)
    }
}

// ===================================================================================================================
// `screened-html.ts` `screenedHtmlStats` (`kept = false`)
// ===================================================================================================================

const IMAGE_FREE_PIXELS: f64 = 200.0 * 200.0;
const IMAGE_PIXELS_PER_WORD: f64 = (600.0 * 300.0) / 25.0;
const READABLE: f64 = 1.6;
const MIN_FONT_PX: f64 = 8.0;
const MAX_SHEET_BYTES: usize = 256 * 1024;
const MAX_STEPS: usize = 2_000_000;
const MAX_NEED_CHECKS: usize = 16_000_000;
const MAX_STYLE_DECLS: usize = 2_000_000;
const MAX_STYLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SAFE_INT_F64: f64 = 9_007_199_254_740_991.0;

#[derive(Debug, Default)]
struct HtmlStats {
    words: usize,
    hidden_words: usize,
    recolored_words: usize,
    words_required_by_images: Option<u64>,
    image_rule_passes: bool,
}

type Rgb = [u8; 3];

#[derive(Clone, Copy)]
struct Color {
    rgb: Rgb,
    alpha: f64,
}

static NAMED_COLORS: LazyLock<HashMap<&'static str, Rgb>> = LazyLock::new(|| {
    const TABLE: &str = "aliceblue:f0f8ff antiquewhite:faebd7 aqua:00ffff aquamarine:7fffd4 azure:f0ffff beige:f5f5dc bisque:ffe4c4 black:000000 blanchedalmond:ffebcd blue:0000ff blueviolet:8a2be2 brown:a52a2a burlywood:deb887 cadetblue:5f9ea0 chartreuse:7fff00 chocolate:d2691e coral:ff7f50 cornflowerblue:6495ed cornsilk:fff8dc crimson:dc143c cyan:00ffff darkblue:00008b darkcyan:008b8b darkgoldenrod:b8860b darkgray:a9a9a9 darkgreen:006400 darkgrey:a9a9a9 darkkhaki:bdb76b darkmagenta:8b008b darkolivegreen:556b2f darkorange:ff8c00 darkorchid:9932cc darkred:8b0000 darksalmon:e9967a darkseagreen:8fbc8f darkslateblue:483d8b darkslategray:2f4f4f darkslategrey:2f4f4f darkturquoise:00ced1 darkviolet:9400d3 deeppink:ff1493 deepskyblue:00bfff dimgray:696969 dimgrey:696969 dodgerblue:1e90ff firebrick:b22222 floralwhite:fffaf0 forestgreen:228b22 fuchsia:ff00ff gainsboro:dcdcdc ghostwhite:f8f8ff gold:ffd700 goldenrod:daa520 gray:808080 green:008000 greenyellow:adff2f grey:808080 honeydew:f0fff0 hotpink:ff69b4 indianred:cd5c5c indigo:4b0082 ivory:fffff0 khaki:f0e68c lavender:e6e6fa lavenderblush:fff0f5 lawngreen:7cfc00 lemonchiffon:fffacd lightblue:add8e6 lightcoral:f08080 lightcyan:e0ffff lightgoldenrodyellow:fafad2 lightgray:d3d3d3 lightgreen:90ee90 lightgrey:d3d3d3 lightpink:ffb6c1 lightsalmon:ffa07a lightseagreen:20b2aa lightskyblue:87cefa lightslategray:778899 lightslategrey:778899 lightsteelblue:b0c4de lightyellow:ffffe0 lime:00ff00 limegreen:32cd32 linen:faf0e6 magenta:ff00ff maroon:800000 mediumaquamarine:66cdaa mediumblue:0000cd mediumorchid:ba55d3 mediumpurple:9370db mediumseagreen:3cb371 mediumslateblue:7b68ee mediumspringgreen:00fa9a mediumturquoise:48d1cc mediumvioletred:c71585 midnightblue:191970 mintcream:f5fffa mistyrose:ffe4e1 moccasin:ffe4b5 navajowhite:ffdead navy:000080 oldlace:fdf5e6 olive:808000 olivedrab:6b8e23 orange:ffa500 orangered:ff4500 orchid:da70d6 palegoldenrod:eee8aa palegreen:98fb98 paleturquoise:afeeee palevioletred:db7093 papayawhip:ffefd5 peachpuff:ffdab9 peru:cd853f pink:ffc0cb plum:dda0dd powderblue:b0e0e6 purple:800080 rebeccapurple:663399 red:ff0000 rosybrown:bc8f8f royalblue:4169e1 saddlebrown:8b4513 salmon:fa8072 sandybrown:f4a460 seagreen:2e8b57 seashell:fff5ee sienna:a52a2d silver:c0c0c0 skyblue:87ceeb slateblue:6a5acd slategray:708090 slategrey:708090 snow:fffafa springgreen:00ff7f steelblue:4682b4 tan:d2b48c teal:008080 thistle:d8bfd8 tomato:ff6347 turquoise:40e0d0 violet:ee82ee wheat:f5deb3 white:ffffff whitesmoke:f5f5f5 yellow:ffff00 yellowgreen:9acd32";
    let mut map = HashMap::with_capacity(148);
    for entry in TABLE.split(' ') {
        if let Some((name, hex)) = entry.split_once(':')
            && hex.len() == 6
            && let (Ok(r), Ok(g), Ok(b)) = (
                u8::from_str_radix(&hex[0..2], 16),
                u8::from_str_radix(&hex[2..4], 16),
                u8::from_str_radix(&hex[4..6], 16),
            )
        {
            map.insert(name, [r, g, b]);
        }
    }
    map
});

static RGB_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"^rgba?\((\d{1,3}%?),(\d{1,3}%?),(\d{1,3}%?)(?:,(\d*\.?\d+%?))?\)$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static PX_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"^(-?\d*\.?\d+)(px|pt|em|rem|%)?$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static HIDES_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r"(?i)(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|max-height\s*:\s*0(?:px)?|font-size\s*:\s*[01](?:\.\d+)?(?:px|pt)?)\s*(?:;|$)",
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

static IMPORTANT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)!\s*important\s*$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static AT_STMT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r#"(?i)@(?:import|charset|namespace|layer)(?-u:\b)(?:url\([^)]*\)|"[^"]*"|'[^']*'|[^;{])*;"#,
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

static FONT_SHORTHAND_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r#"^(?:(?:normal|italic|oblique|small-caps|bold|bolder|lighter|[1-9]00) )*([A-Za-z0-9_.%-]+)(?:/([A-Za-z0-9_.%]+))? ([A-Za-z0-9_\s,'"-]+)$"#,
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

static NTH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"^([+-]?\d*)n([+-]\d+)?$|^([+-]?\d+)$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static ATTR_SEL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r#"^\s*([-A-Za-z0-9_]+)\s*(?:([~|^$*]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\s\]]+)))?\s*$"#,
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

fn color_of(token: &str) -> Option<Color> {
    let v = token.to_lowercase();
    if let Some(&rgb) = NAMED_COLORS.get(v.as_str()) {
        return Some(Color { rgb, alpha: 1.0 });
    }
    if let Some(hex) = v.strip_prefix('#')
        && matches!(hex.len(), 3 | 4 | 6 | 8)
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let long = if hex.len() <= 4 {
            let mut s = String::with_capacity(hex.len() * 2);
            for b in hex.bytes() {
                s.push(char::from(b));
                s.push(char::from(b));
            }
            s
        } else {
            hex.to_owned()
        };
        let r = u8::from_str_radix(&long[0..2], 16).ok()?;
        let g = u8::from_str_radix(&long[2..4], 16).ok()?;
        let b = u8::from_str_radix(&long[4..6], 16).ok()?;
        let alpha = if long.len() == 8 {
            f64::from(u8::from_str_radix(&long[6..8], 16).ok()?) / 255.0
        } else {
            1.0
        };
        return Some(Color {
            rgb: [r, g, b],
            alpha,
        });
    }
    let cap = RGB_RE.as_ref()?.captures(&v)?;
    let channel = |s: &str| -> Option<u8> {
        let val = if let Some(p) = s.strip_suffix('%') {
            js_round(p.parse::<f64>().ok()? * 2.55)
        } else {
            s.parse::<f64>().ok()?
        };
        Some(val.clamp(0.0, 255.0) as u8)
    };
    let r = channel(cap.get(1)?.as_str())?;
    let g = channel(cap.get(2)?.as_str())?;
    let b = channel(cap.get(3)?.as_str())?;
    let alpha = match cap.get(4) {
        None => 1.0,
        Some(m) => {
            let s = m.as_str();
            let raw = if let Some(p) = s.strip_suffix('%') {
                p.parse::<f64>().ok()? / 100.0
            } else {
                s.parse::<f64>().ok()?
            };
            raw.clamp(0.0, 1.0)
        }
    };
    Some(Color {
        rgb: [r, g, b],
        alpha,
    })
}

fn blend(over: Rgb, alpha: f64, under: Rgb) -> Rgb {
    let ch = |o: u8, u: u8| -> u8 {
        js_round(f64::from(o) * alpha + f64::from(u) * (1.0 - alpha)).clamp(0.0, 255.0) as u8
    };
    [
        ch(over[0], under[0]),
        ch(over[1], under[1]),
        ch(over[2], under[2]),
    ]
}

fn luminance(c: Rgb) -> f64 {
    let lin = |n: u8| -> f64 {
        let s = f64::from(n) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2])
}

fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (high, low) = if la >= lb { (la, lb) } else { (lb, la) };
    (high + 0.05) / (low + 0.05)
}

fn px(token: &str, em: f64, base: f64) -> Option<f64> {
    let cap = PX_RE.as_ref()?.captures(token)?;
    let n = cap.get(1)?.as_str().parse::<f64>().ok()?;
    match cap.get(2).map(|m| m.as_str()) {
        Some("px") => Some(n),
        Some("pt") => Some(n * 4.0 / 3.0),
        Some("em") => Some(n * em),
        Some("rem") => Some(n * 16.0),
        Some("%") => Some(n * base / 100.0),
        _ => (n == 0.0).then_some(0.0),
    }
}

fn font_px(token: &str, parent: f64) -> Option<f64> {
    match token {
        "xx-small" => Some(9.0),
        "x-small" => Some(10.0),
        "small" => Some(13.0),
        "medium" => Some(16.0),
        "large" => Some(18.0),
        "x-large" => Some(24.0),
        "xx-large" => Some(32.0),
        "xxx-large" => Some(48.0),
        "larger" => Some(parent * 1.2),
        "smaller" => Some(parent / 1.2),
        _ => px(token, parent, parent),
    }
}

fn within(token: &str, max: f64) -> bool {
    px(token, 16.0, 300.0).is_some_and(|n| n >= 0.0 && n <= max)
}

fn is_valid_family(v: &str) -> bool {
    !v.is_empty()
        && v.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | ',' | '\'' | '"' | '-') || jsws(c)
        })
}

fn is_valid_line_height(v: &str) -> bool {
    if v == "normal" {
        return true;
    }
    if !v.is_empty()
        && v.bytes().any(|b| b.is_ascii_digit())
        && v.bytes().filter(|&b| b == b'.').count() <= 1
        && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && v.parse::<f64>().is_ok_and(|n| n >= 0.8)
    {
        return true;
    }
    px(v, 16.0, 16.0).is_some_and(|n| n >= 10.0)
}

fn has_non_rgb_paren(value: &str) -> bool {
    let bytes = value.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            let is_rgb = i >= 3 && &bytes[i - 3..i] == b"rgb";
            let is_rgba = i >= 4 && &bytes[i - 4..i] == b"rgba";
            if !is_rgb && !is_rgba {
                return true;
            }
        }
    }
    false
}

fn normalize_style_value(raw: &str) -> String {
    let lower = raw.to_lowercase();
    let mut out = String::with_capacity(lower.len());
    let chars: Vec<(usize, char)> = lower.char_indices().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        // Match `\s*\(\s*([^)]*?)\s*\)`
        let mut scan = idx;
        while scan < chars.len() && jsws(chars[scan].1) {
            scan += 1;
        }
        if scan < chars.len() && chars[scan].1 == '(' {
            let mut inner_start = scan + 1;
            while inner_start < chars.len() && jsws(chars[inner_start].1) {
                inner_start += 1;
            }
            let mut close = inner_start;
            while close < chars.len() && chars[close].1 != ')' {
                close += 1;
            }
            if close < chars.len() {
                let mut inner_end = close;
                while inner_end > inner_start && jsws(chars[inner_end - 1].1) {
                    inner_end -= 1;
                }
                let inner = if inner_start < inner_end {
                    let s = chars[inner_start].0;
                    let e = chars[inner_end].0;
                    &lower[s..e]
                } else {
                    ""
                };
                out.push('(');
                let mut parts = inner.split(',');
                let mut first_part = true;
                for part in &mut parts {
                    if !first_part {
                        out.push(',');
                    }
                    first_part = false;
                    let trimmed = js_trim(part);
                    let mut first_ws = true;
                    for tok in split_js_ws(trimmed) {
                        if !first_ws {
                            out.push(',');
                        }
                        first_ws = false;
                        out.push_str(tok);
                    }
                }
                out.push(')');
                idx = close + 1;
                continue;
            }
        }
        out.push(chars[idx].1);
        idx += 1;
    }
    // `.replace(/\s+/g, ' ')`
    let mut collapsed = String::with_capacity(out.len());
    let mut in_ws = false;
    for c in out.chars() {
        if jsws(c) {
            if !in_ws {
                collapsed.push(' ');
                in_ws = true;
            }
        } else {
            collapsed.push(c);
            in_ws = false;
        }
    }
    collapsed
}

fn strip_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut quote: Option<u8> = None;
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            let ch = css[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            if b == b'\\' && i < bytes.len() {
                let next = css[i..].chars().next().unwrap_or(' ');
                out.push(next);
                i += next.len_utf8();
            } else if b == q {
                quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(char::from(b));
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = css[i + 2..].find("*/").map_or(bytes.len(), |p| i + 4 + p);
            out.push(' ');
            i = end;
            continue;
        }
        let ch = css[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Debug)]
struct Decl {
    property: String,
    value: String,
    important: bool,
    hides: bool,
}

fn parse_decls(body: &str) -> Vec<Decl> {
    let mut out = Vec::new();
    for item in body.split(';') {
        let Some(colon) = item.find(':') else {
            continue;
        };
        if colon < 1 {
            continue;
        }
        let property = js_trim(&item[..colon]).to_lowercase();
        let important = IMPORTANT_RE.as_ref().is_some_and(|re| re.is_match(item));
        let raw_val = &item[colon + 1..];
        let stripped = IMPORTANT_RE.as_ref().map_or(raw_val.to_owned(), |re| {
            re.replace(raw_val, "").into_owned()
        });
        let value = js_trim(&stripped).to_owned();
        if !property.is_empty() && !value.is_empty() {
            let hides = (!property.is_ascii()
                || matches!(
                    property.as_str(),
                    "display" | "visibility" | "opacity" | "max-height" | "font-size"
                ))
                && HIDES_RE
                    .as_ref()
                    .is_some_and(|re| re.is_match(&format!("{property}:{value}")));
            out.push(Decl {
                property,
                value,
                important,
                hides,
            });
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrOp {
    Eq,
    Includes,
    Dash,
    Prefix,
    Suffix,
    Substr,
}

struct AttrSel {
    name: String,
    op: Option<AttrOp>,
    value: Option<String>,
}

struct PseudoSel {
    name: String,
    argument: Option<String>,
}

#[derive(Default)]
struct Compound {
    tag: Option<String>,
    ids: Vec<String>,
    classes: Vec<String>,
    attributes: Vec<AttrSel>,
    pseudo: Vec<PseudoSel>,
    not: Vec<Compound>,
}

struct Selector {
    compounds: Vec<Compound>,
    combinators: Vec<char>,
    specificity: u64,
}

struct StyleRule {
    selector: Selector,
    declarations: Rc<[Decl]>,
    decl_bytes: usize,
    order: u64,
}

struct Facts {
    tag: String,
    attrs: HashMap<String, String>,
    classes: HashSet<String>,
    parent: Option<usize>,
    index: usize,
    type_index: usize,
    siblings: usize,
    type_siblings: usize,
    previous: Option<usize>,
}

fn is_pseudo(name: &str) -> bool {
    matches!(
        name,
        "first-child"
            | "last-child"
            | "only-child"
            | "first-of-type"
            | "last-of-type"
            | "only-of-type"
            | "nth-child"
            | "nth-last-child"
            | "nth-of-type"
            | "nth-last-of-type"
    )
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-') || c >= '\u{a0}'
}

fn parse_compound(text: &str, depth: usize) -> Option<Compound> {
    if depth > 32 {
        return None;
    }
    let mut compound = Compound::default();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let take_ident = |text: &str, i: &mut usize| -> Option<String> {
        let start = *i;
        let rest = text.get(start..)?;
        let len: usize = rest
            .chars()
            .take_while(|&c| is_ident_char(c))
            .map(char::len_utf8)
            .sum();
        if len == 0 {
            return None;
        }
        *i = start + len;
        Some(text[start..*i].to_lowercase())
    };
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'*' {
            i += 1;
        } else if b == b'.' {
            i += 1;
            compound.classes.push(take_ident(text, &mut i)?);
        } else if b == b'#' {
            i += 1;
            compound.ids.push(take_ident(text, &mut i)?);
        } else if b == b'[' {
            let end = i + text[i..].find(']')?;
            let cap = ATTR_SEL_RE.as_ref()?.captures(&text[i + 1..end])?;
            let name = cap.get(1)?.as_str().to_lowercase();
            let op = match cap.get(2).map(|m| m.as_str()) {
                None => None,
                Some("=") => Some(AttrOp::Eq),
                Some("~=") => Some(AttrOp::Includes),
                Some("|=") => Some(AttrOp::Dash),
                Some("^=") => Some(AttrOp::Prefix),
                Some("$=") => Some(AttrOp::Suffix),
                Some("*=") => Some(AttrOp::Substr),
                Some(_) => return None,
            };
            let value = cap
                .get(3)
                .or_else(|| cap.get(4))
                .or_else(|| cap.get(5))
                .map(|m| m.as_str().to_owned());
            compound.attributes.push(AttrSel { name, op, value });
            i = end + 1;
        } else if b == b':' {
            if bytes.get(i + 1) == Some(&b':') {
                return None;
            }
            i += 1;
            let name = take_ident(text, &mut i)?;
            let argument = if bytes.get(i) == Some(&b'(') {
                let end = i + text[i..].find(')')?;
                let arg = text[i + 1..end].to_owned();
                i = end + 1;
                Some(arg)
            } else {
                None
            };
            if name == "not" {
                let arg = argument?;
                let inner = parse_compound(js_trim(&arg), depth + 1)?;
                compound.not.push(inner);
                continue;
            }
            if !is_pseudo(&name) {
                return None;
            }
            compound.pseudo.push(PseudoSel { name, argument });
        } else if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') {
            compound.tag = Some(take_ident(text, &mut i)?);
        } else {
            return None;
        }
    }
    Some(compound)
}

fn compound_weight(c: &Compound) -> u64 {
    (c.ids.len() as u64) * 10_000
        + ((c.classes.len() + c.attributes.len() + c.pseudo.len()) as u64) * 100
        + u64::from(c.tag.is_some())
        + c.not.iter().map(compound_weight).sum::<u64>()
}

fn parse_selector(text: &str) -> Option<Selector> {
    let mut tokens: Vec<&str> = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'[' {
            let end = text[i + 1..].find(']').map_or(bytes.len(), |p| i + 2 + p);
            tokens.push(&text[i..end]);
            i = end;
        } else if b == b'(' {
            let end = text[i + 1..].find(')').map_or(bytes.len(), |p| i + 2 + p);
            tokens.push(&text[i..end]);
            i = end;
        } else if matches!(b, b'>' | b'+' | b'~') {
            tokens.push(&text[i..i + 1]);
            i += 1;
        } else if text[i..].chars().next().is_some_and(jsws) {
            let len: usize = text[i..]
                .chars()
                .take_while(|&c| jsws(c))
                .map(char::len_utf8)
                .sum();
            tokens.push(&text[i..i + len]);
            i += len;
        } else {
            let len: usize = text[i..]
                .chars()
                .take_while(|&c| !jsws(c) && !matches!(c, '>' | '+' | '~' | '[' | '('))
                .map(char::len_utf8)
                .sum();
            if len == 0 {
                let ch = text[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
                continue;
            }
            tokens.push(&text[i..i + len]);
            i += len;
        }
    }
    let mut compounds: Vec<Compound> = Vec::new();
    let mut combinators: Vec<char> = Vec::new();
    let mut buffer = String::new();
    let mut pending: Option<char> = None;
    let flush = |buffer: &mut String,
                 compounds: &mut Vec<Compound>,
                 combinators: &mut Vec<char>,
                 pending: &mut Option<char>|
     -> bool {
        if buffer.is_empty() {
            return true;
        }
        let Some(compound) = parse_compound(buffer, 0) else {
            return false;
        };
        buffer.clear();
        if !compounds.is_empty() {
            combinators.push(pending.unwrap_or(' '));
        }
        compounds.push(compound);
        *pending = None;
        true
    };
    for token in tokens {
        if token.chars().all(jsws) {
            if !flush(&mut buffer, &mut compounds, &mut combinators, &mut pending) {
                return None;
            }
            if pending.is_none() && !compounds.is_empty() {
                pending = Some(' ');
            }
        } else if matches!(token, ">" | "+" | "~") {
            if !flush(&mut buffer, &mut compounds, &mut combinators, &mut pending) {
                return None;
            }
            pending = token.chars().next();
        } else {
            buffer.push_str(token);
        }
    }
    if !flush(&mut buffer, &mut compounds, &mut combinators, &mut pending)
        || compounds.is_empty()
        || pending.is_some()
    {
        return None;
    }
    let specificity = compounds.iter().map(compound_weight).sum();
    Some(Selector {
        compounds,
        combinators,
        specificity,
    })
}

fn nth_matches(argument: Option<&str>, position: usize) -> bool {
    let a: String = argument
        .unwrap_or("")
        .chars()
        .filter(|&c| !jsws(c))
        .collect::<String>()
        .to_lowercase();
    if a == "odd" {
        return position % 2 == 1;
    }
    if a == "even" {
        return position.is_multiple_of(2);
    }
    let Some(cap) = NTH_RE.as_ref().and_then(|re| re.captures(&a)) else {
        return false;
    };
    let pos = position as i64;
    if let Some(m) = cap.get(3) {
        return m.as_str().parse::<i64>().ok() == Some(pos);
    }
    let step: i64 = match cap.get(1).map_or("", |m| m.as_str()) {
        "" | "+" => 1,
        "-" => -1,
        s => match s.parse::<i64>() {
            Ok(v) => v,
            Err(_) => return false,
        },
    };
    let offset: i64 = match cap.get(2) {
        None => 0,
        Some(m) => match m.as_str().parse::<i64>() {
            Ok(v) => v,
            Err(_) => return false,
        },
    };
    if step == 0 {
        return pos == offset;
    }
    pos.checked_sub(offset)
        .is_some_and(|diff| diff.checked_rem(step) == Some(0) && diff.checked_div(step) >= Some(0))
}

fn matches_compound(facts: &Facts, compound: &Compound) -> bool {
    if let Some(tag) = &compound.tag
        && tag != &facts.tag
    {
        return false;
    }
    for id in &compound.ids {
        if facts.attrs.get("id").map(|s| s.to_lowercase()).as_deref() != Some(id.as_str()) {
            return false;
        }
    }
    for name in &compound.classes {
        if !facts.classes.contains(name) {
            return false;
        }
    }
    for a in &compound.attributes {
        let Some(actual) = facts.attrs.get(&a.name) else {
            return false;
        };
        let Some(op) = a.op else {
            continue;
        };
        let expected = a.value.as_deref().unwrap_or("");
        let ok = match op {
            AttrOp::Eq => actual == expected,
            AttrOp::Includes => split_js_ws_all(actual).into_iter().any(|w| w == expected),
            AttrOp::Dash => {
                actual == expected
                    || (actual.starts_with(expected)
                        && actual.as_bytes().get(expected.len()) == Some(&b'-'))
            }
            AttrOp::Prefix => actual.starts_with(expected),
            AttrOp::Suffix => actual.ends_with(expected),
            AttrOp::Substr => actual.contains(expected),
        };
        if !ok {
            return false;
        }
    }
    for inner in &compound.not {
        if matches_compound(facts, inner) {
            return false;
        }
    }
    for p in &compound.pseudo {
        let ok = match p.name.as_str() {
            "first-child" => facts.index == 1,
            "last-child" => facts.index == facts.siblings,
            "only-child" => facts.siblings == 1,
            "first-of-type" => facts.type_index == 1,
            "last-of-type" => facts.type_index == facts.type_siblings,
            "only-of-type" => facts.type_siblings == 1,
            "nth-child" => nth_matches(p.argument.as_deref(), facts.index),
            "nth-last-child" => {
                nth_matches(p.argument.as_deref(), facts.siblings - facts.index + 1)
            }
            "nth-of-type" => nth_matches(p.argument.as_deref(), facts.type_index),
            "nth-last-of-type" => nth_matches(
                p.argument.as_deref(),
                facts.type_siblings - facts.type_index + 1,
            ),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn parse_stylesheet_rules(sheet: &str, out: &mut Vec<StyleRule>) {
    let css = AT_STMT_RE.as_ref().map_or_else(
        || sheet.to_owned(),
        |re| re.replace_all(sheet, " ").into_owned(),
    );
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < MAX_RULES {
        let Some(open_rel) = css[i..].find('{') else {
            break;
        };
        let open = i + open_rel;
        let prelude = js_trim(&css[i..open]);
        let mut level = 1usize;
        let mut j = open + 1;
        while j < bytes.len() && level > 0 {
            if bytes[j] == b'{' {
                level += 1;
            } else if bytes[j] == b'}' {
                level -= 1;
            }
            j += 1;
        }
        let body_end = if level > 0 { bytes.len() } else { j - 1 };
        let body = &css[open + 1..body_end];
        i = j;
        if prelude.is_empty() || prelude.starts_with('@') {
            continue;
        }
        let parsed = parse_decls(body);
        if parsed.is_empty() {
            continue;
        }
        let decl_bytes: usize = parsed.iter().fold(0usize, |acc, d| {
            acc.saturating_add(d.property.len().saturating_add(d.value.len()).max(1))
        });
        let declarations: Rc<[Decl]> = Rc::from(parsed);
        for (text, _) in selector_list(prelude) {
            if out.len() >= MAX_RULES {
                break;
            }
            let normalized = collapse_js_ws(&text);
            if let Some(selector) = parse_selector(&normalized) {
                let order = out.len() as u64;
                out.push(StyleRule {
                    selector,
                    declarations: Rc::clone(&declarations),
                    decl_bytes,
                    order,
                });
            }
        }
    }
}

struct Inliner {
    parsed: Vec<StyleRule>,
    index: HashMap<String, Vec<(usize, Vec<usize>)>>,
    need_classes: HashMap<String, usize>,
    need_ids: HashMap<String, usize>,
    active_needs: Vec<bool>,
    undo_needs: Vec<usize>,
    active_path: Vec<(usize, usize)>,
    tree: HashMap<usize, Facts>,
    steps: usize,
    need_steps: usize,
    style_decls: usize,
    style_bytes: usize,
}

fn offer_decl<'a>(winners: &mut HashMap<&'a str, (&'a Decl, u128)>, d: &'a Decl, at: u128) {
    match winners.get_mut(d.property.as_str()) {
        None => {
            winners.insert(d.property.as_str(), (d, at));
        }
        Some(cur) if at >= cur.1 => {
            *cur = (d, at);
        }
        Some(_) => {}
    }
}

fn walk_sel(
    parsed: &[StyleRule],
    tree: &HashMap<usize, Facts>,
    steps: &mut usize,
    rule_idx: usize,
    at: usize,
    subject: Option<usize>,
) -> Result<bool, ()> {
    let Some(sub_id) = subject else {
        return Ok(false);
    };
    *steps += 1;
    if *steps > MAX_STEPS {
        return Err(());
    }
    let Some(facts) = tree.get(&sub_id) else {
        return Ok(false);
    };
    let Some(rule) = parsed.get(rule_idx) else {
        return Ok(false);
    };
    let Some(compound) = rule.selector.compounds.get(at) else {
        return Ok(false);
    };
    if !matches_compound(facts, compound) {
        return Ok(false);
    }
    if at == 0 {
        return Ok(true);
    }
    let parent = facts.parent;
    let previous = facts.previous;
    match rule.selector.combinators[at - 1] {
        '>' => walk_sel(parsed, tree, steps, rule_idx, at - 1, parent),
        '+' => walk_sel(parsed, tree, steps, rule_idx, at - 1, previous),
        '~' => {
            let mut p = previous;
            while let Some(pid) = p {
                if walk_sel(parsed, tree, steps, rule_idx, at - 1, Some(pid))? {
                    return Ok(true);
                }
                p = tree.get(&pid).and_then(|f| f.previous);
            }
            Ok(false)
        }
        _ => {
            let mut p = parent;
            while let Some(pid) = p {
                if walk_sel(parsed, tree, steps, rule_idx, at - 1, Some(pid))? {
                    return Ok(true);
                }
                p = tree.get(&pid).and_then(|f| f.parent);
            }
            Ok(false)
        }
    }
}

impl Inliner {
    fn build(sheets: &[String], doc: &Doc, root_id: usize) -> Self {
        let mut parsed = Vec::new();
        let text = sheets.join("\n");
        if u16len(&text) <= MAX_SHEET_BYTES {
            parse_stylesheet_rules(&strip_comments(&text), &mut parsed);
        }
        let mut tree = HashMap::new();
        let mut index: HashMap<String, Vec<(usize, Vec<usize>)>> = HashMap::new();
        let mut need_classes: HashMap<String, usize> = HashMap::new();
        let mut need_ids: HashMap<String, usize> = HashMap::new();
        let mut next_need = 0usize;
        if !parsed.is_empty() {
            survey(doc, root_id, None, &mut tree);
            let mut intern = |map: &mut HashMap<String, usize>, name: &str| -> usize {
                if let Some(&id) = map.get(name) {
                    id
                } else {
                    let id = next_need;
                    next_need += 1;
                    map.insert(name.to_owned(), id);
                    id
                }
            };
            for (ri, rule) in parsed.iter().enumerate() {
                if let Some(last) = rule.selector.compounds.last() {
                    let key = if let Some(c) = last.classes.first() {
                        format!(".{c}")
                    } else if let Some(id) = last.ids.first() {
                        format!("#{id}")
                    } else if let Some(tag) = &last.tag {
                        tag.clone()
                    } else {
                        String::from("*")
                    };
                    let mut needs = Vec::new();
                    let mut seen_needs = HashSet::new();
                    for c in &rule.selector.compounds {
                        for cls in &c.classes {
                            let id = intern(&mut need_classes, cls);
                            if seen_needs.insert(id) {
                                needs.push(id);
                            }
                        }
                        for raw_id in &c.ids {
                            let id = intern(&mut need_ids, raw_id);
                            if seen_needs.insert(id) {
                                needs.push(id);
                            }
                        }
                    }
                    index.entry(key).or_default().push((ri, needs));
                }
            }
        }
        Self {
            parsed,
            index,
            need_classes,
            need_ids,
            active_needs: vec![false; next_need],
            undo_needs: Vec::new(),
            active_path: Vec::new(),
            tree,
            steps: 0,
            need_steps: 0,
            style_decls: 0,
            style_bytes: 0,
        }
    }

    fn enter_node(&mut self, node_id: usize) {
        let mark = self.undo_needs.len();
        self.active_path.push((node_id, mark));
        let Some(facts) = self.tree.get(&node_id) else {
            return;
        };
        if !self.need_classes.is_empty() && !facts.classes.is_empty() {
            if self.need_classes.len() < facts.classes.len() {
                for (name, &id) in &self.need_classes {
                    if let Some(slot) = self.active_needs.get_mut(id)
                        && !*slot
                        && facts.classes.contains(name)
                    {
                        *slot = true;
                        self.undo_needs.push(id);
                    }
                }
            } else {
                for c in &facts.classes {
                    if let Some(&id) = self.need_classes.get(c)
                        && let Some(slot) = self.active_needs.get_mut(id)
                        && !*slot
                    {
                        *slot = true;
                        self.undo_needs.push(id);
                    }
                }
            }
        }
        if !self.need_ids.is_empty()
            && let Some(raw_id) = facts.attrs.get("id")
            && !raw_id.is_empty()
            && let Some(&id) = self.need_ids.get(&raw_id.to_lowercase())
            && let Some(slot) = self.active_needs.get_mut(id)
            && !*slot
        {
            *slot = true;
            self.undo_needs.push(id);
        }
    }

    fn sync_chain(&mut self, node_id: usize) {
        if self.active_needs.is_empty()
            || self
                .active_path
                .last()
                .is_some_and(|&(id, _)| id == node_id)
        {
            return;
        }
        let parent = self.tree.get(&node_id).and_then(|f| f.parent);
        if self.active_path.last().map(|&(id, _)| id) == parent {
            self.enter_node(node_id);
            return;
        }
        let mut to_enter = Vec::new();
        let mut cur = Some(node_id);
        let mut keep_len = 0usize;
        while let Some(id) = cur {
            if let Some(pos) = self.active_path.iter().rposition(|&(aid, _)| aid == id) {
                keep_len = pos + 1;
                break;
            }
            to_enter.push(id);
            cur = self.tree.get(&id).and_then(|f| f.parent);
        }
        while self.active_path.len() > keep_len {
            if let Some((_, mark)) = self.active_path.pop() {
                while self.undo_needs.len() > mark {
                    if let Some(need_id) = self.undo_needs.pop()
                        && let Some(slot) = self.active_needs.get_mut(need_id)
                    {
                        *slot = false;
                    }
                }
            }
        }
        for id in to_enter.into_iter().rev() {
            self.enter_node(id);
        }
    }

    fn styles_for<T>(
        &mut self,
        node_id: usize,
        attrs: &[Attr],
        f: impl FnOnce(&[&Decl]) -> T,
    ) -> Result<T, ()> {
        let inline_raw = attrs
            .iter()
            .find(|a| a.name == "style")
            .map_or("", |a| a.value.as_str());
        let inline = parse_decls(&strip_comments(inline_raw));
        let inline_bytes: usize = inline.iter().fold(0usize, |acc, d| {
            acc.saturating_add(d.property.len().saturating_add(d.value.len()).max(1))
        });
        self.style_decls = self.style_decls.checked_add(inline.len()).ok_or(())?;
        self.style_bytes = self.style_bytes.checked_add(inline_bytes).ok_or(())?;
        if self.style_decls > MAX_STYLE_DECLS || self.style_bytes > MAX_STYLE_BYTES {
            return Err(());
        }
        if self.parsed.is_empty() || !self.tree.contains_key(&node_id) {
            let refs: Vec<&Decl> = inline.iter().collect();
            return Ok(f(&refs));
        }
        self.sync_chain(node_id);
        let Self {
            parsed,
            index,
            active_needs,
            tree,
            steps,
            need_steps,
            style_decls,
            style_bytes,
            ..
        } = self;
        let lists = {
            let facts = &tree[&node_id];
            let mut lists = Vec::new();
            let mut push_if = |k: &str| {
                if let Some(list) = index.get(k) {
                    lists.push(list.as_slice());
                }
            };
            push_if("*");
            push_if(&facts.tag);
            let mut buf = String::new();
            if let Some(id) = facts.attrs.get("id")
                && !id.is_empty()
            {
                buf.push('#');
                buf.push_str(&id.to_lowercase());
                push_if(&buf);
            }
            for c in &facts.classes {
                buf.clear();
                buf.push('.');
                buf.push_str(c);
                push_if(&buf);
            }
            lists
        };
        let rank = |d: &Decl, spec: u64, order: u64| -> u128 {
            (if d.important {
                1_000_000_000_000u128
            } else {
                0
            }) + u128::from(spec) * 100_000
                + u128::from(order)
        };
        let mut winners: HashMap<&str, (&Decl, u128)> = HashMap::new();
        for list in lists {
            for (ri, needs) in list {
                *steps += 1;
                if *steps > MAX_STEPS {
                    return Err(());
                }
                let mut has_needs = true;
                for &need in needs {
                    *need_steps += 1;
                    if *need_steps > MAX_NEED_CHECKS {
                        return Err(());
                    }
                    if !active_needs.get(need).copied().unwrap_or(false) {
                        has_needs = false;
                        break;
                    }
                }
                let rule = &parsed[*ri];
                let last = rule.selector.compounds.len() - 1;
                if has_needs && walk_sel(parsed, tree, steps, *ri, last, Some(node_id))? {
                    let spec = rule.selector.specificity;
                    let order = rule.order;
                    *style_decls = style_decls.checked_add(rule.declarations.len()).ok_or(())?;
                    *style_bytes = style_bytes.checked_add(rule.decl_bytes).ok_or(())?;
                    if *style_decls > MAX_STYLE_DECLS || *style_bytes > MAX_STYLE_BYTES {
                        return Err(());
                    }
                    for d in rule.declarations.iter() {
                        let r = rank(d, spec, order);
                        offer_decl(&mut winners, d, r);
                    }
                }
            }
        }
        for (i, d) in inline.iter().enumerate() {
            let r = rank(d, 1_000_000, 1_000_000_000 + i as u64);
            offer_decl(&mut winners, d, r);
        }
        let mut vals: Vec<(&Decl, u128)> = winners.into_values().collect();
        vals.sort_by_key(|(_, r)| *r);
        let ordered: Vec<&Decl> = vals.into_iter().map(|(d, _)| d).collect();
        Ok(f(&ordered))
    }
}

fn survey(
    doc: &Doc,
    parent_id: usize,
    parent_fact: Option<usize>,
    tree: &mut HashMap<usize, Facts>,
) {
    let Some(parent) = doc.get(parent_id) else {
        return;
    };
    let elements: Vec<usize> = parent
        .children
        .iter()
        .copied()
        .filter(|&cid| {
            matches!(
                doc.get(cid).map(|n| &n.kind),
                Some(NodeKind::Element { ns: Ns::Html, .. })
            )
        })
        .collect();
    let siblings = elements.len();
    let mut types: HashMap<String, usize> = HashMap::new();
    let mut previous: Option<usize> = None;
    for (i, &el_id) in elements.iter().enumerate() {
        let Some(Node {
            kind: NodeKind::Element { name, attrs, .. },
            ..
        }) = doc.get(el_id)
        else {
            continue;
        };
        let mut attr_map = HashMap::with_capacity(attrs.len());
        for a in attrs {
            attr_map.insert(a.name.clone(), a.value.clone());
        }
        let classes: HashSet<String> = attr_map
            .get("class")
            .map_or("", String::as_str)
            .to_lowercase()
            .split(jsws)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let ti = types.entry(name.clone()).or_insert(0);
        *ti += 1;
        let type_index = *ti;
        tree.insert(
            el_id,
            Facts {
                tag: name.clone(),
                attrs: attr_map,
                classes,
                parent: parent_fact,
                index: i + 1,
                type_index,
                siblings,
                type_siblings: 0,
                previous,
            },
        );
        previous = Some(el_id);
        survey(doc, el_id, Some(el_id), tree);
    }
    for &el_id in &elements {
        if let Some(f) = tree.get_mut(&el_id)
            && let Some(&count) = types.get(&f.tag)
        {
            f.type_siblings = count;
        }
    }
}

fn is_dropped_tag(tag: &str) -> bool {
    matches!(
        tag,
        "script"
            | "style"
            | "template"
            | "noscript"
            | "noembed"
            | "noframes"
            | "iframe"
            | "frame"
            | "frameset"
            | "object"
            | "embed"
            | "applet"
            | "link"
            | "meta"
            | "base"
            | "title"
            | "xml"
            | "canvas"
            | "audio"
            | "video"
            | "source"
            | "track"
            | "map"
            | "area"
            | "form"
            | "input"
            | "button"
            | "select"
            | "option"
            | "optgroup"
            | "textarea"
            | "datalist"
            | "output"
            | "progress"
            | "meter"
            | "dialog"
            | "slot"
    )
}

fn is_kept_tag(tag: &str) -> bool {
    matches!(
        tag,
        "a" | "abbr"
            | "address"
            | "article"
            | "aside"
            | "b"
            | "bdi"
            | "big"
            | "blockquote"
            | "br"
            | "caption"
            | "center"
            | "cite"
            | "code"
            | "col"
            | "colgroup"
            | "dd"
            | "del"
            | "dfn"
            | "div"
            | "dl"
            | "dt"
            | "em"
            | "figcaption"
            | "figure"
            | "font"
            | "footer"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hr"
            | "i"
            | "img"
            | "ins"
            | "kbd"
            | "li"
            | "main"
            | "mark"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "q"
            | "s"
            | "samp"
            | "section"
            | "small"
            | "span"
            | "strike"
            | "strong"
            | "sub"
            | "sup"
            | "table"
            | "tbody"
            | "td"
            | "tfoot"
            | "th"
            | "thead"
            | "time"
            | "tr"
            | "tt"
            | "u"
            | "ul"
            | "var"
            | "wbr"
    )
}

fn is_valid_dim_attr(v: &str) -> bool {
    let digits = v.strip_suffix('%').unwrap_or(v);
    (1..=4).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

fn font_size_attr(v: &str) -> Option<f64> {
    match v {
        "1" => Some(10.0),
        "2" => Some(13.0),
        "3" => Some(16.0),
        "4" => Some(18.0),
        "5" => Some(24.0),
        "6" => Some(32.0),
        "7" => Some(48.0),
        _ => None,
    }
}

fn ua_scale(tag: &str) -> Option<f64> {
    match tag {
        "small" | "sub" | "sup" => Some(1.0 / 1.2),
        "big" => Some(1.2),
        "h5" => Some(0.83),
        "h6" => Some(0.67),
        _ => None,
    }
}

fn length_of(v: Option<&str>) -> Option<f64> {
    let v = v?;
    let n = if let Some(prefix) = v.strip_suffix('%') {
        let ok = !prefix.is_empty()
            && prefix.bytes().any(|b| b.is_ascii_digit())
            && prefix.bytes().filter(|&b| b == b'.').count() <= 1
            && prefix.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && !prefix.ends_with('.');
        ok.then(|| prefix.parse::<f64>().ok().map(|f| js_round(f * 6.0)))
            .flatten()?
    } else if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        v.parse::<f64>().ok()?
    } else {
        px(v, 16.0, 16.0)?
    };
    (n >= 0.0).then_some(n)
}

fn drawn_area(
    attr_w: Option<&str>,
    attr_h: Option<&str>,
    style_w: Option<&str>,
    style_h: Option<&str>,
) -> f64 {
    let side = |a: Option<&str>, s: Option<&str>| -> Option<f64> {
        match (length_of(s), length_of(a)) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        }
    };
    let width = side(attr_w, style_w);
    let height = side(attr_h, style_h);
    let w = width.unwrap_or(600.0);
    let h = height.unwrap_or_else(|| match width {
        None => 400.0,
        Some(wv) => js_round(wv * 2.0 / 3.0),
    });
    w * h
}

fn too_few_words(image_area: f64, words: usize) -> bool {
    image_area.is_nan() || image_area > IMAGE_FREE_PIXELS + (words as f64) * IMAGE_PIXELS_PER_WORD
}

fn words_needed(image_area: f64) -> Option<u64> {
    let raw = ((image_area - IMAGE_FREE_PIXELS) / IMAGE_PIXELS_PER_WORD)
        .ceil()
        .max(0.0);
    if !raw.is_finite() || raw > MAX_SAFE_INT_F64 {
        return None;
    }
    let mut n = raw as u64;
    while too_few_words_u64(image_area, n) {
        n = n.checked_add(1)?;
    }
    while n > 0 && !too_few_words_u64(image_area, n - 1) {
        n -= 1;
    }
    Some(n)
}

fn too_few_words_u64(image_area: f64, words: u64) -> bool {
    image_area.is_nan() || image_area > IMAGE_FREE_PIXELS + (words as f64) * IMAGE_PIXELS_PER_WORD
}

#[derive(Clone, Copy)]
struct PaintState {
    font_px: f64,
    color: Rgb,
    background: Rgb,
}

fn compute_styled(
    tag: &str,
    attrs: &[Attr],
    inherited: PaintState,
    merged: &[&Decl],
) -> (PaintState, Option<String>, Option<String>) {
    let mut state = inherited;
    let allow_bgcolor = matches!(tag, "body" | "table" | "td" | "th" | "tr");
    if allow_bgcolor
        && let Some(raw_bg) = attrs
            .iter()
            .find(|a| a.name == "bgcolor")
            .map(|a| a.value.as_str())
        && let Some(c) = color_of(raw_bg)
    {
        state.background = blend(c.rgb, c.alpha, state.background);
    }
    if tag == "font" {
        if let Some(raw_fc) = attrs
            .iter()
            .find(|a| a.name == "color")
            .map(|a| a.value.as_str())
            && let Some(c) = color_of(raw_fc)
        {
            state.color = blend(c.rgb, c.alpha, state.background);
        }
        if let Some(raw_fs) = attrs
            .iter()
            .find(|a| a.name == "size")
            .map(|a| a.value.as_str())
            && let Some(sz) = font_size_attr(raw_fs)
        {
            state.font_px = sz;
        }
    }
    if let Some(scale) = ua_scale(tag) {
        state.font_px *= scale;
    }
    let mut kept_w: Option<String> = None;
    let mut kept_h: Option<String> = None;
    for d in merged {
        if !matches!(
            d.property.as_str(),
            "background-color" | "background" | "color" | "font-size" | "font" | "width" | "height"
        ) {
            continue;
        }
        let value = normalize_style_value(&d.value);
        if value.is_empty()
            || value.contains('\\')
            || value.contains("/*")
            || value.contains('{')
            || value.contains('}')
        {
            continue;
        }
        if d.property == "background-color" || d.property == "background" {
            if let Some(tok) = value.split(' ').find(|t| color_of(t).is_some())
                && let Some(c) = color_of(tok)
            {
                state.background = blend(c.rgb, c.alpha, state.background);
            }
        } else if has_non_rgb_paren(&value) {
            continue;
        } else if d.property == "color" {
            if let Some(c) = color_of(&value) {
                state.color = blend(c.rgb, c.alpha, state.background);
            }
        } else if d.property == "font-size" {
            if let Some(sz) = font_px(&value, state.font_px)
                && sz >= MIN_FONT_PX
            {
                state.font_px = sz;
            }
        } else if d.property == "font" {
            if let Some(cap) = FONT_SHORTHAND_RE
                .as_ref()
                .and_then(|re| re.captures(&value))
                && let Some(sz) = cap.get(1).and_then(|m| font_px(m.as_str(), state.font_px))
                && sz >= MIN_FONT_PX
                && cap.get(2).is_none_or(|m| is_valid_line_height(m.as_str()))
                && cap.get(3).is_some_and(|m| is_valid_family(m.as_str()))
            {
                state.font_px = sz;
            }
        } else if (d.property == "width" || d.property == "height")
            && (value == "auto" || value == "none" || within(&value, f64::INFINITY))
        {
            if d.property == "width" {
                kept_w = Some(value);
            } else {
                kept_h = Some(value);
            }
        }
    }
    if state.font_px < MIN_FONT_PX {
        state.font_px = MIN_FONT_PX;
    }
    (state, kept_w, kept_h)
}

fn screened_text(value: &str) -> String {
    value
        .chars()
        .filter(|&c| !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .collect()
}

fn words_in(doc: &Doc, id: usize) -> usize {
    let Some(node) = doc.get(id) else {
        return 0;
    };
    match &node.kind {
        NodeKind::Text(t) => visible_words_count(t),
        NodeKind::Element { .. } => node.children.iter().map(|&c| words_in(doc, c)).sum(),
        _ => 0,
    }
}

fn collect_html_sheets(doc: &Doc, parent_id: usize, sheets: &mut Vec<String>) {
    let Some(parent) = doc.get(parent_id) else {
        return;
    };
    for &cid in &parent.children {
        let Some(node) = doc.get(cid) else {
            continue;
        };
        match &node.kind {
            NodeKind::Element { name, ns, .. } => {
                if *ns == Ns::Html {
                    if name == "style" {
                        let mut s = String::new();
                        for &tid in &node.children {
                            if let Some(Node {
                                kind: NodeKind::Text(t),
                                ..
                            }) = doc.get(tid)
                            {
                                s.push_str(t);
                            }
                        }
                        sheets.push(s);
                    } else {
                        collect_html_sheets(doc, cid, sheets);
                    }
                }
            }
            _ if !node.children.is_empty() => collect_html_sheets(doc, cid, sheets),
            _ => {}
        }
    }
}

fn screened_html_stats(doc: &Doc) -> Result<HtmlStats, ()> {
    let Some(root_node) = doc.get(doc.root) else {
        return Ok(HtmlStats {
            image_rule_passes: true,
            words_required_by_images: Some(0),
            ..HtmlStats::default()
        });
    };
    let Some(&html_id) = root_node.children.iter().find(|&&cid| {
        matches!(
            doc.get(cid).map(|n| &n.kind),
            Some(NodeKind::Element { name, .. }) if name == "html"
        )
    }) else {
        return Ok(HtmlStats {
            image_rule_passes: true,
            words_required_by_images: Some(0),
            ..HtmlStats::default()
        });
    };
    let mut sheets = Vec::new();
    collect_html_sheets(doc, html_id, &mut sheets);
    let mut inliner = Inliner::build(&sheets, doc, html_id);

    let body_id = doc.get(html_id).and_then(|h| {
        h.children.iter().copied().find(|&cid| {
            matches!(
                doc.get(cid).map(|n| &n.kind),
                Some(NodeKind::Element { name, .. }) if name == "body"
            )
        })
    });
    let mut stats = HtmlStats::default();
    let mut seen_text = false;
    let mut image_area = 0.0f64;

    if let Some(bid) = body_id
        && let Some(Node {
            kind: NodeKind::Element { attrs, .. },
            children,
            ..
        }) = doc.get(bid)
    {
        let initial = PaintState {
            font_px: 16.0,
            color: [0, 0, 0],
            background: [255, 255, 255],
        };
        let (state, _, _) = inliner.styles_for(bid, attrs, |merged| {
            compute_styled("body", attrs, initial, merged)
        })?;
        let mut stack: Vec<(usize, PaintState)> =
            children.iter().rev().map(|&c| (c, state)).collect();
        while let Some((nid, inherited)) = stack.pop() {
            let Some(node) = doc.get(nid) else {
                continue;
            };
            match &node.kind {
                NodeKind::Text(raw) => {
                    let cleaned = screened_text(raw);
                    if !js_trim(&cleaned).is_empty() {
                        seen_text = true;
                        let wc = visible_words_count(&cleaned);
                        stats.words += wc;
                        if contrast(inherited.color, inherited.background) < READABLE {
                            stats.recolored_words += wc;
                        }
                    }
                }
                NodeKind::Element {
                    name, ns, attrs, ..
                } => {
                    let tag = name.as_str();
                    if *ns != Ns::Html
                        || is_dropped_tag(tag)
                        || attrs.iter().any(|a| {
                            a.name == "data-bane-preview" || a.name == "data-opensend-preview"
                        })
                    {
                        continue;
                    }
                    let has_hidden_attr = attrs.iter().any(|a| a.name == "hidden");
                    let is_kept = is_kept_tag(tag);
                    let (is_hidden_style, is_disp_none, styled) =
                        inliner.styles_for(nid, attrs, |merged| {
                            let is_hidden_style = merged.iter().any(|d| d.hides);
                            let is_disp_none = has_hidden_attr
                                || merged.iter().find(|d| d.property == "display").is_some_and(
                                    |d| js_trim(&d.value).eq_ignore_ascii_case("none"),
                                );
                            let styled = (!is_disp_none && is_kept)
                                .then(|| compute_styled(tag, attrs, inherited, merged));
                            (is_hidden_style, is_disp_none, styled)
                        })?;
                    let all_text = node
                        .children
                        .iter()
                        .all(|&c| matches!(doc.get(c).map(|n| &n.kind), Some(NodeKind::Text(_))));
                    if !seen_text && (tag == "div" || tag == "p") && is_hidden_style && all_text {
                        let mut text = String::new();
                        for &c in &node.children {
                            if let Some(Node {
                                kind: NodeKind::Text(t),
                                ..
                            }) = doc.get(c)
                            {
                                text.push_str(t);
                            }
                        }
                        if !js_trim(&text).is_empty() {
                            let folded: String = text
                                .nfkc()
                                .filter(|&c| {
                                    !matches!(c.general_category(), GeneralCategory::Format)
                                })
                                .collect();
                            if u16len(&collapse_js_ws(&folded)) <= 300 {
                                seen_text = true;
                                continue;
                            }
                        }
                    }
                    if is_disp_none {
                        stats.hidden_words += words_in(doc, nid);
                        continue;
                    }
                    if is_hidden_style {
                        stats.hidden_words += words_in(doc, nid);
                    }
                    let Some((state, kept_w, kept_h)) = styled else {
                        for &cid in node.children.iter().rev() {
                            stack.push((cid, inherited));
                        }
                        continue;
                    };
                    if tag == "img" {
                        let attr_w = attrs
                            .iter()
                            .find(|a| a.name == "width" && is_valid_dim_attr(&a.value))
                            .map(|a| a.value.as_str());
                        let attr_h = attrs
                            .iter()
                            .find(|a| a.name == "height" && is_valid_dim_attr(&a.value))
                            .map(|a| a.value.as_str());
                        image_area +=
                            drawn_area(attr_w, attr_h, kept_w.as_deref(), kept_h.as_deref());
                    }
                    for &cid in node.children.iter().rev() {
                        stack.push((cid, state));
                    }
                }
                _ => {}
            }
        }
    }

    stats.words_required_by_images = words_needed(image_area);
    stats.image_rule_passes = !too_few_words(image_area, stats.words);
    Ok(stats)
}

// ===================================================================================================================
// Shared JS-compatibility helpers
// ===================================================================================================================

const DEFAULT_IGNORABLE: [(u32, u32); 17] = [
    (0xAD, 0xAD),
    (0x34F, 0x34F),
    (0x61C, 0x61C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

fn default_ignorable(c: char) -> bool {
    let code = u32::from(c);
    DEFAULT_IGNORABLE
        .binary_search_by(|&(first, last)| {
            if code < first {
                std::cmp::Ordering::Greater
            } else if code > last {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn jsws(c: char) -> bool {
    matches!(
        c,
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

fn js_trim(s: &str) -> &str {
    s.trim_matches(jsws)
}

fn u16len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn js_round(v: f64) -> f64 {
    (v + 0.5).floor()
}

fn collapse_js_ws(s: &str) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in s.chars() {
        if jsws(c) {
            gap = !out.is_empty();
        } else {
            if gap {
                out.push(' ');
                gap = false;
            }
            out.push(c);
        }
    }
    out
}

fn split_js_ws(s: &str) -> impl Iterator<Item = &str> {
    s.split(jsws).filter(|p| !p.is_empty())
}

/// JS `str.split(/\s+/)` (keeps leading/trailing empty segments, drops consecutive separators).
fn split_js_ws_all(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_ws = false;
    for (idx, c) in s.char_indices() {
        if jsws(c) {
            if !in_ws {
                out.push(&s[start..idx]);
                in_ws = true;
            }
        } else if in_ws {
            start = idx;
            in_ws = false;
        }
        i = idx + c.len_utf8();
    }
    if in_ws {
        out.push("");
    } else {
        out.push(&s[start..i]);
    }
    out
}

/// Advances past a `\` and the immediately following Unicode scalar value (if any).
fn skip_escape(s: &str, backslash_idx: usize) -> usize {
    s.get(backslash_idx + 1..)
        .and_then(|r| r.chars().next())
        .map_or(s.len(), |c| backslash_idx + 1 + c.len_utf8())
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
}
