//! Hosted campaign launch (`POST /v1/campaigns/{id}/send`, `POST /v1/campaigns/{id}/schedule`;
//! `api/src/campaigns/routes.ts:244-254`, `api/src/campaigns/launch.ts:97-226`).
//!
//! Gated behind `NIGHTMAIL_RS_HOSTED_SENDS=on` and `NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on`.
//! SQL statement prefix: `send_r8b_camp_`.
//!
//! Both blank-HTML refusals and the full canonical launch/schedule success path (`202` queued)
//! run natively on the hosted shared pool:
//! - Authentication and pre-charge gating run first (`GATE`); invalid, revoked, expired, and
//!   over-budget keys are refused before any campaign HTML is read or parsed.
//! - Block HTML validation/rendering (`renderCampaignContent` with `complete = true`), runtime
//!   override loading (`OverridesCache::load`), and campaign-copy screen-size measurement
//!   (`campaignCopy` + `measureScreen` + `assertScreenable`) run strictly outside any Postgres
//!   transaction. If the draft or workspace postal address changes before the launch lock is
//!   acquired, the transaction rolls back and precomputation retries once outside the transaction;
//!   a second mismatch returns retryable `503 DATABASE_CONFLICT` (`Retry-After: 1`).
//! - The launch never invokes the external classifier HTTP endpoint (per-copy screening runs
//!   asynchronously in `campaign.run`).
//! - Small lists (`<= 5,000` members) freeze synchronously into `sending_review_recipients` in
//!   one CTE without temporary tables (preserving the uniform hash-sorted probe sample and
//!   engagement-tier ordering). Larger unsegmented lists (`> 5,000` members) use the bounded
//!   `audience_list_counts` / 200 ms savepoint estimate and defer capture to `campaign.run`.
//! - Any failure or refusal before `COMMIT` rolls back the entire transaction (including any
//!   `Idempotency-Key` claim, frozen recipients, review row, audit rows, and queued jobs).
//! - On commit (`commit_send`), the handler returns `202` with `job_wake = 12` so an
//!   authenticated edge emits `x-nightmail-job-wake: 12` for an immediate `campaign.run` wake.
//!
//! What stays TypeScript's is decided before charging the key (`prepare` / `GATE`):
//! - installations with `NIGHTMAIL_RAMP` set, ambiguous link/built-in settings, or incomplete
//!   hosted-send/headroom configuration;
//! - a body Zod would refuse or that names `senderId`, `scheduledAt` outside UTC `Z` (second or
//!   millisecond precision), numbers `JSON.parse` may read otherwise, NUL bytes, or U+0085 in
//!   `consent.source`;
//! - a workspace with a ready non-shared (BYO) connection, and a sender-bound or approval-backed
//!   key;
//! - an `Idempotency-Key` that already holds a stored result (replays pass through uncharged to
//!   TypeScript) or that another request holds right now (`NOT idempotency_admits`);
//! - a campaign whose draft has non-canonical block HTML, HTML over 65,536 bytes or 256 `<`
//!   delimiters, `{{` placeholders (including tag-split `{{`) in HTML, subject, or `previewText`
//!   alongside non-blank HTML, attachments, a segmented/excluded/prioritized audience, a `From`
//!   address on the built-in domain or a workspace `builtin_domains` entry, an
//!   `unsubscribePageUrl`, a workspace postal address over 8,192 bytes alongside non-blank HTML,
//!   or any field outside `reviewable_draft!`.
//!
//! A campaign or workspace that moves outside the supported shape after the key's statement
//! charged it is rolled back and answered retryable `503 DATABASE_CONFLICT` (`Retry-After: 1`):
//! once a key is charged the request is never handed back.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::Duration;

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{Json, ToSql, Type};

use crate::auth;
use crate::clock;
use crate::config::{HostedSendConfig, LinkHosts, Owned};
use crate::db::{Database, DbError, Statement, WriteTx, column};
use crate::emails::Outcome;
use crate::log;
use crate::reads::domains_campaigns::{self, EstimateInput};
use crate::reads::previews_r6b::{self, content_refused};
use crate::reads::workspace_identity::region_settings_missing;
use crate::reads::{SharedState, not_found};
use crate::respond::{Failure, RequestId, SEND_EMAIL_ON, SEND_EMAIL_ON_WORKSPACE};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, ClaimOutcome, IdempotencyScope, authenticate_gated,
    begin_tx_with_timeout, canonical_json, claim_idempotency, complete_direct_idempotency,
    is_iso_datetime_z, js_len, js_trim, map_db_error, new_id, record_audit, request_hash,
    valid_idempotency_key, value_has_nul,
};

use super::jevf::{self, ScreenRefusal, ScreenScope};
use super::overrides::{self, ClassifierMode, OverrideExec};
use super::screen_pool::SendScreenBudget;
use super::{ExtendedSent, hosted_direct};
use crate::html_screen::{self, ReadHtmlError};

/// How long a launch transaction may run (matches the edge's `campaignLaunchTimeoutMs`).
const LAUNCH_DEADLINE: Duration = Duration::from_secs(30);

/// `Number.MAX_SAFE_INTEGER`: what `z.number().int()` accepts.
const SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Milliseconds in one UTC day (`api/src/sending/schemas.ts DAY_MS`).
const DAY_MS: i64 = 86_400_000;

/// `launch.ts`: a schedule is at most 365 days ahead.
const SCHEDULE_HORIZON_MS: i64 = 365 * DAY_MS;

/// `api/src/standing-model.ts RAMP.consent`: the length of a confirmed consent source.
const CONSENT_SOURCE_MIN: usize = 10;
const CONSENT_SOURCE_MAX: usize = 500;

/// `api/src/core/errors.ts restrictedArea` of every `/v1/campaigns` path.
const CAMPAIGN_AREA: &str = "A campaign\u{2019}s audience and delivery need";

/// `api/src/campaigns/launch.ts`: uncoalesced scheduler wake count for a newly queued launch.
const LAUNCH_JOB_WAKE: u32 = 12;

/// `api/src/audience/counts.ts`: synchronous capture / snapshot bounds.
const SNAPSHOT_MAX_MATCHED: i64 = 2_000_000;
const SNAPSHOT_MAX_RECIPIENT_BYTES: i64 = 1_048_576;
const SNAPSHOT_MAX_REVIEW_BYTES: i64 = 1_073_741_824;

/// `api/src/brand.ts servedDomains`: installation origins that must never carry customer links.
const SERVED_DOMAINS: [&str; 2] = ["nightmail.dev", "bane.mx"];

/// `api/src/standing-model.ts RAMP.steps` hourly ceilings (for `rampStart`).
const RAMP_CEILINGS: [i64; 9] = [
    1_000, 2_500, 5_000, 10_000, 20_000, 40_000, 75_000, 150_000, 300_000,
];
const RAMP_ADVANCE: f64 = 0.5;

/// `api/src/standing-model.ts RAMP.readiness` & `RAMP.plan` default thresholds (untuned).
const READINESS_LOOKBACK_DAYS: i64 = 90;
const READINESS_WINDOW_DAYS: i64 = 30;
const READINESS_NEW_DOMAIN_DAYS: i64 = 30;
const READINESS_REQUIRED_RECIPIENTS: i64 = 50_000;
const READINESS_REQUIRED_JUMP: i64 = 100;
const READINESS_RECOMMENDED_RECIPIENTS: i64 = 5_000;
const READINESS_RECOMMENDED_JUMP: f64 = 10.0;
const READINESS_ESTABLISHED_SEND: i64 = 1_000;
const READINESS_BOUNCE_RATE: f64 = 0.02;
const READINESS_COMPLAINT_RATE: f64 = 0.0005;
const PLAN_FIRST_BATCH: i64 = 10_000;
const PLAN_CLEAN_FACTOR: i64 = 2;
const PLAN_GROWTH: i64 = 4;
const PLAN_MAX_BATCHES: usize = 5;

/// `api/src/domains/registry.ts`: shared hosting suffixes not listed in the private PSL section.
const UNLISTED_PLATFORMS: [&str; 5] = [
    "wordpress.com",
    "weebly.com",
    "myshopify.com",
    "tumblr.com",
    "squarespace.com",
];

/// Whether the request launches immediately or schedules for a future `scheduledAt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Send,
    Schedule,
}

/// An Idempotency-Key and the hash of the body it was sent with.
#[derive(Debug)]
struct Keyed {
    key: String,
    hash: String,
}

/// Validated `Pacing` input from the request body.
#[derive(Clone, Copy, Debug, PartialEq)]
struct PacingInput {
    per_day: Option<i32>,
    auto_pause: bool,
    rate_share: Option<f64>,
    recommended: bool,
}

/// Opaque validated campaign launch request constructed by [`prepare`].
#[derive(Debug)]
pub(crate) struct Prepared {
    campaign_id: String,
    revision: i64,
    /// Raw `scheduledAt` string from a schedule body; `None` for a send.
    scheduled_at: Option<String>,
    /// `Date.parse(scheduledAt)` of a schedule; `None` for a send.
    scheduled_ms: Option<i64>,
    pacing: Option<PacingInput>,
    consent_source: Option<String>,
    confirm_required_notice: bool,
    idempotency: Option<Keyed>,
}

// ---------- the body ----------

/// Whether every number the body writes is one `serde_json` reads to the double `JSON.parse` does: at
/// most 15 characters and no exponent.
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

/// A strict object's members: nothing for a name the schema doesn't list.
fn members<'a>(value: &'a Value, allowed: &[&str]) -> Option<&'a Map<String, Value>> {
    let members = value.as_object()?;
    members
        .keys()
        .all(|name| allowed.contains(&name.as_str()))
        .then_some(members)
}

/// `z.number().int()` written as an integer: 1.0, 1e2 and -0 are numbers JavaScript reads as integers
/// too, and are left to TypeScript.
fn safe_integer(value: &Value) -> Option<i64> {
    let number = value.as_i64()?;
    (-SAFE_INTEGER..=SAFE_INTEGER)
        .contains(&number)
        .then_some(number)
}

/// `Pacing` as Zod parses it (`api/src/sending/schemas.ts`): `autoPause` takes its default, and the
/// recommended plan and a daily limit exclude each other.
fn parse_pacing(value: &Value) -> Option<(Value, PacingInput)> {
    let fields = members(value, &["perDay", "autoPause", "rateShare", "plan"])?;
    let mut parsed = Map::new();
    let per_day = match fields.get("perDay") {
        None => None,
        Some(Value::Null) => {
            parsed.insert("perDay".to_owned(), Value::Null);
            None
        }
        Some(value) => {
            let cap = safe_integer(value).filter(|cap| (100..=10_000_000).contains(cap))?;
            parsed.insert("perDay".to_owned(), json!(cap));
            Some(i32::try_from(cap).ok()?)
        }
    };
    let auto_pause = match fields.get("autoPause") {
        None => true,
        Some(value) => value.as_bool()?,
    };
    parsed.insert("autoPause".to_owned(), Value::Bool(auto_pause));
    let rate_share = match fields.get("rateShare") {
        None => None,
        Some(value) => {
            let share = value
                .as_f64()
                .filter(|share| (0.05..=1.0).contains(share))?;
            parsed.insert("rateShare".to_owned(), value.clone());
            Some(share)
        }
    };
    let recommended = match fields.get("plan") {
        None => false,
        Some(value) => {
            if value.as_str() != Some("recommended") || per_day.is_some() {
                return None;
            }
            parsed.insert("plan".to_owned(), value.clone());
            true
        }
    };
    Some((
        Value::Object(parsed),
        PacingInput {
            per_day,
            auto_pause,
            rate_share,
            recommended,
        },
    ))
}

/// `ConsentConfirmation` as Zod parses it: `source` trimmed. `writes::js_trim` also cuts U+0085, which
/// JavaScript's `trim` keeps, so a source holding one is left to TypeScript.
fn parse_consent(value: &Value) -> Option<(Value, String)> {
    let fields = members(value, &["confirmed", "source"])?;
    if fields.get("confirmed")?.as_bool() != Some(true) {
        return None;
    }
    let source = fields.get("source")?.as_str()?;
    if source.contains('\u{85}') {
        return None;
    }
    let source = js_trim(source);
    (CONSENT_SOURCE_MIN..=CONSENT_SOURCE_MAX)
        .contains(&js_len(source))
        .then(|| {
            (
                json!({ "confirmed": true, "source": source }),
                source.to_owned(),
            )
        })
}

/// What Zod makes of a `CampaignSend` or `CampaignSchedule` body, which is what `idempotent()` hashes.
struct Input {
    parsed: Value,
    revision: i64,
    scheduled_at: Option<String>,
    scheduled_ms: Option<i64>,
    pacing: Option<PacingInput>,
    consent_source: Option<String>,
    confirm_required_notice: bool,
}

/// `CampaignSend` / `CampaignSchedule`. `senderId` is on neither list: while senders are off it is
/// the unknown field the route refuses first, and with them on the campaign goes through that sender.
/// `scheduledAt` is a UTC time written to the second or the millisecond; Zod also takes an offset and
/// other precisions, which `Date.parse` is left to read.
fn parse_input(kind: Kind, raw: &Value) -> Option<Input> {
    let allowed: &[&str] = match kind {
        Kind::Send => &["revision", "pacing", "consent", "confirmRequiredNotice"],
        Kind::Schedule => &[
            "revision",
            "pacing",
            "consent",
            "confirmRequiredNotice",
            "scheduledAt",
        ],
    };
    let fields = members(raw, allowed)?;
    let revision = safe_integer(fields.get("revision")?).filter(|revision| *revision > 0)?;
    let mut parsed = Map::new();
    parsed.insert("revision".to_owned(), json!(revision));
    let pacing = match fields.get("pacing") {
        None => None,
        Some(value) => {
            let (node, structured) = parse_pacing(value)?;
            parsed.insert("pacing".to_owned(), node);
            Some(structured)
        }
    };
    let consent_source = match fields.get("consent") {
        None => None,
        Some(value) => {
            let (node, source) = parse_consent(value)?;
            parsed.insert("consent".to_owned(), node);
            Some(source)
        }
    };
    let confirm_required_notice = match fields.get("confirmRequiredNotice") {
        None => false,
        Some(value) => {
            if value.as_bool() != Some(true) {
                return None;
            }
            parsed.insert("confirmRequiredNotice".to_owned(), Value::Bool(true));
            true
        }
    };
    let (scheduled_at, scheduled_ms) = match kind {
        Kind::Send => (None, None),
        Kind::Schedule => {
            let at = fields.get("scheduledAt")?.as_str()?;
            if !matches!(at.len(), 20 | 24) || !is_iso_datetime_z(at) {
                return None;
            }
            let ms = clock::ms_from_iso(at)?;
            parsed.insert("scheduledAt".to_owned(), json!(at));
            (Some(at.to_owned()), Some(ms))
        }
    };
    Some(Input {
        parsed: Value::Object(parsed),
        revision,
        scheduled_at,
        scheduled_ms,
        pacing,
        consent_source,
        confirm_required_notice,
    })
}

/// Parses and validates a campaign send/schedule body before DB access or admission-guard checks.
/// The request body never carries HTML; campaign HTML is only fetched and parsed after
/// authentication in [`execute`]. Returns `None` (uncharged pass-through) when outside the
/// supported canonical shape.
pub(crate) fn prepare(
    kind: Kind,
    campaign_id: String,
    body: &[u8],
    idempotency_key: Option<&str>,
    settings: &Owned,
) -> Option<Prepared> {
    // An installation whose link-host or built-in settings this front cannot read as TypeScript does.
    if settings.r4_config_ambiguous {
        return None;
    }
    // keyed(c, a): a key outside 1 to 200 visible ASCII characters is TypeScript's 422 to word.
    let key = match idempotency_key {
        None => None,
        Some(key) => Some(valid_idempotency_key(key).then_some(key)?),
    };
    if !plain_numbers(body) {
        return None;
    }
    // Text holding U+0000 is TypeScript's to refuse. A byte-order mark or anything after the value
    // is not JSON to either reader.
    let raw: Value = serde_json::from_slice(body).ok()?;
    if value_has_nul(&raw) {
        return None;
    }
    let request = parse_input(kind, &raw)?;
    let idempotency = match key {
        None => None,
        Some(key) => Some(Keyed {
            key: key.to_owned(),
            hash: request_hash(&request.parsed)?,
        }),
    };
    Some(Prepared {
        campaign_id,
        revision: request.revision,
        scheduled_at: request.scheduled_at,
        scheduled_ms: request.scheduled_ms,
        pacing: request.pacing,
        consent_source: request.consent_source,
        confirm_required_notice: request.confirm_required_notice,
        idempotency,
    })
}

// ---------- SQL macros & statements ----------

/// JavaScript whitespace characters matching `String.prototype.trim()` and `campaign_test.rs`.
macro_rules! js_ws_chars {
    () => {
        "' \t\n\u{b}\u{c}\r\u{a0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}'"
    };
}

/// Whether campaign `c`'s draft has blank or absent HTML.
macro_rules! draft_no_html {
    () => {
        concat!(
            "(c.draft->'html' IS NULL OR (jsonb_typeof(c.draft->'html') = 'string' \
             AND btrim(c.draft->>'html', ",
            js_ws_chars!(),
            ") = ''))"
        )
    };
}

/// A lowercase ASCII address accepted by `api/src/sending/outbound-content.ts mailAddress`.
macro_rules! plain_address {
    ($text:literal) => {
        concat!(
            "(",
            $text,
            " ~ '^[a-z0-9_+-]+([.][a-z0-9_+-]+)*@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}$' \
             AND length(",
            $text,
            ") <= 254 AND length(split_part(",
            $text,
            ", '@', 1)) <= 64)"
        )
    };
}

/// Whether campaign `c`'s draft `html` is either absent/blank ASCII spaces (for the refusal path)
/// or non-blank canonical block HTML within the Rust parser's byte/tag/placeholder bounds.
/// `CASE WHEN` bounds byte length and `<` count before evaluating regexes inside `content_refused!`.
macro_rules! reviewable_html {
    () => {
        concat!(
            "(c.draft->'html' IS NULL OR (CASE \
               WHEN jsonb_typeof(c.draft->'html') <> 'string' THEN false \
               WHEN octet_length(c.draft->>'html') <= 1024 AND c.draft->>'html' ~ '^ *$' THEN true \
               WHEN octet_length(c.draft->>'html') > 65536 \
                 OR length(c.draft->>'html') - length(replace(c.draft->>'html', '<', '')) > 256 THEN false \
               ELSE btrim(c.draft->>'html', ",
            js_ws_chars!(),
            ") <> '' AND NOT ",
            content_refused!("c.draft->>'html'"),
            " AND position('{{' in c.draft->>'html') = 0 \
                 AND c.draft->>'html' !~ '\\{(?:</?[A-Za-z][^>]*>)+\\{' \
                 AND position('{{' in coalesce(c.draft->>'subject', '')) = 0 \
                 AND position('{{' in coalesce(c.draft->>'previewText', '')) = 0 \
             END))"
        )
    };
}

/// Whether campaign `c`'s draft is one whose `readyCampaign`, rendering, and launch this module
/// can run identically to TypeScript. `$builtin` is the built-in domain parameter or NULL.
///
/// Narrower than Zod on purpose: non-ASCII-trimmed names, uppercase/punycode addresses, non-ASCII
/// display names, `defaults` holding numbers or over 32 KiB, segmented/excluded/prioritized
/// audiences, attachments, `unsubscribePageUrl`, non-canonical/large HTML, `{{` templates, and
/// unknown keys all stay on TypeScript uncharged.
macro_rules! reviewable_draft {
    ($builtin:literal) => {
        concat!(
            "coalesce(CASE WHEN jsonb_typeof(c.draft) = 'object' THEN (",
            "NOT EXISTS (SELECT 1 FROM jsonb_object_keys(c.draft) AS k(name) WHERE k.name NOT IN (",
            "'name', 'from', 'fromName', 'previewText', 'replyTo', 'region', 'regionPinned', 'subject', ",
            "'attachments', 'tracking', 'audience', 'defaults', 'topicId', 'requiredNotice', 'html')) ",
            "AND jsonb_typeof(c.draft->'name') = 'string' AND c.draft->>'name' ~ '^[!-~](.*[!-~])?$' ",
            "AND octet_length(c.draft->>'name') <= 200 ",
            "AND jsonb_typeof(c.draft->'from') = 'string' AND (c.draft->>'from' = '' OR (",
            plain_address!("c.draft->>'from'"),
            " AND (",
            $builtin,
            "::text IS NULL OR (split_part(c.draft->>'from', '@', 2) <> ",
            $builtin,
            "::text AND right(split_part(c.draft->>'from', '@', 2), length(",
            $builtin,
            "::text) + 1) <> '.' || ",
            $builtin,
            "::text)))) ",
            "AND (c.draft->'fromName' IS NULL OR (jsonb_typeof(c.draft->'fromName') = 'string' ",
            "AND c.draft->>'fromName' ~ '^[ -;=?A-~]*$' AND length(c.draft->>'fromName') <= 200 ",
            "AND position('=?' in c.draft->>'fromName') = 0)) ",
            "AND (c.draft->'previewText' IS NULL OR (jsonb_typeof(c.draft->'previewText') = 'string' ",
            "AND octet_length(c.draft->>'previewText') <= 200)) ",
            "AND CASE jsonb_typeof(c.draft->'replyTo') WHEN 'array' THEN (jsonb_array_length(c.draft->'replyTo') <= 10 ",
            "AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(c.draft->'replyTo') AS r(item) ",
            "WHERE jsonb_typeof(r.item) <> 'string' OR NOT ",
            plain_address!("(r.item #>> '{}')"),
            ")) ELSE c.draft->'replyTo' IS NULL END ",
            "AND jsonb_typeof(c.draft->'region') = 'string' AND octet_length(c.draft->>'region') BETWEEN 1 AND 40 ",
            "AND coalesce(jsonb_typeof(c.draft->'regionPinned'), 'boolean') = 'boolean' ",
            "AND jsonb_typeof(c.draft->'subject') = 'string' AND octet_length(c.draft->>'subject') <= 998 ",
            "AND position(chr(10) in c.draft->>'subject') = 0 AND position(chr(13) in c.draft->>'subject') = 0 ",
            "AND coalesce(c.draft->'attachments', '[]'::jsonb) = '[]'::jsonb ",
            "AND coalesce(jsonb_typeof(c.draft->'tracking'), 'boolean') = 'boolean' ",
            "AND CASE jsonb_typeof(c.draft->'audience') WHEN 'object' THEN (c.draft->'audience' = '{}'::jsonb ",
            "OR ((SELECT count(*) FROM jsonb_object_keys(c.draft->'audience')) = 1 ",
            "AND jsonb_typeof(c.draft->'audience'->'listId') = 'string' ",
            "AND octet_length(c.draft->'audience'->>'listId') BETWEEN 1 AND 120)) ELSE false END ",
            "AND CASE jsonb_typeof(c.draft->'defaults') WHEN 'object' THEN (",
            "octet_length((c.draft->'defaults')::text) <= 32768 ",
            "AND (SELECT count(*) FROM jsonb_object_keys(c.draft->'defaults')) <= 100 ",
            "AND NOT EXISTS (SELECT 1 FROM jsonb_each(c.draft->'defaults') AS e(key, value) ",
            "WHERE octet_length(e.key) > 120 OR jsonb_typeof(e.value) NOT IN ('string', 'boolean', 'null'))) ",
            "ELSE c.draft->'defaults' IS NULL END ",
            "AND (c.draft->'topicId' IS NULL OR (jsonb_typeof(c.draft->'topicId') = 'string' ",
            "AND octet_length(c.draft->>'topicId') BETWEEN 1 AND 120)) ",
            "AND coalesce(jsonb_typeof(c.draft->'requiredNotice'), 'boolean') = 'boolean' ",
            "AND ",
            reviewable_html!(),
            ") ELSE false END, false)"
        )
    };
}

/// Full campaign eligibility predicate against workspace `$wid` and built-in domain `$builtin`:
/// `reviewable_draft!`, not sent from a workspace `builtin_domains` entry, and workspace postal
/// address at most 8,192 bytes when the draft carries non-blank HTML.
macro_rules! campaign_owned {
    ($wid:literal, $builtin:literal) => {
        concat!(
            "(",
            reviewable_draft!($builtin),
            " AND NOT (CASE WHEN jsonb_typeof(c.draft) = 'object' AND coalesce(c.draft->>'from', '') <> '' \
              THEN EXISTS (SELECT 1 FROM builtin_domains bd WHERE bd.workspace_id = ",
            $wid,
            " AND (lower(split_part(c.draft->>'from', '@', 2)) = bd.name \
              OR right(lower(split_part(c.draft->>'from', '@', 2)), length(bd.name) + 1) = '.' || bd.name)) \
              ELSE false END) \
              AND NOT (CASE WHEN jsonb_typeof(c.draft) = 'object' AND NOT ",
            draft_no_html!(),
            " THEN coalesce((SELECT octet_length(w.postal_address) FROM workspaces w WHERE w.id = ",
            $wid,
            "), 0) > 8192 ELSE false END))"
        )
    };
}

/// Whether workspace `$wid` has a ready non-shared (BYO) provider connection.
macro_rules! has_ready_byo {
    ($wid:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = ",
            $wid,
            " AND pc.state = 'ready' AND pc.kind <> 'shared')"
        )
    };
}

/// The key's statement. `$4` request path, `$5` Idempotency-Key or NULL, `$6` campaign ID,
/// `$7` built-in domain or NULL. Evaluated only after `read_statement_gated!` verifies the key is
/// active, not sender-bound, and not approval-backed, before charging `api_request_budgets`.
static GATE: Statement = crate::reads::read_statement_gated!(
    "send_r8b_camp_gate",
    crate::reads::auth_params!(Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT),
    concat!(
        "CASE WHEN ",
        has_ready_byo!("credential.workspace_id"),
        " THEN false \
         WHEN jsonb_array_length(credential.domains) > 0 THEN true \
         WHEN NOT (credential.permissions ?| ARRAY['manage','send']) THEN true \
         WHEN $5::text IS NOT NULL AND EXISTS (SELECT 1 FROM sending_idempotency i \
         WHERE i.workspace_id = credential.workspace_id AND i.actor_key_id = credential.id \
         AND i.path = $4::text AND i.request_key = $5::text AND i.result IS NOT NULL) THEN false \
         WHEN $5::text IS NOT NULL \
         AND NOT idempotency_admits(credential.workspace_id, credential.id, $4::text, $5::text) THEN false \
         ELSE NOT EXISTS (SELECT 1 FROM sending_campaigns c \
         WHERE c.workspace_id = credential.workspace_id AND c.id = $6::text AND NOT ",
        campaign_owned!("credential.workspace_id", "$7"),
        ") END"
    ),
    "SELECT true AS gated"
);

/// `$1` workspace. `app.ts` `regions` (`withRegionSettings`), which runs before checking permission.
static REGION_SETTINGS: Statement = Statement::read(
    "send_r8b_camp_region_settings",
    &[Type::TEXT],
    "SELECT 1 AS present FROM ses_installation_settings WHERE workspace_id = $1 LIMIT 1",
);

/// Post-auth, pre-transaction read so block HTML rendering and screen-size measurement execute
/// strictly outside any Postgres transaction.
/// `$1` workspace, `$2` campaign ID, `$3` key ID, `$4` path, `$5` idempotency key or NULL,
/// `$6` built-in domain or NULL.
static PREFETCH: Statement = Statement::read(
    "send_r8b_camp_prefetch",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    concat!(
        "SELECT c.revision::int8 AS revision, c.state::text AS state, c.expanded::int8 AS expanded, \
         c.archived_at IS NOT NULL AS archived, c.draft, \
         (SELECT w.postal_address FROM workspaces w WHERE w.id = $1) AS postal_address, \
         coalesce((SELECT w.required_notices FROM workspaces w WHERE w.id = $1), false) AS required_notices, \
         (CASE WHEN jsonb_typeof(c.draft) = 'object' THEN ( \
           c.draft->'topicId' IS NULL \
           OR coalesce(c.draft->'requiredNotice' = 'true'::jsonb, false) \
           OR EXISTS (SELECT 1 FROM audience_topics t WHERE t.workspace_id = $1 \
             AND t.id = c.draft->>'topicId' AND t.archived_at IS NULL) \
         ) ELSE false END) AS topic_ok, \
         ($5::text IS NOT NULL AND EXISTS (SELECT 1 FROM sending_idempotency i \
           WHERE i.workspace_id = $1 AND i.actor_key_id = $3 AND i.path = $4 AND i.request_key = $5)) AS has_idempotency_row, ",
        campaign_owned!("$1", "$6"),
        " AS reviewable, ",
        draft_no_html!(),
        " AS no_html, \
         coalesce(c.draft->>'from', '') = '' AS no_sender, \
         coalesce(c.draft->>'subject', '') = '' AS no_subject, \
         NOT coalesce(c.draft->'audience' ? 'listId', false) AS no_list \
         FROM sending_campaigns c WHERE c.workspace_id = $1 AND c.id = $2"
    ),
);

/// `$1` workspace, `$2` campaign ID, `$3` built-in domain or NULL.
static CAMPAIGN: Statement = Statement::write(
    "send_r8b_camp_campaign",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "SELECT c.revision::int8 AS revision, c.state::text AS state, c.expanded::int8 AS expanded, \
         c.archived_at IS NOT NULL AS archived, c.draft, c.audience_estimate::int8 AS audience_estimate, \
         (SELECT w.postal_address FROM workspaces w WHERE w.id = $1) AS postal_address, ",
        has_ready_byo!("$1"),
        " AS has_ready_byo, ",
        campaign_owned!("$1", "$3"),
        " AS reviewable, ",
        draft_no_html!(),
        " AS no_html, \
         coalesce(c.draft->>'from', '') = '' AS no_sender, \
         coalesce(c.draft->>'subject', '') = '' AS no_subject, \
         NOT coalesce(c.draft->'audience' ? 'listId', false) AS no_list \
         FROM sending_campaigns c WHERE c.workspace_id = $1 AND c.id = $2"
    ),
);

/// Re-read of the already-locked campaign row after `lockSendScope`.
static CAMPAIGN_FOR_UPDATE: Statement = Statement::write(
    "send_r8b_camp_campaign_for_update",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "SELECT c.revision::int8 AS revision, c.state::text AS state, c.expanded::int8 AS expanded, \
         c.archived_at IS NOT NULL AS archived, c.draft, ",
        has_ready_byo!("$1"),
        " AS has_ready_byo, ",
        campaign_owned!("$1", "$3"),
        " AS reviewable \
         FROM sending_campaigns c WHERE c.workspace_id = $1 AND c.id = $2 FOR UPDATE"
    ),
);

/// `$1` workspace, `$2` campaign ID. Advisory transaction lock class `275814`.
static LAUNCH_LOCK: Statement = Statement::write(
    "send_r8b_camp_launch_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT pg_try_advisory_xact_lock(275814, hashtext($1::text || ':' || $2::text)) AS locked",
);

/// `senders/gate.ts resolveDomainSender`: `$1` workspace, `$2` lowercase From host.
static DOMAIN_SENDER: Statement = Statement::write(
    "send_r8b_camp_domain_sender",
    &[Type::TEXT, Type::TEXT],
    "SELECT dc.sender_id FROM domain_claims dc WHERE dc.workspace_id = $1 \
     AND (dc.name = $2 OR right($2, length(dc.name) + 1) = '.' || dc.name) \
     ORDER BY length(dc.name) DESC LIMIT 1",
);

/// `front-door.ts requiredNoticesAllowed`: `$1` workspace.
static REQUIRED_NOTICES: Statement = Statement::write(
    "send_r8b_camp_required_notices",
    &[Type::TEXT],
    "SELECT required_notices AS allowed FROM workspaces WHERE id = $1",
);

/// `audience/topics.ts topicRule(..., active = true)`: `$1` workspace, `$2` topic ID.
static TOPIC: Statement = Statement::write(
    "send_r8b_camp_topic",
    &[Type::TEXT, Type::TEXT],
    "SELECT id, subscribed_by_default FROM audience_topics \
     WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL LIMIT 1",
);

/// `sending/admission.ts`: `$1` workspace, `$2` actor jsonb, `$3` policy jsonb (empty assets).
static ADMISSION: Statement = Statement::write(
    "send_r8b_camp_admission",
    &[Type::TEXT, Type::JSONB, Type::JSONB],
    "SELECT send_admission($1, $2, $3, '[]'::jsonb) AS s",
);

/// `domains/link-domains.ts ownHosts`: `$1` workspace, `$2` lowercase sender host.
static OWN_LINK_HOSTS: Statement = Statement::write(
    "send_r8b_camp_own_link_hosts",
    &[Type::TEXT, Type::TEXT],
    "SELECT d.name, h.hostname \
     FROM (SELECT domain AS name FROM link_hosts WHERE workspace_id = $1 AND status <> 'retired' \
           UNION SELECT name FROM operation_domains WHERE workspace_id = $1) d \
     LEFT JOIN link_hosts h ON h.workspace_id = $1 AND h.domain = d.name AND h.status = 'active' \
     WHERE d.name = $2 OR right($2, length(d.name) + 1) = '.' || d.name \
     ORDER BY length(d.name) DESC",
);

/// `domains/link-domains.ts mayLink`: `$1` workspace.
static MAY_LINK: Statement = Statement::write(
    "send_r8b_camp_may_link",
    &[Type::TEXT],
    "SELECT NOT ( \
       EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = $1 AND pc.paused_at IS NOT NULL) \
       OR EXISTS (SELECT 1 FROM sender_standing s WHERE s.workspace_id = $1 AND s.step = 'pause') \
     ) AS ok",
);

/// `domains/link-domains.ts sharedChoice` (own-link-host-only branch): `$1` workspace, `$2` domain.
static LINK_HOST_STATE: Statement = Statement::write(
    "send_r8b_camp_link_host_state",
    &[Type::TEXT, Type::TEXT],
    "SELECT h.public_dns->>'state' AS dns, \
     coalesce(h.custom_hostname_id IS NULL AND (h.quota_full_at IS NOT NULL \
       OR EXISTS (SELECT 1 FROM link_hosts q WHERE q.quota_full_at > now() - interval '1 hour')), false) AS full \
     FROM (SELECT 1) one LEFT JOIN link_hosts h ON h.workspace_id = $1 AND h.domain = $2",
);

/// `audience/counts.ts isSmallAudienceList` (`SYNC_CAPTURE_MAX_LIST_MEMBERS = 5_000`).
static SMALL_LIST: Statement = Statement::write(
    "send_r8b_camp_small_list",
    &[Type::TEXT, Type::TEXT],
    "SELECT 1 AS present FROM audience_list_members \
     WHERE workspace_id = $1 AND list_id = $2 ORDER BY contact_id OFFSET 5000 LIMIT 1",
);

/// `audience/segments.ts audienceConditions` list existence and `FOR SHARE` lock.
static LOCK_LIST: Statement = Statement::write(
    "send_r8b_camp_lock_list",
    &[Type::TEXT, Type::TEXT],
    "SELECT id FROM audience_lists WHERE workspace_id = $1 AND id = $2 FOR SHARE",
);

/// `sending/schemas.ts sharedConnection`: `$1` workspace.
static SHARED_CONNECTION: Statement = Statement::write(
    "send_r8b_camp_shared_connection",
    &[Type::TEXT],
    "SELECT 1 AS shared WHERE EXISTS (SELECT 1 FROM provider_connections WHERE workspace_id = $1 AND kind = 'shared')",
);

/// `audience/counts.ts listLastSent`: `$1` workspace, `$2` list ID.
static LIST_LAST_SENT: Statement = Statement::write(
    "send_r8b_camp_list_last_sent",
    &[Type::TEXT, Type::TEXT],
    "SELECT max(coalesce(r.captured_at, c.updated_at))::text AS at \
     FROM sending_campaigns c \
     LEFT JOIN sending_campaign_reviews r ON r.workspace_id = c.workspace_id AND r.id = c.review_id \
     WHERE c.workspace_id = $1 AND c.list_id = $2 AND c.expanded > 0 AND NOT c.simulated",
);

static DISABLE_NESTLOOP: Statement = Statement::write(
    "send_r8b_camp_disable_nestloop",
    &[],
    "SELECT set_config('enable_nestloop', 'off', true)",
);

static RESET_NESTLOOP: Statement = Statement::write(
    "send_r8b_camp_reset_nestloop",
    &[],
    "SELECT set_config('enable_nestloop', reset_val, true) FROM pg_settings WHERE name = 'enable_nestloop'",
);

static SET_TOPIC_TIMEOUT: Statement = Statement::write(
    "send_r8b_camp_set_topic_timeout",
    &[],
    "SELECT set_config('statement_timeout', '1500ms', true)",
);

static SET_TOPIC_FALLBACK_TIMEOUT: Statement = Statement::write(
    "send_r8b_camp_set_topic_fallback_timeout",
    &[],
    "SELECT set_config('statement_timeout', '500ms', true)",
);

static SET_ESTIMATE_TIMEOUT: Statement = Statement::write(
    "send_r8b_camp_set_estimate_timeout",
    &[],
    "SELECT set_config('statement_timeout', '200ms', true), set_config('enable_nestloop', 'off', true)",
);

/// Single-statement CTE equivalent of `snapshotCampaignAudience` for small whole-list launches
/// without placeholders or explicit priority (no `CREATE TEMP TABLE`, so `--check-statements`
/// validates the entire statement against the schema).
macro_rules! snapshot_cte {
    ($topic_join:literal, $consented:literal, $last_sent:literal, $probed:literal) => {
        concat!(
            "WITH snapshot AS MATERIALIZED ( \
               SELECT c.id, c.email, \
                 (NOT c.suppressed AND (",
            $consented,
            ") AND (c.risk IS NULL OR c.risk_allowed)) AS eligible, \
                 CASE WHEN NOT c.suppressed AND (",
            $consented,
            ") AND (c.risk IS NOT NULL AND NOT c.risk_allowed) THEN c.risk END AS skipped_risk, \
                 (CASE WHEN greatest(c.last_open_at, c.last_click_at) >= now() - interval '90 days' THEN 0 \
                       WHEN (c.observed_since IS NULL AND (",
            $last_sent,
            "::text IS NULL OR lm.created_at > ",
            $last_sent,
            "::timestamptz)) THEN 2 \
                       ELSE 1 END)::smallint AS tier, \
                 greatest(c.last_open_at, c.last_click_at) AS engaged, \
                 lm.created_at AS joined, \
                 hashtextextended(c.id, 0) AS h \
               FROM audience_contacts c \
               JOIN audience_list_members lm \
                 ON lm.workspace_id = c.workspace_id AND lm.list_id = $2 \
                AND lm.contact_id = c.id AND lm.workspace_id = $1 ",
            $topic_join,
            " WHERE c.workspace_id = $1 AND c.deleted_at IS NULL \
               LIMIT 2000001 \
             ), \
             totals AS MATERIALIZED ( \
               SELECT count(*)::int8 AS matched, \
                 count(*) FILTER (WHERE eligible)::int8 AS eligible, \
                 count(*) FILTER (WHERE skipped_risk = 'invalid')::int8 AS risky_invalid, \
                 count(*) FILTER (WHERE skipped_risk = 'disposable')::int8 AS risky_disposable, \
                 count(*) FILTER (WHERE skipped_risk = 'typo_domain')::int8 AS risky_typo_domain, \
                 count(*) FILTER (WHERE skipped_risk = 'role')::int8 AS risky_role, \
                 count(*) FILTER (WHERE skipped_risk = 'dead')::int8 AS risky_dead, \
                 count(*) FILTER (WHERE skipped_risk = 'no_mail_domain')::int8 AS risky_no_mail_domain \
               FROM snapshot \
             ), \
             lead_n AS ( \
               SELECT CASE WHEN ",
            $probed,
            "::bool AND t.matched <= 2000000 AND t.eligible > 0 \
                 THEN least(t.eligible, greatest(100::int8, least(500::int8, ceil(t.eligible::float8 * 0.1)::int8))) \
                 ELSE 0::int8 END AS lead \
               FROM totals t \
             ), \
             ranked AS ( \
               SELECT s.id, s.email, s.tier, s.engaged, s.joined, s.h, \
                 row_number() OVER (ORDER BY s.h, s.id) AS h_rn \
               FROM snapshot s CROSS JOIN totals t \
               WHERE s.eligible AND t.matched <= 2000000 \
             ), \
             ordered AS ( \
               SELECT (row_number() OVER ( \
                 ORDER BY (r.h_rn <= l.lead) DESC, \
                          CASE WHEN r.h_rn <= l.lead THEN r.h END, \
                          r.tier, \
                          r.engaged DESC NULLS LAST, \
                          r.joined, \
                          r.id \
               ))::int4 AS ordinal, r.id, r.email \
               FROM ranked r CROSS JOIN lead_n l \
             ), \
             inserted AS ( \
               INSERT INTO sending_review_recipients(review_id, ordinal, recipient, recipient_bytes) \
               SELECT $3, o.ordinal, r.recipient, octet_length(r.recipient::text) \
               FROM ordered o \
               CROSS JOIN LATERAL (SELECT jsonb_build_object('id', o.id, 'email', o.email, 'properties', '{}'::jsonb) AS recipient) r \
               ORDER BY o.ordinal \
               RETURNING recipient_bytes \
             ) \
             SELECT t.matched, t.eligible, \
               t.risky_invalid, t.risky_disposable, t.risky_typo_domain, \
               t.risky_role, t.risky_dead, t.risky_no_mail_domain, \
               (SELECT count(*)::int8 FROM inserted) AS captured, \
               (SELECT coalesce(max(recipient_bytes), 0)::int8 FROM inserted) AS max_bytes, \
               (SELECT coalesce(sum(recipient_bytes), 0)::int8 FROM inserted) AS total_bytes \
             FROM totals t"
        )
    };
}

/// `$1` workspace, `$2` list ID, `$3` review ID, `$4` required_notice, `$5` last_sent, `$6` probed.
static SNAPSHOT_PLAIN: Statement = Statement::write(
    "send_r8b_camp_snapshot_plain",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::BOOL,
    ],
    snapshot_cte!(
        "",
        "$4::bool OR c.marketing_consent = 'subscribed'",
        "$5",
        "$6"
    ),
);

/// `$1` workspace, `$2` list ID, `$3` review ID, `$4` topic ID, `$5` subscribed_by_default,
/// `$6` last_sent, `$7` probed.
static SNAPSHOT_TOPIC: Statement = Statement::write(
    "send_r8b_camp_snapshot_topic",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::BOOL,
    ],
    snapshot_cte!(
        "LEFT JOIN audience_contact_topics tc ON tc.workspace_id = c.workspace_id AND tc.topic_id = $4 AND tc.contact_id = c.id",
        "c.marketing_consent = 'subscribed' AND coalesce(tc.subscribed, $5::bool)",
        "$6",
        "$7"
    ),
);

static HAS_LIST_COUNTS: Statement = Statement::write(
    "send_r8b_camp_has_list_counts",
    &[],
    "SELECT to_regclass('public.audience_list_counts') IS NOT NULL AS ok",
);

/// `$1` workspace, `$2` list ID, `$3` required_notice.
static ESTIMATE_TALLY_PLAIN: Statement = Statement::write(
    "send_r8b_camp_estimate_tally_plain",
    &[Type::TEXT, Type::TEXT, Type::BOOL],
    "SELECT coalesce(sum(subscribed), 0)::int8 AS subscribed, \
     coalesce(sum(subscribed + unsubscribed + unknown), 0)::int8 AS reachable, \
     (SELECT coalesce(jsonb_object_agg(risk, n), '{}'::jsonb) FROM ( \
       SELECT c.risk, count(*)::int8 AS n FROM audience_contacts c \
       WHERE c.workspace_id = $1 AND c.risk IS NOT NULL AND NOT c.risk_allowed \
         AND c.deleted_at IS NULL AND NOT c.suppressed \
         AND ($3::bool OR c.marketing_consent = 'subscribed') \
         AND EXISTS (SELECT 1 FROM audience_list_members m WHERE m.workspace_id = c.workspace_id AND m.list_id = $2 AND m.contact_id = c.id) \
       GROUP BY c.risk \
     ) r) AS risky \
     FROM audience_list_counts WHERE workspace_id = $1 AND list_id = $2",
);

/// `$1` workspace, `$2` list ID, `$3` topic ID, `$4` subscribed_by_default.
static ESTIMATE_TALLY_TOPIC: Statement = Statement::write(
    "send_r8b_camp_estimate_tally_topic",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    "SELECT coalesce(sum(subscribed), 0)::int8 AS subscribed, \
     coalesce(sum(subscribed + unsubscribed + unknown), 0)::int8 AS reachable, \
     (SELECT coalesce(jsonb_object_agg(risk, n), '{}'::jsonb) FROM ( \
       SELECT c.risk, count(*)::int8 AS n FROM audience_contacts c \
       LEFT JOIN audience_contact_topics tc ON tc.workspace_id = c.workspace_id AND tc.topic_id = $3 AND tc.contact_id = c.id \
       WHERE c.workspace_id = $1 AND c.risk IS NOT NULL AND NOT c.risk_allowed \
         AND c.deleted_at IS NULL AND NOT c.suppressed \
         AND c.marketing_consent = 'subscribed' AND coalesce(tc.subscribed, $4::bool) \
         AND EXISTS (SELECT 1 FROM audience_list_members m WHERE m.workspace_id = c.workspace_id AND m.list_id = $2 AND m.contact_id = c.id) \
       GROUP BY c.risk \
     ) r) AS risky \
     FROM audience_list_counts WHERE workspace_id = $1 AND list_id = $2",
);

/// `$1` workspace, `$2` topic ID, `$3` excluded choice (`!subscribed_by_default`), `$4` list ID.
static TOPIC_OUT: Statement = Statement::write(
    "send_r8b_camp_topic_out",
    &[Type::TEXT, Type::TEXT, Type::BOOL, Type::TEXT],
    "SELECT count(*)::int8 AS n FROM audience_contact_topics ct \
     JOIN audience_contacts c ON c.id = ct.contact_id AND c.workspace_id = ct.workspace_id \
     WHERE ct.workspace_id = $1 AND ct.topic_id = $2 AND ct.subscribed = $3 \
       AND c.deleted_at IS NULL AND NOT c.suppressed AND c.marketing_consent = 'subscribed' \
       AND EXISTS (SELECT 1 FROM audience_list_members m WHERE m.workspace_id = ct.workspace_id AND m.list_id = $4 AND m.contact_id = ct.contact_id)",
);

/// `$1` workspace, `$2` topic ID, `$3` excluded choice (`!subscribed_by_default`).
static TOPIC_CHOSE: Statement = Statement::write(
    "send_r8b_camp_topic_chose",
    &[Type::TEXT, Type::TEXT, Type::BOOL],
    "SELECT count(*)::int8 AS n FROM audience_contact_topics \
     WHERE workspace_id = $1 AND topic_id = $2 AND subscribed = $3",
);

/// `$1` workspace, `$2` list ID, `$3` required_notice.
static ESTIMATE_COUNT_PLAIN: Statement = Statement::write(
    "send_r8b_camp_estimate_count_plain",
    &[Type::TEXT, Type::TEXT, Type::BOOL],
    "SELECT count(*)::int8 AS eligible FROM ( \
       SELECT 1 FROM audience_contacts c \
       WHERE c.workspace_id = $1 AND c.deleted_at IS NULL \
         AND EXISTS (SELECT 1 FROM audience_list_members lm WHERE lm.workspace_id = $1 AND lm.list_id = $2 AND lm.contact_id = c.id) \
         AND NOT c.suppressed AND ($3::bool OR c.marketing_consent = 'subscribed') \
         AND (c.risk IS NULL OR c.risk_allowed) \
       LIMIT 2000001 \
     ) bounded",
);

/// `$1` workspace, `$2` list ID, `$3` topic ID, `$4` subscribed_by_default.
static ESTIMATE_COUNT_TOPIC: Statement = Statement::write(
    "send_r8b_camp_estimate_count_topic",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    "SELECT count(*)::int8 AS eligible FROM ( \
       SELECT 1 FROM audience_contacts c \
       LEFT JOIN audience_contact_topics tc ON tc.workspace_id = c.workspace_id AND tc.topic_id = $3 AND tc.contact_id = c.id \
       WHERE c.workspace_id = $1 AND c.deleted_at IS NULL \
         AND EXISTS (SELECT 1 FROM audience_list_members lm WHERE lm.workspace_id = $1 AND lm.list_id = $2 AND lm.contact_id = c.id) \
         AND NOT c.suppressed AND c.marketing_consent = 'subscribed' AND coalesce(tc.subscribed, $4::bool) \
         AND (c.risk IS NULL OR c.risk_allowed) \
       LIMIT 2000001 \
     ) bounded",
);

/// `$1` workspace, `$2` list ID.
static LIST_SUBSCRIBED_BOUND: Statement = Statement::write(
    "send_r8b_camp_list_subscribed_bound",
    &[Type::TEXT, Type::TEXT],
    "SELECT coalesce(sum(subscribed), 0)::int8 AS n FROM audience_list_counts WHERE workspace_id = $1 AND list_id = $2",
);

/// `campaigns/views.ts reviewSend` (untuned, hosted):
/// `$1` workspace, `$2` lowercase From domain, `$3` list ID, `$4` campaign ID, `$5` draft region.
static READINESS: Statement = Statement::write(
    "send_r8b_camp_readiness",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "WITH dom AS ( \
       SELECT dc.created_at, dc.identity->'dmarc'->>'status' AS dmarc, \
         dc.identity->'ses'->'MailFromAttributes'->>'MailFromDomainStatus' AS mail_from \
       FROM domain_claims dc \
       WHERE dc.workspace_id = $1 AND (dc.name = $2 OR right($2, length(dc.name) + 1) = '.' || dc.name) \
       ORDER BY length(dc.name) DESC LIMIT 1 \
     ), sent AS MATERIALIZED ( \
       SELECT c.created_at, lower(split_part(c.draft->>'from', '@', 2)) AS domain, \
         t.accepted, t.bounced, t.complained \
       FROM sending_campaigns c \
       CROSS JOIN LATERAL ( \
         SELECT coalesce(sum(accepted), 0)::float8 AS accepted, \
           coalesce(sum(bounced), 0)::float8 AS bounced, \
           coalesce(sum(complained), 0)::float8 AS complained \
         FROM sending_campaign_tallies t \
         WHERE t.workspace_id = c.workspace_id AND t.campaign_id = c.id AND NOT t.simulated \
       ) t \
       WHERE c.workspace_id = $1 AND c.id <> $4 AND NOT c.simulated AND c.expanded > 0 \
         AND c.created_at > now() - interval '90 days' \
     ), hours AS ( \
       SELECT sum(accepted)::float8 AS a, sum(bounced)::float8 AS b, sum(complained)::float8 AS c \
       FROM ( \
         SELECT hour, sum(accepted) AS accepted, sum(bounced) AS bounced, sum(complained) AS complained \
         FROM sending_metrics_hourly \
         WHERE workspace_id = $1 AND hour >= now() - interval '30 days' \
         GROUP BY hour HAVING sum(simulated) = 0 \
       ) x \
     ), days AS ( \
       SELECT date_trunc('day', hour) AS day, sum(accepted)::float8 AS a \
       FROM sending_metrics_hourly \
       WHERE workspace_id = $1 AND hour >= now() - interval '14 days' \
       GROUP BY 1 HAVING sum(simulated) = 0 AND sum(accepted) > 0 \
     ) \
     SELECT (SELECT created_at::text FROM dom) AS first_seen, \
       (SELECT dmarc FROM dom) AS dmarc, \
       (SELECT mail_from FROM dom) AS mail_from, \
       coalesce((SELECT max(accepted) FROM sent), 0)::int8 AS ws_largest, \
       coalesce((SELECT max(accepted) FROM sent WHERE domain = $2), 0)::int8 AS dom_largest, \
       coalesce((SELECT max(accepted) FROM sent WHERE domain = $2 \
         AND bounced <= accepted * 0.03::float8 \
         AND (complained < 2 OR complained <= accepted * 0.0008::float8)), 0)::int8 AS dom_clean, \
       coalesce((SELECT sum(accepted) FROM sent WHERE domain = $2 AND created_at > now() - interval '30 days'), 0)::int8 AS dom_accepted, \
       coalesce((SELECT sum(bounced) FROM sent WHERE domain = $2 AND created_at > now() - interval '30 days'), 0)::int8 AS dom_bounced, \
       coalesce((SELECT sum(complained) FROM sent WHERE domain = $2 AND created_at > now() - interval '30 days'), 0)::int8 AS dom_complained, \
       (SELECT a FROM hours)::int8 AS ws_accepted, \
       (SELECT b FROM hours)::int8 AS ws_bounced, \
       (SELECT c FROM hours)::int8 AS ws_complained, \
       (SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY a) FROM days)::int8 AS usual_day, \
       (SELECT min(hour)::text FROM sending_metrics_hourly WHERE workspace_id = $1 AND accepted > 0 AND simulated = 0) AS first_sent, \
       (SELECT created_at::text FROM audience_lists WHERE workspace_id = $1 AND id = $3) AS list_created, \
       (SELECT jsonb_build_object('at', i.created_at::text, 'contacts', i.imported, 'consent', \
         (SELECT ca.evidence FROM audience_consent_audit ca \
          WHERE ca.workspace_id = i.workspace_id AND ca.contact_id = i.sample_contact_ids[1] AND ca.import_id = i.id LIMIT 1)) \
        FROM audience_imports i WHERE i.workspace_id = $1 AND i.list_id = $3 AND i.status = 'committed' \
        ORDER BY i.created_at DESC LIMIT 1) AS last_import, \
       coalesce((SELECT max_send_rate FROM regional_workspace_limits WHERE workspace_id = $1 AND region = $5), 0)::float8 AS rate, \
       EXISTS (SELECT 1 FROM provider_connections WHERE workspace_id = $1 AND kind = 'shared') AS hosted",
);

/// `domains/age.ts registeredDays`: `$1` registrable root names.
static DOMAIN_REGISTRATIONS: Statement = Statement::write(
    "send_r8b_camp_domain_registrations",
    &[Type::TEXT_ARRAY],
    "SELECT root, to_char(registered_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS at, \
     floor(extract(epoch FROM now() - registered_at) / 86400)::int4 AS days \
     FROM domain_registrations WHERE root = ANY($1::text[]) AND status = 'known'",
);

/// `campaigns/stats.ts rampHistory`: `$1` workspace, `$2` `RAMP_POLICY.history`.
static RAMP_HISTORY: Statement = Statement::write(
    "send_r8b_camp_ramp_history",
    &[Type::TEXT, Type::JSONB],
    "SELECT coalesce(ramp_clean_hour($1, $2::jsonb), 0)::float8 AS best",
);

/// `domains/link-domains.ts linkBudget`: `$1` workspace, `$2` shared link host.
static LINK_BUDGET: Statement = Statement::write(
    "send_r8b_camp_link_budget",
    &[Type::TEXT, Type::TEXT],
    "WITH siblings AS MATERIALIZED ( \
       SELECT $1::text AS id \
       UNION ALL \
       SELECT o.id FROM workspaces me \
       JOIN workspaces o ON o.quota_sponsor = me.quota_sponsor AND o.id <> me.id AND NOT o.exempt_hosted_quotas \
       WHERE me.id = $1::text AND me.quota_sponsor IS NOT NULL AND NOT me.exempt_hosted_quotas \
     ) \
     SELECT coalesce((now() AT TIME ZONE 'UTC')::date - (SELECT min(day) FROM link_fallback_days WHERE host = $2::text AND recipients > 0), 0)::int4 AS age, \
       coalesce(sum(f.recipients) FILTER (WHERE s.id IS NOT NULL), 0)::float8 AS mine \
     FROM link_fallback_days f LEFT JOIN siblings s ON s.id = f.workspace_id \
     WHERE f.host = $2::text AND f.day = (now() AT TIME ZONE 'UTC')::date AND f.recipients > 0",
);

/// `sending/scope.ts lockSendScope(db, workspaceId, { campaignId })`.
static LOCK_SEND_SCOPE: Statement = Statement::write(
    "send_r8b_camp_lock_send_scope",
    &[Type::TEXT, Type::TEXT],
    "WITH campaign AS MATERIALIZED ( \
       SELECT FROM sending_campaigns WHERE workspace_id = $1 AND id = $2 FOR UPDATE \
     ), locked AS ( \
       INSERT INTO job_schedule (workspace_id) SELECT $1::text FROM campaign \
       ON CONFLICT (workspace_id) DO UPDATE SET turn = job_schedule.turn WHERE false \
     ) SELECT 1 AS ok FROM campaign",
);

/// Inserts the frozen campaign review (`renderer_version = 2`, `captured_count = NULL`, `static_prepared = false`).
static INSERT_REVIEW: Statement = Statement::write(
    "send_r8b_camp_insert_review",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::JSONB,
        Type::TEXT,
        Type::JSONB,
        Type::TEXT,
    ],
    "INSERT INTO sending_campaign_reviews \
       (id, renderer_version, workspace_id, campaign_id, revision, draft, content_hash, rendered, captured_at, captured_count, static_prepared) \
     VALUES ($1, 2, $2, $3, $4, $5::jsonb, $6, $7::jsonb, $8::timestamptz, NULL, false)",
);

/// `audience/hygiene/risk-lines.ts queueListRisk`: `$1` job ID, `$2` workspace, `$3` payload.
static QUEUE_LIST_RISK: Statement = Statement::write(
    "send_r8b_camp_queue_list_risk",
    &[Type::TEXT, Type::TEXT, Type::JSONB],
    "INSERT INTO jobs (id, workspace_id, type, payload, available_at) \
     VALUES ($1, $2, 'audience.listRisk', $3::jsonb, now() + interval '1 minute') \
     ON CONFLICT (id) DO NOTHING",
);

/// `campaigns/launch.ts reserveCampaign`: `$1` workspace, `$2` actor jsonb, `$3` policy jsonb, `$4` key ID.
static RESERVE: Statement = Statement::write(
    "send_r8b_camp_reserve",
    &[Type::TEXT, Type::JSONB, Type::JSONB, Type::TEXT],
    "SELECT send_admission($1, $2, $3 || jsonb_build_object('outstanding', ( \
       SELECT jsonb_build_object( \
         'total', coalesce(sum(n), 0), \
         'key', coalesce(sum(n) FILTER (WHERE actor_key_id = $4), 0) \
       ) FROM ( \
         SELECT c.actor_key_id, c.total - c.expanded + ( \
           SELECT count(*) FROM sending_emails e \
           WHERE e.workspace_id = c.workspace_id AND e.campaign_id = c.id \
             AND e.status IN ('queued', 'attempting') \
         ) AS n \
         FROM sending_campaigns c \
         WHERE c.workspace_id = $1 AND ( \
           c.state IN ('preparing', 'scheduled', 'sending', 'paused') \
           OR (c.state = 'failed' AND c.expanded > 0 AND (c.error->>'code') IS DISTINCT FROM 'JOB_LEASE_EXHAUSTED') \
         ) \
       ) o \
     )), '[]'::jsonb) AS s",
);

/// `core/states.ts launchCampaign`: transitions `draft` or unexpanded `failed` -> `preparing`.
static LAUNCH_UPDATE: Statement = Statement::write(
    "send_r8b_camp_launch_update",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::BOOL,
        Type::FLOAT8,
        Type::INT4_ARRAY,
        Type::INT4,
        Type::JSONB,
    ],
    "UPDATE sending_campaigns SET state = 'preparing', updated_at = now(), \
       review_id = $3, \
       draft = CASE WHEN $4::text IS NOT NULL THEN jsonb_set(draft, '{region}', to_jsonb($4::text)) ELSE draft END, \
       actor_key_id = $5, sender_id = $6, simulated = false, total = $7, \
       prepared = 0, expanded = 0, canceled = 0, error = NULL, request_id = $8, \
       scheduled_at = $9::timestamptz, pace_per_day = $10, auto_pause = $11, rate_share = $12, \
       window_started_at = NULL, window_expanded = 0, paused_at = NULL, pause_reason = NULL, \
       health_checked_at = NULL, waiting_reason = NULL, waiting_until = NULL, \
       probe_wait_until = NULL, probe_cleared_at = NULL, probe_skipped_at = NULL, \
       quarantines = 0, ramp_step = NULL, ramp_window_started_at = NULL, ramp_from = 0, \
       pace_plan = $13::int4[], window_index = 0, \
       pace_first_batch = NULL::int4, pace_first_wait_minutes = NULL::int4, \
       ramp_required_cap = $14::int4, consent = $15::jsonb \
     WHERE workspace_id = $1 AND id = $2 \
       AND state IN ('draft', 'failed') \
       AND (state = 'draft' OR (state = 'failed' AND expanded = 0)) \
     RETURNING id",
);

/// `core/states.ts queueCampaignRun`: `$1` job ID, `$2` workspace, `$3` payload.
static QUEUE_RUN: Statement = Statement::write(
    "send_r8b_camp_queue_run",
    &[Type::TEXT, Type::TEXT, Type::JSONB],
    "INSERT INTO jobs (id, type, workspace_id, payload, available_at) \
     VALUES ($1, 'campaign.run', $2, $3::jsonb, now()) \
     ON CONFLICT (id) DO UPDATE SET status = 'pending', attempts = 0, payload = excluded.payload, \
       available_at = excluded.available_at, lease_until = NULL, last_error = NULL",
);

/// `campaigns/stats.ts queueCampaignStats`: `$1` job ID, `$2` workspace, `$3` payload, `$4` scheduled_at.
static QUEUE_STATS: Statement = Statement::write(
    "send_r8b_camp_queue_stats",
    &[Type::TEXT, Type::TEXT, Type::JSONB, Type::TEXT],
    "INSERT INTO jobs (id, type, workspace_id, payload, available_at) \
     VALUES ($1, 'sending.campaignStats', $2, $3::jsonb, coalesce($4::timestamptz, now())) \
     ON CONFLICT (id) DO UPDATE SET status = 'pending', attempts = 0, payload = excluded.payload, \
       available_at = excluded.available_at, lease_until = NULL, last_error = NULL \
     WHERE jobs.status IN ('completed', 'failed')",
);

/// SQL statements registered by `sends::campaigns_launch` (prefix `send_r8b_camp_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GATE,
        &REGION_SETTINGS,
        &PREFETCH,
        &CAMPAIGN,
        &CAMPAIGN_FOR_UPDATE,
        &LAUNCH_LOCK,
        &DOMAIN_SENDER,
        &REQUIRED_NOTICES,
        &TOPIC,
        &ADMISSION,
        &OWN_LINK_HOSTS,
        &MAY_LINK,
        &LINK_HOST_STATE,
        &SMALL_LIST,
        &LOCK_LIST,
        &SHARED_CONNECTION,
        &LIST_LAST_SENT,
        &DISABLE_NESTLOOP,
        &RESET_NESTLOOP,
        &SET_TOPIC_TIMEOUT,
        &SET_TOPIC_FALLBACK_TIMEOUT,
        &SET_ESTIMATE_TIMEOUT,
        &SNAPSHOT_PLAIN,
        &SNAPSHOT_TOPIC,
        &HAS_LIST_COUNTS,
        &ESTIMATE_TALLY_PLAIN,
        &ESTIMATE_TALLY_TOPIC,
        &TOPIC_OUT,
        &TOPIC_CHOSE,
        &ESTIMATE_COUNT_PLAIN,
        &ESTIMATE_COUNT_TOPIC,
        &LIST_SUBSCRIBED_BOUND,
        &READINESS,
        &DOMAIN_REGISTRATIONS,
        &RAMP_HISTORY,
        &LINK_BUDGET,
        &LOCK_SEND_SCOPE,
        &INSERT_REVIEW,
        &QUEUE_LIST_RISK,
        &RESERVE,
        &LAUNCH_UPDATE,
        &QUEUE_RUN,
        &QUEUE_STATS,
    ]
}

// ---------- refusals & formatting ----------

fn conflict(code: &'static str, message: &'static str) -> Failure {
    Failure::new(StatusCode::CONFLICT, code, message)
}

/// What the key's statement left to TypeScript and a concurrent change brought back after the key was
/// charged: the launch is rolled back and the caller retries (`DATABASE_CONFLICT`).
fn raced() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
    .retry("1")
}

/// `launch.ts`: `scheduledAt` is after now and at most a year ahead.
fn schedule_refusal(scheduled_ms: Option<i64>, now_ms: i64) -> Option<Failure> {
    let at = scheduled_ms?;
    (at <= now_ms || at > now_ms.saturating_add(SCHEDULE_HORIZON_MS)).then(|| {
        Failure::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_SCHEDULE",
            "Schedule between now and one year from now.",
        )
    })
}

fn required_notices_off() -> Failure {
    let mut failure = Failure::known(
        StatusCode::FORBIDDEN,
        "REQUIRED_NOTICES_OFF",
        "Required notices are off for this workspace. Ask Nightmail to turn them on.",
    );
    failure.field = Some("requiredNotice");
    failure
}

fn required_notice_unconfirmed() -> Failure {
    let mut failure = Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "REQUIRED_NOTICE_UNCONFIRMED",
        "Confirm that this is a required notice with no promotion (confirmRequiredNotice: true).",
    );
    failure.field = Some("confirmRequiredNotice");
    failure
}

fn topic_not_found(topic_id: &str) -> Failure {
    let mut failure = Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "TOPIC_NOT_FOUND",
        format!("Topic {topic_id} was not found or is archived."),
    );
    failure.field = Some("topicId");
    failure
}

fn postal_address_required() -> Failure {
    let mut failure = Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "POSTAL_ADDRESS_REQUIRED",
        "Add the workspace\u{2019}s postal address before sending or scheduling a campaign: US law (CAN-SPAM) requires it in every marketing email, under the Unsubscribe link. Set postalAddress in Settings (updateWorkspaceSettings).",
    );
    failure.field = Some("postalAddress");
    failure
}

fn links_paused(domain: &str) -> Failure {
    let mut failure = Failure::known(
        StatusCode::CONFLICT,
        "LINK_RECORD_REQUIRED",
        format!(
            "Mail from {domain} that carries an unsubscribe or forwarding link isn\u{2019}t sent while this workspace\u{2019}s sending is paused."
        ),
    );
    failure.field = Some("from");
    failure
}

fn link_record_required(target: &str, domain: &str) -> Failure {
    let mut failure = Failure::known(
        StatusCode::CONFLICT,
        "LINK_RECORD_REQUIRED",
        format!(
            "Campaign and marketing mail from {domain} needs the domain's link record, which carries its unsubscribe link: add a CNAME at links.{domain} pointing to {target}, then check the domain."
        ),
    );
    failure.field = Some("from");
    failure
}

fn link_host_waiting(domain: &str, full: bool) -> Failure {
    let detail = if full {
        "link hosts are at capacity right now, and it is set up automatically when there is room"
    } else {
        "its certificate is issued once the domain is verified, usually within a few minutes"
    };
    let mut failure = Failure::known(
        StatusCode::CONFLICT,
        "LINK_RECORD_REQUIRED",
        format!(
            "Campaign and marketing mail from {domain} links on its link host, links.{domain}, which isn\u{2019}t set up yet: {detail}. The CNAME is in place: nothing to change in DNS."
        ),
    );
    failure.field = Some("from");
    failure
}

fn link_domain_missing(sender: &str, host: &str) -> Failure {
    let mut failure = Failure::known(
        StatusCode::CONFLICT,
        "LINK_RECORD_REQUIRED",
        format!(
            "Campaign and marketing mail from {sender} isn\u{2019}t sent right now: Nightmail\u{2019}s link domain isn\u{2019}t set up, and its links never go on {host}. Nightmail is on it."
        ),
    );
    failure.field = Some("from");
    failure
}

fn empty_audience(required_notice: bool, risky: i64) -> Failure {
    let base = if required_notice {
        "This campaign has no recipients who can receive email."
    } else {
        "This campaign has no eligible subscribed recipients."
    };
    let message = if risky > 0 {
        let noun = if risky == 1 {
            "address is"
        } else {
            "addresses are"
        };
        format!(
            "{base} {} risky {noun} skipped: see Audience.",
            fmt_int(risky)
        )
    } else {
        base.to_owned()
    };
    Failure::known(StatusCode::UNPROCESSABLE_ENTITY, "EMPTY_AUDIENCE", message)
}

fn audience_limit_exceeded() -> Failure {
    Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "AUDIENCE_LIMIT_EXCEEDED",
        "Campaign reviews support at most 2,000,000 matching contacts. No recipients were truncated.",
    )
}

fn recipient_data_too_large() -> Failure {
    Failure::known(
        StatusCode::PAYLOAD_TOO_LARGE,
        "CAMPAIGN_RECIPIENT_DATA_TOO_LARGE",
        "Referenced personalization exceeds 1 GiB per review or 1 MiB per recipient.",
    )
}

fn capture_timed_out() -> Failure {
    let mut failure = Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "AUDIENCE_CAPTURE_TIMEOUT",
        "The audience capture ran out of time and nothing was kept. Retry the launch; if it keeps running out of time, send to a smaller list.",
    );
    failure.retryable = true;
    failure
}

fn ramp_required_failure(summary: &str, max_per_day: i64, blocklisted: bool) -> Failure {
    let max = fmt_int(max_per_day);
    let message = if blocklisted {
        format!(
            "{summary} Send it with the recommended plan (pacing.plan \"recommended\") or a daily limit of at most {max}."
        )
    } else {
        format!(
            "{summary} Send it with the recommended plan (pacing.plan \"recommended\"), a daily limit of at most {max}, or confirm where this list's consent comes from (consent)."
        )
    };
    let mut failure = Failure::known(StatusCode::UNPROCESSABLE_ENTITY, "RAMP_REQUIRED", message);
    failure.field = Some("pacing");
    failure
}

/// `Number.prototype.toLocaleString('en-US')` for integers.
fn fmt_int(value: i64) -> String {
    let negative = value < 0;
    let digits = value.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + usize::from(negative));
    if negative {
        out.push('-');
    }
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (digits.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// ECMAScript `Math.round` for non-negative finite floats (ties go toward `+Infinity`, avoiding
/// the `0.49999999999999994 + 0.5 == 1.0` trap).
fn js_round(value: f64) -> f64 {
    if !value.is_finite() {
        return value;
    }
    if value.fract().abs() == 0.5 {
        value + 0.5
    } else {
        value.round()
    }
}

/// Serializes an `f64` matching ECMAScript `JSON.stringify` (whole integers omit `.0`).
fn json_f64(value: f64) -> Value {
    if !value.is_finite() {
        return Value::Null;
    }
    if value == 0.0 {
        return json!(0);
    }
    if value.fract() == 0.0 && value >= -(SAFE_INTEGER as f64) && value <= (SAFE_INTEGER as f64) {
        return json!(value as i64);
    }
    json!(value)
}

/// Formats `100 * part / whole` as `(100 * v / of).toFixed(of && v / of < 0.1 ? 1 : 0) + '%'`,
/// matching ECMAScript round-half-away-from-zero (exact dyadic `.x5` ties for 1 decimal place are
/// solely `.25` and `.75`).
fn format_share(part: i64, whole: i64) -> String {
    if whole <= 0 {
        return "0%".to_owned();
    }
    let ratio = part as f64 / whole as f64;
    let pct = 100.0 * part as f64 / whole as f64;
    if ratio < 0.1 {
        let is_exact_half = pct >= 0.0
            && (pct * 4.0).fract() == 0.0
            && ((pct * 2.0).fract() - 0.5).abs() < f64::EPSILON;
        if is_exact_half {
            format!("{:.1}%", pct + 0.05)
        } else {
            format!("{pct:.1}%")
        }
    } else {
        format!("{}%", js_round(pct) as i64)
    }
}

fn origin_host(origin: &str) -> &str {
    let rest = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    rest.split([':', '/']).next().unwrap_or(rest)
}

fn unsubscribe_placeholder(origin: &str) -> String {
    format!(
        "{}/unsubscribe/u_{}",
        origin.trim_end_matches('/'),
        "0".repeat(64)
    )
}

fn pg_iso(text: Option<String>) -> Result<Option<String>, Failure> {
    match text {
        None => Ok(None),
        Some(raw) => clock::iso_from_postgres(&raw)
            .or_else(|| clock::ms_from_iso(&raw).and_then(clock::iso))
            .map(Some)
            .ok_or_else(Failure::internal),
    }
}

/// What a launch reads of the campaign row before its review.
struct Campaign {
    revision: i64,
    state: String,
    expanded: i64,
    archived: bool,
    reviewable: bool,
    no_html: bool,
    no_sender: bool,
    no_subject: bool,
    no_list: bool,
}

/// `api/src/campaigns/views.ts editable` at `revision`.
fn editable(campaign: &Campaign, revision: i64) -> Result<(), Failure> {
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

/// `launch.ts`: another request holds this campaign's launch lock. Retryable, with no Retry-After.
fn launching() -> Failure {
    let mut failure = conflict(
        "CAMPAIGN_LOCKED",
        "Another request is sending this campaign; fetch it to see its state.",
    );
    failure.retryable = true;
    failure
}

/// `api/src/sending/schemas.ts readyCampaign` for a `reviewable_draft!`: returns `None` when
/// `from`, `subject`, `audience.listId`, and non-blank `html` are all present, or the exact 422
/// `CAMPAIGN_INCOMPLETE` refusal naming missing fields in schema order. When `audience.listId` is
/// missing, Zod ends before running the HTML refinement, so a draft never names both.
fn incomplete(campaign: &Campaign) -> Option<Failure> {
    let fields: &'static str = match (
        campaign.no_sender,
        campaign.no_subject,
        campaign.no_list,
        campaign.no_html,
    ) {
        (false, false, false, false) => return None,
        (true, true, true, _) => "from, subject, audience.listId",
        (true, true, false, true) => "from, subject, html",
        (true, true, false, false) => "from, subject",
        (true, false, true, _) => "from, audience.listId",
        (true, false, false, true) => "from, html",
        (true, false, false, false) => "from",
        (false, true, true, _) => "subject, audience.listId",
        (false, true, false, true) => "subject, html",
        (false, true, false, false) => "subject",
        (false, false, true, _) => "audience.listId",
        (false, false, false, true) => "html",
    };
    let mut failure = Failure::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "CAMPAIGN_INCOMPLETE",
        format!("Complete these campaign fields before review: {fields}."),
    );
    failure.field = Some(fields);
    Some(failure)
}

// ---------- public suffix list (registrableRoot with shared flag) ----------

#[derive(Deserialize)]
struct PslSnapshot {
    #[serde(rename = "icannRules")]
    icann: String,
    #[serde(rename = "privateRules")]
    private: String,
}

struct PslSuffixes {
    icann: HashSet<String>,
    platform: HashSet<String>,
}

impl PslSuffixes {
    fn load(raw: &str) -> Option<Self> {
        let snapshot: PslSnapshot = serde_json::from_str(raw).ok()?;
        let icann = snapshot
            .icann
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let mut platform: HashSet<String> = snapshot
            .private
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        platform.extend(UNLISTED_PLATFORMS.iter().map(|s| (*s).to_owned()));
        Some(Self { icann, platform })
    }

    /// `api/src/domains/registry.ts placementRoot` returning `(root, shared)`.
    fn placement(&self, host: &str) -> (Option<String>, bool) {
        let labels: Vec<&str> = host.split('.').collect();
        let mut suffix = 1_usize;
        let mut shared = false;
        for at in 0..labels.len() {
            let name = labels.get(at..).unwrap_or_default().join(".");
            let wildcard = format!("*.{}", labels.get(at + 1..).unwrap_or_default().join("."));
            let excepted = format!("!{name}");
            let starred = format!("*.{name}");
            if self.platform.contains(&excepted) || self.icann.contains(&excepted) {
                suffix = labels.len().saturating_sub(at + 1);
                shared = self.platform.contains(&excepted);
                break;
            }
            if self.platform.contains(&name)
                || self.platform.contains(&wildcard)
                || self.platform.contains(&starred)
            {
                suffix = labels.len().saturating_sub(at);
                shared = true;
                break;
            }
            if self.icann.contains(&name)
                || self.icann.contains(&wildcard)
                || self.icann.contains(&starred)
            {
                suffix = labels.len().saturating_sub(at);
                break;
            }
        }
        let root = (labels.len() > suffix).then(|| {
            labels
                .get(labels.len() - suffix - 1..)
                .unwrap_or_default()
                .join(".")
        });
        (root, shared)
    }
}

/// `api/src/domains/age.ts registrableRoot`: registrable ICANN root, or `None` for public
/// suffixes, IPs, single-label hosts, and shared hosting platforms.
fn registrable_root(host: Option<&str>) -> Option<String> {
    let raw = host?.to_ascii_lowercase();
    let name = raw.strip_suffix('.').unwrap_or(&raw);
    if name.is_empty()
        || !name.contains('.')
        || name.starts_with('[')
        || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return None;
    }
    static SUFFIXES: OnceLock<Option<PslSuffixes>> = OnceLock::new();
    let suffixes = SUFFIXES
        .get_or_init(|| PslSuffixes::load(include_str!("../writes/psl_snapshot.json")))
        .as_ref()?;
    let (root, shared) = suffixes.placement(name);
    (!shared).then_some(root).flatten()
}

// ---------- draft extraction & out-of-transaction HTML precomputation ----------

/// Parsed fields of a complete `reviewable_draft!` used during launch.
struct ReadyDraft {
    host: String,
    preview_text: Option<String>,
    region: String,
    region_pinned: Option<bool>,
    subject: String,
    list_id: String,
    topic_id: Option<String>,
    required_notice: bool,
    html: String,
}

impl ReadyDraft {
    fn from_value(raw: &Value) -> Option<Self> {
        let map = raw.as_object()?;
        let from = map.get("from")?.as_str()?;
        let host = from.rsplit_once('@')?.1.to_ascii_lowercase();
        let subject = map.get("subject")?.as_str()?;
        let region = map.get("region")?.as_str()?;
        let list_id = map.get("audience")?.as_object()?.get("listId")?.as_str()?;
        let html = map.get("html")?.as_str()?;
        if from.is_empty()
            || host.is_empty()
            || subject.is_empty()
            || region.is_empty()
            || list_id.is_empty()
            || previews_r6b::is_blank_html(html)
        {
            return None;
        }
        Some(Self {
            host,
            preview_text: map
                .get("previewText")
                .and_then(Value::as_str)
                .map(str::to_owned),
            region: region.to_owned(),
            region_pinned: map.get("regionPinned").and_then(Value::as_bool),
            subject: subject.to_owned(),
            list_id: list_id.to_owned(),
            topic_id: map
                .get("topicId")
                .and_then(Value::as_str)
                .map(str::to_owned),
            required_notice: map
                .get("requiredNotice")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            html: html.to_owned(),
        })
    }

    fn send_region(&self, regional_sending: bool) -> Option<&str> {
        if regional_sending && self.region_pinned == Some(false) {
            None
        } else {
            Some(self.region.as_str())
        }
    }
}

/// Rendered block HTML and optional non-empty plain-text alternative.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RenderedCampaign {
    html: String,
    text: Option<String>,
}

#[derive(Debug)]
enum PrecomputedRender {
    Ok {
        rendered: RenderedCampaign,
        oversize: Option<ScreenRefusal>,
    },
    Invalid(Failure),
}

/// Result of running `renderCampaignContent`, override evaluation, and `measureScreen` outside any
/// Postgres transaction for an exact `(raw_draft, postal_address)` pair.
#[derive(Debug)]
struct Precomputed {
    raw_draft: Value,
    postal_address: Option<String>,
    render: PrecomputedRender,
}

/// Isolated `jevf` screen-size measurement helper so signature updates to `jevf::measure_screen`
/// remain localized to one function. Must never be called inside a Postgres transaction or before
/// authentication.
fn measure_campaign_oversize(
    html: Option<&str>,
    text: Option<&str>,
    campaign_bytes: usize,
) -> Result<Option<ScreenRefusal>, Failure> {
    let measure = match jevf::measure_screen(html, text, None) {
        Ok(measure) => measure,
        Err(ReadHtmlError::OverLimit) => {
            return Ok(Some(ScreenRefusal::Unreadable { index: None }));
        }
        Err(ReadHtmlError::TimedOut) => return Err(html_screen::timeout_failure()),
    };
    Ok(jevf::assert_screenable(&measure, campaign_bytes, ScreenScope::Campaign, None).err())
}

/// Pure out-of-transaction block HTML render and campaign-copy screen-size measurement.
fn precompute_draft(
    raw_draft: Value,
    draft: &ReadyDraft,
    postal_address: Option<String>,
    public_url: &str,
    screened: bool,
    campaign_bytes: usize,
) -> Precomputed {
    let render = match previews_r6b::render_block_html_complete(
        &draft.html,
        &draft.subject,
        "CAMPAIGN_CONTENT_INVALID",
    ) {
        Ok((html, text_raw)) => {
            let text = (!text_raw.is_empty()).then_some(text_raw);
            let rendered = RenderedCampaign { html, text };
            if screened {
                let mut copy_html = match draft.preview_text.as_deref() {
                    Some(pt) if !pt.is_empty() => {
                        previews_r6b::insert_campaign_preheader(&rendered.html, pt)
                    }
                    _ => rendered.html.clone(),
                };
                let mut copy_text = rendered.text.clone();
                let url = unsubscribe_placeholder(public_url);
                match previews_r6b::add_campaign_footer(
                    &mut copy_html,
                    &mut copy_text,
                    &url,
                    None,
                    postal_address.as_deref(),
                    draft.required_notice,
                ) {
                    Ok(()) => {
                        match measure_campaign_oversize(
                            Some(copy_html.as_str()),
                            copy_text.as_deref(),
                            campaign_bytes,
                        ) {
                            Ok(oversize) => PrecomputedRender::Ok { rendered, oversize },
                            Err(failure) => PrecomputedRender::Invalid(failure),
                        }
                    }
                    Err(failure) => PrecomputedRender::Invalid(failure),
                }
            } else {
                PrecomputedRender::Ok {
                    rendered,
                    oversize: None,
                }
            }
        }
        Err(failure) => PrecomputedRender::Invalid(failure),
    };
    Precomputed {
        raw_draft,
        postal_address,
        render,
    }
}

/// Loads runtime overrides from the pool (never inside a transaction) and precomputes the rendered
/// campaign copy and oversize verdict for `(raw_draft, postal_address)`.
#[allow(clippy::too_many_arguments)]
async fn precompute_with_overrides(
    db: &Database,
    hs: &HostedSendConfig,
    shared: &SharedState,
    screen_budget: &SendScreenBudget,
    workspace: &str,
    public_url: &str,
    raw_draft: Value,
    postal_address: Option<String>,
) -> Result<Option<Precomputed>, Failure> {
    let Some(draft) = ReadyDraft::from_value(&raw_draft) else {
        return Ok(None);
    };
    let active = shared.overrides.load(OverrideExec::Pool(db), true).await;
    let ovr = overrides::screen_policy_overrides_from(&active, Some(workspace), Some("campaign"));
    let screened = hs.hosted_screen
        && !matches!(
            ovr.classifier_mode,
            Some(ClassifierMode::BypassHosted | ClassifierMode::BypassAll)
        );
    if previews_r6b::is_blank_html(&draft.html) {
        return Ok(Some(precompute_draft(
            raw_draft,
            &draft,
            postal_address,
            public_url,
            screened,
            hs.screen_limits.campaign_bytes,
        )));
    }
    let public_url = public_url.to_owned();
    let campaign_bytes = hs.screen_limits.campaign_bytes;
    let computed = screen_budget
        .run(move || {
            Ok(precompute_draft(
                raw_draft,
                &draft,
                postal_address,
                &public_url,
                screened,
                campaign_bytes,
            ))
        })
        .await?;
    Ok(Some(computed))
}

/// Reads the campaign outside any transaction after authentication and precomputes HTML only when
/// the campaign looks ready to pass all pre-render refusals.
#[allow(clippy::too_many_arguments)]
async fn prefetch_candidate(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    prepared: &Prepared,
) -> Option<(Value, Option<String>)> {
    if schedule_refusal(prepared.scheduled_ms, clock::unix_ms()).is_some() {
        return None;
    }
    let workspace = key.row.workspace_id.as_str();
    let id = prepared.campaign_id.as_str();
    let key_id = key.id.as_str();
    let idem_key = prepared.idempotency.as_ref().map(|k| k.key.as_str());
    let builtin = settings.builtin_domain.as_deref();
    let rows = db
        .query(
            &PREFETCH,
            &[&workspace, &id, &key_id, &path, &idem_key, &builtin],
        )
        .await
        .ok()?;
    let row = rows.first()?;
    let has_idem: bool = column(row, "has_idempotency_row").ok()?;
    let reviewable: bool = column(row, "reviewable").ok()?;
    let topic_ok: bool = column(row, "topic_ok").ok()?;
    let required_notices: bool = column(row, "required_notices").ok()?;
    let campaign = Campaign {
        revision: column(row, "revision").ok()?,
        state: column(row, "state").ok()?,
        expanded: column(row, "expanded").ok()?,
        archived: column(row, "archived").ok()?,
        reviewable,
        no_html: column(row, "no_html").ok()?,
        no_sender: column(row, "no_sender").ok()?,
        no_subject: column(row, "no_subject").ok()?,
        no_list: column(row, "no_list").ok()?,
    };
    if has_idem
        || !reviewable
        || editable(&campaign, prepared.revision).is_err()
        || incomplete(&campaign).is_some()
        || !topic_ok
    {
        return None;
    }
    let raw_draft: Value = column(row, "draft").ok()?;
    let postal_address: Option<String> = column(row, "postal_address").ok()?;
    let required_notice = raw_draft
        .get("requiredNotice")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if required_notice && (!required_notices || !prepared.confirm_required_notice) {
        return None;
    }
    Some((raw_draft, postal_address))
}

// ---------- audience snapshot & estimate ----------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RiskBreakdown {
    invalid: i64,
    disposable: i64,
    typo_domain: i64,
    role: i64,
    dead: i64,
    no_mail_domain: i64,
}

impl RiskBreakdown {
    fn total(self) -> i64 {
        self.invalid
            + self.disposable
            + self.typo_domain
            + self.role
            + self.dead
            + self.no_mail_domain
    }

    fn from_json(value: Option<&Value>) -> Self {
        let mut out = Self::default();
        let Some(map) = value.and_then(Value::as_object) else {
            return out;
        };
        let get = |k: &str| map.get(k).and_then(Value::as_i64).unwrap_or(0);
        out.invalid = get("invalid");
        out.disposable = get("disposable");
        out.typo_domain = get("typo_domain");
        out.role = get("role");
        out.dead = get("dead");
        out.no_mail_domain = get("no_mail_domain");
        out
    }

    fn to_json(self) -> Value {
        json!({
            "total": self.total(),
            "byReason": {
                "invalid": self.invalid,
                "disposable": self.disposable,
                "typo_domain": self.typo_domain,
                "role": self.role,
                "dead": self.dead,
                "no_mail_domain": self.no_mail_domain,
            }
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct TopicRule<'a> {
    id: &'a str,
    subscribed_by_default: bool,
}

struct AudienceResult {
    queued: i64,
    judged_recipients: Option<i64>,
    risky: Option<RiskBreakdown>,
    captured_at: Option<String>,
}

async fn query_nestloop_off(
    tx: &mut WriteTx<'_>,
    statement: &Statement,
    params: &[&(dyn ToSql + Sync)],
) -> Result<Vec<Row>, DbError> {
    let _ = tx.query(&DISABLE_NESTLOOP, &[]).await?;
    let res = tx.query(statement, params).await;
    if res.is_ok() {
        let _ = tx.query(&RESET_NESTLOOP, &[]).await?;
    }
    res
}

async fn lock_list(tx: &mut WriteTx<'_>, workspace: &str, list_id: &str) -> Result<(), Failure> {
    let rows = tx
        .query(&LOCK_LIST, &[&workspace, &list_id])
        .await
        .map_err(map_db_error)?;
    if rows.is_empty() {
        return Err(not_found("List"));
    }
    Ok(())
}

async fn list_last_sent(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    list_id: &str,
) -> Result<Option<String>, Failure> {
    let rows = tx
        .query(&LIST_LAST_SENT, &[&workspace, &list_id])
        .await
        .map_err(map_db_error)?;
    match rows.first() {
        Some(row) => column(row, "at"),
        None => Ok(None),
    }
}

fn check_snapshot_counts(
    matched: i64,
    eligible: i64,
    captured: i64,
    max_bytes: i64,
    total_bytes: i64,
    risky: RiskBreakdown,
    required_notice: bool,
) -> Result<(), Failure> {
    if matched > SNAPSHOT_MAX_MATCHED {
        return Err(audience_limit_exceeded());
    }
    if captured != eligible
        || max_bytes > SNAPSHOT_MAX_RECIPIENT_BYTES
        || total_bytes > SNAPSHOT_MAX_REVIEW_BYTES
    {
        return Err(recipient_data_too_large());
    }
    if eligible == 0 {
        return Err(empty_audience(required_notice, risky.total()));
    }
    Ok(())
}

async fn snapshot_small_audience(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    draft: &ReadyDraft,
    review_id: &str,
    topic: Option<TopicRule<'_>>,
) -> Result<AudienceResult, Failure> {
    let probed = !tx
        .query(&SHARED_CONNECTION, &[&workspace])
        .await
        .map_err(map_db_error)?
        .is_empty();
    lock_list(tx, workspace, &draft.list_id).await?;
    let last_sent = list_last_sent(tx, workspace, &draft.list_id).await?;
    let list_id = draft.list_id.as_str();
    let required_notice = draft.required_notice;
    let last_sent_ref = last_sent.as_deref();
    let rows = match topic {
        None => {
            query_nestloop_off(
                tx,
                &SNAPSHOT_PLAIN,
                &[
                    &workspace,
                    &list_id,
                    &review_id,
                    &required_notice,
                    &last_sent_ref,
                    &probed,
                ],
            )
            .await
        }
        Some(t) => {
            query_nestloop_off(
                tx,
                &SNAPSHOT_TOPIC,
                &[
                    &workspace,
                    &list_id,
                    &review_id,
                    &t.id,
                    &t.subscribed_by_default,
                    &last_sent_ref,
                    &probed,
                ],
            )
            .await
        }
    }
    .map_err(|err| {
        if err.code() == Some("57014") {
            capture_timed_out()
        } else {
            map_db_error(err)
        }
    })?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let matched: i64 = column(row, "matched")?;
    let eligible: i64 = column(row, "eligible")?;
    let captured: i64 = column(row, "captured")?;
    let max_bytes: i64 = column(row, "max_bytes")?;
    let total_bytes: i64 = column(row, "total_bytes")?;
    let risky = RiskBreakdown {
        invalid: column(row, "risky_invalid")?,
        disposable: column(row, "risky_disposable")?,
        typo_domain: column(row, "risky_typo_domain")?,
        role: column(row, "risky_role")?,
        dead: column(row, "risky_dead")?,
        no_mail_domain: column(row, "risky_no_mail_domain")?,
    };
    check_snapshot_counts(
        matched,
        eligible,
        captured,
        max_bytes,
        total_bytes,
        risky,
        required_notice,
    )?;
    Ok(AudienceResult {
        queued: eligible,
        judged_recipients: None,
        risky: Some(risky),
        captured_at: Some(clock::now_iso()),
    })
}

async fn query_in_read_savepoint(
    tx: &mut WriteTx<'_>,
    name: &'static str,
    setup: &Statement,
    statement: &Statement,
    params: &[&(dyn ToSql + Sync)],
) -> Result<Option<Vec<Row>>, Failure> {
    tx.savepoint(name).await.map_err(map_db_error)?;
    let work_res = match tx.query(setup, &[]).await {
        Ok(_) => tx.query(statement, params).await,
        Err(err) => Err(err),
    };
    let rolled = tx.rollback_savepoint(name).await;
    let released = if rolled.is_ok() {
        tx.release_savepoint(name).await
    } else {
        Ok(())
    };
    rolled.map_err(map_db_error)?;
    released.map_err(map_db_error)?;
    match work_res {
        Ok(rows) => Ok(Some(rows)),
        Err(err) if err.code() == Some("57014") => Ok(None),
        Err(err) => Err(map_db_error(err)),
    }
}

async fn bounded_topic_out(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    list_id: &str,
    topic: TopicRule<'_>,
    subscribed: i64,
) -> Result<(i64, bool), Failure> {
    let excluded = !topic.subscribed_by_default;
    let exact = query_in_read_savepoint(
        tx,
        "topic_count",
        &SET_TOPIC_TIMEOUT,
        &TOPIC_OUT,
        &[&workspace, &topic.id, &excluded, &list_id],
    )
    .await?;
    if let Some(rows) = exact {
        let chose = match rows.first() {
            Some(r) => column::<i64>(r, "n")?,
            None => 0,
        };
        let out = if topic.subscribed_by_default {
            chose
        } else {
            (subscribed - chose).max(0)
        };
        return Ok((out, false));
    }
    let fallback_rows = query_in_read_savepoint(
        tx,
        "topic_count",
        &SET_TOPIC_FALLBACK_TIMEOUT,
        &TOPIC_CHOSE,
        &[&workspace, &topic.id, &excluded],
    )
    .await?;
    let fallback = match fallback_rows {
        None => None,
        Some(rows) => Some(match rows.first() {
            Some(r) => column::<i64>(r, "n")?,
            None => 0,
        }),
    };
    match fallback {
        None => Ok((0, true)),
        Some(chose) => {
            let out = if topic.subscribed_by_default {
                chose.min(subscribed)
            } else {
                (subscribed - chose).max(0)
            };
            Ok((out, true))
        }
    }
}

async fn estimate_large_audience(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    draft: &ReadyDraft,
    cached_estimate: Option<i64>,
    topic: Option<TopicRule<'_>>,
) -> Result<AudienceResult, Failure> {
    lock_list(tx, workspace, &draft.list_id).await?;
    let list_id = draft.list_id.as_str();
    let required_notice = draft.required_notice;
    let has_tally = tx
        .query(&HAS_LIST_COUNTS, &[])
        .await
        .map_err(map_db_error)?
        .first()
        .and_then(|r| column::<bool>(r, "ok").ok())
        .unwrap_or(false);
    let mut result: Option<(i64, Option<RiskBreakdown>, bool)> = None;
    if has_tally {
        let rows = match topic {
            None => {
                query_nestloop_off(
                    tx,
                    &ESTIMATE_TALLY_PLAIN,
                    &[&workspace, &list_id, &required_notice],
                )
                .await
            }
            Some(t) => {
                query_nestloop_off(
                    tx,
                    &ESTIMATE_TALLY_TOPIC,
                    &[&workspace, &list_id, &t.id, &t.subscribed_by_default],
                )
                .await
            }
        }
        .map_err(map_db_error)?;
        let (subscribed, reachable, risky_json) = match rows.first() {
            Some(row) => (
                column::<i64>(row, "subscribed")?,
                column::<i64>(row, "reachable")?,
                column::<Option<Value>>(row, "risky")?,
            ),
            None => (0, 0, None),
        };
        let (out, approx) = match topic {
            Some(t) => {
                let (counted_out, is_approx) =
                    bounded_topic_out(tx, workspace, list_id, t, subscribed).await?;
                (if is_approx { 0 } else { counted_out }, is_approx)
            }
            None => (0, false),
        };
        let risky = RiskBreakdown::from_json(risky_json.as_ref());
        let expected = (if required_notice {
            reachable
        } else {
            subscribed - out
        }) - risky.total();
        if expected > 0 {
            result = Some((expected, Some(risky), approx));
        }
    }
    let (queued, risky, approximate) = match result {
        Some(found) => found,
        None => {
            let counted_rows = match topic {
                None => {
                    query_in_read_savepoint(
                        tx,
                        "audience_estimate",
                        &SET_ESTIMATE_TIMEOUT,
                        &ESTIMATE_COUNT_PLAIN,
                        &[&workspace, &list_id, &required_notice],
                    )
                    .await?
                }
                Some(t) => {
                    query_in_read_savepoint(
                        tx,
                        "audience_estimate",
                        &SET_ESTIMATE_TIMEOUT,
                        &ESTIMATE_COUNT_TOPIC,
                        &[&workspace, &list_id, &t.id, &t.subscribed_by_default],
                    )
                    .await?
                }
            };
            let counted = match counted_rows {
                None => None,
                Some(rows) => Some(match rows.first() {
                    Some(r) => column::<i64>(r, "eligible")?,
                    None => 0,
                }),
            };
            match counted {
                None => (cached_estimate.filter(|&n| n > 0).unwrap_or(0), None, true),
                Some(0) => return Err(empty_audience(required_notice, 0)),
                Some(n) if n > SNAPSHOT_MAX_MATCHED => return Err(audience_limit_exceeded()),
                Some(n) => (n, None, false),
            }
        }
    };
    let judged_recipients = if approximate {
        let bound = if has_tally {
            tx.query(&LIST_SUBSCRIBED_BOUND, &[&workspace, &list_id])
                .await
                .map_err(map_db_error)?
                .first()
                .and_then(|r| column::<i64>(r, "n").ok())
                .unwrap_or(0)
        } else {
            0
        };
        Some(queued.max(bound))
    } else {
        None
    };
    Ok(AudienceResult {
        queued,
        judged_recipients,
        risky,
        captured_at: None,
    })
}

// ---------- link choice & review ----------

struct LinkChoice {
    origin: String,
    shared: bool,
}

struct OwnLinkHost {
    hostname: String,
    active: bool,
}

struct LinkReview {
    own: Option<OwnLinkHost>,
    origin: Option<String>,
}

enum LinkError {
    Refused(Failure),
    Db(Failure),
}

fn own_origin(public_url: &str, sender: &str) -> Result<String, Failure> {
    let host = origin_host(public_url).to_ascii_lowercase();
    if SERVED_DOMAINS.iter().any(|domain| *domain == host) {
        log::write(
            "error",
            vec![
                ("code", "LINK_DOMAIN_MISSING".into()),
                ("host", host.clone().into()),
            ],
        );
        return Err(link_domain_missing(sender, &host));
    }
    Ok(public_url.trim_end_matches('/').to_owned())
}

async fn own_hosts(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    sender: &str,
) -> Result<Vec<(String, Option<String>)>, Failure> {
    let rows = tx
        .query(&OWN_LINK_HOSTS, &[&workspace, &sender])
        .await
        .map_err(map_db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push((column(row, "name")?, column(row, "hostname")?));
    }
    Ok(out)
}

async fn shared_link_choice(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    workspace: &str,
    domain: &str,
    saas: Option<&LinkHosts>,
) -> Result<LinkChoice, LinkError> {
    if let Some(host) = settings.link_host.as_deref() {
        let ok = tx
            .query(&MAY_LINK, &[&workspace])
            .await
            .map_err(|e| LinkError::Db(map_db_error(e)))?
            .first()
            .and_then(|r| column::<bool>(r, "ok").ok())
            .unwrap_or(false);
        if !ok {
            return Err(LinkError::Refused(links_paused(domain)));
        }
        return Ok(LinkChoice {
            origin: format!("https://{host}"),
            shared: true,
        });
    }
    let Some(saas) = saas else {
        return Err(LinkError::Db(Failure::internal()));
    };
    let rows = tx
        .query(&LINK_HOST_STATE, &[&workspace, &domain])
        .await
        .map_err(|e| LinkError::Db(map_db_error(e)))?;
    let (dns, full) = match rows.first() {
        Some(row) => (
            column::<Option<String>>(row, "dns").map_err(LinkError::Db)?,
            column::<bool>(row, "full").map_err(LinkError::Db)?,
        ),
        None => (None, false),
    };
    if dns.as_deref() == Some("found") {
        Err(LinkError::Refused(link_host_waiting(domain, full)))
    } else {
        Err(LinkError::Refused(link_record_required(
            &saas.target,
            domain,
        )))
    }
}

async fn resolve_link_choice(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    public_url: &str,
    workspace: &str,
    sender: &str,
) -> Result<LinkChoice, LinkError> {
    let saas = domains_campaigns::own_link_hosts(settings, workspace);
    if settings.link_host.is_none() && saas.is_none() {
        return own_origin(public_url, sender)
            .map(|origin| LinkChoice {
                origin,
                shared: false,
            })
            .map_err(LinkError::Refused);
    }
    let mut name = sender.to_owned();
    if saas.is_some() {
        let rows = own_hosts(tx, workspace, sender)
            .await
            .map_err(LinkError::Db)?;
        if let Some((_, Some(hostname))) = rows.iter().find(|(_, h)| h.is_some()) {
            return Ok(LinkChoice {
                origin: format!("https://{hostname}"),
                shared: false,
            });
        }
        if let Some((first, _)) = rows.first() {
            name.clone_from(first);
        }
    }
    shared_link_choice(tx, settings, workspace, &name, saas).await
}

async fn resolve_link_review(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    public_url: &str,
    workspace: &str,
    sender: &str,
) -> Result<LinkReview, Failure> {
    let own = if domains_campaigns::own_link_hosts(settings, workspace).is_some() {
        let rows = own_hosts(tx, workspace, sender).await?;
        if let Some((_, Some(hostname))) = rows.iter().find(|(_, h)| h.is_some()) {
            Some(OwnLinkHost {
                hostname: hostname.clone(),
                active: true,
            })
        } else {
            rows.first().map(|(domain, _)| OwnLinkHost {
                hostname: format!("links.{domain}"),
                active: false,
            })
        }
    } else {
        None
    };
    let origin = match resolve_link_choice(tx, settings, public_url, workspace, sender).await {
        Ok(choice) => Some(choice.origin),
        Err(LinkError::Refused(_)) => None,
        Err(LinkError::Db(err)) => return Err(err),
    };
    Ok(LinkReview { own, origin })
}

// ---------- send readiness (untuned; NIGHTMAIL_RAMP unset) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReadinessInput {
    recipients: i64,
    domain_age_days: Option<i64>,
    dmarc_ok: Option<bool>,
    largest_send: i64,
    largest_clean_send: i64,
    accepted: i64,
    bounced: i64,
    complained: i64,
    enforced: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct JudgedReadiness {
    verdict: &'static str,
    reasons: Vec<&'static str>,
    required_by: Option<&'static str>,
    jump: Option<f64>,
    plan: Vec<i64>,
}

/// `api/src/standing-model.ts rampPlan` (untuned defaults).
fn ramp_plan(recipients: i64, base: i64) -> Vec<i64> {
    let mut batches = Vec::new();
    let mut left = recipients.max(0);
    let mut size = PLAN_FIRST_BATCH.max(PLAN_CLEAN_FACTOR.saturating_mul(base.max(0)));
    while left > 0 {
        let n = if batches.len() == PLAN_MAX_BATCHES - 1 {
            left
        } else {
            left.min(size)
        };
        batches.push(n);
        left -= n;
        size = size.saturating_mul(PLAN_GROWTH);
    }
    batches
}

/// `api/src/standing-model.ts judgeReadiness` when `NIGHTMAIL_RAMP` is unset (`tuned = false`)
/// and launch-time `matched` / `neverMailed` are `null`.
fn judge_readiness(f: ReadinessInput) -> JudgedReadiness {
    let n = f.recipients;
    let jump = (f.largest_send > 0).then_some(n as f64 / f.largest_send as f64);
    let new_here = f
        .domain_age_days
        .is_some_and(|d| d < READINESS_NEW_DOMAIN_DAYS);
    let mut reasons = Vec::new();
    if new_here {
        reasons.push("NEW_DOMAIN");
    }
    if jump.is_some_and(|j| j > READINESS_RECOMMENDED_JUMP) {
        reasons.push("SIZE_JUMP");
    }
    if f.largest_send < READINESS_ESTABLISHED_SEND {
        reasons.push("NO_HISTORY");
    }
    if f.dmarc_ok == Some(false) {
        reasons.push("NO_DMARC");
    }
    if f.accepted > 0 && (f.bounced as f64) > READINESS_BOUNCE_RATE * (f.accepted as f64) {
        reasons.push("BOUNCES");
    }
    if f.accepted > 0 && (f.complained as f64) > READINESS_COMPLAINT_RATE * (f.accepted as f64) {
        reasons.push("COMPLAINTS");
    }
    let plan = ramp_plan(n, f.largest_clean_send.max(0));
    let planned = plan.len() > 1;
    let required_by = if !f.enforced || n < READINESS_REQUIRED_RECIPIENTS {
        None
    } else if new_here && planned {
        Some("NEW_DOMAIN")
    } else if i128::from(n) > i128::from(READINESS_REQUIRED_JUMP) * i128::from(f.largest_send) {
        Some("SIZE_JUMP")
    } else {
        None
    };
    let verdict = if required_by.is_some() {
        "ramp_required"
    } else if n >= READINESS_RECOMMENDED_RECIPIENTS && !reasons.is_empty() {
        "ramp_recommended"
    } else {
        "ready"
    };
    JudgedReadiness {
        verdict,
        reasons,
        required_by,
        jump,
        plan,
    }
}

fn ramp_start(clean_hour: f64) -> usize {
    RAMP_CEILINGS
        .iter()
        .position(|&ceiling| clean_hour < (ceiling as f64) * RAMP_ADVANCE)
        .unwrap_or(RAMP_CEILINGS.len())
}

struct ComputedReadiness {
    verdict: &'static str,
    summary: Option<String>,
    reasons: Vec<&'static str>,
    required_by: Option<&'static str>,
    required_max_per_day: Option<i64>,
    plan_batches: Option<Vec<i64>>,
    json: Value,
}

fn ago_label(days: Option<i64>) -> String {
    match days {
        None => "recently".to_owned(),
        Some(0) => "today".to_owned(),
        Some(1) => "yesterday".to_owned(),
        Some(d) => format!("{} days ago", fmt_int(d)),
    }
}

struct ReadinessFacts {
    domain: String,
    first_seen_at: Option<String>,
    age_days: Option<i64>,
    dmarc: Option<&'static str>,
    mail_from: &'static str,
    shared_link: bool,
    links: LinkReview,
    registered_at: Option<String>,
    registered_days: Option<i32>,
    link_domain: Option<Value>,
    ws_largest: i64,
    first_sent_at: Option<String>,
    usual_day: i64,
    ws_accepted: i64,
    ws_bounced: i64,
    ws_complained: i64,
    dom_largest: i64,
    dom_accepted: i64,
    dom_bounced: i64,
    dom_complained: i64,
    recipients: i64,
    risky_total: i64,
    list_created_at: Option<String>,
    last_sent_at: Option<String>,
    last_import: Option<Value>,
    seconds: Option<i64>,
}

fn build_readiness(facts: ReadinessFacts, judged: JudgedReadiness) -> ComputedReadiness {
    let first = judged.plan.first().copied().unwrap_or(0);
    let findings: Vec<Value> = judged
        .reasons
        .iter()
        .map(|&code| {
            let message = match code {
                "NEW_DOMAIN" => format!(
                    "{} was added {}, and when it was registered isn't known yet.",
                    facts.domain,
                    ago_label(facts.age_days)
                ),
                "SIZE_JUMP" => format!(
                    "This send is {} times the largest campaign {} sent in the last {READINESS_LOOKBACK_DAYS} days ({}).",
                    fmt_int(js_round(judged.jump.unwrap_or(0.0)) as i64),
                    facts.domain,
                    fmt_int(facts.dom_largest)
                ),
                "NO_HISTORY" => {
                    if facts.dom_largest != 0 {
                        format!(
                            "{}'s largest campaign in the last {READINESS_LOOKBACK_DAYS} days went to {} people.",
                            facts.domain,
                            fmt_int(facts.dom_largest)
                        )
                    } else {
                        format!(
                            "{} hasn't sent a campaign in the last {READINESS_LOOKBACK_DAYS} days.",
                            facts.domain
                        )
                    }
                }
                "NO_DMARC" => format!("{} has no DMARC record.", facts.domain),
                "BOUNCES" => format!(
                    "{} of the last {READINESS_WINDOW_DAYS} days' mail bounced.",
                    format_share(facts.ws_bounced, facts.ws_accepted)
                ),
                "COMPLAINTS" => format!(
                    "{} of the last {READINESS_WINDOW_DAYS} days' mail was marked as spam.",
                    format_share(facts.ws_complained, facts.ws_accepted)
                ),
                _ => String::new(),
            };
            json!({ "code": code, "message": message })
        })
        .collect();
    let summary = match judged.required_by {
        Some("NEW_DOMAIN") => Some(format!(
            "This domain is new and this list is much larger than anything it has sent. Mailbox providers block new senders who send to huge lists at once, so we'll send {} today and grow from there.",
            fmt_int(first)
        )),
        Some("SIZE_JUMP") => Some(format!(
            "This list is much larger than anything this domain has sent. Mailbox providers block senders who jump to huge lists at once, so we'll send {} today and grow from there.",
            fmt_int(first)
        )),
        _ if judged.verdict == "ramp_recommended" && judged.plan.len() > 1 => Some(format!(
            "Send this over {} days: {} of the most engaged recipients first, people never mailed before last.",
            judged.plan.len(),
            fmt_int(first)
        )),
        _ => None,
    };
    let rate = |part: i64, whole: i64| -> Value {
        if whole > 0 {
            json_f64(part as f64 / whole as f64)
        } else {
            Value::Null
        }
    };
    let mut domain_obj = Map::new();
    domain_obj.insert("name".into(), json!(facts.domain));
    domain_obj.insert("firstSeenAt".into(), json!(facts.first_seen_at));
    domain_obj.insert("ageDays".into(), json!(facts.age_days));
    domain_obj.insert("dmarc".into(), json!(facts.dmarc));
    domain_obj.insert("mailFrom".into(), json!(facts.mail_from));
    if facts.shared_link {
        domain_obj.insert("sharedLinkPacing".into(), Value::Bool(true));
    }
    domain_obj.insert("linkHost".into(), json!("not_configured"));
    domain_obj.insert(
        "ownLinkHost".into(),
        match facts.links.own {
            Some(own) => json!({ "hostname": own.hostname, "active": own.active }),
            None => Value::Null,
        },
    );
    domain_obj.insert("linkOrigin".into(), json!(facts.links.origin));
    domain_obj.insert("registeredAt".into(), json!(facts.registered_at));
    domain_obj.insert("registeredDays".into(), json!(facts.registered_days));
    domain_obj.insert(
        "linkDomain".into(),
        facts.link_domain.unwrap_or(Value::Null),
    );
    let plan_batches = (judged.plan.len() > 1).then_some(judged.plan);
    let plan_json = match &plan_batches {
        Some(batches) => {
            json!({ "batches": batches, "seconds": facts.seconds, "firstBatch": Value::Null })
        }
        None => Value::Null,
    };
    let required_max_per_day = judged.required_by.map(|_| first);
    let required_json = match judged.required_by {
        Some(by) => json!({ "by": by, "reason": by, "maxPerDay": first }),
        None => Value::Null,
    };
    let size_jump = match judged.jump {
        Some(j) => json_f64(js_round(j * 10.0) / 10.0),
        None => Value::Null,
    };
    let json_val = json!({
        "verdict": judged.verdict,
        "summary": summary,
        "reasons": findings,
        "findings": findings,
        "domain": Value::Object(domain_obj),
        "history": {
            "workspace": {
                "largestSend": facts.ws_largest,
                "firstSentAt": facts.first_sent_at,
                "usualDay": facts.usual_day,
                "sent": facts.ws_accepted,
                "bounceRate": rate(facts.ws_bounced, facts.ws_accepted),
                "complaintRate": rate(facts.ws_complained, facts.ws_accepted),
            },
            "domain": {
                "largestSend": facts.dom_largest,
                "sent": facts.dom_accepted,
                "bounceRate": rate(facts.dom_bounced, facts.dom_accepted),
                "complaintRate": rate(facts.dom_complained, facts.dom_accepted),
            },
        },
        "list": {
            "recipients": facts.recipients,
            "risky": facts.risky_total,
            "neverMailed": Value::Null,
            "createdAt": facts.list_created_at,
            "lastSentAt": facts.last_sent_at,
            "lastImport": facts.last_import,
        },
        "sizeJump": size_jump,
        "usualJump": Value::Null,
        "plan": plan_json,
        "required": required_json,
    });
    ComputedReadiness {
        verdict: judged.verdict,
        summary,
        reasons: judged.reasons,
        required_by: judged.required_by,
        required_max_per_day,
        plan_batches,
        json: json_val,
    }
}

#[allow(clippy::too_many_arguments)]
async fn compute_send_readiness(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    public_url: &str,
    workspace: &str,
    campaign_id: &str,
    draft: &ReadyDraft,
    recipients: i64,
    risky_total: i64,
    last_sent: Option<String>,
) -> Result<ComputedReadiness, Failure> {
    let domain = draft.host.as_str();
    let list_id = draft.list_id.as_str();
    let region = draft.region.as_str();
    let links = resolve_link_review(tx, settings, public_url, workspace, domain).await?;
    let rows = tx
        .query(
            &READINESS,
            &[&workspace, &domain, &list_id, &campaign_id, &region],
        )
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let first_seen_raw: Option<String> = column(row, "first_seen")?;
    let first_sent_raw: Option<String> = column(row, "first_sent")?;
    let list_created_raw: Option<String> = column(row, "list_created")?;
    let dmarc_raw: Option<String> = column(row, "dmarc")?;
    let mail_from_raw: Option<String> = column(row, "mail_from")?;
    let ws_largest: i64 = column(row, "ws_largest")?;
    let dom_largest: i64 = column(row, "dom_largest")?;
    let dom_clean: i64 = column(row, "dom_clean")?;
    let dom_accepted: i64 = column(row, "dom_accepted")?;
    let dom_bounced: i64 = column(row, "dom_bounced")?;
    let dom_complained: i64 = column(row, "dom_complained")?;
    let ws_accepted = column::<Option<i64>>(row, "ws_accepted")?.unwrap_or(0);
    let ws_bounced = column::<Option<i64>>(row, "ws_bounced")?.unwrap_or(0);
    let ws_complained = column::<Option<i64>>(row, "ws_complained")?.unwrap_or(0);
    let usual_day = column::<Option<i64>>(row, "usual_day")?.unwrap_or(0);
    let last_import_raw: Option<Value> = column(row, "last_import")?;
    let rate_per_second: f64 = column(row, "rate")?;
    let hosted: bool = column(row, "hosted")?;

    let now_ms = clock::unix_ms();
    let age_days = first_seen_raw
        .as_deref()
        .and_then(clock::ms_from_iso)
        .map(|ms| (now_ms - ms).div_euclid(DAY_MS));
    let dmarc = match dmarc_raw.as_deref() {
        Some("reject") => Some("reject"),
        Some("quarantine") => Some("quarantine"),
        Some("none") => Some("none"),
        Some("missing") => Some("missing"),
        Some("invalid") => Some("invalid"),
        _ => None,
    };
    let mail_from = match mail_from_raw.as_deref() {
        Some("SUCCESS") => "verified",
        Some("PENDING") => "pending",
        Some("FAILED" | "TEMPORARY_FAILURE") => "failed",
        _ => "not_configured",
    };

    let from_root = registrable_root(Some(domain));
    let link_root = registrable_root(links.origin.as_deref().map(origin_host));
    let mut wanted: Vec<String> = Vec::new();
    if let Some(ref r) = from_root {
        wanted.push(r.clone());
    }
    if let Some(ref r) = link_root
        && !wanted.contains(r)
    {
        wanted.push(r.clone());
    }
    let mut reg_map: HashMap<String, (Option<String>, Option<i32>)> = HashMap::new();
    if !wanted.is_empty() {
        let reg_rows = tx
            .query(&DOMAIN_REGISTRATIONS, &[&wanted])
            .await
            .map_err(map_db_error)?;
        for r in &reg_rows {
            let root: String = column(r, "root")?;
            let at: Option<String> = column(r, "at")?;
            let days: Option<i32> = column(r, "days")?;
            reg_map.insert(root, (at, days));
        }
    }
    let (registered_at, registered_days) = from_root
        .as_ref()
        .and_then(|r| reg_map.get(r))
        .cloned()
        .unwrap_or((None, None));
    let link_domain = link_root
        .filter(|lr| from_root.as_ref() != Some(lr))
        .map(|name| {
            let (at, days) = reg_map.get(&name).cloned().unwrap_or((None, None));
            json!({ "name": name, "registeredAt": at, "registeredDays": days })
        });

    let last_import = match last_import_raw {
        Some(Value::Object(mut map)) => {
            let at_raw = map.remove("at").and_then(|v| match v {
                Value::String(s) => Some(s),
                _ => None,
            });
            let at_iso = pg_iso(at_raw)?.ok_or_else(Failure::internal)?;
            let contacts = map
                .get("contacts")
                .and_then(Value::as_i64)
                .ok_or_else(Failure::internal)?;
            let consent = map.get("consent").cloned().unwrap_or(Value::Null);
            Some(json!({ "at": at_iso, "contacts": contacts, "consent": consent }))
        }
        _ => None,
    };

    let judged = judge_readiness(ReadinessInput {
        recipients,
        domain_age_days: age_days,
        dmarc_ok: dmarc.map(|d| !matches!(d, "missing" | "invalid")),
        largest_send: dom_largest,
        largest_clean_send: dom_clean,
        accepted: ws_accepted,
        bounced: ws_bounced,
        complained: ws_complained,
        enforced: hosted,
    });

    let shared_link = match domains_campaigns::shared_link_host(settings) {
        Some(host) => links
            .origin
            .as_deref()
            .is_some_and(|origin| origin == format!("https://{host}")),
        None => false,
    };
    let seconds = if judged.plan.len() > 1 {
        let ramp_at = if hosted {
            let history = json!({
                "days": 30,
                "resolved": 0.9,
                "bounceRate": 0.03,
                "complaintRate": 0.0008,
                "complaints": 2,
            });
            let best = tx
                .query(&RAMP_HISTORY, &[&workspace, &history])
                .await
                .map_err(map_db_error)?
                .first()
                .and_then(|r| column::<f64>(r, "best").ok())
                .unwrap_or(0.0);
            ramp_start(best)
        } else {
            RAMP_CEILINGS.len()
        };
        let link_est = if shared_link
            && let (Some(link_host), Some(policy)) =
                (settings.link_host.as_deref(), settings.link_warmup)
        {
            let b_rows = tx
                .query(&LINK_BUDGET, &[&workspace, &link_host])
                .await
                .map_err(map_db_error)?;
            let (age, mine) = match b_rows.first() {
                Some(r) => (
                    i64::from(column::<i32>(r, "age")?).max(0),
                    column::<f64>(r, "mine")?,
                ),
                None => (0, 0.0),
            };
            let share = domains_campaigns::link_share(policy, age)?;
            let own_left = (share as f64 - mine).max(0.0);
            ((recipients as f64) > own_left).then_some((policy, age, own_left as i64))
        } else {
            None
        };
        let est = domains_campaigns::estimate_finish(&EstimateInput {
            recipients,
            start: 0.0,
            rate_per_second,
            rate_share: None,
            per_day: None,
            plan: Some(&judged.plan),
            day_started: None,
            day_released: 0,
            day_index: 0,
            ramp: (ramp_at < RAMP_CEILINGS.len()).then_some((ramp_at, None, 0)),
            link_reset_at: link_est.map(|_| DAY_MS as f64),
            link_est,
        });
        est.map(|ms| js_round(ms / 1000.0) as i64)
    } else {
        None
    };

    Ok(build_readiness(
        ReadinessFacts {
            domain: domain.to_owned(),
            first_seen_at: pg_iso(first_seen_raw)?,
            age_days,
            dmarc,
            mail_from,
            shared_link,
            links,
            registered_at,
            registered_days,
            link_domain,
            ws_largest,
            first_sent_at: pg_iso(first_sent_raw)?,
            usual_day,
            ws_accepted,
            ws_bounced,
            ws_complained,
            dom_largest,
            dom_accepted,
            dom_bounced,
            dom_complained,
            recipients,
            risky_total,
            list_created_at: pg_iso(list_created_raw)?,
            last_sent_at: pg_iso(last_sent)?,
            last_import,
            seconds,
        },
        judged,
    ))
}

// ---------- review hashing, billing log & admission ----------

/// `launch.ts` `reviewed` snapshot frozen on `sending_campaign_reviews.draft`.
fn build_reviewed_draft(
    raw_draft: &Value,
    route_region: &str,
    route_binding: Option<&Value>,
    postal_address: &str,
    link_origin: Option<&str>,
) -> Option<Value> {
    let mut reviewed = raw_draft.as_object()?.clone();
    if reviewed
        .get("previewText")
        .and_then(Value::as_str)
        .is_some_and(|pt| !pt.is_empty())
    {
        reviewed.insert("previewMerged".into(), Value::Bool(true));
    }
    if let Some(binding) = route_binding.filter(|b| b.is_object()) {
        reviewed.insert("region".into(), Value::String(route_region.to_owned()));
        reviewed.insert("binding".into(), binding.clone());
    }
    reviewed.insert(
        "postalAddress".into(),
        Value::String(postal_address.to_owned()),
    );
    if let Some(origin) = link_origin {
        reviewed.insert("linkOrigin".into(), Value::String(origin.to_owned()));
    }
    Some(Value::Object(reviewed))
}

/// `canonical({ version: 2, draft: reviewed, rendered })` hashed with SHA-256.
/// `renderCampaignContent` returns `{ html, text: text || undefined }`, and TypeScript's
/// `canonical()` emits `"text":null` when `text` is `undefined`, whereas `JSON.stringify` (used
/// when inserting `rendered` into Postgres) omits `text`.
fn compute_content_hash(reviewed: &Value, rendered: &RenderedCampaign) -> Option<String> {
    let rendered_for_hash = json!({
        "html": rendered.html,
        "text": rendered.text,
    });
    let payload = json!({
        "version": 2,
        "draft": reviewed,
        "rendered": rendered_for_hash,
    });
    canonical_json(&payload).map(|canon| auth::digest(&canon))
}

fn rendered_for_db(rendered: &RenderedCampaign) -> Value {
    match &rendered.text {
        Some(text) => json!({ "html": rendered.html, "text": text }),
        None => json!({ "html": rendered.html }),
    }
}

fn build_queued_response(
    campaign_id: &str,
    queued: i64,
    scheduled_at: Option<&str>,
    risky: Option<RiskBreakdown>,
    readiness: Option<&ComputedReadiness>,
) -> Value {
    json!({
        "id": campaign_id,
        "state": "preparing",
        "queued": queued,
        "scheduledAt": scheduled_at,
        "simulated": false,
        "risky": risky.map(RiskBreakdown::to_json),
        "readiness": readiness.map(|r| &r.json),
    })
}

fn is_truthy(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
        None | Some(Value::Null) => false,
    }
}

fn shadow_billing_digits(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(|v| v.to_string())
            .or_else(|| n.as_u64().map(|v| v.to_string())),
        _ => None,
    }
}

fn shadow_billing_entry(decision: &Map<String, Value>) -> Option<(Option<String>, Option<String>)> {
    let billing = decision.get("billing").and_then(Value::as_object)?;
    let would_deny = billing.contains_key("ok")
        && !is_truthy(billing.get("ok"))
        && !is_truthy(billing.get("enforced"))
        && billing.get("mode").and_then(Value::as_str) == Some("prepaid")
        && billing.get("enforcement").and_then(Value::as_str) == Some("shadow");
    would_deny.then(|| {
        (
            shadow_billing_digits(billing.get("requiredUc")),
            shadow_billing_digits(billing.get("availableUc")),
        )
    })
}

fn log_shadow_billing(decision: &Map<String, Value>, workspace: &str) {
    if let Some((required_uc, available_uc)) = shadow_billing_entry(decision) {
        log::write(
            "info",
            vec![
                ("code", "BILLING_SHADOW_DENY".into()),
                ("workspaceId", workspace.into()),
                ("requiredUc", required_uc.into()),
                ("availableUc", available_uc.into()),
            ],
        );
    }
}

fn actor_json(key_id: &str, sender_id: Option<&str>) -> Value {
    match sender_id {
        Some(sender) => json!({ "id": key_id, "domains": [], "sender": sender }),
        None => json!({ "id": key_id, "domains": [] }),
    }
}

fn launch_policy(
    base: &Map<String, Value>,
    locks: &str,
    auto_pause: bool,
    draft: &ReadyDraft,
    regional_sending: bool,
    oversize: bool,
) -> Value {
    let mut mail = Map::new();
    mail.insert("host".into(), json!(draft.host));
    if let Some(region) = draft.send_region(regional_sending) {
        mail.insert("region".into(), json!(region));
    }
    mail.insert("kind".into(), json!("marketing"));
    mail.insert("attachments".into(), json!([]));
    mail.insert("bodyBytes".into(), json!(0));
    mail.insert("oversize".into(), Value::Bool(oversize));

    let mut policy = base.clone();
    policy.insert("stage".into(), json!("launch"));
    policy.insert("locks".into(), json!(locks));
    policy.insert("billable".into(), json!(1));
    policy.insert("autoPause".into(), Value::Bool(auto_pause));
    policy.insert("mails".into(), Value::Array(vec![Value::Object(mail)]));
    Value::Object(policy)
}

fn reserve_policy(base: &Map<String, Value>, incoming: i64) -> Value {
    let mut policy = base.clone();
    policy.insert("stage".into(), json!("reserve"));
    policy.insert("locks".into(), json!("held"));
    policy.insert("incoming".into(), json!(incoming));
    Value::Object(policy)
}

// ---------- the launch transaction ----------

enum TxStop {
    Failure(Failure),
    Outcome(Box<Outcome>),
    /// The draft or postal address did not match the pre-transaction render/screen result.
    /// The caller rolls back the transaction, recomputes strictly outside any transaction, and
    /// retries once (returning `raced()` on a second miss).
    NeedPrecompute {
        raw_draft: Value,
        postal_address: Option<String>,
    },
}

impl From<Failure> for TxStop {
    fn from(failure: Failure) -> Self {
        Self::Failure(failure)
    }
}

struct LaunchCtx<'a> {
    settings: &'a Owned,
    policy_base: &'a Map<String, Value>,
    public_url: &'a str,
    key: &'a AuthenticatedKey,
    path: &'a str,
    prepared: &'a Prepared,
    audit: &'a AuditMeta,
    started: Instant,
    precomputed: Option<&'a Precomputed>,
}

struct LoadedCampaign {
    campaign: Campaign,
    raw_draft: Value,
    audience_estimate: Option<i64>,
    postal_address: Option<String>,
    has_ready_byo: bool,
}

fn read_campaign_row(row: &Row) -> Result<LoadedCampaign, Failure> {
    let campaign = Campaign {
        revision: column(row, "revision")?,
        state: column(row, "state")?,
        expanded: column(row, "expanded")?,
        archived: column(row, "archived")?,
        reviewable: column(row, "reviewable")?,
        no_html: column(row, "no_html")?,
        no_sender: column(row, "no_sender")?,
        no_subject: column(row, "no_subject")?,
        no_list: column(row, "no_list")?,
    };
    Ok(LoadedCampaign {
        campaign,
        raw_draft: column(row, "draft")?,
        audience_estimate: column(row, "audience_estimate")?,
        postal_address: column(row, "postal_address")?,
        has_ready_byo: column(row, "has_ready_byo")?,
    })
}

fn render_refusal(
    settings: &Owned,
    decision: &Map<String, Value>,
    oversize: Option<&ScreenRefusal>,
    workspace: &str,
    started: Instant,
    request_id: &RequestId,
) -> Box<Outcome> {
    let slice = [oversize.cloned()];
    hosted_direct::render_admission_refusal(
        settings,
        decision,
        false,
        1,
        &slice,
        Some(workspace.to_owned()),
        started.elapsed(),
        request_id,
    )
    .outcome
}

fn parse_decision_row(rows: &[Row]) -> Result<Map<String, Value>, Failure> {
    let row = rows.first().ok_or_else(Failure::internal)?;
    match column::<Option<Value>>(row, "s")? {
        Some(Value::Object(map)) => Ok(map),
        _ => Err(Failure::internal()),
    }
}

fn shared_route(decision: &Map<String, Value>) -> Result<(String, Option<Value>), Failure> {
    let mail = decision
        .get("mails")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_object)
        .ok_or_else(Failure::internal)?;
    let kind = mail
        .get("connection")
        .and_then(Value::as_object)
        .and_then(|c| c.get("kind"))
        .and_then(Value::as_str);
    // If a workspace switched to a non-shared connection after GATE, roll back and retry.
    if kind != Some("shared") {
        return Err(raced());
    }
    let region = mail
        .get("region")
        .and_then(Value::as_str)
        .ok_or_else(Failure::internal)?
        .to_owned();
    let binding = mail.get("binding").filter(|b| b.is_object()).cloned();
    Ok((region, binding))
}

/// Runs `launch.ts` inside `tx`. Never parses HTML, loads overrides, or runs `measureScreen`
/// inside this function: those must arrive in `ctx.precomputed` (computed outside the transaction).
async fn launch_tx(tx: &mut WriteTx<'_>, ctx: &LaunchCtx<'_>) -> Result<Value, TxStop> {
    let workspace = ctx.key.row.workspace_id.as_str();
    let id = ctx.prepared.campaign_id.as_str();
    let builtin = ctx.settings.builtin_domain.as_deref();

    if let Some(failure) = schedule_refusal(ctx.prepared.scheduled_ms, clock::unix_ms()) {
        return Err(failure.into());
    }
    let rows = tx
        .query(&CAMPAIGN, &[&workspace, &id, &builtin])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("Campaign").into());
    };
    let LoadedCampaign {
        campaign,
        raw_draft,
        audience_estimate,
        postal_address,
        has_ready_byo,
    } = read_campaign_row(row)?;
    if !campaign.reviewable || has_ready_byo {
        return Err(raced().into());
    }
    editable(&campaign, ctx.prepared.revision)?;

    let lock_rows = tx
        .query(&LAUNCH_LOCK, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let locked: bool = column(lock_rows.first().ok_or_else(Failure::internal)?, "locked")?;
    if !locked {
        return Err(launching().into());
    }

    if let Some(failure) = incomplete(&campaign) {
        return Err(failure.into());
    }
    let Some(draft) = ReadyDraft::from_value(&raw_draft) else {
        return Err(raced().into());
    };

    let sender_id = if ctx.settings.senders {
        let host = draft.host.as_str();
        tx.query(&DOMAIN_SENDER, &[&workspace, &host])
            .await
            .map_err(map_db_error)?
            .first()
            .map(|r| column::<Option<String>>(r, "sender_id"))
            .transpose()?
            .flatten()
    } else {
        None
    };

    if draft.required_notice {
        let allowed = tx
            .query(&REQUIRED_NOTICES, &[&workspace])
            .await
            .map_err(map_db_error)?
            .first()
            .map(|r| column::<Option<bool>>(r, "allowed"))
            .transpose()?
            .flatten()
            .unwrap_or(false);
        if !allowed {
            return Err(required_notices_off().into());
        }
        if !ctx.prepared.confirm_required_notice {
            return Err(required_notice_unconfirmed().into());
        }
    }

    let topic_owned: Option<(String, bool)> = match draft.topic_id.as_deref() {
        Some(tid) if !draft.required_notice => {
            let t_rows = tx
                .query(&TOPIC, &[&workspace, &tid])
                .await
                .map_err(map_db_error)?;
            let Some(t_row) = t_rows.first() else {
                return Err(topic_not_found(tid).into());
            };
            Some((
                column(t_row, "id")?,
                column(t_row, "subscribed_by_default")?,
            ))
        }
        _ => None,
    };
    let topic = topic_owned.as_ref().map(|(tid, sub)| TopicRule {
        id: tid.as_str(),
        subscribed_by_default: *sub,
    });

    // Consume the pre-transaction render and screen-size measurement; roll back and recompute
    // outside the transaction on any mismatch.
    let pre = match ctx.precomputed {
        Some(pre) if pre.raw_draft == raw_draft && pre.postal_address == postal_address => pre,
        _ => {
            return Err(TxStop::NeedPrecompute {
                raw_draft,
                postal_address,
            });
        }
    };
    let (rendered, oversize) = match &pre.render {
        PrecomputedRender::Ok { rendered, oversize } => (rendered, oversize.as_ref()),
        PrecomputedRender::Invalid(failure) => return Err(failure.clone().into()),
    };

    let actor = actor_json(&ctx.key.id, sender_id.as_deref());
    let auto_pause = ctx.prepared.pacing.is_none_or(|p| p.auto_pause);
    let regional = ctx.settings.regional_sending == Some(true);

    // Pre-capture admission check under a savepoint so its sender-claim lock is released before
    // audience capture.
    let precheck_policy = launch_policy(
        ctx.policy_base,
        "none",
        auto_pause,
        &draft,
        regional,
        oversize.is_some(),
    );
    tx.savepoint("launch_check").await.map_err(map_db_error)?;
    let check_query = tx
        .query(&ADMISSION, &[&workspace, &actor, &precheck_policy])
        .await;
    let rolled = tx.rollback_savepoint("launch_check").await;
    let released = if rolled.is_ok() {
        tx.release_savepoint("launch_check").await
    } else {
        Ok(())
    };
    let check_rows = check_query.map_err(map_db_error)?;
    rolled.map_err(map_db_error)?;
    released.map_err(map_db_error)?;
    let check_decision = parse_decision_row(&check_rows)?;
    if check_decision.get("allowed") != Some(&Value::Bool(true)) {
        return Err(TxStop::Outcome(render_refusal(
            ctx.settings,
            &check_decision,
            oversize,
            workspace,
            ctx.started,
            &ctx.audit.request_id,
        )));
    }
    let _ = shared_route(&check_decision)?;

    let Some(postal) = postal_address.as_deref().filter(|s| !s.is_empty()) else {
        return Err(postal_address_required().into());
    };

    let choice = if draft.required_notice {
        None
    } else {
        match resolve_link_choice(tx, ctx.settings, ctx.public_url, workspace, &draft.host).await {
            Ok(c) => Some(c),
            Err(LinkError::Refused(err) | LinkError::Db(err)) => return Err(err.into()),
        }
    };
    let link_origin = choice
        .as_ref()
        .and_then(|c| (!c.shared).then_some(c.origin.as_str()));

    let review_id = new_id("review");
    let list_id = draft.list_id.as_str();
    let small_list = tx
        .query(&SMALL_LIST, &[&workspace, &list_id])
        .await
        .map_err(map_db_error)?
        .is_empty();
    let audience = if small_list {
        snapshot_small_audience(tx, workspace, &draft, &review_id, topic).await?
    } else {
        estimate_large_audience(tx, workspace, &draft, audience_estimate, topic).await?
    };

    let readiness = if draft.required_notice {
        None
    } else {
        let last_sent = list_last_sent(tx, workspace, list_id).await?;
        let recipients = audience.judged_recipients.unwrap_or(audience.queued);
        let risky_total = audience.risky.map_or(0, RiskBreakdown::total);
        Some(
            compute_send_readiness(
                tx,
                ctx.settings,
                ctx.public_url,
                workspace,
                id,
                &draft,
                recipients,
                risky_total,
                last_sent,
            )
            .await?,
        )
    };

    let plan: Option<&[i64]> = if ctx.prepared.pacing.is_some_and(|p| p.recommended) {
        readiness.as_ref().and_then(|r| r.plan_batches.as_deref())
    } else {
        None
    };
    let blocklisted = readiness
        .as_ref()
        .is_some_and(|r| r.required_by == Some("BLOCKLISTED"));
    let consent_waives = ctx.prepared.consent_source.is_some() && !blocklisted;
    if let Some(max_per_day) = readiness.as_ref().and_then(|r| r.required_max_per_day) {
        let per_day_ok = ctx
            .prepared
            .pacing
            .and_then(|p| p.per_day)
            .is_some_and(|cap| i64::from(cap) <= max_per_day);
        if plan.is_none() && !consent_waives && !per_day_ok {
            let summary = readiness
                .as_ref()
                .and_then(|r| r.summary.as_deref())
                .unwrap_or("");
            return Err(ramp_required_failure(summary, max_per_day, blocklisted).into());
        }
    }
    let consent_json = if consent_waives {
        ctx.prepared.consent_source.as_deref().map(|source| {
            json!({
                "source": source,
                "confirmedBy": ctx.key.id,
                "confirmedAt": clock::now_iso(),
            })
        })
    } else {
        None
    };

    // Acquire send locks in canonical order (campaign row, then job_schedule admission row).
    if tx
        .query(&LOCK_SEND_SCOPE, &[&workspace, &id])
        .await
        .map_err(map_db_error)?
        .is_empty()
    {
        return Err(not_found("Campaign").into());
    }
    let locked_rows = tx
        .query(&CAMPAIGN_FOR_UPDATE, &[&workspace, &id, &builtin])
        .await
        .map_err(map_db_error)?;
    let Some(locked_row) = locked_rows.first() else {
        return Err(not_found("Campaign").into());
    };
    let locked_campaign = Campaign {
        revision: column(locked_row, "revision")?,
        state: column(locked_row, "state")?,
        expanded: column(locked_row, "expanded")?,
        archived: column(locked_row, "archived")?,
        reviewable: column(locked_row, "reviewable")?,
        no_html: false,
        no_sender: false,
        no_subject: false,
        no_list: false,
    };
    let locked_byo: bool = column(locked_row, "has_ready_byo")?;
    let locked_draft: Value = column(locked_row, "draft")?;
    editable(&locked_campaign, ctx.prepared.revision)?;
    if !locked_campaign.reviewable || locked_byo || locked_draft != raw_draft {
        return Err(raced().into());
    }

    let held_policy = launch_policy(
        ctx.policy_base,
        "held",
        auto_pause,
        &draft,
        regional,
        oversize.is_some(),
    );
    let held_rows = tx
        .query(&ADMISSION, &[&workspace, &actor, &held_policy])
        .await
        .map_err(map_db_error)?;
    let held_decision = parse_decision_row(&held_rows)?;
    log_shadow_billing(&held_decision, workspace);
    if held_decision.get("allowed") != Some(&Value::Bool(true)) {
        return Err(TxStop::Outcome(render_refusal(
            ctx.settings,
            &held_decision,
            oversize,
            workspace,
            ctx.started,
            &ctx.audit.request_id,
        )));
    }
    let (route_region, route_binding) = shared_route(&held_decision)?;

    let reviewed = build_reviewed_draft(
        &raw_draft,
        &route_region,
        route_binding.as_ref(),
        postal,
        link_origin,
    )
    .ok_or_else(raced)?;
    let content_hash = compute_content_hash(&reviewed, rendered).ok_or_else(raced)?;
    let rendered_db = rendered_for_db(rendered);
    let rev_i32 = i32::try_from(campaign.revision).map_err(|_| Failure::internal())?;
    let captured_at_ref = audience.captured_at.as_deref();
    let _ = tx
        .query(
            &INSERT_REVIEW,
            &[
                &review_id,
                &workspace,
                &id,
                &rev_i32,
                &reviewed,
                &content_hash,
                &rendered_db,
                &captured_at_ref,
            ],
        )
        .await
        .map_err(map_db_error)?;

    if !draft.required_notice {
        let risk_job_id = format!("list-risk:{review_id}");
        let review_summary = readiness.as_ref().map(|r| {
            json!({
                "verdict": r.verdict,
                "required": r.required_by,
                "reasons": r.reasons,
            })
        });
        let risk_payload = json!({
            "workspaceId": workspace,
            "campaignId": id,
            "reviewId": review_id,
            "listId": list_id,
            "review": review_summary,
        });
        let _ = tx
            .query(&QUEUE_LIST_RISK, &[&risk_job_id, &workspace, &risk_payload])
            .await
            .map_err(map_db_error)?;
    }

    let res_policy = reserve_policy(ctx.policy_base, audience.queued);
    let key_id = ctx.key.id.as_str();
    let res_rows = tx
        .query(&RESERVE, &[&workspace, &actor, &res_policy, &key_id])
        .await
        .map_err(map_db_error)?;
    let res_decision = parse_decision_row(&res_rows)?;
    log_shadow_billing(&res_decision, workspace);
    if res_decision.get("allowed") != Some(&Value::Bool(true)) {
        return Err(TxStop::Outcome(render_refusal(
            ctx.settings,
            &res_decision,
            None,
            workspace,
            ctx.started,
            &ctx.audit.request_id,
        )));
    }

    if draft.required_notice {
        let mut details = Map::new();
        details.insert(
            "confirmation".into(),
            json!("This is a required notice with no promotion."),
        );
        details.insert("revision".into(), json!(campaign.revision));
        details.insert("reviewId".into(), json!(&review_id));
        details.insert("recipients".into(), json!(audience.queued));
        if audience.captured_at.is_none() {
            details.insert("deferredCapture".into(), Value::Bool(true));
        }
        if let Some(at) = ctx.prepared.scheduled_at.as_deref() {
            details.insert("scheduledAt".into(), json!(at));
        }
        let _ = record_audit(
            tx,
            workspace,
            key_id,
            ctx.audit,
            "campaign.required_notice_confirmed",
            Some("campaign"),
            Some(id),
            &Value::Object(details),
        )
        .await
        .map_err(map_db_error)?;
    }

    if consent_json.is_some()
        && let Some(source) = ctx.prepared.consent_source.as_deref()
    {
        let details = json!({
            "source": source,
            "revision": campaign.revision,
            "reviewId": review_id,
            "recipients": audience.queued,
            "verdict": readiness.as_ref().map(|r| r.verdict),
        });
        let _ = record_audit(
            tx,
            workspace,
            key_id,
            ctx.audit,
            "campaign.consent_confirmed",
            Some("campaign"),
            Some(id),
            &details,
        )
        .await
        .map_err(map_db_error)?;
    }

    let resolved_region = (route_region != draft.region).then_some(route_region.as_str());
    let sender_ref = sender_id.as_deref();
    let total_i32 = i32::try_from(audience.queued).map_err(|_| Failure::internal())?;
    let request_id_str = ctx.audit.request_id.to_string();
    let request_id_ref = Some(request_id_str.as_str());
    let scheduled_at_ref = ctx.prepared.scheduled_at.as_deref();
    let pace_per_day = ctx.prepared.pacing.and_then(|p| p.per_day);
    let rate_share = ctx.prepared.pacing.map(|p| p.rate_share.unwrap_or(0.5));
    let pace_plan: Option<Vec<i32>> = match plan.filter(|p| !p.is_empty()) {
        Some(batches) => Some(
            batches
                .iter()
                .map(|&n| i32::try_from(n))
                .collect::<Result<Vec<i32>, _>>()
                .map_err(|_| Failure::internal())?,
        ),
        None => None,
    };
    let ramp_required_cap: Option<i32> = readiness
        .as_ref()
        .and_then(|r| r.required_max_per_day)
        .map(i32::try_from)
        .transpose()
        .map_err(|_| Failure::internal())?;
    let consent_param = consent_json.as_ref().map(Json);
    let moved = tx
        .query(
            &LAUNCH_UPDATE,
            &[
                &workspace,
                &id,
                &review_id,
                &resolved_region,
                &key_id,
                &sender_ref,
                &total_i32,
                &request_id_ref,
                &scheduled_at_ref,
                &pace_per_day,
                &auto_pause,
                &rate_share,
                &pace_plan,
                &ramp_required_cap,
                &consent_param,
            ],
        )
        .await
        .map_err(map_db_error)?;
    if moved.is_empty() {
        return Err(conflict(
            "CAMPAIGN_LOCKED",
            "The campaign changed while it was being sent; fetch it and try again.",
        )
        .into());
    }

    let run_job_id = format!("campaign.run:{id}");
    let run_payload = json!({
        "campaignId": id,
        "requestId": request_id_str,
        "run": new_id("run"),
    });
    let _ = tx
        .query(&QUEUE_RUN, &[&run_job_id, &workspace, &run_payload])
        .await
        .map_err(map_db_error)?;

    let stats_job_id = format!("campaign-stats:{id}");
    let stats_payload = json!({ "campaignId": id });
    let _ = tx
        .query(
            &QUEUE_STATS,
            &[&stats_job_id, &workspace, &stats_payload, &scheduled_at_ref],
        )
        .await
        .map_err(map_db_error)?;

    let response = build_queued_response(
        id,
        audience.queued,
        scheduled_at_ref,
        audience.risky,
        readiness.as_ref(),
    );
    Ok(response)
}

async fn claimed_launch_tx(tx: &mut WriteTx<'_>, ctx: &LaunchCtx<'_>) -> Result<Value, TxStop> {
    let workspace = ctx.key.row.workspace_id.as_str();
    let scope = ctx
        .prepared
        .idempotency
        .as_ref()
        .map(|keyed| IdempotencyScope {
            workspace_id: workspace,
            actor_key_id: &ctx.key.id,
            path: ctx.path,
            key: &keyed.key,
        });
    if let (Some(scope), Some(keyed)) = (&scope, &ctx.prepared.idempotency)
        && let ClaimOutcome::Replayed(_) = claim_idempotency(tx, scope, &keyed.hash).await?
    {
        return Err(raced().into());
    }
    let response = launch_tx(tx, ctx).await?;
    if let Some(scope) = &scope {
        complete_direct_idempotency(tx, scope, &response).await?;
    }
    Ok(response)
}

/// Runs the authenticated, charged request: pre-tx checks, post-auth out-of-transaction HTML
/// rendering/screening, then the launch transaction (with at most one out-of-transaction recompute
/// retry on a concurrent draft or postal-address change).
#[allow(clippy::too_many_arguments)]
async fn run_launch(
    db: &Database,
    settings: &Owned,
    hs: &HostedSendConfig,
    policy_base: &Map<String, Value>,
    public_url: &str,
    shared: &SharedState,
    key: &AuthenticatedKey,
    path: &str,
    prepared: &Prepared,
    audit: &AuditMeta,
    started: Instant,
) -> ExtendedSent {
    let workspace = key.row.workspace_id.as_str();
    if let Err(failure) =
        auth::require_unrestricted(&key.row, CAMPAIGN_AREA, &SEND_EMAIL_ON_WORKSPACE)
    {
        return answered_failure(Some(workspace.to_owned()), started, failure);
    }
    match db.query(&REGION_SETTINGS, &[&workspace]).await {
        Ok(rows) if rows.is_empty() => {
            return answered_failure(
                Some(workspace.to_owned()),
                started,
                region_settings_missing(),
            );
        }
        Ok(_) => {}
        Err(failure) => return answered_failure(Some(workspace.to_owned()), started, failure),
    }
    if let Err(failure) = auth::require_send(&key.row, &SEND_EMAIL_ON) {
        return answered_failure(Some(workspace.to_owned()), started, failure);
    }

    let screen_budget = SendScreenBudget::single(workspace);
    let mut precomputed = match prefetch_candidate(db, settings, key, path, prepared).await {
        Some((raw_draft, postal_address)) => {
            match precompute_with_overrides(
                db,
                hs,
                shared,
                &screen_budget,
                workspace,
                public_url,
                raw_draft,
                postal_address,
            )
            .await
            {
                Ok(pre) => pre,
                Err(failure) => {
                    return answered_failure(Some(workspace.to_owned()), started, failure);
                }
            }
        }
        None => None,
    };

    for attempt in 0..2_u8 {
        let (mut conn, deadline) = match begin_tx_with_timeout(db, LAUNCH_DEADLINE).await {
            Ok(pair) => pair,
            Err(failure) => return answered_failure(Some(workspace.to_owned()), started, failure),
        };
        let mut tx = match conn.transaction(deadline).await {
            Ok(tx) => tx,
            Err(failure) => return answered_failure(Some(workspace.to_owned()), started, failure),
        };
        let ctx = LaunchCtx {
            settings,
            policy_base,
            public_url,
            key,
            path,
            prepared,
            audit,
            started,
            precomputed: precomputed.as_ref(),
        };
        match claimed_launch_tx(&mut tx, &ctx).await {
            Ok(response) => {
                let body = match serde_json::to_string(&response) {
                    Ok(body) => body,
                    Err(_) => {
                        if tx.rollback().await {
                            conn.recycle();
                        }
                        return answered_failure(
                            Some(workspace.to_owned()),
                            started,
                            Failure::internal(),
                        );
                    }
                };
                match tx.commit_send().await {
                    Ok(()) => {
                        conn.recycle();
                        return answered_accepted(workspace.to_owned(), started, body);
                    }
                    Err(failure) => {
                        return answered_failure(Some(workspace.to_owned()), started, failure);
                    }
                }
            }
            Err(TxStop::Failure(failure)) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                return answered_failure(Some(workspace.to_owned()), started, failure);
            }
            Err(TxStop::Outcome(outcome)) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                return ExtendedSent::Answered {
                    outcome,
                    wake_keys: Vec::new(),
                    wake_header: None,
                    job_wake: 0,
                };
            }
            Err(TxStop::NeedPrecompute {
                raw_draft,
                postal_address,
            }) => {
                if tx.rollback().await {
                    conn.recycle();
                } else {
                    drop(conn);
                }
                if attempt == 1 {
                    return answered_failure(Some(workspace.to_owned()), started, raced());
                }
                precomputed = match precompute_with_overrides(
                    db,
                    hs,
                    shared,
                    &screen_budget,
                    workspace,
                    public_url,
                    raw_draft,
                    postal_address,
                )
                .await
                {
                    Ok(pre) => pre,
                    Err(failure) => {
                        return answered_failure(Some(workspace.to_owned()), started, failure);
                    }
                };
            }
        }
    }
    answered_failure(Some(workspace.to_owned()), started, raced())
}

fn answered_failure(workspace: Option<String>, started: Instant, failure: Failure) -> ExtendedSent {
    ExtendedSent::Answered {
        outcome: Box::new(Outcome {
            workspace,
            timing: started.elapsed(),
            etag: None,
            status: None,
            content_type: None,
            headers: Vec::new(),
            lease: None,
            result: Err(failure),
        }),
        wake_keys: Vec::new(),
        wake_header: None,
        job_wake: 0,
    }
}

fn answered_accepted(workspace: String, started: Instant, body: String) -> ExtendedSent {
    ExtendedSent::Answered {
        outcome: Box::new(Outcome {
            workspace: Some(workspace),
            timing: started.elapsed(),
            etag: None,
            status: None,
            content_type: None,
            headers: Vec::new(),
            lease: None,
            result: Ok(body),
        }),
        wake_keys: Vec::new(),
        wake_header: None,
        job_wake: LAUNCH_JOB_WAKE,
    }
}

/// Executes a validated campaign send/schedule request. Returns [`ExtendedSent::Unowned`] uncharged
/// whenever installation settings are incomplete or `GATE` excludes the request before charging.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    path: &str,
    prepared: Prepared,
    audit: &AuditMeta,
) -> ExtendedSent {
    let Some(hs) = settings.hosted_send.as_ref() else {
        return ExtendedSent::Unowned;
    };
    let Some(public_url) = settings.public_url.as_deref() else {
        return ExtendedSent::Unowned;
    };
    let Some(policy_base) = hosted_direct::admission_policy_base(settings) else {
        return ExtendedSent::Unowned;
    };
    let started = Instant::now();
    let idempotency_key = prepared
        .idempotency
        .as_ref()
        .map(|keyed| keyed.key.as_str());
    let builtin = settings.builtin_domain.as_deref();
    let gate: [&(dyn ToSql + Sync); 4] = [&path, &idempotency_key, &prepared.campaign_id, &builtin];
    let key = match authenticate_gated(db, settings, key_hash, &GATE, &gate).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return ExtendedSent::Unowned,
        AuthResult::Refused(failure) => return answered_failure(None, started, failure),
    };
    run_launch(
        db,
        settings,
        hs,
        &policy_base,
        public_url,
        shared,
        &key,
        path,
        &prepared,
        audit,
        started,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn hosted_settings(extra: &[(&str, &str)]) -> Owned {
        let mut vars: Vec<(&str, &str)> = vec![
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:9"),
            ("DATABASE_URL", "postgres://api@127.0.0.1:5432/nightmail"),
            ("MULTI_TENANT", "true"),
            ("ENABLE_LIVE_SES", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            (
                "AWS_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
            ("JEVF_API_KEY", "jevf-secret-primary-123"),
            ("NIGHTMAIL_RS_HOSTED_SENDS", "on"),
            ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "on"),
        ];
        vars.retain(|(k, _)| !extra.iter().any(|(ek, _)| ek == k));
        vars.extend_from_slice(extra);
        Config::load(|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).into())
        })
        .unwrap()
        .owned
        .unwrap()
    }

    fn prepared(kind: Kind, body: &str, key: Option<&str>) -> Option<Prepared> {
        prepare(
            kind,
            "cmp_1".to_owned(),
            body.as_bytes(),
            key,
            &hosted_settings(&[]),
        )
    }

    fn hash(kind: Kind, body: &str) -> String {
        prepared(kind, body, Some("launch-1"))
            .unwrap()
            .idempotency
            .unwrap()
            .hash
    }

    fn campaign(state: &str, expanded: i64) -> Campaign {
        Campaign {
            revision: 3,
            state: state.to_owned(),
            expanded,
            archived: false,
            reviewable: true,
            no_html: true,
            no_sender: false,
            no_subject: false,
            no_list: false,
        }
    }

    fn sample_raw_draft() -> Value {
        json!({
            "name": "Spring update",
            "from": "news@example.com",
            "subject": "Hello world",
            "region": "us-east-1",
            "audience": { "listId": "lst_1" },
            "html": "<p>Welcome to our update.</p>",
            "tracking": true,
            "replyTo": [],
            "attachments": [],
        })
    }

    #[test]
    fn prepare_reads_a_send_and_a_schedule() {
        let send = prepared(Kind::Send, r#"{"revision":3}"#, None).unwrap();
        assert_eq!(send.campaign_id, "cmp_1");
        assert_eq!(send.revision, 3);
        assert_eq!(send.scheduled_at, None);
        assert_eq!(send.scheduled_ms, None);
        assert_eq!(send.pacing, None);
        assert_eq!(send.consent_source, None);
        assert!(!send.confirm_required_notice);
        assert!(send.idempotency.is_none());

        let body = r#"{"revision":7,"scheduledAt":"2030-01-02T03:04:05Z"}"#;
        let schedule = prepared(Kind::Schedule, body, Some("launch-1")).unwrap();
        assert_eq!(schedule.revision, 7);
        assert_eq!(
            schedule.scheduled_at.as_deref(),
            Some("2030-01-02T03:04:05Z")
        );
        assert_eq!(
            schedule.scheduled_ms,
            clock::ms_from_iso("2030-01-02T03:04:05Z")
        );
        assert_eq!(schedule.idempotency.unwrap().key, "launch-1");
        let millis = r#"{"revision":7,"scheduledAt":"2030-01-02T03:04:05.250Z"}"#;
        let schedule_ms = prepared(Kind::Schedule, millis, None).unwrap();
        assert_eq!(
            schedule_ms.scheduled_at.as_deref(),
            Some("2030-01-02T03:04:05.250Z")
        );
    }

    #[test]
    fn prepare_leaves_other_shapes_to_typescript() {
        for body in [
            "",
            "[]",
            "null",
            "{}",
            r#"{"revision":0}"#,
            r#"{"revision":-1}"#,
            r#"{"revision":1.0}"#,
            r#"{"revision":1e0}"#,
            r#"{"revision":"3"}"#,
            r#"{"revision":9007199254740993}"#,
            r#"{"revision":3,"extra":true}"#,
            r#"{"revision":3,"senderId":"snd_1"}"#,
            r#"{"revision":3,"scheduledAt":"2030-01-02T03:04:05Z"}"#,
            r#"{"revision":3,"pacing":null}"#,
            r#"{"revision":3,"pacing":{"perDay":99}}"#,
            r#"{"revision":3,"pacing":{"perDay":10000001}}"#,
            r#"{"revision":3,"pacing":{"perDay":500,"plan":"recommended"}}"#,
            r#"{"revision":3,"pacing":{"plan":"fast"}}"#,
            r#"{"revision":3,"pacing":{"autoPause":"yes"}}"#,
            r#"{"revision":3,"pacing":{"rateShare":0.04}}"#,
            r#"{"revision":3,"pacing":{"rateShare":1.5}}"#,
            r#"{"revision":3,"pacing":{"speed":1}}"#,
            r#"{"revision":3,"consent":{"confirmed":false,"source":"Signed up at checkout"}}"#,
            r#"{"revision":3,"consent":{"confirmed":true,"source":"  short  "}}"#,
            r#"{"revision":3,"consent":{"confirmed":true}}"#,
            r#"{"revision":3,"consent":{"confirmed":true,"source":"Signed up at checkout","by":"me"}}"#,
            r#"{"revision":3,"consent":{"confirmed":true,"source":"Signed up\u0085at checkout"}}"#,
            r#"{"revision":3,"confirmRequiredNotice":false}"#,
            r#"{"revision":3,"consent":{"confirmed":true,"source":"Signed up \u0000 at checkout"}}"#,
            r#"{"revision":3} x"#,
            "\u{feff}{\"revision\":3}",
        ] {
            assert!(prepared(Kind::Send, body, None).is_none(), "{body}");
        }
        for body in [
            r#"{"revision":3}"#,
            r#"{"revision":3,"scheduledAt":"2030-01-02T03:04:05+01:00"}"#,
            r#"{"revision":3,"scheduledAt":"2030-01-02T03:04Z"}"#,
            r#"{"revision":3,"scheduledAt":"2030-02-30T03:04:05Z"}"#,
            r#"{"revision":3,"scheduledAt":1893553445000}"#,
        ] {
            assert!(prepared(Kind::Schedule, body, None).is_none(), "{body}");
        }
        let long = format!(
            r#"{{"revision":3,"consent":{{"confirmed":true,"source":"{}"}}}}"#,
            "a".repeat(501)
        );
        assert!(prepared(Kind::Send, &long, None).is_none());
        assert!(prepared(Kind::Send, r#"{"revision":3}"#, Some("has space")).is_none());
        assert!(prepared(Kind::Send, r#"{"revision":3}"#, Some("")).is_none());
    }

    #[test]
    fn prepare_accepts_every_field_of_the_schema() {
        let body = r#"{"revision":3,"pacing":{"perDay":null,"autoPause":false,"rateShare":0.25},
            "consent":{"confirmed":true,"source":"  Signed up at checkout since 2023  "},"confirmRequiredNotice":true}"#;
        let p = prepared(Kind::Send, body, Some("launch-1")).unwrap();
        assert_eq!(
            p.pacing,
            Some(PacingInput {
                per_day: None,
                auto_pause: false,
                rate_share: Some(0.25),
                recommended: false,
            })
        );
        assert_eq!(
            p.consent_source.as_deref(),
            Some("Signed up at checkout since 2023")
        );
        assert!(p.confirm_required_notice);

        let planned =
            r#"{"revision":3,"pacing":{"plan":"recommended","perDay":null,"rateShare":1}}"#;
        let pp = prepared(Kind::Send, planned, None).unwrap();
        assert_eq!(
            pp.pacing,
            Some(PacingInput {
                per_day: None,
                auto_pause: true,
                rate_share: Some(1.0),
                recommended: true,
            })
        );
    }

    #[test]
    fn the_request_hash_is_of_what_zod_parses() {
        assert_eq!(
            hash(Kind::Send, r#"{"revision":3,"pacing":{"perDay":500}}"#),
            auth::digest(r#"{"pacing":{"autoPause":true,"perDay":500},"revision":3}"#)
        );
        assert_eq!(
            hash(Kind::Send, r#"{"pacing":{},"revision":3}"#),
            hash(Kind::Send, r#"{"revision":3,"pacing":{"autoPause":true}}"#)
        );
        assert_eq!(
            hash(
                Kind::Send,
                r#"{"revision":3,"consent":{"confirmed":true,"source":"  Signed up at checkout \n"}}"#
            ),
            auth::digest(
                r#"{"consent":{"confirmed":true,"source":"Signed up at checkout"},"revision":3}"#
            )
        );
        assert_eq!(
            hash(
                Kind::Schedule,
                r#"{"scheduledAt":"2030-01-02T03:04:05Z","revision":3,"confirmRequiredNotice":true}"#
            ),
            auth::digest(
                r#"{"confirmRequiredNotice":true,"revision":3,"scheduledAt":"2030-01-02T03:04:05Z"}"#
            )
        );
        assert_ne!(
            hash(Kind::Send, r#"{"revision":3}"#),
            hash(Kind::Send, r#"{"revision":4}"#)
        );
    }

    #[test]
    fn an_ambiguous_link_configuration_is_not_prepared() {
        let mut settings = hosted_settings(&[]);
        let body = br#"{"revision":3}"#;
        assert!(prepare(Kind::Send, "cmp_1".to_owned(), body, None, &settings).is_some());
        settings.r4_config_ambiguous = true;
        assert!(prepare(Kind::Send, "cmp_1".to_owned(), body, None, &settings).is_none());
    }

    #[test]
    fn a_schedule_is_after_now_and_within_a_year() {
        let now = 1_900_000_000_000_i64;
        assert!(schedule_refusal(None, now).is_none());
        assert!(schedule_refusal(Some(now + 1), now).is_none());
        assert!(schedule_refusal(Some(now + SCHEDULE_HORIZON_MS), now).is_none());
        for at in [now, now - 1, now + SCHEDULE_HORIZON_MS + 1] {
            let failure = schedule_refusal(Some(at), now).unwrap();
            assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(failure.code, "INVALID_SCHEDULE");
            assert_eq!(
                failure.message,
                "Schedule between now and one year from now."
            );
            assert_eq!(failure.field, None);
            assert!(!failure.retryable);
        }
    }

    #[test]
    fn editable_refuses_in_typescripts_order() {
        assert!(editable(&campaign("draft", 0), 3).is_ok());
        assert!(editable(&campaign("failed", 0), 3).is_ok());

        let mut archived = campaign("sending", 10);
        archived.archived = true;
        let failure = editable(&archived, 2).unwrap_err();
        assert_eq!(failure.status, StatusCode::CONFLICT);
        assert_eq!(failure.code, "CAMPAIGN_ARCHIVED");

        let failure = editable(&campaign("sending", 10), 2).unwrap_err();
        assert_eq!(failure.code, "STALE_CAMPAIGN_REVISION");

        let failure = editable(&campaign("failed", 5), 3).unwrap_err();
        assert_eq!(failure.code, "CAMPAIGN_LOCKED");
        assert!(!failure.retryable);
        for state in [
            "preparing",
            "scheduled",
            "sending",
            "paused",
            "done",
            "canceled",
        ] {
            let failure = editable(&campaign(state, 0), 3).unwrap_err();
            assert_eq!(failure.code, "CAMPAIGN_LOCKED", "{state}");
        }
    }

    #[test]
    fn a_held_launch_lock_is_a_retryable_conflict_without_retry_after() {
        let failure = launching();
        assert_eq!(failure.status, StatusCode::CONFLICT);
        assert_eq!(failure.code, "CAMPAIGN_LOCKED");
        assert!(failure.retryable);
        assert_eq!(failure.retry_after, None);
    }

    #[test]
    fn an_incomplete_draft_names_its_fields_in_the_schemas_order() {
        let named = |no_sender, no_subject, no_list, no_html| {
            let mut draft = campaign("draft", 0);
            draft.no_sender = no_sender;
            draft.no_subject = no_subject;
            draft.no_list = no_list;
            draft.no_html = no_html;
            incomplete(&draft)
        };
        assert_eq!(
            named(true, true, true, true).unwrap().field,
            Some("from, subject, audience.listId")
        );
        assert_eq!(
            named(false, false, false, true).unwrap().field,
            Some("html")
        );
        assert_eq!(
            named(true, false, false, true).unwrap().field,
            Some("from, html")
        );
        assert_eq!(
            named(false, true, false, true).unwrap().field,
            Some("subject, html")
        );
        assert_eq!(
            named(true, true, false, true).unwrap().field,
            Some("from, subject, html")
        );
        assert_eq!(
            named(false, false, true, true).unwrap().field,
            Some("audience.listId")
        );
        assert_eq!(
            named(true, false, true, true).unwrap().field,
            Some("from, audience.listId")
        );
        assert_eq!(
            named(false, true, true, true).unwrap().field,
            Some("subject, audience.listId")
        );

        // Non-blank HTML: complete returns None, missing base fields never name html.
        assert!(named(false, false, false, false).is_none());
        assert_eq!(
            named(true, false, false, false).unwrap().field,
            Some("from")
        );
        assert_eq!(
            named(false, true, false, false).unwrap().field,
            Some("subject")
        );
        assert_eq!(
            named(true, true, false, false).unwrap().field,
            Some("from, subject")
        );
        assert_eq!(
            named(false, false, true, false).unwrap().field,
            Some("audience.listId")
        );
        assert_eq!(
            named(true, false, true, false).unwrap().field,
            Some("from, audience.listId")
        );
        assert_eq!(
            named(false, true, true, false).unwrap().field,
            Some("subject, audience.listId")
        );
        assert_eq!(
            named(true, true, true, false).unwrap().field,
            Some("from, subject, audience.listId")
        );
    }

    #[test]
    fn refusal_messages_match_typescript_contracts() {
        assert_eq!(raced().status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(raced().code, "DATABASE_CONFLICT");
        assert_eq!(raced().retry_after, Some("1"));

        let no_postal = postal_address_required();
        assert_eq!(no_postal.code, "POSTAL_ADDRESS_REQUIRED");
        assert_eq!(no_postal.field, Some("postalAddress"));

        let notice_off = required_notices_off();
        assert_eq!(notice_off.status, StatusCode::FORBIDDEN);
        assert_eq!(notice_off.code, "REQUIRED_NOTICES_OFF");
        assert_eq!(notice_off.field, Some("requiredNotice"));

        let notice_unconf = required_notice_unconfirmed();
        assert_eq!(notice_unconf.code, "REQUIRED_NOTICE_UNCONFIRMED");
        assert_eq!(notice_unconf.field, Some("confirmRequiredNotice"));

        let bad_topic = topic_not_found("top_9");
        assert_eq!(bad_topic.code, "TOPIC_NOT_FOUND");
        assert_eq!(bad_topic.field, Some("topicId"));
        assert_eq!(
            bad_topic.message,
            "Topic top_9 was not found or is archived."
        );

        assert_eq!(
            empty_audience(false, 0).message,
            "This campaign has no eligible subscribed recipients."
        );
        assert_eq!(
            empty_audience(false, 1).message,
            "This campaign has no eligible subscribed recipients. 1 risky address is skipped: see Audience."
        );
        assert_eq!(
            empty_audience(true, 1234).message,
            "This campaign has no recipients who can receive email. 1,234 risky addresses are skipped: see Audience."
        );

        let paused = links_paused("example.com");
        assert_eq!(paused.status, StatusCode::CONFLICT);
        assert_eq!(paused.code, "LINK_RECORD_REQUIRED");
        assert_eq!(paused.field, Some("from"));
        assert!(paused.message.contains("paused"));

        assert!(
            link_host_waiting("example.com", true)
                .message
                .contains("at capacity")
        );
        assert!(
            link_host_waiting("example.com", false)
                .message
                .contains("certificate")
        );
        assert!(
            link_record_required("cname.nightmailedge.com", "example.com")
                .message
                .contains("links.example.com")
        );
        assert!(own_origin("https://nightmail.dev", "example.com").is_err());
        assert!(own_origin("https://bane.mx", "example.com").is_err());
        assert_eq!(
            own_origin("https://mail.custom.test/", "example.com").unwrap(),
            "https://mail.custom.test"
        );
    }

    #[test]
    fn precompute_renders_canonical_html_rejects_placeholder_links_and_measures_oversize() {
        let mut raw = sample_raw_draft();
        raw["previewText"] = json!("Short <preview>");
        let draft = ReadyDraft::from_value(&raw).unwrap();
        let pre = precompute_draft(
            raw.clone(),
            &draft,
            Some("123 Main St\nAustin, TX".to_owned()),
            "https://nightmail.dev",
            true,
            131_072,
        );
        let PrecomputedRender::Ok { rendered, oversize } = pre.render else {
            panic!("expected valid render");
        };
        assert!(rendered.html.contains("Welcome to our update."));
        assert!(rendered.html.contains("<title>Hello world</title>"));
        assert_eq!(rendered.text.as_deref(), Some("Welcome to our update."));
        assert!(oversize.is_none());

        // Tiny limit flags oversize when screened, and is skipped when screened = false.
        let pre_big = precompute_draft(
            raw.clone(),
            &draft,
            Some("123 Main St".to_owned()),
            "https://nightmail.dev",
            true,
            10,
        );
        assert!(matches!(
            pre_big.render,
            PrecomputedRender::Ok {
                oversize: Some(ScreenRefusal::TooLarge { .. }),
                ..
            }
        ));
        let pre_bypass = precompute_draft(
            raw.clone(),
            &draft,
            Some("123 Main St".to_owned()),
            "https://nightmail.dev",
            false,
            10,
        );
        assert!(matches!(
            pre_bypass.render,
            PrecomputedRender::Ok { oversize: None, .. }
        ));

        // Complete validation rejects href="#".
        raw["html"] = json!("<p><a href=\"#\">Click</a></p>");
        let bad_draft = ReadyDraft::from_value(&raw).unwrap();
        let pre_bad = precompute_draft(
            raw,
            &bad_draft,
            Some("123 Main St".to_owned()),
            "https://nightmail.dev",
            true,
            131_072,
        );
        let PrecomputedRender::Invalid(err) = pre_bad.render else {
            panic!("expected invalid block html");
        };
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err.code, "CAMPAIGN_CONTENT_INVALID");
        assert_eq!(err.field, Some("html"));
    }

    #[test]
    fn reviewed_draft_and_content_hash_match_canonical_contract() {
        let mut raw = sample_raw_draft();
        raw["previewText"] = json!("Peek");
        let binding = json!({
            "domain": "example.com",
            "connection": "conn_1",
            "generation": 2,
            "account": "123456789012",
            "topic": null
        });
        let reviewed = build_reviewed_draft(
            &raw,
            "eu-west-1",
            Some(&binding),
            "1 Main St",
            Some("https://links.example.com"),
        )
        .unwrap();
        assert_eq!(reviewed["previewMerged"], json!(true));
        assert_eq!(reviewed["region"], json!("eu-west-1"));
        assert_eq!(reviewed["binding"], binding);
        assert_eq!(reviewed["postalAddress"], json!("1 Main St"));
        assert_eq!(reviewed["linkOrigin"], json!("https://links.example.com"));

        // When rendered.text is None, canonical hash keeps "text":null while DB JSON omits it.
        let rendered = RenderedCampaign {
            html: "<p></p>".to_owned(),
            text: None,
        };
        assert!(rendered_for_db(&rendered).get("text").is_none());
        let expected = auth::digest(
            &canonical_json(&json!({
                "version": 2,
                "draft": reviewed,
                "rendered": { "html": "<p></p>", "text": null }
            }))
            .unwrap(),
        );
        assert_eq!(
            compute_content_hash(&reviewed, &rendered).unwrap(),
            expected
        );

        // Empty previewText does not set previewMerged; null binding preserves draft.region.
        raw["previewText"] = json!("");
        let reviewed_plain =
            build_reviewed_draft(&raw, "eu-west-1", None, "1 Main St", None).unwrap();
        assert!(reviewed_plain.get("previewMerged").is_none());
        assert!(reviewed_plain.get("binding").is_none());
        assert!(reviewed_plain.get("linkOrigin").is_none());
        assert_eq!(reviewed_plain["region"], json!("us-east-1"));
    }

    #[test]
    fn send_and_schedule_queued_responses_and_job_wake() {
        let risky = RiskBreakdown {
            invalid: 1,
            disposable: 2,
            ..RiskBreakdown::default()
        };
        let send_resp = build_queued_response("cmp_1", 42, None, Some(risky), None);
        assert_eq!(send_resp["id"], "cmp_1");
        assert_eq!(send_resp["state"], "preparing");
        assert_eq!(send_resp["queued"], 42);
        assert_eq!(send_resp["scheduledAt"], Value::Null);
        assert_eq!(send_resp["simulated"], false);
        assert_eq!(send_resp["risky"]["total"], 3);
        assert_eq!(send_resp["risky"]["byReason"]["disposable"], 2);
        assert_eq!(send_resp["readiness"], Value::Null);

        let sched_resp =
            build_queued_response("cmp_2", 100, Some("2030-01-02T03:04:05Z"), None, None);
        assert_eq!(sched_resp["scheduledAt"], "2030-01-02T03:04:05Z");
        assert_eq!(sched_resp["risky"], Value::Null);

        let accepted = answered_accepted(
            "ws_1".to_owned(),
            Instant::now(),
            serde_json::to_string(&send_resp).unwrap(),
        );
        let ExtendedSent::Answered {
            outcome,
            wake_keys,
            wake_header,
            job_wake,
        } = accepted
        else {
            panic!("expected accepted outcome");
        };
        assert_eq!(outcome.workspace.as_deref(), Some("ws_1"));
        assert!(outcome.result.is_ok());
        assert!(wake_keys.is_empty());
        assert_eq!(wake_header, None);
        assert_eq!(job_wake, 12);
    }

    #[test]
    fn readiness_judging_and_formatting_match_standing_model() {
        assert_eq!(ramp_plan(5_000, 0), vec![5_000]);
        assert_eq!(ramp_plan(60_000, 0), vec![10_000, 40_000, 10_000]);
        assert_eq!(ramp_plan(60_000, 30_000), vec![60_000]);

        let small = judge_readiness(ReadinessInput {
            recipients: 2_000,
            domain_age_days: Some(2),
            dmarc_ok: Some(false),
            largest_send: 0,
            largest_clean_send: 0,
            accepted: 0,
            bounced: 0,
            complained: 0,
            enforced: true,
        });
        assert_eq!(small.verdict, "ready");
        assert_eq!(small.required_by, None);
        assert_eq!(small.reasons, vec!["NEW_DOMAIN", "NO_HISTORY", "NO_DMARC"]);

        let req_new = judge_readiness(ReadinessInput {
            recipients: 60_000,
            domain_age_days: Some(5),
            dmarc_ok: Some(true),
            largest_send: 5_000,
            largest_clean_send: 5_000,
            accepted: 5_000,
            bounced: 0,
            complained: 0,
            enforced: true,
        });
        assert_eq!(req_new.verdict, "ramp_required");
        assert_eq!(req_new.required_by, Some("NEW_DOMAIN"));
        assert_eq!(req_new.plan, vec![10_000, 40_000, 10_000]);

        let req_jump = judge_readiness(ReadinessInput {
            recipients: 60_000,
            domain_age_days: Some(120),
            dmarc_ok: Some(true),
            largest_send: 500,
            largest_clean_send: 500,
            accepted: 500,
            bounced: 0,
            complained: 0,
            enforced: true,
        });
        assert_eq!(req_jump.verdict, "ramp_required");
        assert_eq!(req_jump.required_by, Some("SIZE_JUMP"));

        // Clean send covering first day stays ramp_recommended.
        let covered = judge_readiness(ReadinessInput {
            recipients: 60_000,
            domain_age_days: Some(5),
            dmarc_ok: Some(true),
            largest_send: 30_000,
            largest_clean_send: 30_000,
            accepted: 30_000,
            bounced: 0,
            complained: 0,
            enforced: true,
        });
        assert_eq!(covered.verdict, "ramp_recommended");
        assert_eq!(covered.required_by, None);

        // Numeric formatting matches ECMAScript JSON.stringify & toFixed.
        assert_eq!(json_f64(0.0).to_string(), "0");
        assert_eq!(json_f64(12.0).to_string(), "12");
        assert_eq!(json_f64(12.5).to_string(), "12.5");
        assert_eq!(format_share(125, 10_000), "1.3%");
        assert_eq!(format_share(205, 10_000), "2.0%");
        assert_eq!(format_share(150, 1_000), "15%");
    }

    #[test]
    fn registrable_root_excludes_shared_platforms_and_suffixes() {
        assert_eq!(
            registrable_root(Some("news.example.com")).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_root(Some("A.B.CO.UK.")).as_deref(),
            Some("b.co.uk")
        );
        assert_eq!(registrable_root(Some("user.github.io")), None);
        assert_eq!(registrable_root(Some("blog.wordpress.com")), None);
        assert_eq!(registrable_root(Some("shop.myshopify.com")), None);
        assert_eq!(registrable_root(Some("co.uk")), None);
        assert_eq!(registrable_root(Some("1.2.3.4")), None);
        assert_eq!(registrable_root(Some("localhost")), None);
    }

    #[test]
    fn shadow_billing_predicate_matches_admission() {
        let mut d = Map::new();
        d.insert(
            "billing".into(),
            json!({
                "ok": false,
                "enforced": false,
                "mode": "prepaid",
                "enforcement": "shadow",
                "requiredUc": "500",
                "availableUc": "100"
            }),
        );
        assert_eq!(
            shadow_billing_entry(&d),
            Some((Some("500".into()), Some("100".into())))
        );
        d["billing"]["enforced"] = json!(true);
        assert_eq!(shadow_billing_entry(&d), None);
    }

    #[test]
    fn gate_enforces_post_auth_ordering_and_uncharged_exclusions() {
        let sql = GATE.sql;
        assert_eq!(GATE.params.len(), 7);
        assert!(sql.contains(
            "NOT credential.ended AND credential.sender_id IS NULL AND credential.grant_id IS NULL"
        ));
        assert!(sql.contains("pc.kind <> 'shared'"));
        assert!(sql.contains("sending_idempotency"));
        assert!(sql.contains("idempotency_admits"));
        assert!(sql.contains("builtin_domains"));
        assert!(sql.contains("octet_length(c.draft->>'html') > 65536"));
        assert!(sql.contains("length(replace(c.draft->>'html', '<', '')) > 256"));
        assert!(sql.contains("position('{{' in c.draft->>'html') = 0"));
        assert!(sql.contains("position('{{' in coalesce(c.draft->>'subject', '')) = 0"));
        assert!(sql.contains("position('{{' in coalesce(c.draft->>'previewText', '')) = 0"));
        assert!(sql.contains("octet_length(w.postal_address)"));
        // Size/tag guard precedes regex scanning inside CASE WHEN.
        let size_pos = sql.find("octet_length(c.draft->>'html') > 65536").unwrap();
        let regex_pos = sql.find("xmlns").unwrap();
        assert!(size_pos < regex_pos);
        // Credential checks precede draft inspection.
        let cred_pos = sql.find("NOT credential.ended").unwrap();
        let camp_pos = sql.find("FROM sending_campaigns").unwrap();
        assert!(cred_pos < camp_pos);
        // CAMPAIGN also guards against mid-flight BYO transition.
        assert!(CAMPAIGN.sql.contains("has_ready_byo"));
        assert!(CAMPAIGN_FOR_UPDATE.sql.contains("has_ready_byo"));
    }

    #[test]
    fn a_refusal_wakes_nothing() {
        let sent = answered_failure(Some("ws_1".to_owned()), Instant::now(), launching());
        let ExtendedSent::Answered {
            outcome,
            wake_keys,
            wake_header,
            job_wake,
        } = sent
        else {
            panic!("a refusal is answered here");
        };
        assert_eq!(outcome.workspace.as_deref(), Some("ws_1"));
        assert_eq!(outcome.result.unwrap_err().code, "CAMPAIGN_LOCKED");
        assert!(wake_keys.is_empty());
        assert_eq!(wake_header, None);
        assert_eq!(job_wake, 0);
    }

    #[test]
    fn statements_carry_the_modules_prefix_once_each() {
        let all = statements();
        assert_eq!(all.len(), 43);
        let mut names: Vec<&str> = all.iter().map(|statement| statement.name).collect();
        assert!(names.iter().all(|name| name.starts_with("send_r8b_camp_")));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 43);
    }
}
