//! Hosted campaign launch (`POST /v1/campaigns/{id}/send`, `POST /v1/campaigns/{id}/schedule`;
//! `api/src/campaigns/routes.ts:244-254`, `api/src/campaigns/launch.ts:97-226`).
//!
//! Gated behind `NIGHTMAIL_RS_HOSTED_SENDS=on` and `NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on`.
//! SQL statement prefix: `send_r8b_camp_`.
//!
//! A launch freezes the draft's rendered block HTML into its review (`renderCampaignContent`,
//! `campaignCopy`), and `readyCampaign` refuses a draft without HTML before anything else is read
//! for it. A draft with HTML therefore stays TypeScript's, and what is answered here is every
//! launch that ends before the review: one refused by the key's scope or permission, by its
//! Idempotency-Key, by its schedule, or by the campaign itself (missing, archived, at another
//! revision, already launched, being launched by another request, or not complete enough to
//! review). Each of those rolls its transaction back, which also releases an Idempotency-Key it
//! claimed, exactly as `idempotent()` does when its work throws; nothing here commits a write.
//!
//! What stays TypeScript's is decided with the key, before it is charged (`GATE`):
//! - a body Zod would refuse or that names `senderId`, and numbers `JSON.parse` may read otherwise;
//! - a workspace sending through its own AWS account, and a key made for a sender or an approval;
//! - an Idempotency-Key that already holds a result (its replay is a `CampaignQueued` to re-parse),
//!   or that another request holds right now;
//! - a campaign whose draft has HTML, attachments, a segmented or prioritised audience, a From
//!   address on the built-in domain, an unsubscribe page, or any field this module cannot judge
//!   as `CampaignReady` does (see `reviewable_draft!`).
//!
//! A campaign that becomes one of those between the key's statement and the launch transaction
//! is rolled back and answered 503 DATABASE_CONFLICT, to retry: once a key is charged the request
//! is never handed back.

use std::convert::Infallible;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::types::{ToSql, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, WriteTx, column};
use crate::emails::Outcome;
use crate::reads::workspace_identity::region_settings_missing;
use crate::reads::{SharedState, not_found};
use crate::respond::{Failure, SEND_EMAIL_ON, SEND_EMAIL_ON_WORKSPACE};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, ClaimOutcome, IdempotencyScope, authenticate_gated,
    begin_tx_with_timeout, claim_idempotency, is_iso_datetime_z, js_len, js_trim, map_db_error,
    request_hash, valid_idempotency_key, value_has_nul,
};

use super::ExtendedSent;

/// How long a launch transaction may run (the edge's `campaignLaunchTimeoutMs`).
const LAUNCH_DEADLINE: Duration = Duration::from_secs(30);

/// `Number.MAX_SAFE_INTEGER`: what `z.number().int()` accepts.
const SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// launch.ts: a schedule is at most 365 days ahead.
const SCHEDULE_HORIZON_MS: i64 = 365 * 86_400_000;

/// api/src/standing-model.ts RAMP.consent: the length of a confirmed consent source.
const CONSENT_SOURCE_MIN: usize = 10;
const CONSENT_SOURCE_MAX: usize = 500;

/// api/src/core/errors.ts restrictedArea of every `/v1/campaigns` path.
const CAMPAIGN_AREA: &str = "A campaign\u{2019}s audience and delivery need";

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

/// Opaque validated campaign launch request constructed by [`prepare`].
#[derive(Debug)]
pub(crate) struct Prepared {
    campaign_id: String,
    revision: i64,
    /// `Date.parse(scheduledAt)` of a schedule; nothing for a send.
    scheduled_ms: Option<i64>,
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

/// `Pacing` as Zod parses it (api/src/sending/schemas.ts): `autoPause` takes its default, and the
/// recommended plan and a daily limit exclude each other.
fn pacing(value: &Value) -> Option<Value> {
    let fields = members(value, &["perDay", "autoPause", "rateShare", "plan"])?;
    let mut parsed = Map::new();
    let mut capped = false;
    match fields.get("perDay") {
        None => {}
        Some(Value::Null) => {
            parsed.insert("perDay".to_owned(), Value::Null);
        }
        Some(value) => {
            let cap = safe_integer(value).filter(|cap| (100..=10_000_000).contains(cap))?;
            parsed.insert("perDay".to_owned(), json!(cap));
            capped = true;
        }
    }
    let auto_pause = match fields.get("autoPause") {
        None => true,
        Some(value) => value.as_bool()?,
    };
    parsed.insert("autoPause".to_owned(), Value::Bool(auto_pause));
    if let Some(value) = fields.get("rateShare") {
        value
            .as_f64()
            .filter(|share| (0.05..=1.0).contains(share))?;
        parsed.insert("rateShare".to_owned(), value.clone());
    }
    if let Some(value) = fields.get("plan") {
        if value.as_str() != Some("recommended") || capped {
            return None;
        }
        parsed.insert("plan".to_owned(), value.clone());
    }
    Some(Value::Object(parsed))
}

/// `ConsentConfirmation` as Zod parses it: `source` trimmed. `writes::js_trim` also cuts U+0085, which
/// JavaScript's `trim` keeps, so a source holding one is left to TypeScript.
fn consent(value: &Value) -> Option<Value> {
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
        .then(|| json!({ "confirmed": true, "source": source }))
}

/// What Zod makes of a `CampaignSend` or `CampaignSchedule` body, which is what `idempotent()` hashes.
struct Input {
    parsed: Value,
    revision: i64,
    scheduled_ms: Option<i64>,
}

/// `CampaignSend` / `CampaignSchedule`. `senderId` is on neither list: while senders are off it is
/// the unknown field the route refuses first, and with them on the campaign goes through that sender.
/// `scheduledAt` is a UTC time written to the second or the millisecond; Zod also takes an offset and
/// other precisions, which `Date.parse` is left to read.
fn input(kind: Kind, raw: &Value) -> Option<Input> {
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
    if let Some(value) = fields.get("pacing") {
        parsed.insert("pacing".to_owned(), pacing(value)?);
    }
    if let Some(value) = fields.get("consent") {
        parsed.insert("consent".to_owned(), consent(value)?);
    }
    if let Some(value) = fields.get("confirmRequiredNotice") {
        if value.as_bool() != Some(true) {
            return None;
        }
        parsed.insert("confirmRequiredNotice".to_owned(), Value::Bool(true));
    }
    let scheduled_ms = match kind {
        Kind::Send => None,
        Kind::Schedule => {
            let at = fields.get("scheduledAt")?.as_str()?;
            if !matches!(at.len(), 20 | 24) || !is_iso_datetime_z(at) {
                return None;
            }
            parsed.insert("scheduledAt".to_owned(), json!(at));
            Some(clock::ms_from_iso(at)?)
        }
    };
    Some(Input {
        parsed: Value::Object(parsed),
        revision,
        scheduled_ms,
    })
}

/// Parses and validates a campaign send/schedule body before DB access or admission-guard checks.
/// Returns `None` (uncharged pass-through) when outside the supported canonical shape.
pub(crate) fn prepare(
    kind: Kind,
    campaign_id: String,
    body: &[u8],
    idempotency_key: Option<&str>,
    settings: &Owned,
) -> Option<Prepared> {
    // An installation whose link-host settings this front cannot read as TypeScript does.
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
    let request = input(kind, &raw)?;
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
        scheduled_ms: request.scheduled_ms,
        idempotency,
    })
}

// ---------- statements ----------

/// A lowercase ASCII address, which api/src/sending/outbound-content.ts mailAddress accepts: dot-separated
/// atoms before the `@`, labels of at most 63 characters after it and an alphabetic top-level domain.
macro_rules! plain_address {
    ($text:literal) => {
        concat!(
            "(",
            $text,
            " ~ '^[a-z0-9_+-]+([.][a-z0-9_+-]+)*@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}$' AND length(",
            $text,
            ") <= 254 AND length(split_part(",
            $text,
            ", '@', 1)) <= 64)"
        )
    };
}

/// Whether campaign `c`'s draft is one whose `readyCampaign` answer (api/src/sending/schemas.ts
/// CampaignReady) this module can give: it has no HTML, so the review is refused, and every other
/// field is either valid by a rule narrower than Zod's or missing in the one way that is named
/// (`from` and `subject` empty, `audience` without a list). `$builtin` is the built-in domain or NULL.
///
/// Narrower than Zod on purpose: a name that starts or ends outside visible ASCII, an address with
/// capitals or a punycode top-level domain, a display name outside plain ASCII, `defaults` holding
/// numbers or more than 32 KiB, a segmented or prioritised audience, attachments, an unsubscribe page
/// and HTML of anything but a few spaces are all left to TypeScript. Octets bound UTF-16 lengths from
/// above. Each `CASE` keeps a set-returning read from a value of another type, and a member that is
/// missing where one is required leaves the whole test unknown, which reads as not reviewable.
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
            "::text IS NULL OR right(split_part(c.draft->>'from', '@', 2), length(",
            $builtin,
            "::text) + 1) <> '.' || ",
            $builtin,
            "::text))) ",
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
            "AND (c.draft->'html' IS NULL OR (jsonb_typeof(c.draft->'html') = 'string' ",
            "AND c.draft->>'html' ~ '^ *$' AND octet_length(c.draft->>'html') <= 1024))",
            ") ELSE false END, false)"
        )
    };
}

/// The key's statement. `$4` the request path, `$5` the Idempotency-Key or NULL, `$6` the campaign,
/// `$7` the built-in domain or NULL. Whether the request is answered here, decided before the key is
/// charged, in this order:
/// - a workspace with a ready connection of its own AWS account is TypeScript's;
/// - a key limited to sender domains, then one that may not send, is refused whatever the campaign;
/// - an Idempotency-Key that already holds a result is TypeScript's to replay, and one another request
///   holds right now (`idempotency_admits`) is TypeScript's to answer, uncharged here;
/// - a campaign of this workspace is answered only while its draft is `reviewable_draft!`. One that
///   does not exist is answered (404).
static GATE: Statement = crate::reads::read_statement_gated!(
    "send_r8b_camp_gate",
    crate::reads::auth_params!(Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT),
    concat!(
        "CASE WHEN EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = credential.workspace_id \
         AND pc.state = 'ready' AND pc.kind <> 'shared') THEN false \
         WHEN jsonb_array_length(credential.domains) > 0 THEN true \
         WHEN NOT (credential.permissions ?| ARRAY['manage','send']) THEN true \
         WHEN $5::text IS NOT NULL AND EXISTS (SELECT 1 FROM sending_idempotency i \
         WHERE i.workspace_id = credential.workspace_id AND i.actor_key_id = credential.id \
         AND i.path = $4::text AND i.request_key = $5::text AND i.result IS NOT NULL) THEN false \
         WHEN $5::text IS NOT NULL \
         AND NOT idempotency_admits(credential.workspace_id, credential.id, $4::text, $5::text) THEN false \
         ELSE NOT EXISTS (SELECT 1 FROM sending_campaigns c \
         WHERE c.workspace_id = credential.workspace_id AND c.id = $6::text AND NOT ",
        reviewable_draft!("$7"),
        ") END"
    ),
    "SELECT true AS gated"
);

/// `$1` the workspace. app.ts `regions` (withRegionSettings), which runs before the handler asks for
/// the key's permission: the installation's region settings exist.
static REGION_SETTINGS: Statement = Statement::read(
    "send_r8b_camp_region_settings",
    &[Type::TEXT],
    "SELECT 1 AS present FROM ses_installation_settings WHERE workspace_id = $1 LIMIT 1",
);

/// `$1` the workspace, `$2` the campaign, `$3` the built-in domain or NULL. findCampaign(db, a, id)
/// for a key with no sender-domain limit, with what `editable` and `readyCampaign` read of the row.
static CAMPAIGN: Statement = Statement::write(
    "send_r8b_camp_campaign",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    concat!(
        "SELECT c.revision::int8 AS revision, c.state::text AS state, c.expanded::int8 AS expanded, \
         c.archived_at IS NOT NULL AS archived, ",
        reviewable_draft!("$3"),
        " AS reviewable, coalesce(c.draft->>'from', '') = '' AS no_sender, \
         coalesce(c.draft->>'subject', '') = '' AS no_subject, \
         NOT coalesce(c.draft->'audience' ? 'listId', false) AS no_list \
         FROM sending_campaigns c WHERE c.workspace_id = $1 AND c.id = $2"
    ),
);

/// `$1` the workspace, `$2` the campaign. launch.ts: one launch of a campaign at a time, until the
/// transaction ends (advisory lock class 275814, keyed on the workspace too).
static LAUNCH_LOCK: Statement = Statement::write(
    "send_r8b_camp_launch_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT pg_try_advisory_xact_lock(275814, hashtext($1::text || ':' || $2::text)) AS locked",
);

/// SQL statements registered by `sends::campaigns_launch` (prefix `send_r8b_camp_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![&GATE, &REGION_SETTINGS, &CAMPAIGN, &LAUNCH_LOCK]
}

// ---------- refusals ----------

fn conflict(code: &'static str, message: &'static str) -> Failure {
    Failure::new(StatusCode::CONFLICT, code, message)
}

/// What the key's statement left to TypeScript and a concurrent change brought back after the key was
/// charged: the launch is rolled back and the caller retries, as after any conflicting change
/// (core/errors.ts DATABASE_CONFLICT).
fn raced() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
    .retry("1")
}

/// launch.ts: `scheduledAt` is after now and at most a year ahead.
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

/// What a launch reads of the campaign before its review.
struct Campaign {
    revision: i64,
    state: String,
    expanded: i64,
    archived: bool,
    /// `reviewable_draft!` as of the launch transaction.
    reviewable: bool,
    no_sender: bool,
    no_subject: bool,
    no_list: bool,
}

/// api/src/campaigns/views.ts editable at `revision`.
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

/// launch.ts: another request holds this campaign's launch lock. Retryable, with no Retry-After.
fn launching() -> Failure {
    let mut failure = conflict(
        "CAMPAIGN_LOCKED",
        "Another request is sending this campaign; fetch it to see its state.",
    );
    failure.retryable = true;
    failure
}

/// api/src/sending/schemas.ts readyCampaign for a `reviewable_draft!`: the fields `CampaignReady`
/// finds wrong, in the schema's order. An empty From address or subject fails a check Zod carries on
/// from. An audience without a list is a missing string, which ends the parse before the refinement
/// that asks for HTML runs, so a draft names `audience.listId` or `html`, never both.
fn incomplete(campaign: &Campaign) -> Failure {
    let fields: &'static str = match (campaign.no_sender, campaign.no_subject, campaign.no_list) {
        (true, true, true) => "from, subject, audience.listId",
        (true, true, false) => "from, subject, html",
        (true, false, true) => "from, audience.listId",
        (true, false, false) => "from, html",
        (false, true, true) => "subject, audience.listId",
        (false, true, false) => "subject, html",
        (false, false, true) => "audience.listId",
        (false, false, false) => "html",
    };
    let mut failure = Failure::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "CAMPAIGN_INCOMPLETE",
        format!("Complete these campaign fields before review: {fields}."),
    );
    failure.field = Some(fields);
    failure
}

// ---------- the launch ----------

/// A launch this module answers never reaches its review, so it has no success: every path is `Err`.
type Refused = Result<Infallible, Failure>;

/// launch.ts `launch` up to `readyCampaign`, in its order: the schedule, the campaign, `editable`, the
/// launch lock, then the draft's completeness. Every statement is scoped to the key's workspace.
async fn launch(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    builtin: Option<&str>,
    prepared: &Prepared,
) -> Refused {
    if let Some(failure) = schedule_refusal(prepared.scheduled_ms, clock::unix_ms()) {
        return Err(failure);
    }
    let id = prepared.campaign_id.as_str();
    let rows = tx
        .query(&CAMPAIGN, &[&workspace, &id, &builtin])
        .await
        .map_err(map_db_error)?;
    let Some(row) = rows.first() else {
        return Err(not_found("Campaign"));
    };
    let campaign = Campaign {
        revision: column(row, "revision")?,
        state: column(row, "state")?,
        expanded: column(row, "expanded")?,
        archived: column(row, "archived")?,
        reviewable: column(row, "reviewable")?,
        no_sender: column(row, "no_sender")?,
        no_subject: column(row, "no_subject")?,
        no_list: column(row, "no_list")?,
    };
    // The draft changed after the key's statement read it, into one whose launch is TypeScript's.
    if !campaign.reviewable {
        return Err(raced());
    }
    editable(&campaign, prepared.revision)?;
    let rows = tx
        .query(&LAUNCH_LOCK, &[&workspace, &id])
        .await
        .map_err(map_db_error)?;
    let locked: bool = column(rows.first().ok_or_else(Failure::internal)?, "locked")?;
    if !locked {
        return Err(launching());
    }
    Err(incomplete(&campaign))
}

/// idempotent(db, keyed(c, a), input, launch): the key's claim, then the launch, in one transaction.
async fn claimed_launch(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    path: &str,
    builtin: Option<&str>,
    prepared: &Prepared,
) -> Refused {
    let workspace = key.row.workspace_id.as_str();
    if let Some(keyed) = &prepared.idempotency {
        let scope = IdempotencyScope {
            workspace_id: workspace,
            actor_key_id: &key.id,
            path,
            key: &keyed.key,
        };
        // A key that holds a result was left to TypeScript by the key's statement: one stored since
        // then is replayed by the retry.
        if let ClaimOutcome::Replayed(_) = claim_idempotency(tx, &scope, &keyed.hash).await? {
            return Err(raced());
        }
    }
    launch(tx, workspace, builtin, prepared).await
}

/// The route for a charged key, in app.ts's order: a key limited to sender domains is refused a
/// campaign's delivery before anything is read for it, then the installation's region settings, then
/// the key's permission, then the launch in its transaction. The transaction is always rolled back:
/// it wrote nothing but the claim of an Idempotency-Key, which a refusal releases.
async fn refuse(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    prepared: &Prepared,
) -> Refused {
    let workspace = key.row.workspace_id.as_str();
    auth::require_unrestricted(&key.row, CAMPAIGN_AREA, &SEND_EMAIL_ON_WORKSPACE)?;
    if db.query(&REGION_SETTINGS, &[&workspace]).await?.is_empty() {
        return Err(region_settings_missing());
    }
    auth::require_send(&key.row, &SEND_EMAIL_ON)?;
    let builtin = settings.builtin_domain.as_deref();
    let (mut conn, deadline) = begin_tx_with_timeout(db, LAUNCH_DEADLINE).await?;
    let mut tx = conn.transaction(deadline).await?;
    let ran = claimed_launch(&mut tx, key, path, builtin, prepared).await;
    // A connection whose rollback did not finish is closed, not reused.
    if tx.rollback().await {
        conn.recycle();
    }
    ran
}

/// A refusal as the route's answer. Nothing was queued, so no dispatcher or job is woken.
fn answered(workspace: Option<String>, started: Instant, failure: Failure) -> ExtendedSent {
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

/// Executes a validated campaign send/schedule request. No launch answered here reaches the review,
/// so the screening state and the audit context a queued launch needs are not read.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    _shared: &SharedState,
    key_hash: &str,
    path: &str,
    prepared: Prepared,
    _audit: &AuditMeta,
) -> ExtendedSent {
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
        AuthResult::Refused(failure) => return answered(None, started, failure),
    };
    let workspace = key.row.workspace_id.clone();
    match refuse(db, settings, &key, path, &prepared).await {
        Err(failure) => answered(Some(workspace), started, failure),
        Ok(never) => match never {},
    }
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
            no_sender: false,
            no_subject: false,
            no_list: false,
        }
    }

    #[test]
    fn prepare_reads_a_send_and_a_schedule() {
        let send = prepared(Kind::Send, r#"{"revision":3}"#, None).unwrap();
        assert_eq!(send.campaign_id, "cmp_1");
        assert_eq!(send.revision, 3);
        assert_eq!(send.scheduled_ms, None);
        assert!(send.idempotency.is_none());

        let body = r#"{"revision":7,"scheduledAt":"2030-01-02T03:04:05Z"}"#;
        let schedule = prepared(Kind::Schedule, body, Some("launch-1")).unwrap();
        assert_eq!(schedule.revision, 7);
        assert_eq!(
            schedule.scheduled_ms,
            clock::ms_from_iso("2030-01-02T03:04:05Z")
        );
        assert_eq!(schedule.idempotency.unwrap().key, "launch-1");
        let millis = r#"{"revision":7,"scheduledAt":"2030-01-02T03:04:05.250Z"}"#;
        assert!(prepared(Kind::Schedule, millis, None).is_some());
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
        // An Idempotency-Key outside 1 to 200 visible ASCII characters.
        assert!(prepared(Kind::Send, r#"{"revision":3}"#, Some("has space")).is_none());
        assert!(prepared(Kind::Send, r#"{"revision":3}"#, Some("")).is_none());
    }

    #[test]
    fn prepare_accepts_every_field_of_the_schema() {
        let body = r#"{"revision":3,"pacing":{"perDay":null,"autoPause":false,"rateShare":0.25},
            "consent":{"confirmed":true,"source":"Signed up at checkout since 2023"},"confirmRequiredNotice":true}"#;
        assert!(prepared(Kind::Send, body, Some("launch-1")).is_some());
        let planned =
            r#"{"revision":3,"pacing":{"plan":"recommended","perDay":null,"rateShare":1}}"#;
        assert!(prepared(Kind::Send, planned, None).is_some());
    }

    #[test]
    fn the_request_hash_is_of_what_zod_parses() {
        // canonical(): sorted keys, and Pacing's autoPause default written out.
        assert_eq!(
            hash(Kind::Send, r#"{"revision":3,"pacing":{"perDay":500}}"#),
            auth::digest(r#"{"pacing":{"autoPause":true,"perDay":500},"revision":3}"#)
        );
        assert_eq!(
            hash(Kind::Send, r#"{"pacing":{},"revision":3}"#),
            hash(Kind::Send, r#"{"revision":3,"pacing":{"autoPause":true}}"#)
        );
        // ConsentConfirmation trims its source.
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
        // A different body under the same key is a different request.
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

        // Archived before stale, stale before locked.
        let mut archived = campaign("sending", 10);
        archived.archived = true;
        let failure = editable(&archived, 2).unwrap_err();
        assert_eq!(failure.status, StatusCode::CONFLICT);
        assert_eq!(failure.code, "CAMPAIGN_ARCHIVED");
        assert_eq!(
            failure.message,
            "Restore this campaign before editing, reviewing or sending it."
        );

        let failure = editable(&campaign("sending", 10), 2).unwrap_err();
        assert_eq!(failure.code, "STALE_CAMPAIGN_REVISION");
        assert_eq!(
            failure.message,
            "The campaign has changed; fetch it and review again."
        );

        let failure = editable(&campaign("failed", 5), 3).unwrap_err();
        assert_eq!(failure.code, "CAMPAIGN_LOCKED");
        assert_eq!(
            failure.message,
            "This campaign already released recipients; resume or cancel it instead of changing it."
        );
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
            assert_eq!(
                failure.message,
                "Only drafts and failed campaigns that released nothing may be changed."
            );
        }
    }

    #[test]
    fn a_held_launch_lock_is_a_retryable_conflict_without_retry_after() {
        let failure = launching();
        assert_eq!(failure.status, StatusCode::CONFLICT);
        assert_eq!(failure.code, "CAMPAIGN_LOCKED");
        assert_eq!(
            failure.message,
            "Another request is sending this campaign; fetch it to see its state."
        );
        assert!(failure.retryable);
        assert_eq!(failure.retry_after, None);
    }

    #[test]
    fn an_incomplete_draft_names_its_fields_in_the_schemas_order() {
        let named = |no_sender, no_subject, no_list| {
            let mut draft = campaign("draft", 0);
            draft.no_sender = no_sender;
            draft.no_subject = no_subject;
            draft.no_list = no_list;
            incomplete(&draft)
        };
        // A draft that is only a name.
        let failure = named(true, true, true);
        assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(failure.code, "CAMPAIGN_INCOMPLETE");
        assert_eq!(
            failure.message,
            "Complete these campaign fields before review: from, subject, audience.listId."
        );
        assert_eq!(failure.field, Some("from, subject, audience.listId"));
        // With a list the parse reaches the refinement that asks for HTML.
        let failure = named(false, false, false);
        assert_eq!(
            failure.message,
            "Complete these campaign fields before review: html."
        );
        assert_eq!(failure.field, Some("html"));
        assert_eq!(named(true, false, false).field, Some("from, html"));
        assert_eq!(named(false, true, false).field, Some("subject, html"));
        assert_eq!(named(true, true, false).field, Some("from, subject, html"));
        // Without one it ends at the list and never names html.
        assert_eq!(named(false, false, true).field, Some("audience.listId"));
        assert_eq!(
            named(true, false, true).field,
            Some("from, audience.listId")
        );
        assert_eq!(
            named(false, true, true).field,
            Some("subject, audience.listId")
        );
    }

    #[test]
    fn a_race_after_the_charge_is_a_retryable_database_conflict() {
        let failure = raced();
        assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(failure.code, "DATABASE_CONFLICT");
        assert!(failure.retryable);
        assert_eq!(failure.retry_after, Some("1"));
    }

    #[test]
    fn a_refusal_wakes_nothing() {
        let sent = answered(Some("ws_1".to_owned()), Instant::now(), launching());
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
        assert_eq!(all.len(), 4);
        let mut names: Vec<&str> = all.iter().map(|statement| statement.name).collect();
        assert!(names.iter().all(|name| name.starts_with("send_r8b_camp_")));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 4);
        // The key's statement takes the three key parameters and its four own.
        assert_eq!(GATE.params.len(), 7);
    }
}
