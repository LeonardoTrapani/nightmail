//! Live hosted campaign test send (`POST /v1/campaigns/{id}/test`;
//! `api/src/campaigns/routes.ts:217-243`, `api/src/campaigns/views.ts:361-495`).
//!
//! Gated behind `NIGHTMAIL_RS_HOSTED_SENDS=on` and `NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on`.
//! SQL statement prefix: `send_r8b_test_`.
//!
//! The order is TypeScript's (`actor(c, 'send')` -> `claimedSend` -> the route's work -> `admitSends`):
//! the key and its minute budget, the Idempotency-Key's claim (committed before anything is read),
//! the campaign and its footer, the copy personalized with the test's data, the test's own gate
//! (an address the workspace owns, twenty an hour), the precheck, recipient eligibility and the
//! classifier outside every lock and every transaction, then the one admission statement, pinned to
//! the revision that was read (in a transaction with the claim's completion when the request has a key).
//!
//! A draft's body is its block HTML, and a draft with any is TypeScript's to answer, before the key
//! is charged (`not_read!`): it needs the block renderer, the HTML screen and the HTML footer. A
//! draft without it renders nothing, so its test ends where TypeScript's does, at
//! `422 CAMPAIGN_RECIPIENT_INVALID` (or an earlier refusal). Everything after that point is written
//! for a copy with a text body and runs once a renderer supplies one ([`rendered_text`]).

use std::sync::LazyLock;
use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::{HeaderName, HeaderValue, RETRY_AFTER};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{ToSql, Type};

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::{HostedSendConfig, Owned, ScreenMode};
use crate::db::{self, Database, Statement, WriteTx, column, key_columns};
use crate::emails::Outcome;
use crate::html_screen::{self, ReadHtmlError};
use crate::log;
use crate::reads::SharedState;
use crate::reads::audience_campaigns::js_number;
use crate::reads::previews_r6b::{self, content_refused};
use crate::respond::{Details, Failure, RequestId};
use crate::send;
use crate::writes;

use super::jevf::{
    self, ScreenCallContext, ScreenError, ScreenMeasure, ScreenOptions, ScreenRefusal,
    ScreenRequest, ScreenResult, ScreenScope, ScreenSnapshot,
};
use super::overrides::{
    self, ClassifierMode, ContentRules, ContentRulesMode, OverrideExec, PolicyConfig, PolicyInput,
    ScreenPolicyOverrides,
};
use super::screen_pool::{self, SendScreenBudget};
use super::{CAMPAIGN_TEST_MAX_BODY, ExtendedSent, hosted_direct};

/// `api/src/sending/hosted-sending.ts CAMPAIGN_TESTS.perHour`.
const TESTS_PER_HOUR: i32 = 20;
/// `api/src/core/idempotency.ts CRASHED_SECONDS`, in milliseconds.
const CRASHED_MS: i64 = 600_000;
/// `api/src/sending/schemas.ts MAX_BODY`: UTF-16 code units of one personalized part.
const MAX_PART: usize = 512 * 1024;
/// `api/src/sending/schemas.ts` `Subject`'s longest, in UTF-16 code units.
const MAX_SUBJECT: usize = 998;
/// `api/src/sending/schemas.ts` `Region`'s longest, in UTF-16 code units.
const MAX_REGION: usize = 40;
/// `CAMPAIGN_DEFAULTS_MAX_KEYS`, `CAMPAIGN_DEFAULTS_MAX_BYTES` and the bounds of `Data`'s members.
const DATA_KEYS: usize = 100;
const DATA_BYTES: usize = 64 * 1024;
const DATA_KEY_UNITS: usize = 120;
const DATA_VALUE_UNITS: usize = 65_536;
/// `api/src/brand.ts servedDomains`: the hosted service's own hosts, which carry no customer's links.
const SERVED_DOMAINS: [&str; 2] = ["nightmail.dev", "bane.mx"];

// ---------- the request ----------

/// Opaque validated campaign test request constructed by [`prepare`].
#[derive(Debug)]
pub(crate) struct Prepared {
    campaign_id: String,
    /// `to`, as sent.
    to: String,
    /// `data`, `{}` when the body has none.
    data: Map<String, Value>,
    /// The Idempotency-Key, already validated by the route.
    key: Option<String>,
    /// `requestHash` of the schema's output: `{to, data}`.
    hash: String,
}

/// Parses and validates a campaign test body before DB access or admission-guard checks.
/// Returns `None` (uncharged pass-through) when outside the supported canonical shape.
///
/// Owned: an object of `to` (an address `Address` takes) and optionally `data` (`Data`: at most
/// 100 scalars, 64 KiB of JSON). Anything else is TypeScript's to refuse in its own words, and so
/// is `senderId`, with senders on (the sender gate) or off (`unknownSenderField`). So is every
/// test of an installation whose footer links TypeScript refuses ([`footer_link_refused`]).
pub(crate) fn prepare(
    campaign_id: String,
    body: &[u8],
    idempotency_key: Option<&str>,
    settings: &Owned,
) -> Option<Prepared> {
    if settings.r4_config_ambiguous || footer_link_refused(settings) {
        return None;
    }
    parse(campaign_id, body, idempotency_key)
}

/// Whether the installation has a link host of either kind (`config.linkHost`, `config.linkHosts`):
/// a campaign without a link origin of its own is then given one by `linkChoice`, which is not
/// read here.
fn has_link_hosts(settings: &Owned) -> bool {
    settings.link_host.is_some() || settings.link_hosts.is_some()
}

/// `api/src/domains/link-domains.ts ownOrigin`: without a link host the footer's link goes on
/// PUBLIC_URL, which TypeScript refuses (and logs) on a served domain. Nothing is read without a
/// PUBLIC_URL either.
fn footer_link_refused(settings: &Owned) -> bool {
    match settings.public_url.as_deref() {
        None => true,
        Some(url) => {
            let host = origin_host(url);
            !has_link_hosts(settings)
                && SERVED_DOMAINS
                    .iter()
                    .any(|domain| domain.eq_ignore_ascii_case(host))
        }
    }
}

/// `new URL(origin).hostname` of the normalized PUBLIC_URL (`scheme://host[:port]`).
fn origin_host(origin: &str) -> &str {
    let rest = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    rest.split([':', '/']).next().unwrap_or(rest)
}

/// The body alone: `TestCampaign` without `senderId`.
fn parse(campaign_id: String, body: &[u8], idempotency_key: Option<&str>) -> Option<Prepared> {
    if body.len() > CAMPAIGN_TEST_MAX_BODY || body.starts_with(&[0xef, 0xbb, 0xbf]) {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    let Value::Object(input) = serde_json::from_str::<Value>(text).ok()? else {
        return None;
    };
    if input
        .keys()
        .any(|key| !matches!(key.as_str(), "to" | "data"))
    {
        return None;
    }
    let to = input.get("to")?.as_str()?;
    if !test_address(to) {
        return None;
    }
    let data = match input.get("data") {
        None => Map::new(),
        Some(Value::Object(data)) => data.clone(),
        Some(_) => return None,
    };
    if !sample_data(&data) {
        return None;
    }
    let hash = writes::request_hash(&json!({ "to": to, "data": data }))?;
    Some(Prepared {
        campaign_id,
        to: to.to_owned(),
        data,
        key: idempotency_key.map(str::to_owned),
        hash,
    })
}

/// `Address` (`outbound-content.ts mailAddress`): the shared validator, and the pattern's last
/// character of the local part, which is never an apostrophe or a dot.
fn test_address(to: &str) -> bool {
    writes::is_valid_mail_address(to)
        && to
            .split('@')
            .next()
            .and_then(|local| local.as_bytes().last().copied())
            .is_some_and(|last| last.is_ascii_alphanumeric() || matches!(last, b'_' | b'+' | b'-'))
}

/// `Data` (`schemas.ts`): scalars under names of at most 120 UTF-16 code units, strings of at most
/// 65,536, at most 100 of them and 64 KiB as `JSON.stringify` writes them. A name JavaScript keeps
/// apart (`__proto__`), a NUL and a number outside the safe subset (`writes::canonical_json`) are
/// not read here.
fn sample_data(data: &Map<String, Value>) -> bool {
    if data.len() > DATA_KEYS || data.contains_key("__proto__") {
        return false;
    }
    let scalars = data.iter().all(|(name, value)| {
        writes::js_len(name) <= DATA_KEY_UNITS
            && !name.contains('\0')
            && match value {
                Value::String(text) => {
                    writes::js_len(text) <= DATA_VALUE_UNITS && !text.contains('\0')
                }
                Value::Number(_) | Value::Bool(_) | Value::Null => true,
                Value::Array(_) | Value::Object(_) => false,
            }
    });
    // The canonical form has JSON.stringify's bytes: only the order of the names differs.
    scalars
        && writes::canonical_json(&Value::Object(data.clone()))
            .is_some_and(|json| json.len() <= DATA_BYTES)
}

// ---------- statements ----------

/// `api/src/sending/schemas.ts campaignWhere` for campaign `c`: the workspace, the campaign and the
/// key's sender domains (jsonb). A key limited to domains reaches only an unreviewed draft from one
/// of them with no audience.
macro_rules! visible {
    ($workspace:literal, $id:literal, $domains:literal) => {
        concat!(
            "c.workspace_id = ",
            $workspace,
            " AND c.id = ",
            $id,
            " AND (jsonb_array_length(",
            $domains,
            ") = 0 OR (EXISTS (SELECT FROM jsonb_array_elements_text(",
            $domains,
            ") sd(name) WHERE (reverse(lower(split_part(c.draft->>'from', '@', 2))) || '.') COLLATE \"C\" >= reverse(lower(sd.name)) || '.'",
            " AND (reverse(lower(split_part(c.draft->>'from', '@', 2))) || '.') COLLATE \"C\" < reverse(lower(sd.name)) || '/')",
            " AND c.state = 'draft' AND c.review_id IS NULL AND c.draft->'audience' = '{}'::jsonb))"
        )
    };
}

/// `api/src/sending/outbound-content.ts validMailAddressSql` over a text expression.
macro_rules! valid_address {
    ($e:literal) => {
        concat!(
            "(octet_length(",
            $e,
            ") BETWEEN 1 AND 254 AND octet_length(",
            $e,
            ") = char_length(",
            $e,
            ") AND left(",
            $e,
            ", 1) <> '.' AND strpos(",
            $e,
            ", '..') = 0 AND (",
            $e,
            r#") ~ '^[A-Za-z0-9_''+.-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?[.])+(?:[A-Za-z]{2,}|[Xx][Nn]--[A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])$' AND (octet_length("#,
            $e,
            ") <= 64 OR (position('@' in (",
            $e,
            ")) BETWEEN 2 AND 65 AND substring((",
            $e,
            ") FROM position('@' in (",
            $e,
            ")) + 1) !~ '[^.]{64}')))"
        )
    };
}

/// What the gate and the read both ask of campaign `c`'s draft (`f`), and the link origin
/// `campaignWithFooter` finds with it (`x`): the one its launch froze, else its sender's active
/// link host.
macro_rules! draft_parts {
    () => {
        "CROSS JOIN LATERAL (SELECT c.draft->>'from' AS sender, lower(split_part(c.draft->>'from', '@', 2)) AS host,
      CASE WHEN jsonb_typeof(c.draft->'replyTo') = 'array' THEN c.draft->'replyTo' ELSE '[]'::jsonb END AS replies,
      CASE WHEN jsonb_typeof(c.draft->'defaults') = 'object' THEN c.draft->'defaults' ELSE '{}'::jsonb END AS defaults,
      c.review_id IS NOT NULL AND NOT (c.state = 'draft' OR (c.state = 'failed' AND c.expanded = 0)) AS frozen,
      coalesce(c.draft->'requiredNotice' = 'true'::jsonb, false) AS notice) f
    CROSS JOIN LATERAL (SELECT coalesce(
      CASE WHEN f.frozen THEN (SELECT r.draft->>'linkOrigin' FROM sending_campaign_reviews r WHERE r.workspace_id = c.workspace_id AND r.id = c.review_id) END,
      (SELECT 'https://' || h.hostname FROM link_hosts h WHERE h.workspace_id = c.workspace_id AND h.status = 'active'
        AND (h.domain = f.host OR right(f.host, length(h.domain) + 1) = '.' || h.domain) ORDER BY length(h.domain) DESC LIMIT 1)) AS found_link) x"
    };
}

/// Whether campaign `c` (with `draft_parts!`) is not the canonical one this module reads, and so
/// is TypeScript's to answer. `$senders` NIGHTMAIL_SENDERS, `$builtin` the built-in domain,
/// `$links` whether the installation has link hosts.
///
/// Canonical: an object without block HTML (`String.prototype.trim` leaves nothing) or
/// attachments; `from` empty or an address; `subject`, and where present `previewText`, `region`
/// (1 to 40 characters), `regionPinned`, `requiredNotice` and `fromName` (printable ASCII with no
/// address, angle bracket or encoded word) of their types; `replyTo` at most ten addresses;
/// `defaults` an object of scalars; a sender outside the built-in domain and, with senders on, at
/// no domain assigned to a child sender; and a footer this module writes: a required notice's, or
/// an Unsubscribe link on the installation's own page at an origin that needs no lookup (the one
/// found with the campaign, or PUBLIC_URL where there are no link hosts). A check that cannot be
/// decided (NULL) is not canonical.
macro_rules! not_read {
    ($senders:literal, $builtin:literal, $links:literal) => {
        concat!(
            "coalesce(jsonb_typeof(c.draft) <> 'object'\n",
            "      OR coalesce(jsonb_typeof(c.draft->'html'), 'null') NOT IN ('string', 'null')\n",
            "      OR (btrim(coalesce(c.draft->>'html', ''), ' \t\n\u{b}\u{c}\r\u{a0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}') <> '' AND (\n        ",
            content_refused!("c.draft->>'html'"),
            "\n        OR octet_length(c.draft->>'html') > 65536\n",
            "        OR length(c.draft->>'html') - length(replace(c.draft->>'html', '<', '')) > 256\n",
            "        OR coalesce(octet_length(c.draft->>'subject'), 0) > 8192\n",
            "        OR position('{{' in c.draft->>'html') > 0\n",
            "        OR position('{{' in coalesce(c.draft->>'subject', '')) > 0\n      ))\n",
            "      OR coalesce(c.draft->'attachments', '[]'::jsonb) NOT IN ('[]'::jsonb, 'null'::jsonb)\n",
            "      OR jsonb_typeof(c.draft->'from') IS DISTINCT FROM 'string'\n",
            "      OR jsonb_typeof(c.draft->'subject') IS DISTINCT FROM 'string'\n",
            "      OR coalesce(jsonb_typeof(c.draft->'previewText'), 'string') <> 'string'\n",
            "      OR coalesce(jsonb_typeof(c.draft->'regionPinned'), 'boolean') <> 'boolean'\n",
            "      OR coalesce(jsonb_typeof(c.draft->'requiredNotice'), 'boolean') <> 'boolean'\n",
            "      OR coalesce(jsonb_typeof(c.draft->'region'), 'string') <> 'string'\n",
            "      OR char_length(coalesce(c.draft->>'region', 'x')) NOT BETWEEN 1 AND 40\n",
            "      OR coalesce(jsonb_typeof(c.draft->'fromName'), 'string') <> 'string'\n",
            "      OR coalesce(c.draft->>'fromName', 'x') !~ '^[ -~]{1,200}$'\n",
            "      OR coalesce(c.draft->>'fromName', 'x') ~ '[@<>]|=[?]'\n",
            "      OR coalesce(jsonb_typeof(c.draft->'replyTo'), 'array') <> 'array'\n",
            "      OR jsonb_array_length(f.replies) > 10\n",
            "      OR EXISTS (SELECT FROM jsonb_array_elements(f.replies) r(item) WHERE jsonb_typeof(r.item) <> 'string' OR NOT coalesce(",
            valid_address!("r.item #>> '{}'"),
            ", false))\n",
            "      OR coalesce(jsonb_typeof(c.draft->'defaults'), 'object') <> 'object'\n",
            "      OR EXISTS (SELECT FROM jsonb_each(f.defaults) d WHERE jsonb_typeof(d.value) IN ('object', 'array'))\n",
            "      OR (f.sender <> '' AND NOT coalesce(",
            valid_address!("f.sender"),
            ", false))\n",
            "      OR (",
            $builtin,
            " IS NOT NULL AND right(f.host, length(",
            $builtin,
            ") + 1) = '.' || ",
            $builtin,
            ")\n",
            "      OR (",
            $senders,
            " AND EXISTS (SELECT FROM domain_claims dc WHERE dc.workspace_id = c.workspace_id AND dc.sender_id IS NOT NULL\n",
            "        AND (dc.name = f.host OR right(f.host, length(dc.name) + 1) = '.' || dc.name)))\n",
            "      OR coalesce(jsonb_typeof(c.draft->'unsubscribePageUrl'), 'string') <> 'string'\n",
            "      OR (NOT f.notice AND (coalesce(c.draft->>'unsubscribePageUrl', '') <> '' OR (",
            $links,
            " AND coalesce(x.found_link, '') = '')))\n",
            "    , true)"
        )
    };
}

/// What TypeScript answers, uncharged, for `credential`: a key limited to sender domains
/// (`app.ts` `unrestrictedRoute` refuses `/v1/campaigns/{id}/test` with 403
/// `UNRESTRICTED_KEY_REQUIRED`), a workspace with a ready connection of its own AWS account, and a
/// campaign of that ID the key reaches that `not_read!` names. `$4` the campaign, `$5`
/// NIGHTMAIL_SENDERS, `$6` the built-in domain, `$7` whether the installation has link hosts. No
/// campaign of that ID for this key is charged, and answers 404.
macro_rules! passes {
    () => {
        concat!(
            "(jsonb_array_length(credential.domains) > 0\n",
            "  OR EXISTS (SELECT 1 FROM provider_connections pc WHERE pc.workspace_id = credential.workspace_id AND pc.state = 'ready' AND pc.kind <> 'shared')\n",
            "  OR EXISTS (SELECT 1 FROM sending_campaigns c\n    ",
            draft_parts!(),
            "\n    WHERE ",
            visible!("credential.workspace_id", "$4", "credential.domains"),
            "\n      AND ",
            not_read!("$5::bool", "$6::text", "$7::bool"),
            "))"
        )
    };
}

/// `$4` the campaign, `$5` NIGHTMAIL_SENDERS, `$6` the built-in domain, `$7` link hosts.
const CREDENTIAL_PARAMS: &[Type] =
    crate::reads::auth_params!(Type::TEXT, Type::BOOL, Type::TEXT, Type::BOOL);
/// The same, then `$8` the request path and `$9` the Idempotency-Key.
const CREDENTIAL_KEY_PARAMS: &[Type] = crate::reads::auth_params!(
    Type::TEXT,
    Type::BOOL,
    Type::TEXT,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT
);

/// The gated key statement without an Idempotency-Key: a sender-bound or approval-backed key, and
/// whatever `passes!` names, are neither charged nor touched (`_r5c_owned` false, `used` NULL).
static CREDENTIAL: Statement = crate::reads::read_statement_gated!(
    "send_r8b_test_credential",
    CREDENTIAL_PARAMS,
    concat!("NOT ", passes!()),
    concat!("SELECT ", passes!(), " AS passes")
);

/// The same with an Idempotency-Key. A duplicate of a request still holding its key is not charged
/// (`idempotency_admits`), and the CASE asks the key's try-lock only for a request this module
/// answers from a key that may send.
static CREDENTIAL_KEY: Statement = crate::reads::read_statement_gated!(
    "send_r8b_test_credential_key",
    CREDENTIAL_KEY_PARAMS,
    concat!(
        "CASE WHEN ",
        passes!(),
        " THEN false\n  WHEN NOT (credential.permissions ?| ARRAY['manage','send']) THEN true\n  ELSE idempotency_admits(credential.workspace_id, credential.id, $8, $9) END"
    ),
    concat!("SELECT ", passes!(), " AS passes")
);

const TEXT_4: &[Type] = &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT];
const TEXT_5: &[Type] = &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT];
const COMPLETE_PARAMS: &[Type] = &[Type::JSONB, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT];
const COMPLETE_FENCED_PARAMS: &[Type] = &[
    Type::JSONB,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
];
const SCOPE_PARAMS: &[Type] = &[Type::TEXT, Type::TEXT, Type::JSONB];
const CAMPAIGN_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::JSONB,
    Type::BOOL,
    Type::BOOL,
    Type::TEXT,
    Type::BOOL,
];
const OWN_PARAMS: &[Type] = &[Type::TEXT, Type::BOOL, Type::TEXT, Type::TEXT, Type::INT4];
const PRECHECK_PARAMS: &[Type] = &[Type::TEXT, Type::JSONB, Type::JSONB, Type::TEXT];
const ELIGIBILITY_PARAMS: &[Type] = &[Type::JSONB, Type::TEXT];
const SCREEN_REJECTED_PARAMS: &[Type] = &[Type::TEXT, Type::JSONB];
/// `$1` key id, `$2` workspace, `$3` permissions, `$4` domains, `$5` rows, `$6` policy, `$7` simulated,
/// `$8` status, `$9` scheduled_at (text, cast in the statement).
const ADMISSION_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::JSONB,
    Type::JSONB,
    Type::JSONB,
    Type::JSONB,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
];
const LIMIT_NOTICE_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::JSONB,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
];

static CLAIM: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8b_test_claim",
        TEXT_5,
        db::hosted_fixture_sql(include_str!("../../fixtures/hosted/statements/claim.sql")),
    )
});
static CLAIM_COMPLETE: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8b_test_claim_complete",
        COMPLETE_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/claim-complete.sql"
        )),
    )
});
/// `completeHeld`: the claim only while it is still this request's, pending and with its hash.
static CLAIM_COMPLETE_FENCED: Statement = Statement::write(
    "send_r8b_test_claim_complete_fenced",
    COMPLETE_FENCED_PARAMS,
    "UPDATE sending_idempotency SET result = $1::jsonb WHERE workspace_id = $2 AND actor_key_id = $3 AND path = $4 AND request_key = $5 AND result IS NULL AND request_hash = $6 RETURNING 1",
);
/// `freeCrashedKey`: a pending claim of this request over ten minutes old by the database's clock.
static CLAIM_FREE_CRASHED: Statement = Statement::write(
    "send_r8b_test_claim_free_crashed",
    TEXT_5,
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 AND request_key = $4 AND result IS NULL AND request_hash = $5 AND created_at < clock_timestamp() - make_interval(secs => 600) RETURNING 1",
);
static CLAIM_RELEASE: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8b_test_claim_release",
        TEXT_4,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/claim-release.sql"
        )),
    )
});
/// `release(db, scope, held)`: only a claim that is still this request's, by its hash.
static CLAIM_RELEASE_FENCED: Statement = Statement::write(
    "send_r8b_test_claim_release_fenced",
    TEXT_5,
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 AND request_key = $4 AND result IS NULL AND request_hash = $5",
);
/// `campaignReplay`: whether the key still reaches the campaign. `$1` workspace, `$2` campaign, `$3` domains.
static CAMPAIGN_VISIBLE: Statement = Statement::read(
    "send_r8b_test_campaign_visible",
    SCOPE_PARAMS,
    concat!(
        "SELECT 1 AS found FROM sending_campaigns c WHERE ",
        visible!("$1", "$2", "$3::jsonb")
    ),
);
/// `campaignWithFooter`: the campaign, and the postal address and link origin its copies show
/// (the ones its launch froze, else the workspace's address and the sender's active link host).
/// `$1` workspace, `$2` campaign, `$3` domains, `$4` MULTI_TENANT (`postalAddressOf`), then
/// `not_read!`'s `$5` NIGHTMAIL_SENDERS, `$6` the built-in domain and `$7` link hosts: a draft
/// saved since the key's statement may have become one TypeScript answers.
static CAMPAIGN: Statement = Statement::read(
    "send_r8b_test_campaign",
    CAMPAIGN_PARAMS,
    concat!(
        "SELECT c.draft, c.revision, c.archived_at IS NOT NULL AS archived, f.notice, x.found_link,
  CASE WHEN f.frozen THEN (SELECT r.draft->>'postalAddress' FROM sending_campaign_reviews r WHERE r.workspace_id = c.workspace_id AND r.id = c.review_id)
    WHEN $4::bool THEN (SELECT w.postal_address FROM workspaces w WHERE w.id = c.workspace_id)
    ELSE (SELECT o.postal_address FROM operation_settings o WHERE o.workspace_id = c.workspace_id) END AS postal_address,
  ",
        not_read!("$5::bool", "$6::text", "$7::bool"),
        " AS not_read
FROM sending_campaigns c
    ",
        draft_parts!(),
        "
WHERE ",
        visible!("$1", "$2", "$3::jsonb")
    ),
);
/// `admitCampaignTest`: the address is the workspace's own (the SES mailbox simulator, a member's
/// verified email, or an address at a currently verified domain or below one), and this clock hour
/// has room, which it takes. `$1` workspace, `$2` whether the address is the simulator's, `$3` the
/// address and `$4` its host, lower-cased, `$5` the tests an hour.
static OWN_ADDRESS: Statement = Statement::write(
    "send_r8b_test_own_address",
    OWN_PARAMS,
    "WITH own AS (SELECT $2::bool
    OR EXISTS (SELECT FROM workspace_members m JOIN nightmail_users u ON u.id = m.user_id WHERE m.workspace_id = $1 AND u.email_verified AND lower(u.email) = $3)
    OR EXISTS (SELECT FROM domain_claims dc WHERE dc.workspace_id = $1 AND dc.sending_state = 'verified' AND (dc.name = $4 OR right($4, length(dc.name) + 1) = '.' || dc.name)) AS ok),
  charge AS (INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used) SELECT $1, 'campaign-test', date_trunc('hour', now()), 1 FROM own WHERE ok
    ON CONFLICT (workspace_id, key_id) DO UPDATE SET used = CASE WHEN b.window_start = excluded.window_start THEN b.used + 1 ELSE 1 END, window_start = excluded.window_start
    WHERE b.window_start <> excluded.window_start OR b.used < $5::int RETURNING 1)
SELECT (SELECT ok FROM own) AS own, EXISTS (SELECT FROM charge) AS charged,
  (extract(epoch FROM date_trunc('hour', now()) + interval '1 hour') * 1000)::bigint AS reset_ms",
);
static PRECHECK: LazyLock<Statement> = LazyLock::new(|| {
    Statement::read(
        "send_r8b_test_precheck",
        PRECHECK_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/precheck.sql"
        )),
    )
});
static ELIGIBILITY: LazyLock<Statement> = LazyLock::new(|| {
    Statement::read(
        "send_r8b_test_eligibility",
        ELIGIBILITY_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/eligibility.sql"
        )),
    )
});
static SCREEN_REJECTED: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8b_test_screen_rejected",
        SCREEN_REJECTED_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/screen-rejected.sql"
        )),
    )
});
static ADMISSION: LazyLock<Statement> = LazyLock::new(|| {
    Statement::send_write(
        "send_r8b_test_admission",
        ADMISSION_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/admission.sql"
        )),
    )
});
static ADMISSION_COUNTED: LazyLock<Statement> = LazyLock::new(|| {
    Statement::send_write(
        "send_r8b_test_admission_counted",
        ADMISSION_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/admission-counted.sql"
        )),
    )
});
static LIMIT_NOTICE: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8b_test_limit_notice",
        LIMIT_NOTICE_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/limit-notice.sql"
        )),
    )
});

/// SQL statements registered by `sends::campaign_test` (prefix `send_r8b_test_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &CREDENTIAL,
        &CREDENTIAL_KEY,
        LazyLock::force(&CLAIM),
        LazyLock::force(&CLAIM_COMPLETE),
        &CLAIM_COMPLETE_FENCED,
        &CLAIM_FREE_CRASHED,
        LazyLock::force(&CLAIM_RELEASE),
        &CLAIM_RELEASE_FENCED,
        &CAMPAIGN_VISIBLE,
        &CAMPAIGN,
        &OWN_ADDRESS,
        LazyLock::force(&PRECHECK),
        LazyLock::force(&ELIGIBILITY),
        LazyLock::force(&SCREEN_REJECTED),
        LazyLock::force(&ADMISSION),
        LazyLock::force(&ADMISSION_COUNTED),
        LazyLock::force(&LIMIT_NOTICE),
    ]
}
// ---------- the key ----------

/// The caller, once its key was read and (unless a duplicate holds its Idempotency-Key) charged.
struct Caller {
    key_id: String,
    row: KeyRow,
}

enum Key {
    /// A sender-bound or approval-backed key, or a request `passes!` names: nothing was charged or
    /// touched, and TypeScript answers the request.
    Unowned,
    Refused(Failure),
    Caller(Box<Caller>),
}

/// The built-in domain as the statements ask about it: none for an empty one, as
/// `overrides::is_builtin_host` reads it.
fn builtin_domain(settings: &Owned) -> Option<&str> {
    settings
        .builtin_domain
        .as_deref()
        .filter(|domain| !domain.is_empty())
}

/// The gated key statement, run once. No row is an unknown key.
async fn authenticate(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    path: &str,
    prepared: &Prepared,
) -> Key {
    let clock_iso = clock::now_iso();
    let builtin = builtin_domain(settings);
    let links = has_link_hosts(settings);
    let rows = match &prepared.key {
        Some(key) => {
            let values: [&(dyn ToSql + Sync); 9] = [
                &settings.rate_limit,
                &key_hash,
                &clock_iso,
                &prepared.campaign_id,
                &settings.senders,
                &builtin,
                &links,
                &path,
                key,
            ];
            db.query(&CREDENTIAL_KEY, &values).await
        }
        None => {
            let values: [&(dyn ToSql + Sync); 7] = [
                &settings.rate_limit,
                &key_hash,
                &clock_iso,
                &prepared.campaign_id,
                &settings.senders,
                &builtin,
                &links,
            ];
            db.query(&CREDENTIAL, &values).await
        }
    };
    let rows = match rows {
        Ok(rows) => rows,
        Err(failure) => return Key::Refused(failure),
    };
    if rows.len() > 1 {
        return Key::Refused(Failure::internal());
    }
    let Some(row) = rows.first() else {
        return Key::Refused(Failure::unauthorized(
            "The API key is invalid or has been revoked.",
        ));
    };
    read_key(row, prepared.key.is_some()).unwrap_or_else(Key::Refused)
}

fn read_key(row: &Row, keyed: bool) -> Result<Key, Failure> {
    let key = auth::working_key(Some(key_columns(row, Ok(None))?))?;
    let charged: bool = column(row, "_r5c_owned")?;
    let passes: Option<bool> = column(row, "passes")?;
    let key_id: String = column(row, "key_id")?;
    let delegated = key.sender_id.is_some() || key.grant_id.is_some();
    let caller = |row| Key::Caller(Box::new(Caller { key_id, row }));
    match (charged, key.used) {
        (true, Some(_)) if !delegated => Ok(caller(key)),
        (false, None) if delegated || passes != Some(false) => Ok(Key::Unowned),
        // Only the Idempotency-Key's gate refused the charge: a duplicate of a request still
        // holding its key is not charged, and its claim answers it (api/src/auth/keys.ts:89).
        (false, None) if keyed => Ok(caller(key)),
        (false, None) => Ok(Key::Unowned),
        _ => Err(Failure::internal()),
    }
}

// ---------- the Idempotency-Key ----------

fn in_progress() -> Failure {
    Failure::known(
        StatusCode::CONFLICT,
        "IDEMPOTENCY_IN_PROGRESS",
        "Another request with this Idempotency-Key is still running. Retry with the same key after Retry-After; do not repeat the request with a new key.",
    )
    .retry("1")
}

/// `completeHeld`'s refusal: the claim was no longer this request's, so its rows were rolled back.
fn claim_lost() -> Failure {
    let mut failure = Failure::known(
        StatusCode::INTERNAL_SERVER_ERROR,
        "IDEMPOTENCY_CLAIM_LOST",
        "This request lost its Idempotency-Key before it finished, so it wrote nothing. Retry with the same key.",
    );
    failure.retryable = true;
    failure
}

/// JavaScript's truthiness of a JSON value (absent is undefined).
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

fn words<'a>(state: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    state.get(name)?.as_str()
}

/// A claim of this request (its hash) that holds no result and that no open transaction holds.
fn pending(state: &Map<String, Value>, hash: &str) -> bool {
    !truthy(state.get("busy"))
        && words(state, "hash") == Some(hash)
        && !truthy(state.get("previous"))
}

/// `crashed`: such a claim at least ten minutes old.
fn crashed(state: &Map<String, Value>, hash: &str, now_ms: i64) -> bool {
    pending(state, hash)
        && words(state, "createdAt")
            .and_then(clock::ms_from_json)
            .is_some_and(|created| now_ms - created >= CRASHED_MS)
}

/// `core/idempotency.ts replay`: the stored receipt of a finished request, or why there is none
/// to give.
fn replay(state: &Map<String, Value>, hash: &str, now_ms: i64) -> Result<Receipt, Failure> {
    let conflict = |code, message: &str| Err(Failure::known(StatusCode::CONFLICT, code, message));
    if truthy(state.get("busy")) {
        return Err(in_progress());
    }
    if words(state, "hash") != Some(hash) {
        return conflict(
            "IDEMPOTENCY_CONFLICT",
            "This Idempotency-Key was already used with a different request. Use a new key for a new request.",
        );
    }
    let stored = state.get("previous");
    let flag = |name: &str| stored.and_then(|stored| stored.get(name)) == Some(&Value::Bool(true));
    if flag("unknown") {
        return conflict(
            "IDEMPOTENCY_OUTCOME_UNKNOWN",
            "The original request failed after it may have committed. Check whether it took effect before starting another request.",
        );
    }
    if flag("oversized") {
        let id = stored
            .and_then(|stored| stored.get("id"))
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty());
        let message = format!(
            "This Idempotency-Key already completed{}, but its response exceeded the replay size limit. Fetch the resource instead of repeating the request.",
            id.map(|id| format!(" ({id})")).unwrap_or_default()
        );
        let mut failure = Failure::known(
            StatusCode::CONFLICT,
            "IDEMPOTENT_RESPONSE_TOO_LARGE",
            message,
        );
        failure.details = id.map(|id| Box::new(Details::Json(json!([{ "id": id }]))));
        return Err(failure);
    }
    if !truthy(stored) {
        // Date.parse of the claim's created_at; one that does not parse is NaN, never ten minutes old.
        let created = words(state, "createdAt").and_then(clock::ms_from_json);
        if created.is_some_and(|created| now_ms - created >= CRASHED_MS) {
            return conflict(
                "IDEMPOTENCY_OUTCOME_UNKNOWN",
                "No result was recorded within ten minutes. Check whether the request took effect before starting another.",
            );
        }
        return Err(in_progress());
    }
    // A receipt as this route stores it, and nothing else: any other stored result is not guessed at.
    stored.and_then(Receipt::read).ok_or_else(Failure::internal)
}

// ---------- the receipt ----------

/// The test's receipt (front-door.ts SendReceipt): `screen` only where the accept recorded an outcome.
#[derive(Debug, PartialEq, Eq)]
struct Receipt {
    id: String,
    simulated: bool,
    screen: Option<&'static str>,
}

impl Receipt {
    /// What the Idempotency-Key's claim holds.
    fn stored(&self) -> Value {
        let mut stored = json!({ "id": self.id, "status": "queued", "simulated": self.simulated });
        if let (Some(screen), Some(stored)) = (self.screen, stored.as_object_mut()) {
            stored.insert("screen".into(), json!({ "status": screen }));
        }
        stored
    }

    /// The 202 body, `Receipt.parse`'s: the schema's key order (id, status, simulated, screen) and
    /// no warnings, which a test's receipt never has.
    fn body(&self) -> String {
        let mut body = String::from("{\"id\":");
        push_json(&mut body, &self.id);
        body.push_str(",\"status\":\"queued\",\"simulated\":");
        body.push_str(if self.simulated { "true" } else { "false" });
        if let Some(screen) = self.screen {
            body.push_str(",\"screen\":{\"status\":");
            push_json(&mut body, screen);
            body.push('}');
        }
        body.push('}');
        body
    }

    /// A stored result as this route claims it: `{id, status: "queued", simulated[, screen]}`.
    fn read(stored: &Value) -> Option<Self> {
        let receipt = stored.as_object()?;
        let known = receipt
            .keys()
            .all(|key| matches!(key.as_str(), "id" | "status" | "simulated" | "screen"));
        if !known || receipt.get("status")? != "queued" {
            return None;
        }
        let screen = match receipt.get("screen") {
            None => None,
            Some(screen) => match screen.get("status")?.as_str()? {
                "passed" => Some("passed"),
                "skipped" => Some("skipped"),
                _ => return None,
            },
        };
        Some(Self {
            id: receipt.get("id")?.as_str()?.to_owned(),
            simulated: receipt.get("simulated")?.as_bool()?,
            screen,
        })
    }
}

/// A string as JSON.stringify writes it (serde_json writes the same).
fn push_json(out: &mut String, text: &str) {
    out.push_str(&Value::from(text).to_string());
}

// ---------- the draft and its copy ----------

/// What a test reads of a canonical draft (`CampaignDraftFields`), as `not_read!` left it.
#[derive(Clone, Debug)]
struct Draft {
    from: String,
    from_name: Option<String>,
    reply_to: Vec<String>,
    region: Option<String>,
    region_pinned: Option<bool>,
    subject: String,
    html: Option<String>,
    preview_text: Option<String>,
    defaults: Map<String, Value>,
}

impl Draft {
    /// Nothing for a draft whose members are not of their types.
    fn read(draft: &Value) -> Option<Self> {
        let draft = draft.as_object()?;
        let text = |name: &str| match draft.get(name) {
            None => Some(None),
            Some(Value::String(text)) => Some(Some(text.clone())),
            Some(_) => None,
        };
        let reply_to = match draft.get("replyTo") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect::<Option<_>>()?,
            Some(_) => return None,
        };
        let region_pinned = match draft.get("regionPinned") {
            None => None,
            Some(Value::Bool(pinned)) => Some(*pinned),
            Some(_) => return None,
        };
        let defaults = match draft.get("defaults") {
            None => Map::new(),
            Some(Value::Object(defaults)) => defaults.clone(),
            Some(_) => return None,
        };
        Some(Self {
            from: text("from")??,
            from_name: text("fromName")?,
            reply_to,
            region: text("region")?,
            region_pinned,
            subject: text("subject")??,
            html: match draft.get("html") {
                None | Some(Value::Null) => None,
                Some(Value::String(raw)) => Some(raw.clone()),
                Some(_) => return None,
            },
            preview_text: text("previewText")?,
            defaults,
        })
    }
}

/// `views.ts renderCampaignContent`: rendered HTML and optional plain-text alternative (empty
/// string becomes `None`, matching `renderBlockText(draft.html) || undefined`).
struct RenderedContent {
    html: Option<String>,
    text: Option<String>,
}

fn rendered_text(draft: &Draft) -> Result<RenderedContent, Failure> {
    let Some(raw) = draft
        .html
        .as_deref()
        .filter(|html| !previews_r6b::is_blank_html(html))
    else {
        return Ok(RenderedContent {
            html: None,
            text: None,
        });
    };
    let (html, text) =
        previews_r6b::render_block_html_complete(raw, &draft.subject, "CAMPAIGN_CONTENT_INVALID")?;
    Ok(RenderedContent {
        html: Some(html),
        text: (!text.is_empty()).then_some(text),
    })
}

/// Why `mime.ts interpolate` refuses a template.
#[derive(Debug, PartialEq, Eq)]
enum TemplateError {
    /// `422 UNSUPPORTED_TEMPLATE_SYNTAX`.
    Unsupported,
    /// `422 MISSING_TEMPLATE_VARIABLE`, with the name.
    Missing(String),
    /// `413 RENDERED_CONTENT_TOO_LARGE`.
    TooLarge,
}

/// A character JavaScript's `\s` matches: White_Space without U+0085, and U+FEFF.
fn js_space(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

/// `{{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*}}` where `source` has `{{` at `at`: the name and where the
/// match ends.
fn placeholder_at(source: &str, at: usize) -> Option<(&str, usize)> {
    let rest = source.get(at + 2..)?.trim_start_matches(js_space);
    let length = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    let (name, tail) = rest.split_at_checked(length)?;
    if name.bytes().next().is_none_or(|b| b.is_ascii_digit()) {
        return None;
    }
    let tail = tail.trim_start_matches(js_space);
    if !tail.starts_with("}}") {
        return None;
    }
    Some((name, source.len() - tail.len() + 2))
}

/// Every placeholder of `source` as `String.prototype.matchAll` finds them: where each starts and
/// ends, and its name.
fn placeholders(source: &str) -> Vec<(usize, usize, &str)> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(next) = source.get(at..).and_then(|rest| rest.find("{{")) {
        let start = at + next;
        match placeholder_at(source, start) {
            Some((name, end)) => {
                found.push((start, end, name));
                at = end;
            }
            None => at = start + 1,
        }
    }
    found
}

/// `String(value)` of a scalar. Nothing for null, which a template reads as no value, and for
/// what a canonical draft and `Data` never hold.
fn js_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Number(number) => js_number(number.as_f64()?),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

/// `mime.ts interpolate` of plain text (not HTML, not validated before): `source` with each
/// `{{name}}` replaced by its value. Lengths are JavaScript's, in UTF-16 code units.
fn interpolate(source: &str, values: &Map<String, Value>) -> Result<String, TemplateError> {
    let found = placeholders(source);
    let part = |from: usize, to: usize| source.get(from..to).unwrap_or_default();
    // validateInterpolationTemplate: what is left once the placeholders are taken out opens no other.
    let mut rest = String::with_capacity(source.len());
    let mut offset = 0;
    for (start, end, _) in &found {
        rest.push_str(part(offset, *start));
        offset = *end;
    }
    rest.push_str(part(offset, source.len()));
    if rest.contains("{{") {
        return Err(TemplateError::Unsupported);
    }
    let mut out = String::with_capacity(source.len());
    let (mut units, mut offset) = (0_usize, 0_usize);
    for (start, end, name) in found {
        let value = values
            .get(name)
            .and_then(js_string)
            .ok_or_else(|| TemplateError::Missing(name.to_owned()))?;
        let prefix = part(offset, start);
        units += writes::js_len(prefix) + writes::js_len(&value);
        if units > MAX_PART {
            return Err(TemplateError::TooLarge);
        }
        out.push_str(prefix);
        out.push_str(&value);
        offset = end;
    }
    let tail = part(offset, source.len());
    if units + writes::js_len(tail) > MAX_PART {
        return Err(TemplateError::TooLarge);
    }
    out.push_str(tail);
    Ok(out)
}

/// Why `campaignMessage` refuses a test's copy.
#[derive(Debug, PartialEq, Eq)]
enum ContentRefusal {
    Template(TemplateError),
    /// `422 CAMPAIGN_RECIPIENT_INVALID`: the fields `SendInput` names, in its order.
    Invalid(Vec<&'static str>),
}

impl From<TemplateError> for ContentRefusal {
    fn from(error: TemplateError) -> Self {
        Self::Template(error)
    }
}

/// The test's message: `campaignMessage`'s snapshot, then what the route and the accept add.
#[derive(Clone, Debug)]
struct Message {
    from: String,
    from_name: Option<String>,
    reply_to: Vec<String>,
    /// `campaignSendRegion`: the draft's, unless regional sending follows the sender's domain.
    region: Option<String>,
    subject: String,
    html: Option<String>,
    text: Option<String>,
    preview_text: Option<String>,
    /// Where the footer's link points (`snapshot.linkOrigin`): none for a required notice.
    link_origin: Option<String>,
}

/// `views.ts campaignMessage` for a test: the preview text, the subject and the rendered HTML/text
/// personalized with `{...defaults, ...data without nulls, email}`, in that order, then `SendInput`'s
/// reading of the result.
fn compose(
    draft: &Draft,
    to: &str,
    data: &Map<String, Value>,
    rendered_html: Option<&str>,
    body: Option<&str>,
    regional: bool,
) -> Result<Message, ContentRefusal> {
    let mut values = draft.defaults.clone();
    for (name, value) in data {
        if !value.is_null() {
            values.insert(name.clone(), value.clone());
        }
    }
    values.insert("email".to_owned(), Value::from(to));
    let preview_text = draft
        .preview_text
        .as_deref()
        .map(|text| interpolate(text, &values))
        .transpose()?;
    let subject = interpolate(&draft.subject, &values)?;
    // `not_read!` defers non-blank drafts with `{{` in HTML or subject, so rendered HTML has no
    // placeholders; still wrap with the version-2 preheader when `previewText` is non-empty.
    let html = rendered_html.map(|raw| match preview_text.as_deref() {
        Some(pt) if !pt.is_empty() => previews_r6b::insert_campaign_preheader(raw, pt),
        _ => raw.to_owned(),
    });
    let text = body.map(|text| interpolate(text, &values)).transpose()?;
    let region = if regional && draft.region_pinned == Some(false) {
        None
    } else {
        draft.region.clone()
    };
    // SendInput: each field's own issue in the schema's order, then the refinement's, which has no path.
    let mut fields = Vec::new();
    if draft.from.is_empty() {
        fields.push("from");
    }
    if region
        .as_deref()
        .is_some_and(|region| !(1..=MAX_REGION).contains(&writes::js_len(region)))
    {
        fields.push("region");
    }
    if !(1..=MAX_SUBJECT).contains(&writes::js_len(&subject)) || subject.contains(['\r', '\n']) {
        fields.push("subject");
    }
    if let Some(ref h) = html
        && !(1..=MAX_PART).contains(&writes::js_len(h))
    {
        fields.push("html");
    }
    if let Some(ref t) = text
        && !(1..=MAX_PART).contains(&writes::js_len(t))
    {
        fields.push("text");
    }
    let html = html.filter(|h| !h.is_empty());
    let text = text.filter(|t| !t.is_empty());
    if subject.is_empty() || (html.is_none() && text.is_none()) {
        fields.push("content");
    }
    if fields.is_empty() {
        Ok(Message {
            from: draft.from.clone(),
            from_name: draft.from_name.clone(),
            reply_to: draft.reply_to.clone(),
            region,
            subject,
            html,
            text,
            preview_text,
            link_origin: None,
        })
    } else {
        Err(ContentRefusal::Invalid(fields))
    }
}

/// `schemas.ts unsubscribePlaceholder`.
fn unsubscribe_placeholder(origin: &str) -> String {
    format!(
        "{}/unsubscribe/u_{}",
        origin.strip_suffix('/').unwrap_or(origin),
        "0".repeat(64)
    )
}

/// `front-door.ts footerParts` for a text body: the Unsubscribe link (none for a required notice)
/// and the postal address, one line per line, under a blank line.
fn add_footer(text: &mut String, link: Option<&str>, postal_address: Option<&str>) {
    let address = postal_address.filter(|address| !address.is_empty());
    if link.is_none() && address.is_none() {
        return;
    }
    text.push_str("\n\n");
    if let Some(link) = link {
        text.push_str("Unsubscribe: ");
        text.push_str(link);
        if address.is_some() {
            text.push('\n');
        }
    }
    if let Some(address) = address {
        text.push_str(address);
    }
}

impl Message {
    /// `screened-html.ts hostedCopy`: returns the rewritten probation copy, or `None` after
    /// checking kept-image and SVG-in-CSS rules for standard sending.
    fn hosted_copy(&self, probation: bool) -> Result<Option<Self>, html_screen::HtmlScreenError> {
        if !probation {
            if let Some(html) = self.html.as_deref() {
                html_screen::assert_kept_images(html)?;
            }
            return Ok(None);
        }
        let preview_text = self
            .preview_text
            .as_deref()
            .map(hosted_direct::screened_text);
        let html = self
            .html
            .as_deref()
            .map(|raw| html_screen::hosted_copy_html(raw, preview_text.as_deref(), true))
            .transpose()?
            .flatten();
        Ok(Some(Self {
            subject: hosted_direct::screened_text(&self.subject),
            text: self.text.as_deref().map(hosted_direct::screened_text),
            html,
            from_name: self.from_name.as_deref().map(hosted_direct::screened_text),
            preview_text,
            ..self.clone()
        }))
    }

    /// What the classifier reads and the verdict's key covers.
    fn screen_snapshot(&self) -> ScreenSnapshot<'_> {
        ScreenSnapshot {
            from: &self.from,
            from_name: self.from_name.as_deref(),
            kind: "transactional",
            subject: &self.subject,
            text: self.text.as_deref(),
            html: self.html.as_deref(),
            raw: None,
            recipients: 1,
        }
    }

    /// `screenRefusal`: the screen's size refusal, with the campaign limit a test has. None while
    /// an override bypasses the Hosted classifier (`hostedClassifierBypassed`).
    /// For HTML messages on the async request path, callers compute `MeasuredItem` on the blocking
    /// pool and pass it to [`oversize_for_message`].
    fn oversize_plain(
        &self,
        hs: &HostedSendConfig,
        ovr: &ScreenPolicyOverrides,
    ) -> Result<Option<ScreenRefusal>, Failure> {
        if !hs.hosted_screen || is_screen_bypassed(ovr) {
            return Ok(None);
        }
        let measure = jevf::measure_plain_screen(self.text.as_deref(), None);
        Ok(jevf::assert_screenable(
            &measure,
            hs.screen_limits.campaign_bytes,
            ScreenScope::Campaign,
            None,
        )
        .err())
    }

    /// `admissionMails`' entry: the sender's host, the region asked for, and `contentBytes`.
    fn policy_mail(&self, oversize: bool) -> Value {
        let host = self.from.split('@').nth(1).unwrap_or_default();
        let body_bytes = self.html.as_deref().map_or(0, str::len)
            + self.text.as_deref().map_or(0, str::len)
            + self.subject.len();
        let mut mail = json!({
            "host": host.to_ascii_lowercase(),
            "kind": "transactional",
            "attachments": [],
            "bodyBytes": body_bytes,
            "duplicate": false,
            "invalid": false,
            "oversize": oversize,
        });
        if let (Some(region), Some(mail)) = (
            self.region.as_deref().filter(|region| !region.is_empty()),
            mail.as_object_mut(),
        ) {
            mail.insert("region".into(), region.into());
        }
        mail
    }

    /// `structuredSnapshot` of the test, then what the route adds (`testCampaignId`, `linkOrigin`,
    /// the preview text) and the accept's verdict: transactional, untracked, to one address, with
    /// no List-Unsubscribe headers.
    fn snapshot(&self, to: &str, campaign_id: &str, verdict: Option<&Value>) -> Value {
        let mut snapshot = Map::new();
        let mut put = |name: &str, value: Value| {
            snapshot.insert(name.to_owned(), value);
        };
        put("testCampaignId", campaign_id.into());
        put("untrustedContent", false.into());
        put("from", self.from.as_str().into());
        if let Some(name) = &self.from_name {
            put("fromName", name.as_str().into());
        }
        put("to", json!([to]));
        put("cc", json!([]));
        put("bcc", json!([]));
        put("replyTo", json!(self.reply_to));
        put("region", self.region.as_deref().unwrap_or_default().into());
        put("kind", "transactional".into());
        put("subject", self.subject.as_str().into());
        if let Some(html) = &self.html {
            put("html", html.as_str().into());
        }
        if let Some(text) = &self.text {
            put("text", text.as_str().into());
        }
        put("attachments", json!([]));
        put("tracking", false.into());
        put("headers", json!([]));
        if let Some(preview) = &self.preview_text {
            put("previewText", preview.as_str().into());
        }
        if let Some(origin) = &self.link_origin {
            put("linkOrigin", origin.as_str().into());
        }
        if let Some(verdict) = verdict {
            put("screenVerdict", verdict.clone());
        }
        Value::Object(snapshot)
    }
}

// ---------- answers ----------

/// A refusal with what `respond::Failure` cannot carry: a field the request's content names, or
/// `error.resetAt` with Retry-After as an HTTP date.
#[derive(Debug)]
struct Exact {
    status: StatusCode,
    code: &'static str,
    message: String,
    retryable: bool,
    field: Option<String>,
    /// `ApiError.resetAt` in epoch milliseconds.
    reset_ms: Option<i64>,
}

impl Exact {
    /// api/src/core/errors.ts apiFailureBody: code, message, requestId, retryable, field, resetAt.
    fn body(&self, request_id: &RequestId) -> String {
        let mut body = String::from("{\"error\":{\"code\":");
        push_json(&mut body, self.code);
        body.push_str(",\"message\":");
        push_json(&mut body, &self.message);
        body.push_str(",\"requestId\":");
        push_json(&mut body, &request_id.to_string());
        body.push_str(if self.retryable {
            ",\"retryable\":true"
        } else {
            ",\"retryable\":false"
        });
        if let Some(field) = &self.field {
            body.push_str(",\"field\":");
            push_json(&mut body, field);
        }
        if let Some(reset) = self.reset_ms.and_then(clock::iso) {
            body.push_str(",\"resetAt\":");
            push_json(&mut body, &reset);
        }
        body.push_str("}}");
        body
    }

    /// app.ts onError: `Retry-After` is `new Date(resetAt).toUTCString()`.
    fn headers(&self) -> Vec<(HeaderName, HeaderValue)> {
        self.reset_ms
            .and_then(hosted_direct::format_http_date)
            .and_then(|date| HeaderValue::from_str(&date).ok())
            .map(|date| (RETRY_AFTER, date))
            .into_iter()
            .collect()
    }
}

/// `campaignMessage`'s refusal of a test's copy, as the API's error.
enum Refusal {
    Failure(Failure),
    Exact(Exact),
}

/// The wording a test gets: a missing variable names the sample data that fills the gap.
fn content_refusal(refusal: ContentRefusal) -> Refusal {
    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
    match refusal {
        ContentRefusal::Template(TemplateError::Unsupported) => Refusal::Failure(Failure::known(
            unprocessable,
            "UNSUPPORTED_TEMPLATE_SYNTAX",
            "Campaigns support simple {{name}} substitutions, not helpers, HTML fragments, or Liquid syntax.",
        )),
        ContentRefusal::Template(TemplateError::TooLarge) => Refusal::Failure(Failure::known(
            StatusCode::PAYLOAD_TOO_LARGE,
            "RENDERED_CONTENT_TOO_LARGE",
            "A personalized body part exceeds 512 KiB characters. Reduce the content or repeated substitutions.",
        )),
        ContentRefusal::Template(TemplateError::Missing(name)) => Refusal::Exact(Exact {
            status: unprocessable,
            code: "MISSING_TEMPLATE_VARIABLE",
            message: format!(
                "This email uses {{{{{name}}}}} but the test has no value for it. Add a fallback value for {name} (defaults.{name}) or a sample value (data.{name})."
            ),
            retryable: false,
            field: Some(format!("data.{name}")),
            reset_ms: None,
        }),
        ContentRefusal::Invalid(fields) => Refusal::Failure(Failure::known(
            unprocessable,
            "CAMPAIGN_RECIPIENT_INVALID",
            format!(
                "Recipient or rendered message is invalid ({}).",
                fields.join(", ")
            ),
        )),
    }
}

/// `CAMPAIGN_TEST_LIMIT`: this clock hour's tests are used, and the next begins at `reset_ms`.
fn test_limit(reset_ms: i64) -> Option<Exact> {
    let reset = clock::iso(reset_ms)?;
    Some(Exact {
        status: StatusCode::TOO_MANY_REQUESTS,
        code: "CAMPAIGN_TEST_LIMIT",
        message: format!(
            "A workspace sends at most {TESTS_PER_HOUR} campaign tests an hour, and this hour\u{2019}s are used. Try again after {} UTC.",
            reset.get(11..16).unwrap_or_default()
        ),
        retryable: true,
        field: None,
        reset_ms: Some(reset_ms),
    })
}

/// `TEST_RECIPIENT_NOT_OWNED`, naming the address as it was sent.
fn not_owned(to: &str) -> Failure {
    let mut failure = Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "TEST_RECIPIENT_NOT_OWNED",
        format!(
            "A campaign test goes only to an address this workspace has proven is its own: a member\u{2019}s verified email or an address at one of its currently verified domains, its receiving addresses and inboxes included. Send the campaign to reach {to}."
        ),
    );
    failure.field = Some("to");
    failure
}

/// An answer that ends the request, and whether its Idempotency-Key is released: only where
/// nothing can have been written.
struct Stop {
    outcome: Box<Outcome>,
    release: bool,
    /// SEND_LIMIT_REACHED of the day window: the workspace is told (app.ts onError).
    limit_reached: bool,
}

impl Stop {
    fn release(outcome: Box<Outcome>) -> Self {
        Self {
            outcome,
            release: true,
            limit_reached: false,
        }
    }

    fn keep(outcome: Box<Outcome>) -> Self {
        Self {
            outcome,
            release: false,
            limit_reached: false,
        }
    }
}

fn answered(outcome: Box<Outcome>) -> ExtendedSent {
    ExtendedSent::Answered {
        outcome,
        wake_keys: Vec::new(),
        wake_header: None,
        job_wake: 0,
    }
}

// ---------- the request ----------

/// What every request reads of the installation.
struct Site<'a> {
    settings: &'a Owned,
    hs: &'a HostedSendConfig,
    public_url: &'a str,
    /// `send_admission`'s policy, the installation's side.
    policy: Map<String, Value>,
}

impl<'a> Site<'a> {
    /// Nothing unless this is a configured live Hosted installation (`admission_policy_base`).
    fn of(settings: &'a Owned) -> Option<Self> {
        Some(Self {
            settings,
            hs: settings.hosted_send.as_ref()?,
            public_url: settings.public_url.as_deref()?,
            policy: hosted_direct::admission_policy_base(settings)?,
        })
    }
}

/// The campaign as `campaignWithFooter` reads it.
struct Found {
    draft: Draft,
    revision: i32,
    archived: bool,
    /// `draft.requiredNotice`: its footer is the postal address alone.
    notice: bool,
    postal_address: Option<String>,
    found_link: Option<String>,
}

/// The test's route as the precheck decided it (`decided.mails[0]`).
struct Route {
    region: Option<String>,
    /// `connection?.kind === 'shared'`.
    shared: bool,
    pool_tier: Option<String>,
    legacy_names: Option<bool>,
}

fn route(decision: &Map<String, Value>) -> Option<Route> {
    let [mail] = decision.get("mails")?.as_array()?.as_slice() else {
        return None;
    };
    let connection = mail.get("connection").filter(|c| truthy(Some(*c)));
    let of = |name: &str| connection.and_then(|c| c.get(name));
    Some(Route {
        region: mail
            .get("region")
            .and_then(Value::as_str)
            .map(str::to_owned),
        shared: of("kind").is_some_and(|kind| kind == "shared"),
        pool_tier: of("pool_tier").and_then(Value::as_str).map(str::to_owned),
        legacy_names: of("legacy_names").and_then(Value::as_bool),
    })
}

/// What the accept recorded for the test.
#[derive(Default)]
struct Mark {
    /// `snapshot.screenVerdict`.
    verdict: Option<Value>,
    /// The receipt's `screen.status`.
    summary: Option<&'static str>,
    count_screened: bool,
    /// The classifier did not answer: queued unscreened for `screenHeldMail`, never woken for.
    held: bool,
}

struct Prechecked {
    decision: Map<String, Value>,
    probation: bool,
}

struct Accepted {
    body: String,
    wake_keys: Vec<String>,
    wake_header: Option<String>,
}

/// `front-door.ts mayRunAcceptPolicy` for one live transactional mail that did not ask for the
/// screen: the accept's precheck, eligibility and screen run where Hosted screening is on (an
/// override that bypasses the classifier still stamps its verdict) or an override turns the
/// content rules on.
type MeasuredItem = Result<ScreenMeasure, ReadHtmlError>;

fn is_screen_bypassed(ovr: &ScreenPolicyOverrides) -> bool {
    matches!(
        ovr.classifier_mode,
        Some(ClassifierMode::BypassHosted | ClassifierMode::BypassAll)
    )
}

fn oversize_for_message(
    message: &Message,
    hs: &HostedSendConfig,
    ovr: &ScreenPolicyOverrides,
    cached: Option<&MeasuredItem>,
) -> Result<Option<ScreenRefusal>, Failure> {
    if !hs.hosted_screen || is_screen_bypassed(ovr) {
        return Ok(None);
    }
    let Some(measured) = cached else {
        return message.oversize_plain(hs, ovr);
    };
    match measured {
        Ok(measure) => Ok(jevf::assert_screenable(
            measure,
            hs.screen_limits.campaign_bytes,
            ScreenScope::Campaign,
            None,
        )
        .err()),
        Err(ReadHtmlError::OverLimit) => Ok(Some(ScreenRefusal::Unreadable { index: None })),
        Err(ReadHtmlError::TimedOut) => Err(html_screen::timeout_failure()),
    }
}

fn runs_accept_policy(hosted_screen: bool, ovr: &ScreenPolicyOverrides) -> bool {
    hosted_screen
        || matches!(
            ovr.content_rules,
            Some(ContentRulesMode::Enforce | ContentRulesMode::StandardOnly)
        )
}

/// `spam >= threshold && !flagOnly && (required || mode === 'reject')`.
fn rejects(hs: &HostedSendConfig, result: &ScreenResult, flag_only: bool, required: bool) -> bool {
    result.spam >= result.threshold
        && !flag_only
        && (required || hs.screen.mode == ScreenMode::Reject)
}

/// One request after its key was accepted.
struct Run<'a> {
    db: &'a Database,
    site: &'a Site<'a>,
    shared: &'a SharedState,
    prepared: &'a Prepared,
    /// The request's path: the Idempotency-Key's scope.
    path: &'a str,
    request_id: RequestId,
    workspace: &'a str,
    caller: &'a Caller,
    timing: Duration,
}

/// Executes a validated campaign test send request.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    path: &str,
    prepared: Prepared,
    request_id: RequestId,
) -> ExtendedSent {
    let Some(site) = Site::of(settings) else {
        return ExtendedSent::Unowned;
    };
    let started = Instant::now();
    let key = authenticate(db, settings, key_hash, path, &prepared).await;
    let timing = started.elapsed();
    let caller = match key {
        Key::Unowned => return ExtendedSent::Unowned,
        Key::Refused(failure) => {
            return answered(Box::new(Outcome {
                workspace: None,
                timing,
                etag: None,
                status: None,
                content_type: None,
                headers: Vec::new(),
                lease: None,
                result: Err(failure),
            }));
        }
        Key::Caller(caller) => caller,
    };
    let run = Run {
        db,
        site: &site,
        shared,
        prepared: &prepared,
        path,
        request_id,
        workspace: &caller.row.workspace_id,
        caller: &caller,
        timing,
    };
    if let Err(failure) = auth::may_send(&caller.row) {
        return answered(run.failed(failure));
    }
    // The overrides are read once, here, never inside a transaction; every policy of this request
    // is resolved from this one snapshot.
    let active = shared.overrides.load(OverrideExec::Pool(db), true).await;
    let source = overrides::screen_source_of(Some(&caller.key_id), false);
    let ovr = overrides::screen_policy_overrides_from(&active, Some(run.workspace), Some(source));
    let key = prepared.key.as_deref();
    if let Some(key) = key {
        match run.claim(key).await {
            Ok(None) => {}
            Ok(Some(state)) => return answered(run.replayed(&state).await),
            Err(failure) => return answered(run.failed(failure)),
        }
    }
    match run.send(&ovr, key).await {
        Ok(accepted) => ExtendedSent::Answered {
            outcome: run.outcome(None, Vec::new(), Ok(accepted.body)),
            wake_keys: accepted.wake_keys,
            wake_header: accepted.wake_header,
            job_wake: 0,
        },
        Err(stop) => {
            if let Some(key) = key
                && stop.release
            {
                run.release(key).await;
            }
            // After the release, as app.ts onError runs after idempotent()'s.
            if stop.limit_reached {
                run.limit_reached().await;
            }
            answered(stop.outcome)
        }
    }
}

impl Run<'_> {
    fn outcome(
        &self,
        status: Option<(StatusCode, Option<&'static str>)>,
        headers: Vec<(HeaderName, HeaderValue)>,
        result: Result<String, Failure>,
    ) -> Box<Outcome> {
        Box::new(Outcome {
            workspace: Some(self.workspace.to_owned()),
            timing: self.timing,
            etag: None,
            status,
            content_type: None,
            headers,
            lease: None,
            result,
        })
    }

    fn failed(&self, failure: Failure) -> Box<Outcome> {
        self.outcome(None, Vec::new(), Err(failure))
    }

    fn exact(&self, refusal: &Exact) -> Box<Outcome> {
        self.outcome(
            Some((refusal.status, Some(refusal.code))),
            refusal.headers(),
            Ok(refusal.body(&self.request_id)),
        )
    }

    /// A refusal of a request that wrote nothing: its Idempotency-Key is released.
    fn refuse(&self, failure: Failure) -> Stop {
        Stop::release(self.failed(failure))
    }

    fn warn(&self, code: &'static str) {
        log::write(
            "warn",
            vec![
                ("requestId", self.request_id.to_string().into()),
                ("code", code.into()),
                ("workspaceId", self.workspace.into()),
            ],
        );
    }

    // ----- the Idempotency-Key's claim -----

    async fn claim_once(&self, key: &str) -> Result<Option<Map<String, Value>>, Failure> {
        let values: [&(dyn ToSql + Sync); 5] = [
            &self.workspace,
            &self.caller.key_id,
            &self.path,
            &key,
            &self.prepared.hash,
        ];
        let rows = self.db.query(&CLAIM, &values).await?;
        let row = rows.first().ok_or_else(Failure::internal)?;
        match column::<Option<Value>>(row, "state")? {
            None => Ok(None),
            Some(Value::Object(state)) => Ok(Some(state)),
            Some(_) => Err(Failure::internal()),
        }
    }

    /// `idempotent()`'s claim, committed before anything of the campaign is read: nothing when
    /// this request now owns the key, otherwise the state the replay rule answers. Under the fence
    /// a claim of this request left pending over ten minutes wrote nothing: it is freed and
    /// claimed again, once.
    async fn claim(&self, key: &str) -> Result<Option<Map<String, Value>>, Failure> {
        let hash = self.prepared.hash.as_str();
        let mut state = self.claim_once(key).await?;
        let stale = state
            .as_ref()
            .is_some_and(|state| crashed(state, hash, clock::unix_ms()));
        if self.site.settings.claim_fence && stale {
            let values: [&(dyn ToSql + Sync); 5] = [
                &self.workspace,
                &self.caller.key_id,
                &self.path,
                &key,
                &self.prepared.hash,
            ];
            self.db.query(&CLAIM_FREE_CRASHED, &values).await?;
            state = self.claim_once(key).await?;
            // Still pending: younger by the database's clock, or another retry's new claim. Either is in flight.
            if state.as_ref().is_some_and(|state| pending(state, hash)) {
                return Err(in_progress());
            }
        }
        Ok(state)
    }

    /// Frees the claim of a request that wrote nothing (under the fence, only while it is still
    /// this request's). Best effort, as TypeScript's.
    async fn release(&self, key: &str) {
        let released = if self.site.settings.claim_fence {
            let values: [&(dyn ToSql + Sync); 5] = [
                &self.workspace,
                &self.caller.key_id,
                &self.path,
                &key,
                &self.prepared.hash,
            ];
            self.db.query(&CLAIM_RELEASE_FENCED, &values).await
        } else {
            let values: [&(dyn ToSql + Sync); 4] =
                [&self.workspace, &self.caller.key_id, &self.path, &key];
            self.db.query(&CLAIM_RELEASE, &values).await
        };
        if released.is_err() {
            self.warn("IDEMPOTENCY_CLAIM_NOT_RELEASED");
        }
    }

    /// The stored receipt of a finished request, once `campaignReplay` has checked that a key
    /// limited to domains still reaches the campaign: a replay is a read too.
    async fn replayed(&self, state: &Map<String, Value>) -> Box<Outcome> {
        let receipt = match replay(state, &self.prepared.hash, clock::unix_ms()) {
            Ok(receipt) => receipt,
            Err(failure) => return self.failed(failure),
        };
        if !self.caller.row.domains.is_empty() {
            let domains = Value::from(self.caller.row.domains.clone());
            let values: [&(dyn ToSql + Sync); 3] =
                [&self.workspace, &self.prepared.campaign_id, &domains];
            match self.db.query(&CAMPAIGN_VISIBLE, &values).await {
                Ok(rows) if rows.is_empty() => {
                    return self.failed(crate::reads::not_found("Campaign"));
                }
                Ok(_) => {}
                Err(failure) => return self.failed(failure),
            }
        }
        self.outcome(None, Vec::new(), Ok(receipt.body()))
    }

    /// A send refused at the daily limit is also told by email, at most once a day
    /// (auth/notices.ts limitReached). Best effort, and never this request's failure. The
    /// operators' card (operator/alerts.ts dailyLimitAlert) is not queued from here, which is
    /// written down where they are configured.
    async fn limit_reached(&self) {
        let notice = format!("ant_{}", uuid::Uuid::new_v4().simple());
        let today = clock::now_iso();
        let dedupe = format!(
            "limit:{}:{}",
            self.workspace,
            today.get(..10).unwrap_or_default()
        );
        let (kind, data) = ("limit_reached", json!({}));
        let values: [&(dyn ToSql + Sync); 8] = [
            &notice,
            &self.workspace,
            &kind,
            &dedupe,
            &data,
            &self.workspace,
            &self.workspace,
            &kind,
        ];
        if self.db.query(&LIMIT_NOTICE, &values).await.is_err() {
            self.warn("NOTICE_NOT_QUEUED");
        }
        if self.site.hs.operator_slack_configured {
            self.warn("OPERATOR_ALERT_NOT_QUEUED");
        }
    }

    // ----- the route's work, outside every transaction -----

    /// `campaignWithFooter`: nothing for a campaign the key does not reach.
    async fn campaign(&self) -> Result<Option<Found>, Failure> {
        let settings = self.site.settings;
        let domains = Value::from(self.caller.row.domains.clone());
        let builtin = builtin_domain(settings);
        let links = has_link_hosts(settings);
        let values: [&(dyn ToSql + Sync); 7] = [
            &self.workspace,
            &self.prepared.campaign_id,
            &domains,
            &settings.multi_tenant,
            &settings.senders,
            &builtin,
            &links,
        ];
        let rows = self.db.query(&CAMPAIGN, &values).await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        if column::<bool>(row, "not_read")? {
            // Saved since the key's statement into a draft TypeScript answers. The key is charged,
            // so the request cannot be passed on: it is refused as a campaign that changed under
            // its test, and its retry is TypeScript's.
            self.warn("CAMPAIGN_TEST_DRAFT_CHANGED");
            let mut failure = Failure::known(
                StatusCode::CONFLICT,
                "CAMPAIGN_LOCKED",
                "The campaign changed while it was being sent; fetch it and try again.",
            );
            failure.retryable = true;
            return Err(failure);
        }
        let draft: Value = column(row, "draft")?;
        Ok(Some(Found {
            draft: Draft::read(&draft).ok_or_else(Failure::internal)?,
            revision: column(row, "revision")?,
            archived: column(row, "archived")?,
            notice: column(row, "notice")?,
            postal_address: column(row, "postal_address")?,
            found_link: column(row, "found_link")?,
        }))
    }

    /// `admitCampaignTest`: the address is the workspace's own, and this hour has room for the
    /// test, which it takes. Its own statement, committed before the screen reads the copy.
    async fn own_address(&self) -> Result<(), Stop> {
        let to = self.prepared.to.as_str();
        let address = to.to_ascii_lowercase();
        let host = address.split('@').nth(1).unwrap_or_default();
        let simulator = !hosted_direct::is_real_destination(&address);
        let values: [&(dyn ToSql + Sync); 5] = [
            &self.workspace,
            &simulator,
            &address,
            &host,
            &TESTS_PER_HOUR,
        ];
        let rows = self
            .db
            .query(&OWN_ADDRESS, &values)
            .await
            .map_err(|failure| self.refuse(failure))?;
        let read = |row: &Row| -> Result<(bool, bool, i64), Failure> {
            Ok((
                column(row, "own")?,
                column(row, "charged")?,
                column(row, "reset_ms")?,
            ))
        };
        let (own, charged, reset_ms) = rows
            .first()
            .ok_or_else(Failure::internal)
            .and_then(read)
            .map_err(|failure| self.refuse(failure))?;
        if !own {
            return Err(self.refuse(not_owned(to)));
        }
        if !charged {
            return Err(match test_limit(reset_ms) {
                Some(limit) => Stop::release(self.exact(&limit)),
                None => self.refuse(Failure::internal()),
            });
        }
        Ok(())
    }

    /// The policy parameter: the installation's side, then the test's (`stage`, `locks`, its one
    /// mail and the charge of one recipient, never marketing). The admission itself names the
    /// campaign and the revision that was rendered.
    fn policy(&self, locks: &str, mail: Value, revision: Option<i32>) -> Value {
        let mut policy = self.site.policy.clone();
        let mut put = |name: &str, value: Value| {
            policy.insert(name.to_owned(), value);
        };
        put("stage", "send".into());
        put("locks", locks.into());
        put("mails", Value::Array(vec![mail]));
        put("cost", json!(1));
        put("marketing", json!(0));
        put("billable", json!(1));
        if let Some(revision) = revision {
            put(
                "campaign",
                json!({ "id": self.prepared.campaign_id, "revision": revision }),
            );
        }
        Value::Object(policy)
    }

    /// The decision, or its refusal as the API's error (`admitted`).
    fn decided(
        &self,
        decision: Option<Value>,
        oversize: &[Option<ScreenRefusal>],
    ) -> Result<Map<String, Value>, Stop> {
        let Some(Value::Object(decision)) = decision else {
            return Err(self.refuse(Failure::internal()));
        };
        if decision.get("allowed") == Some(&Value::Bool(true)) {
            return Ok(decision);
        }
        let refused = hosted_direct::render_admission_refusal(
            self.site.settings,
            &decision,
            false,
            1,
            oversize,
            Some(self.workspace.to_owned()),
            self.timing,
            &self.request_id,
        );
        Err(Stop {
            outcome: refused.outcome,
            release: true,
            limit_reached: refused.limit_reached,
        })
    }

    /// The precheck: `send_admission` outside the send locks, and whether the workspace is on probation.
    async fn precheck(
        &self,
        policy: &Value,
        oversize: &[Option<ScreenRefusal>],
    ) -> Result<Prechecked, Stop> {
        let actor = json!({ "id": self.caller.key_id, "domains": self.caller.row.domains });
        let values: [&(dyn ToSql + Sync); 4] = [&self.workspace, &actor, policy, &self.workspace];
        let rows = self
            .db
            .query(&PRECHECK, &values)
            .await
            .map_err(|failure| self.refuse(failure))?;
        let read = |row: &Row| -> Result<(Option<Value>, Option<String>), Failure> {
            Ok((column(row, "s")?, column(row, "probation")?))
        };
        let (decision, probation) = rows
            .first()
            .ok_or_else(Failure::internal)
            .and_then(read)
            .map_err(|failure| self.refuse(failure))?;
        Ok(Prechecked {
            decision: self.decided(decision, oversize)?,
            probation: probation.is_some(),
        })
    }

    /// `checkRecipientsEligible` for the one address, transactional and outside any conversation.
    async fn eligible(&self) -> Result<(), Stop> {
        let input = json!([{
            "ord": 0,
            "marketing": false,
            "destinations": [self.prepared.to.to_ascii_lowercase()],
            "reply_authors": [],
            "topic": null,
        }]);
        let values: [&(dyn ToSql + Sync); 2] = [&input, &self.workspace];
        let rows = self
            .db
            .query(&ELIGIBILITY, &values)
            .await
            .map_err(|failure| self.refuse(failure))?;
        if rows.is_empty() {
            return Ok(());
        }
        let found = rows
            .iter()
            .map(|row| {
                Ok(json!({
                    "ord": column::<i32>(row, "ord")?,
                    "email": column::<String>(row, "email")?,
                    "reason": column::<String>(row, "reason")?,
                }))
            })
            .collect::<Result<Vec<Value>, Failure>>()
            .map_err(|failure| self.refuse(failure))?;
        Err(self.ineligible(&found))
    }

    /// `422 RECIPIENT_INELIGIBLE`: nothing was queued, so a retry is judged again.
    fn ineligible(&self, found: &[Value]) -> Stop {
        Stop::release(hosted_direct::render_ineligible_refusal(
            found,
            false,
            1,
            Some(self.workspace.to_owned()),
            self.timing,
            &self.request_id,
        ))
    }

    /// `front-door.ts screenOutgoingAtAccept` for the test: its content policy from the one
    /// overrides snapshot, then the classifier, asked outside every lock and before anything
    /// enters `sending_emails`. A rejection refuses the request; an outage holds the mail. A
    /// probation sender's test goes out as the copy the screen read.
    #[allow(clippy::too_many_arguments)]
    async fn screen(
        &self,
        ovr: &ScreenPolicyOverrides,
        route: &Route,
        probation: bool,
        id: &str,
        message: &mut Message,
        current_measure: &mut Option<MeasuredItem>,
        screen_budget: &mut Option<SendScreenBudget>,
    ) -> Result<Mark, Stop> {
        let hs = self.site.hs;
        let cfg = PolicyConfig {
            hosted_screen: hs.hosted_screen,
            trusted_pool: hs.trusted_pool,
            builtin_domain: self.site.settings.builtin_domain.as_deref(),
        };
        let input = PolicyInput {
            shared: route.shared,
            pool_tier: route.pool_tier.as_deref(),
            legacy_names: route.legacy_names,
            from: &message.from,
            probation,
            simulated: false,
            kind: "transactional",
            screen: false,
        };
        let policy = overrides::resolve_hosted_content_policy(&cfg, &input, ovr);
        // What the classifier would be asked without the operator's override.
        let unforced = overrides::resolve_hosted_content_policy(
            &cfg,
            &input,
            &ScreenPolicyOverrides::default(),
        )
        .screened;
        let rules = policy.rules.map(ContentRules::as_str);
        let measure_needed = hs.hosted_screen && !is_screen_bypassed(ovr);
        let has_html = message.html.as_deref().is_some_and(|h| !h.is_empty());
        let (copy, copy_measure) = if has_html
            && (policy.rules.is_some() || (policy.screened && current_measure.is_none()))
        {
            let budget =
                screen_budget.get_or_insert_with(|| SendScreenBudget::single(self.workspace));
            let msg = message.clone();
            let policy_rules = policy.rules;
            let screened = policy.screened;
            let measure_copy = policy.screened
                || (ovr.classifier_override_id.is_some() && unforced && measure_needed);
            let need_raw = current_measure.is_none();
            let (copy, copy_measure, raw_measure) = budget
                .run(move || {
                    let copy = match policy_rules {
                        Some(ContentRules::Probation) => msg
                            .hosted_copy(true)
                            .map_err(|err| err.into_failure(None))?,
                        Some(ContentRules::Standard) => {
                            msg.hosted_copy(false)
                                .map_err(|err| err.into_failure(None))?;
                            None
                        }
                        None => None,
                    };
                    let copy_measure = if measure_copy
                        && let Some(ref c) = copy
                        && c.html.as_deref().is_some_and(|h| !h.is_empty())
                    {
                        if !crate::html::check_budget_now() {
                            return Err(html_screen::timeout_failure());
                        }
                        let m = jevf::measure_screen(c.html.as_deref(), c.text.as_deref(), None);
                        if matches!(m, Err(ReadHtmlError::TimedOut)) {
                            return Err(html_screen::timeout_failure());
                        }
                        Some(m)
                    } else {
                        None
                    };
                    let raw_measure = if copy.is_none() && screened && need_raw {
                        if !crate::html::check_budget_now() {
                            return Err(html_screen::timeout_failure());
                        }
                        let m =
                            jevf::measure_screen(msg.html.as_deref(), msg.text.as_deref(), None);
                        if matches!(m, Err(ReadHtmlError::TimedOut)) {
                            return Err(html_screen::timeout_failure());
                        }
                        Some(m)
                    } else {
                        None
                    };
                    Ok((copy, copy_measure, raw_measure))
                })
                .await
                .map_err(|failure| self.refuse(failure))?;
            if let Some(m) = raw_measure {
                *current_measure = Some(m);
            }
            (copy, copy_measure)
        } else {
            // Plain-text message (or non-screened HTML with no content rules): no pool hop.
            let copy = match policy.rules {
                Some(ContentRules::Probation) => message
                    .hosted_copy(true)
                    .map_err(|err| self.refuse(err.into_failure(None)))?,
                Some(ContentRules::Standard) | None => None,
            };
            (copy, None)
        };
        let mut mark = Mark::default();
        if !policy.screened {
            if let Some(by) = &ovr.classifier_override_id
                && unforced
            {
                // Unscreened only because an operator's override says so: the bypass is on the record.
                mark.verdict = Some(json!({
                    "status": "skipped",
                    "reason": format!("override:{by}"),
                    "rules": rules,
                }));
                mark.summary = Some("skipped");
                if let Some(copy) = copy {
                    *message = copy;
                    *current_measure = copy_measure;
                }
            }
            return Ok(mark);
        }
        let asked = {
            let current: &Message = message;
            let snapshot = copy.as_ref().unwrap_or(current).screen_snapshot();
            let precomputed_measure = if copy.is_some() {
                copy_measure.as_ref()
            } else {
                current_measure.as_ref()
            };
            // The call record is the one TypeScript writes for any accept: it names no campaign.
            let call = ScreenCallContext {
                email_id: Some(id),
                workspace_id: Some(self.workspace),
                campaign_id: None,
                region: route.region.as_deref(),
                shard: None,
                kind: Some("transactional"),
                required: Some(policy.required),
            };
            let request = ScreenRequest {
                cfg: &hs.screen,
                limits: &hs.screen_limits,
                overrides: self.shared.overrides.as_ref(),
                multi_tenant: true,
                workspace_id: self.workspace,
                snapshot: &snapshot,
                required: policy.required,
                call: Some(call),
                options: ScreenOptions {
                    is_campaign_test: true,
                    ..ScreenOptions::default()
                },
                precomputed_measure,
                screen_budget: screen_budget.as_ref(),
            };
            self.shared.jevf.screen_snapshot(request).await
        };
        let flag_only = ovr.classifier_mode == Some(ClassifierMode::Flag);
        match asked {
            Ok(result) if rejects(hs, &result, flag_only, policy.required) => {
                return Err(self.rejected(id, &result, policy.hosted).await);
            }
            Ok(result) => {
                if result.spam >= result.threshold {
                    log::write(
                        "warn",
                        vec![
                            ("code", "CONTENT_SPAM_SUSPECTED".into()),
                            ("workspaceId", self.workspace.into()),
                            ("emailId", id.into()),
                            ("spam", result.spam.into()),
                            ("model", result.model.as_str().into()),
                        ],
                    );
                }
                let mut verdict = Map::new();
                verdict.insert("status".into(), "passed".into());
                verdict.insert("spam".into(), result.spam.into());
                verdict.insert("model".into(), result.model.into());
                if let Some(digest) = result.digest {
                    verdict.insert("digest".into(), digest.into());
                }
                verdict.insert("rules".into(), rules.into());
                mark.verdict = Some(Value::Object(verdict));
                mark.summary = Some("passed");
                mark.count_screened = policy.hosted;
                if let Some(copy) = copy {
                    *message = copy;
                    *current_measure = copy_measure;
                }
            }
            Err(ScreenError::Unavailable { message: why }) => {
                // Accepted and held (screened = false): screenHeldMail screens it once the
                // classifier recovers, and the dispatcher never sends a row without a verdict.
                mark.held = true;
                let why: String = why.chars().take(200).collect();
                log::write(
                    "warn",
                    vec![
                        ("code", "CONTENT_SCREEN_HELD".into()),
                        ("workspaceId", self.workspace.into()),
                        ("emailId", id.into()),
                        ("region", route.region.as_deref().into()),
                        ("kind", "transactional".into()),
                        ("required", policy.required.into()),
                        ("message", why.into()),
                    ],
                );
            }
            // The screen's own refusal of the content ends the request, after the call records are written.
            Err(ScreenError::Refused(refusal)) => {
                self.shared.jevf.flush_calls(self.db).await;
                return Err(self.refuse(jevf::screen_refusal_to_failure(&refusal)));
            }
            Err(ScreenError::TimedOut) => {
                self.shared.jevf.flush_calls(self.db).await;
                return Err(self.refuse(html_screen::timeout_failure()));
            }
            Err(ScreenError::Busy) => {
                self.shared.jevf.flush_calls(self.db).await;
                return Err(self.refuse(screen_pool::pool_busy_failure()));
            }
        }
        self.shared.jevf.flush_calls(self.db).await;
        Ok(mark)
    }

    /// The classifier's rejection: a verdict of mail on the shared connection counts toward
    /// reputation though nothing enters `sending_emails`, in a statement of its own outside any
    /// transaction, its failure swallowed.
    async fn rejected(&self, id: &str, result: &ScreenResult, hosted: bool) -> Stop {
        if hosted {
            let counted = json!([{ "recipients": [self.prepared.to], "rejected": 1 }]);
            let values: [&(dyn ToSql + Sync); 2] = [&self.workspace, &counted];
            drop(self.db.query(&SCREEN_REJECTED, &values).await);
        }
        log::write(
            "warn",
            vec![
                ("code", "CONTENT_REJECTED_SPAM".into()),
                ("workspaceId", self.workspace.into()),
                ("emailId", id.into()),
                ("spam", result.spam.into()),
                ("model", result.model.as_str().into()),
                ("threshold", result.threshold.into()),
            ],
        );
        self.shared.jevf.flush_calls(self.db).await;
        self.refuse(Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "CONTENT_REJECTED_SPAM",
            "The content classifier judged this message to be deceptive or harmful.",
        ))
    }

    // ----- the admission -----

    /// The admission statement's row: the decision, unless it refused or the recipient is
    /// ineligible (then nothing was written).
    fn admitted(
        &self,
        rows: &[Row],
        oversize: &[Option<ScreenRefusal>],
    ) -> Result<Map<String, Value>, Stop> {
        let read = |row: &Row| -> Result<(Option<Value>, Option<Value>), Failure> {
            Ok((column(row, "s")?, column(row, "ineligible")?))
        };
        let (decision, ineligible) = rows
            .first()
            .ok_or_else(Failure::internal)
            .and_then(read)
            .map_err(|failure| self.refuse(failure))?;
        let decision = self.decided(decision, oversize)?;
        if let Some(Value::Array(found)) = &ineligible
            && !found.is_empty()
        {
            return Err(self.ineligible(found));
        }
        Ok(decision)
    }

    /// `completeHeld` under the fence (false when the claim is no longer this request's), else `complete`.
    async fn complete(
        &self,
        tx: &mut WriteTx<'_>,
        key: &str,
        receipt: &Value,
    ) -> Result<bool, Failure> {
        if self.site.settings.claim_fence {
            let values: [&(dyn ToSql + Sync); 6] = [
                receipt,
                &self.workspace,
                &self.caller.key_id,
                &self.path,
                &key,
                &self.prepared.hash,
            ];
            let rows = tx
                .query(&CLAIM_COMPLETE_FENCED, &values)
                .await
                .map_err(db::DbError::into_failure)?;
            return Ok(rows.len() == 1);
        }
        let values: [&(dyn ToSql + Sync); 5] = [
            receipt,
            &self.workspace,
            &self.caller.key_id,
            &self.path,
            &key,
        ];
        tx.query(&CLAIM_COMPLETE, &values)
            .await
            .map_err(db::DbError::into_failure)?;
        Ok(true)
    }

    /// The one admission statement, sent once and never again. Without an Idempotency-Key it is its
    /// own transaction, and a lost answer is SEND_RESULT_UNKNOWN. With one, the statement and the
    /// claim's completion commit together: the claim is released for whatever ended before COMMIT
    /// was sent (nothing can have been written), kept when the claim was lost to another attempt,
    /// and kept when the commit's own outcome is unknown (the key then answers
    /// IDEMPOTENCY_IN_PROGRESS, later IDEMPOTENCY_OUTCOME_UNKNOWN, never a second send).
    async fn store(
        &self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
        claim: Option<(&str, &Value)>,
        oversize: &[Option<ScreenRefusal>],
    ) -> Result<Map<String, Value>, Stop> {
        let Some((key, receipt)) = claim else {
            let rows = self
                .db
                .query(statement, values)
                .await
                .map_err(|failure| Stop::keep(self.failed(failure)))?;
            return self.admitted(&rows, oversize);
        };
        let begun = writes::begin_tx_with_timeout(self.db, db::STATEMENT_DEADLINE).await;
        let (mut conn, deadline) = begun.map_err(|failure| self.refuse(failure))?;
        let mut tx = conn
            .transaction(deadline)
            .await
            .map_err(|failure| self.refuse(failure))?;
        let ran = match tx.query(statement, values).await {
            Ok(rows) => self.admitted(&rows, oversize),
            Err(error) => Err(self.refuse(error.into_failure())),
        };
        let decision = match ran {
            Ok(decision) => decision,
            Err(stop) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                return Err(stop);
            }
        };
        match self.complete(&mut tx, key, receipt).await {
            Ok(true) => {}
            Ok(false) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                return Err(Stop::keep(self.failed(claim_lost())));
            }
            Err(failure) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                return Err(self.refuse(failure));
            }
        }
        match tx.commit_send().await {
            Ok(()) => {
                conn.recycle();
                Ok(decision)
            }
            Err(failure) => Err(Stop {
                release: failure.code != "SEND_RESULT_UNKNOWN",
                limit_reached: false,
                outcome: self.failed(failure),
            }),
        }
    }

    /// The route's work, then `admitSends`: the campaign and its copy, the test's own gate, the
    /// footer, the accept's precheck, eligibility and screen outside the send locks, then the
    /// admission, which locks the campaign and requires the revision that was rendered.
    async fn send(&self, ovr: &ScreenPolicyOverrides, key: Option<&str>) -> Result<Accepted, Stop> {
        let (site, prepared) = (self.site, self.prepared);
        let found = match self.campaign().await {
            Ok(Some(found)) => found,
            Ok(None) => return Err(self.refuse(crate::reads::not_found("Campaign"))),
            Err(failure) => return Err(self.refuse(failure)),
        };
        if found.archived {
            return Err(self.refuse(Failure::known(
                StatusCode::CONFLICT,
                "CAMPAIGN_ARCHIVED",
                "Restore this campaign before sending a test.",
            )));
        }
        let regional = site.settings.regional_sending == Some(true);
        let has_draft_html = found
            .draft
            .html
            .as_deref()
            .is_some_and(|html| !previews_r6b::is_blank_html(html));
        let mut screen_budget = has_draft_html.then(|| SendScreenBudget::single(self.workspace));
        let mut message = if let Some(budget) = screen_budget.as_ref() {
            let draft = found.draft.clone();
            let to = prepared.to.clone();
            let data = prepared.data.clone();
            let composed = budget
                .run(move || {
                    let rendered = rendered_text(&draft)?;
                    if !crate::html::check_budget_now() {
                        return Err(html_screen::timeout_failure());
                    }
                    let message = match compose(
                        &draft,
                        &to,
                        &data,
                        rendered.html.as_deref(),
                        rendered.text.as_deref(),
                        regional,
                    ) {
                        Ok(message) => message,
                        Err(err) => return Ok(Err(err)),
                    };
                    if let Some(html) = message.html.as_deref().filter(|h| !h.is_empty()) {
                        if !crate::html::check_budget_now() {
                            return Err(html_screen::timeout_failure());
                        }
                        html_screen::validate_html_urls(html)
                            .map_err(|err| err.into_failure(None))?;
                    }
                    Ok(Ok(message))
                })
                .await
                .map_err(|failure| self.refuse(failure))?;
            match composed.map_err(content_refusal) {
                Ok(message) => message,
                Err(Refusal::Failure(failure)) => return Err(self.refuse(failure)),
                Err(Refusal::Exact(refusal)) => return Err(Stop::release(self.exact(&refusal))),
            }
        } else {
            let rendered = RenderedContent {
                html: None,
                text: None,
            };
            let composed = compose(
                &found.draft,
                &prepared.to,
                &prepared.data,
                rendered.html.as_deref(),
                rendered.text.as_deref(),
                regional,
            );
            match composed.map_err(content_refusal) {
                Ok(message) => message,
                Err(Refusal::Failure(failure)) => return Err(self.refuse(failure)),
                Err(Refusal::Exact(refusal)) => return Err(Stop::release(self.exact(&refusal))),
            }
        };
        self.own_address().await?;
        // The footer as recipients get it, its link the placeholder on the link origin found with
        // the campaign, else PUBLIC_URL (an installation without link hosts): a required notice
        // has neither.
        let origin = (!found.notice).then(|| {
            found
                .found_link
                .as_deref()
                .filter(|origin| !origin.is_empty())
                .unwrap_or(site.public_url)
        });
        let measure_needed = site.hs.hosted_screen && !is_screen_bypassed(ovr);
        let mut current_measure: Option<MeasuredItem> = None;
        if let Some(mut html) = message.html.take() {
            let budget =
                screen_budget.get_or_insert_with(|| SendScreenBudget::single(self.workspace));
            let url = unsubscribe_placeholder(origin.unwrap_or(site.public_url));
            let mut text = message.text.take();
            let postal = found.postal_address.clone();
            let notice = found.notice;
            let (html, text, measured) = budget
                .run(move || {
                    previews_r6b::add_campaign_footer(
                        &mut html,
                        &mut text,
                        &url,
                        None,
                        postal.as_deref(),
                        notice,
                    )?;
                    if !crate::html::check_budget_now() {
                        return Err(html_screen::timeout_failure());
                    }
                    let measured = if measure_needed {
                        let m = jevf::measure_screen(Some(&html), text.as_deref(), None);
                        if matches!(m, Err(ReadHtmlError::TimedOut)) {
                            return Err(html_screen::timeout_failure());
                        }
                        Some(m)
                    } else {
                        None
                    };
                    Ok((html, text, measured))
                })
                .await
                .map_err(|failure| self.refuse(failure))?;
            message.html = Some(html);
            message.text = text;
            current_measure = measured;
        } else {
            let link = origin.map(unsubscribe_placeholder);
            let mut text = message.text.clone().unwrap_or_default();
            let before = text.len();
            add_footer(&mut text, link.as_deref(), found.postal_address.as_deref());
            if message.text.is_some() || text.len() != before {
                message.text = Some(text);
            }
        }
        message.link_origin = origin.map(str::to_owned);

        let millis = u64::try_from(clock::unix_ms()).unwrap_or_default();
        let id = send::email_id(millis, uuid::Uuid::new_v4().into_bytes());
        let mut mark = Mark::default();
        if runs_accept_policy(site.hs.hosted_screen, ovr) {
            let oversize = oversize_for_message(&message, site.hs, ovr, current_measure.as_ref())
                .map_err(|failure| self.refuse(failure))?;
            let mail = message.policy_mail(oversize.is_some());
            let check = self.policy("none", mail, None);
            let pre = self
                .precheck(&check, std::slice::from_ref(&oversize))
                .await?;
            self.eligible().await?;
            let route = route(&pre.decision).ok_or_else(|| self.refuse(Failure::internal()))?;
            mark = self
                .screen(
                    ovr,
                    &route,
                    pre.probation,
                    &id,
                    &mut message,
                    &mut current_measure,
                    &mut screen_budget,
                )
                .await?;
        }

        // admitSends measures and sizes the copy the mail goes out as, reusing the cached
        // blocking-pool measurement when HTML was rendered or rewritten.
        let oversize = oversize_for_message(&message, site.hs, ovr, current_measure.as_ref())
            .map_err(|failure| self.refuse(failure))?;
        let mail = message.policy_mail(oversize.is_some());
        let take = self.policy("take", mail, Some(found.revision));
        let receipt = Receipt {
            id,
            simulated: false,
            screen: mark.summary,
        };
        let snapshot = message.snapshot(&prepared.to, &prepared.campaign_id, mark.verdict.as_ref());
        let rows = json!([{
            "ord": 0,
            "id": receipt.id,
            "snapshot": snapshot,
            "screened": !mark.held,
            "count_screened": mark.count_screened,
            "marketing": false,
            "destinations": [prepared.to.to_ascii_lowercase()],
            "reply_authors": [],
        }]);
        let statement: &Statement = if mark.count_screened {
            &ADMISSION_COUNTED
        } else {
            &ADMISSION
        };
        let permissions = Value::from(self.caller.row.permissions.clone());
        let domains = Value::from(self.caller.row.domains.clone());
        let (simulated, status, scheduled_at) = (false, "queued", None::<&str>);
        let values: [&(dyn ToSql + Sync); 9] = [
            &self.caller.key_id,
            &self.workspace,
            &permissions,
            &domains,
            &rows,
            &take,
            &simulated,
            &status,
            &scheduled_at,
        ];
        let stored = receipt.stored();
        let claim = key.map(|key| (key, &stored));
        let decision = self
            .store(statement, &values, claim, std::slice::from_ref(&oversize))
            .await?;
        let (wake_keys, wake_header) = hosted_direct::dispatch_wake(&decision, &[mark.held]);
        Ok(Accepted {
            body: receipt.body(),
            wake_keys,
            wake_header,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(body: &str) -> Option<Prepared> {
        parse("cmp_1".to_owned(), body.as_bytes(), None)
    }

    fn values(pairs: Value) -> Map<String, Value> {
        pairs.as_object().cloned().unwrap_or_default()
    }

    /// A canonical draft, with the members `extra` sets.
    fn draft(extra: Value) -> Draft {
        let mut draft = json!({
            "from": "news@hosted.example",
            "subject": "Hello {{first}}",
            "region": "us-east-1",
        });
        for (name, value) in values(extra) {
            draft[name.as_str()] = value;
        }
        Draft::read(&draft).unwrap()
    }

    fn message() -> Message {
        Message {
            from: "News@Hosted.Example".to_owned(),
            from_name: Some("News".to_owned()),
            reply_to: vec!["r@hosted.example".to_owned()],
            region: Some("us-east-1".to_owned()),
            subject: "Hi".to_owned(),
            html: None,
            text: Some("Body \u{202e}é".to_owned()),
            preview_text: Some("Soon".to_owned()),
            link_origin: Some("https://links.hosted.example".to_owned()),
        }
    }

    #[test]
    fn only_the_canonical_body_is_read() {
        let plain = parsed(r#"{"to":"Me@Example.com"}"#).unwrap();
        assert_eq!(plain.campaign_id, "cmp_1");
        assert_eq!(plain.to, "Me@Example.com");
        assert!(plain.data.is_empty() && plain.key.is_none());
        // The hash is the schema's output: `data` is `{}` when the body has none.
        let hash = writes::request_hash(&json!({ "to": "Me@Example.com", "data": {} }));
        assert!(hash.is_some());
        assert_eq!(Some(plain.hash), hash);
        let with = parsed(
            r#"{"data":{"first":"Ada","n":3,"vip":true,"gone":null},"to":"me@example.com"}"#,
        )
        .unwrap();
        assert_eq!(with.data.len(), 4);
        assert_ne!(Some(with.hash), hash);
        let keyed = parse(
            "cmp_1".to_owned(),
            br#"{"to":"me@example.com"}"#,
            Some("key-1"),
        )
        .unwrap();
        assert_eq!(keyed.key.as_deref(), Some("key-1"));

        for body in [
            "[]",
            r#""me@example.com""#,
            "{}",
            r#"{"to":"me@example.com","senderId":"snd_1"}"#,
            r#"{"to":"me@example.com","extra":1}"#,
            r#"{"to":["me@example.com"]}"#,
            r#"{"to":"not an address"}"#,
            r#"{"to":"me'@example.com"}"#,
            r#"{"to":"me@example.com","data":[]}"#,
            r#"{"to":"me@example.com","data":{"a":{"b":1}}}"#,
            r#"{"to":"me@example.com","data":{"a":[1]}}"#,
            r#"{"to":"me@example.com","data":{"__proto__":"x"}}"#,
            r#"{"to":"me@example.com","data":{"n":9007199254740993}}"#,
            r#"{"to":"me@example.com","data":{"a":"b\u0000"}}"#,
            r#"{"to":"me@example.com""#,
        ] {
            assert!(parsed(body).is_none(), "{body}");
        }
        let many: Vec<String> = (0..=DATA_KEYS).map(|n| format!(r#""k{n}":1"#)).collect();
        let crowded = format!(r#"{{"to":"me@example.com","data":{{{}}}}}"#, many.join(","));
        assert!(parsed(&crowded).is_none());
        let bom = b"\xef\xbb\xbf{\"to\":\"me@example.com\"}";
        assert!(parse("cmp_1".to_owned(), bom, None).is_none());
        let not_utf8 = b"{\"to\":\"me@example.com\",\"data\":{\"a\":\"\xff\"}}";
        assert!(parse("cmp_1".to_owned(), not_utf8, None).is_none());
        let large = format!(
            r#"{{"to":"me@example.com","data":{{"a":"{}"}}}}"#,
            "x".repeat(CAMPAIGN_TEST_MAX_BODY)
        );
        assert!(parsed(&large).is_none());
    }

    #[test]
    fn a_served_domain_carries_no_footer_link() {
        assert_eq!(origin_host("https://nightmail.dev"), "nightmail.dev");
        assert_eq!(origin_host("https://mail.example:8443"), "mail.example");
        assert!(SERVED_DOMAINS.contains(&origin_host("https://bane.mx")));
        assert!(!SERVED_DOMAINS.contains(&origin_host("https://dev.nightmail.dev")));
        // `config::parse_public_url` lowercases ASCII hosts; `footer_link_refused` also compares
        // case-insensitively in case a caller builds `Owned` directly.
        let vars = [
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
        ];
        let mut settings = crate::config::Config::load(|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).into())
        })
        .unwrap()
        .owned
        .unwrap();
        settings.public_url = Some("https://Nightmail.DEV".to_owned());
        assert!(footer_link_refused(&settings));
        settings.public_url = Some("https://BANE.MX:8443".to_owned());
        assert!(footer_link_refused(&settings));
        settings.public_url = Some("https://MAIL.EXAMPLE".to_owned());
        assert!(!footer_link_refused(&settings));
    }

    #[tokio::test]
    async fn nothing_is_answered_while_hosted_sends_are_off() {
        let vars = [
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
        ];
        let config = crate::config::Config::load(|name| {
            let found = vars.iter().find(|(key, _)| *key == name)?;
            Some(std::ffi::OsString::from(found.1))
        })
        .unwrap();
        let settings = config.owned.unwrap();
        assert!(Site::of(&settings).is_none());
        // Without a PUBLIC_URL there is no footer link to write: nothing is prepared.
        let body = br#"{"to":"me@example.com"}"#;
        assert!(prepare("cmp_1".to_owned(), body, None, &settings).is_none());
        // Nothing listens here, and nothing is asked.
        let db = crate::db::tests::database("127.0.0.1:9".parse().unwrap());
        let shared = SharedState::with_import_wait(Duration::from_millis(1));
        let prepared = parsed(r#"{"to":"me@example.com"}"#).unwrap();
        let sent = execute(
            &db,
            &settings,
            &shared,
            "hash",
            "/v1/campaigns/cmp_1/test",
            prepared,
            RequestId::from_u128(1),
        )
        .await;
        assert!(matches!(sent, ExtendedSent::Unowned));
    }

    #[test]
    fn every_statement_has_its_own_name_and_the_gates_charge_nothing_they_pass_on() {
        let all = statements();
        assert_eq!(all.len(), 17);
        let mut names: Vec<&str> = all.iter().map(|statement| statement.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 17);
        for statement in &all {
            assert!(
                statement.name.starts_with("send_r8b_test_"),
                "{}",
                statement.name
            );
            assert!(
                !statement.sql.trim_start().starts_with("--"),
                "{}",
                statement.name
            );
        }
        // Neither key statement charges a workspace on its own connection or a draft with content.
        for statement in [&CREDENTIAL, &CREDENTIAL_KEY] {
            assert!(
                statement
                    .sql
                    .contains("jsonb_array_length(credential.domains) > 0")
            );
            assert!(statement.sql.contains("pc.kind <> 'shared'"));
            assert!(statement.sql.contains("gate.ok"));
            assert!(statement.sql.contains("c.draft->>'html'"));
            assert!(
                statement
                    .sql
                    .contains("c.workspace_id = credential.workspace_id AND c.id = $4")
            );
            assert!(statement.sql.contains("AS passes"));
        }
        assert!(
            CREDENTIAL_KEY
                .sql
                .contains("idempotency_admits(credential.workspace_id, credential.id, $8, $9)")
        );
        assert!(!CREDENTIAL.sql.contains("idempotency_admits("));
        // The campaign is read in the caller's workspace, and again against the gate.
        for statement in [&CAMPAIGN_VISIBLE, &CAMPAIGN] {
            assert!(statement.sql.contains("c.workspace_id = $1 AND c.id = $2"));
        }
        assert!(CAMPAIGN.sql.contains("AS not_read"));
        assert!(OWN_ADDRESS.sql.contains("'campaign-test'"));
        // The two admission statements commit mail: a lost answer is SEND_RESULT_UNKNOWN, never a retry.
        assert!(ADMISSION.sql.contains("send_admission("));
        assert!(ADMISSION_COUNTED.sql.contains("send_admission("));
    }

    #[test]
    fn interpolation_is_typescripts() {
        let v = values(json!({
            "name": "A", "n": 1.5, "b": true, "z": null, "a": "q", "nest": "{{b}}",
            "big": 1e21, "tiny": 1.5e-7, "zero": -0.0, "blank": "",
        }));
        let ok = |source: &str| interpolate(source, &v);
        assert_eq!(
            placeholders("a {{x}} {{ y }}"),
            vec![(2, 7, "x"), (8, 15, "y")]
        );
        assert_eq!(
            ok("Hi {{ name }} {{n}} {{b}}"),
            Ok("Hi A 1.5 true".to_owned())
        );
        assert_eq!(
            ok("{{ a }}{{a }}{{\ta\n}}{{\u{a0}a\u{2028}}}"),
            Ok("qqqq".to_owned())
        );
        // A value is not read as a template again.
        assert_eq!(ok("{{nest}}"), Ok("{{b}}".to_owned()));
        assert_eq!(
            ok("{{big}} {{tiny}} {{zero}}|{{blank}}|"),
            Ok("1e+21 1.5e-7 0||".to_owned())
        );
        assert_eq!(ok(""), Ok(String::new()));
        // Nested CSS blocks end in }}: only an opening delimiter left over is unsupported.
        assert_eq!(
            ok("a { b { c } } {{a}}}}"),
            Ok("a { b { c } } q}}".to_owned())
        );
        assert_eq!(ok("{{a}}{{{a}}}"), Ok("q{q}".to_owned()));
        for (source, name) in [
            ("{{z}}", "z"),
            ("x {{nope}}", "nope"),
            ("{{A}}", "A"),
            ("{{constructor}}", "constructor"),
        ] {
            assert_eq!(
                ok(source),
                Err(TemplateError::Missing(name.to_owned())),
                "{source}"
            );
        }
        for source in [
            "Hi {{ name",
            "{{#if a}}",
            "{{{a}}{",
            "{{ 1a }}",
            "{{a}} {{",
            "{{a} }",
            "{{\u{85}a}}",
            "{{a.b}}",
        ] {
            assert_eq!(ok(source), Err(TemplateError::Unsupported), "{source}");
        }
        // The limit is JavaScript's, in UTF-16 code units.
        let long = "x".repeat(MAX_PART);
        assert_eq!(ok(&long).map(|out| out.len()), Ok(MAX_PART));
        assert_eq!(
            ok(&format!("{long}{{{{a}}}}")),
            Err(TemplateError::TooLarge)
        );
        let astral = "\u{1f600}".repeat(MAX_PART / 2);
        assert!(ok(&astral).is_ok());
        assert_eq!(ok(&format!("{astral}x")), Err(TemplateError::TooLarge));
    }

    #[test]
    fn a_copy_is_read_as_send_input_reads_it() {
        let data = values(json!({ "first": "Ada", "blank": "" }));
        let refused =
            |draft: &Draft| match compose(draft, "me@example.com", &data, None, None, false) {
                Err(ContentRefusal::Invalid(fields)) => fields.join(", "),
                other => format!("{other:?}"),
            };
        // A draft without a body: every draft this module answers today.
        assert_eq!(refused(&draft(json!({}))), "content");
        assert_eq!(refused(&draft(json!({ "from": "" }))), "from, content");
        assert_eq!(
            refused(&draft(json!({ "subject": "" }))),
            "subject, content"
        );
        assert_eq!(
            refused(&draft(json!({ "from": "", "subject": "" }))),
            "from, subject, content"
        );
        assert_eq!(
            refused(&draft(json!({ "subject": "{{first}}\n{{first}}" }))),
            "subject, content"
        );

        let sent = |draft: &Draft, body: &str| {
            compose(draft, "me@example.com", &data, None, Some(body), false)
        };
        let full = draft(json!({
            "previewText": "For {{email}}",
            "fromName": "News",
            "replyTo": ["r@hosted.example"],
        }));
        let message = sent(&full, "Hi {{ first }}.").unwrap();
        assert_eq!(message.subject, "Hello Ada");
        assert_eq!(message.text.as_deref(), Some("Hi Ada."));
        assert_eq!(message.preview_text.as_deref(), Some("For me@example.com"));
        assert_eq!(message.from, "news@hosted.example");
        assert_eq!(message.from_name.as_deref(), Some("News"));
        assert_eq!(message.reply_to, ["r@hosted.example"]);
        assert_eq!(message.region.as_deref(), Some("us-east-1"));
        assert!(message.link_origin.is_none());

        let invalid = |fields: &[&'static str]| ContentRefusal::Invalid(fields.to_vec());
        let long = draft(json!({ "subject": "x".repeat(MAX_SUBJECT + 1) }));
        assert_eq!(sent(&long, "Body").unwrap_err(), invalid(&["subject"]));
        assert_eq!(
            sent(&draft(json!({})), "{{blank}}").unwrap_err(),
            invalid(&["text", "content"])
        );
        let missing =
            |name: &str| ContentRefusal::Template(TemplateError::Missing(name.to_owned()));
        assert_eq!(
            sent(&draft(json!({ "subject": "{{last}}" })), "Body").unwrap_err(),
            missing("last")
        );
        // The preview text is personalized first, then the subject, then the text.
        let ordered = draft(json!({ "previewText": "{{one}}", "subject": "{{two}}" }));
        assert_eq!(sent(&ordered, "{{three}}").unwrap_err(), missing("one"));
        assert_eq!(
            sent(&draft(json!({ "subject": "{{two}}" })), "{{three}}").unwrap_err(),
            missing("two")
        );
        assert_eq!(
            sent(&draft(json!({})), "{{ first").unwrap_err(),
            ContentRefusal::Template(TemplateError::Unsupported)
        );
    }

    #[test]
    fn the_values_are_the_defaults_then_the_data_then_the_address() {
        let defaults = draft(json!({
            "subject": "{{first}} {{last}} {{email}}",
            "defaults": { "first": "Friend", "last": "Doe", "email": "list@hosted.example" },
        }));
        // A null in the data leaves the default; the address is always the test's own.
        let data = values(json!({ "first": null, "last": "Lovelace", "email": "x@y.example" }));
        let message = compose(
            &defaults,
            "Me@Example.com",
            &data,
            None,
            Some("Body"),
            false,
        )
        .unwrap();
        assert_eq!(message.subject, "Friend Lovelace Me@Example.com");
        // Regional sending follows the sender's domain unless the draft pins its region.
        let unpinned = draft(json!({ "subject": "Hi", "regionPinned": false }));
        let none = Map::new();
        let follows =
            compose(&unpinned, "me@example.com", &none, None, Some("Body"), true).unwrap();
        assert!(follows.region.is_none());
        let asked = compose(
            &unpinned,
            "me@example.com",
            &none,
            None,
            Some("Body"),
            false,
        )
        .unwrap();
        assert_eq!(asked.region.as_deref(), Some("us-east-1"));
        let pinned = draft(json!({ "subject": "Hi", "regionPinned": true }));
        let kept = compose(&pinned, "me@example.com", &none, None, Some("Body"), true).unwrap();
        assert_eq!(kept.region.as_deref(), Some("us-east-1"));
        let blank_rendered = rendered_text(&draft(json!({}))).unwrap();
        assert!(blank_rendered.html.is_none() && blank_rendered.text.is_none());
        let html_draft = draft(json!({ "subject": "Launch", "html": "<p>Hello world</p>" }));
        let html_rendered = rendered_text(&html_draft).unwrap();
        assert!(
            html_rendered
                .html
                .as_deref()
                .is_some_and(|h| h.contains("Hello world"))
        );
        assert_eq!(html_rendered.text.as_deref(), Some("Hello world"));
    }

    #[test]
    fn only_a_draft_of_its_types_is_read() {
        assert!(Draft::read(&json!({ "from": "a@b.example", "subject": "" })).is_some());
        for bad in [
            json!({ "subject": "" }),
            json!({ "from": "" }),
            json!({ "from": "", "subject": 1 }),
            json!({ "from": "", "subject": "", "fromName": 1 }),
            json!({ "from": "", "subject": "", "replyTo": "x@y.example" }),
            json!({ "from": "", "subject": "", "replyTo": [1] }),
            json!({ "from": "", "subject": "", "defaults": [] }),
            json!({ "from": "", "subject": "", "regionPinned": "no" }),
            json!({ "from": "", "subject": "", "previewText": null }),
            json!([]),
        ] {
            assert!(Draft::read(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_refusals_are_worded_for_a_test() {
        let id = RequestId::from_u128(7);
        let missing = ContentRefusal::Template(TemplateError::Missing("first".to_owned()));
        let Refusal::Exact(missing) = content_refusal(missing) else {
            panic!("a missing variable names its field");
        };
        assert_eq!(missing.status, StatusCode::UNPROCESSABLE_ENTITY);
        let expected = [
            r#"{"error":{"code":"MISSING_TEMPLATE_VARIABLE","message":"This email uses {{first}} but the test has no value for it. Add a fallback value for first (defaults.first) or a sample value (data.first).","requestId":""#,
            id.to_string().as_str(),
            r#"","retryable":false,"field":"data.first"}}"#,
        ]
        .concat();
        assert_eq!(missing.body(&id), expected);
        assert!(missing.headers().is_empty());

        let plain = |refusal: ContentRefusal| match content_refusal(refusal) {
            Refusal::Failure(failure) => (
                failure.status.as_u16(),
                failure.code,
                failure.message,
                failure.field,
            ),
            Refusal::Exact(exact) => (exact.status.as_u16(), exact.code, exact.message, None),
        };
        assert_eq!(
            plain(ContentRefusal::Invalid(vec!["from", "content"])),
            (
                422,
                "CAMPAIGN_RECIPIENT_INVALID",
                "Recipient or rendered message is invalid (from, content).".to_owned(),
                None
            )
        );
        assert_eq!(
            plain(ContentRefusal::Template(TemplateError::Unsupported)),
            (
                422,
                "UNSUPPORTED_TEMPLATE_SYNTAX",
                "Campaigns support simple {{name}} substitutions, not helpers, HTML fragments, or Liquid syntax.".to_owned(),
                None
            )
        );
        assert_eq!(
            plain(ContentRefusal::Template(TemplateError::TooLarge)),
            (
                413,
                "RENDERED_CONTENT_TOO_LARGE",
                "A personalized body part exceeds 512 KiB characters. Reduce the content or repeated substitutions.".to_owned(),
                None
            )
        );

        let failure = not_owned("Me@Elsewhere.example");
        assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(failure.code, "TEST_RECIPIENT_NOT_OWNED");
        assert_eq!(failure.field, Some("to"));
        assert_eq!(
            failure.message,
            "A campaign test goes only to an address this workspace has proven is its own: a member\u{2019}s verified email or an address at one of its currently verified domains, its receiving addresses and inboxes included. Send the campaign to reach Me@Elsewhere.example."
        );
    }

    #[test]
    fn the_hourly_limit_says_when_the_next_hour_begins() {
        let reset = clock::ms_from_iso("2026-11-30T11:00:00Z").unwrap();
        let limit = test_limit(reset).unwrap();
        assert_eq!(limit.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limit.code, "CAMPAIGN_TEST_LIMIT");
        assert_eq!(
            limit.message,
            "A workspace sends at most 20 campaign tests an hour, and this hour\u{2019}s are used. Try again after 11:00 UTC."
        );
        let body = limit.body(&RequestId::from_u128(7));
        assert!(
            body.ends_with(r#""retryable":true,"resetAt":"2026-11-30T11:00:00.000Z"}}"#),
            "{body}"
        );
        assert!(!body.contains("\"field\""));
        let headers = limit.headers();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, RETRY_AFTER);
        assert_eq!(
            headers[0].1.to_str().ok(),
            Some("Mon, 30 Nov 2026 11:00:00 GMT")
        );
    }

    #[test]
    fn the_footer_is_the_link_then_the_postal_address() {
        let link = unsubscribe_placeholder("https://links.hosted.example/");
        assert_eq!(
            link,
            format!(
                "https://links.hosted.example/unsubscribe/u_{}",
                "0".repeat(64)
            )
        );
        assert_eq!(
            unsubscribe_placeholder("https://links.hosted.example"),
            link
        );
        let footer = |link: Option<&str>, address: Option<&str>| {
            let mut text = String::from("Body");
            add_footer(&mut text, link, address);
            text
        };
        assert_eq!(footer(None, None), "Body");
        assert_eq!(footer(None, Some("")), "Body");
        assert_eq!(
            footer(Some("https://l.example/u"), None),
            "Body\n\nUnsubscribe: https://l.example/u"
        );
        assert_eq!(
            footer(Some("https://l.example/u"), Some("1 Main St\nSpringfield")),
            "Body\n\nUnsubscribe: https://l.example/u\n1 Main St\nSpringfield"
        );
        // A required notice has no link: its footer is the postal address alone.
        assert_eq!(footer(None, Some("1 Main St")), "Body\n\n1 Main St");
    }

    #[test]
    fn the_snapshot_is_a_transactional_test_of_the_campaign() {
        let message = message();
        let verdict = json!({ "status": "passed", "rules": null });
        let snapshot = message.snapshot("Me@Example.com", "cmp_1", Some(&verdict));
        assert_eq!(
            snapshot,
            json!({
                "testCampaignId": "cmp_1",
                "untrustedContent": false,
                "from": "News@Hosted.Example",
                "fromName": "News",
                "to": ["Me@Example.com"],
                "cc": [],
                "bcc": [],
                "replyTo": ["r@hosted.example"],
                "region": "us-east-1",
                "kind": "transactional",
                "subject": "Hi",
                "text": "Body \u{202e}é",
                "attachments": [],
                "tracking": false,
                "headers": [],
                "previewText": "Soon",
                "linkOrigin": "https://links.hosted.example",
                "screenVerdict": { "status": "passed", "rules": null },
            })
        );
        let bare = Message {
            from_name: None,
            region: None,
            preview_text: None,
            link_origin: None,
            ..message.clone()
        };
        let snapshot = bare.snapshot("me@example.com", "cmp_1", None);
        assert_eq!(snapshot["region"], "");
        for absent in [
            "fromName",
            "previewText",
            "linkOrigin",
            "screenVerdict",
            "html",
        ] {
            assert!(snapshot.get(absent).is_none(), "{absent}");
        }
        // admissionMails: the host lower-cased, the text's and the subject's UTF-8 bytes.
        assert_eq!(
            message.policy_mail(true),
            json!({
                "host": "hosted.example",
                "region": "us-east-1",
                "kind": "transactional",
                "attachments": [],
                "bodyBytes": message.text.as_deref().map_or(0, str::len) + message.subject.len(),
                "duplicate": false,
                "invalid": false,
                "oversize": true,
            })
        );
        assert!(bare.policy_mail(false).get("region").is_none());
        // A probation sender's test goes out without bidi controls, and is otherwise the same.
        let copy = message.hosted_copy(true).unwrap().unwrap();
        assert_eq!(copy.text.as_deref(), Some("Body é"));
        assert_eq!(copy.from, message.from);
        assert_eq!(copy.link_origin, message.link_origin);
        let read = copy.screen_snapshot();
        assert_eq!((read.kind, read.recipients), ("transactional", 1));
        assert_eq!(read.text, Some("Body é"));
        assert!(read.html.is_none() && read.raw.is_none());
    }

    #[test]
    fn the_route_is_the_one_mail_the_precheck_decided() {
        let decision = values(json!({
            "allowed": true,
            "mails": [{
                "region": "us-east-1",
                "connection": { "kind": "shared", "pool_tier": "trusted", "legacy_names": false },
            }],
        }));
        let found = route(&decision).unwrap();
        assert!(found.shared);
        assert_eq!(found.region.as_deref(), Some("us-east-1"));
        assert_eq!(found.pool_tier.as_deref(), Some("trusted"));
        assert_eq!(found.legacy_names, Some(false));
        let none = values(json!({ "mails": [{ "region": null, "connection": null }] }));
        let found = route(&none).unwrap();
        assert!(!found.shared && found.region.is_none() && found.pool_tier.is_none());
        assert!(route(&values(json!({ "mails": [] }))).is_none());
        assert!(route(&values(json!({ "mails": [{}, {}] }))).is_none());
        assert!(route(&values(json!({}))).is_none());
    }

    #[test]
    fn the_accept_policy_runs_where_hosted_screening_is_on_or_the_rules_are_forced() {
        let none = ScreenPolicyOverrides::default();
        assert!(runs_accept_policy(true, &none));
        assert!(!runs_accept_policy(false, &none));
        // An override that bypasses the classifier still has its verdict stamped.
        let bypass = ScreenPolicyOverrides {
            classifier_mode: Some(ClassifierMode::BypassAll),
            ..ScreenPolicyOverrides::default()
        };
        assert!(runs_accept_policy(true, &bypass));
        assert!(!runs_accept_policy(false, &bypass));
        for (mode, runs) in [
            (ContentRulesMode::Enforce, true),
            (ContentRulesMode::StandardOnly, true),
            (ContentRulesMode::Off, false),
        ] {
            let forced = ScreenPolicyOverrides {
                content_rules: Some(mode),
                ..ScreenPolicyOverrides::default()
            };
            assert_eq!(runs_accept_policy(false, &forced), runs);
        }
    }

    #[test]
    fn a_receipt_keeps_the_schema_order_and_replays_as_stored() {
        let plain = Receipt {
            id: "em_2".to_owned(),
            simulated: false,
            screen: None,
        };
        assert_eq!(
            plain.body(),
            r#"{"id":"em_2","status":"queued","simulated":false}"#
        );
        assert_eq!(
            plain.stored(),
            json!({ "id": "em_2", "status": "queued", "simulated": false })
        );
        let receipt = Receipt {
            id: "em_1".to_owned(),
            simulated: false,
            screen: Some("passed"),
        };
        assert_eq!(
            receipt.body(),
            r#"{"id":"em_1","status":"queued","simulated":false,"screen":{"status":"passed"}}"#
        );
        assert_eq!(Receipt::read(&receipt.stored()), Some(receipt));
        for other in [
            json!({ "id": "em_1", "status": "sent", "simulated": false }),
            json!({ "id": "em_1", "status": "queued", "simulated": false, "draft": {} }),
            json!({ "id": "em_1", "status": "queued", "simulated": false, "screen": { "status": "held" } }),
            json!({ "data": [] }),
            json!("em_1"),
        ] {
            assert_eq!(Receipt::read(&other), None, "{other}");
        }
    }

    #[test]
    fn the_replay_rule() {
        let now = clock::ms_from_iso("2026-11-30T11:00:00Z").unwrap();
        let fresh = "2026-11-30T10:59:00.000000+00:00";
        let old = "2026-11-30T10:49:59.000000+00:00";
        let code = |state: Value| {
            replay(&values(state), "h", now)
                .map_err(|failure| (failure.status.as_u16(), failure.code))
        };
        assert_eq!(
            code(json!({ "previous": null, "busy": true })),
            Err((409, "IDEMPOTENCY_IN_PROGRESS"))
        );
        assert_eq!(
            code(json!({ "previous": null, "hash": "other", "createdAt": fresh })),
            Err((409, "IDEMPOTENCY_CONFLICT"))
        );
        assert_eq!(
            code(json!({ "previous": null, "hash": "h", "createdAt": fresh })),
            Err((409, "IDEMPOTENCY_IN_PROGRESS"))
        );
        assert_eq!(
            code(json!({ "previous": null, "hash": "h", "createdAt": old })),
            Err((409, "IDEMPOTENCY_OUTCOME_UNKNOWN"))
        );
        assert_eq!(
            code(json!({ "previous": { "unknown": true }, "hash": "h", "createdAt": fresh })),
            Err((409, "IDEMPOTENCY_OUTCOME_UNKNOWN"))
        );
        assert_eq!(
            code(
                json!({ "previous": { "oversized": true, "id": "em_1" }, "hash": "h", "createdAt": fresh })
            ),
            Err((409, "IDEMPOTENT_RESPONSE_TOO_LARGE"))
        );
        // Another route's result under the key is not guessed at.
        assert_eq!(
            code(json!({ "previous": { "data": [] }, "hash": "h", "createdAt": fresh })),
            Err((500, "INTERNAL_ERROR"))
        );
        let stored = json!({ "id": "em_1", "status": "queued", "simulated": false });
        assert_eq!(
            code(json!({ "previous": stored, "hash": "h", "createdAt": old })),
            Ok(Receipt {
                id: "em_1".to_owned(),
                simulated: false,
                screen: None
            })
        );
        // The fence frees only a claim of this request that is pending and ten minutes old.
        let mine = values(json!({ "previous": null, "hash": "h", "createdAt": old }));
        assert!(pending(&mine, "h") && crashed(&mine, "h", now));
        assert!(!pending(&mine, "other") && !crashed(&mine, "other", now));
        let young = values(json!({ "previous": null, "hash": "h", "createdAt": fresh }));
        assert!(pending(&young, "h") && !crashed(&young, "h", now));
        let busy = values(json!({ "previous": null, "hash": "h", "busy": true }));
        assert!(!pending(&busy, "h"));
    }

    #[test]
    fn html_campaign_test_renders_preheader_footer_and_screens_hosted_copy() {
        for stmt in [&CREDENTIAL, &CREDENTIAL_KEY, &CAMPAIGN] {
            assert!(stmt.sql.contains("octet_length(c.draft->>'html') > 65536"));
            assert!(stmt.sql.contains("position('{{' in c.draft->>'html') > 0"));
            assert!(
                stmt.sql
                    .contains("position('{{' in coalesce(c.draft->>'subject', '')) > 0")
            );
        }
        // Complete validation rejects `#` link placeholder.
        let bad = draft(json!({ "subject": "Launch", "html": "<p><a href=\" # \">Go</a></p>" }));
        let err = rendered_text(&bad).err().expect("placeholder refused");
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err.code, "CAMPAIGN_CONTENT_INVALID");
        assert_eq!(err.field, Some("html"));

        // HTML-only block content (`<p></p>`) renders with `text: None` and still passes SendInput.
        let hr = draft(json!({ "subject": "Rule", "html": "<p></p>" }));
        let r_hr = rendered_text(&hr).unwrap();
        assert!(r_hr.html.is_some());
        assert!(r_hr.text.is_none());
        let none = Map::new();
        let m_hr = compose(
            &hr,
            "me@example.com",
            &none,
            r_hr.html.as_deref(),
            None,
            false,
        )
        .unwrap();
        assert!(m_hr.html.is_some() && m_hr.text.is_none());

        // Full HTML + preheader + footer + probation hosted_copy + policy_mail bodyBytes.
        let d = draft(json!({
            "subject": "Launch",
            "previewText": "Peek \u{202e}{{first}}",
            "html": "<p>Hello world</p>"
        }));
        let rendered = rendered_text(&d).unwrap();
        let data = values(json!({ "first": "Ada" }));
        let mut msg = compose(
            &d,
            "me@example.com",
            &data,
            rendered.html.as_deref(),
            rendered.text.as_deref(),
            false,
        )
        .unwrap();
        let url = unsubscribe_placeholder("https://links.example");
        previews_r6b::add_campaign_footer(
            msg.html.as_mut().unwrap(),
            &mut msg.text,
            &url,
            None,
            Some("1 Main St"),
            false,
        )
        .unwrap();
        assert!(
            msg.html
                .as_deref()
                .unwrap()
                .contains("data-bane-preview=\"true\"")
        );
        assert!(msg.html.as_deref().unwrap().contains("1 Main St"));
        assert_eq!(
            msg.policy_mail(false)["bodyBytes"].as_u64().unwrap() as usize,
            msg.html.as_deref().unwrap().len()
                + msg.text.as_deref().unwrap().len()
                + msg.subject.len()
        );
        assert!(msg.hosted_copy(false).unwrap().is_none());
        let prob = msg.hosted_copy(true).unwrap().unwrap();
        let past = std::time::Instant::now().checked_sub(Duration::from_millis(1));
        crate::html::with_budget(past, None, || {
            let err = msg.hosted_copy(false).unwrap_err();
            assert_eq!(err, html_screen::HtmlScreenError::TimedOut);
            let failure = err.into_failure(None);
            assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(failure.code, "SCREENING_TIMEOUT");
            assert!(failure.retryable);
            assert_eq!(failure.retry_after, Some("1"));
        });
        assert_eq!(prob.preview_text.as_deref(), Some("Peek Ada"));
        assert!(prob.html.as_deref().unwrap().contains("Peek Ada"));
        assert!(!prob.html.as_deref().unwrap().contains('\u{202e}'));
        assert!(prob.screen_snapshot().html.is_some());
    }
}
