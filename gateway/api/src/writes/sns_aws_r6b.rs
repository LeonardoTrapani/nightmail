//! Milestone R6b `w2`: SNS ingress, Domain Connect return, and AWS region discovery (4 operations).
//!
//! - `completeDomainDnsSetup` (`GET /v1/domains/{id}/dns-setup/return/{token}`, api/src/domains/routes.ts,
//!   api/src/domains/connect.ts verifyReturn and api/src/auth/account-login.ts; hosted): the browser's return from a
//!   DNS provider's Domain Connect page. Always a `303` to the domain's page unless the signed-in account lost its
//!   place in the workspace (`403`).
//! - `discoverRegion` (`GET /v1/regions/{region}/discovery`, api/src/ses/regions.ts and api/src/ses/setup.ts
//!   discoverSes): the cached report while it is fresh, else a read of the installation's own AWS account over
//!   SESv2 (REST), STS, SNS and CloudWatch (AWS Query), signed with SigV4, and saved.
//! - `receiveCloudFormationSnsEvent` (`POST /v1/events/cloudformation`, api/src/ses/sns-ingress.ts and
//!   api/src/ses/byo/regional.ts stackNotification; hosted) and `receiveSesSnsEvent` (`POST /v1/events/ses`,
//!   sns-ingress.ts, api/src/ses/feedback.ts, api/src/sending/events.ts ingestRoutineSesEvents and
//!   api/src/mailbox/ingest/receipts.ts acceptInboundNotification; self-hosted): envelopes SNS signed, verified
//!   against the signing certificate of the topic's own region before anything is read or written.
//!
//! What only TypeScript can answer is left to it before a key or a budget is charged: a body that is not a signed
//! SNS envelope as the route's schema reads one (its refusal, and its own budget of malformed bodies), JSON or a
//! URL or a time this server does not read for certain as `JSON.parse`, `new URL` and `Date.parse` do, a hosted
//! workspace that sends through its own AWS account (its discovery assumes a role), and an SES endpoint the
//! environment overrides. A gate that a concurrent change overturns after the key was charged answers
//! DATABASE_CONFLICT. No transaction is open while AWS, SNS or CloudFormation's presigned URL is called, and the
//! jobs these routes queue are durable rows: no worker is woken here.
//!
//! Every registered statement uses the `write_w2f_` prefix.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use axum::http::header::{HeaderValue, LOCATION};
use axum::http::{Method, StatusCode};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::types::{ToSql, Type};

use crate::auth;
use crate::clock;
use crate::config::{AwsCredentials, Owned};
use crate::db::{Database, READ_STATEMENT_DEADLINE, Statement, column};
use crate::emails::{Outcome, Read};
use crate::outbound::{self, AwsAuth, HttpRequest, OutboundError, Trust};
use crate::reads::audience_campaigns::js_number;
use crate::reads::workspace_identity::{discovery_target, region_settings_missing};
use crate::reads::{base64url_decode_strict, encode_uri_component};
use crate::respond::{
    CONFIGURATION_READ, CONFIGURATION_READ_WORKSPACE, CONFIGURATION_WRITE_ADMIN, Failure,
};
use crate::writes::aws_ses_domains::{endpoints, save_discovery, ses_url};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, MAX_SNS_BODY, SnsAwsR6bTarget, WriteOk,
    authenticate_gated, begin_tx_with_timeout, charge_budget, finish_write, js_trim, new_id,
    row_id,
};

/// `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// Every statement owned by `writes::sns_aws_r6b` (prefix `write_w2f_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &DNS_SESSION,
        &DNS_COMPLETE,
        &GATE_DISCOVER,
        &DISCOVER_SETTINGS,
        &DISCOVER_CONNECTION,
        &DISCOVER_CACHED,
        &STACK_CONNECTION,
        &STACK_ENABLED,
        &STACK_ERROR,
        &STACK_JOB,
        &SES_REGIONS,
        &SES_INBOUND,
        &SES_INGEST,
    ]
}

// ---------- answers and JSON as JavaScript reads it ----------

/// What the key's gate left to TypeScript and a concurrent change brought back after the key was charged: the
/// caller retries, as after any conflicting change (core/errors.ts DATABASE_CONFLICT).
fn raced() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
    .retry("1")
}

fn conflict(code: &'static str, message: impl Into<String>) -> Failure {
    Failure::known(StatusCode::CONFLICT, code, message)
}

fn fielded(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: &'static str,
) -> Failure {
    let mut failure = Failure::known(status, code, message);
    failure.field = Some(field);
    failure
}

/// An ApiError that is retryable and names no wait: `retryable` without a Retry-After header.
fn retryable(mut failure: Failure) -> Failure {
    failure.retryable = true;
    failure
}

/// Whether JavaScript takes the value as true.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0 && !n.is_nan()),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

fn text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
}

/// api/src/ses/setup.ts setupResources' prefix of an installation's AWS resource names (TAG_PREFIX `bane`).
fn resource_prefix(installation: &str) -> String {
    if installation == "bane:pool" {
        "bane".to_owned()
    } else {
        let hash = auth::digest(installation);
        format!("bane-{}", hash.get(..20).unwrap_or(&hash))
    }
}

// ---------- GET /v1/domains/{id}/dns-setup/return/{token} ----------

/// api/src/auth/account-login.ts activeSession under accountSessionUser: the one live session of the account `$3`
/// among the browser's (`$1`, in slot order), the browser's default (`$4`) first, and its user.
static DNS_SESSION: Statement = Statement::write(
    "write_w2f_dns_session",
    &[Type::TEXT_ARRAY, Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT u.id FROM (SELECT s.* FROM nightmail_sessions s \
       WHERE s.token_hash = ANY($1::text[]) AND s.issuer = $2 AND s.expires_at > now() AND s.user_id = $3 \
       ORDER BY (s.user_id = $4) DESC, array_position($1::text[], s.token_hash) LIMIT 1) s \
     JOIN nightmail_users u ON u.id = s.user_id",
);

/// api/src/domains/routes.ts completeDomainDnsSetup: the domain `$2` of workspace `$1` on its ready connection
/// (domains/hosted.ts hostedDomainSelect, its claim locked FOR SHARE) for the owner or admin `$3`; the workspace
/// becomes the user's selected one, and with `$4` a manual recheck is queued (hosted.ts recheckJob).
static DNS_COMPLETE: Statement = Statement::write(
    "write_w2f_dns_complete",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    "WITH target AS (SELECT d.id, d.token FROM (
    SELECT d.id, dc.token FROM operation_domains d
    JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id
    JOIN domain_sending_bindings b ON b.domain_id = d.id AND b.connection_id = dc.connection_id AND b.region = d.region
    JOIN regional_connections pc ON pc.id = b.connection_id AND pc.workspace_id = dc.workspace_id
      AND pc.region = b.region AND pc.state = 'ready'
    WHERE d.workspace_id = $1 AND d.id = $2 FOR SHARE OF dc) d
  JOIN workspace_members m ON m.user_id = $3 AND m.workspace_id = $1 AND m.role IN ('owner','admin') FOR SHARE OF m),
selected AS (UPDATE nightmail_users SET selected_workspace_id = $1
  WHERE id = $3 AND selected_workspace_id IS DISTINCT FROM $1 AND EXISTS (SELECT 1 FROM target)),
queued AS (INSERT INTO jobs(id, type, workspace_id, payload)
  SELECT 'domain.verify:' || r.token, 'domain.verify', $1, jsonb_build_object('domainId', r.id, 'token', r.token)
  FROM (SELECT id, token FROM target WHERE $4::bool) r
  ON CONFLICT (id) DO UPDATE SET status = 'pending', available_at = now(), lease_until = NULL, last_error = NULL,
    payload = excluded.payload || CASE WHEN jobs.status = 'pending'
      THEN jsonb_strip_nulls(jsonb_build_object('deniedSince', jobs.payload->'deniedSince', 'deniedRestart', jobs.payload->'deniedRestart'))
      ELSE '{}'::jsonb END,
    created_at = clock_timestamp() WHERE jobs.status <> 'running' RETURNING id)
SELECT 1 AS found FROM target",
);

/// api/src/auth/account-login.ts MAX_ACCOUNTS.
const MAX_ACCOUNTS: usize = 5;

/// `/^[A-Za-z0-9_-]+$/`.
fn url_safe(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// account-login.ts accountId: `/^[A-Za-z0-9._:-]{1,200}$/`.
fn is_account_id(text: &str) -> bool {
    (1..=200).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

/// account-login.ts cookieValue: the value of the one cookie of that name; nothing when it is sent twice.
fn cookie_value<'a>(cookie: Option<&'a str>, name: &str) -> Option<&'a str> {
    let mut found = cookie?
        .split(';')
        .map(js_trim)
        .filter_map(|pair| pair.strip_prefix(name)?.strip_prefix('='));
    match (found.next(), found.next()) {
        (Some(value), None) => Some(value),
        _ => None,
    }
}

/// account-login.ts readCookie: the `nightmail.*` cookie (`__Host-` on HTTPS), else the `bane.*` one from before the
/// rename.
fn read_cookie<'a>(cookie: Option<&'a str>, secure: bool, name: &str) -> Option<&'a str> {
    let host = if secure { "__Host-" } else { "" };
    cookie_value(cookie, &format!("{host}nightmail.{name}"))
        .or_else(|| cookie_value(cookie, &format!("{host}bane.{name}")))
}

/// account-login.ts sessionJar: the hashes of the browser's session tokens in slot order, and its default account.
fn session_jar(cookie: Option<&str>, secure: bool) -> (Vec<String>, Option<&str>) {
    let mut hashes = Vec::new();
    for slot in 0..MAX_ACCOUNTS {
        let name = if slot == 0 {
            "session_token".to_owned()
        } else {
            format!("session_token.{slot}")
        };
        if let Some(token) = read_cookie(cookie, secure, &name)
            && token.len() == 43
            && url_safe(token)
        {
            hashes.push(auth::digest(token));
        }
    }
    let preferred = read_cookie(cookie, secure, "account").filter(|account| is_account_id(account));
    (hashes, preferred)
}

/// What api/src/domains/connect.ts returnPayload reads from a return token.
#[derive(Debug, PartialEq, Eq)]
struct ReturnClaim {
    workspace_id: String,
    user_id: String,
    domain_id: String,
}

/// connect.ts returnPayload.parse and the expiry check: a strict object of three non-empty strings and a positive
/// integer `exp` still ahead of `now_ms`.
fn return_claim(payload: &[u8], now_ms: i64) -> Option<ReturnClaim> {
    let value: Value = serde_json::from_slice(payload).ok()?;
    let members = value.as_object()?;
    if members.len() != 4 {
        return None;
    }
    let member = |name: &str| {
        members
            .get(name)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    };
    let exp = members.get("exp")?.as_f64()?;
    if !(exp.is_finite() && exp.fract() == 0.0 && exp > 0.0 && exp <= MAX_SAFE_INTEGER) {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let now = now_ms as f64;
    if exp <= now {
        return None;
    }
    Some(ReturnClaim {
        workspace_id: member("workspaceId")?,
        user_id: member("userId")?,
        domain_id: member("domainId")?,
    })
}

/// connect.ts verifyReturn: the claim of a token this installation signed and that has not expired.
fn verify_return(settings: &Owned, token: &str, now_ms: i64) -> Option<ReturnClaim> {
    let (encoded, signature) = token.split_once('.')?;
    if encoded.len() > 1500 || !url_safe(encoded) || signature.len() != 43 || !url_safe(signature) {
        return None;
    }
    let keys = settings.webhook_keys.as_ref()?;
    if !keys.verify_domain_connect_return(encoded, signature) {
        return None;
    }
    return_claim(&base64url_decode_strict(encoded)?, now_ms)
}

/// `c.redirect(url, 303)` to the domain's page, as `account` when this browser holds its session.
fn back(public_url: &str, id: &str, account: Option<&str>, started: Instant) -> Read {
    let mut url = format!("{public_url}/domains/{}", encode_uri_component(id));
    if let Some(account) = account.filter(|account| !account.is_empty()) {
        url.push_str("?account=");
        url.push_str(&encode_uri_component(account));
    }
    let (headers, result) = match HeaderValue::from_str(&url) {
        Ok(location) => (vec![(LOCATION, location)], Ok(String::new())),
        Err(_) => (Vec::new(), Err(Failure::internal())),
    };
    Read::Answered(Box::new(Outcome {
        workspace: None,
        timing: started.elapsed(),
        etag: None,
        status: Some((StatusCode::SEE_OTHER, None)),
        content_type: None,
        headers,
        lease: None,
        result,
    }))
}

/// `GET /v1/domains/{id}/dns-setup/return/{token}` (`api/src/domains/routes.ts:287-314`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn complete_domain_dns_setup(
    db: &Database,
    settings: &Owned,
    id: &str,
    token: &str,
    state: Option<&str>,
    error: Option<&str>,
    cookie: Option<&str>,
    has_authorization: bool,
) -> Read {
    // Self-hosted answers 404 for this endpoint, and without PUBLIC_URL there is nowhere to return to: TypeScript's.
    let (true, Some(public_url)) = (settings.multi_tenant, settings.public_url.as_deref()) else {
        return Read::Unowned;
    };
    let started = Instant::now();
    let refused = |failure: Failure| finish_write(None, started, Err((failure, Vec::new())));
    // An expired or foreign token changes nothing but still lands on the domain page.
    let Some(claim) = verify_return(settings, token, clock::unix_ms()) else {
        return back(public_url, id, None, started);
    };
    if claim.domain_id != id || state.is_some_and(|state| state != token) {
        return back(public_url, id, None, started);
    }
    // dashboard-session.ts verifiedDashboardUser: a bearer credential never rides the session cookie (403), and a
    // browser without a session of the initiating account is not signed in (401). Both go back.
    let (hashes, preferred) = session_jar(cookie, public_url.starts_with("https:"));
    if has_authorization || hashes.is_empty() || !is_account_id(&claim.user_id) {
        return back(public_url, id, None, started);
    }
    let preferred = preferred.unwrap_or("");
    let session = db
        .query(
            &DNS_SESSION,
            &[
                &hashes,
                &settings.account_issuer,
                &claim.user_id,
                &preferred,
            ],
        )
        .await;
    let user: String = match session {
        Err(failure) => return refused(failure),
        Ok(rows) => match rows.first().map(|row| column::<String>(row, "id")) {
            None => return back(public_url, id, None, started),
            Some(Err(failure)) => return refused(failure),
            Some(Ok(user)) => user,
        },
    };
    if user != claim.user_id {
        return back(public_url, id, None, started);
    }
    let enqueue = error.is_none();
    match db
        .query(&DNS_COMPLETE, &[&claim.workspace_id, &id, &user, &enqueue])
        .await
    {
        Err(failure) => refused(failure),
        Ok(rows) if rows.is_empty() => {
            let mut failure = Failure::known(
                StatusCode::FORBIDDEN,
                "PERMISSION_DENIED",
                "Domain setup requires owner or admin access to the original workspace and domain. Needs Configuration: write.",
            );
            failure.required = Some(&CONFIGURATION_WRITE_ADMIN);
            refused(failure)
        }
        Ok(_) => back(public_url, id, Some(&user), started),
    }
}

// ---------- AWS answers ----------

/// What a failed AWS call left: the HTTP status of AWS's answer, when it gave one, and the error's name as the AWS
/// SDK names it.
#[derive(Debug, PartialEq, Eq)]
struct AwsError {
    status: Option<u16>,
    name: String,
}

impl AwsError {
    fn named(name: &str) -> Self {
        Self {
            status: None,
            name: name.to_owned(),
        }
    }

    /// api/src/core/ses.ts abortingFetchHandler's TimeoutError, and an aborted wait.
    fn timeout() -> Self {
        Self::named("TimeoutError")
    }

    /// What a request that never left, or an answer the SDK could not read, throws: an error no rule names.
    fn unreadable() -> Self {
        Self::named("TypeError")
    }

    fn sent(error: OutboundError) -> Self {
        if matches!(error, OutboundError::Timeout) {
            Self::timeout()
        } else {
            Self::unreadable()
        }
    }
}

/// What a setup call failed with: AWS's error, the setup's spent time budget (api/src/ses/setup.ts clients'
/// deadline middleware), or an ApiError the inspection throws itself.
#[derive(Debug, PartialEq, Eq)]
enum Fault {
    Aws(AwsError),
    Budget,
    Api(&'static str, &'static str),
}

impl Fault {
    /// setup.ts missing.
    fn missing(&self) -> bool {
        matches!(self, Self::Aws(error) if matches!(error.name.as_str(), "NotFoundException" | "NotFound" | "ResourceNotFoundException"))
    }
}

/// api/src/ses/setup.ts awsError: the code and message of a failed setup call, by the error's name alone.
fn setup_issue(error: &AwsError) -> (&'static str, &'static str) {
    let name = error.name.as_str();
    let named = |parts: &[&str]| parts.iter().any(|part| name.contains(part));
    if named(&["Abort", "Timeout"]) {
        return ("AWS_SETUP_TIMEOUT", "AWS setup timed out. Retry later.");
    }
    if named(&["AccessDenied", "AuthorizationError", "Unauthorized"]) {
        return (
            "AWS_ACCESS_DENIED",
            "AWS denied a required SES, SNS or STS permission. Check the setup IAM policy.",
        );
    }
    if named(&[
        "InvalidClientTokenId",
        "UnrecognizedClient",
        "ExpiredToken",
        "SignatureDoesNotMatch",
        "CredentialsProviderError",
        "InvalidAccessKeyId",
    ]) {
        return (
            "AWS_CREDENTIALS_INVALID",
            "AWS credentials are invalid or expired.",
        );
    }
    if named(&["Throttl", "TooManyRequests", "LimitExceeded"]) {
        return ("AWS_THROTTLED", "AWS rate-limited setup. Retry later.");
    }
    tracing::warn!(code = "AWS_SETUP_FAILED", aws_error = name, http_status = ?error.status);
    (
        "AWS_SETUP_FAILED",
        "AWS setup could not complete. Check regional service availability, network connectivity and the setup IAM policy.",
    )
}

fn fault_issue(fault: &Fault) -> (&'static str, &'static str) {
    match fault {
        Fault::Aws(error) => setup_issue(error),
        Fault::Budget => (
            "AWS_SETUP_TIMEOUT",
            "The AWS setup time budget was exceeded. Retry later.",
        ),
        Fault::Api(code, message) => (*code, *message),
    }
}

/// The DNS suffix of the region's AWS partition, as the AWS SDK resolves it.
fn dns_suffix(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else if region.starts_with("eusc-") {
        "amazonaws.eu"
    } else if region.starts_with("us-isob-") {
        "sc2s.sgov.gov"
    } else if region.starts_with("us-isof-") {
        "csp.hci.ic.gov"
    } else if region.starts_with("us-iso-") {
        "c2s.ic.gov"
    } else if region.starts_with("eu-isoe-") {
        "cloud.adc-e.uk"
    } else {
        "amazonaws.com"
    }
}

/// The AWS SDK's sanitizeErrorCode.
fn error_code(raw: &str) -> &str {
    let raw = raw.split(',').next().unwrap_or(raw);
    let raw = raw.split(':').next().unwrap_or(raw);
    raw.split('#').nth(1).unwrap_or(raw)
}

/// An SES answer as the AWS SDK's REST JSON protocol reads it: the body of one below 300, else the error it names
/// in its x-amzn-errortype header, its body's `code` or its body's `__type`.
fn json_answer(status: u16, error_type: Option<&str>, body: &[u8]) -> Result<Value, AwsError> {
    let data = if body.iter().all(u8::is_ascii_whitespace) {
        Value::Object(Map::new())
    } else {
        serde_json::from_slice::<Value>(body).map_err(|_| AwsError::named("SyntaxError"))?
    };
    if status < 300 {
        return Ok(data);
    }
    let coded = |value: &Value| match value {
        Value::String(code) => Some(error_code(code).to_owned()),
        Value::Number(code) => Some(error_code(&code.to_string()).to_owned()),
        _ => None,
    };
    let name = error_type
        .map(|raw| error_code(raw).to_owned())
        .or_else(|| {
            let members = data.as_object()?;
            members
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("code"))
                .and_then(|(_, value)| coded(value))
                .or_else(|| members.get("__type").and_then(coded))
        })
        .unwrap_or_else(|| "Unknown".to_owned());
    Err(AwsError {
        status: Some(status),
        name,
    })
}

/// One element of an AWS Query answer: its name, its character data and its child elements. Attributes are read
/// past.
#[derive(Debug, Default, PartialEq, Eq)]
struct Xml {
    name: String,
    text: String,
    children: Vec<Xml>,
}

impl Xml {
    fn child(&self, name: &str) -> Option<&Xml> {
        self.children.iter().find(|child| child.name == name)
    }

    fn named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Xml> {
        self.children.iter().filter(move |child| child.name == name)
    }

    fn text_of(&self, name: &str) -> Option<&str> {
        self.child(name).map(|child| child.text.as_str())
    }
}

const XML_DEPTH: usize = 64;

/// Character data with its entity references read: the five XML names and numeric ones. Nothing for any other.
fn xml_text(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        let (entity, tail) = after.split_once(';')?;
        let read = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let number = entity.strip_prefix('#')?;
                let code = match number.strip_prefix(['x', 'X']) {
                    Some(hex) if !hex.is_empty() && hex.len() <= 6 => {
                        u32::from_str_radix(hex, 16).ok()?
                    }
                    Some(_) => return None,
                    None if !number.is_empty()
                        && number.len() <= 7
                        && number.bytes().all(|byte| byte.is_ascii_digit()) =>
                    {
                        number.parse::<u32>().ok()?
                    }
                    None => return None,
                };
                char::from_u32(code)?
            }
        };
        out.push(read);
        rest = tail;
    }
    out.push_str(rest);
    Some(out)
}

/// Where a start tag's `>` is, past any quoted attribute value.
fn tag_end(tag: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (at, byte) in tag.bytes().enumerate() {
        match (quote, byte) {
            (None, b'>') => return Some(at),
            (None, b'"' | b'\'') => quote = Some(byte),
            (Some(open), _) if open == byte => quote = None,
            _ => {}
        }
    }
    None
}

/// The root element of a well-formed XML document without a DOCTYPE, at most `XML_DEPTH` elements deep.
fn parse_xml(body: &[u8]) -> Option<Xml> {
    let mut rest = std::str::from_utf8(body).ok()?;
    let mut open: Vec<Xml> = Vec::new();
    let mut root: Option<Xml> = None;
    loop {
        let Some((chars, after)) = rest.split_once('<') else {
            return (open.is_empty() && rest.trim().is_empty())
                .then_some(root)
                .flatten();
        };
        match open.last_mut() {
            Some(top) => top.text.push_str(&xml_text(chars)?),
            None if chars.trim().is_empty() => {}
            None => return None,
        }
        if let Some(tail) = after.strip_prefix('?') {
            rest = tail.split_once("?>")?.1;
        } else if let Some(tail) = after.strip_prefix("!--") {
            rest = tail.split_once("-->")?.1;
        } else if let Some(tail) = after.strip_prefix("![CDATA[") {
            let (data, tail) = tail.split_once("]]>")?;
            open.last_mut()?.text.push_str(data);
            rest = tail;
        } else if after.starts_with('!') {
            return None;
        } else if let Some(tail) = after.strip_prefix('/') {
            let (name, tail) = tail.split_once('>')?;
            let mut done = open.pop()?;
            if done.name != name.trim_end() {
                return None;
            }
            // The SDK's tagValueProcessor: a value of only white space with a line break is empty.
            if done.text.contains('\n') && done.text.trim().is_empty() {
                done.text.clear();
            }
            match open.last_mut() {
                Some(parent) => parent.children.push(done),
                None => root = Some(done),
            }
            rest = tail;
        } else {
            let end = tag_end(after)?;
            let inner = after.get(..end)?;
            let (inner, closed) = match inner.strip_suffix('/') {
                Some(inner) => (inner, true),
                None => (inner, false),
            };
            let name = inner.split(|c: char| c.is_ascii_whitespace()).next()?;
            if name.is_empty() || (open.is_empty() && root.is_some()) || open.len() >= XML_DEPTH {
                return None;
            }
            let element = Xml {
                name: name.to_owned(),
                ..Xml::default()
            };
            if !closed {
                open.push(element);
            } else if let Some(parent) = open.last_mut() {
                parent.children.push(element);
            } else {
                root = Some(element);
            }
            rest = after.get(end + 1..)?;
        }
    }
}

/// An AWS Query answer as the AWS SDK reads it: the document of one below 300, else the error its body names
/// (`Error.Code`, or `Code`), `NotFound` for a 404 that names none.
fn query_answer(status: u16, body: &[u8]) -> Result<Xml, AwsError> {
    let document = parse_xml(body);
    if status < 300 {
        return document.ok_or_else(|| AwsError::named("SyntaxError"));
    }
    let name = document
        .as_ref()
        .and_then(|root| {
            let error = if root.name == "Error" {
                Some(root)
            } else {
                root.child("Error")
            };
            error
                .and_then(|error| error.text_of("Code"))
                .or_else(|| root.text_of("Code"))
        })
        .map(str::to_owned)
        .or_else(|| (status == 404).then(|| "NotFound".to_owned()))
        .unwrap_or_else(|| "Unknown".to_owned());
    Err(AwsError {
        status: Some(status),
        name,
    })
}

/// The `Attributes` map of an SNS Get*Attributes answer.
fn xml_attributes(root: &Xml, result: &str) -> HashMap<String, String> {
    root.child(result)
        .and_then(|result| result.child("Attributes"))
        .map(|attributes| {
            attributes
                .named("entry")
                .filter_map(|entry| {
                    Some((
                        entry.text_of("key")?.to_owned(),
                        entry.text_of("value").unwrap_or_default().to_owned(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

// ---------- resource tags and policies ----------

type Tag = (Option<String>, Option<String>);

/// api/src/core/resource-tags.ts name: a tag's key without its `nightmail:` or `bane:` prefix.
fn tag_name(key: &str) -> &str {
    for prefix in ["nightmail:", "bane:"] {
        if let Some(rest) = key.strip_prefix(prefix)
            && !rest.is_empty()
            && !rest.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
        {
            return rest;
        }
    }
    key
}

/// api/src/ses/setup.ts owned: the resource carries this installation's tags (resource-tags.ts hasTags), under
/// either prefix.
fn owned(have: &[Tag], installation: &str) -> bool {
    [
        ("installation-id", installation),
        ("purpose", "ses-feedback"),
    ]
    .iter()
    .all(|(name, value)| {
        have.iter().any(|(key, held)| {
            key.as_deref().map(tag_name) == Some(*name) && held.as_deref() == Some(*value)
        })
    })
}

fn json_tags(tags: Option<&Value>) -> Vec<Tag> {
    tags.and_then(Value::as_array)
        .map(|tags| {
            tags.iter()
                .map(|tag| {
                    (
                        text(tag, "Key").map(str::to_owned),
                        text(tag, "Value").map(str::to_owned),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// setup.ts canonical, up to the order it lists members in: two values have the same text exactly when setup.ts
/// gives them the same text. A list is its members' texts in order of their text, an object its members' texts
/// by name, a number the double JSON.parse makes of it.
fn canonical(value: &Value) -> String {
    let written = match value {
        Value::Array(items) => {
            let mut texts: Vec<String> = items.iter().map(canonical).collect();
            texts.sort();
            serde_json::to_string(&texts)
        }
        Value::Object(members) => {
            let texts: BTreeMap<&str, String> = members
                .iter()
                .map(|(name, value)| (name.as_str(), canonical(value)))
                .collect();
            serde_json::to_string(&texts)
        }
        Value::Number(number) => {
            return number
                .as_f64()
                .and_then(js_number)
                .unwrap_or_else(|| number.to_string());
        }
        other => serde_json::to_string(other),
    };
    written.unwrap_or_default()
}

/// setup.ts policyValues.
fn policy_values(value: &Value) -> Value {
    match value {
        Value::String(_) => Value::Array(vec![value.clone()]),
        other => other.clone(),
    }
}

fn is_account_number(text: &str) -> bool {
    text.len() == 12 && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn normalized_statement(value: &Value) -> Value {
    let Value::Object(given) = value else {
        return value.clone();
    };
    let mut statement = given.clone();
    statement.remove("Sid");
    for name in ["Action", "Resource"] {
        if let Some(held) = statement.get_mut(name) {
            *held = policy_values(held);
        }
    }
    if let Some(Value::Object(principal)) = statement.get_mut("Principal") {
        for name in ["AWS", "Service"] {
            if let Some(held) = principal.get_mut(name) {
                *held = policy_values(held);
            }
        }
        if let Some(Value::Array(accounts)) = principal.get_mut("AWS") {
            for account in accounts {
                if let Some(number) = account.as_str().filter(|text| is_account_number(text)) {
                    *account = Value::from(format!("arn:aws:iam::{number}:root"));
                }
            }
        }
    }
    if let Some(Value::Object(condition)) = statement.get_mut("Condition") {
        for values in condition.values_mut() {
            if let Value::Object(keys) = values {
                for held in keys.values_mut() {
                    *held = policy_values(held);
                }
            }
        }
    }
    Value::Object(statement)
}

/// setup.ts normalizedPolicy: IAM's equivalent spellings made one, nothing dropped but the identifiers.
fn normalized_policy(value: &Value) -> Value {
    let Value::Object(given) = value else {
        return value.clone();
    };
    let mut policy = given.clone();
    policy.remove("Id");
    let statements = match policy.get("Statement") {
        Some(one @ Value::Object(_)) => Some(vec![normalized_statement(one)]),
        Some(Value::Array(many)) => Some(many.iter().map(normalized_statement).collect()),
        _ => None,
    };
    if let Some(statements) = statements {
        policy.insert("Statement".to_owned(), Value::Array(statements));
    }
    Value::Object(policy)
}

/// setup.ts policyReady.
fn policy_ready(policy: Option<&str>, expected: &Value) -> bool {
    let Some(policy) = policy.filter(|policy| !policy.is_empty()) else {
        return false;
    };
    serde_json::from_str::<Value>(policy).is_ok_and(|held| {
        canonical(&normalized_policy(&held)) == canonical(&normalized_policy(expected))
    })
}

/// api/src/mail-controls.ts feedbackPolicy for a topic that SES publishes to.
fn feedback_policy(account: &str, topic: &str, sets: &[String]) -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "BaneOwner",
                "Effect": "Allow",
                "Principal": { "AWS": format!("arn:aws:iam::{account}:root") },
                "Action": [
                    "sns:GetTopicAttributes", "sns:SetTopicAttributes", "sns:AddPermission", "sns:RemovePermission",
                    "sns:DeleteTopic", "sns:Subscribe", "sns:ListSubscriptionsByTopic", "sns:Publish"
                ],
                "Resource": topic,
            },
            {
                "Sid": "BaneSesPublish",
                "Effect": "Allow",
                "Principal": { "Service": "ses.amazonaws.com" },
                "Action": "sns:Publish",
                "Resource": topic,
                "Condition": { "StringEquals": { "AWS:SourceAccount": account, "AWS:SourceArn": sets } },
            },
        ],
    })
}

// ---------- the feedback endpoint ----------

/// api/src/ses/setup.ts feedbackUrl over the configured address: the endpoint SNS delivers to, its refusal
/// (PUBLIC_URL_REQUIRED), or an address whose reading by `new URL` this server does not reproduce.
#[derive(Debug, PartialEq, Eq)]
enum Feedback {
    Url(String),
    Refused,
    Unsure,
}

const FEEDBACK_REFUSAL: &str = "Configure SES_FEEDBACK_URL as a public HTTPS URL ending in /v1/events/ses, or PUBLIC_URL as a public HTTPS origin, before provisioning SNS feedback.";

/// Whether a host label is a number as the URL standard's host parser reads one.
fn numeric_label(label: &str) -> bool {
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"));
    match hex {
        Some(digits) => digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
        None => !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit()),
    }
}

fn feedback_url(public_url: &str, configured: Option<&str>) -> Feedback {
    let target = match configured {
        Some(url) => url.to_owned(),
        None => format!("{public_url}/v1/events/ses"),
    };
    let Some((scheme, rest)) = target.split_once("://") else {
        return Feedback::Unsure;
    };
    if scheme.eq_ignore_ascii_case("http") {
        // Read or not, it is not HTTPS.
        return Feedback::Refused;
    }
    if !scheme.eq_ignore_ascii_case("https") {
        return Feedback::Unsure;
    }
    let (authority, path) = match rest.find('/') {
        Some(at) => (rest.get(..at), rest.get(at..)),
        None => (Some(rest), Some("")),
    };
    let (Some(authority), Some(path)) = (authority, path) else {
        return Feedback::Unsure;
    };
    let plain = |text: &str, others: &[u8]| {
        text.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || others.contains(&byte))
    };
    if !plain(authority, b".-:") || !plain(path, b"/_-.") {
        return Feedback::Unsure;
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port),
        None => (authority, ""),
    };
    if !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Feedback::Unsure;
    }
    let port = match port.trim_start_matches('0') {
        "" if port.is_empty() => None,
        "" => Some(0),
        digits if digits.len() > 5 => return Feedback::Refused,
        digits => match digits.parse::<u32>() {
            Ok(port) if port <= 65_535 => Some(port),
            _ => return Feedback::Refused,
        },
    };
    let host = host.to_ascii_lowercase();
    let checked = host.strip_suffix('.').unwrap_or(&host);
    let labels: Vec<&str> = checked.split('.').collect();
    if checked.is_empty()
        || checked.len() > 253
        || labels
            .iter()
            .any(|label| label.is_empty() || label.len() > 63 || label.starts_with("xn--"))
    {
        return Feedback::Unsure;
    }
    let address = if labels.last().is_some_and(|label| numeric_label(label)) {
        // A host that ends in a number is an IPv4 address to `new URL`, which rewrites every other spelling of one.
        let canonical = checked.len() == host.len()
            && labels.len() == 4
            && labels.iter().all(|label| {
                label.bytes().all(|byte| byte.is_ascii_digit())
                    && (label.len() == 1 || !label.starts_with('0'))
            });
        match (canonical, checked.parse::<Ipv4Addr>()) {
            (true, Ok(address)) => Some(address.octets()),
            _ => return Feedback::Unsure,
        }
    } else {
        None
    };
    if path != "/v1/events/ses" {
        // A path with a dot may be one `new URL` rewrites.
        return if path.contains('.') {
            Feedback::Unsure
        } else {
            Feedback::Refused
        };
    }
    let last = labels.last().copied().unwrap_or_default();
    let reserved = matches!(
        last,
        "localhost"
            | "local"
            | "internal"
            | "lan"
            | "home"
            | "test"
            | "invalid"
            | "example"
            | "onion"
            | "arpa"
    );
    let example = labels.len() >= 2
        && matches!(last, "com" | "net" | "org")
        && labels.get(labels.len() - 2) == Some(&"example");
    if labels.len() < 2 || reserved || example {
        return Feedback::Refused;
    }
    if let Some([a, b, c, _]) = address {
        let private = a == 0
            || a == 10
            || a == 127
            || a >= 224
            || (a == 100 && (64..=127).contains(&b))
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && (b == 168 || b == 0 || (b == 88 && c == 99)))
            || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
            || (a == 203 && b == 0 && c == 113);
        if private {
            return Feedback::Refused;
        }
    }
    let port = match port {
        None | Some(443) => String::new(),
        Some(port) => format!(":{port}"),
    };
    Feedback::Url(format!("https://{host}{port}/v1/events/ses"))
}

// ---------- api/src/ses/setup.ts discoverSes ----------

/// setup.ts clients: each request is given ten seconds, the whole discovery ninety.
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const SETUP_BUDGET: Duration = Duration::from_secs(90);
const SES_MAX_RESPONSE: usize = 256 * 1024;
const QUERY_MAX_RESPONSE: usize = 1024 * 1024;
/// setup.ts LIMIT.
const LIMIT: usize = 1000;
/// api/src/ses/region-state.ts DISCOVERY_TTL.
const DISCOVERY_TTL_MS: i64 = 15 * 60 * 1000;
/// api/src/mail-controls.ts FEEDBACK_EVENTS.
const FEEDBACK_EVENTS: [&str; 8] = [
    "DELIVERY",
    "BOUNCE",
    "COMPLAINT",
    "REJECT",
    "RENDERING_FAILURE",
    "DELIVERY_DELAY",
    "OPEN",
    "CLICK",
];
/// api/src/core/errors.ts RESTRICTED_AREAS.
const REGIONS_AREA: &str = "Region settings need";
const SNS_VERSION: (&str, &str) = ("Version", "2010-03-31");

struct Issue {
    code: &'static str,
    message: String,
}

#[derive(Default)]
struct Issues {
    blockers: Vec<Issue>,
    warnings: Vec<Issue>,
}

/// setup.ts SetupContext and clients: the installation's credentials in one region, the time the discovery ends
/// by, when its last SES request finished (SES's control plane takes one request a second, in the order they were
/// made), and what the report lists so far.
struct Setup<'a> {
    credentials: &'a AwsCredentials,
    region: &'a str,
    until: Instant,
    paced: tokio::sync::Mutex<Option<Instant>>,
    issues: std::sync::Mutex<Issues>,
}

impl Setup<'_> {
    /// setup.ts add.
    fn note(&self, warning: bool, code: &'static str, message: impl Into<String>) {
        let mut issues = self.issues.lock().unwrap_or_else(PoisonError::into_inner);
        let list = if warning {
            &mut issues.warnings
        } else {
            &mut issues.blockers
        };
        list.push(Issue {
            code,
            message: message.into(),
        });
    }

    fn add(&self, code: &'static str, message: impl Into<String>) {
        self.note(false, code, message);
    }

    fn fault(&self, fault: &Fault) {
        let (code, message) = fault_issue(fault);
        self.add(code, message);
    }

    /// inspect's attempt: a failed part of the discovery is one of the report's blockers.
    async fn attempt(&self, operation: impl Future<Output = Result<(), Fault>>) {
        if let Err(fault) = operation.await {
            self.fault(&fault);
        }
    }

    /// A wait the discovery's time budget ends (an aborted delay).
    async fn wait_until(&self, at: Instant) -> Result<(), Fault> {
        if at >= self.until {
            tokio::time::sleep_until(self.until).await;
            return Err(Fault::Aws(AwsError::timeout()));
        }
        tokio::time::sleep_until(at).await;
        Ok(())
    }

    async fn ses_once(&self, path: &str) -> Result<Value, AwsError> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(AwsError::timeout());
        }
        let url = ses_url(self.region, path).ok_or_else(AwsError::unreadable)?;
        let auth = AwsAuth::from_creds(self.credentials, self.region, "ses");
        let answer = outbound::aws_signed_request(
            &auth,
            Method::GET,
            &url,
            &[],
            Vec::new(),
            SETUP_TIMEOUT.min(left),
            SES_MAX_RESPONSE,
        )
        .await
        .map_err(AwsError::sent)?;
        let error_type = answer
            .headers
            .get("x-amzn-errortype")
            .and_then(|value| value.to_str().ok());
        json_answer(answer.status, error_type, &answer.body)
    }

    /// setup.ts sesSend over the SESv2 client: a read waits its turn, then a second after the request before it
    /// finished, and one that SES throttled is sent again, twice at most.
    async fn ses(&self, path: &str) -> Result<Value, Fault> {
        let mut finished = self.paced.lock().await;
        let mut attempt: u32 = 0;
        loop {
            if let Some(last) = *finished {
                self.wait_until(last + Duration::from_secs(1)).await?;
            }
            if Instant::now() >= self.until {
                return Err(Fault::Aws(AwsError::timeout()));
            }
            let answer = self.ses_once(path).await;
            *finished = Some(Instant::now());
            match answer {
                Err(error)
                    if attempt < 2
                        && (error.name.contains("Throttl")
                            || error.name.contains("TooManyRequests")) =>
                {
                    let wait = Duration::from_millis(1000 * 2_u64.pow(attempt) + jitter());
                    self.wait_until(Instant::now() + wait).await?;
                    attempt += 1;
                }
                answer => return answer.map_err(Fault::Aws),
            }
        }
    }

    /// One call of an AWS Query service (STS, SNS, CloudWatch), whose host and signing name are the same.
    async fn query(&self, service: &'static str, pairs: &[(&str, &str)]) -> Result<Xml, Fault> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Fault::Budget);
        }
        let url = format!(
            "https://{service}.{}.{}/",
            self.region,
            dns_suffix(self.region)
        );
        let headers = [(
            "content-type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        )];
        let auth = AwsAuth::from_creds(self.credentials, self.region, service);
        let answer = outbound::aws_signed_request(
            &auth,
            Method::POST,
            &url,
            &headers,
            outbound::form_urlencode(pairs).into_bytes(),
            SETUP_TIMEOUT.min(left),
            QUERY_MAX_RESPONSE,
        )
        .await
        .map_err(|error| Fault::Aws(AwsError::sent(error)))?;
        query_answer(answer.status, &answer.body).map_err(Fault::Aws)
    }
}

/// `Math.floor(Math.random() * 250)`: the spread of a throttled call's wait, which nothing depends on.
fn jitter() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    u64::from(nanos) % 250
}

/// One configuration set of the report (setup.ts setSchema).
struct SetReport {
    name: String,
    exists: Option<bool>,
    owned: Option<bool>,
    sending_enabled: Option<bool>,
    event_destination_exists: Option<bool>,
    event_wired: Option<bool>,
    auto_validation: Option<&'static str>,
}

impl SetReport {
    fn blank(name: String) -> Self {
        Self {
            name,
            exists: None,
            owned: None,
            sending_enabled: None,
            event_destination_exists: None,
            event_wired: None,
            auto_validation: None,
        }
    }

    fn value(&self) -> Value {
        json!({
            "name": self.name,
            "exists": self.exists,
            "owned": self.owned,
            "sendingEnabled": self.sending_enabled,
            "eventDestinationExists": self.event_destination_exists,
            "eventWired": self.event_wired,
            "autoValidation": self.auto_validation,
        })
    }
}

struct TopicReport {
    name: String,
    arn: Option<String>,
    exists: Option<bool>,
    owned: Option<bool>,
    policy_ready: Option<bool>,
    subscription: &'static str,
    raw_message_delivery: Option<bool>,
    subscriptions_truncated: bool,
    stale_subscriptions: usize,
}

/// setup.ts SesDiscovery as inspect fills it in.
struct Report {
    region: String,
    checked_at: String,
    account: Value,
    domains: Vec<Value>,
    identities_truncated: bool,
    transactional: SetReport,
    marketing: SetReport,
    destination: String,
    topic: TopicReport,
    feedback_url: Option<String>,
    status: &'static str,
    provisioned: bool,
    reputation: Value,
}

impl Report {
    fn value(&self, issues: &Issues) -> Value {
        let listed = |issues: &[Issue]| -> Vec<Value> {
            issues
                .iter()
                .map(|issue| json!({ "code": issue.code, "message": issue.message }))
                .collect()
        };
        json!({
            "region": self.region,
            "checkedAt": self.checked_at,
            "account": self.account,
            "domains": self.domains,
            "identitiesTruncated": self.identities_truncated,
            "resources": {
                "transactional": self.transactional.value(),
                "marketing": self.marketing.value(),
                "eventDestinationName": self.destination,
                "topic": {
                    "name": self.topic.name,
                    "arn": self.topic.arn,
                    "exists": self.topic.exists,
                    "owned": self.topic.owned,
                    "policyReady": self.topic.policy_ready,
                    "subscription": self.topic.subscription,
                    "rawMessageDelivery": self.topic.raw_message_delivery,
                    "subscriptionsTruncated": self.topic.subscriptions_truncated,
                    "staleSubscriptions": self.topic.stale_subscriptions,
                },
            },
            "feedbackUrl": self.feedback_url,
            "status": self.status,
            "provisioned": self.provisioned,
            "blockers": listed(&issues.blockers),
            "warnings": listed(&issues.warnings),
            "reputation": self.reputation,
        })
    }
}

fn members<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// inspect's GetAccount.
async fn account_section(setup: &Setup<'_>, id: &str, account: &mut Value) -> Result<(), Fault> {
    let got = setup.ses("/v2/email/account").await?;
    let production = got.get("ProductionAccessEnabled").and_then(Value::as_bool);
    let sending = got.get("SendingEnabled").and_then(Value::as_bool);
    let enforcement = text(&got, "EnforcementStatus");
    let quota = |name: &str| {
        got.get("SendQuota")
            .and_then(|quota| quota.get(name))
            .and_then(Value::as_f64)
    };
    *account = json!({
        "id": id,
        "productionAccess": production,
        "sendingEnabled": sending,
        "enforcementStatus": enforcement,
        "quota": {
            "max24HourSend": quota("Max24HourSend"),
            "maxSendRate": quota("MaxSendRate"),
            "sentLast24Hours": quota("SentLast24Hours"),
        },
    });
    let enforcement = enforcement.filter(|status| !status.is_empty());
    if production.is_none() || sending.is_none() || enforcement.is_none() {
        setup.add(
            "AWS_STATE_UNKNOWN",
            "SES returned incomplete account readiness information.",
        );
    }
    if production == Some(false) {
        setup.add(
            "SES_SANDBOX",
            "SES production access is not enabled in this region; sandbox recipient restrictions apply.",
        );
    }
    if sending == Some(false) {
        setup.add("SES_SENDING_DISABLED", "SES account sending is disabled.");
    }
    if enforcement.is_some_and(|status| status != "HEALTHY") {
        setup.add(
            "SES_ACCOUNT_ENFORCEMENT",
            "SES account enforcement status is not healthy.",
        );
    }
    Ok(())
}

/// inspect's ListEmailIdentities: the account's domain identities, a thousand and ten pages at most.
async fn domains_section(
    setup: &Setup<'_>,
    domains: &mut Vec<Value>,
    truncated: &mut bool,
) -> Result<(), Fault> {
    let mut token: Option<String> = None;
    let mut count: usize = 0;
    let mut seen: HashSet<String> = HashSet::new();
    loop {
        let size = LIMIT.saturating_sub(count).min(100);
        // The token goes first: the signer leaves an escape at the very end of a query as it is.
        let path = match &token {
            Some(token) => format!(
                "/v2/email/identities?NextToken={}&PageSize={size}",
                outbound::aws_uri_encode(token, true)
            ),
            None => format!("/v2/email/identities?PageSize={size}"),
        };
        let page = setup.ses(&path).await?;
        let identities = members(&page, "EmailIdentities");
        let room = LIMIT.saturating_sub(count);
        count = count.saturating_add(identities.len());
        for identity in identities.iter().take(room) {
            if text(identity, "IdentityType") == Some("DOMAIN")
                && let Some(name) = text(identity, "IdentityName").filter(|name| !name.is_empty())
            {
                domains.push(json!({
                    "name": name,
                    "verificationStatus": text(identity, "VerificationStatus"),
                    "sendingEnabled": identity.get("SendingEnabled").and_then(Value::as_bool),
                }));
            }
        }
        token = text(&page, "NextToken")
            .filter(|token| !token.is_empty())
            .map(str::to_owned);
        let Some(next) = &token else {
            break;
        };
        if count >= LIMIT || seen.contains(next) || seen.len() >= 10 {
            *truncated = true;
            setup.add(
                "SES_IDENTITIES_TRUNCATED",
                "Identity discovery reached its pagination limit; readiness is uncertain.",
            );
            break;
        }
        seen.insert(next.clone());
    }
    let sends = |domain: &Value| {
        text(domain, "verificationStatus") == Some("SUCCESS")
            && domain.get("sendingEnabled") == Some(&Value::Bool(true))
    };
    if !domains.iter().any(sends) {
        setup.add(
            "SES_DOMAIN_REQUIRED",
            "No verified, sending-enabled SES domain was discovered in this region.",
        );
    }
    Ok(())
}

/// setup.ts autoValidationMode.
fn auto_validation_mode(options: Option<&Value>) -> &'static str {
    let condition = options
        .and_then(|options| options.get("ValidationOptions"))
        .and_then(|validation| validation.get("ConditionThreshold"))
        .filter(|condition| condition.is_object());
    let Some(condition) = condition else {
        return "inherit";
    };
    let enabled = text(condition, "ConditionThresholdEnabled");
    if enabled == Some("DISABLED") {
        return "off";
    }
    let threshold = condition
        .get("OverallConfidenceThreshold")
        .and_then(|overall| text(overall, "ConfidenceVerdictThreshold"))
        .map(str::to_lowercase);
    match (enabled, threshold.as_deref()) {
        (Some("ENABLED"), Some("managed")) => "managed",
        (Some("ENABLED"), Some("medium")) => "medium",
        (Some("ENABLED"), Some("high")) => "high",
        _ => "unknown",
    }
}

/// Whether the installation's event destination publishes every feedback event to its topic and nowhere else.
fn event_wired(destination: &Value, topic: &str) -> bool {
    let types = destination
        .get("MatchingEventTypes")
        .filter(|types| !types.is_null())
        .map_or_else(|| canonical(&json!([])), canonical);
    destination.get("Enabled") == Some(&Value::Bool(true))
        && destination
            .get("SnsDestination")
            .and_then(|sns| text(sns, "TopicArn"))
            == Some(topic)
        && types == canonical(&json!(FEEDBACK_EVENTS))
        && ![
            "CloudWatchDestination",
            "KinesisFirehoseDestination",
            "EventBridgeDestination",
            "PinpointDestination",
        ]
        .iter()
        .any(|other| truthy(destination.get(*other)))
}

/// inspect's reads of one configuration set and its event destinations.
async fn set_section(
    setup: &Setup<'_>,
    installation: &str,
    destination: &str,
    topic: &str,
    set: &mut SetReport,
) -> Result<(), Fault> {
    let path = format!(
        "/v2/email/configuration-sets/{}",
        outbound::aws_uri_encode(&set.name, true)
    );
    let existing = match setup.ses(&path).await {
        Ok(existing) => existing,
        Err(fault) if fault.missing() => {
            set.exists = Some(false);
            set.owned = Some(false);
            set.event_destination_exists = Some(false);
            set.event_wired = Some(false);
            return Ok(());
        }
        Err(fault) => return Err(fault),
    };
    set.exists = Some(true);
    let mine = owned(&json_tags(existing.get("Tags")), installation);
    set.owned = Some(mine);
    set.sending_enabled = existing
        .get("SendingOptions")
        .and_then(|options| options.get("SendingEnabled"))
        .and_then(Value::as_bool);
    set.auto_validation = Some(auto_validation_mode(existing.get("SuppressionOptions")));
    if !mine {
        setup.add(
            "RESOURCE_OWNERSHIP_CONFLICT",
            "An expected SES configuration-set name belongs to another installation or has no ownership tags.",
        );
        return Ok(());
    }
    match set.sending_enabled {
        None => setup.add(
            "AWS_STATE_UNKNOWN",
            "SES did not return the configuration set sending state.",
        ),
        Some(false) => setup.add(
            "SES_CONFIGURATION_SET_DISABLED",
            "An installation configuration set has sending disabled; setup will not override that control.",
        ),
        Some(true) => {}
    }
    let events = setup.ses(&format!("{path}/event-destinations")).await?;
    let destinations = members(&events, "EventDestinations");
    let found = destinations
        .iter()
        .find(|held| text(held, "Name") == Some(destination));
    set.event_destination_exists = Some(found.is_some());
    set.event_wired = Some(found.is_some_and(|held| event_wired(held, topic)));
    if destinations
        .iter()
        .any(|held| text(held, "Name") != Some(destination))
    {
        setup.note(
            true,
            "OTHER_EVENT_DESTINATIONS",
            "Other event destinations exist and are left unchanged, including their tracking settings.",
        );
    }
    Ok(())
}

struct Subscription {
    arn: Option<String>,
    protocol: Option<String>,
    endpoint: Option<String>,
    topic: Option<String>,
}

/// inspect's reads of the feedback topic, its tags, its policy and its subscriptions.
async fn topic_section(
    setup: &Setup<'_>,
    installation: &str,
    account: &str,
    arn: &str,
    sets: &[String],
    feedback: Option<&str>,
    topic: &mut TopicReport,
) -> Result<(), Fault> {
    let got = setup
        .query(
            "sns",
            &[
                ("Action", "GetTopicAttributes"),
                SNS_VERSION,
                ("TopicArn", arn),
            ],
        )
        .await;
    let attributes = match got {
        Ok(root) => xml_attributes(&root, "GetTopicAttributesResult"),
        Err(fault) if fault.missing() => {
            topic.exists = Some(false);
            topic.owned = Some(false);
            topic.policy_ready = Some(false);
            topic.subscription = "missing";
            return Ok(());
        }
        Err(fault) => return Err(fault),
    };
    topic.exists = Some(true);
    let attribute = |name: &str| attributes.get(name).map(String::as_str);
    if attribute("TopicArn") != Some(arn) || attribute("Owner") != Some(account) {
        return Err(Fault::Api(
            "RESOURCE_OWNERSHIP_CONFLICT",
            "SNS returned a topic outside the expected account or ARN.",
        ));
    }
    let listed = setup
        .query(
            "sns",
            &[
                ("Action", "ListTagsForResource"),
                SNS_VERSION,
                ("ResourceArn", arn),
            ],
        )
        .await?;
    let tags: Vec<Tag> = listed
        .child("ListTagsForResourceResult")
        .and_then(|result| result.child("Tags"))
        .map(|tags| {
            tags.named("member")
                .map(|tag| {
                    (
                        tag.text_of("Key").map(str::to_owned),
                        tag.text_of("Value").map(str::to_owned),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let mine = owned(&tags, installation);
    topic.owned = Some(mine);
    if !mine {
        setup.add(
            "RESOURCE_OWNERSHIP_CONFLICT",
            "The expected SNS topic name belongs to another installation or has no ownership tags.",
        );
        return Ok(());
    }
    if attribute("FifoTopic") == Some("true")
        || attribute("KmsMasterKeyId").is_some_and(|key| !key.is_empty())
    {
        setup.add(
            "SNS_TOPIC_UNSUPPORTED",
            "The feedback topic must be Standard and unencrypted by a customer-configured KMS key; setup will not modify these settings.",
        );
        return Ok(());
    }
    topic.policy_ready = Some(policy_ready(
        attribute("Policy"),
        &feedback_policy(account, arn, sets),
    ));
    let mut subscriptions: Vec<Subscription> = Vec::new();
    let mut token: Option<String> = None;
    let mut seen: HashSet<String> = HashSet::new();
    loop {
        let page = {
            let mut pairs = vec![
                ("Action", "ListSubscriptionsByTopic"),
                SNS_VERSION,
                ("TopicArn", arn),
            ];
            if let Some(token) = &token {
                pairs.push(("NextToken", token.as_str()));
            }
            setup.query("sns", &pairs).await?
        };
        let result = page.child("ListSubscriptionsByTopicResult");
        if let Some(held) = result.and_then(|result| result.child("Subscriptions")) {
            let room = LIMIT.saturating_sub(subscriptions.len());
            let field = |member: &Xml, name: &str| member.text_of(name).map(str::to_owned);
            subscriptions.extend(held.named("member").take(room).map(|member| Subscription {
                arn: field(member, "SubscriptionArn"),
                protocol: field(member, "Protocol"),
                endpoint: field(member, "Endpoint"),
                topic: field(member, "TopicArn"),
            }));
        }
        token = result
            .and_then(|result| result.text_of("NextToken"))
            .filter(|token| !token.is_empty())
            .map(str::to_owned);
        let Some(next) = &token else {
            break;
        };
        if subscriptions.len() >= LIMIT || seen.contains(next) || seen.len() >= 10 {
            topic.subscriptions_truncated = true;
            setup.add(
                "SNS_SUBSCRIPTIONS_TRUNCATED",
                "SNS subscription discovery reached its pagination limit; provisioning cannot safely add another subscription.",
            );
            break;
        }
        seen.insert(next.clone());
    }
    let https = |held: &Subscription| held.protocol.as_deref() == Some("https");
    let delivers = |held: &Subscription| feedback.is_some() && held.endpoint.as_deref() == feedback;
    let stale = subscriptions
        .iter()
        .filter(|held| https(held) && !delivers(held))
        .count();
    topic.stale_subscriptions = stale;
    if stale > 0 {
        setup.note(
            true,
            "STALE_FEEDBACK_SUBSCRIPTIONS",
            format!(
                "The feedback topic has {stale} additional HTTPS subscription{}.",
                if stale == 1 { "" } else { "s" }
            ),
        );
    }
    topic.subscription = if topic.subscriptions_truncated {
        "unknown"
    } else {
        "missing"
    };
    let mut raw: Vec<Option<bool>> = Vec::new();
    for held in subscriptions
        .iter()
        .filter(|held| https(held) && delivers(held) && held.topic.as_deref() == Some(arn))
    {
        let pending = |topic: &mut TopicReport| {
            if topic.subscription != "confirmed" {
                topic.subscription = "pending";
            }
        };
        let own = held.arn.as_deref();
        if matches!(own, Some("PendingConfirmation" | "pending confirmation")) {
            pending(topic);
            continue;
        }
        let own = own.filter(|own| {
            own.strip_prefix(arn)
                .is_some_and(|rest| rest.starts_with(':'))
        });
        let Some(own) = own else {
            return Err(Fault::Api(
                "SNS_SUBSCRIPTION_UNKNOWN",
                "SNS returned an unrecognized subscription state.",
            ));
        };
        let got = setup
            .query(
                "sns",
                &[
                    ("Action", "GetSubscriptionAttributes"),
                    SNS_VERSION,
                    ("SubscriptionArn", own),
                ],
            )
            .await?;
        let attributes = xml_attributes(&got, "GetSubscriptionAttributesResult");
        let attribute = |name: &str| attributes.get(name).map(String::as_str);
        if attribute("TopicArn") != Some(arn)
            || feedback.is_none()
            || attribute("Endpoint") != feedback
            || attribute("Protocol") != Some("https")
            || attribute("Owner") != Some(account)
        {
            return Err(Fault::Api(
                "SNS_SUBSCRIPTION_OWNERSHIP_CONFLICT",
                "The feedback subscription attributes do not match the expected account, topic or endpoint.",
            ));
        }
        match attribute("PendingConfirmation") {
            Some("true") => {
                pending(topic);
                continue;
            }
            Some("false") => {}
            _ => {
                return Err(Fault::Api(
                    "SNS_SUBSCRIPTION_UNKNOWN",
                    "SNS subscription confirmation could not be verified.",
                ));
            }
        }
        topic.subscription = "confirmed";
        raw.push(match attribute("RawMessageDelivery") {
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => None,
        });
        if attribute("FilterPolicy").is_some_and(|policy| !policy.is_empty() && policy != "{}") {
            setup.add(
                "SNS_SUBSCRIPTION_FILTERED",
                "The feedback subscription has a filter policy that may omit SES events; setup does not alter filters.",
            );
        }
    }
    topic.raw_message_delivery = if raw.contains(&Some(true)) {
        Some(true)
    } else if !raw.is_empty() && raw.iter().all(|state| *state == Some(false)) {
        Some(false)
    } else {
        None
    };
    if topic.subscription == "pending" {
        setup.add(
            "SNS_CONFIRMATION_PENDING",
            "SNS is awaiting the signed HTTPS subscription confirmation. Check that the public feedback endpoint is reachable, then select the pending subscription in the SNS console and choose Request confirmation to resend.",
        );
    }
    Ok(())
}

/// setup.ts readReputation's CloudWatch read: the latest hourly reputation rates and 14 days of six-hour averages.
async fn metric_data(setup: &Setup<'_>) -> Result<Value, Fault> {
    let unreadable = || Fault::Aws(AwsError::unreadable());
    let end = clock::unix_ms();
    let (Some(start), Some(end)) = (clock::iso(end - 14 * 86_400_000), clock::iso(end)) else {
        return Err(unreadable());
    };
    let mut pairs: Vec<(String, String)> = [
        ("Action", "GetMetricData"),
        ("Version", "2010-08-01"),
        ("StartTime", start.as_str()),
        ("EndTime", end.as_str()),
        ("ScanBy", "TimestampDescending"),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect();
    let queries = [
        ("bounceLatest", "Reputation.BounceRate", "3600"),
        ("complaintLatest", "Reputation.ComplaintRate", "3600"),
        ("bounceSeries", "Reputation.BounceRate", "21600"),
        ("complaintSeries", "Reputation.ComplaintRate", "21600"),
    ];
    for (index, (id, metric, period)) in queries.iter().enumerate() {
        let at = format!("MetricDataQueries.member.{}", index + 1);
        for (name, value) in [
            ("Id", *id),
            ("ReturnData", "true"),
            ("MetricStat.Metric.Namespace", "AWS/SES"),
            ("MetricStat.Metric.MetricName", *metric),
            ("MetricStat.Period", *period),
            ("MetricStat.Stat", "Average"),
        ] {
            pairs.push((format!("{at}.{name}"), value.to_owned()));
        }
    }
    let borrowed: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let root = setup.query("monitoring", &borrowed).await?;
    // Each result by its Id: its timestamps as toISOString writes them, and its values.
    let mut by_id: HashMap<&str, (Vec<String>, Vec<f64>)> = HashMap::new();
    let results = root
        .child("GetMetricDataResult")
        .and_then(|result| result.child("MetricDataResults"));
    for entry in results
        .into_iter()
        .flat_map(|results| results.named("member"))
    {
        let mut stamps = Vec::new();
        for stamp in entry
            .child("Timestamps")
            .into_iter()
            .flat_map(|stamps| stamps.named("member"))
        {
            let at = clock::ms_from_iso(stamp.text.trim())
                .and_then(clock::iso)
                .ok_or_else(unreadable)?;
            stamps.push(at);
        }
        let mut values = Vec::new();
        for value in entry
            .child("Values")
            .into_iter()
            .flat_map(|values| values.named("member"))
        {
            values.push(value.text.trim().parse::<f64>().map_err(|_| unreadable())?);
        }
        by_id.insert(entry.text_of("Id").unwrap_or_default(), (stamps, values));
    }
    let latest = |id: &str| {
        by_id
            .get(id)
            .and_then(|(_, values)| values.first().copied())
            .filter(|value| value.is_finite())
    };
    let mut points: BTreeMap<&str, (Option<f64>, Option<f64>)> = BTreeMap::new();
    for (id, bounce) in [("bounceSeries", true), ("complaintSeries", false)] {
        let Some((stamps, values)) = by_id.get(id) else {
            continue;
        };
        for (index, at) in stamps.iter().enumerate() {
            let value = values.get(index).copied().filter(|value| value.is_finite());
            let point = points.entry(at.as_str()).or_insert((None, None));
            if bounce {
                point.0 = value;
            } else {
                point.1 = value;
            }
        }
    }
    let series: Vec<Value> = points
        .iter()
        .map(|(at, (bounce, complaint))| json!({ "at": at, "bounceRate": bounce, "complaintRate": complaint }))
        .collect();
    Ok(json!({
        "available": true,
        "reason": null,
        "bounceRate": latest("bounceLatest"),
        "complaintRate": latest("complaintLatest"),
        "series": series,
    }))
}

/// setup.ts readReputation: informational, so a failure is told on the reputation itself and never blocks.
async fn read_reputation(setup: &Setup<'_>) -> Value {
    match metric_data(setup).await {
        Ok(reputation) => reputation,
        Err(fault) => {
            let denied = matches!(&fault, Fault::Aws(error)
                if ["AccessDenied", "AuthorizationError", "Unauthorized"].iter().any(|part| error.name.contains(part)));
            let reason = if denied {
                "Add cloudwatch:GetMetricData to the AWS credentials to show reputation rates."
            } else {
                fault_issue(&fault).1
            };
            json!({ "available": false, "reason": reason, "bounceRate": null, "complaintRate": null, "series": [] })
        }
    }
}

/// inspect's reads once its clients exist: the caller's identity, then every part of the report at once.
async fn survey(setup: &Setup<'_>, installation: &str, report: &mut Report) -> Result<(), Fault> {
    let identity = setup
        .query(
            "sts",
            &[("Action", "GetCallerIdentity"), ("Version", "2011-06-15")],
        )
        .await?;
    let result = identity.child("GetCallerIdentityResult");
    let arn = result.and_then(|result| result.text_of("Arn"));
    if !arn.is_some_and(|arn| arn.starts_with("arn:aws:")) {
        setup.add(
            "AWS_PARTITION_UNSUPPORTED",
            "Only the commercial AWS partition is supported; China and GovCloud are not supported.",
        );
        return Ok(());
    }
    let account = result
        .and_then(|result| result.text_of("Account"))
        .filter(|account| is_account_number(account));
    let Some(account) = account else {
        setup.add(
            "AWS_ACCOUNT_UNKNOWN",
            "STS did not return a valid AWS account identity.",
        );
        return Ok(());
    };
    if arn == Some(format!("arn:aws:iam::{account}:root").as_str()) {
        setup.add(
            "AWS_ROOT_CREDENTIALS_UNSUPPORTED",
            "Use a least-privilege IAM principal, not AWS root credentials.",
        );
        return Ok(());
    }
    let region = setup.region;
    let Report {
        account: account_report,
        domains,
        identities_truncated,
        transactional,
        marketing,
        destination,
        topic,
        feedback_url,
        status,
        provisioned,
        reputation,
        ..
    } = report;
    *account_report = json!({
        "id": account,
        "productionAccess": null,
        "sendingEnabled": null,
        "enforcementStatus": null,
        "quota": { "max24HourSend": null, "maxSendRate": null, "sentLast24Hours": null },
    });
    let topic_arn = format!("arn:aws:sns:{region}:{account}:{}", topic.name);
    topic.arn = Some(topic_arn.clone());
    let sets: Vec<String> = [&transactional.name, &marketing.name]
        .iter()
        .map(|name| format!("arn:aws:ses:{region}:{account}:configuration-set/{name}"))
        .collect();
    tokio::join!(
        setup.attempt(account_section(setup, account, account_report)),
        setup.attempt(domains_section(setup, domains, identities_truncated)),
        setup.attempt(set_section(
            setup,
            installation,
            destination,
            &topic_arn,
            transactional
        )),
        setup.attempt(set_section(
            setup,
            installation,
            destination,
            &topic_arn,
            marketing
        )),
        setup.attempt(topic_section(
            setup,
            installation,
            account,
            &topic_arn,
            &sets,
            feedback_url.as_deref(),
            topic
        )),
        async {
            *reputation = read_reputation(setup).await;
        },
    );
    let wired = |set: &SetReport| set.owned == Some(true) && set.event_wired == Some(true);
    let issues = setup.issues.lock().unwrap_or_else(PoisonError::into_inner);
    let unsettled = issues.blockers.iter().any(|blocker| {
        blocker.code.starts_with("AWS_")
            || matches!(
                blocker.code,
                "SNS_SUBSCRIPTION_FILTERED"
                    | "SNS_SUBSCRIPTION_UNKNOWN"
                    | "SNS_SUBSCRIPTION_OWNERSHIP_CONFLICT"
            )
    });
    *provisioned = wired(transactional)
        && wired(marketing)
        && topic.owned == Some(true)
        && topic.policy_ready == Some(true)
        && topic.subscription == "confirmed"
        && topic.raw_message_delivery == Some(false)
        && !topic.subscriptions_truncated
        && !unsettled;
    *status = if !issues.blockers.is_empty() {
        "blocked"
    } else if *provisioned {
        "ready"
    } else {
        "needs_provisioning"
    };
    Ok(())
}

/// setup.ts setupResources for an installation's own account, and the report inspect starts from.
fn blank_report(region: &str, installation: &str) -> Report {
    let prefix = resource_prefix(installation);
    Report {
        region: region.to_owned(),
        checked_at: clock::now_iso(),
        account: Value::Null,
        domains: Vec::new(),
        identities_truncated: false,
        transactional: SetReport::blank(format!("{prefix}-transactional")),
        marketing: SetReport::blank(format!("{prefix}-marketing")),
        destination: format!("{prefix}-events"),
        topic: TopicReport {
            name: format!("{prefix}-feedback"),
            arn: None,
            exists: None,
            owned: None,
            policy_ready: None,
            subscription: "unknown",
            raw_message_delivery: None,
            subscriptions_truncated: false,
            stale_subscriptions: 0,
        },
        feedback_url: None,
        status: "blocked",
        provisioned: false,
        reputation: Value::Null,
    }
}

/// setup.ts discoverSes: AWS reads only. A resource is missing only after AWS explicitly reports it.
async fn discover_ses(
    credentials: &AwsCredentials,
    region: &str,
    installation: &str,
    feedback: Option<String>,
) -> Result<Value, Failure> {
    if installation.is_empty() {
        return Err(Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "INSTALLATION_ID_REQUIRED",
            "The persisted installation ID is missing.",
        ));
    }
    let mut report = blank_report(region, installation);
    let setup = Setup {
        credentials,
        region,
        until: Instant::now() + SETUP_BUDGET,
        paced: tokio::sync::Mutex::new(None),
        issues: std::sync::Mutex::new(Issues::default()),
    };
    match feedback {
        Some(url) => report.feedback_url = Some(url),
        None => setup.add("PUBLIC_URL_REQUIRED", FEEDBACK_REFUSAL),
    }
    if let Err(fault) = survey(&setup, installation, &mut report).await {
        setup.fault(&fault);
    }
    let issues = setup
        .issues
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    Ok(report.value(&issues))
}

// ---------- the report as SesDiscoverySchema writes it ----------

/// A Zod schema of api/src/ses/setup.ts SesDiscoverySchema: what its parse reads, in the order it lists members.
enum Shape {
    Text,
    Bool,
    Number,
    /// `z.number().int()`.
    Int,
    Enum(&'static [&'static str]),
    Nullable(&'static Shape),
    /// `.nullable().default(null)`.
    Defaulted(&'static Shape),
    List(&'static Shape),
    /// `z.object`: members outside the shape are dropped.
    Object(&'static [(&'static str, Shape)]),
}

const FLAG: Shape = Shape::Nullable(&Shape::Bool);
const RATE: Shape = Shape::Nullable(&Shape::Number);
const ISSUES: Shape = Shape::List(&Shape::Object(&[
    ("code", Shape::Text),
    ("message", Shape::Text),
]));
const CONFIGURATION_SET: Shape = Shape::Object(&[
    ("name", Shape::Text),
    ("exists", FLAG),
    ("owned", FLAG),
    ("sendingEnabled", FLAG),
    ("eventDestinationExists", FLAG),
    ("eventWired", FLAG),
    (
        "autoValidation",
        Shape::Defaulted(&Shape::Enum(&[
            "inherit", "off", "managed", "medium", "high", "unknown",
        ])),
    ),
]);
const DISCOVERY: Shape = Shape::Object(&[
    ("region", Shape::Text),
    ("checkedAt", Shape::Text),
    (
        "account",
        Shape::Nullable(&Shape::Object(&[
            ("id", Shape::Text),
            ("productionAccess", FLAG),
            ("sendingEnabled", FLAG),
            ("enforcementStatus", Shape::Nullable(&Shape::Text)),
            (
                "quota",
                Shape::Object(&[
                    ("max24HourSend", RATE),
                    ("maxSendRate", RATE),
                    ("sentLast24Hours", RATE),
                ]),
            ),
        ])),
    ),
    (
        "domains",
        Shape::List(&Shape::Object(&[
            ("name", Shape::Text),
            ("verificationStatus", Shape::Nullable(&Shape::Text)),
            ("sendingEnabled", FLAG),
        ])),
    ),
    ("identitiesTruncated", Shape::Bool),
    (
        "resources",
        Shape::Object(&[
            ("transactional", CONFIGURATION_SET),
            ("marketing", CONFIGURATION_SET),
            ("eventDestinationName", Shape::Text),
            (
                "topic",
                Shape::Object(&[
                    ("name", Shape::Text),
                    ("arn", Shape::Nullable(&Shape::Text)),
                    ("exists", FLAG),
                    ("owned", FLAG),
                    ("policyReady", FLAG),
                    (
                        "subscription",
                        Shape::Enum(&["unknown", "missing", "pending", "confirmed"]),
                    ),
                    ("rawMessageDelivery", FLAG),
                    ("subscriptionsTruncated", Shape::Bool),
                    ("staleSubscriptions", Shape::Int),
                ]),
            ),
        ]),
    ),
    ("feedbackUrl", Shape::Nullable(&Shape::Text)),
    (
        "status",
        Shape::Enum(&["ready", "needs_provisioning", "blocked"]),
    ),
    ("provisioned", Shape::Bool),
    ("blockers", ISSUES),
    ("warnings", ISSUES),
    (
        "reputation",
        Shape::Defaulted(&Shape::Object(&[
            ("available", Shape::Bool),
            ("reason", Shape::Nullable(&Shape::Text)),
            ("bounceRate", RATE),
            ("complaintRate", RATE),
            (
                "series",
                Shape::List(&Shape::Object(&[
                    ("at", Shape::Text),
                    ("bounceRate", RATE),
                    ("complaintRate", RATE),
                ])),
            ),
        ])),
    ),
]);

/// Writes what the schema's parse makes of a value as JSON.stringify writes it, or nothing when the parse throws.
fn write_shape(shape: &Shape, value: Option<&Value>, out: &mut String) -> Option<()> {
    match shape {
        Shape::Defaulted(inner) => match value {
            None | Some(Value::Null) => out.push_str("null"),
            Some(value) => write_shape(inner, Some(value), out)?,
        },
        Shape::Nullable(inner) => match value? {
            Value::Null => out.push_str("null"),
            value => write_shape(inner, Some(value), out)?,
        },
        Shape::Text => out.push_str(&serde_json::to_string(value?.as_str()?).ok()?),
        Shape::Bool => out.push_str(if value?.as_bool()? { "true" } else { "false" }),
        Shape::Number | Shape::Int => {
            let Value::Number(number) = value? else {
                return None;
            };
            let double = number.as_f64().filter(|double| double.is_finite())?;
            if matches!(shape, Shape::Int)
                && (double.fract() != 0.0 || double.abs() > MAX_SAFE_INTEGER)
            {
                return None;
            }
            out.push_str(&js_number(double)?);
        }
        Shape::Enum(names) => {
            let name = value?.as_str().filter(|name| names.contains(name))?;
            out.push_str(&serde_json::to_string(name).ok()?);
        }
        Shape::List(item) => {
            out.push('[');
            for (index, value) in value?.as_array()?.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_shape(item, Some(value), out)?;
            }
            out.push(']');
        }
        Shape::Object(members) => {
            let given = value?.as_object()?;
            out.push('{');
            for (index, (name, shape)) in members.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(name);
                out.push_str("\":");
                write_shape(shape, given.get(*name), out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

/// `c.json(SesDiscoverySchema.parse(report))`, and `c.json(report)` of a report inspect built: its members are in
/// the schema's order.
fn discovery_json(report: &Value) -> Result<String, Failure> {
    let mut out = String::with_capacity(2048);
    write_shape(&DISCOVERY, Some(report), &mut out).ok_or_else(Failure::internal)?;
    Ok(out)
}

// ---------- GET /v1/regions/{region}/discovery ----------

/// discoverRegion's key. `$4` the region, `$5` whether the installation is hosted. Hosted, a workspace with a ready
/// connection of its own AWS account in the region (api/src/ses/byo/credentials.ts workspaceConnection) is
/// discovered with that account's role, which is TypeScript's.
static GATE_DISCOVER: Statement = crate::reads::read_statement_gated!(
    "write_w2f_gate_discover",
    crate::reads::auth_params!(Type::TEXT, Type::BOOL),
    r"NOT $5::bool OR NOT EXISTS (
  SELECT 1 FROM regional_connections rc
  WHERE rc.workspace_id = credential.workspace_id AND rc.region = $4::text
    AND (rc.legacy OR rc.sending_state = 'ready') AND rc.state = 'ready' AND rc.kind <> 'shared')",
    "SELECT true AS gated"
);

/// api/src/ses/region-state.ts getRegionSettings.
static DISCOVER_SETTINGS: Statement = Statement::write(
    "write_w2f_discover_settings",
    &[Type::TEXT],
    "SELECT installation_id, enabled_regions FROM ses_installation_settings WHERE workspace_id = $1 LIMIT 1",
);

/// workspaceConnection for a region: whether the workspace has a ready connection there, and whether one of them
/// is not the shared account's.
static DISCOVER_CONNECTION: Statement = Statement::write(
    "write_w2f_discover_connection",
    &[Type::TEXT, Type::TEXT],
    "SELECT bool_or(rc.kind <> 'shared') AS other FROM regional_connections rc \
     WHERE rc.workspace_id = $1 AND rc.region = $2 AND (rc.legacy OR rc.sending_state = 'ready') \
       AND rc.state = 'ready'",
);

/// The region's cached discovery, its time as Postgres writes it.
static DISCOVER_CACHED: Statement = Statement::write(
    "write_w2f_discover_cached",
    &[Type::TEXT, Type::TEXT],
    "SELECT report, credentials_fingerprint, public_url, last_discovered_at::text AS last_discovered_at \
     FROM ses_region_discovery WHERE workspace_id = $1 AND region = $2 LIMIT 1",
);

/// `GET /v1/regions/{region}/discovery` (`api/src/ses/regions.ts:70-90`).
pub(crate) async fn discover_region(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    region: &str,
    refresh: bool,
) -> Read {
    // Without live SES every key is answered SES_NOT_CONFIGURED after its own checks, and a client that follows a
    // FIPS or dual-stack endpoint, or a feedback address `new URL` may read differently, is TypeScript's. Nothing
    // was charged or read yet.
    let (Some(public_url), Some(fingerprint), Some(credentials), Some(true)) = (
        settings.public_url.as_deref(),
        settings.aws_fingerprint.as_deref(),
        settings.aws_credentials.as_ref(),
        settings.live_enabled,
    ) else {
        return Read::Unowned;
    };
    let feedback = feedback_url(public_url, settings.ses_feedback_url.as_deref());
    let Some(target) = discovery_target(public_url, settings.ses_feedback_url.as_deref()) else {
        return Read::Unowned;
    };
    if settings.ses_feedback_url_invalid
        || endpoints().variant
        || ses_url(region, "/").is_none()
        || (!settings.multi_tenant && feedback == Feedback::Unsure)
    {
        return Read::Unowned;
    }
    let started = Instant::now();
    let gate: [&(dyn ToSql + Sync); 2] = [&region, &settings.multi_tenant];
    let key = match authenticate_gated(db, settings, key_hash, &GATE_DISCOVER, &gate).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    let known = Known {
        credentials,
        fingerprint,
        target: &target,
        feedback,
    };
    let ran = discovery(db, settings, &key, region, refresh, known).await;
    finish_write(
        Some(key.row.workspace_id.clone()),
        started,
        ran.map(WriteOk::json)
            .map_err(|failure| (failure, Vec::new())),
    )
}

/// What the installation's configuration says about a discovery before any row is read.
struct Known<'a> {
    credentials: &'a AwsCredentials,
    fingerprint: &'a str,
    target: &'a str,
    feedback: Feedback,
}

/// regions.ts discoverRegion behind app.ts unrestrictedRoute and regions.ts access(c, false, true).
async fn discovery(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    region: &str,
    refresh: bool,
    known: Known<'_>,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    auth::require_unrestricted(&key.row, REGIONS_AREA, &CONFIGURATION_READ_WORKSPACE)?;
    auth::require_read(&key.row, &CONFIGURATION_READ)?;
    let rows = db.query(&DISCOVER_SETTINGS, &[&workspace]).await?;
    let Some(row) = rows.first() else {
        return Err(region_settings_missing());
    };
    let installation: String = column(row, "installation_id")?;
    let enabled: Value = column(row, "enabled_regions")?;
    let enabled = enabled.as_array().ok_or_else(Failure::internal)?;
    if !enabled.iter().any(|held| held.as_str() == Some(region)) {
        return Err(fielded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "REGION_NOT_CONFIGURED",
            "Enable this SES region before discovery.",
            "region",
        ));
    }
    if settings.multi_tenant {
        // workspaceConnection: hosted mail on the shared account has no discovery of its own.
        let rows = db
            .query(&DISCOVER_CONNECTION, &[&workspace, &region])
            .await?;
        let other: Option<bool> = column(rows.first().ok_or_else(Failure::internal)?, "other")?;
        return Err(match other {
            None => conflict(
                "CONNECTION_REQUIRED",
                "Set up a sending connection for this workspace and region.",
            ),
            Some(true) => raced(),
            Some(false) => conflict(
                "CONNECTION_MANAGED_REGION",
                "Shared account discovery is not available.",
            ),
        });
    }
    let rows = db.query(&DISCOVER_CACHED, &[&workspace, &region]).await?;
    if let (false, Some(row)) = (refresh, rows.first()) {
        let report: Option<Value> = column(row, "report")?;
        let fingerprint: Option<String> = column(row, "credentials_fingerprint")?;
        let target: Option<String> = column(row, "public_url")?;
        let checked: Option<String> = column(row, "last_discovered_at")?;
        // Date.parse of a time it cannot read is NaN, which is never within the TTL.
        let fresh = checked
            .as_deref()
            .and_then(clock::ms_from_iso)
            .is_some_and(|at| clock::unix_ms() - at < DISCOVERY_TTL_MS);
        if let Some(report) = report.filter(|report| truthy(Some(report)))
            && fingerprint.as_deref() == Some(known.fingerprint)
            && target.as_deref() == Some(known.target)
            && fresh
        {
            return discovery_json(&report);
        }
    }
    let feedback = match known.feedback {
        Feedback::Url(url) => Some(url),
        Feedback::Refused => None,
        // Left to TypeScript before the key was charged.
        Feedback::Unsure => return Err(Failure::internal()),
    };
    let report = discover_ses(known.credentials, region, &installation, feedback).await?;
    let body = discovery_json(&report)?;
    // regions.ts saveDiscovery, in a transaction of its own: none is held while AWS is read.
    let (mut conn, deadline) = begin_tx_with_timeout(db, READ_STATEMENT_DEADLINE).await?;
    let mut tx = conn.transaction(deadline).await?;
    match save_discovery(&mut tx, settings, workspace, &report).await {
        Ok(()) => {
            tx.commit().await?;
            conn.recycle();
        }
        Err(failure) => {
            if tx.rollback().await {
                conn.recycle();
            }
            return Err(failure);
        }
    }
    Ok(body)
}

// ---------- SNS envelopes ----------

/// A URL as `new URL` reads it, for the plain HTTPS spellings this server reads the same way: a DNS name in ASCII
/// (lower case here), an optional port, and a path and query without dot segments or a character the URL
/// standard rewrites.
#[derive(Debug, PartialEq, Eq)]
struct PlainUrl {
    host: String,
    port: Option<u32>,
    path: String,
    query: Option<String>,
}

impl PlainUrl {
    /// `url.port`: empty for the scheme's own.
    fn default_port(&self) -> bool {
        matches!(self.port, None | Some(443))
    }

    /// `url.href` of a URL on its scheme's own port.
    fn href(&self) -> String {
        let path = if self.path.is_empty() {
            "/"
        } else {
            &self.path
        };
        match &self.query {
            Some(query) => format!("https://{}{path}?{query}", self.host),
            None => format!("https://{}{path}", self.host),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum UrlRead {
    Plain(PlainUrl),
    /// `new URL` throws: there is no scheme, or the port is past 65535.
    Invalid,
    /// A URL this server does not read for certain as `new URL` does.
    Unsure,
}

fn read_url(value: &str) -> UrlRead {
    if value.is_empty() {
        return UrlRead::Invalid;
    }
    if !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return UrlRead::Unsure;
    }
    let Some((scheme, rest)) = value.split_once(':') else {
        return UrlRead::Invalid;
    };
    let lettered = scheme
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    if !lettered {
        return UrlRead::Invalid;
    }
    let Some(rest) = rest
        .strip_prefix("//")
        .filter(|_| scheme.eq_ignore_ascii_case("https"))
    else {
        return UrlRead::Unsure;
    };
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(at) => (rest.get(..at), rest.get(at..)),
        None => (Some(rest), Some("")),
    };
    let (Some(authority), Some(tail)) = (authority, tail) else {
        return UrlRead::Unsure;
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port),
        None => (authority, ""),
    };
    let labels: Vec<&str> = host.split('.').collect();
    let named = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label
                    .get(..4)
                    .is_some_and(|start| start.eq_ignore_ascii_case("xn--"))
        })
        && !labels.last().is_some_and(|label| numeric_label(label));
    if !named || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return UrlRead::Unsure;
    }
    let port = match port.trim_start_matches('0') {
        "" if port.is_empty() => None,
        "" => Some(0),
        digits if digits.len() > 5 => return UrlRead::Invalid,
        digits => match digits.parse::<u32>() {
            Ok(port) if port <= 65_535 => Some(port),
            _ => return UrlRead::Invalid,
        },
    };
    let (path, query) = match tail.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (tail, None),
    };
    let kept = |text: &str| {
        text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'%'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b':'
                        | b'@'
                        | b'/'
                )
        })
    };
    let dotted = path.split('/').any(|segment| {
        let segment = segment.to_ascii_lowercase().replace("%2e", ".");
        segment == "." || segment == ".."
    });
    if !kept(path) || dotted || !query.is_none_or(kept) {
        return UrlRead::Unsure;
    }
    UrlRead::Plain(PlainUrl {
        host: host.to_ascii_lowercase(),
        port,
        path: path.to_owned(),
        query: query.map(str::to_owned),
    })
}

/// `url.searchParams`: the query's pairs as application/x-www-form-urlencoded reads them.
fn search_params(query: Option<&str>) -> Vec<(String, String)> {
    let decoded = |part: &str| {
        let bytes = part.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while let Some(&byte) = bytes.get(at) {
            let escaped = (byte == b'%')
                .then(|| {
                    let high = char::from(*bytes.get(at + 1)?).to_digit(16)?;
                    let low = char::from(*bytes.get(at + 2)?).to_digit(16)?;
                    u8::try_from(high * 16 + low).ok()
                })
                .flatten();
            match escaped {
                Some(byte) => {
                    out.push(byte);
                    at += 3;
                }
                None => {
                    out.push(if byte == b'+' { b' ' } else { byte });
                    at += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    query
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((name, value)) => (decoded(name), decoded(value)),
            None => (decoded(pair), String::new()),
        })
        .collect()
}

/// A UTC instant written `YYYY-MM-DDTHH:MM:SS[.fraction]Z` on a real calendar day: its whole seconds, as
/// milliseconds since the epoch, and its fraction's digits.
fn utc_instant(text: &str) -> Option<(i64, &str)> {
    let bytes = text.as_bytes();
    let number = |from: usize, to: usize| -> Option<i64> {
        let digits = bytes.get(from..to)?;
        digits.iter().all(u8::is_ascii_digit).then(|| {
            digits
                .iter()
                .fold(0, |value, digit| value * 10 + i64::from(digit - b'0'))
        })
    };
    let separated = bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && bytes.get(10) == Some(&b'T')
        && bytes.get(13) == Some(&b':')
        && bytes.get(16) == Some(&b':');
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second), true) = (
        number(0, 4),
        number(5, 7),
        number(8, 10),
        number(11, 13),
        number(14, 16),
        number(17, 19),
        separated,
    ) else {
        return None;
    };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let fraction = match text.get(19..)? {
        "Z" => "",
        rest => rest
            .strip_prefix('.')?
            .strip_suffix('Z')
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))?,
    };
    let seconds =
        clock::days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
    Some((seconds * 1_000, fraction))
}

/// Zod's `z.string().datetime()` (zod/v4/core/regexes.js datetime): a calendar day, a time with seconds and an
/// optional fraction of any length, then `Z`.
fn is_zod_datetime(text: &str) -> bool {
    utc_instant(text).is_some()
}

/// `Date.parse` of a time in the one form this server reads for certain as JavaScript does: a UTC instant with at
/// most milliseconds. Nothing for any other text, whatever `Date.parse` makes of it.
fn date_parse(text: &str) -> Option<i64> {
    let (ms, fraction) = utc_instant(text)?;
    let digits: i64 = if fraction.is_empty() {
        0
    } else {
        fraction.parse().ok()?
    };
    match fraction.len() {
        0 => Some(ms),
        1 => Some(ms + digits * 100),
        2 => Some(ms + digits * 10),
        3 => Some(ms + digits),
        _ => None,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Notification,
    SubscriptionConfirmation,
    UnsubscribeConfirmation,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Notification => "Notification",
            Self::SubscriptionConfirmation => "SubscriptionConfirmation",
            Self::UnsubscribeConfirmation => "UnsubscribeConfirmation",
        }
    }
}

/// api/src/ses/sns-ingress.ts snsSchema's parse of a request body. What SNS signed is never logged.
pub(crate) struct Envelope {
    kind: Kind,
    message_id: String,
    topic_arn: String,
    message: String,
    timestamp: String,
    sha256: bool,
    signature: String,
    signing_cert_url: String,
    subject: Option<String>,
    subscribe_url: Option<(String, PlainUrl)>,
    token: Option<String>,
}

impl std::fmt::Debug for Envelope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Envelope")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// snsSchema.parse: the envelope, or nothing for a body the schema refuses or whose URLs this server does not read
/// for certain as Zod does. TypeScript answers those (VALIDATION_FAILED, with its own budget of malformed bodies).
fn envelope(value: &Value) -> Option<Envelope> {
    let members = value.as_object()?;
    // Zod counts a string's length in code points.
    let bounded = |name: &str, least: usize, most: usize| -> Option<&str> {
        let text = members.get(name)?.as_str()?;
        let fits = text.len() >= least && (text.len() <= most || text.chars().count() <= most);
        fits.then_some(text)
    };
    let optional = |name: &str, most: usize| -> Option<Option<&str>> {
        match members.get(name) {
            None => Some(None),
            Some(_) => bounded(name, 0, most).map(Some),
        }
    };
    let kind = match members.get("Type")?.as_str()? {
        "Notification" => Kind::Notification,
        "SubscriptionConfirmation" => Kind::SubscriptionConfirmation,
        "UnsubscribeConfirmation" => Kind::UnsubscribeConfirmation,
        _ => return None,
    };
    let sha256 = match members.get("SignatureVersion")?.as_str()? {
        "1" => false,
        "2" => true,
        _ => return None,
    };
    let timestamp = members
        .get("Timestamp")?
        .as_str()
        .filter(|at| is_zod_datetime(at))?;
    let signing_cert_url = bounded("SigningCertURL", 0, 2048)?;
    if !matches!(read_url(signing_cert_url), UrlRead::Plain(_)) {
        return None;
    }
    let subscribe_url = match optional("SubscribeURL", 4096)? {
        None => None,
        Some(url) => match read_url(url) {
            UrlRead::Plain(read) => Some((url.to_owned(), read)),
            _ => return None,
        },
    };
    Some(Envelope {
        kind,
        message_id: bounded("MessageId", 1, 200)?.to_owned(),
        topic_arn: bounded("TopicArn", 1, 300)?.to_owned(),
        message: bounded("Message", 0, 262_144)?.to_owned(),
        timestamp: timestamp.to_owned(),
        sha256,
        signature: bounded("Signature", 1, 4096)?.to_owned(),
        signing_cert_url: signing_cert_url.to_owned(),
        subject: optional("Subject", 1000)?.map(str::to_owned),
        subscribe_url,
        token: optional("Token", 4096)?.map(str::to_owned),
    })
}

/// The host and region of a standard regional topic (sns-ingress.ts snsHost).
#[derive(Debug, PartialEq, Eq)]
struct Trusted {
    host: String,
    region: String,
}

/// `/^[a-z]{2}(?:-[a-z]+)+-\d$/`.
fn is_region(region: &str) -> bool {
    let mut parts: Vec<&str> = region.split('-').collect();
    let (Some(last), true) = (parts.pop(), parts.len() >= 2) else {
        return false;
    };
    let letters = |part: &&str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase());
    last.len() == 1
        && last.bytes().all(|byte| byte.is_ascii_digit())
        && parts.first().is_some_and(|area| area.len() == 2)
        && parts.iter().all(letters)
}

fn sns_host(topic: &str) -> Result<Trusted, Failure> {
    let parts: Vec<&str> = topic.split(':').collect();
    match parts.as_slice() {
        ["arn", "aws", "sns", region, account, name]
            if is_region(region)
                && is_account_number(account)
                && !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')) =>
        {
            Ok(Trusted {
                host: format!("sns.{region}.amazonaws.com"),
                region: (*region).to_owned(),
            })
        }
        _ => Err(Failure::known(
            StatusCode::FORBIDDEN,
            "SNS_TOPIC_NOT_ALLOWED",
            "Only registered standard AWS regional SNS topics are supported.",
        )),
    }
}

fn untrusted_url(message: &'static str) -> Failure {
    Failure::known(StatusCode::FORBIDDEN, "SNS_UNTRUSTED_URL", message)
}

const UNTRUSTED_URL: &str = "SNS certificate or subscription URL is not trusted.";

/// sns-ingress.ts trustedSnsUrl for a signing certificate: exactly the topic's host and a certificate's name.
fn trusted_certificate_url(value: &str, host: &str) -> bool {
    value
        .strip_prefix("https://")
        .and_then(|rest| rest.strip_prefix(host))
        .and_then(|rest| rest.strip_prefix("/SimpleNotificationService-"))
        .and_then(|rest| rest.strip_suffix(".pem"))
        .is_some_and(|name| name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// trustedSnsUrl for a subscription and the route's check of its query: the address to GET, on the topic's host,
/// that confirms exactly this topic with exactly this token.
fn confirmation_url(
    envelope: &Envelope,
    trusted: &Trusted,
    mismatch: &'static str,
) -> Result<String, Failure> {
    let Some((_, url)) = &envelope.subscribe_url else {
        // `new URL(undefined)` throws.
        return Err(Failure::internal());
    };
    if url.host != trusted.host || !url.default_port() || !matches!(url.path.as_str(), "" | "/") {
        return Err(untrusted_url(UNTRUSTED_URL));
    }
    let params = search_params(url.query.as_deref());
    let first = |name: &str| {
        params
            .iter()
            .find(|(held, _)| held == name)
            .map(|(_, value)| value.as_str())
    };
    if first("Action") != Some("ConfirmSubscription")
        || first("TopicArn") != Some(envelope.topic_arn.as_str())
        || envelope.token.is_none()
        || first("Token") != envelope.token.as_deref()
        || params.len() != 3
    {
        return Err(untrusted_url(mismatch));
    }
    Ok(url.href())
}

/// The GET that confirms a subscription: redirects are not followed and the answer's body is not read.
async fn confirm_subscription(
    url: &str,
    timeout: Duration,
    failed: Failure,
) -> Result<(), Failure> {
    let answer = outbound::send(HttpRequest {
        method: Method::GET,
        url,
        headers: Vec::new(),
        body: Vec::new(),
        trust: PUBLIC_HTTPS,
        connect_timeout: outbound::DEFAULT_CONNECT_TIMEOUT.min(timeout),
        timeout,
        max_response_bytes: 0,
    })
    .await
    // fetch's own failure is not an ApiError: the request fails as any unexpected error does.
    .map_err(|_| Failure::internal())?;
    if (200..300).contains(&answer.status) {
        Ok(())
    } else {
        Err(failed)
    }
}

/// Addresses a caller chose: HTTPS on the default port to public hosts only, their certificates verified.
const PUBLIC_HTTPS: Trust<'static> = Trust::PublicHttps {
    allow_custom_port: false,
    extra_blocked_suffixes: &[],
    own_hosts: &[],
};

// ---------- X.509 ----------

/// What SNS's signing certificate says that verification needs: its validity in milliseconds since the epoch and,
/// for an RSA key, the key as PKCS#1 writes it.
#[derive(Debug, PartialEq, Eq)]
struct Certificate {
    not_before: i64,
    not_after: i64,
    rsa: Option<Vec<u8>>,
}

/// One DER element: its tag and its contents, and what follows it. Definite lengths in their shortest form only.
fn der(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (digits, rest) = rest.split_at(count);
        let length = digits
            .iter()
            .fold(0usize, |length, digit| (length << 8) | usize::from(*digit));
        if digits.first() == Some(&0) || length < 0x80 {
            return None;
        }
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (contents, rest) = rest.split_at(length);
    Some((tag, contents, rest))
}

/// The contents of the element with this tag, and what follows it.
fn der_tagged(bytes: &[u8], wanted: u8) -> Option<(&[u8], &[u8])> {
    let (tag, contents, rest) = der(bytes)?;
    (tag == wanted).then_some((contents, rest))
}

const SEQUENCE: u8 = 0x30;
/// 1.2.840.113549.1.1.1 rsaEncryption.
const RSA_ENCRYPTION: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// A UTCTime or GeneralizedTime in UTC, as milliseconds since the epoch.
fn der_time(tag: u8, contents: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(contents).ok()?;
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let number = |from: usize, to: usize| digits.get(from..to)?.parse::<i64>().ok();
    let (year, at) = match (tag, digits.len()) {
        (0x17, 12) => {
            let year = number(0, 2)?;
            (if year >= 50 { 1900 + year } else { 2000 + year }, 2)
        }
        (0x18, 14) => (number(0, 4)?, 4),
        _ => return None,
    };
    let (month, day) = (number(at, at + 2)?, number(at + 2, at + 4)?);
    let (hour, minute, second) = (
        number(at + 4, at + 6)?,
        number(at + 6, at + 8)?,
        number(at + 8, at + 10)?,
    );
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = clock::days_from_civil(year, month, day);
    Some((days * 86_400 + hour * 3_600 + minute * 60 + second) * 1_000)
}

/// The validity and public key of an X.509 certificate in DER.
fn certificate(bytes: &[u8]) -> Option<Certificate> {
    let (whole, _) = der_tagged(bytes, SEQUENCE)?;
    let (tbs, rest) = der_tagged(whole, SEQUENCE)?;
    // signatureAlgorithm and signatureValue.
    let (_, rest) = der_tagged(rest, SEQUENCE)?;
    der_tagged(rest, 0x03)?;
    // [0] version, when the certificate is not version 1.
    let tbs = match der(tbs)? {
        (0xa0, _, rest) => rest,
        _ => tbs,
    };
    let (_, tbs) = der_tagged(tbs, 0x02)?; // serialNumber
    let (_, tbs) = der_tagged(tbs, SEQUENCE)?; // signature
    let (_, tbs) = der_tagged(tbs, SEQUENCE)?; // issuer
    let (validity, tbs) = der_tagged(tbs, SEQUENCE)?;
    let (_, tbs) = der_tagged(tbs, SEQUENCE)?; // subject
    let (key, _) = der_tagged(tbs, SEQUENCE)?;
    let (tag, contents, validity) = der(validity)?;
    let not_before = der_time(tag, contents)?;
    let (tag, contents, _) = der(validity)?;
    let not_after = der_time(tag, contents)?;
    let (algorithm, key) = der_tagged(key, SEQUENCE)?;
    let (identifier, _) = der_tagged(algorithm, 0x06)?;
    let (bits, _) = der_tagged(key, 0x03)?;
    let (&unused, public) = bits.split_first()?;
    let rsa = (identifier == RSA_ENCRYPTION && unused == 0).then(|| public.to_vec());
    Some(Certificate {
        not_before,
        not_after,
        rsa,
    })
}

/// Standard base64 with its padding, read strictly: exactly what encoding the bytes again writes.
fn base64_strict(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let value = |byte: u8| -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let groups = bytes.len() / 4;
    for (index, [a, b, c, d]) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = index + 1 == groups;
        let (a, b) = (value(*a)?, value(*b)?);
        match (*c, *d) {
            (b'=', b'=') if last => {
                if b & 0x0f != 0 {
                    return None;
                }
                out.push(u8::try_from((a << 2) | (b >> 4)).ok()?);
            }
            (c, b'=') if last => {
                let c = value(c)?;
                if c & 0x03 != 0 {
                    return None;
                }
                out.push(u8::try_from((a << 2) | (b >> 4)).ok()?);
                out.push(u8::try_from(((b & 0x0f) << 4) | (c >> 2)).ok()?);
            }
            (c, d) => {
                let (c, d) = (value(c)?, value(d)?);
                out.push(u8::try_from((a << 2) | (b >> 4)).ok()?);
                out.push(u8::try_from(((b & 0x0f) << 4) | (c >> 2)).ok()?);
                out.push(u8::try_from(((c & 0x03) << 6) | d).ok()?);
            }
        }
    }
    Some(out)
}

/// The first certificate of a PEM text, as `new X509Certificate(pem)` reads one.
fn pem_certificate(pem: &str) -> Option<Certificate> {
    let (_, rest) = pem.split_once("-----BEGIN CERTIFICATE-----")?;
    let (encoded, _) = rest.split_once("-----END CERTIFICATE-----")?;
    let packed: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    certificate(&base64_strict(&packed)?)
}

// ---------- the verifier's budgets and caches ----------

/// sns-ingress.ts's limits.
const SNS_PEER_FAILURES: u32 = 20;
const SNS_ISOLATE_FAILURES: u32 = 1200;
const SNS_PEERS: usize = 4096;
const MINUTE_MS: i64 = 60_000;

/// A JavaScript Map of string keys: entries in the order they were first set.
#[derive(Debug)]
struct Ordered<V>(Vec<(String, V)>);

impl<V> Ordered<V> {
    const fn new() -> Self {
        Self(Vec::new())
    }

    fn get(&self, key: &str) -> Option<&V> {
        self.0
            .iter()
            .find(|(held, _)| held == key)
            .map(|(_, value)| value)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        self.0
            .iter_mut()
            .find(|(held, _)| held == key)
            .map(|(_, value)| value)
    }

    fn set(&mut self, key: &str, value: V) {
        match self.get_mut(key) {
            Some(held) => *held = value,
            None => self.0.push((key.to_owned(), value)),
        }
    }

    fn delete(&mut self, key: &str) {
        self.0.retain(|(held, _)| held != key);
    }

    /// `map.delete(map.keys().next().value)`.
    fn delete_first(&mut self) {
        if !self.0.is_empty() {
            self.0.remove(0);
        }
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

/// sns-ingress.ts's SnsFailureBudget, SnsCertificateState and SnsCertMissBudget for this process, and the region
/// settings receiveSesSnsEvent reads at most every thirty seconds. Never locked across an await.
#[derive(Debug)]
struct SnsState {
    minute: i64,
    total: u32,
    failures: HashMap<String, u32>,
    verified: Ordered<i64>,
    candidates: Ordered<(Arc<Certificate>, i64)>,
    signers: Ordered<Arc<Certificate>>,
    missing: Ordered<i64>,
    peers: Ordered<(u32, i64)>,
    starts: VecDeque<i64>,
    active: u32,
    regions: Option<(i64, Arc<RegionRuntime>)>,
}

impl SnsState {
    fn new() -> Self {
        Self {
            minute: 0,
            total: 0,
            failures: HashMap::new(),
            verified: Ordered::new(),
            candidates: Ordered::new(),
            signers: Ordered::new(),
            missing: Ordered::new(),
            peers: Ordered::new(),
            starts: VecDeque::new(),
            active: 0,
            regions: None,
        }
    }

    fn tick(&mut self, now: i64) {
        let minute = now.div_euclid(MINUTE_MS);
        if minute != self.minute {
            self.minute = minute;
            self.total = 0;
            self.failures.clear();
        }
    }

    /// SnsFailureBudget.admits: whether this peer may be verified now, before any cryptography.
    fn admits(&mut self, peer: &str, now: i64) -> bool {
        self.tick(now);
        let failed = self.failures.get(peer).copied();
        if failed.unwrap_or(0) >= SNS_PEER_FAILURES {
            return false;
        }
        self.total < SNS_ISOLATE_FAILURES
            || failed.is_none()
            || self.verified.get(peer).copied().unwrap_or(0) > now
    }

    /// SnsFailureBudget.failed.
    fn failed(&mut self, peer: &str, now: i64) {
        self.tick(now);
        self.total = self.total.saturating_add(1);
        if !self.failures.contains_key(peer) && self.failures.len() >= SNS_PEERS {
            return;
        }
        let count = self.failures.entry(peer.to_owned()).or_insert(0);
        *count = count.saturating_add(1);
    }

    /// SnsFailureBudget.succeeded.
    fn succeeded(&mut self, peer: &str, now: i64) {
        self.verified.delete(peer);
        if self.verified.len() >= SNS_PEERS {
            self.verified.delete_first();
        }
        self.verified.set(peer, now + 15 * MINUTE_MS);
    }

    /// allowLocalCertMiss: sixty certificate lookups a minute for a peer, 4096 peers at most.
    fn allow_miss(&mut self, peer: &str, now: i64) -> bool {
        let expired = self
            .peers
            .0
            .iter()
            .take_while(|(_, (_, until))| *until <= now)
            .count();
        self.peers.0.drain(..expired);
        if let Some((count, _)) = self.peers.get_mut(peer) {
            if *count >= 60 {
                return false;
            }
            *count += 1;
            return true;
        }
        if self.peers.len() >= SNS_PEERS {
            return false;
        }
        self.peers.set(peer, (1, now + MINUTE_MS));
        true
    }

    /// SnsCertMissBudget.run's reservation: four lookups at once, 96 started a minute.
    fn reserve(&mut self, now: i64) -> bool {
        while self
            .starts
            .front()
            .is_some_and(|start| *start <= now - MINUTE_MS)
        {
            self.starts.pop_front();
        }
        if self.active >= 4 || self.starts.len() >= 96 {
            return false;
        }
        self.active += 1;
        self.starts.push_back(now);
        true
    }
}

type SharedSns = Arc<Mutex<SnsState>>;

fn sns_state() -> &'static SharedSns {
    static STATE: OnceLock<SharedSns> = OnceLock::new();
    STATE.get_or_init(|| Arc::new(Mutex::new(SnsState::new())))
}

fn locked(state: &SharedSns) -> MutexGuard<'_, SnsState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One certificate lookup in flight: the budget gets its place back when the lookup ends, however it ends.
struct Lookup(SharedSns);

impl Drop for Lookup {
    fn drop(&mut self) {
        let mut state = locked(&self.0);
        state.active = state.active.saturating_sub(1);
    }
}

fn invalid_certificate(message: &'static str) -> Failure {
    Failure::known(StatusCode::FORBIDDEN, "SNS_INVALID_CERTIFICATE", message)
}

fn certificate_unavailable() -> Failure {
    retryable(Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "SNS_CERTIFICATE_UNAVAILABLE",
        "The SNS signing certificate could not be retrieved.",
    ))
}

fn invalid_signature(message: &'static str) -> Failure {
    Failure::known(StatusCode::FORBIDDEN, "SNS_INVALID_SIGNATURE", message)
}

const CERTIFICATE_MISSING: &str = "The SNS signing certificate does not exist.";
const CERTIFICATE_INVALID: &str = "The SNS signing certificate is invalid.";

/// sns-ingress.ts fetchSnsCert: the certificate at an allowlisted AWS address, over verified TLS and without
/// following a redirect.
async fn fetch_certificate(
    state: &SharedSns,
    url: &str,
    timeout: Duration,
) -> Result<Certificate, Failure> {
    let answer = outbound::send(HttpRequest {
        method: Method::GET,
        url,
        headers: Vec::new(),
        body: Vec::new(),
        trust: PUBLIC_HTTPS,
        connect_timeout: outbound::DEFAULT_CONNECT_TIMEOUT.min(timeout),
        timeout,
        max_response_bytes: 16_384,
    })
    .await;
    let answer = match answer {
        Ok(answer) => answer,
        // A certificate past 16384 characters is refused, whatever it says.
        Err(OutboundError::ResponseTooLarge) => {
            return Err(invalid_certificate(CERTIFICATE_INVALID));
        }
        Err(error) => {
            tracing::warn!(code = "SNS_CERTIFICATE_FETCH_FAILED", error = ?error);
            return Err(certificate_unavailable());
        }
    };
    if !(200..300).contains(&answer.status) {
        if matches!(answer.status, 404 | 410) {
            let mut state = locked(state);
            if state.missing.len() >= 256 {
                state.missing.delete_first();
            }
            state.missing.set(url, clock::unix_ms() + MINUTE_MS);
            return Err(invalid_certificate(CERTIFICATE_MISSING));
        }
        tracing::warn!(
            code = "SNS_CERTIFICATE_FETCH_FAILED",
            status = answer.status
        );
        return Err(certificate_unavailable());
    }
    std::str::from_utf8(&answer.body)
        .ok()
        .and_then(pem_certificate)
        .ok_or_else(|| invalid_certificate(CERTIFICATE_INVALID))
}

/// sns-ingress.ts verifySnsSignature.
async fn verify_signature(
    state: &SharedSns,
    envelope: &Envelope,
    peer: &str,
) -> Result<Trusted, Failure> {
    let timeout = if envelope.kind == Kind::SubscriptionConfirmation {
        Duration::from_secs(3)
    } else {
        Duration::from_secs(10)
    };
    let trusted = sns_host(&envelope.topic_arn)?;
    let url = envelope.signing_cert_url.as_str();
    if !trusted_certificate_url(url, &trusted.host) {
        return Err(untrusted_url(UNTRUSTED_URL));
    }
    let signature = base64_strict(&envelope.signature)
        .filter(|signature| (256..=1024).contains(&signature.len()))
        .ok_or_else(|| invalid_signature("SNS signature encoding or length is invalid."))?;
    let kind = envelope.kind.as_str();
    let fields: Vec<(&str, Option<&str>)> = if envelope.kind == Kind::Notification {
        let mut fields = vec![
            ("Message", Some(envelope.message.as_str())),
            ("MessageId", Some(envelope.message_id.as_str())),
        ];
        if let Some(subject) = &envelope.subject {
            fields.push(("Subject", Some(subject.as_str())));
        }
        fields.extend([
            ("Timestamp", Some(envelope.timestamp.as_str())),
            ("TopicArn", Some(envelope.topic_arn.as_str())),
            ("Type", Some(kind)),
        ]);
        fields
    } else {
        vec![
            ("Message", Some(envelope.message.as_str())),
            ("MessageId", Some(envelope.message_id.as_str())),
            (
                "SubscribeURL",
                envelope.subscribe_url.as_ref().map(|(url, _)| url.as_str()),
            ),
            ("Timestamp", Some(envelope.timestamp.as_str())),
            ("Token", envelope.token.as_deref()),
            ("TopicArn", Some(envelope.topic_arn.as_str())),
            ("Type", Some(kind)),
        ]
    };
    let mut canonical = String::with_capacity(envelope.message.len() + 512);
    for (name, value) in fields {
        let Some(value) = value else {
            return Err(Failure::known(
                StatusCode::BAD_REQUEST,
                "SNS_INVALID_ENVELOPE",
                "Required signed SNS fields are missing.",
            ));
        };
        canonical.push_str(name);
        canonical.push('\n');
        canonical.push_str(value);
        canonical.push('\n');
    }
    // The pinned signer while it is valid, else a candidate fetched in the last five minutes, else a lookup this
    // peer and this process still have room for.
    let now = clock::unix_ms();
    let (pinned, cached, lookup) = {
        let mut held = locked(state);
        let pinned = held.signers.get(url).cloned();
        let cached = held.candidates.get(url).cloned();
        let known = pinned.as_ref().is_some_and(|pinned| pinned.not_after > now)
            || cached.as_ref().is_some_and(|(_, expires)| *expires > now);
        let lookup = if known {
            None
        } else {
            if held.missing.get(url).copied().unwrap_or(0) > now {
                return Err(invalid_certificate(CERTIFICATE_MISSING));
            }
            if !held.allow_miss(peer, now) || !held.reserve(now) {
                return Err(retryable(Failure::known(
                    StatusCode::TOO_MANY_REQUESTS,
                    "SNS_CERTIFICATE_RATE_LIMITED",
                    "Too many SNS certificate lookups. Retry after one minute.",
                )));
            }
            Some(Lookup(Arc::clone(state)))
        };
        (pinned, cached, lookup)
    };
    let certificate = match (lookup, &pinned, &cached) {
        (Some(lookup), _, _) => {
            let fetched = fetch_certificate(state, url, timeout).await;
            drop(lookup);
            Arc::new(fetched?)
        }
        (None, Some(pinned), _) if pinned.not_after > now => Arc::clone(pinned),
        (None, _, Some((cached, _))) => Arc::clone(cached),
        (None, _, None) => return Err(Failure::internal()),
    };
    let now = clock::unix_ms();
    let Some(key) = certificate
        .rsa
        .as_deref()
        .filter(|_| certificate.not_before <= now && now <= certificate.not_after)
    else {
        return Err(invalid_certificate(
            "The SNS signing certificate is expired or invalid.",
        ));
    };
    let is_pinned = pinned
        .as_ref()
        .is_some_and(|pinned| Arc::ptr_eq(pinned, &certificate));
    if !is_pinned && !cached.as_ref().is_some_and(|(_, expires)| *expires > now) {
        let mut held = locked(state);
        if held.candidates.len() >= 8 {
            held.candidates.delete_first();
        }
        let expires = (now + 300_000).min(certificate.not_after);
        held.candidates
            .set(url, (Arc::clone(&certificate), expires));
    }
    let algorithm: &'static dyn ring::signature::VerificationAlgorithm = if envelope.sha256 {
        &ring::signature::RSA_PKCS1_2048_8192_SHA256
    } else {
        &ring::signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY
    };
    if ring::signature::UnparsedPublicKey::new(algorithm, key)
        .verify(canonical.as_bytes(), &signature)
        .is_err()
    {
        return Err(invalid_signature("SNS signature verification failed."));
    }
    if !is_pinned {
        let mut held = locked(state);
        let now = clock::unix_ms();
        held.signers.0.retain(|(_, signer)| signer.not_after > now);
        held.signers.set(url, Arc::clone(&certificate));
    }
    Ok(trusted)
}

/// sns-ingress.ts verifySns: a peer whose envelopes keep failing verification is refused before any work, and a
/// failed signature spends its budget.
async fn verify_sns(
    state: &SharedSns,
    envelope: &Envelope,
    peer: &str,
) -> Result<Trusted, Failure> {
    if !locked(state).admits(peer, clock::unix_ms()) {
        return Err(retryable(Failure::known(
            StatusCode::TOO_MANY_REQUESTS,
            "SNS_RATE_LIMITED",
            "Too many SNS envelopes failed verification from this address. Retry after one minute.",
        )));
    }
    match verify_signature(state, envelope, peer).await {
        Ok(trusted) => {
            locked(state).succeeded(peer, clock::unix_ms());
            Ok(trusted)
        }
        Err(failure) => {
            if failure.code == "SNS_INVALID_SIGNATURE" {
                locked(state).failed(peer, clock::unix_ms());
            }
            Err(failure)
        }
    }
}

// ---------- POST /v1/events/cloudformation ----------

/// How a request this server read ends: `c.json({ accepted }, 202)`, or as TypeScript's, before anything is
/// charged, when it holds something this server does not read for certain as JavaScript does.
#[derive(Debug, PartialEq, Eq)]
enum Done {
    Accepted(bool),
    Unowned,
}

/// sns-ingress.ts cfnTopicArn: the platform's setup topic.
fn stack_topic(settings: &Owned) -> Option<String> {
    let account = settings.platform_aws_account.as_deref()?;
    (settings.multi_tenant && !account.is_empty())
        .then(|| format!("arn:aws:sns:us-east-2:{account}:nightmail-byo-setup"))
}

fn wrong_stack_topic() -> Failure {
    Failure::known(
        StatusCode::FORBIDDEN,
        "SNS_TOPIC_NOT_ALLOWED",
        "Only the platform's stack topic is accepted here.",
    )
}

/// byo/regional.ts stackNotification: the connection a stack request names.
static STACK_CONNECTION: Statement = Statement::write(
    "write_w2f_stack_connection",
    &[Type::TEXT],
    "SELECT id, workspace_id, stack_name, requested_account, stack_id, aws_account_id, state \
     FROM provider_connections WHERE id = $1 AND kind = 'byo' AND template_version = 'v5'",
);

/// byo/pilot.ts byoEnabled.
static STACK_ENABLED: Statement = Statement::write(
    "write_w2f_stack_enabled",
    &[Type::TEXT],
    "SELECT 1 AS found FROM workspaces WHERE id = $1 AND byo_v2_enabled",
);

/// regional.ts refusal's fail: why a stack that is still being connected was refused, for setup to show. `$2` the
/// connection of workspace `$1`.
static STACK_ERROR: Statement = Statement::write(
    "write_w2f_stack_error",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE provider_connections SET stack_error = $3 \
     WHERE workspace_id = $1 AND id = $2 AND aws_account_id IS NULL",
);

/// stackNotification's byo.stack job `$2` for the connection `$4` of workspace `$1`: one job a request, three in
/// flight and twenty an hour for a connection (STACK_IN_FLIGHT, STACK_PER_HOUR).
static STACK_JOB: Statement = Statement::write(
    "write_w2f_stack_job",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO jobs(id, workspace_id, type, payload) SELECT $2, $1, 'byo.stack', $3::jsonb \
     FROM (SELECT count(*) FILTER (WHERE status IN ('pending','running')) AS open, count(*) AS recent FROM jobs \
       WHERE workspace_id = $1 AND type = 'byo.stack' AND payload->>'connectionId' = $4 \
         AND (status IN ('pending','running') OR created_at > now() - interval '1 hour')) n \
     WHERE n.open < 3 AND n.recent < 20 ON CONFLICT (id) DO NOTHING RETURNING id",
);

/// regional.ts CFN_UNKNOWN_RATE_LIMIT, CFN_CONN_RATE_LIMIT and CFN_ACCOUNT_RATE_LIMIT, a minute.
const CFN_UNKNOWN_RATE_LIMIT: i32 = 30;
const CFN_CONN_RATE_LIMIT: i32 = 40;
const CFN_ACCOUNT_RATE_LIMIT: i32 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StackKind {
    Create,
    Update,
    Delete,
}

impl StackKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "Create",
            Self::Update => "Update",
            Self::Delete => "Delete",
        }
    }
}

/// byo/regional.ts StackRequest as Zod parses one. Its response URL is presigned: it is never logged, and the
/// request has no Debug for that.
struct StackRequest {
    kind: StackKind,
    /// `new URL(ResponseURL).href`.
    response_url: String,
    stack_id: String,
    /// The stack's AWS account and name, from its ARN.
    account: String,
    name: String,
    request_id: String,
    physical: Option<String>,
    connection: String,
    old_connection: Option<String>,
    /// The request with only the members the schema keeps: what the job stores.
    kept: Value,
}

enum StackRead {
    Request(Box<StackRequest>),
    /// The schema or stackResponseUrl refuses it.
    Invalid,
    /// JSON or a URL this server does not read for certain as JavaScript does.
    Unsure,
}

/// A Zod string's length bounds, in code points.
fn fits(text: &str, least: usize, most: usize) -> bool {
    let within = text.len() <= most || text.chars().count() <= most;
    within && (least == 0 || text.chars().count() >= least)
}

/// `/^arn:aws:cloudformation:us-east-2:(\d{12}):stack\/([A-Za-z][A-Za-z0-9-]{0,127})\/[0-9a-f-]{36}$/`: the account
/// and the name.
fn stack_arn(id: &str) -> Option<(&str, &str)> {
    let rest = id.strip_prefix("arn:aws:cloudformation:us-east-2:")?;
    let (account, rest) = rest.split_once(":stack/")?;
    let (name, uuid) = rest.split_once('/')?;
    let named = name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    let identified = uuid.len() == 36
        && uuid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) || byte == b'-');
    (is_account_number(account) && named && identified).then_some((account, name))
}

/// `/^conn_[0-9a-f]{32}$/`.
fn is_connection_id(text: &str) -> bool {
    text.strip_prefix("conn_").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// regional.ts StackProps, or its `partial()`: the members Zod keeps, or nothing for ones it refuses.
fn stack_props(value: &Value, partial: bool) -> Option<Map<String, Value>> {
    let given = value.as_object()?;
    let mut kept = Map::new();
    for (name, most, required) in [
        ("ServiceToken", 256, false),
        ("ConnectionId", usize::MAX, true),
        ("RoleArn", 256, false),
        ("TemplateVersion", 16, true),
    ] {
        match given.get(name) {
            None if required && !partial => return None,
            None => {}
            Some(value) => {
                let text = value.as_str()?;
                let valid = if name == "ConnectionId" {
                    is_connection_id(text)
                } else {
                    fits(text, 0, most)
                };
                if !valid {
                    return None;
                }
                kept.insert(name.to_owned(), Value::String(text.to_owned()));
            }
        }
    }
    Some(kept)
}

/// StackRequest.parse of an object, its response URL still as it was sent.
fn stack_fields(given: &Map<String, Value>) -> Option<StackRequest> {
    let text = |name: &str| given.get(name).and_then(Value::as_str);
    let kind = match text("RequestType")? {
        "Create" => StackKind::Create,
        "Update" => StackKind::Update,
        "Delete" => StackKind::Delete,
        _ => return None,
    };
    let url = text("ResponseURL").filter(|url| fits(url, 0, 4096))?;
    let stack_id = text("StackId")?;
    let (account, name) = stack_arn(stack_id)?;
    let request_id = text("RequestId").filter(|id| fits(id, 1, 200))?;
    if text("ResourceType")? != "Custom::NightmailConnection"
        || text("LogicalResourceId")? != "Connection"
    {
        return None;
    }
    let physical = match given.get("PhysicalResourceId") {
        None => None,
        Some(value) => Some(value.as_str().filter(|id| fits(id, 1, 1024))?),
    };
    let props = stack_props(given.get("ResourceProperties")?, false)?;
    let old = match given.get("OldResourceProperties") {
        None => None,
        Some(value) => Some(stack_props(value, true)?),
    };
    // The schema's refine: only a Create has no physical ID yet.
    if kind != StackKind::Create && physical.is_none() {
        return None;
    }
    let connection = props.get("ConnectionId")?.as_str()?.to_owned();
    let old_connection = old
        .as_ref()
        .and_then(|old| old.get("ConnectionId"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut kept = Map::new();
    for (name, value) in [
        ("RequestType", kind.as_str()),
        ("ResponseURL", url),
        ("StackId", stack_id),
        ("RequestId", request_id),
        ("ResourceType", "Custom::NightmailConnection"),
        ("LogicalResourceId", "Connection"),
    ] {
        kept.insert(name.to_owned(), Value::String(value.to_owned()));
    }
    if let Some(physical) = physical {
        kept.insert(
            "PhysicalResourceId".to_owned(),
            Value::String(physical.to_owned()),
        );
    }
    kept.insert("ResourceProperties".to_owned(), Value::Object(props));
    if let Some(old) = old {
        kept.insert("OldResourceProperties".to_owned(), Value::Object(old));
    }
    Some(StackRequest {
        kind,
        response_url: url.to_owned(),
        stack_id: stack_id.to_owned(),
        account: account.to_owned(),
        name: name.to_owned(),
        request_id: request_id.to_owned(),
        physical: physical.map(str::to_owned),
        connection,
        old_connection,
        kept: Value::Object(kept),
    })
}

/// regional.ts stackResponseUrl: the presigned S3 address CloudFormation waits on in us-east-2, nowhere else.
fn stack_response_host(host: &str) -> bool {
    host.strip_prefix("cloudformation-custom-resource-response-useast2.s3")
        .and_then(|rest| rest.strip_suffix(".amazonaws.com"))
        .is_some_and(|region| matches!(region, "" | ".us-east-2" | "-us-east-2"))
}

/// `StackRequest.parse(JSON.parse(message))` and stackResponseUrl of its ResponseURL.
fn stack_request(message: &str) -> StackRead {
    // JSON.parse reads some text this parser refuses (a lone surrogate's escape, a number past a double's range).
    let Ok(value) = serde_json::from_str::<Value>(message) else {
        return StackRead::Unsure;
    };
    let Some(mut request) = value.as_object().and_then(stack_fields) else {
        return StackRead::Invalid;
    };
    let read = read_url(&request.response_url);
    match read {
        UrlRead::Plain(url) if url.default_port() && stack_response_host(&url.host) => {
            request.response_url = url.href();
            StackRead::Request(Box::new(request))
        }
        UrlRead::Plain(_) | UrlRead::Invalid => StackRead::Invalid,
        UrlRead::Unsure => StackRead::Unsure,
    }
}

/// `text.slice(0, units)`, never through a character.
fn utf16_prefix(text: &str, units: usize) -> &str {
    let mut used = 0;
    for (at, character) in text.char_indices() {
        used += character.len_utf16();
        if used > units {
            return text.get(..at).unwrap_or(text);
        }
    }
    text
}

/// regional.ts answerStack's body, its members in that order.
fn stack_answer(request: &StackRequest, succeeded: bool, reason: &str) -> Option<String> {
    let quoted = |text: &str| serde_json::to_string(text).ok();
    // Keep the physical ID CloudFormation already has: a new one would make it delete the old resource.
    let physical = request.physical.as_deref().unwrap_or(&request.connection);
    Some(format!(
        r#"{{"Status":"{}","Reason":{},"PhysicalResourceId":{},"StackId":{},"RequestId":{},"LogicalResourceId":"Connection","NoEcho":false,"Data":{{}}}}"#,
        if succeeded { "SUCCESS" } else { "FAILED" },
        quoted(utf16_prefix(reason, 900))?,
        quoted(physical)?,
        quoted(&request.stack_id)?,
        quoted(&request.request_id)?,
    ))
}

/// regional.ts answerStack: the answer CloudFormation waits for, PUT to its presigned URL. The URL is presigned
/// without a content type, so the bytes are sent with none; a redirect is not followed.
async fn answer_stack(
    request: &StackRequest,
    succeeded: bool,
    reason: &str,
) -> Result<(), Failure> {
    let body = stack_answer(request, succeeded, reason).ok_or_else(Failure::internal)?;
    let timeout = Duration::from_secs(8);
    let answer = outbound::send(HttpRequest {
        method: Method::PUT,
        url: &request.response_url,
        headers: Vec::new(),
        body: body.into_bytes(),
        trust: PUBLIC_HTTPS,
        connect_timeout: outbound::DEFAULT_CONNECT_TIMEOUT.min(timeout),
        timeout,
        max_response_bytes: 0,
    })
    .await
    // fetch's own failure is not an ApiError.
    .map_err(|_| Failure::internal())?;
    if !(200..300).contains(&answer.status) {
        return Err(retryable(Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "STACK_RESPONSE_FAILED",
            "CloudFormation did not accept the stack response.",
        )));
    }
    let status = if succeeded { "SUCCESS" } else { "FAILED" };
    tracing::info!(
        code = "BYO_STACK_ANSWERED",
        request_type = request.kind.as_str(),
        status
    );
    Ok(())
}

const NO_CONNECTION_USES: &str = "No Nightmail connection uses this stack.";

/// regional.ts nobody: the answer to a request no connection is waiting for.
async fn nobody(request: &StackRequest) -> Result<(), Failure> {
    if request.kind == StackKind::Create {
        let reason = "Nightmail has no connection waiting for this stack. Start again from Connect AWS in Nightmail.";
        answer_stack(request, false, reason).await
    } else {
        answer_stack(request, true, NO_CONNECTION_USES).await
    }
}

/// What stackNotification reads of a v5 connection.
struct StackConnection {
    id: String,
    workspace: String,
    stack_name: Option<String>,
    requested_account: Option<String>,
    stack_id: Option<String>,
    aws_account: Option<String>,
    state: Option<String>,
}

/// regional.ts refusal's answers: what to tell CloudFormation now, and whether setup is to show why.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    succeeded: bool,
    reason: String,
    /// fail(): a refused Create of a stack in the account the connection asked for records its reason.
    record: bool,
}

/// JavaScript's truthiness of a nullable text column.
fn nonempty(text: Option<&str>) -> Option<&str> {
    text.filter(|text| !text.is_empty())
}

/// regional.ts refusal: the checks that need no AWS call. `enabled` is byoEnabled for a Create.
fn refusal(
    connection: &StackConnection,
    request: &StackRequest,
    platform_account: &str,
    enabled: bool,
) -> Option<Refusal> {
    let account = request.account.as_str();
    let ours = connection.stack_id.as_deref() == Some(request.stack_id.as_str());
    let requested = nonempty(connection.requested_account.as_deref());
    let fail = |reason: String| {
        Some(Refusal {
            succeeded: false,
            reason,
            record: request.kind == StackKind::Create
                && requested.is_none_or(|requested| requested == account),
        })
    };
    if request.kind != StackKind::Create {
        // A rollback of an update that tried to move the stack names this connection again, and is answered as usual.
        if !ours
            && request.kind == StackKind::Update
            && nonempty(request.old_connection.as_deref())
                .is_some_and(|old| old != request.connection)
        {
            return fail(
                "A stack can't move to another Nightmail connection. Create a new stack from Connect AWS instead."
                    .to_owned(),
            );
        }
        // Nightmail's physical ID for the resource is the connection's ID: never act for another connection's.
        let foreign = nonempty(request.physical.as_deref())
            .is_some_and(|physical| is_connection_id(physical) && physical != connection.id);
        if !ours || foreign {
            return Some(Refusal {
                succeeded: true,
                reason: NO_CONNECTION_USES.to_owned(),
                record: false,
            });
        }
        return None;
    }
    if !enabled {
        return fail("Bring your own AWS isn't turned on for this Nightmail workspace.".to_owned());
    }
    if account == platform_account {
        return fail(
            "Nightmail's own AWS account can't be connected. Sign in to your AWS account and use the Connect AWS link again."
                .to_owned(),
        );
    }
    if connection.stack_name.as_deref() != Some(request.name.as_str()) {
        // A template writes a missing name as "null".
        let name = connection.stack_name.as_deref().unwrap_or("null");
        return fail(format!(
            "Name the stack {name}, as the Connect AWS link does."
        ));
    }
    if connection.state.as_deref() == Some("disconnecting") {
        return fail("This connection is being disconnected in Nightmail.".to_owned());
    }
    if let Some(bound) = nonempty(connection.aws_account.as_deref())
        && (bound != account || (nonempty(connection.stack_id.as_deref()).is_some() && !ours))
    {
        return fail(
            "This Nightmail connection already uses another stack. Start again from Connect AWS."
                .to_owned(),
        );
    }
    if requested.is_some_and(|requested| requested != account) {
        return Some(Refusal {
            succeeded: false,
            reason: "This stack does not match the requested AWS account.".to_owned(),
            record: false,
        });
    }
    None
}

fn stack_rate_limited() -> Failure {
    Failure::known(
        StatusCode::TOO_MANY_REQUESTS,
        "SNS_RATE_LIMITED",
        "Too many stack notifications. Retry after one minute.",
    )
    .retry("60")
}

/// byo/regional.ts stackNotification: one verified notification from the setup topic. What needs no AWS call is
/// answered at once; the rest is a byo.stack job, a durable row no worker is woken for here. No transaction is
/// open while CloudFormation's presigned URL is answered.
async fn stack_notification(
    db: &Database,
    settings: &Owned,
    message: &str,
) -> Result<Done, Failure> {
    let request = match stack_request(message) {
        StackRead::Request(request) => request,
        StackRead::Invalid => {
            return Err(Failure::known(
                StatusCode::BAD_REQUEST,
                "STACK_REQUEST_INVALID",
                "Expected a Nightmail stack request.",
            ));
        }
        StackRead::Unsure => return Ok(Done::Unowned),
    };
    let byo = settings.byo_v2 == Some(true);
    // Defense-in-depth when BYO is turned off as a kill switch: only stack Delete callbacks are processed.
    if !byo && request.kind != StackKind::Delete {
        return Ok(Done::Accepted(true));
    }
    let platform_account = settings
        .platform_aws_account
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let rows = db.query(&STACK_CONNECTION, &[&request.connection]).await?;
    let Some(row) = rows.first() else {
        // Unknown and mismatched-account requests share a cap that drops silently, so they can never 429 a known
        // connection.
        if !charge_budget(db, "global", "sns:cfn:unknown", CFN_UNKNOWN_RATE_LIMIT).await? {
            tracing::warn!(
                code = "CFN_SNS_UNKNOWN_RATE_LIMITED",
                request_type = request.kind.as_str()
            );
            return Ok(Done::Accepted(true));
        }
        if let Err(failure) = nobody(&request).await {
            tracing::warn!(
                code = "BYO_STACK_RESPONSE_FAILED",
                request_type = request.kind.as_str(),
                error_code = failure.code
            );
        }
        return Ok(Done::Accepted(true));
    };
    let connection = StackConnection {
        id: column(row, "id")?,
        workspace: column(row, "workspace_id")?,
        stack_name: column(row, "stack_name")?,
        requested_account: column(row, "requested_account")?,
        stack_id: column(row, "stack_id")?,
        aws_account: column(row, "aws_account_id")?,
        state: column(row, "state")?,
    };
    // `aws_account_id ?? requested_account`, when it says anything.
    let expected = nonempty(
        connection
            .aws_account
            .as_deref()
            .or(connection.requested_account.as_deref()),
    );
    if expected.is_some_and(|expected| expected != request.account) {
        if !charge_budget(db, "global", "sns:cfn:unknown", CFN_UNKNOWN_RATE_LIMIT).await? {
            tracing::warn!(
                code = "CFN_SNS_UNKNOWN_RATE_LIMITED",
                request_type = request.kind.as_str(),
                connection_id = %connection.id
            );
            return Ok(Done::Accepted(true));
        }
    } else {
        let key = format!("sns:cfn:conn:{}", connection.id);
        if !charge_budget(db, &connection.workspace, &key, CFN_CONN_RATE_LIMIT).await? {
            tracing::warn!(code = "CFN_SNS_RATE_LIMITED", scope = "connection", connection_id = %connection.id);
            return Err(stack_rate_limited());
        }
        let key = format!("sns:cfn:acct:{}", request.account);
        if !charge_budget(db, "global", &key, CFN_ACCOUNT_RATE_LIMIT).await? {
            tracing::warn!(code = "CFN_SNS_RATE_LIMITED", scope = "account", connection_id = %connection.id);
            return Err(stack_rate_limited());
        }
    }
    // byoEnabled, which only a Create asks.
    let enabled = byo
        && request.kind == StackKind::Create
        && !db
            .query(&STACK_ENABLED, &[&connection.workspace])
            .await?
            .is_empty();
    if let Some(refused) = refusal(&connection, &request, platform_account, enabled) {
        if refused.record {
            db.query(
                &STACK_ERROR,
                &[&connection.workspace, &connection.id, &refused.reason],
            )
            .await?;
        }
        answer_stack(&request, refused.succeeded, &refused.reason).await?;
        return Ok(Done::Accepted(true));
    }
    // A role can take seconds to be usable everywhere; keep trying well inside the stack's 15-minute wait. The same
    // request delivered again is one job; past the limits a request is dropped (CloudFormation then times out on it).
    let job = format!(
        "byo.stack:{}",
        auth::digest(&format!("{}\n{}", request.stack_id, request.request_id))
    );
    let payload = json!({
        "connectionId": connection.id,
        "request": request.kept,
        "deadline": clock::unix_ms() + 12 * 60_000,
        "run": new_id("run"),
    });
    let payload = serde_json::to_string(&payload).map_err(|_| Failure::internal())?;
    let queued = db
        .query(
            &STACK_JOB,
            &[&connection.workspace, &job, &payload, &connection.id],
        )
        .await?;
    if queued.is_empty() {
        tracing::warn!(
            code = "BYO_STACK_REQUEST_DROPPED",
            connection_id = %connection.id,
            request_type = request.kind.as_str()
        );
    }
    Ok(Done::Accepted(true))
}

/// sns-ingress.ts receiveCloudFormationSnsEvent.
async fn cloudformation(
    db: &Database,
    settings: &Owned,
    state: &SharedSns,
    envelope: &Envelope,
    peer: &str,
) -> Result<Done, Failure> {
    // The topic before the signature: another topic, signed or not, is never fetched a certificate for.
    if stack_topic(settings).as_deref() != Some(envelope.topic_arn.as_str()) {
        return Err(wrong_stack_topic());
    }
    let trusted = verify_sns(state, envelope, peer).await?;
    match envelope.kind {
        Kind::SubscriptionConfirmation => {
            let url = confirmation_url(envelope, &trusted, "SNS confirmation fields differ.")?;
            let failed = retryable(Failure::known(
                StatusCode::SERVICE_UNAVAILABLE,
                "SNS_CONFIRMATION_FAILED",
                "SNS did not confirm the subscription.",
            ));
            confirm_subscription(&url, Duration::from_secs(8), failed).await?;
            Ok(Done::Accepted(true))
        }
        Kind::UnsubscribeConfirmation => Ok(Done::Accepted(false)),
        Kind::Notification => stack_notification(db, settings, &envelope.message).await,
    }
}

// ---------- POST /v1/events/ses ----------

/// api/src/config.ts: the one workspace of a self-hosted installation.
const SELF_HOSTED_WORKSPACE: &str = "default";

/// api/src/ses/region-state.ts regionRows for the installation's workspace `$1`: its settings, the topic each
/// region's discovery trusts and the topic each region receives mail on.
static SES_REGIONS: Statement = Statement::write(
    "write_w2f_ses_regions",
    &[Type::TEXT],
    "SELECT s.installation_id, \
       (SELECT coalesce(jsonb_agg(jsonb_build_array(r.region, r.trusted_account_id, r.trusted_topic_arn)), '[]'::jsonb) \
          FROM ses_region_discovery r WHERE r.workspace_id = $1) AS trusted, \
       (SELECT coalesce(jsonb_agg(jsonb_build_array(m.region, m.account_id, m.topic_arn)), '[]'::jsonb) \
          FROM mailbox_regions m WHERE m.workspace_id = $1) AS inbound \
     FROM ses_installation_settings s WHERE s.workspace_id = $1 LIMIT 1",
);

/// What region-state.ts resolveRegionRuntime binds a self-hosted installation's SES callbacks to: its topics
/// (feedback, then inbound mail), the inbound ones, and the one AWS account they are in.
#[derive(Debug, Default, PartialEq, Eq)]
struct RegionRuntime {
    topics: Vec<String>,
    inbound: Vec<String>,
    account: Option<String>,
}

/// resolveRegionRuntime over regionRows: `trusted` and `inbound` are lists of `[region, account, topic]`.
fn region_binding(installation: &str, trusted: &Value, inbound: &Value) -> RegionRuntime {
    let prefix = resource_prefix(installation);
    let rows = |list: &Value, name: &str| -> Vec<(String, String)> {
        list.as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter_map(|row| {
                let region = row.get(0)?.as_str()?;
                let account = row.get(1)?.as_str()?;
                let arn = row.get(2)?.as_str()?;
                (is_account_number(account)
                    && arn == format!("arn:aws:sns:{region}:{account}:{prefix}-{name}"))
                .then(|| (account.to_owned(), arn.to_owned()))
            })
            .collect()
    };
    let valid = rows(trusted, "feedback");
    // Feedback topics in more than one AWS account bind nothing.
    let Some((account, _)) = valid.first() else {
        return RegionRuntime::default();
    };
    if valid.iter().any(|(other, _)| other != account) {
        return RegionRuntime::default();
    }
    // Mailbox receipt topics are trusted only in the same single AWS account as the feedback topics.
    let inbound: Vec<String> = rows(inbound, "inbound")
        .into_iter()
        .filter(|(other, _)| other == account)
        .map(|(_, arn)| arn)
        .collect();
    let mut topics: Vec<String> = valid.iter().map(|(_, arn)| arn.clone()).collect();
    topics.extend(inbound.iter().cloned());
    RegionRuntime {
        topics,
        inbound,
        account: Some(account.clone()),
    }
}

/// resolveRegionRuntime for the callback route: with `cached`, the rows read at most thirty seconds ago. A caller
/// treats a cached miss as unknown and reads again before refusing.
async fn region_runtime(
    db: &Database,
    state: &SharedSns,
    cached: bool,
) -> Result<Arc<RegionRuntime>, Failure> {
    let known = if cached {
        locked(state).regions.clone()
    } else {
        None
    };
    if let Some((expires, runtime)) = known
        && expires > clock::unix_ms()
    {
        return Ok(runtime);
    }
    let rows = db.query(&SES_REGIONS, &[&SELF_HOSTED_WORKSPACE]).await?;
    let Some(row) = rows.first() else {
        return Err(region_settings_missing());
    };
    let installation: String = column(row, "installation_id")?;
    let trusted: Value = column(row, "trusted")?;
    let inbound: Value = column(row, "inbound")?;
    let runtime = Arc::new(region_binding(&installation, &trusted, &inbound));
    if cached {
        locked(state).regions = Some((clock::unix_ms() + 30_000, Arc::clone(&runtime)));
    }
    Ok(runtime)
}

/// Whether JavaScript's `\s` matches the character.
fn is_js_space(character: char) -> bool {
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

/// `/^[^@\s]+@[^@\s]+$/`.
fn is_address(text: &str) -> bool {
    let mut parts = text.split('@');
    let (Some(local), Some(host), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let plain = |part: &str| !part.is_empty() && !part.chars().any(is_js_space);
    plain(local) && plain(host)
}

/// api/src/mailbox/ingest/receipts.ts sesIdPattern: `/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,199}$/`.
fn is_ses_id(text: &str) -> bool {
    (1..=200).contains(&text.len())
        && !text.starts_with('.')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Which strings of a JSON text lose their NULs, which Postgres jsonb does not take: the values alone
/// (api/src/mailbox/text.ts mailJson), or the names as well (sending/events.ts's whole statement input).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scrub {
    Values,
    All,
}

/// A string as JSON.stringify writes it, a NUL replaced by U+FFFD when `scrub`.
fn js_quoted(text: &str, scrub: bool, out: &mut String) -> Option<()> {
    let written = if scrub && text.contains('\0') {
        serde_json::to_string(&text.replace('\0', "\u{fffd}"))
    } else {
        serde_json::to_string(text)
    };
    out.push_str(&written.ok()?);
    Some(())
}

/// `JSON.stringify` of what JSON.parse read: a number is written as JavaScript writes the double it holds.
fn js_stringify(value: &Value, scrub: Scrub, out: &mut String) -> Option<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => out.push_str(&js_number(number.as_f64()?)?),
        Value::String(text) => js_quoted(text, true, out)?,
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                js_stringify(item, scrub, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (index, (name, member)) in members.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                js_quoted(name, scrub == Scrub::All, out)?;
                out.push(':');
                js_stringify(member, scrub, out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

/// The members of `source` that are there, under those names, as one JSON object: what JSON.stringify keeps of an
/// object whose other members are undefined.
fn picked(source: Option<&Value>, names: &[&str], out: &mut String) -> Option<()> {
    out.push('{');
    let mut first = true;
    for name in names {
        if let Some(member) = source.and_then(|source| source.get(name)) {
            if !first {
                out.push(',');
            }
            first = false;
            out.push('"');
            out.push_str(name);
            out.push_str("\":");
            js_stringify(member, Scrub::Values, out)?;
        }
    }
    out.push('}');
    Some(())
}

/// receipts.ts acceptInboundNotification's metadata, as mailJson writes it: what a receipt keeps of SES's
/// notification. Never the whole envelope.
fn inbound_metadata(message: &Value, legacy: bool) -> Option<String> {
    let mail = message.get("mail");
    let mut out = String::with_capacity(512);
    out.push_str("{\"mail\":");
    let mut held = String::new();
    picked(mail, &["source", "timestamp"], &mut held)?;
    // The picked members, then commonHeaders, which is always there.
    out.push_str(held.strip_suffix('}')?);
    if held.len() > 2 {
        out.push(',');
    }
    out.push_str("\"commonHeaders\":");
    picked(
        mail.and_then(|mail| mail.get("commonHeaders")),
        &["from", "subject", "messageId"],
        &mut out,
    )?;
    out.push_str("},\"receipt\":");
    picked(
        message.get("receipt"),
        &[
            "timestamp",
            "spamVerdict",
            "virusVerdict",
            "spfVerdict",
            "dkimVerdict",
            "dmarcVerdict",
        ],
        &mut out,
    )?;
    out.push_str(if legacy {
        ",\"legacy\":true}"
    } else {
        ",\"legacy\":false}"
    });
    Some(out)
}

/// What `Date.parse` makes of a JSON value a time is read from.
enum Moment {
    At(i64),
    /// Nothing JavaScript takes as a time: the caller's own clock stands in.
    Absent,
    /// A value this server does not read for certain as `Date.parse` does.
    Unsure,
}

/// receipts.ts route for a self-hosted installation's live notification (not a replay): `$1` the installation's
/// workspace, `$2` the bucket, `$3` SES's message ID, `$4` the region, `$5` the topic, `$6` when the mail was
/// received, `$7` what the receipt keeps of the notification, `$8` its recipients.
static SES_INBOUND: Statement = Statement::write(
    "write_w2f_ses_inbound",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    r#"WITH source AS MATERIALIZED (
  SELECT $2::text AS bucket, $3::text AS mid, $4::text AS region, $5::text AS topic_arn, $6::timestamptz AS at,
    least(now(), $6::timestamptz) + interval '48 hours' AS expires_at, $7::jsonb AS notification, $8::jsonb AS recipients,
    false::boolean AS fenced, NULL::text AS binding_workspace
), bound AS MATERIALIZED (
  SELECT s.*, b.wid, b.kind FROM source s CROSS JOIN LATERAL (
    SELECT workspace_id AS wid, 'self' AS kind FROM mailbox_regions r
    WHERE r.workspace_id = $1 AND r.region = s.region AND r.topic_arn = s.topic_arn AND r.bucket = s.bucket) b
  WHERE NOT s.fenced OR s.binding_workspace IS NOT DISTINCT FROM b.wid
), env AS (
  SELECT b.*, addr, split_part(addr, '@', 2) AS host FROM bound b CROSS JOIN jsonb_array_elements_text(b.recipients) e(addr)
), matched AS MATERIALIZED (
  SELECT e.bucket, e.mid, m.workspace_id, e.addr FROM env e CROSS JOIN LATERAL (
    SELECT * FROM mailbox_domains m WHERE m.name = e.host AND m.region = e.region AND (e.wid = m.workspace_id OR e.kind = 'shared') OFFSET 0) m
  WHERE NOT EXISTS (SELECT FROM mail_receipt_holds h WHERE h.bucket = e.bucket AND h.ses_message_id = e.mid AND h.owners ? e.addr AND (
      h.binding_workspace IS DISTINCT FROM e.wid OR h.topic_arn <> e.topic_arn OR h.region <> e.region
      OR (h.notification @> '{"ownMx":true}') <> (e.notification @> '{"ownMx":true}') OR NOT (h.owners->e.addr) ? m.workspace_id
      OR (h.recipients ? e.addr AND h.expires_at <= now())))
    AND m.status IN ('provisioning','waiting_for_mx','active')
    AND (m.parent_id IS NULL OR EXISTS (SELECT 1 FROM mailbox_domains parent
      WHERE parent.id = m.parent_id AND parent.workspace_id = m.workspace_id AND parent.status IN ('provisioning','waiting_for_mx','active')))
), groups AS (
  SELECT bucket, mid, workspace_id, jsonb_agg(DISTINCT addr ORDER BY addr) AS recipients FROM matched GROUP BY 1, 2, 3
), receipts AS (
  INSERT INTO mail_receipts AS r(workspace_id, ses_message_id, region, bucket, object_key, recipients, notification)
  SELECT g.workspace_id, s.mid, s.region, s.bucket, 'workspaces/' || g.workspace_id || '/raw/' || s.mid || '.eml', g.recipients, s.notification - 'ownMx'
  FROM groups g JOIN source s USING (bucket, mid) ORDER BY g.workspace_id, s.mid
  ON CONFLICT (workspace_id, ses_message_id) DO UPDATE SET
    recipients = (SELECT jsonb_agg(DISTINCT a ORDER BY a) FROM jsonb_array_elements_text(r.recipients || excluded.recipients) v(a)),
    status = CASE WHEN r.status = 'held' THEN 'held' ELSE 'pending' END, processed_at = NULL,
    object_key = CASE WHEN r.status = 'processed' THEN excluded.object_key ELSE r.object_key END,
    last_recovered_at = CASE WHEN r.status = 'processed' THEN NULL ELSE r.last_recovered_at END
  WHERE r.bucket = excluded.bucket AND r.region = excluded.region AND r.status <> 'failed' AND NOT r.recipients @> excluded.recipients
    AND (SELECT count(DISTINCT a) FROM jsonb_array_elements_text(r.recipients || excluded.recipients) v(a)) <= 200
  RETURNING workspace_id, ses_message_id, status
), queued AS (
  INSERT INTO jobs(id, type, workspace_id, payload)
  SELECT public.row_id('job'), 'mailbox.ingest', workspace_id, jsonb_build_object('sesMessageId', ses_message_id)
  FROM receipts WHERE status = 'pending' ORDER BY workspace_id, ses_message_id RETURNING 1
), unmatched AS (
  SELECT e.bucket, e.mid, jsonb_agg(DISTINCT e.addr ORDER BY e.addr) AS recipients, jsonb_object_agg(e.addr, setup.owners) AS owners
  FROM env e JOIN LATERAL (SELECT jsonb_agg(wid) AS owners FROM (
      SELECT m.workspace_id AS wid FROM mailbox_domains m
      WHERE (e.wid = m.workspace_id OR e.kind = 'shared') AND m.region = e.region AND (m.name = e.host OR m.receiving_host = e.host)) candidates
    ) setup ON setup.owners IS NOT NULL
  WHERE NOT EXISTS (SELECT FROM matched m WHERE m.bucket = e.bucket AND m.mid = e.mid AND m.addr = e.addr) GROUP BY 1, 2
), held AS (
  INSERT INTO mail_receipt_holds AS h(bucket, ses_message_id, region, topic_arn, binding_workspace, received_at, expires_at, notification, recipients, owners)
  SELECT b.bucket, b.mid, b.region, b.topic_arn, b.wid, b.at, b.expires_at, b.notification, u.recipients, u.owners
  FROM bound b JOIN unmatched u USING (bucket, mid)
  ON CONFLICT (bucket, ses_message_id) DO UPDATE SET
    recipients = (SELECT jsonb_agg(DISTINCT a ORDER BY a) FROM jsonb_array_elements_text(h.recipients || excluded.recipients) v(a)),
    notification = CASE WHEN excluded.notification ? 'stagingEtag' THEN h.notification ELSE excluded.notification END,
    owners = excluded.owners || h.owners, status = 'held'
  WHERE h.binding_workspace IS NOT DISTINCT FROM excluded.binding_workspace AND h.topic_arn = excluded.topic_arn AND h.region = excluded.region
    AND (h.notification @> '{"ownMx":true}') = (excluded.notification @> '{"ownMx":true}') AND h.expires_at > now()
    AND NOT h.recipients @> excluded.recipients
  RETURNING 1
), ignored AS (
  INSERT INTO mail_ignored_staging(bucket, ses_message_id)
  SELECT b.bucket, b.mid FROM bound b WHERE NOT EXISTS (SELECT FROM groups) AND NOT EXISTS (SELECT FROM unmatched)
  ON CONFLICT DO NOTHING
)
SELECT EXISTS (SELECT FROM bound) AS trusted, (SELECT count(*)::int FROM queued) AS n, (SELECT count(*)::int FROM held) AS held"#,
);

/// What `Date.parse` makes of a member a notification's time is read from.
fn instant(value: Option<&Value>) -> Moment {
    match value {
        value if !truthy(value) => Moment::Absent,
        Some(Value::String(text)) => date_parse(text).map_or(Moment::Unsure, Moment::At),
        _ => Moment::Unsure,
    }
}

/// receipts.ts acceptInboundNotification for a self-hosted installation: a verified notification of mail SES
/// stored for one of its receiving domains becomes its receipt and ingest job, or waits held for a host that is
/// not routed yet. The job is a durable row: no worker is woken here.
async fn accept_inbound(
    db: &Database,
    envelope: &Envelope,
    region: &str,
    message: &Value,
) -> Result<Done, Failure> {
    if text(message, "notificationType") != Some("Received") {
        tracing::info!(code = "MAILBOX_NOTIFICATION_IGNORED");
        return Ok(Done::Accepted(true));
    }
    let receipt = message.get("receipt");
    let action = receipt.and_then(|receipt| receipt.get("action"));
    let member = |name: &str| action.and_then(|action| action.get(name));
    let bucket = member("bucketName");
    let mid = message
        .get("mail")
        .and_then(|mail| mail.get("messageId"))
        .and_then(Value::as_str)
        .filter(|mid| is_ses_id(mid));
    let key = member("objectKey").and_then(Value::as_str);
    let placed = mid.map(|mid| {
        (
            key == Some(format!("raw/{mid}").as_str()),
            key == Some(format!("staging/{mid}").as_str()),
        )
    });
    let (Some(mid), Some((legacy, staged))) = (mid, placed) else {
        return Err(inbound_untrusted(INBOUND_MISMATCH));
    };
    if !truthy(bucket)
        || member("type").and_then(Value::as_str) != Some("S3")
        || member("topicArn").and_then(Value::as_str) != Some(envelope.topic_arn.as_str())
        || !(legacy || staged)
    {
        return Err(inbound_untrusted(INBOUND_MISMATCH));
    }
    // A bucket name that is not text is compared as the database driver writes it: TypeScript's.
    let Some(bucket) = bucket.and_then(Value::as_str) else {
        return Ok(Done::Unowned);
    };
    let recipients = match receipt.and_then(|receipt| receipt.get("recipients")) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(listed)) => {
            let mut kept: Vec<String> = Vec::new();
            let addresses = listed
                .iter()
                .filter_map(Value::as_str)
                .filter(|address| is_address(address));
            for address in addresses {
                let address = address.to_lowercase();
                if !kept.contains(&address) {
                    kept.push(address);
                }
            }
            kept
        }
        // `.filter` of anything else is a TypeError.
        Some(_) => return Err(Failure::internal()),
    };
    // `receipt.timestamp ?? mail.timestamp`.
    let received = receipt
        .and_then(|receipt| receipt.get("timestamp"))
        .filter(|at| !at.is_null())
        .or_else(|| message.get("mail").and_then(|mail| mail.get("timestamp")));
    let at = match instant(received) {
        Moment::At(ms) => clock::iso(ms),
        Moment::Absent => Some(clock::now_iso()),
        Moment::Unsure => None,
    };
    let Some(at) = at else {
        return Ok(Done::Unowned);
    };
    let metadata = inbound_metadata(message, legacy).ok_or_else(Failure::internal)?;
    let mut listed = String::with_capacity(64);
    js_stringify(
        &Value::Array(recipients.into_iter().map(Value::String).collect()),
        Scrub::Values,
        &mut listed,
    )
    .ok_or_else(Failure::internal)?;
    let rows = db
        .query(
            &SES_INBOUND,
            &[
                &SELF_HOSTED_WORKSPACE,
                &bucket,
                &mid,
                &region,
                &envelope.topic_arn,
                &at,
                &metadata,
                &listed,
            ],
        )
        .await?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    if !column::<bool>(row, "trusted")? {
        return Err(inbound_untrusted(
            "Unknown receiving account, topic or bucket.",
        ));
    }
    if column::<i32>(row, "held")? > 0 {
        tracing::warn!(code = "MAILBOX_NOTIFICATION_UNROUTED_HOST", region);
    }
    Ok(Done::Accepted(true))
}

const INBOUND_MISMATCH: &str =
    "The inbound notification does not match this installation’s receiving resources.";

fn inbound_untrusted(message: &'static str) -> Failure {
    Failure::known(
        StatusCode::FORBIDDEN,
        "MAILBOX_NOTIFICATION_UNTRUSTED",
        message,
    )
}

/// api/src/sending/events.ts ingestRoutineSesEvents for a self-hosted installation and a callback whose side
/// effects its recovery job applies (`effects` unset): `$1` the statement's rows as JSON. One statement opens the
/// callback's receipt, stores a Send's or a Delivery's event, advances the email, publishes the event to its
/// webhooks and queues the recovery job of a callback that came before its email was known.
static SES_INGEST: Statement = Statement::write(
    "write_w2f_ses_ingest",
    &[Type::TEXT],
    r#"WITH raw AS (
  SELECT * FROM jsonb_to_recordset($1::jsonb) AS x(ordinal int, job_workspace text, simulated boolean, topic_arn text, message_id text, region text, provider_id text,
    type text, next_status text, next_rank int, public_type text, outcome_bit int, external_id text, data jsonb, public_data jsonb, effects jsonb, created_at timestamptz, event_id text, recovery_job_id text, recovery_type text, payload jsonb, tagged_email_id text)
), candidates AS (
  SELECT x.ordinal, e.id FROM raw x JOIN sending_emails e ON e.provider_id = x.provider_id
  WHERE x.tagged_email_id IS NULL AND e.region = x.region AND e.simulated = x.simulated
    AND (x.job_workspace IS NULL OR e.workspace_id = x.job_workspace)
  UNION ALL
  SELECT x.ordinal, e.id FROM raw x JOIN sending_emails e ON e.id = x.tagged_email_id
  WHERE e.region = x.region AND e.simulated = x.simulated
    AND (x.job_workspace IS NULL OR e.workspace_id = x.job_workspace)
), locked AS MATERIALIZED (
  SELECT x.ordinal, e.id, e.workspace_id, e.simulated, e.status, e.provider_id FROM raw x
  JOIN (SELECT ordinal, min(id) AS id FROM candidates GROUP BY ordinal HAVING count(*) = 1) c USING (ordinal)
  JOIN sending_emails e ON e.id = c.id
  WHERE e.provider_id = x.provider_id OR (e.id = x.tagged_email_id AND e.provider_id IS NULL AND e.status IN ('attempting','acceptance_unknown'))
  ORDER BY e.id FOR UPDATE OF e
), accounts AS (
  SELECT s.workspace_id, CASE WHEN count(DISTINCT r.trusted_account_id) = 1 THEN min(r.trusted_account_id) END AS account
  FROM (SELECT DISTINCT workspace_id FROM locked WHERE NOT simulated) l JOIN ses_installation_settings s USING (workspace_id)
  LEFT JOIN ses_region_discovery r ON r.workspace_id = s.workspace_id AND r.trusted_account_id ~ '^[0-9]{12}$'
    AND r.trusted_topic_arn = 'arn:aws:sns:' || r.region || ':' || r.trusted_account_id || ':bane-' || left(encode(sha256(convert_to(s.installation_id, 'UTF8')), 'hex'), 20) || '-feedback'
  GROUP BY s.workspace_id
), input AS (
  SELECT x.*, coalesce(l.workspace_id, x.job_workspace) AS workspace_id, l.status,
    coalesce(x.recovery_type, CASE WHEN x.type = 'receipt' AND l.status = 'attempting' AND l.provider_id IS NULL THEN 'operation.ses' END) AS job_type,
    CASE WHEN x.type <> 'receipt' AND (l.provider_id IS NOT NULL OR l.status = 'acceptance_unknown') THEN l.id END AS email_id,
    CASE WHEN l.id IS NULL AND x.job_workspace IS NULL THEN 'SES_EMAIL_NOT_FOUND'
         WHEN NOT x.simulated AND a.workspace_id IS NULL THEN 'REGION_SETTINGS_NOT_INITIALIZED'
         WHEN a.account IS NOT NULL AND to_jsonb(a.account) IS DISTINCT FROM x.payload #> '{message,mail,sendingAccountId}' THEN 'SES_ACCOUNT_MISMATCH' END AS error
  FROM raw x LEFT JOIN locked l USING (ordinal) LEFT JOIN accounts a ON a.workspace_id = l.workspace_id AND NOT x.simulated
), distinct_receipts AS (
  SELECT DISTINCT ON (topic_arn, message_id) * FROM input WHERE error IS NULL ORDER BY topic_arn, message_id, ordinal
), incoming AS (
  INSERT INTO operation_sns_receipts AS receipt(topic_arn, message_id, workspace_id, processed_at)
  SELECT x.topic_arn, x.message_id, x.workspace_id, CASE WHEN x.email_id IS NOT NULL THEN clock_timestamp() END
  FROM distinct_receipts x ON CONFLICT (topic_arn, message_id) DO UPDATE SET processed_at = excluded.processed_at
  WHERE receipt.processed_at IS NULL AND excluded.processed_at IS NOT NULL AND receipt.workspace_id = excluded.workspace_id
  RETURNING topic_arn, message_id, workspace_id, created_at
), recovery AS (
  INSERT INTO jobs(id, workspace_id, type, payload, available_at)
  SELECT DISTINCT ON (topic_arn, message_id) x.recovery_job_id, x.workspace_id, x.job_type, x.payload,
    clock_timestamp() + CASE WHEN x.type = 'receipt' AND x.status <> 'attempting' THEN interval '0 seconds' ELSE interval '15 seconds' END
  FROM distinct_receipts x JOIN incoming i USING (topic_arn, message_id, workspace_id)
  WHERE x.error IS NULL AND x.email_id IS NULL AND x.job_type IS NOT NULL RETURNING id
), matched AS (
  SELECT x.*, CASE WHEN x.effects->>'receiptTime' = 'true' THEN i.created_at ELSE x.created_at END AS event_time
  FROM distinct_receipts x JOIN incoming i USING (topic_arn, message_id, workspace_id) WHERE x.email_id IS NOT NULL
), shared_locks AS MATERIALIZED (
  SELECT pg_advisory_xact_lock(275820, h)
  FROM (
    SELECT DISTINCT hashtext(m.workspace_id) AS h
    FROM matched m
    WHERE EXISTS (SELECT 1 FROM matched s WHERE s.type = 'validation_suppressed' OR s.status = 'suppressed')
      AND NOT m.simulated
      AND (m.type IN ('validation_suppressed', 'complaint', 'accepted', 'send')
           OR (m.type = 'bounce' AND m.data->>'bounceType' = 'Permanent')
           OR m.status = 'suppressed')
    ORDER BY 1
  ) x
), inserted AS (
  INSERT INTO sending_email_events(id, workspace_id, email_id, type, provider_id, external_id, data, simulated, created_at, recipient_hashes)
  SELECT x.event_id, x.workspace_id, x.email_id, x.type, x.provider_id, x.external_id,
    x.data || jsonb_build_object('emailId', x.email_id, 'providerId', x.provider_id), x.simulated,
    CASE WHEN x.type = 'accepted' AND NOT x.simulated THEN clock_timestamp() ELSE x.event_time END,
    NULL
  FROM matched x WHERE (SELECT count(*) FROM shared_locks) >= 0 ORDER BY x.workspace_id, x.email_id, x.ordinal
  ON CONFLICT DO NOTHING RETURNING *
), outcome_totals AS (
  SELECT x.email_id, x.workspace_id, bit_or(x.outcome_bit)::smallint AS add_bits
  FROM matched x JOIN inserted ins ON ins.id = x.event_id
  GROUP BY x.email_id, x.workspace_id
), ranked AS (
  SELECT x.*, max(x.next_rank) OVER (PARTITION BY x.email_id ORDER BY x.ordinal) AS running_rank
  FROM matched x JOIN inserted ins ON ins.id = x.event_id
  WHERE x.next_rank IS NOT NULL
), winner AS MATERIALIZED (
  SELECT DISTINCT ON (email_id) *,
    bool_or(type = 'validation_suppressed' AND next_rank >= greatest(running_rank, ('{"scheduled":0,"queued":0,"attempting":10,"acceptance_unknown":20,"accepted":30,"sent":40,"delayed":45,"suppressed":50,"delivered":60,"bounced":70,"complained":80,"rejected":70,"rendering_failed":70,"canceled":70,"simulated":70}'::jsonb->>status)::int)) OVER (PARTITION BY email_id) AS validation
  FROM ranked ORDER BY email_id, next_rank DESC, ordinal DESC
), email_updates AS (
  SELECT o.email_id, o.workspace_id, o.add_bits,
    (w.email_id IS NOT NULL AND w.next_rank >= ('{"scheduled":0,"queued":0,"attempting":10,"acceptance_unknown":20,"accepted":30,"sent":40,"delayed":45,"suppressed":50,"delivered":60,"bounced":70,"complained":80,"rejected":70,"rendering_failed":70,"canceled":70,"simulated":70}'::jsonb ->> w.status)::int) AS advance_status,
    w.next_status, w.provider_id, coalesce(w.validation, false) AS validation
  FROM outcome_totals o LEFT JOIN winner w ON w.email_id = o.email_id AND w.workspace_id = o.workspace_id
  ORDER BY o.email_id
), updated AS (
  UPDATE sending_emails e SET
    status = CASE WHEN u.advance_status THEN u.next_status ELSE e.status END,
    provider_id = CASE WHEN u.advance_status THEN coalesce(u.provider_id, e.provider_id) ELSE e.provider_id END,
    event_outcomes = e.event_outcomes | u.add_bits,
    error_code = CASE WHEN u.advance_status AND u.validation THEN 'EMAIL_VALIDATION_SUPPRESSED' ELSE e.error_code END,
    suppression_reason = CASE WHEN u.advance_status THEN CASE WHEN u.next_status = 'suppressed' AND u.validation THEN 'email_validation' END ELSE e.suppression_reason END,
    updated_at = CASE WHEN u.advance_status THEN clock_timestamp() ELSE e.updated_at END
  FROM email_updates u
  WHERE e.id = u.email_id AND e.workspace_id = u.workspace_id
    AND (u.advance_status OR (u.add_bits <> 0 AND (e.event_outcomes | u.add_bits) <> e.event_outcomes))
), published AS (
  INSERT INTO operation_events(id, workspace_id, type, region, created_at, data)
  SELECT ins.id, ins.workspace_id, x.public_type, x.region, ins.created_at,
    coalesce(x.public_data, x.data) || jsonb_build_object('simulated', x.simulated, 'providerId', x.provider_id, 'emailId', x.email_id)
  FROM inserted ins JOIN input x ON x.event_id = ins.id WHERE x.public_type IS NOT NULL ON CONFLICT DO NOTHING RETURNING *
), deliveries AS (
  INSERT INTO operation_deliveries(id, workspace_id, webhook_id, event_id, payload)
  SELECT public.row_id('whd'), p.workspace_id, w.id, p.id,
    jsonb_build_object('id', p.id, 'workspaceId', p.workspace_id, 'type', p.type, 'region', p.region, 'createdAt', p.created_at, 'data', p.data)
  FROM published p JOIN operation_webhooks w ON w.workspace_id = p.workspace_id
  WHERE NOT w.paused AND w.event_types ? p.type AND (w.regions IS NULL OR p.region IS NULL OR w.regions ? p.region)
  ON CONFLICT DO NOTHING RETURNING id, workspace_id
), webhook_jobs AS (
  INSERT INTO jobs(id, workspace_id, type, payload)
  SELECT public.row_id('job'), workspace_id, 'operation.webhook', jsonb_build_object('deliveryId', id, 'generation', 0) FROM deliveries RETURNING id
)
SELECT coalesce(x.error, CASE WHEN x.effects IS NOT NULL AND x.email_id IS NULL THEN 'SES_EMAIL_NOT_FOUND' END) AS error,
  EXISTS (SELECT FROM inserted ins WHERE ins.id = x.event_id) AS processed,
  ((SELECT count(*) FROM webhook_jobs) + (SELECT count(*) FROM recovery r WHERE r.id = x.recovery_job_id))::int AS runnable
FROM input x ORDER BY x.ordinal"#,
);

/// api/src/ses/feedback.ts sesEvents' kinds.
const SES_KINDS: [&str; 9] = [
    "Send",
    "Delivery",
    "Bounce",
    "Complaint",
    "DeliveryDelay",
    "Reject",
    "RenderingFailure",
    "Open",
    "Click",
];

/// api/src/core/ses.ts taggedEmailId: the email ID the dispatcher stamps on every SES message.
fn tagged_email_id(message: &Value) -> Option<&str> {
    let tags = message.get("mail")?.get("tags")?;
    let tag = tags
        .get("bane_email_id")
        .filter(|tag| !tag.is_null())
        .or_else(|| tags.get("opensend_email_id"))?;
    let id = tag.as_array()?.first()?.as_str()?;
    let rest = id.strip_prefix("email_")?;
    ((8..=64).contains(&rest.len())
        && rest
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()))
    .then_some(id)
}

/// The one row of ingestRoutineSesEvents' input that feedback.ts routineInput(item, true) makes of a callback:
/// a Send or a Delivery is stored at once, and every other kind only opens its receipt and queues operation.ses.
/// `data` and `created_at` are read for a stored event alone.
fn routine_row(
    envelope: &Envelope,
    region: &str,
    message: &Value,
    kind: &str,
    provider_id: &str,
    created_at: &str,
) -> Option<String> {
    /// One member whose value is text, and the comma after it.
    fn member(out: &mut String, name: &str, value: &str) -> Option<()> {
        out.push('"');
        out.push_str(name);
        out.push_str("\":");
        js_quoted(value, true, out)?;
        out.push(',');
        Some(())
    }
    let mut out = String::with_capacity(envelope.message.len() + 1024);
    out.push_str("[{\"ordinal\":0,\"simulated\":false,");
    member(&mut out, "topic_arn", &envelope.topic_arn)?;
    member(&mut out, "message_id", &envelope.message_id)?;
    member(&mut out, "region", region)?;
    member(&mut out, "provider_id", provider_id)?;
    // events.ts statusForEvent, rank, publicEventType and outcomeBitForEvent.
    out.push_str(match kind {
        "Send" => "\"type\":\"send\",\"next_status\":\"sent\",\"next_rank\":40,\"public_type\":null,\"outcome_bit\":1,",
        "Delivery" => "\"type\":\"delivery\",\"next_status\":\"delivered\",\"next_rank\":60,\"public_type\":\"email.delivered\",\"outcome_bit\":3,",
        _ => "\"type\":\"receipt\",\"public_type\":null,\"outcome_bit\":0,",
    });
    member(
        &mut out,
        "external_id",
        &format!("{}:{}", envelope.topic_arn, envelope.message_id),
    )?;
    out.push_str("\"data\":{");
    member(&mut out, "providerId", provider_id)?;
    out.pop();
    out.push_str("},");
    member(&mut out, "created_at", created_at)?;
    member(&mut out, "event_id", &row_id("event"))?;
    member(&mut out, "recovery_job_id", &row_id("job"))?;
    out.push_str("\"recovery_type\":\"operation.ses\",\"payload\":{\"message\":");
    js_stringify(message, Scrub::All, &mut out)?;
    out.push(',');
    member(&mut out, "topicArn", &envelope.topic_arn)?;
    member(&mut out, "messageId", &envelope.message_id)?;
    member(&mut out, "region", region)?;
    out.pop();
    out.push_str("},\"tagged_email_id\":");
    match tagged_email_id(message) {
        Some(id) => js_quoted(id, true, &mut out)?,
        None => out.push_str("null"),
    }
    out.push_str("}]");
    Some(out)
}

fn ses_event_refused(code: &'static str, message: &'static str) -> Failure {
    Failure::known(StatusCode::UNPROCESSABLE_ENTITY, code, message)
}

/// feedback.ts routineInput(item, true) and events.ts ingestRoutineSesEvent for a callback from one of the
/// installation's feedback topics, which is never the simulator's.
async fn routine(
    db: &Database,
    envelope: &Envelope,
    region: &str,
    message: &Value,
) -> Result<Done, Failure> {
    // feedback.ts sesFeedbackIdentity.
    let provider_id = message
        .get("mail")
        .and_then(|mail| text(mail, "messageId"))
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            ses_event_refused("SES_INVALID_EVENT", "SES event lacks a mail.messageId.")
        })?;
    let kind = message
        .get("eventType")
        .filter(|kind| !kind.is_null())
        .or_else(|| message.get("notificationType"))
        .and_then(Value::as_str)
        .map(|kind| {
            if kind == "Rendering Failure" {
                "RenderingFailure"
            } else {
                kind
            }
        })
        .filter(|kind| *kind == "Subscription" || SES_KINDS.contains(kind))
        .ok_or_else(|| ses_event_refused("SES_UNSUPPORTED_EVENT", "Unsupported SES event type."))?;
    // SES's time of a Send or a Delivery, which is stored; any other kind's is its recovery job's to read.
    let detail = match kind {
        "Send" => message.get("send"),
        "Delivery" => message.get("delivery"),
        _ => None,
    };
    let created_at = match detail.and_then(|detail| detail.get("timestamp")) {
        Some(Value::String(at)) if !at.is_empty() => match date_parse(at).and_then(clock::iso) {
            Some(at) => at,
            None => return Ok(Done::Unowned),
        },
        _ => clock::now_iso(),
    };
    let rows = routine_row(envelope, region, message, kind, provider_id, &created_at)
        .ok_or_else(Failure::internal)?;
    let answered = db.query(&SES_INGEST, &[&rows]).await?;
    let row = answered.first().ok_or_else(Failure::internal)?;
    let error: Option<String> = column(row, "error")?;
    let runnable: i32 = column(row, "runnable")?;
    match error.as_deref() {
        None => {}
        Some("SES_ACCOUNT_MISMATCH") => {
            return Err(Failure::known(
                StatusCode::FORBIDDEN,
                "SES_ACCOUNT_MISMATCH",
                "The SES sending account is missing or does not match this deployment.",
            ));
        }
        // SNS retries 5xx, not 4xx. Without a verified owner no tenant-scoped recovery job can be stored yet.
        Some(code) => {
            let code = match code {
                "SES_EMAIL_NOT_FOUND" => "SES_EMAIL_NOT_FOUND",
                "REGION_SETTINGS_NOT_INITIALIZED" => "REGION_SETTINGS_NOT_INITIALIZED",
                _ => return Err(Failure::internal()),
            };
            return Err(retryable(Failure::known(
                StatusCode::SERVICE_UNAVAILABLE,
                code,
                "The feedback owner is not yet available; retry this notification.",
            )));
        }
    }
    if matches!(kind, "Send" | "Delivery") {
        let outcome = if column::<bool>(row, "processed")? {
            "processed"
        } else if runnable > 0 {
            "deferred"
        } else {
            "duplicate"
        };
        tracing::info!(code = "SES_FEEDBACK_INGESTED", kind, outcome, runnable);
    }
    Ok(Done::Accepted(true))
}

/// sns-ingress.ts receiveSesSnsEvent for a self-hosted installation.
async fn ses(
    db: &Database,
    state: &SharedSns,
    envelope: &Envelope,
    peer: &str,
) -> Result<Done, Failure> {
    // Prove AWS signed this exact topic before looking up whose it is. A valid signature is not topic
    // authorization: the binding checks below still apply.
    let trusted = verify_sns(state, envelope, peer).await?;
    let topic = envelope.topic_arn.as_str();
    // Region settings may come from a thirty-second cache: a topic provisioned since then is checked fresh.
    let mut runtime = region_runtime(db, state, true).await?;
    if !runtime.topics.iter().any(|held| held == topic) {
        runtime = region_runtime(db, state, false).await?;
    }
    if !runtime.topics.iter().any(|held| held == topic) {
        return Err(Failure::known(
            StatusCode::FORBIDDEN,
            "SNS_TOPIC_NOT_ALLOWED",
            "The SNS topic is not configured for this deployment.",
        ));
    }
    match envelope.kind {
        Kind::SubscriptionConfirmation => {
            let mismatch = "SNS confirmation URL fields do not match the signed envelope.";
            let url = confirmation_url(envelope, &trusted, mismatch)?;
            let failed = retryable(Failure::known(
                StatusCode::SERVICE_UNAVAILABLE,
                "SNS_CONFIRMATION_FAILED",
                "SNS subscription confirmation failed.",
            ));
            confirm_subscription(&url, Duration::from_secs(10), failed).await?;
            return Ok(Done::Accepted(true));
        }
        // An authenticated UnsubscribeConfirmation is acknowledged, never automatically resubscribed.
        Kind::UnsubscribeConfirmation => return Ok(Done::Accepted(true)),
        Kind::Notification => {}
    }
    // JSON.parse reads some text this parser refuses, and TypeScript answers the rest SES_INVALID_EVENT.
    let Ok(message) = serde_json::from_str::<Value>(&envelope.message) else {
        return Ok(Done::Unowned);
    };
    // Mailbox receipt notifications arrive on a separate topic of the installation's and carry no sending account.
    if runtime.inbound.iter().any(|held| held == topic) {
        return accept_inbound(db, envelope, &trusted.region, &message).await;
    }
    // feedback.ts verifySesAccount: SNS topics can receive cross-account SES events; only the installation's own
    // account is authoritative.
    let sending = message
        .get("mail")
        .and_then(|mail| text(mail, "sendingAccountId"));
    if let Some(expected) = nonempty(runtime.account.as_deref())
        && sending != Some(expected)
    {
        return Err(Failure::known(
            StatusCode::FORBIDDEN,
            "SES_ACCOUNT_MISMATCH",
            "The SES sending account is missing or does not match this topic.",
        ));
    }
    routine(db, envelope, &trusted.region, &message).await
}

// ---------- the SNS routes ----------

/// A prepared SNS ingress request: an envelope the schema takes, or what the BYO kill switch answers without one.
#[derive(Debug)]
pub(crate) enum Command {
    /// `202 { accepted: true }` for a stack notification that is not a Delete while BYO is off.
    Accepted,
    /// A stack notification from another topic while BYO is off.
    WrongTopic,
    ReceiveCloudFormationSnsEvent(Box<Envelope>),
    ReceiveSesSnsEvent(Box<Envelope>),
}

/// sns-ingress.ts's middleware for `/v1/events/cloudformation` while BYO is off (default or kill switch): only a
/// stack Delete from the platform's topic goes on to be verified, so existing stacks don't stall in DELETE_FAILED.
/// Everything else is answered before a certificate is fetched or the database read.
fn kill_switch(value: &Value, settings: &Owned) -> Option<Option<Command>> {
    let Some(members) = value.as_object() else {
        return Some(Some(Command::Accepted));
    };
    let expected = stack_topic(settings);
    let topic = members.get("TopicArn").and_then(Value::as_str);
    if topic.is_some() && topic != expected.as_deref() {
        return Some(Some(Command::WrongTopic));
    }
    let (Some(_), Some(_), Some("Notification"), Some(message)) = (
        expected,
        topic,
        members.get("Type").and_then(Value::as_str),
        members.get("Message").and_then(Value::as_str),
    ) else {
        return Some(Some(Command::Accepted));
    };
    // JSON.parse reads some text this parser refuses: TypeScript's.
    let inner: Value = serde_json::from_str(message).ok()?;
    let delete = inner
        .as_object()
        .and_then(|inner| inner.get("RequestType"))
        .and_then(Value::as_str)
        == Some("Delete");
    Some((!delete).then_some(Command::Accepted))
}

/// Validates framing of `POST /v1/events/{cloudformation,ses}` before execution: a JSON body that is a signed SNS
/// envelope as the route's schema reads one. Any other body is TypeScript's to refuse, with its own budget of
/// malformed bodies for a peer.
pub(crate) fn prepare(target: SnsAwsR6bTarget, body: &[u8], settings: &Owned) -> Option<Command> {
    if body.len() > MAX_SNS_BODY {
        return None;
    }
    let value: Value = serde_json::from_slice(body).ok()?;
    match target {
        SnsAwsR6bTarget::ReceiveCloudFormationSnsEvent => {
            if settings.byo_v2? {
                envelope(&value)
                    .map(|envelope| Command::ReceiveCloudFormationSnsEvent(Box::new(envelope)))
            } else {
                match kill_switch(&value, settings)? {
                    Some(answered) => Some(answered),
                    None => envelope(&value)
                        .map(|envelope| Command::ReceiveCloudFormationSnsEvent(Box::new(envelope))),
                }
            }
        }
        SnsAwsR6bTarget::ReceiveSesSnsEvent => {
            if settings.multi_tenant {
                return None;
            }
            envelope(&value).map(|envelope| Command::ReceiveSesSnsEvent(Box::new(envelope)))
        }
    }
}

/// Executes a prepared SNS ingress request (public, AWS-signed only).
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    cmd: Command,
    audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let state = sns_state();
    let peer = audit.peer_key.as_str();
    let ran = match cmd {
        Command::Accepted => Ok(Done::Accepted(true)),
        Command::WrongTopic => Err(wrong_stack_topic()),
        Command::ReceiveCloudFormationSnsEvent(envelope) => {
            cloudformation(db, settings, state, &envelope, peer).await
        }
        Command::ReceiveSesSnsEvent(_) if settings.multi_tenant => Ok(Done::Unowned),
        Command::ReceiveSesSnsEvent(envelope) => ses(db, state, &envelope, peer).await,
    };
    match ran {
        Ok(Done::Unowned) => Read::Unowned,
        Ok(Done::Accepted(accepted)) => {
            let body = if accepted {
                r#"{"accepted":true}"#
            } else {
                r#"{"accepted":false}"#
            };
            let answer = WriteOk::json(body.to_owned()).with_status(StatusCode::ACCEPTED);
            finish_write(None, started, Ok(answer))
        }
        Err(failure) => finish_write(None, started, Err((failure, Vec::new()))),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;

    use super::*;
    use crate::reads::webhook_crypto::base64_encode;

    const TOPIC: &str = "arn:aws:sns:us-east-1:123456789012:bane-0123456789abcdef0123-feedback";
    const CERT_URL: &str = "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-0123456789abcdef0123456789abcdef.pem";

    fn settings(vars: &[(&str, &str)]) -> Owned {
        let mut all = vec![
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
        ];
        all.extend_from_slice(vars);
        crate::config::Config::load(|name| {
            all.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        })
        .unwrap()
        .owned
        .unwrap()
    }

    fn hosted(byo: &str) -> Owned {
        settings(&[
            ("MULTI_TENANT", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            (
                "NIGHTMAIL_ROOT_SECRET",
                "0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ("ENABLE_LIVE_SES", "true"),
            ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", "123456789012"),
            ("NIGHTMAIL_BYO_V2", byo),
        ])
    }

    /// 256 zero bytes, as SNS writes a signature.
    fn signature() -> String {
        format!("{}AA==", "A".repeat(340))
    }

    fn notification(topic: &str, message: &str) -> Value {
        json!({
            "Type": "Notification",
            "MessageId": "9f1c2d3e-0000-4000-8000-000000000001",
            "TopicArn": topic,
            "Message": message,
            "Timestamp": "2026-12-19T10:00:00.000Z",
            "SignatureVersion": "2",
            "Signature": signature(),
            "SigningCertURL": CERT_URL,
        })
    }

    fn confirmation(topic: &str, url: &str) -> Value {
        json!({
            "Type": "SubscriptionConfirmation",
            "MessageId": "9f1c2d3e-0000-4000-8000-000000000002",
            "TopicArn": topic,
            "Message": "You have chosen to subscribe to the topic.",
            "Timestamp": "2026-12-19T10:00:00Z",
            "SignatureVersion": "1",
            "Signature": signature(),
            "SigningCertURL": CERT_URL,
            "SubscribeURL": url,
            "Token": "tok123",
        })
    }

    #[test]
    fn ring_rsa_pkcs1_algorithms_are_available() {
        let sha256 = &ring::signature::RSA_PKCS1_2048_8192_SHA256;
        let _sha1 = &ring::signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY;
        let key = ring::signature::UnparsedPublicKey::new(sha256, &[]);
        assert!(key.verify(b"msg", b"sig").is_err());
    }

    #[test]
    fn statements_are_this_modules_own_and_name_their_parameters() {
        let all = statements();
        assert_eq!(all.len(), 13);
        let mut names = BTreeSet::new();
        for statement in &all {
            assert!(
                statement.name.starts_with("write_w2f_"),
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
    fn a_return_token_is_a_strict_unexpired_claim() {
        let claim = br#"{"workspaceId":"ws_1","userId":"usr_1","domainId":"dom_1","exp":2000}"#;
        assert_eq!(
            return_claim(claim, 1999),
            Some(ReturnClaim {
                workspace_id: "ws_1".to_owned(),
                user_id: "usr_1".to_owned(),
                domain_id: "dom_1".to_owned(),
            })
        );
        assert_eq!(return_claim(claim, 2000), None);
        for refused in [
            &br#"{"workspaceId":"ws_1","userId":"usr_1","domainId":"dom_1","exp":2000,"more":1}"#[..],
            br#"{"workspaceId":"","userId":"usr_1","domainId":"dom_1","exp":2000}"#,
            br#"{"workspaceId":"ws_1","userId":"usr_1","domainId":"dom_1","exp":2000.5}"#,
            br#"{"workspaceId":"ws_1","userId":"usr_1","domainId":"dom_1","exp":"2000"}"#,
            br#"[1]"#,
            b"nope",
        ] {
            assert_eq!(return_claim(refused, 0), None);
        }
    }

    #[test]
    fn session_cookies_are_read_by_slot_once_each() {
        let token = "a".repeat(43);
        let other = "b".repeat(43);
        let cookie = format!(
            "x=1; nightmail.session_token={token}; bane.session_token.2={other}; nightmail.account=usr_1"
        );
        let (hashes, preferred) = session_jar(Some(&cookie), false);
        assert_eq!(hashes, vec![auth::digest(&token), auth::digest(&other)]);
        assert_eq!(preferred, Some("usr_1"));
        // HTTPS reads only the __Host- cookies, and a cookie sent twice is no cookie.
        assert!(session_jar(Some(&cookie), true).0.is_empty());
        let twice = format!("nightmail.session_token={token}; nightmail.session_token={token}");
        assert!(session_jar(Some(&twice), false).0.is_empty());
        let short = "nightmail.session_token=abc";
        assert!(session_jar(Some(short), false).0.is_empty());
        assert!(session_jar(None, false).0.is_empty());
    }

    #[test]
    fn query_answers_are_read_as_xml() {
        let body = br#"<?xml version="1.0"?><GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/a&amp;b</Arn><Account>123456789012</Account></GetCallerIdentityResult>
</GetCallerIdentityResponse>"#;
        let root = query_answer(200, body).unwrap();
        let result = root.child("GetCallerIdentityResult").unwrap();
        assert_eq!(result.text_of("Account"), Some("123456789012"));
        assert_eq!(
            result.text_of("Arn"),
            Some("arn:aws:iam::123456789012:user/a&b")
        );
        let failed = br"<ErrorResponse><Error><Code>AuthorizationError</Code><Message>no</Message></Error></ErrorResponse>";
        assert_eq!(
            query_answer(403, failed).unwrap_err().name,
            "AuthorizationError"
        );
        assert_eq!(query_answer(404, b"").unwrap_err().name, "NotFound");
        assert!(parse_xml(b"<a><b></a>").is_none());
        assert!(parse_xml(b"<!DOCTYPE a><a/>").is_none());
    }

    #[test]
    fn a_feedback_policy_is_ready_however_aws_orders_it() {
        let sets = vec!["arn:aws:ses:us-east-1:123456789012:configuration-set/a".to_owned()];
        let expected = feedback_policy("123456789012", TOPIC, &sets);
        let mut held = expected.clone();
        // AWS returns a one-member list as the member, and the statements in any order.
        held["Statement"].as_array_mut().unwrap().reverse();
        held["Statement"][0]["Condition"]["StringEquals"]["AWS:SourceArn"] = json!(sets[0]);
        assert!(policy_ready(Some(&held.to_string()), &expected));
        held["Statement"][0]["Resource"] = json!("arn:aws:sns:us-east-1:123456789012:other");
        assert!(!policy_ready(Some(&held.to_string()), &expected));
        assert!(!policy_ready(None, &expected));
        assert!(!policy_ready(Some("not json"), &expected));
    }

    #[test]
    fn the_feedback_endpoint_is_public_https() {
        assert_eq!(
            feedback_url("https://mail.acme.dev", None),
            Feedback::Url("https://mail.acme.dev/v1/events/ses".to_owned())
        );
        assert_eq!(
            feedback_url(
                "https://mail.acme.dev",
                Some("https://Hooks.acme.dev:443/v1/events/ses")
            ),
            Feedback::Url("https://hooks.acme.dev/v1/events/ses".to_owned())
        );
        for refused in [
            "http://mail.acme.dev",
            "https://localhost",
            "https://mail.example.com",
            "https://10.0.0.1",
            "https://app.internal",
        ] {
            assert_eq!(feedback_url(refused, None), Feedback::Refused, "{refused}");
        }
        assert_eq!(
            feedback_url("https://mail.acme.dev", Some("https://mail.acme.dev/hook")),
            Feedback::Refused
        );
        for unsure in [
            "https://user@mail.acme.dev",
            "https://xn--bcher-kva.example",
            "mail.acme.dev",
        ] {
            assert_eq!(feedback_url(unsure, None), Feedback::Unsure, "{unsure}");
        }
    }

    #[test]
    fn a_blank_report_is_written_in_the_schemas_order() {
        let report = blank_report("us-east-1", "install_1").value(&Issues::default());
        let written = discovery_json(&report).unwrap();
        assert!(
            written.starts_with(r#"{"region":"us-east-1","checkedAt":""#),
            "{written}"
        );
        let read: Value = serde_json::from_str(&written).unwrap();
        assert_eq!(read, report);
        let prefix = resource_prefix("install_1");
        assert_eq!(prefix.len(), 25);
        assert_eq!(
            read["resources"]["topic"]["name"],
            json!(format!("{prefix}-feedback"))
        );
        assert_eq!(resource_prefix("bane:pool"), "bane");
    }

    #[test]
    fn urls_are_read_only_where_new_url_is_certain() {
        let UrlRead::Plain(url) = read_url(
            "https://SNS.us-east-1.amazonaws.com:443/?Action=ConfirmSubscription&Token=a%20b",
        ) else {
            panic!("not read as a plain URL");
        };
        assert_eq!(url.host, "sns.us-east-1.amazonaws.com");
        assert!(url.default_port());
        assert_eq!(
            url.href(),
            "https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription&Token=a%20b"
        );
        assert_eq!(
            search_params(url.query.as_deref()),
            vec![
                ("Action".to_owned(), "ConfirmSubscription".to_owned()),
                ("Token".to_owned(), "a b".to_owned())
            ]
        );
        assert_eq!(read_url("nope"), UrlRead::Invalid);
        assert_eq!(read_url(""), UrlRead::Invalid);
        assert_eq!(read_url("https://h.example:70000/"), UrlRead::Invalid);
        for unsure in [
            "http://h.example/",
            "https://h.example/a/../b",
            "https://h.example/a b",
            "https://user@h.example/",
            "https://h.example/#top",
            "https://10.0.0.1/",
            "https:h.example",
        ] {
            assert_eq!(read_url(unsure), UrlRead::Unsure, "{unsure}");
        }
    }

    #[test]
    fn times_are_read_only_where_date_parse_is_certain() {
        assert!(is_zod_datetime("2026-12-19T10:00:00Z"));
        assert!(is_zod_datetime("2024-02-29T23:59:59.123456Z"));
        for refused in [
            "2026-02-29T10:00:00Z",
            "2026-12-19T24:00:00Z",
            "2026-12-19T10:00:00+00:00",
            "2026-12-19 10:00:00Z",
            "2026-12-19T10:00:00.Z",
            "2026-12-19T10:00Z",
        ] {
            assert!(!is_zod_datetime(refused), "{refused}");
        }
        assert_eq!(
            date_parse("2026-12-19T10:00:00.5Z"),
            clock::ms_from_iso("2026-12-19T10:00:00.500Z")
        );
        assert_eq!(date_parse("1970-01-01T00:00:01Z"), Some(1000));
        assert_eq!(date_parse("2026-12-19T10:00:00.1234Z"), None);
        assert_eq!(date_parse("Sat, 19 Dec 2026 10:00:00 GMT"), None);
    }

    #[test]
    fn an_envelope_is_what_the_schema_takes() {
        let read = envelope(&notification(TOPIC, "{}")).unwrap();
        assert_eq!(read.kind, Kind::Notification);
        assert!(read.sha256);
        assert_eq!(read.subject, None);
        let mut value = notification(TOPIC, "{}");
        value["Subject"] = json!("Amazon SES");
        assert_eq!(
            envelope(&value).unwrap().subject.as_deref(),
            Some("Amazon SES")
        );
        for (name, refused) in [
            ("Type", json!("Other")),
            ("MessageId", json!("")),
            ("TopicArn", json!(7)),
            ("Timestamp", json!("yesterday")),
            ("SignatureVersion", json!("3")),
            ("Signature", json!("")),
            ("SigningCertURL", json!("not a url")),
            ("Subject", Value::Null),
            ("Message", json!("x".repeat(262_145))),
        ] {
            let mut value = notification(TOPIC, "{}");
            value[name] = refused;
            assert!(envelope(&value).is_none(), "{name}");
        }
        assert!(envelope(&json!([1])).is_none());
        // What SNS signed is never written to a log.
        let debugged = format!("{read:?}");
        assert!(
            !debugged.contains("Signature") && !debugged.contains(TOPIC),
            "{debugged}"
        );
    }

    #[test]
    fn only_a_regional_topics_own_host_is_trusted() {
        let trusted = sns_host(TOPIC).unwrap();
        assert_eq!(trusted.host, "sns.us-east-1.amazonaws.com");
        assert_eq!(trusted.region, "us-east-1");
        assert_eq!(
            sns_host("arn:aws:sns:us-gov-west-1:123456789012:t")
                .unwrap()
                .region,
            "us-gov-west-1"
        );
        for refused in [
            "arn:aws-cn:sns:cn-north-1:123456789012:t",
            "arn:aws:sns:us-east-1:12345678901:t",
            "arn:aws:sns:US-EAST-1:123456789012:t",
            "arn:aws:sns:us-east-1:123456789012:t.fifo",
            "arn:aws:sns:us-east-1:123456789012:t:sub",
            "arn:aws:sqs:us-east-1:123456789012:t",
        ] {
            assert_eq!(
                sns_host(refused).unwrap_err().code,
                "SNS_TOPIC_NOT_ALLOWED",
                "{refused}"
            );
        }
        assert!(trusted_certificate_url(CERT_URL, &trusted.host));
        for refused in [
            "https://sns.us-east-1.amazonaws.com.evil.example/SimpleNotificationService-0123456789abcdef0123456789abcdef.pem",
            "https://sns.eu-west-1.amazonaws.com/SimpleNotificationService-0123456789abcdef0123456789abcdef.pem",
            "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-0123456789abcdef.pem",
            "https://sns.us-east-1.amazonaws.com:443/SimpleNotificationService-0123456789abcdef0123456789abcdef.pem",
            "https://sns.us-east-1.amazonaws.com/x/SimpleNotificationService-0123456789abcdef0123456789abcdef.pem",
            "http://sns.us-east-1.amazonaws.com/SimpleNotificationService-0123456789abcdef0123456789abcdef.pem",
        ] {
            assert!(
                !trusted_certificate_url(refused, &trusted.host),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_confirmation_confirms_exactly_its_topic_and_token() {
        let trusted = sns_host(TOPIC).unwrap();
        let topic = encode_uri_component(TOPIC);
        let good = format!(
            "https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn={topic}&Token=tok123"
        );
        let read = envelope(&confirmation(TOPIC, &good)).unwrap();
        assert_eq!(confirmation_url(&read, &trusted, "differ").unwrap(), good);
        for (url, code) in [
            (
                format!(
                    "https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn={topic}&Token=other"
                ),
                "SNS_UNTRUSTED_URL",
            ),
            (format!("{good}&Extra=1"), "SNS_UNTRUSTED_URL"),
            (
                format!(
                    "https://sns.eu-west-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn={topic}&Token=tok123"
                ),
                "SNS_UNTRUSTED_URL",
            ),
            (
                format!(
                    "https://sns.us-east-1.amazonaws.com/confirm?Action=ConfirmSubscription&TopicArn={topic}&Token=tok123"
                ),
                "SNS_UNTRUSTED_URL",
            ),
        ] {
            let read = envelope(&confirmation(TOPIC, &url)).unwrap();
            assert_eq!(
                confirmation_url(&read, &trusted, "differ")
                    .unwrap_err()
                    .code,
                code,
                "{url}"
            );
        }
    }

    #[test]
    fn base64_is_read_strictly() {
        for bytes in [&b""[..], b"a", b"ab", b"abc", b"\xff\xfe\xfd\xfc"] {
            assert_eq!(base64_strict(&base64_encode(bytes)).as_deref(), Some(bytes));
        }
        for refused in ["YQ", "YQ=", "YR==", "YWJ=", "Y Q==", "YQ==YQ==", "YWJj\n"] {
            assert_eq!(base64_strict(refused), None, "{refused}");
        }
        assert_eq!(
            base64_strict(&signature()).map(|bytes| bytes.len()),
            Some(256)
        );
    }

    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match contents.len() {
            length @ 0..0x80 => out.push(u8::try_from(length).unwrap()),
            length @ 0x80..0x100 => out.extend([0x81, u8::try_from(length).unwrap()]),
            length => out.extend([
                0x82,
                u8::try_from(length >> 8).unwrap(),
                u8::try_from(length & 0xff).unwrap(),
            ]),
        }
        out.extend_from_slice(contents);
        out
    }

    fn test_certificate(
        not_before: &str,
        not_after: &str,
        algorithm: &[u8],
        key: &[u8],
    ) -> Vec<u8> {
        let algorithm = tlv(SEQUENCE, &[tlv(0x06, algorithm), tlv(0x05, &[])].concat());
        let bits = [&[0u8][..], key].concat();
        let public = tlv(SEQUENCE, &[algorithm.clone(), tlv(0x03, &bits)].concat());
        let validity = tlv(
            SEQUENCE,
            &[
                tlv(0x17, not_before.as_bytes()),
                tlv(0x18, not_after.as_bytes()),
            ]
            .concat(),
        );
        let name = tlv(SEQUENCE, &[]);
        let tbs = tlv(
            SEQUENCE,
            &[
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, &[1]),
                algorithm.clone(),
                name.clone(),
                validity,
                name,
                public,
            ]
            .concat(),
        );
        tlv(SEQUENCE, &[tbs, algorithm, tlv(0x03, &[0, 1, 2])].concat())
    }

    #[test]
    fn a_certificate_gives_its_validity_and_rsa_key() {
        let key = vec![7u8; 300];
        let der = test_certificate("260101000000Z", "20500101000000Z", &RSA_ENCRYPTION, &key);
        let read = certificate(&der).unwrap();
        assert_eq!(
            Some(read.not_before),
            clock::ms_from_iso("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            Some(read.not_after),
            clock::ms_from_iso("2050-01-01T00:00:00Z")
        );
        assert_eq!(read.rsa.as_deref(), Some(key.as_slice()));
        // An elliptic-curve key is a certificate SNS does not sign with.
        let other = test_certificate(
            "260101000000Z",
            "20500101000000Z",
            &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
            &key,
        );
        assert_eq!(certificate(&other).unwrap().rsa, None);
        assert!(certificate(der.get(..der.len() - 1).unwrap()).is_none());
        assert!(certificate(&[0x30, 0x80, 0, 0]).is_none());
        assert!(certificate(&[]).is_none());
        let encoded = base64_encode(&der);
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        );
        assert_eq!(pem_certificate(&pem), Some(read));
        assert!(
            pem_certificate("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----")
                .is_none()
        );
        assert!(pem_certificate(&encoded).is_none());
    }

    #[test]
    fn a_failing_peer_is_refused_for_the_minute() {
        let mut state = SnsState::new();
        let now = 1_000 * MINUTE_MS;
        for _ in 0..SNS_PEER_FAILURES {
            assert!(state.admits("peer", now));
            state.failed("peer", now);
        }
        assert!(!state.admits("peer", now + 1));
        assert!(state.admits("other", now + 1));
        // A new minute forgives it.
        assert!(state.admits("peer", now + MINUTE_MS));
        // Past the process's budget only peers that have not failed, or verified lately, are heard.
        for index in 0..SNS_ISOLATE_FAILURES {
            state.failed(&format!("p{}", index % 100), now + MINUTE_MS);
        }
        assert!(!state.admits("p1", now + MINUTE_MS));
        assert!(state.admits("fresh", now + MINUTE_MS));
        let mut state = SnsState::new();
        state.succeeded("good", now);
        for index in 0..SNS_ISOLATE_FAILURES {
            state.failed(&format!("q{}", index % 400), now);
        }
        state.failed("good", now);
        assert!(state.admits("good", now));
    }

    #[test]
    fn certificate_lookups_are_bounded() {
        let mut state = SnsState::new();
        let now = 5_000_000;
        for _ in 0..60 {
            assert!(state.allow_miss("peer", now));
        }
        assert!(!state.allow_miss("peer", now + 1));
        assert!(state.allow_miss("peer", now + MINUTE_MS));
        for _ in 0..4 {
            assert!(state.reserve(now));
        }
        assert!(!state.reserve(now));
        state.active = 0;
        for _ in 4..96 {
            assert!(state.reserve(now));
            state.active = 0;
        }
        assert!(!state.reserve(now + MINUTE_MS - 1));
        assert!(state.reserve(now + MINUTE_MS));
        let shared: SharedSns = Arc::new(Mutex::new(SnsState::new()));
        assert!(locked(&shared).reserve(now));
        drop(Lookup(Arc::clone(&shared)));
        assert_eq!(locked(&shared).active, 0);
    }

    #[tokio::test]
    async fn a_pinned_signer_refuses_a_forged_signature_without_a_lookup() {
        let shared: SharedSns = Arc::new(Mutex::new(SnsState::new()));
        let pinned = Certificate {
            not_before: 0,
            not_after: i64::MAX,
            rsa: Some(vec![7u8; 270]),
        };
        locked(&shared).signers.set(CERT_URL, Arc::new(pinned));
        let read = envelope(&notification(TOPIC, "{}")).unwrap();
        let failure = verify_sns(&shared, &read, "198.51.100.7")
            .await
            .unwrap_err();
        assert_eq!(failure.code, "SNS_INVALID_SIGNATURE");
        assert_eq!(locked(&shared).total, 1);
        // Another topic's region, a foreign certificate address and a short signature end before any lookup.
        let mut value = notification(TOPIC, "{}");
        value["SigningCertURL"] = json!(
            "https://sns.eu-west-1.amazonaws.com/SimpleNotificationService-0123456789abcdef0123456789abcdef.pem"
        );
        let read = envelope(&value).unwrap();
        let failure = verify_sns(&shared, &read, "198.51.100.7")
            .await
            .unwrap_err();
        assert_eq!(failure.code, "SNS_UNTRUSTED_URL");
        let mut value = notification(TOPIC, "{}");
        value["Signature"] = json!("AAAA");
        let read = envelope(&value).unwrap();
        let failure = verify_sns(&shared, &read, "198.51.100.7")
            .await
            .unwrap_err();
        assert_eq!(failure.code, "SNS_INVALID_SIGNATURE");
        // An expired pinned signer whose address was just seen missing is refused, still without a lookup.
        let expired = Certificate {
            not_before: 0,
            not_after: 1,
            rsa: Some(vec![7u8; 270]),
        };
        let shared: SharedSns = Arc::new(Mutex::new(SnsState::new()));
        locked(&shared).signers.set(CERT_URL, Arc::new(expired));
        locked(&shared).missing.set(CERT_URL, i64::MAX);
        let read = envelope(&notification(TOPIC, "{}")).unwrap();
        let failure = verify_sns(&shared, &read, "198.51.100.7")
            .await
            .unwrap_err();
        assert_eq!(failure.code, "SNS_INVALID_CERTIFICATE");
        assert_eq!(locked(&shared).total, 0);
    }

    fn stack_message(kind: &str, url: &str) -> Value {
        json!({
            "RequestType": kind,
            "ResponseURL": url,
            "StackId": "arn:aws:cloudformation:us-east-2:210987654321:stack/Nightmail-0123456789abcdefghij/0f8fad5b-d9cb-469f-a165-70867728950e",
            "RequestId": "req-1",
            "ResourceType": "Custom::NightmailConnection",
            "LogicalResourceId": "Connection",
            "PhysicalResourceId": "conn_0123456789abcdef0123456789abcdef",
            "ResourceProperties": {
                "ServiceToken": "arn:aws:sns:us-east-2:123456789012:nightmail-byo-setup",
                "ConnectionId": "conn_0123456789abcdef0123456789abcdef",
                "TemplateVersion": "v5",
                "Unknown": true,
            },
            "Ignored": [1, 2],
        })
    }

    const RESPONSE_URL: &str = "https://cloudformation-custom-resource-response-useast2.s3.us-east-2.amazonaws.com/arn%3Aaws%3Acloudformation/x?X-Amz-Signature=abc&X-Amz-Expires=7200";

    fn stack(kind: &str) -> Box<StackRequest> {
        match stack_request(&stack_message(kind, RESPONSE_URL).to_string()) {
            StackRead::Request(request) => request,
            StackRead::Invalid => panic!("invalid"),
            StackRead::Unsure => panic!("unsure"),
        }
    }

    #[test]
    fn a_stack_request_keeps_only_what_the_schema_names() {
        let request = stack("Create");
        assert_eq!(request.kind, StackKind::Create);
        assert_eq!(request.account, "210987654321");
        assert_eq!(request.name, "Nightmail-0123456789abcdefghij");
        assert_eq!(request.response_url, RESPONSE_URL);
        assert_eq!(request.kept.get("Ignored"), None);
        assert_eq!(request.kept["ResourceProperties"].get("Unknown"), None);
        assert_eq!(
            request.kept["ResourceProperties"]["TemplateVersion"],
            json!("v5")
        );
        assert_eq!(request.kept["ResponseURL"], json!(RESPONSE_URL));
        let answer: Value =
            serde_json::from_str(&stack_answer(&request, false, "why").unwrap()).unwrap();
        assert_eq!(
            answer,
            json!({
                "Status": "FAILED", "Reason": "why", "PhysicalResourceId": "conn_0123456789abcdef0123456789abcdef",
                "StackId": request.stack_id, "RequestId": "req-1", "LogicalResourceId": "Connection", "NoEcho": false, "Data": {},
            })
        );
        let invalid = |change: &dyn Fn(&mut Value)| {
            let mut message = stack_message("Update", RESPONSE_URL);
            change(&mut message);
            matches!(stack_request(&message.to_string()), StackRead::Invalid)
        };
        assert!(invalid(&|m| m["RequestType"] = json!("Rename")));
        assert!(invalid(&|m| m["ResourceType"] = json!("Custom::Other")));
        assert!(invalid(&|m| m["StackId"] = json!(
            "arn:aws:cloudformation:us-east-1:210987654321:stack/a/0f8fad5b-d9cb-469f-a165-70867728950e"
        )));
        assert!(invalid(
            &|m| m["ResourceProperties"]["ConnectionId"] = json!("conn_1")
        ));
        assert!(invalid(
            &|m| m["OldResourceProperties"] = json!({ "ConnectionId": 7 })
        ));
        assert!(invalid(&|m| {
            m.as_object_mut().unwrap().remove("PhysicalResourceId");
        }));
        assert!(invalid(
            &|m| m["ResponseURL"] = json!("https://evil.example/x")
        ));
        assert!(invalid(&|m| m["ResponseURL"] = json!(
            "https://cloudformation-custom-resource-response-useast2.s3.us-east-2.amazonaws.com:8443/x"
        )));
        assert!(invalid(&|m| m["ResponseURL"] = json!("nope")));
        assert!(matches!(stack_request("[]"), StackRead::Invalid));
        assert!(matches!(stack_request("{"), StackRead::Unsure));
        let odd = stack_message(
            "Delete",
            "https://cloudformation-custom-resource-response-useast2.s3.us-east-2.amazonaws.com/a|b",
        );
        assert!(matches!(stack_request(&odd.to_string()), StackRead::Unsure));
    }

    #[test]
    fn a_stack_request_is_refused_without_an_aws_call() {
        let connection = |stack_id: Option<&str>, account: Option<&str>| StackConnection {
            id: "conn_0123456789abcdef0123456789abcdef".to_owned(),
            workspace: "ws_1".to_owned(),
            stack_name: Some("Nightmail-0123456789abcdefghij".to_owned()),
            requested_account: None,
            stack_id: stack_id.map(str::to_owned),
            aws_account: account.map(str::to_owned),
            state: Some("pending".to_owned()),
        };
        let create = stack("Create");
        let waiting = connection(None, None);
        assert_eq!(refusal(&waiting, &create, "123456789012", true), None);
        let off = refusal(&waiting, &create, "123456789012", false).unwrap();
        assert!(off.record && !off.succeeded);
        let own = refusal(&waiting, &create, "210987654321", true).unwrap();
        assert!(
            own.reason.starts_with("Nightmail's own AWS account"),
            "{}",
            own.reason
        );
        let mut renamed = connection(None, None);
        renamed.stack_name = None;
        assert_eq!(
            refusal(&renamed, &create, "123456789012", true)
                .unwrap()
                .reason,
            "Name the stack null, as the Connect AWS link does."
        );
        let mut asked = connection(None, None);
        asked.requested_account = Some("111111111111".to_owned());
        let foreign = refusal(&asked, &create, "123456789012", true).unwrap();
        assert_eq!(
            foreign.reason,
            "This stack does not match the requested AWS account."
        );
        assert!(!foreign.record);
        let bound = connection(Some("arn:other"), Some("210987654321"));
        assert!(
            refusal(&bound, &create, "123456789012", true)
                .unwrap()
                .record
        );
        // A Delete of another stack, or of another connection's resource, is told it is done.
        let delete = stack("Delete");
        let gone = refusal(&waiting, &delete, "123456789012", false).unwrap();
        assert_eq!(
            (gone.succeeded, gone.reason.as_str()),
            (true, NO_CONNECTION_USES)
        );
        let ours = connection(Some(delete.stack_id.as_str()), Some("210987654321"));
        assert_eq!(refusal(&ours, &delete, "123456789012", false), None);
        let mut other = connection(Some(delete.stack_id.as_str()), Some("210987654321"));
        other.id = "conn_ffffffffffffffffffffffffffffffff".to_owned();
        assert!(
            refusal(&other, &delete, "123456789012", false)
                .unwrap()
                .succeeded
        );
    }

    #[test]
    fn the_byo_kill_switch_hears_only_a_delete_from_the_platforms_topic() {
        let off = hosted("false");
        assert_eq!(off.byo_v2, Some(false));
        let topic = stack_topic(&off).unwrap();
        assert_eq!(
            topic,
            "arn:aws:sns:us-east-2:123456789012:nightmail-byo-setup"
        );
        let prepared = |value: &Value, settings: &Owned| {
            prepare(
                SnsAwsR6bTarget::ReceiveCloudFormationSnsEvent,
                value.to_string().as_bytes(),
                settings,
            )
        };
        let create = notification(&topic, &stack_message("Create", RESPONSE_URL).to_string());
        assert!(matches!(prepared(&create, &off), Some(Command::Accepted)));
        let delete = notification(&topic, &stack_message("Delete", RESPONSE_URL).to_string());
        assert!(matches!(
            prepared(&delete, &off),
            Some(Command::ReceiveCloudFormationSnsEvent(_))
        ));
        let elsewhere = notification(TOPIC, "{}");
        assert!(matches!(
            prepared(&elsewhere, &off),
            Some(Command::WrongTopic)
        ));
        assert!(matches!(
            prepared(&json!([]), &off),
            Some(Command::Accepted)
        ));
        assert!(matches!(
            prepared(&json!({ "Type": "Notification" }), &off),
            Some(Command::Accepted)
        ));
        // With BYO on every envelope goes on to its topic check and signature; any other body is TypeScript's.
        let on = hosted("true");
        assert!(matches!(
            prepared(&create, &on),
            Some(Command::ReceiveCloudFormationSnsEvent(_))
        ));
        assert!(prepared(&json!({ "Type": "Notification" }), &on).is_none());
        assert!(prepare(SnsAwsR6bTarget::ReceiveCloudFormationSnsEvent, b"{", &on).is_none());
        assert!(
            prepare(
                SnsAwsR6bTarget::ReceiveSesSnsEvent,
                create.to_string().as_bytes(),
                &on
            )
            .is_none()
        );
    }

    #[test]
    fn callbacks_are_bound_to_one_accounts_own_topics() {
        let prefix = resource_prefix("install_1");
        let feedback = format!("arn:aws:sns:us-east-1:123456789012:{prefix}-feedback");
        let inbound = format!("arn:aws:sns:us-east-1:123456789012:{prefix}-inbound");
        let trusted = json!([
            ["us-east-1", "123456789012", feedback],
            [
                "eu-west-1",
                "123456789012",
                "arn:aws:sns:eu-west-1:123456789012:someone-elses"
            ],
            ["us-west-2", null, null],
        ]);
        let receiving = json!([
            ["us-east-1", "123456789012", inbound],
            [
                "us-east-1",
                "999999999999",
                format!("arn:aws:sns:us-east-1:999999999999:{prefix}-inbound")
            ],
        ]);
        let bound = region_binding("install_1", &trusted, &receiving);
        assert_eq!(bound.topics, vec![feedback.clone(), inbound.clone()]);
        assert_eq!(bound.inbound, vec![inbound]);
        assert_eq!(bound.account.as_deref(), Some("123456789012"));
        // Feedback topics in two accounts bind nothing.
        let split = json!([
            ["us-east-1", "123456789012", feedback],
            [
                "eu-west-1",
                "210987654321",
                format!("arn:aws:sns:eu-west-1:210987654321:{prefix}-feedback")
            ],
        ]);
        assert_eq!(
            region_binding("install_1", &split, &receiving),
            RegionRuntime::default()
        );
        assert_eq!(
            region_binding("install_1", &json!([]), &receiving),
            RegionRuntime::default()
        );
    }

    #[test]
    fn a_receipt_keeps_only_its_named_metadata() {
        let message = json!({
            "notificationType": "Received",
            "mail": { "source": "a@b.example", "timestamp": "2026-12-19T10:00:00.000Z", "messageId": "abc",
                "commonHeaders": { "from": ["A <a@b.example>"], "subject": "Hi\u{0}", "to": ["x@y.example"] } },
            "receipt": { "timestamp": "2026-12-19T10:00:01.000Z", "spamVerdict": { "status": "PASS" }, "recipients": ["x@y.example"],
                "action": { "type": "S3" } },
        });
        let written: Value =
            serde_json::from_str(&inbound_metadata(&message, true).unwrap()).unwrap();
        assert_eq!(
            written,
            json!({
                "mail": { "source": "a@b.example", "timestamp": "2026-12-19T10:00:00.000Z",
                    "commonHeaders": { "from": ["A <a@b.example>"], "subject": "Hi\u{fffd}" } },
                "receipt": { "timestamp": "2026-12-19T10:00:01.000Z", "spamVerdict": { "status": "PASS" } },
                "legacy": true,
            })
        );
        let bare: Value =
            serde_json::from_str(&inbound_metadata(&json!({}), false).unwrap()).unwrap();
        assert_eq!(
            bare,
            json!({ "mail": { "commonHeaders": {} }, "receipt": {}, "legacy": false })
        );
        assert!(
            is_address("x@y.example")
                && !is_address("x@@y")
                && !is_address("x y@z")
                && !is_address("@z")
        );
        assert!(
            is_ses_id("abc-DEF_1.2") && !is_ses_id(".abc") && !is_ses_id("") && !is_ses_id("a/b")
        );
    }

    #[test]
    fn a_callback_is_one_row_of_the_ingest_statement() {
        let message = json!({
            "eventType": "Delivery",
            "mail": { "messageId": "0100-abc", "sendingAccountId": "123456789012", "tags": { "bane_email_id": ["email_0123456789abcdef"] } },
            "delivery": { "timestamp": "2026-12-19T10:00:00.000Z", "processingTimeMillis": 1234.0, "big": 12345678901234567890u64 },
        });
        let read = envelope(&notification(TOPIC, &message.to_string())).unwrap();
        let written = routine_row(
            &read,
            "us-east-1",
            &message,
            "Delivery",
            "0100-abc",
            "2026-12-19T10:00:00.000Z",
        )
        .unwrap();
        // A number is written as JavaScript writes the double it read.
        assert!(
            written.contains(r#""processingTimeMillis":1234"#),
            "{written}"
        );
        assert!(
            written.contains(r#""big":12345678901234567000"#),
            "{written}"
        );
        let rows: Value = serde_json::from_str(&written).unwrap();
        let row = &rows[0];
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert_eq!(row["type"], json!("delivery"));
        assert_eq!(row["next_status"], json!("delivered"));
        assert_eq!(row["next_rank"], json!(60));
        assert_eq!(row["public_type"], json!("email.delivered"));
        assert_eq!(row["outcome_bit"], json!(3));
        assert_eq!(
            row["external_id"],
            json!(format!("{TOPIC}:9f1c2d3e-0000-4000-8000-000000000001"))
        );
        assert_eq!(row["data"], json!({ "providerId": "0100-abc" }));
        assert_eq!(row["recovery_type"], json!("operation.ses"));
        assert_eq!(row["tagged_email_id"], json!("email_0123456789abcdef"));
        assert_eq!(row["payload"]["topicArn"], json!(TOPIC));
        assert_eq!(row["payload"]["region"], json!("us-east-1"));
        assert_eq!(
            row["payload"]["message"]["mail"]["messageId"],
            json!("0100-abc")
        );
        assert!(row["event_id"].as_str().unwrap().starts_with("event_"));
        assert!(row["recovery_job_id"].as_str().unwrap().starts_with("job_"));
        // Any other kind only opens its receipt.
        let bounce = routine_row(
            &read,
            "us-east-1",
            &json!({ "a\u{0}": "b\u{0}" }),
            "Bounce",
            "0100-abc",
            "2026-12-19T10:00:00.000Z",
        )
        .unwrap();
        assert!(!bounce.contains("\\u0000"), "{bounce}");
        let rows: Value = serde_json::from_str(&bounce).unwrap();
        assert_eq!(rows[0]["type"], json!("receipt"));
        assert_eq!(rows[0].get("next_status"), None);
        assert_eq!(rows[0]["tagged_email_id"], Value::Null);
        assert_eq!(
            tagged_email_id(
                &json!({ "mail": { "tags": { "bane_email_id": null, "opensend_email_id": ["email_abcdefgh"] } } })
            ),
            Some("email_abcdefgh")
        );
        assert_eq!(
            tagged_email_id(&json!({ "mail": { "tags": { "bane_email_id": ["email_short"] } } })),
            None
        );
        assert_eq!(
            tagged_email_id(&json!({ "mail": { "tags": { "bane_email_id": "email_abcdefgh" } } })),
            None
        );
    }
}
