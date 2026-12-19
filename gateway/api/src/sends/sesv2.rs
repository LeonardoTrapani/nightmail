//! AWS SESv2 REST dispatch client (`SendEmail`, `SendBulkEmail`, `GetAccount`) over pooled SigV4
//! HTTP/1.1 (`api/src/sending/{dispatcher,bulk,claim}.ts`, `api/src/ses/body.ts`).
//!
//! Consumed by the bare-metal dispatcher (R8/R9) — **never** called synchronously on HTTP accept.
//! Strictly `maxAttempts = 1`: only a definitive HTTP `400..=499` proves non-acceptance; transport
//! errors, timeouts, `5xx`, missing `MessageId`, or bulk entry count mismatches return
//! `SesOutcome::AcceptanceUnknown` (`SES_ACCEPTANCE_UNKNOWN`, never auto-replayed).
//!
//! Stage 2 worker `w3` owns this file exclusively. Performs zero Postgres I/O (`statements()` is empty).
//! Do not change the public (`pub(crate)`) types or function signatures below without updating
//! callers in Stage 3. Nothing here is called until the dispatcher lands, so every frozen item
//! carries its own `#[allow(dead_code)]`.
//!
//! Never logged: AWS credentials, addresses, subjects, bodies, AWS's own error text. A log line
//! carries IDs, the region, the denied IAM action and AWS's request ID only.

use std::time::{Duration, Instant};

use axum::http::{HeaderMap, Method, StatusCode};
use serde_json::Value;

use crate::config::AwsCredentials;
use crate::db::Statement;
use crate::outbound::{self, AwsAuth, HttpResponse, OutboundError, ParsedUrl};
use crate::respond::Failure;

#[allow(dead_code)]
pub(crate) const SES_TIMEOUT: Duration = Duration::from_secs(15);
#[allow(dead_code)]
pub(crate) const SES_MAX_RESPONSE_BYTES: usize = 256 * 1024;
#[allow(dead_code)]
pub(crate) const SES_MAX_ENCODED_BODY_BYTES: usize = 40_000_000;
#[allow(dead_code)]
pub(crate) const BULK_MAX_ENTRIES: usize = 50;
#[allow(dead_code)]
pub(crate) const THROTTLE_MS: u64 = 2_000;
#[allow(dead_code)]
pub(crate) const THROTTLE_MAX_MS: u64 = 300_000;
#[allow(dead_code)]
pub(crate) const ACCOUNT_PAUSE_MAX_MS: i64 = 86_400_000;
#[allow(dead_code)]
pub(crate) const ACCOUNT_PAUSE_REQUEUE_MS: i64 = 300_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum SesEmailKind {
    Transactional,
    Marketing,
}

impl SesEmailKind {
    #[allow(dead_code)]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Transactional => "transactional",
            Self::Marketing => "marketing",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum SesEndpoint<'a> {
    Aws {
        region: &'a str,
    },
    /// Explicit base URL (e.g. `http://127.0.0.1:<port>`) for local tests; still `Trust::Configured`.
    Override {
        base_url: &'a str,
        region: &'a str,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct ConfigurationSets {
    pub(crate) transactional: String,
    pub(crate) marketing: String,
}

impl ConfigurationSets {
    #[allow(dead_code)]
    pub(crate) fn for_kind(&self, kind: SesEmailKind) -> &str {
        match kind {
            SesEmailKind::Transactional => &self.transactional,
            SesEmailKind::Marketing => &self.marketing,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct SesTag {
    pub(crate) name: &'static str,
    pub(crate) value: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct SesDestination<'a> {
    pub(crate) to: &'a [&'a str],
    pub(crate) cc: &'a [&'a str],
    pub(crate) bcc: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct SesHeader<'a> {
    pub(crate) name: &'a str,
    pub(crate) value: &'a str,
}

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub(crate) struct SesAttachment<'a> {
    pub(crate) filename: &'a str,
    pub(crate) content_type: &'a str,
    pub(crate) raw_content: &'a [u8],
    pub(crate) content_id: Option<&'a str>,
    pub(crate) content_disposition: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub(crate) struct SesSimpleContent<'a> {
    pub(crate) subject: &'a str,
    pub(crate) text: Option<&'a str>,
    pub(crate) html: Option<&'a str>,
    pub(crate) headers: &'a [SesHeader<'a>],
    pub(crate) attachments: &'a [SesAttachment<'a>],
}

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub(crate) enum SesContent<'a> {
    Simple(SesSimpleContent<'a>),
    Raw(&'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct SesTrackingOverrides {
    pub(crate) open_tracking_enabled: bool,
    pub(crate) click_tracking_enabled: bool,
}

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub(crate) struct SendEmailRequest<'a> {
    pub(crate) email_id: &'a str,
    pub(crate) workspace_id: &'a str,
    pub(crate) kind: SesEmailKind,
    pub(crate) from: &'a str,
    pub(crate) from_name: Option<&'a str>,
    pub(crate) destination: SesDestination<'a>,
    pub(crate) reply_to: &'a [&'a str],
    pub(crate) configuration_set_name: Option<&'a str>,
    pub(crate) tracking: SesTrackingOverrides,
    pub(crate) tenant_name: Option<&'a str>,
    pub(crate) content: SesContent<'a>,
    pub(crate) dispatch_version: u32,
    pub(crate) rate_retries: u32,
    pub(crate) account_pause_started_at_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub(crate) struct SendBulkEntry<'a> {
    pub(crate) email_id: &'a str,
    pub(crate) workspace_id: &'a str,
    pub(crate) destination: SesDestination<'a>,
    pub(crate) headers: &'a [SesHeader<'a>],
    pub(crate) replacement_template_data_json: &'a str,
    pub(crate) dispatch_version: u32,
    pub(crate) rate_retries: u32,
    pub(crate) account_pause_started_at_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub(crate) struct SendBulkEmailRequest<'a> {
    pub(crate) workspace_id: &'a str,
    pub(crate) kind: SesEmailKind,
    pub(crate) from: &'a str,
    pub(crate) from_name: Option<&'a str>,
    pub(crate) reply_to: &'a [&'a str],
    pub(crate) configuration_set_name: Option<&'a str>,
    pub(crate) tracking: SesTrackingOverrides,
    pub(crate) tenant_name: Option<&'a str>,
    pub(crate) template_subject: Option<&'a str>,
    pub(crate) template_html: Option<&'a str>,
    pub(crate) template_text: Option<&'a str>,
    pub(crate) default_template_data_json: &'a str,
    pub(crate) entries: &'a [SendBulkEntry<'a>],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct SesDiagnostics {
    pub(crate) aws_request_id: Option<String>,
    pub(crate) denied_action: Option<String>,
    pub(crate) denied_resource: Option<String>,
    pub(crate) denial_message: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct SesBodyError {
    pub(crate) message: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[allow(dead_code)]
pub(crate) struct ClassifyContext {
    pub(crate) has_tenant: bool,
    pub(crate) bulk: bool,
    pub(crate) dispatch_version: u32,
    pub(crate) rate_retries: u32,
    pub(crate) account_pause_started_at_ms: Option<i64>,
    pub(crate) now_ms: i64,
    /// Uniform value in `[0.0, 1.0)` for `±25%` throttle jitter (`quota.ts jittered`).
    pub(crate) jitter_unit: f64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum SesOutcome {
    Accepted {
        provider_id: String,
    },
    Reject {
        error_code: String,
        provider_called: bool,
        diagnostics: SesDiagnostics,
    },
    ProviderThrottled {
        error_code: &'static str,
        requeue_at_ms: Option<i64>,
        attempt: Option<u32>,
        diagnostics: SesDiagnostics,
    },
    DispatchDeferred {
        error_code: &'static str,
        refusal: String,
        requeue_at_ms: i64,
        diagnostics: SesDiagnostics,
    },
    AcceptanceUnknown {
        error_code: &'static str,
        detail_code: &'static str,
        bulk_status: Option<String>,
        diagnostics: SesDiagnostics,
    },
}

#[derive(Clone, Debug, PartialEq)]
#[allow(dead_code)]
pub(crate) struct SesAccountInfo {
    pub(crate) sending_enabled: bool,
    pub(crate) enforcement_status: Option<String>,
    pub(crate) production_access_enabled: bool,
    pub(crate) max_24_hour_send: f64,
    pub(crate) max_send_rate: f64,
    pub(crate) sent_last_24_hours: f64,
}

// ── Attribution ──────────────────────────────────────────────────────────────────────────────

/// `bulk.ts emailTags`: the tags SNS feedback is matched back to an email by.
#[allow(dead_code)]
pub(crate) fn email_tags(email_id: &str, workspace_id: &str, kind: SesEmailKind) -> [SesTag; 3] {
    [
        SesTag {
            name: "bane_email_id",
            value: email_id.to_owned(),
        },
        SesTag {
            name: "bane_workspace_id",
            value: workspace_id.to_owned(),
        },
        SesTag {
            name: "bane_priority",
            value: kind.as_str().to_owned(),
        },
    ]
}

/// `claim.ts:208`: the SES tenant a shared connection's mail is sent in. The connection's persisted
/// pool tenant, else `bane-<workspace>` (`setup.ts mxResourceName`; a managed tenant and an
/// unmanaged one have the same name). `None` when the workspace ID cannot name a tenant: a shared
/// connection's caller must then refuse the send, never send it without `TenantName`.
#[allow(dead_code)]
pub(crate) fn tenant_name(
    pool_tenant_name: Option<&str>,
    _managed_tenant: bool,
    workspace_id: &str,
) -> Option<String> {
    if let Some(pool) = pool_tenant_name.filter(|name| !name.is_empty()) {
        return Some(pool.to_owned());
    }
    let named = !workspace_id.is_empty()
        && workspace_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    named.then(|| format!("bane-{workspace_id}"))
}

// ── Request bodies ───────────────────────────────────────────────────────────────────────────

const SEND_EMAIL_PATH: &str = "/v2/email/outbound-emails";
const SEND_BULK_EMAIL_PATH: &str = "/v2/email/outbound-bulk-emails";
const ACCOUNT_PATH: &str = "/v2/email/account";

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Where a request body is written. It is written twice: once to count its exact size, then into
/// a buffer of that size, so a part's base64 exists only inside the body (`ses/body.ts`).
trait Sink {
    fn put(&mut self, bytes: &[u8]);
    /// The standard padded base64 of `bytes`.
    fn put_base64(&mut self, bytes: &[u8]);
}

struct Measure(usize);

impl Sink for Measure {
    fn put(&mut self, bytes: &[u8]) {
        self.0 = self.0.saturating_add(bytes.len());
    }

    fn put_base64(&mut self, bytes: &[u8]) {
        self.0 = self
            .0
            .saturating_add(bytes.len().div_ceil(3).saturating_mul(4));
    }
}

fn sextet(group: u32, shift: u32) -> u8 {
    BASE64[((group >> shift) & 0x3f) as usize]
}

impl Sink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    fn put_base64(&mut self, bytes: &[u8]) {
        let (groups, tail) = bytes.as_chunks::<3>();
        for &[a, b, c] in groups {
            let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
            self.extend_from_slice(&[sextet(n, 18), sextet(n, 12), sextet(n, 6), sextet(n, 0)]);
        }
        match *tail {
            [a] => {
                let n = u32::from(a) << 16;
                self.extend_from_slice(&[sextet(n, 18), sextet(n, 12), b'=', b'=']);
            }
            [a, b] => {
                let n = (u32::from(a) << 16) | (u32::from(b) << 8);
                self.extend_from_slice(&[sextet(n, 18), sextet(n, 12), sextet(n, 6), b'=']);
            }
            _ => {}
        }
    }
}

fn unbuildable(message: &'static str) -> SesBodyError {
    SesBodyError { message }
}

/// Writes a body of at most `limit` bytes. Nothing is allocated for one that is larger.
fn assemble(limit: usize, write: impl Fn(&mut dyn Sink)) -> Result<Vec<u8>, SesBodyError> {
    let mut measure = Measure(0);
    write(&mut measure);
    let size = measure.0;
    if size > limit {
        return Err(unbuildable(
            "SES request body is larger than the encoded size limit.",
        ));
    }
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(size)
        .map_err(|_| unbuildable("SES request body could not be allocated."))?;
    write(&mut out);
    if out.len() != size {
        return Err(unbuildable("SES request body size mismatch."));
    }
    Ok(out)
}

/// A JSON string, as `JSON.stringify` writes it.
fn put_str(out: &mut dyn Sink, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.put(b"\"");
    let bytes = text.as_bytes();
    let mut from = 0;
    for (at, &byte) in bytes.iter().enumerate() {
        let short: &[u8] = match byte {
            b'"' => b"\\\"",
            b'\\' => b"\\\\",
            0x08 => b"\\b",
            0x0c => b"\\f",
            b'\n' => b"\\n",
            b'\r' => b"\\r",
            b'\t' => b"\\t",
            0x00..=0x1f => b"",
            _ => continue,
        };
        out.put(bytes.get(from..at).unwrap_or_default());
        if short.is_empty() {
            let (high, low) = (usize::from(byte >> 4), usize::from(byte & 0x0f));
            out.put(&[b'\\', b'u', b'0', b'0', HEX[high], HEX[low]]);
        } else {
            out.put(short);
        }
        from = at + 1;
    }
    out.put(bytes.get(from..).unwrap_or_default());
    out.put(b"\"");
}

fn put_strs(out: &mut dyn Sink, values: &[&str]) {
    out.put(b"[");
    for (at, value) in values.iter().enumerate() {
        if at > 0 {
            out.put(b",");
        }
        put_str(out, value);
    }
    out.put(b"]");
}

fn put_destination(out: &mut dyn Sink, destination: &SesDestination<'_>) {
    out.put(b"{\"ToAddresses\":");
    put_strs(out, destination.to);
    out.put(b",\"CcAddresses\":");
    put_strs(out, destination.cc);
    out.put(b",\"BccAddresses\":");
    put_strs(out, destination.bcc);
    out.put(b"}");
}

fn put_named(out: &mut dyn Sink, name: &str, value: &str) {
    out.put(b"{\"Name\":");
    put_str(out, name);
    out.put(b",\"Value\":");
    put_str(out, value);
    out.put(b"}");
}

fn put_tags(out: &mut dyn Sink, tags: &[SesTag]) {
    out.put(b"[");
    for (at, tag) in tags.iter().enumerate() {
        if at > 0 {
            out.put(b",");
        }
        put_named(out, tag.name, &tag.value);
    }
    out.put(b"]");
}

fn put_headers(out: &mut dyn Sink, headers: &[SesHeader<'_>]) {
    out.put(b"[");
    for (at, header) in headers.iter().enumerate() {
        if at > 0 {
            out.put(b",");
        }
        put_named(out, header.name, header.value);
    }
    out.put(b"]");
}

fn enabled(on: bool) -> &'static [u8] {
    if on { b"\"ENABLED\"" } else { b"\"DISABLED\"" }
}

/// The members every send carries after its addresses: the configuration set its events come
/// back through, its tags (under `tags_key`), the tracking override and its tenant.
fn put_routing(
    out: &mut dyn Sink,
    configuration_set_name: Option<&str>,
    tags_key: &[u8],
    tags: &[SesTag],
    tracking: SesTrackingOverrides,
    tenant_name: Option<&str>,
) {
    if let Some(set) = configuration_set_name {
        out.put(b",\"ConfigurationSetName\":");
        put_str(out, set);
    }
    out.put(tags_key);
    put_tags(out, tags);
    out.put(b",\"ConfigurationOverrides\":{\"Tracking\":{\"OpenTrackingEnabled\":");
    out.put(enabled(tracking.open_tracking_enabled));
    out.put(b",\"ClickTrackingEnabled\":");
    out.put(enabled(tracking.click_tracking_enabled));
    out.put(b"}}");
    if let Some(tenant) = tenant_name {
        out.put(b",\"TenantName\":");
        put_str(out, tenant);
    }
}

fn put_text(out: &mut dyn Sink, data: &str) {
    out.put(b"{\"Data\":");
    put_str(out, data);
    out.put(b",\"Charset\":\"UTF-8\"}");
}

fn put_attachment(out: &mut dyn Sink, file: &SesAttachment<'_>) {
    out.put(b"{\"FileName\":");
    put_str(out, file.filename);
    out.put(b",\"ContentType\":");
    put_str(out, file.content_type);
    out.put(b",\"RawContent\":\"");
    out.put_base64(file.raw_content);
    out.put(b"\"");
    if let Some(disposition) = file.content_disposition {
        out.put(b",\"ContentDisposition\":");
        put_str(out, disposition);
    }
    // claim.ts:291 names the encoding on every part.
    out.put(b",\"ContentTransferEncoding\":\"BASE64\"");
    if let Some(id) = file.content_id {
        out.put(b",\"ContentId\":");
        put_str(out, id);
    }
    out.put(b"}");
}

/// `claim.ts:222`: a part that is absent or empty is left out, as there.
fn put_content(out: &mut dyn Sink, content: &SesContent<'_>) {
    match content {
        SesContent::Raw(data) => {
            out.put(b"{\"Raw\":{\"Data\":\"");
            out.put_base64(data);
            out.put(b"\"}}");
        }
        SesContent::Simple(simple) => {
            out.put(b"{\"Simple\":{\"Subject\":");
            put_text(out, simple.subject);
            out.put(b",\"Body\":{");
            let html = simple.html.filter(|html| !html.is_empty());
            if let Some(html) = html {
                out.put(b"\"Html\":");
                put_text(out, html);
            }
            if let Some(text) = simple.text.filter(|text| !text.is_empty()) {
                if html.is_some() {
                    out.put(b",");
                }
                out.put(b"\"Text\":");
                put_text(out, text);
            }
            out.put(b"}");
            if !simple.headers.is_empty() {
                out.put(b",\"Headers\":");
                put_headers(out, simple.headers);
            }
            if !simple.attachments.is_empty() {
                out.put(b",\"Attachments\":[");
                for (at, file) in simple.attachments.iter().enumerate() {
                    if at > 0 {
                        out.put(b",");
                    }
                    put_attachment(out, file);
                }
                out.put(b"]");
            }
            out.put(b"}}");
        }
    }
}

/// What a request must have to be attributed: a sender, its workspace tag, and for a tenant's mail
/// the configuration set its bounces and complaints come back through.
fn check_routing(
    from: &str,
    workspace_id: &str,
    configuration_set_name: Option<&str>,
    tenant_name: Option<&str>,
) -> Result<(), SesBodyError> {
    if from.is_empty() {
        return Err(unbuildable("SES request has no sender."));
    }
    if workspace_id.is_empty() {
        return Err(unbuildable("SES request has no workspace tag."));
    }
    if configuration_set_name.is_some_and(str::is_empty) {
        return Err(unbuildable("SES request names an empty configuration set."));
    }
    if tenant_name.is_some_and(str::is_empty) {
        return Err(unbuildable("SES request names an empty tenant."));
    }
    if tenant_name.is_some() && configuration_set_name.is_none() {
        return Err(unbuildable("A tenant's mail needs its configuration set."));
    }
    Ok(())
}

fn write_send_email(out: &mut dyn Sink, req: &SendEmailRequest<'_>, sender: &str, tags: &[SesTag]) {
    out.put(b"{\"FromEmailAddress\":");
    put_str(out, sender);
    out.put(b",\"Destination\":");
    put_destination(out, &req.destination);
    out.put(b",\"ReplyToAddresses\":");
    put_strs(out, req.reply_to);
    put_routing(
        out,
        req.configuration_set_name,
        b",\"EmailTags\":",
        tags,
        req.tracking,
        req.tenant_name,
    );
    out.put(b",\"Content\":");
    put_content(out, &req.content);
    out.put(b"}");
}

fn send_email_body_within(
    req: &SendEmailRequest<'_>,
    limit: usize,
) -> Result<Vec<u8>, SesBodyError> {
    check_routing(
        req.from,
        req.workspace_id,
        req.configuration_set_name,
        req.tenant_name,
    )?;
    if req.email_id.is_empty() {
        return Err(unbuildable("SES request has no email tag."));
    }
    if let SesContent::Simple(simple) = &req.content {
        let known = simple.attachments.iter().all(|file| {
            matches!(
                file.content_disposition,
                None | Some("INLINE" | "ATTACHMENT")
            )
        });
        if !known {
            return Err(unbuildable(
                "SES attachment disposition is not INLINE or ATTACHMENT.",
            ));
        }
    }
    let sender = super::jevf::formatted_sender(req.from, req.from_name);
    let tags = email_tags(req.email_id, req.workspace_id, req.kind);
    assemble(limit, |out| write_send_email(out, req, &sender, &tags))
}

/// The `SendEmail` request body (`dispatcher.ts sendOne`), with each attachment and raw message
/// written into it as base64 once. An error means SES was never called.
#[allow(dead_code)]
pub(crate) fn build_send_email_body(req: &SendEmailRequest<'_>) -> Result<Vec<u8>, SesBodyError> {
    send_email_body_within(req, SES_MAX_ENCODED_BODY_BYTES)
}

fn write_send_bulk_email(
    out: &mut dyn Sink,
    req: &SendBulkEmailRequest<'_>,
    sender: &str,
    defaults: &[SesTag],
) {
    out.put(b"{\"FromEmailAddress\":");
    put_str(out, sender);
    out.put(b",\"ReplyToAddresses\":");
    put_strs(out, req.reply_to);
    put_routing(
        out,
        req.configuration_set_name,
        b",\"DefaultEmailTags\":",
        defaults,
        req.tracking,
        req.tenant_name,
    );
    out.put(b",\"DefaultContent\":{\"Template\":{\"TemplateContent\":{");
    let mut any = false;
    for (key, part) in [
        ("Subject", req.template_subject),
        ("Html", req.template_html),
        ("Text", req.template_text),
    ] {
        if let Some(part) = part {
            if any {
                out.put(b",");
            }
            any = true;
            put_str(out, key);
            out.put(b":");
            put_str(out, part);
        }
    }
    out.put(b"},\"TemplateData\":");
    put_str(out, req.default_template_data_json);
    out.put(b"}},\"BulkEmailEntries\":[");
    for (at, entry) in req.entries.iter().enumerate() {
        if at > 0 {
            out.put(b",");
        }
        out.put(b"{\"Destination\":");
        put_destination(out, &entry.destination);
        // Every entry names all of its tags and headers (bulk.ts bulkRequest).
        out.put(b",\"ReplacementTags\":");
        put_tags(
            out,
            &email_tags(entry.email_id, entry.workspace_id, req.kind),
        );
        if !entry.headers.is_empty() {
            out.put(b",\"ReplacementHeaders\":");
            put_headers(out, entry.headers);
        }
        out.put(
            b",\"ReplacementEmailContent\":{\"ReplacementTemplate\":{\"ReplacementTemplateData\":",
        );
        put_str(out, entry.replacement_template_data_json);
        out.put(b"}}}");
    }
    out.put(b"]}");
}

/// The `SendBulkEmail` request body (`bulk.ts bulkRequest`) for `1..=BULK_MAX_ENTRIES` entries.
#[allow(dead_code)]
pub(crate) fn build_send_bulk_email_body(
    req: &SendBulkEmailRequest<'_>,
) -> Result<Vec<u8>, SesBodyError> {
    check_routing(
        req.from,
        req.workspace_id,
        req.configuration_set_name,
        req.tenant_name,
    )?;
    if req.entries.is_empty() || req.entries.len() > BULK_MAX_ENTRIES {
        return Err(unbuildable("SES bulk request needs 1 to 50 entries."));
    }
    let tagged = req
        .entries
        .iter()
        .all(|entry| !entry.email_id.is_empty() && !entry.workspace_id.is_empty());
    if !tagged {
        return Err(unbuildable("SES bulk entry has no email or workspace tag."));
    }
    let sender = super::jevf::formatted_sender(req.from, req.from_name);
    let [_, workspace, priority] = email_tags("", req.workspace_id, req.kind);
    let defaults = [workspace, priority];
    assemble(SES_MAX_ENCODED_BODY_BYTES, |out| {
        write_send_bulk_email(out, req, &sender, &defaults);
    })
}

// ── What AWS said ────────────────────────────────────────────────────────────────────────────

/// JavaScript's `\s`.
fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\u{000B}'
            | '\u{000C}'
            | '\r'
            | ' '
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
            | '\u{2000}'..='\u{200A}'
    )
}

/// JavaScript's `\w`.
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// How many of the characters from `from` on are of `class`.
fn run(text: &[char], from: usize, class: impl Fn(char) -> bool) -> usize {
    text.get(from..)
        .unwrap_or_default()
        .iter()
        .take_while(|c| class(**c))
        .count()
}

fn opens(text: &[char], at: usize, word: &str) -> bool {
    let mut rest = text.get(at..).unwrap_or_default().iter();
    word.chars().all(|w| rest.next() == Some(&w))
}

fn opens_ci(text: &[char], at: usize, word: &str) -> bool {
    let mut rest = text.get(at..).unwrap_or_default().iter();
    word.chars()
        .all(|w| rest.next().is_some_and(|c| c.eq_ignore_ascii_case(&w)))
}

/// `\b` before a word character at `at`.
fn boundary_before(text: &[char], at: usize) -> bool {
    at.checked_sub(1)
        .and_then(|before| text.get(before))
        .is_none_or(|c| !is_word(*c))
}

/// `String.prototype.replace` with a global pattern: `matcher` answers where a match that starts
/// at an index ends.
fn replace_all(
    text: &[char],
    with: &str,
    matcher: impl Fn(&[char], usize) -> Option<usize>,
) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while let Some(c) = text.get(at) {
        match matcher(text, at).filter(|end| *end > at) {
            Some(end) => {
                out.extend(with.chars());
                at = end;
            }
            None => {
                out.push(*c);
                at += 1;
            }
        }
    }
    out
}

/// `String.prototype.slice(0, units)`, without half of a surrogate pair.
fn utf16_prefix(text: &str, units: usize) -> &str {
    let mut used = 0;
    for (at, c) in text.char_indices() {
        used += c.len_utf16();
        if used > units {
            return text.get(..at).unwrap_or_default();
        }
    }
    text
}

/// The first 128 characters of text AWS wrote, for a code that is stored.
fn clipped(text: &str) -> String {
    text.chars().take(128).collect()
}

/// `errors.ts awsDenialFacts`: `/not authorized to perform(?::\s*|\s+['"])([a-z0-9-]+:[A-Za-z0-9]+)\b/`.
fn denied_action(denial: &[char]) -> Option<String> {
    const LEAD: &str = "not authorized to perform";
    (0..denial.len()).find_map(|start| {
        if !opens(denial, start, LEAD) {
            return None;
        }
        let mut at = start + LEAD.len();
        if denial.get(at) == Some(&':') {
            at += 1;
            at += run(denial, at, is_js_space);
        } else {
            let gap = run(denial, at, is_js_space);
            if gap == 0 || !matches!(denial.get(at + gap), Some('\'' | '"')) {
                return None;
            }
            at += gap + 1;
        }
        let service = run(denial, at, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'
        });
        if service == 0 || denial.get(at + service) != Some(&':') {
            return None;
        }
        let action = run(denial, at + service + 1, |c| c.is_ascii_alphanumeric());
        let end = at + service + 1 + action;
        if action == 0 || denial.get(end) == Some(&'_') {
            return None;
        }
        Some(denial.get(at..end)?.iter().collect())
    })
}

/// Where `arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[A-Za-z0-9_+=,.@/*:-]{1,512}` ends from `at`.
fn arn_end(text: &[char], at: usize) -> Option<usize> {
    const LEAD: &str = "arn:aws:";
    if !opens(text, at, LEAD) {
        return None;
    }
    let label = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    let mut at = at + LEAD.len();
    let service = run(text, at, label);
    if service == 0 || text.get(at + service) != Some(&':') {
        return None;
    }
    at += service + 1;
    let region = run(text, at, label);
    if text.get(at + region) != Some(&':') {
        return None;
    }
    at += region + 1;
    if run(text, at, |c| c.is_ascii_digit()) != 12 || text.get(at + 12) != Some(&':') {
        return None;
    }
    at += 13;
    let rest = run(text, at, |c| {
        c.is_ascii_alphanumeric() || "_+=,.@/*:-".contains(c)
    });
    (1..=512).contains(&rest).then_some(at + rest)
}

/// `claim.ts redactDenial`: the resource after `on resource:` (an ARN or `*`, then space or the
/// end), with the local part of any address in it replaced.
fn denied_resource(denial: &[char]) -> Option<String> {
    const LEAD: &str = "on resource:";
    let found = (0..denial.len()).find_map(|start| {
        if !opens(denial, start, LEAD) {
            return None;
        }
        let at = start + LEAD.len() + run(denial, start + LEAD.len(), is_js_space);
        let end =
            arn_end(denial, at).or_else(|| (denial.get(at) == Some(&'*')).then_some(at + 1))?;
        if denial.get(end).is_some_and(|c| !is_js_space(*c)) {
            return None;
        }
        denial.get(at..end)
    })?;
    let masked = replace_all(found, "[redacted]@", |text, at| {
        let local = run(text, at, |c| {
            c.is_ascii_alphanumeric() || "_+=,.%-".contains(c)
        });
        (local > 0 && text.get(at + local) == Some(&'@')).then_some(at + local + 1)
    });
    Some(masked.into_iter().collect())
}

/// `/https?:\/\/[^\s]+/gi`
fn url_end(text: &[char], at: usize) -> Option<usize> {
    if !opens_ci(text, at, "http") {
        return None;
    }
    let mut at = at + 4;
    if text.get(at).is_some_and(|c| c.eq_ignore_ascii_case(&'s')) {
        at += 1;
    }
    if !opens(text, at, "://") {
        return None;
    }
    let rest = run(text, at + 3, |c| !is_js_space(c));
    (rest > 0).then_some(at + 3 + rest)
}

/// ``/[A-Za-z0-9.!#$%&'*+\/=?^_`{|}~-]+@[A-Za-z0-9.-]+/g``
fn address_end(text: &[char], at: usize) -> Option<usize> {
    let local = run(text, at, |c| {
        c.is_ascii_alphanumeric() || ".!#$%&'*+/=?^_`{|}~-".contains(c)
    });
    if local == 0 || text.get(at + local) != Some(&'@') {
        return None;
    }
    let domain = run(text, at + local + 1, |c| {
        c.is_ascii_alphanumeric() || c == '.' || c == '-'
    });
    (domain > 0).then_some(at + local + 1 + domain)
}

/// `/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g`
fn access_key_end(text: &[char], at: usize) -> Option<usize> {
    let keyed = opens(text, at, "AKIA") || opens(text, at, "ASIA");
    if !keyed || !boundary_before(text, at) {
        return None;
    }
    let rest = run(text, at + 4, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit()
    });
    let end = at + 20;
    (rest >= 16 && text.get(end).is_none_or(|c| !is_word(*c))).then_some(end)
}

/// `/\b(?:Bearer\s+\S+|(?:token|secret|password|credential|signature|authorization)\s*[:=]\s*\S+)/gi`
fn credential_end(text: &[char], at: usize) -> Option<usize> {
    const WORDS: [&str; 6] = [
        "token",
        "secret",
        "password",
        "credential",
        "signature",
        "authorization",
    ];
    if !boundary_before(text, at) {
        return None;
    }
    let value = |from: usize| {
        let rest = run(text, from, |c| !is_js_space(c));
        (rest > 0).then_some(from + rest)
    };
    if opens_ci(text, at, "bearer") {
        let gap = run(text, at + 6, is_js_space);
        let bearer = if gap > 0 { value(at + 6 + gap) } else { None };
        if bearer.is_some() {
            return bearer;
        }
    }
    WORDS.iter().find_map(|word| {
        if !opens_ci(text, at, word) {
            return None;
        }
        let mut from = at + word.len();
        from += run(text, from, is_js_space);
        if !matches!(text.get(from), Some(':' | '=')) {
            return None;
        }
        from += 1;
        from += run(text, from, is_js_space);
        value(from)
    })
}

/// `claim.ts redactDenial`: AWS's message without the credentials this server signs with, URLs,
/// addresses, access keys and anything written as a credential.
fn denial_message(creds: &AwsCredentials, denial: &str) -> Option<String> {
    let mut text = denial.to_owned();
    let secrets = [
        Some(creds.access_key_id()),
        Some(creds.secret_access_key()),
        creds.session_token(),
    ];
    for secret in secrets.into_iter().flatten() {
        if !secret.is_empty() {
            text = text.replace(secret, "[redacted credential]");
        }
    }
    let chars: Vec<char> = text.chars().collect();
    let chars = replace_all(&chars, "[redacted URL]", url_end);
    let chars = replace_all(&chars, "[redacted email]", address_end);
    let chars = replace_all(&chars, "[redacted access key]", access_key_end);
    let chars = replace_all(&chars, "[redacted credential]", credential_end);
    let clean: String = chars
        .into_iter()
        .map(|c| if c.is_ascii_control() { ' ' } else { c })
        .collect();
    let clean = utf16_prefix(&clean, 2048);
    (!clean.is_empty()).then(|| clean.to_owned())
}

fn is_request_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// `claim.ts redactDenial` with `errors.ts awsDenialFacts`: what an email's event may keep of an
/// AWS refusal. AWS's request ID for any answer; the denied action, resource and redacted message
/// only for an `AccessDeniedException`.
#[allow(dead_code)]
pub(crate) fn redact_denial(
    creds: &AwsCredentials,
    error_name: Option<&str>,
    message: Option<&str>,
    aws_request_id: Option<&str>,
) -> SesDiagnostics {
    let aws_request_id = aws_request_id
        .filter(|id| is_request_id(id))
        .map(str::to_owned);
    let denial = match (error_name, message) {
        (Some("AccessDeniedException"), Some(message)) => utf16_prefix(message, 8192),
        _ => "",
    };
    if denial.is_empty() {
        return SesDiagnostics {
            aws_request_id,
            ..SesDiagnostics::default()
        };
    }
    let chars: Vec<char> = denial.chars().collect();
    SesDiagnostics {
        aws_request_id,
        denied_action: denied_action(&chars),
        denied_resource: denied_resource(&chars),
        denial_message: denial_message(creds, denial),
    }
}

// ── Outcomes ─────────────────────────────────────────────────────────────────────────────────

const ACCEPTANCE_UNKNOWN: &str = "SES_ACCEPTANCE_UNKNOWN";
const BULK_REFUSED: &str = "SES_BULK_REFUSED";
const ACCESS_DENIED: &str = "AccessDeniedException";

const CREDENTIAL_ERRORS: [&str; 5] = [
    "InvalidClientTokenId",
    "SignatureDoesNotMatch",
    "UnrecognizedClientException",
    "ExpiredToken",
    "ExpiredTokenException",
];
const CREDENTIAL_MESSAGES: [&[u8]; 4] = [
    b"security token included in the request is invalid",
    b"security token included in the request is expired",
    b"request signature we calculated does not match",
    b"access key id you provided does not exist",
];
const PAUSE_WORDS: [&[u8]; 3] = [b"paused", b"disabled", b"suspended"];
const DAILY_QUOTA_MESSAGES: [&[u8]; 3] = [
    b"daily quota exceeded",
    b"daily message quota exceeded",
    b"daily sending quota exceeded",
];
const THROTTLE_NAMES: [&[u8]; 3] = [b"throttl", b"toomanyrequests", b"requestthrottled"];
const THROTTLE_OPENINGS: [&[u8]; 2] = [b"maximum sending rate exceeded", b"rate exceeded"];
const THROTTLE_WORDS: [&[u8]; 2] = [b"throttled", b"throttling"];

fn contains_ci(text: &[u8], part: &[u8]) -> bool {
    !part.is_empty()
        && text
            .windows(part.len())
            .any(|window| window.eq_ignore_ascii_case(part))
}

/// `/\bword\b/i`
fn has_word(text: &[u8], word: &[u8]) -> bool {
    !word.is_empty()
        && text.windows(word.len()).enumerate().any(|(at, window)| {
            window.eq_ignore_ascii_case(word)
                && at
                    .checked_sub(1)
                    .and_then(|before| text.get(before))
                    .is_none_or(|byte| !is_word_byte(*byte))
                && text
                    .get(at + word.len())
                    .is_none_or(|byte| !is_word_byte(*byte))
        })
}

fn opens_bytes_ci(text: &[u8], word: &[u8]) -> bool {
    text.get(..word.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(word))
}

/// `/^\s*(?:maximum sending rate exceeded|rate exceeded|throttl(?:ed|ing)\b(?![\w.+-]*@))/i`: a
/// message that opens with SES's rate diagnostic. Never a word found later in it, and never the
/// start of an address: a refusal repeats the addresses it refuses.
fn opens_with_throttle(message: &str) -> bool {
    let text = message.trim_start_matches(is_js_space).as_bytes();
    if THROTTLE_OPENINGS
        .iter()
        .any(|opening| opens_bytes_ci(text, opening))
    {
        return true;
    }
    THROTTLE_WORDS.iter().any(|word| {
        if !opens_bytes_ci(text, word) {
            return false;
        }
        let rest = text.get(word.len()..).unwrap_or_default();
        if rest.first().is_some_and(|byte| is_word_byte(*byte)) {
            return false;
        }
        let local = rest
            .iter()
            .take_while(|byte| is_word_byte(**byte) || matches!(**byte, b'.' | b'+' | b'-'))
            .count();
        rest.get(local) != Some(&b'@')
    })
}

/// `quota.ts jittered`: ±25% of `ms`, never past `cap_ms`.
fn jittered(ms: f64, cap_ms: f64, unit: f64) -> i64 {
    let unit = if unit.is_finite() {
        unit.clamp(0.0, 1.0)
    } else {
        0.5
    };
    let low = (0.75 * ms).min(0.75 * cap_ms);
    let high = (1.25 * ms).min(cap_ms);
    // Math.round.
    (low + (high - low) * unit + 0.5).floor() as i64
}

/// 53 random bits as a value in `[0, 1)`, as `Math.random` gives.
fn jitter_unit() -> f64 {
    const BITS: u128 = (1 << 53) - 1;
    // The low 53 bits of a version 4 UUID are all random.
    (uuid::Uuid::new_v4().as_u128() & BITS) as f64 / 9_007_199_254_740_992.0
}

fn unknown(
    detail_code: &'static str,
    bulk_status: Option<String>,
    diagnostics: SesDiagnostics,
) -> SesOutcome {
    SesOutcome::AcceptanceUnknown {
        error_code: ACCEPTANCE_UNKNOWN,
        detail_code,
        bulk_status,
        diagnostics,
    }
}

/// The request body could not be written, so SES never saw this message.
fn unbuilt() -> SesOutcome {
    SesOutcome::Reject {
        error_code: "SES_REQUEST_UNBUILT".to_owned(),
        provider_called: false,
        diagnostics: SesDiagnostics::default(),
    }
}

/// An account pause holds mail for at most a day from when it began; then it is rejected.
fn pause_expires_at(started_at_ms: Option<i64>) -> Option<i64> {
    started_at_ms.map(|started| started.saturating_add(ACCOUNT_PAUSE_MAX_MS))
}

fn pause_expired(started_at_ms: Option<i64>, now_ms: i64) -> bool {
    pause_expires_at(started_at_ms).is_some_and(|expires| now_ms >= expires)
}

fn pause_expired_outcome(provider_called: bool) -> SesOutcome {
    SesOutcome::Reject {
        error_code: "SES_ACCOUNT_PAUSE_EXPIRED".to_owned(),
        provider_called,
        diagnostics: SesDiagnostics::default(),
    }
}

fn tenant_paused() -> SesOutcome {
    SesOutcome::Reject {
        error_code: "SES_TENANT_SENDING_PAUSED".to_owned(),
        provider_called: true,
        diagnostics: SesDiagnostics::default(),
    }
}

fn account_paused(ctx: &ClassifyContext) -> SesOutcome {
    if pause_expired(ctx.account_pause_started_at_ms, ctx.now_ms) {
        return pause_expired_outcome(true);
    }
    let again = ctx.now_ms.saturating_add(ACCOUNT_PAUSE_REQUEUE_MS);
    let expires = pause_expires_at(ctx.account_pause_started_at_ms);
    SesOutcome::ProviderThrottled {
        error_code: "SES_ACCOUNT_SENDING_PAUSED",
        requeue_at_ms: Some(expires.map_or(again, |expires| expires.min(again))),
        attempt: None,
        diagnostics: SesDiagnostics::default(),
    }
}

/// Daily exhaustion is not a failed delivery: no time of its own, and no rate-retry attempt.
fn daily_exhausted() -> SesOutcome {
    SesOutcome::ProviderThrottled {
        error_code: "SES_DAILY_QUOTA_EXHAUSTED",
        requeue_at_ms: None,
        attempt: None,
        diagnostics: SesDiagnostics::default(),
    }
}

fn throttled(ctx: &ClassifyContext) -> SesOutcome {
    let base = THROTTLE_MS.saturating_mul(1 << ctx.rate_retries.min(10));
    let wait = jittered(base as f64, THROTTLE_MAX_MS as f64, ctx.jitter_unit);
    SesOutcome::ProviderThrottled {
        error_code: "SES_THROTTLED",
        requeue_at_ms: Some(ctx.now_ms.saturating_add(wait)),
        attempt: Some(ctx.rate_retries.saturating_add(1)),
        diagnostics: SesDiagnostics::default(),
    }
}

/// SES refused a bulk call, or one of its entries, for a reason a `SendEmail` of the same message
/// might not share. SES sent nothing, so the email is tried again as a `SendEmail`.
fn bulk_refused(refusal: &str, diagnostics: SesDiagnostics, ctx: &ClassifyContext) -> SesOutcome {
    let wait = jittered(THROTTLE_MS as f64, THROTTLE_MAX_MS as f64, ctx.jitter_unit);
    SesOutcome::DispatchDeferred {
        error_code: BULK_REFUSED,
        refusal: clipped(refusal),
        requeue_at_ms: ctx.now_ms.saturating_add(wait),
        diagnostics,
    }
}

/// `dispatcher.ts providerFailure`: the outcome of a provider call that failed. `status` is the
/// HTTP status SES answered with, nothing when no answer came. Only a status of `400..=499` proves
/// that SES did not accept the message: without one, or with any other, the outcome is
/// `SES_ACCEPTANCE_UNKNOWN`, which is never sent again.
#[allow(dead_code)]
pub(crate) fn classify_error(
    status: Option<u16>,
    error_name: Option<&str>,
    message: Option<&str>,
    diagnostics: SesDiagnostics,
    ctx: &ClassifyContext,
) -> SesOutcome {
    let name = error_name.unwrap_or_default();
    let message = message.unwrap_or_default();
    let text = message.as_bytes();
    if !matches!(status, Some(400..=499)) {
        return unknown(ACCEPTANCE_UNKNOWN, None, diagnostics);
    }
    let said = |parts: &[&[u8]]| parts.iter().any(|part| contains_ci(text, part));

    if CREDENTIAL_ERRORS.contains(&name) || (status == Some(403) && said(&CREDENTIAL_MESSAGES)) {
        let backoff = (5_000_i64 << ctx.dispatch_version.min(6)).min(300_000);
        return SesOutcome::ProviderThrottled {
            error_code: "SES_CREDENTIALS_INVALID",
            requeue_at_ms: Some(ctx.now_ms.saturating_add(backoff)),
            attempt: None,
            diagnostics: SesDiagnostics::default(),
        };
    }
    let paused = PAUSE_WORDS.iter().any(|word| has_word(text, word));
    if ctx.has_tenant && has_word(text, b"tenant") && (name == "SendingPausedException" || paused) {
        return tenant_paused();
    }
    let sending = has_word(text, b"send") || has_word(text, b"sending");
    if name == "SendingPausedException"
        || name == "AccountSuspendedException"
        || (has_word(text, b"account") && sending && paused)
    {
        return account_paused(ctx);
    }
    // SES tells its rolling daily ceiling from per-second throttling by message.
    if matches!(status, Some(400 | 429)) && said(&DAILY_QUOTA_MESSAGES) {
        return daily_exhausted();
    }
    // Per-second throttling: every 429, and a 400 SES names as throttling.
    let named_throttle = THROTTLE_NAMES
        .iter()
        .any(|opening| opens_bytes_ci(name.as_bytes(), opening));
    if status == Some(429)
        || (status == Some(400) && (named_throttle || opens_with_throttle(message)))
    {
        return throttled(ctx);
    }
    let refusal = if name.is_empty() {
        "SES_REJECTED"
    } else {
        name
    };
    if ctx.bulk {
        return bulk_refused(refusal, diagnostics, ctx);
    }
    SesOutcome::Reject {
        error_code: clipped(refusal),
        provider_called: true,
        diagnostics,
    }
}

/// `dispatcher.ts entryOutcome`: one `SendBulkEmail` entry's result. `SUCCESS` with a message ID
/// is the email's acceptance; a message ID on anything else is ambiguous and never replayed.
#[allow(dead_code)]
pub(crate) fn classify_bulk_entry(
    status: Option<&str>,
    message_id: Option<&str>,
    error: Option<&str>,
    ctx: &ClassifyContext,
) -> SesOutcome {
    let message_id = message_id.filter(|id| !id.is_empty());
    if status == Some("SUCCESS") {
        return match message_id {
            Some(id) => SesOutcome::Accepted {
                provider_id: id.to_owned(),
            },
            None => unknown("SES_MESSAGE_ID_MISSING", None, SesDiagnostics::default()),
        };
    }
    if message_id.is_some() {
        return unknown(
            ACCEPTANCE_UNKNOWN,
            status.map(clipped),
            SesDiagnostics::default(),
        );
    }
    match status {
        Some("ACCOUNT_THROTTLED") => throttled(ctx),
        Some("ACCOUNT_DAILY_QUOTA_EXCEEDED") => daily_exhausted(),
        Some(
            "ACCOUNT_SENDING_PAUSED" | "ACCOUNT_SUSPENDED" | "CONFIGURATION_SET_SENDING_PAUSED",
        ) => {
            if ctx.has_tenant && has_word(error.unwrap_or_default().as_bytes(), b"tenant") {
                tenant_paused()
            } else {
                account_paused(ctx)
            }
        }
        _ => bulk_refused(status.unwrap_or("UNKNOWN"), SesDiagnostics::default(), ctx),
    }
}

// ── Calls ────────────────────────────────────────────────────────────────────────────────────

/// The URL of one SESv2 operation and the region its request is signed for. Nothing for a region
/// or base URL that is not one.
fn resolve<'a>(endpoint: SesEndpoint<'a>, path: &str) -> Option<(String, &'a str)> {
    let (base, region) = match endpoint {
        SesEndpoint::Aws { region } => (format!("https://email.{region}.amazonaws.com"), region),
        SesEndpoint::Override { base_url, region } => {
            (base_url.trim_end_matches('/').to_owned(), region)
        }
    };
    if !crate::writes::is_region_name(region) {
        return None;
    }
    let url = format!("{base}{path}");
    ParsedUrl::parse(&url).is_ok().then_some((url, region))
}

enum Answer {
    /// The request was refused before a connection was asked for: SES never saw it.
    Unsent,
    /// No usable answer: a connection that failed or dropped, a timeout, an answer too large.
    Lost,
    Replied(HttpResponse),
}

/// One signed request, sent once: the pooled client retries nothing and follows no redirect.
async fn exchange(
    creds: &AwsCredentials,
    url: &str,
    region: &str,
    method: Method,
    body: Vec<u8>,
    timeout: Duration,
) -> Answer {
    let auth = AwsAuth::from_creds(creds, region, "ses");
    let headers = if method == Method::POST {
        vec![("content-type".to_owned(), "application/json".to_owned())]
    } else {
        Vec::new()
    };
    let sent = outbound::aws_signed_request_pooled(
        &auth,
        method,
        url,
        &headers,
        body,
        timeout,
        SES_MAX_RESPONSE_BYTES,
    )
    .await;
    match sent {
        Ok(response) => Answer::Replied(response),
        // The URL, a header or the signing clock was refused before the client was called.
        Err(OutboundError::InvalidUrl(_)) => Answer::Unsent,
        Err(_) => Answer::Lost,
    }
}

fn answered(status: u16) -> bool {
    (200..300).contains(&status)
}

fn request_id(headers: &HeaderMap) -> Option<&str> {
    ["x-amzn-requestid", "x-amz-request-id"]
        .into_iter()
        .find_map(|name| headers.get(name).and_then(|value| value.to_str().ok()))
}

/// The AWS SDK's sanitizeErrorCode (`writes/aws_ses_domains.rs error_code`).
fn error_code(raw: &str) -> &str {
    let raw = raw.split(',').next().unwrap_or(raw);
    let raw = raw.split(':').next().unwrap_or(raw);
    raw.split('#').nth(1).unwrap_or(raw)
}

struct Refusal {
    name: Option<String>,
    message: Option<String>,
}

/// The error an SES answer names, as the AWS SDK's REST JSON protocol reads it: its
/// `x-amzn-errortype` header, else its body's `code` or `__type`; and its body's `message`. A
/// body that is not JSON names nothing, and its status still stands.
fn refusal(response: &HttpResponse) -> Refusal {
    let body = serde_json::from_slice::<Value>(&response.body).ok();
    let members = body.as_ref().and_then(Value::as_object);
    let coded = |value: &Value| match value {
        Value::String(code) => Some(error_code(code).to_owned()),
        Value::Number(code) => Some(error_code(&code.to_string()).to_owned()),
        _ => None,
    };
    let header = response
        .headers
        .get("x-amzn-errortype")
        .and_then(|value| value.to_str().ok());
    let name = header
        .map(|raw| error_code(raw).to_owned())
        .or_else(|| {
            let members = members?;
            members
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("code"))
                .and_then(|(_, value)| coded(value))
                .or_else(|| members.get("__type").and_then(coded))
        })
        .filter(|name| !name.is_empty());
    let text = |key: &str| members?.get(key)?.as_str().map(str::to_owned);
    let message = text("message").or_else(|| text("Message"));
    Refusal { name, message }
}

fn after(now_ms: i64, started: Instant) -> i64 {
    now_ms.saturating_add(i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX))
}

fn log_fields(
    code: &'static str,
    region: &str,
    diagnostics: &SesDiagnostics,
) -> Vec<(&'static str, Value)> {
    let mut fields: Vec<(&'static str, Value)> =
        vec![("code", code.into()), ("region", region.into())];
    if let Some(action) = &diagnostics.denied_action {
        fields.push(("deniedAction", action.as_str().into()));
    }
    if let Some(id) = &diagnostics.aws_request_id {
        fields.push(("awsRequestId", id.as_str().into()));
    }
    fields
}

/// No answer came, so nothing proves that SES did not accept the message.
fn lost(ctx: &ClassifyContext) -> SesOutcome {
    classify_error(None, None, None, SesDiagnostics::default(), ctx)
}

/// A `SendEmail` answer below 300: accepted under its `MessageId`. Without one the message may
/// have been accepted all the same, so it is never sent again.
fn accepted(response: &HttpResponse) -> SesOutcome {
    let id = serde_json::from_slice::<Value>(&response.body)
        .ok()
        .and_then(|body| {
            let id = body.get("MessageId")?.as_str()?;
            (!id.is_empty()).then(|| id.to_owned())
        });
    match id {
        Some(provider_id) => SesOutcome::Accepted { provider_id },
        None => unknown(
            "SES_MESSAGE_ID_MISSING",
            None,
            SesDiagnostics {
                aws_request_id: request_id(&response.headers)
                    .filter(|id| is_request_id(id))
                    .map(str::to_owned),
                ..SesDiagnostics::default()
            },
        ),
    }
}

async fn send_email_within(
    creds: &AwsCredentials,
    endpoint: SesEndpoint<'_>,
    req: &SendEmailRequest<'_>,
    now_ms: i64,
    timeout: Duration,
) -> SesOutcome {
    if pause_expired(req.account_pause_started_at_ms, now_ms) {
        return pause_expired_outcome(false);
    }
    let Some((url, region)) = resolve(endpoint, SEND_EMAIL_PATH) else {
        return unbuilt();
    };
    let Ok(body) = build_send_email_body(req) else {
        return unbuilt();
    };
    let started = Instant::now();
    let answer = {
        let _in_flight = super::track_ses_in_flight();
        exchange(creds, &url, region, Method::POST, body, timeout).await
    };
    let ctx = ClassifyContext {
        has_tenant: req.tenant_name.is_some(),
        bulk: false,
        dispatch_version: req.dispatch_version,
        rate_retries: req.rate_retries,
        account_pause_started_at_ms: req.account_pause_started_at_ms,
        now_ms: after(now_ms, started),
        jitter_unit: jitter_unit(),
    };
    match answer {
        Answer::Unsent => unbuilt(),
        Answer::Lost => lost(&ctx),
        Answer::Replied(response) if answered(response.status) => accepted(&response),
        Answer::Replied(response) => {
            let said = refusal(&response);
            let (name, message) = (said.name.as_deref(), said.message.as_deref());
            let diagnostics = redact_denial(creds, name, message, request_id(&response.headers));
            // The log keeps the denied action and AWS's request ID; the resource and AWS's
            // message stay in the email's own event.
            if name == Some(ACCESS_DENIED) && message.is_some_and(|message| !message.is_empty()) {
                let mut fields = log_fields("SES_ACCESS_DENIED", region, &diagnostics);
                fields.push(("emailId", req.email_id.into()));
                crate::log::write("error", fields);
            }
            classify_error(Some(response.status), name, message, diagnostics, &ctx)
        }
    }
}

/// One `SendEmail` (`dispatcher.ts sendOne`), sent once. `now_ms` is the caller's clock when it
/// calls; what is decided after SES answered counts the time the call took.
///
/// The caller passes `account_pause_started_at_ms` only for an email whose `error_code` is
/// `SES_ACCOUNT_SENDING_PAUSED` (`dispatcher.ts pauseExpiry`).
#[allow(dead_code)]
pub(crate) async fn send_email(
    creds: &AwsCredentials,
    endpoint: SesEndpoint<'_>,
    req: &SendEmailRequest<'_>,
    now_ms: i64,
) -> SesOutcome {
    send_email_within(creds, endpoint, req, now_ms, SES_TIMEOUT).await
}

fn bulk_context(entry: &SendBulkEntry<'_>, has_tenant: bool, now_ms: i64) -> ClassifyContext {
    ClassifyContext {
        has_tenant,
        bulk: true,
        dispatch_version: entry.dispatch_version,
        rate_retries: entry.rate_retries,
        account_pause_started_at_ms: entry.account_pause_started_at_ms,
        now_ms,
        jitter_unit: jitter_unit(),
    }
}

/// One entry's outcome per result of a `SendBulkEmail` answer below 300, in the order sent.
fn bulk_results(
    response: &HttpResponse,
    live: &[SendBulkEntry<'_>],
    has_tenant: bool,
    now_ms: i64,
) -> Vec<SesOutcome> {
    let Ok(body) = serde_json::from_slice::<Value>(&response.body) else {
        return live
            .iter()
            .map(|entry| lost(&bulk_context(entry, has_tenant, now_ms)))
            .collect();
    };
    let results = body
        .get("BulkEmailEntryResults")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    // One result per entry, in order. Any other count can't be matched to the entries, and none
    // is replayed.
    if results.len() != live.len() {
        return live
            .iter()
            .map(|_| unknown("SES_BULK_RESULTS_MISMATCH", None, SesDiagnostics::default()))
            .collect();
    }
    live.iter()
        .zip(results)
        .map(|(entry, result)| {
            let text = |key: &str| result.get(key).and_then(Value::as_str);
            classify_bulk_entry(
                text("Status"),
                text("MessageId"),
                text("Error"),
                &bulk_context(entry, has_tenant, now_ms),
            )
        })
        .collect()
}

/// The entries of a bulk call that are still to be sent, as one `SendBulkEmail`.
async fn send_live(
    creds: &AwsCredentials,
    endpoint: SesEndpoint<'_>,
    req: &SendBulkEmailRequest<'_>,
    live: &[SendBulkEntry<'_>],
    now_ms: i64,
    timeout: Duration,
) -> Vec<SesOutcome> {
    let each = |outcome: fn() -> SesOutcome| live.iter().map(|_| outcome()).collect::<Vec<_>>();
    let Some((url, region)) = resolve(endpoint, SEND_BULK_EMAIL_PATH) else {
        return each(unbuilt);
    };
    let request = SendBulkEmailRequest {
        workspace_id: req.workspace_id,
        kind: req.kind,
        from: req.from,
        from_name: req.from_name,
        reply_to: req.reply_to,
        configuration_set_name: req.configuration_set_name,
        tracking: req.tracking,
        tenant_name: req.tenant_name,
        template_subject: req.template_subject,
        template_html: req.template_html,
        template_text: req.template_text,
        default_template_data_json: req.default_template_data_json,
        entries: live,
    };
    let Ok(body) = build_send_bulk_email_body(&request) else {
        return each(unbuilt);
    };
    let started = Instant::now();
    let answer = {
        let _in_flight = super::track_ses_in_flight();
        exchange(creds, &url, region, Method::POST, body, timeout).await
    };
    let now_ms = after(now_ms, started);
    let has_tenant = req.tenant_name.is_some();
    match answer {
        Answer::Unsent => each(unbuilt),
        Answer::Lost => live
            .iter()
            .map(|entry| lost(&bulk_context(entry, has_tenant, now_ms)))
            .collect(),
        Answer::Replied(response) if answered(response.status) => {
            bulk_results(&response, live, has_tenant, now_ms)
        }
        Answer::Replied(response) => {
            let said = refusal(&response);
            let (name, message) = (said.name.as_deref(), said.message.as_deref());
            let diagnostics = redact_denial(creds, name, message, request_id(&response.headers));
            let outcomes: Vec<SesOutcome> = live
                .iter()
                .map(|entry| {
                    classify_error(
                        Some(response.status),
                        name,
                        message,
                        diagnostics.clone(),
                        &bulk_context(entry, has_tenant, now_ms),
                    )
                })
                .collect();
            // A bulk call's refusal is logged once, not once an email.
            if let Some(SesOutcome::DispatchDeferred {
                error_code: BULK_REFUSED,
                refusal,
                ..
            }) = outcomes.first()
            {
                let mut fields = log_fields(BULK_REFUSED, region, &diagnostics);
                fields.push(("entries", live.len().into()));
                fields.push(("refusal", refusal.as_str().into()));
                crate::log::write("warn", fields);
            }
            outcomes
        }
    }
}

async fn send_bulk_email_within(
    creds: &AwsCredentials,
    endpoint: SesEndpoint<'_>,
    req: &SendBulkEmailRequest<'_>,
    now_ms: i64,
    timeout: Duration,
) -> Vec<SesOutcome> {
    let mut outcomes: Vec<Option<SesOutcome>> = Vec::with_capacity(req.entries.len());
    let mut live = Vec::new();
    for entry in req.entries {
        if pause_expired(entry.account_pause_started_at_ms, now_ms) {
            outcomes.push(Some(pause_expired_outcome(false)));
        } else {
            outcomes.push(None);
            live.push(*entry);
        }
    }
    let sent = if live.is_empty() {
        Vec::new()
    } else {
        send_live(creds, endpoint, req, &live, now_ms, timeout).await
    };
    let mut sent = sent.into_iter();
    outcomes
        .into_iter()
        .map(|settled| {
            settled
                .or_else(|| sent.next())
                .unwrap_or_else(|| unknown(ACCEPTANCE_UNKNOWN, None, SesDiagnostics::default()))
        })
        .collect()
}

/// One `SendBulkEmail` (`dispatcher.ts sendBulk`), sent once: an outcome per entry of `req`, in
/// order. An entry whose account pause expired is rejected without being sent; the rest go in one
/// call, however many are left. TypeScript sends a single remaining entry as a `SendEmail`, which
/// needs the rendered message this request does not carry: the dispatcher sends a call of one
/// with [`send_email`] itself.
#[allow(dead_code)]
pub(crate) async fn send_bulk_email(
    creds: &AwsCredentials,
    endpoint: SesEndpoint<'_>,
    req: &SendBulkEmailRequest<'_>,
    now_ms: i64,
) -> Vec<SesOutcome> {
    send_bulk_email_within(creds, endpoint, req, now_ms, SES_TIMEOUT).await
}

fn account_info(body: &[u8]) -> Option<SesAccountInfo> {
    let account = serde_json::from_slice::<Value>(body).ok()?;
    let quota = account.get("SendQuota")?;
    let number = |key: &str| quota.get(key)?.as_f64().filter(|value| value.is_finite());
    let flag = |key: &str| account.get(key).and_then(Value::as_bool).unwrap_or(false);
    Some(SesAccountInfo {
        sending_enabled: flag("SendingEnabled"),
        enforcement_status: account
            .get("EnforcementStatus")
            .and_then(Value::as_str)
            .map(clipped),
        production_access_enabled: flag("ProductionAccessEnabled"),
        max_24_hour_send: number("Max24HourSend")?,
        max_send_rate: number("MaxSendRate")?,
        sent_last_24_hours: number("SentLast24Hours")?,
    })
}

fn unavailable(code: &'static str, message: &'static str) -> Failure {
    let mut failure = Failure::known(StatusCode::SERVICE_UNAVAILABLE, code, message);
    failure.retryable = true;
    failure
}

/// `GetAccount` (`quota.ts fetchQuota`): the account's sending state and regional quota. An answer
/// without the three quota numbers is `503 SES_SENDING_NOT_READY`; the caller refuses the same
/// way an account whose `sending_enabled` is false or whose `max_send_rate` is not above zero.
#[allow(dead_code)]
pub(crate) async fn get_account(
    creds: &AwsCredentials,
    endpoint: SesEndpoint<'_>,
) -> Result<SesAccountInfo, Failure> {
    let Some((url, region)) = resolve(endpoint, ACCOUNT_PATH) else {
        return Err(Failure::internal());
    };
    let down = || {
        unavailable(
            "SES_UNAVAILABLE",
            "SES could not complete the operation. Check service availability and deployment connectivity.",
        )
    };
    match exchange(creds, &url, region, Method::GET, Vec::new(), SES_TIMEOUT).await {
        Answer::Replied(response) if answered(response.status) => account_info(&response.body)
            .ok_or_else(|| {
                unavailable(
                    "SES_SENDING_NOT_READY",
                    "SES sending is disabled or regional quota information is unavailable.",
                )
            }),
        Answer::Replied(response) => {
            let said = refusal(&response);
            let diagnostics = redact_denial(
                creds,
                said.name.as_deref(),
                said.message.as_deref(),
                request_id(&response.headers),
            );
            let mut fields = log_fields("SES_ACCOUNT_UNREAD", region, &diagnostics);
            fields.push(("status", response.status.into()));
            if let Some(name) = &said.name {
                fields.push(("errorName", clipped(name).into()));
            }
            crate::log::write("warn", fields);
            Err(down())
        }
        Answer::Unsent | Answer::Lost => Err(down()),
    }
}

pub(crate) fn statements() -> Vec<&'static Statement> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    use super::*;
    use crate::reads::webhook_crypto::base64_encode;

    const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
    const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const SESSION_TOKEN: &str = "FwoGZXIvYXdzEXAMPLESESSIONTOKEN";
    const NOW: i64 = 1_700_000_000_000;

    fn creds() -> AwsCredentials {
        let vars = [
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://localhost/db"),
            ("AWS_ACCESS_KEY_ID", ACCESS_KEY),
            ("AWS_SECRET_ACCESS_KEY", SECRET_KEY),
            ("AWS_SESSION_TOKEN", SESSION_TOKEN),
        ];
        crate::config::Config::load(|name| {
            let (_, value) = vars.iter().find(|(key, _)| *key == name)?;
            Some(OsString::from(*value))
        })
        .unwrap()
        .owned
        .unwrap()
        .aws_credentials
        .unwrap()
    }

    fn plain() -> SesContent<'static> {
        SesContent::Simple(SesSimpleContent {
            subject: "Welcome",
            text: Some("Hello there."),
            html: None,
            headers: &[],
            attachments: &[],
        })
    }

    fn request(content: SesContent<'_>) -> SendEmailRequest<'_> {
        SendEmailRequest {
            email_id: "em_1",
            workspace_id: "ws_1",
            kind: SesEmailKind::Transactional,
            from: "sender@example.com",
            from_name: None,
            destination: SesDestination {
                to: &["to@example.net"],
                cc: &[],
                bcc: &[],
            },
            reply_to: &[],
            configuration_set_name: Some("bane-transactional"),
            tracking: SesTrackingOverrides {
                open_tracking_enabled: false,
                click_tracking_enabled: false,
            },
            tenant_name: Some("bane-ws_1"),
            content,
            dispatch_version: 0,
            rate_retries: 0,
            account_pause_started_at_ms: None,
        }
    }

    fn entry(email_id: &str) -> SendBulkEntry<'_> {
        SendBulkEntry {
            email_id,
            workspace_id: "ws_1",
            destination: SesDestination {
                to: &["to@example.net"],
                cc: &[],
                bcc: &[],
            },
            headers: &[],
            replacement_template_data_json: r#"{"v0":"x"}"#,
            dispatch_version: 0,
            rate_retries: 0,
            account_pause_started_at_ms: None,
        }
    }

    fn bulk<'a>(entries: &'a [SendBulkEntry<'a>]) -> SendBulkEmailRequest<'a> {
        SendBulkEmailRequest {
            workspace_id: "ws_1",
            kind: SesEmailKind::Marketing,
            from: "news@example.com",
            from_name: None,
            reply_to: &["reply@example.com"],
            configuration_set_name: Some("bane-marketing"),
            tracking: SesTrackingOverrides {
                open_tracking_enabled: true,
                click_tracking_enabled: true,
            },
            tenant_name: Some("bane-ws_1"),
            template_subject: Some("Hi {{v0}}"),
            template_html: None,
            template_text: Some("Body {{v0}}"),
            default_template_data_json: r#"{"v0":""}"#,
            entries,
        }
    }

    fn ctx() -> ClassifyContext {
        ClassifyContext {
            has_tenant: false,
            bulk: false,
            dispatch_version: 0,
            rate_retries: 0,
            account_pause_started_at_ms: None,
            now_ms: NOW,
            jitter_unit: 0.5,
        }
    }

    fn none() -> SesDiagnostics {
        SesDiagnostics::default()
    }

    fn generic_unknown(diagnostics: SesDiagnostics) -> SesOutcome {
        SesOutcome::AcceptanceUnknown {
            error_code: "SES_ACCEPTANCE_UNKNOWN",
            detail_code: "SES_ACCEPTANCE_UNKNOWN",
            bulk_status: None,
            diagnostics,
        }
    }

    fn assert_all_unknown(outcomes: &[SesOutcome], count: usize) {
        assert_eq!(outcomes.len(), count);
        for outcome in outcomes {
            assert_eq!(*outcome, generic_unknown(none()));
        }
    }

    fn rejected(code: &str) -> SesOutcome {
        SesOutcome::Reject {
            error_code: code.to_owned(),
            provider_called: true,
            diagnostics: none(),
        }
    }

    fn throttled_at(requeue_at_ms: i64, attempt: u32) -> SesOutcome {
        SesOutcome::ProviderThrottled {
            error_code: "SES_THROTTLED",
            requeue_at_ms: Some(requeue_at_ms),
            attempt: Some(attempt),
            diagnostics: none(),
        }
    }

    // ── Attribution and bodies ───────────────────────────────────────────────────────────────

    #[test]
    fn tenant_names() {
        assert_eq!(
            tenant_name(Some("pool-7"), true, "ws_1").as_deref(),
            Some("pool-7")
        );
        assert_eq!(
            tenant_name(None, true, "ws_1").as_deref(),
            Some("bane-ws_1")
        );
        assert_eq!(
            tenant_name(None, false, "ws-A_9").as_deref(),
            Some("bane-ws-A_9")
        );
        assert_eq!(
            tenant_name(Some(""), false, "ws_1").as_deref(),
            Some("bane-ws_1")
        );
        for bad in ["", "ws 1", "ws/1", "wś1", "ws.1"] {
            assert_eq!(tenant_name(None, true, bad), None, "{bad:?}");
            assert_eq!(tenant_name(None, false, bad), None, "{bad:?}");
        }
    }

    #[test]
    fn tags_name_the_email_its_workspace_and_its_stream() {
        let tags = email_tags("em_9", "ws_3", SesEmailKind::Marketing);
        let pairs: Vec<(&str, &str)> = tags
            .iter()
            .map(|tag| (tag.name, tag.value.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("bane_email_id", "em_9"),
                ("bane_workspace_id", "ws_3"),
                ("bane_priority", "marketing")
            ]
        );
    }

    #[test]
    fn strings_are_written_as_json() {
        for text in [
            "",
            "plain",
            "quote\" back\\slash /",
            "\u{0}\u{1}\u{8}\u{b}\u{c}\n\r\t\u{1f}\u{7f}",
            "ünï \u{2028}\u{2029} \u{1F600}",
        ] {
            let expected = serde_json::to_string(text).unwrap();
            let mut out: Vec<u8> = Vec::new();
            put_str(&mut out, text);
            assert_eq!(String::from_utf8(out).unwrap(), expected);
            let mut measure = Measure(0);
            put_str(&mut measure, text);
            assert_eq!(measure.0, expected.len());
        }
    }

    #[test]
    fn send_email_body_carries_content_and_attribution() {
        let headers = [
            SesHeader {
                name: "List-Unsubscribe",
                value: "<https://example.com/u?t=\"1\">",
            },
            SesHeader {
                name: "X-Entity",
                value: "a\\b",
            },
        ];
        let attachments = [
            SesAttachment {
                filename: "logo.png",
                content_type: "image/png",
                raw_content: b"\x89PNG\r\n",
                content_id: Some("logo"),
                content_disposition: Some("INLINE"),
            },
            SesAttachment {
                filename: "notes.txt",
                content_type: "text/plain",
                raw_content: b"hello",
                content_id: None,
                content_disposition: None,
            },
        ];
        let mut req = request(SesContent::Simple(SesSimpleContent {
            subject: "Hi \u{1F600}",
            text: Some("plain\ntext"),
            html: Some("<p>x</p>"),
            headers: &headers,
            attachments: &attachments,
        }));
        req.kind = SesEmailKind::Marketing;
        req.destination = SesDestination {
            to: &["a@example.net", "b@example.net"],
            cc: &["c@example.net"],
            bcc: &["d@example.net"],
        };
        req.reply_to = &["reply@example.com"];
        req.configuration_set_name = Some("bane-marketing");
        req.tracking = SesTrackingOverrides {
            open_tracking_enabled: true,
            click_tracking_enabled: false,
        };
        let sender = crate::sends::jevf::formatted_sender("sender@example.com", None);
        let logo = base64_encode(b"\x89PNG\r\n");
        let notes = base64_encode(b"hello");
        let body: Value = serde_json::from_slice(&build_send_email_body(&req).unwrap()).unwrap();
        assert_eq!(
            body,
            json!({
                "FromEmailAddress": sender,
                "Destination": {
                    "ToAddresses": ["a@example.net", "b@example.net"],
                    "CcAddresses": ["c@example.net"],
                    "BccAddresses": ["d@example.net"]
                },
                "ReplyToAddresses": ["reply@example.com"],
                "ConfigurationSetName": "bane-marketing",
                "EmailTags": [
                    {"Name": "bane_email_id", "Value": "em_1"},
                    {"Name": "bane_workspace_id", "Value": "ws_1"},
                    {"Name": "bane_priority", "Value": "marketing"}
                ],
                "ConfigurationOverrides": {"Tracking": {"OpenTrackingEnabled": "ENABLED", "ClickTrackingEnabled": "DISABLED"}},
                "TenantName": "bane-ws_1",
                "Content": {"Simple": {
                    "Subject": {"Data": "Hi \u{1F600}", "Charset": "UTF-8"},
                    "Body": {
                        "Html": {"Data": "<p>x</p>", "Charset": "UTF-8"},
                        "Text": {"Data": "plain\ntext", "Charset": "UTF-8"}
                    },
                    "Headers": [
                        {"Name": "List-Unsubscribe", "Value": "<https://example.com/u?t=\"1\">"},
                        {"Name": "X-Entity", "Value": "a\\b"}
                    ],
                    "Attachments": [
                        {
                            "FileName": "logo.png",
                            "ContentType": "image/png",
                            "RawContent": logo,
                            "ContentDisposition": "INLINE",
                            "ContentTransferEncoding": "BASE64",
                            "ContentId": "logo"
                        },
                        {
                            "FileName": "notes.txt",
                            "ContentType": "text/plain",
                            "RawContent": notes,
                            "ContentTransferEncoding": "BASE64"
                        }
                    ]
                }}
            })
        );
    }

    #[test]
    fn a_plain_send_leaves_out_what_it_does_not_have() {
        let mut req = request(SesContent::Simple(SesSimpleContent {
            subject: "s",
            text: Some("t"),
            html: Some(""),
            headers: &[],
            attachments: &[],
        }));
        req.configuration_set_name = None;
        req.tenant_name = None;
        let body: Value = serde_json::from_slice(&build_send_email_body(&req).unwrap()).unwrap();
        let members = body.as_object().unwrap();
        assert!(!members.contains_key("ConfigurationSetName"));
        assert!(!members.contains_key("TenantName"));
        assert_eq!(body["ReplyToAddresses"], json!([]));
        assert_eq!(
            body["Content"]["Simple"],
            json!({"Subject": {"Data": "s", "Charset": "UTF-8"}, "Body": {"Text": {"Data": "t", "Charset": "UTF-8"}}})
        );
    }

    #[test]
    fn parts_are_written_as_base64_once() {
        let lengths = (0..=67_usize).chain([65_535, 65_536, 65_537, 200_001]);
        for length in lengths {
            let bytes: Vec<u8> = (0..length).map(|i| (i * 31 % 251) as u8).collect();
            let expected = base64_encode(&bytes);

            let raw = build_send_email_body(&request(SesContent::Raw(&bytes))).unwrap();
            let body: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(body["Content"]["Raw"]["Data"], json!(expected), "{length}");

            let attachments = [SesAttachment {
                filename: "file.bin",
                content_type: "application/octet-stream",
                raw_content: &bytes,
                content_id: None,
                content_disposition: Some("ATTACHMENT"),
            }];
            let simple = SesContent::Simple(SesSimpleContent {
                subject: "s",
                text: Some("t"),
                html: None,
                headers: &[],
                attachments: &attachments,
            });
            let body: Value =
                serde_json::from_slice(&build_send_email_body(&request(simple)).unwrap()).unwrap();
            assert_eq!(
                body["Content"]["Simple"]["Attachments"][0]["RawContent"],
                json!(expected),
                "{length}"
            );
        }
    }

    #[test]
    fn a_body_over_the_limit_is_never_built() {
        let req = request(plain());
        let size = build_send_email_body(&req).unwrap().len();
        assert_eq!(send_email_body_within(&req, size).unwrap().len(), size);
        assert!(send_email_body_within(&req, size - 1).is_err());

        // 30,000,001 bytes are 40,000,004 of base64: over 40 MB before a byte of it is written.
        let large = vec![0u8; 30_000_001];
        assert!(build_send_email_body(&request(SesContent::Raw(&large))).is_err());
    }

    #[test]
    fn requests_that_could_not_be_attributed_are_never_built() {
        let mut no_set = request(plain());
        no_set.configuration_set_name = None;
        let mut empty_set = request(plain());
        empty_set.configuration_set_name = Some("");
        let mut empty_tenant = request(plain());
        empty_tenant.tenant_name = Some("");
        let mut no_email = request(plain());
        no_email.email_id = "";
        let mut no_workspace = request(plain());
        no_workspace.workspace_id = "";
        let mut no_sender = request(plain());
        no_sender.from = "";
        for req in [
            no_set,
            empty_set,
            empty_tenant,
            no_email,
            no_workspace,
            no_sender,
        ] {
            assert!(build_send_email_body(&req).is_err());
        }
        let attachments = [SesAttachment {
            filename: "a",
            content_type: "text/plain",
            raw_content: b"a",
            content_id: None,
            content_disposition: Some("inline"),
        }];
        let odd = request(SesContent::Simple(SesSimpleContent {
            subject: "s",
            text: Some("t"),
            html: None,
            headers: &[],
            attachments: &attachments,
        }));
        assert!(build_send_email_body(&odd).is_err());
    }

    #[test]
    fn bulk_body_names_every_entry() {
        let headers = [SesHeader {
            name: "List-Unsubscribe",
            value: "<https://example.com/u/2>",
        }];
        let mut second = entry("em_2");
        second.headers = &headers;
        second.destination = SesDestination {
            to: &["two@example.net"],
            cc: &["cc@example.net"],
            bcc: &[],
        };
        second.replacement_template_data_json = r#"{"v0":"Zoë \"Z\""}"#;
        let entries = [entry("em_1"), second];
        let sender = crate::sends::jevf::formatted_sender("news@example.com", None);
        let body: Value =
            serde_json::from_slice(&build_send_bulk_email_body(&bulk(&entries)).unwrap()).unwrap();
        assert_eq!(
            body,
            json!({
                "FromEmailAddress": sender,
                "ReplyToAddresses": ["reply@example.com"],
                "ConfigurationSetName": "bane-marketing",
                "DefaultEmailTags": [
                    {"Name": "bane_workspace_id", "Value": "ws_1"},
                    {"Name": "bane_priority", "Value": "marketing"}
                ],
                "ConfigurationOverrides": {"Tracking": {"OpenTrackingEnabled": "ENABLED", "ClickTrackingEnabled": "ENABLED"}},
                "TenantName": "bane-ws_1",
                "DefaultContent": {"Template": {
                    "TemplateContent": {"Subject": "Hi {{v0}}", "Text": "Body {{v0}}"},
                    "TemplateData": "{\"v0\":\"\"}"
                }},
                "BulkEmailEntries": [
                    {
                        "Destination": {"ToAddresses": ["to@example.net"], "CcAddresses": [], "BccAddresses": []},
                        "ReplacementTags": [
                            {"Name": "bane_email_id", "Value": "em_1"},
                            {"Name": "bane_workspace_id", "Value": "ws_1"},
                            {"Name": "bane_priority", "Value": "marketing"}
                        ],
                        "ReplacementEmailContent": {"ReplacementTemplate": {"ReplacementTemplateData": "{\"v0\":\"x\"}"}}
                    },
                    {
                        "Destination": {"ToAddresses": ["two@example.net"], "CcAddresses": ["cc@example.net"], "BccAddresses": []},
                        "ReplacementTags": [
                            {"Name": "bane_email_id", "Value": "em_2"},
                            {"Name": "bane_workspace_id", "Value": "ws_1"},
                            {"Name": "bane_priority", "Value": "marketing"}
                        ],
                        "ReplacementHeaders": [{"Name": "List-Unsubscribe", "Value": "<https://example.com/u/2>"}],
                        "ReplacementEmailContent": {"ReplacementTemplate": {"ReplacementTemplateData": "{\"v0\":\"Zoë \\\"Z\\\"\"}"}}
                    }
                ]
            })
        );
    }

    #[test]
    fn bulk_body_takes_one_to_fifty_entries() {
        assert!(build_send_bulk_email_body(&bulk(&[])).is_err());
        let fifty = [entry("em_1"); 50];
        assert!(build_send_bulk_email_body(&bulk(&fifty)).is_ok());
        let more = [entry("em_1"); 51];
        assert!(build_send_bulk_email_body(&bulk(&more)).is_err());
        let untagged = [entry("")];
        assert!(build_send_bulk_email_body(&bulk(&untagged)).is_err());
    }

    // ── Classification ───────────────────────────────────────────────────────────────────────

    #[test]
    fn only_a_4xx_proves_non_acceptance() {
        let diagnostics = SesDiagnostics {
            aws_request_id: Some("req-1".to_owned()),
            ..none()
        };
        // No answer at all.
        assert_eq!(
            classify_error(None, None, None, none(), &ctx()),
            generic_unknown(none())
        );
        // An answer that names a refusal but is not a 4xx: still ambiguous, whatever it names.
        let named: [(Option<&str>, Option<&str>); 6] = [
            (None, None),
            (Some("ThrottlingException"), Some("Rate exceeded")),
            (Some("InvalidClientTokenId"), None),
            (
                Some("SendingPausedException"),
                Some("Account sending paused"),
            ),
            (
                Some("MessageRejected"),
                Some("Email address is not verified."),
            ),
            (
                Some("LimitExceededException"),
                Some("Daily message quota exceeded."),
            ),
        ];
        for status in [500, 502, 503, 504, 599, 301, 302, 399, 600, 200] {
            for (name, message) in named {
                assert_eq!(
                    classify_error(Some(status), name, message, diagnostics.clone(), &ctx()),
                    generic_unknown(diagnostics.clone()),
                    "{status} {name:?}"
                );
            }
        }
        // A bulk call that got no answer is not a refusal either.
        let in_bulk = ClassifyContext {
            bulk: true,
            ..ctx()
        };
        assert_eq!(
            classify_error(Some(500), None, None, none(), &in_bulk),
            generic_unknown(none())
        );
        assert_eq!(
            classify_error(None, None, None, none(), &in_bulk),
            generic_unknown(none())
        );
    }

    #[test]
    fn a_refusal_is_a_rejection_under_its_name() {
        let diagnostics = SesDiagnostics {
            aws_request_id: Some("req-2".to_owned()),
            denied_action: Some("ses:SendEmail".to_owned()),
            ..none()
        };
        assert_eq!(
            classify_error(
                Some(403),
                Some("AccessDeniedException"),
                Some("User is not authorized to perform: ses:SendEmail"),
                diagnostics.clone(),
                &ctx()
            ),
            SesOutcome::Reject {
                error_code: "AccessDeniedException".to_owned(),
                provider_called: true,
                diagnostics,
            }
        );
        assert_eq!(
            classify_error(
                Some(400),
                Some("MessageRejected"),
                Some("Email address is not verified."),
                none(),
                &ctx()
            ),
            rejected("MessageRejected")
        );
        for name in [None, Some("")] {
            assert_eq!(
                classify_error(Some(404), name, None, none(), &ctx()),
                rejected("SES_REJECTED")
            );
        }
    }

    #[test]
    fn invalid_credentials_wait_longer_each_time() {
        let credentials = |requeue_at_ms: i64| SesOutcome::ProviderThrottled {
            error_code: "SES_CREDENTIALS_INVALID",
            requeue_at_ms: Some(requeue_at_ms),
            attempt: None,
            diagnostics: none(),
        };
        for name in CREDENTIAL_ERRORS {
            for status in [400, 403] {
                assert_eq!(
                    classify_error(Some(status), Some(name), None, none(), &ctx()),
                    credentials(NOW + 5_000),
                    "{status} {name}"
                );
            }
        }
        for message in [
            "The security token included in the request is invalid.",
            "The Security Token included in the request is EXPIRED",
            "The request signature we calculated does not match the signature you provided.",
            "The AWS Access Key Id you provided does not exist in our records.",
        ] {
            assert_eq!(
                classify_error(Some(403), Some("Forbidden"), Some(message), none(), &ctx()),
                credentials(NOW + 5_000),
                "{message}"
            );
            // The message alone counts on a 403 only.
            assert_eq!(
                classify_error(
                    Some(400),
                    Some("BadRequestException"),
                    Some(message),
                    none(),
                    &ctx()
                ),
                rejected("BadRequestException"),
                "{message}"
            );
        }
        for (version, wait) in [
            (1, 10_000),
            (3, 40_000),
            (5, 160_000),
            (6, 300_000),
            (40, 300_000),
        ] {
            let at = ClassifyContext {
                dispatch_version: version,
                ..ctx()
            };
            assert_eq!(
                classify_error(Some(403), Some("ExpiredToken"), None, none(), &at),
                credentials(NOW + wait),
                "{version}"
            );
        }
    }

    #[test]
    fn a_tenant_pause_rejects_and_an_account_pause_holds() {
        let tenant = ClassifyContext {
            has_tenant: true,
            ..ctx()
        };
        let held = |requeue_at_ms: i64| SesOutcome::ProviderThrottled {
            error_code: "SES_ACCOUNT_SENDING_PAUSED",
            requeue_at_ms: Some(requeue_at_ms),
            attempt: None,
            diagnostics: none(),
        };
        let answer = |status: u16, name: &str, message: Option<&str>, at: &ClassifyContext| {
            classify_error(Some(status), Some(name), message, none(), at)
        };
        assert_eq!(
            answer(
                400,
                "SendingPausedException",
                Some("Sending is paused for this tenant."),
                &tenant
            ),
            rejected("SES_TENANT_SENDING_PAUSED")
        );
        assert_eq!(
            answer(
                400,
                "BadRequestException",
                Some("The Tenant is disabled."),
                &tenant
            ),
            rejected("SES_TENANT_SENDING_PAUSED")
        );
        // A word that only contains "tenant", or mail that has no tenant, is the account's pause.
        assert_eq!(
            answer(
                400,
                "SendingPausedException",
                Some("Sending paused for tenants."),
                &tenant
            ),
            held(NOW + 300_000)
        );
        assert_eq!(
            answer(
                400,
                "SendingPausedException",
                Some("Sending is paused for this tenant."),
                &ctx()
            ),
            held(NOW + 300_000)
        );
        assert_eq!(
            answer(400, "AccountSuspendedException", None, &ctx()),
            held(NOW + 300_000)
        );
        assert_eq!(
            answer(
                403,
                "BadRequestException",
                Some("Sending for this ACCOUNT has been Suspended."),
                &ctx()
            ),
            held(NOW + 300_000)
        );
        // All three words, each as a word.
        for message in [
            "Your account is paused.",
            "Account sending is unpaused.",
            "Accounts cannot send: paused.",
            "Account resend disabled.",
        ] {
            assert_eq!(
                answer(400, "BadRequestException", Some(message), &ctx()),
                rejected("BadRequestException"),
                "{message}"
            );
        }
        // The pause holds mail for a day from when it began, then rejects it.
        let nearly = ClassifyContext {
            account_pause_started_at_ms: Some(NOW - 86_400_000 + 60_000),
            ..ctx()
        };
        assert_eq!(
            answer(400, "SendingPausedException", None, &nearly),
            held(NOW + 60_000)
        );
        let over = ClassifyContext {
            account_pause_started_at_ms: Some(NOW - 86_400_000),
            ..ctx()
        };
        assert_eq!(
            answer(400, "SendingPausedException", None, &over),
            rejected("SES_ACCOUNT_PAUSE_EXPIRED")
        );
    }

    #[test]
    fn the_daily_quota_is_not_a_throttle() {
        let daily = SesOutcome::ProviderThrottled {
            error_code: "SES_DAILY_QUOTA_EXHAUSTED",
            requeue_at_ms: None,
            attempt: None,
            diagnostics: none(),
        };
        for (status, message) in [
            (400, "Daily message quota exceeded."),
            (429, "daily sending quota exceeded"),
            (429, "Throttled: Daily quota exceeded for this account"),
        ] {
            assert_eq!(
                classify_error(
                    Some(status),
                    Some("LimitExceededException"),
                    Some(message),
                    none(),
                    &ctx()
                ),
                daily,
                "{status} {message}"
            );
        }
        assert_eq!(
            classify_error(
                Some(403),
                Some("LimitExceededException"),
                Some("Daily message quota exceeded."),
                none(),
                &ctx()
            ),
            rejected("LimitExceededException")
        );
    }

    #[test]
    fn throttling_waits_and_never_rejects() {
        assert_eq!(
            classify_error(Some(429), None, None, none(), &ctx()),
            throttled_at(NOW + 2_000, 1)
        );
        for name in [
            "ThrottlingException",
            "Throttling",
            "throttled",
            "TooManyRequestsException",
            "RequestThrottledException",
        ] {
            assert_eq!(
                classify_error(Some(400), Some(name), None, none(), &ctx()),
                throttled_at(NOW + 2_000, 1),
                "{name}"
            );
        }
        for message in [
            "Maximum sending rate exceeded.",
            " \t\u{a0}maximum SENDING rate exceeded",
            "Rate exceeded",
            "Throttled",
            "Throttling: slow down",
            "throttled, try later",
            "throttled. user@example.com was not sent",
        ] {
            assert_eq!(
                classify_error(
                    Some(400),
                    Some("BadRequestException"),
                    Some(message),
                    none(),
                    &ctx()
                ),
                throttled_at(NOW + 2_000, 1),
                "{message}"
            );
        }
        // A refusal repeats the addresses it refuses: one that names throttled@example.com is a
        // refusal, which would retry for ever as a throttle.
        for message in [
            "throttled@example.com is not verified",
            "Throttling@example.com is not verified",
            "throttled.user+tag-1@example.com is not verified",
            "throttled_user@example.com is not verified",
            "Email address is not verified: throttled@example.com",
            "The sending rate exceeded what the message allows",
            "Message was throttled",
            "throttle",
        ] {
            assert_eq!(
                classify_error(
                    Some(400),
                    Some("MessageRejected"),
                    Some(message),
                    none(),
                    &ctx()
                ),
                rejected("MessageRejected"),
                "{message}"
            );
        }
        // Named as throttling on another 4xx: not SES's throttle.
        assert_eq!(
            classify_error(
                Some(403),
                Some("ThrottlingException"),
                Some("Rate exceeded"),
                none(),
                &ctx()
            ),
            rejected("ThrottlingException")
        );
        // From 2 s doubling to the cap, ±25%.
        for (retries, low, middle, high) in [
            (0_u32, 1_500_i64, 2_000_i64, 2_500_i64),
            (3, 12_000, 16_000, 20_000),
            (7, 192_000, 246_000, 300_000),
            (10, 225_000, 262_500, 300_000),
            (99, 225_000, 262_500, 300_000),
        ] {
            for (unit, wait) in [(0.0, low), (0.5, middle), (1.0, high)] {
                let at = ClassifyContext {
                    rate_retries: retries,
                    jitter_unit: unit,
                    ..ctx()
                };
                assert_eq!(
                    classify_error(Some(429), None, None, none(), &at),
                    throttled_at(NOW + wait, retries + 1),
                    "{retries} {unit}"
                );
            }
        }
    }

    #[test]
    fn a_refused_bulk_call_is_deferred_to_a_single_send() {
        let in_bulk = ClassifyContext {
            bulk: true,
            ..ctx()
        };
        let diagnostics = SesDiagnostics {
            aws_request_id: Some("req-3".to_owned()),
            denied_action: Some("ses:SendBulkEmail".to_owned()),
            ..none()
        };
        assert_eq!(
            classify_error(
                Some(403),
                Some("AccessDeniedException"),
                Some("not authorized"),
                diagnostics.clone(),
                &in_bulk
            ),
            SesOutcome::DispatchDeferred {
                error_code: "SES_BULK_REFUSED",
                refusal: "AccessDeniedException".to_owned(),
                requeue_at_ms: NOW + 2_000,
                diagnostics,
            }
        );
        assert_eq!(
            classify_error(Some(400), None, None, none(), &in_bulk),
            SesOutcome::DispatchDeferred {
                error_code: "SES_BULK_REFUSED",
                refusal: "SES_REJECTED".to_owned(),
                requeue_at_ms: NOW + 2_000,
                diagnostics: none(),
            }
        );
        // What a SendEmail of the same message would share is still what it is.
        assert_eq!(
            classify_error(Some(429), None, None, none(), &in_bulk),
            throttled_at(NOW + 2_000, 1)
        );
    }

    #[test]
    fn bulk_entries() {
        let unknown_as =
            |detail_code: &'static str, bulk_status: Option<&str>| SesOutcome::AcceptanceUnknown {
                error_code: "SES_ACCEPTANCE_UNKNOWN",
                detail_code,
                bulk_status: bulk_status.map(str::to_owned),
                diagnostics: none(),
            };
        assert_eq!(
            classify_bulk_entry(Some("SUCCESS"), Some("m-1"), None, &ctx()),
            SesOutcome::Accepted {
                provider_id: "m-1".to_owned()
            }
        );
        for id in [None, Some("")] {
            assert_eq!(
                classify_bulk_entry(Some("SUCCESS"), id, None, &ctx()),
                unknown_as("SES_MESSAGE_ID_MISSING", None)
            );
        }
        // A message ID on anything but SUCCESS is ambiguous.
        assert_eq!(
            classify_bulk_entry(Some("ACCOUNT_THROTTLED"), Some("m-2"), None, &ctx()),
            unknown_as("SES_ACCEPTANCE_UNKNOWN", Some("ACCOUNT_THROTTLED"))
        );
        assert_eq!(
            classify_bulk_entry(None, Some("m-3"), None, &ctx()),
            unknown_as("SES_ACCEPTANCE_UNKNOWN", None)
        );
        assert_eq!(
            classify_bulk_entry(Some("ACCOUNT_THROTTLED"), None, None, &ctx()),
            throttled_at(NOW + 2_000, 1)
        );
        assert_eq!(
            classify_bulk_entry(Some("ACCOUNT_DAILY_QUOTA_EXCEEDED"), None, None, &ctx()),
            SesOutcome::ProviderThrottled {
                error_code: "SES_DAILY_QUOTA_EXHAUSTED",
                requeue_at_ms: None,
                attempt: None,
                diagnostics: none(),
            }
        );
        let tenant = ClassifyContext {
            has_tenant: true,
            ..ctx()
        };
        let held = SesOutcome::ProviderThrottled {
            error_code: "SES_ACCOUNT_SENDING_PAUSED",
            requeue_at_ms: Some(NOW + 300_000),
            attempt: None,
            diagnostics: none(),
        };
        for status in [
            "ACCOUNT_SENDING_PAUSED",
            "ACCOUNT_SUSPENDED",
            "CONFIGURATION_SET_SENDING_PAUSED",
        ] {
            let paused = Some("The tenant is paused");
            assert_eq!(
                classify_bulk_entry(Some(status), None, paused, &tenant),
                rejected("SES_TENANT_SENDING_PAUSED"),
                "{status}"
            );
            assert_eq!(
                classify_bulk_entry(Some(status), None, paused, &ctx()),
                held,
                "{status}"
            );
            assert_eq!(
                classify_bulk_entry(Some(status), None, Some("Sending is paused"), &tenant),
                held,
                "{status}"
            );
            assert_eq!(
                classify_bulk_entry(Some(status), None, None, &tenant),
                held,
                "{status}"
            );
        }
        let over = ClassifyContext {
            account_pause_started_at_ms: Some(NOW - 86_400_000),
            ..ctx()
        };
        assert_eq!(
            classify_bulk_entry(Some("ACCOUNT_SUSPENDED"), None, None, &over),
            rejected("SES_ACCOUNT_PAUSE_EXPIRED")
        );
        for (status, refusal) in [
            (Some("MESSAGE_REJECTED"), "MESSAGE_REJECTED"),
            (
                Some("MAIL_FROM_DOMAIN_NOT_VERIFIED"),
                "MAIL_FROM_DOMAIN_NOT_VERIFIED",
            ),
            (Some("TEMPLATE_NOT_FOUND"), "TEMPLATE_NOT_FOUND"),
            (Some("FAILED"), "FAILED"),
            (None, "UNKNOWN"),
        ] {
            assert_eq!(
                classify_bulk_entry(status, None, Some("why"), &ctx()),
                SesOutcome::DispatchDeferred {
                    error_code: "SES_BULK_REFUSED",
                    refusal: refusal.to_owned(),
                    requeue_at_ms: NOW + 2_000,
                    diagnostics: none(),
                },
                "{status:?}"
            );
        }
    }

    #[test]
    fn jitter_stays_within_its_quarter() {
        assert_eq!(jittered(2_000.0, 300_000.0, 0.0), 1_500);
        assert_eq!(jittered(2_000.0, 300_000.0, 0.999_999), 2_500);
        assert_eq!(jittered(2_048_000.0, 300_000.0, 0.0), 225_000);
        assert_eq!(jittered(2_048_000.0, 300_000.0, 1.0), 300_000);
        assert_eq!(jittered(2_000.0, 300_000.0, f64::NAN), 2_000);
        assert_eq!(jittered(2_000.0, 300_000.0, -3.0), 1_500);
        assert_eq!(jittered(2_000.0, 300_000.0, 7.0), 2_500);
        for _ in 0..1_000 {
            let unit = jitter_unit();
            assert!((0.0..1.0).contains(&unit), "{unit}");
        }
    }

    // ── Redaction ────────────────────────────────────────────────────────────────────────────

    #[test]
    fn a_denial_keeps_its_action_and_resource_without_secrets() {
        let creds = creds();
        let message = "User is not authorized to perform: ses:SendEmail on resource: * because\tBearer abc.def token = xyz AKIAABCDEFGHIJKLMNOP end";
        assert_eq!(
            redact_denial(
                &creds,
                Some("AccessDeniedException"),
                Some(message),
                Some("a1b2-C3")
            ),
            SesDiagnostics {
                aws_request_id: Some("a1b2-C3".to_owned()),
                denied_action: Some("ses:SendEmail".to_owned()),
                denied_resource: Some("*".to_owned()),
                denial_message: Some(
                    "User is not authorized to perform: ses:SendEmail on resource: * because [redacted credential] [redacted credential] [redacted access key] end"
                        .to_owned()
                ),
            }
        );

        let message = format!(
            "User: arn:aws:iam::123456789012:user/mailer@example.com is not authorized to perform: ses:SendBulkEmail on resource: arn:aws:ses:us-east-1:123456789012:identity/owner+tag@example.com\r\nkey {ACCESS_KEY} secret {SECRET_KEY} session {SESSION_TOKEN} see https://docs.aws.amazon.com/ses?x=1 password: hunter2 Authorization=Zm9v signature :\tc2ln"
        );
        let diagnostics = redact_denial(
            &creds,
            Some("AccessDeniedException"),
            Some(message.as_str()),
            None,
        );
        assert_eq!(diagnostics.aws_request_id, None);
        assert_eq!(
            diagnostics.denied_action.as_deref(),
            Some("ses:SendBulkEmail")
        );
        assert_eq!(
            diagnostics.denied_resource.as_deref(),
            Some("arn:aws:ses:us-east-1:123456789012:identity/[redacted]@example.com")
        );
        let kept = diagnostics.denial_message.unwrap();
        for secret in [
            ACCESS_KEY,
            SECRET_KEY,
            SESSION_TOKEN,
            "example.com",
            "mailer",
            "owner",
            "https://",
            "docs.aws",
            "hunter2",
            "Zm9v",
            "c2ln",
            "\r",
            "\n",
            "\t",
        ] {
            assert!(!kept.contains(secret), "{secret:?} in {kept:?}");
        }
        for marker in [
            "[redacted credential]",
            "[redacted URL]",
            "[redacted email]",
        ] {
            assert!(kept.contains(marker), "{marker:?} not in {kept:?}");
        }
        assert!(kept.contains("is not authorized to perform: ses:SendBulkEmail on resource:"));
    }

    #[test]
    fn only_an_access_denial_keeps_aws_text() {
        let creds = creds();
        let message = "User is not authorized to perform: ses:SendEmail on resource: *";
        for name in [None, Some("MessageRejected"), Some("accessdeniedexception")] {
            assert_eq!(
                redact_denial(&creds, name, Some(message), Some("req-9")),
                SesDiagnostics {
                    aws_request_id: Some("req-9".to_owned()),
                    ..none()
                },
                "{name:?}"
            );
        }
        assert_eq!(
            redact_denial(&creds, Some("AccessDeniedException"), None, None),
            none()
        );
        assert_eq!(
            redact_denial(&creds, Some("AccessDeniedException"), Some(""), None),
            none()
        );
        // An ID that is not one of AWS's is not kept.
        let long = "a".repeat(129);
        for id in ["", "has space", "new\nline", "sla/sh", long.as_str()] {
            assert_eq!(
                redact_denial(&creds, None, None, Some(id)),
                none(),
                "{id:?}"
            );
        }
        let longest = "a".repeat(128);
        assert_eq!(
            redact_denial(&creds, None, None, Some(longest.as_str())).aws_request_id,
            Some(longest.clone())
        );
    }

    #[test]
    fn denial_facts_follow_the_patterns() {
        let creds = creds();
        let facts = |message: &str| {
            let diagnostics =
                redact_denial(&creds, Some("AccessDeniedException"), Some(message), None);
            (diagnostics.denied_action, diagnostics.denied_resource)
        };
        for (message, action) in [
            ("not authorized to perform:ses:SendEmail.", "ses:SendEmail"),
            (
                "not authorized to perform 'ses:SendRawEmail'",
                "ses:SendRawEmail",
            ),
            (
                "not authorized to perform  \"sns:Publish\" now",
                "sns:Publish",
            ),
            (
                "not authorized to perform that; not authorized to perform: iam:PassRole",
                "iam:PassRole",
            ),
        ] {
            assert_eq!(facts(message).0.as_deref(), Some(action), "{message}");
        }
        for message in [
            "not authorized to perform ses:SendEmail",
            "not authorized to perform: SES:SendEmail",
            "not authorized to perform: ses:Send_Email",
            "not authorized to perform: ses:",
            "Not Authorized To Perform: ses:SendEmail",
        ] {
            assert_eq!(facts(message).0, None, "{message}");
        }
        for (message, resource) in [
            (
                "on resource: arn:aws:ses:eu-west-1:123456789012:configuration-set/bane-marketing",
                "arn:aws:ses:eu-west-1:123456789012:configuration-set/bane-marketing",
            ),
            (
                "on resource:arn:aws:iam::123456789012:role/mailer with an explicit deny",
                "arn:aws:iam::123456789012:role/mailer",
            ),
            ("on resource: *", "*"),
            ("on resource: * with an explicit deny", "*"),
        ] {
            assert_eq!(facts(message).1.as_deref(), Some(resource), "{message}");
        }
        let long = format!(
            "on resource: arn:aws:ses:us-east-1:123456789012:{}",
            "a".repeat(513)
        );
        for message in [
            "on resource: arn:aws:ses:eu-west-1:12345678901:identity/example.com",
            "on resource: arn:aws:ses:eu-west-1:1234567890123:identity/example.com",
            "on resource: arn:aws:ses:eu-west-1:123456789012:identity/example.com;",
            "on resource: arn:aws-cn:ses:cn-north-1:123456789012:identity/example.com",
            "on resource: *.",
            "on resource: example.com",
            long.as_str(),
        ] {
            assert_eq!(facts(message).1, None, "{message}");
        }
    }

    #[test]
    fn a_denial_message_is_cut_as_javascript_cuts_it() {
        let creds = creds();
        let kept = |message: &str| {
            redact_denial(&creds, Some("AccessDeniedException"), Some(message), None)
                .denial_message
                .unwrap()
        };
        assert_eq!(kept("x".repeat(3_000).as_str()).len(), 2_048);
        // Two UTF-16 units each: 1,024 of them fill the 2,048.
        assert_eq!(
            kept("\u{1F600}".repeat(3_000).as_str()).chars().count(),
            1_024
        );
        // Only the first 8,192 units are read at all.
        let late = format!(
            "{} not authorized to perform: ses:SendEmail",
            "x".repeat(8_192)
        );
        assert_eq!(
            redact_denial(
                &creds,
                Some("AccessDeniedException"),
                Some(late.as_str()),
                None
            )
            .denied_action,
            None
        );
        assert_eq!(
            kept("AKIAABCDEFGHIJKLMNOPQ ASIAABCDEFGHIJKLMNOP xAKIAABCDEFGHIJKLMNOP"),
            "AKIAABCDEFGHIJKLMNOPQ [redacted access key] xAKIAABCDEFGHIJKLMNOP"
        );
        assert_eq!(
            kept("a@b bearer t tokens: x token:"),
            "[redacted email] [redacted credential] tokens: x token:"
        );
        assert_eq!(
            kept("HTTPS://x.test/a?b http:// http://y"),
            "[redacted URL] http:// [redacted URL]"
        );
    }

    #[test]
    fn an_answer_names_its_error() {
        let read = |headers: &[(&'static str, &'static str)], body: &str| {
            let mut map = HeaderMap::new();
            for (name, value) in headers {
                map.insert(*name, value.parse().unwrap());
            }
            let said = refusal(&HttpResponse {
                status: 400,
                headers: map,
                body: body.as_bytes().to_vec(),
            });
            (said.name, said.message)
        };
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(
            read(
                &[(
                    "x-amzn-errortype",
                    "MessageRejected:http://internal.amazon.com/coral/com.amazon.coral.service/"
                )],
                r#"{"message":"Email address is not verified."}"#
            ),
            (
                some("MessageRejected"),
                some("Email address is not verified.")
            )
        );
        assert_eq!(
            read(
                &[],
                r#"{"__type":"com.amazonaws.ses#AccessDeniedException","Message":"no"}"#
            ),
            (some("AccessDeniedException"), some("no"))
        );
        assert_eq!(
            read(
                &[],
                r#"{"Code":"ThrottlingException","__type":"Other","message":"m","Message":"M"}"#
            ),
            (some("ThrottlingException"), some("m"))
        );
        assert_eq!(
            read(
                &[("x-amzn-errortype", "TooManyRequestsException,extra")],
                "<html>busy</html>"
            ),
            (some("TooManyRequestsException"), None)
        );
        assert_eq!(read(&[], "not json"), (None, None));
        assert_eq!(read(&[], ""), (None, None));
        assert_eq!(read(&[], r#"{"message":7}"#), (None, None));

        let mut headers = HeaderMap::new();
        headers.insert("x-amz-request-id", "second".parse().unwrap());
        assert_eq!(request_id(&headers), Some("second"));
        headers.insert("x-amzn-requestid", "first".parse().unwrap());
        assert_eq!(request_id(&headers), Some("first"));
    }

    #[test]
    fn endpoints() {
        assert_eq!(
            resolve(
                SesEndpoint::Aws {
                    region: "eu-central-1"
                },
                SEND_EMAIL_PATH
            ),
            Some((
                "https://email.eu-central-1.amazonaws.com/v2/email/outbound-emails".to_owned(),
                "eu-central-1"
            ))
        );
        assert_eq!(
            resolve(
                SesEndpoint::Override {
                    base_url: "http://127.0.0.1:4010//",
                    region: "us-east-1"
                },
                ACCOUNT_PATH
            ),
            Some((
                "http://127.0.0.1:4010/v2/email/account".to_owned(),
                "us-east-1"
            ))
        );
        assert_eq!(
            resolve(
                SesEndpoint::Aws {
                    region: "us-west-2"
                },
                SEND_BULK_EMAIL_PATH
            )
            .unwrap()
            .0,
            "https://email.us-west-2.amazonaws.com/v2/email/outbound-bulk-emails"
        );
        for region in [
            "",
            "us-east-1.evil.test/",
            "US-EAST-1",
            "us-east-1@host",
            "us east 1",
        ] {
            assert_eq!(
                resolve(SesEndpoint::Aws { region }, SEND_EMAIL_PATH),
                None,
                "{region:?}"
            );
            let local = SesEndpoint::Override {
                base_url: "http://127.0.0.1:4010",
                region,
            };
            assert_eq!(resolve(local, SEND_EMAIL_PATH), None, "{region:?}");
        }
        for base_url in [
            "",
            "ftp://127.0.0.1",
            "127.0.0.1:4010",
            "http://user@127.0.0.1",
        ] {
            let local = SesEndpoint::Override {
                base_url,
                region: "us-east-1",
            };
            assert_eq!(resolve(local, SEND_EMAIL_PATH), None, "{base_url:?}");
        }
        assert!(statements().is_empty());
    }

    // ── Calls, against a server on this machine's loopback only ──────────────────────────────

    enum Reply {
        Respond {
            status: u16,
            headers: Vec<(&'static str, &'static str)>,
            body: String,
        },
        /// Says that the request arrived, then answers 200 once released.
        Held {
            arrived: Arc<Notify>,
            release: Arc<Notify>,
            body: String,
        },
        /// Reads the request, then closes the connection without an answer.
        Drop,
        /// Reads the request and never answers.
        Hang,
    }

    fn respond(status: u16, headers: &[(&'static str, &'static str)], body: &str) -> Reply {
        Reply::Respond {
            status,
            headers: headers.to_vec(),
            body: body.to_owned(),
        }
    }

    struct Seen {
        head: String,
        body: Vec<u8>,
    }

    impl Seen {
        fn header(&self, name: &str) -> Option<&str> {
            self.head.lines().skip(1).find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case(name).then_some(value.trim())
            })
        }
    }

    struct Mock {
        addr: SocketAddr,
        connections: Arc<AtomicUsize>,
        seen: Arc<Mutex<Vec<Seen>>>,
    }

    impl Mock {
        /// Answers the n-th request it reads with the n-th reply, and later ones with the last.
        async fn start(replies: Vec<Reply>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let connections = Arc::new(AtomicUsize::new(0));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let replies = Arc::new(replies);
            let (count, log) = (connections.clone(), seen.clone());
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    count.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(serve(stream, replies.clone(), log.clone()));
                }
            });
            Self {
                addr,
                connections,
                seen,
            }
        }

        fn base(&self) -> String {
            format!("http://{}", self.addr)
        }

        /// Connections accepted and requests read, once anything still on its way has arrived.
        async fn hits(&self) -> (usize, usize) {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let requests = self.seen.lock().unwrap().len();
            (self.connections.load(Ordering::SeqCst), requests)
        }

        fn with<T>(&self, at: usize, read: impl FnOnce(&Seen) -> T) -> T {
            read(&self.seen.lock().unwrap()[at])
        }
    }

    async fn read_request(stream: &mut TcpStream) -> Option<Seen> {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 8192];
        let head_end = loop {
            if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break at + 4;
            }
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if !name.eq_ignore_ascii_case("content-length") {
                    return None;
                }
                value.trim().parse::<usize>().ok()
            })
            .unwrap_or(0);
        while buffer.len() < head_end + length {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        let body = buffer[head_end..head_end + length].to_vec();
        Some(Seen { head, body })
    }

    async fn answer(
        stream: &mut TcpStream,
        status: u16,
        headers: &[(&'static str, &'static str)],
        body: &str,
    ) {
        let mut out = format!(
            "HTTP/1.1 {status} Answer\r\ncontent-type: application/json\r\ncontent-length: {}\r\n",
            body.len()
        );
        for (name, value) in headers {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        out.push_str(body);
        // The client may have stopped waiting.
        stream.write_all(out.as_bytes()).await.unwrap_or_default();
    }

    async fn serve(mut stream: TcpStream, replies: Arc<Vec<Reply>>, seen: Arc<Mutex<Vec<Seen>>>) {
        while let Some(request) = read_request(&mut stream).await {
            let at = {
                let mut all = seen.lock().unwrap();
                all.push(request);
                all.len() - 1
            };
            match replies.get(at).or(replies.last()) {
                Some(Reply::Respond {
                    status,
                    headers,
                    body,
                }) => {
                    answer(&mut stream, *status, headers, body).await;
                }
                Some(Reply::Held {
                    arrived,
                    release,
                    body,
                }) => {
                    arrived.notify_one();
                    release.notified().await;
                    answer(&mut stream, 200, &[], body).await;
                }
                Some(Reply::Hang) => std::future::pending::<()>().await,
                Some(Reply::Drop) | None => return,
            }
        }
    }

    fn at(base: &str) -> SesEndpoint<'_> {
        SesEndpoint::Override {
            base_url: base,
            region: "us-east-1",
        }
    }

    #[tokio::test]
    async fn an_accepted_send_is_signed_and_sent_once() {
        let mock = Mock::start(vec![respond(
            200,
            &[],
            r#"{"MessageId":"0100018f-abc-000000"}"#,
        )])
        .await;
        let (creds, base, req) = (creds(), mock.base(), request(plain()));
        assert_eq!(
            send_email(&creds, at(&base), &req, NOW).await,
            SesOutcome::Accepted {
                provider_id: "0100018f-abc-000000".to_owned()
            }
        );
        assert_eq!(mock.hits().await, (1, 1));
        let expected = build_send_email_body(&req).unwrap();
        let host = mock.addr.to_string();
        mock.with(0, |seen| {
            assert!(
                seen.head
                    .starts_with("POST /v2/email/outbound-emails HTTP/1.1\r\n"),
                "{}",
                seen.head
            );
            assert_eq!(seen.body, expected);
            assert_eq!(seen.header("content-type"), Some("application/json"));
            assert_eq!(
                seen.header("content-length"),
                Some(expected.len().to_string().as_str())
            );
            assert_eq!(seen.header("host"), Some(host.as_str()));
            assert_eq!(
                seen.header("x-amz-content-sha256"),
                Some(outbound::sha256_hex(&expected).as_str())
            );
            assert_eq!(seen.header("x-amz-security-token"), Some(SESSION_TOKEN));
            let authorization = seen.header("authorization").unwrap();
            let date = seen.header("x-amz-date").unwrap();
            let signed = format!(
                "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/{}/us-east-1/ses/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=",
                &date[..8]
            );
            assert!(authorization.starts_with(&signed), "{authorization}");
            assert!(!seen.head.contains(SECRET_KEY));
        });
    }

    #[tokio::test]
    async fn a_server_error_is_unknown_and_never_sent_again() {
        let mock = Mock::start(vec![respond(
            500,
            &[
                ("x-amzn-requestid", "req-500"),
                ("x-amzn-errortype", "ThrottlingException"),
            ],
            r#"{"message":"Rate exceeded"}"#,
        )])
        .await;
        let (creds, base) = (creds(), mock.base());
        assert_eq!(
            send_email(&creds, at(&base), &request(plain()), NOW).await,
            generic_unknown(SesDiagnostics {
                aws_request_id: Some("req-500".to_owned()),
                ..none()
            })
        );
        assert_eq!(mock.hits().await, (1, 1));
    }

    #[tokio::test]
    async fn a_dropped_connection_is_unknown_and_never_sent_again() {
        let mock = Mock::start(vec![Reply::Drop]).await;
        let (creds, base) = (creds(), mock.base());
        assert_eq!(
            send_email(&creds, at(&base), &request(plain()), NOW).await,
            generic_unknown(none())
        );
        assert_eq!(mock.hits().await, (1, 1));
    }

    #[tokio::test]
    async fn a_timeout_is_unknown_and_never_sent_again() {
        let mock = Mock::start(vec![Reply::Hang]).await;
        let (creds, base) = (creds(), mock.base());
        let wait = Duration::from_millis(250);
        let outcome = send_email_within(&creds, at(&base), &request(plain()), NOW, wait).await;
        assert_eq!(outcome, generic_unknown(none()));
        assert_eq!(mock.hits().await, (1, 1));
    }

    #[tokio::test]
    async fn an_answer_without_a_message_id_is_unknown() {
        for body in [
            "{}",
            r#"{"MessageId":""}"#,
            r#"{"MessageId":7}"#,
            "",
            "not json",
        ] {
            let mock =
                Mock::start(vec![respond(200, &[("x-amzn-requestid", "req-200")], body)]).await;
            let (creds, base) = (creds(), mock.base());
            assert_eq!(
                send_email(&creds, at(&base), &request(plain()), NOW).await,
                SesOutcome::AcceptanceUnknown {
                    error_code: "SES_ACCEPTANCE_UNKNOWN",
                    detail_code: "SES_MESSAGE_ID_MISSING",
                    bulk_status: None,
                    diagnostics: SesDiagnostics {
                        aws_request_id: Some("req-200".to_owned()),
                        ..none()
                    },
                },
                "{body:?}"
            );
            assert_eq!(mock.hits().await, (1, 1));
        }
    }

    #[tokio::test]
    async fn a_refusal_is_read_from_the_answer() {
        let denial = "User: arn:aws:iam::123456789012:user/mailer is not authorized to perform: ses:SendEmail on resource: arn:aws:ses:us-east-1:123456789012:identity/example.com";
        let denied =
            json!({"__type": "com.amazonaws.ses#AccessDeniedException", "Message": denial})
                .to_string();
        let mock = Mock::start(vec![
            respond(
                400,
                &[(
                    "x-amzn-errortype",
                    "MessageRejected:http://internal.amazon.com/coral/",
                )],
                r#"{"message":"Email address is not verified: throttled@example.com"}"#,
            ),
            respond(
                429,
                &[("x-amzn-errortype", "TooManyRequestsException")],
                r#"{"message":"Maximum sending rate exceeded."}"#,
            ),
            respond(403, &[("x-amzn-requestid", "req-403")], &denied),
        ])
        .await;
        let (creds, base) = (creds(), mock.base());
        assert_eq!(
            send_email(&creds, at(&base), &request(plain()), NOW).await,
            rejected("MessageRejected")
        );
        let mut retried = request(plain());
        retried.rate_retries = 2;
        match send_email(&creds, at(&base), &retried, NOW).await {
            SesOutcome::ProviderThrottled {
                error_code: "SES_THROTTLED",
                requeue_at_ms: Some(requeue),
                attempt: Some(3),
                diagnostics,
            } => {
                // 8 s ±25%, from when SES answered.
                assert!(
                    (NOW + 6_000..=NOW + 10_000 + 5_000).contains(&requeue),
                    "{requeue}"
                );
                assert_eq!(diagnostics, none());
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            send_email(&creds, at(&base), &request(plain()), NOW).await,
            SesOutcome::Reject {
                error_code: "AccessDeniedException".to_owned(),
                provider_called: true,
                diagnostics: SesDiagnostics {
                    aws_request_id: Some("req-403".to_owned()),
                    denied_action: Some("ses:SendEmail".to_owned()),
                    denied_resource: Some(
                        "arn:aws:ses:us-east-1:123456789012:identity/example.com".to_owned()
                    ),
                    denial_message: Some(denial.to_owned()),
                },
            }
        );
        assert_eq!(mock.hits().await.1, 3);
    }

    #[tokio::test]
    async fn what_was_never_built_is_never_sent() {
        let mock = Mock::start(vec![respond(200, &[], r#"{"MessageId":"m"}"#)]).await;
        let (creds, base) = (creds(), mock.base());
        let never = SesOutcome::Reject {
            error_code: "SES_REQUEST_UNBUILT".to_owned(),
            provider_called: false,
            diagnostics: none(),
        };

        let large = vec![0u8; 30_000_001];
        assert_eq!(
            send_email(&creds, at(&base), &request(SesContent::Raw(&large)), NOW).await,
            never
        );
        let mut untagged = request(plain());
        untagged.configuration_set_name = None;
        assert_eq!(send_email(&creds, at(&base), &untagged, NOW).await, never);
        let nowhere = SesEndpoint::Override {
            base_url: &base,
            region: "not a region",
        };
        assert_eq!(
            send_email(&creds, nowhere, &request(plain()), NOW).await,
            never
        );
        let nowhere = SesEndpoint::Aws {
            region: "us-east-1.example.test/x",
        };
        assert_eq!(
            send_email(&creds, nowhere, &request(plain()), NOW).await,
            never
        );

        // A pause that began a day ago rejects the email without a call.
        let mut paused = request(plain());
        paused.account_pause_started_at_ms = Some(NOW - 86_400_000);
        assert_eq!(
            send_email(&creds, at(&base), &paused, NOW).await,
            SesOutcome::Reject {
                error_code: "SES_ACCOUNT_PAUSE_EXPIRED".to_owned(),
                provider_called: false,
                diagnostics: none(),
            }
        );

        let entries = [entry("em_1"); 51];
        let outcomes = send_bulk_email(&creds, at(&base), &bulk(&entries), NOW).await;
        assert_eq!(outcomes.len(), 51);
        assert!(outcomes.iter().all(|outcome| *outcome == never));
        assert!(
            send_bulk_email(&creds, at(&base), &bulk(&[]), NOW)
                .await
                .is_empty()
        );

        assert_eq!(mock.hits().await, (0, 0));
    }

    #[tokio::test]
    async fn sends_share_a_kept_alive_connection() {
        let mock = Mock::start(vec![respond(200, &[], r#"{"MessageId":"m"}"#)]).await;
        let (creds, base) = (creds(), mock.base());
        for _ in 0..3 {
            assert_eq!(
                send_email(&creds, at(&base), &request(plain()), NOW).await,
                SesOutcome::Accepted {
                    provider_id: "m".to_owned()
                }
            );
            // The connection goes back to the pool once its answer is read to the end.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(mock.hits().await, (1, 3));
    }

    #[tokio::test]
    async fn a_send_is_counted_while_it_is_in_flight() {
        let (arrived, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let mock = Mock::start(vec![Reply::Held {
            arrived: arrived.clone(),
            release: release.clone(),
            body: r#"{"MessageId":"m-held"}"#.to_owned(),
        }])
        .await;
        let (creds, base, req) = (creds(), mock.base(), request(plain()));
        let (outcome, ()) = tokio::join!(send_email(&creds, at(&base), &req, NOW), async {
            arrived.notified().await;
            assert!(crate::sends::ses_in_flight() >= 1);
            release.notify_one();
        });
        assert_eq!(
            outcome,
            SesOutcome::Accepted {
                provider_id: "m-held".to_owned()
            }
        );
    }

    #[tokio::test]
    async fn a_bulk_call_answers_for_each_entry_in_order() {
        let results = json!({"BulkEmailEntryResults": [
            {"Status": "SUCCESS", "MessageId": "m-2"},
            {"Status": "ACCOUNT_THROTTLED", "Error": "Maximum sending rate exceeded."},
            {"Status": "MESSAGE_REJECTED", "Error": "Bad address"},
            {"Status": "FAILED", "MessageId": "m-5", "Error": "Late failure"}
        ]})
        .to_string();
        let mock = Mock::start(vec![respond(200, &[], &results)]).await;
        let (creds, base) = (creds(), mock.base());
        let mut expired = entry("em_1");
        expired.account_pause_started_at_ms = Some(NOW - 86_400_000);
        let mut retried = entry("em_3");
        retried.rate_retries = 1;
        let entries = [
            expired,
            entry("em_2"),
            retried,
            entry("em_4"),
            entry("em_5"),
        ];
        let outcomes = send_bulk_email(&creds, at(&base), &bulk(&entries), NOW).await;
        assert_eq!(outcomes.len(), 5);
        assert_eq!(
            outcomes[0],
            SesOutcome::Reject {
                error_code: "SES_ACCOUNT_PAUSE_EXPIRED".to_owned(),
                provider_called: false,
                diagnostics: none(),
            }
        );
        assert_eq!(
            outcomes[1],
            SesOutcome::Accepted {
                provider_id: "m-2".to_owned()
            }
        );
        match &outcomes[2] {
            SesOutcome::ProviderThrottled {
                error_code: "SES_THROTTLED",
                requeue_at_ms: Some(requeue),
                attempt: Some(2),
                ..
            } => assert!(
                (NOW + 3_000..=NOW + 5_000 + 5_000).contains(requeue),
                "{requeue}"
            ),
            other => panic!("{other:?}"),
        }
        match &outcomes[3] {
            SesOutcome::DispatchDeferred {
                error_code: "SES_BULK_REFUSED",
                refusal,
                ..
            } => assert_eq!(refusal, "MESSAGE_REJECTED"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            outcomes[4],
            SesOutcome::AcceptanceUnknown {
                error_code: "SES_ACCEPTANCE_UNKNOWN",
                detail_code: "SES_ACCEPTANCE_UNKNOWN",
                bulk_status: Some("FAILED".to_owned()),
                diagnostics: none(),
            }
        );
        assert_eq!(mock.hits().await, (1, 1));
        // The expired entry was never in the call.
        mock.with(0, |seen| {
            assert!(
                seen.head
                    .starts_with("POST /v2/email/outbound-bulk-emails HTTP/1.1\r\n"),
                "{}",
                seen.head
            );
            let body: Value = serde_json::from_slice(&seen.body).unwrap();
            let sent: Vec<&str> = body["BulkEmailEntries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|sent| sent["ReplacementTags"][0]["Value"].as_str().unwrap())
                .collect();
            assert_eq!(sent, ["em_2", "em_3", "em_4", "em_5"]);
            assert_eq!(body["TenantName"], json!("bane-ws_1"));
            assert_eq!(body["ConfigurationSetName"], json!("bane-marketing"));
        });
    }

    #[tokio::test]
    async fn bulk_results_that_do_not_match_the_entries_are_unknown() {
        let mismatch = SesOutcome::AcceptanceUnknown {
            error_code: "SES_ACCEPTANCE_UNKNOWN",
            detail_code: "SES_BULK_RESULTS_MISMATCH",
            bulk_status: None,
            diagnostics: none(),
        };
        for (body, expected) in [
            (
                r#"{"BulkEmailEntryResults":[{"Status":"SUCCESS","MessageId":"m-1"}]}"#,
                mismatch.clone(),
            ),
            (
                r#"{"BulkEmailEntryResults":[{"Status":"SUCCESS","MessageId":"1"},{"Status":"SUCCESS","MessageId":"2"},{"Status":"SUCCESS","MessageId":"3"}]}"#,
                mismatch.clone(),
            ),
            ("{}", mismatch.clone()),
            (r#"{"BulkEmailEntryResults":"SUCCESS"}"#, mismatch.clone()),
            ("not json", generic_unknown(none())),
        ] {
            let mock = Mock::start(vec![respond(200, &[], body)]).await;
            let (creds, base) = (creds(), mock.base());
            let entries = [entry("em_1"), entry("em_2")];
            let outcomes = send_bulk_email(&creds, at(&base), &bulk(&entries), NOW).await;
            assert_eq!(outcomes.len(), 2, "{body}");
            for outcome in &outcomes {
                assert_eq!(*outcome, expected, "{body}");
            }
            assert_eq!(mock.hits().await, (1, 1));
        }
    }

    #[tokio::test]
    async fn a_bulk_call_that_fails_is_never_sent_again() {
        let entries = [entry("em_1"), entry("em_2"), entry("em_3")];
        let creds = creds();

        let mock = Mock::start(vec![respond(
            503,
            &[],
            r#"{"message":"Service unavailable"}"#,
        )])
        .await;
        let base = mock.base();
        let outcomes = send_bulk_email(&creds, at(&base), &bulk(&entries), NOW).await;
        assert_all_unknown(&outcomes, 3);
        assert_eq!(mock.hits().await, (1, 1));

        let mock = Mock::start(vec![Reply::Drop]).await;
        let base = mock.base();
        let outcomes = send_bulk_email(&creds, at(&base), &bulk(&entries), NOW).await;
        assert_all_unknown(&outcomes, 3);
        assert_eq!(mock.hits().await, (1, 1));

        let mock = Mock::start(vec![Reply::Hang]).await;
        let base = mock.base();
        let wait = Duration::from_millis(250);
        let outcomes = send_bulk_email_within(&creds, at(&base), &bulk(&entries), NOW, wait).await;
        assert_all_unknown(&outcomes, 3);
        assert_eq!(mock.hits().await, (1, 1));

        // A refusal of the whole call sent nothing: each email is tried again as a SendEmail.
        let denied = json!({
            "__type": "AccessDeniedException",
            "Message": "User is not authorized to perform: ses:SendBulkEmail on resource: *"
        })
        .to_string();
        let mock = Mock::start(vec![respond(
            403,
            &[("x-amzn-requestid", "req-bulk")],
            &denied,
        )])
        .await;
        let base = mock.base();
        let outcomes = send_bulk_email(&creds, at(&base), &bulk(&entries), NOW).await;
        assert_eq!(outcomes.len(), 3);
        for outcome in &outcomes {
            match outcome {
                SesOutcome::DispatchDeferred {
                    error_code: "SES_BULK_REFUSED",
                    refusal,
                    requeue_at_ms,
                    diagnostics,
                } => {
                    assert_eq!(refusal, "AccessDeniedException");
                    assert!(
                        (NOW + 1_500..=NOW + 2_500 + 5_000).contains(requeue_at_ms),
                        "{requeue_at_ms}"
                    );
                    assert_eq!(diagnostics.aws_request_id.as_deref(), Some("req-bulk"));
                    assert_eq!(
                        diagnostics.denied_action.as_deref(),
                        Some("ses:SendBulkEmail")
                    );
                    assert_eq!(diagnostics.denied_resource.as_deref(), Some("*"));
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(mock.hits().await, (1, 1));
    }

    #[tokio::test]
    async fn the_account_is_read() {
        let account = json!({
            "SendingEnabled": true,
            "EnforcementStatus": "HEALTHY",
            "ProductionAccessEnabled": true,
            "SendQuota": {"Max24HourSend": 50_000.0, "MaxSendRate": 14.0, "SentLast24Hours": 120.0}
        })
        .to_string();
        let mock = Mock::start(vec![
            respond(200, &[], &account),
            respond(
                200,
                &[],
                r#"{"SendingEnabled":false,"SendQuota":{"Max24HourSend":-1,"MaxSendRate":1,"SentLast24Hours":0}}"#,
            ),
            respond(
                200,
                &[],
                r#"{"SendingEnabled":true,"SendQuota":{"Max24HourSend":200,"SentLast24Hours":0}}"#,
            ),
            respond(200, &[], r#"{"SendingEnabled":true}"#),
            respond(
                403,
                &[],
                r#"{"__type":"AccessDeniedException","Message":"no"}"#,
            ),
            respond(500, &[], ""),
        ])
        .await;
        let (creds, base) = (creds(), mock.base());
        assert_eq!(
            get_account(&creds, at(&base)).await.unwrap(),
            SesAccountInfo {
                sending_enabled: true,
                enforcement_status: Some("HEALTHY".to_owned()),
                production_access_enabled: true,
                max_24_hour_send: 50_000.0,
                max_send_rate: 14.0,
                sent_last_24_hours: 120.0,
            }
        );
        assert_eq!(
            get_account(&creds, at(&base)).await.unwrap(),
            SesAccountInfo {
                sending_enabled: false,
                enforcement_status: None,
                production_access_enabled: false,
                max_24_hour_send: -1.0,
                max_send_rate: 1.0,
                sent_last_24_hours: 0.0,
            }
        );
        for code in [
            "SES_SENDING_NOT_READY",
            "SES_SENDING_NOT_READY",
            "SES_UNAVAILABLE",
            "SES_UNAVAILABLE",
        ] {
            let failure = get_account(&creds, at(&base)).await.unwrap_err();
            assert_eq!(
                (failure.status, failure.code, failure.retryable),
                (StatusCode::SERVICE_UNAVAILABLE, code, true)
            );
        }
        mock.with(0, |seen| {
            assert!(
                seen.head.starts_with("GET /v2/email/account HTTP/1.1\r\n"),
                "{}",
                seen.head
            );
            assert!(seen.body.is_empty());
            assert!(
                seen.header("authorization")
                    .unwrap()
                    .contains("/us-east-1/ses/aws4_request")
            );
        });
        let nowhere = SesEndpoint::Aws { region: "nowhere" };
        let failure = get_account(&creds, nowhere).await.unwrap_err();
        assert_eq!(failure.code, "INTERNAL_ERROR");
    }
}
