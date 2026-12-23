//! The environment, validated once at start. Anything invalid stops the process.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::http::uri::{Authority, Uri};
use serde_json::Value;
use tokio_postgres::config::{Host, SslMode, SslNegotiation};
use tokio_rustls::rustls::pki_types::ServerName;

#[derive(Debug, PartialEq)]
pub struct Config {
    pub listen: SocketAddr,
    /// The TypeScript server's host and port.
    pub upstream: Authority,
    pub header_timeout: Duration,
    /// What this server needs to answer requests itself; without DATABASE_URL every request passes through.
    pub owned: Option<Owned>,
}

/// The names, defaults and limits of api/src/config.ts: both servers must be given the same values.
#[derive(Clone, Debug, PartialEq)]
pub struct Owned {
    pub connection: Connection,
    /// API_RATE_LIMIT_PER_MINUTE.
    pub rate_limit: i32,
    pub account_issuer: String,
    pub multi_tenant: bool,
    pub senders: bool,
    pub allowed_subjects: Vec<String>,
    /// NIGHTMAIL_RS_SENDS=self-hosted-simulated: this server answers the sends it owns (routes.rs).
    pub sends: bool,
    /// PUBLIC_URL normalized to its canonical origin (no trailing slash, default port stripped),
    /// or `None` when absent/empty/invalid (routes needing it pass through to TypeScript).
    pub public_url: Option<String>,
    /// SES_FEEDBACK_URL when set to a valid `http(s)://` URL of at most 2048 bytes.
    pub ses_feedback_url: Option<String>,
    /// True when SES_FEEDBACK_URL is set to a non-empty value outside that shape.
    pub ses_feedback_url_invalid: bool,
    /// ENABLE_LIVE_SES: `Some(false)` when absent or `"false"`, `Some(true)` for `"true"`, else `None`.
    pub live_enabled: Option<bool>,
    /// Whether both AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are non-empty (without AWS_RUNTIME_CREDENTIALS).
    pub aws_configured: bool,
    /// SHA-256 hex digest of `JSON.stringify([id, secret, sessionToken])` or `"null"` (raw secrets are never retained).
    /// `None` when AWS_RUNTIME_CREDENTIALS is set or an AWS variable is non-UTF-8.
    pub aws_fingerprint: Option<String>,
    /// DISPATCH_DAILY_HEADROOM_PERCENT as a decimal string in `0..=100` (default `"10"`), or `None` if empty/invalid.
    pub daily_headroom_percent: Option<String>,
    /// OAUTH_SCOPE_PREFIX: `"bane"` (default) or `"nightmail"`, or `None` if invalid.
    pub oauth_scope_prefix: Option<&'static str>,
    /// DASHBOARD_ANALYTICS == `"on"`.
    pub dashboard_analytics: bool,
    /// True when MAILGW_API_TOKEN is set and non-empty (`getCurrentIdentity` passes through).
    pub mailgw_enabled: bool,
    /// NIGHTMAIL_FLOWS == `"on"` (hosted only).
    pub flows: bool,
    /// True when NIGHTMAIL_BUILTIN_DOMAIN (or legacy alias) is set and non-empty.
    pub has_builtin_domain: bool,
    /// Hosted: `NIGHTMAIL_REGIONAL_SENDING` (or legacy alias): `Some(false)` when self-hosted,
    /// absent, or `"false"`; `Some(true)` when `"true"`; `None` when invalid/non-UTF-8.
    pub regional_sending: Option<bool>,
    /// True when hosted and `NIGHTMAIL_MX_INBOUND_REGION` (or legacy alias) is set and non-empty
    /// (or non-UTF-8), so inbound domain views pass through to TypeScript rather than guessing
    /// whether `mxInbound` credentials are active.
    pub has_mx_inbound_region: bool,
    /// Derived AES-256-GCM keys from `NIGHTMAIL_ROOT_SECRET` (and optional rotation/legacy key).
    /// `None` when absent, invalid, non-UTF-8, or conflicting; raw root secrets are never retained.
    pub webhook_keys: Option<crate::reads::webhook_crypto::WebhookKeys>,
    /// Validated `NIGHTMAIL_LINK_HOST` (hosted only, lowercase, disjoint site from installation origins).
    pub link_host: Option<String>,
    /// Validated `NIGHTMAIL_LINK_WARMUP` (`initial:full:days:workspacePercent`).
    pub link_warmup: Option<LinkWarmup>,
    /// Validated Cloudflare-for-SaaS own link hosts config (`NIGHTMAIL_LINK_SAAS_*`). Token is never retained.
    pub link_hosts: Option<LinkHosts>,
    /// True when any optional link/builtin env var is non-UTF-8 or cannot be verified against `api/src/config.ts`.
    pub r4_config_ambiguous: bool,
    /// Lowercase hostnames from `PREVIOUS_PUBLIC_URLS` (`https://` origins distinct from `PUBLIC_URL`).
    pub previous_public_hosts: Vec<String>,
    /// Validated `NIGHTMAIL_BUILTIN_DOMAIN` (hosted only, lowercase, non-overlapping with installation origins).
    pub builtin_domain: Option<String>,
    /// `NIGHTMAIL_BUILTIN_SEND_SCOPE` (`"anyone"` default, or `"members"`).
    pub builtin_scope: &'static str,
    /// `DEFAULT_SES_REGION` (`"us-east-1"` default), or `None` when invalid/non-UTF-8.
    pub default_ses_region: Option<String>,
    /// `NIGHTMAIL_HYGIENE_DNS`: `Some(false)` when `"off"`, `Some(multi_tenant)` when absent,
    /// `Some(true)` for a valid `https://` URL, or `None` when invalid/non-UTF-8 (raw URL not retained).
    pub hygiene_dns_enabled: Option<bool>,
    /// R6a Stripe Billing config (`STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`,
    /// `STRIPE_AUTOMATIC_TAX`, `STRIPE_API_BASE`), hosted only. `None` when absent/invalid.
    pub stripe: Option<StripeConfig>,
    /// R6a AWS static credentials (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional
    /// `AWS_SESSION_TOKEN`) when `AWS_RUNTIME_CREDENTIALS` is absent. `None` when unset.
    pub aws_credentials: Option<AwsCredentials>,
    /// `NIGHTMAIL_PLATFORM_AWS_ACCOUNT` (12 ASCII digits, excluding retired account).
    pub platform_aws_account: Option<String>,
    /// `NIGHTMAIL_CLAIM_FENCE == "on"` (legacy `BANE_` / `MX_` aliases).
    pub claim_fence: bool,
    /// R6a S3/R2 object storage (`S3_BUCKET`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`,
    /// optional `S3_REGION` defaulting to `us-east-1`, optional `S3_ENDPOINT`).
    pub s3: Option<S3Config>,
    /// `NIGHTMAIL_MAIL_BUCKET` (legacy `BANE_` / `MX_` aliases) for `r2:<name>` mail-object links.
    pub mail_bucket: Option<String>,
    /// `NIGHTMAIL_MAIL_STORE == "r2"` (legacy `BANE_` / `MX_` aliases; `api/src/worker.ts:324`).
    pub mail_store_r2: bool,
    /// `NIGHTMAIL_DOH_URL` (`"default"` -> Cloudflare DoH, or explicit `http(s)://` URL).
    /// `None` when unset so unconfigured instances defer DoH routes.
    pub doh_url: Option<String>,
    /// Optional fallback DoH URL (`NIGHTMAIL_DOH_FALLBACK_URL`, or `dns.google` when `doh_url` is default Cloudflare DoH).
    pub doh_fallback_url: Option<String>,
    /// Validated hosted `NIGHTMAIL_MX_INBOUND_REGION` when MX inbound auth env vars are present.
    pub mx_inbound_region: Option<String>,
    /// Validated hosted `NIGHTMAIL_RECEIVING_MX_HOST` when `NIGHTMAIL_RECEIVING_MX=on` and `mx_inbound_region` is active.
    pub receiving_mx_host: Option<String>,
    /// `NIGHTMAIL_RS_WEBHOOKS == "on"` opt-in for outbound SSRF-guarded webhook test routes.
    pub outbound_webhooks: bool,
    /// `NIGHTMAIL_RS_PUBLIC_IMAGE_IMPORT == "on"` opt-in for `POST /v1/template-assets/import`
    /// (matches Worker's `importPublicImage`; Node defaults to unavailable 503).
    pub public_image_import: bool,
    /// `NIGHTMAIL_RS_SNS == "on"` opt-in for AWS-signed public SNS ingress routes
    /// (`POST /v1/events/cloudformation` and self-hosted `POST /v1/events/ses`).
    pub sns_ingress: bool,
    /// `NIGHTMAIL_BYO_V2` (`api/src/config.ts:216,563`): `Some(false)` when self-hosted, absent,
    /// or `"false"`; `Some(true)` when hosted and `"true"`; `None` when invalid/non-UTF-8.
    pub byo_v2: Option<bool>,
    /// True when an optional R6a/R6b external-I/O env var is non-UTF-8 or fails validation.
    pub r6_config_ambiguous: bool,
    /// True when hosted MX inbound / receiving-MX env vars cannot be verified without full ring validation.
    pub r6_mx_config_ambiguous: bool,
    /// `NIGHTMAIL_RS_HOSTED_SENDS=off|shadow|on` (default `Off`). Strictly separate from `sends`.
    pub hosted_sends: HostedSendMode,
    /// Validated hosted live-sending settings (`Some` when `hosted_sends` is `Shadow` or `On`).
    pub hosted_send: Option<HostedSendConfig>,
    /// Validated loopback-only `NIGHTMAIL_BROWSER_CDP_URL` (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
    pub browser_cdp_url: Option<BrowserCdpUrl>,
    /// Optional JevF classifier settings (`JEVF_*`), redacted in `Debug`. `None` when `JEVF_API_KEY` is unset or invalid.
    pub jevf: Option<JevfConfig>,
    /// `JEV_MESSAGE_LIMIT_BYTES` (`api/src/config.ts:260`, default 65,536, range 4,096..=262,144).
    pub screen_message_limit_bytes: usize,
    /// `JEV_CAMPAIGN_LIMIT_BYTES` (`api/src/config.ts:261`, default 131,072, range 4,096..=262,144).
    pub screen_campaign_limit_bytes: usize,
    /// True when any optional R7 env var (`NIGHTMAIL_BROWSER_CDP_URL`, `JEVF_*`, `JEV_*_LIMIT_BYTES`) is invalid/non-UTF-8.
    pub r7_config_ambiguous: bool,
    /// `NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on` (default `false`). Requires `hosted_sends == On`.
    pub hosted_sends_extended: bool,
    /// `NIGHTMAIL_RS_DISPATCH=off|shadow|on` (default `Off`). Local SQLite WAL dispatch queue.
    pub dispatch_mode: DispatchMode,
    /// Validated bare-metal dispatch settings (`Some` when `dispatch_mode` is `Shadow` or `On`).
    pub dispatch: Option<DispatchConfig>,
}

/// Validated loopback-only headless-Chromium CDP HTTP endpoint (`NIGHTMAIL_BROWSER_CDP_URL`).
/// Only `http://127.0.0.1:<port>` and `http://[::1]:<port>` literals are accepted (no DNS lookup,
/// no zone identifiers, no userinfo, no path/query/fragment).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserCdpUrl {
    addr: SocketAddr,
    authority: String,
}

impl BrowserCdpUrl {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        if raw.len() > 256 || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return None;
        }
        let rest = raw.strip_prefix("http://")?;
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty()
            || authority.contains('/')
            || authority.contains('?')
            || authority.contains('#')
            || authority.contains('@')
            || authority.contains('%')
        {
            return None;
        }
        let addr: SocketAddr = authority.parse().ok()?;
        if addr.port() == 0
            || !matches!(
                addr.ip(),
                IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)
            )
        {
            return None;
        }
        Some(Self {
            addr,
            authority: addr.to_string(),
        })
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn authority(&self) -> &str {
        &self.authority
    }
}

/// Optional JevF classifier settings (`api/src/config.ts:256-270, 493-510`), with redacted `Debug`.
#[derive(Clone)]
pub struct JevfConfig {
    // Reserved for deferred R7b live JevF evaluation in testRules (covered by config tests).
    #[allow(dead_code)]
    api_key: Arc<str>,
    key_fingerprint: String,
    pub endpoint: String,
    pub model: String,
    pub secondary: Option<JevfSecondaryConfig>,
    pub deadline_ms: u64,
    pub screen_threshold: f64,
    pub max_concurrency: usize,
}

impl JevfConfig {
    #[allow(dead_code)]
    pub(crate) fn api_key(&self) -> &str {
        &self.api_key
    }
}

impl fmt::Debug for JevfConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JevfConfig")
            .field("api_key", &"[redacted]")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("secondary", &self.secondary)
            .field("deadline_ms", &self.deadline_ms)
            .field("screen_threshold", &self.screen_threshold)
            .field("max_concurrency", &self.max_concurrency)
            .finish()
    }
}

impl PartialEq for JevfConfig {
    fn eq(&self, other: &Self) -> bool {
        self.key_fingerprint == other.key_fingerprint
            && self.endpoint == other.endpoint
            && self.model == other.model
            && self.secondary == other.secondary
            && self.deadline_ms == other.deadline_ms
            && self.screen_threshold.to_bits() == other.screen_threshold.to_bits()
            && self.max_concurrency == other.max_concurrency
    }
}

/// `NIGHTMAIL_RS_HOSTED_SENDS`: live hosted screened direct/batch sends (`off` default).
/// Strictly independent of `NIGHTMAIL_RS_SENDS=self-hosted-simulated`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostedSendMode {
    #[default]
    Off,
    /// Dry-run parity comparison for authenticated edge `x-nightmail-shadow-send: 1` copies only.
    Shadow,
    /// Live hosted screened accept path for owned plain-text sends.
    On,
}

impl HostedSendMode {
    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }

    pub fn is_shadow(self) -> bool {
        matches!(self, Self::Shadow)
    }

    pub fn is_on(self) -> bool {
        matches!(self, Self::On)
    }
}

/// `NIGHTMAIL_RS_DISPATCH`: bare-metal SQLite WAL dispatch queue (`off` default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DispatchMode {
    #[default]
    Off,
    /// Zero Postgres writes and zero AWS SESv2 calls; reads due rows into local SQLite for metrics.
    Shadow,
    /// Live partition-leased dispatch for partitions whose `dispatch.owner` resolves to `rust`.
    On,
}

impl DispatchMode {
    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }

    #[allow(dead_code)]
    pub fn is_shadow(self) -> bool {
        matches!(self, Self::Shadow)
    }

    pub fn is_on(self) -> bool {
        matches!(self, Self::On)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Shadow => "shadow",
            Self::On => "on",
        }
    }
}

/// Blue/green container slot recorded in `dispatch_partition_leases.owner_slot` (`blue` default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DispatchSlot {
    #[default]
    Blue,
    Green,
}

impl DispatchSlot {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Green => "green",
        }
    }
}

/// AWS resource-name prefix (`api/src/core/resource-tags.ts` `TAG_PREFIX`: `nightmail` or `bane`).
/// Required when `NIGHTMAIL_RS_DISPATCH` is `shadow` or `on` so SES configuration sets match the
/// deployment's TypeScript bundle (`NIGHTMAIL_DISPATCH_TAG_PREFIX`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchTagPrefix {
    Nightmail,
    Bane,
}

impl DispatchTagPrefix {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nightmail => "nightmail",
            Self::Bane => "bane",
        }
    }
}

/// Validated settings for the local SQLite WAL dispatcher (`Some` only when `dispatch_mode != Off`).
/// Redacts `listen_postgres` in `Debug` so host/user/password never appear in logs.
#[derive(Clone)]
pub struct DispatchConfig {
    pub mode: DispatchMode,
    pub db_path: PathBuf,
    pub tag_prefix: DispatchTagPrefix,
    /// Optional explicit host identity (e.g. `dispatch-1`). When `None`, `DispatchRuntime`
    /// assigns a per-process `anon-<uuid4>` so unconfigured nodes never share a lease owner.
    pub node_id: Option<String>,
    pub slot: DispatchSlot,
    /// Direct session-mode Postgres config for `LISTEN bane_priority` (never port `6432`, and
    /// never inherits `statement_timeout`). `None` runs the puller in poll-only mode.
    pub listen_postgres: Option<tokio_postgres::Config>,
    /// Optional explicit canonical partition keys; empty enables Postgres discovery.
    pub partitions: Vec<String>,
    /// Optional canonical partition keys whose default `dispatch.owner` is `rust` when no active
    /// `runtime_overrides` row matches; empty defaults every partition to `worker`.
    pub rust_partitions: Vec<String>,
    pub pull_batch: usize,
    pub claim_batch: usize,
    pub concurrency: usize,
    pub read_conns: usize,
    pub lease_ttl_ms: u64,
    pub poll_active_ms: u64,
    pub poll_idle_ms: u64,
    pub rate_factor: f64,
    pub target_rate: Option<u32>,
    pub bulk_send: bool,
    pub customer_share_percent: f64,
    pub daily_headroom_percent: f64,
}

impl DispatchConfig {
    #[cfg(test)]
    pub(crate) fn default_for_test(db_path: PathBuf) -> Self {
        Self {
            mode: DispatchMode::On,
            db_path,
            tag_prefix: DispatchTagPrefix::Nightmail,
            node_id: Some("test-node".to_owned()),
            slot: DispatchSlot::Blue,
            listen_postgres: None,
            partitions: Vec::new(),
            rust_partitions: Vec::new(),
            pull_batch: 500,
            claim_batch: 32,
            concurrency: 64,
            read_conns: 2,
            lease_ttl_ms: 15_000,
            poll_active_ms: 250,
            poll_idle_ms: 2_000,
            rate_factor: 1.0,
            target_rate: None,
            bulk_send: false,
            customer_share_percent: 50.0,
            daily_headroom_percent: 10.0,
        }
    }
}

impl fmt::Debug for DispatchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchConfig")
            .field("mode", &self.mode)
            .field("db_path", &self.db_path)
            .field("tag_prefix", &self.tag_prefix)
            .field("node_id", &self.node_id)
            .field("slot", &self.slot)
            .field(
                "listen_postgres",
                &self.listen_postgres.as_ref().map(|_| "[configured]"),
            )
            .field("partitions", &self.partitions)
            .field("rust_partitions", &self.rust_partitions)
            .field("pull_batch", &self.pull_batch)
            .field("claim_batch", &self.claim_batch)
            .field("concurrency", &self.concurrency)
            .field("read_conns", &self.read_conns)
            .field("lease_ttl_ms", &self.lease_ttl_ms)
            .field("poll_active_ms", &self.poll_active_ms)
            .field("poll_idle_ms", &self.poll_idle_ms)
            .field("rate_factor", &self.rate_factor)
            .field("target_rate", &self.target_rate)
            .field("bulk_send", &self.bulk_send)
            .field("customer_share_percent", &self.customer_share_percent)
            .field("daily_headroom_percent", &self.daily_headroom_percent)
            .finish()
    }
}

impl PartialEq for DispatchConfig {
    fn eq(&self, other: &Self) -> bool {
        self.mode == other.mode
            && self.db_path == other.db_path
            && self.tag_prefix == other.tag_prefix
            && self.node_id == other.node_id
            && self.slot == other.slot
            && self.listen_postgres == other.listen_postgres
            && self.partitions == other.partitions
            && self.rust_partitions == other.rust_partitions
            && self.pull_batch == other.pull_batch
            && self.claim_batch == other.claim_batch
            && self.concurrency == other.concurrency
            && self.read_conns == other.read_conns
            && self.lease_ttl_ms == other.lease_ttl_ms
            && self.poll_active_ms == other.poll_active_ms
            && self.poll_idle_ms == other.poll_idle_ms
            && self.rate_factor.to_bits() == other.rate_factor.to_bits()
            && self.target_rate == other.target_rate
            && self.bulk_send == other.bulk_send
            && self.customer_share_percent.to_bits() == other.customer_share_percent.to_bits()
            && self.daily_headroom_percent.to_bits() == other.daily_headroom_percent.to_bits()
    }
}

impl Eq for DispatchConfig {}

/// `JEV_SCREEN_MODE` (`api/src/config.ts:255`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenMode {
    Reject,
    Flag,
}

/// Primary JevF classifier endpoint settings with redacted `Debug` and fingerprint equality.
#[derive(Clone)]
pub struct JevfEndpointConfig {
    api_key: Arc<str>,
    key_fingerprint: String,
    pub endpoint: String,
    pub model: String,
    pub threshold: f64,
    pub deadline_ms: u32,
    pub max_concurrency: u32,
}

impl JevfEndpointConfig {
    fn new(
        api_key: String,
        endpoint: String,
        model: String,
        threshold: f64,
        deadline_ms: u32,
        max_concurrency: u32,
    ) -> Self {
        let key_fingerprint = crate::auth::digest(&api_key);
        Self {
            api_key: Arc::from(api_key),
            key_fingerprint,
            endpoint,
            model,
            threshold,
            deadline_ms,
            max_concurrency,
        }
    }

    pub(crate) fn api_key(&self) -> &str {
        &self.api_key
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        api_key: &str,
        endpoint: &str,
        model: &str,
        threshold: f64,
        deadline_ms: u32,
    ) -> Self {
        Self::new(
            api_key.to_owned(),
            endpoint.to_owned(),
            model.to_owned(),
            threshold,
            deadline_ms,
            8,
        )
    }
}

impl fmt::Debug for JevfEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JevfEndpointConfig")
            .field("api_key", &"[redacted]")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("threshold", &self.threshold)
            .field("deadline_ms", &self.deadline_ms)
            .field("max_concurrency", &self.max_concurrency)
            .finish()
    }
}

impl PartialEq for JevfEndpointConfig {
    fn eq(&self, other: &Self) -> bool {
        self.key_fingerprint == other.key_fingerprint
            && self.endpoint == other.endpoint
            && self.model == other.model
            && self.threshold.to_bits() == other.threshold.to_bits()
            && self.deadline_ms == other.deadline_ms
            && self.max_concurrency == other.max_concurrency
    }
}

/// Optional failover JevF classifier endpoint (`JEVF_SECONDARY_*`) with redacted `Debug`.
#[derive(Clone)]
pub struct JevfSecondaryConfig {
    api_key: Arc<str>,
    key_fingerprint: String,
    pub endpoint: String,
    pub model: String,
}

impl JevfSecondaryConfig {
    fn new(api_key: String, endpoint: String, model: String) -> Self {
        let key_fingerprint = crate::auth::digest(&api_key);
        Self {
            api_key: Arc::from(api_key),
            key_fingerprint,
            endpoint,
            model,
        }
    }

    pub(crate) fn api_key(&self) -> &str {
        &self.api_key
    }

    #[cfg(test)]
    pub(crate) fn for_test(api_key: &str, endpoint: &str, model: &str) -> Self {
        Self::new(api_key.to_owned(), endpoint.to_owned(), model.to_owned())
    }
}

impl fmt::Debug for JevfSecondaryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JevfSecondaryConfig")
            .field("api_key", &"[redacted]")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .finish()
    }
}

impl PartialEq for JevfSecondaryConfig {
    fn eq(&self, other: &Self) -> bool {
        self.key_fingerprint == other.key_fingerprint
            && self.endpoint == other.endpoint
            && self.model == other.model
    }
}

/// `api/src/config.ts Config['screen']`.
#[derive(Clone, Debug, PartialEq)]
pub struct ScreenConfig {
    pub mode: ScreenMode,
    pub jevf: JevfEndpointConfig,
    pub secondary: Option<JevfSecondaryConfig>,
}

/// `api/src/config.ts Config['screenLimits']`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScreenLimits {
    pub message_bytes: usize,
    pub campaign_bytes: usize,
}

impl Default for ScreenLimits {
    fn default() -> Self {
        Self {
            message_bytes: 65_536,
            campaign_bytes: 131_072,
        }
    }
}

/// Validated hosted live-sending settings, populated only when `NIGHTMAIL_RS_HOSTED_SENDS` is `shadow` or `on`.
#[derive(Clone, Debug, PartialEq)]
pub struct HostedSendConfig {
    pub screen: ScreenConfig,
    pub screen_limits: ScreenLimits,
    /// `MULTI_TENANT=true && NIGHTMAIL_HOSTED_SCREEN=true` (required true to activate R8a).
    pub hosted_screen: bool,
    /// `MULTI_TENANT=true && NIGHTMAIL_REGIONAL_SENDING=true && NIGHTMAIL_TRUSTED_POOL=true`.
    pub trusted_pool: bool,
    /// `MULTI_TENANT=true && (NIGHTMAIL_REQUIRE_DMARC_FOR_BULK ?? ENABLE_LIVE_SES) == 'true'`.
    pub require_dmarc_for_bulk: bool,
    /// Validated `NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE` (`ws_<32 lower hex>`), if configured.
    pub platform_domain_workspace: Option<String>,
    /// True when `OPERATOR_SLACK_WEBHOOK_URL` is a valid Slack webhook URL (secret not retained).
    pub operator_slack_configured: bool,
    /// `NIGHTMAIL_RS_SHADOW_JEVF=on`: optionally sample JevF calls in `shadow` mode without mutating live breaker/cache.
    pub shadow_jevf: bool,
    /// True when `NIGHTMAIL_RAMP` is present in the environment (tuned readiness lines are not yet parsed in Rust).
    pub has_ramp_lines: bool,
}
/// Static AWS credentials with redacted `Debug` and SHA-256 fingerprint equality.
#[derive(Clone)]
pub struct AwsCredentials {
    access_key_id: Arc<str>,
    secret_access_key: Arc<str>,
    session_token: Option<Arc<str>>,
    fingerprint: String,
}

impl AwsCredentials {
    fn new(
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
    ) -> Self {
        let payload =
            serde_json::to_string(&(&access_key_id, &secret_access_key, session_token.as_deref()))
                .unwrap_or_default();
        let fingerprint = crate::auth::digest(&payload);
        Self {
            access_key_id: Arc::from(access_key_id),
            secret_access_key: Arc::from(secret_access_key),
            session_token: session_token.map(Arc::from),
            fingerprint,
        }
    }

    pub(crate) fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    pub(crate) fn secret_access_key(&self) -> &str {
        &self.secret_access_key
    }

    pub(crate) fn session_token(&self) -> Option<&str> {
        self.session_token.as_deref()
    }
}

impl fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &"[redacted]")
            .field("secret_access_key", &"[redacted]")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

impl PartialEq for AwsCredentials {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}

impl Eq for AwsCredentials {}

/// `api/src/config.ts` `billing.stripe` (webhook secret is validated at load and not retained).
#[derive(Clone)]
pub struct StripeConfig {
    secret_key: Arc<str>,
    key_fingerprint: String,
    pub automatic_tax: bool,
    pub api_base: String,
    pub credit_product: &'static str,
    pub tax_code: &'static str,
}

impl StripeConfig {
    pub(crate) fn secret_key(&self) -> &str {
        &self.secret_key
    }

    pub(crate) fn is_live(&self) -> bool {
        self.secret_key.starts_with("sk_live_") || self.secret_key.starts_with("rk_live_")
    }
}

impl fmt::Debug for StripeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StripeConfig")
            .field("secret_key", &"[redacted]")
            .field("live", &self.is_live())
            .field("automatic_tax", &self.automatic_tax)
            .field("api_base", &self.api_base)
            .finish()
    }
}

impl PartialEq for StripeConfig {
    fn eq(&self, other: &Self) -> bool {
        self.key_fingerprint == other.key_fingerprint
            && self.automatic_tax == other.automatic_tax
            && self.api_base == other.api_base
    }
}

impl Eq for StripeConfig {}

/// `api/src/adapters/storage.ts s3Storage` settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3Config {
    pub bucket: String,
    pub region: String,
    /// When `Some`, path-style requests are used (`forcePathStyle: Boolean(env.S3_ENDPOINT)`).
    pub endpoint: Option<String>,
    pub credentials: AwsCredentials,
}

/// `api/src/domains/link-domains.ts LinkWarmup`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkWarmup {
    pub initial: u32,
    pub full: u32,
    pub days: u32,
    pub workspace_percent: u32,
}

/// `api/src/config.ts Config['linkHosts']` without the SaaS API token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkHosts {
    pub target: String,
    /// Hosted: explicit allowlist of workspace IDs (empty means none). Self-hosted: `None` (all).
    pub workspaces: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Connection {
    /// TLS (SslMode::Require, always verified) or none (SslMode::Disable): never anything in between.
    pub postgres: tokio_postgres::Config,
    pub pool: usize,
    pub statements: Statements,
    /// NIGHTMAIL_DB_IDLE_MS: how long an idle connection is kept, node-postgres's idleTimeoutMillis (30 s,
    /// api/src/adapters/node.ts).
    pub idle: Duration,
    /// NIGHTMAIL_DB_LIFETIME_MS: how long a connection is used at most from its start (30 minutes). node-postgres keeps one
    /// for as long as it works.
    pub lifetime: Duration,
}

/// NIGHTMAIL_DB_STATEMENTS: how the request statements are sent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Statements {
    /// "unnamed", the default and the production choice, through PgBouncer: parse, bind and execute in one round trip,
    /// nothing named.
    Unnamed,
    /// "prepared", a comparison mode for direct connections (port 5432): each request statement is prepared once per
    /// connection with its declared types and executed by name from then on.
    Prepared,
}

/// The variable that was refused. Its value is never logged.
#[derive(Debug, PartialEq)]
pub struct Invalid(pub &'static str);

impl Config {
    pub fn load(env: impl Fn(&str) -> Option<OsString>) -> Result<Self, Invalid> {
        let read = |name, default| read(&env, name, default);
        let host: IpAddr = read("HOST", "127.0.0.1")?
            .parse()
            .map_err(|_| Invalid("HOST"))?;
        // The origin's TLS terminator and Node upstream live on the same host.
        if !host.is_loopback() {
            return Err(Invalid("HOST"));
        }
        let port: u16 = read("PORT", "8788")?.parse().map_err(|_| Invalid("PORT"))?;
        let upstream =
            origin(&read("NIGHTMAIL_TS_UPSTREAM", "")?).ok_or(Invalid("NIGHTMAIL_TS_UPSTREAM"))?;
        // Above the API's longest waits: a 30 s long poll (GET /v1/inbound/events, GET /v1/inboxes/{id}/messages) and
        // receiving setup's 100 s of AWS calls (api/src/mailbox/setup.ts).
        let header_timeout: u32 = read("NIGHTMAIL_UPSTREAM_HEADER_TIMEOUT_MS", "130000")?
            .parse()
            .ok()
            .filter(|ms| *ms > 0)
            .ok_or(Invalid("NIGHTMAIL_UPSTREAM_HEADER_TIMEOUT_MS"))?;
        Ok(Self {
            listen: SocketAddr::new(host, port),
            upstream,
            header_timeout: Duration::from_millis(header_timeout.into()),
            owned: owned(&env)?,
        })
    }
}

impl Connection {
    /// Nothing without DATABASE_URL.
    pub fn load(env: impl Fn(&str) -> Option<OsString>) -> Result<Option<Self>, Invalid> {
        let mut connection = Self::load_unbounded(env)?;
        if let Some(connection) = connection.as_mut() {
            apply_statement_timeout(&mut connection.postgres, crate::db::READ_STATEMENT_TIMEOUT);
        }
        Ok(connection)
    }

    fn load_unbounded(env: impl Fn(&str) -> Option<OsString>) -> Result<Option<Self>, Invalid> {
        let pool = read(&env, "NIGHTMAIL_DB_POOL", "4")?
            .parse()
            .ok()
            .filter(|size| (1..=32).contains(size))
            .ok_or(Invalid("NIGHTMAIL_DB_POOL"))?;
        let millis = |name, default| {
            read(&env, name, default)?
                .parse::<u32>()
                .ok()
                .filter(|ms| *ms >= 1000)
                .map(|ms| Duration::from_millis(ms.into()))
                .ok_or(Invalid(name))
        };
        let idle = millis("NIGHTMAIL_DB_IDLE_MS", "30000")?;
        let lifetime = millis("NIGHTMAIL_DB_LIFETIME_MS", "1800000")?;
        let statements = match read(&env, "NIGHTMAIL_DB_STATEMENTS", "unnamed")?.as_str() {
            "unnamed" => Statements::Unnamed,
            "prepared" => Statements::Prepared,
            _ => return Err(Invalid("NIGHTMAIL_DB_STATEMENTS")),
        };
        if env("DATABASE_URL").is_none() {
            return Ok(None);
        }
        let url = read(&env, "DATABASE_URL", "")?;
        let postgres = postgres(&url).ok_or(Invalid("DATABASE_URL"))?;
        // A named statement behind a transaction pooler that does not track them can be bound on a server connection where
        // another client gave a different statement the same name. 6432 is the pooler's port (PgBouncer's, and PlanetScale's).
        if statements == Statements::Prepared && postgres.get_ports().contains(&6432) {
            return Err(Invalid("NIGHTMAIL_DB_STATEMENTS"));
        }
        Ok(Some(Self {
            postgres,
            pool,
            statements,
            idle,
            lifetime,
        }))
    }
}

/// NIGHTMAIL_MAX_CONNECTIONS: client connections served at once, 1,024 unless set (1 to 65,536). Each can hold one more
/// descriptor to the upstream, so the process needs about twice as many file descriptors, plus the pool's.
pub fn max_connections(env: impl Fn(&str) -> Option<OsString>) -> Result<usize, Invalid> {
    read(&env, "NIGHTMAIL_MAX_CONNECTIONS", "1024")?
        .parse()
        .ok()
        .filter(|cap| (1..=65_536).contains(cap))
        .ok_or(Invalid("NIGHTMAIL_MAX_CONNECTIONS"))
}

fn read(
    env: impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    default: &str,
) -> Result<String, Invalid> {
    match env(name) {
        None => Ok(default.to_owned()),
        Some(value) => value.into_string().map_err(|_| Invalid(name)),
    }
}

fn owned(env: impl Fn(&str) -> Option<OsString>) -> Result<Option<Owned>, Invalid> {
    let rate_limit = read(&env, "API_RATE_LIMIT_PER_MINUTE", "1200")?
        .parse()
        .ok()
        .filter(|limit| (60..=100_000).contains(limit))
        .ok_or(Invalid("API_RATE_LIMIT_PER_MINUTE"))?;
    let issuer = read(&env, "ACCOUNT_ISSUER", "")?;
    let account_issuer = match issuer.trim() {
        // Empty means unset, as in config.ts.
        "" if issuer.is_empty() => "https://account.anoma.ly".to_owned(),
        issuer if https(issuer) => issuer.to_owned(),
        _ => return Err(Invalid("ACCOUNT_ISSUER")),
    };
    let multi_tenant = match read(&env, "MULTI_TENANT", "false")?.as_str() {
        "true" => true,
        "false" => false,
        _ => return Err(Invalid("MULTI_TENANT")),
    };
    let senders = match read(&env, "NIGHTMAIL_SENDERS", "off")?.as_str() {
        "on" => multi_tenant,
        "off" => false,
        _ => return Err(Invalid("NIGHTMAIL_SENDERS")),
    };
    let mut allowed_subjects: Vec<String> = Vec::new();
    for subject in read(&env, "AUTH_ALLOWED_SUBJECTS", "")?.split(',') {
        let subject = subject.trim();
        if !subject.is_empty() && !allowed_subjects.iter().any(|known| known == subject) {
            allowed_subjects.push(subject.to_owned());
        }
    }
    let mut connection = Connection::load_unbounded(&env)?;
    let sends = sends(&env, connection.is_some())?;
    let hosted_sends = parse_hosted_send_mode(&env)?;
    let dispatch_mode = parse_dispatch_mode(&env)?;
    // Set NIGHTMAIL_DISPATCH_DIRECT_DATABASE_URL explicitly in production so LISTEN does not inherit any statement_timeout from DATABASE_URL.
    let fallback_listen = connection
        .as_ref()
        .and_then(|c| (!c.postgres.get_ports().contains(&6432)).then(|| c.postgres.clone()));
    if let Some(connection) = connection.as_mut() {
        let timeout = if sends || hosted_sends.is_enabled() || dispatch_mode.is_enabled() {
            crate::db::SEND_STATEMENT_TIMEOUT
        } else {
            crate::db::READ_STATEMENT_TIMEOUT
        };
        apply_statement_timeout(&mut connection.postgres, timeout);
    }
    let public_url = soft_text(&env, "PUBLIC_URL").and_then(|value| parse_public_url(&value));
    let (ses_feedback_url, ses_feedback_url_invalid) = match env("SES_FEEDBACK_URL") {
        None => (None, false),
        Some(raw) => match raw.into_string() {
            Ok(value) if value.is_empty() => (None, false),
            Ok(value) if is_http_url(&value, 2048) => (Some(value), false),
            _ => (None, true),
        },
    };
    let live_enabled = match env("ENABLE_LIVE_SES") {
        None => Some(false),
        Some(raw) => match raw.to_str() {
            Some("false") => Some(false),
            Some("true") => Some(true),
            _ => None,
        },
    };
    let (aws_configured, aws_fingerprint, aws_credentials) = aws_settings(&env);
    let daily_headroom_percent = match env("DISPATCH_DAILY_HEADROOM_PERCENT") {
        None => Some("10".to_owned()),
        Some(raw) => raw.to_str().and_then(parse_headroom_percent),
    };
    let oauth_scope_prefix = match env("OAUTH_SCOPE_PREFIX") {
        None => Some("bane"),
        Some(raw) => match raw.to_str() {
            Some("bane") => Some("bane"),
            Some("nightmail") => Some("nightmail"),
            _ => None,
        },
    };
    let dashboard_analytics = soft_text(&env, "DASHBOARD_ANALYTICS").as_deref() == Some("on");
    let mailgw_enabled = env("MAILGW_API_TOKEN").is_some_and(|value| !value.is_empty());
    let flows = multi_tenant
        && first_env(&env, &["NIGHTMAIL_FLOWS", "BANE_FLOWS", "MX_FLOWS"]).as_deref() == Some("on");
    let has_builtin_domain = first_env(
        &env,
        &[
            "NIGHTMAIL_BUILTIN_DOMAIN",
            "BANE_BUILTIN_DOMAIN",
            "MX_BUILTIN_DOMAIN",
        ],
    )
    .is_some_and(|value| !value.is_empty());
    let regional_sending = if !multi_tenant {
        Some(false)
    } else {
        match [
            "NIGHTMAIL_REGIONAL_SENDING",
            "BANE_REGIONAL_SENDING",
            "MX_REGIONAL_SENDING",
        ]
        .into_iter()
        .find_map(&env)
        {
            None => Some(false),
            Some(raw) => match raw.to_str() {
                Some("false") => Some(false),
                Some("true") => Some(true),
                _ => None,
            },
        }
    };
    let has_mx_inbound_region = multi_tenant
        && [
            "NIGHTMAIL_MX_INBOUND_REGION",
            "BANE_MX_INBOUND_REGION",
            "MX_MX_INBOUND_REGION",
        ]
        .into_iter()
        .find_map(&env)
        .is_some_and(|raw| !raw.is_empty());
    let webhook_keys = load_webhook_keys(&env);
    let (
        previous_public_hosts,
        link_host,
        link_warmup,
        link_hosts,
        builtin_domain,
        builtin_scope,
        r4_config_ambiguous,
    ) = load_link_and_builtin(&env, multi_tenant, public_url.as_deref());
    let default_ses_region = match env("DEFAULT_SES_REGION") {
        None => Some("us-east-1".to_owned()),
        Some(raw) => raw
            .to_str()
            .filter(|s| crate::writes::is_region_name(s))
            .map(str::to_owned),
    };
    let hygiene_dns_enabled = match env("NIGHTMAIL_HYGIENE_DNS") {
        None => Some(multi_tenant),
        Some(raw) => match raw.to_str() {
            Some("off") => Some(false),
            Some(url) => url
                .strip_prefix("https://")
                .filter(|rest| {
                    !rest.is_empty()
                        && !rest.starts_with('/')
                        && url.len() <= 2048
                        && url.bytes().all(|b| (0x21..=0x7e).contains(&b))
                })
                .map(|_| true),
            None => None,
        },
    };
    let r6 = load_r6_config(&env, multi_tenant, public_url.as_deref());
    let hosted_send = load_hosted_send_config(
        &env,
        hosted_sends,
        sends,
        connection.is_some(),
        multi_tenant,
        live_enabled,
        public_url.as_deref(),
        aws_credentials.is_some(),
        regional_sending,
    )?;
    let r7 = load_r7_config(&env);
    let hosted_sends_extended = parse_hosted_send_extended(&env, hosted_sends)?;
    let dispatch = load_dispatch_config(
        &env,
        dispatch_mode,
        sends,
        connection.is_some(),
        multi_tenant,
        live_enabled,
        aws_credentials.is_some(),
        r6.platform_aws_account.is_some(),
        daily_headroom_percent.as_deref(),
        fallback_listen,
    )?;
    Ok(connection.map(|connection| Owned {
        connection,
        rate_limit,
        account_issuer,
        multi_tenant,
        senders,
        allowed_subjects,
        sends,
        public_url,
        ses_feedback_url,
        ses_feedback_url_invalid,
        live_enabled,
        aws_configured,
        aws_fingerprint,
        daily_headroom_percent,
        oauth_scope_prefix,
        dashboard_analytics,
        mailgw_enabled,
        flows,
        has_builtin_domain,
        regional_sending,
        has_mx_inbound_region,
        webhook_keys,
        link_host,
        link_warmup,
        link_hosts,
        r4_config_ambiguous,
        previous_public_hosts,
        builtin_domain,
        builtin_scope,
        default_ses_region,
        hygiene_dns_enabled,
        stripe: r6.stripe,
        aws_credentials,
        platform_aws_account: r6.platform_aws_account,
        claim_fence: r6.claim_fence,
        s3: r6.s3,
        mail_bucket: r6.mail_bucket,
        mail_store_r2: r6.mail_store_r2,
        doh_url: r6.doh_url,
        doh_fallback_url: r6.doh_fallback_url,
        mx_inbound_region: r6.mx_inbound_region,
        receiving_mx_host: r6.receiving_mx_host,
        outbound_webhooks: r6.outbound_webhooks,
        public_image_import: r6.public_image_import,
        sns_ingress: r6.sns_ingress,
        byo_v2: r6.byo_v2,
        r6_config_ambiguous: r6.ambiguous,
        r6_mx_config_ambiguous: r6.mx_ambiguous,
        hosted_sends,
        hosted_send,
        browser_cdp_url: r7.browser_cdp_url,
        jevf: r7.jevf,
        screen_message_limit_bytes: r7.screen_message_limit_bytes,
        screen_campaign_limit_bytes: r7.screen_campaign_limit_bytes,
        r7_config_ambiguous: r7.ambiguous,
        hosted_sends_extended,
        dispatch_mode,
        dispatch,
    }))
}

/// Extracts the lowercase hostname (without scheme, port, or path) from a canonical `PUBLIC_URL`.
pub(crate) fn origin_hostname(origin: &str) -> Option<&str> {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))?;
    Some(rest.split_once(':').map_or(rest, |(host, _)| host))
}

fn first_raw_env(
    env: &impl Fn(&str) -> Option<OsString>,
    names: &[&str],
) -> Result<Option<String>, ()> {
    for name in names {
        if let Some(raw) = env(name) {
            return raw.into_string().map(Some).map_err(|_| ());
        }
    }
    Ok(None)
}

fn load_webhook_keys(
    env: &impl Fn(&str) -> Option<OsString>,
) -> Option<crate::reads::webhook_crypto::WebhookKeys> {
    use crate::reads::webhook_crypto::{
        WebhookKeys, decode_hex_key, derive_domain_connect_return_key, derive_hkdf,
        derive_mail_object_key, derive_preview_image_key, derive_protocol_password_key,
    };
    let root = first_raw_env(
        env,
        &[
            "NIGHTMAIL_ROOT_SECRET",
            "BANE_ROOT_SECRET",
            "MX_ROOT_SECRET",
        ],
    )
    .ok()??;
    if root.encode_utf16().count() < 32 {
        return None;
    }
    let prev_root = first_raw_env(
        env,
        &[
            "PREVIOUS_NIGHTMAIL_ROOT_SECRET",
            "PREVIOUS_BANE_ROOT_SECRET",
        ],
    )
    .ok()?
    .filter(|v| !v.is_empty());
    let legacy_enc = first_raw_env(env, &["ENCRYPTION_KEY"])
        .ok()?
        .filter(|v| !v.is_empty());
    if prev_root.is_some() && legacy_enc.is_some() {
        return None;
    }
    let current = derive_hkdf(root.as_bytes())?;
    let previous = if let Some(prev) = prev_root {
        if prev.encode_utf16().count() < 32 {
            return None;
        }
        Some(derive_hkdf(prev.as_bytes())?)
    } else if let Some(hex) = legacy_enc {
        Some(decode_hex_key(&hex)?)
    } else {
        None
    };
    let proto = derive_protocol_password_key(root.as_bytes())?;
    let mail_obj = derive_mail_object_key(root.as_bytes())?;
    let preview_img = derive_preview_image_key(root.as_bytes())?;
    let dc_return = derive_domain_connect_return_key(root.as_bytes())?;
    WebhookKeys::from_raw(current, previous).map(|keys| {
        keys.with_protocol_password(proto)
            .with_mail_object(mail_obj)
            .with_preview_image(preview_img)
            .with_domain_connect_return(dc_return)
    })
}

fn is_domain_name(value: &str, max_len: usize) -> bool {
    if value.is_empty() || value.len() > max_len {
        return false;
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let Some((tld, rest)) = labels.split_last() else {
        return false;
    };
    if !(2..=63).contains(&tld.len()) || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    rest.iter().all(|label| {
        let b = label.as_bytes();
        (1..=63).contains(&b.len())
            && b[0].is_ascii_alphanumeric()
            && !b[0].is_ascii_uppercase()
            && b[b.len() - 1].is_ascii_alphanumeric()
            && !b[b.len() - 1].is_ascii_uppercase()
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
    })
}

fn site_tail(host: &str) -> &str {
    let mut dots = host.rmatch_indices('.');
    let _ = dots.next();
    match dots.next() {
        Some((idx, _)) => &host[idx + 1..],
        None => host,
    }
}

fn domains_overlap(a: &str, b: &str) -> bool {
    a == b
        || (a.len() > b.len() && a.ends_with(b) && a.as_bytes()[a.len() - b.len() - 1] == b'.')
        || (b.len() > a.len() && b.ends_with(a) && b.as_bytes()[b.len() - a.len() - 1] == b'.')
}

#[allow(clippy::type_complexity)]
fn load_link_and_builtin(
    env: &impl Fn(&str) -> Option<OsString>,
    multi_tenant: bool,
    public_url: Option<&str>,
) -> (
    Vec<String>,
    Option<String>,
    Option<LinkWarmup>,
    Option<LinkHosts>,
    Option<String>,
    &'static str,
    bool,
) {
    let mut ambiguous = false;
    let mut prev_hosts = Vec::new();
    match first_raw_env(env, &["PREVIOUS_PUBLIC_URLS"]) {
        Err(()) => ambiguous = true,
        Ok(Some(raw)) if !raw.is_empty() => {
            for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let Some(origin) = parse_public_url(item) else {
                    ambiguous = true;
                    break;
                };
                if !origin.starts_with("https://") || public_url == Some(origin.as_str()) {
                    ambiguous = true;
                    break;
                }
                if let Some(host) = origin_hostname(&origin)
                    && !prev_hosts.iter().any(|h: &String| h == host)
                {
                    prev_hosts.push(host.to_owned());
                }
            }
        }
        Ok(_) => {}
    }

    let mut origin_hosts: Vec<&str> = Vec::new();
    if let Some(url) = public_url
        && let Some(h) = origin_hostname(url)
    {
        origin_hosts.push(h);
    }
    for h in &prev_hosts {
        origin_hosts.push(h.as_str());
    }

    let link_host = match first_raw_env(
        env,
        &["NIGHTMAIL_LINK_HOST", "BANE_LINK_HOST", "MX_LINK_HOST"],
    ) {
        Err(()) => {
            ambiguous = true;
            None
        }
        Ok(Some(raw)) if multi_tenant && !raw.is_empty() => {
            let trimmed = raw.trim().to_ascii_lowercase();
            if is_domain_name(&trimmed, 240)
                && !origin_hosts
                    .iter()
                    .any(|oh| site_tail(oh) == site_tail(&trimmed))
            {
                Some(trimmed)
            } else {
                None
            }
        }
        Ok(_) => None,
    };

    let link_warmup = match first_raw_env(
        env,
        &[
            "NIGHTMAIL_LINK_WARMUP",
            "BANE_LINK_WARMUP",
            "MX_LINK_WARMUP",
        ],
    ) {
        Err(()) => {
            ambiguous = true;
            None
        }
        Ok(Some(raw)) if !raw.is_empty() => parse_link_warmup(&raw),
        Ok(_) => None,
    };

    let link_hosts = match load_link_hosts(env, multi_tenant) {
        Ok(v) => v,
        Err(()) => {
            ambiguous = true;
            None
        }
    };

    let (builtin_domain, builtin_scope) = match load_builtin(env, multi_tenant, &origin_hosts) {
        Ok(v) => v,
        Err(()) => {
            ambiguous = true;
            (None, "members")
        }
    };

    (
        prev_hosts,
        link_host,
        link_warmup,
        link_hosts,
        builtin_domain,
        builtin_scope,
        ambiguous,
    )
}

fn parse_link_warmup(raw: &str) -> Option<LinkWarmup> {
    let mut parts = raw.split(':');
    let a = parts.next()?;
    let b = parts.next()?;
    let c = parts.next()?;
    let d = parts.next()?;
    if parts.next().is_some()
        || [a, b, c, d]
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|ch| ch.is_ascii_digit()))
    {
        return None;
    }
    let initial: u32 = a.parse().ok()?;
    let full: u32 = b.parse().ok()?;
    let days: u32 = c.parse().ok()?;
    let workspace_percent: u32 = d.parse().ok()?;
    if initial > 0
        && full >= initial
        && full <= i32::MAX as u32
        && (2..=366).contains(&days)
        && (1..=100).contains(&workspace_percent)
    {
        Some(LinkWarmup {
            initial,
            full,
            days,
            workspace_percent,
        })
    } else {
        None
    }
}

fn load_link_hosts(
    env: &impl Fn(&str) -> Option<OsString>,
    multi_tenant: bool,
) -> Result<Option<LinkHosts>, ()> {
    let zone = first_raw_env(
        env,
        &[
            "NIGHTMAIL_LINK_SAAS_ZONE_ID",
            "BANE_LINK_SAAS_ZONE_ID",
            "MX_LINK_SAAS_ZONE_ID",
        ],
    )?
    .filter(|v| !v.is_empty());
    let token = first_raw_env(
        env,
        &[
            "NIGHTMAIL_LINK_SAAS_TOKEN",
            "BANE_LINK_SAAS_TOKEN",
            "MX_LINK_SAAS_TOKEN",
        ],
    )?
    .filter(|v| !v.is_empty());
    let target = first_raw_env(
        env,
        &[
            "NIGHTMAIL_LINK_SAAS_TARGET",
            "BANE_LINK_SAAS_TARGET",
            "MX_LINK_SAAS_TARGET",
        ],
    )?
    .filter(|v| !v.is_empty());
    let workspaces_raw = first_raw_env(
        env,
        &[
            "NIGHTMAIL_LINK_HOST_WORKSPACES",
            "BANE_LINK_HOST_WORKSPACES",
            "MX_LINK_HOST_WORKSPACES",
        ],
    )?
    .filter(|v| !v.is_empty());

    let zone_valid = match &zone {
        None => None,
        Some(z) => {
            let t = z.trim();
            if t.len() == 32 && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                Some(t)
            } else {
                return Ok(None);
            }
        }
    };
    let token_valid = match &token {
        None => false,
        Some(t) => {
            if (20..=500).contains(&t.len())
                && t.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
                })
            {
                true
            } else {
                return Ok(None);
            }
        }
    };
    let target_valid = match &target {
        None => multi_tenant.then(|| "cname.nightmailedge.com".to_owned()),
        Some(t) => {
            let lower = t.trim().to_ascii_lowercase();
            if is_domain_name(&lower, 240) {
                Some(lower)
            } else {
                return Ok(None);
            }
        }
    };
    let workspaces = match &workspaces_raw {
        None => multi_tenant.then(Vec::new),
        Some(raw) => {
            let mut list = Vec::new();
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            for item in trimmed.split(',') {
                let id = item.trim();
                let Some(hex) = id.strip_prefix("ws_") else {
                    return Ok(None);
                };
                if hex.len() != 32 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Ok(None);
                }
                if !list.iter().any(|existing: &String| existing == id) {
                    list.push(id.to_owned());
                }
            }
            multi_tenant.then_some(list)
        }
    };
    match (zone_valid, token_valid, target_valid) {
        (Some(_), true, Some(target)) => Ok(Some(LinkHosts { target, workspaces })),
        _ => Ok(None),
    }
}

fn load_builtin(
    env: &impl Fn(&str) -> Option<OsString>,
    multi_tenant: bool,
    origin_hosts: &[&str],
) -> Result<(Option<String>, &'static str), ()> {
    let raw_domain = first_raw_env(
        env,
        &[
            "NIGHTMAIL_BUILTIN_DOMAIN",
            "BANE_BUILTIN_DOMAIN",
            "MX_BUILTIN_DOMAIN",
        ],
    )?
    .filter(|v| !v.is_empty());
    let raw_scope = first_raw_env(
        env,
        &[
            "NIGHTMAIL_BUILTIN_SEND_SCOPE",
            "BANE_BUILTIN_SEND_SCOPE",
            "MX_BUILTIN_SEND_SCOPE",
        ],
    )?;
    let scope = match raw_scope.as_deref() {
        None => "anyone",
        Some("anyone") => "anyone",
        Some("members") => "members",
        Some(_) => return Ok((None, "members")),
    };
    let domain = match raw_domain {
        None => None,
        Some(raw) => {
            let lower = raw.trim().to_ascii_lowercase();
            if !is_domain_name(&lower, 200) {
                return Ok((None, "members"));
            }
            if multi_tenant && !origin_hosts.iter().any(|oh| domains_overlap(&lower, oh)) {
                Some(lower)
            } else {
                None
            }
        }
    };
    Ok((domain, scope))
}

fn soft_text(env: &impl Fn(&str) -> Option<OsString>, name: &str) -> Option<String> {
    env(name)?.into_string().ok()
}

fn first_env(env: &impl Fn(&str) -> Option<OsString>, names: &[&str]) -> Option<String> {
    for name in names {
        if let Some(value) = env(name) {
            return value.into_string().ok();
        }
    }
    None
}

fn aws_settings(
    env: &impl Fn(&str) -> Option<OsString>,
) -> (bool, Option<String>, Option<AwsCredentials>) {
    if env("AWS_RUNTIME_CREDENTIALS").is_some_and(|value| !value.is_empty()) {
        return (false, None, None);
    }
    let (Ok(id), Ok(secret), Ok(token)) = (
        opt_nonempty_env(env, "AWS_ACCESS_KEY_ID"),
        opt_nonempty_env(env, "AWS_SECRET_ACCESS_KEY"),
        opt_nonempty_env(env, "AWS_SESSION_TOKEN"),
    ) else {
        return (false, None, None);
    };
    match (id, secret) {
        (Some(id), Some(secret)) => {
            let Ok(payload) = serde_json::to_string(&(&id, &secret, token.as_deref())) else {
                return (false, None, None);
            };
            let fp = crate::auth::digest(&payload);
            (true, Some(fp), Some(AwsCredentials::new(id, secret, token)))
        }
        _ => (false, Some(crate::auth::digest("null")), None),
    }
}

fn opt_nonempty_env(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &str,
) -> Result<Option<String>, ()> {
    match env(name) {
        None => Ok(None),
        Some(raw) => match raw.into_string() {
            Ok(value) if value.is_empty() => Ok(None),
            Ok(value) => Ok(Some(value)),
            Err(_) => Err(()),
        },
    }
}

struct R6Config {
    stripe: Option<StripeConfig>,
    platform_aws_account: Option<String>,
    claim_fence: bool,
    s3: Option<S3Config>,
    mail_bucket: Option<String>,
    mail_store_r2: bool,
    doh_url: Option<String>,
    doh_fallback_url: Option<String>,
    mx_inbound_region: Option<String>,
    receiving_mx_host: Option<String>,
    outbound_webhooks: bool,
    public_image_import: bool,
    sns_ingress: bool,
    byo_v2: Option<bool>,
    ambiguous: bool,
    mx_ambiguous: bool,
}

fn valid_stripe_secret(s: &str) -> bool {
    let rest = s
        .strip_prefix("sk_test_")
        .or_else(|| s.strip_prefix("sk_live_"))
        .or_else(|| s.strip_prefix("rk_test_"))
        .or_else(|| s.strip_prefix("rk_live_"));
    rest.is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

fn valid_stripe_webhook_secret(s: &str) -> bool {
    s.strip_prefix("whsec_")
        .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

fn valid_endpoint_url(raw: &str) -> Option<String> {
    if raw.len() > 2048 || crate::outbound::ParsedUrl::parse(raw).is_err() {
        return None;
    }
    Some(raw.trim_end_matches('/').to_owned())
}

fn load_r6_config(
    env: &impl Fn(&str) -> Option<OsString>,
    multi_tenant: bool,
    public_url: Option<&str>,
) -> R6Config {
    let mut ambiguous = false;
    let mut mx_ambiguous = false;

    // Stripe (api/src/config.ts:187-190, 419, 560-561).
    let stripe = match (
        opt_nonempty_env(env, "STRIPE_SECRET_KEY"),
        opt_nonempty_env(env, "STRIPE_WEBHOOK_SECRET"),
        opt_nonempty_env(env, "STRIPE_AUTOMATIC_TAX"),
        opt_nonempty_env(env, "STRIPE_API_BASE"),
    ) {
        (Ok(Some(sk)), Ok(Some(wh)), Ok(tax_raw), Ok(base_raw)) if multi_tenant => {
            let tax = match tax_raw.as_deref() {
                None | Some("false") => Some(false),
                Some("true") => Some(true),
                _ => None,
            };
            let base = match base_raw.as_deref() {
                None => Some("https://api.stripe.com".to_owned()),
                Some(raw) => valid_endpoint_url(raw),
            };
            match (
                valid_stripe_secret(&sk),
                valid_stripe_webhook_secret(&wh),
                tax,
                base,
            ) {
                (true, true, Some(automatic_tax), Some(api_base)) => {
                    let key_fingerprint = crate::auth::digest(&sk);
                    Some(StripeConfig {
                        secret_key: Arc::from(sk),
                        key_fingerprint,
                        automatic_tax,
                        api_base,
                        credit_product: "nightmail_credit",
                        tax_code: "txcd_10103001",
                    })
                }
                _ => {
                    ambiguous = true;
                    None
                }
            }
        }
        (Ok(None), Ok(None), Ok(None), Ok(None)) => None,
        (Ok(_), Ok(_), Ok(_), Ok(_)) => None,
        _ => {
            ambiguous = true;
            None
        }
    };

    // Platform AWS account (12 digits, excluding retired 438095551154).
    let platform_aws_account = match first_raw_env(
        env,
        &[
            "NIGHTMAIL_PLATFORM_AWS_ACCOUNT",
            "BANE_PLATFORM_AWS_ACCOUNT",
            "MX_PLATFORM_AWS_ACCOUNT",
        ],
    ) {
        Ok(None) => None,
        Ok(Some(v)) if v.is_empty() => None,
        Ok(Some(v))
            if v.len() == 12 && v.bytes().all(|b| b.is_ascii_digit()) && v != "438095551154" =>
        {
            Some(v)
        }
        _ => {
            if multi_tenant {
                ambiguous = true;
            }
            None
        }
    };

    let claim_fence = match first_raw_env(
        env,
        &[
            "NIGHTMAIL_CLAIM_FENCE",
            "BANE_CLAIM_FENCE",
            "MX_CLAIM_FENCE",
        ],
    ) {
        Ok(None) | Ok(Some(_)) => {
            first_env(
                env,
                &[
                    "NIGHTMAIL_CLAIM_FENCE",
                    "BANE_CLAIM_FENCE",
                    "MX_CLAIM_FENCE",
                ],
            )
            .as_deref()
                == Some("on")
        }
        Err(()) => {
            ambiguous = true;
            false
        }
    };

    // S3 / R2 object storage (api/src/adapters/storage.ts:32-37).
    let s3 = match (
        opt_nonempty_env(env, "S3_BUCKET"),
        opt_nonempty_env(env, "S3_ACCESS_KEY_ID"),
        opt_nonempty_env(env, "S3_SECRET_ACCESS_KEY"),
        opt_nonempty_env(env, "S3_REGION"),
        opt_nonempty_env(env, "S3_ENDPOINT"),
    ) {
        (Ok(Some(bucket)), Ok(Some(ak)), Ok(Some(sk)), Ok(region_raw), Ok(ep_raw)) => {
            let bucket_ok = (1..=255).contains(&bucket.len())
                && bucket.bytes().all(|b| {
                    (0x21..=0x7e).contains(&b) && !matches!(b, b'/' | b'?' | b'#' | b'\\')
                });
            let region = region_raw.unwrap_or_else(|| "us-east-1".to_owned());
            let region_ok = (1..=64).contains(&region.len())
                && region
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-');
            let endpoint = match ep_raw {
                None => Ok(None),
                Some(raw) => valid_endpoint_url(&raw).map(Some).ok_or(()),
            };
            match (bucket_ok, region_ok, endpoint) {
                (true, true, Ok(endpoint)) => Some(S3Config {
                    bucket,
                    region,
                    endpoint,
                    credentials: AwsCredentials::new(ak, sk, None),
                }),
                _ => {
                    ambiguous = true;
                    None
                }
            }
        }
        (Ok(_), Ok(_), Ok(_), Ok(_), Ok(_)) => None,
        _ => {
            ambiguous = true;
            None
        }
    };

    // Hosted R2 mail bucket name (api/src/worker.ts:324).
    let mail_bucket = match first_raw_env(
        env,
        &[
            "NIGHTMAIL_MAIL_BUCKET",
            "BANE_MAIL_BUCKET",
            "MX_MAIL_BUCKET",
        ],
    ) {
        Ok(None) => None,
        Ok(Some(v)) if v.is_empty() => None,
        Ok(Some(v))
            if (1..=63).contains(&v.len())
                && v.bytes()
                    .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b':' | b'/')) =>
        {
            Some(v)
        }
        _ => {
            ambiguous = true;
            None
        }
    };

    // Hosted R2 mail store switch (api/src/worker.ts:324).
    let mail_store_r2 = match first_raw_env(
        env,
        &["NIGHTMAIL_MAIL_STORE", "BANE_MAIL_STORE", "MX_MAIL_STORE"],
    ) {
        Ok(Some(v)) => v == "r2",
        Ok(None) => false,
        Err(()) => {
            ambiguous = true;
            false
        }
    };

    // DoH endpoint (explicit opt-in; unset -> None so unconfigured instances defer DoH routes).
    let (doh_url, doh_fallback_url) = match (
        opt_nonempty_env(env, "NIGHTMAIL_DOH_URL"),
        opt_nonempty_env(env, "NIGHTMAIL_DOH_FALLBACK_URL"),
    ) {
        (Ok(None), Ok(None)) => (None, None),
        (Ok(Some(raw)), Ok(fb_raw)) => {
            let primary = if raw == "default" {
                Some(crate::outbound::DEFAULT_DOH_PRIMARY.to_owned())
            } else {
                valid_endpoint_url(&raw)
            };
            let fallback = match (primary.as_deref(), fb_raw) {
                (_, Some(fb)) => match valid_endpoint_url(&fb) {
                    Some(u) => Some(u),
                    None => {
                        ambiguous = true;
                        None
                    }
                },
                (Some(p), None) if p == crate::outbound::DEFAULT_DOH_PRIMARY => {
                    Some(crate::outbound::DEFAULT_DOH_FALLBACK.to_owned())
                }
                _ => None,
            };
            if primary.is_none() {
                ambiguous = true;
            }
            (primary, fallback)
        }
        (Ok(None), Ok(Some(_))) => (None, None),
        _ => {
            ambiguous = true;
            (None, None)
        }
    };

    // Hosted MX inbound region + receiving MX host (api/src/config.ts:421-425, 531).
    let (mx_inbound_region, receiving_mx_host) = if multi_tenant {
        let region_res = first_raw_env(
            env,
            &[
                "NIGHTMAIL_MX_INBOUND_REGION",
                "BANE_MX_INBOUND_REGION",
                "MX_MX_INBOUND_REGION",
            ],
        );
        let keys_res = first_raw_env(
            env,
            &[
                "NIGHTMAIL_MX_INBOUND_PUBLIC_KEYS",
                "BANE_MX_INBOUND_PUBLIC_KEYS",
                "MX_MX_INBOUND_PUBLIC_KEYS",
            ],
        );
        let token_res = opt_nonempty_env(env, "MX_INBOUND_TOKEN");
        let switch_res = first_raw_env(
            env,
            &[
                "NIGHTMAIL_RECEIVING_MX",
                "BANE_RECEIVING_MX",
                "MX_RECEIVING_MX",
            ],
        );
        let host_res = first_raw_env(
            env,
            &[
                "NIGHTMAIL_RECEIVING_MX_HOST",
                "BANE_RECEIVING_MX_HOST",
                "MX_RECEIVING_MX_HOST",
            ],
        );
        match (region_res, keys_res, token_res, switch_res, host_res) {
            (Ok(reg_opt), Ok(keys_opt), Ok(tok_opt), Ok(sw_opt), Ok(host_opt)) => {
                let reg = reg_opt.filter(|v| !v.is_empty());
                let keys = keys_opt.filter(|v| !v.is_empty());
                let has_auth = if let Some(ref k) = keys {
                    // Check outer ring envelope audience matches PUBLIC_URL; full Ed25519 curve
                    // validation stays in TypeScript, so if malformed mark mx_ambiguous.
                    let ok = serde_json::from_str::<Value>(k).ok().is_some_and(|v| {
                        v.get("audience").and_then(Value::as_str) == public_url
                            && v.get("keys").and_then(Value::as_array).is_some()
                    });
                    if !ok {
                        mx_ambiguous = true;
                    }
                    ok
                } else {
                    tok_opt.is_some()
                };
                let active_region = match reg {
                    None => None,
                    Some(r) if crate::writes::is_region_name(&r) && has_auth => Some(r),
                    Some(_) => {
                        mx_ambiguous = true;
                        None
                    }
                };
                let mx_on = match sw_opt.as_deref() {
                    None | Some("") | Some("off") => false,
                    Some("on") => true,
                    Some(_) => {
                        mx_ambiguous = true;
                        false
                    }
                };
                let mx_host = match (
                    active_region.as_ref(),
                    mx_on,
                    host_opt.filter(|v| !v.is_empty()),
                ) {
                    (Some(_), true, Some(h)) => {
                        let lower = h.trim().to_ascii_lowercase();
                        if is_domain_name(&lower, 240) {
                            Some(lower)
                        } else {
                            mx_ambiguous = true;
                            None
                        }
                    }
                    (Some(_), true, None) => {
                        mx_ambiguous = true;
                        None
                    }
                    _ => None,
                };
                (active_region, mx_host)
            }
            _ => {
                mx_ambiguous = true;
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    let outbound_webhooks = match opt_nonempty_env(env, "NIGHTMAIL_RS_WEBHOOKS") {
        Ok(None) => false,
        Ok(Some(v)) if v == "off" => false,
        Ok(Some(v)) if v == "on" => true,
        _ => {
            ambiguous = true;
            false
        }
    };
    let public_image_import = match opt_nonempty_env(env, "NIGHTMAIL_RS_PUBLIC_IMAGE_IMPORT") {
        Ok(None) => false,
        Ok(Some(v)) if v == "off" => false,
        Ok(Some(v)) if v == "on" => true,
        _ => {
            ambiguous = true;
            false
        }
    };

    let sns_ingress = match opt_nonempty_env(env, "NIGHTMAIL_RS_SNS") {
        Ok(None) => false,
        Ok(Some(v)) if v == "off" => false,
        Ok(Some(v)) if v == "on" => true,
        _ => {
            ambiguous = true;
            false
        }
    };
    let byo_v2 = if multi_tenant {
        match opt_nonempty_env(env, "NIGHTMAIL_BYO_V2") {
            Ok(None) => Some(false),
            Ok(Some(v)) if v == "false" => Some(false),
            Ok(Some(v)) if v == "true" => Some(true),
            _ => {
                ambiguous = true;
                None
            }
        }
    } else {
        Some(false)
    };

    R6Config {
        stripe,
        platform_aws_account,
        claim_fence,
        s3,
        mail_bucket,
        mail_store_r2,
        doh_url,
        doh_fallback_url,
        mx_inbound_region,
        receiving_mx_host,
        outbound_webhooks,
        public_image_import,
        sns_ingress,
        byo_v2,
        ambiguous,
        mx_ambiguous,
    }
}

const DEFAULT_JEVF_DEADLINE_MS: u64 = 5_000;
const DEFAULT_JEVF_SCREEN_THRESHOLD: f64 = 0.50;
const DEFAULT_JEVF_MAX_CONCURRENCY: usize = 8;
const DEFAULT_SCREEN_MESSAGE_LIMIT_BYTES: usize = 64 * 1024;
const DEFAULT_SCREEN_CAMPAIGN_LIMIT_BYTES: usize = 128 * 1024;

struct R7Config {
    browser_cdp_url: Option<BrowserCdpUrl>,
    jevf: Option<JevfConfig>,
    screen_message_limit_bytes: usize,
    screen_campaign_limit_bytes: usize,
    ambiguous: bool,
}

fn valid_jevf_model(s: &str) -> Option<String> {
    let trimmed = s.trim();
    let len = trimmed.encode_utf16().count();
    (1..=100).contains(&len).then(|| trimmed.to_owned())
}

/// `api/src/config.ts:19-22 jevfEndpoint`.
fn valid_r7_jevf_endpoint(raw: &str) -> bool {
    if raw.len() > 2048 || crate::outbound::ParsedUrl::parse(raw).is_err() {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    !host.is_empty()
        && host != "opencode.ai"
        && host != "typesafe.ai"
        && !host.ends_with(".typesafe.ai")
}

fn parse_bounded_usize(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &str,
    min: usize,
    max: usize,
    default: usize,
    ambiguous: &mut bool,
) -> usize {
    match opt_nonempty_env(env, name) {
        Ok(None) => default,
        Ok(Some(raw)) => match raw.trim().parse::<usize>() {
            Ok(v) if (min..=max).contains(&v) => v,
            _ => {
                *ambiguous = true;
                default
            }
        },
        Err(()) => {
            *ambiguous = true;
            default
        }
    }
}

fn load_r7_config(env: &impl Fn(&str) -> Option<OsString>) -> R7Config {
    let mut ambiguous = false;
    let browser_cdp_url = match opt_nonempty_env(env, "NIGHTMAIL_BROWSER_CDP_URL") {
        Ok(None) => None,
        Ok(Some(raw)) => match BrowserCdpUrl::parse(&raw) {
            Some(url) => Some(url),
            None => {
                ambiguous = true;
                None
            }
        },
        Err(()) => {
            ambiguous = true;
            None
        }
    };

    let screen_message_limit_bytes = parse_bounded_usize(
        env,
        "JEV_MESSAGE_LIMIT_BYTES",
        4096,
        256 * 1024,
        DEFAULT_SCREEN_MESSAGE_LIMIT_BYTES,
        &mut ambiguous,
    );
    let screen_campaign_limit_bytes = parse_bounded_usize(
        env,
        "JEV_CAMPAIGN_LIMIT_BYTES",
        4096,
        256 * 1024,
        DEFAULT_SCREEN_CAMPAIGN_LIMIT_BYTES,
        &mut ambiguous,
    );

    let mut primary_invalid = false;
    let api_key = match opt_nonempty_env(env, "JEVF_API_KEY") {
        Ok(None) => None,
        Ok(Some(raw)) if valid_jevf_api_key(&raw) => Some(raw),
        _ => {
            primary_invalid = true;
            ambiguous = true;
            None
        }
    };
    let endpoint = match opt_nonempty_env(env, "JEVF_ENDPOINT") {
        Ok(None) => DEFAULT_JEVF_ENDPOINT.to_owned(),
        Ok(Some(raw)) if valid_r7_jevf_endpoint(&raw) => raw,
        _ => {
            primary_invalid = true;
            ambiguous = true;
            DEFAULT_JEVF_ENDPOINT.to_owned()
        }
    };
    let model = match opt_nonempty_env(env, "JEVF_MODEL") {
        Ok(None) => DEFAULT_JEVF_MODEL.to_owned(),
        Ok(Some(raw)) => match valid_jevf_model(&raw) {
            Some(m) => m,
            None => {
                ambiguous = true;
                DEFAULT_JEVF_MODEL.to_owned()
            }
        },
        Err(()) => {
            ambiguous = true;
            DEFAULT_JEVF_MODEL.to_owned()
        }
    };
    let deadline_ms = match opt_nonempty_env(env, "JEVF_DEADLINE_MS") {
        Ok(None) => DEFAULT_JEVF_DEADLINE_MS,
        Ok(Some(raw)) => match raw.trim().parse::<u64>() {
            Ok(v) if (100..=30_000).contains(&v) => v,
            _ => {
                ambiguous = true;
                DEFAULT_JEVF_DEADLINE_MS
            }
        },
        Err(()) => {
            ambiguous = true;
            DEFAULT_JEVF_DEADLINE_MS
        }
    };
    let screen_threshold = match opt_nonempty_env(env, "JEVF_SCREEN_THRESHOLD") {
        Ok(None) => DEFAULT_JEVF_SCREEN_THRESHOLD,
        Ok(Some(raw)) => match raw.trim().parse::<f64>() {
            Ok(v) if v.is_finite() && (0.0..=1.0).contains(&v) => v,
            _ => {
                ambiguous = true;
                DEFAULT_JEVF_SCREEN_THRESHOLD
            }
        },
        Err(()) => {
            ambiguous = true;
            DEFAULT_JEVF_SCREEN_THRESHOLD
        }
    };
    let max_concurrency = parse_bounded_usize(
        env,
        "JEVF_MAX_CONCURRENCY",
        1,
        64,
        DEFAULT_JEVF_MAX_CONCURRENCY,
        &mut ambiguous,
    );

    let sec_key = opt_nonempty_env(env, "JEVF_SECONDARY_API_KEY");
    let sec_ep = opt_nonempty_env(env, "JEVF_SECONDARY_ENDPOINT");
    let sec_model = opt_nonempty_env(env, "JEVF_SECONDARY_MODEL");
    let secondary = match (sec_key, sec_ep, sec_model) {
        (Ok(None), Ok(None), Ok(None)) => None,
        (Ok(Some(k)), Ok(Some(ep)), Ok(m))
            if valid_jevf_api_key(&k) && valid_r7_jevf_endpoint(&ep) =>
        {
            match m {
                None => Some(JevfSecondaryConfig::new(k, ep, model.clone())),
                Some(raw_m) => match valid_jevf_model(&raw_m) {
                    Some(parsed_m) => Some(JevfSecondaryConfig::new(k, ep, parsed_m)),
                    None => {
                        ambiguous = true;
                        None
                    }
                },
            }
        }
        (Ok(None), Ok(None), Ok(Some(raw_m))) => {
            if valid_jevf_model(&raw_m).is_none() {
                ambiguous = true;
            }
            None
        }
        _ => {
            ambiguous = true;
            None
        }
    };

    let jevf = match api_key {
        Some(key) if !primary_invalid => {
            let key_fingerprint = crate::outbound::sha256_hex(key.as_bytes());
            Some(JevfConfig {
                api_key: Arc::from(key),
                key_fingerprint,
                endpoint,
                model,
                secondary,
                deadline_ms,
                screen_threshold,
                max_concurrency,
            })
        }
        _ => None,
    };

    R7Config {
        browser_cdp_url,
        jevf,
        screen_message_limit_bytes,
        screen_campaign_limit_bytes,
        ambiguous,
    }
}

/// Normalizes `PUBLIC_URL` to `new URL(v).origin` matching `api/src/config.ts:512-513`.
/// Returns `None` for any non-canonical, non-ASCII, or unsupported origin so callers pass through.
fn parse_public_url(raw: &str) -> Option<String> {
    if raw.is_empty()
        || !raw.is_ascii()
        || raw.bytes().any(|b| {
            b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'@' | b'?' | b'#')
        })
    {
        return None;
    }
    let (scheme, rest, default_port) = if raw.len() > 8 && raw[..8].eq_ignore_ascii_case("https://")
    {
        ("https", &raw[8..], 443u16)
    } else if raw.len() > 7 && raw[..7].eq_ignore_ascii_case("http://") {
        ("http", &raw[7..], 80u16)
    } else {
        return None;
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains('/') {
        return None;
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port_str)) => {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
            (host, Some(port))
        }
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return None;
    }
    let host_lower = host.to_ascii_lowercase();
    if host_lower
        .split('.')
        .all(|label| label.bytes().all(|b| b.is_ascii_digit()))
        && (host_lower
            .split('.')
            .any(|label| label.len() > 1 && label.starts_with('0'))
            || host_lower.parse::<std::net::Ipv4Addr>().is_err())
    {
        return None;
    }
    if scheme == "http" && host_lower != "localhost" && host_lower != "127.0.0.1" {
        return None;
    }
    match port {
        Some(p) if p != default_port => Some(format!("{scheme}://{host_lower}:{p}")),
        _ => Some(format!("{scheme}://{host_lower}")),
    }
}

fn is_http_url(raw: &str, max_len: usize) -> bool {
    if raw.is_empty()
        || raw.len() > max_len
        || !raw.is_ascii()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    raw.parse::<Uri>().is_ok_and(|uri| {
        matches!(uri.scheme_str(), Some("https" | "http"))
            && uri.host().is_some_and(|host| !host.is_empty())
    })
}

fn parse_headroom_percent(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 16
        || !trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || trimmed.bytes().filter(|&b| b == b'.').count() > 1
        || trimmed == "."
    {
        return None;
    }
    let value: f64 = trimmed.parse().ok()?;
    (value.is_finite() && (0.0..=100.0).contains(&value)).then(|| trimmed.to_owned())
}

const HOSTED_SENDS: &str = "NIGHTMAIL_RS_HOSTED_SENDS";
const HOSTED_SENDS_EXTENDED: &str = "NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED";
const DEFAULT_JEVF_ENDPOINT: &str = "https://jevf-inference.opencode.ai/v1/systemone";
const DEFAULT_JEVF_MODEL: &str = "jevf";

fn valid_jevf_api_key(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn valid_jevf_endpoint(raw: &str) -> bool {
    if raw.len() > 2048 {
        return false;
    }
    let Ok(parsed) = crate::outbound::ParsedUrl::parse(raw) else {
        return false;
    };
    if parsed.scheme != crate::outbound::Scheme::Https {
        return false;
    }
    let host = parsed.host.trim_end_matches('.');
    !host.is_empty()
        && host != "opencode.ai"
        && host != "typesafe.ai"
        && !host.ends_with(".typesafe.ai")
}

fn parse_jevf_model(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let chars = trimmed.chars().count();
    (1..=100).contains(&chars).then(|| trimmed.to_owned())
}

fn valid_workspace_id(value: &str) -> bool {
    value.strip_prefix("ws_").is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn parse_hosted_send_mode(
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<HostedSendMode, Invalid> {
    match env(HOSTED_SENDS) {
        None => Ok(HostedSendMode::Off),
        Some(raw) => match raw.to_str() {
            Some("off") => Ok(HostedSendMode::Off),
            Some("shadow") => Ok(HostedSendMode::Shadow),
            Some("on") => Ok(HostedSendMode::On),
            _ => Err(Invalid(HOSTED_SENDS)),
        },
    }
}

fn parse_hosted_send_extended(
    env: &impl Fn(&str) -> Option<OsString>,
    hosted_sends: HostedSendMode,
) -> Result<bool, Invalid> {
    match env(HOSTED_SENDS_EXTENDED) {
        None => Ok(false),
        Some(raw) => match raw.to_str() {
            Some("off") => Ok(false),
            Some("on") if hosted_sends.is_on() => Ok(true),
            _ => Err(Invalid(HOSTED_SENDS_EXTENDED)),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn load_hosted_send_config(
    env: &impl Fn(&str) -> Option<OsString>,
    mode: HostedSendMode,
    sends: bool,
    database: bool,
    multi_tenant: bool,
    live_enabled: Option<bool>,
    public_url: Option<&str>,
    aws_credentials: bool,
    regional_sending: Option<bool>,
) -> Result<Option<HostedSendConfig>, Invalid> {
    if !mode.is_enabled() {
        return Ok(None);
    }
    if sends {
        return Err(Invalid(HOSTED_SENDS));
    }
    if !database {
        return Err(Invalid("DATABASE_URL"));
    }
    if !multi_tenant {
        return Err(Invalid("MULTI_TENANT"));
    }
    if live_enabled != Some(true) {
        return Err(Invalid("ENABLE_LIVE_SES"));
    }
    if !public_url.is_some_and(|url| url.starts_with("https://")) {
        return Err(Invalid("PUBLIC_URL"));
    }
    if let Some(origin_mode) = env("NIGHTMAIL_ORIGIN_MODE")
        && matches!(origin_mode.to_str(), Some("reads" | "shadow") | None)
    {
        return Err(Invalid(HOSTED_SENDS));
    }
    if !aws_credentials {
        if env("AWS_RUNTIME_CREDENTIALS").is_some_and(|v| !v.is_empty()) {
            return Err(Invalid("AWS_RUNTIME_CREDENTIALS"));
        }
        return Err(Invalid("AWS_ACCESS_KEY_ID"));
    }
    let hosted_screen = match env("NIGHTMAIL_HOSTED_SCREEN") {
        None => true,
        Some(raw) => match raw.to_str() {
            Some("true") => true,
            _ => return Err(Invalid("NIGHTMAIL_HOSTED_SCREEN")),
        },
    };
    let Some(regional) = regional_sending else {
        return Err(Invalid("NIGHTMAIL_REGIONAL_SENDING"));
    };
    let trusted_pool_raw = first_raw_env(
        env,
        &[
            "NIGHTMAIL_TRUSTED_POOL",
            "BANE_TRUSTED_POOL",
            "MX_TRUSTED_POOL",
        ],
    )
    .map_err(|()| Invalid("NIGHTMAIL_TRUSTED_POOL"))?;
    let trusted_pool = regional
        && match trusted_pool_raw.as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err(Invalid("NIGHTMAIL_TRUSTED_POOL")),
        };
    let dmarc_raw = first_raw_env(
        env,
        &[
            "NIGHTMAIL_REQUIRE_DMARC_FOR_BULK",
            "BANE_REQUIRE_DMARC_FOR_BULK",
            "MX_REQUIRE_DMARC_FOR_BULK",
        ],
    )
    .map_err(|()| Invalid("NIGHTMAIL_REQUIRE_DMARC_FOR_BULK"))?;
    let require_dmarc_for_bulk = match dmarc_raw.as_deref() {
        None | Some("true") => true,
        Some("false") => false,
        Some(_) => return Err(Invalid("NIGHTMAIL_REQUIRE_DMARC_FOR_BULK")),
    };
    let platform_ws_raw = first_raw_env(
        env,
        &[
            "NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE",
            "BANE_PLATFORM_DOMAIN_WORKSPACE",
            "MX_PLATFORM_DOMAIN_WORKSPACE",
        ],
    )
    .map_err(|()| Invalid("NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE"))?;
    let platform_domain_workspace = match platform_ws_raw.as_deref() {
        None | Some("") => None,
        Some(ws) if valid_workspace_id(ws) => Some(ws.to_owned()),
        Some(_) => return Err(Invalid("NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE")),
    };
    let api_key = opt_nonempty_env(env, "JEVF_API_KEY")
        .map_err(|()| Invalid("JEVF_API_KEY"))?
        .filter(|value| valid_jevf_api_key(value))
        .ok_or(Invalid("JEVF_API_KEY"))?;
    let endpoint = opt_nonempty_env(env, "JEVF_ENDPOINT")
        .map_err(|()| Invalid("JEVF_ENDPOINT"))?
        .unwrap_or_else(|| DEFAULT_JEVF_ENDPOINT.to_owned());
    if !valid_jevf_endpoint(&endpoint) {
        return Err(Invalid("JEVF_ENDPOINT"));
    }
    let model = match opt_nonempty_env(env, "JEVF_MODEL").map_err(|()| Invalid("JEVF_MODEL"))? {
        None => DEFAULT_JEVF_MODEL.to_owned(),
        Some(raw) => parse_jevf_model(&raw).ok_or(Invalid("JEVF_MODEL"))?,
    };
    let threshold = match opt_nonempty_env(env, "JEVF_SCREEN_THRESHOLD")
        .map_err(|()| Invalid("JEVF_SCREEN_THRESHOLD"))?
    {
        None => 0.50,
        Some(raw) => raw
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
            .ok_or(Invalid("JEVF_SCREEN_THRESHOLD"))?,
    };
    let screen_mode =
        match opt_nonempty_env(env, "JEV_SCREEN_MODE").map_err(|()| Invalid("JEV_SCREEN_MODE"))? {
            None => ScreenMode::Reject,
            Some(raw) if raw == "reject" => ScreenMode::Reject,
            Some(raw) if raw == "flag" => ScreenMode::Flag,
            Some(_) => return Err(Invalid("JEV_SCREEN_MODE")),
        };
    let deadline_ms = match opt_nonempty_env(env, "JEVF_DEADLINE_MS")
        .map_err(|()| Invalid("JEVF_DEADLINE_MS"))?
    {
        None => 5_000,
        Some(raw) => raw
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|v| (100..=30_000).contains(v))
            .ok_or(Invalid("JEVF_DEADLINE_MS"))?,
    };
    let max_concurrency = match opt_nonempty_env(env, "JEVF_MAX_CONCURRENCY")
        .map_err(|()| Invalid("JEVF_MAX_CONCURRENCY"))?
    {
        None => 8,
        Some(raw) => raw
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|v| (1..=64).contains(v))
            .ok_or(Invalid("JEVF_MAX_CONCURRENCY"))?,
    };
    let message_bytes = match opt_nonempty_env(env, "JEV_MESSAGE_LIMIT_BYTES")
        .map_err(|()| Invalid("JEV_MESSAGE_LIMIT_BYTES"))?
    {
        None => 65_536,
        Some(raw) => raw
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|v| (4_096..=262_144).contains(v))
            .ok_or(Invalid("JEV_MESSAGE_LIMIT_BYTES"))?,
    };
    let campaign_bytes = match opt_nonempty_env(env, "JEV_CAMPAIGN_LIMIT_BYTES")
        .map_err(|()| Invalid("JEV_CAMPAIGN_LIMIT_BYTES"))?
    {
        None => 131_072,
        Some(raw) => raw
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|v| (4_096..=262_144).contains(v))
            .ok_or(Invalid("JEV_CAMPAIGN_LIMIT_BYTES"))?,
    };
    let sec_endpoint = opt_nonempty_env(env, "JEVF_SECONDARY_ENDPOINT")
        .map_err(|()| Invalid("JEVF_SECONDARY_ENDPOINT"))?;
    let sec_key = opt_nonempty_env(env, "JEVF_SECONDARY_API_KEY")
        .map_err(|()| Invalid("JEVF_SECONDARY_API_KEY"))?;
    let sec_model = match opt_nonempty_env(env, "JEVF_SECONDARY_MODEL")
        .map_err(|()| Invalid("JEVF_SECONDARY_MODEL"))?
    {
        None => None,
        Some(raw) => Some(parse_jevf_model(&raw).ok_or(Invalid("JEVF_SECONDARY_MODEL"))?),
    };
    let secondary = match (sec_endpoint, sec_key) {
        (None, None) => None,
        (Some(_), None) => return Err(Invalid("JEVF_SECONDARY_API_KEY")),
        (None, Some(_)) => return Err(Invalid("JEVF_SECONDARY_ENDPOINT")),
        (Some(ep), Some(key)) => {
            if !valid_jevf_endpoint(&ep) {
                return Err(Invalid("JEVF_SECONDARY_ENDPOINT"));
            }
            if !valid_jevf_api_key(&key) {
                return Err(Invalid("JEVF_SECONDARY_API_KEY"));
            }
            Some(JevfSecondaryConfig::new(
                key,
                ep,
                sec_model.unwrap_or_else(|| model.clone()),
            ))
        }
    };
    let operator_slack_configured = opt_nonempty_env(env, "OPERATOR_SLACK_WEBHOOK_URL")
        .ok()
        .flatten()
        .is_some_and(|raw| {
            raw.len() <= 2048
                && raw.starts_with("https://hooks.slack.com/")
                && crate::outbound::ParsedUrl::parse(&raw).is_ok()
        });
    let shadow_jevf = match opt_nonempty_env(env, "NIGHTMAIL_RS_SHADOW_JEVF")
        .map_err(|()| Invalid("NIGHTMAIL_RS_SHADOW_JEVF"))?
    {
        None => false,
        Some(raw) if raw == "off" => false,
        Some(raw) if raw == "on" => true,
        Some(_) => return Err(Invalid("NIGHTMAIL_RS_SHADOW_JEVF")),
    };
    Ok(Some(HostedSendConfig {
        screen: ScreenConfig {
            mode: screen_mode,
            jevf: JevfEndpointConfig::new(
                api_key,
                endpoint,
                model,
                threshold,
                deadline_ms,
                max_concurrency,
            ),
            secondary,
        },
        screen_limits: ScreenLimits {
            message_bytes,
            campaign_bytes,
        },
        hosted_screen,
        trusted_pool,
        require_dmarc_for_bulk,
        platform_domain_workspace,
        operator_slack_configured,
        shadow_jevf,
        has_ramp_lines: env("NIGHTMAIL_RAMP").is_some(),
    }))
}
const RS_DISPATCH: &str = "NIGHTMAIL_RS_DISPATCH";

fn parse_dispatch_mode(env: &impl Fn(&str) -> Option<OsString>) -> Result<DispatchMode, Invalid> {
    match env(RS_DISPATCH) {
        None => Ok(DispatchMode::Off),
        Some(raw) => match raw.to_str() {
            Some("off") => Ok(DispatchMode::Off),
            Some("shadow") => Ok(DispatchMode::Shadow),
            Some("on") => Ok(DispatchMode::On),
            _ => Err(Invalid(RS_DISPATCH)),
        },
    }
}

fn parse_dispatch_usize(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, Invalid> {
    match env(name) {
        None => Ok(default),
        Some(raw) => raw
            .to_str()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|v| (min..=max).contains(v))
            .ok_or(Invalid(name)),
    }
}

fn parse_dispatch_u64(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, Invalid> {
    match env(name) {
        None => Ok(default),
        Some(raw) => raw
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|v| (min..=max).contains(v))
            .ok_or(Invalid(name)),
    }
}

fn parse_dispatch_f64(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    default: f64,
    min: f64,
    max: f64,
) -> Result<f64, Invalid> {
    match env(name) {
        None => Ok(default),
        Some(raw) => raw
            .to_str()
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|v| v.is_finite() && (min..=max).contains(v))
            .ok_or(Invalid(name)),
    }
}

fn parse_dispatch_partitions(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    allow_empty: bool,
) -> Result<Vec<String>, Invalid> {
    let mut partitions = Vec::new();
    let Some(raw) = env(name) else {
        return Ok(partitions);
    };
    let text = raw.into_string().map_err(|_| Invalid(name))?;
    if text.trim().is_empty() {
        return if allow_empty {
            Ok(partitions)
        } else {
            Err(Invalid(name))
        };
    }
    let mut base_shards: HashMap<String, Option<u16>> = HashMap::new();
    for item in text.split(',') {
        let trimmed = item.trim();
        let parsed = crate::dispatch::PartitionKey::parse(trimmed).ok_or(Invalid(name))?;
        let shard_count = parsed.shard().map(|s| s.count);
        if let Some(prev) = base_shards.insert(parsed.base_key().to_owned(), shard_count)
            && prev != shard_count
        {
            return Err(Invalid(name));
        }
        if !partitions
            .iter()
            .any(|existing: &String| existing == parsed.as_str())
        {
            if partitions.len() >= 64 {
                return Err(Invalid(name));
            }
            partitions.push(parsed.as_str().to_owned());
        }
    }
    Ok(partitions)
}

#[allow(clippy::too_many_arguments)]
fn load_dispatch_config(
    env: &impl Fn(&str) -> Option<OsString>,
    mode: DispatchMode,
    sends: bool,
    database: bool,
    multi_tenant: bool,
    live_enabled: Option<bool>,
    aws_credentials: bool,
    has_platform_aws_account: bool,
    daily_headroom_raw: Option<&str>,
    fallback_listen: Option<tokio_postgres::Config>,
) -> Result<Option<DispatchConfig>, Invalid> {
    if !mode.is_enabled() {
        return Ok(None);
    }
    if sends {
        return Err(Invalid(RS_DISPATCH));
    }
    if !database {
        return Err(Invalid("DATABASE_URL"));
    }
    if !multi_tenant {
        return Err(Invalid("MULTI_TENANT"));
    }
    if live_enabled != Some(true) {
        return Err(Invalid("ENABLE_LIVE_SES"));
    }
    if let Some(origin_mode) = env("NIGHTMAIL_ORIGIN_MODE")
        && matches!(origin_mode.to_str(), Some("reads" | "shadow") | None)
    {
        return Err(Invalid(RS_DISPATCH));
    }
    if !aws_credentials {
        if env("AWS_RUNTIME_CREDENTIALS").is_some_and(|v| !v.is_empty()) {
            return Err(Invalid("AWS_RUNTIME_CREDENTIALS"));
        }
        return Err(Invalid("AWS_ACCESS_KEY_ID"));
    }
    let db_path_raw = env("NIGHTMAIL_DISPATCH_DB_PATH")
        .and_then(|v| v.into_string().ok())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 1024
                && !s.ends_with('/')
                && !s.bytes().any(|b| b.is_ascii_control())
                && Path::new(s).is_absolute()
                && Path::new(s).file_name().is_some()
                && !Path::new(s)
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
        })
        .ok_or(Invalid("NIGHTMAIL_DISPATCH_DB_PATH"))?;
    let tag_prefix = match env("NIGHTMAIL_DISPATCH_TAG_PREFIX")
        .as_deref()
        .and_then(OsStr::to_str)
    {
        Some("nightmail") => DispatchTagPrefix::Nightmail,
        Some("bane") => DispatchTagPrefix::Bane,
        _ => return Err(Invalid("NIGHTMAIL_DISPATCH_TAG_PREFIX")),
    };
    let node_id = match env("NIGHTMAIL_DISPATCH_NODE_ID") {
        None => None,
        Some(raw) => {
            let s = raw
                .into_string()
                .ok()
                .filter(|s| {
                    (1..=128).contains(&s.len())
                        && s.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                        })
                })
                .ok_or(Invalid("NIGHTMAIL_DISPATCH_NODE_ID"))?;
            Some(s)
        }
    };
    let slot = match env("NIGHTMAIL_DISPATCH_SLOT") {
        None => DispatchSlot::Blue,
        Some(raw) => match raw.to_str() {
            Some("blue") => DispatchSlot::Blue,
            Some("green") => DispatchSlot::Green,
            _ => return Err(Invalid("NIGHTMAIL_DISPATCH_SLOT")),
        },
    };
    let listen_postgres = match env("NIGHTMAIL_DISPATCH_DIRECT_DATABASE_URL") {
        None => fallback_listen,
        Some(raw) => {
            let url = raw
                .into_string()
                .ok()
                .filter(|s| !s.is_empty())
                .ok_or(Invalid("NIGHTMAIL_DISPATCH_DIRECT_DATABASE_URL"))?;
            let cfg = postgres(&url)
                .filter(|cfg| !cfg.get_ports().contains(&6432))
                .ok_or(Invalid("NIGHTMAIL_DISPATCH_DIRECT_DATABASE_URL"))?;
            Some(cfg)
        }
    };
    let partitions = parse_dispatch_partitions(env, "NIGHTMAIL_DISPATCH_PARTITIONS", false)?;
    let rust_partitions =
        parse_dispatch_partitions(env, "NIGHTMAIL_DISPATCH_RUST_PARTITIONS", true)?;
    if mode.is_on() && !has_platform_aws_account && partitions.is_empty() {
        return Err(Invalid("NIGHTMAIL_PLATFORM_AWS_ACCOUNT"));
    }
    let pull_batch = parse_dispatch_usize(env, "NIGHTMAIL_DISPATCH_PULL_BATCH", 500, 1, 1_000)?;
    let claim_batch = parse_dispatch_usize(env, "NIGHTMAIL_DISPATCH_CLAIM_BATCH", 32, 1, 100)?;
    let concurrency = parse_dispatch_usize(env, "NIGHTMAIL_DISPATCH_CONCURRENCY", 64, 1, 512)?;
    let read_conns = parse_dispatch_usize(env, "NIGHTMAIL_DISPATCH_READ_CONNS", 2, 1, 4)?;
    let lease_ttl_ms = parse_dispatch_u64(
        env,
        "NIGHTMAIL_DISPATCH_LEASE_TTL_MS",
        15_000,
        5_000,
        60_000,
    )?;
    let poll_active_ms =
        parse_dispatch_u64(env, "NIGHTMAIL_DISPATCH_POLL_ACTIVE_MS", 250, 50, 5_000)?;
    let poll_idle_ms =
        parse_dispatch_u64(env, "NIGHTMAIL_DISPATCH_POLL_IDLE_MS", 2_000, 100, 30_000)?;
    if poll_active_ms > poll_idle_ms {
        return Err(Invalid("NIGHTMAIL_DISPATCH_POLL_ACTIVE_MS"));
    }
    let rate_factor = parse_dispatch_f64(env, "DISPATCH_RATE_FACTOR", 1.0, 0.1, 10.0)?;
    let target_rate = match env("DISPATCH_TARGET_RATE") {
        None => None,
        Some(raw) => {
            let s = raw.to_str().ok_or(Invalid("DISPATCH_TARGET_RATE"))?;
            if s.is_empty() {
                None
            } else {
                let parsed = s
                    .parse::<u32>()
                    .ok()
                    .filter(|v| (1..=100_000).contains(v))
                    .ok_or(Invalid("DISPATCH_TARGET_RATE"))?;
                Some(parsed)
            }
        }
    };
    let bulk_send = match env("DISPATCH_BULK_SEND") {
        None => false,
        Some(raw) => match raw.to_str() {
            Some("off") => false,
            Some("on") => true,
            _ => return Err(Invalid("DISPATCH_BULK_SEND")),
        },
    };
    let customer_share_percent =
        parse_dispatch_f64(env, "HOSTED_CUSTOMER_SHARE_PERCENT", 50.0, 0.0, 100.0)?;
    let daily_headroom_percent = daily_headroom_raw
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && (0.0..=100.0).contains(v))
        .ok_or(Invalid("DISPATCH_DAILY_HEADROOM_PERCENT"))?;

    Ok(Some(DispatchConfig {
        mode,
        db_path: PathBuf::from(db_path_raw),
        tag_prefix,
        node_id,
        slot,
        listen_postgres,
        partitions,
        rust_partitions,
        pull_batch,
        claim_batch,
        concurrency,
        read_conns,
        lease_ttl_ms,
        poll_active_ms,
        poll_idle_ms,
        rate_factor,
        target_rate,
        bulk_send,
        customer_share_percent,
        daily_headroom_percent,
    }))
}

const SENDS: &str = "NIGHTMAIL_RS_SENDS";

/// NIGHTMAIL_RS_SENDS: unset, every send passes through and nothing below is read. "self-hosted-simulated" needs the
/// database, and refuses to start where TypeScript would give its admission a policy other than the generated one
/// (fixtures/send/policy.json startup): a mode setting outside its defaults (MULTI_TENANT and ENABLE_LIVE_SES unset or
/// "false"), or a refused setting present with any value, empty included. Any other value refuses to start.
fn sends(env: &impl Fn(&str) -> Option<OsString>, database: bool) -> Result<bool, Invalid> {
    let Some(value) = env(SENDS) else {
        return Ok(false);
    };
    // Every key of the generated policy must be one this server says how it keeps (admit.rs POLICY_KEYS).
    let handled = crate::admit::POLICY.as_ref().is_some_and(|policy| {
        policy.keys().all(|key| {
            crate::admit::POLICY_KEYS
                .iter()
                .any(|(known, _)| known == key)
        })
    });
    if value != "self-hosted-simulated" || !database || !handled {
        return Err(Invalid(SENDS));
    }
    let file: Value =
        serde_json::from_str(crate::admit::POLICY_FILE).map_err(|_| Invalid(SENDS))?;
    let startup = &file["startup"];
    let (Some(modes), Some(refused)) = (startup["mode"].as_object(), startup["refuse"].as_object())
    else {
        return Err(Invalid(SENDS));
    };
    for (name, mode) in modes {
        let defaults = mode["default"].as_array().ok_or(Invalid(SENDS))?;
        let default = |text: &str| defaults.iter().any(|value| value == text);
        let kept = match env(name) {
            None => default("(absent)"),
            Some(value) => value
                .to_str()
                .is_some_and(|value| value != "(absent)" && default(value)),
        };
        if !kept {
            return Err(named(name));
        }
    }
    match refused.keys().find(|name| env(name).is_some()) {
        Some(name) => Err(named(name)),
        None => Ok(true),
    }
}

/// The variable a start-up rule of the fixture names. Once per process, on the way out.
fn named(name: &str) -> Invalid {
    Invalid(Box::leak(name.to_owned().into_boxed_str()))
}

fn https(text: &str) -> bool {
    text.parse::<Uri>().is_ok_and(|uri| {
        uri.scheme_str() == Some("https") && uri.host().is_some_and(|host| !host.is_empty())
    })
}

/// DATABASE_URL. TLS ("require" or "verify-full", the same here) always verifies the server's chain against the built-in roots
/// and its host name, and never falls back to clear text. Without TLS only to this machine, or where the URL says in so many
/// words that there is none ("disable"). An address in `hostaddr` is the one connected to, whatever the host says; with TLS
/// the host is the name verified. sslrootcert=system is the built-in roots and, as in libpq, makes verify-full the default.
/// TLS is asked for the Postgres way; sslnegotiation=direct is refused, because nothing here would check the server's ALPN
/// answer.
fn postgres(url: &str) -> Option<tokio_postgres::Config> {
    let rest = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))?;
    // The TLS parameters are read here (tokio-postgres knows no verify-full or sslrootcert); the rest goes to tokio-postgres,
    // split where its parser splits: the parameters start at the first `?` after the credentials.
    let after_credentials = rest.find('@').map_or(0, |at| at + 1);
    let start = rest[after_credentials..]
        .find('?')
        .map_or(rest.len(), |at| after_credentials + at);
    let (base, query) = rest.split_at(start);
    let (mut mode, mut root, mut negotiation) = (None, None, None);
    let mut kept = String::new();
    let pairs = query.strip_prefix('?').filter(|pairs| !pairs.is_empty());
    for pair in pairs.into_iter().flat_map(|pairs| pairs.split('&')) {
        let (key, value) = pair.split_once('=')?;
        let slot = match decode(key)?.as_str() {
            "sslmode" => &mut mode,
            "sslrootcert" => &mut root,
            "sslnegotiation" => &mut negotiation,
            // sslcert, sslkey and every other TLS parameter are unknown to tokio-postgres, which refuses them.
            _ => {
                kept.push(if kept.is_empty() { '?' } else { '&' });
                kept.push_str(pair);
                continue;
            }
        };
        // Said twice is refused, whatever the two say.
        if slot.replace(decode(value)?).is_some() {
            return None;
        }
    }
    let mut config: tokio_postgres::Config = format!("postgres://{base}{kept}").parse().ok()?;
    let loopback = |host: &Host| match host {
        Host::Tcp(name) => {
            name == "localhost" || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        }
        Host::Unix(_) => false,
    };
    // Every host a name the certificate must carry: no socket path, no bare hostaddr.
    let named = |host: &Host| matches!(host, Host::Tcp(name) if ServerName::try_from(name.as_str()).is_ok());
    let hosts = config.get_hosts();
    let local = !hosts.is_empty()
        && hosts.iter().all(loopback)
        && config.get_hostaddrs().iter().all(IpAddr::is_loopback);
    let verifiable = !hosts.is_empty() && hosts.iter().all(named);
    let system = match root.as_deref() {
        None => false,
        Some("system") => true,
        Some(_) => return None,
    };
    let tls = match (mode.as_deref(), system) {
        (Some("require" | "verify-full"), _) | (None, true) => true,
        (Some("disable"), false) => false,
        (None | Some("prefer"), false) if local => false,
        _ => return None,
    };
    let asked_first = matches!(negotiation.as_deref(), None | Some("postgres"));
    if !asked_first || tls && !verifiable {
        return None;
    }
    config.ssl_mode(if tls {
        SslMode::Require
    } else {
        SslMode::Disable
    });
    config.ssl_negotiation(SslNegotiation::Postgres);
    Some(config)
}

/// Applies a session `statement_timeout` via startup `options` on direct connections so Postgres cancels slow
/// queries before the client deadline. Skipped on transaction-pooler port 6432 (PgBouncer rejects unknown startup
/// parameters with 08P01; set `statement_timeout` on the database role there) and when `DATABASE_URL` already sets it.
fn apply_statement_timeout(postgres: &mut tokio_postgres::Config, timeout: Duration) {
    if postgres.get_ports().contains(&6432) {
        return;
    }
    let flag = format!("-c statement_timeout={}", timeout.as_millis());
    match postgres.get_options() {
        Some(existing) if has_statement_timeout(existing) => {}
        Some(existing) if !existing.trim().is_empty() => {
            let combined = format!("{existing} {flag}");
            postgres.options(combined);
        }
        _ => {
            postgres.options(flag);
        }
    }
}

fn has_statement_timeout(options: &str) -> bool {
    options.split_ascii_whitespace().any(|token| {
        let name = token.trim_start_matches('-');
        let name = name
            .strip_prefix('c')
            .filter(|rest| !rest.is_empty())
            .unwrap_or(name);
        name.starts_with("statement_timeout=") || name.starts_with("statement-timeout=")
    })
}

/// Percent-decoding as tokio-postgres's URL parser does it: a `%` without two hex digits is itself.
fn decode(text: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        let digit = |at: usize| {
            tail.get(at)
                .and_then(|digit| char::from(*digit).to_digit(16))
        };
        match (byte, digit(0), digit(1)) {
            (b'%', Some(high), Some(low)) => {
                decoded.push(u8::try_from(high * 16 + low).ok()?);
                rest = &tail[2..];
            }
            _ => {
                decoded.push(byte);
                rest = tail;
            }
        }
    }
    String::from_utf8(decoded).ok()
}

/// Exactly `http://host:port`: no path (not even a slash), query or credentials.
fn origin(text: &str) -> Option<Authority> {
    let authority = text.parse::<Uri>().ok()?.into_parts().authority?;
    let exact = text == format!("http://{authority}");
    let port = authority.port_u16().is_some_and(|port| port > 0);
    (exact && port && !authority.host().is_empty() && !authority.as_str().contains('@'))
        .then_some(authority)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(vars: &[(&str, &str)]) -> Result<Config, Invalid> {
        Config::load(|name| {
            let found = vars.iter().find(|(key, _)| *key == name)?;
            Some(OsString::from(found.1))
        })
    }
    const UPSTREAM: (&str, &str) = ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787");
    const LOCAL: (&str, &str) = ("DATABASE_URL", "postgres://localhost/db");

    #[test]
    fn defaults() {
        let config = load(&[UPSTREAM]).unwrap();
        assert_eq!(config.listen, "127.0.0.1:8788".parse().unwrap());
        assert_eq!(config.upstream.as_str(), "127.0.0.1:8787");
        assert_eq!(config.header_timeout, Duration::from_secs(130));
        assert_eq!(config.owned, None);
        let owned = load(&[UPSTREAM, LOCAL]).unwrap().owned.unwrap();
        assert_eq!(owned.connection.pool, 4);
        assert_eq!(owned.rate_limit, 1200);
        assert_eq!(owned.account_issuer, "https://account.anoma.ly");
        assert!(!owned.multi_tenant);
        assert!(owned.allowed_subjects.is_empty());
    }

    #[test]
    fn every_variable_is_read() {
        let config = load(&[
            ("HOST", "::1"),
            ("PORT", "9000"),
            ("NIGHTMAIL_TS_UPSTREAM", "http://api.internal:8080"),
            ("NIGHTMAIL_UPSTREAM_HEADER_TIMEOUT_MS", "1500"),
        ])
        .unwrap();
        assert_eq!(config.listen, "[::1]:9000".parse().unwrap());
        assert_eq!(config.upstream.as_str(), "api.internal:8080");
        assert_eq!(config.header_timeout, Duration::from_millis(1500));
        let owned = load(&[
            UPSTREAM,
            ("DATABASE_URL", "postgresql://api:pw@[::1]:6432/nightmail"),
            ("NIGHTMAIL_DB_POOL", "32"),
            ("API_RATE_LIMIT_PER_MINUTE", "10000"),
            ("ACCOUNT_ISSUER", "https://account.example/x"),
            ("MULTI_TENANT", "true"),
            ("NIGHTMAIL_SENDERS", "on"),
            ("AUTH_ALLOWED_SUBJECTS", " b ,a,, b,a "),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert_eq!(owned.connection.pool, 32);
        assert_eq!(owned.connection.postgres.get_ports(), [6432]);
        assert_eq!(owned.connection.postgres.get_dbname(), Some("nightmail"));
        assert_eq!(owned.rate_limit, 10_000);
        assert_eq!(owned.account_issuer, "https://account.example/x");
        assert!(owned.multi_tenant);
        assert!(owned.senders);
        assert_eq!(owned.allowed_subjects, ["b", "a"]);
        let empty = load(&[UPSTREAM, LOCAL, ("ACCOUNT_ISSUER", "")]).unwrap();
        let issuer = empty.owned.unwrap().account_issuer;
        assert_eq!(issuer, "https://account.anoma.ly");
    }

    #[test]
    fn the_database_is_never_reached_in_clear_text_by_accident() {
        for url in [
            "postgres://localhost/db",
            "postgresql://u:p@127.0.0.1:5432/db",
            "postgres://127.8.9.1",
            "postgres://[::1]/db",
            "postgres://localhost,127.0.0.1/db",
            "postgres://localhost/db?hostaddr=127.0.0.1",
            "postgres://localhost/db?sslmode=prefer",
            "postgres://db.example/db?sslmode=disable",
            "postgres://192.0.2.1:6432/db?application_name=api&sslmode=disable",
            "postgres://%2Frun%2Fpostgresql/db?sslmode=disable",
            "postgres://localhost/db?sslnegotiation=postgres",
            "postgres://localhost/db?ssl%6Dode=%64isable",
            "postgres://localhost/db?",
        ] {
            let config = postgres(url).expect(url);
            assert_eq!(config.get_ssl_mode(), SslMode::Disable, "{url}");
            assert_eq!(config.get_ssl_negotiation(), SslNegotiation::Postgres);
        }
        for url in [
            "",
            "localhost",
            "host=localhost",
            "mysql://localhost/db",
            "postgres://",
            "postgres:///db",
            "postgres://db.example/db",
            "postgres://postgres/db",
            "postgres://192.0.2.1/db",
            "postgres://127.0.0.1.example/db",
            "postgres://localhost.example/db",
            "postgres://localhost,db.example/db",
            "postgres://localhost/db?host=db.example",
            "postgres://localhost/db?hostaddr=192.0.2.1",
            "postgres://%2Frun%2Fpostgresql/db",
            "postgres://db.example/db?sslmode=prefer",
            "postgres://db.example/db?sslmode=disable&sslmode=prefer",
            "postgres://localhost:port/db",
        ] {
            assert_eq!(postgres(url), None, "{url}");
        }
    }

    #[test]
    fn tls_is_verified_for_every_host_and_never_optional() {
        for url in [
            "postgres://db.example/db?sslmode=require",
            "postgres://db.example/db?sslmode=verify-full",
            "postgres://localhost/db?sslmode=require",
            "postgres://127.0.0.1:6432/db?sslmode=verify-full",
            "postgres://[2001:db8::1]/db?sslmode=require",
            // PlanetScale's documented form.
            "postgresql://u:p@db.example:5432/postgres?sslmode=verify-full&sslrootcert=system",
            "postgres://db.example/db?sslrootcert=system&sslmode=require",
            // As in libpq: the system roots make verify-full the default.
            "postgres://db.example/db?sslrootcert=system",
            "postgres://localhost/db?sslrootcert=system",
            "postgres://db.example/db?ssl%6Dode=verify%2Dfull",
            "postgres://db.example/db?sslrootcert=%73ystem",
            "postgres://db.example,db2.example:6432/db?sslmode=require",
            "postgres://db.example/db?sslmode=require&host=db2.example",
            "postgres://db.example/db?hostaddr=192.0.2.1&sslmode=require",
            "postgres://u:p%3F%26@db.example/db?application_name=a%3Db&sslmode=require",
            "postgres://u:p?w@db.example/db?sslmode=require",
            "postgres://db.example/db?sslmode=require&sslnegotiation=postgres",
        ] {
            let config = postgres(url).expect(url);
            assert_eq!(config.get_ssl_mode(), SslMode::Require, "{url}");
            assert_eq!(config.get_ssl_negotiation(), SslNegotiation::Postgres);
        }
        let kept = postgres("postgres://u:p%3F%26@db.example/db?application_name=a%3Db&sslmode=require&connect_timeout=5").unwrap();
        assert_eq!(kept.get_password(), Some(&b"p?&"[..]));
        assert_eq!(kept.get_application_name(), Some("a=b"));
        assert_eq!(kept.get_connect_timeout(), Some(&Duration::from_secs(5)));
        let raw = postgres("postgres://u:p?w@db.example/db?sslmode=require").unwrap();
        assert_eq!(raw.get_password(), Some(&b"p?w"[..]));
        assert_eq!(raw.get_hosts(), [Host::Tcp("db.example".into())]);
        let addressed =
            postgres("postgres://db.example/db?hostaddr=192.0.2.1&sslmode=require").unwrap();
        assert_eq!(
            addressed.get_hostaddrs(),
            ["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        for url in [
            // Modes this server does not have, or does not spell that way.
            "postgres://db.example/db?sslmode=allow",
            "postgres://db.example/db?sslmode=verify-ca",
            "postgres://db.example/db?sslmode=REQUIRE",
            "postgres://db.example/db?sslmode=require%20",
            "postgres://db.example/db?sslmode=",
            "postgres://db.example/db?sslmode",
            "postgres://db.example/db?sslmode=%FF",
            // Said twice.
            "postgres://db.example/db?sslmode=require&sslmode=require",
            "postgres://db.example/db?sslmode=require&ssl%6Dode=disable",
            "postgres://db.example/db?sslrootcert=system&sslrootcert=system",
            "postgres://db.example/db?sslmode=require&sslnegotiation=direct&sslnegotiation=direct",
            // Trust other than the built-in roots, or a client certificate.
            "postgres://localhost/db?sslrootcert=/some/file",
            "postgres://db.example/db?sslmode=require&sslrootcert=/etc/ssl/ca.pem",
            "postgres://db.example/db?sslmode=require&sslrootcert=System",
            "postgres://db.example/db?sslmode=require&sslrootcert=",
            "postgres://db.example/db?sslmode=require&sslcert=/c.pem",
            "postgres://db.example/db?sslmode=require&sslkey=/k.pem",
            "postgres://db.example/db?sslmode=require&sslpassword=x",
            "postgres://db.example/db?sslmode=require&sslcrl=/crl.pem",
            "postgres://db.example/db?sslmode=require&sslsni=0",
            "postgres://db.example/db?requiressl=1",
            // The system roots with a mode that does not verify.
            "postgres://localhost/db?sslmode=disable&sslrootcert=system",
            "postgres://localhost/db?sslmode=prefer&sslrootcert=system",
            // TLS first, with no request for it: not offered.
            "postgres://db.example/db?sslmode=require&sslnegotiation=direct",
            "postgres://db.example/db?sslnegotiation=direct&sslrootcert=system",
            "postgres://db.example/db?sslmode=require&sslnegotiation=%64irect",
            "postgres://localhost/db?sslnegotiation=direct",
            "postgres://localhost/db?sslmode=disable&sslnegotiation=direct",
            "postgres://db.example/db?sslmode=require&sslnegotiation=Direct",
            "postgres://db.example/db?sslmode=require&sslnegotiation=",
            // No name to verify.
            "postgres://%2Frun%2Fpostgresql/db?sslmode=require",
            "postgres://localhost,%2Frun%2Fpostgresql/db?sslmode=require",
            "postgres:///db?hostaddr=192.0.2.1&sslmode=require",
            "postgres:///db?hostaddr=127.0.0.1&sslmode=require",
            "postgres://db..example/db?sslmode=require",
            // Malformed parameters.
            "postgres://db.example/db?sslmode=require&",
            "postgres://db.example/db?&sslmode=require",
        ] {
            assert_eq!(postgres(url), None, "{url}");
        }
    }

    #[test]
    fn statements_are_unnamed_unless_prepared_is_asked_for() {
        let mode = |vars: &[(&str, &str)]| {
            load(vars).map(|config| config.owned.unwrap().connection.statements)
        };
        assert_eq!(mode(&[UPSTREAM, LOCAL]), Ok(Statements::Unnamed));
        let unnamed = ("NIGHTMAIL_DB_STATEMENTS", "unnamed");
        assert_eq!(mode(&[UPSTREAM, LOCAL, unnamed]), Ok(Statements::Unnamed));
        let prepared = ("NIGHTMAIL_DB_STATEMENTS", "prepared");
        assert_eq!(mode(&[UPSTREAM, LOCAL, prepared]), Ok(Statements::Prepared));
        // Never through the pooler's port, whichever of the hosts has it.
        for url in [
            "postgres://localhost:6432/db",
            "postgres://localhost:5432,localhost:6432/db",
            "postgres://db.example/db?sslmode=require&port=6432",
        ] {
            let pooled = ("DATABASE_URL", url);
            let refused = mode(&[UPSTREAM, pooled, prepared]);
            assert_eq!(refused, Err(Invalid("NIGHTMAIL_DB_STATEMENTS")), "{url}");
            assert_eq!(mode(&[UPSTREAM, pooled]), Ok(Statements::Unnamed));
        }
    }

    #[test]
    fn invalid_values_are_refused() {
        for (name, values) in [
            (
                "HOST",
                &["", "nowhere", "127.0.0.1:80", "0.0.0.0", "::", "192.0.2.1"][..],
            ),
            ("PORT", &["", "-1", "65536", "http"]),
            (
                "NIGHTMAIL_TS_UPSTREAM",
                &[
                    "",
                    "127.0.0.1:8787",
                    "https://127.0.0.1:8787",
                    "http://127.0.0.1",
                    "http://127.0.0.1:0",
                    "http://:8787",
                    "http://127.0.0.1:8787/",
                    "http://127.0.0.1:8787/api",
                    "http://127.0.0.1:8787?a=1",
                    "http://127.0.0.1:8787#a",
                    "http://user:secret@127.0.0.1:8787",
                ],
            ),
            (
                "NIGHTMAIL_UPSTREAM_HEADER_TIMEOUT_MS",
                &["", "0", "-1", "1.5", "soon", "99999999999"],
            ),
            ("DATABASE_URL", &["", "postgres://db.example/db"]),
            ("NIGHTMAIL_DB_POOL", &["", "0", "33", "-1", "four"]),
            (
                "NIGHTMAIL_DB_STATEMENTS",
                &["", "fast", "Prepared", "named", "unnamed "],
            ),
            (
                "API_RATE_LIMIT_PER_MINUTE",
                &["", "59", "100001", "1200.5", "-60", "many"],
            ),
            (
                "ACCOUNT_ISSUER",
                &[
                    " ",
                    "account.anoma.ly",
                    "http://account.anoma.ly",
                    "https://",
                    "https:///x",
                ],
            ),
            ("MULTI_TENANT", &["", "TRUE", "1", "yes"]),
        ] {
            for value in values {
                let refused = load(&[(name, value), UPSTREAM]);
                assert_eq!(refused, Err(Invalid(name)), "{name}={value:?}");
            }
        }
        assert_eq!(load(&[]), Err(Invalid("NIGHTMAIL_TS_UPSTREAM")));
    }

    const SENDS_ON: (&str, &str) = ("NIGHTMAIL_RS_SENDS", "self-hosted-simulated");

    fn startup() -> Value {
        let file: Value = serde_json::from_str(crate::admit::POLICY_FILE).unwrap();
        file["startup"].clone()
    }

    fn sends(vars: &[(&str, &str)]) -> Result<bool, Invalid> {
        let mut all = vec![UPSTREAM, LOCAL];
        all.extend_from_slice(vars);
        load(&all).map(|config| config.owned.unwrap().sends)
    }

    #[test]
    fn sends_are_off_unless_asked_for_and_then_need_the_database() {
        assert_eq!(sends(&[]), Ok(false));
        assert_eq!(sends(&[SENDS_ON]), Ok(true));
        assert_eq!(
            load(&[UPSTREAM, SENDS_ON]),
            Err(Invalid("NIGHTMAIL_RS_SENDS"))
        );
        for value in [
            "",
            "on",
            "true",
            "Self-hosted-simulated",
            "self-hosted-simulated ",
            "self-hosted",
            "hosted",
        ] {
            assert_eq!(
                sends(&[("NIGHTMAIL_RS_SENDS", value)]),
                Err(Invalid("NIGHTMAIL_RS_SENDS")),
                "{value:?}"
            );
        }
        // Off, none of the start-up rules is read: today's behaviour.
        let mut every = vec![("MULTI_TENANT", "true"), ("ENABLE_LIVE_SES", "true")];
        for name in startup()["refuse"].as_object().unwrap().keys() {
            every.push((String::leak(name.clone()), "1"));
        }
        assert_eq!(sends(&every), Ok(false));
    }

    /// Generated from policy.json: every value outside a mode's defaults refuses, every default starts.
    #[test]
    fn each_mode_setting_starts_only_at_its_defaults() {
        let modes = startup()["mode"].as_object().unwrap().clone();
        for name in ["MULTI_TENANT", "ENABLE_LIVE_SES"] {
            assert!(modes.contains_key(name), "{name}");
        }
        for (name, mode) in &modes {
            let name: &'static str = String::leak(name.clone());
            for value in mode["other"].as_object().unwrap().keys() {
                assert_eq!(
                    sends(&[SENDS_ON, (name, value)]),
                    Err(Invalid(name)),
                    "{name}={value:?}"
                );
            }
            for value in mode["default"].as_array().unwrap() {
                let value = value.as_str().unwrap();
                let vars: &[(&str, &str)] = if value == "(absent)" {
                    &[SENDS_ON]
                } else {
                    &[SENDS_ON, (name, value)]
                };
                assert_eq!(sends(vars), Ok(true), "{name}={value:?}");
            }
        }
    }

    /// Generated from policy.json: a refused setting stops the start with its example and with an empty value; an ignored
    /// one does not.
    #[test]
    fn refused_settings_stop_the_start_and_ignored_ones_do_not() {
        let startup = startup();
        let refused = startup["refuse"].as_object().unwrap();
        assert!(!refused.is_empty());
        for (name, rule) in refused {
            let name: &'static str = String::leak(name.clone());
            for value in [rule["example"].as_str().unwrap(), ""] {
                assert_eq!(
                    sends(&[SENDS_ON, (name, value)]),
                    Err(Invalid(name)),
                    "{name}={value:?}"
                );
            }
        }
        let ignored = startup["ignored"].as_object().unwrap();
        assert!(!ignored.is_empty());
        for name in ignored.keys() {
            for value in ["", "true", "https://mail.example.org"] {
                assert_eq!(
                    sends(&[SENDS_ON, (name, value)]),
                    Ok(true),
                    "{name}={value:?}"
                );
            }
        }
        // Every setting that feeds the policy is a mode, refused or ignored: none is left undecided.
        let file: Value = serde_json::from_str(crate::admit::POLICY_FILE).unwrap();
        for (key, names) in file["settings"].as_object().unwrap() {
            let Some(names) = names.as_array() else {
                continue;
            };
            for name in names {
                let name = name.as_str().unwrap();
                let decided = ["mode", "refuse", "ignored"]
                    .iter()
                    .any(|kind| startup[kind].get(name).is_some());
                assert!(
                    decided,
                    "policy.{key} is fed by {name}, which no start-up rule names"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn values_that_are_not_text_are_refused() {
        use std::os::unix::ffi::OsStringExt;
        let refused = Config::load(|_| Some(OsString::from_vec(vec![0xff])));
        assert_eq!(refused, Err(Invalid("HOST")));
    }

    #[test]
    fn idle_connections_and_old_ones_end() {
        let load = |vars: &[(&str, &str)]| {
            let vars: Vec<(String, String)> = [("DATABASE_URL", "postgres://api@127.0.0.1/db")]
                .iter()
                .chain(vars)
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            Connection::load(move |name| {
                vars.iter()
                    .find(|(known, _)| known == name)
                    .map(|(_, value)| value.into())
            })
            .map(|connection| connection.map(|c| (c.idle, c.lifetime)))
        };
        let (s, m) = (Duration::from_secs, |minutes: u64| {
            Duration::from_secs(60 * minutes)
        });
        assert_eq!(load(&[]), Ok(Some((s(30), m(30)))));
        let set = [
            ("NIGHTMAIL_DB_IDLE_MS", "1000"),
            ("NIGHTMAIL_DB_LIFETIME_MS", "60000"),
        ];
        assert_eq!(load(&set), Ok(Some((s(1), m(1)))));
        for name in ["NIGHTMAIL_DB_IDLE_MS", "NIGHTMAIL_DB_LIFETIME_MS"] {
            for refused in ["999", "0", "-1", "", "5s", "4294967296"] {
                assert_eq!(
                    load(&[(name, refused)]),
                    Err(Invalid(name)),
                    "{name}={refused}"
                );
            }
        }
    }

    #[test]
    fn the_connection_cap_is_1024_unless_set() {
        let cap = |value: Option<&str>| {
            max_connections(|name| {
                assert_eq!(name, "NIGHTMAIL_MAX_CONNECTIONS");
                value.map(OsString::from)
            })
        };
        assert_eq!(cap(None), Ok(1024));
        assert_eq!(cap(Some("1")), Ok(1));
        assert_eq!(cap(Some("65536")), Ok(65_536));
        for refused in ["0", "65537", "-1", "", "1k"] {
            assert_eq!(
                cap(Some(refused)),
                Err(Invalid("NIGHTMAIL_MAX_CONNECTIONS"))
            );
        }
    }

    #[test]
    fn direct_connections_set_statement_timeout_and_pooler_or_explicit_values_are_left_alone() {
        let opts = |vars: &[(&str, &str)]| {
            load(vars)
                .unwrap()
                .owned
                .unwrap()
                .connection
                .postgres
                .get_options()
                .map(str::to_owned)
        };
        assert_eq!(
            opts(&[UPSTREAM, LOCAL]).as_deref(),
            Some("-c statement_timeout=4500")
        );
        assert_eq!(
            opts(&[
                UPSTREAM,
                LOCAL,
                ("NIGHTMAIL_RS_SENDS", "self-hosted-simulated")
            ])
            .as_deref(),
            Some("-c statement_timeout=14000")
        );
        assert_eq!(
            opts(&[
                UPSTREAM,
                (
                    "DATABASE_URL",
                    "postgres://localhost/db?options=-c%20jit%3Doff"
                )
            ])
            .as_deref(),
            Some("-c jit=off -c statement_timeout=4500")
        );
        for explicit in [
            "-c statement_timeout=1234",
            "-cstatement_timeout=0",
            "--statement-timeout=2500",
        ] {
            let encoded = explicit.replace(' ', "%20").replace('=', "%3D");
            let url = format!("postgres://localhost/db?options={encoded}");
            assert_eq!(
                opts(&[UPSTREAM, ("DATABASE_URL", &url)]).as_deref(),
                Some(explicit)
            );
        }
        assert_eq!(
            opts(&[UPSTREAM, ("DATABASE_URL", "postgres://localhost:6432/db")]),
            None
        );
    }

    #[test]
    fn r2_public_url_and_optional_settings_soft_parse() {
        for (raw, expected) in [
            ("https://nightmail.dev", Some("https://nightmail.dev")),
            ("https://NightMail.DEV/", Some("https://nightmail.dev")),
            ("https://nightmail.dev:443", Some("https://nightmail.dev")),
            (
                "https://nightmail.dev:8443/",
                Some("https://nightmail.dev:8443"),
            ),
            ("http://127.0.0.1:8787", Some("http://127.0.0.1:8787")),
            ("http://localhost:80/", Some("http://localhost")),
            ("http://example.com", None),
            ("https://user@nightmail.dev", None),
            ("https://nightmail.dev/path", None),
            ("https://nightmail.dev?a=1", None),
            ("https://nightmail.dev#x", None),
            ("https://0192.0.2.1", None),
            ("", None),
            ("true", None),
        ] {
            assert_eq!(parse_public_url(raw).as_deref(), expected, "{raw:?}");
        }
        let owned = load(&[
            UPSTREAM,
            LOCAL,
            ("PUBLIC_URL", "https://mail.example/"),
            ("AWS_ACCESS_KEY_ID", "AKIA"),
            ("AWS_SECRET_ACCESS_KEY", "SECRET"),
            ("ENABLE_LIVE_SES", "true"),
            ("DISPATCH_DAILY_HEADROOM_PERCENT", "12.5"),
            ("OAUTH_SCOPE_PREFIX", "nightmail"),
            ("DASHBOARD_ANALYTICS", "on"),
            ("MULTI_TENANT", "true"),
            ("NIGHTMAIL_FLOWS", "on"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert_eq!(owned.public_url.as_deref(), Some("https://mail.example"));
        assert!(owned.aws_configured);
        assert_eq!(owned.live_enabled, Some(true));
        assert_eq!(owned.daily_headroom_percent.as_deref(), Some("12.5"));
        assert_eq!(owned.oauth_scope_prefix, Some("nightmail"));
        assert!(owned.dashboard_analytics);
        assert!(owned.flows);
        assert_eq!(
            owned.aws_fingerprint.as_deref(),
            Some(crate::auth::digest(r#"["AKIA","SECRET",null]"#).as_str())
        );
        // Raw AWS secret must never appear in Debug output.
        assert!(!format!("{owned:?}").contains("SECRET"));
        // Runtime credentials disable static fingerprint so routes pass through.
        let runtime_creds = load(&[
            UPSTREAM,
            LOCAL,
            ("AWS_RUNTIME_CREDENTIALS", "1"),
            ("AWS_ACCESS_KEY_ID", "AKIA"),
            ("AWS_SECRET_ACCESS_KEY", "SECRET"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert_eq!(runtime_creds.aws_fingerprint, None);
    }

    #[test]
    fn r4_webhook_keys_and_link_settings_match_typescript() {
        let root = "test-root-secret-0123456789abcdef";
        let prev = "prev-root-secret-0123456789abcdef";
        let zone = "7b0d7306312182f66e12368f93efbb96";
        let owned = load(&[
            UPSTREAM,
            LOCAL,
            ("MULTI_TENANT", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("PREVIOUS_PUBLIC_URLS", "https://bane.mx"),
            ("BANE_ROOT_SECRET", root),
            ("PREVIOUS_NIGHTMAIL_ROOT_SECRET", prev),
            ("NIGHTMAIL_LINK_HOST", "links.nightmailedge.com"),
            ("NIGHTMAIL_LINK_WARMUP", "2000:100000:36:25"),
            ("NIGHTMAIL_LINK_SAAS_ZONE_ID", zone),
            (
                "NIGHTMAIL_LINK_SAAS_TOKEN",
                "tok_0123456789abcdef0123456789",
            ),
            (
                "NIGHTMAIL_LINK_HOST_WORKSPACES",
                "ws_90b0696c835f49fbaa9396fb726e9fe2",
            ),
            ("NIGHTMAIL_BUILTIN_DOMAIN", "nightmail.email"),
            ("NIGHTMAIL_BUILTIN_SEND_SCOPE", "members"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(!owned.r4_config_ambiguous);
        assert!(owned.webhook_keys.is_some());
        assert!(!format!("{owned:?}").contains(root));
        assert!(!format!("{owned:?}").contains("tok_0123456789"));
        assert_eq!(owned.previous_public_hosts, vec!["bane.mx"]);
        assert_eq!(owned.link_host.as_deref(), Some("links.nightmailedge.com"));
        assert_eq!(
            owned.link_warmup,
            Some(LinkWarmup {
                initial: 2000,
                full: 100_000,
                days: 36,
                workspace_percent: 25,
            })
        );
        let lh = owned.link_hosts.as_ref().unwrap();
        assert_eq!(lh.target, "cname.nightmailedge.com");
        assert_eq!(
            lh.workspaces.as_deref(),
            Some(&["ws_90b0696c835f49fbaa9396fb726e9fe2".to_owned()][..])
        );
        assert_eq!(owned.builtin_domain.as_deref(), Some("nightmail.email"));
        assert_eq!(owned.builtin_scope, "members");

        // Conflicting PREVIOUS_* and ENCRYPTION_KEY disables webhook_keys so requests pass through.
        let conflict = load(&[
            UPSTREAM,
            LOCAL,
            ("NIGHTMAIL_ROOT_SECRET", root),
            ("PREVIOUS_NIGHTMAIL_ROOT_SECRET", prev),
            ("ENCRYPTION_KEY", &"ab".repeat(32)),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(conflict.webhook_keys.is_none());

        // Link host sharing site with PUBLIC_URL or PREVIOUS_PUBLIC_URLS is disabled.
        let same_site = load(&[
            UPSTREAM,
            LOCAL,
            ("MULTI_TENANT", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("PREVIOUS_PUBLIC_URLS", "https://bane.mx"),
            ("NIGHTMAIL_LINK_HOST", "links.bane.mx"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert_eq!(same_site.link_host, None);
    }

    #[test]
    fn r6a_external_io_settings_default_none_and_redact_secrets() {
        let empty = load(&[UPSTREAM, LOCAL]).unwrap().owned.unwrap();
        assert!(empty.stripe.is_none());
        assert!(empty.aws_credentials.is_none());
        assert!(empty.platform_aws_account.is_none());
        assert!(!empty.claim_fence);
        assert!(empty.s3.is_none());
        assert!(empty.mail_bucket.is_none());
        assert!(!empty.mail_store_r2);
        assert!(empty.doh_url.is_none());
        assert!(empty.doh_fallback_url.is_none());
        assert!(empty.mx_inbound_region.is_none());
        assert!(empty.receiving_mx_host.is_none());
        assert!(!empty.outbound_webhooks);
        assert!(!empty.public_image_import);
        assert!(!empty.r6_config_ambiguous);
        assert!(!empty.r6_mx_config_ambiguous);

        let full = load(&[
            UPSTREAM,
            LOCAL,
            ("MULTI_TENANT", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("ENABLE_LIVE_SES", "true"),
            ("STRIPE_SECRET_KEY", "sk_test_supersecret123"),
            ("STRIPE_WEBHOOK_SECRET", "whsec_supersecret456"),
            ("STRIPE_AUTOMATIC_TAX", "true"),
            ("STRIPE_API_BASE", "http://127.0.0.1:9999/"),
            ("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE123"),
            ("AWS_SECRET_ACCESS_KEY", "aws-secret-value-xyz"),
            ("AWS_SESSION_TOKEN", "aws-session-tok-789"),
            ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", "123456789012"),
            ("NIGHTMAIL_CLAIM_FENCE", "on"),
            ("S3_BUCKET", "fixture"),
            ("S3_ACCESS_KEY_ID", "S3RVER"),
            ("S3_SECRET_ACCESS_KEY", "s3-secret-value-000"),
            ("S3_ENDPOINT", "http://127.0.0.1:4569/"),
            ("NIGHTMAIL_MAIL_BUCKET", "nm-mail-prod"),
            ("NIGHTMAIL_MAIL_STORE", "r2"),
            ("NIGHTMAIL_DOH_URL", "default"),
            ("NIGHTMAIL_MX_INBOUND_REGION", "us-east-2"),
            ("MX_INBOUND_TOKEN", "tok"),
            ("NIGHTMAIL_RECEIVING_MX", "on"),
            ("NIGHTMAIL_RECEIVING_MX_HOST", "inbound.mx.nightmail.dev"),
            ("NIGHTMAIL_RS_WEBHOOKS", "on"),
            ("NIGHTMAIL_RS_PUBLIC_IMAGE_IMPORT", "on"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(!full.r6_config_ambiguous);
        assert!(!full.r6_mx_config_ambiguous);
        let stripe = full.stripe.as_ref().unwrap();
        assert_eq!(stripe.api_base, "http://127.0.0.1:9999");
        assert!(stripe.automatic_tax);
        assert!(!stripe.is_live());
        let s3 = full.s3.as_ref().unwrap();
        assert_eq!(s3.bucket, "fixture");
        assert_eq!(s3.region, "us-east-1");
        assert_eq!(s3.endpoint.as_deref(), Some("http://127.0.0.1:4569"));
        assert_eq!(full.mail_bucket.as_deref(), Some("nm-mail-prod"));
        assert!(full.mail_store_r2);
        let legacy_store = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://api@127.0.0.1:5432/nightmail"),
            ("BANE_MAIL_STORE", "r2"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(legacy_store.mail_store_r2);
        let overridden_store = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://api@127.0.0.1:5432/nightmail"),
            ("NIGHTMAIL_MAIL_STORE", ""),
            ("BANE_MAIL_STORE", "r2"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(!overridden_store.mail_store_r2);
        let other_store = load(&[
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787"),
            ("DATABASE_URL", "postgres://api@127.0.0.1:5432/nightmail"),
            ("MX_MAIL_STORE", "s3"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(!other_store.mail_store_r2);
        assert_eq!(
            full.doh_url.as_deref(),
            Some(crate::outbound::DEFAULT_DOH_PRIMARY)
        );
        assert_eq!(
            full.doh_fallback_url.as_deref(),
            Some(crate::outbound::DEFAULT_DOH_FALLBACK)
        );
        assert_eq!(full.mx_inbound_region.as_deref(), Some("us-east-2"));
        assert_eq!(
            full.receiving_mx_host.as_deref(),
            Some("inbound.mx.nightmail.dev")
        );
        assert!(full.outbound_webhooks);
        assert!(full.public_image_import);
        assert!(full.claim_fence);
        let dbg = format!("{full:?}");
        for secret in [
            "sk_test_supersecret123",
            "whsec_supersecret456",
            "aws-secret-value-xyz",
            "aws-session-tok-789",
            "s3-secret-value-000",
        ] {
            assert!(!dbg.contains(secret), "secret leaked in Debug: {secret}");
        }

        // Retired platform AWS account is rejected into r6_config_ambiguous.
        let retired = load(&[
            UPSTREAM,
            LOCAL,
            ("MULTI_TENANT", "true"),
            ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", "438095551154"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(retired.r6_config_ambiguous);
        assert!(retired.platform_aws_account.is_none());

        // R6b settings: NIGHTMAIL_RS_SNS (default off) and NIGHTMAIL_BYO_V2 (hosted only).
        assert!(!empty.sns_ingress);
        assert_eq!(empty.byo_v2, Some(false));
        assert!(!full.sns_ingress);
        assert_eq!(full.byo_v2, Some(false));
        let r6b = load(&[
            UPSTREAM,
            LOCAL,
            ("MULTI_TENANT", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            (
                "NIGHTMAIL_ROOT_SECRET",
                "0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ("NIGHTMAIL_RS_SNS", "on"),
            ("NIGHTMAIL_BYO_V2", "true"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(!r6b.r6_config_ambiguous);
        assert!(r6b.sns_ingress);
        assert_eq!(r6b.byo_v2, Some(true));
        let wk = r6b.webhook_keys.as_ref().unwrap();
        assert!(wk.has_domain_connect_return());
        assert!(wk.verify_domain_connect_return(
            "eyJ3b3Jrc3BhY2VJZCI6IndzXzEiLCJ1c2VySWQiOiJ1c3JfMSIsImRvbWFpbklkIjoiZG9tXzEiLCJleHAiOjQxMDI0NDQ4MDAwMDB9",
            "AzPyx2i__YvWeZSRBH4bE2O_8yJT2Upp-cIARF1jcQo",
        ));
        assert!(!wk.verify_domain_connect_return(
            "eyJ3b3Jrc3BhY2VJZCI6IndzXzEiLCJ1c2VySWQiOiJ1c3JfMSIsImRvbWFpbklkIjoiZG9tXzEiLCJleHAiOjQxMDI0NDQ4MDAwMDB9",
            &"A".repeat(43),
        ));
        assert!(!wk.verify_domain_connect_return("eyJ3b3Jrc3BhY2VJZCI6IndzXzEiLCJ1c2VySWQiOiJ1c3JfMSIsImRvbWFpbklkIjoiZG9tXzEiLCJleHAiOjQxMDI0NDQ4MDAwMDB9", "short"));
        let bad_byo = load(&[
            UPSTREAM,
            LOCAL,
            ("MULTI_TENANT", "true"),
            ("NIGHTMAIL_BYO_V2", "maybe"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(bad_byo.r6_config_ambiguous);
        assert_eq!(bad_byo.byo_v2, None);
        let bad_sns = load(&[UPSTREAM, LOCAL, ("NIGHTMAIL_RS_SNS", "true")])
            .unwrap()
            .owned
            .unwrap();
        assert!(bad_sns.r6_config_ambiguous);
        assert!(!bad_sns.sns_ingress);

        // R7 settings: NIGHTMAIL_BROWSER_CDP_URL, JEVF_*, JEV_*_LIMIT_BYTES, preview_image_tag.
        assert_eq!(empty.browser_cdp_url, None);
        assert_eq!(empty.jevf, None);
        assert_eq!(empty.screen_message_limit_bytes, 64 * 1024);
        assert_eq!(empty.screen_campaign_limit_bytes, 128 * 1024);
        assert!(!empty.r7_config_ambiguous);
        let r7 = load(&[
            UPSTREAM,
            LOCAL,
            ("NIGHTMAIL_BROWSER_CDP_URL", "http://127.0.0.1:9222/"),
            ("JEVF_API_KEY", "secret-jevf-key"),
            ("JEVF_ENDPOINT", "https://classifier.example/v1/systemone"),
            ("JEVF_MODEL", "jevf-v2"),
            ("JEVF_SECONDARY_API_KEY", "secret-sec-key"),
            (
                "JEVF_SECONDARY_ENDPOINT",
                "https://backup.example/v1/systemone",
            ),
            ("JEVF_SECONDARY_MODEL", "jevf-backup"),
            ("JEVF_DEADLINE_MS", "2500"),
            ("JEVF_SCREEN_THRESHOLD", "0.75"),
            ("JEVF_MAX_CONCURRENCY", "12"),
            ("JEV_MESSAGE_LIMIT_BYTES", "32768"),
            ("JEV_CAMPAIGN_LIMIT_BYTES", "196608"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(!r7.r7_config_ambiguous);
        assert_eq!(
            r7.browser_cdp_url.as_ref().unwrap().authority(),
            "127.0.0.1:9222"
        );
        assert_eq!(r7.screen_message_limit_bytes, 32768);
        assert_eq!(r7.screen_campaign_limit_bytes, 196608);
        let jevf = r7.jevf.as_ref().unwrap();
        assert_eq!(jevf.api_key(), "secret-jevf-key");
        assert_eq!(jevf.model, "jevf-v2");
        assert_eq!(jevf.deadline_ms, 2500);
        assert_eq!(jevf.screen_threshold, 0.75);
        assert_eq!(jevf.max_concurrency, 12);
        assert_eq!(jevf.secondary.as_ref().unwrap().api_key(), "secret-sec-key");
        assert_eq!(jevf.secondary.as_ref().unwrap().model, "jevf-backup");
        let dbg = format!("{jevf:?}");
        assert!(!dbg.contains("secret-jevf-key"));
        assert!(!dbg.contains("secret-sec-key"));
        assert!(BrowserCdpUrl::parse("http://[::1]:9222").is_some());
        for bad in [
            "https://127.0.0.1:9222",
            "http://localhost:9222",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:9222/json",
            "http://127.0.0.1:9222?a=1",
            "http://user@127.0.0.1:9222",
            "http://127.0.0.2:9222",
            "http://169.254.169.254:9222",
            "http://[::1%25lo0]:9222",
        ] {
            assert!(BrowserCdpUrl::parse(bad).is_none(), "{bad}");
        }
        let bad_cdp = load(&[
            UPSTREAM,
            LOCAL,
            ("NIGHTMAIL_BROWSER_CDP_URL", "http://10.0.0.1:9222"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(bad_cdp.r7_config_ambiguous);
        assert!(bad_cdp.browser_cdp_url.is_none());
        let bad_ep = load(&[
            UPSTREAM,
            LOCAL,
            ("JEVF_API_KEY", "k"),
            ("JEVF_ENDPOINT", "https://api.typesafe.ai/v1"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(bad_ep.r7_config_ambiguous);
        assert!(bad_ep.jevf.is_none());
        assert!(wk.has_preview_image());
    }

    #[test]
    fn hosted_sends_gate_and_redaction() {
        let base = |extra: &[(&str, &str)]| {
            let mut vars: Vec<(&str, &str)> = vec![
                UPSTREAM,
                LOCAL,
                ("MULTI_TENANT", "true"),
                ("ENABLE_LIVE_SES", "true"),
                ("PUBLIC_URL", "https://nightmail.dev"),
                ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                (
                    "AWS_SECRET_ACCESS_KEY",
                    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                ),
                ("JEVF_API_KEY", "jevf-secret-primary-123"),
            ];
            vars.retain(|(k, _)| !extra.iter().any(|(ek, _)| ek == k));
            vars.extend_from_slice(extra);
            load(&vars)
        };

        // Default off: loads even without hosted vars.
        let off = load(&[UPSTREAM, LOCAL]).unwrap().owned.unwrap();
        assert_eq!(off.hosted_sends, HostedSendMode::Off);
        assert!(off.hosted_send.is_none());
        let explicit_off = load(&[UPSTREAM, LOCAL, ("NIGHTMAIL_RS_HOSTED_SENDS", "off")])
            .unwrap()
            .owned
            .unwrap();
        assert_eq!(explicit_off.hosted_sends, HostedSendMode::Off);
        assert!(explicit_off.hosted_send.is_none());

        // Invalid values rejected.
        for bad in ["", "true", "1", "self-hosted-simulated", "ON"] {
            assert_eq!(
                base(&[("NIGHTMAIL_RS_HOSTED_SENDS", bad)]),
                Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS")),
                "{bad}"
            );
        }

        // Valid on & shadow modes apply SEND_STATEMENT_TIMEOUT and redact secrets.
        for (raw, expected) in [
            ("shadow", HostedSendMode::Shadow),
            ("on", HostedSendMode::On),
        ] {
            let loaded = base(&[
                ("NIGHTMAIL_RS_HOSTED_SENDS", raw),
                ("JEVF_SECONDARY_ENDPOINT", "https://backup.example/v1/one"),
                ("JEVF_SECONDARY_API_KEY", "jevf-secret-secondary-456"),
                ("NIGHTMAIL_REGIONAL_SENDING", "true"),
                ("NIGHTMAIL_TRUSTED_POOL", "true"),
                (
                    "NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE",
                    "ws_0123456789abcdef0123456789abcdef",
                ),
                (
                    "OPERATOR_SLACK_WEBHOOK_URL",
                    "https://hooks.slack.com/services/T0/B0/SECRET",
                ),
                ("NIGHTMAIL_ORIGIN_MODE", "owned"),
            ])
            .unwrap()
            .owned
            .unwrap();
            assert_eq!(loaded.hosted_sends, expected);
            let hs = loaded.hosted_send.as_ref().unwrap();
            assert!(hs.hosted_screen);
            assert!(hs.trusted_pool);
            assert!(hs.require_dmarc_for_bulk);
            assert!(hs.operator_slack_configured);
            assert_eq!(hs.screen.mode, ScreenMode::Reject);
            assert_eq!(hs.screen.jevf.model, "jevf");
            assert_eq!(hs.screen.jevf.deadline_ms, 5_000);
            assert_eq!(hs.screen.secondary.as_ref().unwrap().model, "jevf");
            assert!(
                loaded
                    .connection
                    .postgres
                    .get_options()
                    .unwrap_or_default()
                    .contains("statement_timeout=14000")
            );
            let dbg = format!("{hs:?}");
            assert!(!dbg.contains("jevf-secret-primary-123"));
            assert!(!dbg.contains("jevf-secret-secondary-456"));
            assert!(!dbg.contains("hooks.slack.com"));
        }

        // Preconditions rejected for both shadow and on.
        for mode in ["shadow", "on"] {
            let m = ("NIGHTMAIL_RS_HOSTED_SENDS", mode);
            assert_eq!(load(&[UPSTREAM, m]), Err(Invalid("DATABASE_URL")));
            assert_eq!(
                load(&[UPSTREAM, LOCAL, m, ("ENABLE_LIVE_SES", "true")]),
                Err(Invalid("MULTI_TENANT"))
            );
            assert_eq!(
                load(&[UPSTREAM, LOCAL, m, ("MULTI_TENANT", "true")]),
                Err(Invalid("ENABLE_LIVE_SES"))
            );
            assert_eq!(
                load(&[
                    UPSTREAM,
                    LOCAL,
                    m,
                    ("MULTI_TENANT", "true"),
                    ("ENABLE_LIVE_SES", "true"),
                    ("PUBLIC_URL", "http://localhost:8787"),
                ]),
                Err(Invalid("PUBLIC_URL"))
            );
            assert_eq!(
                load(&[
                    UPSTREAM,
                    LOCAL,
                    m,
                    ("MULTI_TENANT", "true"),
                    ("ENABLE_LIVE_SES", "true"),
                    ("PUBLIC_URL", "https://nightmail.dev"),
                ]),
                Err(Invalid("AWS_ACCESS_KEY_ID"))
            );
            assert_eq!(
                base(&[m, ("AWS_RUNTIME_CREDENTIALS", "1")]),
                Err(Invalid("AWS_RUNTIME_CREDENTIALS"))
            );
            assert_eq!(
                base(&[m, ("NIGHTMAIL_HOSTED_SCREEN", "false")]),
                Err(Invalid("NIGHTMAIL_HOSTED_SCREEN"))
            );
            assert_eq!(
                base(&[m, ("JEVF_API_KEY", "")]),
                Err(Invalid("JEVF_API_KEY"))
            );
            assert_eq!(
                base(&[m, ("JEVF_ENDPOINT", "http://example.com/v1")]),
                Err(Invalid("JEVF_ENDPOINT"))
            );
            assert_eq!(
                base(&[m, ("JEVF_ENDPOINT", "https://opencode.ai/v1")]),
                Err(Invalid("JEVF_ENDPOINT"))
            );
            assert_eq!(
                base(&[m, ("JEVF_ENDPOINT", "https://api.typesafe.ai/v1")]),
                Err(Invalid("JEVF_ENDPOINT"))
            );
            assert_eq!(
                base(&[m, ("JEVF_SECONDARY_ENDPOINT", "https://backup.example/v1")]),
                Err(Invalid("JEVF_SECONDARY_API_KEY"))
            );
            assert_eq!(
                base(&[m, ("JEVF_SECONDARY_API_KEY", "sec-key")]),
                Err(Invalid("JEVF_SECONDARY_ENDPOINT"))
            );
            assert_eq!(
                base(&[m, ("NIGHTMAIL_ORIGIN_MODE", "reads")]),
                Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS"))
            );
            assert_eq!(
                base(&[m, ("NIGHTMAIL_ORIGIN_MODE", "shadow")]),
                Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS"))
            );
        }
    }

    #[test]
    fn hosted_sends_extended_gate() {
        use std::os::unix::ffi::OsStringExt;

        let base = |extra: &[(&str, &str)]| {
            let mut vars: Vec<(&str, &str)> = vec![
                UPSTREAM,
                LOCAL,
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
            ];
            vars.retain(|(k, _)| !extra.iter().any(|(ek, _)| ek == k));
            vars.extend_from_slice(extra);
            load(&vars)
        };

        // Default off, even when NIGHTMAIL_RS_HOSTED_SENDS=on.
        let default_off = base(&[]).unwrap().owned.unwrap();
        assert!(!default_off.hosted_sends_extended);
        assert!(!default_off.hosted_send.as_ref().unwrap().has_ramp_lines);
        assert!(
            !load(&[UPSTREAM, LOCAL])
                .unwrap()
                .owned
                .unwrap()
                .hosted_sends_extended
        );
        assert!(load(&[UPSTREAM]).unwrap().owned.is_none());

        // Explicit off allowed with or without DATABASE_URL / hosted sends.
        assert!(
            !load(&[
                UPSTREAM,
                LOCAL,
                ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "off")
            ])
            .unwrap()
            .owned
            .unwrap()
            .hosted_sends_extended
        );
        assert!(
            load(&[UPSTREAM, ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "off")])
                .unwrap()
                .owned
                .is_none()
        );

        // Invalid UTF-8 and unknown values rejected even without DATABASE_URL.
        let bad_utf8 = Config::load(|name| match name {
            "NIGHTMAIL_TS_UPSTREAM" => Some("http://127.0.0.1:9".into()),
            "NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED" => Some(OsString::from_vec(vec![0xff])),
            _ => None,
        });
        assert_eq!(bad_utf8, Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED")));
        for bad in ["", "true", "1", "shadow", "ON"] {
            assert_eq!(
                base(&[("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", bad)]),
                Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED")),
                "{bad}"
            );
            assert_eq!(
                load(&[UPSTREAM, ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", bad)]),
                Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED")),
                "no-db {bad}"
            );
        }

        // Requires NIGHTMAIL_RS_HOSTED_SENDS=on (rejects unset, off, and shadow).
        assert_eq!(
            load(&[
                UPSTREAM,
                LOCAL,
                ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "on")
            ]),
            Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED"))
        );
        assert_eq!(
            base(&[
                ("NIGHTMAIL_RS_HOSTED_SENDS", "off"),
                ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "on")
            ]),
            Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED"))
        );
        assert_eq!(
            base(&[
                ("NIGHTMAIL_RS_HOSTED_SENDS", "shadow"),
                ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "on")
            ]),
            Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED"))
        );

        // Enabled when NIGHTMAIL_RS_HOSTED_SENDS=on and all preconditions hold; tracks NIGHTMAIL_RAMP.
        let enabled = base(&[
            ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "on"),
            ("NIGHTMAIL_RAMP", "{}"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(enabled.hosted_sends.is_on());
        assert!(enabled.hosted_sends_extended);
        assert!(enabled.hosted_send.as_ref().unwrap().has_ramp_lines);

        // Still mutually exclusive with NIGHTMAIL_RS_SENDS and reads/shadow origin modes.
        assert_eq!(
            load(&[
                UPSTREAM,
                LOCAL,
                SENDS_ON,
                ("NIGHTMAIL_RS_HOSTED_SENDS", "on"),
                ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "on"),
            ]),
            Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS"))
        );
        for origin_mode in ["reads", "shadow"] {
            assert_eq!(
                base(&[
                    ("NIGHTMAIL_ORIGIN_MODE", origin_mode),
                    ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "on"),
                ]),
                Err(Invalid("NIGHTMAIL_RS_HOSTED_SENDS")),
                "{origin_mode}"
            );
        }
    }

    #[test]
    fn dispatch_defaults_off_and_fails_closed() {
        let base = |extra: &[(&str, &str)]| {
            let mut vars = vec![
                UPSTREAM,
                LOCAL,
                ("MULTI_TENANT", "true"),
                ("ENABLE_LIVE_SES", "true"),
                ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                (
                    "AWS_SECRET_ACCESS_KEY",
                    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                ),
                (
                    "NIGHTMAIL_DISPATCH_DB_PATH",
                    "/var/lib/nightmail-dispatch/queue.db",
                ),
                ("NIGHTMAIL_DISPATCH_TAG_PREFIX", "nightmail"),
            ];
            vars.retain(|(k, _)| !extra.iter().any(|(ek, _)| ek == k));
            vars.extend_from_slice(extra);
            load(&vars)
        };

        let off = load(&[UPSTREAM, LOCAL]).unwrap().owned.unwrap();
        assert_eq!(off.dispatch_mode, DispatchMode::Off);
        assert!(off.dispatch.is_none());

        let explicit_off = load(&[UPSTREAM, LOCAL, ("NIGHTMAIL_RS_DISPATCH", "off")])
            .unwrap()
            .owned
            .unwrap();
        assert_eq!(explicit_off.dispatch_mode, DispatchMode::Off);
        assert!(explicit_off.dispatch.is_none());

        assert_eq!(
            load(&[UPSTREAM, ("NIGHTMAIL_RS_DISPATCH", "bogus")]),
            Err(Invalid("NIGHTMAIL_RS_DISPATCH"))
        );

        for mode in ["shadow", "on"] {
            assert_eq!(
                load(&[UPSTREAM, ("NIGHTMAIL_RS_DISPATCH", mode)]),
                Err(Invalid("DATABASE_URL"))
            );
            assert_eq!(
                load(&[UPSTREAM, LOCAL, ("NIGHTMAIL_RS_DISPATCH", mode)]),
                Err(Invalid("MULTI_TENANT"))
            );
            assert_eq!(
                load(&[
                    UPSTREAM,
                    LOCAL,
                    ("MULTI_TENANT", "true"),
                    ("NIGHTMAIL_RS_DISPATCH", mode),
                ]),
                Err(Invalid("ENABLE_LIVE_SES"))
            );
            assert_eq!(
                load(&[
                    UPSTREAM,
                    LOCAL,
                    ("MULTI_TENANT", "true"),
                    ("ENABLE_LIVE_SES", "true"),
                    ("NIGHTMAIL_RS_DISPATCH", mode),
                ]),
                Err(Invalid("AWS_ACCESS_KEY_ID"))
            );
            assert_eq!(
                load(&[
                    UPSTREAM,
                    LOCAL,
                    ("MULTI_TENANT", "true"),
                    ("ENABLE_LIVE_SES", "true"),
                    ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                    ("AWS_SECRET_ACCESS_KEY", "secret"),
                    ("NIGHTMAIL_RS_DISPATCH", mode),
                ]),
                Err(Invalid("NIGHTMAIL_DISPATCH_DB_PATH"))
            );
            assert_eq!(
                load(&[
                    UPSTREAM,
                    LOCAL,
                    ("MULTI_TENANT", "true"),
                    ("ENABLE_LIVE_SES", "true"),
                    ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                    ("AWS_SECRET_ACCESS_KEY", "secret"),
                    ("NIGHTMAIL_RS_DISPATCH", mode),
                    (
                        "NIGHTMAIL_DISPATCH_DB_PATH",
                        "/var/lib/nightmail-dispatch/queue.db",
                    ),
                ]),
                Err(Invalid("NIGHTMAIL_DISPATCH_TAG_PREFIX"))
            );
            for bad_prefix in ["", "NIGHTMAIL", "Bane", " nightmail ", "other"] {
                assert_eq!(
                    base(&[
                        ("NIGHTMAIL_RS_DISPATCH", mode),
                        ("NIGHTMAIL_DISPATCH_TAG_PREFIX", bad_prefix),
                    ]),
                    Err(Invalid("NIGHTMAIL_DISPATCH_TAG_PREFIX")),
                    "{mode}/{bad_prefix:?}"
                );
            }
            for origin_mode in ["reads", "shadow"] {
                assert_eq!(
                    base(&[
                        ("NIGHTMAIL_RS_DISPATCH", mode),
                        ("NIGHTMAIL_ORIGIN_MODE", origin_mode),
                    ]),
                    Err(Invalid("NIGHTMAIL_RS_DISPATCH")),
                    "{mode}/{origin_mode}"
                );
            }
            let loaded = if mode == "on" {
                base(&[
                    ("NIGHTMAIL_RS_DISPATCH", mode),
                    ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", "123456789012"),
                ])
            } else {
                base(&[("NIGHTMAIL_RS_DISPATCH", mode)])
            }
            .unwrap()
            .owned
            .unwrap();
            let d = loaded.dispatch.as_ref().unwrap();
            assert_eq!(d.mode.as_str(), mode);
            assert_eq!(d.tag_prefix, DispatchTagPrefix::Nightmail);
            assert_eq!(d.slot, DispatchSlot::Blue);
            assert_eq!(d.pull_batch, 500);
            assert_eq!(d.claim_batch, 32);
            assert_eq!(d.concurrency, 64);
            assert!(d.listen_postgres.is_some());
        }

        // Relative, traversal, trailing-slash, and control-char DB paths are rejected.
        for bad_path in [
            "",
            "queue.db",
            ":memory:",
            "/tmp/../queue.db",
            "/tmp/",
            "/tmp/a\nb",
        ] {
            assert_eq!(
                load(&[
                    UPSTREAM,
                    LOCAL,
                    ("MULTI_TENANT", "true"),
                    ("ENABLE_LIVE_SES", "true"),
                    ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                    ("AWS_SECRET_ACCESS_KEY", "secret"),
                    ("NIGHTMAIL_RS_DISPATCH", "on"),
                    ("NIGHTMAIL_DISPATCH_DB_PATH", bad_path),
                ]),
                Err(Invalid("NIGHTMAIL_DISPATCH_DB_PATH")),
                "{bad_path:?}"
            );
        }

        // Pooled port 6432 disables fallback LISTEN and is refused when passed explicitly.
        let pooled = load(&[
            UPSTREAM,
            ("DATABASE_URL", "postgres://api:pw@127.0.0.1:6432/nightmail"),
            ("MULTI_TENANT", "true"),
            ("ENABLE_LIVE_SES", "true"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            ("AWS_SECRET_ACCESS_KEY", "secret"),
            ("NIGHTMAIL_RS_DISPATCH", "on"),
            ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", "123456789012"),
            (
                "NIGHTMAIL_DISPATCH_DB_PATH",
                "/var/lib/nightmail-dispatch/queue.db",
            ),
            ("NIGHTMAIL_DISPATCH_TAG_PREFIX", "nightmail"),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert!(pooled.dispatch.as_ref().unwrap().listen_postgres.is_none());

        assert_eq!(
            base(&[
                ("NIGHTMAIL_RS_DISPATCH", "on"),
                (
                    "NIGHTMAIL_DISPATCH_DIRECT_DATABASE_URL",
                    "postgres://api:pw@127.0.0.1:6432/nightmail",
                ),
            ]),
            Err(Invalid("NIGHTMAIL_DISPATCH_DIRECT_DATABASE_URL"))
        );

        // Explicit direct URL is parsed and redacted in Debug; slot/node/partitions validated.
        let full = base(&[
            ("NIGHTMAIL_RS_DISPATCH", "on"),
            ("NIGHTMAIL_ORIGIN_MODE", "owned"),
            ("NIGHTMAIL_DISPATCH_TAG_PREFIX", "bane"),
            ("NIGHTMAIL_DISPATCH_NODE_ID", "dispatch-1"),
            ("NIGHTMAIL_DISPATCH_SLOT", "green"),
            (
                "NIGHTMAIL_DISPATCH_DIRECT_DATABASE_URL",
                "postgres://api:super-secret@127.0.0.1:5432/nightmail",
            ),
            (
                "NIGHTMAIL_DISPATCH_PARTITIONS",
                "123456789012:us-east-1:0/2, 123456789012:us-east-2, 123456789012:us-east-1:0/2",
            ),
            ("NIGHTMAIL_DISPATCH_PULL_BATCH", "250"),
            ("NIGHTMAIL_DISPATCH_CLAIM_BATCH", "50"),
            ("NIGHTMAIL_DISPATCH_CONCURRENCY", "128"),
            ("NIGHTMAIL_DISPATCH_READ_CONNS", "4"),
            ("DISPATCH_BULK_SEND", "on"),
        ])
        .unwrap()
        .owned
        .unwrap();
        let d = full.dispatch.as_ref().unwrap();
        assert_eq!(d.tag_prefix, DispatchTagPrefix::Bane);
        assert_eq!(d.node_id.as_deref(), Some("dispatch-1"));
        assert_eq!(d.slot, DispatchSlot::Green);
        assert_eq!(
            d.partitions,
            vec!["123456789012:us-east-1:0/2", "123456789012:us-east-2"]
        );
        assert!(d.rust_partitions.is_empty());
        assert!(d.bulk_send);
        let debug = format!("{d:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("[configured]"));
        assert!(
            d.listen_postgres
                .as_ref()
                .unwrap()
                .get_options()
                .is_none_or(|o| !o.contains("statement_timeout"))
        );

        // Bounds and poll ordering fail closed.
        for (k, v) in [
            ("NIGHTMAIL_DISPATCH_SLOT", "red"),
            ("NIGHTMAIL_DISPATCH_NODE_ID", "bad host"),
            ("NIGHTMAIL_DISPATCH_PARTITIONS", "not-a-partition"),
            ("NIGHTMAIL_DISPATCH_PULL_BATCH", "0"),
            ("NIGHTMAIL_DISPATCH_PULL_BATCH", "1001"),
            ("NIGHTMAIL_DISPATCH_CLAIM_BATCH", "101"),
            ("NIGHTMAIL_DISPATCH_CONCURRENCY", "513"),
            ("NIGHTMAIL_DISPATCH_READ_CONNS", "5"),
            ("NIGHTMAIL_DISPATCH_LEASE_TTL_MS", "4999"),
            ("NIGHTMAIL_DISPATCH_POLL_ACTIVE_MS", "3000"),
            ("DISPATCH_RATE_FACTOR", "0.05"),
            ("DISPATCH_TARGET_RATE", "100001"),
            ("DISPATCH_BULK_SEND", "yes"),
            ("HOSTED_CUSTOMER_SHARE_PERCENT", "101"),
        ] {
            let extra = if k == "NIGHTMAIL_DISPATCH_PARTITIONS" {
                vec![("NIGHTMAIL_RS_DISPATCH", "on"), (k, v)]
            } else {
                vec![
                    ("NIGHTMAIL_RS_DISPATCH", "on"),
                    ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", "123456789012"),
                    (k, v),
                ]
            };
            assert_eq!(base(&extra), Err(Invalid(k)), "{k}={v}");
        }
    }

    #[test]
    fn dispatch_partitions_reject_mixed_shard_layouts() {
        let with_partitions = |value: &str| {
            load(&[
                UPSTREAM,
                LOCAL,
                ("MULTI_TENANT", "true"),
                ("ENABLE_LIVE_SES", "true"),
                ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                ("AWS_SECRET_ACCESS_KEY", "secret"),
                ("NIGHTMAIL_RS_DISPATCH", "on"),
                (
                    "NIGHTMAIL_DISPATCH_DB_PATH",
                    "/var/lib/nightmail-dispatch/queue.db",
                ),
                ("NIGHTMAIL_DISPATCH_TAG_PREFIX", "nightmail"),
                ("NIGHTMAIL_DISPATCH_PARTITIONS", value),
            ])
        };
        for mixed in [
            "123456789012:us-east-1,123456789012:us-east-1:0/2",
            "123456789012:us-east-1:0/2,123456789012:us-east-1",
            "123456789012:us-east-1:0/2,123456789012:us-east-1:1/4",
        ] {
            assert_eq!(
                with_partitions(mixed),
                Err(Invalid("NIGHTMAIL_DISPATCH_PARTITIONS")),
                "{mixed}"
            );
        }
        let ok = with_partitions(
            "123456789012:us-east-1:0/2,123456789012:us-east-1:1/2,123456789012:us-east-2",
        )
        .unwrap()
        .owned
        .unwrap();
        assert_eq!(ok.dispatch.unwrap().partitions.len(), 3);
    }

    #[test]
    fn dispatch_on_requires_platform_account_or_explicit_partitions() {
        let base = |extra: &[(&str, &str)]| {
            let mut vars = vec![
                UPSTREAM,
                LOCAL,
                ("MULTI_TENANT", "true"),
                ("ENABLE_LIVE_SES", "true"),
                ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                ("AWS_SECRET_ACCESS_KEY", "secret"),
                (
                    "NIGHTMAIL_DISPATCH_DB_PATH",
                    "/var/lib/nightmail-dispatch/queue.db",
                ),
                ("NIGHTMAIL_DISPATCH_TAG_PREFIX", "nightmail"),
            ];
            vars.extend_from_slice(extra);
            load(&vars)
        };

        assert_eq!(
            base(&[("NIGHTMAIL_RS_DISPATCH", "on")]),
            Err(Invalid("NIGHTMAIL_PLATFORM_AWS_ACCOUNT"))
        );
        for bad_account in ["", "438095551154"] {
            assert_eq!(
                base(&[
                    ("NIGHTMAIL_RS_DISPATCH", "on"),
                    ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", bad_account),
                ]),
                Err(Invalid("NIGHTMAIL_PLATFORM_AWS_ACCOUNT")),
                "{bad_account:?}"
            );
        }
        assert!(
            base(&[
                ("NIGHTMAIL_RS_DISPATCH", "on"),
                ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", "123456789012"),
            ])
            .is_ok()
        );
        assert!(
            base(&[
                ("NIGHTMAIL_RS_DISPATCH", "on"),
                ("NIGHTMAIL_DISPATCH_PARTITIONS", "123456789012:us-east-1"),
            ])
            .is_ok()
        );
        assert!(base(&[("NIGHTMAIL_RS_DISPATCH", "shadow")]).is_ok());
        assert!(base(&[("NIGHTMAIL_RS_DISPATCH", "off")]).is_ok());
        assert!(load(&[UPSTREAM, LOCAL]).is_ok());
    }

    #[test]
    fn dispatch_rust_partitions_validated_and_allow_empty() {
        let base = |extra: &[(&str, &str)]| {
            let mut vars = vec![
                UPSTREAM,
                LOCAL,
                ("MULTI_TENANT", "true"),
                ("ENABLE_LIVE_SES", "true"),
                ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                ("AWS_SECRET_ACCESS_KEY", "secret"),
                ("NIGHTMAIL_RS_DISPATCH", "on"),
                (
                    "NIGHTMAIL_DISPATCH_DB_PATH",
                    "/var/lib/nightmail-dispatch/queue.db",
                ),
                ("NIGHTMAIL_DISPATCH_TAG_PREFIX", "nightmail"),
                ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", "123456789012"),
            ];
            vars.extend_from_slice(extra);
            load(&vars)
        };

        // Unset, empty, and whitespace-only default to empty (unlike NIGHTMAIL_DISPATCH_PARTITIONS).
        assert!(
            base(&[])
                .unwrap()
                .owned
                .unwrap()
                .dispatch
                .unwrap()
                .rust_partitions
                .is_empty()
        );
        for empty in ["", "   "] {
            assert!(
                base(&[("NIGHTMAIL_DISPATCH_RUST_PARTITIONS", empty)])
                    .unwrap()
                    .owned
                    .unwrap()
                    .dispatch
                    .unwrap()
                    .rust_partitions
                    .is_empty(),
                "{empty:?}"
            );
            assert_eq!(
                base(&[("NIGHTMAIL_DISPATCH_PARTITIONS", empty)]),
                Err(Invalid("NIGHTMAIL_DISPATCH_PARTITIONS")),
                "{empty:?}"
            );
        }

        // Valid entries are trimmed, deduplicated in order, and preserve base/sharded layouts.
        let parsed = base(&[(
            "NIGHTMAIL_DISPATCH_RUST_PARTITIONS",
            " 123456789012:us-east-1:0/2 , 123456789012:us-east-2 , 123456789012:us-east-1:0/2, 123456789012:us-east-1:1/2 ",
        )])
        .unwrap()
        .owned
        .unwrap()
        .dispatch
        .unwrap();
        assert_eq!(
            parsed.rust_partitions,
            vec![
                "123456789012:us-east-1:0/2",
                "123456789012:us-east-2",
                "123456789012:us-east-1:1/2",
            ]
        );

        // Invalid syntax, trailing commas, and mixed shard layouts are rejected.
        for bad in [
            "not-a-partition",
            ",",
            "123456789012:us-east-1,",
            ",123456789012:us-east-1",
            "123456789012:us-east-1,not-a-partition",
            "123456789012:us-east-1:00/2",
            "123456789012:us-east-1,123456789012:us-east-1:0/2",
            "123456789012:us-east-1:0/2,123456789012:us-east-1:1/4",
        ] {
            assert_eq!(
                base(&[("NIGHTMAIL_DISPATCH_RUST_PARTITIONS", bad)]),
                Err(Invalid("NIGHTMAIL_DISPATCH_RUST_PARTITIONS")),
                "{bad}"
            );
        }

        // Cap at 64 unique entries (duplicates do not count toward the limit).
        let mut sixty_four: Vec<String> = (0..64)
            .map(|i| format!("123456789012:us-east-1:{i}/64"))
            .collect();
        sixty_four.push("123456789012:us-east-1:0/64".to_owned());
        let sixty_four_str = sixty_four.join(",");
        assert_eq!(
            base(&[("NIGHTMAIL_DISPATCH_RUST_PARTITIONS", &sixty_four_str)])
                .unwrap()
                .owned
                .unwrap()
                .dispatch
                .unwrap()
                .rust_partitions
                .len(),
            64
        );
        let sixty_five_str = (0..65)
            .map(|i| format!("123456789012:us-east-1:{i}/128"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            base(&[("NIGHTMAIL_DISPATCH_RUST_PARTITIONS", &sixty_five_str)]),
            Err(Invalid("NIGHTMAIL_DISPATCH_RUST_PARTITIONS"))
        );
    }
}
