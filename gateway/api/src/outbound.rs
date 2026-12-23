//! Shared outbound HTTP/1.1 client, SSRF guard, AWS SigV4 signer, S3/R2 helpers, and DoH client.
//!
//! Uses only crates already declared in `gateway/api/Cargo.toml` (`tokio-rustls`, `webpki-roots`,
//! `hyper`, `hyper-util`, `axum`, `ring`, `sha2`, `serde`, `serde_json`, `tokio`).
//!
//! Security invariants:
//! - Automatic redirects are never followed; 3xx responses are returned directly to callers.
//! - User-supplied URLs (`Trust::PublicHttps`) must be `https://` DNS names (no IP literals,
//!   userinfo, fragments, or internal/reserved host suffixes). DNS is resolved once, **every**
//!   returned IP is checked against non-global ranges (`is_global_ip`), and TCP connects directly
//!   to the pinned `SocketAddr` while TLS verifies SNI + certificate chain against the hostname.
//! - Configured endpoints (`Trust::Configured`) may use `http://` only when the operator's own
//!   configuration env var specifies `http://` (e.g. `S3_ENDPOINT=http://127.0.0.1:...` in tests).
//! - Connect timeout, total request deadline, and maximum response body cap are always enforced.
//! - `OutboundError` never carries secrets, headers, or URLs.

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::body::{Body, HttpBody as _};
use axum::http::header::{ACCEPT, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, RANGE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use ring::hmac;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::clock;
use crate::config::{AwsCredentials, S3Config};
use crate::reads::webhook_crypto::encode_hex;

pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub(crate) const DOH_MAX_RESPONSE_BYTES: usize = 64 * 1024;
pub(crate) const DEFAULT_DOH_PRIMARY: &str = "https://cloudflare-dns.com/dns-query";
pub(crate) const DEFAULT_DOH_FALLBACK: &str = "https://dns.google/resolve";

/// `api/src/webhooks/crypto.ts:64` blocked host suffixes (shared with public-image import).
const BASE_BLOCKED_SUFFIXES: [&str; 8] = [
    "localhost",
    "local",
    "internal",
    "invalid",
    "test",
    "home",
    "lan",
    "arpa",
];

/// Failure from an outbound request. Never carries secret values, headers, or URLs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutboundError {
    InvalidUrl(&'static str),
    AddressBlocked,
    DnsFailed,
    ConnectFailed,
    TlsFailed,
    Timeout,
    HttpFailed,
    ResponseTooLarge,
    InvalidResponse(&'static str),
}

impl OutboundError {
    pub(crate) fn is_tls(self) -> bool {
        matches!(self, Self::TlsFailed)
    }

    pub(crate) fn is_timeout(self) -> bool {
        matches!(self, Self::Timeout)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scheme {
    Http,
    Https,
}

/// Strictly parsed ASCII HTTP(S) URL without userinfo or fragments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedUrl {
    pub(crate) scheme: Scheme,
    /// Lowercase hostname, without surrounding `[...]` for IPv6 literals.
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Canonical `Host` header value (default port omitted; IPv6 bracketed).
    pub(crate) host_header: String,
    /// Raw path starting with `/`.
    pub(crate) path: String,
    /// Raw query string without leading `?`.
    pub(crate) query: Option<String>,
}

impl ParsedUrl {
    pub(crate) fn parse(raw: &str) -> Result<Self, OutboundError> {
        if raw.is_empty()
            || !raw.is_ascii()
            || raw.bytes().any(|b| {
                b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'#' | b'\\')
            })
        {
            return Err(OutboundError::InvalidUrl("syntax"));
        }
        let (scheme, rest, default_port) = if let Some((s, r)) = raw.split_once("://") {
            if s.eq_ignore_ascii_case("https") {
                (Scheme::Https, r, 443u16)
            } else if s.eq_ignore_ascii_case("http") {
                (Scheme::Http, r, 80u16)
            } else {
                return Err(OutboundError::InvalidUrl("scheme"));
            }
        } else {
            return Err(OutboundError::InvalidUrl("scheme"));
        };
        let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let tail = &rest[auth_end..];
        if authority.is_empty() || authority.contains('@') {
            return Err(OutboundError::InvalidUrl("authority"));
        }
        let (host_lower, is_v6, explicit_port) = if let Some(after_open) =
            authority.strip_prefix('[')
        {
            let close = after_open
                .find(']')
                .ok_or(OutboundError::InvalidUrl("ipv6"))?;
            let inside = &after_open[..close];
            let port_part = &after_open[close + 1..];
            if inside.is_empty() || inside.contains('%') || inside.parse::<Ipv6Addr>().is_err() {
                return Err(OutboundError::InvalidUrl("ipv6"));
            }
            let port = parse_optional_port(port_part)?;
            (inside.to_ascii_lowercase(), true, port)
        } else if let Some((h, p)) = authority.split_once(':') {
            if h.is_empty() || p.contains(':') {
                return Err(OutboundError::InvalidUrl("authority"));
            }
            let port = parse_port(p)?;
            (h.to_ascii_lowercase(), false, Some(port))
        } else {
            (authority.to_ascii_lowercase(), false, None)
        };
        let port = explicit_port.unwrap_or(default_port);
        let host_header = match (is_v6, port == default_port) {
            (true, true) => format!("[{host_lower}]"),
            (true, false) => format!("[{host_lower}]:{port}"),
            (false, true) => host_lower.clone(),
            (false, false) => format!("{host_lower}:{port}"),
        };
        let (path, query) = if tail.is_empty() {
            ("/".to_owned(), None)
        } else if let Some(q) = tail.strip_prefix('?') {
            ("/".to_owned(), Some(q.to_owned()))
        } else if let Some((p, q)) = tail.split_once('?') {
            (p.to_owned(), Some(q.to_owned()))
        } else {
            (tail.to_owned(), None)
        };
        Ok(Self {
            scheme,
            host: host_lower,
            port,
            host_header,
            path,
            query,
        })
    }

    pub(crate) fn path_and_query(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{q}", self.path),
            None => self.path.clone(),
        }
    }

    pub(crate) fn origin(&self) -> String {
        let s = match self.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        format!("{s}://{}", self.host_header)
    }
}

fn parse_optional_port(rest: &str) -> Result<Option<u16>, OutboundError> {
    if rest.is_empty() {
        return Ok(None);
    }
    let digits = rest
        .strip_prefix(':')
        .ok_or(OutboundError::InvalidUrl("port"))?;
    parse_port(digits).map(Some)
}

fn parse_port(digits: &str) -> Result<u16, OutboundError> {
    if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OutboundError::InvalidUrl("port"));
    }
    let port: u16 = digits
        .parse()
        .map_err(|_| OutboundError::InvalidUrl("port"))?;
    if port == 0 {
        return Err(OutboundError::InvalidUrl("port"));
    }
    Ok(port)
}

/// Returns `true` iff `ip` is globally routable, mirroring `api/src/adapters/node.ts isGlobalAddress`
/// plus strict checks for NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), IPv4-mapped/compatible/translated
/// addresses, CGNAT, RFC1918, loopback, link-local (cloud metadata), ULA, multicast, and reserved ranges.
pub(crate) fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && (b == 0 || b == 168))
        || (a == 198 && matches!(b, 18 | 19 | 51))
        || (a == 203 && b == 0)
        || a >= 224)
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Unspecified (::) and loopback (::1) and deprecated IPv4-compatible (::/96).
    if s[0..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    // IPv4-mapped (::ffff:0:0/96): check the embedded IPv4 address.
    if s[0..6] == [0, 0, 0, 0, 0, 0xffff] {
        let embedded = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        );
        return is_global_v4(embedded);
    }
    // IPv4-translated (::ffff:0:0:0/96).
    if s[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return false;
    }
    // Well-known NAT64 prefix (64:ff9b::/96) and local-use NAT64 (64:ff9b:1::/48).
    if s[0] == 0x0064 && s[1] == 0xff9b {
        if s[2..6] == [0, 0, 0, 0] {
            let embedded = Ipv4Addr::new(
                (s[6] >> 8) as u8,
                (s[6] & 0xff) as u8,
                (s[7] >> 8) as u8,
                (s[7] & 0xff) as u8,
            );
            return is_global_v4(embedded);
        }
        return false;
    }
    // Discard (0100::/16 as in node.ts), 6to4 (2002::/16), documentation (2001:db8::/32),
    // ULA (fc00::/7), link-local (fe80::/10), site-local (fec0::/10), multicast (ff00::/8).
    !((s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] & 0xff00) == 0xff00
        || s[0] == 0x2002
        || s[0] == 0x0100
        || (s[0] == 0x2001 && s[1] == 0x0db8))
}

/// Returns `true` if `host` (lowercase, unbracketed) is an IP literal, lacks a dot, ends with `.`,
/// names `metadata.google.internal`, or ends with a reserved/internal TLD suffix.
pub(crate) fn is_blocked_hostname(host: &str, extra_suffixes: &[&str]) -> bool {
    if host.is_empty()
        || !host.contains('.')
        || host.ends_with('.')
        || host.starts_with('.')
        || host.parse::<IpAddr>().is_ok()
        || host == "metadata.google.internal"
    {
        return true;
    }
    BASE_BLOCKED_SUFFIXES
        .iter()
        .chain(extra_suffixes)
        .any(|suffix| {
            host == *suffix
                || (host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
        })
}

/// Trust boundary governing scheme and SSRF checks for an outbound request.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Trust<'a> {
    /// User-supplied HTTPS URL: rejects IP literals, blocked suffixes, `own_hosts`, and non-global
    /// DNS answers, then connects to the pinned `SocketAddr` with strict TLS verification.
    PublicHttps {
        allow_custom_port: bool,
        extra_blocked_suffixes: &'a [&'a str],
        own_hosts: &'a [&'a str],
    },
    /// Fixed/operator-configured endpoint (Stripe, AWS, S3/R2, DoH). Allows `http://` only when the
    /// configured URL itself starts with `http://` (e.g. `S3_ENDPOINT=http://127.0.0.1:...`).
    Configured,
}

pub(crate) struct HttpRequest<'a> {
    pub(crate) method: Method,
    pub(crate) url: &'a str,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
    pub(crate) trust: Trust<'a>,
    pub(crate) connect_timeout: Duration,
    pub(crate) timeout: Duration,
    pub(crate) max_response_bytes: usize,
}

#[derive(Debug)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Vec<u8>,
}

static TLS_CONFIG: LazyLock<Option<Arc<ClientConfig>>> = LazyLock::new(|| {
    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()));
    let roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()
        .map(|cfg| Arc::new(cfg.with_root_certificates(roots).with_no_client_auth()))
});

fn tls_connector() -> Result<TlsConnector, OutboundError> {
    TLS_CONFIG
        .as_ref()
        .cloned()
        .map(TlsConnector::from)
        .ok_or(OutboundError::TlsFailed)
}

/// HTTP/1.1 keep-alive idle timeout for the pooled `Trust::Configured` client (SESv2 / JevF).
pub(crate) const POOLED_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Which exchange phase a pooled outbound failure occurred in (for JevF `CONTENT_SCREEN_CALL` logs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HttpPhase {
    Headers,
    Body,
}

#[derive(Debug)]
pub(crate) struct PooledResponse {
    pub(crate) response: HttpResponse,
    pub(crate) headers_elapsed: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PooledError {
    pub(crate) error: OutboundError,
    pub(crate) phase: HttpPhase,
    pub(crate) http_status: Option<u16>,
    pub(crate) headers_elapsed: Option<Duration>,
    pub(crate) response_bytes: usize,
}

type PooledClient =
    hyper_util::client::legacy::Client<hyper_rustls::HttpsConnector<HttpConnector>, Body>;

static POOLED_CLIENT: LazyLock<Option<PooledClient>> = LazyLock::new(|| {
    let cfg = TLS_CONFIG.as_ref()?.as_ref().clone();
    let mut http = HttpConnector::new();
    http.set_nodelay(true);
    http.set_connect_timeout(Some(DEFAULT_CONNECT_TIMEOUT));
    http.enforce_http(false);
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(cfg)
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    Some(
        hyper_util::client::legacy::Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(POOLED_IDLE_TIMEOUT)
            // Strictly single-attempt (maxAttempts = 1): never silently replay a POST on a pooled socket.
            .retry_canceled_requests(false)
            .build(connector),
    )
});

/// Sends one HTTP/1.1 keep-alive request to a strictly operator-configured endpoint
/// (`Trust::Configured` only — never pass user-supplied URLs). Never follows redirects and never
/// retries canceled requests (`maxAttempts = 1`).
#[allow(dead_code)]
pub(crate) async fn send_pooled(
    method: Method,
    url: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<HttpResponse, OutboundError> {
    send_pooled_detailed(
        method,
        url,
        headers,
        body,
        timeout,
        max_response_bytes,
        true,
    )
    .await
    .map(|ok| ok.response)
    .map_err(|err| err.error)
}

/// Like [`send_pooled`], returning header latency and failure phase. When `read_non_2xx_body` is
/// `false`, non-2xx responses return `Ok` immediately with an empty body without reading or
/// enforcing `max_response_bytes` (matching `api/src/screening/classifier.ts jevQuestions`).
pub(crate) async fn send_pooled_detailed(
    method: Method,
    url: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    timeout: Duration,
    max_response_bytes: usize,
    read_non_2xx_body: bool,
) -> Result<PooledResponse, PooledError> {
    let parsed = ParsedUrl::parse(url).map_err(|error| PooledError {
        error,
        phase: HttpPhase::Headers,
        http_status: None,
        headers_elapsed: None,
        response_bytes: 0,
    })?;
    send_pooled_parsed(
        &parsed,
        method,
        headers,
        body,
        timeout,
        max_response_bytes,
        read_non_2xx_body,
    )
    .await
}

async fn send_pooled_parsed(
    parsed: &ParsedUrl,
    method: Method,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    timeout: Duration,
    max_response_bytes: usize,
    read_non_2xx_body: bool,
) -> Result<PooledResponse, PooledError> {
    let head_err = |error| PooledError {
        error,
        phase: HttpPhase::Headers,
        http_status: None,
        headers_elapsed: None,
        response_bytes: 0,
    };
    let client = POOLED_CLIENT
        .as_ref()
        .ok_or_else(|| head_err(OutboundError::TlsFailed))?;
    let uri_str = format!("{}{}", parsed.origin(), parsed.path_and_query());
    let uri = uri_str
        .parse::<axum::http::Uri>()
        .map_err(|_| head_err(OutboundError::InvalidUrl("uri")))?;
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    let host_val = HeaderValue::from_str(&parsed.host_header)
        .map_err(|_| head_err(OutboundError::InvalidUrl("host")))?;
    builder = builder.header(HOST, host_val);
    let mut has_content_length = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("connection") {
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        let hn = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| head_err(OutboundError::InvalidUrl("header")))?;
        let hv = HeaderValue::from_str(&value)
            .map_err(|_| head_err(OutboundError::InvalidUrl("header")))?;
        builder = builder.header(hn, hv);
    }
    if !has_content_length
        && (!body.is_empty() || matches!(method, Method::POST | Method::PUT | Method::PATCH))
    {
        builder = builder.header(CONTENT_LENGTH, HeaderValue::from(body.len()));
    }
    let request = builder
        .body(Body::from(body))
        .map_err(|_| head_err(OutboundError::HttpFailed))?;
    let started = Instant::now();
    let deadline = started + timeout;
    let response = match timeout_at(deadline, client.request(request)).await {
        Err(_) => return Err(head_err(OutboundError::Timeout)),
        Ok(Err(err)) => {
            let kind = if err.is_connect() {
                OutboundError::ConnectFailed
            } else {
                OutboundError::HttpFailed
            };
            return Err(head_err(kind));
        }
        Ok(Ok(response)) => response,
    };
    let headers_elapsed = started.elapsed();
    let status = response.status().as_u16();
    let resp_headers = response.headers().clone();
    if max_response_bytes == 0 || (!read_non_2xx_body && !(200..300).contains(&status)) {
        return Ok(PooledResponse {
            response: HttpResponse {
                status,
                headers: resp_headers,
                body: Vec::new(),
            },
            headers_elapsed,
        });
    }
    if let Some(len) = resp_headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && len > max_response_bytes
    {
        return Err(PooledError {
            error: OutboundError::ResponseTooLarge,
            phase: HttpPhase::Body,
            http_status: Some(status),
            headers_elapsed: Some(headers_elapsed),
            response_bytes: len,
        });
    }
    let mut incoming = response.into_body();
    let mut out = Vec::new();
    while let Some(frame) = match timeout_at(
        deadline,
        poll_fn(|cx| Pin::new(&mut incoming).poll_frame(cx)),
    )
    .await
    {
        Ok(frame) => frame,
        Err(_) => {
            return Err(PooledError {
                error: OutboundError::Timeout,
                phase: HttpPhase::Body,
                http_status: Some(status),
                headers_elapsed: Some(headers_elapsed),
                response_bytes: out.len(),
            });
        }
    } {
        let frame = frame.map_err(|_| PooledError {
            error: OutboundError::HttpFailed,
            phase: HttpPhase::Body,
            http_status: Some(status),
            headers_elapsed: Some(headers_elapsed),
            response_bytes: out.len(),
        })?;
        if let Ok(data) = frame.into_data() {
            let next_len = out.len().saturating_add(data.len());
            if next_len > max_response_bytes {
                return Err(PooledError {
                    error: OutboundError::ResponseTooLarge,
                    phase: HttpPhase::Body,
                    http_status: Some(status),
                    headers_elapsed: Some(headers_elapsed),
                    response_bytes: next_len,
                });
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(PooledResponse {
        response: HttpResponse {
            status,
            headers: resp_headers,
            body: out,
        },
        headers_elapsed,
    })
}
/// Validates `url` under `trust`, connects with `connect_timeout`, and completes one HTTP/1.1
/// request/response exchange within `timeout` without following redirects.
pub(crate) async fn send(req: HttpRequest<'_>) -> Result<HttpResponse, OutboundError> {
    let parsed = ParsedUrl::parse(req.url)?;
    send_parsed(
        parsed,
        req.method,
        req.headers,
        req.body,
        req.trust,
        req.connect_timeout,
        req.timeout,
        req.max_response_bytes,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_parsed(
    parsed: ParsedUrl,
    method: Method,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    trust: Trust<'_>,
    connect_timeout: Duration,
    total_timeout: Duration,
    max_response_bytes: usize,
) -> Result<HttpResponse, OutboundError> {
    let must_be_global = match trust {
        Trust::PublicHttps {
            allow_custom_port,
            extra_blocked_suffixes,
            own_hosts,
        } => {
            if parsed.scheme != Scheme::Https {
                return Err(OutboundError::InvalidUrl("https_required"));
            }
            if !allow_custom_port && parsed.port != 443 {
                return Err(OutboundError::InvalidUrl("port"));
            }
            let normalized = parsed.host.trim_end_matches('.');
            if parsed.host.ends_with('.')
                || is_blocked_hostname(&parsed.host, extra_blocked_suffixes)
            {
                return Err(OutboundError::AddressBlocked);
            }
            if own_hosts
                .iter()
                .any(|own| own.trim_end_matches('.').eq_ignore_ascii_case(normalized))
            {
                return Err(OutboundError::AddressBlocked);
            }
            true
        }
        Trust::Configured => false,
    };

    let deadline = Instant::now() + total_timeout;
    let connect_deadline = (Instant::now() + connect_timeout).min(deadline);

    let addrs = resolve_addrs(&parsed.host, parsed.port, connect_deadline, must_be_global).await?;
    let stream = connect_pinned(&addrs, connect_deadline).await?;
    stream.set_nodelay(true).unwrap_or_default();

    match parsed.scheme {
        Scheme::Http => {
            drive_http1(
                stream,
                &parsed,
                method,
                headers,
                body,
                deadline,
                max_response_bytes,
            )
            .await
        }
        Scheme::Https => {
            let connector = tls_connector()?;
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| OutboundError::InvalidUrl("host"))?;
            let tls = timeout_at(connect_deadline, connector.connect(server_name, stream))
                .await
                .map_err(|_| OutboundError::Timeout)?
                .map_err(|_| OutboundError::TlsFailed)?;
            drive_http1(
                tls,
                &parsed,
                method,
                headers,
                body,
                deadline,
                max_response_bytes,
            )
            .await
        }
    }
}

async fn resolve_addrs(
    host: &str,
    port: u16,
    deadline: Instant,
    must_be_global: bool,
) -> Result<Vec<SocketAddr>, OutboundError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if must_be_global && !is_global_ip(ip) {
            return Err(OutboundError::AddressBlocked);
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let resolved: Vec<SocketAddr> = timeout_at(deadline, lookup_host((host, port)))
        .await
        .map_err(|_| OutboundError::Timeout)?
        .map_err(|_| OutboundError::DnsFailed)?
        .collect();
    if resolved.is_empty() {
        return Err(OutboundError::DnsFailed);
    }
    if must_be_global && !resolved.iter().all(|addr| is_global_ip(addr.ip())) {
        return Err(OutboundError::AddressBlocked);
    }
    Ok(resolved)
}

async fn connect_pinned(
    addrs: &[SocketAddr],
    deadline: Instant,
) -> Result<TcpStream, OutboundError> {
    let mut last_err = OutboundError::ConnectFailed;
    for &addr in addrs {
        match timeout_at(deadline, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(_)) => last_err = OutboundError::ConnectFailed,
            Err(_) => return Err(OutboundError::Timeout),
        }
    }
    Err(last_err)
}

async fn drive_http1<S>(
    stream: S,
    parsed: &ParsedUrl,
    method: Method,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    deadline: Instant,
    max_response_bytes: usize,
) -> Result<HttpResponse, OutboundError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = timeout_at(
        deadline,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    .map_err(|_| OutboundError::Timeout)?
    .map_err(|_| OutboundError::HttpFailed)?;
    let conn_task = tokio::spawn(conn);

    let result = async {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(parsed.path_and_query());
        let host_val = HeaderValue::from_str(&parsed.host_header)
            .map_err(|_| OutboundError::InvalidUrl("host"))?;
        builder = builder
            .header(HOST, host_val)
            .header(CONNECTION, HeaderValue::from_static("close"));
        let mut has_content_length = false;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("connection") {
                continue;
            }
            if name.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            }
            let hn = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| OutboundError::InvalidUrl("header"))?;
            let hv =
                HeaderValue::from_str(&value).map_err(|_| OutboundError::InvalidUrl("header"))?;
            builder = builder.header(hn, hv);
        }
        if !has_content_length
            && (!body.is_empty() || matches!(method, Method::POST | Method::PUT | Method::PATCH))
        {
            builder = builder.header(CONTENT_LENGTH, HeaderValue::from(body.len()));
        }
        let request = builder
            .body(Body::from(body))
            .map_err(|_| OutboundError::HttpFailed)?;
        let response = timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| OutboundError::Timeout)?
            .map_err(|_| OutboundError::HttpFailed)?;
        let status = response.status().as_u16();
        let resp_headers = response.headers().clone();
        if max_response_bytes == 0 {
            return Ok(HttpResponse {
                status,
                headers: resp_headers,
                body: Vec::new(),
            });
        }
        if let Some(len) = resp_headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            && len > max_response_bytes
        {
            return Err(OutboundError::ResponseTooLarge);
        }
        let mut incoming = response.into_body();
        let mut out = Vec::new();
        while let Some(frame) = timeout_at(
            deadline,
            poll_fn(|cx| Pin::new(&mut incoming).poll_frame(cx)),
        )
        .await
        .map_err(|_| OutboundError::Timeout)?
        {
            let frame = frame.map_err(|_| OutboundError::HttpFailed)?;
            if let Ok(data) = frame.into_data() {
                if out.len().saturating_add(data.len()) > max_response_bytes {
                    return Err(OutboundError::ResponseTooLarge);
                }
                out.extend_from_slice(&data);
            }
        }
        Ok(HttpResponse {
            status,
            headers: resp_headers,
            body: out,
        })
    }
    .await;

    conn_task.abort();
    result
}

// ── AWS SigV4 ────────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
pub(crate) struct AwsAuth<'a> {
    pub(crate) access_key_id: &'a str,
    pub(crate) secret_access_key: &'a str,
    pub(crate) session_token: Option<&'a str>,
    pub(crate) region: &'a str,
    pub(crate) service: &'a str,
}

impl<'a> AwsAuth<'a> {
    pub(crate) fn from_creds(creds: &'a AwsCredentials, region: &'a str, service: &'a str) -> Self {
        Self {
            access_key_id: creds.access_key_id(),
            secret_access_key: creds.secret_access_key(),
            session_token: creds.session_token(),
            region,
            service,
        }
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex(&digest)
}

/// RFC 3986 / AWS SigV4 URI encoding (uppercase hex). Keeps `/` when `encode_slash` is `false`.
pub(crate) fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/')
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// `application/x-www-form-urlencoded` encoding matching `URLSearchParams`.
pub(crate) fn form_urlencode(pairs: &[(&str, &str)]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    fn push_part(out: &mut String, s: &str) {
        for &b in s.as_bytes() {
            if b == b' ' {
                out.push('+');
            } else if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') {
                out.push(b as char);
            } else {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        push_part(&mut out, k);
        out.push('=');
        push_part(&mut out, v);
    }
    out
}

fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn aws_uri_encode_bytes(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Formats UTC epoch seconds into `(amz_date, date_stamp)` (`YYYYMMDDTHHMMSSZ`, `YYYYMMDD`).
pub(crate) fn amz_timestamps(unix_secs: i64) -> Option<(String, String)> {
    const DAY_SECS: i64 = 86_400;
    let (year, month, day) = clock::civil_from_days(unix_secs.div_euclid(DAY_SECS));
    if !(0..=9999).contains(&year) {
        return None;
    }
    let secs = unix_secs.rem_euclid(DAY_SECS);
    let hour = secs / 3600;
    let minute = (secs / 60) % 60;
    let second = secs % 60;
    Some((
        format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z"),
        format!("{year:04}{month:02}{day:02}"),
    ))
}

fn now_unix_secs() -> i64 {
    clock::unix_ms().div_euclid(1000)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn sigv4_signature(auth: &AwsAuth<'_>, date_stamp: &str, string_to_sign: &str) -> String {
    let mut k_secret = Vec::with_capacity(4 + auth.secret_access_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(auth.secret_access_key.as_bytes());
    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, auth.region.as_bytes());
    let k_service = hmac_sha256(&k_region, auth.service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    encode_hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()))
}

fn canonical_query_from_raw(query: Option<&str>) -> String {
    let Some(q) = query.filter(|q| !q.is_empty()) else {
        return String::new();
    };
    let mut pairs: Vec<(String, String)> = q
        .split('&')
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (
                aws_uri_encode_bytes(&percent_decode_bytes(k)),
                aws_uri_encode_bytes(&percent_decode_bytes(v)),
            ),
            None => (
                aws_uri_encode_bytes(&percent_decode_bytes(part)),
                String::new(),
            ),
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn collapse_header_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut in_ws = false;
    for ch in value.trim().chars() {
        if ch.is_ascii_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

fn canonical_uri_for(service: &str, path: &str) -> String {
    let p = if path.is_empty() { "/" } else { path };
    // S3 signs the single-encoded URI path; other AWS REST services (e.g. SESv2) double-encode.
    if service == "s3" {
        p.to_owned()
    } else {
        aws_uri_encode(p, false)
    }
}

/// Computes AWS SigV4 signed headers (including `Authorization`, `x-amz-date`,
/// `x-amz-content-sha256`, optional `x-amz-security-token`, and any `extra_headers`).
pub(crate) fn sigv4_sign_headers(
    auth: &AwsAuth<'_>,
    method: &str,
    parsed: &ParsedUrl,
    extra_headers: &[(String, String)],
    payload_hash: &str,
    unix_secs: i64,
) -> Result<Vec<(String, String)>, OutboundError> {
    let (amz_date, date_stamp) =
        amz_timestamps(unix_secs).ok_or(OutboundError::InvalidUrl("clock"))?;
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    map.insert("host".to_owned(), vec![parsed.host_header.clone()]);
    map.insert("x-amz-date".to_owned(), vec![amz_date.clone()]);
    map.insert(
        "x-amz-content-sha256".to_owned(),
        vec![payload_hash.to_owned()],
    );
    if let Some(token) = auth.session_token {
        map.insert("x-amz-security-token".to_owned(), vec![token.to_owned()]);
    }
    for (name, value) in extra_headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "authorization"
                | "x-amz-date"
                | "x-amz-content-sha256"
                | "x-amz-security-token"
        ) {
            continue;
        }
        map.entry(lower)
            .or_default()
            .push(collapse_header_value(value));
    }
    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(map.len());
    for (name, values) in &map {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&values.join(","));
        canonical_headers.push('\n');
        signed_names.push(name.as_str());
    }
    let signed_headers = signed_names.join(";");
    let canonical_uri = canonical_uri_for(auth.service, &parsed.path);
    let canonical_query = canonical_query_from_raw(parsed.query.as_deref());
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{}/{}/aws4_request", auth.region, auth.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signature = sigv4_signature(auth, &date_stamp, &string_to_sign);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        auth.access_key_id
    );

    let mut out = Vec::with_capacity(extra_headers.len() + 4);
    out.push(("x-amz-date".to_owned(), amz_date));
    out.push(("x-amz-content-sha256".to_owned(), payload_hash.to_owned()));
    if let Some(token) = auth.session_token {
        out.push(("x-amz-security-token".to_owned(), token.to_owned()));
    }
    for (name, value) in extra_headers {
        let lower = name.to_ascii_lowercase();
        if !matches!(
            lower.as_str(),
            "host"
                | "authorization"
                | "x-amz-date"
                | "x-amz-content-sha256"
                | "x-amz-security-token"
        ) {
            out.push((lower, value.clone()));
        }
    }
    out.push(("authorization".to_owned(), authorization));
    Ok(out)
}

/// Builds a SigV4 query-string presigned GET URL (`UNSIGNED-PAYLOAD`, `SignedHeaders=host`).
pub(crate) fn sigv4_presign_get(
    auth: &AwsAuth<'_>,
    base_url: &str,
    extra_query: &[(&str, &str)],
    expires_secs: u32,
    unix_secs: i64,
) -> Result<String, OutboundError> {
    let parsed = ParsedUrl::parse(base_url)?;
    let (amz_date, date_stamp) =
        amz_timestamps(unix_secs).ok_or(OutboundError::InvalidUrl("clock"))?;
    let scope = format!("{date_stamp}/{}/{}/aws4_request", auth.region, auth.service);
    let credential = format!("{}/{scope}", auth.access_key_id);
    let expires = expires_secs.to_string();

    let mut pairs: Vec<(String, String)> = vec![
        ("X-Amz-Algorithm".to_owned(), "AWS4-HMAC-SHA256".to_owned()),
        (
            "X-Amz-Credential".to_owned(),
            aws_uri_encode(&credential, true),
        ),
        ("X-Amz-Date".to_owned(), amz_date.clone()),
        ("X-Amz-Expires".to_owned(), expires),
        ("X-Amz-SignedHeaders".to_owned(), "host".to_owned()),
    ];
    if let Some(token) = auth.session_token {
        pairs.push((
            "X-Amz-Security-Token".to_owned(),
            aws_uri_encode(token, true),
        ));
    }
    if let Some(q) = parsed.query.as_deref().filter(|q| !q.is_empty()) {
        for part in q.split('&') {
            match part.split_once('=') {
                Some((k, v)) => pairs.push((
                    aws_uri_encode_bytes(&percent_decode_bytes(k)),
                    aws_uri_encode_bytes(&percent_decode_bytes(v)),
                )),
                None => pairs.push((
                    aws_uri_encode_bytes(&percent_decode_bytes(part)),
                    String::new(),
                )),
            }
        }
    }
    for (k, v) in extra_query {
        pairs.push((aws_uri_encode(k, true), aws_uri_encode(v, true)));
    }
    pairs.sort();
    let canonical_query = pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical_uri = canonical_uri_for(auth.service, &parsed.path);
    let canonical_request = format!(
        "GET\n{canonical_uri}\n{canonical_query}\nhost:{}\n\nhost\nUNSIGNED-PAYLOAD",
        parsed.host_header
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signature = sigv4_signature(auth, &date_stamp, &string_to_sign);
    Ok(format!(
        "{}{}?{canonical_query}&X-Amz-Signature={signature}",
        parsed.origin(),
        parsed.path
    ))
}

/// Sends a SigV4-signed HTTP/1.1 request to a fixed/configured AWS-compatible endpoint.
pub(crate) async fn aws_signed_request(
    auth: &AwsAuth<'_>,
    method: Method,
    url: &str,
    extra_headers: &[(String, String)],
    body: Vec<u8>,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<HttpResponse, OutboundError> {
    let parsed = ParsedUrl::parse(url)?;
    let payload_hash = sha256_hex(&body);
    let signed = sigv4_sign_headers(
        auth,
        method.as_str(),
        &parsed,
        extra_headers,
        &payload_hash,
        now_unix_secs(),
    )?;
    send_parsed(
        parsed,
        method,
        signed,
        body,
        Trust::Configured,
        DEFAULT_CONNECT_TIMEOUT,
        timeout,
        max_response_bytes,
    )
    .await
}

/// Sends a SigV4-signed HTTP/1.1 keep-alive request over [`POOLED_CLIENT`] (`Trust::Configured`,
/// strictly `maxAttempts = 1`, no redirects). Used by `sends::sesv2`.
pub(crate) async fn aws_signed_request_pooled(
    auth: &AwsAuth<'_>,
    method: Method,
    url: &str,
    extra_headers: &[(String, String)],
    body: Vec<u8>,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<HttpResponse, OutboundError> {
    let parsed = ParsedUrl::parse(url)?;
    let payload_hash = sha256_hex(&body);
    let signed = sigv4_sign_headers(
        auth,
        method.as_str(),
        &parsed,
        extra_headers,
        &payload_hash,
        now_unix_secs(),
    )?;
    send_pooled_parsed(
        &parsed,
        method,
        signed,
        body,
        timeout,
        max_response_bytes,
        true,
    )
    .await
    .map(|ok| ok.response)
    .map_err(|err| err.error)
}
// ── S3 / R2 helpers ──────────────────────────────────────────────────────────────────────────

#[derive(Debug)]
pub(crate) struct S3Object {
    pub(crate) body: Vec<u8>,
}

/// Path-style when `endpoint` is set (matching `api/src/adapters/storage.ts:37`), virtual-hosted
/// standard AWS S3 otherwise.
pub(crate) fn s3_object_url(
    bucket: &str,
    region: &str,
    endpoint: Option<&str>,
    key: &str,
) -> String {
    let encoded_key = aws_uri_encode(key, false);
    match endpoint {
        Some(ep) => format!(
            "{}/{}/{encoded_key}",
            ep.trim_end_matches('/'),
            aws_uri_encode(bucket, true)
        ),
        None => format!("https://{bucket}.s3.{region}.amazonaws.com/{encoded_key}"),
    }
}

pub(crate) async fn s3_get(
    cfg: &S3Config,
    key: &str,
    range: Option<(u64, u64)>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Option<S3Object>, OutboundError> {
    s3_get_bucket(
        &cfg.credentials,
        &cfg.region,
        &cfg.bucket,
        cfg.endpoint.as_deref(),
        key,
        range,
        timeout,
        max_bytes,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn s3_get_bucket(
    creds: &AwsCredentials,
    region: &str,
    bucket: &str,
    endpoint: Option<&str>,
    key: &str,
    range: Option<(u64, u64)>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Option<S3Object>, OutboundError> {
    let url = s3_object_url(bucket, region, endpoint, key);
    let auth = AwsAuth::from_creds(creds, region, "s3");
    let mut headers = Vec::new();
    if let Some((start, end_inclusive)) = range {
        headers.push((
            RANGE.as_str().to_owned(),
            format!("bytes={start}-{end_inclusive}"),
        ));
    }
    let resp = aws_signed_request(
        &auth,
        Method::GET,
        &url,
        &headers,
        Vec::new(),
        timeout,
        max_bytes,
    )
    .await?;
    match resp.status {
        200 | 206 => Ok(Some(S3Object { body: resp.body })),
        404 => Ok(None),
        _ => Err(OutboundError::InvalidResponse("s3_status")),
    }
}

pub(crate) async fn s3_put(
    cfg: &S3Config,
    key: &str,
    body: Vec<u8>,
    content_type: &str,
    timeout: Duration,
) -> Result<(), OutboundError> {
    let url = s3_object_url(&cfg.bucket, &cfg.region, cfg.endpoint.as_deref(), key);
    let auth = AwsAuth::from_creds(&cfg.credentials, &cfg.region, "s3");
    let headers = vec![(CONTENT_TYPE.as_str().to_owned(), content_type.to_owned())];
    let resp =
        aws_signed_request(&auth, Method::PUT, &url, &headers, body, timeout, 64 * 1024).await?;
    if (200..300).contains(&resp.status) {
        Ok(())
    } else {
        Err(OutboundError::InvalidResponse("s3_status"))
    }
}

pub(crate) fn s3_presign_get(
    creds: &AwsCredentials,
    region: &str,
    bucket: &str,
    endpoint: Option<&str>,
    key: &str,
    response_content_disposition: Option<&str>,
    expires_secs: u32,
) -> Result<String, OutboundError> {
    let url = s3_object_url(bucket, region, endpoint, key);
    let auth = AwsAuth::from_creds(creds, region, "s3");
    let mut query = Vec::new();
    if let Some(disp) = response_content_disposition {
        query.push(("response-content-disposition", disp));
    }
    sigv4_presign_get(&auth, &url, &query, expires_secs, now_unix_secs())
}

// ── DoH JSON helpers ─────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub(crate) struct DohRecord {
    pub(crate) name: String,
    #[serde(rename = "type")]
    pub(crate) rtype: u16,
    pub(crate) data: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DohResponse {
    pub(crate) status: i32,
    pub(crate) truncated: bool,
    pub(crate) answer: Vec<DohRecord>,
    pub(crate) authority: Vec<DohRecord>,
}

#[derive(Deserialize)]
struct RawDohResponse {
    #[serde(rename = "Status")]
    status: i32,
    #[serde(rename = "TC", default)]
    tc: bool,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohRecord>,
    #[serde(rename = "Authority", default)]
    authority: Vec<DohRecord>,
}

pub(crate) fn build_doh_url(
    endpoint: &str,
    name: &str,
    rtype: &str,
) -> Result<String, OutboundError> {
    let _ = ParsedUrl::parse(endpoint)?;
    let sep = if endpoint.contains('?') { '&' } else { '?' };
    Ok(format!(
        "{endpoint}{sep}name={}&type={}",
        aws_uri_encode(name, true),
        aws_uri_encode(rtype, true)
    ))
}

pub(crate) fn parse_doh_response(bytes: &[u8]) -> Result<DohResponse, OutboundError> {
    let raw: RawDohResponse =
        serde_json::from_slice(bytes).map_err(|_| OutboundError::InvalidResponse("doh_json"))?;
    Ok(DohResponse {
        status: raw.status,
        truncated: raw.tc,
        answer: raw.answer,
        authority: raw.authority,
    })
}

/// Queries a single DNS-over-HTTPS JSON endpoint (`Accept: application/dns-json`, max 64 KiB).
pub(crate) async fn doh_query(
    endpoint: &str,
    name: &str,
    rtype: &str,
    timeout: Duration,
) -> Result<DohResponse, OutboundError> {
    let url = build_doh_url(endpoint, name, rtype)?;
    let resp = send(HttpRequest {
        method: Method::GET,
        url: &url,
        headers: vec![(
            ACCEPT.as_str().to_owned(),
            "application/dns-json".to_owned(),
        )],
        body: Vec::new(),
        trust: Trust::Configured,
        connect_timeout: timeout.min(DEFAULT_CONNECT_TIMEOUT),
        timeout,
        max_response_bytes: DOH_MAX_RESPONSE_BYTES,
    })
    .await?;
    if !(200..300).contains(&resp.status) {
        return Err(OutboundError::InvalidResponse("doh_status"));
    }
    parse_doh_response(&resp.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn ssrf_rejects_all_non_global_ips_and_allows_public() {
        let blocked = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.0.1.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:0:1.1.1.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1.1.1.1",
            "100::1",
            "2001:db8::1",
            "2002:c0a8:101::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_global_ip(ip), "expected blocked: {raw}");
        }
        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.167.1.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_global_ip(ip), "expected global: {raw}");
        }
    }

    #[test]
    fn blocked_hostnames_and_url_parser() {
        for bad in [
            "",
            "localhost",
            "api.localhost",
            "foo.local",
            "svc.internal",
            "metadata.google.internal",
            "printer.lan",
            "router.home",
            "1.1.1.1",
            "::1",
            "singlelabel",
            "example.com.",
            "a.arpa",
        ] {
            assert!(is_blocked_hostname(bad, &[]), "expected blocked: {bad}");
        }
        assert!(!is_blocked_hostname("hooks.example.com", &[]));
        assert!(is_blocked_hostname("hooks.example", &["example", "onion"]));
        assert!(is_blocked_hostname("abc.onion", &["example", "onion"]));

        assert!(ParsedUrl::parse("ftp://example.com/a").is_err());
        assert!(ParsedUrl::parse("https://user:pass@example.com/a").is_err());
        assert!(ParsedUrl::parse("https://example.com/a#frag").is_err());
        assert!(ParsedUrl::parse("https://example.com:0/a").is_err());
        assert!(ParsedUrl::parse("https://example.com/a b").is_err());
        assert!(ParsedUrl::parse("https://example.com\\a").is_err());

        let u = ParsedUrl::parse("HTTPS://API.Example.COM:443/v1/x?a=1&b=2").unwrap();
        assert_eq!(u.scheme, Scheme::Https);
        assert_eq!(u.host, "api.example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.host_header, "api.example.com");
        assert_eq!(u.path, "/v1/x");
        assert_eq!(u.query.as_deref(), Some("a=1&b=2"));

        let v6 = ParsedUrl::parse("http://[::1]:8080/bucket/k").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.host_header, "[::1]:8080");
        assert_eq!(v6.origin(), "http://[::1]:8080");
    }

    #[test]
    fn sigv4_matches_aws_s3_get_object_and_presign_vectors() {
        let auth = AwsAuth {
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
            region: "us-east-1",
            service: "s3",
        };
        // 2013-05-24T00:00:00Z
        let ts = 1_369_353_600i64;
        assert_eq!(
            amz_timestamps(ts),
            Some(("20130524T000000Z".into(), "20130524".into()))
        );
        let parsed = ParsedUrl::parse("https://examplebucket.s3.amazonaws.com/test.txt").unwrap();
        let headers = sigv4_sign_headers(
            &auth,
            "GET",
            &parsed,
            &[("Range".to_owned(), "bytes=0-9".to_owned())],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ts,
        )
        .unwrap();
        let authz = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(
            authz,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );

        let presigned = sigv4_presign_get(
            &auth,
            "https://examplebucket.s3.amazonaws.com/test.txt",
            &[],
            86_400,
            ts,
        )
        .unwrap();
        assert_eq!(
            presigned,
            "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );
    }

    #[test]
    fn sigv4_includes_session_token_and_sorts_query() {
        let auth = AwsAuth {
            access_key_id: "AKIA_TEST",
            secret_access_key: "secret",
            session_token: Some("tok/123+"),
            region: "us-east-2",
            service: "ses",
        };
        let parsed = ParsedUrl::parse(
            "https://email.us-east-2.amazonaws.com/v2/email/identities/example.com?b=2&a=1&a=0",
        )
        .unwrap();
        let headers = sigv4_sign_headers(
            &auth,
            "GET",
            &parsed,
            &[],
            "UNSIGNED-PAYLOAD",
            1_700_000_000,
        )
        .unwrap();
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "x-amz-security-token" && v == "tok/123+")
        );
        let authz = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1
            .as_str();
        assert!(
            authz.contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
            )
        );

        assert_eq!(
            s3_object_url(
                "fixture",
                "us-east-1",
                Some("http://127.0.0.1:4569/"),
                "a/b c.txt"
            ),
            "http://127.0.0.1:4569/fixture/a/b%20c.txt"
        );
        assert_eq!(
            s3_object_url("my-bucket", "us-east-2", None, "uploads/ws_1/att_1"),
            "https://my-bucket.s3.us-east-2.amazonaws.com/uploads/ws_1/att_1"
        );
        assert_eq!(
            form_urlencode(&[
                ("line_items[0][quantity]", "1"),
                ("name", "Nightmail credit")
            ]),
            "line_items%5B0%5D%5Bquantity%5D=1&name=Nightmail+credit"
        );
    }

    #[test]
    fn doh_url_and_response_parsing() {
        assert_eq!(
            build_doh_url(DEFAULT_DOH_PRIMARY, "example.com", "MX").unwrap(),
            "https://cloudflare-dns.com/dns-query?name=example.com&type=MX"
        );
        assert_eq!(
            build_doh_url(
                "http://127.0.0.1:5353/dns?edns=0",
                "_dmarc.example.com",
                "TXT"
            )
            .unwrap(),
            "http://127.0.0.1:5353/dns?edns=0&name=_dmarc.example.com&type=TXT"
        );
        let parsed = parse_doh_response(
            br#"{"Status":0,"TC":false,"Answer":[{"name":"example.com.","type":15,"data":"10 inbound.mx.nightmail.dev."}]}"#,
        )
        .unwrap();
        assert_eq!(parsed.status, 0);
        assert!(!parsed.truncated);
        assert_eq!(parsed.answer.len(), 1);
        assert_eq!(parsed.answer[0].rtype, 15);
        assert!(parsed.authority.is_empty());

        let truncated = parse_doh_response(br#"{"Status":0,"TC":true}"#).unwrap();
        assert!(truncated.truncated);
        assert!(parse_doh_response(b"not-json").is_err());
    }

    #[tokio::test]
    async fn public_https_rejects_http_loopback_and_own_hosts() {
        let trust = Trust::PublicHttps {
            allow_custom_port: false,
            extra_blocked_suffixes: &["example"],
            own_hosts: &["mail.nightmail.dev"],
        };
        for (url, expected) in [
            (
                "http://hooks.slack.com/x",
                OutboundError::InvalidUrl("https_required"),
            ),
            (
                "https://hooks.slack.com:8443/x",
                OutboundError::InvalidUrl("port"),
            ),
            ("https://127.0.0.1/x", OutboundError::AddressBlocked),
            ("https://[::1]/x", OutboundError::AddressBlocked),
            ("https://hooks.example/x", OutboundError::AddressBlocked),
            (
                "https://mail.nightmail.dev/cb",
                OutboundError::AddressBlocked,
            ),
            ("https://localhost/cb", OutboundError::AddressBlocked),
        ] {
            let err = send(HttpRequest {
                method: Method::POST,
                url,
                headers: Vec::new(),
                body: Vec::new(),
                trust,
                connect_timeout: Duration::from_secs(1),
                timeout: Duration::from_secs(1),
                max_response_bytes: 1024,
            })
            .await
            .unwrap_err();
            assert_eq!(err, expected, "{url}");
        }
    }

    #[tokio::test]
    async fn configured_http_enforces_size_cap_and_no_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap();
                let head = std::str::from_utf8(&buf[..n]).unwrap_or("");
                if head.starts_with("GET /redir ") {
                    sock.write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                } else {
                    sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
                    )
                    .await
                    .unwrap();
                }
            }
        });
        let redir = send(HttpRequest {
            method: Method::GET,
            url: &format!("http://{addr}/redir"),
            headers: Vec::new(),
            body: Vec::new(),
            trust: Trust::Configured,
            connect_timeout: Duration::from_secs(2),
            timeout: Duration::from_secs(2),
            max_response_bytes: 1024,
        })
        .await
        .unwrap();
        assert_eq!(redir.status, 302);

        let too_big = send(HttpRequest {
            method: Method::GET,
            url: &format!("http://{addr}/big"),
            headers: Vec::new(),
            body: Vec::new(),
            trust: Trust::Configured,
            connect_timeout: Duration::from_secs(2),
            timeout: Duration::from_secs(2),
            max_response_bytes: 5,
        })
        .await
        .unwrap_err();
        assert_eq!(too_big, OutboundError::ResponseTooLarge);
    }
}
