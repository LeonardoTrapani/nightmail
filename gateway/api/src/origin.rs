//! The edge may assert an address only on its authenticated hop. Node gets a different proof.

use std::env;
use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};

use axum::body::HttpBody;
use axum::extract::Request;
use axum::http::header::{CONNECTION, CONTENT_LENGTH};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use sha2::{Digest, Sha256, digest::CtOutput};

use crate::config::Invalid;
use crate::proxy::{CLIENT_ADDRESS, CLIENT_IP, CLIENT_NETWORK};

const MODE: &str = "NIGHTMAIL_ORIGIN_MODE";
const EDGE: &str = "NIGHTMAIL_ORIGIN_TOKEN";
const FRONT: &str = "NIGHTMAIL_FRONT_TOKEN";
const LIVE: &str = "ENABLE_LIVE_SES";

const EDGE_HEADER: &str = "x-nightmail-origin-token";
const FRONT_HEADER: &str = "x-nightmail-front-token";
const LIVE_HEADER: &str = "x-nightmail-origin-live";

/// Carried across native routing without leaving a client-controlled header on the request.
#[derive(Clone)]
struct ClientNetwork(HeaderValue);

pub struct Origin {
    edge: CtOutput<Sha256>,
    // A dedicated read slot has no Node upstream or credential for one.
    front: Option<HeaderValue>,
    shadow: bool,
    live: &'static str,
}

impl Origin {
    pub fn load() -> Result<Option<Self>, Invalid> {
        Self::load_from(|name| env::var_os(name))
    }

    pub(crate) fn load_from(
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Option<Self>, Invalid> {
        let mode = env(MODE);
        let edge = env(EDGE);
        let front = env(FRONT);
        // An empty, non-Unicode or incomplete setting must never select the legacy listener.
        if mode.is_none() && edge.is_none() && front.is_none() {
            return Ok(None);
        }
        let (shadow, reads) = match mode.as_ref().and_then(|mode| mode.to_str()) {
            Some("shadow") => (true, false),
            Some("active") => (false, false),
            Some("reads") => (false, true),
            _ => return Err(Invalid(MODE)),
        };
        let live = match env(LIVE).as_ref().and_then(|value| value.to_str()) {
            Some("false") => "false",
            Some("true") if !shadow => "true",
            _ => return Err(Invalid(LIVE)),
        };
        if env("NIGHTMAIL_TEST_TRUSTED_FRONT").is_some() {
            return Err(Invalid("NIGHTMAIL_TEST_TRUSTED_FRONT"));
        }

        let edge = edge
            .and_then(|value| token_hash(value.as_encoded_bytes()))
            .ok_or(Invalid(EDGE))?;
        if reads {
            if front.is_some() {
                return Err(Invalid(FRONT));
            }
            return Ok(Some(Self {
                edge,
                front: None,
                shadow,
                live,
            }));
        }
        let front = front.ok_or(Invalid(FRONT))?;
        let bytes = front.as_encoded_bytes();
        if token_hash(bytes).ok_or(Invalid(FRONT))? == edge {
            return Err(Invalid(FRONT));
        }
        let mut front = HeaderValue::from_bytes(bytes).map_err(|_| Invalid(FRONT))?;
        front.set_sensitive(true);
        Ok(Some(Self {
            edge,
            front: Some(front),
            shadow,
            live,
        }))
    }

    pub fn reads_only(&self) -> bool {
        self.front.is_none()
    }

    pub fn authorize(
        &self,
        peer: SocketAddr,
        request: &mut Request,
    ) -> Result<SocketAddr, StatusCode> {
        if !peer.ip().to_canonical().is_loopback() {
            return Err(StatusCode::FORBIDDEN);
        }
        let headers = request.headers();
        let probe = !headers.contains_key(EDGE_HEADER)
            && matches!(request.uri().path(), "/health" | "/readyz");
        let client = if probe {
            // A local probe never gets to choose its address or network.
            peer
        } else {
            let ip = self.client(headers).ok_or(StatusCode::FORBIDDEN)?;
            // Local shadow comparisons can omit the edge's live flag. A supplied flag must
            // always agree; in active mode it is required even on reads answered in Rust.
            if (!self.shadow || headers.contains_key(LIVE_HEADER))
                && single(headers, LIVE_HEADER).is_none_or(|value| value != self.live)
            {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            if headers.contains_key(CLIENT_NETWORK) {
                let network = single(headers, CLIENT_NETWORK)
                    .filter(|value| valid_network(value))
                    .ok_or(StatusCode::FORBIDDEN)?
                    .clone();
                request.extensions_mut().insert(ClientNetwork(network));
            }
            SocketAddr::new(ip, peer.port())
        };
        strip_private(request.headers_mut());
        if self.reads_only() {
            let uri = request.uri();
            let allowed = if probe {
                uri == "/readyz"
            } else {
                (email_detail(uri.path()) && uri.query().is_none())
                    || crate::reads::is_reads_slot_target(uri.path(), uri.query())
            };
            if !allowed
                || request.method() != Method::GET
                || uri.scheme().is_some()
                || uri.authority().is_some()
                || !request.body().is_end_stream()
            {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        if (self.shadow || probe) && !read_only(request) {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(client)
    }

    fn client(&self, headers: &HeaderMap) -> Option<IpAddr> {
        if token_hash(single(headers, EDGE_HEADER)?.as_bytes())? != self.edge {
            return None;
        }
        single(headers, CLIENT_IP)?.to_str().ok()?.parse().ok()
    }

    /// Called only after removing the incoming hop's fields and everything named by Connection.
    pub fn authenticate_front(&self, request: &mut Parts) -> Option<()> {
        request.headers.insert(FRONT_HEADER, self.front.clone()?);
        request
            .headers
            .insert(LIVE_HEADER, HeaderValue::from_static(self.live));
        if let Some(ClientNetwork(network)) = request.extensions.remove::<ClientNetwork>() {
            request.headers.insert(CLIENT_NETWORK, network);
        }
        Some(())
    }
}

/// Only the public wire format is checked with ordinary comparisons. RustCrypto's CtOutput
/// compares the full digest in constant time. The incoming secret itself need never be retained.
fn token_hash(bytes: &[u8]) -> Option<CtOutput<Sha256>> {
    if bytes.len() != 64
        || !bytes
            .iter()
            .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    Some(CtOutput::new(Sha256::digest(bytes)))
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

/// The edge can know just the ASN, just the country, or both.
fn valid_network(value: &HeaderValue) -> bool {
    let Some((asn, country)) = value.to_str().ok().and_then(|text| text.split_once(';')) else {
        return false;
    };
    let has_asn = asn.strip_prefix("AS").is_some_and(|digits| {
        (1..=10).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
    });
    let has_country = country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase());
    (has_asn || asn.is_empty()) && (has_country || country.is_empty()) && (has_asn || has_country)
}

fn read_only(request: &Request) -> bool {
    let uri = request.uri();
    if request.method() != Method::GET
        || uri.scheme().is_some()
        || uri.authority().is_some()
        || uri.query().is_some()
        || !request.body().is_end_stream()
    {
        return false;
    }
    let headers = request.headers();
    if headers.contains_key(CONTENT_LENGTH)
        && single(headers, "content-length").is_none_or(|length| length != "0")
    {
        return false;
    }
    // No framing, upgrades, method/path overrides or unrecognized controls. Connection may not
    // nominate an end-to-end header (such as Authorization) for removal on the next hop.
    if headers.keys().any(|name| {
        !matches!(
            name.as_str(),
            "host"
                | "connection"
                | "content-length"
                | "content-type"
                | "accept"
                | "accept-encoding"
                | "accept-language"
                | "authorization"
                | "cookie"
                | "cache-control"
                | "pragma"
                | "origin"
                | "referer"
                | "user-agent"
                | "x-nightmail-account"
                | "x-nightmail-workspace"
                | "x-request-id"
                | "traceparent"
                | "tracestate"
                | "cdn-loop"
                | "sec-fetch-site"
                | "sec-fetch-mode"
                | "sec-fetch-dest"
                | "sec-fetch-user"
                | "priority"
        )
    }) || headers.get_all(CONNECTION).iter().any(|value| {
        !value.as_bytes().eq_ignore_ascii_case(b"close")
            && !value.as_bytes().eq_ignore_ascii_case(b"keep-alive")
    }) {
        return false;
    }
    match uri.path() {
        "/health" | "/readyz" | "/v1/me" | "/v1/logs" | "/v1/emails" => true,
        path => email_detail(path),
    }
}

fn email_detail(path: &str) -> bool {
    path.strip_prefix("/v1/emails/").is_some_and(|id| {
        (1..=120).contains(&id.len())
            && !matches!(id, "send" | "batch" | "check" | "preview")
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

/// Never relay hop credentials, asserted client identities or the forwarding chain in either direction.
pub fn private(name: &str) -> bool {
    CLIENT_ADDRESS.contains(&name)
        || name.strip_suffix("-client-network").is_some_and(|prefix| {
            CLIENT_ADDRESS
                .iter()
                .any(|ip| ip.strip_suffix("-client-ip") == Some(prefix))
        })
        || name.starts_with("x-forwarded-")
        || name.starts_with("cf-")
        || name.starts_with("x-envoy-")
        || matches!(
            name,
            EDGE_HEADER
                | LIVE_HEADER
                | FRONT_HEADER
                | "x-nightmail-origin-unowned"
                | "forwarded"
                | "forwarded-for"
                | "via"
                | "x-forwarded"
                | "x-real-ip"
                | "x-client-ip"
                | "x-cluster-client-ip"
                | "x-original-forwarded-for"
                | "x-originating-ip"
                | "x-proxyuser-ip"
                | "x-vercel-forwarded-for"
                | "true-client-ip"
                | "fastly-client-ip"
                | "x-nightmail-room-peer"
        )
}

pub fn strip_private(headers: &mut HeaderMap) {
    let names: Vec<_> = headers
        .keys()
        .filter(|name| private(name.as_str()))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}
