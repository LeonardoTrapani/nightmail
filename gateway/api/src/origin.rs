//! The edge may assert an address only on its authenticated hop. Node gets a different proof.

use std::env;
use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};

use axum::body::HttpBody;
use axum::extract::Request;
use axum::http::header::{AUTHORIZATION, CONNECTION, CONTENT_LENGTH};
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
const KEY_HASH_HEADER: &str = "x-nightmail-key-hash";
const SHADOW_SEND_HEADER: &str = "x-nightmail-shadow-send";
const TS_STATUS_HEADER: &str = "x-nightmail-ts-status";
const TS_CODE_HEADER: &str = "x-nightmail-ts-code";
const TS_SCREEN_HEADER: &str = "x-nightmail-ts-screen";
const TS_HASH_HEADER: &str = "x-nightmail-ts-hash";

/// Carried across native routing without leaving a client-controlled header on the request.
#[derive(Clone)]
struct ClientNetwork(HeaderValue);

/// Pre-hashed bearer API key carried across native routing on a no-upstream hop.
#[derive(Clone)]
struct KeyHash(String);

/// Decision digest attached by an authenticated edge hop on `x-nightmail-shadow-send: 1`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ShadowDigest {
    pub(crate) status: Option<u16>,
    pub(crate) code: Option<String>,
    pub(crate) screen: Option<String>,
    pub(crate) hash: Option<String>,
}

pub fn key_hash(request: &Request) -> Option<&str> {
    request.extensions().get::<KeyHash>().map(|k| k.0.as_str())
}

pub(crate) fn shadow_send(request: &Request) -> Option<ShadowDigest> {
    request.extensions().get::<ShadowDigest>().cloned()
}

pub struct Origin {
    edge: CtOutput<Sha256>,
    // Dedicated read and owned slots have no Node upstream or credential for one.
    front: Option<HeaderValue>,
    shadow: bool,
    reads_only: bool,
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
        let (shadow, reads_only, has_upstream) = match mode.as_ref().and_then(|mode| mode.to_str())
        {
            Some("shadow") => (true, false, true),
            Some("active") => (false, false, true),
            Some("reads") => (false, true, false),
            Some("owned") => (false, false, false),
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
        if !has_upstream {
            if front.is_some() {
                return Err(Invalid(FRONT));
            }
            return Ok(Some(Self {
                edge,
                front: None,
                shadow,
                reads_only,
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
            reads_only,
            live,
        }))
    }

    pub fn reads_only(&self) -> bool {
        self.reads_only
    }

    pub fn is_shadow(&self) -> bool {
        self.shadow
    }

    pub fn has_upstream(&self) -> bool {
        self.front.is_some()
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
        let mut key_hash = None;
        let mut shadow_digest = None;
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
            if !self.has_upstream() && headers.contains_key(KEY_HASH_HEADER) {
                if headers.contains_key(AUTHORIZATION) {
                    return Err(StatusCode::FORBIDDEN);
                }
                let value = single(headers, KEY_HASH_HEADER)
                    .filter(|value| is_hex64(value.as_bytes()))
                    .and_then(|value| value.to_str().ok())
                    .ok_or(StatusCode::FORBIDDEN)?;
                key_hash = Some(value.to_owned());
            }
            if headers.contains_key(SHADOW_SEND_HEADER) {
                if self.reads_only || self.shadow || request.method() != Method::POST {
                    return Err(StatusCode::FORBIDDEN);
                }
                single(headers, SHADOW_SEND_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .filter(|&v| v == "1")
                    .ok_or(StatusCode::FORBIDDEN)?;
                shadow_digest = Some(parse_shadow_digest(headers));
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
        } else if !self.has_upstream() && !probe {
            let uri = request.uri();
            if !matches!(
                *request.method(),
                Method::GET | Method::POST | Method::PUT | Method::PATCH | Method::DELETE
            ) || uri.scheme().is_some()
                || uri.authority().is_some()
            {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        if (self.shadow || probe) && !read_only(request) {
            return Err(StatusCode::FORBIDDEN);
        }
        if let Some(hash) = key_hash {
            request.extensions_mut().insert(KeyHash(hash));
        }
        if let Some(digest) = shadow_digest {
            request.extensions_mut().insert(digest);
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

fn parse_shadow_digest(headers: &HeaderMap) -> ShadowDigest {
    let ascii_token = |name: &str, max: usize| {
        single(headers, name)
            .and_then(|v| v.to_str().ok())
            .filter(|s| {
                (1..=max).contains(&s.len()) && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
            })
            .map(str::to_owned)
    };
    ShadowDigest {
        status: single(headers, TS_STATUS_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u16>().ok()),
        code: ascii_token(TS_CODE_HEADER, 80),
        screen: ascii_token(TS_SCREEN_HEADER, 40),
        hash: single(headers, TS_HASH_HEADER)
            .filter(|v| is_hex64(v.as_bytes()))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    }
}

fn is_hex64(bytes: &[u8]) -> bool {
    bytes.len() == 64
        && bytes
            .iter()
            .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Only the public wire format is checked with ordinary comparisons. RustCrypto's CtOutput
/// compares the full digest in constant time. The incoming secret itself need never be retained.
fn token_hash(bytes: &[u8]) -> Option<CtOutput<Sha256>> {
    is_hex64(bytes).then(|| CtOutput::new(Sha256::digest(bytes)))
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
                | KEY_HASH_HEADER
                | SHADOW_SEND_HEADER
                | TS_STATUS_HEADER
                | TS_CODE_HEADER
                | TS_SCREEN_HEADER
                | TS_HASH_HEADER
                | "x-nightmail-dispatch-wake"
                | "x-nightmail-job-wake"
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    const EDGE_TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FRONT_TOKEN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn load(mode: &str, live: &str, front: Option<&str>) -> Result<Option<Origin>, Invalid> {
        Origin::load_from(|name| match name {
            MODE => Some(OsString::from(mode)),
            EDGE => Some(OsString::from(EDGE_TOKEN)),
            FRONT => front.map(OsString::from),
            LIVE => Some(OsString::from(live)),
            _ => None,
        })
    }

    fn loopback() -> SocketAddr {
        "127.0.0.1:43210".parse().unwrap()
    }

    fn edge_request(method: Method, uri: &str, body: Body) -> Request {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(EDGE_HEADER, EDGE_TOKEN)
            .header(LIVE_HEADER, "true")
            .header(CLIENT_IP, "198.51.100.7")
            .body(body)
            .unwrap()
    }

    #[test]
    fn owned_mode_loading_and_flags() {
        for live in ["true", "false"] {
            let origin = load("owned", live, None).unwrap().unwrap();
            assert!(!origin.reads_only());
            assert!(!origin.has_upstream());
        }
        assert!(matches!(
            load("owned", "true", Some(FRONT_TOKEN)),
            Err(Invalid(FRONT))
        ));
        assert!(matches!(
            load("owned", "true", Some("")),
            Err(Invalid(FRONT))
        ));
        let with_test_front = Origin::load_from(|name| match name {
            MODE => Some(OsString::from("owned")),
            EDGE => Some(OsString::from(EDGE_TOKEN)),
            LIVE => Some(OsString::from("true")),
            "NIGHTMAIL_TEST_TRUSTED_FRONT" => Some(OsString::from("1")),
            _ => None,
        });
        assert!(matches!(
            with_test_front,
            Err(Invalid("NIGHTMAIL_TEST_TRUSTED_FRONT"))
        ));

        let reads = load("reads", "true", None).unwrap().unwrap();
        assert!(reads.reads_only());
        assert!(!reads.has_upstream());

        let active = load("active", "true", Some(FRONT_TOKEN)).unwrap().unwrap();
        assert!(!active.reads_only());
        assert!(active.has_upstream());

        let shadow = load("shadow", "false", Some(FRONT_TOKEN)).unwrap().unwrap();
        assert!(!shadow.reads_only());
        assert!(shadow.has_upstream());
    }

    #[test]
    fn owned_mode_authorize_rules() {
        let origin = load("owned", "true", None).unwrap().unwrap();
        let peer = loopback();
        let expected_client: SocketAddr = "198.51.100.7:43210".parse().unwrap();

        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ] {
            let mut req = edge_request(method, "/v1/contacts?limit=1", Body::from(r#"{"a":1}"#));
            assert_eq!(origin.authorize(peer, &mut req), Ok(expected_client));
            assert!(!req.headers().contains_key(EDGE_HEADER));
            assert!(!req.headers().contains_key(LIVE_HEADER));
            assert!(!req.headers().contains_key(CLIENT_IP));
        }

        let mut parts = Request::get("/v1/contacts")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(origin.authenticate_front(&mut parts).is_none());

        for path in ["/readyz", "/health"] {
            let mut probe = Request::get(path).body(Body::empty()).unwrap();
            assert_eq!(origin.authorize(peer, &mut probe), Ok(peer));
        }
        let mut post_probe = Request::post("/readyz").body(Body::empty()).unwrap();
        assert_eq!(
            origin.authorize(peer, &mut post_probe),
            Err(StatusCode::FORBIDDEN)
        );

        for method in [
            Method::TRACE,
            Method::CONNECT,
            Method::OPTIONS,
            Method::HEAD,
        ] {
            let mut req = edge_request(method, "/v1/contacts", Body::empty());
            assert_eq!(origin.authorize(peer, &mut req), Err(StatusCode::FORBIDDEN));
        }

        for uri in ["http://api.example/v1/contacts", "api.example:443"] {
            let mut req = edge_request(Method::GET, uri, Body::empty());
            assert_eq!(origin.authorize(peer, &mut req), Err(StatusCode::FORBIDDEN));
        }

        let mut missing_token = Request::builder()
            .method(Method::GET)
            .uri("/v1/api-keys")
            .header(LIVE_HEADER, "true")
            .header(CLIENT_IP, "198.51.100.7")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            origin.authorize(peer, &mut missing_token),
            Err(StatusCode::FORBIDDEN)
        );

        let mut wrong_live = Request::builder()
            .method(Method::POST)
            .uri("/v1/contacts")
            .header(EDGE_HEADER, EDGE_TOKEN)
            .header(LIVE_HEADER, "false")
            .header(CLIENT_IP, "198.51.100.7")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            origin.authorize(peer, &mut wrong_live),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
    }

    #[test]
    fn key_hash_header_rules() {
        const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(private(KEY_HASH_HEADER));

        let peer = loopback();
        let expected_client: SocketAddr = "198.51.100.7:43210".parse().unwrap();

        for (mode, method, uri) in [
            ("owned", Method::GET, "/v1/me"),
            ("owned", Method::POST, "/v1/contacts"),
            ("reads", Method::GET, "/v1/me"),
        ] {
            let origin = load(mode, "true", None).unwrap().unwrap();
            let mut req = edge_request(method, uri, Body::empty());
            req.headers_mut()
                .insert(KEY_HASH_HEADER, HeaderValue::from_static(HASH));
            assert_eq!(
                origin.authorize(peer, &mut req),
                Ok(expected_client),
                "{mode}"
            );
            assert_eq!(key_hash(&req), Some(HASH), "{mode}");
            assert!(!req.headers().contains_key(KEY_HASH_HEADER), "{mode}");
        }

        let upper = HASH.to_ascii_uppercase();
        let short = &HASH[..63];
        let long = format!("{HASH}0");
        let non_hex = format!("{}g", &HASH[..63]);
        let invalid_utf8 = HeaderValue::from_bytes(&[0x80; 64]).unwrap();

        for mode in ["owned", "reads"] {
            let origin = load(mode, "true", None).unwrap().unwrap();
            for bad in [
                HeaderValue::from_static(""),
                HeaderValue::from_str(&upper).unwrap(),
                HeaderValue::from_str(short).unwrap(),
                HeaderValue::from_str(&long).unwrap(),
                HeaderValue::from_str(&non_hex).unwrap(),
                invalid_utf8.clone(),
            ] {
                let mut req = edge_request(Method::GET, "/v1/me", Body::empty());
                req.headers_mut().insert(KEY_HASH_HEADER, bad);
                assert_eq!(origin.authorize(peer, &mut req), Err(StatusCode::FORBIDDEN));
                assert_eq!(key_hash(&req), None);
            }

            let mut dup = edge_request(Method::GET, "/v1/me", Body::empty());
            dup.headers_mut()
                .append(KEY_HASH_HEADER, HeaderValue::from_static(HASH));
            dup.headers_mut()
                .append(KEY_HASH_HEADER, HeaderValue::from_static(HASH));
            assert_eq!(origin.authorize(peer, &mut dup), Err(StatusCode::FORBIDDEN));
            assert_eq!(key_hash(&dup), None);

            let mut both = edge_request(Method::GET, "/v1/me", Body::empty());
            both.headers_mut()
                .insert(KEY_HASH_HEADER, HeaderValue::from_static(HASH));
            both.headers_mut()
                .insert(AUTHORIZATION, HeaderValue::from_static("Bearer nm_test"));
            assert_eq!(
                origin.authorize(peer, &mut both),
                Err(StatusCode::FORBIDDEN)
            );
            assert_eq!(key_hash(&both), None);
        }

        // Later authorization failure still strips the header and leaves no key hash.
        let reads = load("reads", "true", None).unwrap().unwrap();
        let mut disallowed = edge_request(Method::POST, "/v1/contacts", Body::empty());
        disallowed
            .headers_mut()
            .insert(KEY_HASH_HEADER, HeaderValue::from_static(HASH));
        assert_eq!(
            reads.authorize(peer, &mut disallowed),
            Err(StatusCode::FORBIDDEN)
        );
        assert!(!disallowed.headers().contains_key(KEY_HASH_HEADER));
        assert_eq!(key_hash(&disallowed), None);

        // Upstream-backed modes (active/shadow) never trust x-nightmail-key-hash and strip it.
        for (mode, live) in [("active", "true"), ("shadow", "false")] {
            let origin = load(mode, live, Some(FRONT_TOKEN)).unwrap().unwrap();
            let mut req = Request::builder()
                .method(Method::GET)
                .uri("/v1/me")
                .header(EDGE_HEADER, EDGE_TOKEN)
                .header(LIVE_HEADER, live)
                .header(CLIENT_IP, "198.51.100.7")
                .header(KEY_HASH_HEADER, HASH)
                .header(AUTHORIZATION, "Bearer nm_test")
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                origin.authorize(peer, &mut req),
                Ok(expected_client),
                "{mode}"
            );
            assert!(!req.headers().contains_key(KEY_HASH_HEADER), "{mode}");
            assert_eq!(key_hash(&req), None, "{mode}");
        }

        // Local probes strip the header and never populate key_hash.
        for mode in ["owned", "reads"] {
            let origin = load(mode, "true", None).unwrap().unwrap();
            let mut probe = Request::builder()
                .method(Method::GET)
                .uri("/readyz")
                .header(KEY_HASH_HEADER, HASH)
                .body(Body::empty())
                .unwrap();
            assert_eq!(origin.authorize(peer, &mut probe), Ok(peer), "{mode}");
            assert!(!probe.headers().contains_key(KEY_HASH_HEADER), "{mode}");
            assert_eq!(key_hash(&probe), None, "{mode}");
        }

        // Reverse-proxy stripping removes all occurrences and leaves key_hash unset.
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/v1/me")
            .header(KEY_HASH_HEADER, HASH)
            .header(KEY_HASH_HEADER, HASH)
            .body(Body::empty())
            .unwrap();
        strip_private(req.headers_mut());
        assert!(!req.headers().contains_key(KEY_HASH_HEADER));
        assert_eq!(key_hash(&req), None);
    }

    #[test]
    fn shadow_send_and_wake_headers_are_private_and_validated() {
        for name in [
            SHADOW_SEND_HEADER,
            TS_STATUS_HEADER,
            TS_CODE_HEADER,
            TS_SCREEN_HEADER,
            TS_HASH_HEADER,
            "x-nightmail-dispatch-wake",
            "x-nightmail-job-wake",
        ] {
            assert!(private(name), "{name}");
        }
        const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let owned = load("owned", "true", None).unwrap().unwrap();
        let peer = loopback();
        let mut req = edge_request(Method::POST, "/v1/emails/send", Body::empty());
        req.headers_mut()
            .insert(SHADOW_SEND_HEADER, HeaderValue::from_static("1"));
        req.headers_mut()
            .insert(TS_STATUS_HEADER, HeaderValue::from_static("202"));
        req.headers_mut()
            .insert(TS_CODE_HEADER, HeaderValue::from_static("OK"));
        req.headers_mut()
            .insert(TS_SCREEN_HEADER, HeaderValue::from_static("passed"));
        req.headers_mut()
            .insert(TS_HASH_HEADER, HeaderValue::from_static(HASH));
        assert!(owned.authorize(peer, &mut req).is_ok());
        assert!(!req.headers().contains_key(SHADOW_SEND_HEADER));
        assert!(!req.headers().contains_key(TS_STATUS_HEADER));
        assert_eq!(
            shadow_send(&req),
            Some(ShadowDigest {
                status: Some(202),
                code: Some("OK".into()),
                screen: Some("passed".into()),
                hash: Some(HASH.into()),
            })
        );
        // Bad value, non-POST, and reads/shadow modes rejected.
        let mut bad = edge_request(Method::POST, "/v1/emails/send", Body::empty());
        bad.headers_mut()
            .insert(SHADOW_SEND_HEADER, HeaderValue::from_static("2"));
        assert_eq!(owned.authorize(peer, &mut bad), Err(StatusCode::FORBIDDEN));

        let mut get = edge_request(Method::GET, "/v1/emails/send", Body::empty());
        get.headers_mut()
            .insert(SHADOW_SEND_HEADER, HeaderValue::from_static("1"));
        assert_eq!(owned.authorize(peer, &mut get), Err(StatusCode::FORBIDDEN));

        let reads = load("reads", "true", None).unwrap().unwrap();
        let mut r = edge_request(Method::POST, "/v1/emails/send", Body::empty());
        r.headers_mut()
            .insert(SHADOW_SEND_HEADER, HeaderValue::from_static("1"));
        assert_eq!(reads.authorize(peer, &mut r), Err(StatusCode::FORBIDDEN));
    }
}
