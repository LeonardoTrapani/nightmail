//! The pass-through to the TypeScript API. Credentials and client identity are local to each hop.

use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Error;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use axum::http::uri::{Authority, PathAndQuery, Scheme, Uri};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Version};
use axum::response::{IntoResponse, Response};
use hyper::body::{Frame, Incoming, SizeHint};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use tokio::time::{Instant, sleep_until, timeout_at};

use crate::config::Config;
use crate::origin::{self, Origin};
use crate::respond::{Failure, RequestId};

/// api/src/brand.ts clientIpHeader, clientNetworkHeader and legacyClientIpHeaders: never believed from a client.
pub(crate) const CLIENT_ADDRESS: [&str; 4] = [
    "x-nightmail-client-ip",
    "x-nightmail-client-network",
    "x-bane-client-ip",
    "x-opensend-client-ip",
];
pub(crate) const CLIENT_IP: &str = CLIENT_ADDRESS[0];
pub(crate) const CLIENT_NETWORK: &str = CLIENT_ADDRESS[1];
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Below Node's 5 s keep-alive, so a request is not written to a connection the upstream is just closing.
const POOL_IDLE: Duration = Duration::from_secs(3);

pub struct Proxy {
    client: Client<HttpConnector, Upload>,
    upstream: Authority,
    header_timeout: Duration,
    origin: Option<Origin>,
}

impl Proxy {
    pub fn new(config: &Config) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(POOL_IDLE)
            .build(connector);
        Self {
            client,
            upstream: config.upstream.clone(),
            header_timeout: config.header_timeout,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: Option<Origin>) -> Self {
        self.origin = origin;
        self
    }

    pub fn reads_only(&self) -> bool {
        self.origin.as_ref().is_some_and(Origin::reads_only)
    }

    pub fn is_shadow(&self) -> bool {
        self.origin.as_ref().is_some_and(Origin::is_shadow)
    }

    pub fn has_upstream(&self) -> bool {
        self.origin.as_ref().is_none_or(Origin::has_upstream)
    }

    pub fn has_origin(&self) -> bool {
        self.origin.is_some()
    }

    pub fn authorize(
        &self,
        peer: SocketAddr,
        request: &mut Request,
    ) -> Result<SocketAddr, StatusCode> {
        match &self.origin {
            Some(origin) => origin.authorize(peer, request),
            None => {
                origin::strip_private(request.headers_mut());
                Ok(peer)
            }
        }
    }
}

/// Empty 204 hand-back telling the edge to handle an untouched request itself.
pub fn unowned() -> Response {
    (
        StatusCode::NO_CONTENT,
        [
            ("x-nightmail-origin-unowned", "1"),
            ("cache-control", "no-store"),
        ],
    )
        .into_response()
}

pub async fn forward(proxy: &Proxy, peer: SocketAddr, request: Request) -> Response {
    // Unowned requests, including sender and approval keys in a no-upstream slot, are uncharged.
    // Ask the edge to handle them once.
    if !proxy.has_upstream() {
        return unowned();
    }
    let started = Instant::now();
    let method = request.method().clone();
    if method == Method::CONNECT {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    // Node refuses an HTTP/1.1 request that names no host; only HTTP/1.0 may leave it out.
    if request.version() != Version::HTTP_10 && !request.headers().contains_key(HOST) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let progress = Arc::new(Progress::new(started));
    let Some(outgoing) = outgoing(request, proxy, peer, progress.clone()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match send(proxy, outgoing, &progress).await {
        Some(response) => incoming(response),
        // The client broke off its own upload, or sent it malformed: not the upstream's failure.
        None if progress.broken.load(Ordering::Relaxed) => StatusCode::BAD_REQUEST.into_response(),
        None => unavailable(
            &method,
            started,
            proxy.origin.is_some() && method == Method::POST,
        ),
    }
}

fn outgoing(
    request: Request,
    proxy: &Proxy,
    peer: SocketAddr,
    progress: Arc<Progress>,
) -> Option<hyper::Request<Upload>> {
    let (mut parts, body) = request.into_parts();
    let mut uri = axum::http::uri::Parts::default();
    uri.scheme = Some(Scheme::HTTP);
    uri.authority = Some(proxy.upstream.clone());
    uri.path_and_query = Some(
        parts
            .uri
            .into_parts()
            .path_and_query
            .unwrap_or(PathAndQuery::from_static("/")),
    );
    parts.uri = Uri::from_parts(uri).ok()?;
    parts.version = Version::HTTP_11;
    let chunked = parts.headers.contains_key(TRANSFER_ENCODING);
    parts.headers = end_to_end(&parts.headers);
    // Named again for the next hop: hyper sends a body of unknown length on GET or HEAD as no body at all otherwise.
    if chunked {
        parts
            .headers
            .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    }
    // After Connection and everything it named have gone. Node derives the admission bucket
    // from the full authenticated address; keep the fixture's original bucket in legacy mode.
    let address = match &proxy.origin {
        Some(origin) => {
            // Hyper supplies the literal upstream Host. Node reconstructs the public URL from
            // configuration, so neither the tunnel nor a caller chooses its authority.
            parts.headers.remove(HOST);
            origin.authenticate_front(&mut parts)?;
            peer.ip().to_string()
        }
        None => admission_peer(peer),
    };
    parts
        .headers
        .insert(CLIENT_IP, HeaderValue::from_str(&address).ok()?);
    // The connection's own state: none of it belongs to the upstream request.
    parts.extensions.clear();
    Some(hyper::Request::from_parts(parts, Upload { body, progress }))
}

/// The upstream's response once its headers arrive, or nothing when it could not be reached in time.
async fn send(
    proxy: &Proxy,
    request: hyper::Request<Upload>,
    progress: &Progress,
) -> Option<hyper::Response<Incoming>> {
    let mut answer = pin!(proxy.client.request(request));
    loop {
        // Counted from the last piece of the upload that moved, so a long upload on a slow connection is not cut off.
        let deadline = progress.last() + proxy.header_timeout;
        tokio::select! {
            answer = &mut answer => return answer.ok(),
            () = sleep_until(deadline) => {
                if progress.last() + proxy.header_timeout <= Instant::now() {
                    return None;
                }
            }
        }
    }
}

fn incoming(response: hyper::Response<Incoming>) -> Response {
    let (mut parts, body) = response.into_parts();
    parts.headers = end_to_end(&parts.headers);
    parts.version = Version::HTTP_11;
    parts.extensions.clear();
    Response::from_parts(parts, Body::new(Download(body)))
}

/// The headers that travel past a proxy, in their order.
fn end_to_end(headers: &HeaderMap) -> HeaderMap {
    let named: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(|token| String::from_utf8_lossy(token.trim_ascii()).to_ascii_lowercase())
        // Legacy Node builds URLs from Host: a client cannot have it taken away.
        .filter(|name| name != HOST.as_str())
        .collect();
    // Transfer-Encoding wins over a Content-Length beside it (RFC 9112 section 6.3), which must not travel on.
    let chunked = headers.contains_key(TRANSFER_ENCODING);
    let mut kept = HeaderMap::with_capacity(headers.len() + 1);
    for (name, value) in headers {
        let text = name.as_str();
        if !HOP_BY_HOP.contains(&text)
            && !origin::private(text)
            && !named.iter().any(|other| other == text)
            && !(chunked && name == CONTENT_LENGTH)
        {
            kept.append(name, value.clone());
        }
    }
    kept
}

fn filter_trailers<E>(frame: &mut Option<Result<Frame<Bytes>, E>>) {
    if let Some(Ok(frame)) = frame
        && let Some(headers) = frame.trailers_mut()
    {
        *headers = end_to_end(headers);
    }
}

/// api/src/core/http.ts admissionPeer of the address Node gives for this socket: IPv4 as it is (also when mapped into
/// IPv6), IPv6 as its /64. Node adds the interface to a link-local address, which admissionPeer refuses as unknown.
pub fn admission_peer(peer: SocketAddr) -> String {
    let SocketAddr::V6(v6) = peer else {
        return peer.ip().to_string();
    };
    if let Some(v4) = v6.ip().to_ipv4_mapped() {
        return v4.to_string();
    }
    if v6.ip().is_unicast_link_local() && v6.scope_id() != 0 {
        return "unknown".to_owned();
    }
    let [a, b, c, d, ..] = v6.ip().segments();
    format!("{a:x}:{b:x}:{c:x}:{d:x}::")
}

/// The API's error envelope (api/src/core/errors.ts apiFailureBody) for a request the upstream did not answer.
fn unavailable(method: &Method, started: Instant, uncertain_send: bool) -> Response {
    let request_id = RequestId::new();
    let duration = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let failure = if uncertain_send {
        // Node may already have admitted the send. Do not suggest an automatic retry.
        Failure::send_result_unknown()
    } else {
        Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "UPSTREAM_UNAVAILABLE",
            "The API is briefly unavailable. Retry the request.",
        )
        .retry("1")
    };
    tracing::error!(
        event = "request",
        requestId = request_id.to_string(),
        route = "proxy",
        // A client can make up a method; only the ones HTTP defines are written.
        method = if STANDARD_METHODS.contains(method) {
            method.as_str()
        } else {
            "OTHER"
        },
        status = 503_u16,
        durationMs = duration,
        code = failure.code,
    );
    failure.response(&request_id)
}

const STANDARD_METHODS: [Method; 8] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::OPTIONS,
    Method::TRACE,
];

/// A body of `length` bytes, read whole within `deadline`. Otherwise (it is slower, shorter, or broken off) the body again
/// as the client is sending it, what was read in front of the rest, so the request can pass through unchanged and
/// TypeScript decides as it would have. A body longer than its Content-Length cannot be: the connection frames it.
pub async fn read_whole(mut body: Body, length: usize, deadline: Duration) -> Result<Bytes, Body> {
    let end = Instant::now() + deadline;
    let mut read = Vec::with_capacity(length);
    let resumed = |read: Vec<u8>, rest, failed| {
        Body::new(Resumed {
            read: Some(Bytes::from(read)).filter(|read| !read.is_empty()),
            failed,
            rest,
        })
    };
    loop {
        let next = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
        let polled = timeout_at(end, next).await;
        match polled {
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => read.extend_from_slice(&data),
                // Trailers: not a body this server reads.
                Err(frame) => {
                    let trailers = Body::new(Resumed {
                        read: Some(Bytes::from(read)),
                        failed: None,
                        rest: Body::new(Trailers(Some(frame))),
                    });
                    return Err(trailers);
                }
            },
            Ok(Some(Err(error))) => return Err(resumed(read, Body::empty(), Some(error))),
            Ok(None) if read.len() == length => return Ok(Bytes::from(read)),
            Ok(None) => return Err(resumed(read, Body::empty(), None)),
            Err(_) => return Err(resumed(read, body, None)),
        }
    }
}

/// What was read of a body, then its failure or the rest of it.
struct Resumed {
    read: Option<Bytes>,
    failed: Option<Error>,
    rest: Body,
}

impl HttpBody for Resumed {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        if let Some(read) = self.read.take() {
            return Poll::Ready(Some(Ok(Frame::data(read))));
        }
        if let Some(failed) = self.failed.take() {
            return Poll::Ready(Some(Err(failed)));
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }
}

/// A trailers frame already taken from a body.
struct Trailers(Option<Frame<Bytes>>);

impl HttpBody for Trailers {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        Poll::Ready(self.0.take().map(Ok))
    }
}

/// How the client's upload is going.
struct Progress {
    started: Instant,
    last_ms: AtomicU64,
    broken: AtomicBool,
}

impl Progress {
    fn new(started: Instant) -> Self {
        Self {
            started,
            last_ms: AtomicU64::new(0),
            broken: AtomicBool::new(false),
        }
    }
    fn last(&self) -> Instant {
        self.started + Duration::from_millis(self.last_ms.load(Ordering::Relaxed))
    }
    fn moved(&self) {
        let elapsed = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(elapsed, Ordering::Relaxed);
    }
}

/// The client's body on its way to the upstream.
struct Upload {
    body: Body,
    progress: Arc<Progress>,
}

impl HttpBody for Upload {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        let mut frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        filter_trailers(&mut frame);
        self.progress.moved();
        if matches!(frame, Some(Err(_))) {
            self.progress.broken.store(true, Ordering::Relaxed);
        }
        Poll::Ready(frame)
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// The upstream's body on its way to the client. It never claims a size: axum would turn the size of a body that is
/// absent (HEAD, 304) into a Content-Length the upstream did not send.
struct Download(Incoming);

impl HttpBody for Download {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let mut frame = ready!(Pin::new(&mut self.0).poll_frame(cx));
        filter_trailers(&mut frame);
        Poll::Ready(frame)
    }
    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::respond::SECURITY_HEADERS;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, oneshot};
    use tokio::time::{sleep, timeout};

    pub(crate) const WAIT: Duration = Duration::from_secs(5);
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    async fn proxy_to(upstream: SocketAddr, header_timeout: Duration) -> SocketAddr {
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            upstream: upstream.to_string().parse().unwrap(),
            header_timeout,
            owned: None,
        };
        let listener = TcpListener::bind(config.listen).await.unwrap();
        let address = listener.local_addr().unwrap();
        let never = std::future::pending();
        tokio::spawn(async move {
            let router = crate::routes::router(Proxy::new(&config), None);
            let limits = crate::server::Limits::new(1024);
            crate::server::serve(listener, router, never, Duration::ZERO, limits).await;
        });
        address
    }

    /// Reads up to and including the blank line that ends a head.
    pub(crate) async fn head(stream: &mut TcpStream) -> String {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
        }
        String::from_utf8(bytes).unwrap()
    }

    /// A proxy in front of an upstream that records each request head and answers the same bytes to every connection.
    async fn answering(answer: &'static str) -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = proxy_to(listener.local_addr().unwrap(), WAIT).await;
        let (seen, heads) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                seen.send(head(&mut stream).await).unwrap();
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        (proxy, heads)
    }

    /// A proxy and its client connection, with the upstream's end of it in the test's hands.
    async fn connected(request: &str) -> (TcpStream, TcpStream, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = proxy_to(listener.local_addr().unwrap(), WAIT).await;
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let (mut upstream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        let seen = head(&mut upstream).await;
        (client, upstream, seen)
    }

    /// One request on its own connection; the whole response, as text.
    pub(crate) async fn exchange(proxy: SocketAddr, request: &str) -> String {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        let read = timeout(WAIT, client.read_to_string(&mut answer));
        read.await.unwrap().unwrap();
        answer
    }

    fn get(target: &str, headers: &str) -> String {
        format!("GET {target} HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n{headers}\r\n")
    }

    pub(crate) fn values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
        head.lines()
            .filter_map(|line| line.split_once(": "))
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
            .collect()
    }

    #[tokio::test]
    async fn method_path_and_query_arrive_byte_for_byte() {
        let (proxy, mut heads) = answering(OK).await;
        for target in [
            "/",
            "/?",
            "/a?",
            "//a//b/./../c/",
            "/v1/x%2Fy%2fz;p=1+2",
            "/s?q=a+b%20c;d&e=%C3%A9&f=??",
            "/%E2%9C%93/%25%00",
            "/{id}|a~b:c@d!$'()*,=",
        ] {
            let answer = exchange(proxy, &get(target, "")).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{target}");
            let seen = heads.recv().await.unwrap();
            assert_eq!(
                seen.lines().next().unwrap(),
                format!("GET {target} HTTP/1.1")
            );
        }
        for method in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND"] {
            let request = format!("{method} /m HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
            assert!(exchange(proxy, &request).await.ends_with("\r\n\r\nok"));
            let seen = heads.recv().await.unwrap();
            assert!(seen.starts_with(&format!("{method} /m HTTP/1.1\r\n")));
        }
        let star = "OPTIONS * HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        exchange(proxy, star).await;
        assert!(
            heads
                .recv()
                .await
                .unwrap()
                .starts_with("OPTIONS * HTTP/1.1\r\n")
        );
        let absolute =
            "GET http://b.example/p?q HTTP/1.1\r\nHost: b.example\r\nConnection: close\r\n\r\n";
        exchange(proxy, absolute).await;
        assert!(
            heads
                .recv()
                .await
                .unwrap()
                .starts_with("GET /p?q HTTP/1.1\r\n")
        );
        let connect = "CONNECT b.example:443 HTTP/1.1\r\nHost: b.example\r\n\r\n";
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(connect.as_bytes()).await.unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 405 "));
    }

    #[tokio::test]
    async fn head_keeps_the_length_the_upstream_sent_and_gains_none() {
        for (answer, length) in [
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n",
                vec!["1234"],
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                vec![],
            ),
        ] {
            let (proxy, mut heads) = answering(answer).await;
            let request = "HEAD /h HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
            let got = exchange(proxy, request).await;
            assert!(
                heads
                    .recv()
                    .await
                    .unwrap()
                    .starts_with("HEAD /h HTTP/1.1\r\n")
            );
            assert!(got.ends_with("\r\n\r\n"));
            assert_eq!(values(&got, "content-length"), length);
        }
    }

    #[tokio::test]
    async fn responses_without_a_body_stay_that_way() {
        for status in ["204 No Content", "304 Not Modified"] {
            let answer = format!("HTTP/1.1 {status}\r\nETag: \"a\"\r\n\r\n");
            let (proxy, _heads) = answering(String::leak(answer)).await;
            let got = exchange(proxy, &get("/", "")).await;
            assert!(got.starts_with(&format!("HTTP/1.1 {status}\r\n")));
            assert!(got.ends_with("\r\n\r\n"));
            assert_eq!(values(&got, "etag"), ["\"a\""]);
            assert!(values(&got, "content-length").is_empty());
            assert!(values(&got, "transfer-encoding").is_empty());
        }
    }

    #[tokio::test]
    async fn headers_pass_and_hop_by_hop_headers_do_not() {
        let (proxy, mut heads) = answering(
            "HTTP/1.1 418 Teapot\r\nSet-Cookie: a=1; Path=/\r\nX-First: 1\r\nSet-Cookie: b=2\r\nSet-Cookie: c=3\r\n\
             Connection: x-private, close\r\nX-Private: 1\r\nKeep-Alive: timeout=5\r\nProxy-Authenticate: Basic\r\n\
             Trailer: x-t\r\nUpgrade: h2c\r\nCache-Control: private\r\nContent-Length: 2\r\n\r\nok",
        )
        .await;
        let got = exchange(
            proxy,
            &get(
                "/",
                "Cookie: s=1\r\nAuthorization: Bearer x\r\nX-Multi: 1\r\nX-Multi: 2\r\nX-Empty:\r\n\
                 Connection: X-Named, upgrade, host\r\nX-Named: 1\r\nUpgrade: websocket\r\nKeep-Alive: 1\r\n\
                 Proxy-Authorization: x\r\nTE: trailers\r\nTrailer: x-t\r\n",
            ),
        )
        .await;
        assert!(got.starts_with("HTTP/1.1 418 "));
        assert_eq!(values(&got, "set-cookie"), ["a=1; Path=/", "b=2", "c=3"]);
        assert_eq!(values(&got, "x-first"), ["1"]);
        assert_eq!(values(&got, "cache-control"), ["private"]);
        for name in [
            "x-private",
            "keep-alive",
            "proxy-authenticate",
            "trailer",
            "upgrade",
        ] {
            assert!(values(&got, name).is_empty(), "{name}");
        }
        let seen = heads.recv().await.unwrap();
        assert_eq!(values(&seen, "host"), ["a.example"]);
        assert_eq!(values(&seen, "cookie"), ["s=1"]);
        assert_eq!(values(&seen, "authorization"), ["Bearer x"]);
        assert_eq!(values(&seen, "x-multi"), ["1", "2"]);
        assert_eq!(values(&seen, "x-empty"), [""]);
        for name in [
            "connection",
            "x-named",
            "upgrade",
            "keep-alive",
            "proxy-authorization",
            "te",
            "trailer",
            "transfer-encoding",
        ] {
            assert!(values(&seen, name).is_empty(), "{name}");
        }
    }

    #[tokio::test]
    async fn the_clients_host_arrives_exactly_as_sent() {
        let (proxy, mut heads) = answering(OK).await;
        for target in ["/", "http://example.org/path"] {
            let request = format!(
                "GET {target} HTTP/1.1\r\nHost: attacker.example\r\nConnection: close\r\n\r\n"
            );
            assert!(exchange(proxy, &request).await.ends_with("\r\n\r\nok"));
            let seen = heads.recv().await.unwrap();
            assert_eq!(values(&seen, "host"), ["attacker.example"], "{target}");
        }
    }

    #[tokio::test]
    async fn a_request_without_a_host_names_the_upstream() {
        for (request, line) in [
            ("GET /health HTTP/1.0\r\n\r\n", "GET /health HTTP/1.1"),
            (
                "GET http://example.org/path HTTP/1.0\r\n\r\n",
                "GET /path HTTP/1.1",
            ),
        ] {
            let (mut client, mut upstream, seen) = connected(request).await;
            assert_eq!(seen.lines().next().unwrap(), line);
            let address = upstream.local_addr().unwrap().to_string();
            assert_eq!(values(&seen, "host"), [address]);
            upstream.write_all(OK.as_bytes()).await.unwrap();
            let mut answer = String::new();
            let read = timeout(WAIT, client.read_to_string(&mut answer));
            read.await.unwrap().unwrap();
            assert!(answer.starts_with("HTTP/1.") && answer.contains(" 200 OK\r\n"));
            assert!(answer.ends_with("\r\n\r\nok"));
        }
    }

    #[tokio::test]
    async fn a_chunked_body_on_get_still_reaches_the_upstream() {
        let request = "GET /health HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n";
        let (_client, mut upstream, seen) = connected(request).await;
        assert_eq!(values(&seen, "transfer-encoding"), ["chunked"]);
        assert!(values(&seen, "content-length").is_empty());
        let mut body = Vec::new();
        while !body.ends_with(b"0\r\n\r\n") {
            let byte = timeout(WAIT, upstream.read_u8()).await.unwrap().unwrap();
            body.push(byte);
        }
        assert_eq!(body, b"1\r\nx\r\n0\r\n\r\n");
    }

    #[tokio::test]
    async fn an_http_1_1_request_without_a_host_is_refused_as_node_refuses_it() {
        let (proxy, mut heads) = answering(OK).await;
        for target in ["/health", "http://example.org/path"] {
            let request = format!("GET {target} HTTP/1.1\r\nConnection: close\r\n\r\n");
            assert!(exchange(proxy, &request).await.starts_with("HTTP/1.1 400 "));
        }
        assert!(heads.try_recv().is_err());
    }

    #[tokio::test]
    async fn only_the_socket_says_where_a_request_came_from() {
        let (proxy, mut heads) = answering(OK).await;
        let spoofed = "X-Nightmail-Client-IP: 192.0.2.1\r\nx-nightmail-client-ip: 192.0.2.2\r\n\
             X-Nightmail-Client-Network: AS1;US\r\nX-Bane-Client-IP: 192.0.2.3\r\nX-Opensend-Client-IP: 192.0.2.4\r\n";
        exchange(proxy, &get("/", spoofed)).await;
        let named = "Connection: x-nightmail-client-ip\r\n";
        exchange(proxy, &get("/", named)).await;
        for _ in 0..2 {
            let seen = heads.recv().await.unwrap();
            assert_eq!(values(&seen, "x-nightmail-client-ip"), ["127.0.0.1"]);
            for name in &CLIENT_ADDRESS[1..] {
                assert!(values(&seen, name).is_empty(), "{name}");
            }
        }
    }

    #[test]
    fn peers_read_as_admission_peer_writes_them() {
        for (peer, expected) in [
            ("192.0.2.7:80", "192.0.2.7"),
            ("[::ffff:192.0.2.7]:80", "192.0.2.7"),
            ("[::ffff:0.0.0.5]:80", "0.0.0.5"),
            ("[::1]:80", "0:0:0:0::"),
            ("[2001:db8::1]:80", "2001:db8:0:0::"),
            ("[2001:0db8:00a0:000b:1:2:3:4]:80", "2001:db8:a0:b::"),
            ("[1:0:0:2::3]:80", "1:0:0:2::"),
            ("[2a06:98c0:3600::103]:80", "2a06:98c0:3600:0::"),
            ("[fe80::1]:80", "fe80:0:0:0::"),
            ("[fe80::1%4]:80", "unknown"),
        ] {
            assert_eq!(admission_peer(peer.parse().unwrap()), expected);
        }
    }

    #[tokio::test]
    async fn a_response_arrives_chunk_by_chunk() {
        let (mut client, mut upstream, _) = connected(&get("/mcp", "")).await;
        let start = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n";
        upstream.write_all(start.as_bytes()).await.unwrap();
        let mut got = head(&mut client).await;
        let mut first = [0; 10];
        timeout(WAIT, client.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&first, b"5\r\nfirst\r\n");
        upstream
            .write_all(b"6\r\nsecond\r\n0\r\n\r\n")
            .await
            .unwrap();
        client.read_to_string(&mut got).await.unwrap();
        assert!(got.ends_with("6\r\nsecond\r\n0\r\n\r\n"));
    }

    #[tokio::test]
    async fn an_upload_streams_and_arrives_whole() {
        const HALF: usize = 1024 * 1024;
        let request = format!(
            "POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            2 * HALF
        );
        let (mut client, mut upstream, seen) = connected(&request).await;
        assert_eq!(values(&seen, "content-length"), [(2 * HALF).to_string()]);
        // The first half is read whole before any of the second is sent.
        for byte in *b"ab" {
            let half = vec![byte; HALF];
            let mut got = vec![0; HALF];
            let (sent, read) = tokio::join!(
                client.write_all(&half),
                timeout(WAIT, upstream.read_exact(&mut got))
            );
            sent.unwrap();
            read.unwrap().unwrap();
            assert!(got == half);
        }
        upstream.write_all(OK.as_bytes()).await.unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert!(answer.ends_with("\r\n\r\nok"));
    }

    #[tokio::test]
    async fn an_upload_is_not_held_in_memory() {
        // More than the four socket buffers between the client and the upstream hold on any kernel, however it is tuned.
        const LIMIT: usize = 1 << 30;
        let request = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {LIMIT}\r\n\r\n");
        let (mut client, _upstream, _) = connected(&request).await;
        // An upstream that reads nothing stops the client once those buffers are full: a write that waits a second has
        // nowhere to go. One that fails, or a server that keeps taking the upload, is the proxy's doing.
        let piece = vec![0; 1 << 20];
        let mut taken = 0;
        while let Ok(written) = timeout(Duration::from_secs(1), client.write(&piece)).await {
            let written = written.unwrap();
            assert!(written > 0, "the upload was closed after {taken} bytes");
            taken += written;
            assert!(taken < LIMIT, "{LIMIT} bytes were taken with nowhere to go");
        }
    }

    #[tokio::test]
    async fn a_chunked_upload_travels_chunked_without_a_length() {
        let request = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let (_client, mut upstream, seen) = connected(request).await;
        assert_eq!(values(&seen, "transfer-encoding"), ["chunked"]);
        assert!(values(&seen, "content-length").is_empty());
        let mut body = [0; 15];
        timeout(WAIT, upstream.read_exact(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&body, b"5\r\nhello\r\n0\r\n\r\n");
    }

    #[tokio::test]
    async fn a_chunked_response_comes_back_without_a_length() {
        let (proxy, _heads) = answering(
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        let got = exchange(proxy, &get("/", "")).await;
        assert!(got.ends_with("5\r\nhello\r\n0\r\n\r\n"));
        assert!(values(&got, "content-length").is_empty());
    }

    fn assert_unavailable(answer: &str) {
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 503 "));
        let id = values(head, "x-request-id")[0];
        let hex = id.strip_prefix("req_").unwrap();
        assert!(hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(values(head, "content-type"), ["application/json"]);
        assert_eq!(values(head, "cache-control"), ["no-store"]);
        assert_eq!(values(head, "retry-after"), ["1"]);
        for (name, value) in SECURITY_HEADERS {
            assert_eq!(values(head, name), [value]);
        }
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        let expected = json!({ "error": {
            "code": "UPSTREAM_UNAVAILABLE",
            "message": "The API is briefly unavailable. Retry the request.",
            "requestId": id,
            "retryable": true,
        } });
        assert_eq!(body, expected);
    }

    #[tokio::test]
    async fn an_upstream_that_is_down_answers_503() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let proxy = proxy_to(address, WAIT).await;
        assert_unavailable(&exchange(proxy, &get("/v1/me", "")).await);
    }

    #[tokio::test]
    async fn an_upstream_that_says_nothing_answers_503() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let proxy = proxy_to(address, Duration::from_millis(200)).await;
        assert_unavailable(&exchange(proxy, &get("/v1/me", "")).await);
    }

    #[tokio::test]
    async fn an_upload_that_keeps_moving_outlasts_the_header_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let proxy = proxy_to(address, Duration::from_millis(400)).await;
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            head(&mut stream).await;
            stream.read_exact(&mut [0; 8]).await.unwrap();
            stream.write_all(OK.as_bytes()).await.unwrap();
        });
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let request = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 8\r\n\r\n";
        client.write_all(request.as_bytes()).await.unwrap();
        for _ in 0..8 {
            sleep(Duration::from_millis(100)).await;
            client.write_all(b"x").await.unwrap();
        }
        assert!(head(&mut client).await.starts_with("HTTP/1.1 200 "));
    }

    #[tokio::test]
    async fn a_response_cut_short_ends_the_stream_abruptly() {
        let (mut client, mut upstream, _) = connected(&get("/", "")).await;
        let start = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n";
        upstream.write_all(start.as_bytes()).await.unwrap();
        head(&mut client).await;
        client.read_exact(&mut [0; 10]).await.unwrap();
        drop(upstream);
        let mut rest = Vec::new();
        // Closed or reset, but never the chunk that says the body is complete.
        timeout(WAIT, client.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn a_client_that_goes_away_drops_the_upstream_request() {
        let waiting = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let (client, mut upstream, _) = connected(waiting).await;
        drop(client);
        let closed = timeout(WAIT, upstream.read(&mut [0; 8])).await.unwrap();
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "while waiting for headers"
        );

        let (mut client, mut upstream, _) = connected(waiting).await;
        let start = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n";
        upstream.write_all(start.as_bytes()).await.unwrap();
        head(&mut client).await;
        drop(client);
        let closed = timeout(WAIT, upstream.read(&mut [0; 8])).await.unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)), "while streaming");
    }

    #[tokio::test]
    async fn upstream_connections_are_reused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = proxy_to(listener.local_addr().unwrap(), WAIT).await;
        let (done, finished) = oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..3 {
                head(&mut stream).await;
                stream.write_all(OK.as_bytes()).await.unwrap();
            }
            done.send(()).unwrap();
        });
        for _ in 0..3 {
            assert!(exchange(proxy, &get("/", "")).await.ends_with("ok"));
        }
        finished.await.unwrap();
    }

    #[tokio::test]
    async fn forward_without_upstream_returns_unowned_no_content() {
        let token = "a".repeat(64);
        let front = "b".repeat(64);
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            upstream: "127.0.0.1:9".parse().unwrap(),
            header_timeout: WAIT,
            owned: None,
        };
        assert!(Proxy::new(&config).has_upstream());

        let active = Origin::load_from(|name| match name {
            "NIGHTMAIL_ORIGIN_MODE" => Some("active".into()),
            "NIGHTMAIL_ORIGIN_TOKEN" => Some(token.clone().into()),
            "NIGHTMAIL_FRONT_TOKEN" => Some(front.clone().into()),
            "ENABLE_LIVE_SES" => Some("true".into()),
            _ => None,
        })
        .unwrap();
        assert!(Proxy::new(&config).with_origin(active).has_upstream());

        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        for (mode, method, body) in [
            ("reads", Method::GET, Body::empty()),
            ("owned", Method::POST, Body::from(r#"{"email":"a@b.test"}"#)),
        ] {
            let origin = Origin::load_from(|name| match name {
                "NIGHTMAIL_ORIGIN_MODE" => Some(mode.into()),
                "NIGHTMAIL_ORIGIN_TOKEN" => Some(token.clone().into()),
                "ENABLE_LIVE_SES" => Some("true".into()),
                _ => None,
            })
            .unwrap();
            let proxy = Proxy::new(&config).with_origin(origin);
            assert!(!proxy.has_upstream(), "{mode}");
            let request = Request::builder()
                .method(method)
                .uri("/v1/unowned")
                .header(HOST, "api.example")
                .body(body)
                .unwrap();
            let response = forward(&proxy, peer, request).await;
            assert_eq!(response.status(), StatusCode::NO_CONTENT, "{mode}");
            assert_eq!(
                response.headers().get("x-nightmail-origin-unowned"),
                Some(&HeaderValue::from_static("1")),
                "{mode}"
            );
            assert_eq!(
                response.headers().get("cache-control"),
                Some(&HeaderValue::from_static("no-store")),
                "{mode}"
            );
            assert!(!response.headers().contains_key("x-request-id"), "{mode}");
        }
    }
}
