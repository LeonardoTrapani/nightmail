//! The listener: HTTP/1.1 connections served by the router, its limits on clients, staged closes and a graceful stop.

use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, HttpBody};
use hyper::body::{Frame, SizeHint};
use hyper::server::conn::http1;
use hyper::service::{Service, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, Sleep, sleep, sleep_until, timeout};

/// The socket's other end, on every request.
#[derive(Clone, Copy)]
pub struct Peer(pub SocketAddr);

/// From waiting for a request (a new connection, or the end of the previous response) to the end of its head. Node's
/// headersTimeout is 60 s, checked every 30 s.
const REQUEST_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Node's keepAliveTimeout: from the end of a response to the first byte of the next request.
const KEEP_ALIVE: Duration = Duration::from_secs(5);
/// How long a write may wait on a client that reads nothing. Node has no such limit.
const WRITE_STALL: Duration = Duration::from_secs(60);
/// Node's http.maxHeaderSize (16 KiB), counted here over the head's bytes as they arrive: the request line, every header
/// line with its padding and line ending, and the blank line. Node counts less of the same head (the target and the
/// header names and values, not leading padding, the method, the version or the line endings), so every head this
/// server takes is one Node takes too. A longer one is answered 431 and the connection closes, as Node does, before
/// anything routes it.
const MAX_HEAD: usize = 16 * 1024;

/// What a client may take of this server.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Limits {
    /// Connections served at once (NIGHTMAIL_MAX_CONNECTIONS). The next one waits in the listen queue until one ends.
    pub connections: usize,
    pub head: Duration,
    pub idle: Duration,
    pub write_stall: Duration,
}

impl Limits {
    pub fn new(connections: usize) -> Self {
        Self {
            connections,
            head: REQUEST_HEADER_TIMEOUT,
            idle: KEEP_ALIVE,
            write_stall: WRITE_STALL,
        }
    }
}

/// Serves until `stop`, then lets requests in flight finish for up to `drain`.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    stop: impl Future<Output = ()>,
    drain: Duration,
    limits: Limits,
) {
    let (stopping, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut stop = pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            Some(_) = connections.join_next() => {}
            // At the cap nothing is accepted: the kernel holds the next clients (up to its listen queue) until a connection
            // ends, rather than this server accepting and closing them, so a burst past the cap waits instead of failing.
            accepted = listener.accept(), if connections.len() < limits.connections => match accepted {
                Ok((stream, peer)) => {
                    let stopped = stopped.clone();
                    connections.spawn(connection(stream, peer, router.clone(), stopped, limits));
                }
                // Out of file descriptors, or a client that already hung up: never a reason to stop.
                Err(_) => {
                    tracing::warn!(code = "ACCEPT_FAILED");
                    sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }
    drop(listener);
    stopping.send_replace(true);
    // Whatever is left after the drain ends with the runtime.
    if timeout(drain, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!(code = "SHUTDOWN_DRAIN_EXPIRED");
    }
}

async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    router: Router,
    mut stopped: watch::Receiver<bool>,
    limits: Limits,
) {
    // Best effort: without it a small chunk may wait for the previous one's acknowledgement.
    stream.set_nodelay(true).unwrap_or_default();
    let router = TowerToHyperService::new(router);
    let activity = Arc::new(Activity::default());
    let service = service_fn(|mut request| {
        request.extensions_mut().insert(Peer(peer));
        let busy = Busy::new(activity.clone());
        let answer = router.call(request);
        async move {
            let response = answer.await?;
            Ok::<_, std::convert::Infallible>(response.map(|body| Tracked { body, _busy: busy }))
        }
    });
    let io = Deadlines::new(StagedClose::new(stream), activity.clone(), limits);
    let mut http = pin!(
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(limits.head)
            .max_header_size(MAX_HEAD)
            .serve_connection(TokioIo::new(io), service)
    );
    // An error is the client hanging up, malformed HTTP or a response cut short: the connection ends with it.
    tokio::select! {
        _ = &mut http => return,
        // Its answer is the flag itself: true, or the server is gone.
        _ = stopped.wait_for(|stopping| *stopping) => {}
    }
    http.as_mut().graceful_shutdown();
    http.await.unwrap_or_default();
}

/// Whether the connection is between requests, and since when.
#[derive(Default)]
struct Activity(Mutex<Quiet>);

#[derive(Default)]
struct Quiet {
    in_flight: usize,
    /// When the last response ended and nothing of the next request has arrived since. Never before the first request,
    /// which the head deadline bounds alone.
    since: Option<Instant>,
}

impl Activity {
    fn quiet(&self) -> std::sync::MutexGuard<'_, Quiet> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn idle_since(&self) -> Option<Instant> {
        self.quiet().since
    }
    /// Bytes from the client: the next request has begun (or a body is arriving).
    fn heard(&self) {
        self.quiet().since = None;
    }
    /// Bytes to the client after a response ended: what remained of it reached the socket, and idling counts from there.
    fn wrote(&self) {
        let mut quiet = self.quiet();
        if quiet.since.is_some() {
            quiet.since = Some(Instant::now());
        }
    }
}

/// A request from the router's call until its response body has been written or dropped.
struct Busy(Arc<Activity>);

impl Busy {
    fn new(activity: Arc<Activity>) -> Self {
        let mut quiet = activity.quiet();
        quiet.in_flight += 1;
        quiet.since = None;
        drop(quiet);
        Self(activity)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let mut quiet = self.0.quiet();
        quiet.in_flight = quiet.in_flight.saturating_sub(1);
        if quiet.in_flight == 0 {
            quiet.since = Some(Instant::now());
        }
    }
}

/// A response body, as it is, that ends its request's Busy with it.
struct Tracked {
    body: Body,
    _busy: Busy,
}

impl HttpBody for Tracked {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// The socket's two deadlines. Reading: once the last response has ended and nothing more has come for `idle`, the read
/// ends as if the client had closed, and hyper closes the connection the way it does when a client goes away between
/// requests. Writing: a write the client leaves waiting for `write_stall` fails, which ends the connection.
struct Deadlines<T> {
    io: T,
    activity: Arc<Activity>,
    limits: Limits,
    timer: Option<Pin<Box<Sleep>>>,
    armed: Option<Instant>,
    /// When the write now waiting on the client began to wait.
    stalled: Option<Instant>,
}

impl<T> Deadlines<T> {
    fn new(io: T, activity: Arc<Activity>, limits: Limits) -> Self {
        Self {
            io,
            activity,
            limits,
            timer: None,
            armed: None,
            stalled: None,
        }
    }

    /// Whether `deadline` has passed; if not, the task is woken when it does.
    fn expired(&mut self, cx: &mut Context<'_>, deadline: Instant) -> bool {
        if deadline <= Instant::now() {
            return true;
        }
        match &mut self.timer {
            Some(timer) if self.armed != Some(deadline) => timer.as_mut().reset(deadline),
            Some(_) => {}
            None => self.timer = Some(Box::pin(sleep_until(deadline))),
        }
        self.armed = Some(deadline);
        self.timer
            .as_mut()
            .is_some_and(|timer| timer.as_mut().poll(cx).is_ready())
    }

    fn written(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let Poll::Ready(written) = polled else {
            let stall = self.limits.write_stall;
            let deadline = *self.stalled.get_or_insert_with(|| Instant::now() + stall);
            if self.expired(cx, deadline) {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            return Poll::Pending;
        };
        self.stalled = None;
        if written.as_ref().is_ok_and(|n| *n > 0) {
            self.activity.wrote();
        }
        Poll::Ready(written)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Deadlines<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.io).poll_read(cx, buf);
        if polled.is_ready() {
            if buf.filled().len() > before {
                this.activity.heard();
            }
            return polled;
        }
        // Between requests, and no write held up by the client (its own deadline covers that).
        match this.activity.idle_since() {
            Some(since) if this.stalled.is_none() && this.expired(cx, since + this.limits.idle) => {
                Poll::Ready(Ok(()))
            }
            _ => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Deadlines<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.io).poll_write(cx, buf);
        self.written(cx, polled)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.written(cx, polled)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    // hyper flushes on every turn, written or not: a flush is no sign of the client reading.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Closes the way api/src/adapters/node.ts closeAfterRefusal does. A client whose upload was refused may still be sending
/// it, and closing a socket with unread bytes resets the connection, which can lose the answer (RFC 9112 section 9.6). So
/// after the answer and a FIN, read and discard a little, and close once the client hangs up or after two seconds.
struct StagedClose {
    stream: TcpStream,
    discard: usize,
    linger: Option<Pin<Box<Sleep>>>,
}

const DISCARD_BYTES: usize = 64 * 1024;
const LINGER: Duration = Duration::from_secs(2);

impl StagedClose {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            discard: DISCARD_BYTES,
            linger: None,
        }
    }
}

impl AsyncRead for StagedClose {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for StagedClose {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.linger.is_none() {
            ready!(Pin::new(&mut this.stream).poll_shutdown(cx))?;
        }
        let linger = this.linger.get_or_insert_with(|| Box::pin(sleep(LINGER)));
        if linger.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        let mut space = [0; 4096];
        while this.discard > 0 {
            let mut buf = ReadBuf::new(&mut space);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            this.discard = this.discard.saturating_sub(buf.filled().len());
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    async fn start(
        router: Router,
        drain: Duration,
    ) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
        start_with(router, drain, Limits::new(1024)).await
    }

    async fn start_with(
        router: Router,
        drain: Duration,
        limits: Limits,
    ) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let stopped = async move { stopped.await.unwrap_or_default() };
        let task = tokio::spawn(serve(listener, router, stopped, drain, limits));
        (address, stop, task)
    }

    fn slow(ms: u64) -> Router {
        Router::new().fallback(get(async move || {
            sleep(Duration::from_millis(ms)).await;
            "done"
        }))
    }

    #[tokio::test]
    async fn a_request_in_flight_finishes_before_the_stop() {
        let (address, stop, task) = start(slow(300), Duration::from_secs(5)).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        let mut idle = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        sleep(Duration::from_millis(100)).await;
        stop.send(()).unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200") && answer.ends_with("done"));
        assert_eq!(idle.read(&mut [0; 8]).await.unwrap(), 0);
        drop((client, idle));
        timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
        assert!(TcpStream::connect(address).await.is_err());
    }

    #[tokio::test]
    async fn the_drain_is_bounded() {
        let (address, stop, task) = start(slow(60_000), Duration::from_millis(200)).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        sleep(Duration::from_millis(100)).await;
        stop.send(()).unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn an_answer_given_before_the_upload_ends_is_readable() {
        let refuse = Router::new().fallback(async || axum::http::StatusCode::PAYLOAD_TOO_LARGE);
        let (address, _stop, _task) = start(refuse, Duration::from_secs(1)).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9000000\r\n\r\n")
            .await
            .unwrap();
        // Still sending after the answer and the close, as a client that writes before it reads does.
        for _ in 0..10 {
            client.write_all(&[b'x'; 4096]).await.unwrap();
            sleep(Duration::from_millis(20)).await;
        }
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 413"));
    }
    /// Everything the server writes back to one request, up to its close (or 2 s).
    async fn exchange(address: SocketAddr, request: &[u8]) -> String {
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(request).await.unwrap_or_default();
        let mut answer = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut answer))
            .await
            .unwrap()
            .unwrap_or_default();
        String::from_utf8_lossy(&answer).into_owned()
    }

    /// A GET whose head is exactly `bytes` long: Host and one header padded to it.
    fn head_of(bytes: usize, pad: &str) -> Vec<u8> {
        let fixed = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nX: v\r\n\r\n".len();
        let padding = pad.repeat(bytes - fixed);
        format!("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nX: v{padding}\r\n\r\n")
            .into_bytes()
    }

    fn many(count: usize) -> Vec<u8> {
        let headers = "a: b\r\n".repeat(count - 2);
        format!("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{headers}\r\n").into_bytes()
    }

    const REFUSED: &str = "HTTP/1.1 431 Request Header Fields Too Large\r\n";

    #[tokio::test]
    async fn a_head_over_16_kib_is_refused_before_it_is_routed() {
        let routed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = routed.clone();
        let router = Router::new().fallback(get(move || {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { "ok" }
        }));
        let (address, _stop, _task) = start(router, Duration::from_secs(1)).await;
        // One long value, and the padding hyper would trim from it, which Node counts.
        for pad in ["v", " "] {
            for (bytes, served) in [
                (MAX_HEAD - 1, true),
                (MAX_HEAD, true),
                (MAX_HEAD + 1, false),
            ] {
                let answer = exchange(address, &head_of(bytes, pad)).await;
                if served {
                    assert!(
                        answer.starts_with("HTTP/1.1 200 OK\r\n"),
                        "{bytes} {pad:?}: {answer}"
                    );
                } else {
                    assert!(answer.starts_with(REFUSED), "{bytes} {pad:?}: {answer}");
                    assert!(answer.ends_with("\r\n\r\n"), "no body: {answer}");
                }
            }
        }
        assert_eq!(routed.load(std::sync::atomic::Ordering::SeqCst), 4);
        // A head that never ends is refused once 16 KiB of it have arrived, and the connection closes.
        let mut endless = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec();
        endless.resize(MAX_HEAD + 4096, b'v');
        assert!(exchange(address, &endless).await.starts_with(REFUSED));
        // The target counts too.
        let long = format!("GET /{} HTTP/1.1\r\nHost: a\r\n\r\n", "p".repeat(MAX_HEAD));
        assert!(
            exchange(address, long.as_bytes())
                .await
                .starts_with(REFUSED)
        );
        assert_eq!(routed.load(std::sync::atomic::Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn at_most_100_headers() {
        let router = Router::new().fallback(get(async || "ok"));
        let (address, _stop, _task) = start(router, Duration::from_secs(1)).await;
        assert!(
            exchange(address, &many(100))
                .await
                .starts_with("HTTP/1.1 200 OK\r\n")
        );
        assert!(exchange(address, &many(101)).await.starts_with(REFUSED));
        // Fewer than 100, but more than 16 KiB of them.
        let wide = format!("x-wide: {}\r\n", "w".repeat(200)).repeat(90);
        let request = format!("GET / HTTP/1.1\r\nHost: a\r\n{wide}\r\n");
        assert!(request.len() > MAX_HEAD);
        assert!(
            exchange(address, request.as_bytes())
                .await
                .starts_with(REFUSED)
        );
    }
    fn limits(change: impl FnOnce(&mut Limits)) -> Limits {
        let mut limits = Limits::new(1024);
        change(&mut limits);
        limits
    }

    /// Reads one response whose body is "ok" or "slow".
    async fn answer(client: &mut TcpStream) -> String {
        let mut answer = Vec::new();
        let mut byte = [0; 1];
        while !(answer.ends_with(b"\r\n\r\nok") || answer.ends_with(b"\r\n\r\nslow")) {
            let read = timeout(Duration::from_secs(3), client.read(&mut byte)).await;
            assert_eq!(
                read.unwrap().unwrap(),
                1,
                "{}",
                String::from_utf8_lossy(&answer)
            );
            answer.push(byte[0]);
        }
        String::from_utf8(answer).unwrap()
    }

    /// Whether the server closed the connection within `within`, reading (and dropping) what it still sends.
    async fn closed(client: &mut TcpStream, within: Duration) -> bool {
        let mut rest = Vec::new();
        timeout(within, client.read_to_end(&mut rest)).await.is_ok()
    }

    fn routes() -> Router {
        Router::new()
            .route(
                "/slow",
                get(async || {
                    sleep(Duration::from_millis(600)).await;
                    "slow"
                }),
            )
            .fallback(get(async || "ok"))
    }

    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";

    #[tokio::test]
    async fn past_the_cap_a_client_waits_until_a_connection_ends() {
        let (address, _stop, _task) = start_with(
            routes(),
            Duration::from_secs(1),
            limits(|l| l.connections = 2),
        )
        .await;
        let first = TcpStream::connect(address).await.unwrap();
        let mut second = TcpStream::connect(address).await.unwrap();
        second.write_all(GET).await.unwrap();
        assert!(answer(&mut second).await.starts_with("HTTP/1.1 200"));
        // Connected by the kernel, but not served while two connections are.
        let mut third = TcpStream::connect(address).await.unwrap();
        third.write_all(GET).await.unwrap();
        let mut byte = [0; 1];
        assert!(
            timeout(Duration::from_millis(300), third.read(&mut byte))
                .await
                .is_err()
        );
        drop(first);
        assert!(answer(&mut third).await.starts_with("HTTP/1.1 200"));
        // Still two at once: the second is kept alive, the third holds the other place.
        let mut fourth = TcpStream::connect(address).await.unwrap();
        fourth.write_all(GET).await.unwrap();
        assert!(
            timeout(Duration::from_millis(300), fourth.read(&mut byte))
                .await
                .is_err()
        );
        drop(second);
        assert!(answer(&mut fourth).await.starts_with("HTTP/1.1 200"));
    }

    #[tokio::test]
    async fn a_head_that_stops_halfway_is_dropped() {
        let (address, _stop, _task) = start_with(
            routes(),
            Duration::from_secs(1),
            limits(|l| l.head = Duration::from_millis(300)),
        )
        .await;
        let mut stalled = TcpStream::connect(address).await.unwrap();
        stalled.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
        let started = Instant::now();
        assert!(closed(&mut stalled, Duration::from_secs(3)).await);
        assert!(started.elapsed() >= Duration::from_millis(250));
        // A silent client from the start too.
        let mut silent = TcpStream::connect(address).await.unwrap();
        assert!(closed(&mut silent, Duration::from_secs(3)).await);
        // A head in pieces within the deadline is served.
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
        sleep(Duration::from_millis(100)).await;
        client.write_all(b"st: a\r\n\r\n").await.unwrap();
        assert!(answer(&mut client).await.starts_with("HTTP/1.1 200"));
    }

    #[tokio::test]
    async fn a_connection_idle_past_the_keep_alive_closes() {
        let (address, _stop, _task) = start_with(
            routes(),
            Duration::from_secs(1),
            limits(|l| l.idle = Duration::from_millis(300)),
        )
        .await;
        let mut client = TcpStream::connect(address).await.unwrap();
        // Before the first request only the head deadline applies.
        sleep(Duration::from_millis(500)).await;
        client.write_all(GET).await.unwrap();
        assert!(answer(&mut client).await.starts_with("HTTP/1.1 200"));
        sleep(Duration::from_millis(150)).await;
        // A request that takes longer than the keep-alive is not cut short.
        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        assert!(answer(&mut client).await.ends_with("slow"));
        sleep(Duration::from_millis(150)).await;
        client.write_all(GET).await.unwrap();
        assert!(answer(&mut client).await.starts_with("HTTP/1.1 200"));
        let idle = Instant::now();
        assert!(closed(&mut client, Duration::from_secs(3)).await);
        assert!(idle.elapsed() >= Duration::from_millis(250));
    }

    /// A body that never ends.
    struct Endless;

    impl HttpBody for Endless {
        type Data = Bytes;
        type Error = axum::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&[b'x'; 65_536])))))
        }
    }

    #[tokio::test]
    async fn a_client_that_stops_reading_is_dropped() {
        let big = || Body::from(vec![b'y'; 8 << 20]);
        let router = Router::new()
            .route("/endless", get(async || Body::new(Endless)))
            .fallback(get(async move || big()));
        let (address, _stop, _task) = start_with(
            router,
            Duration::from_secs(1),
            limits(|l| l.write_stall = Duration::from_millis(300)),
        )
        .await;
        let mut stuck = TcpStream::connect(address).await.unwrap();
        stuck
            .write_all(b"GET /endless HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        sleep(Duration::from_millis(1500)).await;
        // What the socket buffers held, then the end: the server gave up writing.
        let mut held = Vec::new();
        let ended = timeout(Duration::from_secs(10), stuck.read_to_end(&mut held)).await;
        assert!(ended.is_ok(), "still writing");
        // A client that reads gets all of a large body.
        let mut reader = TcpStream::connect(address).await.unwrap();
        reader
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut whole = Vec::new();
        timeout(Duration::from_secs(10), reader.read_to_end(&mut whole))
            .await
            .unwrap()
            .unwrap();
        assert!(whole.ends_with(&[b'y'; 1024]));
        let body = whole.len() - whole.windows(4).position(|w| w == b"\r\n\r\n").unwrap() - 4;
        assert_eq!(body, 8 << 20);
    }
}
