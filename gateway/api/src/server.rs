//! The listener: HTTP/1.1 connections served by the router, staged closes and a graceful stop.

use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper::service::{Service, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Sleep, sleep, timeout};

/// The socket's other end, on every request.
#[derive(Clone, Copy)]
pub struct Peer(pub SocketAddr);

const REQUEST_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// Serves until `stop`, then lets requests in flight finish for up to `drain`.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    stop: impl Future<Output = ()>,
    drain: Duration,
) {
    let (stopping, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut stop = pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            Some(_) = connections.join_next() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    connections.spawn(connection(stream, peer, router.clone(), stopped.clone()));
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
) {
    // Best effort: without it a small chunk may wait for the previous one's acknowledgement.
    stream.set_nodelay(true).unwrap_or_default();
    let router = TowerToHyperService::new(router);
    let service = service_fn(|mut request| {
        request.extensions_mut().insert(Peer(peer));
        router.call(request)
    });
    let mut http = pin!(
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(REQUEST_HEADER_TIMEOUT)
            .serve_connection(TokioIo::new(StagedClose::new(stream)), service)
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    async fn start(
        router: Router,
        drain: Duration,
    ) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let stopped = async move { stopped.await.unwrap_or_default() };
        let task = tokio::spawn(serve(listener, router, stopped, drain));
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
}
