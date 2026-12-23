//! Nightmail's Rust API server. It answers the requests its route table owns; every other one passes through to the
//! TypeScript API (api/src/server.ts).

mod admit;
mod auth;
mod cdp;
mod clock;
mod config;
mod db;
mod dispatch;
mod emails;
mod guard;
mod health;
mod html;
mod html_screen;
mod log;
mod origin;
mod outbound;
mod proxy;
mod readiness;
mod reads;
mod respond;
mod routes;
mod send;
mod sends;
mod server;
mod writes;

use std::env;
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout_at};

// The listener, requests that outlive their clients and the pool share this budget.
const DRAIN: Duration = Duration::from_secs(10);
const RUNTIME_STOP: Duration = Duration::from_millis(250);
const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(2);
// Strictly longer than `readiness::DEADLINE` so a live process waiting on a stalled dependency
// can finish returning 503 before the liveness probe times out.
const LIVENESS_TIMEOUT: Duration = Duration::from_secs(readiness::DEADLINE.as_secs() + 3);
// Matches `config::Config::load`'s default `PORT` (`config.rs`).
const DEFAULT_HEALTHCHECK_PORT: u16 = 8788;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeMode {
    /// Strict readiness: `GET /readyz` must answer HTTP `200`.
    Readiness,
    /// Process liveness: `GET /readyz` must answer any complete `HTTP/1.0` or `HTTP/1.1` 3-digit
    /// status line, proving the HTTP server runtime is still responsive.
    Liveness,
}

fn main() -> ExitCode {
    let probe_mode = match env::args_os().nth(1) {
        Some(arg) if arg == "--healthcheck" => Some(ProbeMode::Readiness),
        Some(arg) if arg == "--liveness" => Some(ProbeMode::Liveness),
        _ => None,
    };
    if let Some(mode) = probe_mode {
        return if probe_local(mode) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    log::init(env::var("DEPLOY_SHA").ok().as_deref());
    // Once for the process: the database's TLS (db.rs) runs on it.
    tokio_rustls::rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let ended = match env::args_os().nth(1) {
        None => serve(),
        Some(command) if command == "--check-statements" => check_statements(),
        Some(command) if command == "--parity-ledger" => parity_ledger(),
        Some(_) => Err("ARGUMENT_INVALID".into()),
    };
    match ended {
        Ok(()) => ExitCode::SUCCESS,
        Err(Stopped { code, field }) => {
            tracing::error!(code, field);
            ExitCode::FAILURE
        }
    }
}

/// Why the process ended, and the variable behind it.
struct Stopped {
    code: &'static str,
    field: Option<&'static str>,
}

impl From<&'static str> for Stopped {
    fn from(code: &'static str) -> Self {
        Self { code, field: None }
    }
}

impl From<config::Invalid> for Stopped {
    fn from(invalid: config::Invalid) -> Self {
        Self {
            code: "CONFIG_INVALID",
            field: Some(invalid.0),
        }
    }
}

fn serve() -> Result<(), Stopped> {
    let config = config::Config::load(|name| env::var_os(name))?;
    let limits = server::Limits::new(config::max_connections(|name| env::var_os(name))?);
    block_on(run(config, limits))
}

fn block_on(work: impl Future<Output = Result<(), Stopped>>) -> Result<(), Stopped> {
    let runtime = tokio::runtime::Runtime::new().map_err(|_| "STARTUP_FAILED")?;
    let ended = runtime.block_on(work);
    // Let aborted tasks release their sockets. A blocking DNS lookup must not hold the process open.
    runtime.shutdown_timeout(RUNTIME_STOP);
    ended
}

/// Has Postgres check every statement against the schema DATABASE_URL holds.
fn check_statements() -> Result<(), Stopped> {
    let connection = config::Connection::load(|name| env::var_os(name))?
        .ok_or(config::Invalid("DATABASE_URL"))?;
    block_on(async {
        let database = db::Database::new(&connection).ok_or("STARTUP_FAILED")?;
        database.check().await.map_err(|failed| {
            println!("{failed}");
            "STATEMENT_REFUSED".into()
        })
    })
}

/// Prints gateway/api/PARITY.md.
fn parity_ledger() -> Result<(), Stopped> {
    let text = std::fs::read_to_string(routes::OPENAPI).map_err(|_| "OPENAPI_UNREADABLE")?;
    let openapi = serde_json::from_str(&text).map_err(|_| "OPENAPI_UNREADABLE")?;
    print!("{}", routes::ledger(&openapi));
    Ok(())
}

/// Validate the authority the connector will use, including the configured port before bind.
fn origin_upstream(
    config: &config::Config,
    origin: &origin::Origin,
) -> Result<SocketAddr, config::Invalid> {
    let settings = config
        .owned
        .as_ref()
        .ok_or(config::Invalid("DATABASE_URL"))?;
    if settings.sends {
        return Err(config::Invalid("NIGHTMAIL_RS_SENDS"));
    }
    if settings.hosted_sends.is_enabled() && (origin.reads_only() || origin.is_shadow()) {
        return Err(config::Invalid("NIGHTMAIL_RS_HOSTED_SENDS"));
    }
    if settings.dispatch_mode.is_enabled() && (origin.reads_only() || origin.is_shadow()) {
        return Err(config::Invalid("NIGHTMAIL_RS_DISPATCH"));
    }
    // No DNS or IPv6 zone identifiers: the HTTP connector must see the same loopback literal.
    let authority = config.upstream.as_str();
    let upstream = authority
        .parse::<SocketAddr>()
        .map_err(|_| config::Invalid("NIGHTMAIL_TS_UPSTREAM"))?;
    if authority.contains('%') || !upstream.ip().is_loopback() || upstream == config.listen {
        return Err(config::Invalid("NIGHTMAIL_TS_UPSTREAM"));
    }
    Ok(upstream)
}

async fn run(config: config::Config, limits: server::Limits) -> Result<(), Stopped> {
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| "STARTUP_FAILED")?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| "STARTUP_FAILED")?;
    let origin = origin::Origin::load()?;
    let upstream = origin
        .as_ref()
        .map(|origin| origin_upstream(&config, origin))
        .transpose()?;
    // In the hosted slot let a send already at Node finish its response before replacing
    // the front. Bound the total below the slot's three-minute stop grace.
    let http_drain = if origin.is_some() {
        config.header_timeout.clamp(DRAIN, Duration::from_secs(150))
    } else {
        DRAIN
    };
    let drain = if config
        .owned
        .as_ref()
        .is_some_and(|owned| owned.dispatch.is_some())
    {
        http_drain.max(dispatch::DRAIN_BUDGET)
    } else {
        http_drain
    };
    let proxy = proxy::Proxy::new(&config).with_origin(origin);
    let owned = match config.owned {
        Some(settings) => Some(Arc::new(
            routes::Owned::new(settings).ok_or("STARTUP_FAILED")?,
        )),
        None => None,
    };
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|_| "LISTEN_FAILED")?;
    let address = listener.local_addr().map_err(|_| "LISTEN_FAILED")?;
    // PORT=0: the kernel chose the actual port.
    if upstream == Some(address) {
        return Err(config::Invalid("NIGHTMAIL_TS_UPSTREAM").into());
    }
    let (stopping, shutdown) = watch::channel(());
    let dispatcher = match owned.as_ref().and_then(|o| {
        o.settings
            .dispatch
            .as_ref()
            .map(|cfg| (Arc::clone(o), cfg.clone()))
    }) {
        Some((owned, cfg)) => Some(
            dispatch::DispatchRuntime::start(owned, cfg, shutdown.clone())
                .await
                .map_err(|_| Stopped::from("STARTUP_FAILED"))?,
        ),
        None => None,
    };
    tracing::info!(code = "API_READY", port = address.port());
    let mut end = Instant::now();
    let stop = async {
        tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
        end = Instant::now() + drain;
        // No new periodic writes. A write in flight finishes alongside the HTTP drain.
        drop(stopping);
    };
    let serve = server::serve(
        listener,
        routes::router(proxy, owned.clone()),
        stop,
        http_drain,
        limits,
    );
    let Some(owned) = owned else {
        serve.await;
        return Ok(());
    };

    let jit = owned.start();
    tokio::join!(
        serve,
        owned.db.sweep_every(shutdown.clone()),
        health::flush_every(&owned, shutdown),
    );
    if let Some(dispatcher) = dispatcher {
        dispatcher.shutdown(end).await;
    }
    if let Some(task) = jit {
        task.abort();
        if let Ok(Err(error)) = timeout_at(end, task).await
            && !error.is_cancelled()
        {
            tracing::warn!(code = "DATABASE_JIT_UNKNOWN");
        }
    }
    // The router is gone. Only answers that survived a disconnect and best-effort dispatcher wakes
    // can still hold an Owned clone. Give them the rest of the same drain before taking the last batch.
    let pending = async {
        while Arc::strong_count(&owned) > 1 {
            sleep(Duration::from_millis(10)).await;
        }
    };
    if timeout_at(end, pending).await.is_err() {
        tracing::warn!(code = "REQUEST_TASK_DRAIN_EXPIRED");
    }
    owned.db.drain(end).await;
    owned.health.flush_final(&owned.db).await;
    owned.db.close();
    Ok(())
}

/// Resolves the loopback/configured socket address from `HOST` and `PORT` for local probes.
/// Maps unspecified bind addresses (`0.0.0.0` -> `127.0.0.1`, `::` -> `::1`), preserves explicit
/// IPs (including `::1`), and rejects invalid hosts, invalid ports, or port `0`.
fn resolve_probe_addr(
    host_raw: Option<OsString>,
    port_raw: Option<OsString>,
) -> Option<SocketAddr> {
    let host = match host_raw {
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(raw) => match raw.into_string().ok()?.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip => ip,
        },
    };
    let port = match port_raw {
        None => DEFAULT_HEALTHCHECK_PORT,
        Some(raw) => raw
            .into_string()
            .ok()?
            .parse::<u16>()
            .ok()
            .filter(|&port| port != 0)?,
    };
    Some(SocketAddr::new(host, port))
}

fn parse_status_code(head: &[u8]) -> Option<u16> {
    let rest = head
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| head.strip_prefix(b"HTTP/1.0 "))?;
    if rest.len() < 4 || !rest[..3].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if !matches!(rest[3], b' ' | b'\r' | b'\n') {
        return None;
    }
    let d0 = u16::from(rest[0] - b'0');
    let d1 = u16::from(rest[1] - b'0');
    let d2 = u16::from(rest[2] - b'0');
    Some(d0 * 100 + d1 * 10 + d2)
}

/// Probes `http://$HOST:$PORT/readyz` without initializing logging, TLS, or Tokio.
fn probe_local(mode: ProbeMode) -> bool {
    let Some(addr) = resolve_probe_addr(env::var_os("HOST"), env::var_os("PORT")) else {
        return false;
    };
    let timeout = match mode {
        ProbeMode::Readiness => HEALTHCHECK_TIMEOUT,
        ProbeMode::Liveness => LIVENESS_TIMEOUT,
    };
    probe_readyz(addr, mode, timeout)
}

fn probe_readyz(addr: SocketAddr, mode: ProbeMode, timeout: Duration) -> bool {
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpStream;

    let Some(deadline) = std::time::Instant::now().checked_add(timeout) else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
        return false;
    };
    if remaining.is_zero() || stream.set_write_timeout(Some(remaining)).is_err() {
        return false;
    }
    let request = match addr.ip() {
        IpAddr::V4(v4) => {
            format!("GET /readyz HTTP/1.1\r\nHost: {v4}\r\nConnection: close\r\n\r\n")
        }
        IpAddr::V6(v6) => {
            format!("GET /readyz HTTP/1.1\r\nHost: [{v6}]\r\nConnection: close\r\n\r\n")
        }
    };
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    let mut read = 0usize;
    while read < 16 && !buf[..read].contains(&b'\n') {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return false;
        };
        if remaining.is_zero() || stream.set_read_timeout(Some(remaining)).is_err() {
            return false;
        }
        match stream.read(&mut buf[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    let Some(status) = parse_status_code(&buf[..read]) else {
        return false;
    };
    match mode {
        ProbeMode::Readiness => status == 200,
        ProbeMode::Liveness => true,
    }
}

#[cfg(test)]
mod healthcheck_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn serve_chunks(
        bind: &str,
        chunks: Vec<(&'static [u8], Duration)>,
    ) -> Option<(SocketAddr, thread::JoinHandle<()>)> {
        let listener = TcpListener::bind(bind).ok()?;
        let addr = listener.local_addr().expect("local addr");
        let handle = thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                drop(conn.set_nodelay(true));
                let mut req = [0u8; 256];
                drop(conn.read(&mut req));
                for (chunk, delay) in chunks {
                    if !delay.is_zero() {
                        thread::sleep(delay);
                    }
                    if conn.write_all(chunk).is_err() {
                        break;
                    }
                }
            }
        });
        Some((addr, handle))
    }

    fn serve_once(response: &'static [u8]) -> (SocketAddr, thread::JoinHandle<()>) {
        serve_chunks("127.0.0.1:0", vec![(response, Duration::ZERO)]).expect("bind loopback")
    }

    #[test]
    fn resolve_probe_addr_matches_server_defaults_and_maps_unspecified() {
        let os = |s: &str| Some(OsString::from(s));
        assert_eq!(
            resolve_probe_addr(None, None),
            Some(SocketAddr::from(([127, 0, 0, 1], 8788)))
        );
        assert_eq!(
            resolve_probe_addr(os("0.0.0.0"), os("9000")),
            Some(SocketAddr::from(([127, 0, 0, 1], 9000)))
        );
        assert_eq!(
            resolve_probe_addr(os("::"), None),
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8788))
        );
        assert_eq!(
            resolve_probe_addr(os("::1"), os("8789")),
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8789))
        );
        assert_eq!(
            resolve_probe_addr(os("127.0.0.2"), os("8788")),
            Some(SocketAddr::from(([127, 0, 0, 2], 8788)))
        );
        assert_eq!(resolve_probe_addr(os("not-an-ip"), None), None);
        assert_eq!(resolve_probe_addr(os(""), None), None);
        assert_eq!(resolve_probe_addr(None, os("0")), None);
        assert_eq!(resolve_probe_addr(None, os("70000")), None);
        assert_eq!(resolve_probe_addr(None, os("abc")), None);
        assert_eq!(resolve_probe_addr(None, os("")), None);
    }

    #[test]
    fn probe_readyz_readiness_liveness_split_packets_and_failures() {
        assert!(LIVENESS_TIMEOUT >= readiness::DEADLINE + Duration::from_secs(2));
        for (resp, ready, live) in [
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
                true,
                true,
            ),
            (b"HTTP/1.0 200\r\n\r\n".as_slice(), true, true),
            (b"HTTP/1.0 200\n".as_slice(), true, true),
            (
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".as_slice(),
                false,
                true,
            ),
            (b"HTTP/1.0 404 Not Found\r\n\r\n".as_slice(), false, true),
            (b"HTTP/1.1 2000\r\n\r\n".as_slice(), false, false),
            (b"HTTP/1.1 200".as_slice(), false, false),
            (b"HTTP/1.1 abc OK\r\n\r\n".as_slice(), false, false),
            (b"HTTP/2 200 OK\r\n\r\n".as_slice(), false, false),
            (b"NOT_HTTP\r\n\r\n".as_slice(), false, false),
            (b"".as_slice(), false, false),
        ] {
            let (addr, h) = serve_once(resp);
            assert_eq!(
                probe_readyz(addr, ProbeMode::Readiness, HEALTHCHECK_TIMEOUT),
                ready
            );
            h.join().expect("join readiness");

            let (addr, h) = serve_once(resp);
            assert_eq!(
                probe_readyz(addr, ProbeMode::Liveness, HEALTHCHECK_TIMEOUT),
                live
            );
            h.join().expect("join liveness");
        }

        // Split-packet "HTTP/1.1 200" + "0" must be rejected by both readiness and liveness.
        for mode in [ProbeMode::Readiness, ProbeMode::Liveness] {
            let (addr, h) = serve_chunks(
                "127.0.0.1:0",
                vec![
                    (b"HTTP/1.1 200", Duration::ZERO),
                    (b"0\r\n\r\n", Duration::from_millis(25)),
                ],
            )
            .expect("bind split bad");
            assert!(!probe_readyz(addr, mode, HEALTHCHECK_TIMEOUT), "{mode:?}");
            h.join().expect("join split bad");
        }

        // Split-packet valid "HTTP/1.1 200" + " OK\r\n" succeeds.
        for mode in [ProbeMode::Readiness, ProbeMode::Liveness] {
            let (addr, h) = serve_chunks(
                "127.0.0.1:0",
                vec![
                    (b"HTTP/1.1 200", Duration::ZERO),
                    (b" OK\r\n\r\n", Duration::from_millis(25)),
                ],
            )
            .expect("bind split ok");
            assert!(probe_readyz(addr, mode, HEALTHCHECK_TIMEOUT), "{mode:?}");
            h.join().expect("join split ok");
        }

        // IPv6 loopback works end-to-end when the host supports ::1.
        if let Some((addr6, h6)) = serve_chunks(
            "[::1]:0",
            vec![(b"HTTP/1.1 200 OK\r\n\r\n", Duration::ZERO)],
        ) {
            assert!(probe_readyz(
                addr6,
                ProbeMode::Readiness,
                HEALTHCHECK_TIMEOUT
            ));
            h6.join().expect("join v6");
        }

        // Stalled socket returns false bounded by timeout for both modes.
        for (mode, budget, min_ms, max_ms) in [
            (ProbeMode::Readiness, HEALTHCHECK_TIMEOUT, 1_800, 2_600),
            (ProbeMode::Liveness, Duration::from_millis(300), 250, 900),
        ] {
            let stalled_listener = TcpListener::bind("127.0.0.1:0").expect("bind stalled");
            let stalled_addr = stalled_listener.local_addr().expect("stalled addr");
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let h_stall = thread::spawn(move || {
                let _conn = stalled_listener.accept();
                let _unused = rx.recv_timeout(Duration::from_secs(5));
            });
            let started = std::time::Instant::now();
            assert!(!probe_readyz(stalled_addr, mode, budget), "{mode:?}");
            let elapsed = started.elapsed();
            assert!(
                elapsed >= Duration::from_millis(min_ms) && elapsed < Duration::from_millis(max_ms),
                "stalled {mode:?} probe elapsed {elapsed:?}"
            );
            let _unused = tx.send(());
            h_stall.join().expect("join stalled");
        }

        // Closed port fails immediately for both modes.
        let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind closed");
        let closed_addr = closed_listener.local_addr().expect("closed addr");
        drop(closed_listener);
        assert!(!probe_readyz(
            closed_addr,
            ProbeMode::Readiness,
            HEALTHCHECK_TIMEOUT
        ));
        assert!(!probe_readyz(
            closed_addr,
            ProbeMode::Liveness,
            HEALTHCHECK_TIMEOUT
        ));
    }
}
