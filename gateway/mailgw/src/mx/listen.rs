//! The MX mode's port: who gets a session, health, and the way down.
use super::{
    api::Api,
    checks::Checks,
    config::Config,
    ready::{Dependency, Ready},
    session::{self, HANDSHAKES, Networks, Server, UPLOADS, Uploads},
    store::Store,
};
use crate::admission::{Caps, Slot};
use anyhow::Result;
use mailgw_core::mx::Limits;
use std::{
    env,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, interval, sleep, timeout},
};
use tokio_rustls::TlsAcceptor;

/// Connections of one address, and of one IPv4 /24 or IPv6 /48.
const PER_IP: u32 = 32;
const PER_SUBNET: u32 = 128;
/// What transactions in progress get when the server stops.
const DRAIN: Duration = Duration::from_secs(100);
/// How often the health endpoint's answer is brought up to date.
const HEALTH: Duration = Duration::from_millis(250);
/// Refused connections being told so at once; one more is only closed.
const REFUSALS: usize = 256;
pub const UNAVAILABLE: &[u8] = b"421 4.3.2 Service not available\r\n";

/// 40 MiB less room for the `Received:` line, as the stored object may be 40 MiB.
pub const LIMITS: Limits = Limits {
    max_size: 41_942_016,
    max_recipients: 100,
    max_unclaimed: 3,
};

pub async fn run() -> Result<()> {
    tokio_rustls::rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let config = Config::read(|name| env::var(name))?;
    let checks = Checks::from_config()?;
    let ready = Arc::new(Ready::default());
    let server = Server {
        hostname: config.hostname,
        limits: LIMITS,
        tls: config.tls.map(|tls| TlsAcceptor::from(Arc::new(tls))),
        api: Api::new(&config.api_url, config.api_token, ready.clone())?,
        store: Store::new(config.store, ready.clone()).await,
        checks,
        ready,
        scans: Arc::new(Semaphore::new(config.scan_slots)),
        uploads: Arc::new(Uploads::new(UPLOADS)),
        handshakes: Semaphore::new(HANDSHAKES),
        spool: Arc::new(Semaphore::new(config.spool_bytes)),
        networks: Networks::new((config.spool_bytes / 4).max(1)),
        connections: Arc::new(Mutex::new(crate::admission::Limits::new(Caps {
            total: config.connections,
            per_subnet: PER_SUBNET,
            per_ip: PER_IP,
            paced: false,
        }))),
    };
    let mut term = signal(SignalKind::terminate())?;
    let listener = TcpListener::bind((config.bind, config.port)).await?;
    let health = TcpListener::bind((config.bind, config.health_port)).await?;
    println!("MX {}", listener.local_addr()?.port());
    let (stop, stopping) = watch::channel(false);
    tokio::spawn(async move {
        tokio::select! { _ = tokio::signal::ctrl_c() => (), _ = term.recv() => () }
        stop.send_replace(true);
    });
    println!("READY");
    serve(Arc::new(server), listener, health, stopping).await
}

/// Until `stop` turns true, and then until the transactions in progress have ended or had their time.
pub async fn serve(
    server: Arc<Server>,
    listener: TcpListener,
    health: TcpListener,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let mut background = JoinSet::new();
    let (healthy, answer) = watch::channel(true);
    // The endpoint keeps answering (unhealthy) while the server drains, so it has a stop signal of its own.
    let (_answering, never) = watch::channel(false);
    background.spawn(async move {
        if let Err(error) = crate::health_listener(health, answer, never).await {
            tracing::warn!(%error, "health listener failed");
        }
    });
    background.spawn({
        let (server, stop) = (server.clone(), stop.clone());
        async move {
            let mut tick = interval(HEALTH);
            loop {
                tick.tick().await;
                healthy.send_replace(server.ready.ready() && !*stop.borrow());
            }
        }
    });
    for dependency in [
        Dependency::Lookup,
        Dependency::Commit,
        Dependency::Store,
        Dependency::Scanner,
    ] {
        let server = server.clone();
        background.spawn(async move {
            let probe = || async {
                match dependency {
                    Dependency::Lookup | Dependency::Commit => {
                        server.api.probe(&server.hostname).await
                    }
                    Dependency::Store => server.store.probe().await,
                    Dependency::Scanner => server.checks.probe().await,
                }
            };
            server.ready.watch(dependency, probe).await
        });
    }

    let mut connections = JoinSet::new();
    let mut refusals = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = session::stopped(&mut stop) => break,
            Some(ended) = connections.join_next() => report(ended),
            Some(ended) = refusals.join_next() => report(ended),
            accepted = listener.accept() => match accepted {
                Ok((tcp, peer)) => match admit(&server, peer) {
                    Some(slot) => {
                        let (server, stop) = (server.clone(), stop.clone());
                        connections.spawn(async move {
                            let ended = session::serve(&server, tcp, peer.ip(), &slot.tls, stop);
                            if let Err(error) = ended.await {
                                tracing::debug!(%error, "connection ended before QUIT");
                            }
                        });
                    }
                    None if refusals.len() < REFUSALS => {
                        refusals.spawn(refuse(tcp));
                    }
                    None => (),
                },
                Err(error) => {
                    tracing::warn!(kind = ?error.kind(), "accept deferred");
                    sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }
    drop(listener);
    let drained = timeout(DRAIN, async {
        while let Some(ended) = connections.join_next().await {
            report(ended);
        }
    });
    if drained.await.is_err() {
        tracing::warn!(open = connections.len(), "MX_DRAIN_CUT_OFF");
    }
    // What is left is closed without a reply: not acknowledged.
    connections.shutdown().await;
    Ok(())
}
fn admit(server: &Server, peer: SocketAddr) -> Option<Slot> {
    if !server.ready.ready() {
        return None;
    }
    Slot::take(server.connections.clone(), peer.ip(), Instant::now())
}
async fn refuse(tcp: TcpStream) {
    let mut stream: crate::Stream = Box::new(tcp);
    crate::refuse(&mut stream, UNAVAILABLE).await
}
fn report(ended: Result<(), tokio::task::JoinError>) {
    if ended.is_err() {
        tracing::warn!("isolated connection task failed");
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        fake::{Fault, fast},
        session::tests::{Lab, REFUSED, Settings, pass},
    };
    use super::*;

    async fn capped(total: u32, per_subnet: u32, per_ip: u32) -> Lab {
        Lab::with(Settings {
            caps: Caps {
                total,
                per_subnet,
                per_ip,
                paced: false,
            },
            ..Settings::default()
        })
        .await
    }

    #[tokio::test]
    async fn connections_past_a_limit_are_told_to_come_back() {
        for (total, per_subnet, per_ip) in [(2, 9, 9), (9, 2, 9), (9, 9, 2)] {
            let lab = capped(total, per_subnet, per_ip).await;
            let (first, _second) = (lab.open().await, lab.open().await);
            let mut third = lab.connect().await;
            assert_eq!(third.reply().await, REFUSED);
            assert_eq!(third.reply().await, "");
            // A connection that ends makes room.
            drop(first);
            loop {
                let mut client = lab.connect().await;
                if client.reply().await != REFUSED {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
            lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn one_address_has_thirty_two_connections_and_no_pace() {
        let lab = capped(4096, PER_SUBNET, PER_IP).await;
        // Together more accepts than the other ports' burst.
        for _ in 0..2 {
            let mut open = vec![];
            for _ in 0..PER_IP {
                open.push(lab.open().await);
            }
            assert_eq!(lab.connect().await.reply().await, REFUSED);
            drop(open);
            // The sessions have let go of their places.
            while Arc::strong_count(&lab.server.connections) > 1 {
                sleep(Duration::from_millis(10)).await;
            }
        }
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn health_follows_readiness() {
        let lab = Lab::start().await;
        lab.healthy("200").await;
        lab.server.ready.report(Dependency::Store, false);
        lab.store.put.always(Fault::Status(503));
        pass(Duration::from_secs(30)).await;
        lab.server.ready.report(Dependency::Store, false);
        lab.healthy("503").await;
        let mut client = lab.connect().await;
        assert_eq!(client.reply().await, REFUSED);
        assert_eq!(client.reply().await, "");
        lab.store.put.always(Fault::None);
        fast(lab.healthy("200")).await;
        lab.delivers().await;
        lab.holds(&[]);
    }
}
