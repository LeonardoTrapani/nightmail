//! The MX mode's port: who gets a session, health, and the way down.
use super::{
    api::Api,
    checks::Checks,
    config::Config,
    ready::{Dependency, Ready},
    session::{self, HANDSHAKES, Networks, SLOTS_PER_ADDRESS, Server, Shares, UPLOADS, Uploads},
    store::Store,
};
use crate::admission::{Caps, Full, Slot};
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

/// Why a connection is closed before it can send a message, each with its own reply. The reply says no limit or number;
/// the log line says which reason (plans/own-mta/observability.md, the reason registry) and nothing else.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Closed {
    /// Not ready: health answers 503 and the load balancer sends new connections elsewhere.
    OutOfService,
    /// Stopping: the same, while the transactions in progress end.
    Draining,
    /// The connection has had its messages; another one may send more.
    Messages,
    /// The server, the client's network or its address has as many connections as it takes.
    Connections(Full),
}
impl Closed {
    fn reply(self) -> &'static [u8] {
        match self {
            Self::OutOfService | Self::Draining | Self::Connections(Full::Fault) => UNAVAILABLE,
            Self::Messages => b"421 4.7.0 Too many messages on this connection\r\n",
            // The server's own load; the others are the client's share.
            Self::Connections(Full::Global) => {
                b"421 4.3.2 Too many connections, try again later\r\n"
            }
            Self::Connections(_) => b"421 4.7.0 Too many connections, try again later\r\n",
        }
    }
    fn reason(self) -> &'static str {
        match self {
            Self::OutOfService => "out_of_service",
            Self::Draining => "draining",
            Self::Messages => "message_limit",
            Self::Connections(Full::Global) => "conn_global",
            Self::Connections(Full::Network) => "conn_net",
            Self::Connections(Full::Address) => "conn_ip",
            Self::Connections(Full::Fault) => "admission_fault",
        }
    }
}
/// Tells the client why and closes, with one log line of the reason.
pub async fn close(stream: &mut crate::Stream, closed: Closed) {
    tracing::info!(reason = closed.reason(), "MX_CLOSED");
    crate::refuse(stream, closed.reply()).await
}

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
    let mut term = signal(SignalKind::terminate())?;
    let (server, listener, health) = open(config).await?;
    println!("MX {}", listener.local_addr()?.port());
    first_probes(&server).await;
    let (stop, stopping) = watch::channel(false);
    tokio::spawn(async move {
        tokio::select! { _ = tokio::signal::ctrl_c() => (), _ = term.recv() => () }
        stop.send_replace(true);
    });
    println!("READY");
    serve(Arc::new(server), listener, health, stopping).await
}

/// Asks each dependency once before the server takes mail. One that doesn't answer (clamd still loading its
/// databases, say) is not working at once, so senders are greeted 421 rather than given 451 after a whole message, until
/// the probes see it answer. The server starts either way.
async fn first_probes(server: &Server) {
    let (lookup, store, scanner) = tokio::join!(
        server.api.probe(&server.hostname),
        server.store.probe(),
        server.checks.probe(),
    );
    let answered = [
        (Dependency::Lookup, lookup),
        (Dependency::Store, store),
        (Dependency::Scanner, scanner),
    ];
    for (dependency, answered) in answered {
        if !answered {
            server.ready.fail(dependency);
        }
    }
}

/// The server, its port and its health endpoint's.
async fn open(config: Config) -> Result<(Server, TcpListener, TcpListener)> {
    let ready = Arc::new(Ready::default());
    let checks = Checks::new(&config, ready.clone())?;
    let listener = TcpListener::bind((config.bind, config.port)).await?;
    let health = TcpListener::bind((config.health_bind, config.health_port)).await?;
    let server = Server {
        hostname: config.hostname,
        limits: LIMITS,
        tls: config.tls.map(|tls| TlsAcceptor::from(Arc::new(tls))),
        api: Api::new(&config.api_url, config.api_token, ready.clone())?,
        store: Store::new(config.store, ready.clone()).await,
        checks,
        ready,
        scans: Arc::new(Semaphore::new(config.scan_slots)),
        slots: Shares::new(SLOTS_PER_ADDRESS, (config.scan_slots / 4).max(1)),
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
    Ok((server, listener, health))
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
                    Ok(slot) => {
                        let (server, stop) = (server.clone(), stop.clone());
                        connections.spawn(async move {
                            let ended = session::serve(&server, tcp, peer.ip(), &slot.tls, stop);
                            if let Err(error) = ended.await {
                                tracing::debug!(%error, "connection ended before QUIT");
                            }
                        });
                    }
                    Err(closed) if refusals.len() < REFUSALS => {
                        refusals.spawn(refuse(tcp, closed));
                    }
                    Err(_) => (),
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
fn admit(server: &Server, peer: SocketAddr) -> Result<Slot, Closed> {
    if !server.ready.ready() {
        return Err(Closed::OutOfService);
    }
    Slot::admit(server.connections.clone(), peer.ip(), Instant::now()).map_err(Closed::Connections)
}
async fn refuse(tcp: TcpStream, closed: Closed) {
    let mut stream: crate::Stream = Box::new(tcp);
    close(&mut stream, closed).await
}
fn report(ended: Result<(), tokio::task::JoinError>) {
    if ended.is_err() {
        tracing::warn!("isolated connection task failed");
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        fake::{BUCKET, FakeApi, FakeStore, Fault, KEY, fast},
        ready,
        scan::tests::Fakes,
        session::tests::{
            Client, HOST, LATER, Lab, Log, REFUSED, Settings, TO, TOO_MANY_CONNECTIONS, accepted,
            health, healthy, pass, sent,
        },
        store,
    };
    use super::*;
    use std::{collections::HashMap, env::VarError};
    use tokio::task::JoinHandle;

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

    /// A server built from a complete configuration as `run` builds it, on fakes of everything it uses.
    struct Started {
        addr: SocketAddr,
        health: SocketAddr,
        objects: FakeStore,
        api: FakeApi,
        scanners: Fakes,
        stop: watch::Sender<bool>,
        task: JoinHandle<Result<()>>,
    }
    impl Started {
        /// With these scanners as they are now; it is in service once it has had its first probes.
        async fn start(scanners: Fakes) -> Self {
            tokio_rustls::rustls::crypto::ring::default_provider()
                .install_default()
                .ok();
            let objects = FakeStore::start().await;
            let api = FakeApi::start(Some(&objects)).await;
            api.claim(HOST);
            let config = complete(&api, &objects, &scanners, "").unwrap();
            let (mut server, listener, health) = open(config).await.unwrap();
            // Credentials come from the process's environment, which a test can't set.
            server.store = store::tests::client(&objects, &server.ready).await;
            first_probes(&server).await;
            let (addr, health_addr) =
                (listener.local_addr().unwrap(), health.local_addr().unwrap());
            let (stop, stopping) = watch::channel(false);
            let task = tokio::spawn(serve(Arc::new(server), listener, health, stopping));
            Self {
                addr,
                health: health_addr,
                objects,
                api,
                scanners,
                stop,
                task,
            }
        }
        async fn greeting(&self) -> String {
            Client::connect(self.addr, Arc::default())
                .await
                .reply()
                .await
        }
        /// One message, from the null sender of an address literal, so nothing of it needs the host's resolver.
        async fn deliver(&self) -> String {
            let mut client = Client::connect(self.addr, Arc::default()).await;
            assert!(client.reply().await.starts_with("220 mx.example.net"));
            assert!(client.say("EHLO [127.0.0.1]").await.starts_with("250"));
            assert!(client.say("MAIL FROM:<>").await.starts_with("250"));
            assert!(
                client
                    .say(&format!("RCPT TO:<{TO}>"))
                    .await
                    .starts_with("250")
            );
            client.data(MESSAGE).await
        }
        /// The message answered with `reply` is stored and recorded, scanned by both scanners.
        fn arrived(&self, reply: &str) {
            let id = accepted(reply).unwrap_or_else(|| panic!("{reply}"));
            let object = self.objects.object(id).unwrap().bytes;
            assert_eq!(sent(&object), MESSAGE);
            assert_eq!(
                self.api.commits()[id]["verdicts"],
                serde_json::json!({"spf":"GRAY","dkim":"FAIL","dmarc":"FAIL","spam":"PASS","virus":"PASS"})
            );
            assert!(self.scanners.clamd.calls().last().unwrap().body == object);
            assert!(self.scanners.rspamd.calls().last().unwrap().body == object);
        }
        async fn stop(self) {
            self.stop.send_replace(true);
            self.task.await.unwrap().unwrap();
        }
    }
    const MESSAGE: &[u8] = b"Subject: x\r\n\r\nhi\r\n";
    /// The whole configuration on these fakes, without one variable.
    fn complete(
        api: &FakeApi,
        objects: &FakeStore,
        scanners: &Fakes,
        without: &str,
    ) -> Result<Config> {
        let env = HashMap::from([
            ("MAILGW_MX_HOSTNAME", "mx.example.net"),
            ("MAILGW_MX_PORT", "0"),
            ("MAILGW_HEALTH_PORT", "0"),
            ("MAILGW_MX_API_URL", &*api.url),
            ("MAILGW_MX_API_TOKEN", KEY),
            ("MAILGW_MX_BUCKET", BUCKET),
            ("MAILGW_MX_REGION", "us-east-2"),
            ("MAILGW_MX_S3_ENDPOINT", &*objects.url),
            ("MAILGW_MX_CLAMD_ADDR", &*scanners.clamd_addr),
            ("MAILGW_MX_RSPAMD_URL", &*scanners.rspamd_url),
        ]);
        Config::read(|name| {
            let value = env.get(name).filter(|_| name != without);
            value.map(|v| v.to_string()).ok_or(VarError::NotPresent)
        })
    }

    #[tokio::test]
    async fn the_health_endpoint_may_listen_on_its_own_address() {
        let (objects, scanners) = (FakeStore::start().await, Fakes::start().await);
        let api = FakeApi::start(Some(&objects)).await;
        let mut config = complete(&api, &objects, &scanners, "").unwrap();
        config.bind = std::net::Ipv4Addr::UNSPECIFIED;
        config.health_bind = std::net::Ipv4Addr::LOCALHOST;
        let (_server, listener, health) = open(config).await.unwrap();
        assert!(listener.local_addr().unwrap().ip().is_unspecified());
        assert!(health.local_addr().unwrap().ip().is_loopback());
    }
    #[tokio::test]
    async fn without_either_scanner_the_server_does_not_start() {
        let (objects, scanners) = (FakeStore::start().await, Fakes::start().await);
        let api = FakeApi::start(Some(&objects)).await;
        for name in ["MAILGW_MX_CLAMD_ADDR", "MAILGW_MX_RSPAMD_URL"] {
            let error = complete(&api, &objects, &scanners, name).err().unwrap();
            assert_eq!(error.to_string(), format!("{name} is required"));
        }
    }
    #[tokio::test]
    async fn the_server_as_run_builds_it_goes_out_of_service_and_back() {
        let scanners = Fakes::start().await;
        let mut started = Started::start(scanners).await;
        // Everything answered its first probe: in service at once.
        assert!(started.greeting().await.starts_with("220 "));
        assert_eq!(health(started.health).await, "200");
        let reply = started.deliver().await;
        started.arrived(&reply);
        // clamd goes away: each message is 451, and after half a minute of that the server is out of service.
        started.scanners.stop_clamd().await;
        assert_eq!(started.deliver().await, LATER);
        assert!(started.greeting().await.starts_with("220 "));
        pass(Duration::from_secs(30)).await;
        assert_eq!(started.deliver().await, LATER);
        fast(healthy(started.health, "503")).await;
        assert_eq!(started.greeting().await, REFUSED);
        assert_eq!(started.api.commits().len(), 1);
        // It comes back and answers the probe.
        started.scanners.start_clamd().await;
        fast(healthy(started.health, "200")).await;
        assert!(started.greeting().await.starts_with("220 "));
        let reply = started.deliver().await;
        started.arrived(&reply);
        assert_eq!(started.api.commits().len(), 2);
        started.stop().await;
    }
    #[tokio::test]
    async fn a_server_whose_scanner_is_not_up_yet_starts_out_of_service() {
        let mut scanners = Fakes::start().await;
        scanners.stop_clamd().await;
        let mut started = Started::start(scanners).await;
        assert_eq!(started.greeting().await, REFUSED);
        healthy(started.health, "503").await;
        // clamd has its databases: within one probe interval the server takes mail.
        started.scanners.start_clamd().await;
        let start = Instant::now();
        fast(healthy(started.health, "200")).await;
        let took = start.elapsed();
        assert!(took <= ready::PROBE + Duration::from_secs(1), "{took:?}");
        assert!(started.greeting().await.starts_with("220 "));
        let reply = started.deliver().await;
        started.arrived(&reply);
        started.stop().await;
    }
    #[tokio::test]
    async fn connections_past_a_limit_are_told_to_come_back() {
        let (log, _guard) = Log::capture();
        let busy = "421 4.3.2 Too many connections, try again later";
        let caps = [
            (2, 9, 9, busy, "conn_global"),
            (9, 2, 9, TOO_MANY_CONNECTIONS, "conn_net"),
            (9, 9, 2, TOO_MANY_CONNECTIONS, "conn_ip"),
        ];
        for (total, per_subnet, per_ip, refused, reason) in caps {
            let lab = capped(total, per_subnet, per_ip).await;
            let (first, _second) = (lab.open().await, lab.open().await);
            let mut third = lab.connect().await;
            assert_eq!(third.reply().await, refused);
            assert_eq!(third.reply().await, "");
            let closed = log.closed();
            assert_eq!(
                closed.iter().filter(|r| *r == reason).count(),
                1,
                "{closed:?}"
            );
            // A connection that ends makes room.
            drop(first);
            loop {
                let mut client = lab.connect().await;
                if client.reply().await != refused {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
            lab.holds(&[]);
        }
        // Each lab's own connections are closed as it stops.
        let closed = log.closed();
        let known = ["conn_global", "conn_net", "conn_ip", "draining"];
        assert!(
            closed.iter().all(|r| known.contains(&r.as_str())),
            "{closed:?}"
        );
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
            assert_eq!(lab.connect().await.reply().await, TOO_MANY_CONNECTIONS);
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
        let (log, _guard) = Log::capture();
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
        assert_eq!(log.closed(), ["out_of_service"]);
        lab.store.put.always(Fault::None);
        fast(lab.healthy("200")).await;
        lab.delivers().await;
        lab.holds(&[]);
    }
}
