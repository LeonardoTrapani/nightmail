//! The MX mode's port: who gets a session, health, and the way down.
use super::{
    api::Api,
    checks::Checks,
    config::Config,
    levers::Levers,
    ready::{Dependency, Ready},
    records::{self, Budgets, Count, HOST_EVERY, Records, SessionLog, Sink, Written},
    session::{self, HANDSHAKES, Networks, SLOTS_PER_ADDRESS, Server, Shares, UPLOADS, Uploads},
    store::Store,
};
use crate::admission::{Caps, Full, Slot};
use anyhow::Result;
use mailgw_core::{
    mx::Limits,
    reason::{Answer, Reason, Stage},
};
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
/// How long the last records may take to be written when the server stops.
const FLUSH: Duration = Duration::from_secs(2);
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
    let mut term = signal(SignalKind::terminate())?;
    let (server, listener, health) = open(config).await?;
    listening(listener.local_addr()?.port());
    first_probes(&server).await;
    let (stop, stopping) = watch::channel(false);
    tokio::spawn(async move {
        tokio::select! { _ = tokio::signal::ctrl_c() => (), _ = term.recv() => () }
        stop.send_replace(true);
    });
    started();
    serve(Arc::new(server), listener, health, stopping).await
}
/// The startup lines, through the log's writer like everything else: nothing reads them from standard output.
fn listening(port: u16) {
    tracing::info!(port, "MX_LISTENING");
}
fn started() {
    tracing::info!("MX_STARTED");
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
    let budgets = Budgets {
        connections: config.connections,
        spool_bytes: config.spool_bytes,
        check_slots: config.scan_slots,
        handshakes: HANDSHAKES,
    };
    let sink = Some(Sink::global());
    let levers = Levers::new(config.slot.clone());
    let records = Arc::new(Records::new(
        config.slot,
        budgets,
        config.cert_expires,
        sink,
    ));
    let listener = TcpListener::bind((config.bind, config.port)).await?;
    let health = TcpListener::bind((config.health_bind, config.health_port)).await?;
    let server = Server {
        hostname: config.hostname,
        limits: LIMITS,
        tls: config.tls.map(|tls| TlsAcceptor::from(Arc::new(tls))),
        api: Api::new(
            &config.api_url,
            config.api_token,
            ready.clone(),
            records.clone(),
        )?,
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
        records,
        levers,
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
    // Bootstrap on the same signed path as subsequent updates. A failed attempt starts the listeners out of service.
    let stopping = *stop.borrow();
    server
        .levers
        .report(&server.api, false, stopping)
        .await
        .ok();
    let mut background = JoinSet::new();
    let (healthy, answer) = watch::channel(
        server.ready.ready() && server.levers.now().refusal().is_none() && !*stop.borrow(),
    );
    // The endpoint keeps answering (unhealthy) while the server drains, so it has a stop signal of its own.
    let (_answering, never) = watch::channel(false);
    background.spawn(async move {
        // Never the error's words in the log.
        if crate::health_listener(health, answer, never).await.is_err() {
            tracing::warn!("health listener failed");
        }
    });
    background.spawn({
        let (server, stop) = (server.clone(), stop.clone());
        async move {
            let mut tick = interval(HEALTH);
            // MX_HOST at once, every half minute, and whenever readiness changes.
            let mut reported: Option<(bool, Instant)> = None;
            loop {
                tick.tick().await;
                let stopping = *stop.borrow();
                // A drained server fails its health check, so the load balancer sends it nothing new; once the drain ends
                // it takes mail again only if its own probes are green.
                let ready =
                    server.ready.ready() && !stopping && server.levers.now().refusal().is_none();
                healthy.send_replace(ready);
                let due =
                    reported.is_none_or(|(was, at)| was != ready || at.elapsed() >= HOST_EVERY);
                if due {
                    host(&server, ready, stopping, false);
                    reported = Some((ready, Instant::now()));
                }
            }
        }
    });
    // The levers' rules, every few seconds: nothing that answers SMTP waits for them.
    let (announced, mut stopped_report) = watch::channel(false);
    background.spawn({
        let (server, mut stop) = (server.clone(), stop.clone());
        async move {
            let mut tick = interval(super::levers::PULL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                // Announce shutdown immediately when possible, then on every pull during in-flight DATA.
                tokio::select! {
                    _ = tick.tick() => (),
                    Ok(()) = stop.changed() => (),
                }
                let stopping = *stop.borrow_and_update();
                let applied = server
                    .levers
                    .report(&server.api, server.ready.ready(), stopping)
                    .await;
                if stopping && applied.is_ok() {
                    announced.send_replace(true);
                }
            }
        }
    });
    background.spawn({
        let server = server.clone();
        async move {
            let mut tick = interval(super::ready::PROBE);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if server.levers.needs_probes() {
                    let start = Instant::now();
                    let round = async {
                        let (lookup, store, scans) = tokio::join!(
                            server.api.lookup(&server.hostname),
                            server.store.probe(),
                            server.checks.probe(),
                        );
                        lookup.is_ok() && store && scans && server.ready.ready()
                    };
                    let green = timeout(super::ready::PROBE, round).await == Ok(true);
                    server.levers.probed(start, green);
                }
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
                Ok((tcp, peer)) => {
                    // Its record from the start: a task cancelled before it first runs still writes it.
                    let log = server.records.session(Instant::now());
                    match admit(&server, peer) {
                        Ok(slot) => {
                            let (server, stop) = (server.clone(), stop.clone());
                            connections.spawn(async move {
                                let (ip, tls) = (peer.ip(), &slot.tls);
                                session::serve(&server, tcp, ip, log, tls, stop).await
                            });
                        }
                        Err(reason) if refusals.len() < REFUSALS => {
                            refusals.spawn(refuse(log, tcp, reason));
                        }
                        // Closed at once, without a reply.
                        Err(reason) => {
                            let mut log = log;
                            log.answered(Answer::of(Stage::Connect, reason, UNAVAILABLE), Written::No);
                            log.end(Reason::RefusalQueueFull);
                        }
                    }
                }
                Err(error) => {
                    server.records.count(Count::AcceptError);
                    tracing::warn!(kind = ?error.kind(), "accept deferred");
                    sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }
    drop(listener);
    // The sessions in progress and the refusals being written, both, until they end or the drain's time is up.
    let drained = timeout(DRAIN, async {
        while let Some(ended) = connections.join_next().await {
            report(ended);
        }
        while let Some(ended) = refusals.join_next().await {
            report(ended);
        }
    });
    if drained.await.is_err() {
        let open = connections.len() + refusals.len();
        tracing::warn!(open, "MX_DRAIN_CUT_OFF");
    }
    // What is left is closed without a reply: not acknowledged, and its records say it was cut off.
    server.records.cut_off();
    connections.shutdown().await;
    refusals.shutdown().await;
    // Every session's record is written by now, so this one's counts are final; and they reach the log before the
    // process exits, unless its output is stuck.
    host(&server, false, true, true);
    server.records.flush(FLUSH).await;
    // Even a process with no active DATA has a chance to withdraw its acknowledgment. An unavailable API
    // cannot hold shutdown indefinitely; the last acknowledgment also ages out independently at the API.
    timeout(super::levers::PULL, stopped_report.wait_for(|done| *done))
        .await
        .ok();
    Ok(())
}
/// A place for a connection, or why there is none. One snapshot of the levers' rules decides both of theirs.
fn admit(server: &Server, peer: SocketAddr) -> Result<Slot, Reason> {
    let levers = server.levers.now();
    if let Some(reason) = levers.refusal() {
        return Err(reason);
    }
    if !server.ready.ready() {
        return Err(Reason::OutOfService);
    }
    let connections = server.connections.clone();
    let most = levers.connections(peer.ip());
    // Decided under the one lock, so that a connection ending meanwhile can't make it look like a fault.
    Slot::try_take_within(connections, peer.ip(), Instant::now(), most).map_err(|full| match full {
        Full::Total => Reason::ConnGlobal,
        Full::Network => Reason::ConnNet,
        Full::Address => Reason::ConnIp,
        Full::Lever => Reason::LeverNetwork,
        Full::Fault => Reason::AdmissionFault,
    })
}
/// A connection refused before its greeting: told so, and recorded once the reply is written, before the close.
async fn refuse(mut log: SessionLog, tcp: TcpStream, reason: Reason) {
    let mut stream: crate::Stream = Box::new(tcp);
    let written = session::send(&mut stream, UNAVAILABLE).await;
    log.answered(
        Answer::of(Stage::Connect, reason, UNAVAILABLE),
        Written::of(&written),
    );
    if written.is_ok() {
        crate::close_gently(&mut stream).await;
    }
    log.end(written.err().unwrap_or(reason));
}
/// MX_HOST, from what the server holds now.
fn host(server: &Server, ready: bool, stopping: bool, last: bool) {
    let mut reasons = server.ready.down();
    if stopping {
        reasons.push("draining");
    }
    match server.levers.now().refusal() {
        Some(Reason::LeverDrain) => reasons.push("drained"),
        Some(Reason::ConfigPending) => reasons.push("config_pending"),
        Some(_) => reasons.push("drain_probes"),
        None => (),
    }
    let budgets = server.records.budgets;
    let used = |limit: usize, free: usize| limit.saturating_sub(free) as u64;
    let open = server.connections.lock().map_or(0, |limits| limits.open());
    server.records.host(
        records::Host {
            ready,
            reasons,
            connections: u64::from(open),
            spool_bytes: used(budgets.spool_bytes, server.spool.available_permits()),
            check_slots: used(budgets.check_slots, server.scans.available_permits()),
            handshakes: used(budgets.handshakes, server.handshakes.available_permits()),
            auth_bytes: server.checks.auth_bytes(),
            config: server.levers.applied(),
        },
        last,
    );
}
fn report(ended: Result<(), tokio::task::JoinError>) {
    if ended.is_err() {
        tracing::warn!("isolated connection task failed");
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        fake::{BUCKET, FakeApi, FakeStore, Fault, KEY, fast, still, until, within},
        ready,
        scan::tests::Fakes,
        session::tests::{
            BODY, Client, HOST, LATER, Lab, REFUSED, Settings, TO, accepted, health, healthy, pass,
            sent, stuffed,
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

    /// The API gives these rules from now on, under this version, and the server has them at once.
    async fn levers(lab: &Lab, version: u64, rules: &[(serde_json::Value, Duration)]) {
        lab.api.levers(version, rules);
        let pulled = lab.server.levers.pull(&lab.server.api, true).await;
        assert_eq!(pulled, Ok(version));
    }
    fn closed_for(lab: &Lab, reason: &str) -> usize {
        let sessions = lab.records("MX_SESSION");
        sessions
            .iter()
            .filter(|s| s["close_reason"] == reason)
            .count()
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
            Self::with_config(scanners, Fault::None).await
        }
        async fn with_config(scanners: Fakes, config_fault: Fault) -> Self {
            tokio_rustls::rustls::crypto::ring::default_provider()
                .install_default()
                .ok();
            let objects = FakeStore::start().await;
            let api = FakeApi::start(Some(&objects)).await;
            api.claim(HOST);
            api.config.always(config_fault);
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

    /// The startup lines go through the log, not standard output.
    #[test]
    fn the_startup_lines_are_log_lines() {
        let (log, _guard) = super::super::session::tests::Log::capture();
        listening(2525);
        started();
        assert_eq!(log.lines("MX_LISTENING")[0]["port"], 2525);
        assert_eq!(log.lines("MX_STARTED").len(), 1);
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
    /// A connection refused before its greeting has its record, with the limit that refused it.
    #[tokio::test]
    async fn a_connection_refused_before_its_greeting_is_recorded_with_why() {
        for (total, per_subnet, per_ip, reason) in [
            (1, 9, 9, "conn_global"),
            (9, 1, 9, "conn_net"),
            (9, 9, 1, "conn_ip"),
        ] {
            let lab = capped(total, per_subnet, per_ip).await;
            let _first = lab.open().await;
            let mut second = lab.connect().await;
            assert_eq!(second.reply().await, REFUSED);
            let session = &lab.recorded("MX_SESSION", 1).await[0];
            let told = [
                &session["stage"],
                &session["reply_code"],
                &session["reason"],
                &session["write_state"],
                &session["close_reason"],
            ];
            let want = serde_json::json!(["connect", 421, reason, "written", reason]);
            assert_eq!(serde_json::json!(told), want);
            assert_eq!(session["commands"], 0);
            lab.holds(&[]);
        }
        let lab = Lab::start().await;
        lab.server.ready.fail(Dependency::Store);
        assert_eq!(lab.connect().await.reply().await, REFUSED);
        let session = &lab.recorded("MX_SESSION", 1).await[0];
        assert_eq!(session["reason"], "out_of_service");
    }
    /// A refusal is decided under one lock: a connection ending meanwhile never turns a full cap into a fault.
    #[tokio::test]
    async fn a_refusal_names_its_cap_while_connections_come_and_go() {
        let lab = capped(9, 9, 1).await;
        let peer: SocketAddr = "192.0.2.7:25".parse().unwrap();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let churn = std::thread::spawn({
            let (server, done) = (lab.server.clone(), done.clone());
            move || {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    drop(admit(&server, peer));
                }
            }
        });
        let mut reasons = HashMap::new();
        for _ in 0..200_000 {
            if let Err(reason) = admit(&lab.server, peer) {
                *reasons.entry(reason).or_insert(0) += 1;
            }
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        churn.join().unwrap();
        assert!(reasons.contains_key(&Reason::ConnIp), "{reasons:?}");
        assert_eq!(reasons.get(&Reason::AdmissionFault), None, "{reasons:?}");
    }
    /// An operator's cap on a network refuses its new connections past it, leaves the connections already open and
    /// other networks alone, and ends at its expiry.
    #[tokio::test]
    async fn a_network_lever_caps_its_new_connections_until_it_expires() {
        let lab = Lab::start().await;
        let mut first = lab.open().await;
        let cap =
            serde_json::json!({"kind": "network", "network": "127.0.0.0/24", "connections": 1});
        levers(&lab, 1, &[(cap, Duration::from_secs(60))]).await;
        assert_eq!(lab.connect().await.reply().await, REFUSED);
        until(|| closed_for(&lab, "lever_network") == 1).await;
        let other = admit(&lab.server, "192.0.2.7:25".parse().unwrap());
        assert!(other.is_ok());
        drop(other);
        let ours = admit(&lab.server, "127.0.0.9:25".parse().unwrap());
        assert_eq!(ours.err(), Some(Reason::LeverNetwork));
        first.envelope(&[TO]).await.unwrap();
        let reply = first.data(BODY).await;
        lab.arrived(&reply, BODY);
        // Over, also while the API can't be reached.
        lab.api.config.always(Fault::Status(503));
        pass(Duration::from_secs(60)).await;
        lab.delivers().await;
        lab.holds(&[]);
    }
    /// The last MX_HOST comes after every session has ended, refusals still being written included, so its counts are
    /// final.
    #[tokio::test]
    async fn the_last_host_record_counts_every_session_that_ended() {
        let lab = capped(1, 9, 9).await;
        let mut first = lab.open().await;
        // Refused, and its close waits for the client, which stays.
        let mut second = lab.connect().await;
        assert_eq!(second.reply().await, REFUSED);
        lab.stop.send_replace(true);
        assert_eq!(first.reply().await, REFUSED);
        // The session ends at once; the refusal is still being written when the drain has nothing else left.
        drop(first);
        let last = |lab: &Lab| {
            lab.records("MX_HOST")
                .into_iter()
                .find(|h| h["final"] == true)
        };
        fast(until(|| last(&lab).is_some())).await;
        // Each minute as the last record that had it says.
        let mut minutes = HashMap::new();
        for host in lab.records("MX_HOST") {
            for minute in host["minutes"].as_array().unwrap() {
                minutes.insert(minute["at"].as_str().unwrap().to_owned(), minute.clone());
            }
        }
        let sum = |field: &str| {
            minutes
                .values()
                .map(|m| m[field].as_u64().unwrap())
                .sum::<u64>()
        };
        assert_eq!((sum("sessions_started"), sum("sessions_ended")), (2, 2));
        let refused: u64 = minutes
            .values()
            .map(|m| {
                m["sessions_without_body"]["conn_global"]
                    .as_u64()
                    .unwrap_or(0)
            })
            .sum();
        assert_eq!(refused, 1);
        drop(second);
    }
    /// MX_HOST at once, on every change of readiness and every half minute, with the minute's replies counted as they
    /// are written.
    #[tokio::test]
    async fn the_host_is_recorded_every_half_minute_and_when_it_changes() {
        let lab = Lab::start().await;
        let first = &lab.recorded("MX_HOST", 1).await[0];
        assert_eq!(
            (&first["ready"], &first["reasons"]),
            (&serde_json::json!(true), &serde_json::json!([]))
        );
        for unknown in [
            "probe_state",
            "probe_age_s",
            "probe_ms",
            "clock_error_ms",
            "cert_days",
        ] {
            assert!(first[unknown].is_null(), "{unknown}");
        }
        assert_eq!(
            first["budgets"]["spool_bytes"],
            serde_json::json!({"used": 0, "limit": 1 << 30})
        );
        assert_eq!(first["budgets"]["check_slots"]["limit"], 32);
        assert!(first["boot_id"].as_str().unwrap().len() == 32 && first["uptime_s"].is_u64());
        // Readiness changes: written within a tick, and again when the probe sees the scanners back.
        lab.checks
            .always(super::super::checks::tests::Scan::Unavailable);
        lab.server.ready.fail(Dependency::Scanner);
        let changed = &lab.recorded("MX_HOST", 2).await[1];
        assert_eq!(
            (&changed["ready"], &changed["reasons"]),
            (&serde_json::json!(false), &serde_json::json!(["scanner"]))
        );
        lab.checks.always(super::super::checks::tests::Scan::Pass);
        let back = &fast(lab.recorded("MX_HOST", 3)).await[2];
        assert_eq!(back["ready"], true);
        // A message, and then half a minute: its replies are in the minute's counts.
        lab.delivers().await;
        lab.recorded("MX_SESSION", 1).await;
        let before = lab.records("MX_HOST").len();
        assert_eq!(before, 3);
        pass(records::HOST_EVERY).await;
        let host = lab.recorded("MX_HOST", 4).await.pop().unwrap();
        let mut accepted = 0;
        for minute in host["minutes"].as_array().unwrap() {
            accepted += minute["replies"]["eod/250:accepted:written"]
                .as_u64()
                .unwrap_or(0);
            assert!(minute["at"].as_str().unwrap().ends_with(":00Z"));
        }
        assert_eq!(accepted, 1);
        assert_eq!(
            host["in_flight"],
            serde_json::json!({"sessions": 0, "data": 0, "checks": 0, "commits": 0})
        );
        lab.holds(&[]);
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
    async fn a_restarted_slot_waits_for_its_first_applied_config() {
        let started = Started::with_config(Fakes::start().await, Fault::Status(503)).await;
        assert_eq!(started.greeting().await, REFUSED);
        assert_eq!(health(started.health).await, "503");
        started.api.config.always(Fault::None);
        within(fast(healthy(started.health, "200"))).await;
        assert!(started.greeting().await.starts_with("220 "));
        started.stop().await;
    }
    #[tokio::test]
    async fn a_stopping_slot_reports_that_it_cannot_serve() {
        let lab = Lab::start().await;
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        lab.stop.send_replace(true);
        within(lab.healthy("503")).await;
        let before = lab.api.pulls().len();
        pass(Duration::from_secs(6)).await;
        until(|| lab.api.pulls().len() > before).await;
        let last = lab.api.pulls().pop().unwrap();
        assert_eq!(last["stopping"], true);
        assert_eq!(last["ready"], false);
        drop(client);
    }
    #[tokio::test]
    async fn an_idle_shutdown_withdraws_its_last_serving_report() {
        let lab = Lab::start().await;
        lab.stop.send_replace(true);
        lab.task.await.unwrap().unwrap();
        let last = lab.api.pulls().pop().unwrap();
        assert_eq!(last["stopping"], true);
        assert_eq!(last["ready"], false);
    }
    /// A drained server fails its health check and refuses new connections and new transactions, and still answers the
    /// message whose body has started; then it closes that connection for now. Its pulls tell the API it is drained.
    #[tokio::test]
    async fn a_drained_server_finishes_the_message_in_progress_and_takes_nothing_new() {
        let lab = Lab::with(Settings {
            slot: Some("A"),
            ..Settings::default()
        })
        .await;
        lab.healthy("200").await;
        let mut sending = lab.open().await;
        sending.envelope(&[TO]).await.unwrap();
        sending.begin().await;
        let mut idle = lab.open().await;
        let drain = serde_json::json!({"kind": "drain", "slot": "A"});
        levers(&lab, 1, &[(drain, Duration::from_secs(600))]).await;
        within(lab.healthy("503")).await;
        assert_eq!(lab.connect().await.reply().await, REFUSED);
        sending.send(&stuffed(BODY)).await;
        let reply = sending.reply().await;
        lab.arrived(&reply, BODY);
        assert_eq!(sending.reply().await, REFUSED);
        assert_eq!(idle.say("MAIL FROM:<s@example.org>").await, REFUSED);
        drop((sending, idle));
        until(|| closed_for(&lab, "lever_drain") == 3).await;
        let drained = |lab: &Lab| {
            let hosts = lab.records("MX_HOST");
            hosts.iter().any(|h| {
                h["reasons"] == serde_json::json!(["drained"]) && h["levers"]["drain"] == true
            })
        };
        until(|| drained(&lab)).await;
        assert_eq!(lab.server.levers.pull(&lab.server.api, true).await, Ok(1));
        let told = lab.api.pulls().pop().unwrap();
        let told = [&told["slot"], &told["drained"], &told["applied"]];
        assert_eq!(serde_json::json!(told), serde_json::json!(["A", true, 1]));
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_quiet_drained_slot_reports_changes_in_its_probes() {
        let lab = Lab::with(Settings {
            slot: Some("A"),
            ..Settings::default()
        })
        .await;
        let reported = |ready: bool| {
            let last = lab.api.pulls().pop().unwrap_or_default();
            last["drained"] == true && last["ready"] == ready
        };
        // Without a completed round for this drain the slot cannot report ready, even while its normal
        // readiness is green. Freeze the periodic probes while observing the first acknowledgment.
        {
            let _clock = still();
            levers(
                &lab,
                1,
                &[(
                    serde_json::json!({"kind":"drain","slot":"A"}),
                    Duration::from_secs(600),
                )],
            )
            .await;
            assert_eq!(lab.server.levers.pull(&lab.server.api, true).await, Ok(1));
            assert!(reported(false));
        }
        within(fast(until(|| reported(true)))).await;
        lab.store.put.always(Fault::Status(503));
        within(fast(until(|| reported(false)))).await;
        lab.store.put.always(Fault::None);
        within(fast(until(|| reported(true)))).await;
    }
    /// A drain ends at its expiry, and the server then takes mail again only once its own probes are green.
    #[tokio::test]
    async fn a_drain_ends_at_its_expiry_and_mail_resumes_only_on_green_probes() {
        let lab = Lab::with(Settings {
            slot: Some("A"),
            ..Settings::default()
        })
        .await;
        let mut idle = lab.open().await;
        let drain = serde_json::json!({"kind": "drain", "slot": "A"});
        levers(&lab, 1, &[(drain, Duration::from_secs(60))]).await;
        within(lab.healthy("503")).await;
        // The API can't be reached from now on, so only the drain's own expiry ends it; and the store fails meanwhile.
        lab.api.config.always(Fault::Status(503));
        lab.store.put.always(Fault::Status(503));

        pass(Duration::from_secs(60)).await;
        assert!(!lab.server.levers.drained());
        assert_eq!(idle.say("MAIL FROM:<s@example.org>").await, REFUSED);
        assert_eq!(lab.connect().await.reply().await, REFUSED);
        until(|| closed_for(&lab, "out_of_service") == 2).await;
        assert_eq!(health(lab.health).await, "503");
        lab.store.put.always(Fault::None);
        within(fast(lab.healthy("200"))).await;
        lab.delivers().await;
        lab.holds(&[]);
    }
    /// The rules in force stay while the API can't be reached or refuses the pull, each until it expires: an API that is
    /// down only delays new rules.
    #[tokio::test]
    async fn the_rules_in_force_stay_while_the_api_is_down_until_they_expire() {
        let lab = Lab::start().await;
        let rule = serde_json::json!({"kind": "domain", "domain": "example.net"});
        levers(&lab, 1, &[(rule, Duration::from_secs(60))]).await;
        // The API has new rules, which the server can't get.
        lab.api.levers(2, &[]);
        for (fault, reason) in [
            (Fault::Status(503), Reason::ConfigServerError),
            (Fault::Close, Reason::ConfigTransport),
            (Fault::Hang, Reason::ConfigTimeout),
            (Fault::Status(401), Reason::ConfigDenied),
        ] {
            lab.api.config.always(fault);
            let pulled = fast(lab.server.levers.pull(&lab.server.api, true)).await;
            assert_eq!(pulled, Err(reason));
            assert!(lab.server.levers.now().deferred(HOST));
        }
        assert_eq!(lab.deliver(BODY).await, "451 4.4.3 Try again later");
        pass(Duration::from_secs(60)).await;
        assert!(!lab.server.levers.now().deferred(HOST));
        assert_eq!(lab.server.levers.now().version, Some(1));
        lab.delivers().await;
        lab.holds(&[]);
    }
    /// Rules no pull has brought up to date for half a minute are stale: MX_HOST says so, with the version in force and
    /// why the pulls failed, and says they are fresh again after the next pull.
    #[tokio::test]
    async fn rules_not_brought_up_to_date_for_half_a_minute_are_recorded_as_stale() {
        let lab = Lab::start().await;
        levers(&lab, 4, &[]).await;
        lab.api.config.always(Fault::Status(503));
        let pulled = lab.server.levers.pull(&lab.server.api, true).await;
        assert_eq!(pulled, Err(Reason::ConfigServerError));
        pass(super::super::levers::STALE + Duration::from_secs(1)).await;
        let stale = |lab: &Lab| {
            let hosts = lab.records("MX_HOST");
            hosts.into_iter().find(|h| h["config_stale"] == true)
        };
        until(|| stale(&lab).is_some()).await;
        let host = stale(&lab).unwrap();
        assert_eq!(host["config_version"], 4);
        assert_eq!(host["config_reason"], "config_server_error");
        assert!(host["config_age_s"].as_u64().unwrap() >= 30);
        assert_eq!(
            lab.server.levers.pull(&lab.server.api, true).await,
            Err(Reason::ConfigServerError)
        );
        let report = lab.api.pulls().pop().unwrap();
        assert_eq!(report["configReason"], "config_server_error");
        assert!(report["appliedAgeMs"].as_u64().unwrap() >= 30_000);
        lab.api.config.always(Fault::None);
        levers(&lab, 5, &[]).await;
        let fresh = |lab: &Lab| {
            let hosts = lab.records("MX_HOST");
            let last = hosts.last().cloned().unwrap_or_default();
            last["config_stale"] == false
                && last["config_version"] == 5
                && last["config_reason"].is_null()
        };
        until(|| fresh(&lab)).await;
    }
    /// An answer the API didn't sign for this very pull is not applied: one replayed from an earlier pull, or one without
    /// a signature.
    #[tokio::test]
    async fn an_answer_not_signed_for_this_very_pull_is_not_applied() {
        let lab = Lab::start().await;
        levers(&lab, 1, &[]).await;
        lab.api.replay();
        let rule = serde_json::json!({"kind": "domain", "domain": "example.net"});
        lab.api
            .levers(2, &[(rule.clone(), Duration::from_secs(60))]);
        let pulled = lab.server.levers.pull(&lab.server.api, true).await;
        assert_eq!(pulled, Err(Reason::ConfigSignature));
        let unsigned =
            serde_json::json!({"version": 3, "slot": null, "nonce": "0", "rules": [rule]});
        let unsigned = Fault::Answer(200, unsigned.to_string().into_bytes());
        lab.api.config.script([unsigned]);
        let pulled = lab.server.levers.pull(&lab.server.api, true).await;
        assert_eq!(pulled, Err(Reason::ConfigSignature));
        assert_eq!(lab.server.levers.now().version, Some(1));
        assert!(!lab.server.levers.now().deferred(HOST));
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
