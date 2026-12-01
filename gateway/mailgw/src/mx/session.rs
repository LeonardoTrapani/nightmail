//! One inbound connection: carries out the steps of [`mailgw_core::mx`].
use super::{
    api::{Api, Commit, Headers, Host, Verdict, Verdicts, place},
    checks::{Checked, Checks, Mail},
    levers::Levers,
    listen::UNAVAILABLE,
    ready::Ready,
    records::{Envelope, Held, MessageLog, Records, SessionLog, Took, Written, ms},
    spool::{self, Spool, Stored},
    store::{self, Store},
};
use crate::{Stream, admission, close_gently, write};
use chrono::Utc;
use mailgw_core::{
    mx::{DataDecision, Limits, Mx, Outcome, RcptDecision, Step},
    reason::{Answer, Reason, Stage},
};
use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    ops::RangeInclusive,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit, watch},
    time::{Instant, sleep_until, timeout_at},
};
use tokio_rustls::TlsAcceptor;

/// For the first command, and for each one after it.
const FIRST: Duration = Duration::from_secs(60);
const COMMAND: Duration = Duration::from_secs(300);
/// Between two reads of a message.
const DATA_IDLE: Duration = Duration::from_secs(180);
/// For a whole message, and one second more for each 64 KiB of it already received.
const DATA: Duration = Duration::from_secs(600);
const DATA_RATE: u64 = 64 << 10;
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long a STARTTLS waits for a place for its handshake before its 220 is written, apart from the handshake's own
/// time: a sender without one by then is told to try later.
const HANDSHAKE_WAIT: Duration = Duration::from_secs(5);
/// Handshakes at once, and one network's (IPv4 /24, IPv6 /48) share of them; one address has four (admission's).
pub const HANDSHAKES: usize = 160;
pub const HANDSHAKES_PER_NETWORK: usize = HANDSHAKES / 4;
/// For a whole connection, and the messages on it.
const CONNECTION: Duration = Duration::from_secs(1800);
const MESSAGES: u32 = 100;
/// Messages one address may have in progress at once, from DATA to the reply.
pub const UPLOADS: u32 = 8;
/// The check slots one address may hold at once (`Shares::sizes` has a network's).
pub const SLOTS_PER_ADDRESS: usize = 4;
/// How long a whole message waits for a scan slot.
const SLOT: Duration = Duration::from_secs(10);
const BUFFER: usize = 8 << 10;
/// How much of a message is kept in memory, for the header fields the commit has.
const HEAD: usize = 64 << 10;
/// Bytes held for a message from DATA until its raw buffers are dropped: the first HEAD bytes and one body read
/// in a buffer that may have grown to twice BUFFER. The charge follows a queued header or a pending file write.
pub const ARRIVING: usize = HEAD + 2 * BUFFER;
/// The most From fields in a commit, and the bytes a header value and the HELO name are cut at.
const FROMS: usize = 8;
const VALUE: usize = 998;
const HELO: usize = 255;
const TIMED_OUT: &[u8] = b"421 4.4.2 Timeout\r\n";

/// What every session shares.
pub struct Server {
    pub hostname: String,
    pub limits: Limits,
    /// Without it STARTTLS isn't offered.
    pub tls: Option<TlsAcceptor>,
    pub api: Api,
    pub store: Store,
    pub checks: Checks,
    pub ready: Arc<Ready>,
    /// One permit for each whole message being checked, stored or recorded. A message still arriving holds none, so slow
    /// senders can't use them up.
    pub scans: Arc<Semaphore>,
    /// Each address's and network's share of them.
    pub slots: Shares,
    pub uploads: Arc<Uploads>,
    pub handshakes: Semaphore,
    /// Each network's share of them.
    pub handshake_networks: Networks,
    /// One permit for each byte of a message on disk.
    pub spool: Arc<Semaphore>,
    pub networks: Networks,
    /// One permit for each byte of memory the messages arriving may hold: ARRIVING for each, from its DATA to its end.
    pub arriving: Arc<Semaphore>,
    /// Each network's share of them.
    pub arriving_networks: Networks,
    pub connections: Arc<Mutex<admission::Limits>>,
    pub records: Arc<Records>,
    /// An operator's rules, pulled from the API.
    pub levers: Levers,
}

/// The messages in progress, by the address they come from.
pub struct Uploads {
    most: u32,
    open: Mutex<HashMap<IpAddr, u32>>,
}
impl Uploads {
    pub fn new(most: u32) -> Self {
        Self {
            most,
            open: Mutex::default(),
        }
    }
    fn begin(self: &Arc<Self>, ip: IpAddr) -> Option<Upload> {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let count = open.entry(ip).or_default();
        if *count >= self.most {
            return None;
        }
        *count += 1;
        Some(Upload {
            ip,
            uploads: self.clone(),
        })
    }
}
/// One message's place among its address's uploads, given back when it is dropped.
struct Upload {
    ip: IpAddr,
    uploads: Arc<Uploads>,
}
impl Drop for Upload {
    fn drop(&mut self) {
        let mut open = self.uploads.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = open.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

/// Each network's share of a budget, while it holds some of it: an IPv4 /24 or IPv6 /48 holds at most this many of its
/// permits, so a few of its addresses can't hold all of it.
pub struct Networks {
    most: usize,
    shares: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
}
impl Networks {
    pub fn new(most: usize) -> Self {
        Self {
            most,
            shares: Mutex::default(),
        }
    }
    pub(super) fn of(&self, ip: IpAddr) -> Arc<Semaphore> {
        place(&self.shares, admission::network_block(ip), self.most)
    }
}

/// The check slots one address and one network (IPv4 /24, IPv6 /48) may hold at once, so a few senders whose messages
/// are slow to check can't hold all of them.
pub struct Shares {
    per_address: usize,
    per_network: usize,
    addresses: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
    networks: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
}
impl Shares {
    pub fn new(per_address: usize, per_network: usize) -> Self {
        Self {
            per_address,
            per_network,
            addresses: Mutex::default(),
            networks: Mutex::default(),
        }
    }
    /// The shares of this many check slots.
    pub fn of_slots(slots: usize) -> Self {
        let (address, network) = Self::sizes(slots);
        Self::new(address, network)
    }
    /// An address's and a network's share of this many slots. A network holds a quarter of them, but never fewer than one
    /// address may hold, unless that would be all of them: then all but one. So while there are two, one network never
    /// holds every slot, and on a small host a busy sender isn't held to a fraction of it (a quarter of four is one slot,
    /// a third of what an ordinary sender's rate needs). One address holds at most what its network does.
    ///
    /// | Slots | 1 | 2 | 3 | 4 | 5 to 16 | 20 | 32 | 64 |
    /// | --- | --- | --- | --- | --- | --- | --- | --- | --- |
    /// | A network | 1 | 1 | 2 | 3 | 4 | 5 | 8 | 16 |
    /// | An address | 1 | 1 | 2 | 3 | 4 | 4 | 4 | 4 |
    pub fn sizes(slots: usize) -> (usize, usize) {
        let network = (slots / 4)
            .max(SLOTS_PER_ADDRESS.min(slots.saturating_sub(1)))
            .max(1);
        (SLOTS_PER_ADDRESS.min(network), network)
    }
    /// The share of this address, and of its network.
    pub fn of(&self, ip: IpAddr) -> (Arc<Semaphore>, Arc<Semaphore>) {
        let network = admission::network_block(ip);
        (
            place(&self.addresses, ip, self.per_address),
            place(&self.networks, network, self.per_network),
        )
    }
}

/// Where the connection comes from and how.
struct Peer {
    ip: IpAddr,
    tls: bool,
}

/// Both allocations and their reservations travel together, including while a spool write runs off-thread.
struct Arriving {
    head: Vec<u8>,
    body: Vec<u8>,
    _memory: (OwnedSemaphorePermit, OwnedSemaphorePermit),
}
impl AsRef<[u8]> for Arriving {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}
struct Receiving {
    spool: Spool,
    disk: OwnedSemaphorePermit,
    network_disk: OwnedSemaphorePermit,
    buffers: Arriving,
}

/// A message being received.
struct Message {
    id: String,
    /// The API wants to be asked before it is stored.
    ask: bool,
    /// The length of the `Received:` line its file starts with.
    line: usize,
    /// Its file and its share of the disk budget and of its network's. Gone once a write failed.
    kept: Option<Receiving>,
    network: Arc<Semaphore>,
    received: u64,
    started: Instant,
    last: Instant,
    /// Its record, written when its reply is.
    log: MessageLog,
    /// Counted among the messages arriving until its end.
    arriving: Option<Held>,
    _upload: Upload,
}

/// Returns once the server is stopping.
pub async fn stopped(stop: &mut watch::Receiver<bool>) {
    stop.wait_for(|stop| *stop).await.ok();
}

/// One connection, until it ends. Its record, made when it was accepted, is written when it does, whatever ended it.
pub async fn serve(
    server: &Server,
    tcp: TcpStream,
    ip: IpAddr,
    mut log: SessionLog,
    // The handshakes of this address.
    handshakes: &Semaphore,
    mut stop: watch::Receiver<bool>,
) {
    let mut message = None;
    let close = match tcp.set_nodelay(true) {
        Ok(()) => {
            let stream = Box::new(tcp);
            session(
                server,
                stream,
                ip,
                handshakes,
                &mut stop,
                &mut log,
                &mut message,
            )
            .await
        }
        Err(_) => Reason::SocketSetup,
    };
    // A message still open ended with its connection, without a reply.
    if let Some(message) = message.take() {
        log.at(Stage::Body);
        message.log.interrupt(close);
    }
    log.end(close);
}

/// Writes a reply, and says why the connection must end when it couldn't.
pub async fn send(stream: &mut Stream, reply: &[u8]) -> Result<(), Reason> {
    match write(stream, reply).await {
        Ok(()) => Ok(()),
        Err(error) if error.is::<tokio::time::error::Elapsed>() => Err(Reason::SocketWriteTimeout),
        Err(_) => Err(Reason::SocketWrite),
    }
}
/// Writes a reply nobody asked for and closes; the reason the connection ended. The reply is recorded as soon as it is
/// flushed, before the close waits for the peer.
async fn close(stream: &mut Stream, log: &mut SessionLog, answer: Answer, reply: &[u8]) -> Reason {
    let written = send(stream, reply).await;
    log.closed(answer, Written::of(&written));
    match written {
        Ok(()) => {
            close_gently(stream).await;
            answer.reason
        }
        Err(failed) => failed,
    }
}

/// The connection's steps; the reason it ended. A message it leaves in `message` ended without a reply.
async fn session(
    server: &Server,
    mut stream: Stream,
    ip: IpAddr,
    handshakes: &Semaphore,
    stop: &mut watch::Receiver<bool>,
    log: &mut SessionLog,
    message: &mut Option<Message>,
) -> Reason {
    let end = Instant::now() + CONNECTION;
    let mut peer = Peer {
        ip: ip.to_canonical(),
        tls: false,
    };
    let mut mx = Mx::new(&server.hostname, server.limits, false, server.tls.is_some());
    let greeting = mx.greeting();
    log.begin(Took::Greeting);
    let written = send(&mut stream, &greeting).await;
    log.done();
    log.answered(
        Answer::of(Stage::Connect, Reason::Ok, &greeting),
        Written::of(&written),
    );
    if let Err(close) = written {
        return close;
    }
    let mut deadline = Instant::now() + FIRST;
    // Until the first command is answered.
    let mut first = true;
    let mut envelope = Envelope::default();
    let mut buffer = vec![0; BUFFER];
    let mut messages = 0;
    // Whether a recipient's host of this transaction is one the API wants to be asked about.
    let mut ask = false;
    loop {
        let until = message.as_ref().map_or(deadline, Message::deadline);
        let read = tokio::select! {
            biased;
            () = sleep_until(until.min(end)) => {
                let reason = match message.as_ref() {
                    _ if until >= end => Reason::TimeoutSession,
                    Some(open) => open.timed_out(),
                    None if first => Reason::TimeoutFirst,
                    None => Reason::TimeoutCommand,
                };
                // A message still arriving is closed without a reply, so that its sender doesn't take one as an answer.
                if message.is_some() {
                    return reason;
                }
                let answer = Answer::of(Stage::Command, reason, TIMED_OUT);
                return close(&mut stream, log, answer, TIMED_OUT).await;
            }
            () = stopped(stop), if message.is_none() => {
                let answer = Answer::of(Stage::Command, Reason::Draining, UNAVAILABLE);
                return close(&mut stream, log, answer, UNAVAILABLE).await;
            }
            read = stream.read(&mut buffer) => match read {
                Ok(read) => read,
                Err(_) => return Reason::SocketRead,
            },
        };
        if read == 0 {
            return Reason::PeerEof;
        }
        if let Some(message) = message.as_mut() {
            message.received += read as u64;
            message.last = Instant::now();
        }
        let mut src = &buffer[..read];
        loop {
            // A drained server finishes the messages whose body has started, and takes no new transaction.
            if message.is_none() {
                let refusal = if *stop.borrow() {
                    Some(Reason::Draining)
                } else {
                    server
                        .levers
                        .now()
                        .refusal()
                        .or((messages == MESSAGES).then_some(Reason::MessageLimit))
                };
                if let Some(reason) = refusal {
                    let answer = Answer::of(Stage::Command, reason, UNAVAILABLE);
                    return close(&mut stream, log, answer, UNAVAILABLE).await;
                }
            }
            let started = Instant::now();
            // The record of the message this step's reply ends, written once the reply is.
            let mut ending: Option<MessageLog> = None;
            // The places of a handshake about to begin, held until it has ended.
            let mut placed = None;
            let step = match message.as_mut().and_then(|m| m.kept.as_mut()) {
                Some(open) => mx.next(&mut src, &mut open.buffers.body),
                // Commands and discarded bodies produce no body bytes.
                None => mx.next(&mut src, &mut Vec::new()),
            };
            // What arrived of a message counts, also while the rest of one that is refused is only read.
            if let Some(open) = message.as_mut() {
                open.log.body_bytes = mx.body_size();
            }
            let step = match step {
                Step::Rcpt(address) => {
                    let host = server.recipient(&address, peer.ip).await;
                    // The first accepted recipient is a new transaction's.
                    ask &= !mx.recipients().is_empty();
                    ask |= host == Ok(Host::Claimed { ask: true });
                    mx.rcpt(match host {
                        Ok(Host::Claimed { .. }) => RcptDecision::Accept,
                        Ok(Host::Unclaimed) => RcptDecision::Unclaimed(Reason::Unclaimed),
                        Ok(Host::Unknown(reason)) => RcptDecision::Temporary(reason),
                        Err(reason) => RcptDecision::Unclaimed(reason),
                    })
                }
                Step::Data => {
                    let recipients = mx.recipients().iter().collect::<BTreeSet<_>>().len();
                    let record = log.message(&envelope, recipients);
                    match server.begin(&mx, &peer, ask, record).await {
                        Ok(begun) => {
                            *message = Some(begun);
                            messages += 1;
                            mx.data(DataDecision::Go)
                        }
                        // No message: the 452 is counted with the session, whose line is sampled.
                        Err(reason) => mx.data(DataDecision::Busy(reason)),
                    }
                }
                Step::Body => {
                    let Some(open) = message.as_mut() else {
                        return Reason::CoreState;
                    };
                    if let Err(reason) = open.keep(&server.spool).await {
                        mx.fail_body(reason);
                    }
                    open.log.body_bytes = mx.body_size();
                    continue;
                }
                Step::EndOfData { size } => {
                    let Some(mut whole) = message.take() else {
                        return Reason::CoreState;
                    };
                    whole.log.body_bytes = size;
                    log.at(Stage::Eod);
                    let (outcome, record) = server.finish(whole, &mx, &peer).await;
                    ending = Some(record);
                    mx.finish(outcome)
                }
                // The session ended the message itself: too large, or it couldn't be kept.
                step @ (Step::Reply(_) | Step::Close(_)) => {
                    if let Some(mut refused) = message.take() {
                        refused.log.dot();
                        ending = Some(refused.log);
                    }
                    step
                }
                // A handshake has its places before its 220 is written, in a wait of its own: a sender without them in
                // time is told to try later before anything of TLS has begun, and its session goes on without it.
                Step::StartTls(reply) => {
                    let network = server.handshake_networks.of(peer.ip);
                    log.begin(Took::TlsWait);
                    let until = Instant::now() + HANDSHAKE_WAIT;
                    let waited = places(handshakes, network, &server.handshakes, until).await;
                    log.done();
                    match waited {
                        Ok(held) => {
                            placed = Some(held);
                            Step::StartTls(reply)
                        }
                        Err(reason) => mx.tls_busy(reason),
                    }
                }
                step => step,
            };
            let answer = match &step {
                Step::Reply(_) | Step::Close(_) | Step::StartTls(_) => match mx.answer() {
                    Some(answer) => answer,
                    None => return Reason::CoreState,
                },
                _ => Answer::of(Stage::Command, Reason::CoreState, b""),
            };
            // The reply's own time is in progress while it is written, for a 354 too.
            if let Some(record) = ending.as_mut() {
                record.begin(Took::Reply);
            }
            if let Some(open) = message.as_mut().filter(|_| answer.code == 354) {
                open.log.begin(Took::Reply);
            }
            match step {
                Step::More => break,
                Step::Reply(reply) => {
                    let replying = Instant::now();
                    let written = send(&mut stream, &reply).await;
                    log.answered(answer, Written::of(&written));
                    envelope.answered(answer, started);
                    // A 354 that couldn't be written ends its message at DATA. (A 452's record is the one ending already.)
                    if answer.code == 354 && written.is_err() {
                        ending = message.take().map(|open| open.log);
                    }
                    if let Some(record) = ending.take() {
                        record.end(answer, written.err(), replying);
                    }
                    if let Err(close) = written {
                        return close;
                    }
                    // A message's time starts with its 354, and the session is in its body.
                    if let Some(open) = message.as_mut().filter(|_| answer.stage == Stage::Data) {
                        open.log.going();
                        log.body();
                    }
                }
                Step::Close(reply) => {
                    let replying = Instant::now();
                    let written = send(&mut stream, &reply).await;
                    log.answered(answer, Written::of(&written));
                    if let Some(record) = ending.take() {
                        record.end(answer, written.err(), replying);
                    }
                    if let Err(failed) = written {
                        return failed;
                    }
                    close_gently(&mut stream).await;
                    return answer.reason;
                }
                Step::StartTls(reply) => {
                    let Some(tls) = &server.tls else {
                        return Reason::CoreState;
                    };
                    let written = send(&mut stream, &reply).await;
                    log.answered(answer, Written::of(&written));
                    if let Err(close) = written {
                        return close;
                    }
                    // What was sent before the handshake is never looked at.
                    src = &[];
                    // Its own time starts once its places are held and its 220 is written.
                    log.begin(Took::Tls);
                    let shaken =
                        before_tls_deadline(Instant::now() + HANDSHAKE, tls.accept(stream)).await;
                    log.done();
                    drop(placed.take());
                    stream = match shaken {
                        Some(Ok(tls)) => Box::new(tls),
                        Some(Err(_)) => return Reason::TlsHandshakeError,
                        None => return Reason::TlsHandshakeTimeout,
                    };
                    peer.tls = true;
                    mx.tls_established();
                    log.tls();
                }
                _ => return Reason::CoreState,
            }
            deadline = Instant::now() + COMMAND;
            first = false;
        }
    }
}

impl Server {
    /// Whether a recipient's host is claimed; for good no when the API can't record the address at all. A domain an
    /// operator deferred is answered for now before the host is looked up or its answer remembered.
    async fn recipient(&self, address: &str, from: IpAddr) -> Result<Host, Reason> {
        let host = address.rsplit_once('@').map_or("", |(_, host)| host);
        if !recordable(address) {
            return Err(Reason::RcptUnrecordable);
        }
        if self.levers.now().deferred(host) {
            return Ok(Host::Unknown(Reason::LeverDomain));
        }
        Ok(self.api.host(host, from).await)
    }
    /// A place for one more message and its record, or why there is none (and no record: a message without a body has none).
    async fn begin(
        &self,
        mx: &Mx,
        peer: &Peer,
        ask: bool,
        log: MessageLog,
    ) -> Result<Message, Reason> {
        let Some(upload) = self.uploads.begin(peer.ip) else {
            return Err(Reason::UploadIp);
        };
        // Its memory is charged before any of it arrives, the same whatever its SIZE says.
        let arriving = self.arriving_networks.of(peer.ip);
        let memory = share(&self.arriving, &arriving, ARRIVING, ARRIVING_FULL)?;
        let now = Utc::now();
        let Ok(id) = spool::new_id(now) else {
            return Err(Reason::IdGeneration);
        };
        let received = spool::received(mx.helo(), peer.ip, &self.hostname, peer.tls, &id, now);
        let network = self.networks.of(peer.ip);
        let line = received.len();
        let (all, ours) = match share(&self.spool, &network, line, SPOOL_FULL) {
            Ok(shares) => shares,
            Err(reason) => return Err(reason),
        };
        let spool = match Spool::new(received).await {
            Ok(spool) => spool,
            Err(error) => {
                spool_failed(Reason::SpoolOpen, &error);
                return Err(Reason::SpoolOpen);
            }
        };
        Ok(Message {
            id,
            ask,
            line,
            kept: Some(Receiving {
                spool,
                disk: all,
                network_disk: ours,
                buffers: Arriving {
                    head: vec![],
                    body: vec![],
                    _memory: memory,
                },
            }),
            network,
            received: 0,
            started: Instant::now(),
            last: Instant::now(),
            log,
            arriving: Some(self.records.flight.data.hold()),
            _upload: upload,
        })
    }
    /// Checks, stores and records a whole message. Its file, slot and place among its address's uploads are free again
    /// when this returns, and not before, so one address can't take every slot. Its record comes back, for its reply.
    async fn finish(&self, mut message: Message, mx: &Mx, peer: &Peer) -> (Outcome, MessageLog) {
        message.arriving = None;
        message.log.dot();
        let Some(Receiving {
            spool,
            disk: _all,
            network_disk: _ours,
            buffers,
        }) = message.kept.take()
        else {
            let reason = message.log.spool_reason.unwrap_or(Reason::SpoolWrite);
            return (Outcome::Temporary(reason), message.log);
        };
        let start = Instant::now();
        let stored = spool.finish();
        message.log.took(Took::Eod, ms(start));
        let stored = match stored {
            Ok(stored) => stored,
            Err(error) => {
                spool_failed(Reason::SpoolFinish, &error);
                message.log.spool_reason = Some(Reason::SpoolFinish);
                return (Outcome::Temporary(Reason::SpoolFinish), message.log);
            }
        };
        let outcome = self.record(&mut message, &stored, buffers, mx, peer).await;
        (outcome, message.log)
    }
    async fn record(
        &self,
        message: &mut Message,
        stored: &Stored,
        buffers: Arriving,
        mx: &Mx,
        peer: &Peer,
    ) -> Outcome {
        // Once the server is stopping, a message that can't be stored and recorded before it stops is answered "try
        // again later" in time, rather than cut off unanswered at the end of the drain: its sender has another server
        // take it. The wait for a slot and the checks end by the last moment its store write may start.
        if self.past_store_by() {
            return Outcome::Temporary(Reason::DrainBudget);
        }
        let by = self.store_by();
        // The address's share, its network's and then all of them: first come, first served, all in the one wait. A large
        // message holds more than one slot of each, never more than a share or all of them, and leaves the last of all of
        // them while its network may hold less.
        message.log.begin(Took::Slot);
        let until = Instant::now() + SLOT;
        let until = by.map_or(until, |by| until.min(by));
        let late = |reason| match self.past_store_by() {
            true => Outcome::Temporary(Reason::DrainBudget),
            false => Outcome::Temporary(reason),
        };
        let shares = &self.slots;
        let (address, network) = shares.of(peer.ip);
        let (by_address, by_network, by_all) = held(
            self.checks.slots(stored.size),
            shares.per_address,
            shares.per_network,
            self.records.budgets.check_slots,
        );
        let Ok(Ok(_address)) = timeout_at(until, address.acquire_many_owned(by_address)).await
        else {
            return late(Reason::CheckSlotIp);
        };
        let Ok(Ok(_network)) = timeout_at(until, network.acquire_many_owned(by_network)).await
        else {
            return late(Reason::CheckSlotNet);
        };
        let Ok(Ok(_slot)) = timeout_at(until, self.scans.acquire_many(by_all)).await else {
            return late(Reason::CheckSlotGlobal);
        };
        message.log.done();
        // Not when DATA began: the API takes a receive time of the last five minutes, and a slow message takes longer.
        let received_at = Utc::now();
        // The queue holds the raw bytes and their charge. Only an admitted check parses the head.
        let headers = headers(&buffers.head);
        drop(buffers);
        let mail = Mail {
            id: &message.id,
            stored,
            received: message.line,
            froms: headers.from.len(),
            peer: peer.ip,
            helo: mx.helo(),
            mail_from: mx.mail_from(),
            recipients: mx.recipients(),
            hostname: &self.hostname,
        };
        message.log.begin(Took::Checks);
        let checking = self.records.flight.checks.hold();
        let checked = match by {
            Some(by) => timeout_at(by, self.checks.run(&mail)).await.ok(),
            None => Some(self.checks.run(&mail).await),
        };
        drop(checking);
        message.log.done();
        let Some((checked, report)) = checked else {
            return Outcome::Temporary(Reason::DrainBudget);
        };
        message.log.check_causes = report.causes;
        for (took, ms) in [
            (Took::Spf, report.spf_ms),
            (Took::Dkim, report.dkim_ms),
            (Took::Dmarc, report.dmarc_ms),
            (Took::Rspamd, report.rspamd_ms),
            (Took::Clamd, report.clamd_ms),
        ] {
            if let Some(ms) = ms {
                message.log.took(took, ms);
            }
        }
        // The scanner client reports whether the scanners work, and a run that was cut off says nothing about it.
        let verdicts = match checked {
            Checked::Verdicts(verdicts) | Checked::CutOff(verdicts) => verdicts,
            Checked::Virus(spam) => {
                message.log.official_virus_spam_undecided =
                    Some(matches!(spam, Verdict::ProcessingFailed));
                return Outcome::Virus;
            }
            Checked::Unavailable(reason) => return Outcome::Temporary(reason),
        };
        message.log.verdicts = Some(names(&verdicts));
        // Before it is stored, so that nothing of a refused message is left.
        if message.ask {
            message.log.begin(Took::Ask);
            let dropped = self.api.drops(mx.recipients(), &verdicts).await;
            message.log.done();
            match dropped {
                Ok(Some(reason)) => return Outcome::Refused(reason),
                Ok(None) => (),
                // The message is kept without the answer.
                Err(reason) => message.log.last_rpc_reason = Some(reason),
            }
        }

        let commit = Commit {
            id: message.id.clone(),
            size: stored.size,
            sha256: stored.sha256,
            body_sha256: stored.body_sha256,
            mail_from: mx.mail_from().to_owned(),
            recipients: mx.recipients().to_vec(),
            received_at,
            verdicts,
            headers,
            peer: peer.ip,
            helo: clean(mx.helo(), HELO),
            tls: peer.tls,
        };
        // Before the message is stored, so that the object names the one commit that may record it.
        let Some(request) = commit.request() else {
            return Outcome::Temporary(Reason::CommitEncode);
        };
        // No store write starts that it and a first try of the commit couldn't finish before the server stops.
        if self.past_store_by() {
            return Outcome::Temporary(Reason::DrainBudget);
        }
        // Unknown from the moment a write is sent, and each try counted as it starts: a write cut off with its task may
        // still have landed.
        message.log.begin(Took::Store);
        message.log.store_state = Some("unknown");
        let tries = &mut message.log.store_tries;
        let put = self
            .store
            .put_counting(&commit.id, stored, request.sha256, tries)
            .await;
        message.log.done();
        message.log.store_state = Some(put.state);
        if let Err(reason) = put.result {
            message.log.last_rpc_reason = Some(reason);
            return Outcome::Temporary(reason);
        }
        // The same for the commit: one cut off after it was sent may be durable.
        message.log.begin(Took::Commit);
        message.log.commit_state = Some("unknown");
        let committing = self.records.flight.commits.hold();
        let tries = &mut message.log.commit_tries;
        let committed = self.api.commit_counting(&request, tries).await;
        drop(committing);
        message.log.done();
        message.log.commit_state = committed.state();
        match committed.result {
            Ok((1.., covered)) => {
                message.log.rcpt_kept = covered;
                Outcome::Accepted(commit.id)
            }
            Ok((0, covered)) => {
                message.log.rcpt_kept = covered;
                Outcome::Temporary(Reason::CommitZero)
            }
            Err(reason) => {
                message.log.last_rpc_reason = Some(reason);
                Outcome::Temporary(reason)
            }
        }
    }
}
impl Server {
    /// Once the server is stopping, the last moment a message's store write may start: its whole budget and a first try
    /// of its commit end before the server stops.
    fn store_by(&self) -> Option<Instant> {
        let start = self.api.last_commit_start()?;
        Some(start.checked_sub(store::BUDGET).unwrap_or(start))
    }
    fn past_store_by(&self) -> bool {
        self.store_by().is_some_and(|by| Instant::now() >= by)
    }
}
/// The verdicts as the commit names them.
fn names(verdicts: &Verdicts) -> [&'static str; 5] {
    let name = |verdict| match verdict {
        Verdict::Pass => "PASS",
        Verdict::Fail => "FAIL",
        Verdict::Gray => "GRAY",
        Verdict::ProcessingFailed => "PROCESSING_FAILED",
    };
    let Verdicts {
        spf,
        dkim,
        dmarc,
        spam,
        virus,
    } = verdicts;
    [*spf, *dkim, *dmarc, *spam, *virus].map(name)
}
/// The spool's failure, without the message's ID or the error's words: its kind is bounded.
fn spool_failed(reason: Reason, error: &std::io::Error) {
    let kind = format!("{:?}", error.kind());
    tracing::warn!(reason = reason.as_str(), kind, "MX_SPOOL_FAILED");
}
/// The bytes the API's commit takes in a recipient, on both sides of its one `@`: printable ASCII but the space and the
/// `@` (`api/src/protocol/mx.ts`, the `recipients` pattern `^[!-?A-~]+@[!-?A-~]+$`).
const RECIPIENT: [RangeInclusive<u8>; 2] = [b'!'..=b'?', b'A'..=b'~'];
/// The longest recipient the API's commit takes, in bytes (the same schema's `max(320)`).
const RECIPIENT_LENGTH: usize = 320;
/// Whether the API can record mail for this address. It refuses the whole commit for one it can't, on every retry, so
/// such an address is refused here for good, like a host nobody claims.
fn recordable(address: &str) -> bool {
    let part = |part: &str| {
        let taken = |b: u8| RECIPIENT.iter().any(|range| range.contains(&b));
        !part.is_empty() && part.bytes().all(taken)
    };
    let parts = address.split_once('@');
    address.len() <= RECIPIENT_LENGTH
        && parts.is_some_and(|(local, host)| part(local) && part(host))
}
/// The check slots one message holds of its address's share, of its network's and of all of them: the slots it weighs,
/// each capped by its limit, and of all of them by one less while a network may hold less than all of them, so that no
/// network takes the last.
fn held(slots: usize, address: usize, network: usize, host: usize) -> (u32, u32, u32) {
    let last = match network < host {
        true => host.saturating_sub(1).max(1),
        false => host,
    };
    let capped = |most: usize| u32::try_from(slots.min(most)).unwrap_or(u32::MAX);
    (capped(address), capped(network), capped(last))
}
const SPOOL_FULL: [Reason; 2] = [Reason::SpoolBytesGlobal, Reason::SpoolBytesNet];
const ARRIVING_FULL: [Reason; 2] = [Reason::ArrivingBytesGlobal, Reason::ArrivingBytesNet];
/// Bytes of a budget and of a network's share of it, or which of them hasn't that many.
fn share(
    budget: &Arc<Semaphore>,
    network: &Arc<Semaphore>,
    bytes: usize,
    full: [Reason; 2],
) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), Reason> {
    let bytes = bytes.try_into().map_err(|_| full[0])?;
    let all = budget.clone().try_acquire_many_owned(bytes);
    let all = all.map_err(|_| full[0])?;
    let ours = network.clone().try_acquire_many_owned(bytes);
    Ok((all, ours.map_err(|_| full[1])?))
}
/// Only use a TLS permit or completed handshake if its result is observed within that phase's window.
async fn before_tls_deadline<T>(until: Instant, work: impl Future<Output = T>) -> Option<T> {
    if Instant::now() >= until {
        return None;
    }
    let value = timeout_at(until, work).await.ok()?;
    (Instant::now() < until).then_some(value)
}

/// A handshake's places: its address's, its network's and one of all, first come first served and all by `until`; or
/// which of them it had none of in time. Nothing is held unless all three are.
async fn places<'a>(
    address: &'a Semaphore,
    network: Arc<Semaphore>,
    all: &'a Semaphore,
    until: Instant,
) -> Result<
    (
        SemaphorePermit<'a>,
        OwnedSemaphorePermit,
        SemaphorePermit<'a>,
    ),
    Reason,
> {
    let Some(Ok(address)) = before_tls_deadline(until, address.acquire()).await else {
        return Err(Reason::TlsWaitIp);
    };
    let Some(Ok(network)) = before_tls_deadline(until, network.acquire_owned()).await else {
        return Err(Reason::TlsWaitNet);
    };
    let Some(Ok(all)) = before_tls_deadline(until, all.acquire()).await else {
        return Err(Reason::TlsWaitGlobal);
    };
    Ok((address, network, all))
}
/// Grow in powers of two up to HEAD, so short reads don't cause an allocation on every append.
fn keep_head(head: &mut Vec<u8>, data: &[u8]) {
    let room = data.len().min(HEAD - head.len());
    let needed = head.len() + room;
    if needed > head.capacity() {
        head.reserve_exact(needed.next_power_of_two().min(HEAD) - head.len());
    }
    head.extend_from_slice(&data[..room]);
}

impl Message {
    fn deadline(&self) -> Instant {
        crate::transfer_deadline(self.whole(), DATA_IDLE, self.last)
    }
    /// When the whole message is due.
    fn whole(&self) -> Instant {
        self.started + DATA + Duration::from_secs(self.received / DATA_RATE)
    }
    /// Which of its limits ran out.
    fn timed_out(&self) -> Reason {
        if self.whole() <= self.last + DATA_IDLE {
            Reason::TimeoutDataTotal
        } else {
            Reason::TimeoutDataIdle
        }
    }
    /// Spool this read's body bytes, retaining the charged buffer for the next read.
    async fn keep(&mut self, budget: &Arc<Semaphore>) -> Result<(), Reason> {
        let Some(mut open) = self.kept.take() else {
            return Err(self.log.spool_reason.unwrap_or(Reason::SpoolWrite));
        };
        let (more, more_ours) =
            match share(budget, &self.network, open.buffers.body.len(), SPOOL_FULL) {
                Ok(shares) => shares,
                Err(reason) => {
                    tracing::warn!(reason = reason.as_str(), "MX_SPOOL_FULL");
                    self.log.spool_reason = Some(reason);
                    return Err(reason);
                }
            };
        open.disk.merge(more);
        open.network_disk.merge(more_ours);
        keep_head(&mut open.buffers.head, &open.buffers.body);
        match open.spool.append(open.buffers).await {
            Ok(mut buffers) => {
                buffers.body.clear();
                open.buffers = buffers;
                self.kept = Some(open);
                Ok(())
            }
            Err(error) => {
                spool_failed(Reason::SpoolWrite, &error);
                self.log.spool_reason = Some(Reason::SpoolWrite);
                Err(Reason::SpoolWrite)
            }
        }
    }
}

/// The header fields the commit has, from the first bytes of a message. The From values are evidence of who wrote it,
/// so they are all of them as written or none: none when the header doesn't end within those bytes, has a field name or a
/// line that isn't plain, has more than FROMS of them, or has one that is too long or holds a control character.
fn headers(head: &[u8]) -> Headers {
    let header = fields(head);
    let (mut from, mut subject, mut message_id) = (vec![], None, None);
    let mut whole = header.plain && header.ended;
    for (name, value) in &header.fields {
        if name.eq_ignore_ascii_case(b"from") {
            match exact(value) {
                Some(value) => from.push(value),
                None => whole = false,
            }
        } else if name.eq_ignore_ascii_case(b"subject") {
            subject.get_or_insert_with(|| text(value));
        } else if name.eq_ignore_ascii_case(b"message-id") {
            message_id.get_or_insert_with(|| text(value));
        }
    }
    if from.len() > FROMS || !whole {
        from.clear();
    }
    Headers {
        from,
        subject: subject.filter(|_| header.ended),
        message_id: message_id.filter(|_| header.ended),
    }
}
struct Header<'a> {
    /// The names and unfolded values of the fields that have a plain name.
    fields: Vec<(&'a [u8], Vec<u8>)>,
    /// Every line is a field with a plain name (printable ASCII, no space) or continues one.
    plain: bool,
    /// The empty line that ends the header is there.
    ended: bool,
}
fn fields(head: &[u8]) -> Header<'_> {
    let mut header = Header {
        fields: vec![],
        plain: true,
        ended: false,
    };
    // Whether the last line was a field's, so that an indented one continues it.
    let mut open = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        // A line with no end was cut off, so the header's end isn't here.
        let Some(line) = line.strip_suffix(b"\n") else {
            break;
        };
        // Every line ends with CRLF and has no other CR. A bare LF or CR is read differently by different programs, so
        // nothing after it can be trusted to be the header.
        let Some(line) = line
            .strip_suffix(b"\r")
            .filter(|line| !line.contains(&b'\r'))
        else {
            header.plain = false;
            break;
        };
        if line.is_empty() {
            header.ended = true;
            break;
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            match header.fields.last_mut().filter(|_| open) {
                Some((_, value)) => value.extend_from_slice(line),
                // The first line: after a line that isn't plain, that is already counted.
                None => header.plain = false,
            }
            continue;
        }
        let colon = line.iter().position(|&b| b == b':');
        let name = colon.map(|colon| &line[..colon]);
        match name.filter(|name| !name.is_empty() && name.iter().all(u8::is_ascii_graphic)) {
            Some(name) => {
                header.fields.push((name, line[name.len() + 1..].to_vec()));
                open = true;
            }
            None => {
                header.plain = false;
                open = false;
            }
        }
    }
    header
}
/// A From value as written, with tabs as spaces, or nothing when it is too long, isn't UTF-8 or holds a control character
/// besides a tab. It is checked before anything is trimmed, and only spaces and tabs are.
fn exact(value: &[u8]) -> Option<String> {
    let value = str::from_utf8(value).ok()?.trim_matches([' ', '\t']);
    let control = |c: char| c.is_ascii_control() && c != '\t';
    (value.len() <= VALUE && !value.contains(control)).then(|| value.replace('\t', " "))
}
fn text(value: &[u8]) -> String {
    clean(String::from_utf8_lossy(value).trim_ascii(), VALUE)
}
/// With spaces for tabs, without other control characters (the database can't store a NUL), and at most this many bytes.
fn clean(value: &str, most: usize) -> String {
    let mut clean = value.replace('\t', " ");
    clean.retain(|c| !c.is_ascii_control());
    clean.truncate(clean.floor_char_boundary(most));
    clean
}

#[cfg(test)]
pub mod tests {
    use super::super::{
        api::Verdict,
        checks::tests::{Scan, Scripted},
        config::SlowScans,
        fake::{FakeApi, FakeStore, Fault, KEY, fast, really, still, until, within},
        listen, store,
    };
    use super::super::{
        ready::Dependency,
        records::{Budgets, Lines, SAMPLE_FIRST, Sink},
    };
    use super::*;
    use crate::admission::Caps;
    use anyhow::Result;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use futures_util::future::join_all;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        collections::{BTreeMap, HashMap, HashSet},
        net::SocketAddr,
        sync::atomic::{AtomicUsize, Ordering::Relaxed},
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
        task::{JoinHandle, JoinSet},
        time::sleep,
    };
    use tokio_rustls::{
        TlsConnector,
        rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::CertificateDer},
    };

    pub const HOST: &str = "t1.example.net";
    pub const TO: &str = "a@t1.example.net";
    pub const BODY: &[u8] =
        b"From: Sender <s@example.org>\r\nSubject: Hello\r\nMessage-ID: <x@example.org>\r\n\r\nHi\r\n.\r\n..two\r\n";
    const GREETING: &str = "220 mx.example.net ESMTP";
    pub const REFUSED: &str = "421 4.3.2 Service not available";
    pub const LATER: &str = "451 4.3.0 Try again later";
    const LOOKUP_LATER: &str = "451 4.4.3 Try again later";
    const NOT_KEPT: &str = "550 5.7.1 Message refused";
    const BUSY_TLS: &str = "454 4.7.0 TLS not available due to temporary reason";

    pub struct Settings {
        pub scans: usize,
        pub uploads: u32,
        pub handshakes: usize,
        /// A network's share of the handshakes; a quarter of them, at least one, unless set.
        pub handshake_network: Option<usize>,
        pub spool: usize,
        /// A network's share of it; a quarter of it unless set.
        pub network: Option<usize>,
        /// The memory budget for arriving mail, and a network's share of it (a quarter, and at least one message, unless
        /// set).
        pub arriving: usize,
        pub arriving_network: Option<usize>,
        /// An address's and a network's share of the check slots; `Shares::sizes` of them unless set.
        pub slot_shares: Option<(usize, usize)>,
        pub limits: Limits,
        pub caps: Caps,
        pub tls: bool,
        /// The log writer MX_HOST reports on.
        pub sink: Option<&'static Sink>,
        /// A or B, for the levers and the records.
        pub slot: Option<&'static str>,
    }
    impl Default for Settings {
        fn default() -> Self {
            Self {
                scans: 32,
                uploads: UPLOADS,
                handshakes: HANDSHAKES,
                handshake_network: None,
                spool: 1 << 30,
                network: None,
                arriving: 128 << 20,
                arriving_network: None,
                slot_shares: None,
                limits: listen::LIMITS,
                caps: Caps {
                    total: 1000,
                    per_subnet: 1000,
                    per_ip: 1000,
                    paced: false,
                },
                tls: false,
                sink: None,
                slot: None,
            }
        }
    }

    /// A whole server on loopback, with its backends and every reply its clients saw.
    pub struct Lab {
        pub store: FakeStore,
        pub api: FakeApi,
        pub checks: Scripted,
        pub server: Arc<Server>,
        pub addr: SocketAddr,
        pub health: SocketAddr,
        pub stop: watch::Sender<bool>,
        pub task: JoinHandle<Result<()>>,
        pub replies: Arc<Mutex<Vec<String>>>,
        cert: CertificateDer<'static>,
    }
    impl Lab {
        pub async fn start() -> Self {
            Self::with(Settings::default()).await
        }
        pub async fn with(settings: Settings) -> Self {
            let ready = Arc::<Ready>::default();
            let scripted = Scripted::new(ready.clone());
            let checks = Checks::Scripted(scripted.clone());
            let mut lab = Self::checked(settings, ready, checks).await;
            lab.checks = scripted;
            lab
        }
        /// With other checks than the scripted ones.
        pub async fn checked(settings: Settings, ready: Arc<Ready>, checks: Checks) -> Self {
            let scripted = Scripted::new(ready.clone());
            tokio_rustls::rustls::crypto::ring::default_provider()
                .install_default()
                .ok();
            let made = rcgen::generate_simple_self_signed(["mx.example.net".into()]).unwrap();
            let key = made.signing_key.serialize_pem();
            let (cert, key) =
                crate::tls_materials(made.cert.pem().as_bytes(), key.as_bytes()).unwrap();
            let tls = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(cert.clone(), key)
                .unwrap();
            let store = FakeStore::start().await;
            let api = FakeApi::start(Some(&store)).await;
            api.claim(HOST);
            let records = Arc::new(Records::new(
                settings.slot.map(Into::into),
                Budgets {
                    connections: settings.caps.total,
                    spool_bytes: settings.spool,
                    check_slots: settings.scans,
                    handshakes: settings.handshakes,
                    arriving_bytes: settings.arriving,
                },
                None,
                settings.sink,
            ));
            let server = Arc::new(Server {
                hostname: "mx.example.net".into(),
                limits: settings.limits,
                tls: settings.tls.then(|| TlsAcceptor::from(Arc::new(tls))),
                api: Api::new(&api.url, KEY.into(), ready.clone(), records.clone()).unwrap(),
                store: store::tests::client(&store, &ready).await,
                checks,
                ready,
                scans: Arc::new(Semaphore::new(settings.scans)),
                slots: match settings.slot_shares {
                    Some((address, network)) => Shares::new(address, network),
                    None => Shares::of_slots(settings.scans),
                },
                uploads: Arc::new(Uploads::new(settings.uploads)),
                handshakes: Semaphore::new(settings.handshakes),
                handshake_networks: Networks::new(
                    settings
                        .handshake_network
                        .unwrap_or((settings.handshakes / 4).max(1)),
                ),
                spool: Arc::new(Semaphore::new(settings.spool)),
                networks: Networks::new(settings.network.unwrap_or(settings.spool / 4)),
                arriving: Arc::new(Semaphore::new(settings.arriving)),
                arriving_networks: Networks::new(
                    settings
                        .arriving_network
                        .unwrap_or((settings.arriving / 4).max(ARRIVING)),
                ),
                connections: Arc::new(Mutex::new(admission::Limits::new(settings.caps))),
                records,
                levers: Levers::new(settings.slot.map(Into::into)),
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let health = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (stop, stopping) = watch::channel(false);
            let addr = listener.local_addr().unwrap();
            let health_addr = health.local_addr().unwrap();
            let task = tokio::spawn(listen::serve(server.clone(), listener, health, stopping));
            // Session tests start with a serving gateway, after first config and its recording round.
            within(fast(healthy(health_addr, "200"))).await;
            Self {
                store,
                api,
                checks: scripted,
                addr,
                health: health_addr,
                task,
                server,
                stop,
                replies: Arc::default(),
                cert: cert[0].clone(),
            }
        }
        pub async fn connect(&self) -> Client {
            Client::connect(self.addr, self.replies.clone()).await
        }
        /// A session past the listener, as if from this address.
        async fn connect_from(&self, ip: &str) -> Client {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp = TcpStream::connect(listener.local_addr().unwrap()).await;
            let (server, stop) = (self.server.clone(), self.stop.subscribe());
            let (accepted, ip) = (listener.accept().await.unwrap().0, ip.parse().unwrap());
            let handshakes = Semaphore::new(4);
            let log = server.records.session(Instant::now());
            tokio::spawn(async move { serve(&server, accepted, ip, log, &handshakes, stop).await });
            let stream: Stream = Box::new(tcp.unwrap());
            Client {
                stream: BufReader::new(stream),
                replies: self.replies.clone(),
            }
        }
        /// A connection that has said EHLO.
        pub async fn open(&self) -> Client {
            let mut client = self.connect().await;
            client.hello().await;
            client
        }
        /// One message to TO on a connection of its own: the reply it ended with.
        pub async fn deliver(&self, body: &[u8]) -> String {
            let mut client = self.open().await;
            match client.envelope(&[TO]).await {
                Ok(()) => client.data(body).await,
                Err(reply) => reply,
            }
        }
        /// A message delivered now arrives: the sender's retry.
        pub async fn delivers(&self) {
            let reply = self.deliver(BODY).await;
            self.arrived(&reply, BODY);
        }
        /// The message answered with `reply` is stored and recorded as it was sent.
        pub fn arrived(&self, reply: &str, body: &[u8]) -> Value {
            let id = accepted(reply).unwrap_or_else(|| panic!("{reply}"));
            let object = self.store.object(id).unwrap();
            assert!(sent(&object.bytes) == body);
            let commit = self.api.commits()[id].clone();
            assert_eq!(commit["recipients"], json!([TO]));
            assert_eq!(commit["size"], object.bytes.len());
            assert_eq!(commit["sha256"], hex::encode(Sha256::digest(&object.bytes)));
            assert_eq!(commit["bodySha256"], hex::encode(Sha256::digest(body)));
            commit
        }
        /// What holds in every test: an acknowledged message is stored and recorded under its own checksum, no refusal
        /// for good but the expected ones, a repeated commit repeats itself, and no request broke the contract.
        pub fn holds(&self, refusals: &[&str]) {
            let commits = self.api.commits();
            for reply in self.replies.lock().unwrap().iter() {
                if let Some(id) = accepted(reply) {
                    let object = self.store.object(id).unwrap();
                    let sha256 = hex::decode(commits[id]["sha256"].as_str().unwrap()).unwrap();
                    assert_eq!(object.sha256, STANDARD.encode(sha256));
                    assert_eq!(Some(object.commit), self.api.applied(id));
                }
                if reply.starts_with('5') {
                    assert!(refusals.contains(&reply.as_str()), "{reply}");
                }
            }
            let mut first = HashMap::new();
            for body in self.api.commit.bodies() {
                let commit: Value = serde_json::from_slice(&body).unwrap();
                let id = commit["id"].as_str().unwrap().to_owned();
                assert!(*first.entry(id).or_insert_with(|| body.clone()) == body);
            }
            assert_eq!(self.store.refused(), Vec::<String>::new());
            assert_eq!(self.api.refused(), Vec::<String>::new());
            // Every reply recorded so far has its reason, and a permanent refusal is one of the allowlist.
            for record in self.server.records.kept.lock().unwrap().iter() {
                let counts = record["reply_counts"].as_object().into_iter().flatten();
                for key in counts.map(|(key, _)| key.as_str()) {
                    let (answer, _) = key.rsplit_once(':').unwrap();
                    let ((stage, code), reason) = answer
                        .split_once(':')
                        .map(|(a, r)| (a.split_once('/').unwrap(), r))
                        .unwrap();
                    assert!(
                        answer_of(stage, code.parse().unwrap(), reason).allowed(),
                        "{key}"
                    );
                }
                if let Some(code) = record["reply_code"].as_u64() {
                    let (stage, reason) = (&record["stage"], &record["reason"]);
                    let answer = answer_of(
                        stage.as_str().unwrap(),
                        code as u16,
                        reason.as_str().unwrap(),
                    );
                    assert!(answer.allowed(), "{record}");
                }
            }
        }
        /// The records with this code, so far.
        pub fn records(&self, code: &str) -> Vec<Value> {
            let kept = self.server.records.kept.lock().unwrap();
            kept.iter().filter(|r| r["code"] == code).cloned().collect()
        }
        /// Waits for this many records with this code.
        pub async fn recorded(&self, code: &str, n: usize) -> Vec<Value> {
            until(|| self.records(code).len() >= n).await;
            self.records(code)
        }
        pub fn no_network_holds_anything(&self) -> bool {
            let free = |shares: &Mutex<HashMap<IpAddr, Weak<Semaphore>>>| {
                let shares = shares.lock().unwrap();
                shares.values().all(|share| share.strong_count() == 0)
            };
            free(&self.server.networks.shares)
                && free(&self.server.arriving_networks.shares)
                && free(&self.server.handshake_networks.shares)
        }
        /// No message holds any of the memory budget for arriving mail.
        pub fn nothing_arriving(&self) -> bool {
            self.server.arriving.available_permits() == self.server.records.budgets.arriving_bytes
        }
        /// Waits for the health endpoint to say so.
        pub async fn healthy(&self, status: &str) {
            healthy(self.health, status).await
        }
    }

    pub struct Client {
        stream: BufReader<Stream>,
        replies: Arc<Mutex<Vec<String>>>,
    }
    impl Client {
        pub async fn connect(addr: SocketAddr, replies: Arc<Mutex<Vec<String>>>) -> Self {
            let tcp = TcpStream::connect(addr).await.unwrap();
            tcp.set_nodelay(true).unwrap();
            let stream: Stream = Box::new(tcp);
            Self {
                stream: BufReader::new(stream),
                replies,
            }
        }
        /// The next whole reply, its lines joined; empty once the server has closed.
        pub async fn reply(&mut self) -> String {
            let mut reply = String::new();
            loop {
                let mut line = String::new();
                let read = self.stream.read_line(&mut line).await;
                if !matches!(read, Ok(1..)) {
                    assert_eq!(reply, "");
                    return reply;
                }
                let line = line.strip_suffix("\r\n").unwrap();
                reply.push_str(line);
                if line.as_bytes().get(3) != Some(&b'-') {
                    break;
                }
                reply.push('\n');
            }
            self.replies.lock().unwrap().push(reply.clone());
            reply
        }
        /// Fails silently: the reply, or its absence, says what happened.
        pub async fn send(&mut self, bytes: &[u8]) {
            self.stream.write_all(bytes).await.ok();
            self.stream.flush().await.ok();
        }
        pub async fn say(&mut self, line: &str) -> String {
            self.send(format!("{line}\r\n").as_bytes()).await;
            self.reply().await
        }
        async fn hello(&mut self) {
            assert_eq!(self.reply().await, GREETING);
            assert!(self.say("EHLO c.example.org").await.starts_with("250"));
        }
        /// MAIL and RCPT; the first reply that isn't 250.
        pub async fn envelope(&mut self, to: &[&str]) -> Result<(), String> {
            let mut lines = vec!["MAIL FROM:<s@example.org>".to_owned()];
            lines.extend(to.iter().map(|to| format!("RCPT TO:<{to}>")));
            for line in lines {
                let reply = self.say(&line).await;
                if !reply.starts_with("250") {
                    return Err(reply);
                }
            }
            Ok(())
        }
        /// DATA, until the 354.
        pub async fn begin(&mut self) {
            assert!(self.say("DATA").await.starts_with("354"));
        }
        pub async fn data(&mut self, body: &[u8]) -> String {
            let reply = self.say("DATA").await;
            if !reply.starts_with("354") {
                return reply;
            }
            self.send(&stuffed(body)).await;
            self.reply().await
        }
        async fn handshake(self, lab: &Lab) -> Self {
            let mut roots = RootCertStore::empty();
            roots.add(lab.cert.clone()).unwrap();
            let config = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let tls = TlsConnector::from(Arc::new(config))
                .connect(
                    "mx.example.net".try_into().unwrap(),
                    self.stream.into_inner(),
                )
                .await
                .unwrap();
            let stream: Stream = Box::new(tls);
            Self {
                stream: BufReader::new(stream),
                replies: self.replies,
            }
        }
    }
    /// The status of a health endpoint's answer.
    pub async fn health(addr: SocketAddr) -> String {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"GET /health HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        tcp.read_to_string(&mut answer).await.unwrap();
        answer[9..12].to_owned()
    }
    /// Waits for a health endpoint to say so.
    pub async fn healthy(addr: SocketAddr, status: &str) {
        while health(addr).await != status {
            sleep(Duration::from_millis(50)).await;
        }
    }
    /// The answer a record names.
    pub fn answer_of(stage: &str, code: u16, reason: &str) -> Answer {
        Answer {
            stage: *Stage::ALL.iter().find(|s| s.as_str() == stage).unwrap(),
            code,
            reason: *Reason::ALL.iter().find(|r| r.as_str() == reason).unwrap(),
        }
    }
    pub fn accepted(reply: &str) -> Option<&str> {
        reply.strip_prefix("250 2.0.0 Ok: ")
    }
    /// A message as it goes over the wire, with its end.
    pub fn stuffed(body: &[u8]) -> Vec<u8> {
        let mut wire = vec![];
        let mut line_start = true;
        for (i, &b) in body.iter().enumerate() {
            if line_start && b == b'.' {
                wire.push(b'.');
            }
            wire.push(b);
            line_start = b == b'\n' && i > 0 && body[i - 1] == b'\r';
        }
        assert!(line_start, "a message ends with a whole line");
        wire.extend_from_slice(b".\r\n");
        wire
    }
    /// A stored object without its Received field, which is three lines.
    pub fn sent(object: &[u8]) -> &[u8] {
        let mut rest = object;
        assert!(rest.starts_with(b"Received: from "));
        for _ in 0..3 {
            let end = rest.windows(2).position(|w| w == b"\r\n").unwrap();
            rest = &rest[end + 2..];
        }
        rest
    }
    /// Moves the clock to that moment, however long getting here really took.
    pub async fn pass_to(at: Instant) {
        pass(at.saturating_duration_since(Instant::now())).await;
    }
    pub async fn pass(time: Duration) {
        tokio::time::pause();
        tokio::time::advance(time).await;
        tokio::time::resume();
    }

    #[tokio::test]
    async fn a_message_is_stored_recorded_and_answered() {
        let lab = Lab::start().await;
        let mut client = lab.connect().await;
        assert_eq!(client.reply().await, GREETING);
        assert_eq!(
            client.say("EHLO c.example.org").await,
            "250-mx.example.net\n250-PIPELINING\n250-SIZE 41942016\n250-8BITMIME\n250 ENHANCEDSTATUSCODES"
        );
        assert_eq!(client.envelope(&[TO]).await, Ok(()));
        let reply = client.data(BODY).await;
        let commit = lab.arrived(&reply, BODY);
        assert_eq!(commit["mailFrom"], "s@example.org");
        assert_eq!(commit["helo"], "c.example.org");
        assert_eq!(commit["peer"], "127.0.0.1");
        assert_eq!(commit["tls"], false);
        assert_eq!(
            commit["headers"],
            json!({"from":["Sender <s@example.org>"],"subject":"Hello","messageId":"<x@example.org>"})
        );
        assert_eq!(
            commit["verdicts"],
            json!({"spf":"PROCESSING_FAILED","dkim":"PROCESSING_FAILED","dmarc":"PROCESSING_FAILED","spam":"PASS","virus":"PASS"})
        );
        let checked = (
            "127.0.0.1".parse().unwrap(),
            "c.example.org".to_owned(),
            "s@example.org".to_owned(),
        );
        assert_eq!(lab.checks.last(), Some(checked));
        let object = lab.store.object(accepted(&reply).unwrap()).unwrap();
        let line = String::from_utf8_lossy(&object.bytes);
        let start =
            "Received: from c.example.org ([127.0.0.1])\r\n\tby mx.example.net with ESMTP id mx-";
        assert!(line.starts_with(start));
        // The connection takes another message.
        assert_eq!(client.envelope(&[TO]).await, Ok(()));
        let reply = client.data(b"\r\n").await;
        lab.arrived(&reply, b"\r\n");
        assert_eq!(client.say("QUIT").await, "221 2.0.0 Bye");
        assert_eq!(client.reply().await, "");
        assert_eq!((lab.store.objects(), lab.api.commits().len()), (2, 2));
        // Nothing is held once a message has been answered.
        assert_eq!(lab.server.scans.available_permits(), 32);
        assert_eq!(lab.server.spool.available_permits(), 1 << 30);
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_failing_api_at_rcpt_is_answered_451() {
        for fault in [Fault::Status(500), Fault::Close, Fault::Hang] {
            let lab = Lab::start().await;
            lab.api.host.always(fault);
            assert_eq!(fast(lab.deliver(BODY)).await, LOOKUP_LATER);
            assert_eq!((lab.store.objects(), lab.api.commit.calls()), (0, 0));
            lab.api.host.always(Fault::None);
            lab.delivers().await;
            // A host that is remembered needs no lookup.
            lab.api.host.always(Fault::Status(500));
            lab.delivers().await;
            assert_eq!(lab.store.objects(), 2);
            lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn an_api_or_its_database_failing_at_commit_is_answered_451_and_then_421() {
        for fault in [
            Fault::Status(500),
            Fault::Status(503),
            Fault::Close,
            Fault::Hang,
        ] {
            let lab = Lab::start().await;
            lab.delivers().await;
            lab.healthy("200").await;
            lab.api.host.always(fault.clone());
            lab.api.commit.always(fault.clone());
            let start = Instant::now();
            assert_eq!(fast(lab.deliver(BODY)).await, LATER);
            let took = start.elapsed();
            assert!(took < Duration::from_secs(18), "{fault:?} {took:?}");
            assert_eq!((lab.store.objects(), lab.api.commits().len()), (2, 1));
            assert!(lab.server.ready.ready());
            // After 30 seconds of failures only.
            let mut tries = 0;
            while lab.server.ready.ready() {
                assert_eq!(fast(lab.deliver(BODY)).await, LATER);
                tries += 1;
                // Each is given up on after 10 to 13 seconds.
                assert!(tries < 4);
            }
            assert!(start.elapsed() >= Duration::from_secs(30));
            fast(lab.healthy("503")).await;
            let mut client = lab.connect().await;
            assert_eq!(client.reply().await, REFUSED);
            assert_eq!(client.reply().await, "");
            assert_eq!(lab.api.commits().len(), 1);
            // The API works again, and the probe notices.
            lab.api.host.always(Fault::None);
            lab.api.commit.always(Fault::None);
            fast(lab.healthy("200")).await;
            lab.delivers().await;
            assert_eq!(lab.api.commits().len(), 2);
            lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn an_object_names_its_own_commit() {
        let lab = Lab::start().await;
        let reply = lab.deliver(BODY).await;
        lab.arrived(&reply, BODY);
        let object = lab.store.object(accepted(&reply).unwrap()).unwrap();
        let body = &lab.api.commit.bodies()[0];
        assert_eq!(object.commit, hex::encode(Sha256::digest(body)));
        // A commit the object doesn't name isn't recorded, and the sender keeps the message.
        lab.store.put.script([Fault::WrongCommit]);
        assert_eq!(lab.deliver(BODY).await, LATER);
        assert_eq!((lab.store.objects(), lab.api.commits().len()), (2, 1));
        lab.delivers().await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_message_is_written_once() {
        let lab = Lab::start().await;
        // The first write landed but its answer was lost; the second finds it there.
        lab.store.put.script([Fault::ApplyThenClose]);
        lab.delivers().await;
        assert_eq!((lab.store.put.calls(), lab.store.objects()), (2, 1));
        assert_eq!(lab.api.commits().len(), 1);
        // A key that is taken on the first write, or after a write the store refused, isn't ours.
        for faults in [
            vec![Fault::Status(412)],
            vec![Fault::Status(500), Fault::Status(412)],
        ] {
            let commits = lab.api.commit.calls();
            lab.store.put.script(faults);
            assert_eq!(lab.deliver(BODY).await, LATER);
            assert_eq!(lab.api.commit.calls(), commits);
        }
        lab.delivers().await;
        assert_eq!((lab.store.objects(), lab.api.commits().len()), (2, 2));
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_failing_store_is_tried_twice_and_then_answered_451() {
        let lab = Lab::start().await;
        lab.store.put.script([Fault::Status(500)]);
        lab.delivers().await;
        assert_eq!(lab.store.put.calls(), 2);
        for fault in [Fault::Status(503), Fault::Close, Fault::Hang] {
            let commits = lab.api.commit.calls();
            lab.store.put.script([fault.clone(), fault]);
            assert_eq!(fast(lab.deliver(BODY)).await, LATER);
            // Nothing was committed.
            assert_eq!(lab.api.commit.calls(), commits);
            lab.delivers().await;
        }
        assert_eq!((lab.store.objects(), lab.api.commits().len()), (4, 4));
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_slow_scan_is_recorded_as_not_processed() {
        let lab = Lab::start().await;
        lab.checks.script([Scan::Delay(Duration::from_secs(60))]);
        let start = Instant::now();
        let reply = fast(lab.deliver(BODY)).await;
        let took = start.elapsed();
        assert!(took >= Duration::from_secs(15) && took < Duration::from_secs(17));
        let commit = lab.arrived(&reply, BODY);
        assert_eq!(commit["verdicts"]["spam"], "PROCESSING_FAILED");
        assert_eq!(commit["verdicts"]["virus"], "PROCESSING_FAILED");
        assert!(lab.server.ready.ready());
        let found = Scan::Found(Verdict::Gray, Verdict::Fail);
        lab.checks.script([found]);
        let reply = lab.deliver(BODY).await;
        let commit = lab.arrived(&reply, BODY);
        assert_eq!(commit["verdicts"]["spam"], "GRAY");
        assert_eq!(commit["verdicts"]["virus"], "FAIL");
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_scan_that_is_cut_off_does_not_hide_ones_that_fail() {
        let lab = Lab::start().await;
        lab.checks.always(Scan::Unavailable);
        assert_eq!(lab.deliver(BODY).await, LATER);
        pass(Duration::from_secs(25)).await;
        assert_eq!(lab.deliver(BODY).await, LATER);
        lab.checks.script([Scan::Delay(Duration::from_secs(60))]);
        let reply = fast(lab.deliver(BODY)).await;
        let commit = lab.arrived(&reply, BODY);
        assert_eq!(commit["verdicts"]["virus"], "PROCESSING_FAILED");
        assert!(lab.server.ready.ready());
        assert_eq!(lab.deliver(BODY).await, LATER);
        assert!(!lab.server.ready.ready());
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn checks_that_do_not_work_are_answered_451_and_then_421() {
        let lab = Lab::start().await;
        lab.checks.always(Scan::Unavailable);
        assert_eq!(lab.deliver(BODY).await, LATER);
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        assert!(lab.server.ready.ready());
        pass(Duration::from_secs(30)).await;
        assert_eq!(lab.deliver(BODY).await, LATER);
        fast(lab.healthy("503")).await;
        assert_eq!(lab.connect().await.reply().await, REFUSED);
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        lab.checks.always(Scan::Pass);
        fast(lab.healthy("200")).await;
        lab.delivers().await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_whole_message_waits_ten_seconds_for_a_slot() {
        for (check, waits) in [(60, false), (5, true)] {
            let lab = Lab::with(Settings {
                scans: 1,
                ..Settings::default()
            })
            .await;
            lab.checks.script([Scan::Delay(Duration::from_secs(check))]);
            let (mut first, mut second) = (lab.open().await, lab.open().await);
            first.envelope(&[TO]).await.unwrap();
            second.envelope(&[TO]).await.unwrap();
            first.begin().await;
            first.send(&stuffed(BODY)).await;
            until(|| lab.server.scans.available_permits() == 0).await;
            // DATA is taken all the same; it is the end of it that waits.
            second.begin().await;
            let start = Instant::now();
            let waiting = async {
                second.send(&stuffed(BODY)).await;
                (second.reply().await, start.elapsed())
            };
            let (reply, (waited, took)) =
                fast(async { tokio::join!(first.reply(), waiting) }).await;
            lab.arrived(&reply, BODY);
            if waits {
                lab.arrived(&waited, BODY);
                assert!(took < SLOT, "{took:?}");
            } else {
                assert_eq!(waited, LATER);
                assert!(took >= SLOT && took < SLOT + Duration::from_secs(1));
                // Its record has the whole wait, and the reply's own time apart from it.
                let messages = lab.recorded("MX_MESSAGE", 2).await;
                let late = messages.iter().find(|m| m["reply_code"] == 451).unwrap();
                assert!(late["slot_ms"].as_u64().unwrap() >= 10_000, "{late}");
                assert!(late["reply_ms"].as_u64().unwrap() < 1_000, "{late}");
                assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (1, 1));
                lab.delivers().await;
            }
            assert_eq!((lab.store.objects(), lab.api.commits().len()), (2, 2));
            assert_eq!(lab.server.scans.available_permits(), 1);
            lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn one_address_with_slow_uploads_leaves_room_for_another() {
        let lab = Lab::with(Settings {
            scans: 1,
            ..Settings::default()
        })
        .await;
        let mut slow = vec![];
        for _ in 0..UPLOADS {
            let mut client = lab.open().await;
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            client.send(b"Subject: x\r\n").await;
            slow.push(client);
        }
        let busy = "452 4.3.1 Busy, try again later";
        let mut ninth = lab.open().await;
        ninth.envelope(&[TO]).await.unwrap();
        assert_eq!(ninth.say("DATA").await, busy);
        // It waits for none of them: the clock stands still.
        let clock = still();
        let reply = within(async {
            let mut other = lab.connect_from("192.0.2.2").await;
            other.hello().await;
            other.envelope(&[TO]).await.unwrap();
            other.data(BODY).await
        });
        let commit = lab.arrived(&reply.await, BODY);
        assert_eq!(commit["peer"], "192.0.2.2");
        drop(clock);
        // A message that ends, or whose client goes away, makes room again.
        let first = &mut slow[0];
        first.send(b".\r\n").await;
        let reply = first.reply().await;
        lab.arrived(&reply, b"Subject: x\r\n");
        ninth.begin().await;
        let mut tenth = lab.open().await;
        tenth.envelope(&[TO]).await.unwrap();
        assert_eq!(tenth.say("DATA").await, busy);
        drop(slow);
        let uploading = || {
            lab.server
                .uploads
                .open
                .lock()
                .unwrap()
                .values()
                .sum::<u32>()
        };
        until(|| uploading() == 1).await;
        let reply = tenth.data(BODY).await;
        lab.arrived(&reply, BODY);
        ninth.send(&stuffed(BODY)).await;
        let reply = ninth.reply().await;
        lab.arrived(&reply, BODY);
        assert!(lab.server.uploads.open.lock().unwrap().is_empty());
        assert_eq!((lab.store.objects(), lab.api.commits().len()), (4, 4));
        lab.holds(&[]);
    }
    /// No check slot is held, nor any share of them.
    fn slots_free(lab: &Lab) -> bool {
        let shares = &lab.server.slots;
        let free = |held: &Mutex<HashMap<IpAddr, Weak<Semaphore>>>| {
            held.lock()
                .unwrap()
                .values()
                .all(|share| share.strong_count() == 0)
        };
        lab.server.scans.available_permits() == 32
            && free(&shares.addresses)
            && free(&shares.networks)
    }
    #[tokio::test]
    async fn one_address_holds_at_most_four_check_slots() {
        let lab = Lab::start().await;
        lab.checks
            .script([Scan::Delay(Duration::from_secs(5)); SLOTS_PER_ADDRESS]);
        let clock = still();
        let mut checking = vec![];
        for _ in 0..UPLOADS {
            let mut client = lab.open().await;
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            client.send(&stuffed(BODY)).await;
            checking.push(client);
        }
        until(|| lab.server.scans.available_permits() == 32 - SLOTS_PER_ADDRESS).await;
        really(Duration::from_millis(100)).await;
        assert_eq!(lab.server.scans.available_permits(), 32 - SLOTS_PER_ADDRESS);
        // Its messages in progress are still eight, so a ninth isn't begun.
        let mut ninth = lab.open().await;
        ninth.envelope(&[TO]).await.unwrap();
        assert_eq!(ninth.say("DATA").await, "452 4.3.1 Busy, try again later");
        // Another address is checked at once, also one of the same network: the address's queued messages wait on its
        // own share before they take any of the network's.
        for other in ["192.0.2.2", "127.0.0.9"] {
            // It waits for none of the checks: the clock stands still.
            let reply = within(async {
                let mut other = lab.connect_from(other).await;
                other.hello().await;
                other.envelope(&[TO]).await.unwrap();
                other.data(BODY).await
            });
            lab.arrived(&reply.await, BODY);
        }
        drop(clock);
        // The rest of the first address's messages wait their turn, within the ten seconds.
        for mut client in checking {
            let reply = fast(client.reply()).await;
            lab.arrived(&reply, BODY);
        }
        let reply = ninth.data(BODY).await;
        lab.arrived(&reply, BODY);
        assert!(lab.server.uploads.open.lock().unwrap().is_empty());
        until(|| slots_free(&lab)).await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn one_network_holds_at_most_a_quarter_of_the_check_slots() {
        let lab = Lab::start().await;
        // Longer than the wait for a slot: the messages that don't get one in time are answered 451.
        lab.checks.script([Scan::Delay(Duration::from_secs(12)); 8]);
        let clock = still();
        let mut checking = vec![];
        for i in 1..=8 {
            for _ in 0..2 {
                let mut client = lab.connect_from(&format!("203.0.113.{i}")).await;
                client.hello().await;
                client.envelope(&[TO]).await.unwrap();
                client.begin().await;
                client.send(&stuffed(BODY)).await;
                checking.push(client);
            }
        }
        until(|| lab.server.scans.available_permits() == 24).await;
        really(Duration::from_millis(100)).await;
        assert_eq!(lab.server.scans.available_permits(), 24);
        // A sender in another network is checked at once: the clock stands still.
        let reply = within(async {
            let mut other = lab.connect_from("198.51.100.1").await;
            other.hello().await;
            other.envelope(&[TO]).await.unwrap();
            other.data(BODY).await
        });
        lab.arrived(&reply.await, BODY);
        drop(clock);
        let replies = fast(futures_util::future::join_all(
            checking.iter_mut().map(|client| client.reply()),
        ))
        .await;
        let (done, waited): (Vec<_>, Vec<_>) = replies.iter().partition(|r| accepted(r).is_some());
        assert_eq!((done.len(), waited.len()), (8, 8));
        assert!(waited.iter().all(|reply| *reply == LATER), "{waited:?}");
        // Each record says which share it waited for.
        let messages = lab.recorded("MX_MESSAGE", 17).await;
        let reasons: Vec<_> = messages
            .iter()
            .map(|m| m["reason"].as_str().unwrap())
            .collect();
        let waited = reasons.iter().filter(|r| r.starts_with("check_slot"));
        assert_eq!(waited.collect::<Vec<_>>(), [&"check_slot_net"; 8]);
        for reply in done {
            lab.arrived(reply, BODY);
        }
        until(|| slots_free(&lab)).await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_message_without_a_slot_says_which_share_it_waited_for() {
        for (scans, shares, other, reason) in [
            // Its address's one slot is held by its first message.
            (4, (1, 4), None, "check_slot_ip"),
            // The host's one slot is held by another network.
            (1, (4, 4), Some("198.51.100.1"), "check_slot_global"),
        ] {
            let lab = Lab::with(Settings {
                scans,
                slot_shares: Some(shares),
                ..Settings::default()
            })
            .await;
            lab.checks.script([Scan::Delay(Duration::from_secs(12))]);
            let mut first = lab.open().await;
            first.envelope(&[TO]).await.unwrap();
            first.begin().await;
            first.send(&stuffed(BODY)).await;
            until(|| lab.server.scans.available_permits() == scans - 1).await;
            let mut second = match other {
                Some(ip) => {
                    let mut client = lab.connect_from(ip).await;
                    client.hello().await;
                    client
                }
                None => lab.open().await,
            };
            second.envelope(&[TO]).await.unwrap();
            assert_eq!(fast(second.data(BODY)).await, LATER);
            lab.arrived(&fast(first.reply()).await, BODY);
            let messages = lab.recorded("MX_MESSAGE", 2).await;
            let reasons: Vec<_> = messages
                .iter()
                .map(|m| m["reason"].as_str().unwrap())
                .collect();
            assert!(reasons.contains(&reason), "{reasons:?}");
            lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn on_a_small_host_one_network_holds_all_but_one_check_slot() {
        // Four slots: a quarter would be one, a third of what one busy sender needs.
        let lab = Lab::with(Settings {
            scans: 4,
            ..Settings::default()
        })
        .await;
        lab.checks.script([Scan::Delay(Duration::from_secs(5)); 3]);
        let clock = still();
        let mut checking = vec![];
        for _ in 0..4 {
            let mut client = lab.open().await;
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            client.send(&stuffed(BODY)).await;
            checking.push(client);
        }
        until(|| lab.server.scans.available_permits() == 1).await;
        really(Duration::from_millis(100)).await;
        assert_eq!(lab.server.scans.available_permits(), 1);
        // Another network's message is checked at once in the slot that is left: the clock stands still.
        let reply = within(async {
            let mut other = lab.connect_from("198.51.100.1").await;
            other.hello().await;
            other.envelope(&[TO]).await.unwrap();
            other.data(BODY).await
        });
        lab.arrived(&reply.await, BODY);
        drop(clock);
        // The first network's fourth waits its turn, within the ten seconds.
        for mut client in checking {
            let reply = fast(client.reply()).await;
            lab.arrived(&reply, BODY);
        }
        until(|| lab.server.scans.available_permits() == 4).await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn check_slot_shares_are_given_back_when_sessions_end() {
        let lab = Lab::start().await;
        lab.checks.always(Scan::Delay(Duration::from_secs(60)));
        let mut clients = vec![];
        for _ in 0..6 {
            let mut client = lab.open().await;
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            client.send(&stuffed(BODY)).await;
            clients.push(client);
        }
        // Four hold a slot and two wait for the address's share.
        until(|| lab.server.scans.available_permits() == 32 - SLOTS_PER_ADDRESS).await;
        assert!(!slots_free(&lab));
        lab.task.abort();
        drop(clients);
        until(|| slots_free(&lab)).await;
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_large_message_holds_more_check_slots_with_slow_scans_quarantined() {
        // Twenty-one MiB weighs three slots there and one with slow scans deferred, as a small message does either way.
        let large = [&vec![b'x'; 21 << 20][..], b"\r\n"].concat();
        for (slow, body, holds) in [
            (SlowScans::Defer, &large[..], 1),
            (SlowScans::Quarantine, &large[..], 3),
            (SlowScans::Quarantine, BODY, 1),
        ] {
            let lab = Lab::start().await;
            lab.checks.set_slow_scans(slow);
            lab.checks.script([Scan::Delay(Duration::from_secs(5))]);
            let clock = still();
            let mut client = lab.open().await;
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            client.send(&stuffed(body)).await;
            until(|| lab.server.scans.available_permits() == 32 - holds).await;
            really(Duration::from_millis(100)).await;
            assert_eq!(lab.server.scans.available_permits(), 32 - holds);
            drop(clock);
            let reply = fast(client.reply()).await;
            lab.arrived(&reply, body);
            until(|| slots_free(&lab)).await;
            lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn a_large_message_holds_all_its_slots_but_its_network_share() {
        let large = [&vec![b'x'; 21 << 20][..], b"\r\n"].concat();
        // A three-slot message takes three host slots. Each smaller share limits only its own tier.
        // A four-slot host defaults to three per address and network; also exercise a narrower network.
        for (shares, free, restored) in [(None, (0, 0), (3, 3)), (Some((4, 1)), (1, 0), (4, 1))] {
            let lab = Lab::with(Settings {
                scans: 4,
                slot_shares: shares,
                ..Settings::default()
            })
            .await;
            lab.checks.set_slow_scans(SlowScans::Quarantine);
            lab.checks.script([Scan::Delay(Duration::from_secs(5))]);
            let (address, network) = lab.server.slots.of("127.0.0.1".parse().unwrap());
            let clock = still();
            let mut client = lab.open().await;
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            client.send(&stuffed(&large)).await;
            until(|| lab.server.scans.available_permits() == 1).await;
            really(Duration::from_millis(100)).await;
            assert_eq!(lab.server.scans.available_permits(), 1);
            let remaining = (address.available_permits(), network.available_permits());
            assert_eq!(remaining, free, "while checking with {shares:?}");
            drop(clock);
            let reply = fast(client.reply()).await;
            lab.arrived(&reply, &large);
            until(|| lab.server.scans.available_permits() == 4).await;
            assert_eq!(
                (address.available_permits(), network.available_permits()),
                restored,
                "after checking with {shares:?}"
            );
            lab.holds(&[]);
        }
    }
    #[test]
    fn a_message_weighing_all_the_slots_leaves_one_of_them_free() {
        // Four check slots in all, of which its network may hold one: a message of all four takes the whole of the
        // network's share, and keeps one of all of them for another network.
        let (by_address, by_network, by_all) = held(4, 4, 1, 4);
        assert_eq!((by_address, by_network), (4, 1));
        let scans = Semaphore::new(4);
        let taken = scans.try_acquire_many(by_all).unwrap();
        assert_eq!(scans.available_permits(), 1);
        drop(taken);
        // Its network may hold all of them: then it takes all of them.
        assert_eq!(held(4, 4, 4, 4), (4, 4, 4));
        // Two in all are held whole, also where its network may hold more.
        assert_eq!(held(3, 4, 4, 2), (3, 3, 2));
    }
    #[tokio::test]
    async fn a_large_message_holds_no_more_slots_than_there_are() {
        let lab = Lab::with(Settings {
            scans: 2,
            slot_shares: Some((4, 4)),
            ..Settings::default()
        })
        .await;
        let large = [&vec![b'x'; 21 << 20][..], b"\r\n"].concat();
        lab.checks.set_slow_scans(SlowScans::Quarantine);
        lab.checks.script([Scan::Delay(Duration::from_secs(5))]);
        let clock = still();
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        client.send(&stuffed(&large)).await;
        // Its three slots weigh no more than the two there are.
        until(|| lab.server.scans.available_permits() == 0).await;
        really(Duration::from_millis(100)).await;
        assert_eq!(lab.server.scans.available_permits(), 0);
        drop(clock);
        let reply = fast(client.reply()).await;
        lab.arrived(&reply, &large);
        until(|| lab.server.scans.available_permits() == 2).await;
        assert_eq!(lab.server.scans.available_permits(), 2);
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_share_of_two_limits_its_own_slots_not_all_of_them() {
        // Its address's share of two holds two of its three slots there, not the three of all of them it weighs.
        let lab = Lab::with(Settings {
            slot_shares: Some((2, 4)),
            ..Settings::default()
        })
        .await;
        let large = [&vec![b'x'; 21 << 20][..], b"\r\n"].concat();
        lab.checks.set_slow_scans(SlowScans::Quarantine);
        lab.checks.script([Scan::Delay(Duration::from_secs(5))]);
        let (address, _) = lab.server.slots.of("127.0.0.1".parse().unwrap());
        let clock = still();
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        client.send(&stuffed(&large)).await;
        until(|| lab.server.scans.available_permits() == 32 - 3).await;
        really(Duration::from_millis(100)).await;
        assert_eq!(lab.server.scans.available_permits(), 32 - 3);
        assert_eq!(address.available_permits(), 0);
        drop((address, clock));
        let reply = fast(client.reply()).await;
        lab.arrived(&reply, &large);
        until(|| slots_free(&lab)).await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn one_network_holds_at_most_a_quarter_of_the_spool() {
        let (spool, quarter) = (4 << 20, 1 << 20);
        let lab = Lab::with(Settings {
            spool,
            ..Settings::default()
        })
        .await;
        let in_use = || spool - lab.server.spool.available_permits();
        // Five of these fit in a quarter, six don't.
        let part = [&vec![b'x'; (200 << 10) - 2][..], b"\r\n"].concat();
        let mut unfinished = vec![];
        for i in 1..=7 {
            let mut client = lab.connect_from(&format!("192.0.2.{i}")).await;
            client.hello().await;
            client.envelope(&[TO]).await.unwrap();
            let before = in_use();
            client.begin().await;
            let line = in_use() - before;
            client.send(&part).await;
            // Kept whole, or refused part of the way and let go.
            let fits = before + line + part.len() <= quarter;
            let after = if fits {
                before + line + part.len()
            } else {
                before
            };
            until(|| in_use() == after).await;
            unfinished.push((client, fits));
        }
        assert!(in_use() <= quarter && in_use() > quarter - part.len());
        // Another network isn't held up.
        let mut other = lab.connect_from("198.51.100.7").await;
        other.hello().await;
        other.envelope(&[TO]).await.unwrap();
        let reply = other.data(&part).await;
        lab.arrived(&reply, &part);
        let mut delivered = 0;
        for (mut client, fits) in unfinished {
            client.send(b".\r\n").await;
            let reply = client.reply().await;
            if fits {
                lab.arrived(&reply, &part);
                delivered += 1;
            } else {
                assert_eq!(reply, LATER);
            }
        }
        assert_eq!(delivered, 5);
        assert_eq!(in_use(), 0);
        assert!(lab.no_network_holds_anything());
        lab.holds(&[]);
        // A network with no room left is answered 452 at DATA.
        let lab = Lab::with(Settings {
            network: Some(50),
            ..Settings::default()
        })
        .await;
        assert_eq!(lab.deliver(BODY).await, "452 4.3.1 Busy, try again later");
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_full_spool_is_answered_452_before_the_message_or_451_after_it() {
        let lab = Lab::with(Settings {
            spool: 10_000,
            network: Some(10_000),
            ..Settings::default()
        })
        .await;
        let large = [&vec![b'x'; 20_000][..], b"\r\n"].concat();
        assert_eq!(lab.deliver(&large).await, LATER);
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        assert_eq!(lab.server.spool.available_permits(), 10_000);
        // One message that takes nearly all of it leaves no room for another's start.
        let mut first = lab.open().await;
        first.envelope(&[TO]).await.unwrap();
        first.begin().await;
        let part = [&vec![b'x'; 9_850][..], b"\r\n"].concat();
        first.send(&part).await;
        until(|| lab.server.spool.available_permits() < 100).await;
        assert_eq!(lab.deliver(BODY).await, "452 4.3.1 Busy, try again later");
        first.send(b".\r\n").await;
        let reply = first.reply().await;
        lab.arrived(&reply, &part);
        lab.delivers().await;
        assert_eq!(lab.server.spool.available_permits(), 10_000);
        until(|| lab.nothing_arriving()).await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_message_is_charged_for_its_memory_at_data_whatever_its_size_says() {
        let busy = "452 4.3.1 Busy, try again later";
        let lines = [
            "MAIL FROM:<s@example.org> SIZE=10".to_owned(),
            "MAIL FROM:<s@example.org>".to_owned(),
            format!("MAIL FROM:<s@example.org> SIZE={}", listen::LIMITS.max_size),
        ];
        for declared in lines {
            let lab = Lab::with(Settings {
                arriving: ARRIVING,
                ..Settings::default()
            })
            .await;
            let mut a = lab.open().await;
            assert!(a.say(&declared).await.starts_with("250"));
            assert!(a.say(&format!("RCPT TO:<{TO}>")).await.starts_with("250"));
            a.begin().await;
            // Charged at its DATA, before any of it arrives, whatever it said its size was.
            assert_eq!(lab.server.arriving.available_permits(), 0);
            let mut b = lab.open().await;
            b.envelope(&[TO]).await.unwrap();
            assert_eq!(b.say("DATA").await, busy);
            // Far more than it said, and it makes no difference.
            let body = [&vec![b'x'; 200 << 10][..], b"\r\n"].concat();
            a.send(&stuffed(&body)).await;
            lab.arrived(&a.reply().await, &body);
            until(|| lab.nothing_arriving()).await;
            lab.arrived(&b.data(&body).await, &body);
            drop((a, b));
            let sessions = lab.recorded("MX_SESSION", 2).await;
            let refused = sessions
                .iter()
                .find(|s| s["refusals"] == json!(["arriving_bytes_global"]))
                .unwrap();
            assert_eq!(
                refused["reply_counts"]["data/452:arriving_bytes_global:written"],
                1
            );
            lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn the_memory_of_a_message_is_given_back_once_it_has_arrived() {
        let lab = Lab::with(Settings {
            arriving: ARRIVING,
            ..Settings::default()
        })
        .await;
        lab.checks.script([Scan::Delay(Duration::from_secs(5))]);
        let mut a = lab.open().await;
        a.envelope(&[TO]).await.unwrap();
        a.begin().await;
        let slot = lab.server.scans.try_acquire_many(32).unwrap();
        let (address, _) = lab.server.slots.of("127.0.0.1".parse().unwrap());
        let free = address.available_permits();
        a.send(&stuffed(BODY)).await;
        until(|| address.available_permits() < free).await;
        assert_eq!(
            lab.server.arriving.available_permits(),
            0,
            "the queued header is still held"
        );
        drop(slot);
        // With a checking slot its raw buffers are freed, even while checks are still running.
        until(|| lab.server.scans.available_permits() < 32).await;
        let mut b = lab.open().await;
        b.envelope(&[TO]).await.unwrap();
        b.begin().await;
        b.send(&stuffed(BODY)).await;
        lab.arrived(&b.reply().await, BODY);
        lab.arrived(&fast(a.reply()).await, BODY);
        until(|| lab.nothing_arriving()).await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_cancelled_spool_write_keeps_its_charge_until_its_buffer_is_dropped() {
        // Pause one ordinary file write after the blocking thread has taken its input.
        struct Writing {
            buffers: Arriving,
            entered: Arc<tokio::sync::Notify>,
            resume: std::sync::mpsc::Receiver<()>,
        }
        impl AsRef<[u8]> for Writing {
            fn as_ref(&self) -> &[u8] {
                self.entered.notify_one();
                self.resume.recv_timeout(Duration::from_secs(5)).unwrap();
                self.buffers.as_ref()
            }
        }
        let all = Arc::new(Semaphore::new(ARRIVING));
        let network = Arc::new(Semaphore::new(ARRIVING));
        let buffers = Arriving {
            body: b"Subject: delivered\r\n".to_vec(),
            head: vec![],
            _memory: share(&all, &network, ARRIVING, ARRIVING_FULL).unwrap(),
        };
        let mut spool = Spool::new("Received: fixture\r\n".to_owned())
            .await
            .unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let (resume, pause) = std::sync::mpsc::channel();
        let mut write = Box::pin(spool.append(Writing {
            buffers,
            entered: entered.clone(),
            resume: pause,
        }));
        tokio::select! {
            () = entered.notified() => {},
            _ = &mut write => panic!("write finished before it was resumed"),
        }
        drop(write);
        assert_eq!(all.available_permits(), 0);
        assert_eq!(network.available_permits(), 0);
        resume.send(()).unwrap();
        until(|| all.available_permits() == ARRIVING && network.available_permits() == ARRIVING)
            .await;
    }
    #[tokio::test]
    async fn one_network_holds_at_most_its_share_of_the_memory_for_arriving_mail() {
        let lab = Lab::with(Settings {
            arriving: 4 * ARRIVING,
            arriving_network: Some(ARRIVING),
            ..Settings::default()
        })
        .await;
        let busy = "452 4.3.1 Busy, try again later";
        // A message in progress from each network, and one more address of each is turned away.
        let mut begun = vec![];
        let mut refused = vec![];
        for (ours, other) in [
            ("192.0.2.1", "192.0.2.2"),
            ("2001:db8:1::1", "2001:db8:1:ffff::2"),
        ] {
            let mut client = lab.connect_from(ours).await;
            client.hello().await;
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            begun.push(client);
            let mut client = lab.connect_from(other).await;
            client.hello().await;
            client.envelope(&[TO]).await.unwrap();
            assert_eq!(client.say("DATA").await, busy);
            refused.push(client);
        }
        // Another network of each has room.
        for other in ["198.51.100.7", "2001:db8:2::1"] {
            let mut client = lab.connect_from(other).await;
            client.hello().await;
            client.envelope(&[TO]).await.unwrap();
            lab.arrived(&client.data(BODY).await, BODY);
        }
        // The ones that began finish, and then the refused ones are taken.
        for mut client in begun {
            client.send(&stuffed(BODY)).await;
            lab.arrived(&client.reply().await, BODY);
        }
        for mut client in refused {
            lab.arrived(&client.data(BODY).await, BODY);
        }
        let sessions = lab.recorded("MX_SESSION", 6).await;
        let turned_away: Vec<_> = sessions
            .iter()
            .filter(|s| s["refusals"] == json!(["arriving_bytes_net"]))
            .collect();
        assert_eq!(turned_away.len(), 2);
        for session in turned_away {
            assert_eq!(
                session["reply_counts"]["data/452:arriving_bytes_net:written"],
                1
            );
        }
        until(|| lab.nothing_arriving() && lab.no_network_holds_anything()).await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_commit_whose_answer_was_lost_is_repeated_and_applied_once() {
        let lab = Lab::start().await;
        lab.api.commit.script([Fault::ApplyThenClose]);
        lab.delivers().await;
        assert_eq!(lab.api.commit.calls(), 2);
        assert_eq!((lab.store.objects(), lab.api.commits().len()), (1, 1));
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_sender_that_never_reads_the_250_delivers_again() {
        let lab = Lab::start().await;
        lab.api
            .commit
            .script([Fault::Delay(Duration::from_millis(50))]);
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        client.send(&stuffed(BODY)).await;
        drop(client);
        until(|| lab.api.commits().len() == 1).await;
        lab.delivers().await;
        let commits = lab.api.commits();
        assert_eq!((lab.store.objects(), commits.len()), (2, 2));
        let digests: HashSet<_> = commits.values().map(|c| c["bodySha256"].as_str()).collect();
        assert_eq!(digests.len(), 1);
        assert!(commits.keys().all(|id| lab.store.object(id).is_some()));
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_stopping_server_finishes_the_messages_it_has_begun() {
        let lab = Lab::start().await;
        let (mut idle, mut half) = (lab.open().await, lab.open().await);
        half.envelope(&[TO]).await.unwrap();
        let mut sending = lab.open().await;
        sending.envelope(&[TO]).await.unwrap();
        sending.begin().await;
        sending.send(b"Subject: x\r\n").await;
        let mut committing = lab.open().await;
        committing.envelope(&[TO]).await.unwrap();
        committing.begin().await;
        lab.api
            .commit
            .script([Fault::Delay(Duration::from_millis(300))]);
        committing.send(&stuffed(BODY)).await;
        until(|| lab.api.commit.calls() == 1).await;
        lab.stop.send_replace(true);
        for client in [&mut idle, &mut half] {
            assert_eq!(client.reply().await, REFUSED);
            assert_eq!(client.reply().await, "");
        }
        lab.healthy("503").await;
        // No connection is taken any more. Its port is free, so another test may have bound it: a connection that
        // succeeds must not be one of this server's.
        let slots = Arc::strong_count(&lab.server.connections);
        if let Ok(other) = TcpStream::connect(lab.addr).await {
            sleep(Duration::from_millis(100)).await;
            assert_eq!(Arc::strong_count(&lab.server.connections), slots);
            drop(other);
        }
        let reply = committing.reply().await;
        lab.arrived(&reply, BODY);
        // A command sent along with the end of the message is not begun any more.
        sending
            .send(b"\r\nhi\r\n.\r\nMAIL FROM:<s@example.org>\r\n")
            .await;
        let reply = sending.reply().await;
        lab.arrived(&reply, b"Subject: x\r\n\r\nhi\r\n");
        for mut client in [sending, committing] {
            assert_eq!(client.reply().await, REFUSED);
            assert_eq!(client.reply().await, "");
        }
        assert_eq!((lab.store.objects(), lab.api.commits().len()), (2, 2));
        lab.holds(&[]);
        lab.task.await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn a_message_still_arriving_at_the_end_of_the_drain_is_closed_without_a_reply() {
        let lab = Lab::start().await;
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        client.send(b"Subject: x\r\n").await;
        until(|| lab.server.spool.available_permits() < (1 << 30) - 100).await;
        lab.stop.send_replace(true);
        lab.healthy("503").await;
        pass(Duration::from_secs(99)).await;
        client.send(b"still here\r\n").await;
        sleep(Duration::from_millis(50)).await;
        assert!(!lab.task.is_finished());
        pass(Duration::from_secs(2)).await;
        assert_eq!(client.reply().await, "");
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        until(|| lab.nothing_arriving()).await;
        lab.holds(&[]);
        // Both records say the drain's end cut them off.
        let message = &lab.recorded("MX_MESSAGE", 1).await[0];
        let session = &lab.recorded("MX_SESSION", 1).await[0];
        assert_eq!(
            (&message["close_reason"], &message["write_state"]),
            (&json!("drain_cutoff"), &json!("none"))
        );
        assert_eq!(session["close_reason"], "drain_cutoff");
        lab.task.await.unwrap().unwrap();
        Lab::start().await.delivers().await;
    }
    #[tokio::test]
    async fn a_message_that_cannot_be_recorded_before_the_drain_ends_is_answered_451() {
        let lab = Lab::start().await;
        let (puts, commits) = (lab.store.put.calls(), lab.api.commit.calls());
        let (mut slow, mut late) = (lab.open().await, lab.open().await);
        for client in [&mut slow, &mut late] {
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            client.send(b"Subject: x\r\n").await;
        }
        until(|| lab.server.spool.available_permits() < (1 << 30) - 200).await;
        let stopped = Instant::now();
        lab.stop.send_replace(true);
        lab.healthy("503").await;
        // Stored 15.5 seconds before the end, its commit fails at once again and again, and a try that needs seven seconds
        // comes too late: answered, not cut off, before a try that would hang into the end begins.
        pass_to(stopped + Duration::from_millis(84_500)).await;
        lab.api.commit.script(vec![Fault::Status(503); 12]);
        lab.api.commit.always(Fault::Hang);
        slow.send(b"\r\nhi\r\n.\r\n").await;
        assert_eq!(fast(slow.reply()).await, LATER);
        let calls = lab.api.commit.calls() - commits;
        assert!((1..=12).contains(&calls), "{calls}");
        assert_eq!(lab.store.put.calls(), puts + 1);
        // Too late to be stored and recorded: answered at once, nothing stored.
        late.send(b"\r\nhi\r\n.\r\n").await;
        assert_eq!(late.reply().await, LATER);
        let now = (lab.store.put.calls(), lab.api.commit.calls());
        assert_eq!(now, (puts + 1, commits + calls));
        for mut client in [slow, late] {
            assert_eq!(client.reply().await, REFUSED);
            assert_eq!(client.reply().await, "");
        }
        assert!(lab.api.commits().is_empty());
        lab.holds(&[]);
        // Each says why: the first after its tries, the second without one.
        let records = lab.recorded("MX_MESSAGE", 2).await;
        let said: Vec<_> = records
            .iter()
            .map(|r| (r["reason"].clone(), r["commit_tries"].clone()))
            .collect();
        assert_eq!(
            said,
            [
                (json!("drain_budget"), json!(calls)),
                (json!("drain_budget"), json!(0))
            ]
        );
        lab.task.await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn a_stored_message_without_time_for_a_commit_has_no_commit_state() {
        let output = Log::default();
        let sink = Sink::start(32, 4, output.clone());
        let lab = Lab::with(Settings {
            sink: Some(sink),
            ..Settings::default()
        })
        .await;
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        let clock = still();
        lab.store.put.script([Fault::Delay(Duration::from_secs(1))]);
        client.send(b"Subject: test\r\n\r\nhello\r\n.\r\n").await;
        until(|| lab.store.put.calls() == 1).await;
        // The store has started; the API now has less time than its first try needs.
        lab.server
            .api
            .stop_by(Instant::now() + Duration::from_secs(3));
        drop(clock);
        assert_eq!(fast(client.reply()).await, LATER);
        lab.recorded("MX_MESSAGE", 1).await;
        assert!(lab.server.records.flush(Duration::from_secs(1)).await);
        let text = output.text();
        let (line, record) = text
            .lines()
            .map(|line| (line, serde_json::from_str::<Value>(line).unwrap()))
            .find(|(_, record)| record["code"] == "MX_MESSAGE")
            .unwrap();
        println!("zero-attempt record: {line}");
        assert_eq!(record["reason"], "drain_budget");
        assert_eq!(record["store_state"], "stored");
        assert_eq!(record["commit_tries"], 0);
        assert_eq!(lab.api.commit.calls(), 0);
        assert_eq!(record.get("commit_state"), Some(&Value::Null));
    }
    #[tokio::test]
    async fn a_message_whose_checks_would_end_too_late_for_the_drain_is_answered_451_unstored() {
        let lab = Lab::start().await;
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        client.send(b"Subject: x\r\n").await;
        until(|| lab.server.spool.available_permits() < (1 << 30) - 100).await;
        let stopped = Instant::now();
        lab.stop.send_replace(true);
        lab.healthy("503").await;
        // Its checks begin half a second before the last moment it could still be stored and recorded, and would take
        // their whole 15 seconds, past the end of the drain.
        pass_to(stopped + Duration::from_millis(85_500)).await;
        lab.checks.script([Scan::Delay(Duration::from_secs(20))]);
        // The clock stands still until its checks have begun.
        let clock = still();
        client.send(b"\r\nhi\r\n.\r\n").await;
        until(|| lab.server.scans.available_permits() < 32).await;
        drop(clock);
        assert_eq!(fast(client.reply()).await, LATER);
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        assert_eq!(client.reply().await, REFUSED);
        assert_eq!(client.reply().await, "");
        lab.holds(&[]);
        lab.task.await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn a_message_whose_question_to_the_api_ends_too_late_for_the_drain_is_answered_451_unstored()
     {
        let lab = Lab::start().await;
        lab.api.ask(HOST);
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        client.send(b"Subject: x\r\n").await;
        until(|| lab.server.spool.available_permits() < (1 << 30) - 100).await;
        let stopped = Instant::now();
        lab.stop.send_replace(true);
        lab.healthy("503").await;
        // Checked a second before the last moment it could still be stored; the API takes 1.5 seconds to say whether it
        // drops the message (it doesn't).
        pass_to(stopped + Duration::from_secs(85)).await;
        lab.api
            .drops
            .script([Fault::Delay(Duration::from_millis(1_500))]);
        let clock = still();
        client.send(b"\r\nhi\r\n.\r\n").await;
        until(|| lab.api.drops.calls() == 1).await;
        drop(clock);
        assert_eq!(fast(client.reply()).await, LATER);
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        assert_eq!(client.reply().await, REFUSED);
        lab.holds(&[]);
        lab.task.await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn a_message_waiting_for_a_check_slot_in_the_drain_is_answered_451_in_time() {
        let lab = Lab::start().await;
        let puts = lab.store.put.calls();
        let (mut early, mut late) = (lab.open().await, lab.open().await);
        for client in [&mut early, &mut late] {
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            client.send(b"Subject: x\r\n").await;
        }
        until(|| lab.server.spool.available_permits() < (1 << 30) - 200).await;
        // Every check slot is taken.
        let _taken = lab
            .server
            .scans
            .clone()
            .acquire_many_owned(32)
            .await
            .unwrap();
        let stopped = Instant::now();
        lab.stop.send_replace(true);
        lab.healthy("503").await;
        // Ends 2 seconds before the last moment it could be stored: waits for a slot that long, not its usual 10.
        pass_to(stopped + Duration::from_secs(84)).await;
        let start = Instant::now();
        early.send(b"\r\nhi\r\n.\r\n").await;
        assert_eq!(fast(early.reply()).await, LATER);
        let waited = start.elapsed();
        assert!(
            waited >= Duration::from_secs(2) && waited < Duration::from_secs(3),
            "{waited:?}"
        );
        // Ends 5 seconds before the drain does: answered at once, without a wait for a slot.
        pass_to(stopped + Duration::from_secs(95)).await;
        late.send(b"\r\nhi\r\n.\r\n").await;
        assert_eq!(late.reply().await, LATER);
        assert_eq!(lab.store.put.calls(), puts);
        for mut client in [early, late] {
            assert_eq!(client.reply().await, REFUSED);
        }
        let records = lab.recorded("MX_MESSAGE", 2).await;
        let reasons: Vec<_> = records.iter().map(|r| r["reason"].clone()).collect();
        assert_eq!(reasons, ["drain_budget"; 2]);
        lab.holds(&[]);
        lab.task.await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn a_session_killed_inside_a_message_leaves_nothing() {
        let lab = Lab::start().await;
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        client.send(b"Subject: x\r\n").await;
        until(|| lab.server.spool.available_permits() < (1 << 30) - 100).await;
        lab.task.abort();
        assert_eq!(client.reply().await, "");
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        // Its file and its share of the budget went with it.
        assert_eq!(lab.server.spool.available_permits(), 1 << 30);
        assert!(lab.server.uploads.open.lock().unwrap().is_empty());
        assert!(lab.no_network_holds_anything());
        until(|| lab.nothing_arriving()).await;
        lab.holds(&[]);
        Lab::start().await.delivers().await;
    }
    #[tokio::test]
    async fn a_host_unclaimed_after_rcpt_is_answered_451() {
        let lab = Lab::start().await;
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        lab.api.unclaim(HOST);
        assert_eq!(client.data(BODY).await, LATER);
        assert_eq!((lab.api.commit.calls(), lab.api.commits().len()), (1, 0));
        // Claimed again, the retry arrives; unclaimed for good, the next lookup says so.
        lab.api.claim(HOST);
        lab.delivers().await;
        lab.api.unclaim(HOST);
        pass(Duration::from_secs(60)).await;
        let refusal = "550 5.7.1 No mail is received here for that domain";
        assert_eq!(lab.deliver(BODY).await, refusal);
        lab.holds(&[refusal]);
    }
    #[tokio::test]
    async fn an_api_that_refuses_the_signature_is_answered_451_and_then_421() {
        let lab = Lab::start().await;
        lab.api.host.script([Fault::Status(403)]);
        assert_eq!(lab.deliver(BODY).await, LOOKUP_LATER);
        assert_eq!(lab.store.put.calls(), 0);
        lab.delivers().await;
        lab.api.host.always(Fault::Status(403));
        lab.api.commit.always(Fault::Status(403));
        assert_eq!(lab.deliver(BODY).await, LATER);
        assert_eq!(lab.api.commits().len(), 1);
        pass(Duration::from_secs(30)).await;
        assert_eq!(lab.deliver(BODY).await, LATER);
        fast(lab.healthy("503")).await;
        assert_eq!(lab.connect().await.reply().await, REFUSED);
        lab.api.host.always(Fault::None);
        lab.api.commit.always(Fault::None);
        fast(lab.healthy("200")).await;
        lab.delivers().await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn an_oversize_message_is_refused_and_the_connection_goes_on() {
        let lab = Lab::with(Settings {
            limits: Limits {
                max_size: 64 << 10,
                ..listen::LIMITS
            },
            ..Settings::default()
        })
        .await;
        let refusal = "552 5.3.4 Message too large";
        let mut client = lab.open().await;
        let declared = client.say("MAIL FROM:<s@example.org> SIZE=65537").await;
        assert_eq!(declared, refusal);
        for over in [1, 1 << 20] {
            client.envelope(&[TO]).await.unwrap();
            let body = [&vec![b'x'; (64 << 10) + over - 2][..], b"\r\n"].concat();
            assert_eq!(client.data(&body).await, refusal);
        }
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        client.envelope(&[TO]).await.unwrap();
        let most = [&vec![b'x'; (64 << 10) - 2][..], b"\r\n"].concat();
        let reply = client.data(&most).await;
        lab.arrived(&reply, &most);
        // Far past the limit the reply still arrives, and then the connection ends.
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        client.send(&vec![b'x'; 9 << 20]).await;
        assert_eq!(client.reply().await, refusal);
        assert_eq!(client.reply().await, "");
        assert_eq!((lab.store.objects(), lab.api.commits().len()), (1, 1));
        assert_eq!(lab.server.spool.available_permits(), 1 << 30);
        lab.delivers().await;
        until(|| lab.nothing_arriving()).await;
        lab.holds(&[refusal]);
    }
    #[tokio::test]
    async fn a_virus_is_refused_and_nothing_is_stored() {
        let lab = Lab::start().await;
        lab.checks.script([Scan::Virus]);
        let refusal = "550 5.7.1 Message refused: it contains a virus";
        assert_eq!(lab.deliver(BODY).await, refusal);
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        let measured = minutes(&lab);
        for (name, reached) in [
            ("spam", 1),
            ("virus", 1),
            ("spf", 0),
            ("dkim", 0),
            ("dmarc", 0),
        ] {
            assert_eq!(
                measured
                    .values()
                    .map(|m| m["checks"][name]["reached"].as_u64().unwrap())
                    .sum::<u64>(),
                reached,
                "{name}"
            );
            assert_eq!(
                measured
                    .values()
                    .map(|m| m["checks"][name]["not_evaluated"].as_u64().unwrap())
                    .sum::<u64>(),
                0,
                "{name}"
            );
        }
        lab.delivers().await;
        lab.holds(&[refusal]);
    }
    #[tokio::test]
    async fn a_nonstandard_end_of_data_never_makes_a_second_message() {
        for sequence in [
            "\n.\n",
            "\r.\r",
            "\n.\r\n",
            "\r\n.\n",
            "\r\n.\r",
            "\r.\r\n",
            "\r.\n",
            "\n.\r",
            "\n\n.\n\n",
            "\r\r\n.\r\r\n",
            "\r\n.\r\r\n",
            "\r\n.\n\r\n",
            "\n\r.\r\n",
            "\r\n.\0\r\n",
            "\r\n. \r\n",
            "\r\n.\r.\r\n",
        ] {
            let body = format!(
                "From: s@example.org\r\n\r\nhello{sequence}MAIL FROM:<evil@example.org>\r\nRCPT TO:<b@t2.example.net>\r\nDATA\r\nFrom: evil@example.org\r\n\r\nfake\r\n"
            );
            let wires = [
                // As a sender that stuffs dots sends it, and as it stands.
                (stuffed(body.as_bytes()), body.clone()),
                (
                    format!("{body}.\r\n").into_bytes(),
                    body.replace("\r\n.", "\r\n"),
                ),
            ];
            for (wire, kept) in wires {
                for pieces in [1, 64 << 10] {
                    let lab = Lab::start().await;
                    lab.api.claim("t2.example.net");
                    let mut client = lab.open().await;
                    client.envelope(&[TO]).await.unwrap();
                    client.begin().await;
                    let all = [&wire[..], b"QUIT\r\n"].concat();
                    for piece in all.chunks(pieces) {
                        client.send(piece).await;
                    }
                    let reply = client.reply().await;
                    lab.arrived(&reply, kept.as_bytes());
                    assert_eq!(client.reply().await, "221 2.0.0 Bye");
                    assert_eq!(client.reply().await, "");
                    assert_eq!(lab.store.put.calls(), 1, "{sequence:?}");
                    assert_eq!(lab.api.commit.calls(), 1, "{sequence:?}");
                    assert_eq!((lab.store.objects(), lab.api.commits().len()), (1, 1));
                    lab.holds(&[]);
                }
            }
        }
    }
    #[tokio::test]
    async fn mail_for_hosts_nobody_claims_is_refused() {
        let lab = Lab::start().await;
        let refusal = "550 5.7.1 No mail is received here for that domain";
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        for host in ["elsewhere.example.com", "[127.0.0.1]"] {
            let reply = client.say(&format!("RCPT TO:<x@{host}>")).await;
            assert_eq!(reply, refusal);
        }
        let last = client.say("RCPT TO:<x%y.example.com@example.com>").await;
        assert_eq!(last, "421 4.7.0 Too many unknown recipients");
        assert_eq!(client.reply().await, "");
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        lab.delivers().await;
        lab.holds(&[refusal]);
    }
    #[tokio::test]
    async fn a_command_sent_with_starttls_is_never_executed() {
        let lab = Lab::with(Settings {
            tls: true,
            ..Settings::default()
        })
        .await;
        let mut client = lab.connect().await;
        assert_eq!(client.reply().await, GREETING);
        let hello = client.say("EHLO c.example.org").await;
        assert!(hello.ends_with("\n250 STARTTLS"));
        client
            .send(b"STARTTLS\r\nEHLO evil.example.org\r\nMAIL FROM:<evil@example.org>\r\n")
            .await;
        assert_eq!(client.reply().await, "220 2.0.0 Ready to start TLS");
        let mut client = client.handshake(&lab).await;
        // Neither the greeting nor the sender from before the handshake is there, and nothing answers them.
        let reply = client.say("MAIL FROM:<s@example.org>").await;
        assert_eq!(reply, "503 5.5.1 Send EHLO first");
        let hello = client.say("EHLO c.example.org").await;
        assert!(!hello.contains("STARTTLS"));
        client.envelope(&[TO]).await.unwrap();
        let reply = client.data(BODY).await;
        let commit = lab.arrived(&reply, BODY);
        assert_eq!(commit["tls"], true);
        assert_eq!(commit["mailFrom"], "s@example.org");
        let object = lab.store.object(accepted(&reply).unwrap()).unwrap();
        assert!(String::from_utf8_lossy(&object.bytes).contains(" with ESMTPS id "));
        // TLS is offered, not required.
        lab.delivers().await;
        lab.holds(&["503 5.5.1 Send EHLO first"]);
    }
    #[tokio::test]
    async fn without_a_certificate_there_is_no_starttls() {
        let lab = Lab::start().await;
        let mut client = lab.open().await;
        let reply = client.say("STARTTLS").await;
        assert_eq!(reply, "454 4.7.0 TLS not available");
        client.envelope(&[TO]).await.unwrap();
        let reply = client.data(BODY).await;
        lab.arrived(&reply, BODY);
        lab.holds(&[]);
    }
    /// A handshake's places are taken in turn, all within one wait, and none is kept unless all three are.
    #[tokio::test(start_paused = true)]
    async fn a_handshake_takes_its_three_places_in_turn_or_none_by_its_wait() {
        let (address, network, all) = (
            Arc::new(Semaphore::new(1)),
            Arc::new(Semaphore::new(1)),
            Arc::new(Semaphore::new(1)),
        );
        let free = || {
            [
                address.available_permits(),
                network.available_permits(),
                all.available_permits(),
            ]
        };
        // All free: all three are taken, and given back with them.
        let until = Instant::now() + Duration::from_secs(1);
        let got = places(&address, network.clone(), &all, until).await;
        assert!(got.is_ok());
        assert_eq!(free(), [0, 0, 0]);
        drop(got);
        assert_eq!(free(), [1, 1, 1]);
        // Each one of them in turn held by someone else: that one's reason, at the deadline, and the rest free.
        for (which, reason) in [
            (0, Reason::TlsWaitIp),
            (1, Reason::TlsWaitNet),
            (2, Reason::TlsWaitGlobal),
        ] {
            let semaphores = [address.clone(), network.clone(), all.clone()];
            let held = semaphores[which].clone().try_acquire_owned().unwrap();
            let until = Instant::now() + Duration::from_secs(1);
            assert_eq!(
                places(&address, network.clone(), &all, until).await.err(),
                Some(reason)
            );
            assert!(Instant::now() == until);
            let mut wanted = [1, 1, 1];
            wanted[which] = 0;
            assert_eq!(free(), wanted);
            drop(held);
            assert_eq!(free(), [1, 1, 1]);
        }
        // A phase only takes results observed strictly before its own deadline.
        let at = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            before_tls_deadline(at, std::future::ready(17)).await,
            Some(17)
        );
        assert_eq!(before_tls_deadline(at, sleep_until(at)).await, None);
        assert_eq!(
            places(&address, network.clone(), &all, at).await.err(),
            Some(Reason::TlsWaitIp)
        );
        assert_eq!(free(), [1, 1, 1]);
        // Given back a moment before the deadline, it is taken in time.
        let until = Instant::now() + Duration::from_secs(1);
        let held = all.clone().try_acquire_owned().unwrap();
        let let_go = tokio::spawn(async move {
            sleep_until(until - Duration::from_millis(1)).await;
            drop(held);
        });
        let got = places(&address, network.clone(), &all, until).await;
        assert!(got.is_ok());
        assert!(Instant::now() == until - Duration::from_millis(1));
        let_go.await.unwrap();
        drop(got);
        // A wait that is given up takes nothing with it.
        let held = all.clone().try_acquire_owned().unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let waiting = places(&address, network.clone(), &all, until);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), waiting)
                .await
                .is_err()
        );
        assert_eq!(free(), [1, 1, 0]);
        drop(held);
        let got = places(&address, network.clone(), &all, until).await;
        assert!(got.is_ok());
        assert!(Instant::now() < until);
        drop(got);
        // First come, first served: the one that started first is served, the other waits for it.
        let held = all.clone().try_acquire_owned().unwrap();
        let until = Instant::now() + Duration::from_secs(1);
        let first = places(&address, network.clone(), &all, until);
        tokio::pin!(first);
        let second = places(&address, network.clone(), &all, until);
        tokio::pin!(second);
        // Both wait: the first for one of all, the second for the address's place.
        for waiting in [first.as_mut(), second.as_mut()] {
            assert!(tokio::time::timeout(Duration::ZERO, waiting).await.is_err());
        }
        drop(held);
        // The first one started is served; the second still waits for its places.
        assert!(
            tokio::time::timeout(Duration::ZERO, second.as_mut())
                .await
                .is_err()
        );
        let first = tokio::time::timeout(Duration::ZERO, first.as_mut())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(free(), [0, 0, 0]);
        assert!(
            tokio::time::timeout(Duration::ZERO, second.as_mut())
                .await
                .is_err()
        );
        drop(first);
        assert!(
            tokio::time::timeout(Duration::ZERO, second.as_mut())
                .await
                .is_ok()
        );
    }
    #[tokio::test]
    async fn a_starttls_without_a_place_in_time_is_told_to_try_later_and_the_session_goes_on() {
        let lab = Lab::with(Settings {
            tls: true,
            handshakes: 1,
            ..Settings::default()
        })
        .await;
        let held = lab.server.handshakes.try_acquire().unwrap();
        let mut client = lab.open().await;
        client.send(b"STARTTLS\r\n").await;
        let start = Instant::now();
        assert_eq!(fast(client.reply()).await, BUSY_TLS);
        let took = start.elapsed();
        assert!(
            took >= HANDSHAKE_WAIT && took < HANDSHAKE_WAIT + Duration::from_secs(1),
            "{took:?}"
        );
        // The session goes on without TLS, as it was before the STARTTLS.
        assert!(
            client
                .say("EHLO c.example.org")
                .await
                .ends_with("\n250 STARTTLS")
        );
        client.envelope(&[TO]).await.unwrap();
        let reply = client.data(BODY).await;
        let commit = lab.arrived(&reply, BODY);
        assert_eq!(commit["tls"], false);
        assert_eq!(client.say("QUIT").await, "221 2.0.0 Bye");
        assert_eq!(client.reply().await, "");
        let session = &lab.recorded("MX_SESSION", 1).await[0];
        assert_eq!(
            session["reply_counts"]["tls/454:tls_wait_global:written"],
            1
        );
        assert_eq!(session["refusals"], json!(["tls_wait_global"]));
        assert!(session["tls_wait_ms"].is_u64(), "{session}");
        assert!(session["tls_ms"].is_null(), "{session}");
        drop(held);
        assert_eq!(lab.server.handshakes.available_permits(), 1);
        lab.holds(&[]);
        // The network's share of them: its own senders wait for it, others handshake.
        let lab = Lab::with(Settings {
            tls: true,
            handshake_network: Some(1),
            ..Settings::default()
        })
        .await;
        let share = lab
            .server
            .handshake_networks
            .of("127.0.0.1".parse().unwrap());
        let held = share.clone().try_acquire_owned().unwrap();
        let mut client = lab.open().await;
        client.send(b"STARTTLS\r\n").await;
        assert_eq!(fast(client.reply()).await, BUSY_TLS);
        assert_eq!(client.say("QUIT").await, "221 2.0.0 Bye");
        assert_eq!(client.reply().await, "");
        let session = &lab.recorded("MX_SESSION", 1).await[0];
        assert_eq!(session["refusals"], json!(["tls_wait_net"]));
        assert_eq!(session["reply_counts"]["tls/454:tls_wait_net:written"], 1);
        // Another network gets its 220 and hands over.
        let mut other = lab.connect_from("198.51.100.7").await;
        other.hello().await;
        assert_eq!(other.say("STARTTLS").await, "220 2.0.0 Ready to start TLS");
        let mut other = other.handshake(&lab).await;
        assert!(other.say("EHLO c.example.org").await.starts_with("250"));
        // With the hold gone, this network's senders handshake too.
        drop(held);
        let mut client = lab.open().await;
        assert_eq!(client.say("STARTTLS").await, "220 2.0.0 Ready to start TLS");
        let mut client = client.handshake(&lab).await;
        let hello = client.say("EHLO c.example.org").await;
        assert!(hello.starts_with("250"));
        assert_eq!(lab.server.handshakes.available_permits(), HANDSHAKES);
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_handshake_has_all_of_its_own_time_after_its_wait_for_a_place() {
        let handshakes = 1;
        let share_size = (handshakes / 4).max(1);
        let lab = Lab::with(Settings {
            tls: true,
            handshakes,
            ..Settings::default()
        })
        .await;
        let share = lab
            .server
            .handshake_networks
            .of("127.0.0.1".parse().unwrap());
        let held = lab.server.handshakes.try_acquire().unwrap();
        let mut client = lab.open().await;
        client.send(b"STARTTLS\r\n").await;
        // Once the session has this network's place, it waits for the one of all.
        until(|| share.available_permits() == share_size - 1).await;
        pass(HANDSHAKE_WAIT - Duration::from_secs(1)).await;
        drop(held);
        assert_eq!(client.reply().await, "220 2.0.0 Ready to start TLS");
        // More than the handshake's own time, and the wait's, from the STARTTLS: its own time starts at its 220.
        pass(HANDSHAKE - Duration::from_secs(1)).await;
        let mut client = client.handshake(&lab).await;
        let hello = client.say("EHLO c.example.org").await;
        assert!(hello.starts_with("250"));
        assert!(!hello.contains("STARTTLS"));
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn handshakes_past_the_limit_wait_their_turn_or_are_told_to_try_later() {
        // Below, at and above one address's own share of four.
        for handshakes in [2, 4, 100] {
            let lab = Lab::with(Settings {
                tls: true,
                handshakes,
                ..Settings::default()
            })
            .await;
            // Any number of clients that go on at once are all served, each waiting its turn.
            let shaken = (0..12).map(|_| async {
                let mut client = lab.open().await;
                assert!(client.say("STARTTLS").await.starts_with("220"));
                let mut client = client.handshake(&lab).await;
                assert!(client.say("EHLO c.example.org").await.starts_with("250"));
            });
            join_all(shaken).await;
            // No place left: a STARTTLS is told to try later, and the server carries on.
            let held = lab
                .server
                .handshakes
                .acquire_many(handshakes as u32)
                .await
                .unwrap();
            let mut client = lab.open().await;
            client.send(b"STARTTLS\r\n").await;
            assert_eq!(fast(client.reply()).await, BUSY_TLS);
            lab.delivers().await;
            // All of them are free again.
            drop(held);
            assert_eq!(lab.server.handshakes.available_permits(), handshakes);
            let mut client = lab.open().await;
            assert!(client.say("STARTTLS").await.starts_with("220"));
            let mut client = client.handshake(&lab).await;
            assert!(client.say("EHLO c.example.org").await.starts_with("250"));
            lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn plaintext_after_starttls_is_never_executed() {
        let lab = Lab::with(Settings {
            tls: true,
            ..Settings::default()
        })
        .await;
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        assert_eq!(client.say("STARTTLS").await, "220 2.0.0 Ready to start TLS");
        let start = Instant::now();
        let mut answer = vec![];
        let (mut read, mut write) = tokio::io::split(client.stream.into_inner());
        let talk = async {
            let transaction = format!(
                "EHLO c.example.org\r\nMAIL FROM:<s@example.org>\r\nRCPT TO:<{TO}>\r\nDATA\r\nx\r\n.\r\n"
            );
            while write.write_all(transaction.as_bytes()).await.is_ok() {
                sleep(Duration::from_millis(10)).await;
            }
        };
        // Whether it ends with a TLS alert or a reset, it ends.
        tokio::join!(talk, async { read.read_to_end(&mut answer).await.ok() });
        assert!(start.elapsed() < HANDSHAKE);
        // At most one TLS alert, and no reply.
        let alert = answer.len() == 7 && answer[0] == 21;
        assert!(answer.is_empty() || alert, "{answer:?}");
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
        assert_eq!(lab.server.handshakes.available_permits(), HANDSHAKES);
        lab.delivers().await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_handshake_that_stalls_is_closed() {
        let lab = Lab::with(Settings {
            tls: true,
            ..Settings::default()
        })
        .await;
        let mut client = lab.open().await;
        assert!(client.say("STARTTLS").await.starts_with("220"));
        pass(Duration::from_secs(11)).await;
        assert_eq!(client.reply().await, "");
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_silent_client_is_told_it_timed_out() {
        let lab = Lab::start().await;
        // 60 seconds for the first command, however it is trickled, and 300 for each later one.
        let timeout = "421 4.4.2 Timeout";
        let mut client = lab.connect().await;
        assert_eq!(client.reply().await, GREETING);
        pass(Duration::from_secs(59)).await;
        client.send(b"EH").await;
        sleep(Duration::from_millis(50)).await;
        pass(Duration::from_secs(1)).await;
        assert_eq!(client.reply().await, timeout);
        assert_eq!(client.reply().await, "");
        let mut client = lab.open().await;
        pass(Duration::from_secs(299)).await;
        assert_eq!(client.say("NOOP").await, "250 2.0.0 Ok");
        pass(Duration::from_secs(301)).await;
        assert_eq!(client.reply().await, timeout);
        assert_eq!(client.reply().await, "");
        // And 30 minutes for all of them.
        let mut client = lab.open().await;
        for _ in 0..6 {
            pass(Duration::from_secs(295)).await;
            assert_eq!(client.say("NOOP").await, "250 2.0.0 Ok");
        }
        pass(Duration::from_secs(31)).await;
        assert_eq!(client.reply().await, timeout);
        assert_eq!(client.reply().await, "");
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_message_that_stalls_or_trickles_is_closed_without_a_reply() {
        let lab = Lab::start().await;
        // Only these steps move the clock: what the machine takes for the rest counts against none of the limits.
        let (_clock, pass) = (still(), tokio::time::advance);
        let begin = || async {
            let mut client = lab.open().await;
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            client
        };
        let mut client = begin().await;
        pass(Duration::from_secs(181)).await;
        assert_eq!(within(client.reply()).await, "");
        // A line every 170 seconds is not enough after 600.
        let mut client = begin().await;
        for _ in 0..3 {
            pass(Duration::from_secs(170)).await;
            let before = lab.server.spool.available_permits();
            client.send(b"x\r\n").await;
            until(|| lab.server.spool.available_permits() < before).await;
        }
        pass(Duration::from_secs(91)).await;
        assert_eq!(within(client.reply()).await, "");
        // But a message that keeps coming gets a second more for each 64 KiB.
        let mut client = begin().await;
        let part = [&vec![b'x'; 4 << 20][..], b"\r\n"].concat();
        client.send(&part).await;
        until(|| lab.server.spool.available_permits() < (1 << 30) - (4 << 20)).await;
        for _ in 0..4 {
            pass(Duration::from_secs(160)).await;
            let before = lab.server.spool.available_permits();
            client.send(b"x\r\n").await;
            until(|| lab.server.spool.available_permits() < before).await;
        }
        client.send(b".\r\n").await;
        let reply = within(client.reply()).await;
        lab.arrived(&reply, &[&part[..], &b"x\r\n".repeat(4)].concat());
        assert_eq!((lab.store.objects(), lab.api.commits().len()), (1, 1));
        until(|| lab.nothing_arriving()).await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_connection_ends_after_a_hundred_messages() {
        let lab = Lab::start().await;
        let mut client = lab.open().await;
        for _ in 0..MESSAGES {
            client.envelope(&[TO]).await.unwrap();
            let reply = client.data(b"\r\n").await;
            lab.arrived(&reply, b"\r\n");
        }
        assert_eq!(client.reply().await, REFUSED);
        assert_eq!(client.reply().await, "");
        assert_eq!(lab.api.commits().len(), 100);
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_recipient_the_api_cannot_take_is_refused_without_a_lookup() {
        let lab = Lab::start().await;
        let before = lab.api.host.calls();
        let refusal = "550 5.7.1 No mail is received here for that domain";
        let mut client = lab.open().await;
        assert_eq!(
            client.say("MAIL FROM:<s@example.org>").await,
            "250 2.1.0 Sender ok"
        );
        for quoted in ["\"a b\"", "\"a@b\""] {
            let reply = client.say(&format!("RCPT TO:<{quoted}@{HOST}>")).await;
            assert_eq!(reply, refusal, "{quoted}");
        }
        assert_eq!(lab.api.host.calls(), before);
        assert!(
            client
                .say(&format!("RCPT TO:<{TO}>"))
                .await
                .starts_with("250")
        );
        let reply = client.data(BODY).await;
        // Only the ordinary recipient is in the commit.
        lab.arrived(&reply, BODY);
        assert_eq!(lab.api.host.calls(), before + 1);
        // They count toward the unknown recipients a connection may have.
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        for _ in 0..2 {
            let reply = client.say(&format!("RCPT TO:<\"a b\"@{HOST}>")).await;
            assert_eq!(reply, refusal);
        }
        let last = client.say(&format!("RCPT TO:<\"a@b\"@{HOST}>")).await;
        assert_eq!(last, "421 4.7.0 Too many unknown recipients");
        assert_eq!(client.reply().await, "");
        assert_eq!(lab.api.host.calls(), before + 1);
        lab.holds(&[refusal]);
    }
    /// A domain an operator deferred is answered for now before its host is looked up or a remembered answer is used, and
    /// counted under its reason, until the deferral expires.
    #[tokio::test]
    async fn a_deferred_domain_is_answered_for_now_until_its_deferral_expires() {
        let lab = Lab::start().await;
        // Its host is looked up and remembered as claimed.
        lab.delivers().await;
        let looked = lab.api.host.calls();
        let rule = json!({"kind": "domain", "domain": "example.net"});
        lab.api.levers(1, &[(rule, Duration::from_secs(60))]);
        assert_eq!(lab.server.levers.pull(&lab.server.api, true).await, Ok(1));
        let mut client = lab.open().await;
        assert_eq!(client.envelope(&[TO]).await, Err(LOOKUP_LATER.into()));
        let under = client.say("RCPT TO:<b@in.t1.example.net>").await;
        assert_eq!(under, LOOKUP_LATER);
        assert_eq!(lab.api.host.calls(), looked);
        let deferred = sum(&minutes(&lab), "replies", "rcpt/451:lever_domain:written");
        assert_eq!(deferred, 2);
        // Over, also while the API can't be reached: looked up as before, and delivered.
        lab.api.config.always(Fault::Status(503));
        pass(Duration::from_secs(60)).await;
        lab.delivers().await;
        lab.holds(&[]);
    }
    #[test]
    fn a_recordable_recipient_has_the_shape_the_api_takes() {
        for address in [
            "a@b",
            "a.b+c@t1.example.net",
            "!#$%&'*+-/=?^_`{|}~@x",
            "[a]@[127.0.0.1]",
        ] {
            assert!(recordable(address), "{address}");
        }
        let longest = format!("{}@x", "a".repeat(RECIPIENT_LENGTH - 2));
        assert!(recordable(&longest));
        assert!(!recordable(&format!("a{longest}")));
        for address in [
            "\"a b\"@x",
            "\"a@b\"@x",
            "a@b@c",
            "@x",
            "a@",
            "a",
            "a\u{e9}@x",
            "a@x y",
            "a\0@x",
        ] {
            assert!(!recordable(address), "{address:?}");
        }
    }
    /// What this thread logs while its guard lives.
    #[derive(Clone, Default)]
    pub struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Log {
        /// What this thread logs from now on, while the guard lives.
        pub fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
            // A process-wide subscriber that wants every line and keeps none: a line first reached on a thread without one
            // of these captures is then never turned off for all of them.
            static EVERY: std::sync::Once = std::sync::Once::new();
            EVERY.call_once(|| {
                let none = tracing_subscriber::fmt()
                    .with_writer(std::io::sink)
                    .finish();
                tracing::subscriber::set_global_default(none).ok();
            });
            let log = Self::default();
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .json()
                .flatten_event(true)
                .map_event_format(super::super::records::Lines)
                .with_writer(move || writer.clone())
                .finish();
            let guard = tracing::subscriber::set_default(subscriber);
            // A line's first use may be another test's, whose thread has no subscriber and turns it off.
            tracing::callsite::rebuild_interest_cache();
            (log, guard)
        }
        /// The lines with this message, or records with this code.
        pub fn lines(&self, message: &str) -> Vec<Value> {
            let text = self.text();
            let lines = text.lines().map(|line| serde_json::from_str(line).unwrap());
            lines
                .filter(|line: &Value| line["message"] == message || line["code"] == message)
                .collect()
        }
        /// A server whose log lines are kept, from after its first message.
        async fn lab() -> (Self, tracing::subscriber::DefaultGuard, Lab) {
            let (log, guard) = Self::capture();
            let lab = Lab::start().await;
            // The line's first use may be another test's, whose thread has no subscriber and turns it off.
            lab.delivers().await;
            tracing::callsite::rebuild_interest_cache();
            log.0.lock().unwrap().clear();
            (log, guard, lab)
        }
        pub fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }
    /// The fields of a record that tell what happened, as one string.
    fn told(record: &Value) -> String {
        let field = |name: &str| match &record[name] {
            Value::String(text) => text.clone(),
            Value::Null => "-".into(),
            other => other.to_string(),
        };
        let fields = [
            "stage",
            "reply_code",
            "reason",
            "write_state",
            "close_reason",
        ];
        fields.map(field).join(" ")
    }
    #[tokio::test]
    async fn a_message_recorded_nowhere_is_told_from_a_failed_commit() {
        let lab = Lab::start().await;
        // The API answers that it recorded nothing.
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        lab.api.unclaim(HOST);
        assert_eq!(client.data(BODY).await, LATER);
        // It doesn't answer.
        lab.api.claim(HOST);
        lab.api.commit.always(Fault::Status(500));
        assert_eq!(fast(lab.deliver(BODY)).await, LATER);
        let messages = lab.recorded("MX_MESSAGE", 2).await;
        let ended: Vec<_> = messages.iter().map(told).collect();
        assert_eq!(
            ended,
            [
                "eod 451 commit_zero written -",
                "eod 451 commit_server_error written -"
            ]
        );
        assert_eq!(messages[0]["commit_state"], "zero");
        assert_eq!(messages[1]["commit_state"], "unknown");
        assert_eq!(messages[1]["last_rpc_reason"], "commit_server_error");
        assert!(messages[1]["commit_tries"].as_u64().unwrap() > 1);
        lab.holds(&[]);
    }
    /// One record per connection and one per message, with counts that add up over several transactions.
    #[tokio::test]
    async fn a_session_and_its_messages_are_recorded_once_each() {
        let lab = Lab::start().await;
        let mut client = lab.open().await;
        for _ in 0..2 {
            client.envelope(&[TO]).await.unwrap();
            let reply = client.data(BODY).await;
            lab.arrived(&reply, BODY);
        }
        assert_eq!(client.say("RSET").await, "250 2.0.0 Ok");
        assert_eq!(client.say("QUIT").await, "221 2.0.0 Bye");
        let sessions = lab.recorded("MX_SESSION", 1).await;
        let messages = lab.records("MX_MESSAGE");
        assert_eq!((sessions.len(), messages.len()), (1, 2));
        let session = &sessions[0];
        assert_eq!(told(session), "command 221 quit written quit");
        assert_eq!(session["reply_class"], 2);
        let counts = [
            ("commands", 9),
            ("mail_n", 2),
            ("rcpt_n", 2),
            ("data_n", 2),
            ("accepted_n", 2),
        ];
        for (field, count) in counts {
            assert_eq!(session[field], count, "{field}");
        }
        assert_eq!(
            session["reply_counts"],
            json!({
                "connect/220:ok:written": 1,
                "command/250:ok:written": 1,
                "mail/250:ok:written": 2,
                "rcpt/250:ok:written": 2,
                "data/354:ok:written": 2,
                "eod/250:accepted:written": 2,
                "command/250:reset:written": 1,
                "command/221:quit:written": 1,
            })
        );
        let replies: u64 = session["reply_counts"]
            .as_object()
            .unwrap()
            .values()
            .map(|n| n.as_u64().unwrap())
            .sum();
        assert_eq!(replies, 12);
        for field in ["connect_ms", "greeting_ms", "session_ms"] {
            assert!(session[field].is_u64(), "{field}");
        }
        assert!(session["tls_ms"].is_null() && session["tls_wait_ms"].is_null());
        for (n, message) in messages.iter().enumerate() {
            assert_eq!(told(message), "eod 250 accepted written -");
            assert_eq!(message["session"], session["session"]);
            // (boot_id, seq) names this record and no other, across restarts.
            assert_eq!(message["boot_id"], session["boot_id"]);
            assert_eq!(message["boot_id"].as_str().unwrap().len(), 32);
            assert_eq!(message["body_bytes"], BODY.len());
            assert_eq!(message["rcpt_n"], 1);
            assert_eq!(
                (&message["store_tries"], &message["commit_tries"]),
                (&json!(1), &json!(1))
            );
            assert_eq!(
                (&message["store_state"], &message["commit_state"]),
                (&json!("stored"), &json!("recorded"))
            );
            assert_eq!(
                message["verdicts"],
                json!({"spf":"PROCESSING_FAILED","dkim":"PROCESSING_FAILED","dmarc":"PROCESSING_FAILED","spam":"PASS","virus":"PASS"})
            );
            let reached = [
                "greeting_ms",
                "mail_ms",
                "rcpt_ms",
                "data_ms",
                "eod_ms",
                "slot_ms",
                "checks_ms",
                "store_ms",
                "commit_ms",
                "reply_ms",
                "mail_to_250_ms",
                "dot_to_250_ms",
            ];
            for field in reached {
                assert!(message[field].is_u64(), "{field}");
            }
            // Not asked, not measured apart yet, and connect to 250 only for the first.
            for field in ["ask_ms", "spf_ms", "dkim_ms", "dmarc_ms", "tls_ms"] {
                assert!(message[field].is_null(), "{field}");
            }
            assert_eq!(message["connect_to_250_ms"].is_u64(), n == 0);
            assert_eq!(message["incomplete_stages"], json!([]));
        }
        // A record's seq is its own, counted in this boot.
        let seqs: HashSet<_> = lab
            .server
            .records
            .kept
            .lock()
            .unwrap()
            .iter()
            .map(|r| r["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(seqs.len(), lab.server.records.kept.lock().unwrap().len());
        lab.holds(&[]);
    }
    /// Each refusal and deferral says why, where it was decided, in the record of its message or its session.
    #[tokio::test]
    async fn every_refusal_and_deferral_is_recorded_with_its_reason() {
        let lab = Lab::with(Settings {
            limits: Limits {
                max_size: 64 << 10,
                ..listen::LIMITS
            },
            ..Settings::default()
        })
        .await;
        lab.api.claim("t2.example.net");
        lab.api.ask("t2.example.net");
        lab.api.drop("b@t2.example.net");
        let mut client = lab.open().await;
        assert!(
            client
                .say("MAIL FROM:<s@example.org>")
                .await
                .starts_with("250")
        );
        assert!(
            client
                .say("RCPT TO:<x@elsewhere.example.com>")
                .await
                .starts_with("550")
        );
        assert!(
            client
                .say(&format!("RCPT TO:<\"a b\"@{HOST}>"))
                .await
                .starts_with("550")
        );
        lab.api.host.script([Fault::Status(500)]);
        assert_eq!(client.say("RCPT TO:<x@t3.example.net>").await, LOOKUP_LATER);
        assert!(client.say("RSET").await.starts_with("250"));
        // Each message ends otherwise.
        async fn deliver(lab: &Lab, to: &str, body: &[u8]) -> String {
            let mut client = lab.open().await;
            client.envelope(&[to]).await.unwrap();
            fast(client.data(body)).await
        }
        let mut ended = vec![];
        lab.checks.script([Scan::Virus]);
        ended.push(deliver(&lab, TO, BODY).await);
        lab.checks
            .script([Scan::Found(Verdict::Fail, Verdict::Pass)]);
        ended.push(deliver(&lab, "b@t2.example.net", BODY).await);
        lab.checks.script([Scan::Unavailable]);
        ended.push(deliver(&lab, TO, BODY).await);
        lab.store
            .put
            .script([Fault::Status(500), Fault::Status(500)]);
        ended.push(deliver(&lab, TO, BODY).await);
        let big = [&vec![b'x'; 64 << 10][..], b"\r\n"].concat();
        ended.push(deliver(&lab, TO, &big).await);
        assert_eq!(
            ended,
            [
                "550 5.7.1 Message refused: it contains a virus",
                NOT_KEPT,
                LATER,
                LATER,
                "552 5.3.4 Message too large"
            ]
        );
        let messages = lab.recorded("MX_MESSAGE", 5).await;
        let told: Vec<_> = messages.iter().map(told).collect();
        assert_eq!(
            told,
            [
                "eod 550 official_virus written -",
                "eod 550 builtin_spam written -",
                "eod 451 clamd_connect written -",
                "eod 451 store_server_error written -",
                "body 552 size_body written -",
            ]
        );
        assert_eq!(messages[0]["store_tries"], 0);
        assert_eq!(messages[1]["verdicts"]["spam"], "FAIL");
        assert!(messages[1]["ask_ms"].is_u64());
        assert_eq!(
            (&messages[3]["store_tries"], &messages[3]["store_state"]),
            (&json!(2), &json!("refused"))
        );
        assert_eq!(messages[3]["last_rpc_reason"], "store_server_error");
        assert_eq!(messages[4]["body_bytes"], big.len());
        assert!(messages[4]["eod_ms"].is_null() && messages[4]["data_ms"].is_u64());
        // The connection's refusals at RCPT are counted in its record, even after more commands.
        assert_eq!(client.say("QUIT").await, "221 2.0.0 Bye");
        let sessions = lab.recorded("MX_SESSION", 6).await;
        let first = sessions.iter().find(|s| s["rcpt_n"] == 3).unwrap();
        let counts = &first["reply_counts"];
        assert_eq!(counts["rcpt/550:unclaimed:written"], 1);
        assert_eq!(counts["rcpt/550:rcpt_unrecordable:written"], 1);
        assert_eq!(counts["rcpt/451:lookup_server_error:written"], 1);
        lab.holds(&[
            "550 5.7.1 No mail is received here for that domain",
            "550 5.7.1 Message refused: it contains a virus",
            NOT_KEPT,
            "552 5.3.4 Message too large",
        ]);
    }
    /// Each minute the MX_HOST records have had, as the last of them says, after one more is written now.
    fn minutes(lab: &Lab) -> HashMap<String, Value> {
        lab.server.records.host(
            super::super::records::Host {
                ready: true,
                reasons: vec![],
                connections: 0,
                spool_bytes: 0,
                check_slots: 0,
                handshakes: 0,
                arriving_bytes: 0,
                auth_bytes: None,
                config: Default::default(),
                probe: None,
            },
            false,
        );
        let mut minutes = HashMap::new();
        for host in lab.records("MX_HOST") {
            for minute in host["minutes"].as_array().unwrap() {
                minutes.insert(minute["at"].as_str().unwrap().to_owned(), minute.clone());
            }
        }
        minutes
    }
    /// A counter of a minute's map, over all of them.
    fn sum(minutes: &HashMap<String, Value>, map: &str, key: &str) -> u64 {
        minutes
            .values()
            .map(|m| m[map][key].as_u64().unwrap_or(0))
            .sum()
    }
    fn ended(minutes: &HashMap<String, Value>) -> u64 {
        minutes
            .values()
            .map(|m| m["sessions_ended"].as_u64().unwrap())
            .sum()
    }
    /// Connections that read the greeting and go, many in a minute: each is counted, as no transaction, and their lines
    /// are sampled.
    #[tokio::test]
    async fn connections_that_only_read_the_greeting_are_counted_and_sampled() {
        let lab = Lab::start().await;
        let many: u64 = 200;
        for _ in 0..many {
            let mut client = lab.connect().await;
            assert_eq!(client.reply().await, GREETING);
        }
        until(|| ended(&minutes(&lab)) == many).await;
        let minutes = minutes(&lab);
        let lines = lab.records("MX_SESSION").len() as u64;
        assert_eq!(
            sum(&minutes, "sessions_without_body", "no_transaction"),
            many
        );
        assert_eq!(lines + sum(&minutes, "sampled_out", "no_transaction"), many);
        // The first of each minute whole: one minute, or two when one ends meanwhile.
        assert!(
            (SAMPLE_FIRST..=2 * SAMPLE_FIRST).contains(&lines),
            "{lines}"
        );
        lab.holds(&[]);
    }
    /// DATA answered 452 again and again, on many connections: each 452 is counted, and there is no message line for any,
    /// only the sessions' sampled lines.
    #[tokio::test]
    async fn repeated_busy_datas_are_counted_and_sampled() {
        let lab = Lab::with(Settings {
            uploads: 0,
            ..Settings::default()
        })
        .await;
        let many: u64 = 200;
        for _ in 0..many {
            let mut client = lab.open().await;
            client.envelope(&[TO]).await.unwrap();
            client.send(b"DATA\r\nDATA\r\n").await;
            for _ in 0..2 {
                assert_eq!(client.reply().await, "452 4.3.1 Busy, try again later");
            }
        }
        until(|| ended(&minutes(&lab)) == many).await;
        let minutes = minutes(&lab);
        assert_eq!(
            sum(&minutes, "replies", "data/452:upload_ip:written"),
            2 * many
        );
        assert_eq!(sum(&minutes, "sessions_without_body", "upload_ip"), many);
        assert!(lab.records("MX_MESSAGE").is_empty());
        let lines = lab.records("MX_SESSION").len() as u64;
        assert_eq!(lines + sum(&minutes, "sampled_out", "upload_ip"), many);
        assert!(
            (SAMPLE_FIRST..=2 * SAMPLE_FIRST).contains(&lines),
            "{lines}"
        );
        lab.holds(&[]);
    }
    /// A DATA that is not begun has no line of its own: it is counted in the minute and with its session, whose line has it.
    #[tokio::test]
    async fn a_busy_data_is_counted_with_its_session() {
        for (settings, reason) in [
            (
                Settings {
                    uploads: 0,
                    ..Settings::default()
                },
                "upload_ip",
            ),
            (
                Settings {
                    network: Some(50),
                    ..Settings::default()
                },
                "spool_bytes_net",
            ),
            (
                Settings {
                    spool: 50,
                    network: Some(1 << 20),
                    ..Settings::default()
                },
                "spool_bytes_global",
            ),
            (
                Settings {
                    arriving: ARRIVING - 1,
                    arriving_network: Some(ARRIVING),
                    ..Settings::default()
                },
                "arriving_bytes_global",
            ),
            (
                Settings {
                    arriving_network: Some(ARRIVING - 1),
                    ..Settings::default()
                },
                "arriving_bytes_net",
            ),
        ] {
            let lab = Lab::with(settings).await;
            assert_eq!(lab.deliver(BODY).await, "452 4.3.1 Busy, try again later");
            let session = &lab.recorded("MX_SESSION", 1).await[0];
            assert_eq!(session["refusals"], json!([reason]));
            assert_eq!(
                session["reply_counts"][format!("data/452:{reason}:written")],
                1
            );
            assert!(lab.records("MX_MESSAGE").is_empty());
            let minutes = minutes(&lab);
            assert_eq!(sum(&minutes, "sessions_without_body", reason), 1);
            assert_eq!(
                sum(&minutes, "replies", &format!("data/452:{reason}:written")),
                1
            );
            lab.holds(&[]);
        }
    }
    /// A message whose client goes away, or that is cut off by the drain, or whose task ends, is recorded without a reply,
    /// with the stage it was in; and so is its connection.
    #[tokio::test]
    async fn a_message_that_ends_without_a_reply_is_recorded_with_why() {
        for how in ["gone", "silent", "aborted"] {
            let lab = Lab::start().await;
            let mut client = lab.open().await;
            client.envelope(&[TO]).await.unwrap();
            client.begin().await;
            // The Received line is on disk at the 354; then the first bytes of the message.
            let begun = lab.server.spool.available_permits();
            client.send(b"Subject: x\r\n").await;
            until(|| lab.server.spool.available_permits() < begun).await;
            let close = match how {
                "gone" => {
                    drop(client);
                    "peer_eof"
                }
                "silent" => {
                    pass(DATA_IDLE + Duration::from_secs(1)).await;
                    assert_eq!(client.reply().await, "");
                    "timeout_data_idle"
                }
                _ => {
                    lab.task.abort();
                    "task_cancelled"
                }
            };
            let message = &lab.recorded("MX_MESSAGE", 1).await[0];
            assert_eq!(told(message), format!("body - - none {close}"), "{how}");
            assert_eq!(message["incomplete_stages"], json!(["data"]));
            assert!(message["data_ms"].is_u64() && message["store_ms"].is_null());
            assert!(message["body_bytes"].as_u64().unwrap() > 0, "{message}");
            let session = &lab.recorded("MX_SESSION", 1).await[0];
            assert_eq!(session["close_reason"], close, "{how}");
            assert_eq!(session["reason"], "ok");
            // The session was in the message's body.
            assert_eq!(session["stage"], "body", "{how}");
            assert_eq!(lab.server.records.flight.data.now(), 0);
            until(|| lab.nothing_arriving()).await;
            lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn a_silent_or_departed_client_and_a_stopping_server_end_the_session_with_their_reason() {
        let lab = Lab::start().await;
        let mut silent = lab.connect().await;
        assert_eq!(silent.reply().await, GREETING);
        pass(FIRST + Duration::from_secs(1)).await;
        assert_eq!(silent.reply().await, "421 4.4.2 Timeout");
        let session = &lab.recorded("MX_SESSION", 1).await[0];
        assert_eq!(
            told(session),
            "command 421 timeout_first written timeout_first"
        );
        // A close nobody asked for is no command.
        assert_eq!(session["commands"], 0);
        drop(lab.open().await);
        let sessions = lab.recorded("MX_SESSION", 2).await;
        assert_eq!(told(&sessions[1]), "command 250 ok written peer_eof");
        let mut errors = lab.open().await;
        for _ in 0..9 {
            assert!(errors.say("HELLO").await.starts_with("500"));
        }
        assert_eq!(errors.say("HELLO").await, "421 4.7.0 Too many errors");
        let sessions = lab.recorded("MX_SESSION", 3).await;
        assert_eq!(
            told(&sessions[2]),
            "command 421 error_limit written error_limit"
        );
        assert_eq!(
            sessions[2]["reply_counts"]["command/500:syntax_verb:written"],
            9
        );
        let mut idle = lab.open().await;
        lab.stop.send_replace(true);
        assert_eq!(idle.reply().await, REFUSED);
        let sessions = lab.recorded("MX_SESSION", 4).await;
        assert_eq!(told(&sessions[3]), "command 421 draining written draining");
        assert_eq!(sessions[3]["commands"], 1);
        lab.holds(&["500 5.5.2 Syntax error"]);
    }
    /// No record or other line of the gateway's holds an address, a host name, an IP address, an ID, a hash, a subject or
    /// a scanner's or an error's words.
    #[tokio::test]
    async fn no_log_line_holds_an_address_a_host_an_id_or_an_error() {
        let (log, _guard, lab) = Log::lab().await;
        lab.api.claim("t2.example.net");
        lab.api.ask("t2.example.net");
        let mut client = lab.open().await;
        let to = ["secret@t1.example.net", "b@t2.example.net"];
        client.envelope(&to).await.unwrap();
        let reply = client.data(BODY).await;
        let id = accepted(&reply).unwrap().to_owned();
        // Failures of every kind write their own lines.
        lab.store.put.script([Fault::Status(500), Fault::Close]);
        assert_eq!(fast(lab.deliver(BODY)).await, LATER);
        lab.api.commit.script([Fault::Status(422)]);
        assert_eq!(lab.deliver(BODY).await, LATER);
        // A question about dropping that fails is no refusal: the message is kept, and the failure is a line.
        lab.api.drops.script([Fault::Status(500)]);
        let mut asked = lab.open().await;
        asked.envelope(&["b@t2.example.net"]).await.unwrap();
        assert!(accepted(&asked.data(BODY).await).is_some());
        drop(asked);
        lab.checks.script([Scan::Virus]);
        assert!(lab.deliver(BODY).await.starts_with("550"));
        lab.api.host.script([Fault::Close]);
        let mut other = lab.open().await;
        assert!(
            other
                .say("MAIL FROM:<s@example.org>")
                .await
                .starts_with("250")
        );
        assert_eq!(other.say("RCPT TO:<x@t3.example.net>").await, LOOKUP_LATER);
        assert_eq!(other.say("QUIT").await, "221 2.0.0 Bye");
        assert_eq!(client.say("QUIT").await, "221 2.0.0 Bye");
        lab.recorded("MX_SESSION", 7).await;
        let text = log.text();
        for line in [
            "MX_MESSAGE",
            "MX_SESSION",
            "MX_STORE_FAILED",
            "MX_API_REFUSED",
        ] {
            assert!(text.contains(line), "{line} in {text}");
        }
        assert_eq!(lab.api.drops.calls(), 2);
        let sha = hex::encode(Sha256::digest(BODY));
        for private in [
            "@",
            "secret",
            "example.net",
            "example.org",
            "127.0.0.1",
            &id,
            "mx-",
            &sha,
            "Hello",
            "c.example.org",
        ] {
            let line = text.lines().find(|line| line.contains(private));
            assert!(line.is_none(), "{private} in {line:?}");
        }
        lab.holds(&["550 5.7.1 Message refused: it contains a virus"]);
    }
    /// A log whose writer never takes a line holds up no reply and no change of health; what didn't fit is counted.
    #[tokio::test]
    async fn a_log_that_never_drains_holds_up_no_reply_and_no_health_change() {
        struct Stuck(std::sync::mpsc::Receiver<()>);
        impl std::io::Write for Stuck {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                self.0.recv().ok();
                Ok(0)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (never, stuck) = std::sync::mpsc::channel();
        let sink = Sink::start(4, 2, Stuck(stuck));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .map_event_format(Lines)
            .with_writer(sink)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let lab = Lab::with(Settings {
            sink: Some(sink),
            ..Settings::default()
        })
        .await;
        for _ in 0..10 {
            let reply = within(lab.deliver(BODY)).await;
            lab.arrived(&reply, BODY);
        }
        lab.store.put.always(Fault::Status(500));
        lab.server.ready.fail(Dependency::Store);
        within(lab.healthy("503")).await;
        let host = lab.records("MX_HOST");
        let last = host.iter().rev().find(|h| h["ready"] == false).unwrap();
        assert!(last["log"]["dropped_lines"].as_u64().unwrap() > 0, "{last}");
        drop(never);
        lab.holds(&[]);
    }
    /// A stream whose writes fail, or never end, from the nth one on.
    struct Breaking {
        inner: tokio::io::DuplexStream,
        writes: usize,
        from: usize,
        hang: bool,
    }
    impl tokio::io::AsyncRead for Breaking {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl tokio::io::AsyncWrite for Breaking {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.writes >= self.from {
                if self.hang {
                    return std::task::Poll::Pending;
                }
                return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            }
            let written = std::pin::Pin::new(&mut self.inner).poll_write(cx, bytes);
            if matches!(written, std::task::Poll::Ready(Ok(_))) {
                self.writes += 1;
            }
            written
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
    /// A reply to DATA that fails to be written, or never finishes, starts no body: there is no message line, and the
    /// session's line, sampled with the others that had none, tells what happened.
    #[tokio::test]
    async fn a_reply_to_data_that_fails_starts_no_message() {
        for (uploads, hang, want, refusals) in [
            (
                0,
                false,
                "data 452 upload_ip failed socket_write",
                json!(["upload_ip"]),
            ),
            (UPLOADS, false, "data 354 ok failed socket_write", json!([])),
            (
                UPLOADS,
                true,
                "rcpt 250 ok written task_cancelled",
                json!([]),
            ),
        ] {
            let lab = Lab::with(Settings {
                uploads,
                ..Settings::default()
            })
            .await;
            let (ours, mut theirs) = tokio::io::duplex(64 << 10);
            // The greeting, EHLO, MAIL and RCPT are written; the reply to DATA isn't.
            let stream: Stream = Box::new(Breaking {
                inner: ours,
                writes: 0,
                from: 4,
                hang,
            });
            theirs
                .write_all(
                    format!("EHLO c\r\nMAIL FROM:<>\r\nRCPT TO:<{TO}>\r\nDATA\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut log = lab.server.records.session(Instant::now());
            let (mut stop, mut message) = (lab.stop.subscribe(), None);
            let ip = "192.0.2.1".parse().unwrap();
            let handshakes = Semaphore::new(4);
            let session = session(
                &lab.server,
                stream,
                ip,
                &handshakes,
                &mut stop,
                &mut log,
                &mut message,
            );
            match tokio::time::timeout(Duration::from_secs(2), session).await {
                Ok(close) => log.end(close),
                // Cut off while the reply was being written.
                Err(_) => drop((log, message)),
            }
            let session = &lab.recorded("MX_SESSION", 1).await[0];
            assert_eq!(told(session), want, "{want}");
            assert_eq!(session["refusals"], refusals, "{want}");
            assert!(lab.records("MX_MESSAGE").is_empty(), "{want}");
            assert!(lab.nothing_arriving(), "{want}");
        }
    }
    /// A commit cut off after it was sent may be durable: its record says it was tried and its state is unknown.
    #[tokio::test]
    async fn a_commit_cut_off_after_it_was_sent_is_recorded_as_tried() {
        let lab = Lab::start().await;
        lab.api.commit.always(Fault::Hang);
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        client.send(&stuffed(BODY)).await;
        until(|| lab.api.commit.calls() == 1).await;
        lab.task.abort();
        let message = &lab.recorded("MX_MESSAGE", 1).await[0];
        assert_eq!(told(message), "eod - - none task_cancelled");
        assert_eq!(
            (&message["commit_tries"], &message["commit_state"]),
            (&json!(1), &json!("unknown"))
        );
        assert_eq!(
            (&message["store_tries"], &message["store_state"]),
            (&json!(1), &json!("stored"))
        );
        assert_eq!(message["incomplete_stages"], json!(["commit"]));
        let session = &lab.recorded("MX_SESSION", 1).await[0];
        assert_eq!(
            (&session["stage"], &session["close_reason"]),
            (&json!("eod"), &json!("task_cancelled"))
        );
    }
    /// The connection's first transaction is the one connect_to_250 is for, also after a DATA that was turned away.
    #[tokio::test]
    async fn the_first_transaction_keeps_its_connect_time_after_a_busy_data() {
        let lab = Lab::with(Settings {
            uploads: 1,
            ..Settings::default()
        })
        .await;
        let mut holding = lab.open().await;
        holding.envelope(&[TO]).await.unwrap();
        holding.begin().await;
        let mut client = lab.open().await;
        assert_eq!(client.say("DATA").await, "503 5.5.1 Send RCPT first");
        client.envelope(&[TO]).await.unwrap();
        assert_eq!(client.say("DATA").await, "452 4.3.1 Busy, try again later");
        holding.send(&stuffed(BODY)).await;
        lab.arrived(&holding.reply().await, BODY);
        let reply = client.data(BODY).await;
        lab.arrived(&reply, BODY);
        client.envelope(&[TO]).await.unwrap();
        lab.arrived(&client.data(BODY).await, BODY);
        let messages = lab.recorded("MX_MESSAGE", 3).await;
        let mut sessions = BTreeMap::<u64, Vec<&Value>>::new();
        for message in &messages {
            sessions
                .entry(message["session"].as_u64().unwrap())
                .or_default()
                .push(message);
        }
        let ours = sessions.values().find(|m| m.len() == 2).unwrap();
        let first: Vec<_> = ours
            .iter()
            .map(|m| (m["reply_code"].clone(), m["connect_to_250_ms"].is_u64()))
            .collect();
        assert_eq!(first, [(json!(250), true), (json!(250), false)]);
        lab.holds(&["503 5.5.1 Send RCPT first"]);
    }
    /// The reply that closes a connection is recorded when it is flushed, not after the peer has gone.
    #[tokio::test]
    async fn a_closing_reply_is_timed_to_its_flush() {
        let lab = Lab::with(Settings {
            limits: Limits {
                max_size: 64 << 10,
                ..listen::LIMITS
            },
            ..Settings::default()
        })
        .await;
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        client.send(&vec![b'x'; 9 << 20]).await;
        assert_eq!(client.reply().await, "552 5.3.4 Message too large");
        // The client stays and sends nothing: the close waits for it for a while.
        let message = &lab.recorded("MX_MESSAGE", 1).await[0];
        assert_eq!(told(message), "body 552 size_excess_close written -");
        assert!(message["reply_ms"].as_u64().unwrap() < 1000, "{message}");
        assert!(message["body_bytes"].as_u64().unwrap() > 64 << 10);
        drop(client);
        lab.holds(&["552 5.3.4 Message too large"]);
    }
    /// A message refused while it is still arriving counts what arrived, also when its connection ends before its end.
    #[tokio::test]
    async fn the_bytes_of_a_refused_message_count_until_the_connection_ends() {
        let lab = Lab::with(Settings {
            limits: Limits {
                max_size: 64 << 10,
                ..listen::LIMITS
            },
            ..Settings::default()
        })
        .await;
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        client.begin().await;
        let sent = 1 << 20;
        client.send(&vec![b'x'; sent]).await;
        // What fits is kept; the rest is only read.
        until(|| lab.server.spool.available_permits() < (1 << 30) - (60 << 10)).await;
        really(Duration::from_millis(300)).await;
        drop(client);
        let message = &lab.recorded("MX_MESSAGE", 1).await[0];
        assert_eq!(told(message), "body - - none peer_eof");
        let counted = message["body_bytes"].as_u64().unwrap();
        assert!(
            counted > (sent - 8) as u64 && counted <= sent as u64,
            "{counted}"
        );
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_message_the_api_drops_is_refused_for_good_and_not_stored() {
        let lab = Lab::start().await;
        lab.api.ask(HOST);
        lab.api.drop(TO);
        lab.checks
            .script([Scan::Found(Verdict::Fail, Verdict::Pass)]);
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        assert_eq!(client.data(BODY).await, NOT_KEPT);
        // Nothing is stored or recorded, and what the API was asked is all it needs to decide.
        assert_eq!((lab.store.put.calls(), lab.store.objects()), (0, 0));
        assert_eq!(lab.api.commit.calls(), 0);
        let asked = lab.api.drops.bodies();
        let asked: Vec<Value> = asked
            .iter()
            .map(|body| serde_json::from_slice(body).unwrap())
            .collect();
        assert_eq!(
            asked,
            [json!({"op":"drops","recipients":[TO],"spam":"FAIL","virus":"PASS"})]
        );
        // The connection takes the next message, and nothing of the refused one is held.
        lab.api.keep(TO);
        client.envelope(&[TO]).await.unwrap();
        let reply = client.data(BODY).await;
        lab.arrived(&reply, BODY);
        assert_eq!(lab.server.scans.available_permits(), 32);
        assert_eq!(lab.server.spool.available_permits(), 1 << 30);
        assert!(lab.no_network_holds_anything());
        lab.holds(&[NOT_KEPT]);
    }
    #[tokio::test]
    async fn one_kept_recipient_makes_a_message_accepted() {
        let lab = Lab::start().await;
        lab.api.ask(HOST);
        lab.api.claim("t2.example.net");
        lab.api.drop(TO);
        for kept in ["b@t1.example.net", "b@t2.example.net"] {
            let mut client = lab.open().await;
            client.envelope(&[TO, kept]).await.unwrap();
            let reply = client.data(BODY).await;
            assert!(accepted(&reply).is_some(), "{reply}");
        }
        assert_eq!((lab.store.objects(), lab.api.commits().len()), (2, 2));
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn only_a_clear_answer_refuses_a_message() {
        let lab = Lab::start().await;
        lab.api.ask(HOST);
        for fault in [
            Fault::Status(302),
            Fault::Status(400),
            Fault::Status(403),
            Fault::Status(404),
            Fault::Status(422),
            Fault::Status(429),
            Fault::Status(500),
            Fault::Status(503),
            Fault::Close,
            Fault::Hang,
            Fault::ApplyThenCut,
            Fault::Answer(200, vec![]),
            Fault::Answer(200, b"{}".to_vec()),
            Fault::Answer(200, b"\xff".to_vec()),
            Fault::Answer(200, b"{\"dropped\":1}".to_vec()),
            Fault::Answer(200, b"{\"dropped\":null}".to_vec()),
            Fault::Answer(200, b"{\"dropped\":\"true\"}".to_vec()),
            Fault::Answer(201, b"{\"dropped\":true}".to_vec()),
            Fault::Answer(422, b"{\"dropped\":true}".to_vec()),
            Fault::Answer(503, b"{\"dropped\":true}".to_vec()),
        ] {
            // Kept after all: accepted.
            lab.api.drops.script([fault.clone()]);
            let reply = fast(lab.deliver(BODY)).await;
            assert!(accepted(&reply).is_some(), "{fault:?} {reply}");
            // Recorded nowhere: the sender keeps the message.
            lab.api.drop(TO);
            lab.api.drops.script([fault.clone()]);
            assert_eq!(fast(lab.deliver(BODY)).await, LATER, "{fault:?}");
            lab.api.keep(TO);
        }
        assert_eq!(lab.api.drops.calls(), 40);
        // Nor does a commit that recorded nothing, whatever else it says.
        lab.api.commit.script([Fault::Answer(
            200,
            b"{\"recorded\":0,\"queued\":0,\"dropped\":true}".to_vec(),
        )]);
        assert_eq!(lab.deliver(BODY).await, LATER);
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_failing_api_is_never_a_refusal_for_good() {
        for fault in [Fault::Status(500), Fault::Close, Fault::Hang] {
            let lab = Lab::start().await;
            lab.api.ask(HOST);
            lab.api.drop(TO);
            let mut client = lab.open().await;
            client.envelope(&[TO]).await.unwrap();
            lab.api.drops.always(fault.clone());
            lab.api.commit.always(fault.clone());
            let start = Instant::now();
            assert_eq!(fast(client.data(BODY)).await, LATER, "{fault:?}");
            assert!(start.elapsed() < Duration::from_secs(20), "{fault:?}");
            assert_eq!((lab.api.drops.calls(), lab.store.objects()), (1, 1));
            lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn the_api_is_asked_only_about_hosts_it_wants_to_be() {
        let lab = Lab::start().await;
        lab.api.drop(TO);
        lab.checks
            .script([Scan::Found(Verdict::Fail, Verdict::Pass)]);
        // Recorded nothing without saying why: not a refusal.
        assert_eq!(lab.deliver(BODY).await, LATER);
        assert_eq!(lab.api.drops.calls(), 0);
        // Nor about the later messages of a connection that had a recipient of such a host.
        lab.api.claim("t2.example.net");
        lab.api.ask("t2.example.net");
        let mut client = lab.open().await;
        let (one, asked) = ("b@t1.example.net", "b@t2.example.net");
        for (to, reset, calls) in [
            (vec![asked], false, 1),
            (vec![one], false, 1),
            (vec![one, asked], false, 2),
            (vec![asked, one], false, 3),
            (vec![asked], true, 3),
            (vec![one], false, 3),
        ] {
            client.envelope(&to).await.unwrap();
            if reset {
                assert_eq!(client.say("RSET").await, "250 2.0.0 Ok");
                continue;
            }
            let reply = client.data(BODY).await;
            assert!(accepted(&reply).is_some(), "{reply}");
            assert_eq!(lab.api.drops.calls(), calls, "{to:?}");
        }
        lab.holds(&[]);
    }
    #[test]
    fn the_head_kept_in_memory_never_takes_more_room_than_its_charge() {
        let all: Vec<u8> = (0..300_000).map(|i| (i * 31 % 251) as u8).collect();
        let mut head = vec![];
        for piece in all.chunks(7_001) {
            keep_head(&mut head, piece);
            assert!(head.len() <= HEAD);
            assert!(head.capacity() <= HEAD);
        }
        assert_eq!(head.len(), HEAD);
        assert!(head == all[..HEAD]);
        assert_eq!(ARRIVING, HEAD + 2 * BUFFER);
    }
    #[test]
    fn header_fields_are_taken_unfolded_and_cut() {
        let found = headers(
            b"Received: x\r\nFrom: A\r\n\t<a@example.org>\r\nsubject:  one \r\nSubject: two\r\nfrom:b@example.org\r\nMessage-Id: <1@x>\r\n\r\nFrom: body\r\n",
        );
        assert_eq!(found.from, ["A <a@example.org>", "b@example.org"]);
        assert_eq!(found.subject.as_deref(), Some("one"));
        assert_eq!(found.message_id.as_deref(), Some("<1@x>"));
        let none = headers(b"\r\nFrom: body\r\n");
        assert_eq!(
            (none.from.len(), none.subject, none.message_id),
            (0, None, None)
        );
        // Lines that end in a bare LF are no header to trust.
        let bare = headers(b"From: a\nSubject: b\n\nx");
        assert_eq!((bare.from.len(), bare.subject), (0, None));
        let eight = [&b"From: a\r\n".repeat(8)[..], b"\r\n"].concat();
        assert_eq!(headers(&eight).from.len(), 8);
        let long = format!("Subject: {}\r\n\r\n", "x".repeat(2_000));
        assert_eq!(headers(long.as_bytes()).subject.unwrap().len(), 998);
        let found = headers(b"Subject: a\r\n b\r\nFrom: Hello\tWorld\r\n\r\n");
        assert_eq!(found.subject.as_deref(), Some("a b"));
        assert_eq!(found.from, ["Hello World"]);
        assert_eq!(clean("Hello\tWorld\0\r\n", 998), "Hello World");
        // Never inside a character, and without control characters.
        let wide = format!("Subject: x{}\r\n\r\n", "\u{1f600}".repeat(600));
        assert_eq!(headers(wide.as_bytes()).subject.unwrap().len(), 997);
        assert_eq!(
            headers(b"Subject: \x01a\0b\x7f\x1b\r\n\r\n")
                .subject
                .as_deref(),
            Some("ab")
        );
        // From values are all of them as written, or none.
        for head in [
            &b"From : a\r\n\r\n"[..],
            b"From\t: a\r\n\r\n",
            b"X Y: z\r\nFrom: a\r\n\r\n",
            b"From: a\r\nnot a field\r\n c\r\n\r\n",
            b"\xe9: z\r\nFrom: a\r\n\r\n",
            b": z\r\nFrom: a\r\n\r\n",
            b" x\r\nFrom: a\r\n\r\n",
            b"From: a\0b\r\n\r\n",
            b"From: a\rb\r\n\r\n",
            b"From: a\r\nSubject: b",
            b"From:\x0cgood@example.org\r\n\r\n",
            b"From:\x0bgood@example.org\r\n\r\n",
            b"From: \rgood@example.org\r\n\r\n",
            b"From: good@example.org\r\r\n\r\n",
            b"From: good@example.org\n\n",
            b"From: good@example.org\r\n\n",
            b"From: good@example.org\r\n\r\r\n",
            b"From: g\xffood@example.org\r\n\r\n",
            b"From: good\x7f@example.org\r\n\r\n",
            &[&b"From: a\r\n".repeat(9)[..], b"\r\n"].concat(),
        ] {
            let found = headers(head);
            let head = String::from_utf8_lossy(head);
            assert_eq!(found.from, Vec::<String>::new(), "{head:?}");
        }
        // Subject and Message-ID are only for display, but only from a header that ends.
        let shown = headers(b" x\r\nSubject: b\r\nMessage-ID: <c>\r\n\r\n");
        assert_eq!(
            (shown.subject.as_deref(), shown.message_id.as_deref()),
            (Some("b"), Some("<c>"))
        );
        let cut = headers(b"Subject: b\r\nMessage-ID: <c>\r\n");
        assert_eq!((cut.subject, cut.message_id), (None, None));
    }
    #[tokio::test]
    async fn the_from_values_are_whole_or_none() {
        let lab = Lab::start().await;
        let pad = format!("X-Pad: {}\r\n", "x".repeat(70_000));
        let cases: [Vec<u8>; 11] = [
            // The second From beyond the first 64 KiB.
            format!("From: a@example.org\r\n{pad}From: b@example.org\r\n\r\nhi\r\n").into(),
            "From : a@example.org\r\n\r\nhi\r\n".into(),
            format!("{}\r\nhi\r\n", "From: a@example.org\r\n".repeat(9)).into(),
            format!("From: {}\r\n\r\nhi\r\n", "a".repeat(2_000)).into(),
            "From: a\0@example.org\r\n\r\nhi\r\n".into(),
            // No empty line within 64 KiB, and none at all.
            format!("From: a@example.org\r\n{}", "X: y\r\n".repeat(12_000)).into(),
            "From: a@example.org\r\n".into(),
            // Control characters at either end, bare line feeds, and bytes that aren't UTF-8.
            "From:\x0cgood@example.org\r\n\r\nhi\r\n".into(),
            "From:\rgood@example.org\r\r\n\r\nhi\r\n".into(),
            "From: good@example.org\n\nhi\r\n".into(),
            b"From: g\xffood@example.org\r\n\r\nhi\r\n".to_vec(),
        ];
        for body in cases {
            let reply = lab.deliver(&body).await;
            let commit = lab.arrived(&reply, &body);
            let start = String::from_utf8_lossy(&body[..20]);
            assert_eq!(commit["headers"]["from"], json!([]), "{start:?}");
        }
        let body = b"From: \tThe\tSender\r\n <s@example.org> \r\nSubject: Hi\r\n\r\nhi\r\n";
        let reply = lab.deliver(body).await;
        let commit = lab.arrived(&reply, body);
        assert_eq!(
            commit["headers"],
            json!({"from":["The Sender <s@example.org>"],"subject":"Hi"})
        );
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn the_largest_commit_fits() {
        // Long text in the header fields, and then only characters that JSON writes as two.
        // From values have to be whole, so they are as long as one may be.
        let from = "\u{1f600}\u{e9}".repeat(166);
        let text = "\u{1f600}\0\u{1}\t\u{7f}\u{e9}".repeat(400);
        let quotes = ("\\", "\"".repeat(998), "\"".repeat(4_000), 128 << 10);
        for (local, from, text, most) in [("x", from, text, 64 << 10), quotes] {
            largest_commit(local, &from, &text, most).await;
        }
    }
    async fn largest_commit(local: &str, from: &str, text: &str, most: usize) {
        let lab = Lab::start().await;
        let mut client = lab.connect().await;
        assert_eq!(client.reply().await, GREETING);
        let hello = [b"EHLO ", &[0xff; 250][..], b"\r\n"].concat();
        client.send(&hello).await;
        assert!(client.reply().await.starts_with("250"));
        let host = format!("@{HOST}");
        let to: Vec<_> = (0..100)
            .map(|i| format!("{}{i:02}{host}", local.repeat(252 - host.len())))
            .collect();
        assert!(to.iter().all(|to| to.len() == 254));
        let to: Vec<_> = to.iter().map(String::as_str).collect();
        client.envelope(&to).await.unwrap();
        let mut body = vec![];
        for field in ["From"; 8].iter().chain(&["Subject", "Message-ID"]) {
            body.extend_from_slice(field.as_bytes());
            body.extend_from_slice(b": ");
            let value = if *field == "From" { from } else { text };
            body.extend_from_slice(value.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"\r\n");
        let reply = client.data(&body).await;
        let commit = lab.api.commits()[accepted(&reply).unwrap()].clone();
        assert_eq!(commit["recipients"], json!(to));
        assert_eq!(commit["headers"]["from"].as_array().unwrap().len(), 8);
        let size = lab.api.commit.bodies()[0].len();
        println!("the largest commit: {size} bytes");
        assert!(size < most);
        fn strings(value: &Value, each: &mut impl FnMut(&str)) {
            match value {
                Value::String(text) => each(text),
                Value::Array(list) => list.iter().for_each(|value| strings(value, each)),
                Value::Object(map) => map.values().for_each(|value| strings(value, each)),
                _ => (),
            }
        }
        strings(&commit, &mut |text| {
            assert!(!text.contains(|c: char| c.is_ascii_control()));
            assert!(text.len() <= VALUE);
        });
        assert!(commit["helo"].as_str().unwrap().len() <= HELO);
        lab.holds(&[]);
    }

    /// SplitMix64: the soak's random numbers, the same every time.
    pub struct Random(pub u64);
    impl Random {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        pub fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        /// Any size up to 256 KiB, mostly small, of any bytes; a quarter are nothing but line ends and dots.
        pub fn body(&mut self) -> Vec<u8> {
            let most = 1 << (1 + self.below(18));
            let size = self.below(most);
            let hostile = self.below(4) == 0;
            let mut body = Vec::with_capacity(size as usize + 8);
            while (body.len() as u64) < size {
                for byte in self.next().to_le_bytes() {
                    body.push(match hostile {
                        true => b"\r\n\r\n..x "[usize::from(byte & 7)],
                        false => byte,
                    });
                }
            }
            body.extend_from_slice(b"\r\n");
            body
        }
        fn fault(&mut self) -> Fault {
            match self.below(10_000) {
                0..3 => Fault::Hang,
                3..300 => Fault::Delay(Duration::from_millis(self.below(50))),
                300..450 => Fault::Status(500),
                450..600 => Fault::Close,
                600..750 => Fault::ApplyThenClose,
                _ => Fault::None,
            }
        }
        fn scan(&mut self) -> Scan {
            match self.below(1_000) {
                0..10 => Scan::Unavailable,
                10..30 => Scan::Delay(Duration::from_millis(self.below(20))),
                _ => Scan::Pass,
            }
        }
    }
    const TRANSACTIONS: usize = 100_000;
    const CLIENTS: usize = 64;
    const HOSTS: usize = 2_000;
    /// Every backend call may fail, at random. Run it in release; it is too long for every run.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "minutes; run by hand in release"]
    async fn soak() {
        let lab = Lab::with(soak_settings()).await;
        let body = |n: usize| Random(n as u64).body();
        soak_on(lab, TRANSACTIONS, body, |lab, random, calls| {
            lab.checks.script((0..calls).map(|_| random.scan()));
        })
        .await;
    }
    pub fn soak_settings() -> Settings {
        // Every client of the soak is on one address.
        Settings {
            scans: 32,
            uploads: 40,
            slot_shares: Some((32, 32)),
            ..Settings::default()
        }
    }
    /// The soak on this server. message(n) is the n-th message, the same each time it is asked for; checks scripts the
    /// server's checks, given how many calls each backend may get. Returns the server.
    pub async fn soak_on(
        lab: Lab,
        transactions: usize,
        message: impl Fn(usize) -> Vec<u8> + Clone + Send + 'static,
        checks: impl FnOnce(&Lab, &mut Random, usize),
    ) -> Arc<Lab> {
        let lab = Arc::new(lab);
        lab.store.forget();
        lab.api.commit.forget();
        lab.api.host.forget();
        for host in 0..HOSTS {
            lab.api.claim(&format!("h{host}.example.net"));
        }
        let mut random = Random(1);
        let calls = 3 * transactions;
        lab.store.put.script((0..calls).map(|_| random.fault()));
        lab.api.commit.script((0..calls).map(|_| random.fault()));
        lab.api.host.script((0..calls).map(|_| random.fault()));
        checks(&lab, &mut random, calls);

        let next = Arc::new(AtomicUsize::new(0));
        let acknowledged = Arc::new(Mutex::new(vec![]));
        let start = std::time::Instant::now();
        let mut clients = JoinSet::new();
        for _ in 0..CLIENTS {
            let (lab, next) = (lab.clone(), next.clone());
            let acknowledged = acknowledged.clone();
            let message = message.clone();
            clients.spawn(async move {
                let mut client = lab.open().await;
                loop {
                    let n = next.fetch_add(1, Relaxed);
                    if n >= transactions {
                        break;
                    }
                    let to = format!("a@h{}.example.net", n % HOSTS);
                    let body = message(n);
                    let reply = match client.envelope(&[&to]).await {
                        Ok(()) => loop {
                            let reply = client.data(&body).await;
                            // As many uploads as one address may have, and the envelope is still there.
                            if !reply.starts_with("452") {
                                break reply;
                            }
                            sleep(Duration::from_millis(5)).await;
                        },
                        Err(reply) => reply,
                    };
                    if let Some(id) = accepted(&reply) {
                        acknowledged.lock().unwrap().push((n, id.to_owned()));
                    } else if reply == REFUSED {
                        // The connection has had its hundred messages.
                        client = lab.open().await;
                    } else {
                        assert!(reply.starts_with('4'), "{reply:?}");
                        let reset = client.say("RSET").await;
                        // Or the message that failed was the connection's hundredth.
                        match reset.as_str() {
                            "250 2.0.0 Ok" => (),
                            REFUSED => client = lab.open().await,
                            _ => panic!("{reply:?} {reset:?}"),
                        }
                    }
                    if n % 20 == 0 {
                        let bye = client.say("QUIT").await;
                        assert!(
                            ["221 2.0.0 Bye", REFUSED].contains(&bye.as_str()),
                            "{bye:?}"
                        );
                        client = lab.open().await;
                    }
                }
            });
        }
        while let Some(client) = clients.join_next().await {
            client.unwrap();
        }
        let took = start.elapsed();

        let commits = lab.api.commits();
        let acknowledged = acknowledged.lock().unwrap();
        let mut bytes = 0;
        for (n, id) in acknowledged.iter() {
            let body = message(*n);
            bytes += body.len();
            let (object, commit) = (lab.store.object(id).unwrap(), &commits[id]);
            let line = object.bytes.len() - sent(&object.bytes).len();
            let whole = [&object.bytes[..line], &body].concat();
            let sha256 = Sha256::digest(&whole);
            assert_eq!(object.size, whole.len());
            assert_eq!(object.sha256, STANDARD.encode(sha256));
            assert_eq!(commit["sha256"], hex::encode(sha256));
            assert_eq!(commit["bodySha256"], hex::encode(Sha256::digest(&body)));
            let to = format!("a@h{}.example.net", n % HOSTS);
            assert_eq!(commit["recipients"], json!([to]));
            assert_eq!(Some(object.commit), lab.api.applied(id));
        }
        let ids: HashSet<_> = acknowledged.iter().map(|(_, id)| id).collect();
        assert_eq!(ids.len(), acknowledged.len());
        let mut codes = BTreeMap::<String, usize>::new();
        for reply in lab.replies.lock().unwrap().iter() {
            let accepted = accepted(reply).map(|_| "250 message".to_owned());
            let code = accepted.unwrap_or_else(|| reply[..3].to_owned());
            *codes.entry(code).or_default() += 1;
        }
        println!("replies: {codes:?}");
        println!(
            "{transactions} transactions in {took:.1?}: {:.0}/s; {} acknowledged, {} MiB; {} commits, {} objects; calls: {} put, {} commit, {} host",
            transactions as f64 / took.as_secs_f64(),
            acknowledged.len(),
            bytes >> 20,
            commits.len(),
            lab.store.objects(),
            lab.store.put.calls(),
            lab.api.commit.calls(),
            lab.api.host.calls(),
        );
        assert!(codes.keys().all(|code| !code.starts_with('5')), "{codes:?}");
        assert_eq!(codes["250 message"], acknowledged.len());
        assert_eq!(lab.store.refused(), Vec::<String>::new());
        assert_eq!(lab.api.refused(), Vec::<String>::new());
        assert_eq!(lab.server.scans.available_permits(), 32);
        assert!(lab.server.uploads.open.lock().unwrap().is_empty());
        assert_eq!(lab.server.spool.available_permits(), 1 << 30);
        lab
    }
}
