//! One inbound connection: carries out the steps of [`mailgw_core::mx`].
use super::{
    api::{Api, Commit, Headers, Host, NotRecorded, place},
    checks::{Checked, Checks, Mail},
    listen::{Closed, close},
    ready::Ready,
    spool::{self, Spool, Stored},
    store::Store,
};
use crate::{Stream, admission, refuse, write};
use anyhow::{Result, bail};
use chrono::Utc;
use mailgw_core::mx::{DataDecision, Limits, Mx, Outcome, RcptDecision, Step};
use std::{
    collections::{BTreeSet, HashMap},
    mem::take,
    net::IpAddr,
    ops::RangeInclusive,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::TcpStream,
    sync::{AcquireError, OwnedSemaphorePermit, Semaphore, watch},
    time::{Instant, sleep_until, timeout},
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
/// Handshakes at once. One network's connections (PER_SUBNET) leave room for others.
pub const HANDSHAKES: usize = 160;
/// For a whole connection, and the messages on it.
const CONNECTION: Duration = Duration::from_secs(1800);
const MESSAGES: u32 = 100;
/// Messages one address may have in progress at once, from DATA to the reply.
pub const UPLOADS: u32 = 8;
/// The check slots one address may hold at once; one network may hold a quarter of them.
pub const SLOTS_PER_ADDRESS: usize = 4;
/// How long a whole message waits for a scan slot.
const SLOT: Duration = Duration::from_secs(10);
const BUFFER: usize = 8 << 10;
/// How much of a message is kept in memory, for the header fields the commit has.
const HEAD: usize = 64 << 10;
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
    /// One permit for each byte of a message on disk.
    pub spool: Arc<Semaphore>,
    pub networks: Networks,
    pub connections: Arc<Mutex<admission::Limits>>,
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

/// Each network's share of the disk budget, while it has messages on disk: an IPv4 /24 or IPv6 /48 holds at most this
/// many bytes, so a few of its addresses can't hold all of it with messages they never finish.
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
    fn of(&self, ip: IpAddr) -> Arc<Semaphore> {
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
    /// The share of this address, and of its network.
    fn of(&self, ip: IpAddr) -> (Arc<Semaphore>, Arc<Semaphore>) {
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

/// A message being received.
struct Message {
    id: String,
    /// The recipients' hosts, for the log.
    hosts: String,
    /// The API wants to be asked before it is stored.
    ask: bool,
    /// Its recipients sent with quotes they don't need.
    unquoted: usize,
    /// The length of the `Received:` line its file starts with.
    line: usize,
    /// Its file and its share of the disk budget and of its network's. Gone once a write failed.
    kept: Option<(Spool, OwnedSemaphorePermit, OwnedSemaphorePermit)>,
    network: Arc<Semaphore>,
    head: Vec<u8>,
    received: u64,
    started: Instant,
    last: Instant,
    _upload: Upload,
}
/// How long each stage of a message took, in milliseconds.
#[derive(Default)]
struct Took {
    data: u64,
    slot: u64,
    checks: u64,
    ask: u64,
    store: u64,
    commit: u64,
}

/// Returns once the server is stopping.
pub async fn stopped(stop: &mut watch::Receiver<bool>) {
    stop.wait_for(|stop| *stop).await.ok();
}

pub async fn serve(
    server: &Server,
    tcp: TcpStream,
    ip: IpAddr,
    // The handshakes of this address.
    handshakes: &Semaphore,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let end = Instant::now() + CONNECTION;
    tcp.set_nodelay(true)?;
    let mut stream: Stream = Box::new(tcp);
    let mut peer = Peer {
        ip: ip.to_canonical(),
        tls: false,
    };
    let mut mx = Mx::new(&server.hostname, server.limits, false, server.tls.is_some());
    write(&mut stream, &mx.greeting()).await?;
    let mut deadline = Instant::now() + FIRST;
    let mut buffer = vec![0; BUFFER];
    let mut body = vec![];
    let mut message: Option<Message> = None;
    let mut messages = 0;
    // Whether a recipient's host of this transaction is one the API wants to be asked about.
    let mut ask = false;
    loop {
        let until = message.as_ref().map_or(deadline, Message::deadline);
        let read = tokio::select! {
            biased;
            () = sleep_until(until.min(end)) => {
                if message.is_none() {
                    refuse(&mut stream, TIMED_OUT).await;
                }
                bail!("timed out")
            }
            () = stopped(&mut stop), if message.is_none() => {
                close(&mut stream, Closed::Draining).await;
                return Ok(());
            }
            read = stream.read(&mut buffer) => read?,
        };
        if read == 0 {
            return Ok(());
        }
        if let Some(message) = &mut message {
            message.received += read as u64;
            message.last = Instant::now();
        }
        let mut src = &buffer[..read];
        loop {
            if message.is_none() && (messages == MESSAGES || *stop.borrow()) {
                let closed = if *stop.borrow() {
                    Closed::Draining
                } else {
                    Closed::Messages
                };
                close(&mut stream, closed).await;
                return Ok(());
            }
            let step = match mx.next(&mut src, &mut body) {
                Step::Rcpt(address) => {
                    let host = server.recipient(&address, peer.ip).await;
                    // The first accepted recipient is a new transaction's.
                    ask &= !mx.recipients().is_empty();
                    ask |= host == Host::Claimed { ask: true };
                    mx.rcpt(match host {
                        Host::Claimed { .. } => RcptDecision::Accept,
                        Host::Unclaimed => RcptDecision::Unclaimed,
                        Host::Later | Host::Unknown => RcptDecision::Temporary,
                    })
                }
                Step::Data => {
                    message = server.begin(&mx, &peer, ask).await;
                    mx.data(match message {
                        Some(_) => {
                            messages += 1;
                            DataDecision::Go
                        }
                        None => DataDecision::Busy,
                    })
                }
                Step::Body => {
                    let Some(message) = &mut message else {
                        bail!("a body outside a message")
                    };
                    if !message.keep(&mut body, &server.spool).await {
                        mx.fail_body();
                    }
                    continue;
                }
                Step::EndOfData { .. } => {
                    let Some(message) = message.take() else {
                        bail!("the end of no message")
                    };
                    mx.finish(server.finish(message, &mx, &peer).await)
                }
                // The session ended the message itself: too large, or it couldn't be kept.
                step @ (Step::Reply(_) | Step::Close(_)) => {
                    if let Some(message) = message.take() {
                        let outcome = match message.kept {
                            Some(_) => "too large",
                            None => "spool failed",
                        };
                        let took = Took {
                            data: ms(message.started),
                            ..Took::default()
                        };
                        message.log(message.received, outcome, &took);
                    }
                    step
                }
                step => step,
            };
            match step {
                Step::More => break,
                Step::Reply(reply) => write(&mut stream, &reply).await?,
                Step::Close(reply) => {
                    refuse(&mut stream, &reply).await;
                    return Ok(());
                }
                Step::StartTls(reply) => {
                    let Some(tls) = &server.tls else {
                        bail!("STARTTLS without a certificate")
                    };
                    write(&mut stream, &reply).await?;
                    // What was sent before the handshake is never looked at.
                    src = &[];
                    let handshake = async {
                        let _address = handshakes.acquire().await?;
                        let _all = server.handshakes.acquire().await?;
                        anyhow::Ok(tls.accept(stream).await?)
                    };
                    stream = Box::new(timeout(HANDSHAKE, handshake).await??);
                    peer.tls = true;
                    mx.tls_established();
                }
                _ => bail!("a step out of turn"),
            }
            deadline = Instant::now() + COMMAND;
        }
    }
}

impl Server {
    async fn recipient(&self, address: &str, from: IpAddr) -> Host {
        let host = address.rsplit_once('@').map_or("", |(_, host)| host);
        if !recordable(address) {
            return Host::Unclaimed;
        }
        self.api.host(host, from).await
    }
    /// A place for one more message, when there is one.
    async fn begin(&self, mx: &Mx, peer: &Peer, ask: bool) -> Option<Message> {
        let upload = self.uploads.begin(peer.ip)?;
        let now = Utc::now();
        let id = spool::new_id(now).ok()?;
        let received = spool::received(mx.helo(), peer.ip, &self.hostname, peer.tls, &id, now);
        let network = self.networks.of(peer.ip);
        let line = received.len();
        let (all, ours) = share(&self.spool, &network, line)?;
        let spool = match Spool::new(received).await {
            Ok(spool) => spool,
            Err(error) => {
                tracing::warn!(id, %error, "MX_SPOOL_FAILED");
                return None;
            }
        };
        let hosts: BTreeSet<_> = mx
            .recipients()
            .iter()
            .filter_map(|address| address.rsplit_once('@'))
            .map(|(_, host)| host)
            .collect();
        Some(Message {
            id,
            hosts: hosts.into_iter().collect::<Vec<_>>().join(","),
            ask,
            unquoted: mx.unquoted(),
            line,
            kept: Some((spool, all, ours)),
            network,
            head: vec![],
            received: 0,
            started: Instant::now(),
            last: Instant::now(),
            _upload: upload,
        })
    }
    /// Checks, stores and records a whole message. Its file, slot and place among its address's uploads are free again
    /// when this returns, and not before, so one address can't take every slot.
    async fn finish(&self, mut message: Message, mx: &Mx, peer: &Peer) -> Outcome {
        let mut took = Took {
            data: ms(message.started),
            ..Took::default()
        };
        let Some((spool, _all, _ours)) = message.kept.take() else {
            message.log(message.received, "spool failed", &took);
            return Outcome::Temporary;
        };
        let stored = match spool.finish() {
            Ok(stored) => stored,
            Err(error) => {
                tracing::warn!(id = message.id, %error, "MX_SPOOL_FAILED");
                message.log(message.received, "spool failed", &took);
                return Outcome::Temporary;
            }
        };
        let (name, outcome) = self.record(&message, &stored, mx, peer, &mut took).await;
        message.log(stored.size, name, &took);
        outcome
    }
    async fn record(
        &self,
        message: &Message,
        stored: &Stored,
        mx: &Mx,
        peer: &Peer,
        took: &mut Took,
    ) -> (&'static str, Outcome) {
        let start = Instant::now();
        // The address's share, its network's and then one of all: first come, first served, all in the one wait.
        let slot = timeout(SLOT, async {
            let (address, network) = self.slots.of(peer.ip);
            let address = address.acquire_owned().await?;
            let network = network.acquire_owned().await?;
            Ok::<_, AcquireError>((address, network, self.scans.acquire().await?))
        })
        .await;
        took.slot = ms(start);
        let Ok(Ok(_slot)) = slot else {
            return ("no free slot", Outcome::Temporary);
        };
        // Not when DATA began: the API takes a receive time of the last five minutes, and a slow message takes longer.
        let received_at = Utc::now();
        let headers = headers(&message.head);
        let start = Instant::now();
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
        let checked = self.checks.run(&mail).await;
        took.checks = ms(start);
        // The scanner client reports whether the scanners work, and a run that was cut off says nothing about it.
        let verdicts = match checked {
            Checked::Verdicts(verdicts) | Checked::CutOff(verdicts) => verdicts,
            Checked::Virus => return ("virus", Outcome::Virus),
            Checked::Unavailable => return ("checks unavailable", Outcome::Temporary),
        };
        // Before it is stored, so that nothing of a refused message is left.
        if message.ask {
            let start = Instant::now();
            let dropped = self.api.drops(mx.recipients(), &verdicts).await;
            took.ask = ms(start);
            if dropped {
                return ("refused", Outcome::Refused);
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
            return ("commit too large", Outcome::Temporary);
        };
        let start = Instant::now();
        let put = self.store.put(&commit.id, stored, request.sha256).await;
        took.store = ms(start);
        if put.is_err() {
            return ("not stored", Outcome::Temporary);
        }
        let start = Instant::now();
        let recorded = self.api.commit(&request).await;
        took.commit = ms(start);
        match recorded {
            Ok(1..) => ("accepted", Outcome::Accepted(commit.id)),
            Ok(0) => ("not_recorded", Outcome::Temporary),
            Err(NotRecorded) => ("commit failed", Outcome::Temporary),
        }
    }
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
/// Bytes of the disk budget and of a network's share of it, when there are that many.
fn share(
    budget: &Arc<Semaphore>,
    network: &Arc<Semaphore>,
    bytes: usize,
) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
    let bytes = bytes.try_into().ok()?;
    let all = budget.clone().try_acquire_many_owned(bytes).ok()?;
    Some((all, network.clone().try_acquire_many_owned(bytes).ok()?))
}
fn ms(since: Instant) -> u64 {
    since.elapsed().as_millis() as u64
}

impl Message {
    fn deadline(&self) -> Instant {
        let whole = DATA + Duration::from_secs(self.received / DATA_RATE);
        crate::transfer_deadline(self.started + whole, DATA_IDLE, self.last)
    }
    /// Takes the bytes out of `body`. False once the message can't be kept.
    async fn keep(&mut self, body: &mut Vec<u8>, budget: &Arc<Semaphore>) -> bool {
        let data = take(body);
        let Some((mut spool, mut all, mut ours)) = self.kept.take() else {
            return false;
        };
        let Some((more, more_ours)) = share(budget, &self.network, data.len()) else {
            tracing::warn!(id = self.id, "MX_SPOOL_FULL");
            return false;
        };
        all.merge(more);
        ours.merge(more_ours);
        let room = data.len().min(HEAD - self.head.len());
        self.head.extend_from_slice(&data[..room]);
        match spool.write(data).await {
            Ok(empty) => {
                *body = empty;
                self.kept = Some((spool, all, ours));
                true
            }
            Err(error) => {
                tracing::warn!(id = self.id, %error, "MX_SPOOL_FAILED");
                false
            }
        }
    }
    /// The one line about a finished message. Never addresses or content.
    fn log(&self, size: u64, outcome: &str, took: &Took) {
        tracing::info!(
            id = self.id,
            size,
            outcome,
            data_ms = took.data,
            slot_ms = took.slot,
            checks_ms = took.checks,
            ask_ms = took.ask,
            store_ms = took.store,
            commit_ms = took.commit,
            quoted_normalized = self.unquoted,
            hosts = self.hosts,
            "MX_MESSAGE"
        );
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
        fake::{FakeApi, FakeStore, Fault, KEY, fast, really, still, until, within},
        listen, store,
    };
    use super::*;
    use crate::admission::Caps;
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
    pub const TOO_MANY_MESSAGES: &str = "421 4.7.0 Too many messages on this connection";
    pub const TOO_MANY_CONNECTIONS: &str = "421 4.7.0 Too many connections, try again later";
    pub const LATER: &str = "451 4.3.0 Try again later";
    const LOOKUP_LATER: &str = "451 4.4.3 Try again later";
    const NOT_KEPT: &str = "550 5.7.1 Message refused";

    pub struct Settings {
        pub scans: usize,
        pub uploads: u32,
        pub handshakes: usize,
        pub spool: usize,
        /// A network's share of it; a quarter of it unless set.
        pub network: Option<usize>,
        /// An address's and a network's share of the check slots; 4 and a quarter of them unless set.
        pub slot_shares: Option<(usize, usize)>,
        pub limits: Limits,
        pub caps: Caps,
        pub tls: bool,
    }
    impl Default for Settings {
        fn default() -> Self {
            Self {
                scans: 32,
                uploads: UPLOADS,
                handshakes: HANDSHAKES,
                spool: 1 << 30,
                network: None,
                slot_shares: None,
                limits: listen::LIMITS,
                caps: Caps {
                    total: 1000,
                    per_subnet: 1000,
                    per_ip: 1000,
                    paced: false,
                },
                tls: false,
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
            let server = Arc::new(Server {
                hostname: "mx.example.net".into(),
                limits: settings.limits,
                tls: settings.tls.then(|| TlsAcceptor::from(Arc::new(tls))),
                api: Api::new(&api.url, KEY.into(), ready.clone()).unwrap(),
                store: store::tests::client(&store, &ready).await,
                checks,
                ready,
                scans: Arc::new(Semaphore::new(settings.scans)),
                slots: {
                    let quarter = (settings.scans / 4).max(1);
                    let (address, network) =
                        settings.slot_shares.unwrap_or((SLOTS_PER_ADDRESS, quarter));
                    Shares::new(address, network)
                },
                uploads: Arc::new(Uploads::new(settings.uploads)),
                handshakes: Semaphore::new(settings.handshakes),
                spool: Arc::new(Semaphore::new(settings.spool)),
                networks: Networks::new(settings.network.unwrap_or(settings.spool / 4)),
                connections: Arc::new(Mutex::new(admission::Limits::new(settings.caps))),
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let health = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (stop, stopping) = watch::channel(false);
            Self {
                store,
                api,
                checks: scripted,
                addr: listener.local_addr().unwrap(),
                health: health.local_addr().unwrap(),
                task: tokio::spawn(listen::serve(server.clone(), listener, health, stopping)),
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
            tokio::spawn(async move { serve(&server, accepted, ip, &handshakes, stop).await });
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
        }
        pub fn no_network_holds_anything(&self) -> bool {
            let shares = self.server.networks.shares.lock().unwrap();
            shares.values().all(|share| share.strong_count() == 0)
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
        tcp.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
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
    pub fn accepted(reply: &str) -> Option<&str> {
        reply.strip_prefix("250 2.0.0 Ok: ")
    }
    /// A message as it goes over the wire, with its end.
    fn stuffed(body: &[u8]) -> Vec<u8> {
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
        for reply in done {
            lab.arrived(reply, BODY);
        }
        until(|| slots_free(&lab)).await;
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
        let (log, _guard) = Log::capture();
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
        assert_eq!(log.closed(), ["draining"; 4]);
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
        lab.holds(&[]);
        lab.task.await.unwrap().unwrap();
        Lab::start().await.delivers().await;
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
    async fn a_host_removed_lately_is_answered_451_at_rcpt_and_takes_mail_again_once_added_back() {
        let lab = Lab::start().await;
        lab.api.claim("t2.example.net");
        lab.api.remove(HOST);
        let mut client = lab.open().await;
        assert_eq!(client.envelope(&[TO]).await, Err(LOOKUP_LATER.to_owned()));
        // The transaction's other recipients are taken; the removed host's stays with its sender.
        let other = client.say("RCPT TO:<b@t2.example.net>").await;
        assert_eq!(other, "250 2.1.5 Recipient ok");
        let reply = client.data(BODY).await;
        let id = accepted(&reply).unwrap_or_else(|| panic!("{reply}"));
        let recipients = &lab.api.commits()[id]["recipients"];
        assert_eq!(*recipients, json!(["b@t2.example.net"]));
        // Added back, it takes mail within seconds.
        lab.api.add_back(HOST);
        pass(Duration::from_secs(2)).await;
        lab.delivers().await;
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_host_removed_after_rcpt_is_answered_451_and_its_retry_waits_at_rcpt() {
        let lab = Lab::start().await;
        lab.api.claim("t2.example.net");
        let mut client = lab.open().await;
        client.envelope(&[TO, "b@t2.example.net"]).await.unwrap();
        lab.api.remove(HOST);
        assert_eq!(client.data(BODY).await, LATER);
        assert!(lab.api.commits().is_empty());
        // The claim the server remembers runs out, and the sender tries again.
        pass(Duration::from_secs(60)).await;
        let retry = client.envelope(&[TO]).await;
        assert_eq!(retry, Err(LOOKUP_LATER.to_owned()));
        let other = client.say("RCPT TO:<b@t2.example.net>").await;
        assert_eq!(other, "250 2.1.5 Recipient ok");
        let reply = client.data(BODY).await;
        let id = accepted(&reply).unwrap_or_else(|| panic!("{reply}"));
        let recipients = &lab.api.commits()[id]["recipients"];
        assert_eq!(*recipients, json!(["b@t2.example.net"]));
        lab.holds(&[]);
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
        lab.holds(&[refusal]);
    }
    #[tokio::test]
    async fn a_virus_is_refused_and_nothing_is_stored() {
        let lab = Lab::start().await;
        lab.checks.script([Scan::Virus]);
        let refusal = "550 5.7.1 Message refused: it contains a virus";
        assert_eq!(lab.deliver(BODY).await, refusal);
        assert_eq!((lab.store.put.calls(), lab.api.commit.calls()), (0, 0));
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
    #[tokio::test]
    async fn handshakes_past_the_limit_wait_their_turn_or_are_closed() {
        // Below, at and above one address's own share of four.
        for handshakes in [2, 4, 100] {
            let lab = Lab::with(Settings {
                tls: true,
                handshakes,
                ..Settings::default()
            })
            .await;
            let start = |mut client: Client| async {
                assert!(client.say("STARTTLS").await.starts_with("220"));
                client
            };
            // Any number of clients that go on at once are all served.
            let mut clients = vec![];
            for _ in 0..12 {
                clients.push(start(lab.open().await).await);
            }
            let shaken = clients.into_iter().map(|client| client.handshake(&lab));
            for mut client in join_all(shaken).await {
                assert!(client.say("EHLO c.example.org").await.starts_with("250"));
            }
            // Ones that don't hold every place, and nothing else.
            let began = Instant::now();
            let mut stalled = vec![];
            for _ in 0..12 {
                stalled.push(start(lab.open().await).await);
            }
            let held = handshakes.min(4);
            until(|| lab.server.handshakes.available_permits() == handshakes - held).await;
            lab.delivers().await;
            pass(HANDSHAKE).await;
            for mut client in stalled {
                assert_eq!(client.reply().await, "");
            }
            assert!(began.elapsed() < HANDSHAKE + Duration::from_secs(5));
            // All of them are free again.
            assert_eq!(lab.server.handshakes.available_permits(), handshakes);
            let mut client = start(lab.open().await).await.handshake(&lab).await;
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
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_connection_ends_after_a_hundred_messages() {
        let (log, _guard) = Log::capture();
        let lab = Lab::start().await;
        let mut client = lab.open().await;
        for _ in 0..MESSAGES {
            client.envelope(&[TO]).await.unwrap();
            let reply = client.data(b"\r\n").await;
            lab.arrived(&reply, b"\r\n");
        }
        assert_eq!(client.reply().await, TOO_MANY_MESSAGES);
        assert_eq!(client.reply().await, "");
        assert_eq!(log.closed(), ["message_limit"]);
        assert_eq!(lab.api.commits().len(), 100);
        lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_recipient_the_api_cannot_take_is_refused_without_a_lookup() {
        let lab = Lab::start().await;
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
        assert_eq!(lab.api.host.calls(), 0);
        assert!(
            client
                .say(&format!("RCPT TO:<{TO}>"))
                .await
                .starts_with("250")
        );
        let reply = client.data(BODY).await;
        // Only the ordinary recipient is in the commit.
        lab.arrived(&reply, BODY);
        assert_eq!(lab.api.host.calls(), 1);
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
        assert_eq!(lab.api.host.calls(), 1);
        lab.holds(&[refusal]);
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
            let log = Self::default();
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .json()
                .flatten_event(true)
                .with_writer(move || writer.clone())
                .finish();
            let guard = tracing::subscriber::set_default(subscriber);
            // A line's first use may be another test's, whose thread has no subscriber and turns it off.
            tracing::callsite::rebuild_interest_cache();
            (log, guard)
        }
        /// The lines with this message.
        pub fn lines(&self, message: &str) -> Vec<Value> {
            let text = self.text();
            let lines = text.lines().map(|line| serde_json::from_str(line).unwrap());
            lines
                .filter(|line: &Value| line["message"] == message)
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
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
        /// The lines about finished messages.
        fn messages(&self) -> Vec<Value> {
            self.lines("MX_MESSAGE")
        }
        /// The reason of each connection closed before a message, from lines that have nothing else.
        pub fn closed(&self) -> Vec<String> {
            let lines = self.lines("MX_CLOSED");
            let only = ["timestamp", "level", "target", "message", "reason"];
            for line in &lines {
                let fields = line.as_object().unwrap();
                assert!(
                    fields.keys().all(|key| only.contains(&key.as_str())),
                    "{line}"
                );
            }
            let reasons = lines.iter().map(|line| line["reason"].as_str().unwrap());
            reasons.map(str::to_owned).collect()
        }
    }
    #[tokio::test]
    async fn the_log_line_tells_a_message_recorded_nowhere_from_a_failed_commit() {
        let (log, _guard, lab) = Log::lab().await;
        // The API answers that it recorded nothing.
        let mut client = lab.open().await;
        client.envelope(&[TO]).await.unwrap();
        lab.api.unclaim(HOST);
        assert_eq!(client.data(BODY).await, LATER);
        // It doesn't answer.
        lab.api.claim(HOST);
        lab.api.commit.always(Fault::Status(500));
        assert_eq!(fast(lab.deliver(BODY)).await, LATER);
        let outcomes: Vec<_> = log
            .messages()
            .iter()
            .map(|l| l["outcome"].clone())
            .collect();
        assert_eq!(outcomes, ["not_recorded", "commit failed"]);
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
    #[tokio::test]
    async fn a_recipient_sent_with_quotes_it_does_not_need_is_recorded_without_them() {
        let (log, _guard, lab) = Log::lab().await;
        let mut client = lab.open().await;
        let to = [
            "\"Postmaster\"@t1.example.net",
            "\"a b\"@t1.example.net",
            "c@t1.example.net",
        ];
        let refusal = "550 5.7.1 No mail is received here for that domain";
        assert_eq!(client.envelope(&to).await, Err(refusal.to_owned()));
        assert!(
            client
                .say("RCPT TO:<c@t1.example.net>")
                .await
                .starts_with("250")
        );
        let reply = client.data(BODY).await;
        let id = accepted(&reply).unwrap_or_else(|| panic!("{reply}"));
        let recipients = &lab.api.commits()[id]["recipients"];
        assert_eq!(
            *recipients,
            json!(["postmaster@t1.example.net", "c@t1.example.net"])
        );
        let lines = log.messages();
        assert_eq!(lines[0]["quoted_normalized"], 1);
        lab.holds(&[refusal]);
    }
    #[tokio::test]
    async fn the_log_line_has_hosts_but_no_addresses_and_no_content() {
        let (log, _guard, lab) = Log::lab().await;
        lab.api.claim("t2.example.net");
        let mut client = lab.open().await;
        let to = [
            "secret@t1.example.net",
            "b@t2.example.net",
            "c@t1.example.net",
        ];
        client.envelope(&to).await.unwrap();
        let reply = client.data(BODY).await;
        let id = accepted(&reply).unwrap();
        let (text, lines) = (log.text(), log.messages());
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["id"], id);
        assert_eq!(lines[0]["outcome"], "accepted");
        assert_eq!(lines[0]["hosts"], "t1.example.net,t2.example.net");
        assert_eq!(lines[0]["size"], lab.store.object(id).unwrap().bytes.len());
        for stage in [
            "data_ms",
            "slot_ms",
            "checks_ms",
            "ask_ms",
            "store_ms",
            "commit_ms",
        ] {
            assert!(lines[0][stage].is_u64());
        }
        for private in ["secret", "Hello", "s@example.org"] {
            assert!(!text.contains(private));
        }
        lab.holds(&[]);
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
                    } else if reply == TOO_MANY_MESSAGES {
                        // The connection has had its hundred messages.
                        client = lab.open().await;
                    } else {
                        assert!(reply.starts_with('4'), "{reply:?}");
                        let reset = client.say("RSET").await;
                        // Or the message that failed was the connection's hundredth.
                        match reset.as_str() {
                            "250 2.0.0 Ok" => (),
                            TOO_MANY_MESSAGES => client = lab.open().await,
                            _ => panic!("{reply:?} {reset:?}"),
                        }
                    }
                    if n % 20 == 0 {
                        let bye = client.say("QUIT").await;
                        assert!(
                            ["221 2.0.0 Bye", TOO_MANY_MESSAGES].contains(&bye.as_str()),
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
