mod admission;
mod hints;
mod mx;
mod remote;
mod upload;
use admission::{Limits, Slot};
use anyhow::{Context, Result, anyhow};
use mailgw_core::{
    imap::Imap,
    session::{Account, Action, Protocol, Reply},
    smtp::{Caps, Sink, Smtp},
    store::Memory,
    wire::{Error as FrameError, Event, Frame},
};
use std::{
    env,
    fs::File,
    io::Read,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}
type Stream = Box<dyn Transport>;
const IO: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_secs(1800);
/// SMTP DATA may pause this long between reads (RFC 5321 4.5.3.2.6 suggests minutes for slow links).
const DATA_IDLE: Duration = Duration::from_secs(180);
/// The most an SMTP DATA transfer or an IMAP APPEND literal may take in total, however steady its trickle:
/// a 36 MiB message at about 60 KB/s. Without it, a line every DATA_IDLE holds a DATA permit forever.
const DATA_MAX: Duration = Duration::from_secs(600);
/// Between commands before sign-in: long enough for a mobile client on a slow link.
const PREAUTH_IDLE: Duration = Duration::from_secs(15);
struct State {
    store: Memory,
    caps: Caps,
}
struct Gateway {
    api: Option<Arc<remote::Api>>,
    events: Arc<hints::Hints>,
    stop: watch::Sender<bool>,
    sockets: Arc<Semaphore>,
    uploads: Arc<Semaphore>,
    smtp_data: Arc<Semaphore>,
    responses: Arc<Semaphore>,
    handshakes: Semaphore,
    per_inbox: Mutex<std::collections::HashMap<String, std::sync::Weak<Semaphore>>>,
    /// Open sessions per inbox (IMAP and SMTP together) and per send-only key.
    limit: usize,
    key_limit: usize,
    tls: TlsAcceptor,
    account: Account,
    state: Mutex<State>,
    changed: watch::Sender<u64>,
    slots: Arc<Semaphore>,
    limits: Arc<Mutex<Limits>>,
    preauth: Duration,
}
#[derive(Clone, Copy)]
struct Port {
    protocol: Protocol,
    implicit: bool,
}
enum Core {
    Imap(Imap),
    Smtp(Smtp),
}
impl Core {
    fn new(p: Protocol, tls: bool) -> Self {
        match p {
            Protocol::Imap => Self::Imap(Imap::new(tls)),
            Protocol::Smtp => Self::Smtp(Smtp::new(tls)),
        }
    }
}
impl Gateway {
    fn step(&self, core: &mut Core, bytes: &[u8]) -> Result<Reply> {
        let now = chrono::Utc::now().fixed_offset();
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("store unavailable"))?;
        let State { store, caps } = &mut *state;
        let rev = store.revision();
        let r = match core {
            Core::Imap(i) => i.step(bytes, &self.account, store, now),
            Core::Smtp(s) => s.step(bytes, &self.account, &mut Sink { store, caps }, now),
        };
        if store.revision() != rev {
            self.changed.send_replace(store.revision());
        }
        Ok(r)
    }
    async fn accept_tls(
        &self,
        stream: Stream,
        deadline: Instant,
        peer: &Semaphore,
    ) -> Result<Stream> {
        let deadline = deadline.min(Instant::now() + Duration::from_secs(4));
        let _peer = timeout_at(deadline, peer.acquire()).await??;
        let _permit = timeout_at(deadline, self.handshakes.acquire()).await??;
        Ok(Box::new(
            timeout_at(deadline, self.tls.accept(stream)).await??,
        ))
    }
    #[tracing::instrument(skip_all,fields(imap=port.protocol==Protocol::Imap,implicit_tls=port.implicit))]
    async fn serve(&self, tcp: TcpStream, port: Port, ip: IpAddr, slot: Slot) -> Result<()> {
        let start = slot.accepted;
        let auth_deadline = start + self.preauth;
        let greeting_deadline = auth_deadline.min(start + PREAUTH_IDLE);
        // SMTP never closes silently: a client that waits too long learns why (RFC 5321 4.5.3.2).
        let smtp = port.protocol == Protocol::Smtp;
        const TIMED_OUT: &[u8] = b"421 4.4.2 Timeout\r\n";
        timeout_at(greeting_deadline, tokio::time::sleep_until(slot.after)).await?;
        tcp.set_nodelay(true)?;
        if port.implicit {
            let mut prefix = [0];
            anyhow::ensure!(
                timeout_at(greeting_deadline, tcp.peek(&mut prefix)).await?? > 0,
                "closed before TLS"
            );
        }
        let mut stream: Stream = Box::new(tcp);
        if port.implicit {
            stream = self
                .accept_tls(stream, greeting_deadline, &slot.tls)
                .await?
        }
        let mut core = Core::new(port.protocol, port.implicit);
        let greeting = match &core {
            Core::Imap(i) => format!(
                "* OK [CAPABILITY {}] imap.nightmail.dev Nightmail ready\r\n",
                i.capabilities()
            ),
            Core::Smtp(_) => "220 smtp.nightmail.dev ESMTP Nightmail ready\r\n".into(),
        };
        timeout_at(greeting_deadline, write(&mut stream, greeting.as_bytes())).await??;
        let mut changed = self.changed.subscribe();
        let mut feed = None;
        let mut login_generation = 0;
        // A send-only key's expiry (remote.rs Principal::until): the session ends then, as when it is revoked.
        let mut expiry: Option<Instant> = None;
        let mut stop = self.stop.subscribe();
        if *stop.borrow() {
            return Ok(());
        }
        let mut commands = admission::Bucket::new(start, 200, 50);
        let identity = self.api.as_ref().map(|api| remote::Login {
            deadline: auth_deadline.into_std(),
            api: api.clone(),
            principal: Mutex::new(None),
            unavailable: false.into(),
            locked: false.into(),
            limits: self.limits.clone(),
            ip,
        });
        let mut backend: Option<remote::Store> = None;
        let mut stale = false;
        let mut slot = Some(slot);
        let mut login = None;
        let mut failures = 0;
        let mut frame = Frame::default();
        let mut data_permit = None;
        let mut spool: Option<upload::Upload> = None;
        let mut discard = 0usize;
        let mut literal_until = Instant::now();
        let mut terminator = 0usize;
        let mut buf = [0u8; 4096];
        let mut deadline = auth_deadline.min(Instant::now() + Duration::from_secs(5));
        const KEEPALIVE: Duration = Duration::from_secs(240);
        let mut heartbeat = Instant::now() + KEEPALIVE;
        loop {
            let idling = matches!(&core,Core::Imap(i) if i.idling());
            // A literal, kept or discarded, gets IO per read and DATA_MAX in all.
            let read_deadline = if spool.is_some() || discard > 0 {
                transfer_deadline(literal_until, IO, Instant::now())
            } else {
                deadline
            };
            let read = tokio::select! {
                biased;
                _=tokio::time::sleep_until(read_deadline)=>{if smtp{refuse(&mut stream,TIMED_OUT).await}break},
                _=stop.changed()=>{write(&mut stream,restarting(port.protocol)).await?;break},
                _=until(expiry)=>{write(&mut stream,expired(port.protocol)).await?;break},
                event=async {match &mut feed{Some((_,rx))=>next_hint(rx).await,None=>std::future::pending().await}}=>{
                    let generation=event?;
                    if generation.auth!=login_generation{write(&mut stream,match port.protocol{Protocol::Imap=>b"* BYE Credential changed\r\n",Protocol::Smtp=>b"421 4.7.0 Credential changed\r\n"}).await?;break}
                    stale=true;
                    if idling && let Some(store)=backend.as_mut() && let Core::Imap(i)=&mut core {
                        let r = tokio::task::block_in_place(|| store.wake(i, &mut stale)).unwrap_or_else(snapshot_bye);
                        write(&mut stream, &r.bytes).await?;
                        if r.action == Action::Close {break}
                    }
                    continue
                },
                n=stream.read(&mut buf)=>n?,
                _=tokio::time::sleep_until(heartbeat),if idling=>{
                    write(&mut stream,b"* OK Still here\r\n").await?;
                    heartbeat=Instant::now()+KEEPALIVE;
                    continue
                },
                ch=changed.changed(),if idling=>{
                    ch?;
                    if let Core::Imap(i)=&mut core {
                        let r={let s=self.state.lock().map_err(|_|anyhow!("store unavailable"))?;i.update(&s.store)};
                        write(&mut stream,&r.bytes).await?;
                        if r.action==Action::Close {break}
                    }
                    continue
                }
            };
            if read == 0 {
                break;
            }
            let mut src = &buf[..read];
            while !src.is_empty() {
                if discard > 0 {
                    let n = discard.min(src.len());
                    discard -= n;
                    src = &src[n..];
                    if discard == 0 {
                        deadline = Instant::now() + IDLE;
                    }
                    continue;
                }
                if let Some(u) = spool.as_mut() {
                    if u.remaining != 0 {
                        let n = u.remaining.min(src.len());
                        u.write(&src[..n]).await?;
                        src = &src[n..];
                        if src.is_empty() {
                            break;
                        }
                    }
                    let needed = &b"\r\n"[terminator..];
                    let n = src.len().min(needed.len());
                    anyhow::ensure!(src[..n] == needed[..n], "invalid append terminator");
                    terminator += n;
                    src = &src[n..];
                    if terminator < 2 {
                        break;
                    }
                }
                let was_partial = frame.partial();
                let stream_body = backend.is_some() && matches!(&core,Core::Imap(i) if !i.idling());
                let framed = if let Some(u) = spool.take() {
                    terminator = 0;
                    backend.as_mut().context("missing upload owner")?.upload = Some(u);
                    frame.consume_mode(&mut &b"\r\n"[..], true, true, true)
                } else {
                    frame.consume_mode(
                        &mut src,
                        port.protocol == Protocol::Imap,
                        login.is_some() && !idling,
                        stream_body,
                    )
                };
                let event = match framed {
                    Ok(event) => event,
                    // The rest of the stream can't be framed, so the session ends, with a reply:
                    // a bare LF anywhere, DATA included, or an overlong line.
                    Err(e) => {
                        if smtp {
                            let reply: &[u8] = match e {
                                FrameError::Limit => b"500 5.5.2 Line too long\r\n",
                                FrameError::Syntax => b"500 5.5.2 Lines must end with CRLF\r\n",
                            };
                            refuse(&mut stream, reply).await
                        }
                        return Err(e.into());
                    }
                };
                if login.is_some() && !was_partial && frame.partial() {
                    deadline = match &data_permit {
                        Some((_, total)) => transfer_deadline(*total, DATA_IDLE, Instant::now()),
                        None => Instant::now() + IO,
                    }
                }
                let bytes = match event {
                    Event::AppendBody { len, sync } => {
                        let store = backend.as_mut().context("missing upload owner")?;
                        // The byte rate delays an upload rather than refusing it: an import tool
                        // (imapsync) keeps going at the credential's pace. The wait holds no upload
                        // permit, and shutdown or the credential's expiry still end the session.
                        let wait = store
                            .upload_rate
                            .lock()
                            .map_err(|_| anyhow!("limits unavailable"))?
                            .reserve(Instant::now(), len.div_ceil(1024).max(1) as u64);
                        tokio::select! {
                            biased;
                            _ = stop.changed() => {
                                write(&mut stream, restarting(port.protocol)).await?;
                                return Ok(());
                            }
                            _ = until(expiry) => {
                                write(&mut stream, expired(port.protocol)).await?;
                                return Ok(());
                            }
                            _ = tokio::time::sleep_until(wait) => {}
                        }
                        let permit = admission::Reservation::take_within(
                            self.uploads.clone(),
                            Some(store.lanes.pools(|s| &s.uploads)),
                            1,
                            admission::UPLOAD_WAIT,
                        )
                        .await;
                        if permit.is_none() {
                            let mut no = frame.tag().to_vec();
                            no.extend_from_slice(b" NO [LIMIT] Upload capacity busy\r\n");
                            write(&mut stream, &no).await?;
                            frame = Frame::default();
                            if !sync {
                                discard = len + 2;
                                literal_until = Instant::now() + DATA_MAX;
                            }
                            deadline = Instant::now() + IDLE;
                            continue;
                        }
                        spool = Some(upload::Upload::new(
                            len,
                            permit.context("reservation missing")?,
                        )?);
                        literal_until = Instant::now() + DATA_MAX;
                        deadline = Instant::now() + IDLE;
                        if sync {
                            write(&mut stream, b"+ Ready for literal\r\n").await?;
                        }
                        continue;
                    }
                    Event::More => break,
                    Event::Continue => {
                        write(&mut stream, b"+ Ready for literal\r\n").await?;
                        continue;
                    }
                    Event::Complete(bytes) => bytes,
                };
                if !matches!(&core,Core::Smtp(s) if s.receiving_data()) {
                    while !commands.take(Instant::now(), 1) {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
                if login.is_none() && Instant::now() >= auth_deadline {
                    if smtp {
                        refuse(&mut stream, TIMED_OUT).await
                    }
                    return Ok(());
                }
                let verb = bytes
                    .split(|b| b.is_ascii_whitespace())
                    .nth(1)
                    .unwrap_or_default();
                let _response = if login.is_some()
                    && matches!(core, Core::Imap(_))
                    && [b"FETCH".as_slice(), b"UID", b"SEARCH"]
                        .iter()
                        .any(|v| verb.eq_ignore_ascii_case(v))
                {
                    let shares = backend.as_ref().map(|s| s.lanes.pools(|s| &s.responses));
                    let Some(permit) =
                        admission::Reservation::take(self.responses.clone(), shares, 1).await
                    else {
                        let mut no = bytes.split(|b| *b == b' ').next().unwrap_or(b"*").to_vec();
                        no.extend_from_slice(b" NO [LIMIT] Response capacity busy\r\n");
                        write(&mut stream, &no).await?;
                        continue;
                    };
                    Some(permit)
                } else {
                    None
                };
                let mut r = if let Some(identity) = &identity {
                    tokio::task::block_in_place(|| -> Result<Reply> {
                        let now = chrono::Utc::now().fixed_offset();
                        if let Some(store) = backend.as_mut() {
                            store.deadline = std::time::Instant::now() + remote::COMMAND;
                            Ok(match &mut core {
                                // Store::imap refreshes a stale snapshot, steps the core and
                                // finishes the command (drops an unclaimed APPEND spool). A long
                                // response goes to the client as it is built.
                                Core::Imap(i) => {
                                    let handle = tokio::runtime::Handle::current();
                                    let mut sink = |out: &[u8]| {
                                        handle.block_on(write(&mut stream, out)).is_ok()
                                    };
                                    store
                                        .imap(i, &bytes, identity, &mut stale, now, Some(&mut sink))
                                        .unwrap_or_else(snapshot_bye)
                                }
                                Core::Smtp(s) => {
                                    let reply = s.step(&bytes, identity, store, now);
                                    if !s.receiving_data() {
                                        store.finish_command();
                                    }
                                    reply
                                }
                            })
                        } else {
                            Ok(match &mut core {
                                Core::Imap(i) => {
                                    i.step(&bytes, identity, &mut Memory::default(), now)
                                }
                                Core::Smtp(s) => {
                                    s.step(&bytes, identity, &mut remote::Offline, now)
                                }
                            })
                        }
                    })?
                } else {
                    self.step(&mut core, &bytes)?
                };
                if matches!(&core,Core::Smtp(s) if s.receiving_data()) {
                    if data_permit.is_none() {
                        let shares = backend.as_ref().map(|s| s.lanes.pools(|s| &s.data));
                        let Some(permit) = admission::Reservation::take_within(
                            self.smtp_data.clone(),
                            shares,
                            1,
                            admission::UPLOAD_WAIT,
                        )
                        .await
                        else {
                            if let Core::Smtp(s) = &mut core {
                                s.refuse_data();
                            }
                            if let Some(store) = backend.as_mut() {
                                store.discard_spool();
                            }
                            write(&mut stream, b"452 4.3.1 Submission capacity busy\r\n").await?;
                            continue;
                        };
                        data_permit = Some((permit, Instant::now() + DATA_MAX));
                    }
                } else {
                    drop(data_permit.take());
                    if let Some(store) = backend.as_mut() {
                        store.discard_spool();
                    }
                }
                if login.is_none() && Instant::now() >= auth_deadline {
                    if smtp {
                        refuse(&mut stream, TIMED_OUT).await
                    }
                    return Ok(());
                }
                if r.action == Action::Login {
                    let slots = if let Some(auth) = &identity {
                        let p = auth
                            .principal
                            .lock()
                            .map_err(|_| anyhow!("login unavailable"))?
                            .clone()
                            .context("missing principal")?;
                        let mut m = self
                            .per_inbox
                            .lock()
                            .map_err(|_| anyhow!("limits unavailable"))?;
                        m.retain(|_, s| s.strong_count() > 0);
                        let slots = m
                            .get(&p.inbox)
                            .and_then(std::sync::Weak::upgrade)
                            .unwrap_or_else(|| {
                                // A send-only key's principal is the key itself (api/src/protocol/relay.ts).
                                let relay = p.kid.starts_with("key_") || p.kid.starts_with("mbk_");
                                Arc::new(Semaphore::new(if relay {
                                    self.key_limit
                                } else {
                                    self.limit
                                }))
                            });
                        m.insert(p.inbox.clone(), Arc::downgrade(&slots));
                        let sub = self.events.subscribe(&p.inbox);
                        login_generation = sub.1.borrow().auth;
                        expiry = p.until().map(Instant::from_std);
                        anyhow::ensure!(
                            auth.api.current(&p),
                            "authentication changed during login"
                        );
                        feed = Some(sub);
                        backend = Some(remote::Store::new(auth.api.clone(), p)?);
                        slots
                    } else {
                        self.slots.clone()
                    };
                    let shared = backend
                        .as_ref()
                        .map_or_else(|| Some(Vec::new()), |s| s.lanes.session());
                    let Some(permit) = slots.try_acquire_owned().ok().zip(shared) else {
                        write(
                            &mut stream,
                            match port.protocol {
                                Protocol::Imap => b"* BYE [LIMIT] Session limit\r\n",
                                Protocol::Smtp => b"421 4.7.0 Session limit\r\n",
                            },
                        )
                        .await?;
                        return Ok(());
                    };
                    login = Some(permit);
                    drop(slot.take());
                }
                if r.action == Action::Failure {
                    failures += 1;
                    let protocol = match port.protocol {
                        Protocol::Imap => "imap",
                        Protocol::Smtp => "smtp",
                    };
                    if identity
                        .as_ref()
                        .is_some_and(|i| i.locked.swap(false, std::sync::atomic::Ordering::Relaxed))
                    {
                        // Locked out after repeated failures: even the right password is refused for now,
                        // so say to try later rather than that the password is wrong.
                        failures -= 1;
                        tracing::info!(
                            service = "gateway",
                            event = "auth",
                            code = "GATEWAY_AUTH_LOCKED",
                            protocol,
                            "login refused during lockout"
                        );
                        rewrite_auth_unavailable(&mut r, port.protocol, "Try again later");
                    } else if identity.as_ref().is_some_and(|i| {
                        i.unavailable
                            .swap(false, std::sync::atomic::Ordering::Relaxed)
                    }) {
                        failures -= 1;
                        tracing::error!(
                            service = "gateway",
                            event = "auth",
                            code = "GATEWAY_AUTH_UNAVAILABLE",
                            protocol,
                            "authentication service unavailable"
                        );
                        rewrite_auth_unavailable(
                            &mut r,
                            port.protocol,
                            "Authentication service unavailable",
                        );
                    } else {
                        tracing::info!(
                            service = "gateway",
                            event = "auth",
                            code = "GATEWAY_AUTH_FAILED",
                            protocol,
                            reason = "credentials_denied",
                            "login refused"
                        );
                    }
                    tokio::time::sleep_until(
                        auth_deadline.min(Instant::now() + Duration::from_secs(1)),
                    )
                    .await;
                }
                if login.is_none() {
                    timeout_at(auth_deadline, write(&mut stream, &r.bytes)).await??;
                } else {
                    write(&mut stream, &r.bytes).await?;
                }
                if failures >= 3 || r.action == Action::Close {
                    timeout(IO, stream.shutdown()).await??;
                    return Ok(());
                }
                if r.action == Action::Upgrade {
                    if !src.is_empty() {
                        return Ok(());
                    }
                    stream = self
                        .accept_tls(
                            stream,
                            auth_deadline,
                            &slot.as_ref().context("missing preauth slot")?.tls,
                        )
                        .await?;
                    core = Core::new(port.protocol, true);
                }
                deadline = if let Some((_, total)) = &data_permit {
                    transfer_deadline(*total, DATA_IDLE, Instant::now())
                } else if login.is_some() {
                    Instant::now() + IDLE
                } else {
                    auth_deadline.min(Instant::now() + PREAUTH_IDLE)
                };
            }
        }
        Ok(())
    }
}
/// The next read's deadline in a transfer: `idle` from now, but never past the transfer's total.
fn transfer_deadline(until: Instant, idle: Duration, now: Instant) -> Instant {
    until.min(now + idle)
}
async fn until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}
fn restarting(p: Protocol) -> &'static [u8] {
    match p {
        Protocol::Imap => b"* BYE [UNAVAILABLE] Restarting\r\n",
        Protocol::Smtp => b"421 4.3.2 Restarting\r\n",
    }
}
fn expired(p: Protocol) -> &'static [u8] {
    match p {
        Protocol::Imap => b"* BYE Credential expired\r\n",
        Protocol::Smtp => b"421 4.7.0 Credential expired\r\n",
    }
}
fn snapshot_bye(e: mailgw_core::store::Error) -> Reply {
    Reply {
        action: Action::Close,
        ..Reply::one(&format!("* BYE {e}"))
    }
}
/// A last reply before the server closes. Unread input at close would reset the connection and could
/// lose the reply, so the write side closes first and what the client still sends is read and dropped.
async fn refuse(stream: &mut Stream, reply: &[u8]) {
    if write(stream, reply).await.is_ok() {
        close_gently(stream).await;
    }
}
/// After a last reply was written: half-closes and reads what the peer still sends, for a while, so that the reply isn't
/// lost to a reset.
async fn close_gently(stream: &mut Stream) {
    if timeout(Duration::from_secs(1), stream.shutdown())
        .await
        .is_ok()
    {
        let mut sink = [0u8; 4096];
        let drain = async { while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {} };
        timeout(Duration::from_secs(2), drain).await.ok();
    }
}
/// A reply, in pieces that each have IO to go out: a long response ends on 30 s without progress, not on its total.
async fn write(stream: &mut Stream, data: &[u8]) -> Result<()> {
    for piece in data.chunks(256 << 10) {
        timeout(IO, async {
            stream.write_all(piece).await?;
            stream.flush().await
        })
        .await??;
    }
    Ok(())
}
fn setting<T: std::str::FromStr>(name: &str, default: T) -> Result<T> {
    match env::var(name) {
        Ok(s) => s.parse().map_err(|_| anyhow!("Invalid {name}")),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(e.into()),
    }
}
fn tls_materials(
    cert: impl Read,
    key: impl Read,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    Ok((
        CertificateDer::pem_reader_iter(cert).collect::<Result<_, _>>()?,
        PrivateKeyDer::from_pem_reader(key).context("No TLS private key")?,
    ))
}

/// The API that real mode authenticates against, from MAILGW_API_TOKEN and MAILGW_API_URL. The URL has no default:
/// a task started without one would send app-password logins to another installation, so the gateway won't start.
fn api_backend(token: Option<String>, url: Option<String>) -> Result<Option<Arc<remote::Api>>> {
    token
        .map(|key| {
            let url = url.context("MAILGW_API_URL is required with MAILGW_API_TOKEN")?;
            remote::Api::new(url, key).map(Arc::new)
        })
        .transpose()
}

#[tokio::main]
async fn main() -> Result<()> {
    // One JSON object per line, like the API's logs (api/src/log.ts): CloudWatch Logs Insights reads the fields and
    // the nightly report (api/scripts/nightly-report.ts) counts `code` per day. Never log addresses or credentials.
    let mx = match env::var("MAILGW_MODE").as_deref() {
        Err(env::VarError::NotPresent) => false,
        Ok("mx") => true,
        _ => return Err(anyhow!("Invalid MAILGW_MODE")),
    };
    let lines = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_span_list(false)
        .with_target(false)
        // The MX's records are written as they are (mx/records.rs).
        .map_event_format(mx::records::Lines);
    if mx {
        // Nothing of the MX waits for the log: one writer thread behind a bounded queue.
        lines.with_writer(mx::records::Sink::global()).init();
        return mx::listen::run().await;
    }
    lines.with_writer(std::io::stderr).init();
    fn pem(value: &str, file: &str) -> Result<Box<dyn std::io::Read>> {
        if let Ok(s) = env::var(value) {
            return Ok(Box::new(std::io::Cursor::new(s.into_bytes())));
        }
        Ok(Box::new(File::open(env::var(file)?)?))
    }
    let (cert, key) = tls_materials(
        pem("MAILGW_CERT_PEM", "MAILGW_CERT")?,
        pem("MAILGW_KEY_PEM", "MAILGW_KEY")?,
    )?;
    let api = api_backend(
        env::var("MAILGW_API_TOKEN").ok(),
        env::var("MAILGW_API_URL").ok(),
    )?;
    tokio_rustls::rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert, key)?;
    config.send_tls13_tickets = 0;
    let pass = env::var("MAILGW_FIXTURE_PASSWORD").unwrap_or_default();
    anyhow::ensure!(
        api.is_some() != !pass.is_empty(),
        "configure exactly one backend"
    );
    let bind = setting("MAILGW_BIND", std::net::Ipv4Addr::LOCALHOST)?;
    anyhow::ensure!(
        api.is_some() || bind.is_loopback(),
        "fixture must stay on loopback"
    );
    // Thunderbird alone opens five connections per account; a phone and a desktop on one inbox need more.
    let limit = setting("MAILGW_LOGIN_LIMIT", 30)?;
    if let Some(api) = &api {
        use std::sync::atomic::Ordering::Relaxed;
        let open = &api.tenant_sessions;
        open.store(
            setting("MAILGW_TENANT_SESSIONS", open.load(Relaxed))?,
            Relaxed,
        );
    }
    let gw = Arc::new(Gateway {
        api: api.clone(),
        events: Arc::default(),
        stop: watch::channel(false).0,
        sockets: Arc::new(Semaphore::new(1024)),
        // Responses stream and DATA and APPEND spool to disk, so these bound work, not memory (remote.rs Api's
        // views and bodies do).
        uploads: Arc::new(Semaphore::new(32)),
        smtp_data: Arc::new(Semaphore::new(32)),
        responses: Arc::new(Semaphore::new(64)),
        handshakes: Semaphore::new(32),
        per_inbox: Mutex::default(),
        limit,
        key_limit: setting("MAILGW_KEY_LOGIN_LIMIT", 50)?,
        tls: TlsAcceptor::from(Arc::new(config)),
        account: Account::new(
            "mbx_fixture".into(),
            vec![
                "primary@example.invalid".into(),
                "alias@example.invalid".into(),
            ],
            pass,
            setting("MAILGW_IMAP_ENABLED", false)?,
        ),
        state: Mutex::new(State {
            store: Memory::default(),
            caps: Caps::new(
                setting("MAILGW_DAILY", 200)?,
                setting("MAILGW_MONTHLY", 2000)?,
            ),
        }),
        changed: watch::channel(0).0,
        slots: Arc::new(Semaphore::new(limit)),
        limits: Arc::default(),
        preauth: Duration::from_secs(setting("MAILGW_AUTH_SECONDS", 60u64)?.min(60)),
    });
    let mut listeners = JoinSet::new();
    if let Some(api) = api {
        let db = env::var("DATABASE_URL")?;
        let events = gw.events.clone();
        let (ready, mut rx) = watch::channel(false);
        listeners.spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                if remote::listen(&db, &events, &api, &ready).await.is_err() {
                    let was_online = api.online.swap(false, std::sync::atomic::Ordering::AcqRel);
                    if was_online {
                        backoff = Duration::from_secs(1);
                    }
                    ready.send_replace(false);
                    tracing::warn!(
                        backoff_secs = backoff.as_secs(),
                        "protocol notification connection unavailable"
                    );
                    api.invalidate(None);
                    events.publish(None, true);
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        });
        timeout(IO, rx.wait_for(|up| *up)).await??;
        let health = TcpListener::bind((bind, setting("MAILGW_HEALTH_PORT", 8080)?)).await?;
        let healthy = rx.clone();
        listeners.spawn(health_listener(health, healthy, gw.stop.subscribe()));
    }
    for (name, number, protocol, implicit) in [
        ("IMAPS", 993, Protocol::Imap, true),
        ("IMAP", 143, Protocol::Imap, false),
        ("SMTPS", 465, Protocol::Smtp, true),
        ("SMTP", 587, Protocol::Smtp, false),
    ] {
        let l = TcpListener::bind((bind, setting(&format!("MAILGW_{name}_PORT"), number)?)).await?;
        println!("{name} {}", l.local_addr()?.port());
        let gw = gw.clone();
        let mut stop = gw.stop.subscribe();
        listeners.spawn(async move {
            let mut connections=JoinSet::new();
            loop {tokio::select! {
                biased;
                _=stop.changed()=>break,
                Some(result)=connections.join_next()=>if result.is_err(){tracing::warn!("isolated connection task failed")},
                c=l.accept()=>{
                    let (tcp,peer)=match c{Ok(v)=>v,Err(e)=>{tracing::warn!(kind=?e.kind(),"accept deferred");tokio::time::sleep(Duration::from_millis(100)).await;continue}};
                    if let Ok(permit)=gw.sockets.clone().try_acquire_owned() && let Some(slot)=Slot::take(gw.limits.clone(),peer.ip(),Instant::now()) {
                        let g=gw.clone();
                        connections.spawn(async move {let _permit=permit;if g.serve(tcp,Port{protocol,implicit},peer.ip(),slot).await.is_err(){tracing::debug!("connection ended before logout")}});
                    }
                }
            }}
            drop(l);
            while let Some(result)=connections.join_next().await {if result.is_err(){tracing::warn!("connection task failed while draining")}}
            Ok(())
        });
    }
    println!("READY");
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {_=tokio::signal::ctrl_c()=>(),_=term.recv()=>(),Some(res)=listeners.join_next()=>res??}
    gw.stop.send_replace(true);
    let _drain = timeout(Duration::from_secs(105), async {
        let mut ports = 0;
        while let Some(result) = listeners.join_next().await {
            result??;
            ports += 1;
            if ports == 4 + usize::from(gw.api.is_some()) {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await;
    Ok(())
}
async fn next_hint(rx: &mut watch::Receiver<hints::Generation>) -> Result<hints::Generation> {
    rx.changed().await?;
    Ok(*rx.borrow_and_update())
}

/// What a health endpoint answers: whether it is healthy, and a body that says more.
pub trait Health: Send + Sync + 'static {
    fn healthy(&self) -> bool;
    fn body(&self) -> &str {
        ""
    }
}
impl Health for bool {
    fn healthy(&self) -> bool {
        *self
    }
}

/// The most of a health check's headers that is read. A check's whole request is read before it is answered, so the
/// connection closes cleanly after the answer: one closed with input left unread is reset, and a load balancer may count
/// that as a failed check. A request whose headers don't end within this, or within the deadline, is closed unanswered.
const HEALTH_HEADERS: usize = 8 << 10;

async fn health_listener<H: Health>(
    l: TcpListener,
    ready: watch::Receiver<H>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _=stop.changed()=>return Ok(()),
            Some(res)=tasks.join_next()=>if res.is_err(){tracing::warn!("health task failed")},
            v=l.accept()=>{
                let Ok((s,_))=v else{tokio::time::sleep(Duration::from_millis(100)).await;continue};
                if tasks.len()<32 {
                    let ready=ready.clone();
                    tasks.spawn(async move {let _result=timeout(Duration::from_secs(2),async{
                        let mut s=tokio::io::BufReader::new(s);
                        let mut line=Vec::new();
                        (&mut s).take(128).read_until(b'\n',&mut line).await?;
                        if line.len()<128&&!line.ends_with(b"\n") {return Ok(())}
                        // Answered only once the blank line that ends the headers has been read, within the cap.
                        let mut left=HEALTH_HEADERS;
                        while line.ends_with(b"\n") {
                            let mut header=Vec::new();
                            left-=(&mut s).take(left as u64).read_until(b'\n',&mut header).await?;
                            if !header.ends_with(b"\n") {return Ok(())}
                            if header==b"\r\n"||header==b"\n" {break}
                        }
                        let (status,body)=match line.as_slice(){b"GET /health HTTP/1.1\r\n"|b"GET /health HTTP/1.0\r\n"=>{let answer=ready.borrow();(if answer.healthy(){"200 OK"}else{"503 Service Unavailable"},answer.body().to_owned())},_=>("404 Not Found",String::new())};
                        s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await?;
                        s.shutdown().await
                    }).await;});
                }
            }
        }
    }
}

fn rewrite_auth_unavailable(r: &mut Reply, protocol: Protocol, message: &str) {
    if matches!(protocol, Protocol::Imap) {
        let tag = r
            .bytes
            .split(|b| *b == b' ')
            .next()
            .unwrap_or(b"*")
            .to_vec();
        r.bytes = tag;
        r.bytes
            .extend(format!(" NO [UNAVAILABLE] {message}\r\n").as_bytes());
    } else {
        *r = Reply::one(&format!("454 4.7.0 {message}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_reader_keeps_certificate_order_and_supported_key_formats() {
        // Small DER stand-ins exercise PEM decoding; the loopback TLS gate validates real keys.
        let chain = b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n";
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            let pem = format!("-----BEGIN {label}-----\nAQID\n-----END {label}-----\n");
            let (certs, key) = tls_materials(&chain[..], pem.as_bytes()).unwrap();
            assert_eq!(certs.len(), 2);
            assert_eq!(certs[0].as_ref(), &[1, 2, 3]);
            assert_eq!(certs[1].as_ref(), &[4, 5, 6]);
            assert_eq!(key.secret_der(), &[1, 2, 3]);
            assert!(matches!(
                (label, key),
                ("PRIVATE KEY", PrivateKeyDer::Pkcs8(_))
                    | ("RSA PRIVATE KEY", PrivateKeyDer::Pkcs1(_))
                    | ("EC PRIVATE KEY", PrivateKeyDer::Sec1(_))
            ));
        }
        let key = b"-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n";
        assert!(tls_materials(&chain[..], b"no key".as_slice()).is_err());
        assert!(
            tls_materials(
                b"-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n".as_slice(),
                &key[..]
            )
            .is_err()
        );
        assert!(
            tls_materials(&chain[..], b"-----BEGIN PRIVATE KEY-----\nAQID".as_slice()).is_err()
        );
    }

    #[test]
    fn real_mode_requires_its_api_url() {
        let token = || Some("t".repeat(32));
        let missing = api_backend(token(), None)
            .err()
            .expect("started without MAILGW_API_URL");
        assert!(missing.to_string().contains("MAILGW_API_URL"));
        assert!(
            api_backend(token(), Some("https://dev.example.org".into()))
                .unwrap()
                .is_some()
        );
        assert!(api_backend(None, None).unwrap().is_none());
    }

    /// A line every 179 s keeps SMTP DATA open only until DATA_MAX, not forever.
    #[test]
    fn a_trickled_transfer_ends_at_its_total() {
        let start = Instant::now();
        let until = start + DATA_MAX;
        assert_eq!(
            transfer_deadline(until, DATA_IDLE, start),
            start + DATA_IDLE
        );
        let mut now = start;
        let mut last = start;
        while now < until {
            last = transfer_deadline(until, DATA_IDLE, now);
            assert!(last <= until);
            now += DATA_IDLE - Duration::from_secs(1);
        }
        assert_eq!(last, until);
    }

    #[tokio::test]
    async fn health_reflects_listener_state() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let (ready, rx) = watch::channel(false);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(health_listener(tcp, rx, shutdown));
        for (online, status) in [(false, "503"), (true, "200"), (false, "503")] {
            ready.send_replace(online);
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /health HTTP/1.1\r\n\r\n").await.unwrap();
            let mut response = String::new();
            s.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with(&format!("HTTP/1.1 {status}")));
        }
        stop.send_replace(true);
        task.await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn a_health_check_is_answered_once_its_whole_request_is_read_and_closed_cleanly() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let (_ready, rx) = watch::channel(true);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(health_listener(tcp, rx, shutdown));
        const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let headers =
            "Host: 10.0.0.1:8080\r\nUser-Agent: ELB-HealthChecker/2.0\r\nConnection: close\r\n\r\n";
        // Its request line, then its headers: nothing is answered before they have ended.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
        let mut early = [0; 1];
        assert!(
            timeout(Duration::from_millis(200), s.read(&mut early))
                .await
                .is_err()
        );
        s.write_all(headers.as_bytes()).await.unwrap();
        let mut response = String::new();
        s.read_to_string(&mut response).await.unwrap();
        assert_eq!(response, OK);
        // All of it at once, as a load balancer sends it: each answer is read whole, to a clean end.
        for request in [
            format!("GET /health HTTP/1.1\r\n{headers}"),
            format!("GET /health HTTP/1.0\r\n{}", headers.replace("\r\n", "\n")),
        ] {
            for _ in 0..20 {
                let mut s = TcpStream::connect(addr).await.unwrap();
                s.write_all(request.as_bytes()).await.unwrap();
                let mut response = String::new();
                s.read_to_string(&mut response).await.unwrap();
                assert_eq!(response, OK, "{request:?}");
            }
        }
        // Headers that end within 8 KiB, the blank line included, are answered; ones that don't are not, also when the
        // 8 KiB end exactly at the end of a header line.
        let headers = |size: usize| format!("X: {}\r\n", "a".repeat(size - 5));
        for (request, answered) in [
            (format!("{}\r\n", headers(HEALTH_HEADERS - 2)), true),
            (format!("{}\r\n", headers(HEALTH_HEADERS)), false),
            (format!("{}\r\n", headers(HEALTH_HEADERS - 1)), false),
            (format!("X: {}\r\n\r\n", "a".repeat(HEALTH_HEADERS)), false),
        ] {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let request = format!("GET /health HTTP/1.1\r\n{request}");
            s.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            let read = s.read_to_string(&mut response).await;
            match answered {
                true => assert_eq!(response, OK),
                false => assert!(read.is_err() || response.is_empty(), "{response}"),
            }
        }
        stop.send_replace(true);
        task.await.unwrap().unwrap();
    }
}
