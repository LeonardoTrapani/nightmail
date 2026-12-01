//! Scans a stored message: ClamAV for viruses, rspamd for spam, both at once.
use super::{
    api::Verdict,
    config::SlowScans,
    ready::{Dependency, Ready},
    records::ms,
    spool::Stored,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use futures_util::{Stream, StreamExt, TryStreamExt, stream};
use mailgw_core::reason::Reason;
use reqwest::{
    Body, Client, ClientBuilder, Response, StatusCode, Url, header::CONTENT_LENGTH,
    redirect::Policy,
};
use serde::Deserialize;
use std::{io, net::IpAddr, pin::pin, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::watch,
    time::{Instant, sleep, sleep_until, timeout, timeout_at},
};

const CONNECT: Duration = Duration::from_secs(2);
/// How long a scanner may take nothing of a message, or send nothing of its answer.
const STALL: Duration = Duration::from_secs(10);
const PROBE: Duration = Duration::from_secs(3);
/// What a probe has them scan.
const SMALL: &[u8] = b"Subject: probe\r\n\r\nprobe\r\n";
/// The most data in one INSTREAM chunk.
const CHUNK: usize = 64 << 10;
/// The most of an answer that is read.
const CLAMD_ANSWER: u64 = 4 << 10;
const RSPAMD_ANSWER: usize = 1 << 20;
/// What clamd names a message with content past its scan limits, with `AlertExceedsMax yes`.
const LIMITS: &str = "Heuristics.Limits.Exceeded";
/// The most of a HELO name that is passed on.
const HELO: usize = 255;

/// What rspamd is told about a message besides its bytes.
pub struct Meta<'a> {
    /// Nobody's for a probe, so that rspamd looks up nothing about it.
    pub peer: Option<IpAddr>,
    pub helo: &'a str,
    /// Empty for the null sender.
    pub mail_from: &'a str,
    pub recipients: &'a [String],
    pub id: &'a str,
}

#[derive(Debug)]
pub struct Scan {
    pub spam: Verdict,
    pub virus: Virus,
    /// Why a verdict is what it is, when it isn't a plain one: a scan that was skipped or didn't finish, a match that
    /// isn't official.
    pub causes: Vec<Reason>,
    /// How long each scanner took.
    pub rspamd_ms: Option<u64>,
    pub clamd_ms: Option<u64>,
}
impl Scan {
    pub fn new(spam: Verdict, virus: Virus) -> Self {
        Self {
            spam,
            virus,
            causes: vec![],
            rspamd_ms: None,
            clamd_ms: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Virus {
    Clean,
    /// Only a match on an official signature that isn't a heuristic may be refused during SMTP.
    Found {
        official: bool,
    },
    /// ClamAV didn't scan all of it: the message is over its stream size limit (clamd_limit), or a part is past one of
    /// its scan limits (clamd_incomplete).
    Unfinished(Reason),
}

/// A scanner can't be reached, broke off, hangs or isn't doing its job, for this reason; the sender keeps the message and
/// tries again.
#[derive(Debug, PartialEq)]
pub struct Unavailable(pub Reason);

/// How a scanner failed, said where it failed.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fail {
    Connect,
    Stall,
    Http,
}
impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Connect => "no connection",
            Self::Stall => "stalled",
            Self::Http => "HTTP failed",
        })
    }
}
/// The scanner's reason for a failure: connect, stall, HTTP, or else that it didn't answer as the protocol says.
fn failed(error: &anyhow::Error, [connect, stall, http, protocol]: [Reason; 4]) -> Reason {
    match error.downcast_ref::<Fail>() {
        Some(Fail::Connect) => connect,
        Some(Fail::Stall) => stall,
        Some(Fail::Http) => http,
        None => protocol,
    }
}
const CLAMD: [Reason; 4] = [
    Reason::ClamdConnect,
    Reason::ClamdStall,
    Reason::ClamdProtocol,
    Reason::ClamdProtocol,
];
const RSPAMD: [Reason; 4] = [
    Reason::RspamdConnect,
    Reason::RspamdStall,
    Reason::RspamdHttp,
    Reason::RspamdProtocol,
];

/// What clamd confirmed before the combined scanner report was available.
#[derive(Default)]
struct ScanProgress {
    responsive: Option<Instant>,
    official_match: Option<Instant>,
}

pub struct Scanner {
    clamd: String,
    rspamd: String,
    client: Client,
    ready: Arc<Ready>,
    slow: SlowScans,
}
impl Scanner {
    /// `clamd` is `host:port`; `rspamd` is the URL of its normal worker.
    pub fn new(clamd: &str, rspamd: &str, ready: Arc<Ready>) -> Result<Self> {
        let url = Url::parse(rspamd)?;
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "invalid rspamd URL"
        );
        Ok(Self {
            clamd: clamd.into(),
            rspamd: rspamd.trim_end_matches('/').into(),
            client: client().build()?,
            ready,
            slow: SlowScans::Defer,
        })
    }
    /// The same scanner, with this rule for slow scans.
    pub fn with(mut self, slow: SlowScans) -> Self {
        self.slow = slow;
        self
    }
    /// This scanner's rule for slow scans.
    pub fn slow_scans(&self) -> SlowScans {
        self.slow
    }
    /// An expired opt-in run may return an unfinished verdict only after clamd answered the main
    /// scan or completed its independent check. Otherwise the sender keeps the message.
    pub async fn scan_until(
        &self,
        stored: &Stored,
        meta: &Meta<'_>,
        until: Instant,
    ) -> Result<Option<Scan>, Unavailable> {
        let mut progress = ScanProgress::default();
        let scan = self.scan(stored, meta, &mut progress);
        if self.slow == SlowScans::Defer {
            return timeout_at(until, scan).await.ok().transpose();
        }
        tokio::select! {
            biased;
            _ = sleep_until(until) => {}
            result = scan => {
                if Instant::now() < until {
                    return result.map(Some);
                }
            }
        }
        // An in-time official match still decides the message if rspamd never finished.
        if progress.official_match.is_some_and(|at| at < until) {
            return Ok(Some(Scan::new(
                Verdict::ProcessingFailed,
                Virus::Found { official: true },
            )));
        }
        if progress.responsive.is_some_and(|at| at < until) {
            Ok(None)
        } else {
            Err(Unavailable(Reason::ClamdStall))
        }
    }
    /// Runs both scanners; the caller limits the time, and a scan it gives up on is not reported as a failure. A scan is
    /// one report: one working scanner must not hide that the other is down.
    async fn scan(
        &self,
        stored: &Stored,
        meta: &Meta<'_>,
        progress: &mut ScanProgress,
    ) -> Result<Scan, Unavailable> {
        let start = Instant::now();
        let spam = async { Ok::<_, Reason>((self.spam(stored, meta).await?, ms(start))) };
        let virus = async { Ok((self.virus(stored, progress).await?, ms(start))) };
        let scan = tokio::try_join!(spam, virus);
        self.ready.report(Dependency::Scanner, scan.is_ok());
        match scan {
            Ok((((spam, cause), rspamd_ms), (virus, clamd_ms))) => {
                let virus_cause = match virus {
                    Virus::Unfinished(reason) => Some(reason),
                    Virus::Found { official: false } => Some(Reason::ClamdUnofficial),
                    Virus::Clean | Virus::Found { official: true } => None,
                };
                Ok(Scan {
                    causes: cause.into_iter().chain(virus_cause).collect(),
                    rspamd_ms: Some(rspamd_ms),
                    clamd_ms: Some(clamd_ms),
                    ..Scan::new(spam, virus)
                })
            }
            Err(reason) => {
                tracing::warn!(reason = reason.as_str(), "MX_SCAN_FAILED");
                Err(Unavailable(reason))
            }
        }
    }
    /// Whether both scanners scan: one that answers a ping may still fail every message.
    pub async fn probe(&self) -> bool {
        let chunks = || stream::iter([Ok(SMALL.to_vec())]);
        // Nothing for rspamd to look up: a resolver or a list that is slow is no scanner that doesn't work.
        let meta = Meta {
            peer: None,
            helo: "[192.0.2.1]",
            mail_from: "",
            recipients: &[],
            id: "probe",
        };
        let clamd = async {
            let virus = self.instream(chunks(), std::future::ready(false)).await?;
            ensure!(virus == Virus::Clean, "{virus:?}");
            Ok(())
        };
        let rspamd = async {
            let action = self.checkv2(chunks(), SMALL.len() as u64, &meta).await?;
            ensure!(action.is_ok(), "not scanned");
            Ok(())
        };
        let both = timeout(PROBE, async { tokio::try_join!(clamd, rspamd) });
        both.await.is_ok_and(|scanned| scanned.is_ok())
    }

    async fn connect(&self) -> Result<TcpStream> {
        let clamd = connected(TcpStream::connect(&self.clamd)).await?;
        clamd.set_nodelay(true).context(Fail::Connect)?;
        Ok(clamd)
    }
    async fn virus(&self, stored: &Stored, progress: &mut ScanProgress) -> Result<Virus, Reason> {
        let busy = async {
            let responsive = self.slow == SlowScans::Quarantine && self.scans_now().await;
            if responsive {
                progress.responsive = Some(Instant::now());
            }
            responsive
        };
        let verdict = self
            .instream(stored.chunks(), busy)
            .await
            .map_err(|error| failed(&error, CLAMD))?;
        let at = Instant::now();
        progress.responsive.get_or_insert(at);
        if verdict == (Virus::Found { official: true }) {
            progress.official_match = Some(at);
        }
        Ok(verdict)
    }
    async fn instream(
        &self,
        chunks: impl Chunks,
        busy: impl Future<Output = bool>,
    ) -> Result<Virus> {
        let mut clamd = self.connect().await?;
        let (read, write) = clamd.split();
        exchange(read, write, chunks, busy).await
    }
    /// Whether clamd scans a small message now, within [`PROBE`].
    async fn scans_now(&self) -> bool {
        let chunks = stream::iter([Ok(SMALL.to_vec())]);
        let scan = self.instream(chunks, std::future::ready(false));
        matches!(timeout(PROBE, scan).await, Ok(Ok(Virus::Clean)))
    }

    /// rspamd's action, in SES's meanings. It doesn't refuse a message during SMTP by itself, but the API drops mail for
    /// some hosts by it (`Api::drops`), which does.
    ///
    /// | rspamd | verdict |
    /// |---|---|
    /// | `no action` | PASS |
    /// | `greylist` | GRAY |
    /// | `add header`, `rewrite subject`, `reject` | FAIL |
    /// | `soft reject`, which is about now; another action, an unreadable answer, one that says it failed or skipped the message with `no action`, 413 | PROCESSING_FAILED |
    ///
    /// Any other status is an rspamd that isn't working, as one that can't be reached is: it is no answer about this message.
    ///
    /// A deployment must set rspamd's `max_message`, and clamd's `StreamMaxLength`, `MaxFileSize` and `MaxScanSize`, to at
    /// least 40 MiB, the largest object there is, and clamd's `AlertExceedsMax yes`. Without that clamd answers `OK` for a
    /// message with parts past its other limits (files in an archive, nesting, a file's size), which it never scanned;
    /// with it, it names `Heuristics.Limits.Exceeded` instead, which is an unfinished scan.
    /// With `MAILGW_MX_SLOW_SCANS=quarantine` clamd's `MaxScanTime` must be 30 s; without it, under [`STALL`].
    /// The verdict, and why it is no plain one when it isn't.
    async fn spam(
        &self,
        stored: &Stored,
        meta: &Meta<'_>,
    ) -> Result<(Verdict, Option<Reason>), Reason> {
        let scan = self.checkv2(stored.chunks(), stored.size, meta).await;
        let action = scan.map_err(|error| failed(&error, RSPAMD))?;
        Ok(match action.as_deref() {
            Ok("no action") => (Verdict::Pass, None),
            Ok("greylist") => (Verdict::Gray, None),
            Ok("add header" | "rewrite subject" | "reject") => (Verdict::Fail, None),
            Ok(action) => {
                let reason = match action {
                    "soft reject" => Reason::RspamdSoftReject,
                    _ => Reason::RspamdAction,
                };
                tracing::warn!(reason = reason.as_str(), "MX_SPAM_SCAN_UNFINISHED");
                (Verdict::ProcessingFailed, Some(reason))
            }
            // checkv2 has said why.
            Err(reason) => (Verdict::ProcessingFailed, Some(*reason)),
        })
    }
    /// The action for a message that rspamd scanned, or why it didn't.
    async fn checkv2(
        &self,
        chunks: impl Chunks + 'static,
        size: u64,
        meta: &Meta<'_>,
    ) -> Result<Result<String, Reason>> {
        #[derive(Deserialize)]
        struct Answer {
            action: String,
            #[serde(default)]
            is_skipped: bool,
            error: Option<String>,
        }
        let mail_from = match meta.mail_from {
            "" => "<>",
            address => address,
        };
        let mut request = self
            .client
            .post(format!("{}/checkv2", self.rspamd))
            .header(CONTENT_LENGTH, size)
            .header("Helo", value(meta.helo, HELO))
            .header("From", value(mail_from, usize::MAX))
            .header("Queue-Id", value(meta.id, usize::MAX));
        if let Some(peer) = meta.peer {
            request = request.header("Ip", peer.to_canonical().to_string());
        }
        for recipient in meta.recipients {
            request = request.header("Rcpt", value(recipient, usize::MAX));
        }
        let (progress, taken) = watch::channel(());
        let body = chunks.inspect(move |_| {
            progress.send_replace(());
        });
        let response = tokio::select! {
            response = request.body(Body::wrap_stream(body)).send() => response.map_err(|error| {
                anyhow!(if error.is_connect() { Fail::Connect } else { Fail::Http })
            })?,
            () = stalled(taken) => bail!(Fail::Stall),
        };
        let status = response.status();
        let answer = match status {
            StatusCode::OK => serde_json::from_slice(&rspamd_answer(response).await?)
                .map_err(|_| Reason::RspamdUnreadable),
            // Over rspamd's limit.
            StatusCode::PAYLOAD_TOO_LARGE => Err(Reason::RspamdOversize),
            _ => bail!(Fail::Http),
        };
        let status = status.as_u16();
        Ok(match answer {
            // Skipped with an action: a rule decided before the others ran (GTUBE is one). Skipped with none: nobody did.
            Ok(Answer {
                action,
                is_skipped,
                error: None,
            }) if !is_skipped || action != "no action" => Ok(action),
            Ok(Answer {
                is_skipped, error, ..
            }) => {
                let failed = error.is_some();
                let reason = if failed {
                    Reason::RspamdError
                } else {
                    Reason::RspamdSkipped
                };
                let code = reason.as_str();
                tracing::warn!(
                    reason = code,
                    status,
                    is_skipped,
                    failed,
                    "MX_SPAM_NOT_SCANNED"
                );
                Err(reason)
            }
            Err(reason) => {
                tracing::warn!(reason = reason.as_str(), status, "MX_SPAM_NOT_SCANNED");
                Err(reason)
            }
        })
    }
}

/// A message's bytes as they are read.
trait Chunks: Stream<Item = io::Result<Vec<u8>>> + Send {}
impl<S: Stream<Item = io::Result<Vec<u8>>> + Send> Chunks for S {}

fn client() -> ClientBuilder {
    Client::builder()
        .connect_timeout(CONNECT)
        .redirect(Policy::none())
        .no_proxy()
        // A message is streamed, so it can't be sent again when rspamd has just closed an idle connection.
        .pool_max_idle_per_host(0)
}

async fn connected<T>(connect: impl Future<Output = io::Result<T>>) -> Result<T> {
    let connected = timeout(CONNECT, connect).await.context(Fail::Connect)?;
    connected.context(Fail::Connect)
}

/// Ends once rspamd has taken nothing more of the body, or not answered its end, for [`STALL`].
async fn stalled(mut taken: watch::Receiver<()>) {
    loop {
        match timeout(STALL, taken.changed()).await {
            Ok(Ok(())) => {}
            // The whole body is taken.
            Ok(Err(_)) => return sleep(STALL).await,
            Err(_) => return,
        }
    }
}

/// One INSTREAM command on a new connection. An answer past [`STALL`] to a message clamd took whole is waited for with
/// no limit of the scanner's own when `busy` finds clamd only slow.
async fn exchange(
    read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
    chunks: impl Chunks,
    busy: impl Future<Output = bool>,
) -> Result<Virus> {
    let mut send = pin!(async {
        let mut chunks = pin!(chunks);
        if !take(&mut write, b"zINSTREAM\0").await? {
            return Ok(false);
        }
        while let Some(chunk) = chunks.try_next().await? {
            for part in chunk.chunks(CHUNK) {
                let length = (part.len() as u32).to_be_bytes();
                if !take(&mut write, &length).await? || !take(&mut write, part).await? {
                    return Ok(false);
                }
            }
        }
        take(&mut write, &[0; 4]).await
    });
    // clamd answers and closes in the middle of a message over its limit. Its answer is looked for before every write,
    // as writing to a closed connection can lose it.
    let mut answer = pin!(clamd_answer(read));
    let (whole, answer) = tokio::select! {
        biased;
        early = &mut answer => (false, early?),
        whole = &mut send => {
            let whole = whole?;
            let answer = if whole {
                scanned(answer, busy).await?
            } else {
                timeout(STALL, answer).await.context(Fail::Stall)??
            };
            (whole, answer)
        }
    };
    if answer.ends_with(" ERROR") && answer.contains("size limit exceeded") {
        let reason = Reason::ClamdLimit;
        tracing::warn!(reason = reason.as_str(), "MX_VIRUS_SCAN_UNFINISHED");
        return Ok(Virus::Unfinished(reason));
    }
    let shown = printable(answer.as_bytes());
    ensure!(whole, "an answer before the end of the message: {shown:?}");
    if answer == "stream: OK" {
        return Ok(Virus::Clean);
    }
    let Some(name) = found(&answer) else {
        bail!("unexpected answer: {shown:?}");
    };
    // A limit, not a match: there was content clamd didn't scan.
    if name.starts_with(LIMITS) {
        let reason = Reason::ClamdIncomplete;
        tracing::warn!(reason = reason.as_str(), "MX_VIRUS_SCAN_UNFINISHED");
        return Ok(Virus::Unfinished(reason));
    }
    // Never the signature's name: whether it is official is all that is decided by it.
    let official = official(name);
    tracing::info!(official, "MX_VIRUS_FOUND");
    Ok(Virus::Found { official })
}

/// clamd's answer to a message it took whole, for as long as it takes when `busy` finds it only slow.
async fn scanned(
    answer: impl Future<Output = Result<String>>,
    busy: impl Future<Output = bool>,
) -> Result<String> {
    let mut answer = pin!(answer);
    if let Ok(answer) = timeout(STALL, &mut answer).await {
        return answer;
    }
    tokio::select! {
        biased;
        answer = &mut answer => answer,
        busy = busy => if busy { answer.await } else { bail!(Fail::Stall) },
    }
}

/// Writes it all, and answers whether the connection took it: when it is broken, clamd's answer may still say why.
async fn take(write: &mut (impl AsyncWrite + Unpin), mut data: &[u8]) -> Result<bool> {
    while !data.is_empty() {
        match timeout(STALL, write.write(data))
            .await
            .context(Fail::Stall)?
        {
            Ok(written @ 1..) => data = &data[written..],
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// The signature's name in an answer that is exactly one match. The name decides whether mail is refused for good, so
/// nothing that only resembles one passes.
fn found(answer: &str) -> Option<&str> {
    let name = answer.strip_prefix("stream: ")?.strip_suffix(" FOUND")?;
    let plain = !name.is_empty() && name.trim() == name && !name.contains(char::is_control);
    plain.then_some(name)
}

/// Whether a signature is one of ClamAV's own and not a heuristic. clamd can be set to write a hash and size in
/// parentheses after the name, so `.UNOFFICIAL` counts anywhere in it.
fn official(name: &str) -> bool {
    !(name.contains(".UNOFFICIAL") || name.starts_with("Heuristics.") || name.starts_with("PUA."))
}

/// What a header may carry of something the sender wrote: printable ASCII, so it can neither end the line nor fail the
/// request.
fn value(text: &str, limit: usize) -> String {
    text.chars()
        .filter(|c| matches!(c, ' '..='~'))
        .take(limit)
        .collect()
}

/// The start of an answer, for the log.
fn printable(answer: &[u8]) -> String {
    let start = answer.iter().take(80).map(|byte| char::from(*byte));
    start.filter(|c| matches!(c, ' '..='~')).collect()
}

async fn clamd_answer(read: impl AsyncRead + Unpin) -> Result<String> {
    let mut answer = vec![];
    let read = BufReader::new(read.take(CLAMD_ANSWER))
        .read_until(0, &mut answer)
        .await;
    if answer.pop_if(|last| *last == 0).is_none() {
        bail!(
            "an answer without its end: {:?} ({read:?})",
            printable(&answer)
        );
    }
    Ok(String::from_utf8_lossy(&answer).into_owned())
}

/// The body of an answer, or nothing when it is past the limit, so it can't parse.
async fn rspamd_answer(mut response: Response) -> Result<Vec<u8>> {
    let mut body = vec![];
    while let Some(chunk) = timeout(STALL, response.chunk())
        .await
        .context(Fail::Stall)?
        .context(Fail::Http)?
    {
        if body.len() + chunk.len() > RSPAMD_ANSWER {
            return Ok(vec![]);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
pub mod tests {
    use super::super::{
        fake::{fast, really, still, until},
        spool::Spool,
    };
    use super::*;
    use futures_util::stream;
    use reqwest::dns::{Name, Resolve, Resolving};
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::{
        collections::VecDeque,
        future::pending,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering::SeqCst},
        },
    };
    use tokio::{net::TcpListener, sync::Notify, task::JoinHandle, time::Instant};

    const ID: &str = "mx-01JDK4Z0000000000000000000";

    /// What a scanner does with one call.
    #[derive(Clone)]
    pub enum Act {
        /// Read it all, then send this.
        Say(Vec<u8>),
        /// Read this much of the message, send this, and close with the rest unread.
        Early(usize, Vec<u8>),
        /// Read this much of the message, send this, and leave the rest unread on an open connection.
        Stall(usize, Vec<u8>),
        /// Read nothing until told, then do this.
        Wait(Arc<Notify>, Box<Act>),
        /// Read it all and never answer.
        Hang,
        /// Read it all, then send this: so many bytes of it at once, and then one at a time, this far apart.
        Trickle(Vec<u8>, usize, Duration),
    }
    use Act::*;

    /// One call, as it arrived. A message cut short by the fake or the client has no `end`.
    #[derive(Clone, Default)]
    pub struct Call {
        /// clamd's command, or the request line.
        line: String,
        headers: Vec<(String, String)>,
        /// The sizes of clamd's chunks.
        chunks: Vec<usize>,
        pub body: Vec<u8>,
        end: bool,
    }
    impl Call {
        pub fn header(&self, name: &str) -> Vec<&str> {
            let named = self.headers.iter().filter(|(n, _)| n == name);
            named.map(|(_, value)| value.as_str()).collect()
        }
    }

    /// Scripted per call; the calls after the script get the default.
    #[derive(Clone)]
    pub struct Script {
        next: Arc<Mutex<VecDeque<Act>>>,
        then: Arc<Mutex<Act>>,
        calls: Arc<Mutex<Vec<Call>>>,
        /// Told about every call that arrived whole.
        whole: Arc<Notify>,
        /// The connections taken.
        taken: Arc<AtomicUsize>,
    }
    impl Script {
        fn new(then: Act) -> Self {
            Self {
                next: Arc::default(),
                then: Arc::new(Mutex::new(then)),
                calls: Arc::default(),
                whole: Arc::default(),
                taken: Arc::default(),
            }
        }
        pub fn script(&self, acts: impl IntoIterator<Item = Act>) {
            self.next.lock().unwrap().extend(acts);
        }
        /// What every call after those gets.
        pub fn always(&self, act: Act) {
            *self.then.lock().unwrap() = act;
        }
        fn act(&self) -> Act {
            self.taken.fetch_add(1, SeqCst);
            let next = self.next.lock().unwrap().pop_front();
            next.unwrap_or_else(|| self.then.lock().unwrap().clone())
        }
        pub fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
        fn record(&self, call: Call) {
            let end = call.end;
            self.calls.lock().unwrap().push(call);
            if end {
                self.whole.notify_one();
            }
        }
    }

    /// Both scanners, speaking their real protocols.
    pub struct Fakes {
        pub clamd: Script,
        pub rspamd: Script,
        pub clamd_addr: String,
        pub rspamd_url: String,
        /// While set, clamd's port takes each connection and closes it unanswered. Its listener stays bound for the
        /// whole test, so no other test can take the port in between.
        clamd_down: Arc<AtomicBool>,
        servers: [JoinHandle<()>; 2],
    }
    impl Fakes {
        pub async fn start() -> Self {
            let clamd = Script::new(clamd_says("stream: OK"));
            let rspamd = Script::new(action("no action"));
            let clamd_down = Arc::<AtomicBool>::default();
            let (clamd_addr, clamd_server) = serve(clamd.clone(), &clamd_down, serve_clamd).await;
            let rspamd_down = Arc::<AtomicBool>::default();
            let (rspamd_addr, rspamd_server) =
                serve(rspamd.clone(), &rspamd_down, serve_rspamd).await;
            Self {
                clamd,
                rspamd,
                clamd_down,
                clamd_addr,
                rspamd_url: format!("http://{rspamd_addr}"),
                servers: [clamd_server, rspamd_server],
            }
        }
        /// From now on clamd closes every connection without an answer, as one that is gone.
        pub async fn stop_clamd(&mut self) {
            self.clamd_down.store(true, Relaxed);
        }
        pub async fn start_clamd(&mut self) {
            self.clamd_down.store(false, Relaxed);
        }
        fn scanner(&self) -> Scanner {
            self.scanner_on(&Arc::default())
        }
        pub fn scanner_on(&self, ready: &Arc<Ready>) -> Scanner {
            Scanner::new(&self.clamd_addr, &self.rspamd_url, ready.clone()).unwrap()
        }
    }
    impl Drop for Fakes {
        fn drop(&mut self) {
            self.servers.iter().for_each(JoinHandle::abort);
        }
    }

    async fn serve<F: Future<Output = io::Result<()>> + Send + 'static>(
        script: Script,
        down: &Arc<AtomicBool>,
        call: impl Fn(Script, Act, TcpStream) -> F + Send + 'static,
    ) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let down = down.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                if down.load(Relaxed) {
                    drop(stream);
                    continue;
                }
                // A broken call shows in what was recorded.
                drop(tokio::spawn(call(script.clone(), script.act(), stream)));
            }
        });
        (addr, server)
    }
    /// Waits if the act says so: how much of the message to read, what to say then, and whether to close.
    async fn begin(act: Act) -> (usize, Answer, bool) {
        let all = |answer: Vec<u8>| Answer(answer, usize::MAX, Duration::ZERO);
        match act {
            Say(answer) => (usize::MAX, all(answer), true),
            Early(limit, answer) => (limit, all(answer), true),
            Stall(limit, answer) => (limit, all(answer), false),
            Hang => (usize::MAX, all(vec![]), false),
            Trickle(answer, at_once, apart) => (usize::MAX, Answer(answer, at_once, apart), true),
            Wait(told, act) => {
                told.notified().await;
                Box::pin(begin(*act)).await
            }
        }
    }
    async fn serve_clamd(script: Script, act: Act, stream: TcpStream) -> io::Result<()> {
        let mut stream = BufReader::new(stream);
        let (limit, answer, close) = begin(act).await;
        let mut line = vec![];
        stream.read_until(0, &mut line).await?;
        let mut call = Call {
            line: String::from_utf8_lossy(&line).into(),
            ..Call::default()
        };
        if call.line == "zINSTREAM\0" {
            while call.body.len() < limit {
                let length = match stream.read_u32().await {
                    Ok(0) => {
                        call.end = true;
                        break;
                    }
                    Ok(length) => length as usize,
                    Err(_) => break,
                };
                let at = call.body.len();
                call.body.resize(at + length, 0);
                if stream.read_exact(&mut call.body[at..]).await.is_err() {
                    break;
                }
                call.chunks.push(length);
            }
        }
        script.record(call);
        finish(stream.get_mut(), &answer, close).await
    }
    async fn serve_rspamd(script: Script, act: Act, stream: TcpStream) -> io::Result<()> {
        let mut stream = BufReader::new(stream);
        let (limit, answer, close) = begin(act).await;
        let mut lines = vec![];
        loop {
            let mut line = String::new();
            stream.read_line(&mut line).await?;
            match line.trim_end_matches(['\r', '\n']) {
                "" => break,
                line => lines.push(line.to_owned()),
            }
        }
        let headers: Vec<_> = lines[1..]
            .iter()
            .map(|line| line.split_once(": ").unwrap_or((line, "")))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
            .collect();
        let mut call = Call {
            line: lines[0].clone(),
            headers,
            ..Call::default()
        };
        let length = call.header("content-length").concat().parse().unwrap_or(0);
        call.body.resize(limit.min(length), 0);
        call.end = stream.read_exact(&mut call.body).await.is_ok() && limit >= length;
        script.record(call);
        finish(stream.get_mut(), &answer, close).await
    }
    /// What to send, how much of it at once, and how far apart the bytes after that.
    struct Answer(Vec<u8>, usize, Duration);
    async fn finish(stream: &mut TcpStream, answer: &Answer, close: bool) -> io::Result<()> {
        let Answer(answer, at_once, apart) = answer;
        let (now, later) = answer.split_at((*at_once).min(answer.len()));
        stream.write_all(now).await?;
        for byte in later {
            sleep(*apart).await;
            stream.write_all(&[*byte]).await?;
        }
        if !close {
            pending::<()>().await;
        }
        Ok(())
    }

    pub fn clamd_says(answer: &str) -> Act {
        Say(format!("{answer}\0").into_bytes())
    }
    fn http(status: &str, body: &[u8]) -> Vec<u8> {
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        [head.as_bytes(), body].concat()
    }
    pub fn rspamd_says(status: &str, body: &str) -> Act {
        Say(http(status, body.as_bytes()))
    }
    pub fn action(action: &str) -> Act {
        rspamd_says(
            "200 OK",
            &format!(
                r#"{{"is_skipped":false,"score":1.5,"action":"{action}","symbols":{{"A":{{"score":1.5}}}}}}"#
            ),
        )
    }
    /// An address where nothing answers: each connection is closed at once. The port stays bound while the guard
    /// lives, so no other test can take it. (A bound socket that doesn't listen would do on Linux, but macOS lets a
    /// connection to one wait for its timeout.)
    async fn refusing() -> (String, Held) {
        let down = Arc::new(AtomicBool::new(true));
        let (addr, server) = serve(Script::new(Hang), &down, serve_clamd).await;
        (addr, Held(server))
    }
    /// Stops its server when dropped.
    struct Held(JoinHandle<()>);
    impl Drop for Held {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    async fn message(size: usize) -> (Stored, Vec<u8>) {
        let line = "Received: x\r\n";
        let body: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        let mut spool = Spool::new(line.into()).await.unwrap();
        for part in body.chunks(1 << 20) {
            spool.write(part.to_vec()).await.unwrap();
        }
        (spool.finish().unwrap(), [line.as_bytes(), &body].concat())
    }
    fn meta(recipients: &[String]) -> Meta<'_> {
        Meta {
            peer: Some("203.0.113.9".parse().unwrap()),
            helo: "mail.example.org",
            mail_from: "sender@example.org",
            recipients,
            id: ID,
        }
    }
    async fn scan(scanner: &Scanner, stored: &Stored) -> Result<Scan, Unavailable> {
        scanner
            .scan(
                stored,
                &meta(&["a@example.com".into()]),
                &mut ScanProgress::default(),
            )
            .await
    }
    const CHUNKS: usize = 640;
    /// A 40 MiB message, and how many of its chunks have been read.
    fn counted() -> (Arc<AtomicUsize>, impl Chunks + 'static) {
        let pulled = Arc::new(AtomicUsize::new(0));
        let count = pulled.clone();
        let chunks = stream::iter(0..CHUNKS).map(move |_| {
            count.fetch_add(1, SeqCst);
            Ok(vec![b'x'; CHUNK])
        });
        (pulled, chunks)
    }
    fn name(verdict: Verdict) -> String {
        format!("{verdict:?}")
    }
    async fn advance(secs: u64) {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(secs)).await;
        tokio::time::resume();
    }

    #[tokio::test]
    async fn both_scanners_get_the_stored_object_byte_for_byte() {
        for size in [0, 1, 200_000, 2 * CHUNK - b"Received: x\r\n".len()] {
            let fakes = Fakes::start().await;
            let (stored, bytes) = message(size).await;
            let scan = scan(&fakes.scanner(), &stored).await.unwrap();
            assert_eq!(scan.virus, Virus::Clean);
            assert_eq!(name(scan.spam), "Pass");
            let [clamd] = &fakes.clamd.calls()[..] else {
                panic!()
            };
            assert_eq!(clamd.line, "zINSTREAM\0");
            assert!(clamd.end && clamd.body == bytes);
            let [rspamd] = &fakes.rspamd.calls()[..] else {
                panic!()
            };
            assert_eq!(rspamd.line, "POST /checkv2 HTTP/1.1");
            assert!(rspamd.end && rspamd.body == bytes);
        }
    }
    #[tokio::test]
    async fn a_40_mib_message_is_streamed_in_small_chunks() {
        let fakes = Fakes::start().await;
        let (stored, bytes) = message(40 << 20).await;
        assert_eq!(
            scan(&fakes.scanner(), &stored).await.unwrap().virus,
            Virus::Clean
        );
        let clamd = &fakes.clamd.calls()[0];
        assert!(clamd.chunks.iter().all(|size| *size <= CHUNK));
        assert!(clamd.end && clamd.body == bytes);
        let rspamd = &fakes.rspamd.calls()[0];
        assert_eq!(rspamd.header("content-length"), [bytes.len().to_string()]);
        assert_eq!(rspamd.header("transfer-encoding"), [""; 0]);
        assert!(rspamd.end && rspamd.body == bytes);
    }
    #[tokio::test]
    async fn only_an_official_signature_that_is_no_heuristic_is_official() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(1000).await;
        for (found, official) in [
            ("Eicar-Signature", true),
            ("Win.Test.EICAR_HDB-1", true),
            ("Eicar-Signature(44d88612fea8a8f36de82e1278abb02f:68)", true),
            ("Win.Heuristics.X-1", true),
            ("Sanesecurity.Phishing.1.UNOFFICIAL", false),
            (
                "Local.1.UNOFFICIAL(44d88612fea8a8f36de82e1278abb02f:68)",
                false,
            ),
            ("Heuristics.Phishing.Email.SpoofedDomain", false),
            ("PUA.Win.Packer.Upx-1", false),
            ("Win.Test With Spaces-1", true),
            ("Local With Spaces.UNOFFICIAL", false),
        ] {
            let answer = clamd_says(&format!("stream: {found} FOUND"));
            fakes.clamd.script([answer]);
            let scan = scan(&fakes.scanner(), &stored).await.unwrap();
            assert_eq!(scan.virus, Virus::Found { official }, "{found}");
        }
    }
    #[tokio::test]
    async fn content_past_a_scan_limit_is_an_unfinished_scan_by_a_working_scanner() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(1000).await;
        let ready = Arc::new(Ready::default());
        let scanner = fakes.scanner_on(&ready);
        // A failure half a minute ago: a scan reported as a failure now would turn the server not ready.
        fakes.clamd.script([Say(vec![])]);
        assert!(scan(&scanner, &stored).await.is_err());
        advance(30).await;
        for limit in [
            "Heuristics.Limits.Exceeded.MaxScanSize",
            "Heuristics.Limits.Exceeded.MaxFiles",
            "Heuristics.Limits.Exceeded.MaxRecursion",
            "Heuristics.Limits.Exceeded.MaxFileSize",
        ] {
            fakes
                .clamd
                .script([clamd_says(&format!("stream: {limit} FOUND"))]);
            let scan = scan(&scanner, &stored).await.unwrap();
            assert_eq!(
                scan.virus,
                Virus::Unfinished(Reason::ClamdIncomplete),
                "{limit}"
            );
            assert!(ready.ready());
        }
        // Another heuristic is a match, if not an official one.
        let answer = clamd_says("stream: Heuristics.Phishing.Email.SpoofedDomain FOUND");
        fakes.clamd.script([answer]);
        let scan = scan(&scanner, &stored).await.unwrap();
        assert_eq!(scan.virus, Virus::Found { official: false });
    }
    #[tokio::test]
    async fn a_message_over_the_size_limit_is_an_unfinished_scan() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(1000).await;
        let answer = clamd_says("INSTREAM size limit exceeded. ERROR");
        fakes.clamd.script([answer]);
        let scan = scan(&fakes.scanner(), &stored).await.unwrap();
        assert_eq!(scan.virus, Virus::Unfinished(Reason::ClamdLimit));
        assert_eq!(scan.causes, [Reason::ClamdLimit]);
        assert_eq!(name(scan.spam), "Pass");
    }
    #[tokio::test]
    async fn an_answer_before_the_end_of_the_message_counts_only_as_an_error() {
        let (stored, bytes) = message(20 << 20).await;
        for (answer, unfinished) in [
            ("INSTREAM size limit exceeded. ERROR", true),
            ("stream: OK", false),
            ("stream: Eicar-Signature FOUND", false),
        ] {
            let fakes = Fakes::start().await;
            let answer = format!("{answer}\0").into_bytes();
            fakes.clamd.script([Early(300_000, answer)]);
            match scan(&fakes.scanner(), &stored).await {
                Ok(scan) => {
                    assert!(unfinished && scan.virus == Virus::Unfinished(Reason::ClamdLimit))
                }
                Err(Unavailable(_)) => assert!(!unfinished),
            }
            let clamd = &fakes.clamd.calls()[0];
            assert!(!clamd.end && clamd.body.len() < bytes.len());
        }
    }
    #[tokio::test]
    async fn an_answer_is_heard_while_the_message_is_still_being_sent() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(20 << 20).await;
        let answer = b"INSTREAM size limit exceeded. ERROR\0".to_vec();
        fakes.clamd.script([Stall(300_000, answer)]);
        let scanner = fakes.scanner();
        let scan = timeout(Duration::from_secs(30), scan(&scanner, &stored));
        let virus = scan.await.unwrap().unwrap().virus;
        assert_eq!(virus, Virus::Unfinished(Reason::ClamdLimit));
    }
    #[tokio::test]
    async fn a_clamd_that_is_gone_or_breaks_off_is_unavailable() {
        let (stored, _) = message(4 << 20).await;
        for act in [
            // Mid-message, at the end, in the middle of the answer, and without its end.
            Early(300_000, vec![]),
            Say(vec![]),
            Say(b"stream: O".to_vec()),
            Say(b"stream: OK".to_vec()),
            // Not clamd.
            clamd_says(""),
            clamd_says("OK"),
            clamd_says("stream: "),
            clamd_says("stream: FOUND"),
            clamd_says("UNKNOWN COMMAND"),
            Say(vec![b'x'; 1 << 20]),
            // Not doing its job.
            clamd_says("stream: Can't allocate memory ERROR"),
            clamd_says("Can't create temporary file ERROR"),
            clamd_says("ERROR"),
            clamd_says("INSTREAM size limit exceeded.FOOERROR"),
            // Not exactly a match.
            clamd_says("stream:  FOUND"),
            clamd_says("stream:  Heuristics.Phishing.Email FOUND"),
            clamd_says("stream: \tPUA.Win.Packer FOUND"),
            clamd_says("stream: Eicar-Signature  FOUND"),
            clamd_says("stream: Eicar\r\nSignature FOUND"),
            clamd_says("stream: Eicar-Signature FOUND "),
            clamd_says("stream: Eicar-SignatureFOUND"),
            clamd_says("stream:Eicar-Signature FOUND"),
            clamd_says(" stream: Eicar-Signature FOUND"),
        ] {
            let fakes = Fakes::start().await;
            fakes.clamd.script([act]);
            let result = scan(&fakes.scanner(), &stored).await;
            assert!(matches!(result, Err(Unavailable(_))), "{result:?}");
            assert_eq!(fakes.clamd.calls().len(), 1);
        }
        let mut fakes = Fakes::start().await;
        let (refused, _held) = refusing().await;
        fakes.clamd_addr = refused;
        let result = scan(&fakes.scanner(), &stored).await;
        assert!(matches!(result, Err(Unavailable(_))), "{result:?}");
    }
    #[tokio::test]
    async fn an_answer_that_is_already_there_is_heard_before_anything_is_sent() {
        for (answer, unfinished) in [
            (&b"INSTREAM size limit exceeded. ERROR\0"[..], true),
            (b"stream: OK\0", false),
        ] {
            let (pulled, chunks) = counted();
            let mut sent = vec![];
            let scan = exchange(answer, &mut sent, chunks, std::future::ready(false)).await;
            assert_eq!(
                scan.ok(),
                unfinished.then_some(Virus::Unfinished(Reason::ClamdLimit))
            );
            assert_eq!((sent.len(), pulled.load(SeqCst)), (0, 0));
        }
    }
    #[tokio::test]
    async fn an_answer_without_its_end_shows_in_the_error() {
        let answer = ["COMMAND READ TIMED OUT\r\n\u{1b}é", &"x".repeat(100)].concat();
        let error = clamd_answer(answer.as_bytes()).await.unwrap_err();
        let shown = format!("\"COMMAND READ TIMED OUT{}\"", "x".repeat(53));
        assert!(error.to_string().contains(&shown), "{error}");
    }
    #[tokio::test]
    async fn a_message_is_read_only_as_fast_as_a_scanner_takes_it() {
        let fakes = Fakes::start().await;
        let scanner = fakes.scanner();
        let recipients = ["a@example.com".to_owned()];
        for clamd in [true, false] {
            let script = if clamd { &fakes.clamd } else { &fakes.rspamd };
            let told = Arc::new(Notify::new());
            let act = script.then.lock().unwrap().clone();
            script.script([Wait(told.clone(), Box::new(act))]);
            let (pulled, chunks) = counted();
            let call = async {
                if clamd {
                    let virus = scanner.instream(chunks, std::future::ready(false)).await;
                    assert_eq!(virus.unwrap(), Virus::Clean);
                } else {
                    let size = (CHUNKS * CHUNK) as u64;
                    let spam = scanner.checkv2(chunks, size, &meta(&recipients)).await;
                    assert_eq!(spam.unwrap().as_deref(), Ok("no action"));
                }
            };
            let release = async {
                sleep(Duration::from_millis(300)).await;
                // What the sockets hold; the scanner has read nothing.
                let before = pulled.load(SeqCst);
                assert!((1..CHUNKS / 2).contains(&before), "{before}");
                told.notify_one();
            };
            tokio::join!(call, release);
            assert_eq!(pulled.load(SeqCst), CHUNKS);
            assert_eq!(script.calls()[0].body.len(), CHUNKS * CHUNK);
        }
    }
    // In memory: how much more of a message a socket takes, and when, is up to the kernel.
    #[tokio::test(start_paused = true)]
    async fn a_clamd_that_stops_taking_the_message_is_a_failure() {
        for taken in [CHUNK, 20 * CHUNK] {
            let (mut read, write) = tokio::io::duplex(CHUNK);
            let (answers, _answer) = tokio::io::duplex(CHUNK);
            let (pulled, chunks) = counted();
            let start = Instant::now();
            let clamd = async {
                read.read_exact(&mut vec![0; taken]).await.unwrap();
                pending::<()>().await;
            };
            let scan = tokio::select! {
                scan = timeout(
                    4 * STALL,
                    exchange(answers, write, chunks, std::future::ready(false)),
                ) => scan.unwrap(),
                () = clamd => unreachable!(),
            };
            assert_eq!(scan.unwrap_err().to_string(), "stalled");
            assert!(start.elapsed().abs_diff(STALL) < Duration::from_millis(50));
            assert!(pulled.load(SeqCst) < CHUNKS / 2);
        }
    }
    #[tokio::test]
    async fn an_rspamd_that_stops_taking_the_message_is_a_failure() {
        let fakes = Fakes::start().await;
        fakes.rspamd.script([Wait(Arc::default(), Box::new(Hang))]);
        let scanner = fakes.scanner();
        let (pulled, chunks) = counted();
        let last = Arc::new(Mutex::new(None));
        let chunks = chunks.inspect({
            let last = last.clone();
            move |_| *last.lock().unwrap() = Some(Instant::now())
        });
        let recipients = ["a@example.com".to_owned()];
        let meta = meta(&recipients);
        let clock = still();
        let mut scan = pin!(scanner.checkv2(chunks, (CHUNKS * CHUNK) as u64, &meta));
        tokio::select! {
            () = until(|| pulled.load(SeqCst) > 0) => (),
            result = &mut scan => panic!("{result:?} before the message was begun"),
        }
        drop(clock);
        let error = fast(timeout(4 * STALL, scan)).await.unwrap().unwrap_err();
        assert_eq!(error.to_string(), "stalled");
        // From when it last took something, whenever that was: the socket holds some of the message.
        let since = last.lock().unwrap().unwrap().elapsed();
        assert!(
            since >= STALL && since < STALL + Duration::from_secs(1),
            "{since:?}"
        );
        assert!(pulled.load(SeqCst) < CHUNKS);
    }
    #[tokio::test]
    async fn a_scanner_that_hangs_is_a_failure_before_the_caller_gives_up() {
        let never = || Wait(Arc::default(), Box::new(Hang));
        let cut = http("200 OK", br#"{"action":"no action"}"#);
        let cut = cut[..cut.len() - 5].to_vec();
        for (clamd, act) in [
            // Accepts and reads nothing, reads it all, or answers in part. A message too large for the socket, so that
            // sending it stalls, has tests of its own.
            (true, never()),
            (true, Hang),
            (true, Stall(usize::MAX, b"stream: O".to_vec())),
            (false, never()),
            (false, Hang),
            (false, Stall(usize::MAX, cut)),
        ] {
            let fakes = Fakes::start().await;
            let (stored, _) = message(1000).await;
            let ready = Arc::new(Ready::default());
            let scanner = fakes.scanner_on(&ready);
            let script = if clamd { &fakes.clamd } else { &fakes.rspamd };
            script.script([act, Say(vec![])]);
            // Until both have the message the clock stands still, however long that really takes.
            let clock = still();
            let start = Instant::now();
            // The caller's budget.
            let mut budget = pin!(timeout(Duration::from_secs(15), scan(&scanner, &stored)));
            let other = if clamd { &fakes.rspamd } else { &fakes.clamd };
            let moved = async {
                let whole = || other.calls().iter().any(|call| call.end);
                until(|| whole() && script.taken.load(SeqCst) > 0).await;
                really(Duration::from_millis(200)).await;
            };
            tokio::select! {
                () = moved => (),
                result = &mut budget => panic!("{result:?} before the message was moved"),
            }
            drop(clock);
            let result = fast(budget)
                .await
                .expect("no answer within the caller's budget");
            let took = start.elapsed();
            assert!(matches!(result, Err(Unavailable(_))), "{result:?}");
            assert!(took >= STALL && took < Duration::from_secs(15), "{took:?}");
            // One failure leaves the server ready; another half a minute later doesn't.
            assert!(ready.ready());
            advance(30).await;
            assert!(scan(&scanner, &stored).await.is_err());
            assert!(!ready.ready());
        }
    }
    #[tokio::test(start_paused = true)]
    async fn a_slow_clamd_that_makes_progress_is_not_a_hung_one() {
        let (mut read, write) = tokio::io::duplex(1);
        let (answers, mut answer) = tokio::io::duplex(CHUNK);
        let start = Instant::now();
        let chunks = stream::iter((0..4).map(|_| Ok(vec![b'x'; CHUNK])));
        let clamd = async {
            let mut whole = vec![0; b"zINSTREAM\0".len() + 4 * (4 + CHUNK) + 4];
            for part in whole.chunks_mut(CHUNK / 2) {
                sleep(STALL - Duration::from_secs(1)).await;
                read.read_exact(part).await.unwrap();
            }
            answer.write_all(b"stream: OK\0").await.unwrap();
        };
        let (scan, ()) = tokio::join!(
            exchange(answers, write, chunks, std::future::ready(false)),
            clamd
        );
        assert_eq!(scan.unwrap(), Virus::Clean);
        assert!(start.elapsed() > 2 * STALL);
    }
    #[tokio::test(start_paused = true)]
    async fn an_upload_that_makes_progress_is_not_a_hung_one() {
        let (progress, taken) = watch::channel(());
        let start = Instant::now();
        let pause = STALL - Duration::from_secs(1);
        let upload = async move {
            for _ in 0..5 {
                sleep(pause).await;
                progress.send_replace(());
            }
        };
        tokio::join!(stalled(taken), upload);
        assert!(start.elapsed().abs_diff(5 * pause + STALL) < Duration::from_millis(50));
    }
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_never_completes_is_given_up_on() {
        struct Never;
        impl Resolve for Never {
            fn resolve(&self, _: Name) -> Resolving {
                Box::pin(pending())
            }
        }
        let start = Instant::now();
        let connect = timeout(4 * CONNECT, connected(pending::<io::Result<()>>()));
        assert!(connect.await.unwrap().is_err());
        assert!(start.elapsed() < 2 * CONNECT);
        // The HTTP client's connect time includes looking up the name.
        let client = client().dns_resolver(Arc::new(Never)).build().unwrap();
        let start = Instant::now();
        let send = client.get("http://rspamd.test/").send();
        let result = timeout(4 * CONNECT, send).await.unwrap();
        assert!(result.unwrap_err().is_connect());
        assert!(start.elapsed() < 2 * CONNECT);
    }
    #[tokio::test]
    async fn an_early_status_ends_the_upload() {
        let (stored, bytes) = message(20 << 20).await;
        for (status, spam) in [
            ("413 Payload Too Large", Some("ProcessingFailed")),
            ("503 Service Unavailable", None),
        ] {
            for early in [Stall, Early] {
                let fakes = Fakes::start().await;
                fakes.rspamd.script([early(300_000, http(status, b""))]);
                let scanner = fakes.scanner();
                let scan = timeout(Duration::from_secs(5), scan(&scanner, &stored));
                let scan = scan.await.unwrap().ok().map(|scan| name(scan.spam));
                // A connection closed at once can break the upload before the status is read: the HTTP client then
                // reports only the broken connection, and the scan is unavailable.
                let broke = matches!(early(0, vec![]), Early(..)) && scan.is_none();
                assert!(broke || scan.as_deref() == spam, "{status} {scan:?}");
                let call = &fakes.rspamd.calls()[0];
                assert!(!call.end && call.body.len() < bytes.len());
            }
        }
    }
    #[tokio::test]
    async fn every_action_has_a_verdict() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(1000).await;
        let long = format!(r#"{{"action":"no action","x":"{}"}}"#, "x".repeat(1 << 20));
        for (act, verdict) in [
            (action("no action"), "Pass"),
            (action("greylist"), "Gray"),
            (action("soft reject"), "ProcessingFailed"),
            (action("add header"), "Fail"),
            (action("rewrite subject"), "Fail"),
            (action("reject"), "Fail"),
            (action("quarantine"), "ProcessingFailed"),
            (action("No Action"), "ProcessingFailed"),
            (action(""), "ProcessingFailed"),
            (rspamd_says("200 OK", "<html>"), "ProcessingFailed"),
            (rspamd_says("200 OK", ""), "ProcessingFailed"),
            (rspamd_says("200 OK", "{}"), "ProcessingFailed"),
            (rspamd_says("200 OK", r#"{"action":1}"#), "ProcessingFailed"),
            (
                rspamd_says("200 OK", r#"{"action":"no action""#),
                "ProcessingFailed",
            ),
            (rspamd_says("200 OK", &long), "ProcessingFailed"),
            // It says that it didn't scan the message, whatever the action.
            (
                rspamd_says(
                    "200 OK",
                    r#"{"is_skipped":true,"score":0.0,"action":"no action","symbols":{}}"#,
                ),
                "ProcessingFailed",
            ),
            // A rule decided before the others ran: rspamd 4.3's answer for GTUBE.
            (
                rspamd_says(
                    "200 OK",
                    r#"{"is_skipped":true,"score":15.0,"action":"reject","symbols":{"GTUBE":{}}}"#,
                ),
                "Fail",
            ),
            (
                rspamd_says("200 OK", r#"{"is_skipped":true,"action":"add header"}"#),
                "Fail",
            ),
            (
                rspamd_says(
                    "200 OK",
                    r#"{"is_skipped":false,"action":"no action","error":"cannot parse"}"#,
                ),
                "ProcessingFailed",
            ),
            (
                rspamd_says("200 OK", r#"{"error":"invalid command"}"#),
                "ProcessingFailed",
            ),
            (
                rspamd_says("200 OK", r#"{"is_skipped":false,"action":"no action"}"#),
                "Pass",
            ),
            (
                rspamd_says("200 OK", r#"{"action":"no action","error":null}"#),
                "Pass",
            ),
            // About this message: it is over rspamd's limit.
            (
                rspamd_says("413 Payload Too Large", r#"{"action":"no action"}"#),
                "ProcessingFailed",
            ),
        ] {
            fakes.rspamd.script([act.clone()]);
            let scan = scan(&fakes.scanner(), &stored).await.unwrap();
            let Say(answer) = act else { panic!() };
            let answer = String::from_utf8(answer).unwrap();
            let answer: String = answer.chars().take(300).collect();
            assert_eq!(name(scan.spam), verdict, "{answer}");
            assert_eq!(scan.virus, Virus::Clean);
        }
    }
    #[tokio::test]
    async fn an_rspamd_that_is_gone_fails_or_breaks_off_is_unavailable() {
        let (stored, _) = message(4 << 20).await;
        let cut = http("200 OK", br#"{"action":"no action"}"#);
        for act in [
            rspamd_says("500 Internal Server Error", r#"{"action":"no action"}"#),
            rspamd_says("503 Service Unavailable", ""),
            // About every message: a password, a proxy, another program at its address.
            rspamd_says("302 Found", r#"{"action":"no action"}"#),
            rspamd_says("400 Bad Request", r#"{"action":"no action"}"#),
            rspamd_says("401 Unauthorized", r#"{"action":"no action"}"#),
            rspamd_says("403 Forbidden", r#"{"action":"no action"}"#),
            rspamd_says("404 Not Found", r#"{"action":"no action"}"#),
            rspamd_says("407 Proxy Authentication Required", ""),
            rspamd_says("204 No Content", ""),
            Early(300_000, vec![]),
            Say(vec![]),
            Say(cut[..cut.len() - 5].to_vec()),
        ] {
            let fakes = Fakes::start().await;
            fakes.rspamd.script([act]);
            let result = scan(&fakes.scanner(), &stored).await;
            assert!(matches!(result, Err(Unavailable(_))), "{result:?}");
            assert_eq!(fakes.rspamd.calls().len(), 1);
        }
        let mut fakes = Fakes::start().await;
        let (refused, _held) = refusing().await;
        fakes.rspamd_url = format!("http://{refused}");
        let result = scan(&fakes.scanner(), &stored).await;
        assert!(matches!(result, Err(Unavailable(_))), "{result:?}");
    }
    #[tokio::test]
    async fn rspamd_is_told_about_the_connection_and_the_envelope() {
        let mut fakes = Fakes::start().await;
        fakes.rspamd_url.push('/');
        let (stored, _) = message(10).await;
        let recipients = ["a@example.com".to_owned(), "\"b c\"@example.net".to_owned()];
        let scanner = fakes.scanner();
        scanner
            .scan(&stored, &meta(&recipients), &mut ScanProgress::default())
            .await
            .unwrap();
        let null = Meta {
            peer: Some("::ffff:203.0.113.9".parse().unwrap()),
            mail_from: "",
            ..meta(&recipients[..1])
        };
        scanner
            .scan(&stored, &null, &mut ScanProgress::default())
            .await
            .unwrap();
        let calls = fakes.rspamd.calls();
        assert_eq!(calls[0].line, "POST /checkv2 HTTP/1.1");
        for (header, values) in [
            ("ip", &["203.0.113.9"][..]),
            ("helo", &["mail.example.org"]),
            ("from", &["sender@example.org"]),
            ("rcpt", &["a@example.com", "\"b c\"@example.net"]),
            ("queue-id", &[ID]),
        ] {
            assert_eq!(calls[0].header(header), values);
        }
        assert_eq!(calls[1].header("ip"), ["203.0.113.9"]);
        assert_eq!(calls[1].header("from"), ["<>"]);
        assert_eq!(calls[1].header("rcpt"), ["a@example.com"]);
    }
    #[tokio::test]
    async fn nothing_the_sender_writes_can_add_a_header_or_fail_the_request() {
        let fakes = Fakes::start().await;
        let (stored, bytes) = message(10).await;
        let recipients = ["a\r\nUser: x\r\n\r\n@example.com".to_owned()];
        let helo = format!("h\r\nUser: x\n\0\t\u{7f}é\u{2028}{}", "y".repeat(1000));
        let hostile = Meta {
            helo: &helo,
            mail_from: "s\nUser: x\r@example.org",
            ..meta(&recipients)
        };
        let scan = fakes
            .scanner()
            .scan(&stored, &hostile, &mut ScanProgress::default())
            .await
            .unwrap();
        assert_eq!(name(scan.spam), "Pass");
        let call = &fakes.rspamd.calls()[0];
        assert_eq!(call.header("user"), [""; 0]);
        assert_eq!(call.header("helo")[0].len(), HELO);
        assert!(call.header("helo")[0].starts_with("hUser: xyyy"));
        assert_eq!(call.header("from"), ["sUser: x@example.org"]);
        assert_eq!(call.header("rcpt"), ["aUser: x@example.com"]);
        assert!(call.end && call.body == bytes);
    }
    #[tokio::test]
    async fn a_slow_scanner_does_not_delay_the_other() {
        let (stored, bytes) = message(4 << 20).await;
        let fakes = Fakes::start().await;
        for (slow, other) in [(&fakes.clamd, &fakes.rspamd), (&fakes.rspamd, &fakes.clamd)] {
            let told = Arc::new(Notify::new());
            let act = slow.then.lock().unwrap().clone();
            slow.script([Wait(told.clone(), Box::new(act))]);
            let before = slow.calls().len();
            // The other has read the whole message while the slow one has read nothing.
            let release = async {
                other.whole.notified().await;
                assert!(other.calls().last().unwrap().body == bytes);
                assert_eq!(slow.calls().len(), before);
                told.notify_one();
            };
            let scanner = fakes.scanner();
            let both = async { tokio::join!(scan(&scanner, &stored), release) };
            let (scan, ()) = timeout(Duration::from_secs(30), both).await.unwrap();
            assert_eq!(scan.unwrap().virus, Virus::Clean);
            assert!(slow.calls().last().unwrap().body == bytes);
            // Its own note of this call, so the next round waits for a new one.
            slow.whole.notified().await;
        }
    }
    #[tokio::test]
    async fn one_scanner_down_for_half_a_minute_is_not_ready_until_both_answer() {
        for clamd_down in [true, false] {
            let fakes = Fakes::start().await;
            let (stored, _) = message(1000).await;
            let ready = Arc::new(Ready::default());
            let scanner = fakes.scanner_on(&ready);
            let down = || {
                let script = if clamd_down {
                    &fakes.clamd
                } else {
                    &fakes.rspamd
                };
                script.script([Say(vec![])]);
            };
            down();
            assert!(scan(&scanner, &stored).await.is_err());
            assert!(ready.ready());
            advance(30).await;
            down();
            assert!(scan(&scanner, &stored).await.is_err());
            assert!(!ready.ready());
            assert!(scan(&scanner, &stored).await.is_ok());
            assert!(ready.ready());
        }
    }
    #[tokio::test]
    async fn an_answer_about_one_message_is_a_working_scanner() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(1000).await;
        let ready = Arc::new(Ready::default());
        let scanner = fakes.scanner_on(&ready);
        for _ in 0..3 {
            fakes
                .clamd
                .script([clamd_says("INSTREAM size limit exceeded. ERROR")]);
            fakes.rspamd.script([rspamd_says("200 OK", "?")]);
            assert!(scan(&scanner, &stored).await.is_ok());
            advance(30).await;
            assert!(ready.ready());
        }
        // Any other error is the scanner's own.
        let error = || {
            let answer = clamd_says("Can't create temporary file ERROR");
            fakes.clamd.script([answer]);
        };
        error();
        assert!(scan(&scanner, &stored).await.is_err());
        advance(30).await;
        error();
        assert!(scan(&scanner, &stored).await.is_err());
        assert!(!ready.ready());
    }
    #[tokio::test]
    async fn a_scan_the_caller_gives_up_on_is_no_report() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(1000).await;
        let ready = Arc::new(Ready::default());
        let scanner = fakes.scanner_on(&ready);
        let give_up = async || {
            fakes.clamd.script([Hang]);
            let scan = scan(&scanner, &stored);
            assert!(timeout(Duration::from_millis(300), scan).await.is_err());
        };
        // Not a failure: half a minute after one, it doesn't turn the server not ready.
        fakes.clamd.script([Say(vec![])]);
        assert!(scan(&scanner, &stored).await.is_err());
        advance(30).await;
        give_up().await;
        assert!(ready.ready());
        // Not a success either: the half minute still counts from the first failure.
        fakes.clamd.script([Say(vec![])]);
        assert!(scan(&scanner, &stored).await.is_err());
        assert!(!ready.ready());
    }
    #[tokio::test]
    async fn a_slow_answer_is_a_stall_with_defer_and_waited_for_with_quarantine() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(1000).await;
        let answer = b"stream: OK\0".to_vec();
        let trickle = || Trickle(answer.clone(), answer.len() - 1, Duration::from_secs(12));
        // Defer: clamd had the whole message and answers 12 s later, so it has stalled.
        fakes.clamd.script([trickle()]);
        let start = Instant::now();
        let result = fast(scan(&fakes.scanner(), &stored)).await;
        let took = start.elapsed();
        assert_eq!(result.unwrap_err(), Unavailable(Reason::ClamdStall));
        assert!(took.abs_diff(STALL) < Duration::from_secs(1), "{took:?}");
        assert_eq!(fakes.clamd.calls().len(), 1);
        // Quarantine: the small scan says clamd is only slow with this one, so its answer is waited for.
        let ready = Arc::new(Ready::default());
        let scanner = fakes.scanner_on(&ready).with(SlowScans::Quarantine);
        fakes.clamd.script([trickle()]);
        let start = Instant::now();
        let virus = fast(scan(&scanner, &stored)).await.unwrap().virus;
        let took = start.elapsed();
        assert_eq!(virus, Virus::Clean);
        assert!(
            took >= Duration::from_secs(12) && took < Duration::from_secs(15),
            "{took:?}"
        );
        // The second scan's message, then the small scan it asked for.
        let calls = fakes.clamd.calls();
        assert_eq!(calls.len(), 3);
        assert!(calls[2].end && calls[2].body == SMALL);
        assert!(ready.ready());
    }
    #[tokio::test]
    async fn a_clamd_that_hangs_is_still_a_failure_when_slow_scans_are_quarantined() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(1000).await;
        let ready = Arc::new(Ready::default());
        let scanner = fakes.scanner_on(&ready).with(SlowScans::Quarantine);
        // It answers nothing, so the small scan times out too: the old failure.
        fakes.clamd.always(Hang);
        let start = Instant::now();
        let result = fast(timeout(Duration::from_secs(15), scan(&scanner, &stored)))
            .await
            .expect("an unavailable scanner must be deferred within the checking budget");
        let took = start.elapsed();
        assert_eq!(result.unwrap_err(), Unavailable(Reason::ClamdStall));
        assert!(
            took >= STALL + PROBE && took < Duration::from_secs(15),
            "{took:?}"
        );
        // One failure leaves the server ready; another half a minute later doesn't.
        assert!(ready.ready());
        advance(30).await;
        let again = fast(timeout(Duration::from_secs(15), scan(&scanner, &stored)))
            .await
            .expect("an unavailable scanner must be deferred within the checking budget");
        assert_eq!(again.unwrap_err(), Unavailable(Reason::ClamdStall));
        assert!(!ready.ready());
    }
    #[tokio::test]
    async fn a_scan_the_caller_gives_up_on_is_no_report_when_it_is_only_slow() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(1000).await;
        let ready = Arc::new(Ready::default());
        let scanner = fakes.scanner_on(&ready).with(SlowScans::Quarantine);
        // A failure half a minute ago: a scan reported as a failure now would turn the server not ready.
        fakes.clamd.script([Say(vec![])]);
        assert!(scan(&scanner, &stored).await.is_err());
        advance(30).await;
        // Slow with this one message, and working on the small one: the scanner waits for its answer.
        fakes.clamd.script([Hang]);
        let start = Instant::now();
        let result = fast(timeout(Duration::from_secs(15), scan(&scanner, &stored))).await;
        assert!(result.is_err(), "{result:?}");
        let took = start.elapsed();
        assert!(
            took >= Duration::from_secs(15) && took < Duration::from_secs(16),
            "{took:?}"
        );
        let calls = fakes.clamd.calls();
        assert_eq!(calls.len(), 3);
        assert!(calls[2].end && calls[2].body == SMALL);
        assert!(ready.ready());
    }
    #[tokio::test]
    async fn the_probe_has_both_scanners_scan_a_small_message() {
        let fakes = Fakes::start().await;
        let scanner = fakes.scanner();
        let (clean, scanned) = (clamd_says("stream: OK"), action("no action"));
        for (clamd, rspamd, works) in [
            (clean.clone(), scanned.clone(), true),
            // Whatever rspamd makes of a message without much in it.
            (clean.clone(), action("reject"), true),
            (clean.clone(), action("soft reject"), true),
            // They answer, and scan nothing.
            (clamd_says("PONG"), scanned.clone(), false),
            (clamd_says("UNKNOWN COMMAND"), scanned.clone(), false),
            (
                clamd_says("INSTREAM size limit exceeded. ERROR"),
                scanned.clone(),
                false,
            ),
            (
                clamd_says("stream: Heuristics.Limits.Exceeded.MaxScanTime FOUND"),
                scanned.clone(),
                false,
            ),
            (
                clamd_says("Can't allocate memory ERROR"),
                scanned.clone(),
                false,
            ),
            (Say(vec![]), scanned.clone(), false),
            (Say(b"stream: OK".to_vec()), scanned.clone(), false),
            (clean.clone(), rspamd_says("200 OK", "pong\r\n"), false),
            (clean.clone(), rspamd_says("403 Forbidden", ""), false),
            (
                clean.clone(),
                rspamd_says("413 Payload Too Large", ""),
                false,
            ),
            (
                clean.clone(),
                rspamd_says("200 OK", r#"{"is_skipped":true,"action":"no action"}"#),
                false,
            ),
            (
                clean.clone(),
                rspamd_says("503 Service Unavailable", ""),
                false,
            ),
            (clean.clone(), Say(vec![]), false),
        ] {
            // Not scripted: when one fails, the other may not have been called yet.
            fakes.clamd.always(clamd.clone());
            fakes.rspamd.always(rspamd.clone());
            let said = [clamd, rspamd].map(|act| match act {
                Say(answer) => String::from_utf8(answer).unwrap(),
                _ => panic!(),
            });
            assert_eq!(scanner.probe().await, works, "{said:?}");
        }
        let (clamd, rspamd) = (&fakes.clamd.calls()[0], &fakes.rspamd.calls()[0]);
        assert_eq!(rspamd.header("ip"), [""; 0]);
        assert_eq!(clamd.line, "zINSTREAM\0");
        assert_eq!(rspamd.line, "POST /checkv2 HTTP/1.1");
        assert!(clamd.end && clamd.body == rspamd.body && clamd.body.ends_with(b"\r\n"));
        assert!(clamd.body.len() < 100);
        for clamd_down in [true, false] {
            let mut fakes = Fakes::start().await;
            let (refused, _held) = refusing().await;
            if clamd_down {
                fakes.clamd_addr = refused;
            } else {
                fakes.rspamd_url = format!("http://{refused}");
            }
            assert!(!fakes.scanner().probe().await);
        }
    }
    #[tokio::test]
    async fn a_probe_of_a_hung_scanner_ends() {
        for clamd in [true, false] {
            let fakes = Fakes::start().await;
            let script = if clamd { &fakes.clamd } else { &fakes.rspamd };
            script.script([Hang]);
            let start = Instant::now();
            assert!(!fast(fakes.scanner().probe()).await);
            let took = start.elapsed();
            assert!(took >= PROBE && took < 2 * PROBE, "{took:?}");
        }
    }
    #[tokio::test]
    async fn a_failed_scanner_is_ready_again_after_a_probe() {
        let fakes = Fakes::start().await;
        let (stored, _) = message(1000).await;
        let ready = Arc::new(Ready::default());
        let scanner = fakes.scanner_on(&ready);
        for _ in 0..2 {
            fakes.clamd.script([Say(vec![])]);
            assert!(scan(&scanner, &stored).await.is_err());
            advance(30).await;
        }
        assert!(!ready.ready());
        let watch = ready.watch(Dependency::Scanner, || scanner.probe());
        assert!(timeout(Duration::from_secs(1), watch).await.is_err());
        assert!(ready.ready());
    }
    #[test]
    fn the_rspamd_url_is_checked() {
        for url in ["rspamd:11333", "", "ftp://rspamd"] {
            assert!(Scanner::new("clamd:3310", url, Arc::default()).is_err());
        }
    }
}
